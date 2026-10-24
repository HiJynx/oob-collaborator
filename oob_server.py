#!/usr/bin/env python3
"""
OOB Collaborator — a self-hosted out-of-band interaction server.

Captures DNS and HTTP(S) callbacks (the way Burp Collaborator / Interactsh do)
so you can confirm blind/out-of-band vulnerabilities: blind SSRF, blind XXE,
blind RCE (DNS/HTTP exfil), blind SQLi, blind command injection, etc.

How it works
------------
1. You own a domain and delegate it (NS records) to this server's public IP.
2. This server is authoritative for that zone: it answers every DNS query for
   any subdomain with its own A record, and logs the lookup.
3. Because it points everything at itself, the target then usually also makes an
   HTTP(S) request to the same hostname — captured too.
4. Each payload you fire carries a unique subdomain label (the correlation id),
   so you can tie a captured interaction back to the exact injection point.
5. A token-protected polling API lets a client pull new interactions.

Zero third-party dependencies — standard library only.

AUTHORIZED USE ONLY. Run this only to test systems you have explicit
permission to test.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024  # cap captured request bodies


# --------------------------------------------------------------------------- #
# Interaction store
# --------------------------------------------------------------------------- #
class InteractionStore:
    """Thread-safe, monotonic-id store of captured interactions.

    Keeps a bounded in-memory ring for polling and optionally appends every
    interaction to a JSONL file for durable records.
    """

    def __init__(self, logfile: str | None = None, keep: int = 5000) -> None:
        self._lock = threading.Lock()
        self._items: list[dict] = []
        self._next_id = 1
        self._keep = keep
        self._logfile = logfile

    def add(self, kind: str, remote: str, correlation: str | None, detail: dict) -> dict:
        with self._lock:
            item = {
                "id": self._next_id,
                "ts": datetime.now(timezone.utc).isoformat(),
                "type": kind,  # "dns" | "http" | "https"
                "remote_addr": remote,
                "correlation": correlation,
                "detail": detail,
            }
            self._next_id += 1
            self._items.append(item)
            if len(self._items) > self._keep:
                self._items = self._items[-self._keep :]

        if self._logfile:
            try:
                with open(self._logfile, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(item, ensure_ascii=False) + "\n")
            except OSError as exc:  # logging must never crash a listener
                print(f"[!] failed to write logfile: {exc}", file=sys.stderr)

        corr = f" [{correlation}]" if correlation else ""
        print(f"[{item['ts']}] {kind.upper():5} from {remote}{corr}")
        return item

    def since(self, cursor: int) -> tuple[list[dict], int]:
        with self._lock:
            out = [i for i in self._items if i["id"] > cursor]
            last = self._items[-1]["id"] if self._items else cursor
        return out, last


# --------------------------------------------------------------------------- #
# DNS server (minimal authoritative responder)
# --------------------------------------------------------------------------- #
QTYPE_A = 1
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_ANY = 255
_QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}


def _parse_qname(data: bytes, offset: int) -> tuple[str, int]:
    """Parse an uncompressed DNS QNAME; return (name, offset_after)."""
    labels: list[str] = []
    while True:
        if offset >= len(data):
            raise ValueError("truncated qname")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:  # compression pointer — not expected in a question
            raise ValueError("unexpected compression in question")
        offset += 1
        labels.append(data[offset : offset + length].decode("latin-1"))
        offset += length
    return ".".join(labels), offset


def _build_dns_response(data: bytes, answer_ip: str, base_domain: str) -> tuple[bytes, str, int] | None:
    """Build an authoritative A-record reply. Returns (packet, qname, qtype)."""
    if len(data) < 12:
        return None
    txid = data[0:2]
    flags = struct.unpack(">H", data[2:4])[0]
    qdcount = struct.unpack(">H", data[4:6])[0]
    if qdcount < 1:
        return None

    qname, off = _parse_qname(data, 12)
    qtype, _qclass = struct.unpack(">HH", data[off : off + 4])
    off += 4
    question = data[12:off]

    rd = flags & 0x0100
    resp_flags = 0x8000 | 0x0400 | rd  # QR=1, AA=1, copy RD; RA=0, RCODE=0

    answer = b""
    ancount = 0
    if qtype in (QTYPE_A, QTYPE_ANY):
        answer = (
            b"\xc0\x0c"  # pointer to the name at offset 12
            + struct.pack(">HHIH", QTYPE_A, 1, 60, 4)
            + socket.inet_aton(answer_ip)
        )
        ancount = 1
    # AAAA / TXT / others: authoritative NOERROR with no answer records.

    header = txid + struct.pack(">HHHHH", resp_flags, qdcount, ancount, 0, 0)
    return header + question + answer, qname, qtype


def _correlation(qname: str, base_domain: str) -> str | None:
    """Extract the unique label(s) a payload placed under the base domain."""
    q = qname.lower().rstrip(".")
    base = base_domain.lower().rstrip(".")
    if q == base:
        return None
    if q.endswith("." + base):
        return q[: -(len(base) + 1)]
    return q  # query for something outside our zone — keep the whole name


class _DNSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        server: "DNSServer" = self.server  # type: ignore[assignment]
        try:
            built = _build_dns_response(data, server.answer_ip, server.base_domain)
        except ValueError:
            built = None
        if built is None:
            return
        packet, qname, qtype = built
        sock.sendto(packet, self.client_address)
        server.store.add(
            "dns",
            self.client_address[0],
            _correlation(qname, server.base_domain),
            {"query": qname, "qtype": _QTYPE_NAMES.get(qtype, str(qtype))},
        )


class DNSServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, host: str, port: int, answer_ip: str, base_domain: str, store: InteractionStore):
        super().__init__((host, port), _DNSHandler)
        self.answer_ip = answer_ip
        self.base_domain = base_domain
        self.store = store


# --------------------------------------------------------------------------- #
# HTTP(S) capture server
# --------------------------------------------------------------------------- #
def _make_capture_handler(store: InteractionStore, base_domain: str, scheme: str):
    class CaptureHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "nginx"  # unremarkable banner
        sys_version = ""

        def _capture(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            length = max(0, min(length, MAX_BODY))
            body = self.rfile.read(length) if length else b""
            host = self.headers.get("Host", "")
            correlation = _correlation(host.split(":")[0], base_domain) if host else None
            store.add(
                scheme,
                self.client_address[0],
                correlation,
                {
                    "method": self.command,
                    "path": self.path,
                    "host": host,
                    "headers": {k: v for k, v in self.headers.items()},
                    "body": body.decode("utf-8", "replace"),
                },
            )
            payload = b"OK\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        # Capture every method.
        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _capture
        do_PATCH = do_OPTIONS = do_TRACE = _capture

        def log_message(self, *args) -> None:  # silence default stderr spam
            pass

    return CaptureHandler


class _ClosingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _serve_http(store, base_domain, host, port, scheme, certfile=None, keyfile=None):
    httpd = _ClosingHTTPServer((host, port), _make_capture_handler(store, base_domain, scheme))
    if scheme == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


# --------------------------------------------------------------------------- #
# Polling API (token-protected)
# --------------------------------------------------------------------------- #
def _make_api_handler(store: InteractionStore, token: str):
    class APIHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "oob-api"
        sys_version = ""

        def _authed(self) -> bool:
            provided = ""
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
            if not provided and "token=" in (self.path or ""):
                from urllib.parse import urlparse, parse_qs

                provided = parse_qs(urlparse(self.path).query).get("token", [""])[0]
            return bool(provided) and hmac.compare_digest(provided, token)

        def _json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            from urllib.parse import urlparse, parse_qs

            path = urlparse(self.path).path
            if path in ("/", "/health"):
                self._json(200, {"status": "ok"})
                return
            if path == "/poll":
                if not self._authed():
                    self._json(401, {"error": "unauthorized"})
                    return
                qs = parse_qs(urlparse(self.path).query)
                try:
                    cursor = int(qs.get("since", ["0"])[0])
                except ValueError:
                    cursor = 0
                items, last = store.since(cursor)
                self._json(200, {"cursor": last, "count": len(items), "interactions": items})
                return
            self._json(404, {"error": "not found"})

        def log_message(self, *args) -> None:
            pass

    return APIHandler


def _serve_api(store, token, host, port):
    httpd = _ClosingHTTPServer((host, port), _make_api_handler(store, token))
    httpd.serve_forever()


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main() -> int:
    p = argparse.ArgumentParser(description="Self-hosted OOB interaction server (DNS + HTTP/S).")
    p.add_argument("--domain", default=os.environ.get("OOB_DOMAIN"), help="Base domain delegated to this server, e.g. oob.example.com")
    p.add_argument("--public-ip", default=os.environ.get("OOB_PUBLIC_IP"), help="Public IPv4 this server answers DNS A queries with")
    p.add_argument("--token", default=os.environ.get("OOB_TOKEN"), help="Bearer token for the polling API")
    p.add_argument("--bind", default=os.environ.get("OOB_BIND", "0.0.0.0"), help="Interface to bind listeners to")
    p.add_argument("--dns-port", type=int, default=int(os.environ.get("OOB_DNS_PORT", 53)))
    p.add_argument("--http-port", type=int, default=int(os.environ.get("OOB_HTTP_PORT", 80)))
    p.add_argument("--api-port", type=int, default=int(os.environ.get("OOB_API_PORT", 8000)))
    p.add_argument("--api-bind", default=os.environ.get("OOB_API_BIND", "0.0.0.0"), help="Interface for the polling API (lock this down)")
    p.add_argument("--https-port", type=int, default=int(os.environ.get("OOB_HTTPS_PORT", 0)), help="Enable HTTPS capture on this port (needs --tls-cert/--tls-key)")
    p.add_argument("--tls-cert", default=os.environ.get("OOB_TLS_CERT"))
    p.add_argument("--tls-key", default=os.environ.get("OOB_TLS_KEY"))
    p.add_argument("--logfile", default=os.environ.get("OOB_LOGFILE", "interactions.jsonl"))
    args = p.parse_args()

    missing = [n for n in ("domain", "public_ip", "token") if not getattr(args, n)]
    if missing:
        p.error("missing required: " + ", ".join("--" + m.replace("_", "-") for m in missing))

    store = InteractionStore(logfile=args.logfile)

    threads: list[threading.Thread] = []

    def spawn(target, *a, name=""):
        t = threading.Thread(target=target, args=a, name=name, daemon=True)
        t.start()
        threads.append(t)

    # DNS
    try:
        dns = DNSServer(args.bind, args.dns_port, args.public_ip, args.domain, store)
        spawn(dns.serve_forever, name="dns")
        print(f"[+] DNS   listening on {args.bind}:{args.dns_port} (authoritative for *.{args.domain} -> {args.public_ip})")
    except PermissionError:
        print(f"[!] cannot bind DNS port {args.dns_port} (need root or cap_net_bind_service). See README.", file=sys.stderr)
        return 1

    # HTTP capture
    spawn(_serve_http, store, args.domain, args.bind, args.http_port, "http", name="http")
    print(f"[+] HTTP  capturing on {args.bind}:{args.http_port}")

    # HTTPS capture (optional)
    if args.https_port:
        if not (args.tls_cert and args.tls_key):
            print("[!] --https-port set but --tls-cert/--tls-key missing", file=sys.stderr)
            return 1
        spawn(_serve_http, store, args.domain, args.bind, args.https_port, "https", args.tls_cert, args.tls_key, name="https")
        print(f"[+] HTTPS capturing on {args.bind}:{args.https_port}")

    # Polling API
    spawn(_serve_api, store, args.token, args.api_bind, args.api_port, name="api")
    print(f"[+] API   polling on {args.api_bind}:{args.api_port}  (GET /poll?since=N, Bearer token)")
    print("[+] ready — waiting for interactions. Ctrl-C to stop.")

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\n[+] shutting down")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
