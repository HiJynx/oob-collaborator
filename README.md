# OOB Collaborator

A self-hosted **out-of-band (OOB) interaction server** — the same idea as Burp
Suite's Collaborator or ProjectDiscovery's Interactsh. Deploy it on a cloud box
with a domain you control, and it captures **DNS** and **HTTP(S)** callbacks so
you can confirm blind / out-of-band vulnerabilities:

- Blind SSRF, blind XXE (OOB)
- Blind RCE / command injection (DNS or HTTP exfil)
- Blind SQL injection (e.g. MSSQL `xp_dirtree`, Oracle `UTL_HTTP`)
- JNDI/LDAP-style callbacks, webhook/SSRF reachability, DNS rebinding recon

Each payload carries a unique subdomain label (a **correlation id**) so a
captured hit maps back to the exact injection point. A token-protected polling
API lets your client (or a teammate) pull interactions.

**Standard library only — no dependencies.** Python 3.9+.

> ⚠️ **Authorized use only.** Run this solely against targets you have explicit
> written permission to test. You are responsible for how it is used.

---

## Files

| File | Purpose |
|---|---|
| `oob_server.py` | The server: DNS + HTTP/S capture + polling API |
| `oob_client.py` | Generate correlated payloads and poll for hits |
| `Dockerfile` | Container image for cloud deployment |
| `systemd/oob-collaborator.service` | Run as a hardened systemd service |

---

## 1. Prerequisites: a delegated domain

You need a domain (or subdomain) whose DNS is **delegated to your server** so the
server is authoritative for it. Example using `oob.example.com` and server IP
`203.0.113.10`:

At your DNS registrar / parent zone for `example.com`, add:

```
oob      IN  NS   ns1.oob.example.com.
ns1.oob  IN  A    203.0.113.10          ; glue record
```

Now every lookup for `*.oob.example.com` is sent to your server. Verify once the
server is running:

```bash
dig +short any test123.oob.example.com @203.0.113.10   # should return 203.0.113.10
dig +short any test123.oob.example.com                 # should too, after delegation propagates
```

---

## 2. Run it

### Directly

```bash
sudo OOB_TOKEN="$(openssl rand -hex 24)" \
  python3 oob_server.py \
    --domain oob.example.com \
    --public-ip 203.0.113.10 \
    --token "$OOB_TOKEN"
```

Ports 53/80/443 are privileged. Options instead of running as root:

```bash
# grant the python binary bind capability (preferred)
sudo setcap 'cap_net_bind_service=+ep' "$(readlink -f "$(which python3)")"
```

### Docker

```bash
docker build -t oob-collaborator .
docker run -d --name oob \
  -p 53:53/udp -p 80:80 -p 8000:8000 \
  -e OOB_DOMAIN=oob.example.com \
  -e OOB_PUBLIC_IP=203.0.113.10 \
  -e OOB_TOKEN="$(openssl rand -hex 24)" \
  oob-collaborator
```

### systemd

```bash
sudo useradd --system --no-create-home oob
sudo mkdir -p /opt/oob-collaborator && sudo cp oob_server.py oob_client.py /opt/oob-collaborator/
sudo chown -R oob:oob /opt/oob-collaborator
sudo tee /etc/oob-collaborator.env >/dev/null <<EOF
OOB_DOMAIN=oob.example.com
OOB_PUBLIC_IP=203.0.113.10
OOB_TOKEN=$(openssl rand -hex 24)
OOB_API_BIND=127.0.0.1
EOF
sudo cp systemd/oob-collaborator.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now oob-collaborator
journalctl -u oob-collaborator -f
```

---

## 3. Cloud firewall / security group

Open **inbound**:

| Port | Proto | Why |
|---|---|---|
| 53 | UDP | DNS interactions |
| 80 | TCP | HTTP callbacks |
| 443 | TCP | HTTPS callbacks (if enabled) |
| 8000 | TCP | Polling API — **restrict to your IP**, or keep it on `127.0.0.1` and reach it over SSH tunnel |

Keep the API off the public internet where possible:

```bash
ssh -L 8000:127.0.0.1:8000 user@203.0.113.10   # then poll http://127.0.0.1:8000
```

---

## 4. HTTPS capture (optional)

Many targets only call back over `https://`. Get a **wildcard** cert for
`*.oob.example.com` (Let's Encrypt via DNS-01 works since you run the zone):

```bash
# example with certbot manual DNS-01, or your ACME client of choice
certbot certonly --manual --preferred-challenges dns -d '*.oob.example.com'
```

Then start with:

```bash
python3 oob_server.py --domain oob.example.com --public-ip 203.0.113.10 \
  --token "$OOB_TOKEN" \
  --https-port 443 \
  --tls-cert /etc/letsencrypt/live/oob.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/oob.example.com/privkey.pem
```

A self-signed cert also works for targets that ignore validation:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=*.oob.example.com" \
  -addext "subjectAltName=DNS:*.oob.example.com" \
  -keyout key.pem -out cert.pem
```

---

## 5. Use it

Generate a payload hostname:

```bash
$ ./oob_client.py payload --domain oob.example.com
correlation id : 7f3a9c1e
hostname       : 7f3a9c1e.oob.example.com

Ready-to-use payloads:
  DNS / nslookup   : nslookup 7f3a9c1e.oob.example.com
  HTTP             : http://7f3a9c1e.oob.example.com/
  ...
```

Drop the hostname into the parameter / injection point you're testing, then
poll:

```bash
./oob_client.py poll --api http://127.0.0.1:8000 --token "$OOB_TOKEN" --match 7f3a9c1e
```

You'll see each DNS lookup and HTTP(S) request as it lands, with source IP, full
headers and body. Everything is also appended to `interactions.jsonl`.

### Raw API

```bash
curl -s -H "Authorization: Bearer $OOB_TOKEN" \
  'http://127.0.0.1:8000/poll?since=0' | python3 -m json.tool
```

Response:

```json
{
  "cursor": 2,
  "count": 2,
  "interactions": [
    {"id":1,"ts":"...","type":"dns","remote_addr":"198.51.100.5","correlation":"7f3a9c1e",
     "detail":{"query":"7f3a9c1e.oob.example.com","qtype":"A"}},
    {"id":2,"ts":"...","type":"http","remote_addr":"198.51.100.5","correlation":"7f3a9c1e",
     "detail":{"method":"GET","host":"7f3a9c1e.oob.example.com","path":"/","headers":{...},"body":""}}
  ]
}
```

Poll with the returned `cursor` as the next `since` value to get only new hits.

---

## Configuration reference

All flags have an env-var equivalent (useful for Docker/systemd):

| Flag | Env | Default |
|---|---|---|
| `--domain` | `OOB_DOMAIN` | *(required)* |
| `--public-ip` | `OOB_PUBLIC_IP` | *(required)* |
| `--token` | `OOB_TOKEN` | *(required)* |
| `--bind` | `OOB_BIND` | `0.0.0.0` |
| `--dns-port` | `OOB_DNS_PORT` | `53` |
| `--http-port` | `OOB_HTTP_PORT` | `80` |
| `--api-port` | `OOB_API_PORT` | `8000` |
| `--api-bind` | `OOB_API_BIND` | `0.0.0.0` |
| `--https-port` | `OOB_HTTPS_PORT` | `0` (off) |
| `--tls-cert` | `OOB_TLS_CERT` | — |
| `--tls-key` | `OOB_TLS_KEY` | — |
| `--logfile` | `OOB_LOGFILE` | `interactions.jsonl` |

---

## Notes & limits

- The DNS responder is a minimal authoritative server: it answers `A`/`ANY`
  with your public IP and logs the query. `AAAA`/`TXT`/etc. get an authoritative
  NOERROR with no answer (enough to capture the lookup). It is not a general
  recursive resolver.
- For a drop-in that integrates with Caido's existing OOB plugins (OmniOAST /
  QuickSSRF), those speak the **Interactsh** protocol (RSA-registered, AES
  payloads, `/register` `/poll` `/deregister`). This server uses a simpler
  bearer-token polling API instead. If you want Interactsh wire-compatibility so
  it plugs straight into those plugins, that's a reasonable extension — ask.
- Not affiliated with PortSwigger or Caido.
