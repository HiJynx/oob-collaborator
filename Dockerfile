# Minimal, dependency-free image. Python stdlib only.
FROM python:3.12-slim

WORKDIR /opt/oob-collaborator
COPY oob_server.py oob_client.py ./

# DNS, HTTP, HTTPS, polling API
EXPOSE 53/udp 80/tcp 443/tcp 8000/tcp

# Config comes from environment (see README): OOB_DOMAIN, OOB_PUBLIC_IP, OOB_TOKEN, ...
ENTRYPOINT ["python3", "oob_server.py"]
