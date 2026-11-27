FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iptables procps tcpdump curl \
    && pip install --no-cache-dir scapy \
    && rm -rf /var/lib/apt/lists/*

CMD ["sleep", "infinity"]
