FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && pip install --no-cache-dir scapy \
    && rm -rf /var/lib/apt/lists/*

COPY app.py /app/app.py

ENTRYPOINT ["python", "/app/app.py"]
