# ---- wireguard-go (userspace fallback, used only if the host kernel has no WireGuard module)
FROM golang:1.24-bookworm AS wggo
RUN git clone --depth 1 https://github.com/WireGuard/wireguard-go /src && cd /src && make && cp wireguard-go /wireguard-go

# ---- app
FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATCHPILOT_DATA=/data TZ=UTC
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-client wireguard-tools iproute2 iputils-ping tzdata ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=wggo /wireguard-go /usr/local/bin/wireguard-go
WORKDIR /opt/patchpilot
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1
# Single worker on purpose: job queues and the scheduler live in-process.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-proxy-headers"]
