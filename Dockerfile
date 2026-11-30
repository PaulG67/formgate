FROM python:3.12-slim

LABEL org.opencontainers.image.title="FormGate"
LABEL org.opencontainers.image.description="Pocket-ID-Tor und Formular-Login vor Anwendungen hinter Zoraxy"
LABEL org.opencontainers.image.source="https://github.com/PaulG67/formgate"
LABEL net.unraid.docker.icon="https://raw.githubusercontent.com/PaulG67/formgate/main/icon.png"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CONFIG_DIR=/config \
    PORT=8795 \
    PUID=99 \
    PGID=100 \
    TZ=Europe/Zurich \
    TRUST_PROXY=1 \
    ALLOW_LOOPBACK=0 \
    ALLOW_INSECURE_OIDC=0 \
    COOKIE_SECURE=auto

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      tzdata \
      util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN sed -i 's/\r$//' /docker-entrypoint.sh && chmod +x /docker-entrypoint.sh \
    && mkdir -p /config && chmod 750 /config

VOLUME ["/config"]
EXPOSE 8795

HEALTHCHECK --interval=60s --timeout=8s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request,sys; p=os.environ.get('PORT','8795'); sys.exit(0 if urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=5).status==200 else 1)"

ENTRYPOINT ["/docker-entrypoint.sh"]
