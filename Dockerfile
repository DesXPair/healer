# ==============================================================================
# Autonomous Error Healer — Production Multi-Stage Dockerfile (Dokploy Ready)
# ==============================================================================
FROM python:3.12-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

COPY vps-daemon/pyproject.toml /build/vps-daemon/
COPY vps-daemon/sentinel_daemon /build/vps-daemon/sentinel_daemon

RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-cache-dir --wheel-dir /wheels /build/vps-daemon


FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SENTINEL_HOST="0.0.0.0" \
    SENTINEL_PORT="49210" \
    POLICY_FILE="/etc/sentinel-healer/policy.yaml" \
    AUDIT_LOG_FILE="/var/log/sentinel-healer/audit.jsonl" \
    DATABASE_URL="sqlite+aiosqlite:////var/lib/sentinel-healer/sentinel.db"

# Install Docker CLI (for Tier 1/2 container observation over mounted socket) & git/curl
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      gnupg && \
    install -m 0755 -d /etc/apt/keyrings && \
    curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg && \
    chmod a+r /etc/apt/keyrings/docker.gpg && \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list && \
    apt-get update && \
    apt-get install -y --no-install-recommends docker-ce-cli docker-compose-plugin && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

# Copy Telegram Mini App static UI and default security policy
COPY tma-ui /app/tma-ui
COPY deploy/policy.default.yaml /etc/sentinel-healer/policy.yaml

RUN mkdir -p /var/lib/sentinel-healer /var/log/sentinel-healer /run/sentinel-healer && \
    chmod 750 /var/lib/sentinel-healer /var/log/sentinel-healer && \
    chmod 755 /run/sentinel-healer

EXPOSE 49210

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${SENTINEL_PORT}/api/v1/health || exit 1

CMD ["sh", "-c", "uvicorn sentinel_daemon.main:app --host ${SENTINEL_HOST:-0.0.0.0} --port ${SENTINEL_PORT:-49210} --workers 1 --proxy-headers --no-server-header"]
