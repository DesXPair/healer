#!/usr/bin/env bash
# ==============================================================================
# SentinelHeal — Host-Native VPS Idempotent Installer
# Target: Ubuntu / Debian Linux Host
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "\n${BLUE}================================================================${NC}"
echo -e "${CYAN}    SentinelHeal — Host-Native VPS Installer & Setup Engine    ${NC}"
echo -e "${BLUE}================================================================${NC}\n"

# 1. Root permission check
if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[ERROR] This installer must be run as root or with sudo.${NC}"
    echo "Usage: sudo ./install.sh"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNATTENDED="false"
for arg in "$@"; do
    case "${arg}" in
        --unattended|--update) UNATTENDED="true" ;;
    esac
done

# 2. Check and install system prerequisites
echo -e "${CYAN}[1/8] Verifying system dependencies...${NC}"
NEED_APT="false"
for cmd in python3 curl jq git; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        NEED_APT="true"
        break
    fi
done
if ! python3 -m venv --help >/dev/null 2>&1; then
    NEED_APT="true"
fi

if [[ "${NEED_APT}" == "true" || "${UNATTENDED}" != "true" ]]; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        python3 \
        python3-venv \
        python3-pip \
        curl \
        jq \
        git \
        ca-certificates > /dev/null
fi

PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo -e "${GREEN}  ✓ Found Python ${PYTHON_VERSION}${NC}"

# 3. Create dedicated system user
echo -e "${CYAN}[2/8] Creating dedicated service user 'sentinel-healer'...${NC}"
if ! id "sentinel-healer" &>/dev/null; then
    useradd --system --shell /usr/sbin/nologin --comment "SentinelHeal Host Daemon" sentinel-healer
    echo -e "${GREEN}  ✓ Created system user 'sentinel-healer'${NC}"
else
    echo -e "${GREEN}  ✓ System user 'sentinel-healer' already exists${NC}"
fi

# Add to docker group if docker is installed
if getent group docker &>/dev/null; then
    usermod -aG docker sentinel-healer
    echo -e "${GREEN}  ✓ Added 'sentinel-healer' to 'docker' group for container observation${NC}"
else
    echo -e "${YELLOW}  ! Docker group not detected. Note: Add user to docker once Docker Engine is installed.${NC}"
fi

# 4. Create directory structure
echo -e "${CYAN}[3/8] Creating runtime and configuration directories...${NC}"
mkdir -p /etc/sentinel-healer
mkdir -p /var/lib/sentinel-healer
mkdir -p /var/log/sentinel-healer
mkdir -p /run/sentinel-healer
mkdir -p /opt/sentinel-healer

# 5. Scan and allocate zero-conflict ephemeral loopback port
echo -e "${CYAN}[4/8] Finding guaranteed free private port in range 49152–60000...${NC}"
CONFIG_ENV="/etc/sentinel-healer/config.env"
ASSIGNED_PORT=""

if [[ -f "${CONFIG_ENV}" ]] && grep -q "SENTINEL_PORT=" "${CONFIG_ENV}"; then
    ASSIGNED_PORT=$(grep "SENTINEL_PORT=" "${CONFIG_ENV}" | cut -d'=' -f2 | tr -d '"' | tr -d "'" | tr -d ' ')
    echo -e "${GREEN}  ✓ Reusing existing configured port: ${ASSIGNED_PORT}${NC}"
    if ! grep -q "SENTINEL_PUBLIC_URL=" "${CONFIG_ENV}"; then
        echo 'SENTINEL_PUBLIC_URL="https://healer.example.com"' >> "${CONFIG_ENV}"
    fi
    if ! grep -q "CORS_ALLOW_ORIGINS=" "${CONFIG_ENV}"; then
        echo 'CORS_ALLOW_ORIGINS="https://healer.example.com,https://web.telegram.org"' >> "${CONFIG_ENV}"
    fi
    if ! grep -q "SENTINEL_INGEST_KEY=" "${CONFIG_ENV}"; then
        GENERATED_INGEST_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
        echo "SENTINEL_INGEST_KEY=\"${GENERATED_INGEST_KEY}\"" >> "${CONFIG_ENV}"
        echo 'REQUIRE_INGEST_AUTH=false' >> "${CONFIG_ENV}"
    fi
    if ! grep -q "JWT_SECRET=" "${CONFIG_ENV}"; then
        GENERATED_JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
        echo "JWT_SECRET=\"${GENERATED_JWT_SECRET}\"" >> "${CONFIG_ENV}"
        echo 'JWT_TTL_SECONDS=900' >> "${CONFIG_ENV}"
    fi
    if ! grep -q "GLOBAL_LOCKDOWN_THRESHOLD=" "${CONFIG_ENV}"; then
        echo 'UNAUTH_PROBE_MAX_ATTEMPTS=12' >> "${CONFIG_ENV}"
        echo 'UNAUTH_PROBE_WINDOW_SECONDS=120' >> "${CONFIG_ENV}"
        echo 'GLOBAL_LOCKDOWN_THRESHOLD=25' >> "${CONFIG_ENV}"
        echo 'GLOBAL_LOCKDOWN_WINDOW_SECONDS=60' >> "${CONFIG_ENV}"
        echo 'GLOBAL_LOCKDOWN_SECONDS=300' >> "${CONFIG_ENV}"
        echo 'REQUIRE_HEALTH_AUTH=false' >> "${CONFIG_ENV}"
    fi
else
    # Scan for first free port using python socket bind test
    ASSIGNED_PORT=$(python3 - << 'EOF'
import socket

for port in range(49152, 60001):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(('127.0.0.1', port))
            print(port)
            break
        except OSError:
            continue
EOF
)
    if [[ -z "${ASSIGNED_PORT}" ]]; then
        echo -e "${RED}[ERROR] Could not find an open port in range 49152-60000.${NC}"
        exit 1
    fi
    echo -e "${GREEN}  ✓ Allocated conflict-free port: ${ASSIGNED_PORT}${NC}"

    GENERATED_JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
    GENERATED_INGEST_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(24))')

    # Write config.env
    cat << EOF > "${CONFIG_ENV}"
# SentinelHeal VPS Daemon Runtime Configuration
SENTINEL_HOST="127.0.0.1"
SENTINEL_PORT="${ASSIGNED_PORT}"
SENTINEL_SOCKET_PATH="/run/sentinel-healer/ingest.sock"
SENTINEL_PUBLIC_URL="https://healer.example.com"
CORS_ALLOW_ORIGINS="https://healer.example.com,https://web.telegram.org"
SENTINEL_INGEST_KEY="${GENERATED_INGEST_KEY}"
REQUIRE_INGEST_AUTH=false
JWT_SECRET="${GENERATED_JWT_SECRET}"
JWT_TTL_SECONDS=900
DATABASE_URL="sqlite+aiosqlite:////var/lib/sentinel-healer/sentinel.db"
POLICY_FILE="/etc/sentinel-healer/policy.yaml"
AUDIT_LOG_FILE="/var/log/sentinel-healer/audit.jsonl"
LLM_PROVIDER="ollama"
LLM_BASE_URL="http://localhost:11434"
LLM_MODEL="qwen2.5-coder:7b"
RATE_LIMIT_MAX_ATTEMPTS=5
RATE_LIMIT_LOCKOUT_MINUTES=30
UNAUTH_PROBE_MAX_ATTEMPTS=12
UNAUTH_PROBE_WINDOW_SECONDS=120
GLOBAL_LOCKDOWN_THRESHOLD=25
GLOBAL_LOCKDOWN_WINDOW_SECONDS=60
GLOBAL_LOCKDOWN_SECONDS=300
REQUIRE_HEALTH_AUTH=false
PUBLIC_RATE_LIMIT_PER_MIN=120
EOF
    echo -e "${GREEN}  ✓ Created ${CONFIG_ENV}${NC}"
fi

# Copy default policy if not already present
if [[ ! -f "/etc/sentinel-healer/policy.yaml" ]]; then
    if [[ -f "${SCRIPT_DIR}/deploy/policy.default.yaml" ]]; then
        cp "${SCRIPT_DIR}/deploy/policy.default.yaml" "/etc/sentinel-healer/policy.yaml"
        echo -e "${GREEN}  ✓ Installed default security policy at /etc/sentinel-healer/policy.yaml${NC}"
    fi
fi

# 6. Deploy VPS daemon into /opt/sentinel-healer
echo -e "${CYAN}[5/8] Installing daemon package into isolated virtualenv...${NC}"
mkdir -p /opt/sentinel-healer/app
cp -r "${SCRIPT_DIR}/vps-daemon/"* /opt/sentinel-healer/app/
if [[ -d "${SCRIPT_DIR}/tma-ui" ]]; then
    rm -rf /opt/sentinel-healer/tma-ui
    cp -r "${SCRIPT_DIR}/tma-ui" /opt/sentinel-healer/tma-ui
fi

VENV_DIR="/opt/sentinel-healer/venv"
if [[ ! -d "${VENV_DIR}" ]]; then
    python3 -m venv "${VENV_DIR}"
fi

"${VENV_DIR}/bin/pip" install --upgrade pip -q
"${VENV_DIR}/bin/pip" install --upgrade --force-reinstall --no-cache-dir "/opt/sentinel-healer/app" -q
"${VENV_DIR}/bin/pip" install --upgrade "sqlalchemy[asyncio]>=2.0.35" "greenlet>=3.0.0" "PyJWT>=2.9.0" -q
"${VENV_DIR}/bin/python" -c "import greenlet, jwt, sqlalchemy.ext.asyncio, fastapi, uvicorn; print('Deps OK')"
echo -e "${GREEN}  ✓ Virtual environment and dependencies installed successfully${NC}"

# Symlink sentinel-ctl CLI to system PATH
ln -sf "${VENV_DIR}/bin/sentinel-ctl" /usr/local/bin/sentinel-ctl
chmod +x /usr/local/bin/sentinel-ctl
echo -e "${GREEN}  ✓ Symlinked 'sentinel-ctl' CLI to /usr/local/bin/sentinel-ctl${NC}"

# Permissions
chown -R sentinel-healer:sentinel-healer /opt/sentinel-healer
chown -R sentinel-healer:sentinel-healer /var/lib/sentinel-healer
chown -R sentinel-healer:sentinel-healer /var/log/sentinel-healer
chown -R sentinel-healer:sentinel-healer /run/sentinel-healer
chown -R sentinel-healer:sentinel-healer /etc/sentinel-healer
chmod 750 /etc/sentinel-healer
chmod 750 /var/lib/sentinel-healer
chmod 750 /var/log/sentinel-healer
chmod 755 /run/sentinel-healer

# 7. Configure and start systemd service and self-updater
echo -e "${CYAN}[6/8] Installing and starting systemd services...${NC}"
cp "${SCRIPT_DIR}/deploy/sentinel-healer.service" /etc/systemd/system/sentinel-healer.service

if [[ -f "${SCRIPT_DIR}/deploy/sentinel-updater.sh" ]]; then
    cp "${SCRIPT_DIR}/deploy/sentinel-updater.sh" /usr/local/bin/sentinel-updater
    chmod 755 /usr/local/bin/sentinel-updater
fi
if [[ -f "${SCRIPT_DIR}/deploy/sentinel-healer-updater.service" ]]; then
    cp "${SCRIPT_DIR}/deploy/sentinel-healer-updater.service" /etc/systemd/system/sentinel-healer-updater.service
fi
if [[ -f "${SCRIPT_DIR}/deploy/sentinel-healer-updater.timer" ]]; then
    cp "${SCRIPT_DIR}/deploy/sentinel-healer-updater.timer" /etc/systemd/system/sentinel-healer-updater.timer
fi

UPDATER_ENV="/etc/sentinel-healer-updater.env"
if [[ ! -f "${UPDATER_ENV}" ]]; then
    DETECTED_BRANCH="master"
    if [[ -d "${SCRIPT_DIR}/.git" ]]; then
        CUR_BRANCH=$(git -C "${SCRIPT_DIR}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "master")
        if [[ -n "${CUR_BRANCH}" && "${CUR_BRANCH}" != "HEAD" ]]; then
            DETECTED_BRANCH="${CUR_BRANCH}"
        fi
    fi
    cat << EOF > "${UPDATER_ENV}"
SENTINEL_AUTO_UPDATE=true
SENTINEL_REPO_DIR=${SCRIPT_DIR}
SENTINEL_UPDATE_REMOTE=origin
SENTINEL_UPDATE_BRANCH=${DETECTED_BRANCH}
SENTINEL_UPDATE_ALLOW_RESET=true
EOF
    chown root:root "${UPDATER_ENV}"
    chmod 600 "${UPDATER_ENV}"
fi

systemctl daemon-reload
systemctl enable sentinel-healer.service
systemctl restart sentinel-healer.service
if [[ -f /etc/systemd/system/sentinel-healer-updater.timer ]]; then
    systemctl enable --now sentinel-healer-updater.timer
fi

# Wait up to 5 seconds for daemon to start
sleep 2
if systemctl is-active --quiet sentinel-healer.service; then
    echo -e "${GREEN}  ✓ sentinel-healer.service is ACTIVE and RUNNING on 127.0.0.1:${ASSIGNED_PORT}${NC}"
else
    echo -e "${RED}[WARNING] Service failed to start immediately. Inspecting journalctl:${NC}"
    journalctl -u sentinel-healer.service -n 20 --no-pager
fi

# 8. Generate Initial Cryptographic Key for IDE MCP (only if no active key exists)
echo -e "\n${CYAN}[7/8] Checking IDE cryptographic key status...${NC}"
HAS_ACTIVE_KEY=$(su -s /bin/bash sentinel-healer -c "cd /opt/sentinel-healer && /opt/sentinel-healer/venv/bin/python - << 'PY'
import asyncio
from sqlalchemy import select
from sentinel_daemon.database import ApiKey, get_sessionmaker, init_db

async def main():
    await init_db()
    async with get_sessionmaker()() as session:
        res = await session.execute(select(ApiKey.id).where(ApiKey.is_revoked == False).limit(1))
        print('YES' if res.scalar_one_or_none() else 'NO')

asyncio.run(main())
PY
" 2>/dev/null || echo "NO")

if [[ "${HAS_ACTIVE_KEY}" == "YES" ]]; then
    echo -e "${GREEN}  ✓ Existing active API key preserved (skipping initial keygen)${NC}"
else
    INITIAL_KEY_OUTPUT=$(su -s /bin/bash sentinel-healer -c "cd /opt/sentinel-healer && sentinel-ctl keygen --name 'primary-ide' --scopes 'read,heal,docker:manage,exec:allowlisted'")
    echo "${INITIAL_KEY_OUTPUT}"
fi

echo -e "${CYAN}[8/8] Installation Complete!${NC}"
echo -e "${BLUE}================================================================${NC}"
echo -e "${GREEN}Host service and auto-updater are active.${NC}"
echo -e "${BLUE}================================================================${NC}\n"
