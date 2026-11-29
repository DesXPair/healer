#!/usr/bin/env bash
# ==============================================================================
# SentinelHeal — Host-Native VPS Clean Uninstaller
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[ERROR] This uninstaller must be run as root or with sudo.${NC}"
    exit 1
fi

echo -e "\n${YELLOW}Stopping SentinelHeal services...${NC}"
systemctl stop sentinel-healer-updater.timer 2>/dev/null || true
systemctl disable sentinel-healer-updater.timer 2>/dev/null || true
systemctl stop sentinel-healer-updater.service 2>/dev/null || true
systemctl stop sentinel-healer.service 2>/dev/null || true
systemctl disable sentinel-healer.service 2>/dev/null || true

if [[ -f /etc/systemd/system/sentinel-healer-updater.timer || -f /etc/systemd/system/sentinel-healer-updater.service || -f /etc/systemd/system/sentinel-healer.service ]]; then
    rm -f /etc/systemd/system/sentinel-healer-updater.timer
    rm -f /etc/systemd/system/sentinel-healer-updater.service
    rm -f /etc/systemd/system/sentinel-healer.service
    systemctl daemon-reload
    echo -e "${GREEN}✓ Removed systemd services and updater timer${NC}"
fi

rm -f /usr/local/bin/sentinel-updater
rm -f /etc/sentinel-healer-updater.env
rm -f /run/sentinel-healer-updater.lock

if [[ -L /usr/local/bin/sentinel-ctl ]]; then
    rm -f /usr/local/bin/sentinel-ctl
    echo -e "${GREEN}✓ Removed /usr/local/bin/sentinel-ctl symlink${NC}"
fi

echo -e "${CYAN}Removing application files...${NC}"
rm -rf /opt/sentinel-healer
rm -rf /run/sentinel-healer
rm -rf /etc/sentinel-healer

# Check if user wants to delete database and logs
read -r -p "Do you want to delete all stored error databases and audit logs? [y/N]: " CONFIRM_PURGE || CONFIRM_PURGE="N"
if [[ "${CONFIRM_PURGE}" =~ ^[Yy]$ ]]; then
    rm -rf /var/lib/sentinel-healer
    rm -rf /var/log/sentinel-healer
    echo -e "${GREEN}✓ Removed database and audit logs${NC}"
else
    echo -e "${YELLOW}! Preserved database in /var/lib/sentinel-healer${NC}"
fi

if id "sentinel-healer" &>/dev/null; then
    userdel sentinel-healer 2>/dev/null || true
    echo -e "${GREEN}✓ Removed system user 'sentinel-healer'${NC}"
fi

echo -e "\n${GREEN}SentinelHeal has been completely uninstalled from this host.${NC}\n"
