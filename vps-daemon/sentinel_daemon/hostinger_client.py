"""Optional Hostinger VPS API Telemetry Client.

Reads HOSTINGER_API_TOKEN and HOSTINGER_VPS_ID strictly from runtime env
to query VM status, CPU/RAM/disk metrics, and recent VPS actions without hardcoding keys.
"""

from __future__ import annotations

import datetime
import logging
from typing import Any, Dict, Optional

import httpx

from sentinel_daemon.config import settings

logger = logging.getLogger("sentinel.hostinger")

HOSTINGER_API_BASE = "https://developers.hostinger.com"


async def fetch_hostinger_vps_summary() -> Dict[str, Any]:
    """Queries Hostinger VPS details and recent metrics if configured."""
    token = (settings.HOSTINGER_API_TOKEN or "").strip()
    vps_id = (settings.HOSTINGER_VPS_ID or "").strip()
    if not token or not vps_id:
        return {
            "configured": False,
            "message": "HOSTINGER_API_TOKEN or HOSTINGER_VPS_ID not set; returning local host telemetry only.",
        }

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }

    now = datetime.datetime.now(datetime.timezone.utc)
    date_from = (now - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    date_to = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0)) as client:
        vm_resp = await client.get(
            f"{HOSTINGER_API_BASE}/api/vps/v1/virtual-machines/{vps_id}",
            headers=headers,
        )
        vm_resp.raise_for_status()
        vm_data = vm_resp.json()

        metrics_data: Dict[str, Any] = {}
        try:
            m_resp = await client.get(
                f"{HOSTINGER_API_BASE}/api/vps/v1/virtual-machines/{vps_id}/metrics",
                params={"date_from": date_from, "date_to": date_to},
                headers=headers,
            )
            if m_resp.status_code == 200:
                metrics_data = m_resp.json()
        except Exception as exc:
            logger.debug("Hostinger metrics fetch skipped: %s", exc)

    # Extract latest reading from metrics series
    def latest_metric(series_key: str) -> Optional[float]:
        usage_map = metrics_data.get(series_key, {}).get("usage", {})
        if not usage_map:
            return None
        latest_ts = max(usage_map.keys(), key=lambda k: int(k))
        return float(usage_map[latest_ts])

    return {
        "configured": True,
        "vps_id": vm_data.get("id"),
        "hostname": vm_data.get("hostname"),
        "state": vm_data.get("state"),
        "plan": vm_data.get("plan"),
        "template": vm_data.get("template", {}).get("name"),
        "cpus": vm_data.get("cpus"),
        "memory_mb": vm_data.get("memory"),
        "disk_mb": vm_data.get("disk"),
        "latest_metrics": {
            "cpu_percent": latest_metric("cpu_usage"),
            "ram_bytes": latest_metric("ram_usage"),
            "disk_bytes": latest_metric("disk_space"),
            "uptime_seconds": latest_metric("uptime"),
        },
    }
