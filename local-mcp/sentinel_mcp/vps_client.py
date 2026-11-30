"""Signed HTTP/HTTPS client for the SentinelHeal VPS monitoring & log daemon.

Automatically authenticates every request using SENTINEL_VPS_URL and SENTINEL_API_KEY
with per-request HMAC-SHA256 signatures and timestamp replay protection.
"""

from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("sentinel.mcp.client")

CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9_.\-]+$")


def _parse_docker_labels(labels_raw: Any) -> Dict[str, str]:
    """Extracts relevant Dokploy/Compose identifiers from Docker labels string or dict."""
    if isinstance(labels_raw, dict):
        return {str(k): str(v) for k, v in labels_raw.items()}
    parsed: Dict[str, str] = {}
    if not isinstance(labels_raw, str):
        return parsed
    for item in labels_raw.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            k = k.strip()
            if k in (
                "dokploy.application",
                "dokploy.project",
                "com.docker.compose.service",
                "com.docker.compose.project",
                "com.docker.swarm.service.name",
            ):
                parsed[k] = v.strip()
    return parsed


def _summarize_container(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Compacts raw `docker ps` JSON row into clean AI-readable container metadata."""
    labels = _parse_docker_labels(raw.get("Labels", ""))
    return {
        "id": raw.get("ID", ""),
        "name": raw.get("Names", ""),
        "image": raw.get("Image", ""),
        "state": raw.get("State", ""),
        "status": raw.get("Status", ""),
        "health": raw.get("HealthStatus", ""),
        "ports": raw.get("Ports", ""),
        "dokploy_app": labels.get("dokploy.application") or None,
        "dokploy_project": labels.get("dokploy.project") or None,
        "compose_service": labels.get("com.docker.compose.service") or labels.get("com.docker.swarm.service.name") or None,
    }


class SSHTunnelManager:
    """Manages an automated background SSH port forward if configured."""

    def __init__(
        self,
        ssh_host: str,
        remote_port: int = 49210,
        local_port: int = 49210,
        ssh_key: Optional[str] = None,
        ssh_port: int = 22,
    ):
        self.ssh_host = ssh_host
        self.remote_port = remote_port
        self.local_port = local_port
        self.ssh_key = ssh_key
        self.ssh_port = ssh_port
        self.proc: Optional[subprocess.Popen] = None

    def start_if_needed(self) -> None:
        """Starts SSH port-forwarding tunnel if not already active."""
        if self.is_port_open():
            logger.info("Port %d is already open/forwarded. Using existing tunnel.", self.local_port)
            return

        logger.info("Establishing automated SSH tunnel to %s (%d -> 127.0.0.1:%d)...",
                    self.ssh_host, self.local_port, self.remote_port)

        cmd = [
            "ssh",
            "-N",
            "-L", f"{self.local_port}:127.0.0.1:{self.remote_port}",
            "-p", str(self.ssh_port),
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-o", "StrictHostKeyChecking=accept-new",
        ]
        if self.ssh_key:
            cmd.extend(["-i", self.ssh_key])
        cmd.append(self.ssh_host)

        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            # Give tunnel half a second to initialize or fail
            time.sleep(0.6)
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                raise RuntimeError(f"SSH tunnel failed to start: {err}")

            atexit.register(self.stop)
            logger.info("SSH tunnel established successfully.")
        except Exception as e:
            logger.warning("Could not automatically launch SSH tunnel: %s", e)

    def is_port_open(self) -> bool:
        """Quick socket check to see if local port is accepting connections."""
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex(("127.0.0.1", self.local_port)) == 0

    def stop(self) -> None:
        """Terminates background SSH process."""
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except Exception:
                pass


class SentinelVpsClient:
    """Cryptographically signed client communicating with the remote SentinelHeal VPS."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        cf_client_id: Optional[str] = None,
        cf_client_secret: Optional[str] = None,
        ssh_host: Optional[str] = None,
    ):
        raw_url = base_url or os.getenv("SENTINEL_VPS_URL", "http://127.0.0.1:49210")
        self.base_url = raw_url.rstrip("/")
        self.api_key = api_key or os.getenv("SENTINEL_API_KEY", "")

        # Cloudflare Access Zero Trust Service Token credentials (optional)
        self.cf_client_id = cf_client_id or os.getenv("CF_ACCESS_CLIENT_ID", "")
        self.cf_client_secret = cf_client_secret or os.getenv("CF_ACCESS_CLIENT_SECRET", "")

        # Automated SSH Tunnel setup (optional)
        self.ssh_host = ssh_host or os.getenv("SENTINEL_SSH_HOST", "")
        self.ssh_key = os.getenv("SENTINEL_SSH_KEY", None)
        self.ssh_port = int(os.getenv("SENTINEL_SSH_PORT", "22"))

        self.timeout = httpx.Timeout(45.0, connect=10.0)
        self.tunnel_manager: Optional[SSHTunnelManager] = None

        if self.ssh_host:
            parsed = urlparse(self.base_url)
            port = parsed.port or 49210
            self.tunnel_manager = SSHTunnelManager(
                ssh_host=self.ssh_host,
                remote_port=port,
                local_port=port,
                ssh_key=self.ssh_key,
                ssh_port=self.ssh_port,
            )
            self.tunnel_manager.start_if_needed()

    def _sign_request(self, method: str, path: str, body: bytes) -> Dict[str, str]:
        """Generates headers with HMAC-SHA256 signature, timestamp, and optional Zero Trust tokens."""
        timestamp_ms = int(time.time() * 1000)
        body_hash = hashlib.sha256(body).hexdigest()
        canonical_str = f"{timestamp_ms}:{method.upper().strip()}:{path.strip()}:{body_hash}"

        signature = hmac.new(
            self.api_key.encode("utf-8"),
            canonical_str.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "X-Sentinel-Timestamp": str(timestamp_ms),
            "X-Sentinel-Signature": signature,
            "Content-Type": "application/json",
        }

        # Inject Cloudflare Zero Trust Service Token headers if present
        if self.cf_client_id and self.cf_client_secret:
            headers["CF-Access-Client-Id"] = self.cf_client_id
            headers["CF-Access-Client-Secret"] = self.cf_client_secret

        return headers

    async def _request(
        self,
        method: str,
        path: str,
        json_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Sends authenticated and signed request to VPS daemon."""
        if not self.api_key:
            raise ValueError(
                "SENTINEL_API_KEY environment variable is missing. "
                "Generate one on your VPS using 'sentinel-ctl keygen' and add it to your MCP config."
            )

        body_bytes = json.dumps(json_data).encode("utf-8") if json_data is not None else b""
        headers = self._sign_request(method=method, path=path, body=body_bytes)
        url = f"{self.base_url}{path}"

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            try:
                resp = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    content=body_bytes,
                )
                if resp.status_code == 401:
                    raise PermissionError(
                        f"Authentication failed (401 Unauthorized) connecting to {url}. "
                        "Verify SENTINEL_API_KEY and system clock sync in MCP env configuration."
                    )
                if resp.status_code == 403:
                    raise PermissionError(
                        f"Blocked or forbidden (403) at {url}: IP may be temporarily blocked by brute-force protection."
                    )
                if resp.status_code == 429:
                    raise PermissionError(
                        f"Rate limit active (429) at {url}: temporary cooldown in effect."
                    )
                if resp.status_code == 503:
                    raise ConnectionError(
                        f"Service temporarily unavailable (503) at {url}: VPS daemon may be in brute-force lockdown cooldown."
                    )
                resp.raise_for_status()
                return resp.json()
            except httpx.ConnectError as e:
                raise ConnectionError(
                    f"Could not connect to {self.base_url}. Details: {str(e)}"
                )

    async def get_health(self) -> Dict[str, Any]:
        """Checks authenticated remote VPS daemon health, version, uptime, and queue status."""
        return await self._request(
            method="GET",
            path="/api/v1/health/details",
        )

    async def list_containers(self) -> Dict[str, Any]:
        """Lists running Docker/Dokploy containers on the VPS in compact structured form."""
        res = await self.run_diagnostic(command="docker_ps")
        containers: List[Dict[str, Any]] = []
        stdout = res.get("stdout", "") or ""
        for line in stdout.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                raw = json.loads(s)
                containers.append(_summarize_container(raw))
            except Exception:
                continue
        return {
            "success": bool(res.get("success", False)),
            "count": len(containers),
            "containers": containers,
            "duration_ms": res.get("duration_ms"),
        }

    async def get_container_logs(self, container: str = "", tail_lines: int = 100) -> Dict[str, Any]:
        """Fetches recent stdout/stderr logs from a VPS Docker container.

        Supports exact container ID/name as well as partial Dokploy app or service names.
        """
        clamped_lines = max(1, min(int(tail_lines or 100), 1000))
        query = (container or "").strip()

        if not query:
            listed = await self.list_containers()
            return {
                "success": False,
                "error": "No container specified.",
                "hint": "Pass an exact container 'name'/'id' or partial app name from 'available_containers'.",
                "available_containers": [
                    {
                        "name": c["name"],
                        "id": c["id"],
                        "dokploy_app": c["dokploy_app"],
                        "compose_service": c["compose_service"],
                        "status": c["status"],
                    }
                    for c in listed.get("containers", [])
                ],
            }

        # Fast path: direct lookup when input is a valid Docker container identifier
        if CONTAINER_NAME_RE.match(query):
            try:
                res = await self.run_diagnostic(
                    command="docker_logs",
                    target=query,
                    tail_lines=clamped_lines,
                )
                return {
                    "success": bool(res.get("success", False)),
                    "container": query,
                    "tail_lines": clamped_lines,
                    "logs": res.get("stdout", ""),
                    "stderr": res.get("stderr", ""),
                    "exit_code": res.get("exit_code", 0),
                    "duration_ms": res.get("duration_ms"),
                }
            except httpx.HTTPStatusError as exc:
                if exc.response is None or exc.response.status_code != 400:
                    raise

        # Smart resolution fallback: match partial name / Dokploy app / compose service via docker_ps
        listed = await self.list_containers()
        containers = listed.get("containers", [])
        q_lower = query.lower()

        exact_matches = [
            c for c in containers
            if q_lower in {
                str(c.get("name", "")).lower(),
                str(c.get("id", "")).lower(),
                str(c.get("dokploy_app") or "").lower(),
                str(c.get("compose_service") or "").lower(),
            }
        ]
        matches = exact_matches or [
            c for c in containers
            if any(
                q_lower in str(c.get(field) or "").lower()
                for field in ("name", "id", "dokploy_app", "dokploy_project", "compose_service", "image")
            )
        ]

        if len(matches) == 1:
            target_name = matches[0]["name"] or matches[0]["id"]
            res = await self.run_diagnostic(
                command="docker_logs",
                target=target_name,
                tail_lines=clamped_lines,
            )
            return {
                "success": bool(res.get("success", False)),
                "container": target_name,
                "resolved_from": query,
                "dokploy_app": matches[0].get("dokploy_app"),
                "tail_lines": clamped_lines,
                "logs": res.get("stdout", ""),
                "stderr": res.get("stderr", ""),
                "exit_code": res.get("exit_code", 0),
                "duration_ms": res.get("duration_ms"),
            }

        if len(matches) > 1:
            return {
                "success": False,
                "error": f"Multiple containers matched '{query}'. Specify exact container name or ID.",
                "matches": [
                    {
                        "name": c["name"],
                        "id": c["id"],
                        "dokploy_app": c["dokploy_app"],
                        "compose_service": c["compose_service"],
                        "status": c["status"],
                    }
                    for c in matches
                ],
            }

        return {
            "success": False,
            "error": f"No running container matched '{query}'.",
            "available_containers": [
                {
                    "name": c["name"],
                    "id": c["id"],
                    "dokploy_app": c["dokploy_app"],
                    "compose_service": c["compose_service"],
                    "status": c["status"],
                }
                for c in containers
            ],
        }

    async def batch_get_dossiers(self, git_remotes: List[str]) -> Dict[str, Any]:
        """Queries pending errors and dossiers matching multiple git remotes in one call."""
        return await self._request(
            method="POST",
            path="/api/v1/dossiers/batch",
            json_data={"git_remotes": git_remotes},
        )

    async def get_single_dossier(self, error_id: str) -> Dict[str, Any]:
        """Fetches full dossier for a single error ID."""
        return await self._request(
            method="GET",
            path=f"/api/v1/dossiers/{error_id}",
        )

    async def resolve_error(self, error_id: str) -> Dict[str, Any]:
        """Marks error as resolved on the VPS."""
        return await self._request(
            method="POST",
            path=f"/api/v1/errors/{error_id}/resolve",
            json_data={},
        )

    async def verify_deployment(self, git_remote: str, container_name: Optional[str] = None) -> Dict[str, Any]:
        """Checks live container status and recent logs for a Git remote."""
        return await self._request(
            method="POST",
            path="/api/v1/deploy/verify",
            json_data={"git_remote": git_remote, "container_name": container_name},
        )

    async def trigger_docker_action(
        self, action: str, target: str, compose_file: Optional[str] = None
    ) -> Dict[str, Any]:
        """Executes a Tier 2 Docker action (restart, compose_up, compose_pull)."""
        return await self._request(
            method="POST",
            path="/api/v1/docker/action",
            json_data={"action": action, "target": target, "compose_file": compose_file},
        )

    async def run_diagnostic(
        self, command: str, target: str = "", tail_lines: int = 100
    ) -> Dict[str, Any]:
        """Executes a Tier 1 read-only diagnostic command."""
        return await self._request(
            method="POST",
            path="/api/v1/diagnostics/exec",
            json_data={"command": command, "target": target, "tail_lines": tail_lines},
        )

    async def run_custom(
        self, binary: str, args: List[str], cwd: str
    ) -> Dict[str, Any]:
        """Executes a Tier 3 allowlisted command."""
        return await self._request(
            method="POST",
            path="/api/v1/exec/custom",
            json_data={"binary": binary, "args": args, "cwd": cwd},
        )

    async def get_hostinger_status(self) -> Dict[str, Any]:
        """Retrieves Hostinger VPS telemetry from the daemon if configured."""
        return await self._request(
            method="GET",
            path="/api/v1/vps/hostinger-status",
        )
