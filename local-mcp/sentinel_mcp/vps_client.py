"""Signed HTTP/HTTPS client for the monitoring service."""

from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import os
import subprocess
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("sentinel.mcp.client")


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
                        "Verify your SENTINEL_API_KEY or timestamp sync."
                    )
                if resp.status_code == 403:
                    raise PermissionError(
                        f"Forbidden (403): Request rejected. Response: {resp.text}"
                    )
                if resp.status_code == 429:
                    raise PermissionError(
                        f"Rate limit active: {resp.text}"
                    )
                resp.raise_for_status()
                return resp.json()
            except httpx.ConnectError as e:
                raise ConnectionError(
                    f"Could not connect to {self.base_url}. Details: {str(e)}"
                )

    async def get_health(self) -> Dict[str, Any]:
        """Checks remote daemon health."""
        url = f"{self.base_url}/api/v1/health"
        headers = {}
        if self.cf_client_id and self.cf_client_secret:
            headers["CF-Access-Client-Id"] = self.cf_client_id
            headers["CF-Access-Client-Secret"] = self.cf_client_secret

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.json()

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
