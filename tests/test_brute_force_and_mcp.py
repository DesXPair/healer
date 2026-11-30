"""Tests for brute-force IP blocking, global lockdown, stealth blank responses, and MCP schema clarity."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).parent.parent / "vps-daemon"))
sys.path.insert(0, str(Path(__file__).parent.parent / "local-mcp"))

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
os.environ["ENABLE_DOCKER_OBSERVER"] = "false"
os.environ["LLM_PROVIDER"] = "none"

from sentinel_daemon.config import settings
from sentinel_daemon.database import BlockedIP, get_sessionmaker, init_db
from sentinel_daemon.main import app
from sentinel_daemon.security import (
    _bg_persist_tasks,
    load_blocked_ips_from_db,
    reset_security_state,
    unblock_ip_in_db,
)
import sentinel_mcp.server as mcp_server
from sentinel_mcp.vps_client import SentinelVpsClient


async def _flush_persist_tasks() -> None:
    if _bg_persist_tasks:
        await asyncio.gather(*list(_bg_persist_tasks), return_exceptions=True)


@pytest.mark.asyncio
async def test_blank_unauth_responses_leak_nothing(monkeypatch):
    await init_db()
    reset_security_state()
    monkeypatch.setattr(settings, "RATE_LIMIT_MAX_ATTEMPTS", 5)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Browser visit to / without auth -> 401 blank HTML with zero keywords
        resp_html = await client.get(
            "/",
            headers={"Accept": "text/html", "CF-Connecting-IP": "198.51.100.11"},
        )
        assert resp_html.status_code == 401
        assert resp_html.text == "<!DOCTYPE html><html><head><title></title></head><body></body></html>"
        lowered = resp_html.text.lower()
        for forbidden in ("sentinel", "healer", "dokploy", "healthy", "connected", "uptime"):
            assert forbidden not in lowered

        # API/curl visit to / without auth -> 401 completely empty body
        resp_raw = await client.get("/", headers={"CF-Connecting-IP": "198.51.100.12"})
        assert resp_raw.status_code == 401
        assert resp_raw.content == b""

        # Invalid API key format must NOT reveal key prefix ('shk_live_') or required HMAC header names
        resp_bad_key = await client.post(
            "/api/v1/dossiers/batch",
            json={"git_remotes": ["github.com/org/repo"]},
            headers={
                "CF-Connecting-IP": "198.51.100.13",
                "Authorization": "Bearer wrong_prefix_guess",
            },
        )
        assert resp_bad_key.status_code == 401
        assert "shk_live" not in resp_bad_key.text
        assert "X-Sentinel" not in resp_bad_key.text

        # Unknown path returns 404 empty body (no FastAPI {"detail":"Not Found"})
        resp_404 = await client.get("/.env", headers={"CF-Connecting-IP": "198.51.100.14"})
        assert resp_404.status_code == 404
        assert resp_404.content == b""


@pytest.mark.asyncio
async def test_ip_bruteforce_blocking_and_sqlite_persistence(monkeypatch):
    await init_db()
    reset_security_state()
    attacker_ip = "198.51.100.77"
    await unblock_ip_in_db(attacker_ip)
    monkeypatch.setattr(settings, "RATE_LIMIT_MAX_ATTEMPTS", 5)
    monkeypatch.setattr(settings, "RATE_LIMIT_LOCKOUT_MINUTES", 30)
    monkeypatch.setattr(settings, "GLOBAL_LOCKDOWN_THRESHOLD", 50)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for attempt in range(5):
            r = await client.post(
                "/api/v1/dossiers/batch",
                json={"git_remotes": ["github.com/org/repo"]},
                headers={
                    "CF-Connecting-IP": attacker_ip,
                    "Authorization": f"Bearer shk_live_wrong_guess_{attempt}",
                },
            )
            assert r.status_code == 401

        await _flush_persist_tasks()

        # 6th request from attacker to ANY path (even / or /api/v1/health) is blocked immediately with 403 empty
        for path in ("/", "/api/v1/health", "/api/v1/dossiers/batch"):
            blocked = await client.get(path, headers={"CF-Connecting-IP": attacker_ip})
            assert blocked.status_code == 403
            assert blocked.content == b""
            assert blocked.headers.get("connection") == "close"

        # Another IP is NOT blocked
        other = await client.get("/", headers={"CF-Connecting-IP": "198.51.100.88"})
        assert other.status_code == 401

    # Verify ban persisted to SQLite & survives in-memory restart
    async with get_sessionmaker()() as session:
        row = (await session.execute(select(BlockedIP).where(BlockedIP.ip_address == attacker_ip))).scalar_one_or_none()
        assert row is not None
        assert row.strike_count >= 1

    reset_security_state()
    loaded = await load_blocked_ips_from_db()
    assert loaded >= 1

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        still_blocked = await client.get("/api/v1/health", headers={"CF-Connecting-IP": attacker_ip})
        assert still_blocked.status_code == 403
        assert still_blocked.content == b""

    await unblock_ip_in_db(attacker_ip)
    reset_security_state()


@pytest.mark.asyncio
async def test_unauth_probe_scanner_gets_blocked(monkeypatch):
    await init_db()
    reset_security_state()
    scanner_ip = "203.0.113.150"
    await unblock_ip_in_db(scanner_ip)
    monkeypatch.setattr(settings, "UNAUTH_PROBE_MAX_ATTEMPTS", 4)
    monkeypatch.setattr(settings, "UNAUTH_PROBE_WINDOW_SECONDS", 120)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for i in range(4):
            r = await client.get(f"/admin-probe-{i}", headers={"CF-Connecting-IP": scanner_ip})
            assert r.status_code == 404

        blocked = await client.get("/", headers={"CF-Connecting-IP": scanner_ip})
        assert blocked.status_code == 403
        assert blocked.content == b""

    await _flush_persist_tasks()
    await unblock_ip_in_db(scanner_ip)
    reset_security_state()


@pytest.mark.asyncio
async def test_global_bruteforce_lockdown_closes_external_access(monkeypatch):
    await init_db()
    reset_security_state()
    monkeypatch.setattr(settings, "RATE_LIMIT_MAX_ATTEMPTS", 5)
    monkeypatch.setattr(settings, "GLOBAL_LOCKDOWN_THRESHOLD", 6)
    monkeypatch.setattr(settings, "GLOBAL_LOCKDOWN_WINDOW_SECONDS", 60)
    monkeypatch.setattr(settings, "GLOBAL_LOCKDOWN_SECONDS", 300)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Distributed brute-force across 6 distinct IPs (none hits per-IP limit individually)
        for idx in range(6):
            r = await client.get(
                "/api/v1/health",
                headers={
                    "CF-Connecting-IP": f"203.0.113.{10 + idx}",
                    "Authorization": "Bearer shk_live_distributed_attack",
                },
            )
            assert r.status_code == 401

        # Global lockdown must now reject ALL external requests (even fresh IP) with 503 empty + Connection: close
        paused = await client.get("/", headers={"CF-Connecting-IP": "198.51.100.250"})
        assert paused.status_code == 503
        assert paused.content == b""
        assert paused.headers.get("connection") == "close"

        # Direct VPS loopback (no proxy headers) continues working for local admin CLI checks
        local_health = await client.get("/api/v1/health")
        assert local_health.status_code == 200
        assert local_health.json() == {"status": "healthy"}

    reset_security_state()


@pytest.mark.asyncio
async def test_mcp_server_instructions_schemas_and_log_resolution(monkeypatch):
    # 1. Server instructions clearly state VPS URL/key log-fetching without reading codebase
    instructions = mcp_server.mcp.instructions or ""
    assert "SENTINEL_VPS_URL" in instructions
    assert "SENTINEL_API_KEY" in instructions
    assert "sentinel_get_container_logs" in instructions
    assert "sentinel_list_containers" in instructions
    assert "NEVER read" in instructions

    # 2. Check registered tools, annotations, and JSON schema constraints
    tools = {t.name: t for t in await mcp_server.mcp.list_tools()}
    expected_tools = {
        "sentinel_list_containers",
        "sentinel_get_container_logs",
        "sentinel_get_vps_health",
        "sentinel_discover_and_heal",
        "sentinel_get_error_dossier",
        "sentinel_verify_deployment",
        "sentinel_docker_action",
        "sentinel_run_diagnostic",
        "sentinel_mark_error_resolved",
        "sentinel_hostinger_status",
    }
    assert expected_tools.issubset(set(tools.keys()))

    logs_tool = tools["sentinel_get_container_logs"]
    assert logs_tool.annotations is not None
    assert logs_tool.annotations.read_only_hint is True
    assert "SENTINEL_VPS_URL" in (logs_tool.description or "")
    props = logs_tool.input_schema["properties"]
    assert props["tail_lines"]["minimum"] == 1
    assert props["tail_lines"]["maximum"] == 1000
    assert "description" in props["container"]

    diag_tool = tools["sentinel_run_diagnostic"]
    assert "docker_logs" in diag_tool.input_schema["properties"]["command"]["enum"]

    # 3. Partial app name resolution in SentinelVpsClient.get_container_logs
    ps_line = json.dumps({
        "ID": "abc123def456",
        "Names": "websites-sample-app-xyz.1.task999",
        "Image": "sample-app:latest",
        "State": "running",
        "Status": "Up 2 hours (healthy)",
        "HealthStatus": "healthy",
        "Ports": "3000/tcp",
        "Labels": "dokploy.application=sample-app,dokploy.project=websites",
    })

    client = SentinelVpsClient(base_url="https://healer.example.com", api_key="shk_live_test_key_123456")

    import httpx

    async def fake_run_with_exact_miss(command: str, target: str = "", tail_lines: int = 100):
        if command == "docker_ps":
            return {"success": True, "stdout": ps_line + "\n", "stderr": "", "exit_code": 0, "duration_ms": 10}
        if command == "docker_logs" and target == "sample-app":
            req = httpx.Request("POST", "https://healer.example.com/api/v1/diagnostics/exec")
            resp = httpx.Response(400, request=req, json={"detail": {"message": "No such container"}})
            raise httpx.HTTPStatusError("400", request=req, response=resp)
        if command == "docker_logs" and target == "websites-sample-app-xyz.1.task999":
            return {
                "success": True,
                "stdout": "INFO App ready\n",
                "stderr": "",
                "exit_code": 0,
                "duration_ms": 15,
            }
        raise AssertionError(f"Unexpected call: {command} {target}")

    monkeypatch.setattr(client, "run_diagnostic", fake_run_with_exact_miss)

    listed = await client.list_containers()
    assert listed["success"] is True
    assert listed["count"] == 1
    assert listed["containers"][0]["dokploy_app"] == "sample-app"

    resolved = await client.get_container_logs("sample-app", tail_lines=25)
    assert resolved["success"] is True
    assert resolved["container"] == "websites-sample-app-xyz.1.task999"
    assert resolved["resolved_from"] == "sample-app"
    assert "INFO App ready" in resolved["logs"]
