"""End-to-end integration tests for SentinelHeal FastAPI Daemon."""

import asyncio
import hashlib
import hmac
import json
import os
import time
import sys
from pathlib import Path
import pytest
from httpx import AsyncClient, ASGITransport

sys.path.insert(0, str(Path(__file__).parent.parent / "vps-daemon"))

# Set test environment database
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
os.environ["ENABLE_DOCKER_OBSERVER"] = "false"
os.environ["LLM_PROVIDER"] = "none"

from sentinel_daemon.main import app
from sentinel_daemon.database import init_db, get_sessionmaker, Project, Tenant, CapturedError, ApiKey
from sentinel_daemon.security import generate_new_api_key, compute_hmac_signature


@pytest.mark.asyncio
async def test_full_api_workflow():
    await init_db()
    session_factory = get_sessionmaker()

    # Generate an API key in the test DB
    plain_key, prefix, key_hash, scopes = generate_new_api_key("integration-test-key", ["read", "heal", "docker:manage"])

    async with session_factory() as session:
        from sqlalchemy import select
        res = await session.execute(select(Tenant).where(Tenant.name == "default"))
        tenant = res.scalar_one()

        key_obj = ApiKey(
            tenant_id=tenant.id,
            name="integration-test-key",
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=scopes,
            is_revoked=False,
        )
        session.add(key_obj)

        # Seed a test project
        proj = Project(
            tenant_id=tenant.id,
            git_remote="github.com/my-test-org/api-service",
            project_name="api-service",
        )
        session.add(proj)
        await session.flush()

        # Seed an active error
        err = CapturedError(
            tenant_id=tenant.id,
            project_id=proj.id,
            fingerprint="testfp123456",
            exception_type="DatabaseConnectionError",
            message="Connection pool exhausted",
            stack_trace="Traceback:\n  File 'src/db.py', line 12",
            repo_relative_path="src/db.py",
            line_number=12,
            container_name="api-service-prod",
            status="new",
            occurrence_count=3,
        )
        session.add(err)
        await session.commit()
        error_id = err.id

    # Test via httpx ASGI Transport
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health check (no auth required)
        h_resp = await client.get("/api/v1/health")
        assert h_resp.status_code == 200
        assert h_resp.json()["status"] == "healthy"

        # 2. Ingestion endpoint (open to local apps/containers)
        ingest_payload = {
            "exception_type": "NullPointerError",
            "message": "Object reference not set",
            "stack_trace": "at app.run (/app/src/index.ts:30)",
            "git_remote": "github.com/my-test-org/api-service",
            "container_name": "worker-1",
        }
        i_resp = await client.post("/api/v1/ingest", json=ingest_payload)
        assert i_resp.status_code == 202
        assert i_resp.json()["success"] is True

        # 3. Query batch dossiers with HMAC signature
        ts = int(time.time() * 1000)
        batch_body = json.dumps({"git_remotes": ["github.com/my-test-org/api-service"]}).encode("utf-8")
        sig = compute_hmac_signature(
            secret_key=plain_key,
            timestamp=ts,
            method="POST",
            path="/api/v1/dossiers/batch",
            body=batch_body,
        )

        headers = {
            "Authorization": f"Bearer {plain_key}",
            "X-Sentinel-Timestamp": str(ts),
            "X-Sentinel-Signature": sig,
            "Content-Type": "application/json",
        }

        d_resp = await client.post(
            "/api/v1/dossiers/batch",
            content=batch_body,
            headers=headers,
        )
        assert d_resp.status_code == 200
        data = d_resp.json()
        assert data["matched_projects_count"] == 1
        assert len(data["errors"]) >= 1

        # 4. Resolve error with HMAC signature
        ts_res = int(time.time() * 1000)
        resolve_path = f"/api/v1/errors/{error_id}/resolve"
        res_sig = compute_hmac_signature(
            secret_key=plain_key,
            timestamp=ts_res,
            method="POST",
            path=resolve_path,
            body=b"{}",
        )
        r_headers = {
            "Authorization": f"Bearer {plain_key}",
            "X-Sentinel-Timestamp": str(ts_res),
            "X-Sentinel-Signature": res_sig,
            "Content-Type": "application/json",
        }
        res_resp = await client.post(resolve_path, content=b"{}", headers=r_headers)
        assert res_resp.status_code == 200
        assert res_resp.json()["status"] == "resolved"


@pytest.mark.asyncio
async def test_docker_observer_does_not_block_event_loop(monkeypatch, tmp_path):
    """Regression test ensuring blocking docker.events() never freezes FastAPI's asyncio event loop."""
    import types
    import threading
    from sentinel_daemon import docker_observer
    from sentinel_daemon.config import settings

    fake_sock = tmp_path / "docker.sock"
    fake_sock.write_text("")
    monkeypatch.setattr(settings, "ENABLE_DOCKER_OBSERVER", True)
    monkeypatch.setattr(settings, "DOCKER_SOCKET_PATH", str(fake_sock))

    release_stream = threading.Event()

    class FakeDockerClient:
        def __init__(self, base_url: str):
            pass

        def ping(self):
            return True

        def events(self, decode: bool = True):
            # Block just like a real idle /var/run/docker.sock stream
            release_stream.wait(timeout=5.0)
            return iter([])

        def close(self):
            release_stream.set()

    fake_docker_mod = types.SimpleNamespace(DockerClient=FakeDockerClient)
    monkeypatch.setitem(sys.modules, "docker", fake_docker_mod)

    observer_task = asyncio.create_task(docker_observer.docker_observer_loop())
    try:
        # Give observer time to enter the blocking events() stream
        await asyncio.sleep(0.15)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await asyncio.wait_for(client.get("/api/v1/health"), timeout=1.0)
            assert resp.status_code == 200
            assert resp.json()["status"] == "healthy"
    finally:
        release_stream.set()
        observer_task.cancel()
        await asyncio.gather(observer_task, return_exceptions=True)
