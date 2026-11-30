"""Unit & integration tests for Telegram WebApp.initData HMAC auth, JWTs, CSP/CORS headers, and Dokploy labels."""

import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).parent.parent / "vps-daemon"))

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
os.environ["ENABLE_DOCKER_OBSERVER"] = "false"
os.environ["LLM_PROVIDER"] = "none"

from sentinel_daemon.config import settings
from sentinel_daemon.database import ApiKey, Tenant, get_sessionmaker, init_db
from sentinel_daemon.docker_observer import extract_dokploy_metadata
from sentinel_daemon.main import app
from sentinel_daemon.security import (
    compute_hmac_signature,
    generate_new_api_key,
    get_effective_client_ip,
    reset_security_state,
)
from sentinel_daemon.telegram_bridge import (
    create_tma_jwt,
    verify_telegram_init_data,
    verify_tma_jwt,
)


async def _create_test_read_key():
    plain_key, prefix, key_hash, scopes = generate_new_api_key("tma-test-key", ["read", "heal"])
    async with get_sessionmaker()() as session:
        res = await session.execute(select(Tenant).where(Tenant.name == "default"))
        tenant = res.scalar_one()
        session.add(
            ApiKey(
                tenant_id=tenant.id,
                name="tma-test-key",
                key_prefix=prefix,
                key_hash=key_hash,
                scopes=scopes,
                is_revoked=False,
            )
        )
        await session.commit()
    return plain_key


def _signed_headers(plain_key: str, method: str, path: str, body: bytes = b"") -> dict[str, str]:
    ts = int(time.time() * 1000)
    sig = compute_hmac_signature(
        secret_key=plain_key,
        timestamp=ts,
        method=method,
        path=path,
        body=body,
    )
    return {
        "Authorization": f"Bearer {plain_key}",
        "X-Sentinel-Timestamp": str(ts),
        "X-Sentinel-Signature": sig,
    }


def build_signed_init_data(bot_token: str, user_dict: dict, auth_date: int | None = None) -> str:
    ts = auth_date if auth_date is not None else int(time.time())
    fields = {
        "auth_date": str(ts),
        "query_id": "AAHdF6IQAAAAAN0XohDhrOrc",
        "user": json.dumps(user_dict, separators=(",", ":")),
    }
    data_check_string = "\n".join(f"{k}={fields[k]}" for k in sorted(fields.keys()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    sig = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    fields["hash"] = sig
    return urlencode(fields)


def test_telegram_init_data_hmac_verification(monkeypatch):
    bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
    monkeypatch.setattr(settings, "TELEGRAM_BOT_TOKEN", bot_token)
    monkeypatch.setattr(settings, "TELEGRAM_ALLOWED_USER_IDS", "42001")

    valid = build_signed_init_data(bot_token, {"id": 42001, "username": "dev_ops"})
    parsed = verify_telegram_init_data(valid)
    assert parsed["user"]["id"] == 42001

    # Unauthorized Telegram user rejected
    other_user = build_signed_init_data(bot_token, {"id": 99999, "username": "intruder"})
    with pytest.raises(PermissionError):
        verify_telegram_init_data(other_user)

    # Empty TELEGRAM_ALLOWED_USER_IDS fails closed
    monkeypatch.setattr(settings, "TELEGRAM_ALLOWED_USER_IDS", "")
    with pytest.raises(PermissionError, match="TELEGRAM_ALLOWED_USER_IDS"):
        verify_telegram_init_data(valid)

    # Expired initData rejected
    monkeypatch.setattr(settings, "TELEGRAM_ALLOWED_USER_IDS", "42001")
    expired = build_signed_init_data(bot_token, {"id": 42001}, auth_date=int(time.time()) - 3600)
    with pytest.raises(ValueError, match="expired"):
        verify_telegram_init_data(expired)

    # Tampered initData rejected
    tampered = valid.replace("dev_ops", "evil_op")
    with pytest.raises(ValueError, match="Invalid Telegram initData HMAC signature"):
        verify_telegram_init_data(tampered)


def test_tma_jwt_roundtrip_and_missing_secret(monkeypatch):
    monkeypatch.setattr(settings, "SENTINEL_PUBLIC_URL", "https://healer.example.com")
    monkeypatch.setattr(settings, "JWT_SECRET", "")
    with pytest.raises(RuntimeError):
        create_tma_jwt({"id": 42001})

    monkeypatch.setattr(settings, "JWT_SECRET", "super_secure_test_secret_min_32_chars!")
    token = create_tma_jwt({"id": 42001, "username": "dev_ops", "first_name": "Alex"})
    claims = verify_tma_jwt(token)
    assert claims["sub"] == "42001"
    assert claims["iss"] == "healer.example.com"


def test_dokploy_label_extraction():
    labels = {
        "com.docker.compose.project": "healer-stack",
        "com.docker.compose.service": "healer",
        "traefik.http.routers.healer-app.rule": "Host(`healer.example.com`)",
    }
    meta = extract_dokploy_metadata(labels)
    assert meta["dokploy_managed"] is True
    assert meta["compose_service"] == "healer"
    assert "healer.example.com" in meta["traefik_hosts"]


@pytest.mark.asyncio
async def test_security_headers_and_tma_endpoints(monkeypatch):
    await init_db()
    reset_security_state()
    bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
    monkeypatch.setattr(settings, "TELEGRAM_BOT_TOKEN", bot_token)
    monkeypatch.setattr(settings, "TELEGRAM_WEBHOOK_SECRET", "wh_secret_abc")
    monkeypatch.setattr(settings, "TELEGRAM_ALLOWED_USER_IDS", "42001")
    monkeypatch.setattr(settings, "JWT_SECRET", "super_secure_test_secret_min_32_chars!")
    plain_key = await _create_test_read_key()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Unauthenticated / and /tma and /tma-static MUST fail closed with 401 & blank body
        unauth_root = await client.get("/", headers={"Accept": "text/html"})
        assert unauth_root.status_code == 401
        assert "healer" not in unauth_root.text.lower()
        assert "healthy" not in unauth_root.text.lower()
        assert unauth_root.headers["x-content-type-options"] == "nosniff"
        assert "frame-ancestors 'self' https://web.telegram.org" in unauth_root.headers["content-security-policy"]
        assert "strict-transport-security" in unauth_root.headers

        unauth_static = await client.get("/tma-static/app.js")
        assert unauth_static.status_code == 401
        assert unauth_static.content == b""

        # Authorized request with MCP key opens /tma cleanly
        page_resp = await client.get("/tma", headers=_signed_headers(plain_key, "GET", "/tma"))
        assert page_resp.status_code == 200
        assert page_resp.headers["x-content-type-options"] == "nosniff"

        # 2. Verify Strict CORS (random evil origin should NOT receive Allow-Origin: *)
        cors_resp = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "https://evil-attacker.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_resp.headers.get("access-control-allow-origin") != "*"
        assert cors_resp.headers.get("access-control-allow-origin") != "https://evil-attacker.example"

        # 3. Verify Webhook Secret Enforcement
        bad_wh = await client.post("/api/v1/telegram/webhook", json={"update_id": 1})
        assert bad_wh.status_code == 403

        good_wh = await client.post(
            "/api/v1/telegram/webhook",
            json={"update_id": 2},
            headers={"X-Telegram-Bot-Api-Secret-Token": "wh_secret_abc"},
        )
        assert good_wh.status_code == 200

        # 4. Verify TMA Auth -> Dashboard JWT Flow
        signed_init = build_signed_init_data(bot_token, {"id": 42001, "username": "dev_ops"})
        auth_resp = await client.post("/api/v1/tma/auth", json={"init_data": signed_init})
        assert auth_resp.status_code == 200
        jwt_token = auth_resp.json()["access_token"]

        dash_resp = await client.get(
            "/api/v1/tma/dashboard",
            headers={"Authorization": f"Bearer {jwt_token}"},
        )
        assert dash_resp.status_code == 200
        data = dash_resp.json()
        assert "errors" in data
        assert "health" in data


def test_get_effective_client_ip():
    loopback_req = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"CF-Connecting-IP": "203.0.113.42"},
    )
    assert get_effective_client_ip(loopback_req) == "203.0.113.42"

    remote_req = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.10"),
        headers={"CF-Connecting-IP": "203.0.113.42"},
    )
    assert get_effective_client_ip(remote_req) == "198.51.100.10"


@pytest.mark.asyncio
async def test_health_ingest_and_webhook_fail_closed(monkeypatch):
    await init_db()
    reset_security_state()
    monkeypatch.setattr(settings, "SENTINEL_INGEST_KEY", "")
    monkeypatch.setattr(settings, "REQUIRE_INGEST_AUTH", False)
    monkeypatch.setattr(settings, "TELEGRAM_WEBHOOK_SECRET", "")
    plain_key = await _create_test_read_key()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Direct local loopback health endpoint returns minimal liveness data
        health_resp = await client.get("/api/v1/health")
        assert health_resp.status_code == 200
        assert health_resp.json() == {"status": "healthy"}

        # Proxied/external /api/v1/health WITHOUT auth fails closed with 401 empty body
        ext_health_unauth = await client.get(
            "/api/v1/health",
            headers={"CF-Connecting-IP": "203.0.113.19"},
        )
        assert ext_health_unauth.status_code == 401
        assert ext_health_unauth.content == b""

        # Proxied/external /api/v1/health WITH valid MCP key succeeds
        ext_health_auth = await client.get(
            "/api/v1/health",
            headers={
                "CF-Connecting-IP": "203.0.113.19",
                **_signed_headers(plain_key, "GET", "/api/v1/health"),
            },
        )
        assert ext_health_auth.status_code == 200
        assert ext_health_auth.json() == {"status": "healthy"}

        # 2. Detailed health telemetry requires authentication
        details_resp = await client.get("/api/v1/health/details")
        assert details_resp.status_code == 401

        # 3. Webhook fails closed (503) if TELEGRAM_WEBHOOK_SECRET is unset
        wh_resp = await client.post("/api/v1/telegram/webhook", json={"update_id": 10})
        assert wh_resp.status_code == 503

        ingest_body = {
            "exception_type": "ValueError",
            "message": "Security test exception",
            "stack_trace": "File 'src/app.py', line 5",
            "git_remote": "github.com/my-test-org/security-app",
        }

        # 4. Proxied ingest without configured SENTINEL_INGEST_KEY fails closed (403)
        proxied_blocked = await client.post(
            "/api/v1/ingest",
            json=ingest_body,
            headers={"CF-Connecting-IP": "203.0.113.9"},
        )
        assert proxied_blocked.status_code == 403

        # 5. Proxied ingest validates X-Sentinel-Ingest-Key when configured
        monkeypatch.setattr(settings, "SENTINEL_INGEST_KEY", "ingest_secret_test_key")
        wrong_key = await client.post(
            "/api/v1/ingest",
            json=ingest_body,
            headers={
                "CF-Connecting-IP": "203.0.113.9",
                "X-Sentinel-Ingest-Key": "wrong_key",
            },
        )
        assert wrong_key.status_code == 401

        ok_key = await client.post(
            "/api/v1/ingest",
            json=ingest_body,
            headers={
                "CF-Connecting-IP": "203.0.113.9",
                "X-Sentinel-Ingest-Key": "ingest_secret_test_key",
            },
        )
        assert ok_key.status_code == 202
        assert ok_key.json()["success"] is True

        # 6. OpenAPI / Swagger endpoints must be disabled (404 empty body)
        for hidden_path in ("/docs", "/redoc", "/openapi.json"):
            hidden_resp = await client.get(hidden_path)
            assert hidden_resp.status_code == 404
            assert hidden_resp.content == b""
