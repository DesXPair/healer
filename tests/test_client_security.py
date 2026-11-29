"""Unit tests for Cloudflare Zero Trust headers and client signing."""

import os
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "local-mcp"))

from sentinel_mcp.vps_client import SentinelVpsClient


def test_cloudflare_zero_trust_headers_injection():
    client = SentinelVpsClient(
        base_url="https://sentinel.example.com",
        api_key="shk_live_test_api_key_12345",
        cf_client_id="cf-service-token-id-abc",
        cf_client_secret="cf-service-token-secret-xyz",
    )

    headers = client._sign_request("GET", "/api/v1/health", b"")
    assert headers["CF-Access-Client-Id"] == "cf-service-token-id-abc"
    assert headers["CF-Access-Client-Secret"] == "cf-service-token-secret-xyz"
    assert headers["Authorization"].startswith("Bearer shk_live_")
    assert "X-Sentinel-Signature" in headers
    assert "X-Sentinel-Timestamp" in headers


def test_client_missing_key_raises_error():
    client = SentinelVpsClient(base_url="http://127.0.0.1:49210", api_key="")
    with pytest.raises(ValueError, match="SENTINEL_API_KEY"):
        import asyncio
        asyncio.run(client.batch_get_dossiers(["github.com/org/repo"]))
