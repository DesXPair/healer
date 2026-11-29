"""Unit tests for SentinelHeal cryptographic key generation, hashing, HMAC verification, and rate limiting."""

import hashlib
import hmac
import time
import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "vps-daemon"))

from sentinel_daemon.security import (
    build_signature_payload,
    compute_hmac_signature,
    generate_new_api_key,
    hash_api_key,
    verify_api_key_hash,
)


def test_key_generation_and_hashing():
    plain_key, prefix, key_hash, scopes = generate_new_api_key("test-key", ["read", "heal"])
    assert plain_key.startswith("shk_live_")
    assert prefix == plain_key[:16]
    assert scopes == "heal,read"
    assert verify_api_key_hash(plain_key, key_hash) is True
    assert verify_api_key_hash("shk_live_wrong_token", key_hash) is False


def test_hmac_signature_verification():
    secret_key = "shk_live_test_secret_12345"
    timestamp = int(time.time() * 1000)
    method = "POST"
    path = "/api/v1/dossiers/batch"
    body = b'{"git_remotes": ["github.com/org/repo"]}'

    sig = compute_hmac_signature(
        secret_key=secret_key,
        timestamp=timestamp,
        method=method,
        path=path,
        body=body,
    )

    # Reconstruct payload and verify manually
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{timestamp}:{method}:{path}:{body_hash}"
    expected = hmac.new(secret_key.encode(), canonical.encode(), hashlib.sha256).hexdigest()

    assert hmac.compare_digest(sig, expected)

    # Verify tampering causes mismatch
    tampered_sig = compute_hmac_signature(
        secret_key=secret_key,
        timestamp=timestamp,
        method=method,
        path=path,
        body=b'{"git_remotes": ["github.com/evil/repo"]}',
    )
    assert not hmac.compare_digest(sig, tampered_sig)
