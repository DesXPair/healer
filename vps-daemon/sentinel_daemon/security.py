"""Cryptographic key generation, storage hashing, HMAC signature verification,
rate limiting, and FastAPI security dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from typing import Callable, List, Optional, Set

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_daemon.config import settings
from sentinel_daemon.database import ApiKey, get_session

logger = logging.getLogger("sentinel.security")

# Optional Argon2id support with SHA-256 fallback
try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError

    _argon2_hasher = PasswordHasher()
    HAS_ARGON2 = True
except ImportError:
    _argon2_hasher = None
    HAS_ARGON2 = False

bearer_scheme = HTTPBearer(auto_error=False)


# In-memory failed attempt tracker: ip -> list of failure timestamps
_failed_attempts: dict[str, list[float]] = {}
_locked_out_ips: dict[str, float] = {}  # ip -> lockout expiration timestamp


def hash_api_key(plain_key: str) -> str:
    """Hashes API key using Argon2id if available, otherwise salted SHA-256."""
    if HAS_ARGON2 and _argon2_hasher is not None:
        return _argon2_hasher.hash(plain_key)
    # Salted SHA-256 fallback format: sha256$<salt>$<hash>
    salt = secrets.token_hex(16)
    digest = hashlib.sha256(f"{salt}:{plain_key}".encode("utf-8")).hexdigest()
    return f"sha256${salt}${digest}"


def verify_api_key_hash(plain_key: str, stored_hash: str) -> bool:
    """Verifies plaintext key against stored hash safely."""
    if stored_hash.startswith("sha256$"):
        parts = stored_hash.split("$")
        if len(parts) == 3:
            salt = parts[1]
            expected = parts[2]
            computed = hashlib.sha256(f"{salt}:{plain_key}".encode("utf-8")).hexdigest()
            return hmac.compare_digest(computed, expected)
        return False

    if HAS_ARGON2 and _argon2_hasher is not None:
        try:
            return _argon2_hasher.verify(stored_hash, plain_key)
        except VerifyMismatchError:
            return False
        except Exception:
            return False

    return False


def generate_new_api_key(name: str, scopes: list[str]) -> tuple[str, str, str, str]:
    """Generates a new secure API key.

    Returns:
        (plain_key, key_prefix, key_hash, scopes_str)
    """
    random_bytes = secrets.token_urlsafe(32)
    plain_key = f"shk_live_{random_bytes}"
    key_prefix = plain_key[:16]
    key_hash = hash_api_key(plain_key)
    scopes_str = ",".join(sorted(set(scopes)))
    return plain_key, key_prefix, key_hash, scopes_str


def build_signature_payload(timestamp: int | str, method: str, path: str, body: bytes) -> str:
    """Canonical string format for HMAC-SHA256 verification."""
    body_hash = hashlib.sha256(body).hexdigest()
    norm_method = method.upper().strip()
    norm_path = path.strip()
    return f"{timestamp}:{norm_method}:{norm_path}:{body_hash}"


def compute_hmac_signature(secret_key: str, timestamp: int | str, method: str, path: str, body: bytes) -> str:
    """Computes HMAC-SHA256 signature for client or verification."""
    payload = build_signature_payload(timestamp, method, path, body)
    return hmac.new(secret_key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def check_rate_limit(client_ip: str) -> None:
    """Enforces failed attempt limit and lockout."""
    now = time.time()

    # Check if currently locked out
    if client_ip in _locked_out_ips:
        lockout_expiry = _locked_out_ips[client_ip]
        if now < lockout_expiry:
            remaining = int(lockout_expiry - now)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Temporary lockout due to repeated authentication failures. Try again in {remaining}s.",
            )
        else:
            del _locked_out_ips[client_ip]

    # Clean old failure entries (> 15 minutes)
    if client_ip in _failed_attempts:
        cutoff = now - (settings.RATE_LIMIT_LOCKOUT_MINUTES * 60)
        _failed_attempts[client_ip] = [ts for ts in _failed_attempts[client_ip] if ts > cutoff]


def record_auth_failure(client_ip: str) -> None:
    """Records an authentication failure and triggers lockout if threshold is exceeded."""
    now = time.time()
    attempts = _failed_attempts.setdefault(client_ip, [])
    attempts.append(now)

    if len(attempts) >= settings.RATE_LIMIT_MAX_ATTEMPTS:
        lockout_duration = settings.RATE_LIMIT_LOCKOUT_MINUTES * 60
        _locked_out_ips[client_ip] = now + lockout_duration
        _failed_attempts[client_ip] = []
        logger.warning(
            "IP %s exceeded %d failed attempts. Locked out for %d minutes.",
            client_ip,
            settings.RATE_LIMIT_MAX_ATTEMPTS,
            settings.RATE_LIMIT_LOCKOUT_MINUTES,
        )


def reset_auth_failures(client_ip: str) -> None:
    """Clears failed attempts on successful authentication."""
    if client_ip in _failed_attempts:
        del _failed_attempts[client_ip]


class AuthenticatedContext:
    """Encapsulates the authenticated tenant and key identity."""

    def __init__(self, key: ApiKey, tenant_id: str, scopes: Set[str]):
        self.key = key
        self.tenant_id = tenant_id
        self.scopes = scopes

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "admin" in self.scopes


def get_effective_client_ip(request: Request) -> str:
    """Returns effective client IP for rate limiting."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    if peer_ip in ("127.0.0.1", "::1", "localhost"):
        cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
        if cf_ip:
            return cf_ip
    return peer_ip


async def authenticate_request(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    db: AsyncSession = Depends(get_session),
) -> AuthenticatedContext:
    """Full cryptographic authentication dependency.

    Validates:
      1. Rate limiting / lockout status.
      2. Bearer token presence and format.
      3. Key lookup by prefix and hash verification.
      4. X-Sentinel-Timestamp freshness (prevent replay attacks).
      5. X-Sentinel-Signature HMAC-SHA256 matching.
    """
    client_ip = get_effective_client_ip(request)
    check_rate_limit(client_ip)

    if not credentials or not credentials.credentials:
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    plain_key = credentials.credentials.strip()
    if not plain_key.startswith("shk_live_"):
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key format. Expected 'shk_live_...'",
            headers={"WWW-Authenticate": "Bearer"},
        )

    key_prefix = plain_key[:16]

    # Query key by prefix
    query = select(ApiKey).where(ApiKey.key_prefix == key_prefix, ApiKey.is_revoked == False)
    result = await db.execute(query)
    candidate_keys = result.scalars().all()

    matched_key: Optional[ApiKey] = None
    for cand in candidate_keys:
        if verify_api_key_hash(plain_key, cand.key_hash):
            matched_key = cand
            break

    if not matched_key:
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 4. Check X-Sentinel-Timestamp
    ts_header = request.headers.get("X-Sentinel-Timestamp")
    if not ts_header:
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required X-Sentinel-Timestamp header",
        )

    try:
        req_timestamp_ms = int(ts_header)
    except ValueError:
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid X-Sentinel-Timestamp. Must be unix epoch ms",
        )

    now_ms = int(time.time() * 1000)
    drift = abs(now_ms - req_timestamp_ms)
    if drift > settings.TIMESTAMP_TOLERANCE_MS:
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Timestamp drift too large ({drift}ms > {settings.TIMESTAMP_TOLERANCE_MS}ms). Replay window expired.",
        )

    # 5. Check X-Sentinel-Signature
    sig_header = request.headers.get("X-Sentinel-Signature")
    if not sig_header:
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required X-Sentinel-Signature header",
        )

    # Read raw body for HMAC verification
    body_bytes = await request.body()
    computed_sig = compute_hmac_signature(
        secret_key=plain_key,
        timestamp=req_timestamp_ms,
        method=request.method,
        path=request.url.path,
        body=body_bytes,
    )

    if not hmac.compare_digest(sig_header.lower(), computed_sig.lower()):
        record_auth_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid HMAC signature. Request body or headers may have been tampered with.",
        )

    # Reset failure tracking on successful authentication
    reset_auth_failures(client_ip)

    # Update last_used_at in background
    await db.execute(
        update(ApiKey).where(ApiKey.id == matched_key.id).values(last_used_at=datetime_now())
    )
    await db.commit()

    scopes_set = set(matched_key.scopes.split(",")) if matched_key.scopes else set()
    return AuthenticatedContext(
        key=matched_key,
        tenant_id=matched_key.tenant_id,
        scopes=scopes_set,
    )


def datetime_now():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc)


def require_scopes(required_scopes: List[str]) -> Callable:
    """FastAPI dependency factory enforcing required scope permissions."""

    async def _scope_checker(
        auth: AuthenticatedContext = Depends(authenticate_request),
    ) -> AuthenticatedContext:
        for scope in required_scopes:
            if not auth.has_scope(scope):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Missing required permission scope: '{scope}'",
                )
        return auth

    return _scope_checker
