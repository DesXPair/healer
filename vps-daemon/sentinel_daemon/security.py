"""Cryptographic key generation, storage hashing, HMAC signature verification,
brute-force IP blocking, global lockdown circuit breaker, and FastAPI security.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import ipaddress
import logging
import secrets
import time
from typing import Callable, Dict, List, NoReturn, Optional, Set, Tuple
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_daemon.config import settings
from sentinel_daemon.database import ApiKey, BlockedIP, get_session, get_sessionmaker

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

_MAX_TRACKED_IPS = 10_000
_MAX_LOCKOUT_SECONDS = 86_400  # 24 hours cap for exponential backoff

# In-memory brute-force & lockout state (fast O(1) lookup synced with SQLite)
_failed_attempts: Dict[str, List[float]] = {}
_unauth_probes: Dict[str, List[float]] = {}
_locked_out_ips: Dict[str, Tuple[float, int, str]] = {}  # ip -> (until_ts, strikes, reason)
_ip_strikes: Dict[str, int] = {}
_global_auth_failures: List[float] = []
_global_lockdown_until: float = 0.0
_last_block_log: Dict[str, float] = {}
_bg_persist_tasks: Set[asyncio.Task] = set()

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_PROXY_HEADERS = (
    "cf-connecting-ip",
    "cf-ray",
    "x-forwarded-for",
    "x-real-ip",
    "x-forwarded-host",
    "cdn-loop",
    "forwarded",
)


def reset_security_state() -> None:
    """Clears in-memory rate-limit, IP lockout, and global lockdown state (for tests/admin)."""
    global _global_lockdown_until
    _failed_attempts.clear()
    _unauth_probes.clear()
    _locked_out_ips.clear()
    _ip_strikes.clear()
    _global_auth_failures.clear()
    _global_lockdown_until = 0.0
    _last_block_log.clear()


def _prune_dict_if_oversized(target: Dict[str, object]) -> None:
    """Bounded-memory safeguard against distributed IP-spray memory exhaustion."""
    if len(target) >= _MAX_TRACKED_IPS:
        overflow = len(target) - (_MAX_TRACKED_IPS // 2)
        for key in list(target.keys())[:overflow]:
            target.pop(key, None)


def _normalize_ip(raw_ip: str) -> Optional[str]:
    """Validates and normalizes an IPv4/IPv6 address string."""
    candidate = (raw_ip or "").strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _extract_host_without_port(host_header: str) -> str:
    """Extracts hostname from HTTP Host header without port."""
    h = (host_header or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end_bracket = h.find("]")
        return h[1:end_bracket] if end_bracket != -1 else h
    if ":" in h:
        return h.split(":", 1)[0]
    return h


def is_direct_loopback(request: Request) -> bool:
    """Returns True ONLY for direct local VPS loopback requests without proxy/public routing."""
    peer_ip = request.client.host if request.client else ""
    if peer_ip not in _LOOPBACK_HOSTS:
        return False

    for header in _PROXY_HEADERS:
        if request.headers.get(header):
            return False

    # Reject requests carrying a configured public hostname even if proxy headers are absent
    host_name = _extract_host_without_port(request.headers.get("host", ""))
    public_netloc = _extract_host_without_port(urlparse(settings.SENTINEL_PUBLIC_URL or "").netloc)
    if public_netloc and public_netloc not in _LOOPBACK_HOSTS and host_name == public_netloc:
        return False

    return True


def get_effective_client_ip(request: Request) -> str:
    """Returns validated effective client IP for brute-force protection and rate limiting."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    if peer_ip in _LOOPBACK_HOSTS:
        for header in ("CF-Connecting-IP", "X-Real-IP"):
            val = request.headers.get(header, "")
            norm = _normalize_ip(val)
            if norm:
                return norm
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            first_hop = xff.split(",", 1)[0]
            norm = _normalize_ip(first_hop)
            if norm:
                return norm
    return _normalize_ip(peer_ip) or peer_ip


def hash_api_key(plain_key: str) -> str:
    """Hashes API key using Argon2id if available, otherwise salted SHA-256."""
    if HAS_ARGON2 and _argon2_hasher is not None:
        return _argon2_hasher.hash(plain_key)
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


async def _persist_blocked_ip(client_ip: str, until_ts: float, strikes: int, reason: str) -> None:
    """Upserts an IP ban record into SQLite for persistence across restarts."""
    try:
        session_factory = get_sessionmaker()
        until_dt = datetime.datetime.fromtimestamp(until_ts, tz=datetime.timezone.utc)
        now_dt = datetime_now()
        async with session_factory() as session:
            existing = await session.get(BlockedIP, client_ip)
            if existing:
                existing.strike_count = strikes
                existing.reason = reason[:256]
                existing.blocked_until = until_dt
                existing.updated_at = now_dt
            else:
                session.add(
                    BlockedIP(
                        ip_address=client_ip[:64],
                        reason=reason[:256],
                        strike_count=strikes,
                        blocked_until=until_dt,
                        created_at=now_dt,
                        updated_at=now_dt,
                    )
                )
            await session.commit()
    except Exception as exc:
        logger.debug("Skipping SQLite persistence of IP block for %s: %s", client_ip, exc)


def _schedule_persist_block(client_ip: str, until_ts: float, strikes: int, reason: str) -> None:
    """Schedules SQLite ban persistence if running inside an active event loop."""
    try:
        loop = asyncio.get_running_loop()
        task = loop.create_task(_persist_blocked_ip(client_ip, until_ts, strikes, reason))
        _bg_persist_tasks.add(task)
        task.add_done_callback(_bg_persist_tasks.discard)
    except RuntimeError:
        pass


async def load_blocked_ips_from_db() -> int:
    """Loads unexpired IP bans from SQLite into the fast in-memory shield table."""
    now_dt = datetime_now()
    loaded = 0
    try:
        session_factory = get_sessionmaker()
        async with session_factory() as session:
            # Clean expired records first
            await session.execute(delete(BlockedIP).where(BlockedIP.blocked_until <= now_dt))
            await session.commit()

            res = await session.execute(select(BlockedIP))
            rows = res.scalars().all()
            for row in rows:
                until_dt = row.blocked_until
                if until_dt.tzinfo is None:
                    until_dt = until_dt.replace(tzinfo=datetime.timezone.utc)
                until_ts = until_dt.timestamp()
                if until_ts > time.time():
                    _locked_out_ips[row.ip_address] = (until_ts, row.strike_count, row.reason)
                    _ip_strikes[row.ip_address] = max(_ip_strikes.get(row.ip_address, 0), row.strike_count)
                    loaded += 1
    except Exception as exc:
        logger.warning("Could not load blocked IPs from database: %s", exc)
    return loaded


async def unblock_ip_in_db(client_ip: str) -> bool:
    """Removes an IP ban from both memory and SQLite."""
    _locked_out_ips.pop(client_ip, None)
    _failed_attempts.pop(client_ip, None)
    _unauth_probes.pop(client_ip, None)
    _ip_strikes.pop(client_ip, None)
    try:
        session_factory = get_sessionmaker()
        async with session_factory() as session:
            res = await session.execute(delete(BlockedIP).where(BlockedIP.ip_address == client_ip))
            await session.commit()
            return (res.rowcount or 0) > 0
    except Exception:
        return False


def get_security_snapshot() -> dict:
    """Returns a non-sensitive summary of active brute-force protections."""
    now = time.time()
    active_blocks = [
        {
            "ip": ip,
            "strikes": strikes,
            "reason": reason,
            "remaining_seconds": max(0, int(until_ts - now)),
        }
        for ip, (until_ts, strikes, reason) in list(_locked_out_ips.items())
        if until_ts > now
    ]
    global_remaining = max(0, int(_global_lockdown_until - now)) if _global_lockdown_until > now else 0
    return {
        "global_lockdown_active": global_remaining > 0,
        "global_lockdown_remaining_seconds": global_remaining,
        "active_blocked_ips": active_blocks,
    }


def is_global_lockdown_active() -> Optional[int]:
    """Returns remaining lockdown seconds if global brute-force lockdown is active, else None."""
    global _global_lockdown_until
    now = time.time()
    if _global_lockdown_until > now:
        return max(1, int(_global_lockdown_until - now))
    if _global_lockdown_until > 0:
        _global_lockdown_until = 0.0
    return None


def is_ip_blocked(client_ip: str) -> Optional[int]:
    """Returns remaining ban seconds if client_ip is blocked, else None."""
    entry = _locked_out_ips.get(client_ip)
    if not entry:
        return None
    until_ts, strikes, reason = entry
    now = time.time()
    if now < until_ts:
        if now - _last_block_log.get(client_ip, 0.0) >= 60.0:
            _last_block_log[client_ip] = now
            logger.warning(
                "Blocked request from banned IP %s (strikes=%d, reason=%s, remaining=%ds)",
                client_ip,
                strikes,
                reason,
                int(until_ts - now),
            )
        return max(1, int(until_ts - now))
    del _locked_out_ips[client_ip]
    return None


def _apply_ip_block(client_ip: str, reason: str) -> int:
    """Applies exponential IP lockout and schedules SQLite persistence."""
    now = time.time()
    strikes = _ip_strikes.get(client_ip, 0) + 1
    _prune_dict_if_oversized(_ip_strikes)
    _prune_dict_if_oversized(_locked_out_ips)
    _ip_strikes[client_ip] = strikes

    base_seconds = max(60, int(settings.RATE_LIMIT_LOCKOUT_MINUTES) * 60)
    duration = min(_MAX_LOCKOUT_SECONDS, base_seconds * (2 ** min(strikes - 1, 6)))
    until_ts = now + duration

    _locked_out_ips[client_ip] = (until_ts, strikes, reason)
    _failed_attempts.pop(client_ip, None)
    _unauth_probes.pop(client_ip, None)

    logger.warning(
        "BRUTE-FORCE IP BLOCK: %s blocked for %ds (strike=%d, reason=%s).",
        client_ip,
        duration,
        strikes,
        reason,
    )
    _schedule_persist_block(client_ip, until_ts, strikes, reason)
    return duration


def check_rate_limit(client_ip: str) -> None:
    """Enforces failed attempt limit, global lockdown, and persistent IP lockout."""
    lockdown_rem = is_global_lockdown_active()
    if lockdown_rem is not None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service temporarily unavailable",
            headers={"Connection": "close"},
        )

    blocked_rem = is_ip_blocked(client_ip)
    if blocked_rem is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied",
            headers={"Connection": "close"},
        )

    now = time.time()
    if client_ip in _failed_attempts:
        cutoff = now - (settings.RATE_LIMIT_LOCKOUT_MINUTES * 60)
        _failed_attempts[client_ip] = [ts for ts in _failed_attempts[client_ip] if ts > cutoff]


def record_auth_failure(
    client_ip: str,
    reason: str = "auth_failure",
    is_external: bool = True,
) -> bool:
    """Records an explicit authentication failure and triggers IP block / global lockdown if exceeded."""
    global _global_lockdown_until
    now = time.time()

    if client_ip not in _failed_attempts:
        _prune_dict_if_oversized(_failed_attempts)

    cutoff = now - (settings.RATE_LIMIT_LOCKOUT_MINUTES * 60)
    attempts = [ts for ts in _failed_attempts.get(client_ip, []) if ts > cutoff]
    attempts.append(now)
    _failed_attempts[client_ip] = attempts

    if is_external:
        g_cutoff = now - settings.GLOBAL_LOCKDOWN_WINDOW_SECONDS
        _global_auth_failures[:] = [ts for ts in _global_auth_failures if ts > g_cutoff]
        _global_auth_failures.append(now)
        if len(_global_auth_failures) >= settings.GLOBAL_LOCKDOWN_THRESHOLD:
            _global_lockdown_until = max(
                _global_lockdown_until,
                now + settings.GLOBAL_LOCKDOWN_SECONDS,
            )
            _global_auth_failures.clear()
            logger.error(
                "GLOBAL BRUTE-FORCE LOCKDOWN ACTIVATED for %ds (threshold=%d failures exceeded).",
                settings.GLOBAL_LOCKDOWN_SECONDS,
                settings.GLOBAL_LOCKDOWN_THRESHOLD,
            )

    if len(attempts) >= settings.RATE_LIMIT_MAX_ATTEMPTS:
        _apply_ip_block(client_ip, reason)
        return True
    return False


def record_unauth_probe(client_ip: str, reason: str = "unauth_probe") -> bool:
    """Records repeated unauthenticated / 404 scanner requests from an external IP."""
    now = time.time()
    if client_ip not in _unauth_probes:
        _prune_dict_if_oversized(_unauth_probes)

    cutoff = now - settings.UNAUTH_PROBE_WINDOW_SECONDS
    probes = [ts for ts in _unauth_probes.get(client_ip, []) if ts > cutoff]
    probes.append(now)
    _unauth_probes[client_ip] = probes

    if len(probes) >= settings.UNAUTH_PROBE_MAX_ATTEMPTS:
        _apply_ip_block(client_ip, reason)
        return True
    return False


def reset_auth_failures(client_ip: str) -> None:
    """Clears failed attempt counters on successful authentication."""
    _failed_attempts.pop(client_ip, None)
    _unauth_probes.pop(client_ip, None)


class AuthenticatedContext:
    """Encapsulates the authenticated tenant and key identity."""

    def __init__(self, key: ApiKey, tenant_id: str, scopes: Set[str]):
        self.key = key
        self.tenant_id = tenant_id
        self.scopes = scopes

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "admin" in self.scopes


async def authenticate_request(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    db: AsyncSession = Depends(get_session),
) -> AuthenticatedContext:
    """Full cryptographic authentication dependency.

    Validates:
      1. Global lockdown & per-IP ban status.
      2. Bearer token presence and format.
      3. Key lookup by prefix and hash verification.
      4. X-Sentinel-Timestamp freshness (prevent replay attacks).
      5. X-Sentinel-Signature HMAC-SHA256 matching.
    """
    client_ip = get_effective_client_ip(request)
    is_external = not is_direct_loopback(request)

    if is_external:
        check_rate_limit(client_ip)

    def _reject(internal_reason: str) -> NoReturn:
        logger.warning("Auth rejected [%s] from %s on %s", internal_reason, client_ip, request.url.path)
        setattr(request.state, "_auth_failure_recorded", True)
        # Only count missing Bearer on non-HTML root hits OR any malformed/bad credential as explicit auth failure
        has_auth_attempt = bool(
            credentials
            or request.headers.get("authorization")
            or request.headers.get("x-sentinel-timestamp")
            or request.headers.get("x-sentinel-signature")
            or request.url.path.startswith("/api/")
        )
        if has_auth_attempt:
            record_auth_failure(client_ip, reason=internal_reason, is_external=is_external)
        elif is_external:
            record_unauth_probe(client_ip, reason=internal_reason)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
        )

    if not credentials or not credentials.credentials:
        _reject("missing_bearer")

    plain_key = credentials.credentials.strip()
    if not plain_key.startswith("shk_live_") or len(plain_key) < 20:
        _reject("invalid_key_format")

    key_prefix = plain_key[:16]

    query = select(ApiKey).where(ApiKey.key_prefix == key_prefix, ApiKey.is_revoked == False)
    result = await db.execute(query)
    candidate_keys = result.scalars().all()

    matched_key: Optional[ApiKey] = None
    for cand in candidate_keys:
        if verify_api_key_hash(plain_key, cand.key_hash):
            matched_key = cand
            break

    if not matched_key:
        _reject("invalid_or_revoked_key")

    # 4. Check X-Sentinel-Timestamp
    ts_header = request.headers.get("X-Sentinel-Timestamp")
    if not ts_header:
        _reject("missing_timestamp")

    try:
        req_timestamp_ms = int(ts_header)
    except ValueError:
        _reject("malformed_timestamp")

    now_ms = int(time.time() * 1000)
    drift = abs(now_ms - req_timestamp_ms)
    if drift > settings.TIMESTAMP_TOLERANCE_MS:
        _reject("timestamp_drift_exceeded")

    # 5. Check X-Sentinel-Signature
    sig_header = request.headers.get("X-Sentinel-Signature")
    if not sig_header:
        _reject("missing_signature")

    body_bytes = await request.body()
    computed_sig = compute_hmac_signature(
        secret_key=plain_key,
        timestamp=req_timestamp_ms,
        method=request.method,
        path=request.url.path,
        body=body_bytes,
    )

    if not hmac.compare_digest(sig_header.lower(), computed_sig.lower()):
        _reject("invalid_hmac_signature")

    assert matched_key is not None
    reset_auth_failures(client_ip)
    setattr(request.state, "_authenticated", True)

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


async def try_authenticate_request(
    request: Request,
    db: AsyncSession,
    required_scopes: Optional[List[str]] = None,
) -> Optional[AuthenticatedContext]:
    """Attempts full MCP key authentication; returns AuthenticatedContext or None (recording failures)."""
    credentials = await bearer_scheme(request)
    try:
        ctx = await authenticate_request(request=request, credentials=credentials, db=db)
    except HTTPException as exc:
        if exc.status_code in (status.HTTP_403_FORBIDDEN, status.HTTP_503_SERVICE_UNAVAILABLE):
            raise
        return None

    if required_scopes:
        for scope in required_scopes:
            if not ctx.has_scope(scope):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden",
                )
    return ctx


def datetime_now():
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
