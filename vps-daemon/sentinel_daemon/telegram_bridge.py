"""Telegram Bot, Mini App (TMA) WebApp.initData Auth, and Inline Mode Bridge.

Implements:
  - Cryptographic HMAC-SHA256 verification of Telegram WebApp.initData
  - Short-lived HS256 JWT issuance via PyJWT (using runtime env JWT_SECRET only)
  - Webhook handling for Bot commands (/start, /status, /errors) and Inline Mode
  - Proactive Telegram crash & dossier alerts
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlparse

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sentinel_daemon.config import settings
from sentinel_daemon.database import CapturedError, Project, get_sessionmaker

logger = logging.getLogger("sentinel.telegram")

tma_bearer = HTTPBearer(auto_error=False)


def verify_telegram_init_data(
    init_data: str,
    bot_token: Optional[str] = None,
    max_age_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Cryptographically verifies Telegram WebApp.initData via HMAC-SHA256.

    Follows the official Telegram WebApp specification:
      secret_key = HMAC_SHA256("WebAppData", bot_token)
      hash == HMAC_SHA256(secret_key, sorted_data_check_string)
    """
    token = (bot_token or settings.TELEGRAM_BOT_TOKEN or "").strip()
    if not token:
        raise ValueError("TELEGRAM_BOT_TOKEN is not configured on the server.")
    if not init_data or not isinstance(init_data, str):
        raise ValueError("Missing or invalid initData payload.")

    try:
        pairs = parse_qsl(init_data, strict_parsing=True, keep_blank_values=True)
    except Exception as exc:
        raise ValueError(f"Malformed initData query string: {exc}") from exc

    data_map: Dict[str, str] = {}
    received_hash = ""
    for key, value in pairs:
        if key == "hash":
            received_hash = value
        else:
            data_map[key] = value

    if not received_hash:
        raise ValueError("Missing HMAC hash in initData.")

    # Validate auth_date replay window
    auth_date_str = data_map.get("auth_date", "")
    if not auth_date_str.isdigit():
        raise ValueError("Missing or invalid auth_date in initData.")

    auth_date = int(auth_date_str)
    max_age = max_age_seconds if max_age_seconds is not None else settings.TELEGRAM_INITDATA_MAX_AGE_SECONDS
    now_ts = int(time.time())
    if auth_date > now_ts + 60 or (now_ts - auth_date) > max_age:
        raise ValueError("Telegram initData auth_date expired or invalid.")

    # Construct sorted data_check_string
    data_check_string = "\n".join(f"{k}={data_map[k]}" for k in sorted(data_map.keys()))

    secret_key = hmac.new(b"WebAppData", token.encode("utf-8"), hashlib.sha256).digest()
    computed_hash = hmac.new(
        secret_key,
        data_check_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(computed_hash.lower(), received_hash.lower()):
        raise ValueError("Invalid Telegram initData HMAC signature.")

    user_info: Dict[str, Any] = {}
    if "user" in data_map:
        try:
            user_info = json.loads(data_map["user"])
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed user JSON in initData.") from exc

    user_id = user_info.get("id")
    allowed_ids = settings.telegram_allowed_ids_set
    if not allowed_ids:
        raise PermissionError(
            "TELEGRAM_ALLOWED_USER_IDS must be configured to allow Telegram Mini App authentication."
        )
    if not isinstance(user_id, int) or user_id not in allowed_ids:
        raise PermissionError(f"Telegram user {user_id} is not in TELEGRAM_ALLOWED_USER_IDS.")

    return {
        "user": user_info,
        "auth_date": auth_date,
        "start_param": data_map.get("start_param", ""),
        "query_id": data_map.get("query_id", ""),
    }


def _jwt_issuer() -> str:
    parsed = urlparse(settings.SENTINEL_PUBLIC_URL or "")
    return parsed.netloc or "sentinel-healer"


def create_tma_jwt(user_info: Dict[str, Any]) -> str:
    """Issues a short-lived HS256 JWT for an authenticated Telegram Mini App session."""
    secret = (settings.JWT_SECRET or "").strip()
    if len(secret) < 16:
        raise RuntimeError(
            "JWT_SECRET must be set via environment variable (minimum 16 characters)."
        )

    now = datetime.datetime.now(datetime.timezone.utc)
    exp = now + datetime.timedelta(seconds=settings.JWT_TTL_SECONDS)
    payload = {
        "sub": str(user_info.get("id", "unknown")),
        "username": user_info.get("username", ""),
        "first_name": user_info.get("first_name", ""),
        "iss": _jwt_issuer(),
        "scope": "tma:operator",
        "iat": now,
        "exp": exp,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_tma_jwt(token: str) -> Dict[str, Any]:
    """Validates an incoming TMA session JWT."""
    secret = (settings.JWT_SECRET or "").strip()
    if len(secret) < 16:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="TMA authentication is unavailable (JWT_SECRET not configured).",
        )
    try:
        return jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            issuer=_jwt_issuer(),
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="TMA session expired.")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid TMA token: {exc}")


async def require_tma_auth(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(tma_bearer),
) -> Dict[str, Any]:
    """FastAPI dependency enforcing valid TMA JWT authentication."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing TMA session Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return verify_tma_jwt(credentials.credentials.strip())


async def call_telegram_api(method: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Dispatches an async request to the official Telegram Bot API."""
    token = (settings.TELEGRAM_BOT_TOKEN or "").strip()
    if not token:
        return None
    url = f"https://api.telegram.org/bot{token}/{method}"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:
        logger.warning("Telegram Bot API '%s' call failed: %s", method, exc)
        return None


async def build_inline_dossier_results(query_text: str) -> List[Dict[str, Any]]:
    """Builds InlineQueryResultArticle cards for Telegram Inline Mode sharing."""
    session_factory = get_sessionmaker()
    q_clean = (query_text or "").strip().lower()

    async with session_factory() as session:
        stmt = (
            select(CapturedError)
            .where(CapturedError.status.in_(["new", "analyzed", "in_progress"]))
            .options(selectinload(CapturedError.dossier), selectinload(CapturedError.project))
            .order_by(CapturedError.last_seen_at.desc())
            .limit(10)
        )
        res = await session.execute(stmt)
        errors = res.scalars().all()

    results: List[Dict[str, Any]] = []
    bot_user = (settings.TELEGRAM_BOT_USERNAME or "").strip().lstrip("@")
    public_url = settings.SENTINEL_PUBLIC_URL.rstrip("/")

    for err in errors:
        haystack = f"{err.exception_type} {err.message} {err.container_name or ''} {err.repo_relative_path or ''}".lower()
        if q_clean and q_clean not in haystack:
            continue

        conf_pct = int(round((err.dossier.confidence_score if err.dossier else 0.0) * 100))
        loc = f"{err.repo_relative_path or 'unknown'}:{err.line_number or 0}"
        deep_link = f"https://t.me/{bot_user}?startapp=err_{err.id}" if bot_user else f"{public_url}/tma?startapp=err_{err.id}"
        root_cause = err.dossier.root_cause if err.dossier else "AI analysis pending..."

        message_html = (
            f"<b>[Healer Incident] {err.exception_type}</b>\n"
            f"<b>Container:</b> <code>{err.container_name or 'host'}</code>\n"
            f"<b>File:</b> <code>{loc}</code>\n"
            f"<b>AI Confidence:</b> {conf_pct}%\n"
            f"<b>Root Cause:</b> {root_cause[:350]}\n\n"
            f"<a href=\"{deep_link}\">Open Dossier in Healer Mini App</a>"
        )

        results.append({
            "type": "article",
            "id": err.id[:64],
            "title": f"[{err.container_name or 'VPS'}] {err.exception_type}",
            "description": f"{loc} · {conf_pct}% AI Conf · {err.message[:80]}",
            "input_message_content": {
                "message_text": message_html,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            "reply_markup": {
                "inline_keyboard": [[{"text": "Inspect & Heal in App", "url": deep_link}]]
            },
        })

    if not results:
        tma_url = f"https://t.me/{bot_user}?startapp=status" if bot_user else f"{public_url}/tma"
        results.append({
            "type": "article",
            "id": "healer_status_healthy",
            "title": "Healer VPS Status: Healthy (0 matching active incidents)",
            "description": f"All monitored containers healthy on {public_url}",
            "input_message_content": {
                "message_text": f"<b>Healer VPS Telemetry</b>\nAll monitored containers are currently healthy.\n<a href=\"{tma_url}\">Open Control Center</a>",
                "parse_mode": "HTML",
            },
        })

    return results[:10]


async def process_telegram_webhook_update(update_data: Dict[str, Any]) -> Dict[str, Any]:
    """Processes incoming Telegram Bot API updates (messages, inline queries)."""
    # 1. Handle Inline Queries (share error dossiers in any chat)
    if "inline_query" in update_data:
        iq = update_data["inline_query"]
        iq_id = iq.get("id")
        query_text = iq.get("query", "")
        from_user = iq.get("from", {}).get("id")

        allowed = settings.telegram_allowed_ids_set
        if not allowed or from_user not in allowed:
            await call_telegram_api("answerInlineQuery", {
                "inline_query_id": iq_id,
                "results": [],
                "cache_time": 10,
                "is_personal": True,
            })
            return {"handled": "inline_query_denied"}

        articles = await build_inline_dossier_results(query_text)
        await call_telegram_api("answerInlineQuery", {
            "inline_query_id": iq_id,
            "results": articles,
            "cache_time": 5,
            "is_personal": True,
        })
        return {"handled": "inline_query", "results_count": len(articles)}

    # 2. Handle Chosen Inline Result (analytics/audit)
    if "chosen_inline_result" in update_data:
        chosen = update_data["chosen_inline_result"]
        logger.info("Inline dossier shared: result_id=%s", chosen.get("result_id"))
        return {"handled": "chosen_inline_result"}

    # 3. Handle Bot Commands
    if "message" in update_data:
        msg = update_data["message"]
        chat_id = msg.get("chat", {}).get("id")
        from_user = msg.get("from", {}).get("id")
        text = (msg.get("text") or "").strip()

        allowed = settings.telegram_allowed_ids_set
        if not allowed or from_user not in allowed:
            return {"handled": "message_unauthorized"}

        tma_url = f"{settings.SENTINEL_PUBLIC_URL.rstrip('/')}/tma"
        if text.startswith("/start"):
            parts = text.split(maxsplit=1)
            start_param = parts[1] if len(parts) > 1 else ""
            target_url = f"{tma_url}?startapp={start_param}" if start_param else tma_url
            await call_telegram_api("sendMessage", {
                "chat_id": chat_id,
                "text": (
                    "<b>Autonomous Error Healer Ready</b>\n"
                    "Monitor your Dokploy VPS containers, inspect AI research dossiers, "
                    "and trigger safe heals directly from Telegram."
                ),
                "parse_mode": "HTML",
                "reply_markup": {
                    "inline_keyboard": [
                        [{"text": "Open Healer Control Center", "web_app": {"url": target_url}}],
                        [{"text": "Share Dossier Inline", "switch_inline_query": ""}],
                    ]
                },
            })
            return {"handled": "command_start"}

        if text.startswith("/status") or text.startswith("/errors"):
            session_factory = get_sessionmaker()
            async with session_factory() as session:
                stmt = select(CapturedError).where(CapturedError.status.in_(["new", "analyzed", "in_progress"]))
                res = await session.execute(stmt)
                active = res.scalars().all()

            summary = f"<b>Active VPS Incidents:</b> {len(active)}\n"
            for err in active[:5]:
                summary += f"• <code>{err.container_name or 'host'}</code>: {err.exception_type} ({err.repo_relative_path or '?'}:{err.line_number or 0})\n"

            await call_telegram_api("sendMessage", {
                "chat_id": chat_id,
                "text": summary,
                "parse_mode": "HTML",
                "reply_markup": {
                    "inline_keyboard": [[{"text": "Inspect in Mini App", "web_app": {"url": tma_url}}]]
                },
            })
            return {"handled": "command_status"}

    return {"handled": "ignored"}


async def send_telegram_error_alert(
    error_id: str,
    exception_type: str,
    container_name: Optional[str],
    repo_relative_path: Optional[str],
    line_number: Optional[int],
    root_cause: str,
    confidence_score: float,
) -> None:
    """Sends a proactive Telegram alert to TELEGRAM_ADMIN_CHAT_ID when a new dossier finishes."""
    chat_id = (settings.TELEGRAM_ADMIN_CHAT_ID or "").strip()
    token = (settings.TELEGRAM_BOT_TOKEN or "").strip()
    if not chat_id or not token:
        return

    tma_url = f"{settings.SENTINEL_PUBLIC_URL.rstrip('/')}/tma?startapp=err_{error_id}"
    conf_pct = int(round(confidence_score * 100))
    loc = f"{repo_relative_path or 'unknown'}:{line_number or 0}"

    await call_telegram_api("sendMessage", {
        "chat_id": chat_id,
        "text": (
            f"<b>New Error Dossier Analyzed ({conf_pct}% AI Conf)</b>\n"
            f"<b>Container:</b> <code>{container_name or 'host'}</code>\n"
            f"<b>Exception:</b> <code>{exception_type}</code>\n"
            f"<b>Location:</b> <code>{loc}</code>\n"
            f"<b>Root Cause:</b> {root_cause[:300]}"
        ),
        "parse_mode": "HTML",
        "reply_markup": {
            "inline_keyboard": [
                [{"text": "Inspect Patch Plan in App", "web_app": {"url": tma_url}}],
                [{"text": "Forward to Dev Chat", "switch_inline_query": exception_type[:32]}],
            ]
        },
    })
