"""SentinelHeal Zero-Dependency Exception Interceptor for Python FastAPI & Starlette.

Usage:
    from fastapi import FastAPI
    from sentinel_hook import add_sentinel_interceptor

    app = FastAPI()
    add_sentinel_interceptor(app, git_remote="github.com/my-org/backend-service")
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import traceback
from typing import Any, Callable, Dict, Optional
import urllib.request
import urllib.error

# Sensitive headers to strip from crash reports
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}


def report_exception_to_sentinel(
    exc: Exception,
    git_remote: Optional[str] = None,
    container_name: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    """Synchronous or threadpool-safe fire-and-forget exception dispatcher."""
    try:
        sentinel_url = os.getenv("SENTINEL_VPS_URL", "http://127.0.0.1:49210").rstrip("/")
        socket_path = os.getenv("SENTINEL_SOCKET_PATH", "/run/sentinel-healer/ingest.sock")

        exc_type = type(exc).__name__
        msg = str(exc)
        tb_lines = traceback.format_exception(type(exc), exc, exc.__traceback__)
        full_tb = "".join(tb_lines)

        payload = {
            "exception_type": exc_type,
            "message": msg,
            "stack_trace": full_tb,
            "git_remote": git_remote,
            "container_name": container_name or os.getenv("HOSTNAME", "fastapi-service"),
            "environment": os.getenv("ENV", os.getenv("ENVIRONMENT", "production")),
            "metadata": metadata or {},
        }
        body_bytes = json.dumps(payload).encode("utf-8")

        # 1. Try Unix domain socket first
        if socket_path and Path(socket_path).exists():
            import socket

            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(2.0)
                    s.connect(socket_path)
                    s.sendall(body_bytes)
                return
            except Exception:
                pass  # Fallback to HTTP

        # 2. HTTP loopback fallback
        target_url = f"{sentinel_url}/api/v1/ingest"
        req_headers = {"Content-Type": "application/json"}
        ingest_key = os.getenv("SENTINEL_INGEST_KEY", "").strip()
        if ingest_key:
            req_headers["X-Sentinel-Ingest-Key"] = ingest_key
        req = urllib.request.Request(
            target_url,
            data=body_bytes,
            headers=req_headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as _:
            pass
    except Exception:
        # Never crash the main application if telemetry fails
        pass


def add_sentinel_interceptor(app: Any, git_remote: Optional[str] = None) -> None:
    """Attaches global exception handling middleware to a FastAPI/Starlette application."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import Response

    class SentinelMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next: Callable) -> Response:
            try:
                return await call_next(request)
            except Exception as exc:
                # Sanitize headers
                clean_headers = {
                    k: v
                    for k, v in request.headers.items()
                    if k.lower() not in SENSITIVE_HEADERS
                }

                meta = {
                    "http_method": request.method,
                    "url": str(request.url),
                    "client_host": request.client.host if request.client else "unknown",
                    "headers": clean_headers,
                }

                # Dispatch reporting in background task
                asyncio.create_task(
                    asyncio.to_thread(
                        report_exception_to_sentinel,
                        exc=exc,
                        git_remote=git_remote,
                        metadata=meta,
                    )
                )
                # Re-raise so FastAPI's normal 500 handler handles response
                raise exc

    app.add_middleware(SentinelMiddleware)
    print(f"[SentinelHeal] FastAPI exception interceptor registered for remote: {git_remote}")
