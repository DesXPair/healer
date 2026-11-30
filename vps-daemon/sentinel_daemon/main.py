"""Backend FastAPI application for error monitoring and remediation."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
import datetime
import hmac
import json
import logging
from pathlib import Path
import time
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from starlette.middleware.base import BaseHTTPMiddleware

from sentinel_daemon import __version__
from sentinel_daemon.config import settings
from sentinel_daemon.database import (
    CapturedError,
    Project,
    ResearchDossier,
    get_session,
    init_db,
)
from sentinel_daemon.docker_observer import docker_observer_loop, record_captured_error
from sentinel_daemon.executor import (
    CONTAINER_ID_REGEX,
    execute_tier1_diagnostic,
    execute_tier2_docker_action,
    execute_tier3_custom_command,
)
from sentinel_daemon.hostinger_client import fetch_hostinger_vps_summary
from sentinel_daemon.normalizer import (
    compute_error_fingerprint,
    normalize_git_remote,
    strip_stack_trace_paths,
)
from sentinel_daemon.research_worker import research_queue, research_worker_loop
from sentinel_daemon.security import (
    AuthenticatedContext,
    authenticate_request,
    get_effective_client_ip,
    is_direct_loopback,
    is_global_lockdown_active,
    is_ip_blocked,
    load_blocked_ips_from_db,
    record_auth_failure,
    record_unauth_probe,
    require_scopes,
    try_authenticate_request,
)
from sentinel_daemon.telegram_bridge import (
    create_tma_jwt,
    process_telegram_webhook_update,
    require_tma_auth,
    verify_telegram_init_data,
)

logger = logging.getLogger("sentinel.main")
startup_time = datetime.datetime.now(datetime.timezone.utc)

# Background task handles
_bg_tasks: list[asyncio.Task] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager initializing DB and background observers."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger.info("Initializing SentinelHeal VPS Daemon v%s...", __version__)

    # 1. Initialize DB schema & load persisted brute-force IP bans
    await init_db()
    await load_blocked_ips_from_db()

    # 2. Start Docker observer
    t_observer = asyncio.create_task(docker_observer_loop(), name="docker_observer")
    _bg_tasks.append(t_observer)

    # 3. Start LLM research worker
    t_research = asyncio.create_task(research_worker_loop(), name="research_worker")
    _bg_tasks.append(t_research)

    # 4. Start Unix domain socket listener if enabled
    if settings.SENTINEL_ENABLE_SOCKET and hasattr(asyncio, "start_unix_server"):
        try:
            sock_path = settings.SENTINEL_SOCKET_PATH
            import os
            from pathlib import Path
            p_sock = Path(sock_path)
            p_sock.parent.mkdir(parents=True, exist_ok=True)
            if p_sock.exists():
                try:
                    p_sock.unlink()
                except Exception:
                    pass

            async def handle_uds_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
                try:
                    data = await reader.read(65536)
                    if data:
                        text = data.decode("utf-8", errors="replace").strip()
                        # Support HTTP POST or raw JSON
                        json_str = text
                        if "{" in text:
                            json_str = text[text.find("{") : text.rfind("}") + 1]
                        import json
                        payload_dict = json.loads(json_str)
                        clean_trace, detected_path, detected_line = strip_stack_trace_paths(payload_dict.get("stack_trace", ""))
                        norm_remote = normalize_git_remote(payload_dict.get("git_remote")) if payload_dict.get("git_remote") else None
                        await record_captured_error(
                            git_remote=norm_remote,
                            project_name=payload_dict.get("project_name") or (norm_remote.split("/")[-1] if norm_remote else None),
                            container_id="",
                            container_name=payload_dict.get("container_name") or "local-app",
                            exception_type=payload_dict.get("exception_type", "UnhandledException"),
                            message=payload_dict.get("message", "Error reported via Unix socket"),
                            stack_trace=clean_trace or payload_dict.get("stack_trace", ""),
                            repo_relative_path=payload_dict.get("repo_relative_path") or detected_path,
                            line_number=payload_dict.get("line_number") or detected_line,
                            host_metadata={"source": "unix_domain_socket", "metadata": payload_dict.get("metadata", {})},
                        )
                        writer.write(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\n\r\n{\"status\":\"queued\"}\n")
                        await writer.drain()
                except Exception as ex:
                    logger.debug("Unix socket client handling error: %s", ex)
                finally:
                    writer.close()

            server = await asyncio.start_unix_server(handle_uds_client, path=sock_path)
            # Ensure permissions allow local users/containers
            try:
                os.chmod(sock_path, 0o666)
            except Exception:
                pass
            logger.info("Unix domain socket ingestion active at %s", sock_path)
        except Exception as e:
            logger.warning("Could not bind Unix domain socket %s: %s", settings.SENTINEL_SOCKET_PATH, e)

    yield

    # Graceful shutdown
    logger.info("Shutting down SentinelHeal background tasks...")
    for t in _bg_tasks:
        t.cancel()
    await asyncio.gather(*_bg_tasks, return_exceptions=True)
    logger.info("SentinelHeal VPS Daemon shutdown complete.")


def _blank_unauth_response(
    request: Request,
    status_code: int = status.HTTP_401_UNAUTHORIZED,
    close_conn: bool = False,
) -> Response:
    """Returns a blank/empty response revealing zero service or version metadata."""
    headers = {"Cache-Control": "no-store"}
    if close_conn:
        headers["Connection"] = "close"

    accept = request.headers.get("accept", "").lower()
    if status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_404_NOT_FOUND) and "text/html" in accept:
        return Response(
            content="<!DOCTYPE html><html><head><title></title></head><body></body></html>",
            status_code=status_code,
            media_type="text/html",
            headers=headers,
        )
    return Response(content=b"", status_code=status_code, headers=headers)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Injects hardened security and Content Security Policy headers on every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://telegram.org; "
            "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            f"connect-src 'self' {settings.SENTINEL_PUBLIC_URL}; "
            "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org; "
            "object-src 'none'; "
            "base-uri 'self'"
        )
        return response


class BruteForceShieldMiddleware(BaseHTTPMiddleware):
    """Outermost IP-blocking & global brute-force circuit-breaker middleware.

    Stops accepting requests from banned IPs or during a brute-force lockdown
    before routing, JSON parsing, or cryptographic verification runs.
    """

    async def dispatch(self, request: Request, call_next):
        direct_loopback = is_direct_loopback(request)
        client_ip = get_effective_client_ip(request)

        if not direct_loopback:
            if is_global_lockdown_active() is not None:
                return Response(
                    content=b"",
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    headers={"Connection": "close", "Cache-Control": "no-store"},
                )
            if is_ip_blocked(client_ip) is not None:
                return Response(
                    content=b"",
                    status_code=status.HTTP_403_FORBIDDEN,
                    headers={"Connection": "close", "Cache-Control": "no-store"},
                )

        response = await call_next(request)

        if not direct_loopback and not getattr(request.state, "_auth_failure_recorded", False):
            if response.status_code == status.HTTP_404_NOT_FOUND:
                record_unauth_probe(client_ip, reason=f"404_probe:{request.url.path[:64]}")
            elif response.status_code == status.HTTP_401_UNAUTHORIZED:
                if request.url.path.startswith("/api/"):
                    record_auth_failure(client_ip, reason=f"unauth_api:{request.url.path[:64]}", is_external=True)
                else:
                    record_unauth_probe(client_ip, reason=f"unauth_probe:{request.url.path[:64]}")

        return response


_public_rate_buckets: Dict[str, List[float]] = defaultdict(list)


class PublicRateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window rate limiter on unauthenticated/public endpoints."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/v1/ingest") or path.startswith("/api/v1/tma") or path.startswith("/api/v1/telegram"):
            client_ip = get_effective_client_ip(request)
            now = time.monotonic()
            cutoff = now - 60.0
            bucket = [ts for ts in _public_rate_buckets[client_ip] if ts > cutoff]
            if len(bucket) >= settings.PUBLIC_RATE_LIMIT_PER_MIN:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded. Slow down requests."},
                )
            bucket.append(now)
            _public_rate_buckets[client_ip] = bucket
        return await call_next(request)


app = FastAPI(
    title="Service",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.exception_handler(404)
async def stealth_404_handler(request: Request, exc: HTTPException):
    """Prevents FastAPI JSON error disclosures on unauthenticated path probes."""
    if getattr(request.state, "_authenticated", False):
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": "Not found"})
    return _blank_unauth_response(request, status_code=status.HTTP_404_NOT_FOUND)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Sentinel-Timestamp",
        "X-Sentinel-Signature",
        "X-Sentinel-Ingest-Key",
        "X-Telegram-Bot-Api-Secret-Token",
    ],
)
app.add_middleware(PublicRateLimitMiddleware)
app.add_middleware(BruteForceShieldMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

# Resolve Telegram Mini App (TMA) static assets directory (served ONLY behind MCP auth)
def _resolve_tma_dir() -> Optional[Path]:
    candidates = [
        Path(__file__).resolve().parent.parent.parent / "tma-ui",
        Path("/app/tma-ui"),
        Path("/opt/sentinel-healer/tma-ui"),
    ]
    for candidate in candidates:
        if candidate.exists() and (candidate / "index.html").exists():
            return candidate
    return None


_TMA_DIR = _resolve_tma_dir()


# ---------------------------------------------------------
# Request & Response Schemas
# ---------------------------------------------------------

class IngestErrorRequest(BaseModel):
    exception_type: str = Field(..., max_length=128, description="Exception class or category, e.g. TypeError")
    message: str = Field(..., max_length=4096, description="Error message")
    stack_trace: str = Field(..., max_length=65536, description="Raw stack trace string")
    git_remote: Optional[str] = Field(None, max_length=256, description="Git remote URL if known")
    repo_relative_path: Optional[str] = Field(None, max_length=512, description="App relative file path")
    line_number: Optional[int] = Field(None, ge=0, le=1_000_000, description="Line number of exception")
    container_name: Optional[str] = Field(None, max_length=128, description="Container name or host service")
    environment: Optional[str] = Field("production", max_length=64, description="Environment identifier")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Arbitrary context")

    @field_validator("exception_type", "message", "stack_trace", mode="before")
    @classmethod
    def sanitize_null_bytes(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.replace("\x00", "")
        return v


class TmaAuthRequest(BaseModel):
    init_data: str = Field(..., min_length=1, max_length=8192, description="Raw Telegram.WebApp.initData string")


class TmaRestartRequest(BaseModel):
    container_name: str = Field(..., min_length=1, max_length=128, description="Docker container name or ID")


class BatchDossiersRequest(BaseModel):
    git_remotes: List[str] = Field(..., description="List of normalized git remote URLs to inspect")


class VerifyDeploymentRequest(BaseModel):
    git_remote: str = Field(..., description="Normalized Git remote URL")
    container_name: Optional[str] = Field(None, description="Specific container name or compose service")


class DockerActionRequest(BaseModel):
    action: str = Field(..., description="restart, compose_up, or compose_pull")
    target: str = Field(..., description="Container name or compose service")
    compose_file: Optional[str] = Field(None, description="Path to docker-compose.yaml on host")


class DiagnosticExecRequest(BaseModel):
    command: str = Field(..., description="Tier 1 diagnostic command name, e.g., docker_ps, uptime, df")
    target: Optional[str] = Field("", description="Command target, e.g., container_id or service")
    tail_lines: Optional[int] = Field(100, description="Log lines to tail if applicable")


class CustomExecRequest(BaseModel):
    binary: str = Field(..., description="Allowlisted binary name, e.g. npm, pytest, dotnet")
    args: List[str] = Field(default_factory=list, description="Arguments to pass to binary")
    cwd: str = Field(..., description="Target project working directory")


# ---------------------------------------------------------
# Health & Status Endpoints
# ---------------------------------------------------------

@app.get("/api/v1/health")
async def health_check(
    request: Request,
    db: AsyncSession = Depends(get_session),
):
    """Liveness check: allowed only for direct VPS loopback unless authorized via MCP key."""
    if settings.REQUIRE_HEALTH_AUTH or not is_direct_loopback(request):
        auth = await try_authenticate_request(request, db, required_scopes=["read"])
        if auth is None:
            return _blank_unauth_response(request, status.HTTP_401_UNAUTHORIZED)
    return {"status": "healthy"}


@app.get("/api/v1/health/details")
async def detailed_health_check(
    auth: AuthenticatedContext = Depends(require_scopes(["read"])),
):
    """Authenticated detailed telemetry for MCP and operators."""
    uptime_sec = int((datetime.datetime.now(datetime.timezone.utc) - startup_time).total_seconds())
    return {
        "status": "healthy",
        "version": __version__,
        "uptime_seconds": uptime_sec,
        "queue_depth": research_queue.qsize(),
        "docker_observer": settings.ENABLE_DOCKER_OBSERVER,
        "llm_provider": settings.LLM_PROVIDER,
        "llm_model": settings.LLM_MODEL,
    }


# ---------------------------------------------------------
# Ingestion Endpoint (SDKs / Local Ingest)
# ---------------------------------------------------------

@app.post("/api/v1/ingest", status_code=status.HTTP_202_ACCEPTED)
async def ingest_error(payload: IngestErrorRequest, request: Request):
    """Application error ingestion endpoint."""
    direct_loopback = is_direct_loopback(request)
    client_ip = get_effective_client_ip(request)

    if settings.REQUIRE_INGEST_AUTH or not direct_loopback:
        expected_ingest_key = (settings.SENTINEL_INGEST_KEY or "").strip()
        provided_ingest_key = request.headers.get("X-Sentinel-Ingest-Key", "").strip()
        if not expected_ingest_key:
            setattr(request.state, "_auth_failure_recorded", True)
            record_auth_failure(client_ip, reason="ingest_disabled", is_external=not direct_loopback)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden",
            )
        if not provided_ingest_key or not hmac.compare_digest(provided_ingest_key, expected_ingest_key):
            setattr(request.state, "_auth_failure_recorded", True)
            record_auth_failure(client_ip, reason="invalid_ingest_key", is_external=not direct_loopback)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized",
            )
    # Clean and normalize paths
    clean_trace, detected_path, detected_line = strip_stack_trace_paths(payload.stack_trace)
    rel_path = payload.repo_relative_path or detected_path
    line_num = payload.line_number or detected_line
    norm_remote = normalize_git_remote(payload.git_remote) if payload.git_remote else None

    host_meta = {
        "ingest_source": "application_sdk",
        "environment": payload.environment,
        "custom_metadata": payload.metadata or {},
    }

    try:
        error_id = await record_captured_error(
            git_remote=norm_remote,
            project_name=norm_remote.split("/")[-1] if norm_remote else None,
            container_id="",
            container_name=payload.container_name or "local-app",
            exception_type=payload.exception_type,
            message=payload.message,
            stack_trace=clean_trace,
            repo_relative_path=rel_path,
            line_number=line_num,
            host_metadata=host_meta,
        )
        return {
            "success": True,
            "error_id": error_id,
            "status": "queued_for_research",
        }
    except Exception as e:
        logger.error("Failed to ingest error: %s", e, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Ingestion failed: {str(e)}",
        )


# ---------------------------------------------------------
# Batch Dossiers & Error Retrieval (IDE MCP Bridge)
# ---------------------------------------------------------

@app.post("/api/v1/dossiers/batch")
async def get_batch_dossiers(
    payload: BatchDossiersRequest,
    auth: AuthenticatedContext = Depends(require_scopes(["read"])),
    db: AsyncSession = Depends(get_session),
):
    """Batch retrieves all pending errors and AI research dossiers for provided Git remotes.

    Designed for the local IDE MCP server to query all workspace projects in one call.
    """
    normalized_input_remotes = [normalize_git_remote(r) for r in payload.git_remotes if r]

    # Find matching projects for this tenant
    proj_stmt = (
        select(Project)
        .where(
            Project.tenant_id == auth.tenant_id,
            Project.git_remote.in_(normalized_input_remotes),
        )
        .options(selectinload(Project.errors).selectinload(CapturedError.dossier))
    )
    res = await db.execute(proj_stmt)
    projects = res.scalars().all()

    matched_remotes = {p.git_remote for p in projects}
    results = []

    for p in projects:
        # Include unresolved errors (new, analyzed, in_progress)
        active_errors = [e for e in p.errors if e.status in ("new", "analyzed", "in_progress")]
        for err in active_errors:
            dossier_data = None
            if err.dossier:
                dossier_data = {
                    "id": err.dossier.id,
                    "root_cause": err.dossier.root_cause,
                    "affected_files": err.dossier.affected_files,
                    "patch_plan": err.dossier.patch_plan,
                    "confidence_score": err.dossier.confidence_score,
                    "llm_model": err.dossier.llm_model,
                    "created_at": err.dossier.created_at.isoformat() if err.dossier.created_at else None,
                }

            results.append({
                "error_id": err.id,
                "project_name": p.project_name,
                "git_remote": p.git_remote,
                "fingerprint": err.fingerprint,
                "exception_type": err.exception_type,
                "message": err.message,
                "repo_relative_path": err.repo_relative_path,
                "line_number": err.line_number,
                "container_name": err.container_name,
                "status": err.status,
                "occurrence_count": err.occurrence_count,
                "first_seen_at": err.first_seen_at.isoformat() if err.first_seen_at else None,
                "last_seen_at": err.last_seen_at.isoformat() if err.last_seen_at else None,
                "host_metadata": err.host_metadata,
                "dossier": dossier_data,
            })

    return {
        "scanned_remotes_count": len(normalized_input_remotes),
        "matched_projects_count": len(matched_remotes),
        "active_errors_count": len(results),
        "errors": results,
    }


@app.get("/api/v1/dossiers/{error_id}")
async def get_single_dossier(
    error_id: str,
    auth: AuthenticatedContext = Depends(require_scopes(["read"])),
    db: AsyncSession = Depends(get_session),
):
    """Retrieves full details and AI research dossier for a specific error ID."""
    stmt = (
        select(CapturedError)
        .where(CapturedError.id == error_id, CapturedError.tenant_id == auth.tenant_id)
        .options(selectinload(CapturedError.dossier), selectinload(CapturedError.project))
    )
    res = await db.execute(stmt)
    err = res.scalar_one_or_none()
    if not err:
        raise HTTPException(status_code=404, detail="Error record not found")

    dossier_data = None
    if err.dossier:
        dossier_data = {
            "root_cause": err.dossier.root_cause,
            "affected_files": err.dossier.affected_files,
            "patch_plan": err.dossier.patch_plan,
            "confidence_score": err.dossier.confidence_score,
            "llm_model": err.dossier.llm_model,
        }

    return {
        "error_id": err.id,
        "project": err.project.git_remote if err.project else None,
        "exception_type": err.exception_type,
        "message": err.message,
        "stack_trace": err.stack_trace,
        "repo_relative_path": err.repo_relative_path,
        "line_number": err.line_number,
        "container_name": err.container_name,
        "status": err.status,
        "occurrence_count": err.occurrence_count,
        "dossier": dossier_data,
    }


@app.post("/api/v1/errors/{error_id}/resolve")
async def resolve_error(
    error_id: str,
    auth: AuthenticatedContext = Depends(require_scopes(["heal"])),
    db: AsyncSession = Depends(get_session),
):
    """Marks a captured error as resolved."""
    stmt = (
        update(CapturedError)
        .where(CapturedError.id == error_id, CapturedError.tenant_id == auth.tenant_id)
        .values(status="resolved")
    )
    res = await db.execute(stmt)
    await db.commit()
    if res.rowcount == 0:
        raise HTTPException(status_code=404, detail="Error not found")

    return {"success": True, "error_id": error_id, "status": "resolved"}


# ---------------------------------------------------------
# Deployment Verification & Scoped Remote Execution
# ---------------------------------------------------------

@app.post("/api/v1/deploy/verify")
async def verify_deployment(
    payload: VerifyDeploymentRequest,
    auth: AuthenticatedContext = Depends(require_scopes(["read"])),
    db: AsyncSession = Depends(get_session),
):
    """Verifies live Docker container status and recent logs matching a Git remote.

    Used by the IDE after code patching and git push to confirm the new container is healthy.
    """
    norm_remote = normalize_git_remote(payload.git_remote)

    # Find project
    p_stmt = select(Project).where(Project.tenant_id == auth.tenant_id, Project.git_remote == norm_remote)
    res = await db.execute(p_stmt)
    proj = res.scalar_one_or_none()

    # Query docker ps
    ps_result = await execute_tier1_diagnostic(
        command_name="docker_ps",
        tenant_id=auth.tenant_id,
        key_id=auth.key.id,
    )

    matched_containers = []
    if ps_result.success and ps_result.stdout:
        for line in ps_result.stdout.splitlines():
            line_str = line.strip()
            if not line_str:
                continue
            # Docker json format output
            try:
                import json
                c_info = json.loads(line_str)
                c_name = c_info.get("Names", "")
                # Check if target matches container name or project name
                if payload.container_name and payload.container_name in c_name:
                    matched_containers.append(c_info)
                elif proj and proj.project_name.lower() in c_name.lower():
                    matched_containers.append(c_info)
                elif norm_remote.split("/")[-1].lower() in c_name.lower():
                    matched_containers.append(c_info)
            except Exception:
                pass

    recent_logs = ""
    container_id = None
    container_status = "not_found"

    if matched_containers:
        target_c = matched_containers[0]
        container_id = target_c.get("ID") or target_c.get("Names")
        container_status = target_c.get("Status", "running")

        # Tail recent logs
        logs_res = await execute_tier1_diagnostic(
            command_name="docker_logs",
            target=container_id,
            tail_lines=25,
            tenant_id=auth.tenant_id,
            key_id=auth.key.id,
        )
        recent_logs = logs_res.stdout + ("\n" + logs_res.stderr if logs_res.stderr else "")

    healthy = (
        len(matched_containers) > 0
        and "restarting" not in container_status.lower()
        and "exited" not in container_status.lower()
    )

    return {
        "git_remote": norm_remote,
        "healthy": healthy,
        "container_status": container_status,
        "matched_containers": matched_containers,
        "recent_logs": recent_logs,
    }


@app.post("/api/v1/docker/action")
async def trigger_docker_action(
    payload: DockerActionRequest,
    auth: AuthenticatedContext = Depends(require_scopes(["docker:manage"])),
):
    """Executes a Tier 2 Docker operation (restart, compose up, compose pull)."""
    result = await execute_tier2_docker_action(
        action=payload.action,
        target=payload.target,
        compose_file=payload.compose_file,
        tenant_id=auth.tenant_id,
        key_id=auth.key.id,
    )
    if not result.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": result.error_message or "Docker action failed",
                "stderr": result.stderr,
                "exit_code": result.exit_code,
            },
        )
    return result.model_dump()


@app.post("/api/v1/diagnostics/exec")
async def run_diagnostic_command(
    payload: DiagnosticExecRequest,
    auth: AuthenticatedContext = Depends(require_scopes(["read"])),
):
    """Executes a Tier 1 read-only diagnostic command (docker ps, uptime, free, df, etc.)."""
    result = await execute_tier1_diagnostic(
        command_name=payload.command,
        target=payload.target or "",
        tail_lines=payload.tail_lines or 100,
        tenant_id=auth.tenant_id,
        key_id=auth.key.id,
    )
    if not result.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": result.error_message or "Diagnostic execution failed",
                "stderr": result.stderr,
                "exit_code": result.exit_code,
            },
        )
    return result.model_dump()


@app.post("/api/v1/exec/custom")
async def run_custom_command(
    payload: CustomExecRequest,
    auth: AuthenticatedContext = Depends(require_scopes(["exec:allowlisted"])),
):
    """Executes a Tier 3 allowlisted binary command within a project directory."""
    result = await execute_tier3_custom_command(
        binary=payload.binary,
        args=payload.args,
        cwd=payload.cwd,
        tenant_id=auth.tenant_id,
        key_id=auth.key.id,
    )
    if not result.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": result.error_message or "Execution failed",
                "stderr": result.stderr,
                "exit_code": result.exit_code,
            },
        )
    return result.model_dump()


# ---------------------------------------------------------
# Hostinger VPS Telemetry Route (MCP / Authenticated)
# ---------------------------------------------------------

@app.get("/api/v1/vps/hostinger-status")
async def get_hostinger_status(
    auth: AuthenticatedContext = Depends(require_scopes(["read"])),
):
    """Returns Hostinger VPS details and metrics if HOSTINGER_API_TOKEN is configured."""
    try:
        return await fetch_hostinger_vps_summary()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Hostinger API telemetry error: {exc}",
        )


# ---------------------------------------------------------
# Telegram Mini App (TMA) UI & Authenticated Control Routes
# ---------------------------------------------------------

@app.get("/", include_in_schema=False)
@app.get("/tma", include_in_schema=False)
async def serve_tma_ui(
    request: Request,
    db: AsyncSession = Depends(get_session),
):
    """Serves a completely blank 401 response unless authenticated via MCP authorization key."""
    auth = await try_authenticate_request(request, db, required_scopes=["read"])
    if auth is None:
        return _blank_unauth_response(request, status.HTTP_401_UNAUTHORIZED)
    if _TMA_DIR is None:
        return {"status": "authenticated"}
    return FileResponse(str(_TMA_DIR / "index.html"))


@app.get("/tma-static/{asset_path:path}", include_in_schema=False)
async def serve_tma_asset(
    asset_path: str,
    request: Request,
    db: AsyncSession = Depends(get_session),
):
    """Serves UI static files ONLY when authenticated with a valid MCP authorization key."""
    auth = await try_authenticate_request(request, db, required_scopes=["read"])
    if auth is None:
        return _blank_unauth_response(request, status.HTTP_401_UNAUTHORIZED)
    if _TMA_DIR is None:
        return _blank_unauth_response(request, status.HTTP_404_NOT_FOUND)
    base_dir = _TMA_DIR.resolve()
    target = (base_dir / asset_path.lstrip("/")).resolve()
    if not target.is_relative_to(base_dir) or not target.is_file():
        return _blank_unauth_response(request, status.HTTP_404_NOT_FOUND)
    return FileResponse(str(target))


@app.post("/api/v1/telegram/webhook")
async def telegram_webhook(request: Request):
    """Receives Telegram Bot API updates (commands + Inline Mode queries)."""
    configured_secret = (settings.TELEGRAM_WEBHOOK_SECRET or "").strip()
    if not configured_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service unavailable",
        )
    header_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(header_secret, configured_secret):
        setattr(request.state, "_auth_failure_recorded", True)
        record_auth_failure(
            get_effective_client_ip(request),
            reason="invalid_webhook_secret",
            is_external=not is_direct_loopback(request),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden",
        )

    try:
        update_data = await request.json()
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid payload")

    result = await process_telegram_webhook_update(update_data)
    return {"ok": True, **result}


@app.post("/api/v1/tma/auth")
async def tma_authenticate(payload: TmaAuthRequest, request: Request):
    """Verifies Telegram WebApp.initData via HMAC-SHA256 and returns a short-lived JWT."""
    client_ip = get_effective_client_ip(request)
    is_external = not is_direct_loopback(request)
    try:
        verified = verify_telegram_init_data(payload.init_data)
        token = create_tma_jwt(verified.get("user", {}))
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": settings.JWT_TTL_SECONDS,
            "user": verified.get("user", {}),
            "start_param": verified.get("start_param", ""),
        }
    except PermissionError as exc:
        logger.warning("TMA auth forbidden from %s: %s", client_ip, exc)
        setattr(request.state, "_auth_failure_recorded", True)
        record_auth_failure(client_ip, reason="tma_forbidden", is_external=is_external)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
    except ValueError as exc:
        logger.warning("TMA auth failed from %s: %s", client_ip, exc)
        setattr(request.state, "_auth_failure_recorded", True)
        record_auth_failure(client_ip, reason="tma_invalid_init_data", is_external=is_external)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    except RuntimeError as exc:
        logger.warning("TMA auth unavailable: %s", exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Service unavailable")


@app.get("/api/v1/tma/dashboard")
async def tma_dashboard(
    tma_user: Dict[str, Any] = Depends(require_tma_auth),
    db: AsyncSession = Depends(get_session),
):
    """Returns active errors, dossiers, Docker containers, Hostinger telemetry, and audit trail for TMA."""
    err_stmt = (
        select(CapturedError)
        .where(CapturedError.status.in_(["new", "analyzed", "in_progress"]))
        .options(selectinload(CapturedError.dossier), selectinload(CapturedError.project))
        .order_by(CapturedError.last_seen_at.desc())
        .limit(50)
    )
    res = await db.execute(err_stmt)
    errors = res.scalars().all()

    serialized_errors = []
    for err in errors:
        dossier_data = None
        if err.dossier:
            dossier_data = {
                "root_cause": err.dossier.root_cause,
                "affected_files": err.dossier.affected_files,
                "patch_plan": err.dossier.patch_plan,
                "confidence_score": err.dossier.confidence_score,
                "llm_model": err.dossier.llm_model,
            }
        serialized_errors.append({
            "error_id": err.id,
            "project_name": err.project.project_name if err.project else "unknown",
            "git_remote": err.project.git_remote if err.project else None,
            "exception_type": err.exception_type,
            "message": err.message,
            "repo_relative_path": err.repo_relative_path,
            "line_number": err.line_number,
            "container_name": err.container_name,
            "status": err.status,
            "occurrence_count": err.occurrence_count,
            "dossier": dossier_data,
        })

    # Read-only Tier 1 container listing
    containers: List[Dict[str, Any]] = []
    ps_res = await execute_tier1_diagnostic(
        command_name="docker_ps",
        tenant_id="tma",
        key_id=f"tma:{tma_user.get('sub')}",
    )
    if ps_res.success and ps_res.stdout:
        for line in ps_res.stdout.splitlines():
            s = line.strip()
            if s:
                try:
                    containers.append(json.loads(s))
                except Exception:
                    pass

    # Recent audit entries
    audit_entries: List[Dict[str, Any]] = []
    audit_file = Path(settings.AUDIT_LOG_FILE)
    if audit_file.exists():
        try:
            lines = audit_file.read_text(encoding="utf-8", errors="replace").splitlines()
            for l in reversed(lines[-20:]):
                if l.strip():
                    audit_entries.append(json.loads(l))
        except Exception:
            pass

    hostinger_summary: Dict[str, Any] = {}
    try:
        hostinger_summary = await fetch_hostinger_vps_summary()
    except Exception as exc:
        hostinger_summary = {"configured": True, "error": str(exc)}

    uptime_sec = int((datetime.datetime.now(datetime.timezone.utc) - startup_time).total_seconds())
    return {
        "errors": serialized_errors,
        "containers": containers,
        "audit_logs": audit_entries,
        "hostinger": hostinger_summary,
        "health": {
            "status": "healthy",
            "version": __version__,
            "uptime_seconds": uptime_sec,
            "queue_depth": research_queue.qsize(),
        },
    }


@app.post("/api/v1/tma/errors/{error_id}/resolve")
async def tma_resolve_error(
    error_id: str,
    tma_user: Dict[str, Any] = Depends(require_tma_auth),
    db: AsyncSession = Depends(get_session),
):
    """Marks an error resolved from the authenticated Telegram Mini App."""
    stmt = (
        update(CapturedError)
        .where(CapturedError.id == error_id)
        .values(status="resolved")
    )
    res = await db.execute(stmt)
    await db.commit()
    if res.rowcount == 0:
        raise HTTPException(status_code=404, detail="Error not found")
    return {"success": True, "error_id": error_id, "status": "resolved"}


@app.post("/api/v1/tma/docker/restart")
async def tma_restart_container(
    payload: TmaRestartRequest,
    tma_user: Dict[str, Any] = Depends(require_tma_auth),
):
    """Executes a validated Tier 2 container restart from the authenticated Telegram Mini App."""
    clean_target = payload.container_name.strip().lstrip("/")
    if not CONTAINER_ID_REGEX.match(clean_target):
        raise HTTPException(status_code=400, detail="Invalid container identifier.")

    result = await execute_tier2_docker_action(
        action="restart",
        target=clean_target,
        tenant_id="tma",
        key_id=f"tma:{tma_user.get('sub')}",
    )
    if not result.success:
        raise HTTPException(status_code=400, detail=result.stderr or result.error_message or "Restart failed")
    return result.model_dump()
