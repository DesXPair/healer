"""Passive Docker Engine Event Listener & Container Log Observer.

Monitors Docker events (die, oom, unhealthy) via /var/run/docker.sock,
maps containers to Git remotes via labels or .git metadata, extracts stack traces,
records errors, and queues them for AI research.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
from pathlib import Path
import re
import threading
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_daemon.config import settings
from sentinel_daemon.database import CapturedError, Project, Tenant, get_sessionmaker
from sentinel_daemon.normalizer import (
    compute_error_fingerprint,
    normalize_git_remote,
    strip_stack_trace_paths,
)
from sentinel_daemon.research_worker import research_queue

logger = logging.getLogger("sentinel.observer")

# Common regex patterns to detect error lines in container logs
EXCEPTION_LINE_REGEX = re.compile(
    r"(?:Exception|Error|FATAL|PANIC|Traceback|ReferenceError|TypeError|SyntaxError|NullReferenceException|RuntimeError):",
    re.IGNORECASE,
)


def extract_git_remote_from_path(repo_dir: str) -> Optional[str]:
    """Reads .git/config on host to extract remote URL."""
    try:
        git_config = Path(repo_dir) / ".git" / "config"
        if not git_config.exists():
            return None
        content = git_config.read_text(encoding="utf-8", errors="replace")
        for line in content.splitlines():
            line_str = line.strip()
            if line_str.startswith("url ="):
                raw_url = line_str.split("=", 1)[1].strip()
                return normalize_git_remote(raw_url)
    except Exception as e:
        logger.debug("Failed reading .git/config in %s: %s", repo_dir, e)
    return None


def extract_dokploy_metadata(labels: Dict[str, str]) -> Dict[str, Any]:
    """Extracts Dokploy, Docker Swarm, and Traefik routing metadata from container labels."""
    traefik_hosts: list[str] = []
    for k, v in (labels or {}).items():
        if k.startswith("traefik.http.routers.") and k.endswith(".rule") and "Host(" in v:
            matches = re.findall(r"Host\([`'\"]?([^`'\")]+)[`'\"]?\)", v)
            traefik_hosts.extend(matches)

    return {
        "dokploy_managed": bool(
            labels.get("com.docker.swarm.service.name")
            or labels.get("com.docker.compose.project")
            or traefik_hosts
        ),
        "swarm_service": labels.get("com.docker.swarm.service.name"),
        "compose_service": labels.get("com.docker.compose.service"),
        "traefik_hosts": sorted(set(traefik_hosts)),
    }


def resolve_container_git_remote(container_attrs: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Inspects container labels and mounts to determine Git remote, compose file, and host path.

    Supports OCI labels, Docker Compose, and Dokploy working directories.

    Returns:
        (git_remote, compose_working_dir, project_name)
    """
    config = container_attrs.get("Config", {})
    labels: Dict[str, str] = config.get("Labels", {}) or {}

    # Check common OCI, Compose, and Dokploy labels
    remote_candidate = (
        labels.get("org.opencontainers.image.source")
        or labels.get("org.label-schema.vcs-url")
        or labels.get("vcs-url")
        or labels.get("com.dokploy.git.remote")
    )

    compose_dir = (
        labels.get("com.docker.compose.project.working_dir")
        or labels.get("com.docker.compose.project.config_files")
    )
    project_name = (
        labels.get("com.docker.compose.project")
        or labels.get("com.docker.swarm.service.name")
        or labels.get("com.docker.compose.service")
        or container_attrs.get("Name", "").lstrip("/")
    )

    # If compose directory is on host, check .git/config
    if compose_dir:
        p = Path(compose_dir)
        if p.is_file():
            p = p.parent
        dir_remote = extract_git_remote_from_path(str(p))
        if dir_remote:
            remote_candidate = dir_remote

    # Check mounts if not yet found
    if not remote_candidate:
        mounts = container_attrs.get("Mounts", [])
        for m in mounts:
            source = m.get("Source")
            if source:
                m_remote = extract_git_remote_from_path(source)
                if m_remote:
                    remote_candidate = m_remote
                    compose_dir = source
                    break

    normalized = normalize_git_remote(remote_candidate) if remote_candidate else None
    return normalized, compose_dir, project_name


def parse_error_from_logs(log_text: str) -> Tuple[str, str, str, Optional[str], Optional[int]]:
    """Analyzes tail logs to locate exception type, message, stack trace, and relative path.

    Returns:
        (exception_type, message, stack_trace, repo_relative_path, line_number)
    """
    cleaned_trace, rel_path, line_num = strip_stack_trace_paths(log_text)

    # Locate the most prominent exception line
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    matched_type = "ContainerCrashError"
    matched_msg = "Container terminated with error logs"

    for line in reversed(lines):
        if EXCEPTION_LINE_REGEX.search(line):
            parts = line.split(":", 1)
            matched_type = parts[0].strip()
            matched_msg = parts[1].strip() if len(parts) > 1 else line
            break

    # If nothing matched but exit code or crash occurred, use last 5 lines as message
    if matched_type == "ContainerCrashError" and lines:
        matched_msg = " | ".join(lines[-3:])

    return matched_type, matched_msg, log_text, rel_path, line_num


async def record_captured_error(
    git_remote: Optional[str],
    project_name: Optional[str],
    container_id: str,
    container_name: str,
    exception_type: str,
    message: str,
    stack_trace: str,
    repo_relative_path: Optional[str],
    line_number: Optional[int],
    host_metadata: Dict[str, Any],
) -> str:
    """Inserts or increments an error in the database and queues it for research."""
    session_factory = get_sessionmaker()

    fingerprint = compute_error_fingerprint(
        exception_type=exception_type,
        repo_relative_path=repo_relative_path,
        line_number=line_number,
        message=message,
    )

    async with session_factory() as session:
        # Default tenant
        tenant_stmt = select(Tenant).where(Tenant.name == "default")
        t_res = await session.execute(tenant_stmt)
        tenant = t_res.scalar_one_or_none()
        tenant_id = tenant.id if tenant else "default"

        project_id: Optional[str] = None
        if git_remote:
            proj_stmt = select(Project).where(
                Project.tenant_id == tenant_id, Project.git_remote == git_remote
            )
            p_res = await session.execute(proj_stmt)
            proj = p_res.scalar_one_or_none()
            if not proj:
                proj = Project(
                    tenant_id=tenant_id,
                    git_remote=git_remote,
                    project_name=project_name or git_remote.split("/")[-1],
                    host_repo_path=host_metadata.get("compose_dir"),
                )
                session.add(proj)
                await session.flush()
            project_id = proj.id

        # Check for existing error with same fingerprint
        err_stmt = select(CapturedError).where(
            CapturedError.tenant_id == tenant_id,
            CapturedError.fingerprint == fingerprint,
        )
        e_res = await session.execute(err_stmt)
        existing_err = e_res.scalar_one_or_none()

        now = datetime.datetime.now(datetime.timezone.utc)
        if existing_err:
            existing_err.occurrence_count += 1
            existing_err.last_seen_at = now
            existing_err.container_id = container_id
            existing_err.container_name = container_name
            existing_err.host_metadata = host_metadata
            error_id = existing_err.id
            logger.info(
                "Updated recurring error %s (fingerprint %s, count %d)",
                error_id,
                fingerprint[:8],
                existing_err.occurrence_count,
            )
        else:
            new_err = CapturedError(
                tenant_id=tenant_id,
                project_id=project_id,
                fingerprint=fingerprint,
                exception_type=exception_type,
                message=message,
                stack_trace=stack_trace,
                repo_relative_path=repo_relative_path,
                line_number=line_number,
                container_id=container_id,
                container_name=container_name,
                status="new",
                first_seen_at=now,
                last_seen_at=now,
                occurrence_count=1,
            )
            new_err.host_metadata = host_metadata
            session.add(new_err)
            await session.flush()
            error_id = new_err.id
            logger.info(
                "Captured new error %s (type: %s, file: %s:%s)",
                error_id,
                exception_type,
                repo_relative_path,
                line_number,
            )

        await session.commit()

        # Enqueue for background AI research
        await research_queue.put(error_id)
        return error_id


def sync_inspect_and_read_logs(client: Any, container_id: str, tail: int = 80) -> Tuple[Dict[str, Any], str]:
    """Synchronous docker call intended to run in a threadpool."""
    try:
        container = client.containers.get(container_id)
        attrs = container.attrs
        logs_bytes = container.logs(stdout=True, stderr=True, tail=tail)
        logs_str = logs_bytes.decode("utf-8", errors="replace")
        return attrs, logs_str
    except Exception as e:
        logger.debug("Failed inspecting or getting logs for container %s: %s", container_id, e)
        return {}, ""


async def handle_docker_event(client: Any, event_dict: Dict[str, Any]) -> None:
    """Processes a single Docker event of interest."""
    status = event_dict.get("status")
    action = event_dict.get("Action", status)
    actor = event_dict.get("Actor", {})
    container_id = actor.get("ID", "")[:12]
    attributes = actor.get("Attributes", {})
    container_name = attributes.get("name", container_id)

    # We monitor crash/unhealthy/die events
    if action in ("die", "oom", "health_status: unhealthy"):
        exit_code = attributes.get("exitCode", "unknown")
        # Exit code 0 is a graceful intentional stop; skip non-errors unless unhealthy
        if action == "die" and str(exit_code) == "0":
            return

        logger.warning(
            "Docker event observed: %s on container %s (%s, exitCode=%s)",
            action,
            container_name,
            container_id,
            exit_code,
        )

        # Run inspect & log tailing in worker thread to avoid blocking asyncio event loop
        loop = asyncio.get_running_loop()
        attrs, logs = await loop.run_in_executor(
            None, sync_inspect_and_read_logs, client, actor.get("ID", container_id)
        )

        git_remote, compose_dir, proj_name = resolve_container_git_remote(attrs)
        exc_type, exc_msg, stack_trace, rel_path, line_num = parse_error_from_logs(logs)
        labels = attrs.get("Config", {}).get("Labels", {}) or {}
        dokploy_meta = extract_dokploy_metadata(labels)

        if action == "oom":
            exc_type = "OutOfMemoryError (OOMKilled)"
            exc_msg = f"Container {container_name} killed by Linux host Out-Of-Memory killer"

        host_meta = {
            "docker_event": action,
            "exit_code": exit_code,
            "container_image": attributes.get("image", ""),
            "compose_dir": compose_dir,
            "project_name": proj_name,
            "dokploy": dokploy_meta,
        }

        await record_captured_error(
            git_remote=git_remote,
            project_name=proj_name,
            container_id=container_id,
            container_name=container_name,
            exception_type=exc_type,
            message=exc_msg,
            stack_trace=stack_trace,
            repo_relative_path=rel_path,
            line_number=line_num,
            host_metadata=host_meta,
        )


async def docker_observer_loop() -> None:
    """Continuous background loop observing Docker events via Unix domain socket."""
    if not settings.ENABLE_DOCKER_OBSERVER:
        logger.info("Docker observer is disabled in config.")
        return

    sock_path = Path(settings.DOCKER_SOCKET_PATH)
    logger.info("Starting Docker Observer on %s", sock_path)

    while True:
        stop_flag = threading.Event()
        client = None
        try:
            if not sock_path.exists():
                logger.warning("Docker socket %s not found. Sleeping 15s before retry...", sock_path)
                await asyncio.sleep(15)
                continue

            import docker  # lazy import
            client = docker.DockerClient(base_url=f"unix://{sock_path}")

            # Verify connection without blocking event loop
            await asyncio.to_thread(client.ping)
            logger.info("Connected to Docker Engine successfully. Listening for container events...")

            loop = asyncio.get_running_loop()
            event_queue: asyncio.Queue[Optional[Dict[str, Any]]] = asyncio.Queue(maxsize=500)

            def _stream_docker_events() -> None:
                try:
                    for event in client.events(decode=True):
                        if stop_flag.is_set():
                            break
                        if event.get("Type") == "container":
                            try:
                                loop.call_soon_threadsafe(event_queue.put_nowait, event)
                            except Exception:
                                pass
                except Exception as stream_err:
                    logger.warning("Docker event stream closed: %s", stream_err)
                finally:
                    try:
                        loop.call_soon_threadsafe(event_queue.put_nowait, None)
                    except Exception:
                        pass

            worker_thread = threading.Thread(
                target=_stream_docker_events,
                name="docker-event-stream",
                daemon=True,
            )
            worker_thread.start()

            while True:
                event = await event_queue.get()
                if event is None:
                    break
                await handle_docker_event(client, event)

        except asyncio.CancelledError:
            logger.info("Docker observer loop cancelled.")
            stop_flag.set()
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            break
        except Exception as e:
            logger.warning("Docker observer encountered error: %s. Reconnecting in 10s...", e)
            stop_flag.set()
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            await asyncio.sleep(10)
