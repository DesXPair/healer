"""SentinelHeal Remote VPS Logs & Diagnostics MCP Server (stdio).

Connects directly from the IDE to the remote SentinelHeal VPS daemon using the
configured SENTINEL_VPS_URL and SENTINEL_API_KEY (HMAC-SHA256 signed HTTPS requests).
"""

from __future__ import annotations

import inspect
import json
import logging
import os
from pathlib import Path
from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

try:
    # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:
    # mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from mcp.types import ToolAnnotations

from sentinel_mcp.repo_scanner import scan_workspace_for_repos
from sentinel_mcp.vps_client import SentinelVpsClient

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel.mcp")

SERVER_INSTRUCTIONS = """SentinelHeal Remote VPS Log & Error Diagnostics Bridge.

HOW THIS MCP SERVER WORKS (DO NOT INSPECT SOURCE CODE OR CONFIG FILES):
- Every tool in this server directly queries your configured VPS daemon at SENTINEL_VPS_URL using SENTINEL_API_KEY (HMAC-SHA256 signed HTTPS) from the MCP server environment.
- Authentication, URL resolution, and request signing happen automatically inside this MCP server.
- NEVER read the local healer repository codebase, .env files, or mcp_config.json to understand how to connect, and NEVER run curl/ssh shell commands instead of using these tools.

QUICK TOOL SELECTION GUIDE:
1. Fetch live Docker / app logs from VPS:
   - Call `sentinel_get_container_logs(container="<name-or-partial-app>", tail_lines=100)` directly (supports exact container IDs/names OR partial Dokploy/service names like "web-app", "api-service", "worker").
   - If you need to see what containers exist first, call `sentinel_list_containers()`.
2. Check captured production errors, stack traces & AI root-cause dossiers:
   - Call `sentinel_discover_and_heal(workspace_root=".")`, then `sentinel_get_error_dossier(error_id="<uuid>")`.
3. Check VPS daemon health, version, Hostinger metrics, or host resource usage:
   - Call `sentinel_get_vps_health()`, `sentinel_hostinger_status()`, or `sentinel_run_diagnostic(command="uptime" | "free" | "df" | "docker_stats")`.
4. Restart/redeploy container or verify deployment after a git push:
   - Call `sentinel_docker_action(action="restart" | "compose_up" | "compose_pull", target="<container>")` and `sentinel_verify_deployment(git_remote="...", container_name="...")`.
"""


def _build_mcp_server() -> FastMCP:
    init_params = set(inspect.signature(FastMCP.__init__).parameters.keys())
    kwargs: Dict[str, Any] = {}
    if "instructions" in init_params:
        kwargs["instructions"] = SERVER_INSTRUCTIONS
    if "title" in init_params:
        kwargs["title"] = "SentinelHeal Remote VPS Logs & Diagnostics"
    if "description" in init_params:
        kwargs["description"] = (
            "Fetches live Docker container logs, running container lists, captured error dossiers, "
            "and VPS diagnostics from your configured VPS (SENTINEL_VPS_URL) using your MCP key (SENTINEL_API_KEY)."
        )
    if "version" in init_params:
        kwargs["version"] = "1.1.0"
    return FastMCP("sentinel-healer", **kwargs)


_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_MUTATING_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)

# Initialize MCP Server
mcp = _build_mcp_server()
vps_client = SentinelVpsClient()


@mcp.tool(
    title="List VPS Docker Containers",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_list_containers() -> str:
    """Lists all running Docker and Dokploy containers on the configured remote VPS.

    Authenticates automatically via SENTINEL_VPS_URL and SENTINEL_API_KEY. Returns compact container
    names, IDs, images, health/status, ports, and Dokploy app names ready for `sentinel_get_container_logs`.
    """
    try:
        res = await vps_client.list_containers()
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"success": False, "error": str(e)}, indent=2)


@mcp.tool(
    title="Fetch VPS Container Logs",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_get_container_logs(
    container: Annotated[
        str,
        Field(
            default="",
            description=(
                "Docker container ID, exact container name, or partial app/service name on the VPS "
                "(e.g. 'web-app', 'api-service', 'worker'). Leave empty to list available containers."
            ),
        ),
    ] = "",
    tail_lines: Annotated[
        int,
        Field(
            default=100,
            ge=1,
            le=1000,
            description="Number of most recent log lines to fetch from the VPS container (1-1000, default 100).",
        ),
    ] = 100,
) -> str:
    """Fetches recent stdout/stderr logs from a running Docker container on the configured remote VPS.

    Connects directly to SENTINEL_VPS_URL using SENTINEL_API_KEY (HMAC-SHA256). Supports exact container
    IDs/names as well as partial Dokploy application or Compose service names.
    """
    try:
        res = await vps_client.get_container_logs(container=container, tail_lines=tail_lines)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"success": False, "error": str(e)}, indent=2)


@mcp.tool(
    title="Get VPS Healer Health & Version",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_get_vps_health() -> str:
    """Fetches authenticated SentinelHeal VPS daemon health, version, uptime, queue depth, and observer status.

    Authenticates automatically using SENTINEL_VPS_URL and SENTINEL_API_KEY.
    """
    try:
        res = await vps_client.get_health()
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"success": False, "error": str(e)}, indent=2)


@mcp.tool(
    title="Discover Workspace Errors & AI Dossiers",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_discover_and_heal(
    workspace_root: Annotated[
        str,
        Field(
            default=".",
            description="Local root folder containing one or more Git repositories (e.g. '.' or 'E:/Projects').",
        ),
    ] = ".",
) -> str:
    """Scans local workspace Git remotes and fetches matching active VPS error logs & AI research dossiers.

    Authenticates to SENTINEL_VPS_URL with SENTINEL_API_KEY automatically and maps VPS errors to local source files.
    """
    # 1. Scan local workspace for git remotes
    local_repos = scan_workspace_for_repos(workspace_root)
    if not local_repos:
        return json.dumps({
            "status": "warning",
            "message": f"No Git repositories found in workspace '{os.path.abspath(workspace_root)}' (scanned 3 levels deep).",
            "action_needed": "Ensure the directory contains git repositories with remote origin URLs, or use sentinel_list_containers / sentinel_get_container_logs to inspect VPS containers directly.",
        }, indent=2)

    remotes_list = list(local_repos.keys())

    # 2. Query VPS daemon for pending errors and dossiers
    try:
        batch_resp = await vps_client.batch_get_dossiers(remotes_list)
    except Exception as e:
        return json.dumps({
            "status": "error",
            "message": f"Failed querying SentinelHeal VPS: {str(e)}",
            "scanned_local_repos": [r.dict() for r in local_repos.values()],
        }, indent=2)

    active_errors = batch_resp.get("errors", [])
    if not active_errors:
        return json.dumps({
            "status": "clean",
            "message": "All monitored services on VPS are currently healthy! No active errors.",
            "scanned_projects_count": len(local_repos),
            "projects": [
                {
                    "name": repo.local_path.split(os.sep)[-1],
                    "remote": repo.normalized_remote,
                    "branch": repo.branch,
                    "dirty": repo.is_dirty,
                }
                for repo in local_repos.values()
            ],
        }, indent=2)

    # 3. Match errors with local repo directories and absolute file paths
    matched_issues = []
    for err in active_errors:
        remote = err.get("git_remote")
        repo = local_repos.get(remote)

        abs_file_path = None
        file_exists = False
        rel_path = err.get("repo_relative_path")

        if repo and rel_path:
            candidate = Path(repo.local_path) / rel_path
            abs_file_path = str(candidate)
            file_exists = candidate.exists()

        dossier = err.get("dossier") or {}

        matched_issues.append({
            "error_id": err.get("error_id"),
            "project_name": err.get("project_name"),
            "git_remote": remote,
            "container_name": err.get("container_name"),
            "exception_type": err.get("exception_type"),
            "message": err.get("message"),
            "occurrence_count": err.get("occurrence_count"),
            "local_repo": {
                "path": repo.local_path if repo else None,
                "branch": repo.branch if repo else None,
                "is_dirty": repo.is_dirty if repo else False,
                "uncommitted_files": repo.uncommitted_files if repo else [],
            },
            "code_target": {
                "repo_relative_path": rel_path,
                "line_number": err.get("line_number"),
                "absolute_local_path": abs_file_path,
                "local_file_exists": file_exists,
            },
            "ai_research_dossier": {
                "root_cause": dossier.get("root_cause", "Pending background analysis"),
                "affected_files": dossier.get("affected_files", []),
                "patch_plan": dossier.get("patch_plan", "Analysis in progress"),
                "confidence_score": dossier.get("confidence_score", 0.0),
            },
        })

    return json.dumps({
        "status": "issues_detected",
        "total_active_errors": len(matched_issues),
        "issues": matched_issues,
        "healing_instructions": (
            "Review the root_cause and patch_plan for each issue. "
            "Inspect the absolute_local_path files, apply necessary code patches, "
            "commit & push to git, then invoke 'sentinel_verify_deployment' to confirm the container is healthy."
        ),
    }, indent=2)


@mcp.tool(
    title="Get Single Error Stack Trace & Dossier",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_get_error_dossier(
    error_id: Annotated[
        str,
        Field(description="UUID of the captured error returned by `sentinel_discover_and_heal`."),
    ],
) -> str:
    """Retrieves the full stack trace, container metadata, and AI root-cause dossier for one VPS error ID."""
    try:
        dossier = await vps_client.get_single_dossier(error_id)
        return json.dumps(dossier, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool(
    title="Verify VPS Container Deployment",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_verify_deployment(
    git_remote: Annotated[
        str,
        Field(description="Git remote URL or normalized host/owner/repo path (e.g. 'github.com/owner/repo')."),
    ],
    container_name: Annotated[
        str,
        Field(
            default="",
            description="Optional Docker container name or Compose/Dokploy service name to verify.",
        ),
    ] = "",
) -> str:
    """Verifies live VPS Docker container health and tails recent logs for a project after pushing a fix."""
    try:
        res = await vps_client.verify_deployment(git_remote, container_name or None)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool(
    title="Execute VPS Docker Action",
    annotations=_MUTATING_ANNOTATIONS,
)
async def sentinel_docker_action(
    action: Annotated[
        Literal["restart", "compose_up", "compose_pull"],
        Field(description="Allowed container operation: 'restart', 'compose_up', or 'compose_pull'."),
    ],
    target: Annotated[
        str,
        Field(description="Docker container ID/name (for 'restart') or Compose service name."),
    ],
    compose_file: Annotated[
        str,
        Field(
            default="",
            description="Optional path to docker-compose.yml on the VPS host (used with compose_up / compose_pull).",
        ),
    ] = "",
) -> str:
    """Executes an allowlisted Tier 2 Docker lifecycle action (restart, compose_up, compose_pull) on the VPS."""
    try:
        res = await vps_client.trigger_docker_action(
            action=action, target=target, compose_file=compose_file or None
        )
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool(
    title="Run Read-Only VPS Diagnostic",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_run_diagnostic(
    command: Annotated[
        Literal[
            "docker_ps",
            "docker_inspect",
            "docker_logs",
            "docker_stats",
            "systemctl_is_active",
            "uptime",
            "free",
            "df",
            "git_status",
            "git_log",
        ],
        Field(
            description=(
                "Tier 1 read-only diagnostic command on the VPS host. For container logs prefer "
                "`sentinel_get_container_logs`, or pass 'docker_logs' here with `target` set to the container name/ID."
            ),
        ),
    ],
    target: Annotated[
        str,
        Field(
            default="",
            description=(
                "Target identifier required for 'docker_logs' (container ID/name), 'docker_inspect' (container ID/name), "
                "'systemctl_is_active' (unit name), or 'git_status'/'git_log' (repo path)."
            ),
        ),
    ] = "",
    tail_lines: Annotated[
        int,
        Field(
            default=100,
            ge=1,
            le=1000,
            description="Number of trailing log lines to return when `command` is 'docker_logs' (1-1000, default 100).",
        ),
    ] = 100,
) -> str:
    """Executes an allowlisted Tier 1 read-only diagnostic command on the remote VPS over the signed MCP API."""
    try:
        res = await vps_client.run_diagnostic(command=command, target=target, tail_lines=tail_lines)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool(
    title="Mark VPS Error Resolved",
    annotations=_MUTATING_ANNOTATIONS,
)
async def sentinel_mark_error_resolved(
    error_id: Annotated[
        str,
        Field(description="UUID of the error record in SentinelHeal to mark as resolved."),
    ],
) -> str:
    """Marks an active error record as resolved on the remote SentinelHeal VPS after fixing and verifying it."""
    try:
        res = await vps_client.resolve_error(error_id)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool(
    title="Get Hostinger VPS Metrics",
    annotations=_READ_ONLY_ANNOTATIONS,
)
async def sentinel_hostinger_status() -> str:
    """Queries Hostinger VPS hardware status and telemetry (CPU, RAM, disk, uptime) via the VPS daemon."""
    try:
        res = await vps_client.get_hostinger_status()
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


def main():
    """Runs FastMCP / MCPServer over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
