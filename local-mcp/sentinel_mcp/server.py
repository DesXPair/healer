"""SentinelHeal FastMCP Workstation Bridge Server (stdio).

Runs locally inside Antigravity IDE / Claude Desktop, scans local workspace
projects for Git remotes, queries the remote VPS daemon, and coordinates self-healing.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:
    # mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from sentinel_mcp.repo_scanner import scan_workspace_for_repos
from sentinel_mcp.vps_client import SentinelVpsClient

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel.mcp")

# Initialize MCP Server
mcp = FastMCP("sentinel-healer")
vps_client = SentinelVpsClient()


@mcp.tool()
async def sentinel_discover_and_heal(workspace_root: str = ".") -> str:
    """Scans local workspace for Git repositories, retrieves all pending VPS errors & AI research dossiers,
    and returns matched local files, root causes, and patch plans for auto-healing.

    Args:
        workspace_root: The root folder containing one or more projects (e.g. "." or "D:/Projects").
    """
    # 1. Scan local workspace for git remotes
    local_repos = scan_workspace_for_repos(workspace_root)
    if not local_repos:
        return json.dumps({
            "status": "warning",
            "message": f"No Git repositories found in workspace '{os.path.abspath(workspace_root)}' (scanned 3 levels deep).",
            "action_needed": "Ensure the directory contains git repositories with remote origin URLs.",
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


@mcp.tool()
async def sentinel_get_error_dossier(error_id: str) -> str:
    """Retrieves full stack trace, container details, and AI research dossier for a specific error ID.

    Args:
        error_id: The UUID of the error from sentinel_discover_and_heal.
    """
    try:
        dossier = await vps_client.get_single_dossier(error_id)
        return json.dumps(dossier, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool()
async def sentinel_verify_deployment(git_remote: str, container_name: str = "") -> str:
    """Verifies that the Docker container on VPS is running and healthy after pushing a git fix.

    Args:
        git_remote: The Git remote URL of the project (e.g. github.com/owner/repo).
        container_name: Optional container name or compose service.
    """
    try:
        res = await vps_client.verify_deployment(git_remote, container_name or None)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool()
async def sentinel_docker_action(action: str, target: str, compose_file: str = "") -> str:
    """Executes a scoped Tier 2 Docker operation on VPS (restart, compose_up, compose_pull).

    Args:
        action: One of 'restart', 'compose_up', 'compose_pull'.
        target: Container name or compose service name.
        compose_file: Optional path to docker-compose.yaml on host.
    """
    try:
        res = await vps_client.trigger_docker_action(
            action=action, target=target, compose_file=compose_file or None
        )
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool()
async def sentinel_run_diagnostic(command: str, target: str = "", tail_lines: int = 100) -> str:
    """Executes a Tier 1 read-only diagnostic command on the VPS host.

    Args:
        command: One of 'docker_ps', 'docker_inspect', 'docker_logs', 'docker_stats', 'uptime', 'free', 'df', 'git_status'.
        target: Container ID/name or directory target.
        tail_lines: Number of log lines to tail (default 100).
    """
    try:
        res = await vps_client.run_diagnostic(command=command, target=target, tail_lines=tail_lines)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool()
async def sentinel_mark_error_resolved(error_id: str) -> str:
    """Marks an error as resolved in the SentinelHeal database.

    Args:
        error_id: The UUID of the error.
    """
    try:
        res = await vps_client.resolve_error(error_id)
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


@mcp.tool()
async def sentinel_hostinger_status() -> str:
    """Queries Hostinger VPS metrics (CPU, RAM, disk, uptime) via the VPS daemon."""
    try:
        res = await vps_client.get_hostinger_status()
        return json.dumps(res, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)}, indent=2)


def main():
    """Runs FastMCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
