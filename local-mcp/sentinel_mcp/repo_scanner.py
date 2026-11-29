"""Local Workspace Repository Scanner.

Scans the local workstation workspace (1-3 levels deep) for Git repositories,
extracts normalized remote URLs, and checks local git status.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Optional
from pydantic import BaseModel


def normalize_git_remote(url: str) -> str:
    """Normalizes any Git remote URL into canonical 'host/owner/repo' format."""
    if not url or not isinstance(url, str):
        return ""
    cleaned = url.strip()
    cleaned = re.sub(r"^(https?|ssh|git|rsync)://", "", cleaned)
    cleaned = re.sub(r"^[^/@]+@", "", cleaned)
    cleaned = re.sub(r"^([a-zA-Z0-9.\-]+):(?!\d+/)", r"\1/", cleaned)
    cleaned = re.sub(r":\d+/", "/", cleaned)
    cleaned = re.sub(r"\.git/?$", "", cleaned)
    return cleaned.rstrip("/").lower()


class LocalRepo(BaseModel):
    """Information about a discovered local git repository."""

    normalized_remote: str
    raw_remote: str
    local_path: str
    branch: str
    is_dirty: bool
    uncommitted_files: List[str]


def get_git_remote_from_config(git_dir: Path) -> Optional[str]:
    """Reads remote origin URL directly from .git/config."""
    config_file = git_dir / "config"
    if not config_file.exists():
        return None
    try:
        content = config_file.read_text(encoding="utf-8", errors="replace")
        in_remote_origin = False
        for line in content.splitlines():
            s = line.strip()
            if s.startswith("[remote "):
                in_remote_origin = "origin" in s
            elif in_remote_origin and s.startswith("url ="):
                return s.split("=", 1)[1].strip()
    except Exception:
        pass
    return None


def get_repo_details(repo_path: Path, raw_remote: str) -> LocalRepo:
    """Queries git status and branch for a local repository."""
    normalized = normalize_git_remote(raw_remote)
    branch = "unknown"
    is_dirty = False
    uncommitted: List[str] = []

    try:
        # Check current branch
        res_branch = subprocess.run(
            ["git", "-C", str(repo_path), "branch", "--show-current"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res_branch.returncode == 0:
            branch = res_branch.stdout.strip()

        # Check git status --porcelain
        res_status = subprocess.run(
            ["git", "-C", str(repo_path), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res_status.returncode == 0:
            status_lines = [l.strip() for l in res_status.stdout.splitlines() if l.strip()]
            if status_lines:
                is_dirty = True
                uncommitted = status_lines[:20]  # First 20 items

    except Exception:
        pass

    return LocalRepo(
        normalized_remote=normalized,
        raw_remote=raw_remote,
        local_path=str(repo_path.resolve()),
        branch=branch,
        is_dirty=is_dirty,
        uncommitted_files=uncommitted,
    )


def scan_workspace_for_repos(root_dir: str, max_depth: int = 3) -> Dict[str, LocalRepo]:
    """Recursively scans directories up to max_depth for .git folders.

    Returns:
        Mapping of normalized_remote -> LocalRepo
    """
    root_path = Path(root_dir).resolve()
    if not root_path.exists() or not root_path.is_dir():
        return {}

    repos: Dict[str, LocalRepo] = {}

    def _scan(current_path: Path, depth: int):
        if depth > max_depth:
            return

        # Skip ignored large directories
        if current_path.name in ("node_modules", ".venv", "venv", ".git", "target", "bin", "obj", ".next"):
            return

        git_dir = current_path / ".git"
        if git_dir.exists() and (git_dir.is_dir() or git_dir.is_file()):
            # Found a git repository
            remote_url = get_git_remote_from_config(git_dir)
            if not remote_url:
                # Try git command fallback
                try:
                    res = subprocess.run(
                        ["git", "-C", str(current_path), "config", "--get", "remote.origin.url"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                    )
                    if res.returncode == 0 and res.stdout.strip():
                        remote_url = res.stdout.strip()
                except Exception:
                    pass

            if remote_url:
                repo_info = get_repo_details(current_path, remote_url)
                if repo_info.normalized_remote:
                    repos[repo_info.normalized_remote] = repo_info
            return  # Stop traversing deeper into this git repo

        # Recurse subdirectories
        try:
            for item in current_path.iterdir():
                if item.is_dir() and not item.name.startswith("."):
                    _scan(item, depth + 1)
        except (PermissionError, OSError):
            pass

    _scan(root_path, 1)
    return repos
