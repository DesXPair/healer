"""Unit tests for local workspace scanner and remote normalization."""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "local-mcp"))

from sentinel_mcp.repo_scanner import normalize_git_remote, scan_workspace_for_repos
import sentinel_mcp.server as mcp_server


def test_mcp_normalize_git_remote():
    assert normalize_git_remote("git@github.com:my-user/healer.git") == "github.com/my-user/healer"
    assert normalize_git_remote("https://gitlab.com/company/team/project") == "gitlab.com/company/team/project"
    assert normalize_git_remote("ssh://git@bitbucket.org:7999/team/repo.git") == "bitbucket.org/team/repo"


def test_mcp_server_tools_registered():
    assert mcp_server.mcp is not None
    assert callable(mcp_server.sentinel_discover_and_heal)
    assert callable(mcp_server.sentinel_hostinger_status)
