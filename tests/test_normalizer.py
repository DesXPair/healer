"""Unit tests for Git remote normalization, stack trace path stripping, and fingerprinting."""

import pytest
import sys
from pathlib import Path

# Add vps-daemon to sys.path
sys.path.insert(0, str(Path(__file__).parent.parent / "vps-daemon"))

from sentinel_daemon.normalizer import (
    compute_error_fingerprint,
    normalize_git_remote,
    strip_stack_trace_paths,
)


def test_normalize_git_remote():
    # SSH SCP style
    assert normalize_git_remote("git@github.com:my-org/my-repo.git") == "github.com/my-org/my-repo"
    # HTTPS with .git
    assert normalize_git_remote("https://github.com/my-org/my-repo.git") == "github.com/my-org/my-repo"
    # HTTPS without .git
    assert normalize_git_remote("https://github.com/my-org/my-repo") == "github.com/my-org/my-repo"
    # Credentials in URL
    assert normalize_git_remote("https://oauth2:ghp_xxxx@github.com/my-org/my-repo.git") == "github.com/my-org/my-repo"
    # Gitlab nested groups
    assert normalize_git_remote("git@gitlab.com:enterprise/team/subgroup/project.git") == "gitlab.com/enterprise/team/subgroup/project"
    # Port in SSH URL
    assert normalize_git_remote("ssh://git@bitbucket.org:7999/team/repo.git") == "bitbucket.org/team/repo"
    # Trailing slash
    assert normalize_git_remote("https://github.com/owner/repo/") == "github.com/owner/repo"


def test_strip_stack_trace_paths_node():
    node_trace = """Error: Database connection failed
    at connectToDb (/app/src/db/connection.ts:42:15)
    at Object.handler (/app/src/api/routes.ts:18:9)
    at /app/node_modules/express/lib/router/layer.js:95:5
"""
    cleaned, path, line = strip_stack_trace_paths(node_trace)
    assert path == "src/db/connection.ts"
    assert line == 42
    assert "/app/" not in cleaned


def test_strip_stack_trace_paths_python():
    py_trace = """Traceback (most recent call last):
  File "/usr/src/app/main.py", line 88, in handle_request
    return calculate_total(cart)
  File "/usr/src/app/services/checkout.py", line 25, in calculate_total
    raise ValueError("Cart is empty")
ValueError: Cart is empty
"""
    cleaned, path, line = strip_stack_trace_paths(py_trace)
    assert path == "main.py"
    assert line == 88
    assert "/usr/src/app/" not in cleaned


def test_compute_error_fingerprint_deterministic():
    fp1 = compute_error_fingerprint(
        exception_type="TypeError",
        repo_relative_path="src/index.ts",
        line_number=24,
        message="Cannot read property 'id' of undefined (memory at 0x7ffd12)",
    )
    # Different memory address in error message should still yield identical fingerprint
    fp2 = compute_error_fingerprint(
        exception_type="TypeError",
        repo_relative_path="src/index.ts",
        line_number=24,
        message="Cannot read property 'id' of undefined (memory at 0x8cca99)",
    )
    assert fp1 == fp2
