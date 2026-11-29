"""Unit tests for the 3-Tier Command Policy Engine and metacharacter protection."""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "vps-daemon"))

from sentinel_daemon.executor import (
    execute_tier1_diagnostic,
    execute_tier2_docker_action,
    execute_tier3_custom_command,
    CONTAINER_ID_REGEX,
    SHELL_METACHAR_DEFAULT_REGEX,
)


def test_container_id_validation():
    assert CONTAINER_ID_REGEX.match("web-service-1") is not None
    assert CONTAINER_ID_REGEX.match("ae28b12f990c") is not None
    assert CONTAINER_ID_REGEX.match("app.prod") is not None

    # Injection attempts must fail regex
    assert CONTAINER_ID_REGEX.match("web; rm -rf /") is None
    assert CONTAINER_ID_REGEX.match("app$(whoami)") is None
    assert CONTAINER_ID_REGEX.match("container && ls") is None


def test_shell_metacharacter_rejection():
    dangerous_inputs = [
        "arg; rm -rf /",
        "arg && touch /tmp/pwn",
        "arg | grep something",
        "arg `id`",
        "arg $(whoami)",
        "arg > /tmp/out",
        "arg < /dev/zero",
    ]
    for inp in dangerous_inputs:
        assert SHELL_METACHAR_DEFAULT_REGEX.search(inp) is not None

    safe_input = "--output=json"
    assert SHELL_METACHAR_DEFAULT_REGEX.search(safe_input) is None


@pytest.mark.asyncio
async def test_tier1_diagnostic_invalid_target():
    res = await execute_tier1_diagnostic("docker_inspect", target="invalid;id")
    assert res.success is False
    assert res.exit_code == 400
    assert "Invalid container identifier" in res.stderr


@pytest.mark.asyncio
async def test_tier2_docker_action_invalid_action():
    res = await execute_tier2_docker_action("destroy_all", target="web")
    assert res.success is False
    assert res.exit_code == 400
    assert "Unsupported Tier 2 action" in res.stderr
