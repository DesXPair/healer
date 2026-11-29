"""Hardened 3-Tier Command Execution Engine & Immutable Audit Logger.

Enforces zero arbitrary shell injection by strictly using shell=False,
parameter validation, and structured JSONL audit trails.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import os
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel

from sentinel_daemon.config import settings

logger = logging.getLogger("sentinel.executor")

# Safe container identifier regex (e.g., container name or hash)
CONTAINER_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\.\-]+$")
SHELL_METACHAR_DEFAULT_REGEX = re.compile(r"[;&|`$><\n\r]")


class ExecutionResult(BaseModel):
    """Result of a command execution."""

    success: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    tier: str
    argv: List[str]
    cwd: Optional[str] = None
    error_message: Optional[str] = None


class CommandPolicy:
    """Parses and holds the active command execution policy."""

    def __init__(self, policy_path: str | None = None):
        self.policy_path = policy_path or settings.POLICY_FILE
        self.raw_data: Dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        """Loads policy from configured path or fallback default."""
        target = Path(self.policy_path)
        if not target.exists():
            # Check local deploy/policy.default.yaml fallback
            fallback = Path("deploy/policy.default.yaml")
            if fallback.exists():
                target = fallback
            elif Path("../deploy/policy.default.yaml").exists():
                target = Path("../deploy/policy.default.yaml")

        if target.exists():
            try:
                with open(target, "r", encoding="utf-8") as f:
                    self.raw_data = yaml.safe_load(f) or {}
                logger.info("Loaded execution policy from %s", target)
                return
            except Exception as e:
                logger.error("Failed to parse policy file %s: %s. Using safe defaults.", target, e)

        # Fallback safe defaults if file is missing
        self.raw_data = {
            "policy": {
                "tier1": {"enabled": True, "timeout_seconds": 30, "max_log_tail": 1000},
                "tier2": {"enabled": True, "timeout_seconds": 300},
                "tier3": {"enabled": False, "allowed_binaries": []},
            }
        }

    @property
    def tier1_enabled(self) -> bool:
        return self.raw_data.get("policy", {}).get("tier1", {}).get("enabled", True)

    @property
    def tier1_timeout(self) -> int:
        return self.raw_data.get("policy", {}).get("tier1", {}).get("timeout_seconds", 30)

    @property
    def tier1_max_tail(self) -> int:
        return self.raw_data.get("policy", {}).get("tier1", {}).get("max_log_tail", 1000)

    @property
    def tier2_enabled(self) -> bool:
        return self.raw_data.get("policy", {}).get("tier2", {}).get("enabled", True)

    @property
    def tier2_timeout(self) -> int:
        return self.raw_data.get("policy", {}).get("tier2", {}).get("timeout_seconds", 300)

    @property
    def tier3_enabled(self) -> bool:
        return self.raw_data.get("policy", {}).get("tier3", {}).get("enabled", False)

    @property
    def tier3_allowed_binaries(self) -> List[str]:
        return self.raw_data.get("policy", {}).get("tier3", {}).get("allowed_binaries", [])

    @property
    def tier3_timeout(self) -> int:
        return self.raw_data.get("policy", {}).get("tier3", {}).get("timeout_seconds", 120)


policy_manager = CommandPolicy()


def log_audit_trail(
    tenant_id: str,
    key_id: Optional[str],
    tier: str,
    argv: List[str],
    cwd: Optional[str],
    exit_code: int,
    duration_ms: int,
) -> None:
    """Appends an immutable JSON record to the audit log."""
    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tenant_id": tenant_id,
        "key_id": key_id or "system",
        "tier": tier,
        "argv": argv,
        "cwd": cwd,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
    }

    audit_path = Path(settings.AUDIT_LOG_FILE)
    try:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with open(audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except Exception as e:
        logger.error("Failed to write audit record to %s: %s", audit_path, e)


async def _run_command_safely(
    argv: List[str],
    tier: str,
    timeout: int,
    cwd: Optional[str] = None,
    tenant_id: str = "default",
    key_id: Optional[str] = None,
) -> ExecutionResult:
    """Executes a command strictly with shell=False and measures execution time."""
    start_time = time.monotonic()
    exit_code = -1
    stdout_str = ""
    stderr_str = ""
    error_msg: Optional[str] = None

    try:
        # Strict shell=False execution
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )

        stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        exit_code = proc.returncode or 0
        stdout_str = stdout_bytes.decode("utf-8", errors="replace")
        stderr_str = stderr_bytes.decode("utf-8", errors="replace")

    except asyncio.TimeoutError:
        error_msg = f"Command timed out after {timeout} seconds"
        exit_code = 124
        try:
            proc.kill()
        except Exception:
            pass
    except FileNotFoundError:
        error_msg = f"Executable '{argv[0]}' not found on host"
        exit_code = 127
    except Exception as e:
        error_msg = f"Execution error: {str(e)}"
        exit_code = 1

    duration_ms = int((time.monotonic() - start_time) * 1000)

    # Append to immutable audit log
    log_audit_trail(
        tenant_id=tenant_id,
        key_id=key_id,
        tier=tier,
        argv=argv,
        cwd=cwd,
        exit_code=exit_code,
        duration_ms=duration_ms,
    )

    return ExecutionResult(
        success=(exit_code == 0),
        exit_code=exit_code,
        stdout=stdout_str,
        stderr=stderr_str,
        duration_ms=duration_ms,
        tier=tier,
        argv=argv,
        cwd=cwd,
        error_message=error_msg,
    )


async def execute_tier1_diagnostic(
    command_name: str,
    target: str = "",
    tail_lines: int = 100,
    cwd: Optional[str] = None,
    tenant_id: str = "default",
    key_id: Optional[str] = None,
) -> ExecutionResult:
    """Executes a Tier 1 read-only diagnostic command.

    Allowed commands:
      - docker_ps
      - docker_inspect (target = container_id)
      - docker_logs (target = container_id, tail_lines)
      - docker_stats
      - systemctl_is_active (target = service_name)
      - uptime
      - free
      - df
      - git_status (target = repo directory)
      - git_log (target = repo directory)
    """
    if not policy_manager.tier1_enabled:
        return ExecutionResult(
            success=False,
            exit_code=403,
            stdout="",
            stderr="Tier 1 diagnostic commands are disabled by policy",
            duration_ms=0,
            tier="tier1",
            argv=[],
            error_message="Disabled by policy",
        )

    # Sanitize tail lines
    max_tail = policy_manager.tier1_max_tail
    tail = max(1, min(tail_lines, max_tail))

    argv: List[str]
    norm_cmd = command_name.lower().strip()

    if norm_cmd == "docker_ps":
        argv = ["docker", "ps", "--format", "{{json .}}"]

    elif norm_cmd == "docker_inspect":
        if not target or not CONTAINER_ID_REGEX.match(target):
            return ExecutionResult(
                success=False, exit_code=400, stdout="", stderr="Invalid container identifier",
                duration_ms=0, tier="tier1", argv=[], error_message="Invalid container identifier"
            )
        argv = ["docker", "inspect", target]

    elif norm_cmd == "docker_logs":
        if not target or not CONTAINER_ID_REGEX.match(target):
            return ExecutionResult(
                success=False, exit_code=400, stdout="", stderr="Invalid container identifier",
                duration_ms=0, tier="tier1", argv=[], error_message="Invalid container identifier"
            )
        argv = ["docker", "logs", "--tail", str(tail), target]

    elif norm_cmd == "docker_stats":
        argv = ["docker", "stats", "--no-stream", "--format", "{{json .}}"]

    elif norm_cmd == "systemctl_is_active":
        if not target or not CONTAINER_ID_REGEX.match(target):
            return ExecutionResult(
                success=False, exit_code=400, stdout="", stderr="Invalid service name",
                duration_ms=0, tier="tier1", argv=[], error_message="Invalid service name"
            )
        argv = ["systemctl", "is-active", target]

    elif norm_cmd == "uptime":
        argv = ["uptime"]

    elif norm_cmd == "free":
        argv = ["free", "-m"]

    elif norm_cmd == "df":
        argv = ["df", "-h"]

    elif norm_cmd == "git_status":
        target_dir = target or cwd or "."
        argv = ["git", "-C", target_dir, "status", "--porcelain"]

    elif norm_cmd == "git_log":
        target_dir = target or cwd or "."
        argv = ["git", "-C", target_dir, "log", "-n", "10", "--oneline"]

    else:
        return ExecutionResult(
            success=False,
            exit_code=400,
            stdout="",
            stderr=f"Unrecognized diagnostic command: '{command_name}'",
            duration_ms=0,
            tier="tier1",
            argv=[],
            error_message="Unknown command",
        )

    return await _run_command_safely(
        argv=argv,
        tier="tier1",
        timeout=policy_manager.tier1_timeout,
        cwd=cwd,
        tenant_id=tenant_id,
        key_id=key_id,
    )


async def execute_tier2_docker_action(
    action: str,
    target: str,
    compose_file: Optional[str] = None,
    cwd: Optional[str] = None,
    tenant_id: str = "default",
    key_id: Optional[str] = None,
) -> ExecutionResult:
    """Executes a Tier 2 deployment operation (docker restart, compose up/pull)."""
    if not policy_manager.tier2_enabled:
        return ExecutionResult(
            success=False,
            exit_code=403,
            stdout="",
            stderr="Tier 2 Docker operations are disabled by policy",
            duration_ms=0,
            tier="tier2",
            argv=[],
            error_message="Disabled by policy",
        )

    norm_action = action.lower().strip()
    argv: List[str]

    if norm_action == "restart":
        if not target or not CONTAINER_ID_REGEX.match(target):
            return ExecutionResult(
                success=False, exit_code=400, stdout="", stderr="Invalid container identifier",
                duration_ms=0, tier="tier2", argv=[], error_message="Invalid container identifier"
            )
        argv = ["docker", "restart", target]

    elif norm_action in ("compose_up", "compose_rebuild"):
        argv = ["docker", "compose"]
        if compose_file:
            # Verify file exists and is yaml
            cpath = Path(compose_file).resolve()
            if not cpath.exists() or cpath.suffix not in (".yaml", ".yml"):
                return ExecutionResult(
                    success=False, exit_code=400, stdout="", stderr="Invalid compose file path",
                    duration_ms=0, tier="tier2", argv=[], error_message="Invalid compose file"
                )
            argv.extend(["-f", str(cpath)])
        argv.extend(["up", "-d", "--build"])
        if target:
            if not CONTAINER_ID_REGEX.match(target):
                return ExecutionResult(
                    success=False, exit_code=400, stdout="", stderr="Invalid service name",
                    duration_ms=0, tier="tier2", argv=[], error_message="Invalid service name"
                )
            argv.append(target)

    elif norm_action == "compose_pull":
        argv = ["docker", "compose"]
        if compose_file:
            cpath = Path(compose_file).resolve()
            if not cpath.exists():
                return ExecutionResult(
                    success=False, exit_code=400, stdout="", stderr="Compose file does not exist",
                    duration_ms=0, tier="tier2", argv=[], error_message="Missing compose file"
                )
            argv.extend(["-f", str(cpath)])
        argv.append("pull")
        if target:
            if not CONTAINER_ID_REGEX.match(target):
                return ExecutionResult(
                    success=False, exit_code=400, stdout="", stderr="Invalid service name",
                    duration_ms=0, tier="tier2", argv=[], error_message="Invalid service name"
                )
            argv.append(target)

    else:
        return ExecutionResult(
            success=False,
            exit_code=400,
            stdout="",
            stderr=f"Unsupported Tier 2 action: '{action}'",
            duration_ms=0,
            tier="tier2",
            argv=[],
            error_message="Unsupported action",
        )

    return await _run_command_safely(
        argv=argv,
        tier="tier2",
        timeout=policy_manager.tier2_timeout,
        cwd=cwd,
        tenant_id=tenant_id,
        key_id=key_id,
    )


async def execute_tier3_custom_command(
    binary: str,
    args: List[str],
    cwd: str,
    tenant_id: str = "default",
    key_id: Optional[str] = None,
) -> ExecutionResult:
    """Executes a Tier 3 guarded custom binary command (disabled by default)."""
    if not policy_manager.tier3_enabled:
        return ExecutionResult(
            success=False,
            exit_code=403,
            stdout="",
            stderr="Tier 3 custom execution is disabled by policy. Enable in /etc/sentinel-healer/policy.yaml.",
            duration_ms=0,
            tier="tier3",
            argv=[],
            error_message="Tier 3 disabled",
        )

    # 1. Check binary against allowlist
    norm_bin = binary.strip().lower()
    allowed = [b.lower() for b in policy_manager.tier3_allowed_binaries]
    if norm_bin not in allowed:
        return ExecutionResult(
            success=False,
            exit_code=403,
            stdout="",
            stderr=f"Binary '{binary}' is not allowed in policy.yaml tier3.allowed_binaries: {allowed}",
            duration_ms=0,
            tier="tier3",
            argv=[binary] + args,
            error_message="Binary not in allowlist",
        )

    # 2. Check all args for shell metacharacters
    for arg in args:
        if SHELL_METACHAR_DEFAULT_REGEX.search(arg):
            return ExecutionResult(
                success=False,
                exit_code=400,
                stdout="",
                stderr=f"Argument contains forbidden shell metacharacters: '{arg}'",
                duration_ms=0,
                tier="tier3",
                argv=[binary] + args,
                error_message="Shell metacharacter blocked",
            )

    # 3. Verify cwd exists and is directory
    p_cwd = Path(cwd).resolve()
    if not p_cwd.exists() or not p_cwd.is_dir():
        return ExecutionResult(
            success=False,
            exit_code=400,
            stdout="",
            stderr=f"Working directory does not exist: {cwd}",
            duration_ms=0,
            tier="tier3",
            argv=[binary] + args,
            error_message="Invalid working directory",
        )

    argv = [binary] + args
    return await _run_command_safely(
        argv=argv,
        tier="tier3",
        timeout=policy_manager.tier3_timeout,
        cwd=str(p_cwd),
        tenant_id=tenant_id,
        key_id=key_id,
    )
