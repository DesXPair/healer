"""CLI management tool `sentinel-ctl`.

Provides administrative commands:
  - keygen: Generate authenticated tokens with custom scopes & print MCP config JSON
  - list-keys: View active keys and usage
  - revoke-key: Invalidate a token immediately
  - status: Check daemon health, port, and systemd status
  - port: Print assigned port
  - policy-check: Validate policy.yaml security settings
  - logs: Tail daemon output and audit trails
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import List, Optional

from sqlalchemy import select, update

from sentinel_daemon.config import settings
from sentinel_daemon.database import ApiKey, BlockedIP, Tenant, get_engine, init_db, get_sessionmaker
from sentinel_daemon.executor import policy_manager
from sentinel_daemon.security import generate_new_api_key, unblock_ip_in_db


async def cmd_keygen(name: str, scopes_str: str) -> None:
    """Generates a new API token and outputs IDE MCP config."""
    await init_db()

    scopes = [s.strip() for s in scopes_str.split(",") if s.strip()]
    if not scopes:
        scopes = ["read", "heal"]

    plain_key, key_prefix, key_hash, clean_scopes_str = generate_new_api_key(name, scopes)

    session_factory = get_sessionmaker()
    async with session_factory() as session:
        # Default tenant
        t_stmt = select(Tenant).where(Tenant.name == "default")
        res = await session.execute(t_stmt)
        tenant = res.scalar_one()

        new_key = ApiKey(
            tenant_id=tenant.id,
            name=name,
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes=clean_scopes_str,
            is_revoked=False,
            created_at=datetime.datetime.now(datetime.timezone.utc),
        )
        session.add(new_key)
        await session.commit()
        key_id = new_key.id

    print("\n" + "=" * 65)
    print("  SENTINELHEAL CRYPTOGRAPHIC KEY GENERATED SUCCESSFULLY")
    print("=" * 65)
    print(f"Key ID:       {key_id}")
    print(f"Name:         {name}")
    print(f"Key Prefix:   {key_prefix}")
    print(f"Scopes:       {clean_scopes_str}")
    print("-" * 65)
    print("PLAINTEXT SECRET KEY (Displayed ONCE - Save securely!):")
    print(f"\n  {plain_key}\n")
    print("-" * 65)
    print("READY-TO-USE ANTIGRAVITY / CLAUDE MCP CONFIG (Paste into mcp_config.json):")
    print("-" * 65)

    target_vps_url = getattr(settings, "SENTINEL_PUBLIC_URL", "https://healer.example.com")

    mcp_config = {
        "mcpServers": {
            "sentinel-healer": {
                "command": "python",
                "args": ["-m", "sentinel_mcp.server"],
                "env": {
                    "SENTINEL_VPS_URL": target_vps_url,
                    "SENTINEL_API_KEY": plain_key,
                },
            }
        }
    }
    print(json.dumps(mcp_config, indent=2))
    print("=" * 65 + "\n")


async def cmd_list_keys() -> None:
    """Lists all stored API keys for the default tenant."""
    await init_db()
    session_factory = get_sessionmaker()
    async with session_factory() as session:
        stmt = select(ApiKey).order_by(ApiKey.created_at.desc())
        res = await session.execute(stmt)
        keys = res.scalars().all()

        print("\nStored SentinelHeal API Keys:")
        print(f"{'ID':<38} {'Name':<15} {'Prefix':<18} {'Scopes':<25} {'Revoked':<8} {'Last Used'}")
        print("-" * 125)
        for k in keys:
            last_used = k.last_used_at.isoformat() if k.last_used_at else "Never"
            print(f"{k.id:<38} {k.name:<15} {k.key_prefix:<18} {k.scopes:<25} {str(k.is_revoked):<8} {last_used}")
        print("\n")


async def cmd_revoke_key(identifier: str) -> None:
    """Revokes an API key by ID or prefix."""
    await init_db()
    session_factory = get_sessionmaker()
    async with session_factory() as session:
        stmt = (
            update(ApiKey)
            .where((ApiKey.id == identifier) | (ApiKey.key_prefix == identifier))
            .values(is_revoked=True)
        )
        res = await session.execute(stmt)
        await session.commit()
        if res.rowcount > 0:
            print(f"Successfully revoked key matching '{identifier}'.")
        else:
            print(f"No key found matching identifier '{identifier}'.")


def cmd_port() -> None:
    """Prints configured daemon port."""
    print(settings.SENTINEL_PORT)


def cmd_status() -> None:
    """Checks daemon process, socket, and systemd service status."""
    print("\nSentinelHeal Host Status:")
    print("-" * 50)
    print(f"Host:              {settings.SENTINEL_HOST}")
    print(f"Port:              {settings.SENTINEL_PORT}")
    print(f"Unix Socket Path:  {settings.SENTINEL_SOCKET_PATH}")

    # Check socket existence
    sock_p = Path(settings.SENTINEL_SOCKET_PATH)
    print(f"Socket Active:     {'YES' if sock_p.exists() else 'NO'}")

    # Check database file
    db_url = settings.DATABASE_URL
    print(f"Database URL:      {db_url}")

    # Check policy file
    p_path = Path(settings.POLICY_FILE)
    print(f"Policy File:       {settings.POLICY_FILE} ({'Found' if p_path.exists() else 'Missing'})")

    # Check systemd status if systemctl is available
    try:
        res = subprocess.run(
            ["systemctl", "is-active", "sentinel-healer.service"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        svc_state = res.stdout.strip()
        print(f"Systemd Service:   {svc_state}")
    except Exception:
        print("Systemd Service:   N/A (systemctl not accessible)")

    # Probe local HTTP health endpoint
    try:
        import urllib.request
        with urllib.request.urlopen(
            f"http://127.0.0.1:{settings.SENTINEL_PORT}/api/v1/health",
            timeout=3,
        ) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            print(f"HTTP Health Check: OK ({resp.status}) -> {body}")
    except Exception as exc:
        print(f"HTTP Health Check: FAILED ({exc})")

    print("-" * 50 + "\n")


def cmd_policy_check() -> None:
    """Inspects and prints current security policy."""
    policy_manager.load()
    print("\nSentinelHeal Command Policy Check:")
    print("-" * 50)
    print(f"Policy File:     {policy_manager.policy_path}")
    print(f"Tier 1 (Read):   {'ENABLED' if policy_manager.tier1_enabled else 'DISABLED'}")
    print(f"  Timeout:       {policy_manager.tier1_timeout}s")
    print(f"  Max Tail:      {policy_manager.tier1_max_tail} lines")
    print(f"Tier 2 (Docker): {'ENABLED' if policy_manager.tier2_enabled else 'DISABLED'}")
    print(f"  Timeout:       {policy_manager.tier2_timeout}s")
    print(f"Tier 3 (Custom): {'ENABLED' if policy_manager.tier3_enabled else 'DISABLED'}")
    print(f"  Timeout:       {policy_manager.tier3_timeout}s")
    print(f"  Allowed Bin:   {policy_manager.tier3_allowed_binaries}")
    print("-" * 50 + "\n")


def cmd_logs(lines: int = 50, audit: bool = False) -> None:
    """Tails daemon journal logs or audit.jsonl log."""
    if audit:
        audit_file = Path(settings.AUDIT_LOG_FILE)
        if not audit_file.exists():
            print(f"Audit log file {audit_file} does not exist yet.")
            return
        try:
            with open(audit_file, "r", encoding="utf-8") as f:
                all_lines = f.readlines()
                for l in all_lines[-lines:]:
                    print(l, end="")
        except Exception as e:
            print(f"Error reading audit log: {e}")
    else:
        try:
            subprocess.run(["journalctl", "-u", "sentinel-healer.service", "-n", str(lines), "--no-pager"])
        except Exception:
            print("journalctl command failed. Check /var/log/syslog or audit log with --audit.")


async def cmd_blocked_ips() -> None:
    """Lists currently persisted brute-force blocked IPs from database."""
    await init_db()
    session_factory = get_sessionmaker()
    now = datetime.datetime.now(datetime.timezone.utc)
    async with session_factory() as session:
        res = await session.execute(select(BlockedIP).order_by(BlockedIP.blocked_until.desc()))
        rows = res.scalars().all()
        print("\nPersisted Brute-Force IP Blocks:")
        print(f"{'IP Address':<22} {'Strikes':<8} {'Reason':<28} {'Blocked Until (UTC)'}")
        print("-" * 85)
        active = 0
        for r in rows:
            until_dt = r.blocked_until
            if until_dt.tzinfo is None:
                until_dt = until_dt.replace(tzinfo=datetime.timezone.utc)
            if until_dt > now:
                active += 1
                print(f"{r.ip_address:<22} {r.strike_count:<8} {r.reason[:26]:<28} {until_dt.isoformat()}")
        if active == 0:
            print("  (No active blocked IPs)")
        print("\n")


async def cmd_unblock_ip(ip_address: str) -> None:
    """Clears an IP ban from the database (restart daemon to flush in-memory shield immediately)."""
    await init_db()
    removed = await unblock_ip_in_db(ip_address.strip())
    if removed:
        print(f"Unblocked IP '{ip_address}' in database. Run 'systemctl restart sentinel-healer' to clear RAM cache immediately if active.")
    else:
        print(f"No persisted ban found for IP '{ip_address}'.")


def cli_entrypoint() -> None:
    """Main CLI argument parser entrypoint."""
    parser = argparse.ArgumentParser(
        prog="sentinel-ctl",
        description="SentinelHeal Host Administrative Control CLI",
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Available commands")

    # keygen
    p_keygen = subparsers.add_parser("keygen", help="Generate a new API key with scopes")
    p_keygen.add_argument("--name", default="developer-ide", help="Descriptive name for key")
    p_keygen.add_argument(
        "--scopes",
        default="read,heal,docker:manage,exec:allowlisted",
        help="Comma-separated scopes (read, heal, docker:manage, exec:allowlisted)",
    )

    # list-keys
    subparsers.add_parser("list-keys", help="List all generated API keys")

    # revoke-key
    p_revoke = subparsers.add_parser("revoke-key", help="Revoke an API key")
    p_revoke.add_argument("identifier", help="Key ID or prefix to revoke")

    # status
    subparsers.add_parser("status", help="Check SentinelHeal service status")

    # port
    subparsers.add_parser("port", help="Display assigned port")

    # policy-check
    subparsers.add_parser("policy-check", help="Inspect active command execution policy")

    # logs
    p_logs = subparsers.add_parser("logs", help="Tail daemon or audit logs")
    p_logs.add_argument("-n", "--lines", type=int, default=50, help="Number of lines")
    p_logs.add_argument("--audit", action="store_true", help="View audit.jsonl instead of systemd journal")

    # blocked-ips / unblock-ip
    subparsers.add_parser("blocked-ips", help="List persisted brute-force blocked IPs")
    p_unblock = subparsers.add_parser("unblock-ip", help="Remove a brute-force IP ban from DB")
    p_unblock.add_argument("ip_address", help="IP address to unblock")

    args = parser.parse_args()

    if not args.subcommand:
        parser.print_help()
        sys.exit(0)

    if args.subcommand == "keygen":
        asyncio.run(cmd_keygen(args.name, args.scopes))
    elif args.subcommand == "list-keys":
        asyncio.run(cmd_list_keys())
    elif args.subcommand == "revoke-key":
        asyncio.run(cmd_revoke_key(args.identifier))
    elif args.subcommand == "blocked-ips":
        asyncio.run(cmd_blocked_ips())
    elif args.subcommand == "unblock-ip":
        asyncio.run(cmd_unblock_ip(args.ip_address))
    elif args.subcommand == "status":
        cmd_status()
    elif args.subcommand == "port":
        cmd_port()
    elif args.subcommand == "policy-check":
        cmd_policy_check()
    elif args.subcommand == "logs":
        cmd_logs(args.lines, args.audit)


if __name__ == "__main__":
    cli_entrypoint()
