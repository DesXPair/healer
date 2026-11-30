"""Configuration management for SentinelHeal VPS Daemon.

Loads settings from /etc/sentinel-healer/config.env or environment variables.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def get_default_config_env_file() -> str | None:
    """Returns /etc/sentinel-healer/config.env if it exists, else local config.env if present."""
    sys_env = Path("/etc/sentinel-healer/config.env")
    if sys_env.exists():
        return str(sys_env)
    local_env = Path("config.env")
    if local_env.exists():
        return str(local_env)
    return None


class Settings(BaseSettings):
    """SentinelHeal VPS Daemon runtime configuration."""

    model_config = SettingsConfigDict(
        env_file=get_default_config_env_file(),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server Binding Settings
    SENTINEL_HOST: str = Field(default="127.0.0.1", description="Strictly bind to loopback")
    SENTINEL_PORT: int = Field(default=49210, description="Assigned high ephemeral port")
    SENTINEL_SOCKET_PATH: str = Field(
        default="/run/sentinel-healer/ingest.sock",
        description="Local Unix domain socket for zero-TCP ingestion",
    )
    SENTINEL_ENABLE_SOCKET: bool = Field(default=True, description="Whether to listen on Unix domain socket")
    SENTINEL_PUBLIC_URL: str = Field(
        default="https://healer.example.com",
        description="Configured public base URL",
    )
    SENTINEL_INGEST_KEY: str = Field(
        default="",
        description="Optional shared key required for proxied/remote POST /api/v1/ingest calls",
    )
    REQUIRE_INGEST_AUTH: bool = Field(
        default=False,
        description="Require X-Sentinel-Ingest-Key even on local loopback HTTP requests",
    )

    # Database Settings
    DATABASE_URL: str = Field(
        default="sqlite+aiosqlite:////var/lib/sentinel-healer/sentinel.db",
        description="Async database connection string. Supports SQLite WAL or PostgreSQL",
    )

    # Security & Policy Settings
    POLICY_FILE: str = Field(
        default="/etc/sentinel-healer/policy.yaml",
        description="Path to command execution policy YAML file",
    )
    AUDIT_LOG_FILE: str = Field(
        default="/var/log/sentinel-healer/audit.jsonl",
        description="Path to append-only JSONL execution audit log",
    )
    TIMESTAMP_TOLERANCE_MS: int = Field(
        default=60_000,
        description="Maximum allowed timestamp drift in ms for HMAC verification",
    )
    RATE_LIMIT_MAX_ATTEMPTS: int = Field(
        default=5,
        description="Max failed authentication attempts per IP before persistent exponential lockout",
    )
    RATE_LIMIT_LOCKOUT_MINUTES: int = Field(
        default=30,
        description="Base lockout duration in minutes for IPs with repeated auth failures",
    )
    UNAUTH_PROBE_MAX_ATTEMPTS: int = Field(
        default=12,
        description="Max unauthenticated/404 probe attempts per external IP within probe window before IP block",
    )
    UNAUTH_PROBE_WINDOW_SECONDS: int = Field(
        default=120,
        description="Sliding window in seconds for tracking unauthenticated/404 scanner probes",
    )
    GLOBAL_LOCKDOWN_THRESHOLD: int = Field(
        default=25,
        description="Failed external auth attempts across all IPs within window before activating global temporary port lockdown",
    )
    GLOBAL_LOCKDOWN_WINDOW_SECONDS: int = Field(
        default=60,
        description="Sliding window in seconds for global brute-force storm detection",
    )
    GLOBAL_LOCKDOWN_SECONDS: int = Field(
        default=300,
        description="Duration in seconds to reject all external traffic during a global brute-force attack",
    )
    REQUIRE_HEALTH_AUTH: bool = Field(
        default=False,
        description="Require MCP auth even on direct loopback /api/v1/health probes (external health always requires auth)",
    )

    # LLM & AI Research Settings
    LLM_PROVIDER: Literal["ollama", "openai", "none"] = Field(
        default="ollama",
        description="LLM provider for background research dossiers",
    )
    LLM_BASE_URL: str = Field(
        default="http://localhost:11434",
        description="Base URL for Ollama or OpenAI-compatible endpoint",
    )
    LLM_API_KEY: str = Field(
        default="",
        description="API key if using OpenAI or compatible remote provider",
    )
    LLM_MODEL: str = Field(
        default="qwen2.5-coder:7b",
        description="Model name to invoke for root cause and patch generation",
    )
    LLM_TIMEOUT_SECONDS: int = Field(
        default=60,
        description="Maximum seconds to wait for LLM dossier completion",
    )

    # Docker Observer Settings
    DOCKER_SOCKET_PATH: str = Field(
        default="/var/run/docker.sock",
        description="Path to Docker daemon unix socket",
    )
    ENABLE_DOCKER_OBSERVER: bool = Field(
        default=True,
        description="Enable live Docker Engine event listening & log tailing",
    )

    # Hardened CORS, Rate Limiting & JWT Settings
    CORS_ALLOW_ORIGINS: str = Field(
        default="https://web.telegram.org",
        description="Comma-separated strict CORS allowlist",
    )
    PUBLIC_RATE_LIMIT_PER_MIN: int = Field(
        default=120,
        description="Per-IP sliding window limit for public ingestion, TMA, and webhook endpoints",
    )
    JWT_SECRET: str = Field(
        default="",
        description="HMAC secret for short-lived Telegram Mini App session JWTs (must come from env)",
    )
    JWT_TTL_SECONDS: int = Field(
        default=900,
        description="Short-lived TMA JWT lifetime in seconds (default 15 min)",
    )

    # Telegram Bot, Mini App & Inline Mode Settings (Optional)
    TELEGRAM_BOT_TOKEN: str = Field(default="", description="Telegram Bot token from @BotFather")
    TELEGRAM_BOT_USERNAME: str = Field(default="", description="Bot username without @ for deep links")
    TELEGRAM_WEBHOOK_SECRET: str = Field(default="", description="Secret token verifying webhook origin")
    TELEGRAM_ALLOWED_USER_IDS: str = Field(
        default="",
        description="Comma-separated Telegram numeric user IDs allowed to administer via TMA/Bot",
    )
    TELEGRAM_ADMIN_CHAT_ID: str = Field(default="", description="Optional chat ID for proactive error alerts")
    TELEGRAM_INITDATA_MAX_AGE_SECONDS: int = Field(
        default=300,
        description="Maximum age of Telegram WebApp.initData auth_date in seconds",
    )

    # Hostinger VPS Telemetry & Dokploy Integration (Optional)
    HOSTINGER_API_TOKEN: str = Field(default="", description="Hostinger API token for VM telemetry")
    HOSTINGER_VPS_ID: str = Field(default="", description="Hostinger Virtual Machine ID")
    DOKPLOY_API_URL: str = Field(default="", description="Dokploy server base URL for API triggers")
    DOKPLOY_API_KEY: str = Field(default="", description="Dokploy x-api-key header secret")
    DOKPLOY_COMPOSE_ID: str = Field(default="", description="Dokploy compose/application ID")

    @property
    def cors_origins_list(self) -> list[str]:
        """Returns parsed strict CORS origins (excludes wildcard *)."""
        return [
            origin.strip()
            for origin in self.CORS_ALLOW_ORIGINS.split(",")
            if origin.strip() and origin.strip() != "*"
        ]

    @property
    def telegram_allowed_ids_set(self) -> set[int]:
        """Returns set of allowed Telegram numeric user IDs."""
        ids: set[int] = set()
        for part in self.TELEGRAM_ALLOWED_USER_IDS.split(","):
            s = part.strip()
            if s.isdigit():
                ids.add(int(s))
        return ids


# Singleton settings instance
settings = Settings()
