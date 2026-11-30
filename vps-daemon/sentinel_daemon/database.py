"""Database models, connection engine, and multi-tenant schema abstraction.

Supports SQLite in WAL mode with busy-timeout and foreign keys, as well as PostgreSQL.
"""

from __future__ import annotations

import datetime
import json
import logging
import uuid
from typing import Any, AsyncGenerator

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    event,
    select,
)
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import declarative_base, relationship

from sentinel_daemon.config import settings

logger = logging.getLogger("sentinel.database")

Base = declarative_base()


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


class Tenant(Base):
    """Multi-tenant account boundary."""

    __tablename__ = "tenants"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(128), nullable=False, unique=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    api_keys = relationship("ApiKey", back_populates="tenant", cascade="all, delete-orphan")
    projects = relationship("Project", back_populates="tenant", cascade="all, delete-orphan")


class ApiKey(Base):
    """Hashed authentication tokens for IDE / MCP access."""

    __tablename__ = "api_keys"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    key_prefix = Column(String(16), nullable=False, index=True)
    key_hash = Column(String(256), nullable=False)
    scopes = Column(String(512), nullable=False, default="read,heal")
    is_revoked = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    tenant = relationship("Tenant", back_populates="api_keys")


class Project(Base):
    """Monitored software project mapped to a normalized Git remote."""

    __tablename__ = "projects"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    git_remote = Column(String(256), nullable=False, index=True)
    project_name = Column(String(128), nullable=False)
    compose_path = Column(String(512), nullable=True)
    host_repo_path = Column(String(512), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    tenant = relationship("Tenant", back_populates="projects")
    errors = relationship("CapturedError", back_populates="project", cascade="all, delete-orphan")


class CapturedError(Base):
    """Normalized captured error event from Docker observer or application SDK."""

    __tablename__ = "errors"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    fingerprint = Column(String(64), nullable=False, index=True)
    exception_type = Column(String(128), nullable=False)
    message = Column(Text, nullable=False)
    stack_trace = Column(Text, nullable=False)
    repo_relative_path = Column(String(512), nullable=True)
    line_number = Column(Integer, nullable=True)
    container_id = Column(String(64), nullable=True)
    container_name = Column(String(128), nullable=True)
    host_metadata_json = Column(Text, nullable=True, default="{}")
    status = Column(String(32), default="new", nullable=False, index=True)  # new, analyzed, in_progress, resolved, ignored
    first_seen_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    occurrence_count = Column(Integer, default=1, nullable=False)

    project = relationship("Project", back_populates="errors")
    dossier = relationship("ResearchDossier", back_populates="error", uselist=False, cascade="all, delete-orphan")

    @property
    def host_metadata(self) -> dict[str, Any]:
        """Parsed host metadata dictionary."""
        if not self.host_metadata_json:
            return {}
        try:
            return json.loads(self.host_metadata_json)
        except Exception:
            return {}

    @host_metadata.setter
    def host_metadata(self, val: dict[str, Any]) -> None:
        self.host_metadata_json = json.dumps(val)


class ResearchDossier(Base):
    """Background AI research report containing root-cause analysis and patch plan."""

    __tablename__ = "research_dossiers"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    error_id = Column(String(36), ForeignKey("errors.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    root_cause = Column(Text, nullable=False)
    affected_files_json = Column(Text, nullable=False, default="[]")
    patch_plan = Column(Text, nullable=False)
    confidence_score = Column(Float, default=0.0, nullable=False)
    llm_model = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    error = relationship("CapturedError", back_populates="dossier")

    @property
    def affected_files(self) -> list[str]:
        if not self.affected_files_json:
            return []
        try:
            return json.loads(self.affected_files_json)
        except Exception:
            return []

    @affected_files.setter
    def affected_files(self, files: list[str]) -> None:
        self.affected_files_json = json.dumps(files)


class AuditLog(Base):
    """Audit record for remote operations executed via Tier 1, 2, or 3."""

    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), nullable=False)
    key_id = Column(String(36), nullable=True)
    tier = Column(String(16), nullable=False)
    command = Column(Text, nullable=False)
    cwd = Column(String(512), nullable=True)
    exit_code = Column(Integer, nullable=True)
    duration_ms = Column(Integer, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class BlockedIP(Base):
    """Persisted brute-force IP bans surviving daemon restarts."""

    __tablename__ = "blocked_ips"

    ip_address = Column(String(64), primary_key=True)
    reason = Column(String(256), nullable=False, default="auth_brute_force")
    strike_count = Column(Integer, nullable=False, default=1)
    blocked_until = Column(DateTime(timezone=True), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)


_engine: AsyncEngine | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    """Creates or returns singleton async engine."""
    global _engine, _sessionmaker
    if _engine is None:
        url = settings.DATABASE_URL
        connect_args = {}
        if url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
            _engine = create_async_engine(
                url,
                echo=False,
                connect_args=connect_args,
            )

            # Enforce SQLite WAL mode and busy timeout
            @event.listens_for(_engine.sync_engine, "connect")
            def set_sqlite_pragma(dbapi_connection, connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.close()
        else:
            _engine = create_async_engine(url, echo=False)

        _sessionmaker = async_sessionmaker(_engine, expire_on_commit=False, class_=AsyncSession)
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    """Returns initialized sessionmaker."""
    if _sessionmaker is None:
        get_engine()
    assert _sessionmaker is not None
    return _sessionmaker


async def init_db() -> None:
    """Initializes tables and ensures default tenant exists."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    assert _sessionmaker is not None
    async with _sessionmaker() as session:
        # Check if default tenant exists
        result = await session.execute(select(Tenant).where(Tenant.name == "default"))
        default_tenant = result.scalar_one_or_none()
        if not default_tenant:
            default_tenant = Tenant(id=str(uuid.uuid4()), name="default")
            session.add(default_tenant)
            await session.commit()
            logger.info("Initialized default tenant: %s", default_tenant.id)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Dependency injection session generator."""
    if _sessionmaker is None:
        get_engine()
    assert _sessionmaker is not None
    async with _sessionmaker() as session:
        yield session
