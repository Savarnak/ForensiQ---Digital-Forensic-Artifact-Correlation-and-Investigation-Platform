"""D8.1C — Isolated regression tests for production startup hardening and health semantics."""
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import create_async_engine

from app.core import database as db_mod
from app.core.config import settings
from app.main import app


class _DummyConn:
    dialect = type("D", (), {"name": "postgresql"})()

    def __init__(self, tables=None, alembic_rev="0004_merge_windows_and_audio"):
        self._tables = list(tables or db_mod.REQUIRED_PRODUCTION_TABLES)
        self._alembic_rev = alembic_rev

    async def execute(self, stmt, params=None):
        sql = str(stmt)
        if "alembic_version" in sql:
            rev = self._alembic_rev
            return type("R", (), {"first": lambda _s: (rev,) if rev else None})()
        if "pg_tables" in sql or "sqlite_master" in sql:
            tbls = self._tables
            return type("R", (), {"fetchall": lambda _s: [(t,) for t in tbls]})()
        if "information_schema.columns" in sql:
            tname = (params or {}).get("t", "")
            cols = db_mod.REQUIRED_PRODUCTION_COLUMNS.get(tname, ())
            return type("R", (), {"fetchall": lambda _s: [(c,) for c in cols]})()
        return type("R", (), {"first": lambda _s: (1,), "fetchall": lambda _s: [(1,)]})()


class _FakeEngine:
    def __init__(self, outcomes, tables=None, alembic_rev="0004_merge_windows_and_audio"):
        self._outcomes = list(outcomes)
        self._tables = list(tables or list(db_mod.REQUIRED_PRODUCTION_TABLES) + ["alembic_version"])
        self._alembic_rev = alembic_rev
        self.connect_calls = 0
        self.begin_calls = 0

    @asynccontextmanager
    async def connect(self):
        self.connect_calls += 1
        outcome = self._outcomes.pop(0) if self._outcomes else None
        if isinstance(outcome, BaseException):
            raise outcome
        yield _DummyConn(self._tables, self._alembic_rev)

    @asynccontextmanager
    async def begin(self):
        self.begin_calls += 1
        yield _DummyConn(self._tables, self._alembic_rev)


@pytest.fixture(autouse=True)
def _reset_startup_state():
    snap = dict(db_mod.startup_state)
    yield
    db_mod.startup_state.clear()
    db_mod.startup_state.update(snap)


def test_timeout_and_retry_budget_are_consistent():
    assert settings.DB_CONNECT_RETRY_BUDGET_SECONDS >= settings.DB_CONNECT_TIMEOUT_SECONDS
    assert settings.DB_STARTUP_RETRY_BUDGET_SECONDS >= settings.DB_STARTUP_ATTEMPT_TIMEOUT_SECONDS


def test_classify_sql_and_schema_errors_as_permanent():
    class UndefinedTableError(Exception):
        pass

    cat, is_t = db_mod.classify_db_error(UndefinedTableError("relation 'audio_analyses' does not exist"))
    assert is_t is False
    assert cat.startswith("PERMANENT:")


@pytest.mark.asyncio
async def test_production_startup_skips_ddl_and_verifies_schema(monkeypatch):
    eng = _FakeEngine([None, None])
    monkeypatch.setattr(db_mod, "engine", eng)
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(
        type(settings),
        "get_database_url",
        lambda self: "postgresql+asyncpg://u:p@ep-abc-pooler.neon.tech/neondb",
    )

    await db_mod.init_db()
    assert eng.begin_calls == 0  # Zero create_all / ALTER DDL in production!
    assert db_mod.startup_state["db_ready"] is True
    assert db_mod.startup_state["schema_verified"] is True
    assert db_mod.startup_state["alembic_revision"] == "0004_merge_windows_and_audio"


@pytest.mark.asyncio
async def test_production_startup_missing_schema_fails_fast(monkeypatch):
    eng = _FakeEngine([None, None], tables=["users", "cases"])  # missing required tables
    monkeypatch.setattr(db_mod, "engine", eng)
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(
        type(settings),
        "get_database_url",
        lambda self: "postgresql+asyncpg://u:p@ep-abc-pooler.neon.tech/neondb",
    )

    with pytest.raises(RuntimeError, match="missing required tables"):
        await db_mod.init_db()


@pytest.mark.asyncio
async def test_production_startup_transient_recovery(monkeypatch):
    eng = _FakeEngine([
        OperationalError("SELECT 1", {}, TimeoutError("Authentication timed out")),
        None,
        None,
    ])
    monkeypatch.setattr(db_mod, "engine", eng)
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "DB_CONNECT_RETRY_BASE_DELAY_SECONDS", 0.01)
    monkeypatch.setattr(
        type(settings),
        "get_database_url",
        lambda self: "postgresql+asyncpg://u:p@ep-abc-pooler.neon.tech/neondb",
    )

    await db_mod.init_db()
    assert db_mod.startup_state["db_ready"] is True
    assert eng.connect_calls == 3  # 1 failed ping + 1 ok ping + 1 schema check


@pytest.mark.asyncio
async def test_sqlite_dev_startup_preserves_create_all(tmp_path: Path, monkeypatch):
    eng = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'dev_d81c.db').as_posix()}")
    monkeypatch.setattr(db_mod, "engine", eng)
    monkeypatch.setattr(settings, "ENV", "development")
    try:
        await db_mod.init_db()
        assert db_mod.startup_state["initialized"] is True
        assert db_mod.startup_state["db_ready"] is True
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_liveness_and_readiness_endpoints_and_caching(monkeypatch):
    eng_ok = _FakeEngine([None])
    monkeypatch.setattr(db_mod, "engine", eng_ok)
    db_mod.startup_state.update({
        "initialized": True,
        "db_ready": True,
        "schema_verified": True,
        "last_probe_monotonic": 0.0,
        "last_probe_ok": False,
    })

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Liveness: 200 with zero DB calls
        live = await client.get("/api/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "alive"
        assert eng_ok.connect_calls == 0

        # Readiness: 200, second call served from cache (no extra DB connection)
        r1 = await client.get("/api/health/ready")
        assert r1.status_code == 200
        assert r1.json()["status"] == "ready"
        assert eng_ok.connect_calls == 1

        r2 = await client.get("/api/health/ready")
        assert r2.status_code == 200
        assert eng_ok.connect_calls == 1  # Cached!

        # Simulate DB outage -> readiness returns 503 without leaking secrets
        eng_down = _FakeEngine([OperationalError("SELECT 1", {}, TimeoutError("Auth timeout SECRET_XYZ"))])
        monkeypatch.setattr(db_mod, "engine", eng_down)
        db_mod.startup_state["last_probe_monotonic"] = 0.0
        r_down = await client.get("/api/health/ready")
        assert r_down.status_code == 503
        assert r_down.json()["status"] == "not_ready"
        assert "SECRET_XYZ" not in r_down.text

        # Liveness still 200 during DB outage
        assert (await client.get("/api/health/live")).status_code == 200

        # Backward-compatible /api/health reports degraded when DB is unavailable
        h_deg = await client.get("/api/health")
        assert h_deg.status_code == 200
        assert h_deg.json()["status"] == "degraded"
        assert h_deg.json()["database"]["status"] == "unavailable"
