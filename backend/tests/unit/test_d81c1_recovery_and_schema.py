"""D8.1C.1 — Isolated tests for degraded startup recovery, full schema checks, concurrency, and 503 outage handling."""
import asyncio
from contextlib import asynccontextmanager

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import OperationalError

from app.core import database as db_mod
from app.core.config import settings
from app.core.database import get_db
from app.main import app


class _FullConn:
    dialect = type("D", (), {"name": "postgresql"})()

    def __init__(self, tables=None, columns=None, alembic_rev=db_mod.EXPECTED_ALEMBIC_REVISION):
        self._tables = list(tables if tables is not None else list(db_mod.REQUIRED_PRODUCTION_TABLES) + ["alembic_version"])
        self._columns = dict(columns if columns is not None else db_mod.REQUIRED_PRODUCTION_COLUMNS)
        self._alembic_rev = alembic_rev

    async def execute(self, stmt, params=None):
        sql = str(stmt)
        if "alembic_version" in sql:
            rev = self._alembic_rev
            return type("R", (), {"first": lambda _s: (rev,) if rev else None})()
        if "pg_tables" in sql:
            tbls = self._tables
            return type("R", (), {"fetchall": lambda _s: [(t,) for t in tbls]})()
        if "information_schema.columns" in sql:
            tname = (params or {}).get("t", "")
            cols = self._columns.get(tname, ())
            return type("R", (), {"fetchall": lambda _s: [(c,) for c in cols]})()
        return type("R", (), {"first": lambda _s: (1,), "fetchall": lambda _s: [(1,)]})()


class _ToggleEngine:
    def __init__(self, *, available=False, delay=0.0, **conn_kwargs):
        self.available = available
        self.delay = delay
        self.conn_kwargs = conn_kwargs
        self.connect_calls = 0

    @asynccontextmanager
    async def connect(self):
        self.connect_calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if not self.available:
            raise OperationalError("SELECT 1", {}, TimeoutError("Authentication timed out SECRET_DB_TOKEN"))
        yield _FullConn(**self.conn_kwargs)


@pytest.fixture(autouse=True)
def _reset_state():
    snap = dict(db_mod.startup_state)
    yield
    db_mod.startup_state.clear()
    db_mod.startup_state.update(snap)


@pytest.mark.asyncio
async def test_degraded_startup_recovers_to_ready_with_full_schema_check(monkeypatch):
    eng = _ToggleEngine(available=False)
    monkeypatch.setattr(db_mod, "engine", eng)
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(type(settings), "get_database_url", lambda self: "postgresql+asyncpg://u:p@ep-abc-pooler.neon.tech/neondb")
    monkeypatch.setattr(settings, "DB_HEALTH_CACHE_TTL_SECONDS", 15.0)
    db_mod.startup_state.update({
        "initialized": False,
        "db_ready": False,
        "schema_verified": False,
        "alembic_revision": None,
        "last_probe_monotonic": 0.0,
        "last_probe_ok": False,
    })

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. During outage: live=200, ready=503, /api/health=degraded
        assert (await client.get("/api/health/live")).status_code == 200
        r_down = await client.get("/api/health/ready")
        assert r_down.status_code == 503
        assert "SECRET_DB_TOKEN" not in r_down.text
        h_down = (await client.get("/api/health")).json()
        assert h_down["status"] == "degraded"

        # 2. DB comes back online -> readiness verifies SELECT 1 + full schema + revision
        eng.available = True
        db_mod.startup_state["last_probe_monotonic"] = 0.0
        r_up = await client.get("/api/health/ready")
        assert r_up.status_code == 200
        assert r_up.json()["status"] == "ready"
        assert r_up.json()["schema_verified"] is True
        assert db_mod.startup_state["initialized"] is True
        assert db_mod.startup_state["alembic_revision"] == db_mod.EXPECTED_ALEMBIC_REVISION

        # 3. /api/health stays consistent
        h_up = (await client.get("/api/health")).json()
        assert h_up["status"] == "ready"
        assert h_up["database"]["status"] == "ready"


@pytest.mark.asyncio
async def test_concurrent_readiness_checks_issue_single_probe(monkeypatch):
    eng = _ToggleEngine(available=True, delay=0.05)
    monkeypatch.setattr(db_mod, "engine", eng)
    monkeypatch.setattr(settings, "ENV", "development")
    monkeypatch.setattr(settings, "DB_HEALTH_CACHE_TTL_SECONDS", 15.0)
    db_mod.startup_state.update({
        "initialized": True,
        "db_ready": False,
        "schema_verified": True,
        "last_probe_monotonic": 0.0,
        "last_probe_ok": False,
    })

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        responses = await asyncio.gather(*[client.get("/api/health/ready") for _ in range(8)])
    assert all(r.status_code == 200 for r in responses)
    assert eng.connect_calls == 1


@pytest.mark.asyncio
async def test_reachable_db_with_missing_column_or_wrong_revision_stays_not_ready(monkeypatch):
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(type(settings), "get_database_url", lambda self: "postgresql+asyncpg://u:p@ep-abc-pooler.neon.tech/neondb")
    db_mod.startup_state.update({
        "initialized": False,
        "db_ready": False,
        "schema_verified": False,
        "alembic_revision": None,
        "last_probe_monotonic": 0.0,
        "last_probe_ok": False,
    })

    # Missing cases.case_profile column
    bad_cols = dict(db_mod.REQUIRED_PRODUCTION_COLUMNS)
    bad_cols["cases"] = ("id", "case_number")
    monkeypatch.setattr(db_mod, "engine", _ToggleEngine(available=True, columns=bad_cols))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_col = await client.get("/api/health/ready")
        assert r_col.status_code == 503
        assert db_mod.startup_state["schema_verified"] is False

        # Wrong Alembic revision
        db_mod.startup_state["last_probe_monotonic"] = 0.0
        monkeypatch.setattr(db_mod, "engine", _ToggleEngine(available=True, alembic_rev="0003_add_case_profile_column"))
        r_rev = await client.get("/api/health/ready")
        assert r_rev.status_code == 503
        assert db_mod.startup_state["schema_verified"] is False


@pytest.mark.asyncio
async def test_login_returns_sanitized_503_on_transient_db_outage():
    class _FailingSession:
        async def execute(self, *args, **kwargs):
            raise OperationalError("SELECT 1", {}, TimeoutError("Authentication timed out SUPER_SECRET_999"))

    async def _override_db():
        yield _FailingSession()

    prev = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_db
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            res = await client.post("/api/auth/login", json={"username": "u", "password": "wrongpassword"})
        assert res.status_code == 503
        assert "SUPER_SECRET_999" not in res.text
        assert "SELECT" not in res.text
    finally:
        if prev is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = prev
