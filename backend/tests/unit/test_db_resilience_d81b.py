"""D8.1B — Isolated regression tests for database connection resilience."""
import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import Settings
from app.core.database import (
    build_engine_kwargs,
    classify_db_error,
    verify_db_connectivity,
)


class _FakeConn:
    async def execute(self, _stmt):
        return 1


class _FakeEngine:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.calls = 0

    @asynccontextmanager
    async def connect(self):
        self.calls += 1
        outcome = self._outcomes.pop(0) if self._outcomes else None
        if isinstance(outcome, BaseException):
            raise outcome
        if callable(outcome):
            await outcome()
        yield _FakeConn()


def test_postgres_pooled_engine_kwargs():
    cfg = Settings(ENV="development", DATABASE_URL="postgresql://u:p@ep-abc-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require")
    kwargs = build_engine_kwargs(cfg.get_database_url(), cfg)
    assert kwargs["pool_pre_ping"] is True
    assert kwargs["pool_recycle"] == 300
    assert kwargs["pool_size"] == 2
    assert kwargs["max_overflow"] == 3
    assert kwargs["pool_timeout"] == 30.0
    assert kwargs["connect_args"]["timeout"] == 60.0
    assert kwargs["connect_args"]["command_timeout"] == 60.0
    assert kwargs["connect_args"]["statement_cache_size"] == 0


def test_postgres_direct_engine_kwargs_leaves_statement_cache_default():
    cfg = Settings(ENV="development", DATABASE_URL="postgresql://u:p@ep-abc.ap-southeast-1.aws.neon.tech/neondb?sslmode=require")
    kwargs = build_engine_kwargs(cfg.get_database_url(), cfg)
    assert "statement_cache_size" not in kwargs["connect_args"]
    assert kwargs["pool_size"] == 2
    assert kwargs["max_overflow"] == 3


def test_sqlite_compatibility_preserved():
    cfg = Settings(ENV="development")
    kwargs = build_engine_kwargs("sqlite+aiosqlite:///test.db", cfg)
    assert kwargs == {"echo": cfg.DEBUG, "future": True}


@pytest.mark.asyncio
async def test_sqlite_connectivity_succeeds_first_attempt(tmp_path: Path):
    eng = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'd81b.db').as_posix()}")
    try:
        res = await verify_db_connectivity(eng, max_retries=3, base_delay=0.01, total_budget=5.0)
        assert res["connected"] is True
        assert res["attempts"] == 1
        assert res["failure_category"] is None
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_transient_failure_recovers():
    eng = _FakeEngine([
        OperationalError("SELECT 1", {}, TimeoutError("Authentication timed out")),
        None,
    ])
    res = await verify_db_connectivity(
        eng, max_retries=3, base_delay=0.01, max_backoff=0.05, total_budget=5.0
    )
    assert res["connected"] is True
    assert res["attempts"] == 2
    assert eng.calls == 2


@pytest.mark.asyncio
async def test_permanent_auth_failure_does_not_retry():
    class InvalidPasswordError(Exception):
        pass

    eng = _FakeEngine([
        InvalidPasswordError("password authentication failed for user secret_user"),
        None,
    ])
    with pytest.raises(InvalidPasswordError):
        await verify_db_connectivity(
            eng, max_retries=3, base_delay=0.01, total_budget=5.0
        )
    assert eng.calls == 1


def test_classify_auth_timeout_is_transient_and_bad_password_is_permanent():
    cat_t, is_t = classify_db_error(OperationalError("SELECT 1", {}, TimeoutError("Authentication timed out")))
    assert is_t is True
    assert "TIMEOUT" in cat_t

    cat_p, is_p = classify_db_error(Exception("password authentication failed for user admin"))
    assert is_p is False
    assert cat_p.startswith("PERMANENT:")


@pytest.mark.asyncio
async def test_retry_exhaustion():
    eng = _FakeEngine([
        ConnectionResetError("connection reset"),
        ConnectionResetError("connection reset"),
        ConnectionResetError("connection reset"),
    ])
    with pytest.raises(ConnectionResetError):
        await verify_db_connectivity(
            eng, max_retries=3, base_delay=0.01, max_backoff=0.02, total_budget=5.0
        )
    assert eng.calls == 3


@pytest.mark.asyncio
async def test_timeout_enforcement():
    async def _hang():
        await asyncio.sleep(5.0)

    eng = _FakeEngine([_hang, _hang])
    with pytest.raises(asyncio.TimeoutError):
        await verify_db_connectivity(
            eng,
            max_retries=2,
            base_delay=0.01,
            attempt_timeout=0.1,
            total_budget=0.4,
        )
    assert eng.calls >= 1


@pytest.mark.asyncio
async def test_credential_safe_logging(caplog):
    secret = "SUPER_SECRET_PASSWORD_DO_NOT_LOG_98765"
    dsn = f"postgresql+asyncpg://real_user:{secret}@ep-abc-pooler.neon.tech/neondb"
    eng = _FakeEngine([OperationalError("SELECT 1", {}, Exception(f"Authentication timed out for {dsn}"))])
    with caplog.at_level(logging.DEBUG, logger="argus"):
        with pytest.raises(OperationalError):
            await verify_db_connectivity(eng, max_retries=1, base_delay=0.01, total_budget=1.0)
    combined = "\n".join(r.getMessage() for r in caplog.records)
    assert secret not in combined
    assert "real_user" not in combined
    assert "postgresql+asyncpg://" not in combined
