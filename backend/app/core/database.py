import asyncio
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import text
from app.core.config import Settings, settings
from app.core.logging import logger


def _is_pooled_postgres_host(url: str) -> bool:
    """Detects Neon / PgBouncer transaction-mode pooled hostnames (e.g. '*-pooler.*.neon.tech')."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except Exception:
        return False
    return "-pooler." in host or host.endswith("-pooler")


def build_engine_kwargs(url: str, cfg: Settings = settings) -> Dict[str, Any]:
    """Builds SQLAlchemy async engine kwargs preserving SQLite behavior and hardening PostgreSQL."""
    kwargs: Dict[str, Any] = {
        "echo": cfg.DEBUG,
        "future": True,
    }
    if url.startswith("sqlite"):
        return kwargs

    connect_args: Dict[str, Any] = {
        "timeout": float(cfg.DB_CONNECT_TIMEOUT_SECONDS),
        "command_timeout": float(cfg.DB_COMMAND_TIMEOUT_SECONDS),
    }

    # Note: asyncpg's statement_cache_size (default 100) is distinct from SQLAlchemy's
    # dialect-level prepared_statement_cache_size. Disable asyncpg statement caching on
    # PgBouncer transaction-mode pooled hosts (e.g. Neon '-pooler') for protocol safety.
    if cfg.DB_STATEMENT_CACHE_SIZE is not None:
        connect_args["statement_cache_size"] = int(cfg.DB_STATEMENT_CACHE_SIZE)
    elif _is_pooled_postgres_host(url):
        connect_args["statement_cache_size"] = 0

    kwargs.update({
        "pool_pre_ping": True,
        "pool_recycle": int(cfg.DB_POOL_RECYCLE_SECONDS),
        "pool_size": int(cfg.DB_POOL_SIZE),
        "max_overflow": int(cfg.DB_MAX_OVERFLOW),
        "pool_timeout": float(cfg.DB_POOL_TIMEOUT_SECONDS),
        "connect_args": connect_args,
    })
    return kwargs


_PERMANENT_ERROR_NAMES = frozenset({
    "InvalidPasswordError",
    "InvalidAuthorizationSpecificationError",
    "InvalidCatalogNameError",
    "InsufficientPrivilegeError",
    "AuthenticationError",
    "PostgresSyntaxError",
    "ProgrammingError",
    "UndefinedTableError",
    "UndefinedColumnError",
    "DataError",
    "IntegrityError",
})

EXPECTED_ALEMBIC_REVISION = "0004_merge_windows_and_audio"

REQUIRED_PRODUCTION_TABLES = (
    "users",
    "cases",
    "evidence",
    "entities",
    "relationships",
    "findings",
    "investigation_goals",
    "investigation_runs",
    "investigation_tasks",
    "leads",
    "audit_events",
    "audio_analyses",
    "audio_correlations",
)

REQUIRED_PRODUCTION_COLUMNS: Dict[str, Tuple[str, ...]] = {
    "cases": ("id", "case_number", "case_profile", "created_by_id", "assigned_investigator_id"),
    "audit_events": ("id", "case_id", "previous_hash", "current_hash", "sequence_number"),
    "audio_analyses": ("id", "evidence_id", "case_id", "full_transcript", "signal_metrics"),
    "audio_correlations": ("id", "analysis_id", "source_evidence_id", "case_id"),
}

_readiness_lock = asyncio.Lock()

# Process-local startup & readiness state (never stores credentials or DSNs)
startup_state: Dict[str, Any] = {
    "initialized": False,
    "db_ready": False,
    "schema_verified": False,
    "alembic_revision": None,
    "last_error_category": None,
    "last_probe_monotonic": 0.0,
    "last_probe_ok": False,
}

_TRANSIENT_ERROR_NAMES = frozenset({
    "TimeoutError",
    "ConnectionResetError",
    "ConnectionRefusedError",
    "ConnectionAbortedError",
    "BrokenPipeError",
    "OSError",
    "CannotConnectNowError",
    "ConnectionDoesNotExistError",
    "TooManyConnectionsError",
    "InterfaceError",
    "PoolTimeout",
    "OperationalError",
})


def classify_db_error(exc: BaseException) -> Tuple[str, bool]:
    """
    Classifies a database connectivity error as (category, is_transient).
    Permanent auth/config errors are never retried.
    """
    chain = []
    cur: Optional[BaseException] = exc
    seen = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        chain.append(cur)
        cur = cur.__cause__ or cur.__context__

    # Inspect permanent auth/config signals first across the entire exception chain
    for err in chain:
        name = type(err).__name__
        msg = str(err).lower()
        if isinstance(err, (ValueError, TypeError)) or name in _PERMANENT_ERROR_NAMES:
            return f"PERMANENT:{name}", False
        if any(
            token in msg
            for token in (
                "password authentication failed",
                "invalid password",
                "invalid authorization",
                "role ",
                "does not exist",
                "permission denied",
            )
        ):
            # Distinguish auth timeout (transient) from invalid password/role (permanent)
            if "timed out" not in msg:
                return f"PERMANENT:{name}", False

    for err in chain:
        name = type(err).__name__
        msg = str(err).lower()
        if isinstance(err, (TimeoutError, asyncio.TimeoutError)) or "timed out" in msg:
            return f"TRANSIENT_TIMEOUT:{name}", True
        if name in _TRANSIENT_ERROR_NAMES:
            return f"TRANSIENT:{name}", True

    return f"UNKNOWN:{type(exc).__name__}", False


async def verify_db_connectivity(
    target_engine=None,
    *,
    max_retries: Optional[int] = None,
    base_delay: Optional[float] = None,
    max_backoff: Optional[float] = None,
    total_budget: Optional[float] = None,
    attempt_timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Reusable bounded read-only connectivity check (executes SELECT 1 only).
    Retries ONLY transient connection/timeout failures with exponential backoff
    within a strict total time budget. Never retries mutations, uploads, or migrations.
    Logs only sanitized metadata (never credentials or complete database URLs).
    """
    eng = target_engine if target_engine is not None else engine
    eff_retries = int(max_retries if max_retries is not None else settings.DB_CONNECT_MAX_RETRIES)
    eff_base = float(base_delay if base_delay is not None else settings.DB_CONNECT_RETRY_BASE_DELAY_SECONDS)
    eff_max_backoff = float(max_backoff if max_backoff is not None else settings.DB_CONNECT_RETRY_MAX_BACKOFF_SECONDS)
    eff_budget = float(total_budget if total_budget is not None else settings.DB_CONNECT_RETRY_BUDGET_SECONDS)
    eff_attempt_timeout = float(attempt_timeout if attempt_timeout is not None else settings.DB_CONNECT_TIMEOUT_SECONDS)

    start = time.monotonic()
    last_exc: Optional[BaseException] = None
    last_category = "UNKNOWN"

    for attempt in range(1, max(1, eff_retries) + 1):
        elapsed = time.monotonic() - start
        remaining = eff_budget - elapsed
        if attempt > 1 and remaining <= 0:
            last_category = "BUDGET_EXHAUSTED"
            logger.error(
                f"DB connectivity check aborted after {attempt - 1} attempt(s): "
                f"elapsed={elapsed:.3f}s budget={eff_budget:.3f}s category={last_category}"
            )
            break

        per_call_timeout = min(eff_attempt_timeout, max(0.05, remaining)) if eff_budget > 0 else eff_attempt_timeout
        try:
            async def _ping() -> None:
                async with eng.connect() as conn:
                    await conn.execute(text("SELECT 1"))

            await asyncio.wait_for(_ping(), timeout=per_call_timeout)
            total_elapsed = time.monotonic() - start
            logger.info(
                f"DB connectivity check succeeded: attempt={attempt}/{eff_retries} "
                f"elapsed={total_elapsed:.3f}s"
            )
            return {
                "connected": True,
                "attempts": attempt,
                "elapsed_seconds": round(total_elapsed, 4),
                "failure_category": None,
            }
        except Exception as exc:
            last_exc = exc
            category, is_transient = classify_db_error(exc)
            last_category = category
            elapsed = time.monotonic() - start
            logger.warning(
                f"DB connectivity attempt failed: attempt={attempt}/{eff_retries} "
                f"elapsed={elapsed:.3f}s category={category} transient={is_transient}"
            )
            if not is_transient or attempt >= eff_retries:
                break

            delay = min(eff_max_backoff, eff_base * (2 ** (attempt - 1)))
            remaining = eff_budget - (time.monotonic() - start)
            if remaining <= 0:
                last_category = "BUDGET_EXHAUSTED"
                break
            sleep_for = min(delay, remaining)
            logger.info(
                f"Retrying DB connectivity check: next_attempt={attempt + 1}/{eff_retries} "
                f"backoff={sleep_for:.3f}s remaining_budget={remaining:.3f}s"
            )
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)

    total_elapsed = time.monotonic() - start
    logger.error(
        f"DB connectivity check failed permanently: attempts={attempt} "
        f"elapsed={total_elapsed:.3f}s category={last_category}"
    )
    if last_exc is not None:
        raise last_exc
    raise TimeoutError(f"DB connectivity check failed: {last_category}")


db_url = settings.get_database_url()
logger.info(f"Initializing database engine: {settings.get_redacted_database_url()}")

engine_kwargs = build_engine_kwargs(db_url, settings)
engine = create_async_engine(db_url, **engine_kwargs)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False
)

class Base(DeclarativeBase):
    pass

async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()

async def _ensure_table_columns(conn, dialect_name: str, table: str, specs: dict[str, str]) -> None:
    """Adds missing legacy columns safely for SQLite or PostgreSQL."""
    if dialect_name == "sqlite":
        res = await conn.execute(text(f"PRAGMA table_info({table})"))
        cols = {row[1] for row in res.fetchall()}
    else:
        res = await conn.execute(
            text("SELECT column_name FROM information_schema.columns WHERE table_name = :t"),
            {"t": table},
        )
        cols = {row[0] for row in res.fetchall()}
    if not cols:
        return
    for col_name, col_ddl in specs.items():
        if col_name not in cols:
            await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_ddl}"))


async def verify_required_schema(
    target_engine=None,
    *,
    expected_revision: str = EXPECTED_ALEMBIC_REVISION,
) -> Dict[str, Any]:
    """
    Read-only production schema verification (zero DDL, zero mutations).
    Confirms all required tables, migration-introduced columns, and exact
    expected Alembic revision. Raises RuntimeError on any incompatibility.
    """
    eng = target_engine if target_engine is not None else engine
    async with eng.connect() as conn:
        dialect_name = conn.dialect.name.lower()
        if dialect_name == "sqlite":
            res = await conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='table'")
            )
        else:
            res = await conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
        existing_tables = {row[0] for row in res.fetchall()}

        missing = [t for t in REQUIRED_PRODUCTION_TABLES if t not in existing_tables]
        if missing:
            raise RuntimeError(
                f"Incompatible database schema: missing required tables {missing}. "
                "Run 'alembic upgrade head' before starting the application."
            )

        # Verify required migration-introduced columns
        missing_columns: Dict[str, list[str]] = {}
        for table_name, req_cols in REQUIRED_PRODUCTION_COLUMNS.items():
            if dialect_name == "sqlite":
                col_res = await conn.execute(text(f"PRAGMA table_info({table_name})"))
                present = {row[1] for row in col_res.fetchall()}
            else:
                col_res = await conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = :t"
                    ),
                    {"t": table_name},
                )
                present = {row[0] for row in col_res.fetchall()}
            absent = [c for c in req_cols if c not in present]
            if absent:
                missing_columns[table_name] = absent
        if missing_columns:
            raise RuntimeError(
                f"Incompatible database schema: missing required columns {missing_columns}. "
                "Run 'alembic upgrade head' before starting the application."
            )

        # Verify expected Alembic revision
        alembic_rev = None
        if "alembic_version" in existing_tables:
            rev_res = await conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))
            row = rev_res.first()
            alembic_rev = row[0] if row else None

        if expected_revision and alembic_rev != expected_revision:
            raise RuntimeError(
                f"Incompatible database revision: expected '{expected_revision}', got '{alembic_rev}'."
            )

        return {
            "schema_verified": True,
            "alembic_revision": alembic_rev,
            "table_count": len(existing_tables),
        }


async def check_readiness_cached(target_engine=None, *, ttl_seconds: Optional[float] = None) -> Dict[str, Any]:
    """
    Serialized, cached read-only readiness probe (SELECT 1, 5s timeout, 1 attempt).
    Prevents concurrent recovery probes from flooding the database.
    If schema was not yet verified (e.g. degraded startup recovery), runs
    verify_required_schema() before transitioning to ready.
    """
    eng = target_engine if target_engine is not None else engine
    ttl = float(ttl_seconds if ttl_seconds is not None else settings.DB_HEALTH_CACHE_TTL_SECONDS)

    def _snapshot(cached: bool) -> Dict[str, Any]:
        return {
            "db_ready": bool(startup_state["last_probe_ok"]),
            "schema_verified": bool(startup_state["schema_verified"]),
            "alembic_revision": startup_state["alembic_revision"],
            "cached": cached,
        }

    now = time.monotonic()
    if (
        startup_state["last_probe_monotonic"] > 0
        and (now - startup_state["last_probe_monotonic"]) < ttl
    ):
        return _snapshot(cached=True)

    async with _readiness_lock:
        # Re-check cache after acquiring lock so concurrent callers reuse the single probe
        now = time.monotonic()
        if (
            startup_state["last_probe_monotonic"] > 0
            and (now - startup_state["last_probe_monotonic"]) < ttl
        ):
            return _snapshot(cached=True)

        try:
            await verify_db_connectivity(
                eng,
                max_retries=1,
                attempt_timeout=5.0,
                total_budget=5.0,
            )
            if settings.is_production() and not startup_state["schema_verified"]:
                schema_info = await verify_required_schema(eng)
                startup_state["schema_verified"] = True
                startup_state["alembic_revision"] = schema_info["alembic_revision"]
                startup_state["initialized"] = True
                logger.info(
                    f"Database recovery succeeded: alembic_revision={schema_info['alembic_revision']} "
                    f"tables={schema_info['table_count']}"
                )
            startup_state["db_ready"] = True
            startup_state["last_probe_ok"] = True
            startup_state["last_error_category"] = None
        except Exception as exc:
            cat, _ = classify_db_error(exc)
            startup_state["db_ready"] = False
            startup_state["last_probe_ok"] = False
            startup_state["last_error_category"] = cat
            if isinstance(exc, RuntimeError):
                startup_state["schema_verified"] = False
        finally:
            startup_state["last_probe_monotonic"] = time.monotonic()

        return _snapshot(cached=False)


async def init_db():
    # Import all models to ensure mappers registered
    import app.models  # noqa

    current_url = settings.get_database_url()
    is_prod_postgres = settings.is_production() and not current_url.startswith("sqlite")

    if is_prod_postgres:
        logger.info(
            "Production PostgreSQL mode: skipping redundant create_all/ALTER DDL; "
            "verifying connectivity and Alembic-managed schema."
        )
        await verify_db_connectivity(
            engine,
            attempt_timeout=settings.DB_STARTUP_ATTEMPT_TIMEOUT_SECONDS,
            total_budget=settings.DB_STARTUP_RETRY_BUDGET_SECONDS,
        )
        schema_info = await verify_required_schema(engine)
        startup_state.update({
            "initialized": True,
            "db_ready": True,
            "schema_verified": True,
            "alembic_revision": schema_info["alembic_revision"],
            "last_error_category": None,
            "last_probe_monotonic": time.monotonic(),
            "last_probe_ok": True,
        })
        logger.info(
            f"Production database verified: alembic_revision={schema_info['alembic_revision']} "
            f"tables={schema_info['table_count']}"
        )
        return

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        # Run legacy column checks inside a savepoint so an unexpected DDL error cannot abort a PG transaction
        dialect_name = conn.dialect.name.lower()
        json_empty_list = "JSON DEFAULT '[]'" if dialect_name == "sqlite" else "JSONB DEFAULT '[]'::jsonb"
        json_empty_obj = "JSON DEFAULT '{}'" if dialect_name == "sqlite" else "JSONB DEFAULT '{}'::jsonb"
        try:
            async with conn.begin_nested():
                if dialect_name == "sqlite" or dialect_name in ("postgresql", "postgres"):
                    await _ensure_table_columns(
                        conn,
                        dialect_name,
                        "leads",
                        {
                            "priority": "VARCHAR(20) DEFAULT 'MEDIUM'",
                            "supporting_findings": json_empty_list,
                            "reasoning_factors": json_empty_list,
                            "analysis_details": json_empty_obj,
                            "disclaimer": "TEXT DEFAULT 'Investigative aid provided for officer/analyst review. Does not constitute a determination of guilt or administrative finding.'",
                        },
                    )
                    await _ensure_table_columns(
                        conn,
                        dialect_name,
                        "audit_events",
                        {
                            "current_hash": "VARCHAR(64)",
                            "previous_hash": "VARCHAR(64)",
                            "sequence_number": "INTEGER DEFAULT 0",
                        },
                    )
                    await _ensure_table_columns(
                        conn,
                        dialect_name,
                        "cases",
                        {
                            "created_by_id": "VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL",
                            "assigned_investigator_id": "VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL",
                            "case_profile": "VARCHAR(50)",
                        },
                    )
        except Exception as e:
            logger.debug(f"Schema column check skipped or failed: {e}")

    startup_state.update({
        "initialized": True,
        "db_ready": True,
        "schema_verified": True,
        "last_error_category": None,
        "last_probe_monotonic": time.monotonic(),
        "last_probe_ok": True,
    })
    logger.info("Database tables verified/created successfully.")
