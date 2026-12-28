from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import text
from app.core.config import settings
from app.core.logging import logger

db_url = settings.get_database_url()
logger.info(f"Initializing database engine: {settings.get_redacted_database_url()}")

engine_kwargs = {
    "echo": settings.DEBUG,
    "future": True,
}
if not db_url.startswith("sqlite"):
    engine_kwargs.update({
        "pool_pre_ping": True,
        "pool_recycle": 300,
        "pool_size": 5,
        "max_overflow": 10,
    })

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


async def init_db():
    # Import all models to ensure mappers registered
    import app.models  # noqa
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

    logger.info("Database tables verified/created successfully.")
