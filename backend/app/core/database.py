from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import text
from app.core.config import settings
from app.core.logging import logger

db_url = settings.get_database_url()
logger.info(f"Initializing database engine: {db_url}")

engine = create_async_engine(
    db_url,
    echo=settings.DEBUG,
    future=True
)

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
        finally:
            await session.close()

async def init_db():
    # Import all models to ensure mappers registered
    import app.models  # noqa
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        
        # Dialect-aware schema migrations / column checks
        dialect_name = conn.dialect.name.lower()
        try:
            if dialect_name == "sqlite":
                res = await conn.execute(text("PRAGMA table_info(leads)"))
                cols = [row[1] for row in res.fetchall()]
                if cols:
                    if "priority" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN priority VARCHAR(20) DEFAULT 'MEDIUM'"))
                    if "supporting_findings" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN supporting_findings JSON DEFAULT '[]'"))
                    if "reasoning_factors" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN reasoning_factors JSON DEFAULT '[]'"))
                    if "disclaimer" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN disclaimer TEXT DEFAULT 'Investigative aid provided for officer/analyst review. Does not constitute a determination of guilt or administrative finding.'"))

                # Verify audit_events table columns
                res_audit = await conn.execute(text("PRAGMA table_info(audit_events)"))
                audit_cols = [row[1] for row in res_audit.fetchall()]
                if audit_cols:
                    if "current_hash" not in audit_cols:
                        await conn.execute(text("ALTER TABLE audit_events ADD COLUMN current_hash VARCHAR(64)"))
                    if "previous_hash" not in audit_cols:
                        await conn.execute(text("ALTER TABLE audit_events ADD COLUMN previous_hash VARCHAR(64)"))
                    if "sequence_number" not in audit_cols:
                        await conn.execute(text("ALTER TABLE audit_events ADD COLUMN sequence_number INTEGER DEFAULT 0"))

                # Verify cases table columns for ownership and assignment
                res_cases = await conn.execute(text("PRAGMA table_info(cases)"))
                cases_cols = [row[1] for row in res_cases.fetchall()]
                if cases_cols:
                    if "created_by_id" not in cases_cols:
                        await conn.execute(text("ALTER TABLE cases ADD COLUMN created_by_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL"))
                    if "assigned_investigator_id" not in cases_cols:
                        await conn.execute(text("ALTER TABLE cases ADD COLUMN assigned_investigator_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL"))

            elif dialect_name in ("postgresql", "postgres"):
                # PostgreSQL information_schema verification
                res = await conn.execute(text(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = 'leads'"
                ))
                cols = [row[0] for row in res.fetchall()]
                if cols:
                    if "priority" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN priority VARCHAR(20) DEFAULT 'MEDIUM'"))
                    if "supporting_findings" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN supporting_findings JSONB DEFAULT '[]'::jsonb"))
                    if "reasoning_factors" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN reasoning_factors JSONB DEFAULT '[]'::jsonb"))
                    if "disclaimer" not in cols:
                        await conn.execute(text("ALTER TABLE leads ADD COLUMN disclaimer TEXT DEFAULT 'Investigative aid provided for officer/analyst review. Does not constitute a determination of guilt or administrative finding.'"))

                # Verify audit_events columns in PostgreSQL
                res_audit = await conn.execute(text(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_events'"
                ))
                audit_cols = [row[0] for row in res_audit.fetchall()]
                if audit_cols:
                    if "current_hash" not in audit_cols:
                        await conn.execute(text("ALTER TABLE audit_events ADD COLUMN current_hash VARCHAR(64)"))
                    if "previous_hash" not in audit_cols:
                        await conn.execute(text("ALTER TABLE audit_events ADD COLUMN previous_hash VARCHAR(64)"))
                    if "sequence_number" not in audit_cols:
                        await conn.execute(text("ALTER TABLE audit_events ADD COLUMN sequence_number INTEGER DEFAULT 0"))

                # Verify cases columns in PostgreSQL
                res_cases = await conn.execute(text(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = 'cases'"
                ))
                cases_cols = [row[0] for row in res_cases.fetchall()]
                if cases_cols:
                    if "created_by_id" not in cases_cols:
                        await conn.execute(text("ALTER TABLE cases ADD COLUMN created_by_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL"))
                    if "assigned_investigator_id" not in cases_cols:
                        await conn.execute(text("ALTER TABLE cases ADD COLUMN assigned_investigator_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL"))

        except Exception as e:
            logger.debug(f"Schema column check skipped or failed: {e}")

    logger.info("Database tables verified/created successfully.")
