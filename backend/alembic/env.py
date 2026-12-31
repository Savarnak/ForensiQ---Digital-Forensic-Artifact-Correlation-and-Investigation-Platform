import asyncio
from logging.config import fileConfig
import os
from pathlib import Path
import sys

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

# Ensure backend package is importable regardless of working directory
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Load backend/.env without overriding existing environment variables
_env_path = BACKEND_DIR / ".env"
if _env_path.is_file():
    load_dotenv(dotenv_path=_env_path, override=False)

import app.models  # noqa: E402,F401 - register all SQLAlchemy models on Base.metadata
from app.core.config import Settings, settings  # noqa: E402
from app.core.database import Base, build_engine_kwargs  # noqa: E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_database_url() -> str:
    """Resolves migration target URL from CLI -x db_url, ALEMBIC_DATABASE_URL, or Settings."""
    x_args = context.get_x_argument(as_dictionary=True)
    raw = (
        x_args.get("db_url")
        or os.getenv("ALEMBIC_DATABASE_URL")
        or config.get_main_option("sqlalchemy.url")
        or settings.get_database_url()
    )
    return Settings.normalize_database_url(raw)


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = _resolve_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Run migrations in 'online' async mode with bounded timeouts and pooler safety."""
    resolved_url = _resolve_database_url()
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = resolved_url

    # Reuse D8.1B connect_args (timeout, command_timeout, statement_cache_size=0 on -pooler)
    # while preserving Alembic's NullPool behavior and SQLite compatibility.
    eng_kwargs = build_engine_kwargs(resolved_url, settings)
    connect_args = eng_kwargs.get("connect_args")

    create_kwargs = {"prefix": "sqlalchemy.", "poolclass": pool.NullPool}
    if connect_args:
        create_kwargs["connect_args"] = connect_args

    connectable = async_engine_from_config(configuration, **create_kwargs)
    try:
        async with connectable.connect() as connection:
            await connection.run_sync(do_run_migrations)
    finally:
        await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
