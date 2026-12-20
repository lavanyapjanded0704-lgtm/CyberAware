from __future__ import annotations

import os
from pathlib import Path

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.engine import URL, make_url

config = context.config
load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _migration_url() -> URL:
    configured_url = os.environ.get("CYBERAWARE_DATABASE_URL", "").strip()
    if configured_url:
        url = make_url(configured_url)
        if url.drivername in {"postgres", "postgresql"}:
            url = url.set(drivername="postgresql+psycopg")
        if url.drivername != "postgresql+psycopg":
            raise RuntimeError(
                "CYBERAWARE_DATABASE_URL must use PostgreSQL with the psycopg driver."
            )
        return url.set(query={**url.query, "sslmode": "require"})

    database_path = os.environ.get(
        "CYBERAWARE_DATABASE",
        str(Path("instance") / "cyberaware.sqlite3"),
    )
    return URL.create("sqlite", database=database_path)


def run_migrations_offline() -> None:
    url = _migration_url()
    context.configure(
        url=url.render_as_string(hide_password=True),
        target_metadata=None,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _migration_url()
    connect_args = (
        {"connect_timeout": 5}
        if url.drivername == "postgresql+psycopg"
        else {"timeout": 5}
    )
    engine = create_engine(
        url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=None,
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
