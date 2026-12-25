"""Alembic 비동기 마이그레이션 환경 설정 (Meister V2 SQL-only + asyncmy).

- DB 접속 정보는 `core.config.get_settings()` 단일 진입점에서 로드합니다.
- ORM 모델 없이 `op.execute()` SQL 마이그레이션 전용으로 동작합니다(`target_metadata = None`).
"""

from __future__ import annotations

import asyncio
from logging.config import fileConfig
from urllib.parse import quote_plus

from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from alembic import context
from core.config import get_settings
from core.database import _build_db_ssl_context

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = None


def _build_database_url() -> str:
    """`core.config.get_settings()` 기반으로 `mysql+asyncmy://` 접속 URL을 생성합니다."""
    cfg = get_settings()
    user = quote_plus(cfg.DATABASE_USER)
    password = quote_plus(cfg.DATABASE_PASSWORD)
    charset = cfg.DATABASE_CHARSET or "utf8mb4"
    return (
        f"mysql+asyncmy://{user}:{password}"
        f"@{cfg.DATABASE_HOST}:{cfg.DATABASE_PORT}/{cfg.DATABASE_NAME}"
        f"?charset={charset}"
    )


def run_migrations_offline() -> None:
    """오프라인 SQL 생성 모드 (`alembic upgrade head --sql`)."""
    context.configure(
        url=_build_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    connection.execute(text("SET time_zone = '+00:00'"))
    connection.execute(
        text("SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION'")
    )
    # SQLAlchemy의 자동 트랜잭션을 종료해 Alembic이 버전 기록을 직접 커밋하게 한다.
    connection.commit()
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """온라인 비동기 마이그레이션 실행 (`asyncmy` 드라이버 재사용)."""
    cfg = get_settings()
    cfg.validate_production_secrets()
    ssl_ctx = _build_db_ssl_context(cfg)
    connect_args = {"ssl": ssl_ctx} if ssl_ctx is not None else {}
    connectable = create_async_engine(
        _build_database_url(),
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )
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
