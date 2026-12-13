"""SaaS DB session — independent SQLAlchemy engine for SaaS tables."""

from __future__ import annotations

import os
import pathlib

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.pool import StaticPool


_DEFAULT_DB_PATH = pathlib.Path(__file__).resolve().parents[3] / "data" / "sentinel.db"
try:
    _DEFAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
except OSError:
    _DEFAULT_DB_PATH = pathlib.Path("/tmp/sentinel.db")
    _DEFAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)

SAAS_DB_URL = os.getenv("SENTINEL_SAAS_DB_URL", f"sqlite:///{_DEFAULT_DB_PATH}")
_connect_args = {"check_same_thread": False} if SAAS_DB_URL.startswith("sqlite") else {}
# in-memory SQLite 默认用 SingletonThreadPool → 每线程独立空 DB (建表线程与查询线程不同 → tables
# 不可见, TestClient 异步 handler 尤甚)。StaticPool = 单一共享连接跨线程可见, 是 :memory: 测试的
# 标准配置。仅影响 :memory: (测试专用; 生产由 startup gate 强制 PostgreSQL, 不走此分支)。
_engine_kwargs = {"poolclass": StaticPool} if ":memory:" in SAAS_DB_URL else {}

engine = create_engine(SAAS_DB_URL, connect_args=_connect_args, future=True, **_engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
SaasBase = declarative_base()


def _assert_production_db_safe(db_url: str, env: str) -> None:
    """Fail-closed guard: SQLite 在 production 拒启动 (数据损坏防护)。

    docker-compose 默认 api + worker 两容器共写同一 sqlite 文件 (SENTINEL_SAAS_DB_URL=
    sqlite:////app/data/sentinel.db); check_same_thread=False 仅单进程线程安全, 跨进程并发写
    无 WAL 保护 = 必现数据损坏。Production 必须用 PostgreSQL (并发写 + RLS)。dev/staging 允许 sqlite。
    """
    if env.strip().lower() == "production" and db_url.startswith("sqlite"):
        raise RuntimeError(
            "SENTINEL_SAAS_DB_URL is SQLite in production — api + worker 两容器并发写同一 "
            "SQLite 文件会损坏数据 (无跨进程 WAL)。请设为 PostgreSQL URL。"
        )


def init_db() -> None:
    """Create all SaaS tables. Safe to call multiple times."""
    # rank-5 一致性: ENVIRONMENT 优先, 回退 SENTINEL_ENV (compose 用后者) — 否则 compose
    # 只设 SENTINEL_ENV=production 时本 guard 恒判 development → sqlite fallback 静默通过。
    _env = os.getenv("ENVIRONMENT") or os.getenv("SENTINEL_ENV", "development")
    _assert_production_db_safe(SAAS_DB_URL, _env)
    from src.api.services import db_models  # noqa: F401

    SaasBase.metadata.create_all(bind=engine)


def get_session() -> None:
    """FastAPI dependency: yields a SaaS DB session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def reset_db_for_tests() -> None:
    """Drop and recreate all SaaS tables. Test-only."""
    from src.api.services import db_models  # noqa: F401

    SaasBase.metadata.drop_all(bind=engine)
    SaasBase.metadata.create_all(bind=engine)
