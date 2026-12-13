"""
Alembic 迁移配置辅助
提供初始化和管理数据库迁移的工具函数
"""

import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional


logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).parent / "versions"
ALEMBIC_INI_TEMPLATE = """
[alembic]
script_location = %(here)s
sqlalchemy.url = %(DATABASE_URL)s
file_template = %%(year)d%%(month).2d%%(day).2d_%%(rev)s_%%(slug)s

[loggers]
keys = root,sqlalchemy,alembic

[handlers]
keys = console

[formatters]
keys = generic

[logger_root]
level = WARN
handlers = console

[logger_sqlalchemy]
level = WARN
handlers =
qualname = sqlalchemy.engine

[logger_alembic]
level = INFO
handlers =
qualname = alembic

[handler_console]
class = StreamHandler
args = (sys.stderr,)
level = NOTSET
formatter = generic

[formatter_generic]
format = %(levelname)-5.5s [%(name)s] %(message)s
datefmt = %H:%M:%S
""".strip()


class AlembicSetup:
    """Alembic迁移管理工具"""

    def __init__(self, database_url: Optional[str] = None) -> None:
        """
        初始化Alembic配置工具

        Args:
            database_url: 数据库连接URL（默认从环境变量获取）
        """
        self.database_url = database_url or os.environ.get(
            "DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/innora_sentinel"
        )
        self.migrations_dir = MIGRATIONS_DIR

    def ensure_directories(self) -> None:
        """确保迁移目录存在"""
        self.migrations_dir.mkdir(parents=True, exist_ok=True)
        (self.migrations_dir / "__init__.py").touch(exist_ok=True)
        logger.info(f"Ensured migrations directory exists: {self.migrations_dir}")

    def get_initial_migration_sql(self) -> str:
        """
        生成初始迁移SQL（创建多租户基础表）

        Returns:
            完整的初始迁移SQL脚本
        """
        return """
-- Innora-Sentinel 初始迁移: 多租户基础架构
-- 创建时间: 2026-02-08

-- 1. 确保UUID扩展可用
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 2. 创建租户表
CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    subdomain VARCHAR(100) UNIQUE,
    subscription_tier VARCHAR(50) NOT NULL DEFAULT 'basic',
    status VARCHAR(50) NOT NULL DEFAULT 'active',
    trial_ends_at TIMESTAMPTZ,
    features JSONB NOT NULL DEFAULT '{}',
    limits JSONB NOT NULL DEFAULT '{}',
    settings JSONB NOT NULL DEFAULT '{}',
    contact_email VARCHAR(255),
    contact_name VARCHAR(255),
    contact_phone VARCHAR(50),
    billing_email VARCHAR(255),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenants_subdomain ON tenants(subdomain);
CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants(status);

-- 3. 创建租户API密钥表
CREATE TABLE IF NOT EXISTS tenant_api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    expires_at TIMESTAMPTZ,
    permissions JSONB NOT NULL DEFAULT '{}',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_key ON tenant_api_keys(key);
CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_tenant_id ON tenant_api_keys(tenant_id);

-- 4. 创建租户用户关联表
CREATE TABLE IF NOT EXISTS tenant_users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'member',
    permissions JSONB NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    joined_at TIMESTAMPTZ DEFAULT NOW(),
    last_active_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_users_tenant_id ON tenant_users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_tenant_users_user_id ON tenant_users(user_id);

-- 5. 创建订阅计划表
CREATE TABLE IF NOT EXISTS subscription_plans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL UNIQUE,
    tier VARCHAR(50) NOT NULL,
    price_monthly DECIMAL(10, 2),
    price_yearly DECIMAL(10, 2),
    features JSONB NOT NULL DEFAULT '{}',
    limits JSONB NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. 创建积分价格表
CREATE TABLE IF NOT EXISTS credit_prices (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    package_name VARCHAR(100) NOT NULL,
    credits INTEGER NOT NULL,
    price DECIMAL(10, 2) NOT NULL,
    bonus_credits INTEGER DEFAULT 0,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 7. 创建功能成本表
CREATE TABLE IF NOT EXISTS feature_costs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feature_name VARCHAR(100) NOT NULL UNIQUE,
    base_cost INTEGER NOT NULL,
    cost_per_mb INTEGER DEFAULT 0,
    description TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 8. 创建引擎成本表
CREATE TABLE IF NOT EXISTS engine_costs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    engine_name VARCHAR(100) NOT NULL UNIQUE,
    cost_multiplier DECIMAL(5, 2) NOT NULL DEFAULT 1.0,
    description TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 9. 创建兑换码表
CREATE TABLE IF NOT EXISTS redeem_codes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    code VARCHAR(50) UNIQUE NOT NULL,
    type VARCHAR(50) NOT NULL,
    value INTEGER NOT NULL,
    max_uses INTEGER,
    current_uses INTEGER DEFAULT 0,
    expires_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_redeem_codes_code ON redeem_codes(code);

-- 10. 创建默认系统租户
INSERT INTO tenants (id, name, subdomain, subscription_tier, status, features, limits)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'System Default',
    'system',
    'enterprise',
    'active',
    '{"basic_analysis": true, "advanced_analysis": true, "batch_processing": true, "knowledge_graph": true, "ai_enhancement": true}'::jsonb,
    '{"api_rate_per_minute": 9999, "max_concurrent_analyses": 100, "storage_limit_gb": 9999, "max_file_size_mb": 9999, "max_monthly_analyses": 99999}'::jsonb
) ON CONFLICT (id) DO NOTHING;

-- 11. 创建更新时间触发器函数
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 12. 为所有表添加更新时间触发器
DO $$
DECLARE
    t text;
BEGIN
    FOR t IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public'
        AND tablename IN (
            'tenants', 'tenant_api_keys', 'tenant_users',
            'subscription_plans', 'credit_prices', 'feature_costs',
            'engine_costs', 'redeem_codes'
        )
    LOOP
        EXECUTE format('
            DROP TRIGGER IF EXISTS update_%I_updated_at ON %I;
            CREATE TRIGGER update_%I_updated_at
                BEFORE UPDATE ON %I
                FOR EACH ROW
                EXECUTE FUNCTION update_updated_at_column();
        ', t, t, t, t);
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- RLS策略将在后续迁移中添加
-- 参见 rls_policies.py 中的 RLSPolicyManager
""".strip()

    def get_rls_migration_sql(self) -> str:
        """
        生成RLS迁移SQL

        Returns:
            完整的RLS策略SQL脚本
        """
        from .rls_policies import RLSPolicyManager

        manager = RLSPolicyManager(None)
        statements = manager.generate_enable_rls_sql()

        header = """-- RLS Migration: 启用行级安全策略
-- 创建时间: 2026-02-08
-- 说明: 为所有业务表启用PostgreSQL行级安全（RLS）
--      确保多租户数据在数据库层面完全隔离

"""

        return header + "\n\n".join(statements)

    def get_rls_rollback_sql(self) -> str:
        """
        生成RLS回滚SQL

        Returns:
            RLS策略移除SQL脚本
        """
        from .rls_policies import RLSPolicyManager

        manager = RLSPolicyManager(None)
        statements = manager.generate_disable_rls_sql()

        header = """-- RLS Rollback: 禁用行级安全策略
-- 创建时间: 2026-02-08
-- 说明: 移除所有RLS策略并禁用行级安全

"""

        return header + "\n\n".join(statements)

    def write_sql_file(self, filename: str, content: str) -> Any:
        """
        将SQL内容写入文件

        Args:
            filename: 文件名（不含路径）
            content: SQL内容
        """
        self.ensure_directories()
        filepath = self.migrations_dir / filename
        filepath.write_text(content, encoding="utf-8")
        logger.info(f"Written SQL file: {filepath}")
        return filepath

    def generate_all_migration_files(self) -> Dict[str, Path]:
        """
        生成所有迁移文件

        Returns:
            文件名到路径的字典
        """
        files = {}

        # 初始迁移
        files["initial"] = self.write_sql_file(
            "001_initial_multi_tenant.sql", self.get_initial_migration_sql()
        )

        # RLS迁移
        files["rls"] = self.write_sql_file(
            "002_enable_rls_policies.sql", self.get_rls_migration_sql()
        )

        # RLS回滚
        files["rls_rollback"] = self.write_sql_file(
            "002_rollback_rls_policies.sql", self.get_rls_rollback_sql()
        )

        logger.info(f"Generated {len(files)} migration files")
        return files

    def get_alembic_ini_content(self) -> str:
        """
        生成alembic.ini配置内容

        Returns:
            配置文件内容
        """
        return ALEMBIC_INI_TEMPLATE.replace("%(DATABASE_URL)s", self.database_url).replace(
            "%(here)s", str(Path(__file__).parent)
        )

    def write_alembic_ini(self, target_dir: Optional[Path] = None) -> Path:
        """
        写入alembic.ini配置文件

        Args:
            target_dir: 目标目录（默认为项目根目录）

        Returns:
            配置文件路径
        """
        if target_dir is None:
            # 默认写到项目根目录
            target_dir = Path(__file__).parent.parent.parent.parent.parent

        ini_path = target_dir / "alembic.ini"
        ini_path.write_text(self.get_alembic_ini_content(), encoding="utf-8")
        logger.info(f"Written alembic.ini: {ini_path}")
        return ini_path


def quick_setup(database_url: Optional[str] = None) -> Dict[str, Any]:
    """
    一键快速配置Alembic和RLS

    Args:
        database_url: 数据库连接URL

    Returns:
        配置结果字典
    """
    setup = AlembicSetup(database_url)

    # 创建目录
    setup.ensure_directories()

    # 生成迁移文件
    migration_files = setup.generate_all_migration_files()

    # 生成alembic.ini
    ini_file = setup.write_alembic_ini()

    return {
        "migrations_dir": str(setup.migrations_dir),
        "migration_files": {k: str(v) for k, v in migration_files.items()},
        "alembic_ini": str(ini_file),
        "database_url": setup.database_url,
    }
