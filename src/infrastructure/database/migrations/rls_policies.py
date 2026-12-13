"""
PostgreSQL Row-Level Security (RLS) 策略管理
确保多租户数据在数据库层面完全隔离
"""

import logging
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# 需要RLS保护的表（有tenant_id列的业务表）
RLS_PROTECTED_TABLES = [
    "users",
    "subscriptions",
    "credit_transactions",
    "credit_transfers",
    "files",
    "analyses",
    "reports",
    "invoices",
    "tokens",
    "access_logs",
    "report_templates",
    "file_sharing",
    "analysis_sharing",
    "functions",
    "function_calls",
    "strings",
    "vulnerabilities",
    "tracked_apps",
    "app_versions",
    "security_findings",
    "security_pocs",
    "security_recommendations",
    "download_tasks",
    "update_check_tasks",
    "version_comparison_tasks",
]

# 豁免RLS的表（全局配置表或租户管理表）
RLS_EXEMPT_TABLES = [
    "tenants",
    "tenant_api_keys",
    "tenant_users",
    "roles",
    "subscription_plans",
    "credit_prices",
    "redeem_codes",
    "feature_costs",
    "engine_costs",
]


class RLSPolicyManager:
    """管理PostgreSQL行级安全策略"""

    def __init__(self, connection: Optional[Any] = None) -> None:
        """
        初始化RLS策略管理器

        Args:
            connection: SQLAlchemy connection对象（可选）
        """
        self.conn = connection

    def generate_enable_rls_sql(self) -> List[str]:
        """
        生成启用RLS的SQL语句

        Returns:
            SQL语句列表
        """
        statements = []

        for table in RLS_PROTECTED_TABLES:
            # 启用RLS并强制对表所有者也生效
            statements.extend(
                [
                    f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;",
                    f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;",
                ]
            )

            # 租户隔离策略: 用户只能看到自己租户的数据
            statements.append(
                f"""CREATE POLICY tenant_isolation_{table} ON {table}
    FOR ALL
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);"""
            )

            # 超级管理员策略: 系统管理员可以看到所有数据
            statements.append(
                f"""CREATE POLICY admin_bypass_{table} ON {table}
    FOR ALL
    USING (current_setting('app.is_admin', true) = 'true');"""
            )

        return statements

    def generate_disable_rls_sql(self) -> List[str]:
        """
        生成禁用RLS的SQL语句（回滚用）

        Returns:
            SQL语句列表
        """
        statements = []

        for table in RLS_PROTECTED_TABLES:
            statements.extend(
                [
                    f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table};",
                    f"DROP POLICY IF EXISTS admin_bypass_{table} ON {table};",
                    f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;",
                ]
            )

        return statements

    def apply_rls(self) -> Dict[str, List[Any]]:
        """
        应用所有RLS策略

        Returns:
            执行结果字典，包含applied/skipped/errors三个列表
        """
        if not self.conn:
            raise ValueError("Connection is required to apply RLS policies")

        results = {"applied": [], "skipped": [], "errors": []}

        for sql in self.generate_enable_rls_sql():
            try:
                self.conn.execute(sql)
                results["applied"].append(sql[:80])
                logger.info(f"Applied RLS policy: {sql[:80]}")
            except Exception as e:
                error_msg = str(e).lower()
                if "already exists" in error_msg or "duplicate" in error_msg:
                    results["skipped"].append(sql[:80])
                    logger.debug(f"Skipped existing policy: {sql[:80]}")
                else:
                    results["errors"].append({"sql": sql[:80], "error": str(e)})
                    logger.error(f"RLS apply error: {e}\nSQL: {sql}")

        return results

    def remove_rls(self) -> Dict[str, List[Any]]:
        """
        移除所有RLS策略

        Returns:
            执行结果字典，包含removed/errors两个列表
        """
        if not self.conn:
            raise ValueError("Connection is required to remove RLS policies")

        results = {"removed": [], "errors": []}

        for sql in self.generate_disable_rls_sql():
            try:
                self.conn.execute(sql)
                results["removed"].append(sql[:80])
                logger.info(f"Removed RLS policy: {sql[:80]}")
            except Exception as e:
                results["errors"].append({"sql": sql[:80], "error": str(e)})
                logger.warning(f"RLS removal warning: {e}\nSQL: {sql}")

        return results

    def verify_rls_status(self) -> Dict[str, Dict[str, bool]]:
        """
        验证RLS状态

        Returns:
            每个表的RLS状态字典
        """
        if not self.conn:
            raise ValueError("Connection is required to verify RLS status")

        query = """
        SELECT
            schemaname,
            tablename,
            rowsecurity as rls_enabled,
            (SELECT COUNT(*) FROM pg_policies WHERE tablename = t.tablename) as policy_count
        FROM pg_tables t
        WHERE schemaname = 'public'
        ORDER BY tablename;
        """

        result = self.conn.execute(query)
        status = {}

        for row in result:
            table_name = row["tablename"]
            status[table_name] = {
                "rls_enabled": row["rls_enabled"],
                "policy_count": row["policy_count"],
                "should_have_rls": table_name in RLS_PROTECTED_TABLES,
                "is_exempt": table_name in RLS_EXEMPT_TABLES,
            }

        return status


def set_tenant_context(connection: Any, tenant_id: str, is_admin: bool = False) -> None:
    """
    在数据库连接上设置租户上下文（用于RLS）

    Args:
        connection: SQLAlchemy connection对象
        tenant_id: 租户UUID字符串
        is_admin: 是否为管理员（绕过RLS）
    """
    try:
        from sqlalchemy import text

        connection.execute(text("SET LOCAL app.tenant_id = :tid;"), {"tid": str(tenant_id)})
        connection.execute(
            text("SET LOCAL app.is_admin = :admin;"), {"admin": "true" if is_admin else "false"}
        )
        logger.debug(f"Set tenant context: tenant_id={tenant_id}, is_admin={is_admin}")
    except Exception as e:
        logger.error(f"Failed to set tenant context: {e}")
        raise


def clear_tenant_context(connection: Any) -> None:
    """
    清除租户上下文

    Args:
        connection: SQLAlchemy connection对象
    """
    try:
        connection.execute("RESET app.tenant_id;")
        connection.execute("RESET app.is_admin;")
        logger.debug("Cleared tenant context")
    except Exception as e:
        logger.warning(f"Failed to clear tenant context: {e}")


def get_current_tenant_context(connection: Any) -> Dict[str, Optional[str]]:
    """
    获取当前租户上下文

    Args:
        connection: SQLAlchemy connection对象

    Returns:
        包含tenant_id和is_admin的字典
    """
    try:
        result = connection.execute(
            """
            SELECT
                current_setting('app.tenant_id', true) as tenant_id,
                current_setting('app.is_admin', true) as is_admin
        """
        )
        row = result.fetchone()
        return {"tenant_id": row["tenant_id"], "is_admin": row["is_admin"]}
    except Exception as e:
        logger.error(f"Failed to get tenant context: {e}")
        return {"tenant_id": None, "is_admin": None}
