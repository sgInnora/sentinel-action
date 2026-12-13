"""
SQLAlchemy Session 与 PostgreSQL RLS 集成
在每个数据库事务开始时自动设置租户上下文
"""

import logging
from collections.abc import Callable
from typing import Any, Optional

from sqlalchemy import event, text
from sqlalchemy.orm import Session, sessionmaker


logger = logging.getLogger(__name__)


class RLSSessionIntegration:
    """将RLS租户上下文注入到SQLAlchemy Session中"""

    def __init__(self, get_tenant_id_func: Optional[Callable[[], Optional[str]]] = None) -> None:
        """
        初始化RLS Session集成

        Args:
            get_tenant_id_func: 获取当前租户ID的函数
                               默认从TenantContextManager获取
        """
        self._get_tenant_id = get_tenant_id_func
        self._is_configured = False

    def get_tenant_id(self) -> Optional[str]:
        """
        获取当前租户ID

        Returns:
            租户UUID字符串，如果未设置则返回None
        """
        if self._get_tenant_id:
            try:
                return self._get_tenant_id()
            except Exception as e:
                logger.warning(f"Custom get_tenant_id function failed: {e}")
                return None

        try:
            from ..multi_tenant.tenant_context import TenantContextManager

            tid = TenantContextManager.get_current_tenant_id()
            return str(tid) if tid else None
        except ImportError:
            logger.debug("TenantContextManager not available")
            return None
        except Exception as e:
            logger.warning(f"Failed to get tenant ID from TenantContextManager: {e}")
            return None

    def get_is_admin(self) -> bool:
        """
        获取当前用户是否为管理员

        Returns:
            是否为管理员（绕过RLS）
        """
        try:
            from ..multi_tenant.tenant_context import TenantContextManager

            return TenantContextManager.is_admin()
        except (ImportError, AttributeError):
            return False
        except Exception as e:
            logger.warning(f"Failed to check admin status: {e}")
            return False

    def setup(self, session_factory: sessionmaker) -> Any:
        """
        注册SQLAlchemy事件监听器

        Args:
            session_factory: SQLAlchemy sessionmaker实例

        Returns:
            配置后的session_factory
        """
        if self._is_configured:
            logger.warning("RLS Session integration already configured")
            return session_factory

        @event.listens_for(session_factory, "after_begin")
        def set_tenant_context(session: Any, transaction: Any, connection: Any) -> None:
            """在事务开始时设置RLS上下文"""
            tenant_id = self.get_tenant_id()
            is_admin = self.get_is_admin()

            if tenant_id:
                try:
                    # 使用参数化查询设置租户上下文
                    connection.execute(text("SET LOCAL app.tenant_id = :tid"), {"tid": tenant_id})
                    connection.execute(
                        text("SET LOCAL app.is_admin = :is_admin"),
                        {"is_admin": str(is_admin).lower()},
                    )
                    logger.debug(f"RLS context set: tenant_id={tenant_id}, is_admin={is_admin}")
                except Exception as e:
                    logger.error(f"Failed to set RLS context: {e}")
                    # 不抛出异常，允许应用层过滤继续工作
            else:
                logger.debug("No tenant ID available, RLS context not set")

        @event.listens_for(session_factory, "after_commit")
        def clear_on_commit(session: Any) -> None:
            """
            提交后清除上下文（连接池安全）
            注: SET LOCAL自动在事务结束时重置，此处仅用于日志
            """
            logger.debug("Transaction committed, RLS context auto-reset")

        @event.listens_for(session_factory, "after_rollback")
        def clear_on_rollback(session: Any) -> None:
            """
            回滚后清除上下文
            注: SET LOCAL自动在事务结束时重置，此处仅用于日志
            """
            logger.debug("Transaction rolled back, RLS context auto-reset")

        self._is_configured = True
        logger.info("RLS Session integration configured successfully")
        return session_factory

    @staticmethod
    def create_admin_session(session: Session) -> Session:
        """
        创建管理员会话（绕过RLS）

        Args:
            session: SQLAlchemy Session实例

        Returns:
            配置为管理员权限的Session
        """
        try:
            session.execute(text("SET LOCAL app.is_admin = 'true'"))
            logger.info("Session configured as admin (RLS bypass)")
        except Exception as e:
            logger.error(f"Failed to set admin session: {e}")

        return session

    @staticmethod
    def create_tenant_session(session: Session, tenant_id: str) -> Session:
        """
        为特定租户创建会话

        Args:
            session: SQLAlchemy Session实例
            tenant_id: 租户UUID字符串

        Returns:
            配置为指定租户的Session
        """
        try:
            session.execute(text("SET LOCAL app.tenant_id = :tid"), {"tid": tenant_id})
            session.execute(text("SET LOCAL app.is_admin = 'false'"))
            logger.info(f"Session configured for tenant: {tenant_id}")
        except Exception as e:
            logger.error(f"Failed to set tenant session: {e}")

        return session

    @staticmethod
    def get_session_context(session: Session) -> dict:
        """
        获取当前Session的RLS上下文

        Args:
            session: SQLAlchemy Session实例

        Returns:
            包含tenant_id和is_admin的字典
        """
        try:
            result = session.execute(
                text(
                    """
                SELECT
                    current_setting('app.tenant_id', true) as tenant_id,
                    current_setting('app.is_admin', true) as is_admin
            """
                )
            )
            row = result.fetchone()
            return {"tenant_id": row[0] if row else None, "is_admin": row[1] if row else None}
        except Exception as e:
            logger.error(f"Failed to get session context: {e}")
            return {"tenant_id": None, "is_admin": None}


def configure_rls_session(
    session_factory: sessionmaker, get_tenant_id_func: Optional[Callable[[], Optional[str]]] = None
) -> sessionmaker:
    """
    便捷函数: 一行配置RLS Session集成

    Args:
        session_factory: SQLAlchemy sessionmaker实例
        get_tenant_id_func: 自定义租户ID获取函数（可选）

    Returns:
        配置后的session_factory

    Example:
        >>> from sqlalchemy.orm import sessionmaker
        >>> Session = sessionmaker(bind=engine)
        >>> Session = configure_rls_session(Session)
    """
    integration = RLSSessionIntegration(get_tenant_id_func)
    return integration.setup(session_factory)


class RLSSessionMixin:
    """
    RLS Session混入类
    为自定义Session类添加RLS支持

    Example:
        >>> class MySession(Session, RLSSessionMixin):
        >>>     pass
        >>> session = MySession(bind=engine)
        >>> session.set_admin_mode()
    """

    def set_admin_mode(self) -> Any:
        """设置当前会话为管理员模式（绕过RLS）"""
        RLSSessionIntegration.create_admin_session(self)
        return self

    def set_tenant_mode(self, tenant_id: str) -> Any:
        """设置当前会话为指定租户模式"""
        RLSSessionIntegration.create_tenant_session(self, tenant_id)
        return self

    def get_rls_context(self) -> dict:
        """获取当前RLS上下文"""
        return RLSSessionIntegration.get_session_context(self)

    def verify_rls_active(self) -> bool:
        """验证RLS是否已激活"""
        context = self.get_rls_context()
        return context.get("tenant_id") is not None
