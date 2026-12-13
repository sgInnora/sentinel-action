#!/usr/bin/env python3

"""
额度溢出拦截模块 v0.3.8

在API与Web端统一拦截超限请求并返回友好错误码。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

from src.analyzers_unified.quota.counter import QuotaCounter
from src.analyzers_unified.quota.manager import QuotaCheckResult, QuotaManager


logger = logging.getLogger("quota_management.interceptor")


class ErrorCode(Enum):
    """错误码"""

    QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    RATE_LIMITED = "RATE_LIMITED"
    PAYMENT_REQUIRED = "PAYMENT_REQUIRED"


@dataclass
class QuotaError:
    """额度错误响应"""

    error_code: str
    message: str
    remaining: int
    reset_at: str
    upgrade_url: Optional[str] = None


class QuotaInterceptor:
    """
    额度拦截器

    统一API和Web端的额度检查与错误处理:
    - 实时检查用户额度
    - 统一错误响应格式
    - 支持多种处理策略
    """

    def __init__(
        self,
        quota_manager: Optional[QuotaManager] = None,
        counter: Optional[QuotaCounter] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化拦截器

        Args:
            quota_manager: 额度管理器
            counter: 计数器
            config: 配置
                - on_quota_exceeded: 超额处理回调
                - upgrade_url: 升级链接
                - block_duration: 封禁时长(秒)
        """
        self.config = config or {}
        self._quota_manager = quota_manager or QuotaManager()
        self._counter = counter or QuotaCounter({"max_count": 50})

        self._on_exceeded = self.config.get("on_quota_exceeded")
        self._upgrade_url = self.config.get("upgrade_url", "/upgrade")
        self._block_duration = self.config.get("block_duration", 3600)

        # 封禁记录
        self._blocked: Dict[str, float] = {}

    def check_and_consume(self, user_id: str, action: str = "analyze") -> QuotaCheckResult:
        """
        检查并消耗额度

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            QuotaCheckResult: 额度检查结果
        """
        # 先检查是否被封禁
        if self._is_blocked(user_id):
            return QuotaCheckResult(
                allowed=False,
                remaining=0,
                quota_type=self._quota_manager.get_quota_type(user_id),
                reset_at=self._blocked.get(user_id, 0),
                message="User is temporarily blocked",
            )

        # 检查计数器
        if not self._counter.is_allowed(user_id, action):
            self._block_user(user_id)
            return QuotaCheckResult(
                allowed=False,
                remaining=0,
                quota_type=self._quota_manager.get_quota_type(user_id),
                reset_at=0,
                message="Rate limit exceeded",
            )

        # 检查额度管理器
        result = self._quota_manager.consume_quota(user_id, 1, action)

        if not result.allowed:
            # 触发回调
            if self._on_exceeded:
                try:
                    self._on_exceeded(user_id, result)
                except Exception as e:
                    logger.error(f"Exceed callback error: {e}")

        return result

    def _is_blocked(self, user_id: str) -> bool:
        """检查是否被封禁"""
        import time

        if user_id not in self._blocked:
            return False

        # 检查封禁是否过期
        block_time = self._blocked[user_id]
        now = time.time()
        if (block_time + self._block_duration) < now:
            # 解除封禁
            self._blocked.pop(user_id, None)
            return False

        return True

    def _block_user(self, user_id: str) -> None:
        """封禁用户"""
        import time

        self._blocked[user_id] = time.time()
        logger.warning(f"User {user_id} blocked for {self._block_duration}s")

    def intercept(self, user_id: str, action: str = "analyze") -> tuple[bool, QuotaError]:
        """
        拦截检查

        Args:
            user_id: 用户ID
            action: 操作类型

        Returns:
            tuple[allowed, error]: 是否允许及错误信息
        """
        result = self.check_and_consume(user_id, action)

        if result.allowed:
            return True, None

        error = QuotaError(
            error_code=ErrorCode.QUOTA_EXCEEDED.value,
            message=result.message,
            remaining=result.remaining,
            reset_at=result.reset_at.isoformat() if result.reset_at else "",
            upgrade_url=self._upgrade_url,
        )

        return False, error

    def create_error_response(self, error: QuotaError) -> Dict[str, Any]:
        """
        创建错误响应

        Args:
            error: 额度错误

        Returns:
            Dict: API响应格式
        """
        return {
            "success": False,
            "error": {
                "code": error.error_code,
                "message": error.message,
                "details": {
                    "remaining": error.remaining,
                    "reset_at": error.reset_at,
                    "upgrade_url": error.upgrade_url,
                },
            },
        }

    def create_error_response_json(self, error: QuotaError) -> str:
        """创建JSON格式错误响应"""
        import json

        return json.dumps(self.create_error_response(error))

    def middleware(self, handler: Callable) -> Callable:
        """
        创建中间件

        Args:
            handler: 请求处理函数

        Returns:
            Callable: 包装后的处理函数
        """

        def wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
            user_id = request.get("user_id", "anonymous")
            action = request.get("action", "analyze")

            allowed, error = self.intercept(user_id, action)

            if not allowed:
                return self.create_error_response(error)

            return handler(request, *args, **kwargs)

        return wrapper

    def get_remaining(self, user_id: str) -> int:
        """获取剩余额度"""
        return self._quota_manager.get_remaining(user_id)

    def reset_user(self, user_id: str) -> None:
        """重置用户额度"""
        self._quota_manager.reset_quota(user_id)
        self._counter.reset(user_id)
        self._blocked.pop(user_id, None)
        logger.info(f"User {user_id} quota and blocks reset")


class WebQuotaInterceptor(QuotaInterceptor):
    """Web端专用拦截器"""

    def create_html_error(self, error: QuotaError) -> str:
        """创建HTML错误页面"""
        return f"""<!DOCTYPE html>
<html>
<head>
    <title>Quota Exceeded</title>
    <style>
        body {{ font-family: Arial; text-align: center; padding: 50px; }}
        .error {{ color: #d32f2f; }}
        .info {{ color: #666; }}
        .upgrade {{ margin-top: 20px; }}
    </style>
</head>
<body>
    <h1 class="error">Quota Exceeded</h1>
    <p class="info">{error.message}</p>
    <p>Remaining: {error.remaining}</p>
    <p>Resets at: {error.reset_at}</p>
    <div class="upgrade">
        <a href="{error.upgrade_url}">Upgrade to Premium</a>
    </div>
</body>
</html>"""


class APIQuotaInterceptor(QuotaInterceptor):
    """API端专用拦截器"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # API默认返回JSON
        self._upgrade_url = "/api/v1/subscription/upgrade"


# 便捷函数
def create_interceptor(config: Optional[Dict[str, Any]] = None) -> QuotaInterceptor:
    """创建拦截器"""
    return QuotaInterceptor(config=config)


def intercept_request(user_id: str, action: str = "analyze") -> tuple[bool, Optional[QuotaError]]:
    """便捷拦截函数"""
    interceptor = QuotaInterceptor()
    return interceptor.intercept(user_id, action)
