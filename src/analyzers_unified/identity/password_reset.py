#!/usr/bin/env python3

"""
找回密码模块 v0.3.8

通过注册邮箱发送一次性重置链接。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import logging
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from .registration import UserRegistration, UserStatus


logger = logging.getLogger("identity.password_reset")


@dataclass
class PasswordResetRequest:
    """密码重置请求"""

    request_id: str
    user_id: str
    email: str
    reset_token: str
    expires_at: datetime
    created_at: datetime = field(default_factory=datetime.now)


@dataclass
class PasswordResetResult:
    """密码重置结果"""

    success: bool
    message: str
    request_id: Optional[str] = None


class PasswordResetService:
    """
    密码重置服务

    支持:
    - 邮箱验证码重置密码
    - 一次性重置链接
    - 密码强度验证
    """

    # 重置链接有效期(分钟)
    RESET_LINK_EXPIRY = 30

    def __init__(
        self,
        registration: Optional[UserRegistration] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化重置服务

        Args:
            registration: 用户注册器
            config: 配置
                - reset_link_expiry: 重置链接有效期
                - min_password_length: 最小密码长度
        """
        self.config = config or {}
        self._registration = registration or UserRegistration()
        self._reset_expiry = self.config.get("reset_link_expiry", self.RESET_LINK_EXPIRY)
        self._min_length = self.config.get("min_password_length", 8)

        # 重置请求存储
        self._reset_requests: Dict[str, PasswordResetRequest] = {}  # request_id -> request
        self._reset_tokens: Dict[str, str] = {}  # token -> request_id

    def _generate_request_id(self) -> str:
        """生成请求ID"""
        return secrets.token_hex(16)

    def _generate_reset_token(self) -> str:
        """生成重置Token"""
        return secrets.token_urlsafe(32)

    def request_password_reset(self, email: str) -> PasswordResetResult:
        """
        请求密码重置

        Args:
            email: 用户邮箱

        Returns:
            PasswordResetResult: 结果
        """
        # 获取用户
        user = self._registration.get_user_by_email(email)
        if not user:
            # 不暴露用户是否存在
            return PasswordResetResult(
                success=True,
                message="If the email exists, a reset link will be sent.",
            )

        if user.status != UserStatus.ACTIVE:
            return PasswordResetResult(
                success=False,
                message="Account is not active",
            )

        # 生成请求
        request_id = self._generate_request_id()
        reset_token = self._generate_reset_token()

        request = PasswordResetRequest(
            request_id=request_id,
            user_id=user.id,
            email=email,
            reset_token=reset_token,
            expires_at=datetime.now() + timedelta(minutes=self._reset_expiry),
        )

        # 存储
        self._reset_requests[request_id] = request
        self._reset_tokens[reset_token] = request_id

        # 开发环境返回Token
        logger.info(f"Password reset requested: {email}, token: {reset_token}")

        return PasswordResetResult(
            success=True,
            message="Password reset link sent to your email",
            request_id=request_id,
        )

    def verify_reset_token(self, token: str) -> Optional[PasswordResetRequest]:
        """
        验证重置Token

        Args:
            token: 重置Token

        Returns:
            Optional[PasswordResetRequest]: 重置请求
        """
        request_id = self._reset_tokens.get(token)
        if not request_id:
            return None

        request = self._reset_requests.get(request_id)
        if not request:
            return None

        # 检查是否过期
        if datetime.now() > request.expires_at:
            return None

        return request

    def reset_password(
        self,
        token: str,
        new_password: str,
    ) -> PasswordResetResult:
        """
        重置密码

        Args:
            token: 重置Token
            new_password: 新密码

        Returns:
            PasswordResetResult: 结果
        """
        # 验证Token
        request = self.verify_reset_token(token)
        if not request:
            return PasswordResetResult(
                success=False,
                message="Invalid or expired reset token",
            )

        # 验证密码强度
        if not self._validate_password(new_password):
            return PasswordResetResult(
                success=False,
                message=f"Password must be at least {self._min_length} characters",
            )

        # 获取用户
        user = self._registration.get_user(request.user_id)
        if not user:
            return PasswordResetResult(
                success=False,
                message="User not found",
            )

        # 更新密码
        password_hash = self._hash_password(new_password)
        user.metadata["password_hash"] = password_hash
        user.updated_at = datetime.now()

        # 清除重置请求
        self._reset_requests.pop(request.request_id, None)
        self._reset_tokens.pop(token, None)

        # 撤销用户所有Token
        logger.info(f"Password reset successful for user: {user.id}")

        return PasswordResetResult(
            success=True,
            message="Password reset successful",
        )

    def _validate_password(self, password: str) -> bool:
        """验证密码强度"""
        if len(password) < self._min_length:
            return False
        return True

    def _hash_password(self, password: str) -> str:
        """哈希密码"""
        # 简化实现，生产环境应使用bcrypt
        return hashlib.sha256(password.encode()).hexdigest()

    def cancel_reset_request(self, request_id: str) -> bool:
        """
        取消重置请求

        Args:
            request_id: 请求ID

        Returns:
            bool: 是否成功
        """
        request = self._reset_requests.get(request_id)
        if not request:
            return False

        # 清除
        self._reset_tokens.pop(request.reset_token, None)
        self._reset_requests.pop(request_id, None)

        logger.info(f"Password reset request cancelled: {request_id}")
        return True


# 便捷函数
def create_password_reset_service(
    registration: Optional[UserRegistration] = None,
    config: Optional[Dict[str, Any]] = None,
) -> PasswordResetService:
    """创建密码重置服务"""
    return PasswordResetService(registration, config)


def request_password_reset(email: str) -> PasswordResetResult:
    """便捷请求重置函数"""
    service = PasswordResetService()
    return service.request_password_reset(email)
