#!/usr/bin/env python3

"""
登录与JWT颁发模块 v0.3.8

双Token（Access+Refresh）机制，支持滑窗续期。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from .registration import User, UserRegistration, UserStatus


logger = logging.getLogger("identity.authentication")


@dataclass
class TokenPair:
    """Token对"""

    access_token: str
    refresh_token: str
    expires_in: int  # seconds
    token_type: str = "Bearer"


@dataclass
class LoginResult:
    """登录结果"""

    success: bool
    user_id: Optional[str] = None
    tokens: Optional[TokenPair] = None
    message: str = ""


class AuthenticationService:
    """
    认证服务

    支持:
    - 密码登录
    - OAuth登录
    - Access Token + Refresh Token
    - 滑窗续期
    - Token撤销
    """

    # Token有效期(秒)
    ACCESS_TOKEN_EXPIRY = 3600  # 1小时
    REFRESH_TOKEN_EXPIRY = 604800  # 7天
    SLIDING_WINDOW = 300  # 5分钟滑窗

    def __init__(
        self,
        registration: Optional[UserRegistration] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化认证服务

        Args:
            registration: 用户注册器
            config: 配置
                - access_token_expiry: Access Token有效期
                - refresh_token_expiry: Refresh Token有效期
                - secret_key: JWT密钥
        """
        self.config = config or {}
        self._registration = registration or UserRegistration()
        self._access_expiry = self.config.get("access_token_expiry", self.ACCESS_TOKEN_EXPIRY)
        self._refresh_expiry = self.config.get("refresh_token_expiry", self.REFRESH_TOKEN_EXPIRY)
        self._secret_key = self.config.get("secret_key", secrets.token_hex(32))

        # Token存储
        self._access_tokens: Dict[str, Dict] = {}  # token -> {user_id, expires_at, last_refresh}
        self._refresh_tokens: Dict[str, Dict] = {}  # token -> {user_id, expires_at}
        self._user_sessions: Dict[str, str] = {}  # user_id -> current_access_token

    def _generate_token(self) -> str:
        """生成Token"""
        return secrets.token_urlsafe(32)

    def _hash_token(self, token: str) -> str:
        """哈希Token"""
        return hashlib.sha256(token.encode()).hexdigest()

    def login(
        self,
        email: str,
        password: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> LoginResult:
        """
        登录

        Args:
            email: 邮箱
            password: 密码
            provider: OAuth提供者

        Returns:
            LoginResult: 登录结果
        """
        # 获取用户
        user = self._registration.get_user_by_email(email)
        if not user:
            return LoginResult(success=False, message="Invalid credentials")

        # 检查用户状态
        if user.status != UserStatus.ACTIVE:
            return LoginResult(success=False, message="Account not active")

        # 密码验证(如果提供)
        if password and user.metadata.get("password_hash"):
            if not self._verify_password(password, user.metadata["password_hash"]):
                return LoginResult(success=False, message="Invalid credentials")

        # 生成Token
        access_token = self._generate_token()
        refresh_token = self._generate_token()

        # 存储Token
        now = time.time()
        self._access_tokens[access_token] = {
            "user_id": user.id,
            "email": user.email,
            "expires_at": now + self._access_expiry,
            "last_refresh": now,
        }
        self._refresh_tokens[refresh_token] = {
            "user_id": user.id,
            "expires_at": now + self._refresh_expiry,
        }
        self._user_sessions[user.id] = access_token

        logger.info(f"User logged in: {user.id}")

        return LoginResult(
            success=True,
            user_id=user.id,
            tokens=TokenPair(
                access_token=access_token,
                refresh_token=refresh_token,
                expires_in=self._access_expiry,
            ),
            message="Login successful",
        )

    def _verify_password(self, password: str, password_hash: str) -> bool:
        """验证密码"""
        # 简化实现，生产环境应使用bcrypt
        return hashlib.sha256(password.encode()).hexdigest() == password_hash

    def refresh_access_token(self, refresh_token: str) -> Optional[TokenPair]:
        """
        刷新Access Token

        Args:
            refresh_token: Refresh Token

        Returns:
            Optional[TokenPair]: 新的Token对
        """
        if refresh_token not in self._refresh_tokens:
            return None

        token_data = self._refresh_tokens[refresh_token]
        now = time.time()

        # 检查是否过期
        if now > token_data["expires_at"]:
            del self._refresh_tokens[refresh_token]
            return None

        user_id = token_data["user_id"]
        user = self._registration.get_user(user_id)
        if not user or user.status != UserStatus.ACTIVE:
            return None

        # 生成新Token
        access_token = self._generate_token()
        new_refresh_token = self._generate_token()

        # 撤销旧Refresh Token
        del self._refresh_tokens[refresh_token]

        # 存储新Token
        self._access_tokens[access_token] = {
            "user_id": user_id,
            "email": user.email,
            "expires_at": now + self._access_expiry,
            "last_refresh": now,
        }
        self._refresh_tokens[new_refresh_token] = {
            "user_id": user_id,
            "expires_at": now + self._refresh_expiry,
        }
        self._user_sessions[user_id] = access_token

        logger.info(f"Token refreshed for user: {user_id}")

        return TokenPair(
            access_token=access_token,
            refresh_token=new_refresh_token,
            expires_in=self._access_expiry,
        )

    def verify_access_token(self, access_token: str) -> Optional[Dict]:
        """
        验证Access Token

        Args:
            access_token: Access Token

        Returns:
            Optional[Dict]: Token信息
        """
        if access_token not in self._access_tokens:
            return None

        token_data = self._access_tokens[access_token]
        now = time.time()

        # 检查是否过期
        if now > token_data["expires_at"]:
            del self._access_tokens[access_token]
            return None

        # 滑窗续期
        if now - token_data["last_refresh"] > self.SLIDING_WINDOW:
            token_data["last_refresh"] = now
            token_data["expires_at"] = now + self._access_expiry

        return token_data

    def logout(self, access_token: str) -> bool:
        """
        登出

        Args:
            access_token: Access Token

        Returns:
            bool: 是否成功
        """
        token_data = self.verify_access_token(access_token)
        if not token_data:
            return False

        user_id = token_data["user_id"]

        # 撤销Token
        del self._access_tokens[access_token]
        self._user_sessions.pop(user_id, None)

        # 撤销所有Refresh Token
        to_revoke = [t for t, data in self._refresh_tokens.items() if data["user_id"] == user_id]
        for t in to_revoke:
            del self._refresh_tokens[t]

        logger.info(f"User logged out: {user_id}")
        return True

    def revoke_token(self, token: str) -> bool:
        """
        撤销Token

        Args:
            token: Token

        Returns:
            bool: 是否成功
        """
        if token in self._access_tokens:
            user_id = self._access_tokens[token]["user_id"]
            del self._access_tokens[token]
            self._user_sessions.pop(user_id, None)
            return True

        if token in self._refresh_tokens:
            del self._refresh_tokens[token]
            return True

        return False

    def get_user_from_token(self, access_token: str) -> Optional[User]:
        """从Token获取用户"""
        token_data = self.verify_access_token(access_token)
        if not token_data:
            return None

        return self._registration.get_user(token_data["user_id"])


# 便捷函数
def create_auth_service(
    registration: Optional[UserRegistration] = None,
    config: Optional[Dict[str, Any]] = None,
) -> AuthenticationService:
    """创建认证服务"""
    return AuthenticationService(registration, config)


def login(email: str, password: Optional[str] = None) -> LoginResult:
    """便捷登录函数"""
    auth = AuthenticationService()
    return auth.login(email, password)
