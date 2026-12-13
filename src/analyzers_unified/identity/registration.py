#!/usr/bin/env python3

"""
用户注册模块 v0.3.8

邮箱验证+验证码注册，支持OAuth(GitHub/Google)。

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
from enum import Enum
from typing import Any, Dict, Optional


logger = logging.getLogger("identity.registration")


class AuthProvider(Enum):
    """认证提供者"""

    EMAIL = "email"
    GITHUB = "github"
    GOOGLE = "google"


class UserStatus(Enum):
    """用户状态"""

    PENDING = "pending"  # 待验证
    ACTIVE = "active"  # 已激活
    SUSPENDED = "suspended"  # 已暂停
    DELETED = "deleted"  # 已删除


@dataclass
class User:
    """用户"""

    id: str
    email: str
    username: str
    status: UserStatus = UserStatus.PENDING
    auth_provider: AuthProvider = AuthProvider.EMAIL
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    email_verified: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationCode:
    """验证码"""

    code: str
    user_id: str
    email: str
    type: str  # "register", "reset_password"
    expires_at: datetime
    created_at: datetime = field(default_factory=datetime.now)


@dataclass
class RegistrationResult:
    """注册结果"""

    success: bool
    user_id: Optional[str] = None
    message: str = ""
    verification_sent: bool = False


class UserRegistration:
    """
    用户注册器

    支持:
    - 邮箱验证码注册
    - GitHub OAuth
    - Google OAuth
    - 验证码生成与验证
    """

    # 验证码有效期(分钟)
    CODE_EXPIRY_MINUTES = 15

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化注册器

        Args:
            config: 配置字典
                - code_expiry: 验证码有效期(分钟)
                - require_email_verification: 是否需要邮箱验证
                - oauth_clients: OAuth客户端配置
        """
        self.config = config or {}
        self._code_expiry = self.config.get("code_expiry", self.CODE_EXPIRY_MINUTES)
        self._require_verification = self.config.get("require_email_verification", True)

        # 用户存储 (生产环境应使用数据库)
        self._users: Dict[str, User] = {}
        self._email_to_user: Dict[str, str] = {}  # email -> user_id
        self._username_to_user: Dict[str, str] = {}  # username -> user_id

        # 验证码存储
        self._verification_codes: Dict[str, VerificationCode] = {}  # code -> VerificationCode
        self._pending_registrations: Dict[str, Dict] = {}  # temp_token -> registration data

    def _generate_user_id(self) -> str:
        """生成用户ID"""
        return hashlib.sha256(secrets.token_hex(16).encode()).hexdigest()[:16]

    def _generate_verification_code(self) -> str:
        """生成6位验证码"""
        return f"{secrets.randbelow(1000000):06d}"

    def register_with_email(
        self,
        email: str,
        username: str,
        password_hash: Optional[str] = None,
    ) -> RegistrationResult:
        """
        邮箱注册

        Args:
            email: 邮箱
            username: 用户名
            password_hash: 密码哈希

        Returns:
            RegistrationResult: 注册结果
        """
        # 检查邮箱是否已存在
        if email in self._email_to_user:
            return RegistrationResult(
                success=False,
                message="Email already registered",
            )

        # 检查用户名是否已存在
        if username in self._username_to_user:
            return RegistrationResult(
                success=False,
                message="Username already taken",
            )

        # 生成用户ID
        user_id = self._generate_user_id()

        # 创建用户
        user = User(
            id=user_id,
            email=email,
            username=username,
            status=UserStatus.PENDING if self._require_verification else UserStatus.ACTIVE,
            auth_provider=AuthProvider.EMAIL,
            metadata={"password_hash": password_hash} if password_hash else {},
        )

        # 保存用户
        self._users[user_id] = user
        self._email_to_user[email] = user_id
        self._username_to_user[username] = user_id

        # 生成验证码
        code = self._generate_verification_code()
        verification = VerificationCode(
            code=code,
            user_id=user_id,
            email=email,
            type="register",
            expires_at=datetime.now() + timedelta(minutes=self._code_expiry),
        )
        self._verification_codes[code] = verification

        logger.info(f"User registered: {user_id}, verification code: {code}")

        return RegistrationResult(
            success=True,
            user_id=user_id,
            message="Registration successful. Please verify your email.",
            verification_sent=True,
        )

    def verify_email(self, code: str) -> tuple[bool, str]:
        """
        验证邮箱

        Args:
            code: 验证码

        Returns:
            tuple[success, message]
        """
        if code not in self._verification_codes:
            return False, "Invalid verification code"

        verification = self._verification_codes[code]

        # 检查是否过期
        if datetime.now() > verification.expires_at:
            return False, "Verification code expired"

        # 获取用户
        user = self._users.get(verification.user_id)
        if not user:
            return False, "User not found"

        # 更新用户状态
        user.status = UserStatus.ACTIVE
        user.email_verified = True
        user.updated_at = datetime.now()

        # 删除验证码
        del self._verification_codes[code]

        logger.info(f"Email verified for user: {user.id}")

        return True, "Email verified successfully"

    def register_with_oauth(
        self,
        provider: AuthProvider,
        oauth_id: str,
        email: str,
        username: str,
        metadata: Optional[Dict] = None,
    ) -> RegistrationResult:
        """
        OAuth注册/登录

        Args:
            provider: OAuth提供者
            oauth_id: OAuth用户ID
            email: 邮箱
            username: 用户名
            metadata: 额外信息

        Returns:
            RegistrationResult: 注册结果
        """
        # 检查是否已存在
        for user in self._users.values():
            if user.auth_provider == provider and user.id == oauth_id:
                # 已存在，返回用户
                return RegistrationResult(
                    success=True,
                    user_id=user.id,
                    message="Login successful",
                )

        # 创建新用户
        user_id = self._generate_user_id()
        user = User(
            id=user_id,
            email=email,
            username=username,
            status=UserStatus.ACTIVE,
            auth_provider=provider,
            email_verified=True,
            metadata=metadata or {},
        )

        # 保存用户
        self._users[user_id] = user
        self._email_to_user[email] = user_id
        self._username_to_user[username] = user_id

        logger.info(f"OAuth user registered: {provider.value}/{user_id}")

        return RegistrationResult(
            success=True,
            user_id=user_id,
            message="Registration successful",
        )

    def get_user(self, user_id: str) -> Optional[User]:
        """获取用户"""
        return self._users.get(user_id)

    def get_user_by_email(self, email: str) -> Optional[User]:
        """通过邮箱获取用户"""
        user_id = self._email_to_user.get(email)
        return self._users.get(user_id) if user_id else None

    def resend_verification_code(self, email: str) -> tuple[bool, str]:
        """
        重发验证码

        Args:
            email: 邮箱

        Returns:
            tuple[success, message]
        """
        user = self.get_user_by_email(email)
        if not user:
            return False, "Email not found"

        if user.email_verified:
            return False, "Email already verified"

        # 生成新验证码
        code = self._generate_verification_code()
        verification = VerificationCode(
            code=code,
            user_id=user.id,
            email=email,
            type="register",
            expires_at=datetime.now() + timedelta(minutes=self._code_expiry),
        )
        self._verification_codes[code] = verification

        logger.info(f"Verification code resent for user: {user.id}")

        return True, f"Verification code sent: {code}"  # 开发环境返回验证码

    def delete_user(self, user_id: str) -> bool:
        """删除用户"""
        if user_id not in self._users:
            return False

        user = self._users[user_id]
        user.status = UserStatus.DELETED
        user.updated_at = datetime.now()

        # 移除映射
        self._email_to_user.pop(user.email, None)
        self._username_to_user.pop(user.username, None)

        logger.info(f"User deleted: {user_id}")
        return True


# 便捷函数
def create_registration(config: Optional[Dict[str, Any]] = None) -> UserRegistration:
    """创建注册器"""
    return UserRegistration(config)


def register_user(
    email: str, username: str, password_hash: Optional[str] = None
) -> RegistrationResult:
    """便捷注册函数"""
    reg = UserRegistration()
    return reg.register_with_email(email, username, password_hash)
