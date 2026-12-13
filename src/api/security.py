"""
生产环境安全配置模块
Created: 2025-06-06 20:36:33 +08

该模块提供企业级API安全配置，包括：
- 强化JWT认证
- API速率限制
- 访问控制
- 安全中间件
"""

import hashlib
import os
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional

import redis
from fastapi import Depends, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt


# 安全配置
class SecurityConfig:
    """安全配置类"""

    # JWT配置 — 不安全默认值检测
    _INSECURE_DEFAULTS = frozenset(
        {
            "change_this_in_production",
            "secret",
            "changeme",
            "",
        }
    )
    _raw_jwt = (
        os.getenv("SENTINEL_JWT_SECRET_KEY")
        or os.getenv("SECRET_KEY")
        or os.getenv("JWT_SECRET_KEY")
        or ""
    )
    if _raw_jwt.strip().lower() in _INSECURE_DEFAULTS:
        import warnings

        warnings.warn(
            "SENTINEL_JWT_SECRET_KEY (or SECRET_KEY/JWT_SECRET_KEY) is unset or insecure. "
            'Generate: python -c "import secrets; print(secrets.token_urlsafe(64))"',
            stacklevel=1,
        )
        _raw_jwt = secrets.token_urlsafe(32)
    elif len(_raw_jwt) < 32:
        import warnings

        warnings.warn(
            f"JWT secret key is too short ({len(_raw_jwt)} chars). "
            "Minimum 32 characters required for adequate entropy.",
            stacklevel=1,
        )
    JWT_SECRET_KEY: str = _raw_jwt
    JWT_ALGORITHM = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES = 15  # 缩短至15分钟(P0-4)
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES = 30
    JWT_REFRESH_TOKEN_EXPIRE_DAYS = 30

    # API密钥配置
    API_KEY_HEADER = "X-API-Key"
    API_KEY_PREFIX = "sk-sentinel-"

    # 速率限制配置
    RATE_LIMIT_REQUESTS_PER_MINUTE = 60
    RATE_LIMIT_BURST_LIMIT = 100

    # 安全头部配置
    SECURITY_HEADERS = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "X-XSS-Protection": "1; mode=block",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none';",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }

    # 允许的主机
    ALLOWED_HOSTS = ["localhost", "127.0.0.1", "innora-sentinel.com", "*.innora-sentinel.com"]


# JWT认证处理
security = HTTPBearer()


class JWTAuth:
    """强化JWT认证类"""

    @staticmethod
    def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
        """创建访问令牌"""
        to_encode = data.copy()

        if expires_delta:
            expire = datetime.now(UTC) + expires_delta
        else:
            expire = datetime.now(UTC) + timedelta(
                minutes=SecurityConfig.JWT_ACCESS_TOKEN_EXPIRE_MINUTES
            )

        to_encode.update({"exp": expire, "iat": datetime.now(UTC), "type": "access"})

        encoded_jwt = jwt.encode(
            to_encode, SecurityConfig.JWT_SECRET_KEY, algorithm=SecurityConfig.JWT_ALGORITHM
        )
        return encoded_jwt

    @staticmethod
    def create_refresh_token(user_id: int) -> str:
        """创建刷新令牌"""
        expire = datetime.now(UTC) + timedelta(days=SecurityConfig.JWT_REFRESH_TOKEN_EXPIRE_DAYS)

        to_encode = {"user_id": user_id, "exp": expire, "iat": datetime.now(UTC), "type": "refresh"}

        encoded_jwt = jwt.encode(
            to_encode, SecurityConfig.JWT_SECRET_KEY, algorithm=SecurityConfig.JWT_ALGORITHM
        )
        return encoded_jwt

    @staticmethod
    def verify_token(
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> Dict[str, Any]:
        """验证JWT令牌"""
        token = credentials.credentials

        try:
            payload = jwt.decode(
                token, SecurityConfig.JWT_SECRET_KEY, algorithms=[SecurityConfig.JWT_ALGORITHM]
            )

            if payload.get("type") != "access":
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type"
                )

            return payload

        except JWTError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")


# API密钥管理
class APIKeyManager:
    """API密钥管理器"""

    @staticmethod
    def generate_api_key() -> str:
        """生成新的API密钥"""
        random_part = secrets.token_urlsafe(32)
        return f"{SecurityConfig.API_KEY_PREFIX}{random_part}"

    @staticmethod
    def hash_api_key(api_key: str) -> str:
        """API密钥哈希"""
        return hashlib.sha256(api_key.encode()).hexdigest()

    @staticmethod
    def verify_api_key(request: Request) -> bool:
        """验证API密钥"""
        api_key = request.headers.get(SecurityConfig.API_KEY_HEADER)

        if not api_key:
            return False

        # 这里应该从数据库验证API密钥
        # 当前为演示目的，使用环境变量
        valid_keys = os.getenv("VALID_API_KEYS", "").split(",")
        return api_key in valid_keys


# 速率限制器
class RateLimiter:
    """Redis基础速率限制器"""

    def __init__(self) -> None:
        self.redis_client = None
        try:
            # 尝试连接Redis
            import redis

            self.redis_client = redis.Redis(
                host=os.getenv("REDIS_HOST", "localhost"),
                port=int(os.getenv("REDIS_PORT", "6379")),
                db=0,
                decode_responses=True,
            )
            self.redis_client.ping()
        except Exception:
            # Redis不可用时使用内存存储
            self.memory_store = {}

    def is_rate_limited(self, identifier: str, limit: int = None, window: int = 60) -> bool:
        """检查是否达到速率限制"""
        if limit is None:
            limit = SecurityConfig.RATE_LIMIT_REQUESTS_PER_MINUTE

        current_time = int(time.time())
        window_start = current_time - window

        if self.redis_client:
            # 使用Redis
            key = f"rate_limit:{identifier}"
            pipe = self.redis_client.pipeline()
            pipe.zremrangebyscore(key, 0, window_start)
            pipe.zcard(key)
            pipe.zadd(key, {str(current_time): current_time})
            pipe.expire(key, window)
            results = pipe.execute()

            request_count = results[1]
            return request_count >= limit
        # 使用内存存储
        if identifier not in self.memory_store:
            self.memory_store[identifier] = []

        # 清理过期请求
        self.memory_store[identifier] = [
            req_time for req_time in self.memory_store[identifier] if req_time > window_start
        ]

        # 检查限制
        if len(self.memory_store[identifier]) >= limit:
            return True

        # 添加当前请求
        self.memory_store[identifier].append(current_time)
        return False


# 安全中间件
async def add_security_headers(request: Request, call_next: Any) -> Any:
    """添加安全头部中间件"""
    response = await call_next(request)

    for header_name, header_value in SecurityConfig.SECURITY_HEADERS.items():
        response.headers[header_name] = header_value

    return response


# 访问控制
class RoleBasedAccessControl:
    """基于角色的访问控制"""

    ROLES = {
        "admin": ["read", "write", "delete", "admin"],
        "analyst": ["read", "write"],
        "user": ["read"],
        "api": ["read", "write"],
    }

    @staticmethod
    def check_permission(user_role: str, required_permission: str) -> bool:
        """检查用户权限"""
        user_permissions = RoleBasedAccessControl.ROLES.get(user_role, [])
        return required_permission in user_permissions

    @staticmethod
    def require_permission(required_permission: str) -> Any:
        """权限装饰器"""

        def decorator(func: Any) -> Any:
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                # 从JWT token获取用户角色
                token_data = kwargs.get("current_user")
                if not token_data:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required"
                    )

                user_role = token_data.get("role", "user")
                if not RoleBasedAccessControl.check_permission(user_role, required_permission):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
                    )

                return func(*args, **kwargs)

            return wrapper

        return decorator


# 输入验证和清理
class InputValidator:
    """输入验证器"""

    @staticmethod
    def sanitize_string(input_str: str, max_length: int = 1000) -> str:
        """清理字符串输入"""
        if not isinstance(input_str, str):
            raise ValueError("Input must be a string")

        # 限制长度
        if len(input_str) > max_length:
            raise ValueError(f"Input too long. Max length: {max_length}")

        # 移除潜在危险字符
        dangerous_chars = ["<", ">", "&", '"', "'", "(", ")", ";"]
        for char in dangerous_chars:
            input_str = input_str.replace(char, "")

        return input_str.strip()

    @staticmethod
    def validate_file_upload(file_content: bytes, allowed_types: List[str]) -> bool:
        """验证文件上传"""
        # 检查文件大小
        max_size = 100 * 1024 * 1024  # 100MB
        if len(file_content) > max_size:
            return False

        # 检查文件类型（简单的魔数检查）
        file_signatures = {
            "pdf": b"%PDF",
            "apk": b"PK\x03\x04",
            "zip": b"PK\x03\x04",
            "jar": b"PK\x03\x04",
        }

        for file_type in allowed_types:
            if file_type in file_signatures:
                if file_content.startswith(file_signatures[file_type]):
                    return True

        return False


# 审计日志
class SecurityAuditor:
    """安全审计器"""

    @staticmethod
    def log_authentication_attempt(
        username: str, ip_address: str, success: bool, user_agent: str = None
    ):
        """记录认证尝试"""
        log_entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "authentication",
            "username": username,
            "ip_address": ip_address,
            "success": success,
            "user_agent": user_agent,
        }

        # 这里应该写入安全日志文件或数据库
        print(f"Security Log: {log_entry}")

    @staticmethod
    def log_api_access(
        endpoint: str, method: str, user_id: str, ip_address: str, response_code: int
    ):
        """记录API访问"""
        log_entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": "api_access",
            "endpoint": endpoint,
            "method": method,
            "user_id": user_id,
            "ip_address": ip_address,
            "response_code": response_code,
        }

        # 这里应该写入安全日志文件或数据库
        print(f"API Access Log: {log_entry}")


# 全局安全配置初始化
def init_security_config() -> Any:
    """初始化安全配置"""

    # 验证必要的环境变量
    required_env_vars = ["JWT_SECRET_KEY"]
    missing_vars = []

    for var in required_env_vars:
        if not os.getenv(var):
            missing_vars.append(var)

    if missing_vars:
        print(f"WARNING: Missing required environment variables: {missing_vars}")
        print("Using generated values for development. NEVER use in production!")

    # 生成安全密钥
    if not os.getenv("JWT_SECRET_KEY"):
        generated_key = secrets.token_urlsafe(32)
        print(f"Generated JWT_SECRET_KEY: {generated_key}")
        print("Please set this in your environment variables for production!")

    return {
        "jwt_secret": SecurityConfig.JWT_SECRET_KEY,
        "security_initialized": True,
        "timestamp": datetime.now(UTC).isoformat(),
    }


# 日志脱敏过滤器 — 防止API Key泄露到日志
import logging
import re


class SecretLogFilter(logging.Filter):
    """从日志中脱敏已知secret模式 (sk-*, key-*, Bearer tokens)"""

    _PATTERN = re.compile(
        r"(sk-[A-Za-z0-9_\-]{10,})"  # OpenAI style
        r"|(sk_live_[A-Za-z0-9]{10,})"  # Stripe live keys
        r"|(sk_test_[A-Za-z0-9]{10,})"  # Stripe test keys
        r"|(AKIA[A-Z0-9]{16,})"  # AWS access keys
        r"|(Bearer\s+[A-Za-z0-9_\-\.]{20,})"  # JWT tokens in logs
        r"|(ghp_[A-Za-z0-9]{36,})"  # GitHub PATs
        r"|(gho_[A-Za-z0-9]{36,})"  # GitHub OAuth tokens
        r"|(xoxb-[A-Za-z0-9\-]{20,})"  # Slack bot tokens
        r"|(AIza[A-Za-z0-9_\-]{35,})",  # Google API keys
    )

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and self._PATTERN.search(record.msg):
            record.msg = self._PATTERN.sub("[REDACTED]", record.msg)
        if record.args:
            args_str = str(record.args)
            if self._PATTERN.search(args_str):
                record.args = None
                record.msg = self._PATTERN.sub("[REDACTED]", str(record.msg) + " " + args_str)
        return True


# 应用到root logger
logging.getLogger().addFilter(SecretLogFilter())


# 导出主要类和函数
__all__ = [
    "SecurityConfig",
    "JWTAuth",
    "APIKeyManager",
    "RateLimiter",
    "RoleBasedAccessControl",
    "InputValidator",
    "SecurityAuditor",
    "SecretLogFilter",
    "add_security_headers",
    "init_security_config",
]
