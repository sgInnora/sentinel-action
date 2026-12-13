"""
DEPRECATED: This module uses in-memory RBAC (rbac_manager.py).

All new API routes MUST use the DB-backed RBAC system instead:
    from src.api.dependencies.rbac import require_permission
    from src.api.handlers.models import Permission

This module is retained only for backward compatibility and will be
removed in v0.7.0. See: .planning/V06_EXECUTION_PLAN.md T2.
"""

from __future__ import annotations

import logging
import os
import warnings
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Set

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

from src.analyzers_unified.ai.agentic_workflow.rbac_manager import (
    Permission,  # Import Permission for permissions checking
    RBACManager,
    RoleName,  # Import RoleName for default user creation
    User,  # Import the User dataclass from rbac_manager
)


warnings.warn(
    "src.api.auth is deprecated. Use src.api.dependencies.rbac instead. "
    "This module will be removed in v0.7.0.",
    DeprecationWarning,
    stacklevel=2,
)

logger = logging.getLogger(__name__)

# 认证配置
# JWT secret via the single canonical resolver (Top-1 audit C2): unified env-var
# chain (SENTINEL_JWT_SECRET_KEY -> SECRET_KEY -> JWT_SECRET_KEY) + fail-closed in
# production. Previously this module read only SECRET_KEY and never failed closed,
# diverging from security.py / services.auth and breaking JWT_SECRET_KEY-only deploys.
from src.core.config import resolve_jwt_secret


SECRET_KEY: str = resolve_jwt_secret()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# 密码哈希
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# --- Password Hashing Functions ---


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


# 创建OAuth2PasswordBearer依赖，用于从Authorization头中提取token
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/v1/auth/login")

# --- RBAC Manager Setup (Temporary In-Memory, DEPRECATED) ---
rbac_manager_instance: RBACManager = RBACManager()

# Lazy admin setup — deferred to avoid bcrypt import-time errors
_admin_initialized = False


def _ensure_default_admin() -> None:
    global _admin_initialized
    if _admin_initialized:
        return
    _admin_initialized = True
    try:
        uname = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
        email = os.getenv("DEFAULT_ADMIN_EMAIL", "admin@example.com")
        user = rbac_manager_instance.get_user_by_username(uname)
        if not user:
            user = rbac_manager_instance.create_user(
                username=uname, email=email, roles={RoleName.ADMIN.value}
            )
            user.hashed_password = get_password_hash("password")
    except Exception:
        logger.debug("Deprecated auth module: default admin creation skipped")


def get_rbac_manager() -> RBACManager:
    """Dependency to get the RBACManager instance."""
    _ensure_default_admin()
    return rbac_manager_instance


# --- User Management Functions (using RBACManager for now) ---


def get_user_by_username(
    username: str, rbac_manager: RBACManager = Depends(get_rbac_manager)
) -> Optional[User]:
    """Get RBACManager.User by username."""
    return rbac_manager.get_user_by_username(username)


def authenticate_user(
    username: str, password: str, rbac_manager: RBACManager = Depends(get_rbac_manager)
) -> Optional[User]:
    """Authenticate user against RBACManager (in-memory for now)."""
    user = get_user_by_username(username, rbac_manager)
    if not user:
        return None
    hashed_password = getattr(user, "hashed_password", None)
    if hashed_password and not verify_password(password, hashed_password):
        return None
    return user


def get_user_permissions(user: User) -> Set[str]:
    """Get permissions for an RBACManager.User."""
    rbac_manager = get_rbac_manager()
    return {p.value for p in rbac_manager.get_user_permissions(user.user_id)}


# --- JWT Functions ---


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """
    创建JWT访问令牌

    Args:
        data: 要编码进令牌的数据
        expires_delta: 令牌过期时间

    Returns:
        编码后的JWT令牌
    """
    to_encode = data.copy()

    # Set user_id and roles for RBAC integration
    # The 'data' dict is expected to contain 'user_id' and 'roles' now.
    # It might also contain 'username', 'email' etc.
    if "user_id" not in to_encode:
        raise ValueError("user_id must be present in data for JWT creation")
    if "roles" not in to_encode:
        # Default to viewer if roles are not explicitly provided
        to_encode["roles"] = [RoleName.VIEWER.value]

    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    else:
        expire = datetime.now(UTC) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({"exp": expire})

    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


async def verify_token(token: str = Depends(oauth2_scheme)) -> Dict[str, Any]:
    """
    验证JWT令牌

    Args:
        token: JWT令牌

    Returns:
        解码后的令牌数据

    Raises:
        HTTPException: 如果令牌无效或已过期
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="无效的认证凭据",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("user_id")  # Extract user_id for RBAC
        if user_id is None:
            raise credentials_exception
        return payload

    except JWTError:
        raise credentials_exception


async def get_current_user(
    token: Dict[str, Any] = Depends(verify_token),
    rbac_manager: RBACManager = Depends(get_rbac_manager),
) -> User:
    """
    获取当前用户 (RBACManager.User)

    Args:
        token: JWT令牌解码后的payload
        rbac_manager: 注入的RBACManager实例

    Returns:
        当前用户对象 (rbac_manager.User)

    Raises:
        HTTPException: 如果用户不存在或令牌无效
    """
    user_id: str = token.get("user_id")

    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="令牌中缺少用户标识",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = rbac_manager.get_user(user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="用户不存在或未激活",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_permission(required_permission: Permission) -> Any:
    """
    FastAPI dependency to check if the current user has the required permission.
    """

    async def _require_permission(
        current_user: User = Depends(get_current_user),
        rbac_manager: RBACManager = Depends(get_rbac_manager),
    ):
        auth_result = rbac_manager.authorize(
            user_id=current_user.user_id,
            permission=required_permission,
        )
        if not auth_result.allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"您没有执行此操作的权限: {required_permission.value}. 原因: {auth_result.reason}",
            )
        return current_user  # Optionally return the user for further use in the endpoint

    return _require_permission
