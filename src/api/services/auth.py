"""
Authentication and authorization service.
"""

import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, List, Optional, Set

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from passlib.context import CryptContext
from sqlalchemy import text
from sqlalchemy.orm import Session

from src.api.handlers.database import get_db
from src.api.handlers.models import Role, Token, User
from src.core.config import resolve_jwt_secret
from src.utils.logger import get_logger


logger = get_logger(__name__)

# OAuth2 bearer token scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# Password context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT settings — SECRET_KEY via the single canonical resolver (Top-1 audit C2):
# unified env-var chain + fail-closed in production, ephemeral random in dev only.
SECRET_KEY = resolve_jwt_secret()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 30


# Password utilities
def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """Hash a password."""
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> Any:
    """Create JWT access token."""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    else:
        expire = datetime.now(UTC) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def create_refresh_token(db: Session, user_id: int) -> str:
    """Create refresh token and store in database."""
    token = secrets.token_hex(32)
    expires_at = datetime.now(UTC) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)

    # Store refresh token in database
    db_token = Token(token=token, token_type="refresh", user_id=user_id, expires_at=expires_at)
    db.add(db_token)
    db.commit()

    return token


def authenticate_user(db: Session, username: str, password: str) -> Optional[User]:
    """Authenticate user by username and password."""
    user = db.query(User).filter(User.username == username).first()
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


def get_user_permissions(db: Session, user: User) -> Set[str]:
    """Get user permissions based on role."""
    if not user.role_name:
        return set()

    # Get permissions from role_permissions table
    permissions = db.execute(
        text("SELECT permission FROM role_permissions WHERE role = :role_name"),
        {"role_name": user.role_name},
    ).fetchall()

    return {p[0] for p in permissions}


def validate_refresh_token(token: str, db: Session) -> Optional[User]:
    """Validate refresh token and return user."""
    db_token = (
        db.query(Token)
        .filter(
            Token.token == token,
            Token.token_type == "refresh",
            Token.expires_at > datetime.now(UTC),
            Token.is_revoked.is_(False),
        )
        .first()
    )

    if not db_token:
        return None

    return db.query(User).filter(User.id == db_token.user_id).first()


def revoke_token(token: str, db: Session) -> None:
    """Revoke a token."""
    db_token = db.query(Token).filter(Token.token == token).first()
    if db_token:
        db_token.is_revoked = True
        db.commit()


def revoke_all_user_tokens(user_id: int, db: Session) -> int:
    """Revoke all tokens for a user."""
    count = (
        db.query(Token)
        .filter(Token.user_id == user_id, Token.is_revoked.is_(False))
        .update({"is_revoked": True})
    )
    db.commit()
    return count


async def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    """Get current authenticated user from token."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    return user


async def require_principal(request: Request, db: Session = Depends(get_db)) -> Mapping[str, str]:
    """Authenticate a request by either a Bearer JWT or a SaaS API key.

    Measured on 2026-11-24: 61 of 179 API routes carried no authentication dependency at all, and
    `POST /api/v1/integrations/cases` answered 200 anonymously (it created CASE-D6CBB7A3F602). The
    SaaS routes were fine (`GET /api/v1/scans` returns 422 without `X-API-Key`); the integration
    surface simply never had a dependency wired.

    Two credential kinds exist and both must keep working: the web UI uses a JWT, machine clients use
    a `sk_live_...` key. This dependency accepts either and returns a *description* of the caller
    rather than a specific session type, so endpoints do not have to care which one arrived.
    """
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        token = authorization.split(None, 1)[1].strip()
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        except jwt.PyJWTError:
            payload = None
        if payload:
            username = payload.get("sub")
            user = None
            if username:
                user = db.query(User).filter(User.username == username).first()
            if user is not None and user.is_active:
                return {
                    "kind": "user",
                    "principal": str(user.username),
                    "tenant": str(getattr(user, "tenant_id", "") or ""),
                }
            if user is not None and not user.is_active:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Account is deactivated",
                )

    api_key = request.headers.get("x-api-key", "")
    if api_key:
        # Reuse the SaaS validator so tenant binding and per-tenant rate limiting stay identical.
        from src.api.services.saas_auth import verify_api_key

        tenant_id = verify_api_key(api_key)
        return {"kind": "api_key", "principal": f"tenant:{tenant_id}", "tenant": str(tenant_id)}

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required: send Authorization: Bearer <jwt> or X-API-Key: sk_live_...",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_permissions(*required_permissions: str) -> Any:
    """
    权限验证装饰器工厂
    用法: @require_permissions("admin_users", "api_access")
    """

    def decorator(func: Any) -> Any:
        async def wrapper(
            *args: Any,
            current_user: User = Depends(get_current_user),
            db: Session = Depends(get_db),
            **kwargs: Any,
        ):
            # 获取用户权限
            user_permissions = get_user_permissions(db, current_user)

            # 检查是否有通配符权限
            if "*" in user_permissions:
                return await func(*args, current_user=current_user, db=db, **kwargs)

            # 检查特定权限
            missing_permissions = []
            for permission in required_permissions:
                if permission not in user_permissions:
                    missing_permissions.append(permission)

            if missing_permissions:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"权限不足，需要权限: {', '.join(missing_permissions)}",
                )

            return await func(*args, current_user=current_user, db=db, **kwargs)

        return wrapper

    return decorator


def check_user_permission(db: Session, user: User, permission: str) -> bool:
    """
    检查用户是否具有特定权限
    """
    user_permissions = get_user_permissions(db, user)
    return permission in user_permissions or "*" in user_permissions


def get_user_role_details(db: Session, user: User) -> dict:
    """
    获取用户角色详细信息
    """
    if not user.role_name:
        return {"role": None, "permissions": [], "description": "无角色"}

    # 获取角色信息
    role = db.query(Role).filter(Role.name == user.role_name).first()
    if not role:
        return {"role": user.role_name, "permissions": [], "description": "未知角色"}

    # 获取权限
    permissions = get_user_permissions(db, user)

    return {"role": role.name, "description": role.description, "permissions": list(permissions)}


def validate_role_permissions(db: Session, role_name: str, required_permissions: List[str]) -> bool:
    """
    验证角色是否具有所需权限
    """
    # 获取角色权限
    permissions = db.execute(
        text("SELECT permission FROM role_permissions WHERE role = :role_name"),
        {"role_name": role_name},
    ).fetchall()

    role_permissions = {p[0] for p in permissions}

    # 检查通配符权限
    if "*" in role_permissions:
        return True

    # 检查特定权限
    return all(perm in role_permissions for perm in required_permissions)


async def get_current_user_with_permissions(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> tuple[User, Set[str]]:
    """
    获取当前用户及其权限
    """
    user = await get_current_user(token, db)
    permissions = get_user_permissions(db, user)
    return user, permissions
