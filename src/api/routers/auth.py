import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
Auth Router - 认证与授权路由模块
提供登录、注册、令牌刷新等功能
"""

import logging
from datetime import datetime, timedelta
from typing import Any, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from ..handlers import models, schemas
from ..handlers.database import get_db
from ..services import auth


# 配置日志
logger = logging.getLogger(__name__)

# 审计日志
try:
    from src.core.audit import audit_log
except ImportError:
    audit_log = None

router = APIRouter(
    prefix="/auth",
    tags=["认证与授权"],
    responses={404: {"description": "Not found"}},
)


@router.post(
    "/token",
    summary="用户登录",
    response_description="JWT访问令牌和刷新令牌",
    response_model=schemas.TokenResponse,
)
async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)
):
    """
    获取访问令牌

    用户登录并获取JWT访问令牌和刷新令牌
    """
    # 验证用户
    user = auth.authenticate_user(db, form_data.username, form_data.password)
    if not user:
        if audit_log:
            audit_log.auth("login_failed", username=form_data.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="用户名或密码不正确",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Progressive multi-tenant: lazy-assign personal tenant + backfill owned files
    try:
        from src.api.services.tenant_bootstrap import ensure_user_tenant

        ensure_user_tenant(db, user, backfill_owned_files=True)
    except Exception:
        logger.exception("ensure_user_tenant on login failed; continuing")

    # 获取用户权限作为作用域
    permissions = auth.get_user_permissions(db, user)

    # 创建访问令牌
    access_token_expires = timedelta(minutes=auth.ACCESS_TOKEN_EXPIRE_MINUTES)
    token_data = {"sub": user.username, "scopes": list(permissions)}
    if getattr(user, "tenant_id", None) is not None:
        token_data["tenant_id"] = str(user.tenant_id)
    access_token = auth.create_access_token(data=token_data, expires_delta=access_token_expires)

    # 创建刷新令牌
    refresh_token = auth.create_refresh_token(db, user.id)

    if audit_log:
        audit_log.auth("login_success", user_id=str(user.id), username=user.username)

    # 返回令牌
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": auth.ACCESS_TOKEN_EXPIRE_MINUTES * 60,  # 秒数
        "username": user.username,
        "role": user.role_name,
        "permissions": list(permissions),
        "tenant_id": str(user.tenant_id) if getattr(user, "tenant_id", None) else None,
        # c151: TokenResponse 必填字段补齐（缺字段 → ResponseValidationError
        # 500，登录端点真实 bug）
        "user_id": str(user.id),
        "roles": [user.role_name] if user.role_name else [],
    }


@router.post(
    "/refresh",
    summary="刷新令牌",
    response_description="新的JWT访问令牌",
    response_model=schemas.TokenResponse,
)
async def refresh_token(
    token_data: schemas.RefreshTokenRequest = Body(...), db: Session = Depends(get_db)
):
    """
    刷新访问令牌

    使用刷新令牌获取新的访问令牌
    """
    # 验证刷新令牌
    user = auth.validate_refresh_token(token_data.refresh_token, db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="无效的刷新令牌",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        from src.api.services.tenant_bootstrap import ensure_user_tenant

        ensure_user_tenant(db, user, backfill_owned_files=True)
    except Exception:
        logger.exception("ensure_user_tenant on refresh failed; continuing")

    # 获取用户权限作为作用域
    permissions = auth.get_user_permissions(db, user)

    # 创建新的访问令牌
    access_token_expires = timedelta(minutes=auth.ACCESS_TOKEN_EXPIRE_MINUTES)
    token_data = {"sub": user.username, "scopes": list(permissions)}
    if getattr(user, "tenant_id", None) is not None:
        token_data["tenant_id"] = str(user.tenant_id)
    access_token = auth.create_access_token(data=token_data, expires_delta=access_token_expires)

    # 创建新的刷新令牌（可选，取决于策略）
    refresh_token = auth.create_refresh_token(db, user.id)

    # 返回新的令牌
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": auth.ACCESS_TOKEN_EXPIRE_MINUTES * 60,  # 秒数
        "username": user.username,
        "role": user.role_name,
        "permissions": list(permissions),
    }


@router.post("/logout")
async def logout(
    token_data: schemas.LogoutRequest = Body(...),
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """
    用户登出

    撤销当前访问令牌和刷新令牌
    """
    # 撤销访问令牌
    if token_data.token:
        auth.revoke_token(token_data.token, db)

    # 撤销刷新令牌
    if token_data.refresh_token:
        auth.revoke_token(token_data.refresh_token, db)

    return {"message": "成功登出"}


@router.post("/logout-all")
async def logout_all_sessions(
    current_user: models.User = Depends(auth.get_current_user), db: Session = Depends(get_db)
):
    """
    登出所有会话

    撤销用户的所有令牌
    """
    count = auth.revoke_all_user_tokens(current_user.id, db)
    return {"message": f"已撤销 {count} 个令牌"}


@router.get(
    "/me",
    summary="当前用户信息",
    response_description="已认证用户的详细信息",
    response_model=schemas.UserInfo,
)
async def get_user_info(
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """
    获取当前用户信息

    返回当前登录用户的详细信息（含渐进多租户 tenant_id）。
    """
    try:
        from src.api.services.tenant_bootstrap import ensure_user_tenant

        ensure_user_tenant(db, current_user, backfill_owned_files=True)
    except Exception:
        logger.exception("ensure_user_tenant on /me failed; continuing")

    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "role": current_user.role_name,
        "is_active": current_user.is_active,
        "created_at": current_user.created_at,
        "last_login": current_user.last_login,
        "tenant_id": (
            str(current_user.tenant_id) if getattr(current_user, "tenant_id", None) else None
        ),
    }


@router.get(
    "/users",
    summary="用户列表(管理员)",
    response_description="系统所有用户列表",
    response_model=List[schemas.UserInfo],
)
async def get_users(
    skip: int = 0,
    limit: int = 100,
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """
    获取用户列表 (仅管理员)

    返回系统中所有用户
    """
    # 检查权限
    permissions = auth.get_user_permissions(db, current_user)
    if "admin_users" not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="权限不足，需要管理员权限"
        )

    users = db.query(models.User).offset(skip).limit(limit).all()
    return users


@router.post(
    "/register",
    summary="创建新用户(管理员)",
    response_description="新创建的用户信息",
    response_model=schemas.UserInfo,
)
async def register_user(
    user_data: schemas.UserCreate,
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """
    创建新用户 (仅管理员)

    管理员创建新用户账户。自注册功能尚未开放。
    """
    permissions = auth.get_user_permissions(db, current_user)
    if "admin_users" not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="权限不足，需要管理员权限"
        )

    # 检查用户名是否已存在
    existing_user = db.query(models.User).filter(models.User.username == user_data.username).first()
    if existing_user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="用户名已存在")

    # 检查电子邮件是否已存在
    existing_email = db.query(models.User).filter(models.User.email == user_data.email).first()
    if existing_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="电子邮件已被使用")

    role_name = "viewer"
    if user_data.roles:
        role_name = user_data.roles[0]

    role = db.query(models.Role).filter(models.Role.name == role_name).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"角色不存在: {role_name}"
        )

    hashed_password = auth.get_password_hash(user_data.password)
    new_user = models.User(
        username=user_data.username,
        email=user_data.email,
        full_name=user_data.full_name,
        hashed_password=hashed_password,
        role_name=role_name,
        is_active=True,
    )
    # Progressive multi-tenant activation: personal tenant for new users
    try:
        from src.api.services.tenant_bootstrap import assign_tenant_on_create

        assign_tenant_on_create(new_user)
    except Exception:
        logger.exception("assign_tenant_on_create failed; continuing without tenant")

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    if audit_log:
        audit_log.auth(
            "user_created",
            admin_id=str(current_user.id),
            new_user=new_user.username,
            role=role_name,
        )

    return {
        "id": new_user.id,
        "username": new_user.username,
        "email": new_user.email,
        "full_name": new_user.full_name,
        "role": new_user.role_name,
        "is_active": new_user.is_active,
        "created_at": new_user.created_at,
        "last_login": new_user.last_login,
        "tenant_id": str(new_user.tenant_id) if getattr(new_user, "tenant_id", None) else None,
    }


@router.post("/api-key", response_model=schemas.ApiKeyResponse)
async def create_api_key(
    current_user: models.User = Depends(auth.get_current_user), db: Session = Depends(get_db)
):
    """
    创建API密钥

    为当前用户生成新的API密钥
    """
    # 检查权限
    permissions = auth.get_user_permissions(db, current_user)
    if "api_access" not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="权限不足，需要API访问权限"
        )

    # 创建新的API密钥
    import secrets

    api_key = f"apk_{secrets.token_hex(20)}"

    # 更新用户API密钥
    current_user.api_key = api_key
    db.commit()

    return {"api_key": api_key}


@router.delete("/api-key")
async def delete_api_key(
    current_user: models.User = Depends(auth.get_current_user), db: Session = Depends(get_db)
):
    """
    删除API密钥

    撤销当前用户的API密钥
    """
    # 删除API密钥
    current_user.api_key = None
    db.commit()

    return {"message": "API密钥已删除"}


@router.post("/user/{user_id}/status", response_model=schemas.UserInfo)
async def change_user_status(
    user_id: int,
    status_data: schemas.UserStatusUpdate,
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """
    更改用户状态 (仅管理员)

    启用或停用用户账户
    """
    # 检查权限
    permissions = auth.get_user_permissions(db, current_user)
    if "admin_users" not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="权限不足，需要管理员权限"
        )

    # 查找用户
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在")

    # 更新状态
    user.is_active = status_data.is_active
    db.commit()
    db.refresh(user)

    # 如果停用用户，撤销所有令牌
    if not status_data.is_active:
        auth.revoke_all_user_tokens(user.id, db)

    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role_name,
        "is_active": user.is_active,
        "created_at": user.created_at,
        "last_login": user.last_login,
        "tenant_id": str(user.tenant_id) if getattr(user, "tenant_id", None) else None,
    }


@router.post("/user/{user_id}/role", response_model=schemas.UserInfo)
async def change_user_role(
    user_id: int,
    role_data: schemas.UserRoleUpdate,
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """
    更改用户角色 (仅管理员)

    更新用户的角色
    """
    # 检查权限
    permissions = auth.get_user_permissions(db, current_user)
    if "admin_users" not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="权限不足，需要管理员权限"
        )

    # 验证角色是否存在
    role = db.query(models.Role).filter(models.Role.name == role_data.role).first()
    if not role:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"角色不存在: {role_data.role}"
        )

    # 查找用户
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在")

    # 更新角色
    user.role_name = role_data.role
    db.commit()
    db.refresh(user)

    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role_name,
        "is_active": user.is_active,
        "created_at": user.created_at,
        "last_login": user.last_login,
        "tenant_id": str(user.tenant_id) if getattr(user, "tenant_id", None) else None,
    }


@router.get("/roles", response_model=List[schemas.RoleInfo])
async def get_roles(
    current_user: models.User = Depends(auth.get_current_user), db: Session = Depends(get_db)
):
    """
    获取所有角色

    返回系统中所有角色
    """
    roles = db.query(models.Role).all()

    result = []
    for role in roles:
        # 查询角色权限
        from sqlalchemy import text

        permissions = db.execute(
            text("SELECT permission FROM role_permissions WHERE role = :role"), {"role": role.name}
        ).fetchall()

        role_permissions = [p[0] for p in permissions]

        # 添加到结果
        result.append(
            {"name": role.name, "description": role.description, "permissions": role_permissions}
        )

    return result


@router.get(
    "/tenant",
    summary="当前租户信息(渐进多租户自助)",
    response_description="当前用户所属租户的轻量元数据（不耦合 infrastructure.tenants 表）",
)
async def get_current_tenant(
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """Return progressive tenant self-info for the authenticated user.

    Design (fail-closed / non-brick):
    - Does NOT require infrastructure.tenants table activation.
    - Lazy-ensures personal tenant UUID when SENTINEL_AUTO_TENANT=1.
    - Personal tenant is derived from user.tenant_id; multi-member org UX is still open.
    """
    try:
        from src.api.services.tenant_bootstrap import auto_tenant_enabled, ensure_user_tenant

        ensure_user_tenant(db, current_user, backfill_owned_files=True)
        auto_on = auto_tenant_enabled()
    except Exception:
        logger.exception("ensure_user_tenant on /tenant failed; continuing")
        auto_on = None

    tid = getattr(current_user, "tenant_id", None)
    username = getattr(current_user, "username", None) or "user"
    tenant_name = getattr(current_user, "tenant_name", None) or (
        f"{username}-workspace" if tid is not None else None
    )
    return {
        "tenant_id": str(tid) if tid is not None else None,
        "name": tenant_name,
        "status": "active" if tid is not None else "unassigned",
        "mode": "personal_progressive",
        "auto_tenant_enabled": auto_on,
        "user_id": current_user.id,
        "username": username,
        # Honest capability surface for UI.
        "capabilities": {
            "invite_members": False,
            "rename_tenant": True,
            "infrastructure_tenants_coupled": False,
        },
    }


@router.put(
    "/tenant/name",
    summary="重命名当前租户工作区",
    response_description="更新后的租户信息",
)
async def rename_tenant(
    name: str,
    current_user: models.User = Depends(auth.get_current_user),
    db: Session = Depends(get_db),
):
    """Rename the current user's personal tenant workspace.

    Progressive multi-tenant: only renames the display name of the user's
    personal workspace. Does not create or modify org-level tenants.
    """
    if not name or len(name.strip()) < 1 or len(name.strip()) > 100:
        return {"error": "name must be 1-100 characters"}

    try:
        from src.api.services.tenant_bootstrap import ensure_user_tenant

        ensure_user_tenant(db, current_user, backfill_owned_files=False)
    except Exception:
        logger.exception("ensure_user_tenant on /tenant/name failed; continuing")

    tid = getattr(current_user, "tenant_id", None)
    if tid is None:
        return {"error": "tenant not assigned"}

    current_user.tenant_name = name.strip()
    db.add(current_user)
    db.commit()
    db.refresh(current_user)

    return {
        "tenant_id": str(tid),
        "name": current_user.tenant_name,
        "status": "active",
    }
