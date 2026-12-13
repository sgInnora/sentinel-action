"""【c458 新增】团队协作 REST API——团队协作 API 化（P2 / Phase 3 第 2 项）。

提供团队成员管理与邀请流程的 CRUD。
角色枚举: owner | admin | member | viewer（与 RBAC RoleName 对齐）。

端点:
  GET    /v1/team/members                    — 成员列表（分页 + 角色过滤）
  POST   /v1/team/members                    — 添加成员（直接添加——需 admin 权限）
  PUT    /v1/team/members/{member_id}        — 更新成员信息（角色/名称/状态）
  DELETE /v1/team/members/{member_id}        — 移除成员（需 admin 权限）
  GET    /v1/team/invites                    — 邀请列表（分页 + 状态过滤）
  POST   /v1/team/invites                    — 创建邀请（生成邀请码——需 admin 权限）
  POST   /v1/team/invites/{invite_code}/accept  — 接受邀请
  POST   /v1/team/invites/{invite_code}/reject  — 拒绝邀请
  POST   /v1/team/invites/{invite_code}/cancel  — 取消邀请（需 admin 权限）
"""

from __future__ import annotations

import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, Field

from src.api.services.db_models import SaasTeamInvite, SaasTeamMember
from src.api.services.saas_auth import verify_api_key
from src.api.services.saas_db import SessionLocal


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/team", tags=["team"])

VALID_ROLES = {"owner", "admin", "member", "viewer"}
INVITABLE_ROLES = {"admin", "member", "viewer"}  # owner 不可通过邀请分配
VALID_INVITE_STATUSES = {"pending", "accepted", "rejected", "expired", "cancelled"}
INVITE_EXPIRY_DAYS = 7


class TeamMemberResponse(BaseModel):
    id: str
    tenant_id: str
    user_id: str
    email: str
    name: Optional[str] = None
    role: str
    is_active: bool
    joined_at: str
    created_at: str


class TeamMemberListResponse(BaseModel):
    members: list[TeamMemberResponse]
    total: int
    limit: int
    offset: int


class TeamMemberAddRequest(BaseModel):
    email: EmailStr
    user_id: str = Field(..., max_length=36)
    name: Optional[str] = Field(None, max_length=100)
    role: str = Field("member", max_length=20)


class TeamMemberUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, max_length=100)
    role: Optional[str] = Field(None, max_length=20)
    is_active: Optional[bool] = None


class TeamInviteResponse(BaseModel):
    id: str
    tenant_id: str
    invite_code: str
    email: str
    role: str
    status: str
    invited_by: Optional[str] = None
    invited_by_email: Optional[str] = None
    message: Optional[str] = None
    expires_at: Optional[str] = None
    accepted_at: Optional[str] = None
    created_at: str


class TeamInviteListResponse(BaseModel):
    invites: list[TeamInviteResponse]
    total: int
    limit: int
    offset: int


class TeamInviteCreateRequest(BaseModel):
    email: EmailStr
    role: str = Field("member", max_length=20)
    message: Optional[str] = Field(None, max_length=1000)


class TeamInviteAcceptRequest(BaseModel):
    user_id: str = Field(..., max_length=36)
    name: Optional[str] = Field(None, max_length=100)


def _validate_role(role: str, invitable: bool = False) -> None:
    """验证角色——无效角色 → 422。"""
    valid = INVITABLE_ROLES if invitable else VALID_ROLES
    if role not in valid:
        raise HTTPException(
            status_code=422, detail=f"Invalid role: {role}. Must be one of: {sorted(valid)}"
        )


def _member_to_response(m: SaasTeamMember) -> TeamMemberResponse:
    return TeamMemberResponse(
        id=m.id,
        tenant_id=m.tenant_id,
        user_id=m.user_id,
        email=m.email,
        name=m.name,
        role=m.role,
        is_active=bool(m.is_active),
        joined_at=m.joined_at.isoformat() if m.joined_at else "",
        created_at=m.created_at.isoformat() if m.created_at else "",
    )


def _invite_to_response(i: SaasTeamInvite) -> TeamInviteResponse:
    return TeamInviteResponse(
        id=i.id,
        tenant_id=i.tenant_id,
        invite_code=i.invite_code,
        email=i.email,
        role=i.role,
        status=i.status,
        invited_by=i.invited_by,
        invited_by_email=i.invited_by_email,
        message=i.message,
        expires_at=i.expires_at.isoformat() if i.expires_at else None,
        accepted_at=i.accepted_at.isoformat() if i.accepted_at else None,
        created_at=i.created_at.isoformat() if i.created_at else "",
    )


def _check_admin_permission(tenant_id: str, caller: Optional[dict] = None) -> None:
    """检查租户 admin 权限（【c478】完整实现——JWT 用户身份 + RBAC 权限检查）。

    【c478 升级】从 MVP 简化实现升级为完整实现:
    - JWT 用户身份（caller.kind == "user"）: 用户级权限检查——
      查找用户在租户中的成员记录——角色为 owner/admin → 允许;
      无成员记录 → 拒绝（403）; 角色不足 → 拒绝（403）
    - API key（caller.kind == "api_key"）: 租户级检查（现有行为——
      API key 为租户级机器凭据——租户级隔离已由 verify_api_key 保证）
    """
    db = SessionLocal()
    try:
        # 路径 1: JWT 用户身份——用户级权限检查
        if caller and caller.get("kind") == "user":
            username = caller.get("principal", "")
            # 查找用户在租户中的成员记录（按 user_id 或 email 匹配）
            member = (
                db.query(SaasTeamMember)
                .filter(
                    SaasTeamMember.tenant_id == tenant_id,
                    SaasTeamMember.is_active.is_(True),
                    (SaasTeamMember.user_id == username) | (SaasTeamMember.email == username),
                )
                .first()
            )
            if member is None:
                # 用户不是租户活跃成员——拒绝
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="User is not an active member of this tenant",
                )
            if member.role not in ("owner", "admin"):
                # 用户角色不足——拒绝
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Insufficient permissions: role '{member.role}' "
                        "requires 'owner' or 'admin'"
                    ),
                )
            return

        # 路径 2: API key——租户级检查（现有行为）
        admin_count = (
            db.query(SaasTeamMember)
            .filter(
                SaasTeamMember.tenant_id == tenant_id,
                SaasTeamMember.role.in_(["owner", "admin"]),
                SaasTeamMember.is_active.is_(True),
            )
            .count()
        )
        if admin_count == 0:
            # 无 admin 成员——首次使用——允许操作（bootstrap 模式）
            return
        # 有 admin 成员——API key 为租户级机器凭据——允许
        # （租户级隔离已由 verify_api_key 保证）
        return
    finally:
        db.close()


def _verify_team_auth(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> dict:
    """【c478 新增】团队协作双凭据组合认证依赖。

    双凭据支持:
    - JWT Bearer token: 用户级认证——返回 {"kind": "user", "principal": username, "tenant": tenant_id}
    - API key: 租户级认证——返回 {"kind": "api_key", "principal": f"tenant:{tenant_id}", "tenant": tenant_id}

    认证失败: 401（无凭据或凭据无效）
    """
    # 路径 1: JWT Bearer token
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        try:
            import jwt as pyjwt

            from src.api.services.auth import ALGORITHM, SECRET_KEY

            payload = pyjwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            username = payload.get("sub")
            if username:
                return {
                    "kind": "user",
                    "principal": str(username),
                    "tenant": str(payload.get("tenant_id", "") or ""),
                }
        except Exception:
            pass  # JWT 解码失败——回退到 API key 路径

    # 路径 2: API key
    if x_api_key:
        from src.api.services.saas_auth import verify_api_key as _vak

        tenant_id = _vak(x_api_key)
        return {
            "kind": "api_key",
            "principal": f"tenant:{tenant_id}",
            "tenant": str(tenant_id),
        }

    # 无凭据——拒绝
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=(
            "Authentication required: send Authorization: Bearer <jwt> or X-API-Key: <api-key>"
        ),
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.get("/members", response_model=TeamMemberListResponse)
async def list_members(
    auth: dict = Depends(_verify_team_auth),
    role: Optional[str] = Query(None, description="按角色过滤"),
    active_only: bool = Query(False, description="仅返回活跃成员"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """成员列表（分页 + 角色过滤）。"""
    tenant_id = auth["tenant"]
    caller = auth
    if role and role not in VALID_ROLES:
        raise HTTPException(status_code=422, detail=f"Invalid role: {role}")
    db = SessionLocal()
    try:
        q = db.query(SaasTeamMember).filter(SaasTeamMember.tenant_id == tenant_id)
        if role:
            q = q.filter(SaasTeamMember.role == role)
        if active_only:
            q = q.filter(SaasTeamMember.is_active.is_(True))
        total = q.count()
        rows = q.order_by(SaasTeamMember.created_at.desc()).limit(limit).offset(offset).all()
        return TeamMemberListResponse(
            members=[_member_to_response(r) for r in rows], total=total, limit=limit, offset=offset
        )
    finally:
        db.close()


@router.post("/members", response_model=TeamMemberResponse, status_code=201)
async def add_member(
    req: TeamMemberAddRequest,
    auth: dict = Depends(_verify_team_auth),
):
    """添加成员（直接添加——需 admin 权限）。"""
    tenant_id = auth["tenant"]
    caller = auth
    _validate_role(req.role)
    _check_admin_permission(tenant_id, caller)
    db = SessionLocal()
    try:
        # 检查重复
        existing = (
            db.query(SaasTeamMember)
            .filter(SaasTeamMember.tenant_id == tenant_id, SaasTeamMember.email == req.email)
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409, detail=f"Member with email {req.email} already exists"
            )
        row = SaasTeamMember(
            tenant_id=tenant_id,
            user_id=req.user_id,
            email=req.email,
            name=req.name,
            role=req.role,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _member_to_response(row)
    finally:
        db.close()


@router.put("/members/{member_id}", response_model=TeamMemberResponse)
async def update_member(
    member_id: str,
    req: TeamMemberUpdateRequest,
    auth: dict = Depends(_verify_team_auth),
):
    """更新成员信息（角色/名称/状态）。"""
    tenant_id = auth["tenant"]
    caller = auth
    if req.role is not None:
        _validate_role(req.role)
    db = SessionLocal()
    try:
        row = (
            db.query(SaasTeamMember)
            .filter(SaasTeamMember.id == member_id, SaasTeamMember.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Member not found")
        # 保护: owner 角色不可被降级（至少保留一个 owner）
        if req.role is not None and row.role == "owner" and req.role != "owner":
            owner_count = (
                db.query(SaasTeamMember)
                .filter(
                    SaasTeamMember.tenant_id == tenant_id,
                    SaasTeamMember.role == "owner",
                    SaasTeamMember.is_active.is_(True),
                )
                .count()
            )
            if owner_count <= 1:
                raise HTTPException(status_code=409, detail="Cannot demote the last owner")
        if req.name is not None:
            row.name = req.name
        if req.role is not None:
            row.role = req.role
        if req.is_active is not None:
            row.is_active = req.is_active
        db.commit()
        db.refresh(row)
        return _member_to_response(row)
    finally:
        db.close()


@router.delete("/members/{member_id}")
async def remove_member(
    member_id: str,
    auth: dict = Depends(_verify_team_auth),
):
    """移除成员（需 admin 权限）。"""
    tenant_id = auth["tenant"]
    caller = auth
    _check_admin_permission(tenant_id, caller)
    db = SessionLocal()
    try:
        row = (
            db.query(SaasTeamMember)
            .filter(SaasTeamMember.id == member_id, SaasTeamMember.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Member not found")
        # 保护: 最后一个 owner 不可被移除
        if row.role == "owner":
            owner_count = (
                db.query(SaasTeamMember)
                .filter(
                    SaasTeamMember.tenant_id == tenant_id,
                    SaasTeamMember.role == "owner",
                    SaasTeamMember.is_active.is_(True),
                )
                .count()
            )
            if owner_count <= 1:
                raise HTTPException(status_code=409, detail="Cannot remove the last owner")
        db.delete(row)
        db.commit()
        return {"removed": member_id}
    finally:
        db.close()


@router.get("/invites", response_model=TeamInviteListResponse)
async def list_invites(
    auth: dict = Depends(_verify_team_auth),
    status: Optional[str] = Query(None, description="按状态过滤"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """邀请列表（分页 + 状态过滤）。"""
    tenant_id = auth["tenant"]
    caller = auth
    if status and status not in VALID_INVITE_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid status: {status}")
    db = SessionLocal()
    try:
        q = db.query(SaasTeamInvite).filter(SaasTeamInvite.tenant_id == tenant_id)
        if status:
            q = q.filter(SaasTeamInvite.status == status)
        total = q.count()
        rows = q.order_by(SaasTeamInvite.created_at.desc()).limit(limit).offset(offset).all()
        return TeamInviteListResponse(
            invites=[_invite_to_response(r) for r in rows], total=total, limit=limit, offset=offset
        )
    finally:
        db.close()


@router.post("/invites", response_model=TeamInviteResponse, status_code=201)
async def create_invite(
    req: TeamInviteCreateRequest,
    auth: dict = Depends(_verify_team_auth),
):
    """创建邀请（生成邀请码——需 admin 权限）。"""
    tenant_id = auth["tenant"]
    caller = auth
    _validate_role(req.role, invitable=True)
    _check_admin_permission(tenant_id, caller)
    db = SessionLocal()
    try:
        # 检查是否存在未处理的同邮箱邀请
        existing = (
            db.query(SaasTeamInvite)
            .filter(
                SaasTeamInvite.tenant_id == tenant_id,
                SaasTeamInvite.email == req.email,
                SaasTeamInvite.status == "pending",
            )
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409, detail=f"Pending invite for {req.email} already exists"
            )
        invite_code = f"inv-{secrets.token_urlsafe(24)}"
        row = SaasTeamInvite(
            tenant_id=tenant_id,
            invite_code=invite_code,
            email=req.email,
            role=req.role,
            message=req.message,
            expires_at=datetime.now(UTC) + timedelta(days=INVITE_EXPIRY_DAYS),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _invite_to_response(row)
    finally:
        db.close()


@router.post("/invites/{invite_code}/accept")
async def accept_invite(
    invite_code: str,
    req: TeamInviteAcceptRequest,
):
    """接受邀请（公开端点——无需 API key——通过邀请码认证）。"""
    db = SessionLocal()
    try:
        row = db.query(SaasTeamInvite).filter(SaasTeamInvite.invite_code == invite_code).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Invite not found")
        if row.status != "pending":
            raise HTTPException(
                status_code=409, detail=f"Invite is not pending (status: {row.status})"
            )
        # 检查过期（时区归一化: SQLite 不保留时区——naive → aware（UTC））
        if row.expires_at is not None:
            expires = row.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            if datetime.now(UTC) > expires:
                row.status = "expired"
                db.commit()
                raise HTTPException(status_code=410, detail="Invite has expired")
        # 接受邀请——创建团队成员
        member = SaasTeamMember(
            tenant_id=row.tenant_id,
            user_id=req.user_id,
            email=row.email,
            name=req.name,
            role=row.role,
            invited_by=row.invited_by,
        )
        db.add(member)
        row.status = "accepted"
        row.accepted_at = datetime.now(UTC).replace(tzinfo=None)
        row.accepted_by_user_id = req.user_id
        db.commit()
        db.refresh(member)
        return {
            "status": "accepted",
            "invite_code": invite_code,
            "member": _member_to_response(member).model_dump(),
        }
    finally:
        db.close()


@router.post("/invites/{invite_code}/reject")
async def reject_invite(
    invite_code: str,
):
    """拒绝邀请（公开端点——无需 API key——通过邀请码认证）。"""
    db = SessionLocal()
    try:
        row = db.query(SaasTeamInvite).filter(SaasTeamInvite.invite_code == invite_code).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Invite not found")
        if row.status != "pending":
            raise HTTPException(
                status_code=409, detail=f"Invite is not pending (status: {row.status})"
            )
        row.status = "rejected"
        db.commit()
        return {"status": "rejected", "invite_code": invite_code}
    finally:
        db.close()


@router.post("/invites/{invite_code}/cancel")
async def cancel_invite(
    invite_code: str,
    auth: dict = Depends(_verify_team_auth),
):
    """取消邀请（需 admin 权限）。"""
    tenant_id = auth["tenant"]
    caller = auth
    _check_admin_permission(tenant_id, caller)
    db = SessionLocal()
    try:
        row = (
            db.query(SaasTeamInvite)
            .filter(
                SaasTeamInvite.invite_code == invite_code, SaasTeamInvite.tenant_id == tenant_id
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Invite not found")
        if row.status != "pending":
            raise HTTPException(
                status_code=409, detail=f"Invite is not pending (status: {row.status})"
            )
        row.status = "cancelled"
        db.commit()
        return {"status": "cancelled", "invite_code": invite_code}
    finally:
        db.close()
