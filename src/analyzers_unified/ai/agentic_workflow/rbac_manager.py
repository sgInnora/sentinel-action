"""
RBACManager — Phase 34.1
企业级RBAC权限管理: 角色 + 权限 + 组织 + 审计日志

集成点:
- ScanOrchestrator (Phase 33) → 扫描权限控制
- AnalyticsDashboard (Phase 30) → 数据访问控制
- CIGateRunner (Phase 31) → 策略管理权限
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Dict, FrozenSet, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class Permission(StrEnum):
    """系统权限"""

    # 扫描
    SCAN_CREATE = "scan:create"
    SCAN_READ = "scan:read"
    SCAN_DELETE = "scan:delete"
    # 发现
    FINDING_READ = "finding:read"
    FINDING_TRIAGE = "finding:triage"
    FINDING_SUPPRESS = "finding:suppress"
    # 报告
    REPORT_READ = "report:read"
    REPORT_EXPORT = "report:export"
    # 策略
    POLICY_READ = "policy:read"
    POLICY_MANAGE = "policy:manage"
    # 用户管理
    USER_READ = "user:read"
    USER_MANAGE = "user:manage"
    # 组织
    ORG_READ = "org:read"
    ORG_MANAGE = "org:manage"
    # 系统
    SYSTEM_ADMIN = "system:admin"
    API_ACCESS = "api:access"


class RoleName(StrEnum):
    """预定义角色"""

    ADMIN = "admin"
    SECURITY_LEAD = "security_lead"
    ANALYST = "analyst"
    DEVELOPER = "developer"
    VIEWER = "viewer"
    API_USER = "api_user"


class AuditAction(StrEnum):
    """审计操作"""

    LOGIN = "login"
    LOGOUT = "logout"
    SCAN_CREATED = "scan_created"
    FINDING_TRIAGED = "finding_triaged"
    FINDING_SUPPRESSED = "finding_suppressed"
    POLICY_CHANGED = "policy_changed"
    USER_CREATED = "user_created"
    USER_MODIFIED = "user_modified"
    ROLE_ASSIGNED = "role_assigned"
    PERMISSION_DENIED = "permission_denied"
    API_KEY_CREATED = "api_key_created"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class Role:
    """角色"""

    role_id: str
    name: str
    description: str = ""
    permissions: Set[Permission] = field(default_factory=set)
    is_system: bool = False

    def has_permission(self, perm: Permission) -> bool:
        return perm in self.permissions or Permission.SYSTEM_ADMIN in self.permissions

    def to_dict(self) -> Dict[str, Any]:
        return {
            "role_id": self.role_id,
            "name": self.name,
            "description": self.description,
            "permissions": sorted(p.value for p in self.permissions),
            "is_system": self.is_system,
        }


@dataclass
class User:
    """用户"""

    user_id: str
    username: str
    email: str = ""
    org_id: str = ""
    roles: Set[str] = field(default_factory=set)
    is_active: bool = True
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "org_id": self.org_id,
            "roles": sorted(self.roles),
            "is_active": self.is_active,
            "created_at": self.created_at,
        }


@dataclass
class Organization:
    """组织"""

    org_id: str
    name: str
    plan: str = "free"
    max_users: int = 5
    max_scans_per_month: int = 100
    is_active: bool = True
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "org_id": self.org_id,
            "name": self.name,
            "plan": self.plan,
            "max_users": self.max_users,
            "max_scans_per_month": self.max_scans_per_month,
            "is_active": self.is_active,
        }


@dataclass
class AuditEntry:
    """审计日志条目"""

    entry_id: str = ""
    user_id: str = ""
    action: AuditAction = AuditAction.LOGIN
    resource: str = ""
    details: str = ""
    ip_address: str = ""
    timestamp: float = 0.0
    success: bool = True

    def __post_init__(self) -> None:
        if not self.entry_id:
            self.entry_id = f"AUD-{uuid.uuid4().hex[:8]}"
        if not self.timestamp:
            self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "user_id": self.user_id,
            "action": self.action.value,
            "resource": self.resource,
            "details": self.details,
            "timestamp": self.timestamp,
            "success": self.success,
        }


@dataclass
class AuthResult:
    """授权结果"""

    allowed: bool = False
    user_id: str = ""
    permission: str = ""
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "user_id": self.user_id,
            "permission": self.permission,
            "reason": self.reason,
        }


# ============================================================
# 默认角色定义
# ============================================================

DEFAULT_ROLES: Dict[str, Role] = {
    RoleName.ADMIN.value: Role(
        role_id="role-admin",
        name="Administrator",
        description="Full system access",
        permissions={Permission.SYSTEM_ADMIN},
        is_system=True,
    ),
    RoleName.SECURITY_LEAD.value: Role(
        role_id="role-sec-lead",
        name="Security Lead",
        description="Manage scans, findings, policies",
        permissions={
            Permission.SCAN_CREATE,
            Permission.SCAN_READ,
            Permission.SCAN_DELETE,
            Permission.FINDING_READ,
            Permission.FINDING_TRIAGE,
            Permission.FINDING_SUPPRESS,
            Permission.REPORT_READ,
            Permission.REPORT_EXPORT,
            Permission.POLICY_READ,
            Permission.POLICY_MANAGE,
            Permission.USER_READ,
            Permission.ORG_READ,
            Permission.API_ACCESS,
        },
        is_system=True,
    ),
    RoleName.ANALYST.value: Role(
        role_id="role-analyst",
        name="Security Analyst",
        description="Run scans, triage findings",
        permissions={
            Permission.SCAN_CREATE,
            Permission.SCAN_READ,
            Permission.FINDING_READ,
            Permission.FINDING_TRIAGE,
            Permission.REPORT_READ,
            Permission.REPORT_EXPORT,
            Permission.POLICY_READ,
            Permission.API_ACCESS,
        },
        is_system=True,
    ),
    RoleName.DEVELOPER.value: Role(
        role_id="role-developer",
        name="Developer",
        description="View findings and reports",
        permissions={
            Permission.SCAN_READ,
            Permission.FINDING_READ,
            Permission.REPORT_READ,
            Permission.POLICY_READ,
        },
        is_system=True,
    ),
    RoleName.VIEWER.value: Role(
        role_id="role-viewer",
        name="Viewer",
        description="Read-only access",
        permissions={
            Permission.SCAN_READ,
            Permission.FINDING_READ,
            Permission.REPORT_READ,
        },
        is_system=True,
    ),
    RoleName.API_USER.value: Role(
        role_id="role-api",
        name="API User",
        description="API access for CI/CD",
        permissions={
            Permission.SCAN_CREATE,
            Permission.SCAN_READ,
            Permission.FINDING_READ,
            Permission.REPORT_READ,
            Permission.API_ACCESS,
        },
        is_system=True,
    ),
}


# ============================================================
# 核心: RBACManager
# ============================================================


class RBACManager:
    """
    企业级RBAC权限管理器

    支持角色、用户、组织管理和审计日志。
    """

    def __init__(self, max_audit_entries: int = 10000) -> None:
        self._roles: Dict[str, Role] = {}
        for name, role in DEFAULT_ROLES.items():
            self._roles[name] = Role(
                role_id=role.role_id,
                name=role.name,
                description=role.description,
                permissions=set(role.permissions),
                is_system=role.is_system,
            )
        self._users: Dict[str, User] = {}
        self._orgs: Dict[str, Organization] = {}
        self._audit_log: List[AuditEntry] = []
        self._max_audit = max_audit_entries

    # --- 角色管理 ---

    def get_role(self, role_name: str) -> Optional[Role]:
        return self._roles.get(role_name)

    def create_role(
        self,
        name: str,
        permissions: Set[Permission],
        description: str = "",
    ) -> Role:
        if name in self._roles:
            raise ValueError(f"Role '{name}' already exists")
        role = Role(
            role_id=f"role-{uuid.uuid4().hex[:8]}",
            name=name,
            description=description,
            permissions=permissions,
        )
        self._roles[name] = role
        return role

    def delete_role(self, name: str) -> bool:
        role = self._roles.get(name)
        if role and role.is_system:
            raise ValueError(f"Cannot delete system role '{name}'")
        return self._roles.pop(name, None) is not None

    def list_roles(self) -> List[Role]:
        return list(self._roles.values())

    # --- 用户管理 ---

    def create_user(
        self,
        username: str,
        email: str = "",
        org_id: str = "",
        roles: Optional[Set[str]] = None,
    ) -> User:
        user_id = f"usr-{uuid.uuid4().hex[:8]}"
        user = User(
            user_id=user_id,
            username=username,
            email=email,
            org_id=org_id,
            roles=roles or {RoleName.VIEWER.value},
        )
        self._users[user_id] = user

        self._log_audit(
            user_id="system",
            action=AuditAction.USER_CREATED,
            resource=user_id,
            details=f"User {username} created",
        )
        return user

    def get_user(self, user_id: str) -> Optional[User]:
        return self._users.get(user_id)

    def get_user_by_username(self, username: str) -> Optional[User]:
        for user in self._users.values():
            if user.username == username:
                return user
        return None

    def deactivate_user(self, user_id: str) -> bool:
        user = self._users.get(user_id)
        if user:
            user.is_active = False
            return True
        return False

    def assign_role(self, user_id: str, role_name: str) -> bool:
        user = self._users.get(user_id)
        if not user:
            return False
        if role_name not in self._roles:
            return False
        user.roles.add(role_name)

        self._log_audit(
            user_id="system",
            action=AuditAction.ROLE_ASSIGNED,
            resource=user_id,
            details=f"Role {role_name} assigned",
        )
        return True

    def remove_role(self, user_id: str, role_name: str) -> bool:
        user = self._users.get(user_id)
        if not user:
            return False
        user.roles.discard(role_name)
        return True

    def list_users(self, org_id: Optional[str] = None) -> List[User]:
        if org_id:
            return [u for u in self._users.values() if u.org_id == org_id]
        return list(self._users.values())

    # --- 组织管理 ---

    def create_org(
        self,
        name: str,
        plan: str = "free",
        max_users: int = 5,
    ) -> Organization:
        org_id = f"org-{uuid.uuid4().hex[:8]}"
        org = Organization(
            org_id=org_id,
            name=name,
            plan=plan,
            max_users=max_users,
        )
        self._orgs[org_id] = org
        return org

    def get_org(self, org_id: str) -> Optional[Organization]:
        return self._orgs.get(org_id)

    def list_orgs(self) -> List[Organization]:
        return list(self._orgs.values())

    # --- 授权检查 ---

    def authorize(
        self,
        user_id: str,
        permission: Permission,
    ) -> AuthResult:
        """检查用户是否拥有指定权限"""
        user = self._users.get(user_id)
        if not user:
            result = AuthResult(
                allowed=False,
                user_id=user_id,
                permission=permission.value,
                reason="User not found",
            )
            self._log_audit(
                user_id=user_id,
                action=AuditAction.PERMISSION_DENIED,
                resource=permission.value,
                details="User not found",
                success=False,
            )
            return result

        if not user.is_active:
            result = AuthResult(
                allowed=False,
                user_id=user_id,
                permission=permission.value,
                reason="User is deactivated",
            )
            self._log_audit(
                user_id=user_id,
                action=AuditAction.PERMISSION_DENIED,
                resource=permission.value,
                details="User deactivated",
                success=False,
            )
            return result

        # 检查组织
        if user.org_id:
            org = self._orgs.get(user.org_id)
            if org and not org.is_active:
                return AuthResult(
                    allowed=False,
                    user_id=user_id,
                    permission=permission.value,
                    reason="Organization is deactivated",
                )

        # 检查角色权限
        for role_name in user.roles:
            role = self._roles.get(role_name)
            if role and role.has_permission(permission):
                return AuthResult(
                    allowed=True,
                    user_id=user_id,
                    permission=permission.value,
                    reason=f"Granted via role '{role_name}'",
                )

        # 无权限
        self._log_audit(
            user_id=user_id,
            action=AuditAction.PERMISSION_DENIED,
            resource=permission.value,
            details=f"No role grants {permission.value}",
            success=False,
        )
        return AuthResult(
            allowed=False,
            user_id=user_id,
            permission=permission.value,
            reason="No matching role with permission",
        )

    def get_user_permissions(self, user_id: str) -> Set[Permission]:
        """获取用户所有有效权限"""
        user = self._users.get(user_id)
        if not user or not user.is_active:
            return set()

        all_perms: Set[Permission] = set()
        for role_name in user.roles:
            role = self._roles.get(role_name)
            if role:
                if Permission.SYSTEM_ADMIN in role.permissions:
                    return set(Permission)
                all_perms.update(role.permissions)
        return all_perms

    # --- 审计日志 ---

    def get_audit_log(
        self,
        user_id: Optional[str] = None,
        action: Optional[AuditAction] = None,
        limit: int = 100,
    ) -> List[AuditEntry]:
        """查询审计日志"""
        entries = self._audit_log
        if user_id:
            entries = [e for e in entries if e.user_id == user_id]
        if action:
            entries = [e for e in entries if e.action == action]
        return entries[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        """获取RBAC统计"""
        return {
            "total_roles": len(self._roles),
            "system_roles": sum(1 for r in self._roles.values() if r.is_system),
            "custom_roles": sum(1 for r in self._roles.values() if not r.is_system),
            "total_users": len(self._users),
            "active_users": sum(1 for u in self._users.values() if u.is_active),
            "total_orgs": len(self._orgs),
            "audit_entries": len(self._audit_log),
        }

    # --- 内部 ---

    def _log_audit(
        self,
        user_id: str,
        action: AuditAction,
        resource: str = "",
        details: str = "",
        success: bool = True,
    ) -> None:
        entry = AuditEntry(
            user_id=user_id,
            action=action,
            resource=resource,
            details=details,
            success=success,
        )
        self._audit_log.append(entry)
        if len(self._audit_log) > self._max_audit:
            self._audit_log = self._audit_log[-self._max_audit :]
