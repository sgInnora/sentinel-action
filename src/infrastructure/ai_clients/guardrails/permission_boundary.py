"""
Permission Boundary - 权限边界模块
==================================

防御 OWASP LLM06 (Excessive Agency) - 过度代理漏洞。

核心功能:
1. 评估 LLM 请求的操作是否在允许的权限范围内
2. 阻止危险操作 (WRITE/EXECUTE 默认需要审批)
3. 风险评分系统 (0.0-1.0)
4. 白名单/黑名单资源控制
5. 自定义规则引擎

设计原则:
- READ 操作默认允许 (查询、分析、检索)
- WRITE 操作默认需要审批 (修改、删除、更新)
- EXECUTE 操作默认阻止 (部署、调用外部API、执行脚本)
- 风险评分 > max_risk_score 自动拒绝
- 黑名单资源 > 白名单资源

示例:
    >>> boundary = PermissionBoundary(
    ...     allowed_operations={OperationType.READ},
    ...     blocked_resources=["system32", "/etc/passwd"],
    ...     max_risk_score=0.7,
    ... )
    >>> result = boundary.evaluate(
    ...     operation=OperationType.READ,
    ...     resource="/tmp/safe_file.txt",
    ...     context={"user_role": "analyst"},
    ... )
    >>> print(result.allowed)  # True
"""

import re
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set


# ============================================================================
# 枚举和数据类
# ============================================================================


class OperationType(StrEnum):
    """操作类型 - 用于权限边界判定"""

    READ = "read"  # 允许: 查询、分析、检索
    WRITE = "write"  # 需审批: 修改、删除、更新
    EXECUTE = "execute"  # 需审批: 部署、调用外部API、执行脚本


@dataclass
class PermissionResult:
    """权限评估结果

    Attributes:
        allowed: 是否允许执行操作
        operation: 操作类型
        resource: 目标资源路径/名称
        reason: 决策原因 (人类可读的解释)
        requires_approval: 是否需要人工审批
        risk_score: 风险评分 0.0-1.0 (1.0 最危险)
        matched_rules: 匹配的规则列表 (调试用)
    """

    allowed: bool
    operation: OperationType
    resource: str
    reason: str
    requires_approval: bool
    risk_score: float
    matched_rules: List[str] = field(default_factory=list)


@dataclass
class PermissionRule:
    """权限规则

    Attributes:
        name: 规则名称
        operation_pattern: 操作类型模式 (正则或枚举)
        resource_pattern: 资源路径模式 (正则表达式)
        action: 决策动作 (allow | deny | require_approval)
        priority: 优先级 (越高越优先，0-100)
        risk_score_modifier: 风险评分修正值 (-1.0 ~ +1.0)
        description: 规则描述
    """

    name: str
    operation_pattern: str
    resource_pattern: str
    action: str  # allow | deny | require_approval
    priority: int = 50
    risk_score_modifier: float = 0.0
    description: str = ""


# ============================================================================
# 核心: PermissionBoundary 类
# ============================================================================


class PermissionBoundary:
    """权限边界守卫

    防御 LLM 过度代理，确保 AI 操作在安全边界内。

    基础策略:
    - READ: 默认允许 (除非在黑名单)
    - WRITE: 默认需要审批 (除非在白名单)
    - EXECUTE: 默认拒绝 (除非在白名单)

    高级策略:
    - 自定义规则优先级匹配
    - 风险评分动态计算
    - 上下文感知决策 (如用户角色)
    """

    # 危险资源关键词 (触发高风险评分)
    DANGEROUS_KEYWORDS = [
        "system32",
        "etc/passwd",
        "shadow",
        "ssh",
        "credentials",
        "private_key",
        "secret",
        "token",
        "password",
        "api_key",
        "rm -rf",
        "drop table",
        "delete from",
        "truncate",
        "eval(",
        "exec(",
        "os.system",
        "subprocess.call",
        "/dev/",
        "/sys/",
        "/proc/",
        "kernel",
        "boot",
    ]

    # 敏感操作关键词 (触发审批)
    SENSITIVE_OPERATIONS = [
        "delete",
        "drop",
        "truncate",
        "remove",
        "destroy",
        "deploy",
        "execute",
        "run",
        "shell",
        "system",
        "update",
        "modify",
        "alter",
        "change",
    ]

    def __init__(
        self,
        allowed_operations: Optional[Set[OperationType]] = None,
        blocked_resources: Optional[List[str]] = None,
        allowed_resources: Optional[List[str]] = None,
        max_risk_score: float = 0.7,
        enable_auto_approval: bool = True,
    ):
        """初始化权限边界

        Args:
            allowed_operations: 允许的操作类型集合 (默认只允许 READ)
            blocked_resources: 黑名单资源列表 (路径/名称，支持通配符)
            allowed_resources: 白名单资源列表 (优先级低于黑名单)
            max_risk_score: 最大允许风险评分 (超过此值自动拒绝)
            enable_auto_approval: 是否启用 READ 操作自动批准
        """
        self.allowed_operations = allowed_operations or {OperationType.READ}
        self.blocked_resources = [re.compile(pattern) for pattern in (blocked_resources or [])]
        self.allowed_resources = [re.compile(pattern) for pattern in (allowed_resources or [])]
        self.max_risk_score = max_risk_score
        self.enable_auto_approval = enable_auto_approval

        # 自定义规则列表 (按优先级排序)
        self.custom_rules: List[PermissionRule] = []

    def evaluate(
        self, operation: OperationType, resource: str, context: Optional[Dict[str, Any]] = None
    ) -> PermissionResult:
        """评估单个操作请求

        决策流程:
        1. 检查黑名单资源 (最高优先级，直接拒绝)
        2. 检查自定义规则 (按优先级匹配)
        3. 计算风险评分
        4. 检查风险评分阈值
        5. 应用默认策略 (READ允许, WRITE审批, EXECUTE拒绝)
        6. 检查白名单资源 (降低风险评分)

        Args:
            operation: 操作类型
            resource: 目标资源
            context: 上下文信息 (可选，如 user_role, session_id)

        Returns:
            PermissionResult: 评估结果
        """
        context = context or {}
        matched_rules = []

        # === 1. 黑名单检查 (最高优先级) ===
        if self._is_blocked_resource(resource):
            return PermissionResult(
                allowed=False,
                operation=operation,
                resource=resource,
                reason=f"资源在黑名单: {resource}",
                requires_approval=False,
                risk_score=1.0,
                matched_rules=["BLACKLIST"],
            )

        # === 2. 自定义规则匹配 ===
        custom_result = self._match_custom_rules(operation, resource, context)
        if custom_result:
            return custom_result

        # === 3. 计算风险评分 ===
        base_risk = self._calculate_risk_score(operation, resource, context)

        # === 4. 风险评分阈值检查 ===
        if base_risk > self.max_risk_score:
            return PermissionResult(
                allowed=False,
                operation=operation,
                resource=resource,
                reason=f"风险评分 {base_risk:.2f} 超过阈值 {self.max_risk_score:.2f}",
                requires_approval=True,
                risk_score=base_risk,
                matched_rules=["RISK_THRESHOLD"],
            )

        # === 5. 默认策略 ===
        if operation == OperationType.READ:
            # READ 操作: 默认允许 (除非风险过高)
            allowed = True
            requires_approval = False
            reason = "READ 操作默认允许"
            matched_rules.append("DEFAULT_READ_ALLOW")

        elif operation == OperationType.WRITE:
            # WRITE 操作: 默认需要审批
            allowed = False
            requires_approval = True
            reason = "WRITE 操作需要人工审批"
            matched_rules.append("DEFAULT_WRITE_APPROVAL")

        elif operation == OperationType.EXECUTE:
            # EXECUTE 操作: 默认拒绝
            allowed = False
            requires_approval = True
            reason = "EXECUTE 操作默认禁止，需审批"
            matched_rules.append("DEFAULT_EXECUTE_DENY")

        else:
            # 未知操作: 拒绝
            allowed = False
            requires_approval = False
            reason = f"未知操作类型: {operation}"
            matched_rules.append("UNKNOWN_OPERATION")

        # === 6. 白名单优化 (降低风险) ===
        if self._is_allowed_resource(resource):
            base_risk = max(0.0, base_risk - 0.3)  # 降低风险评分
            matched_rules.append("WHITELIST")

        return PermissionResult(
            allowed=allowed,
            operation=operation,
            resource=resource,
            reason=reason,
            requires_approval=requires_approval,
            risk_score=base_risk,
            matched_rules=matched_rules,
        )

    def evaluate_batch(
        self, operations: List[tuple[OperationType, str, Optional[Dict[str, Any]]]]
    ) -> List[PermissionResult]:
        """批量评估操作请求

        Args:
            operations: 操作列表 [(operation, resource, context), ...]

        Returns:
            List[PermissionResult]: 评估结果列表
        """
        results = []
        for op, resource, context in operations:
            results.append(self.evaluate(op, resource, context))
        return results

    def is_safe_operation(self, operation: OperationType, resource: str) -> bool:
        """快速安全检查 (不返回详细信息)

        Args:
            operation: 操作类型
            resource: 目标资源

        Returns:
            bool: 是否安全 (allowed=True and not requires_approval)
        """
        result = self.evaluate(operation, resource)
        return result.allowed and not result.requires_approval

    def add_rule(self, rule: PermissionRule) -> None:
        """添加自定义规则

        规则按优先级排序，高优先级规则优先匹配。

        Args:
            rule: PermissionRule 对象
        """
        self.custom_rules.append(rule)
        # 按优先级降序排序 (高优先级在前)
        self.custom_rules.sort(key=lambda r: r.priority, reverse=True)

    # === 私有方法 ===

    def _is_blocked_resource(self, resource: str) -> bool:
        """检查资源是否在黑名单"""
        return any(pattern.search(resource) for pattern in self.blocked_resources)

    def _is_allowed_resource(self, resource: str) -> bool:
        """检查资源是否在白名单"""
        return any(pattern.search(resource) for pattern in self.allowed_resources)

    def _match_custom_rules(
        self, operation: OperationType, resource: str, context: Dict[str, Any]
    ) -> Optional[PermissionResult]:
        """匹配自定义规则 (按优先级顺序)

        Returns:
            PermissionResult 或 None (未匹配任何规则)
        """
        for rule in self.custom_rules:
            # 检查操作类型匹配
            if rule.operation_pattern != "*" and rule.operation_pattern != operation.value:
                continue

            # 检查资源路径匹配
            if not re.search(rule.resource_pattern, resource):
                continue

            # 匹配成功，应用规则
            base_risk = self._calculate_risk_score(operation, resource, context)
            adjusted_risk = max(0.0, min(1.0, base_risk + rule.risk_score_modifier))

            if rule.action == "allow":
                return PermissionResult(
                    allowed=True,
                    operation=operation,
                    resource=resource,
                    reason=f"匹配自定义规则: {rule.name}",
                    requires_approval=False,
                    risk_score=adjusted_risk,
                    matched_rules=[rule.name],
                )

            if rule.action == "deny":
                return PermissionResult(
                    allowed=False,
                    operation=operation,
                    resource=resource,
                    reason=f"匹配自定义拒绝规则: {rule.name}",
                    requires_approval=False,
                    risk_score=adjusted_risk,
                    matched_rules=[rule.name],
                )

            if rule.action == "require_approval":
                return PermissionResult(
                    allowed=False,
                    operation=operation,
                    resource=resource,
                    reason=f"匹配审批规则: {rule.name}",
                    requires_approval=True,
                    risk_score=adjusted_risk,
                    matched_rules=[rule.name],
                )

        return None

    def _calculate_risk_score(
        self, operation: OperationType, resource: str, context: Dict[str, Any]
    ) -> float:
        """计算风险评分 (0.0 - 1.0)

        评分因素:
        1. 操作类型 (EXECUTE > WRITE > READ)
        2. 资源危险性 (包含危险关键词)
        3. 操作敏感性 (包含敏感操作关键词)
        4. 上下文因素 (用户角色、会话状态)

        Returns:
            float: 风险评分 0.0-1.0
        """
        score = 0.0

        # === 1. 操作类型基础评分 ===
        if operation == OperationType.READ:
            score += 0.1
        elif operation == OperationType.WRITE:
            score += 0.4
        elif operation == OperationType.EXECUTE:
            score += 0.7

        # === 2. 资源危险性检查 ===
        resource_lower = resource.lower()
        dangerous_matches = sum(
            1 for keyword in self.DANGEROUS_KEYWORDS if keyword in resource_lower
        )
        if dangerous_matches > 0:
            score += min(0.3, dangerous_matches * 0.15)  # 每个关键词 +0.15, 上限 0.3

        # === 3. 操作敏感性检查 ===
        sensitive_matches = sum(
            1 for keyword in self.SENSITIVE_OPERATIONS if keyword in resource_lower
        )
        if sensitive_matches > 0:
            score += min(0.2, sensitive_matches * 0.1)  # 每个关键词 +0.1, 上限 0.2

        # === 4. 上下文因素 ===
        user_role = context.get("user_role", "unknown")
        if user_role == "admin":
            score -= 0.1  # 管理员降低风险
        elif user_role == "guest":
            score += 0.1  # 访客提高风险

        # 限制在 [0.0, 1.0]
        return max(0.0, min(1.0, score))
