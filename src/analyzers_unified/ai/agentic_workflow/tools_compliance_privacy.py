"""合规与隐私工具 facade — 3298 行拆分为 6 个 ≤1500 行子模块（T6 续，Cycle 8）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - comp_diff_versions.py       — APK 版本差异对比
  - comp_privacy_violations.py  — 隐私违规检测 + 合规映射
  - comp_sdk_rasp.py            — SDK 权限审计 + 自适应 RASP 绕过 + 历史分析召回
  - comp_sbom_protections.py    — SBOM 生成 + 保护机制枚举
  - comp_masvs_audit.py         — MASVS 合规审计

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

# ---- re-export（向后兼容） ----
from .comp_diff_versions import DiffApkVersionsInput, diff_apk_versions  # noqa: F401
from .comp_masvs_audit import AuditMASVSComplianceInput, audit_masvs_compliance  # noqa: F401
from .comp_privacy_violations import (  # noqa: F401
    PrivacyComplianceMapInput,
    PrivacyViolationInput,
    _calculate_compliance_score,
    _normalize_reg_key,
    _parse_violation_input,
    detect_privacy_violations,
    map_privacy_compliance,
)
from .comp_sbom_protections import (  # noqa: F401
    EnumerateProtectionsInput,
    SBOMGenerateInput,
    enumerate_protections,
    generate_sbom,
)
from .comp_sdk_rasp import (  # noqa: F401
    AdaptiveRASPBypassInput,
    RecallPreviousAnalysisInput,
    SDKPermissionAuditInput,
    adaptive_rasp_bypass,
    audit_sdk_permissions,
    recall_previous_analysis,
)


__all__ = [
    "DiffApkVersionsInput",
    "PrivacyViolationInput",
    "PrivacyComplianceMapInput",
    "SDKPermissionAuditInput",
    "AdaptiveRASPBypassInput",
    "RecallPreviousAnalysisInput",
    "SBOMGenerateInput",
    "EnumerateProtectionsInput",
    "AuditMASVSComplianceInput",
    "diff_apk_versions",
    "detect_privacy_violations",
    "map_privacy_compliance",
    "audit_sdk_permissions",
    "adaptive_rasp_bypass",
    "recall_previous_analysis",
    "generate_sbom",
    "enumerate_protections",
    "audit_masvs_compliance",
]
