"""audit_license_compliance — 许可证合规深检（cycle 36 工具批次 2）。

与 generate_sbom 内含的 license_summary（计数）分工: 本工具做冲突矩阵判定:
- GPL/AGPL 传染（混入专有组件 → 分发合规风险）
- Copyleft 冲突（GPL 组件与 Apache-2.0 专有分发路径冲突）
- 未知/自定义许可（无法判定义务）
- 强 Copyleft 在闭源 App 中的分发风险

输入复用 generate_sbom 的组件识别（不重复造轮子）。
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


try:
    from langchain_core.tools import tool
except ImportError:  # pragma: no cover

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 许可证知识库
# ---------------------------------------------------------------------------

# 强 Copyleft（传染性）
_STRONG_COPYLEFT = {
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-3.0",
    "GPL-3.0-only",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "SSPL-1.0",
}
# 弱 Copyleft（LGPL 系: 库边界内传染）
_WEAK_COPYLEFT = {"LGPL-2.1", "LGPL-3.0", "MPL-2.0", "EPL-2.0", "CDDL-1.1"}
# 宽松（无传染）
_PERMISSIVE = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "BouncyCastle",
    "Python-2.0",
    "PostgreSQL",
}
# 未知/自定义（无法自动判定义务）
_UNKNOWN_MARKERS = {"Proprietary", "Unknown", "Custom", "UNLICENSED", ""}


class AuditLicenseComplianceInput(BaseModel):
    apk_path: str = Field(..., description="APK 文件路径")


# ---------------------------------------------------------------------------
# 内部审计
# ---------------------------------------------------------------------------


def _classify_license(lic: str) -> str:
    l = (lic or "").strip()
    if l in _STRONG_COPYLEFT:
        return "strong_copyleft"
    if l in _WEAK_COPYLEFT:
        return "weak_copyleft"
    if l in _PERMISSIVE:
        return "permissive"
    if l in _UNKNOWN_MARKERS:
        return "unknown"
    # 前缀匹配（GPL-2.0+ 等变体）
    if l.startswith(("GPL", "AGPL")):
        return "strong_copyleft"
    if l.startswith(("LGPL", "MPL", "EPL", "CDDL")):
        return "weak_copyleft"
    return "unknown"


def _audit_licenses(components: List[Dict[str, Any]]) -> Dict[str, Any]:
    """组件许可证 → 冲突矩阵判定。"""
    findings: List[Dict[str, Any]] = []
    by_class: Dict[str, List[str]] = {
        "strong_copyleft": [],
        "weak_copyleft": [],
        "permissive": [],
        "unknown": [],
    }

    for comp in components:
        name = str(comp.get("name", "?"))
        lic = str(comp.get("license", ""))
        cls = _classify_license(lic)
        by_class[cls].append(f"{name}({lic})")

        if cls == "strong_copyleft":
            findings.append(
                {
                    "check": "strong_copyleft_component",
                    "component": name,
                    "license": lic,
                    "severity": "high",
                    "detail": f"{lic} is strong copyleft — distributing this App "
                    f"may require full source disclosure of the entire App",
                    "fix": "Replace with a permissive alternative, obtain a commercial "
                    "license, or open-source the App",
                }
            )
        elif cls == "unknown":
            findings.append(
                {
                    "check": "unknown_license",
                    "component": name,
                    "license": lic,
                    "severity": "medium",
                    "detail": f"License '{lic}' cannot be auto-classified — obligations unknown",
                    "fix": "Manually verify the component's license terms",
                }
            )

    # 传染冲突: 强 Copyleft + 专有组件共存于同一分发物
    proprietary = [
        c
        for c in components
        if _classify_license(str(c.get("license", ""))) == "unknown"
        and str(c.get("license", "")) == "Proprietary"
    ]
    if by_class["strong_copyleft"] and proprietary:
        findings.append(
            {
                "check": "copyleft_contamination",
                "component": ", ".join(c.get("name", "?") for c in proprietary[:3]),
                "license": "mixed",
                "severity": "high",
                "detail": f"Strong copyleft components ({len(by_class['strong_copyleft'])}) "
                f"coexist with proprietary components ({len(proprietary)}) "
                f"in one distribution — GPL obligations likely extend to the whole App",
                "fix": "Isolate copyleft components into separate processes, or remove them",
            }
        )

    return {
        "findings": findings,
        "license_classes": {k: v for k, v in by_class.items() if v},
        "summary": {
            "total_components": len(components),
            "strong_copyleft": len(by_class["strong_copyleft"]),
            "weak_copyleft": len(by_class["weak_copyleft"]),
            "permissive": len(by_class["permissive"]),
            "unknown": len(by_class["unknown"]),
            "total_findings": len(findings),
        },
    }


# ---------------------------------------------------------------------------
# 工具主体
# ---------------------------------------------------------------------------


def _audit_license_compliance_impl(apk_path: str) -> Dict[str, Any]:
    if not apk_path or not os.path.isfile(apk_path):
        return {"status": "error", "message": f"APK not found: {apk_path}"}

    # 复用 generate_sbom 的组件识别层
    from src.analyzers_unified.ai.agentic_workflow.tools_compliance_privacy import generate_sbom

    raw = generate_sbom.func(apk_path)
    if isinstance(raw, str):
        import json

        raw = json.loads(raw)
    sbom = raw.get("data", raw) if isinstance(raw, dict) else {}
    components = sbom.get("components") or []

    audit = _audit_licenses(components)
    return {
        "status": "success",
        "backend_status": "real",
        "apk_path": apk_path,
        **audit,
    }


@tool("audit_license_compliance", args_schema=AuditLicenseComplianceInput)
@standardize_tool_output
def audit_license_compliance(apk_path: str) -> Dict[str, Any]:
    """审计 APK 第三方组件的许可证合规（GPL 传染/Copyleft 冲突/未知许可）。

    复用 generate_sbom 的组件识别, 补冲突矩阵判定:
    强 Copyleft（GPL/AGPL）组件在闭源 App 中 → 分发合规风险（high）;
    Copyleft 与专有组件共存 → 传染冲突（high）; 未知许可 → 人工核验（medium）。
    """
    return _audit_license_compliance_impl(apk_path)
