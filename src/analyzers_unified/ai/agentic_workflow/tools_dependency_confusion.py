"""detect_dependency_confusion — 依赖混淆/抢注检测工具（cycle 37 批次 2）。

薄封装 formats/apk/supply_chain_detector.py 引擎（真 typosquatting 检测
已存在但无独立 LangGraph 工具——tools_security_scan.py 的
detect_malware_behavior 只列 capabilities 不执行）。

检测:
- typosquatting 包名抢注（与知名库的编辑距离/前缀混淆）
- 已知恶意依赖
- 风险依赖汇总（risky_dependencies + total_risk_score）
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
from typing import Any, Dict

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


class DetectDependencyConfusionInput(BaseModel):
    apk_path: str = Field(..., description="APK 文件路径")


def _detect_dependency_confusion_impl(apk_path: str) -> Dict[str, Any]:
    if not apk_path or not os.path.isfile(apk_path):
        return {"status": "error", "message": f"APK not found: {apk_path}"}

    try:
        from src.analyzers_unified.formats.apk.supply_chain_detector import SupplyChainDetector
    except ImportError as e:
        return {"status": "error", "message": f"supply_chain_detector not importable: {e}"}

    result = SupplyChainDetector().analyze(apk_path)
    d = dataclasses.asdict(result) if dataclasses.is_dataclass(result) else dict(result)

    typosquatting = d.get("typosquatting_risks") or []
    known_malicious = d.get("known_malicious") or []
    risky = d.get("risky_dependencies") or []

    findings = []
    for risk in typosquatting:
        findings.append(
            {
                "check": "typosquatting",
                "dependency": risk.get("package") or risk.get("name", "?"),
                "severity": "high",
                "detail": str(
                    risk.get(
                        "reason",
                        risk.get("detail", "package name confusable with a well-known library"),
                    )
                )[:200],
            }
        )
    for mal in known_malicious:
        findings.append(
            {
                "check": "known_malicious_dependency",
                "dependency": mal.get("package") or mal.get("name", "?"),
                "severity": "critical",
                "detail": str(mal.get("reason", "known malicious package"))[:200],
            }
        )

    return {
        "status": "success",
        "backend_status": "real",
        "apk_path": apk_path,
        "summary": {
            "total_dependencies": len(d.get("dependencies") or []),
            "typosquatting": len(typosquatting),
            "known_malicious": len(known_malicious),
            "risky": len(risky),
            "total_risk_score": d.get("total_risk_score", 0),
        },
        "findings": findings[:50],
    }


@tool("detect_typosquatting_dependencies", args_schema=DetectDependencyConfusionInput)
@standardize_tool_output
def detect_typosquatting_dependencies(apk_path: str) -> Dict[str, Any]:
    """检测 APK 第三方依赖的混淆抢注（typosquatting）与已知恶意依赖。

    复用 supply_chain_detector 引擎: 包名编辑距离混淆（high）+
    已知恶意包（critical）+ 风险依赖汇总。
    """
    return _detect_dependency_confusion_impl(apk_path)
