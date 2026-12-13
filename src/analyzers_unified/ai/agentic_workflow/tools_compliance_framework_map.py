"""map_compliance_framework — findings→多框架合规映射工具（cycle 36 批次 3）。

薄封装 compliance_mapper.ComplianceMapper.compute_framework_compliance():
把扫描 findings（含 CWE）映射到 MASVS/ASVS/PCI-DSS/NIST/ISO27001/CIS
六框架的逐要求合规状态。引擎已存在（compliance_mapper.py）, 此前只有
get_compliance_mapper_info 元信息工具, 无执行工具——本工具补这个缺口。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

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


class MapComplianceFrameworkInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(
        ..., description="扫描 findings 列表（每条含 cwe/severity/title）"
    )
    frameworks: Optional[List[str]] = Field(
        None, description="目标框架子集（默认全部: masvs/asvs/pci_dss/nist/iso27001/cis）"
    )


def _map_compliance_framework_impl(
    findings: List[Dict[str, Any]],
    frameworks: Optional[List[str]] = None,
) -> Dict[str, Any]:
    try:
        from src.analyzers_unified.ai.agentic_workflow.compliance_mapper import map_compliance
    except ImportError as e:
        return {"status": "error", "message": f"compliance_mapper not importable: {e}"}

    if not findings:
        return {"status": "error", "message": "findings 列表为空 — 无可映射输入"}

    try:
        from src.analyzers_unified.ai.agentic_workflow.compliance_mapper import map_compliance
    except ImportError as e:
        return {"status": "error", "message": f"compliance_mapper not importable: {e}"}

    # 引擎便捷入口 map_compliance(findings, target_frameworks)
    # 输入 findings 形状: [{"cwe_id": 89, "severity": "high", ...}]
    report = map_compliance(findings, frameworks)

    fw_results = report.get("framework_results", {})
    out: Dict[str, Any] = {}
    for fw_value, res in fw_results.items():
        out[fw_value] = {
            "total_requirements": res.get("total_requirements", 0),
            "compliant": res.get("compliant_count", res.get("compliant", 0)),
            "non_compliant": res.get("non_compliant_count", res.get("non_compliant", 0)),
            "compliance_rate": res.get("compliance_rate", 0),
            "status": res.get("status", "unknown"),
        }

    return {
        "status": "success",
        "backend_status": "real",
        "frameworks_mapped": list(out.keys()),
        "input_findings": len(findings),
        "overall_score": report.get("overall_score"),
        "gap_count": report.get("gap_count"),
        "compliance": out,
    }


@tool("map_compliance_framework", args_schema=MapComplianceFrameworkInput)
@standardize_tool_output
def map_compliance_framework(
    findings: List[Dict[str, Any]],
    frameworks: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """把扫描 findings 映射到多框架合规状态（MASVS/ASVS/PCI-DSS/NIST/ISO27001/CIS）。

    输入 findings（含 cwe/severity）, 输出每个框架的逐要求合规统计:
    total_requirements/compliant/non_compliant/compliance_rate/status。
    """
    return _map_compliance_framework_impl(findings, frameworks)
