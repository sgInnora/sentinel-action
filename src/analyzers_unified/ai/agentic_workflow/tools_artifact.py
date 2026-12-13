"""
Artifact Management Tools (KD-8)
==================================
- list_artifacts: 列出所有已存储的artifact摘要
- compare_artifacts: 对比同一工具两个版本的差异

注意: fetch_artifact 定义在 tools_reporting_patch.py (有ArtifactRegistry回退)
"""

import logging

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from .artifact_store import ArtifactStore
from .tool_output import standardize_tool_output


logger = logging.getLogger(__name__)


class ListArtifactsInput(BaseModel):
    """list_artifacts的输入"""

    filter_severity: str = Field(
        default="",
        description="过滤最低severity(如'high'只显示>=high)",
    )


@tool(args_schema=ListArtifactsInput)
@standardize_tool_output
def list_artifacts(filter_severity: str = "") -> dict:
    """列出所有已存储的artifact摘要。

    用于了解当前分析session中有哪些工具已执行、
    各自发现了多少findings、最高severity是什么。
    在决定fetch哪些artifact细节前调用。
    """
    store = ArtifactStore()
    all_artifacts = store.list_all()

    if filter_severity:
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        min_sev = sev_order.get(filter_severity.lower(), 0)
        all_artifacts = {
            k: v
            for k, v in all_artifacts.items()
            if sev_order.get(v.get("severity_max", "info"), 0) >= min_sev
        }

    return {
        "status": "success",
        "message": f"Found {len(all_artifacts)} artifacts",
        "total": len(all_artifacts),
        "artifacts": all_artifacts,
    }


class CompareArtifactsInput(BaseModel):
    """compare_artifacts的输入"""

    tool_name: str = Field(description="要对比的工具名")
    version_a: int = Field(default=-2, description="版本A索引(-2=上一版)")
    version_b: int = Field(default=-1, description="版本B索引(-1=最新)")


@tool(args_schema=CompareArtifactsInput)
@standardize_tool_output
def compare_artifacts(
    tool_name: str,
    version_a: int = -2,
    version_b: int = -1,
) -> dict:
    """对比同一工具两个版本的artifact差异。

    用于追踪分析进展、识别新增/消失的findings。
    适用于迭代分析场景(如多轮Frida hook)。
    """
    store = ArtifactStore()
    history = store.get_history(tool_name)

    if len(history) < 2:
        return {
            "status": "error",
            "message": f"Need ≥2 versions to compare, got {len(history)}",
        }

    try:
        va = history[version_a]
        vb = history[version_b]
    except IndexError:
        return {
            "status": "error",
            "message": f"Version index out of range (history has {len(history)} versions)",
        }

    # 对比finding_count和severity变化
    diff = {
        "tool_name": tool_name,
        "version_a": {
            "id": va.version_id,
            "findings": va.finding_count,
            "severity": va.severity_max,
        },
        "version_b": {
            "id": vb.version_id,
            "findings": vb.finding_count,
            "severity": vb.severity_max,
        },
        "finding_delta": vb.finding_count - va.finding_count,
        "time_delta_s": round(vb.timestamp - va.timestamp, 1),
    }

    # CWE差异
    cwe_a = set(va.cwe_list)
    cwe_b = set(vb.cwe_list)
    diff["new_cwes"] = sorted(cwe_b - cwe_a)
    diff["removed_cwes"] = sorted(cwe_a - cwe_b)

    return {
        "status": "success",
        "message": f"Compared {tool_name}: {va.version_id} vs {vb.version_id}",
        "diff": diff,
    }
