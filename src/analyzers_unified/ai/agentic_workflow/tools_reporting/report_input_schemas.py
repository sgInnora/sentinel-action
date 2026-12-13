"""报告生成输入 schema — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

from __future__ import annotations


#!/usr/bin/env python3
"""Auto-split from tools_reporting_patch.py — Report Generation & Rendering (2 tools)"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.domain.types.finding_adapter import FindingAdapter


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from ..tools_shared import SharedWorkspace
from .tools_report_helpers import (
    _CH13_NUMS,
    _CN_SECTION_NUMS,
    _GLOSSARY_TERMS,
    MASVS_CATEGORIES,
    _calculate_risk_score,
    _classify_masvs,
    _cvss_for_finding,
    _extract_apk_timeline,
    _fmt_items,
    _generate_remediation,
    _mermaid_attack_surface_mindmap,
    _mermaid_kill_chain_flowchart,
    _mermaid_masvs_xychart,
    _mermaid_remediation_gantt,
    _mermaid_severity_pie,
    _mermaid_stride_flowchart,
    _safe_registry_get,
    _sanitize_mermaid,
    _sort_findings_deterministic,
)


try:
    from src.analyzers_unified.pentest.report_generator import ReportGenerator

    _HAS_REPORT_GENERATOR = True
except ImportError:
    _HAS_REPORT_GENERATOR = False

try:
    from src.analyzers_unified.patching.patch_generator import PatchGenerator

    _HAS_PATCH_GENERATOR = True
except ImportError:
    _HAS_PATCH_GENERATOR = False


class ReportGenerateInput(BaseModel):
    """报告生成工具输入"""

    workspace_id: str = Field(..., description="SharedWorkspace工作区路径")
    findings_json: str = Field(
        default="",
        description="JSON格式的findings数组字符串(从state.findings获取)。"
        "如果为空，将从workspace artifacts目录收集。",
    )
    analysis_type: str = Field(
        default="security", description="分析类型: security, malware, privacy, full_pentest"
    )
    target_name: str = Field(default="unknown", description="分析目标名称(APK包名或文件名)")
    format: str = Field(default="markdown", description="输出格式: markdown, json")
    include_attack_paths: bool = Field(
        default=True, description="是否包含攻击路径可视化(从synthesize_attack_paths artifact读取)"
    )
    include_server_analysis: bool = Field(
        default=False,
        description="是否包含服务端风险评估(从probe_server_endpoints/audit_server_source artifact读取)",
    )
    include_credential_results: bool = Field(
        default=False, description="是否包含凭证测试结果(从test_known_credentials artifact读取)"
    )
    filter_strategy: str = Field(
        default="FULL",
        description="报告过滤策略: FULL(完整报告) | BLOCKER_ONLY(仅上线阻塞项: MASVS-L1 FAIL + CVSS>=9.0)",
    )


class ReportTemplateInput(BaseModel):
    """报告模板生成输入"""

    apk_path: str = Field(..., description="APK文件路径(用于获取基本信息)")
    findings: Dict[str, Any] = Field(default_factory=dict, description="分析发现的原始数据")
    template: str = Field(
        default="executive",
        description="模板类型: executive(高管摘要) | technical(技术详报) | compliance(合规审计)",
    )
