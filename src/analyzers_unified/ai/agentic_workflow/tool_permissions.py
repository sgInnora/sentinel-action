"""
工具风险分级与权限控制
======================

Phase 1 T1.2: 637个LangGraph工具的风险分类和调用审计。

风险等级:
- CRITICAL: 可执行代码/修改文件系统/网络交互 — 需审计+审批
- HIGH: 动态分析/沙箱执行/外部服务调用 — 需审计
- MEDIUM: 静态分析/数据处理 — 标准审计
- LOW: 信息查询/格式转换/报告生成 — 最小审计

集成点:
- graph.py ConcurrentToolNode._execute_single() → 调用前检查权限
- audit.py AuditLogger → 结构化审计日志
"""

from __future__ import annotations

import logging
import time
from enum import IntEnum
from typing import Any, Dict, Optional, Set

from src.core.audit import audit_log


logger = logging.getLogger(__name__)


class ToolRiskLevel(IntEnum):
    """工具风险等级 — 数值越高风险越大"""

    LOW = 1  # 信息查询/格式转换/报告
    MEDIUM = 2  # 静态分析/数据处理
    HIGH = 3  # 动态分析/外部调用/沙箱
    CRITICAL = 4  # 代码执行/文件系统修改/网络

    @classmethod
    def from_str(cls, s: str) -> ToolRiskLevel:
        return cls[s.upper()]


# 按工具名前缀/关键词自动分类 — 覆盖637个工具
# 规则: 先匹配精确名称 → 再匹配前缀 → 最后匹配关键词 → 默认MEDIUM

_CRITICAL_TOOLS: Set[str] = frozenset(
    {
        # 代码执行类
        "execute_exploit",
        "run_exploit",
        "execute_poc",
        "generate_shellcode",
        "build_rop_chain",
        "run_detection_bypass",
        "inject_frida_script",
        # 文件修改类
        "patch_binary",
        "apply_patch",
        "repack_apk",
    }
)

_HIGH_PREFIXES = (
    "dynamic_",
    "frida_",
    "inject_",
    "hook_",
    "execute_",
    "run_",
    "exploit_",
    "fuzz_",
    "sandbox_",
    "emulate_",
    "trace_",
)

_HIGH_KEYWORDS = frozenset(
    {
        "dynamic",
        "frida",
        "hook",
        "inject",
        "exploit",
        "fuzz",
        "emulate",
        "sandbox",
        "execute",
        "pentest",
        "attack",
        "bypass",
        "brute",
        "crack",
        "intercept",
        "mitm",
        "proxy",
        "network",
        "socket",
        "c2",
    }
)

_LOW_PREFIXES = (
    "generate_report",
    "format_",
    "summarize_",
    "list_",
    "get_",
    "count_",
    "describe_",
)

_LOW_KEYWORDS = frozenset(
    {
        "report",
        "summary",
        "format",
        "convert",
        "display",
        "list",
        "count",
        "describe",
        "help",
        "status",
        "version",
        "info",
        "metadata",
    }
)


def classify_tool_risk(tool_name: str) -> ToolRiskLevel:
    """根据工具名称自动分类风险等级

    分类优先级: 精确匹配 > 前缀匹配 > 关键词匹配 > 默认MEDIUM
    """
    name_lower = tool_name.lower()

    # 1. 精确匹配 CRITICAL
    if name_lower in _CRITICAL_TOOLS:
        return ToolRiskLevel.CRITICAL

    # 2. 前缀匹配
    if name_lower.startswith(_HIGH_PREFIXES):
        return ToolRiskLevel.HIGH
    if name_lower.startswith(_LOW_PREFIXES):
        return ToolRiskLevel.LOW

    # 3. 关键词匹配 — 拆分tool名的各部分
    parts = set(name_lower.replace("-", "_").split("_"))
    if parts & _HIGH_KEYWORDS:
        return ToolRiskLevel.HIGH
    if parts & _LOW_KEYWORDS:
        return ToolRiskLevel.LOW

    # 4. 默认
    return ToolRiskLevel.MEDIUM


# 风险分级缓存
_risk_cache: Dict[str, ToolRiskLevel] = {}


def get_tool_risk(tool_name: str) -> ToolRiskLevel:
    """获取工具风险等级（带缓存）"""
    if tool_name not in _risk_cache:
        _risk_cache[tool_name] = classify_tool_risk(tool_name)
    return _risk_cache[tool_name]


def audit_tool_invocation(
    tool_name: str,
    tool_args: Dict[str, Any],
    result_status: str = "started",
    duration_ms: Optional[float] = None,
    error: Optional[str] = None,
    user_id: Optional[str] = None,
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """记录工具调用审计日志

    所有工具调用都会记录，CRITICAL/HIGH级别额外标记severity。
    """
    risk = get_tool_risk(tool_name)

    # 参数脱敏 — 不记录可能包含敏感数据的大参数
    safe_args = {}
    for k, v in tool_args.items():
        if k.startswith("_"):
            continue  # 跳过内部参数
        sv = str(v)
        if len(sv) > 200:
            safe_args[k] = f"{sv[:100]}...[truncated {len(sv)} chars]"
        else:
            safe_args[k] = sv

    event_data = {
        "tool_name": tool_name,
        "risk_level": risk.name,
        "result_status": result_status,
        "args_summary": safe_args,
    }

    if duration_ms is not None:
        event_data["duration_ms"] = round(duration_ms, 1)
    if error:
        event_data["error"] = error[:500]
    if user_id:
        event_data["user_id"] = user_id
    if session_id:
        event_data["session_id"] = session_id

    # CRITICAL/HIGH → security audit, 其他 → ai audit
    if risk >= ToolRiskLevel.HIGH:
        return audit_log.security(f"tool_invocation:{result_status}", **event_data)
    return audit_log.ai(f"tool_invocation:{result_status}", **event_data)
