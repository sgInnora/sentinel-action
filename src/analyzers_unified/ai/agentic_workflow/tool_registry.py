"""
Tool注册表 — 自动发现所有 tools_*.py 中的 @tool 函数

自动扫描 agentic_workflow/ 下所有 tools_*.py 文件,
收集 @tool 装饰的 StructuredTool 实例。

注意: graph.py 主流程使用 langgraph_tools.get_all_tools() (通过 sys.modules 扫描)。
本模块是独立的备用入口，使用 importlib 动态导入。

Usage:
    from src.analyzers_unified.ai.agentic_workflow.tool_registry import (
        get_all_tools, get_tool_count, generate_tool_manifest
    )

    tools = get_all_tools()  # 返回所有@tool函数列表
    print(get_tool_count())  # 打印实际数量
"""

from __future__ import annotations

import importlib
import inspect
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# Tool文件列表 — 自动发现所有 tools_*.py 模块 (支持递归子目录)
_TOOL_DIR = Path(__file__).parent
_EXCLUDED_MODULES = {
    "tools_shared",
    "tools_attack_pentest",
    "tools_dynamic_analysis",
    "tools_reporting_patch",
}  # 兼容wrapper/非@tool模块


def _discover_tool_modules() -> list[tuple[str, str]]:
    """发现所有tools_*.py模块，支持子目录。

    Returns:
        List of (module_stem, relative_dotted_path) pairs.
        例如: ("tools_core_apk", "tools_core_apk")  -- 根目录
              ("tools_ios_static", "tools_ios.tools_ios_static")  -- 子目录
    """
    modules = []
    # 1. 根目录 tools_*.py
    for f in _TOOL_DIR.glob("tools_*.py"):
        if f.stem not in _EXCLUDED_MODULES:
            modules.append((f.stem, f.stem))
    # 2. 子目录 tools_*/tools_*.py (新平台支持)
    for subdir in _TOOL_DIR.iterdir():
        if subdir.is_dir() and subdir.name.startswith("tools_"):
            for f in subdir.glob("tools_*.py"):
                if f.stem not in _EXCLUDED_MODULES:
                    rel = f"{subdir.name}.{f.stem}"
                    modules.append((f.stem, rel))
    return sorted(modules, key=lambda x: x[1])


_TOOL_MODULE_ENTRIES = _discover_tool_modules()
TOOL_MODULES = [stem for stem, _ in _TOOL_MODULE_ENTRIES]  # 向后兼容

# 缓存
_tools_cache: Optional[List[Callable]] = None
_manifest_cache: Optional[Dict[str, Any]] = None

_FAST_TOOL_MODULES: Dict[str, str] = {
    "scan_heap_secrets": "tools_runtime_memscan",
    "scan_runtime_credentials": "tools_runtime_memscan",
    "memscan_key_verify": "tools_runtime_memscan",
    "analyze_risk_sdk_fingerprint": "tools_risk_control_engine",
    "audit_risk_control_hooks": "tools_risk_control_engine",
    "setup_physical_device_session": "tools_certus_device_orchestration",
    "teardown_physical_device_session": "tools_certus_device_orchestration",
    "rasp_bypass_iterate": "tools_certus_device_orchestration",
    "dump_il2cpp_metadata": "tools_il2cpp_flutter_deep",
    "dump_flutter_dart_snapshot": "tools_il2cpp_flutter_deep",
}


def _is_langchain_tool(obj: Any) -> bool:
    """检查对象是否是LangChain/LangGraph的@tool装饰函数

    注意: StructuredTool不是callable()但有invoke()方法,
    通过检查name+description+args_schema属性识别。
    """
    if not hasattr(obj, "name") or not hasattr(obj, "description"):
        return False
    if not hasattr(obj, "args_schema"):
        return False
    # 排除非tool对象(如普通类/模块)
    name = getattr(obj, "name", "")
    if not isinstance(name, str) or not name:
        return False
    # StructuredTool继承自BaseTool
    type_name = type(obj).__name__
    return type_name in ("StructuredTool", "Tool") or hasattr(obj, "invoke")


def _get_fast_tool_by_name(name: str) -> Optional[Callable]:
    """Load selected FULL_PENTEST v2 tools without importing every tool module."""
    module_name = _FAST_TOOL_MODULES.get(name)
    if not module_name:
        return None
    base_package = "src.analyzers_unified.ai.agentic_workflow"
    try:
        module = importlib.import_module(f"{base_package}.{module_name}")
    except Exception as e:
        logger.error("Error loading fast tool module %s: %s", module_name, e)
        return None
    obj = getattr(module, name, None)
    if obj is not None and _is_langchain_tool(obj):
        return obj
    return None


# Modules that failed to import while building the registry. Kept module-level so tests and
# ``inspect_capabilities`` can distinguish "this tool does not exist" from "this tool's
# module broke and we silently shipped fewer tools".
_IMPORT_FAILURES: list[dict[str, str]] = []


def get_import_failures() -> list[dict[str, str]]:
    """Return the import failures recorded by the last `get_all_tools()` call."""
    return list(_IMPORT_FAILURES)


def get_all_tools(force_reload: bool = False) -> List[Callable]:
    """收集所有tool文件中的@tool函数

    Returns:
        List of LangChain tool functions
    """
    global _tools_cache
    if _tools_cache is not None and not force_reload:
        return _tools_cache

    tools = []
    base_package = "src.analyzers_unified.ai.agentic_workflow"

    seen_names: set[str] = set()
    duplicate_log: list[dict[str, str]] = []
    _IMPORT_FAILURES.clear()

    for _stem, dotted_rel in _TOOL_MODULE_ENTRIES:
        full_path = f"{base_package}.{dotted_rel}"
        try:
            module = importlib.import_module(full_path)
            for name, obj in inspect.getmembers(module):
                if _is_langchain_tool(obj) and obj not in tools:
                    tool_name = getattr(obj, "name", "")
                    if tool_name and tool_name in seen_names:
                        duplicate_log.append(
                            {
                                "name": tool_name,
                                "duplicate_module": full_path,
                            }
                        )
                        continue
                    if tool_name:
                        seen_names.add(tool_name)
                    tools.append(obj)
        except ImportError as e:
            _IMPORT_FAILURES.append(
                {"module": full_path, "error": type(e).__name__, "message": str(e)[:200]}
            )
            logger.warning("Failed to import tool module %s: %s", full_path, e)
        except Exception as e:  # noqa: BLE001 - one broken module must not kill the registry
            _IMPORT_FAILURES.append(
                {"module": full_path, "error": type(e).__name__, "message": str(e)[:200]}
            )
            logger.error("Error loading tool module %s: %s", full_path, e)

    if duplicate_log:
        logger.warning(
            "Skipped %d duplicate tool name(s): %s",
            len(duplicate_log),
            duplicate_log,
        )

    _tools_cache = tools
    if _IMPORT_FAILURES:
        # Silence here is how "1001 tools" can quietly become a partial registry.
        logger.warning(
            "Tool registry loaded %d tools from %d modules, but %d module(s) failed to import",
            len(tools),
            len(TOOL_MODULES),
            len(_IMPORT_FAILURES),
        )
    logger.info("Tool registry loaded: %d tools from %d modules", len(tools), len(TOOL_MODULES))
    return tools


def get_tool_count() -> int:
    """获取注册的tool总数"""
    return len(get_all_tools())


def get_tool_by_name(name: str) -> Optional[Callable]:
    """按名称查找tool"""
    fast_tool = _get_fast_tool_by_name(name)
    if fast_tool is not None:
        return fast_tool
    for tool in get_all_tools():
        if getattr(tool, "name", "") == name:
            return tool
    return None


def get_tool_names() -> List[str]:
    """获取所有tool名称列表"""
    return [getattr(t, "name", str(t)) for t in get_all_tools()]


def generate_tool_manifest() -> Dict[str, Any]:
    """生成tool清单(用于文档和审计)

    Returns:
        Dict with tool metadata including name, description, module, etc.
    """
    global _manifest_cache
    if _manifest_cache is not None:
        return _manifest_cache

    tools = get_all_tools()
    manifest = {
        "total_count": len(tools),
        "module_count": len(TOOL_MODULES),
        "tools": [],
    }

    for tool in tools:
        tool_info = {
            "name": getattr(tool, "name", "unknown"),
            "description": (getattr(tool, "description", "") or "")[:200],
            "module": getattr(tool, "__module__", "unknown"),
        }
        # 提取参数schema
        schema = getattr(tool, "args_schema", None)
        if schema:
            try:
                tool_info["parameters"] = list(schema.model_fields.keys())
            except Exception:
                pass
        manifest["tools"].append(tool_info)

    _manifest_cache = manifest
    return manifest


def generate_markdown_doc() -> str:
    """生成Markdown格式的tool文档"""
    manifest = generate_tool_manifest()
    lines = [
        "# LangGraph Agent Tool Registry",
        "",
        f"Total: **{manifest['total_count']}** tools across {manifest['module_count']} modules",
        "",
        "| # | Tool Name | Description | Module |",
        "|---|-----------|-------------|--------|",
    ]
    for i, tool in enumerate(manifest["tools"], 1):
        desc = tool["description"][:80].replace("|", "/")
        mod = tool["module"].split(".")[-1]
        lines.append(f"| {i} | `{tool['name']}` | {desc} | {mod} |")

    return "\n".join(lines)


# Pipeline-stage classification for capability-island enumeration.
_STAGE_PREFIX_MAP: Dict[str, str] = {
    "apk": "APK Analysis",
    "elf": "ELF Analysis",
    "pe_": "PE Analysis",
    "macho": "Mach-O Analysis",
    "ios": "iOS Analysis",
    "binary": "Binary Analysis",
    "crypto": "Crypto Analysis",
    "tls": "TLS/Crypto Attack",
    "dynamic": "Dynamic Analysis",
    "sandbox": "Sandbox Execution",
    "runtime": "Runtime Analysis",
    "memscan": "Memory Scan",
    "reporting": "Reporting",
    "report": "Reporting",
    "forensic": "Forensics",
    "compliance": "Compliance",
    "masvs": "MASVS Compliance",
    "security": "Security Analysis",
    "vuln": "Vulnerability Management",
    "threat": "Threat Intelligence",
    "attack": "Attack Path",
    "pentest": "Penetration Testing",
    "exploit": "Exploit Verification",
    "verify": "Verification",
    "external": "External Integration",
    "supply": "Supply Chain",
    "sbom": "SBOM",
    "firmware": "Firmware Analysis",
    "iast": "IAST",
    "certus": "Device Orchestration",
    "risk": "Risk Control",
    "wallet": "Wallet Security",
    "il2cpp": "IL2CPP/Flutter",
    "deobfus": "Deobfuscation",
    "proguard": "ProGuard",
    "radare": "Radare2",
    "r2_": "Radare2",
    "angr": "Angr",
    "ghidra": "Ghidra",
    "jadx": "JADX",
    "core": "Core Analysis",
    "dal": "Data Access",
    "scan": "Scanning",
    "taint": "Taint Analysis",
    "webhook": "Webhook",
    "plugin": "Plugin System",
    "codesign": "Code Signing",
    "advanced": "Advanced Analysis",
    "h1": "H1 Cross",
    "business": "Business Logic",
    "account": "Account Security",
    "avd": "AVD",
}


def enumerate_capability_islands() -> Dict[str, Any]:
    """Enumerate runtime capability islands grouped by pipeline stage.

    A capability island is a source module that registers at least one
    @tool. Islands are grouped by pipeline stage based on module-name
    prefix matching. This provides a runtime-verifiable alternative to
    text-scan counts.

    Returns:
        Dict with:
        - total_tools: number of unique-name registered tools
        - total_islands: number of source modules with >=1 tool
        - total_stages: number of pipeline stages
        - stages: {stage_name: {islands: [{module, tools}], tool_count}}
        - unmatched_islands: modules not matching any stage prefix
    """
    tools = get_all_tools()
    module_tools: Dict[str, List[str]] = {}

    for t in tools:
        func = getattr(t, "func", None) or getattr(t, "coroutine", None)
        mod = getattr(func, "__module__", "") if func else getattr(t, "__module__", "")
        parts = mod.split(".")
        file_name = parts[-1] if parts else "unknown"
        name = getattr(t, "name", "unknown")
        module_tools.setdefault(file_name, []).append(name)

    stage_groups: Dict[str, List[Dict[str, Any]]] = {}
    unmatched: List[Dict[str, Any]] = []

    for mod_name, tool_names in sorted(module_tools.items()):
        matched_stage = None
        for prefix, stage in _STAGE_PREFIX_MAP.items():
            if prefix in mod_name.lower():
                matched_stage = stage
                break
        island = {"module": mod_name, "tools": sorted(tool_names), "tool_count": len(tool_names)}
        if matched_stage:
            stage_groups.setdefault(matched_stage, []).append(island)
        else:
            unmatched.append(island)

    stages_summary = {}
    for stage, islands in sorted(stage_groups.items()):
        stages_summary[stage] = {
            "island_count": len(islands),
            "tool_count": sum(i["tool_count"] for i in islands),
            "islands": islands,
        }

    return {
        "total_tools": len(tools),
        "total_islands": len(module_tools),
        "total_stages": len(stages_summary),
        "stages": stages_summary,
        "unmatched_islands": unmatched,
        "unmatched_island_count": len(unmatched),
    }
