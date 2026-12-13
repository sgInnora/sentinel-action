"""
LangGraph Agent Tools: Binary Analysis Fusion — 多工具二进制分析融合引擎
================================================================================
Auto-discovered by tool_registry.py

4 tools:
- fuse_binary_analysis: 多工具分析结果融合(Radare2/Angr/GDB/Frida)
- audit_pe_deep_security: Windows PE深度安全审计
- audit_macho_deep_security: macOS/iOS Mach-O深度安全审计
- analyze_jni_bridge_security: JNI桥接安全分析
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        """Fallback tool decorator"""

        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            func.__args_schema__ = args_schema
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tool_output import ArtifactRegistry, make_tool_output, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports
# ============================================================================

try:
    from src.analyzers_unified.binary.analysis_fusion.result_fusion import FusionEngine

    _HAS_FUSION = True
except ImportError:
    _HAS_FUSION = False
    logger.debug("FusionEngine not available")

try:
    from src.analyzers_unified.binary.formats.pe_analyzer import PeAnalyzer

    _HAS_PE_ANALYZER = True
except ImportError:
    _HAS_PE_ANALYZER = False
    logger.debug("PeAnalyzer not available")

try:
    from src.analyzers_unified.binary.formats.macho_analyzer import MachoAnalyzer

    _HAS_MACHO_ANALYZER = True
except ImportError:
    _HAS_MACHO_ANALYZER = False
    logger.debug("MachoAnalyzer not available (binary module)")

try:
    from src.analyzers_unified.binary.android.so_analysis.so_library_analyzer import (
        SOLibraryAnalyzer,
    )

    _HAS_SO_ANALYZER = True
except ImportError:
    _HAS_SO_ANALYZER = False
    logger.debug("SOLibraryAnalyzer not available")

try:
    from src.analyzers_unified.binary.android.jni_analyzer import JNIAnalyzer

    _HAS_JNI_ANALYZER = True
except ImportError:
    _HAS_JNI_ANALYZER = False
    logger.debug("JNIAnalyzer not available")


# ============================================================================
# Input Schemas
# ============================================================================


class BinaryFusionInput(BaseModel):
    """多工具融合输入"""

    binary_path: str = Field(description="二进制文件路径")
    analysis_results: Optional[Dict[str, Any]] = Field(
        default=None, description="已有的分析结果 (key=工具名, value=结果dict)"
    )
    tools_to_fuse: List[str] = Field(
        default=["radare2", "angr", "frida"], description="参与融合的工具列表"
    )
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class PEDeepAuditInput(BaseModel):
    """PE深度审计输入"""

    binary_path: str = Field(description="PE文件路径 (.exe/.dll/.sys)")
    check_signatures: bool = Field(default=True, description="验证数字签名")
    check_imports: bool = Field(default=True, description="分析导入表")
    check_sections: bool = Field(default=True, description="审计节区属性")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class MachoDeepAuditInput(BaseModel):
    """Mach-O深度审计输入"""

    binary_path: str = Field(description="Mach-O文件路径")
    check_codesign: bool = Field(default=True, description="验证代码签名")
    check_obfuscation: bool = Field(default=True, description="检测混淆")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class JNIBridgeInput(BaseModel):
    """JNI桥接分析输入"""

    apk_path: Optional[str] = Field(default=None, description="APK文件路径")
    so_path: Optional[str] = Field(default=None, description=".so文件路径")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tool: fuse_binary_analysis
# ============================================================================


@tool("fuse_binary_analysis", args_schema=BinaryFusionInput)
@standardize_tool_output
def fuse_binary_analysis(
    binary_path: str,
    analysis_results: Optional[Dict[str, Any]] = None,
    tools_to_fuse: Optional[List[str]] = None,
    workspace_dir: str = "/tmp",
) -> str:
    """多工具二进制分析融合 — 将Radare2/Angr/GDB/Frida的分析结果进行置信度加权融合。
    通过交叉验证消除误报，对同一漏洞的多工具确认提升置信度。"""
    if not _HAS_FUSION:
        return {"status": "error", "error_details": "FusionEngine backend not available"}

    engine = FusionEngine()
    fuse_tools = tools_to_fuse or ["radare2", "angr", "frida"]

    if analysis_results:
        for tool_name, result in analysis_results.items():
            engine.add_result(tool_name, result)

    fused = engine.fuse(binary_path=binary_path, tools=fuse_tools)

    findings = []
    if isinstance(fused, dict):
        findings = fused.get("findings", fused.get("vulnerabilities", []))

    if findings and isinstance(findings[0], dict):
        findings.sort(key=lambda x: x.get("confidence", 0), reverse=True)

    output = {
        "binary_path": binary_path,
        "tools_fused": fuse_tools,
        "total_findings": len(findings),
        "high_confidence": sum(
            1 for f in findings if isinstance(f, dict) and f.get("confidence", 0) > 0.8
        ),
        "findings": findings[:50],
        "consensus_vulns": [
            f for f in findings[:20] if isinstance(f, dict) and f.get("confirmed_by", 0) >= 2
        ],
        "fusion_metadata": fused.get("metadata", {}) if isinstance(fused, dict) else {},
    }

    ArtifactRegistry.register("fuse_binary_analysis", output)
    return output


# ============================================================================
# Tool: audit_pe_deep_security
# ============================================================================


@tool("audit_pe_deep_security", args_schema=PEDeepAuditInput)
@standardize_tool_output
def audit_pe_deep_security(
    binary_path: str,
    check_signatures: bool = True,
    check_imports: bool = True,
    check_sections: bool = True,
    workspace_dir: str = "/tmp",
) -> str:
    """Windows PE深度安全审计 — 分析PE文件的节区属性、导入表、数字签名、安全标志(ASLR/DEP/CFG)。
    检测恶意PE特征：UPX壳、异常入口点、隐藏导入、资源嵌入。"""
    if not _HAS_PE_ANALYZER:
        return {"status": "error", "error_details": "PeAnalyzer backend not available"}

    analyzer = PeAnalyzer()
    result = analyzer.analyze(binary_path)

    findings = []
    pe_info = {}
    if isinstance(result, dict):
        findings = result.get("findings", result.get("vulnerabilities", []))
        pe_info = result.get("info", result.get("pe_info", {}))

    security_flags = {}
    if isinstance(pe_info, dict):
        security_flags = {
            "aslr": pe_info.get("aslr", False),
            "dep": pe_info.get("dep", pe_info.get("nx", False)),
            "cfg": pe_info.get("cfg", False),
            "sei": pe_info.get("seh", False),
            "authenticode": pe_info.get("signed", False),
        }

    output = {
        "binary_path": binary_path,
        "format": "PE",
        "pe_info": {
            "architecture": (
                pe_info.get("arch", "unknown") if isinstance(pe_info, dict) else "unknown"
            ),
            "subsystem": (
                pe_info.get("subsystem", "unknown") if isinstance(pe_info, dict) else "unknown"
            ),
            "entry_point": pe_info.get("entry_point") if isinstance(pe_info, dict) else None,
        },
        "security_flags": security_flags,
        "total_findings": len(findings),
        "findings": findings[:40],
        "imports_analysis": (
            result.get("imports", {}) if isinstance(result, dict) and check_imports else {}
        ),
        "sections_analysis": (
            result.get("sections", []) if isinstance(result, dict) and check_sections else []
        ),
        "signature_valid": (
            result.get("signature_valid", None)
            if isinstance(result, dict) and check_signatures
            else None
        ),
    }

    ArtifactRegistry.register("audit_pe_deep_security", output)
    return output


# ============================================================================
# Tool: audit_macho_deep_security
# ============================================================================


@tool("audit_macho_deep_security", args_schema=MachoDeepAuditInput)
@standardize_tool_output
def audit_macho_deep_security(
    binary_path: str,
    check_codesign: bool = True,
    check_obfuscation: bool = True,
    workspace_dir: str = "/tmp",
) -> str:
    """macOS/iOS Mach-O深度安全审计 — 分析代码签名、混淆检测、段属性和安全标志。
    覆盖entitlements、hardened runtime、SIP bypass、dyld injection等macOS特有威胁。"""
    if not _HAS_MACHO_ANALYZER:
        return {"status": "error", "error_details": "MachoAnalyzer (binary module) not available"}

    analyzer = MachoAnalyzer()
    result = analyzer.analyze(binary_path)

    findings = []
    macho_info = {}
    if isinstance(result, dict):
        findings = result.get("findings", result.get("vulnerabilities", []))
        macho_info = result.get("info", result.get("macho_info", {}))

    output = {
        "binary_path": binary_path,
        "format": "Mach-O",
        "macho_info": {
            "architecture": (
                macho_info.get("arch", "unknown") if isinstance(macho_info, dict) else "unknown"
            ),
            "file_type": (
                macho_info.get("type", "unknown") if isinstance(macho_info, dict) else "unknown"
            ),
            "min_os_version": (
                macho_info.get("min_os", "unknown") if isinstance(macho_info, dict) else "unknown"
            ),
        },
        "codesign": (
            result.get("codesign", {}) if isinstance(result, dict) and check_codesign else {}
        ),
        "obfuscation": (
            result.get("obfuscation", {}) if isinstance(result, dict) and check_obfuscation else {}
        ),
        "total_findings": len(findings),
        "findings": findings[:40],
        "segments": result.get("segments", []) if isinstance(result, dict) else [],
        "dylibs": result.get("dylibs", []) if isinstance(result, dict) else [],
    }

    ArtifactRegistry.register("audit_macho_deep_security", output)
    return output


# ============================================================================
# Tool: analyze_jni_bridge_security
# ============================================================================


@tool("analyze_jni_bridge_security", args_schema=JNIBridgeInput)
@standardize_tool_output
def analyze_jni_bridge_security(
    apk_path: Optional[str] = None,
    so_path: Optional[str] = None,
    workspace_dir: str = "/tmp",
) -> str:
    """JNI桥接安全分析 — 审计Java/Kotlin与Native代码间的JNI调用边界。
    检测JNI指针泄露、类型混淆、本地引用溢出、未受保护的Native方法。"""
    if not _HAS_JNI_ANALYZER and not _HAS_SO_ANALYZER:
        return {"status": "error", "error_details": "JNI/SO analyzer backends not available"}

    jni_findings = []
    so_findings = []

    if _HAS_JNI_ANALYZER and (apk_path or so_path):
        analyzer = JNIAnalyzer()
        target = apk_path or so_path
        jni_result = analyzer.analyze(target)
        if isinstance(jni_result, dict):
            jni_findings = jni_result.get("findings", jni_result.get("jni_issues", []))
        elif isinstance(jni_result, list):
            jni_findings = jni_result

    if _HAS_SO_ANALYZER and so_path:
        so_analyzer = SOLibraryAnalyzer()
        so_result = so_analyzer.analyze(so_path)
        if isinstance(so_result, dict):
            so_findings = so_result.get("vulnerabilities", so_result.get("findings", []))
        elif isinstance(so_result, list):
            so_findings = so_result

    all_findings = []
    for f in jni_findings[:25]:
        entry = f if isinstance(f, dict) else {"description": str(f)}
        entry["source"] = "jni_analyzer"
        all_findings.append(entry)
    for f in so_findings[:25]:
        entry = f if isinstance(f, dict) else {"description": str(f)}
        entry["source"] = "so_library_analyzer"
        all_findings.append(entry)

    output = {
        "apk_path": apk_path,
        "so_path": so_path,
        "jni_issues": len(jni_findings),
        "so_vulnerabilities": len(so_findings),
        "total_findings": len(all_findings),
        "findings": all_findings,
        "jni_methods_analyzed": (
            jni_findings[0].get("total_methods", 0)
            if jni_findings and isinstance(jni_findings[0], dict)
            else 0
        ),
    }

    ArtifactRegistry.register("analyze_jni_bridge_security", output)
    return output
