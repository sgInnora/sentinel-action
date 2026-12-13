#!/usr/bin/env python3
"""
APK Deep Analysis and Bypass Tools (iter52 R2-21)
==================================================

5 tools for advanced APK security assessment:
  1. run_detection_bypass: Multi-type bypass framework (root/SafetyNet/SSL/emulator)
  2. deep_analyze_apk_internals: Hidden code + reflection + dynamic loading detection
  3. detect_task_hijacking: Task affinity + launch mode vulnerabilities
  4. extract_apk_strings_deep: Sensitive strings, URLs, keys, patterns
  5. analyze_enhanced_binary_v2: Native binary analysis (symbols, control flow, vuln)
"""

from __future__ import annotations

import json
import logging
import os
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# ============================================================================
# Backend Integration
# ============================================================================

try:
    from src.analyzers_unified.formats.apk.bypass.detection_bypass_framework import BypassManager

    _HAS_BYPASS_BACKEND = True
except (ImportError, SyntaxError):
    _HAS_BYPASS_BACKEND = False

try:
    from src.analyzers_unified.formats.apk.deep_analysis.apk_deep_analyzer import APKDeepAnalyzer

    _HAS_DEEP_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_DEEP_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.core.task_hijacking_detector import TaskHijackingDetector

    _HAS_TASK_HIJACKING = True
except (ImportError, SyntaxError):
    _HAS_TASK_HIJACKING = False

try:
    from src.analyzers_unified.formats.apk.core.string_extractor import StringExtractor

    _HAS_STRING_EXTRACTOR = True
except (ImportError, SyntaxError):
    _HAS_STRING_EXTRACTOR = False

try:
    from src.analyzers_unified.core.enhanced_binary_analyzer_v2 import EnhancedBinaryAnalyzerV2

    _HAS_ENHANCED_BINARY_V2 = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_V2 = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any) -> Any:
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ============================================================================
# Input Models
# ============================================================================


class BypassDetectionInput(BaseModel):
    apk_path: str = Field(..., description="Path to APK file")
    bypass_type: str = Field(
        "full",
        description="Type: full/root/safetynet/ssl_pinning/emulator",
    )


class DeepAnalyzeInput(BaseModel):
    apk_path: str = Field(..., description="Path to APK file")
    focus: str = Field(
        "all",
        description="Focus area: all/hidden_code/reflection/dynamic_loading",
    )


class TaskHijackingInput(BaseModel):
    apk_path: str = Field(..., description="Path to APK file")


class StringExtractorInput(BaseModel):
    apk_path: str = Field(..., description="Path to APK file")
    extract_type: str = Field(
        "sensitive",
        description="Type: all/urls/keys/sensitive/patterns",
    )


class BinaryAnalysisInput(BaseModel):
    binary_path: str = Field(..., description="Path to binary file")
    analysis_type: str = Field(
        "full",
        description="Type: full/vulnerabilities/symbols/control_flow",
    )


# ============================================================================
# Tool 1: run_detection_bypass
# ============================================================================


@tool("run_detection_bypass", args_schema=BypassDetectionInput)
@standardize_tool_output
def run_detection_bypass(apk_path: str, bypass_type: str = "full") -> Dict[str, Any]:
    """Analyze detection mechanisms and generate bypass strategies for APK
    protections including root detection, SafetyNet/PlayIntegrity, SSL pinning,
    and emulator detection.

    Returns:
    - Detected protection mechanisms
    - Per-mechanism bypass techniques
    - Bypass script templates (Frida/Xposed)
    - Risk assessment and success likelihood
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    result = {
        "tool": "run_detection_bypass",
        "apk_path": apk_path,
        "bypass_type": bypass_type,
        "detections": [],
        "bypass_strategies": [],
        "scripts_generated": [],
    }

    if not _HAS_BYPASS_BACKEND:
        result["note"] = "BypassManager backend unavailable — using fallback pattern matching"
        result["detections"].append(
            {
                "type": "fallback_only",
                "message": "Backend module not imported",
            }
        )
        ArtifactRegistry.register("run_detection_bypass", result)
        return result

    try:
        bypass_mgr = BypassManager()

        # Execute based on bypass_type
        if bypass_type in ("full", "root"):
            root_result = bypass_mgr.bypass_root_detection()
            result["detections"].append(
                {
                    "category": "root_detection",
                    "status": "analyzed",
                    "details": root_result,
                }
            )

        if bypass_type in ("full", "safetynet"):
            safety_result = bypass_mgr.bypass_safety_net()
            result["detections"].append(
                {
                    "category": "safetynet_playintegrity",
                    "status": "analyzed",
                    "details": safety_result,
                }
            )

        if bypass_type in ("full", "ssl_pinning"):
            ssl_result = bypass_mgr.bypass_ssl_pinning(apk_path)
            result["detections"].append(
                {
                    "category": "ssl_pinning",
                    "status": "analyzed",
                    "details": ssl_result,
                }
            )

        if bypass_type in ("full", "emulator"):
            emu_result = bypass_mgr.bypass_emulator_detection(apk_path)
            result["detections"].append(
                {
                    "category": "emulator_detection",
                    "status": "analyzed",
                    "details": emu_result,
                }
            )

        # Full scan if requested
        if bypass_type == "full":
            full_result = bypass_mgr.full_detection_scan({})
            result["full_scan_summary"] = full_result

        result["status"] = "success"

    except Exception as e:
        logger.exception("Bypass detection failed")
        result["error"] = str(e)
        result["status"] = "failed"

    ArtifactRegistry.register("run_detection_bypass", result)
    return result


# ============================================================================
# Tool 2: deep_analyze_apk_internals
# ============================================================================


@tool("deep_analyze_apk_internals", args_schema=DeepAnalyzeInput)
@standardize_tool_output
def deep_analyze_apk_internals(apk_path: str, focus: str = "all") -> Dict[str, Any]:
    """Perform deep internal APK analysis including:
    - Hidden/encrypted code detection
    - Reflection and dynamic invocation patterns
    - Dynamic code loading (ClassLoader, DexClassLoader, etc.)
    - Code injection vulnerabilities
    - Runtime behavior analysis

    Returns comprehensive internal analysis results with risk assessment.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    result = {
        "tool": "deep_analyze_apk_internals",
        "apk_path": apk_path,
        "focus": focus,
        "analysis_results": {},
    }

    if not _HAS_DEEP_ANALYZER:
        result["note"] = "APKDeepAnalyzer backend unavailable"
        result["status"] = "degraded"
        ArtifactRegistry.register("deep_analyze_apk_internals", result)
        return result

    try:
        import asyncio

        analyzer = APKDeepAnalyzer()  # No args

        # Extract dex/so/manifest from APK for analyze()
        dex_files = []
        so_files = []
        manifest_data = b""
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    if name.endswith(".dex"):
                        dex_files.append(zf.read(name))
                    elif name.endswith(".so"):
                        so_files.append(zf.read(name))
                    elif name == "AndroidManifest.xml":
                        manifest_data = zf.read(name)
        except Exception as e:
            logger.warning("APK extraction partial: %s", e)

        # APKDeepAnalyzer.analyze() is async
        try:
            asyncio.get_running_loop()
            # 已在event loop中: 用线程池跑asyncio.run
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor() as pool:
                analysis = pool.submit(
                    asyncio.run,
                    analyzer.analyze(apk_path, dex_files, so_files, manifest_data),
                ).result(timeout=120)
        except RuntimeError:
            analysis = asyncio.run(analyzer.analyze(apk_path, dex_files, so_files, manifest_data))

        if isinstance(analysis, dict):
            result["analysis_results"]["findings"] = analysis.get("findings", [])
            result["analysis_results"]["crypto_usage"] = analysis.get("crypto_usage", [])
            result["analysis_results"]["security_rating"] = str(
                analysis.get("security_rating", "unknown")
            )
            result["analysis_results"]["total_findings"] = analysis.get("total_findings", 0)
        else:
            result["analysis_results"]["raw"] = str(analysis)[:2000]

        result["status"] = "success"

    except Exception as e:
        logger.exception("Deep APK analysis failed")
        result["error"] = str(e)
        result["status"] = "failed"

    ArtifactRegistry.register("deep_analyze_apk_internals", result)
    return result


# ============================================================================
# Tool 3: detect_task_hijacking
# ============================================================================


@tool("detect_task_hijacking_deep", args_schema=TaskHijackingInput)
@standardize_tool_output
def detect_task_hijacking_deep(apk_path: str) -> Dict[str, Any]:
    """Detect task hijacking vulnerabilities by analyzing:
    - Launch modes (standard, singleTop, singleTask, singleInstance)
    - Task affinity misconfigurations
    - Exported activities without protection
    - Intent filter analysis
    - Reusable task stack risks

    Returns comprehensive task hijacking risk assessment.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    result = {
        "tool": "detect_task_hijacking",
        "apk_path": apk_path,
        "vulnerabilities": [],
        "risk_summary": {},
    }

    if not _HAS_TASK_HIJACKING:
        result["note"] = "TaskHijackingDetector backend unavailable"
        result["status"] = "degraded"
        ArtifactRegistry.register("detect_task_hijacking", result)
        return result

    try:
        detector = TaskHijackingDetector(apk_path)

        # Extract manifest XML for detect_strandhoff_vulnerabilities(manifest_xml)
        manifest_xml = ""
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                if "AndroidManifest.xml" in zf.namelist():
                    manifest_xml = zf.read("AndroidManifest.xml").decode("utf-8", errors="replace")
        except Exception:
            pass
        if not manifest_xml:
            manifest_xml = "<manifest/>"  # Fallback

        # Main detection — StrandHogg 1.0/2.0 + related vulnerabilities
        vulns = detector.detect_strandhoff_vulnerabilities(manifest_xml)
        result["vulnerabilities"] = vulns if isinstance(vulns, list) else [vulns]

        # Full detection report (includes launch modes, task affinity, risk)
        report = detector.get_detection_report()
        if isinstance(report, dict):
            result["launch_modes"] = report.get("launch_modes", [])
            result["task_affinity_risks"] = report.get("task_affinity_risks", [])
            result["risk_summary"] = report.get("risk_summary", {})
        else:
            result["report"] = str(report)

        result["status"] = "success"

    except Exception as e:
        logger.exception("Task hijacking detection failed")
        result["error"] = str(e)
        result["status"] = "failed"

    ArtifactRegistry.register("detect_task_hijacking", result)
    return result


# ============================================================================
# Tool 4: extract_apk_strings_deep
# ============================================================================


@tool("extract_apk_strings_deep", args_schema=StringExtractorInput)
@standardize_tool_output
def extract_apk_strings_deep(apk_path: str, extract_type: str = "sensitive") -> Dict[str, Any]:
    """Extract and analyze strings from APK with categorization:
    - All strings (comprehensive dump)
    - URLs and endpoints
    - API keys, tokens, credentials
    - Sensitive patterns (passwords, PII, etc.)
    - Behavioral patterns (hardcoded commands, commands)

    Returns categorized string findings with context and risk assessment.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    result = {
        "tool": "extract_apk_strings_deep",
        "apk_path": apk_path,
        "extract_type": extract_type,
        "strings_found": {},
        "total_count": 0,
    }

    if not _HAS_STRING_EXTRACTOR:
        result["note"] = "StringExtractor backend unavailable"
        result["status"] = "degraded"
        ArtifactRegistry.register("extract_apk_strings_deep", result)
        return result

    try:
        extractor = StringExtractor()
        extractor.extract_from_apk(apk_path)

        # Extract based on type
        if extract_type in ("all", "sensitive"):
            sensitive = extractor.extract_sensitive()
            result["strings_found"]["sensitive"] = (
                sensitive if isinstance(sensitive, list) else [sensitive]
            )

        if extract_type in ("all", "urls"):
            urls = extractor.extract_urls()
            result["strings_found"]["urls"] = urls if isinstance(urls, list) else [urls]

        if extract_type in ("all", "keys"):
            keys = extractor.extract_keys()
            result["strings_found"]["keys"] = keys if isinstance(keys, list) else [keys]

        if extract_type in ("all", "patterns"):
            patterns = extractor.analyze_patterns()
            result["strings_found"]["patterns"] = (
                patterns if isinstance(patterns, list) else [patterns]
            )

        # Full extraction
        if extract_type == "all":
            all_strings = extractor.extract_all()
            result["strings_found"]["all_strings_count"] = (
                len(all_strings) if isinstance(all_strings, list) else 1
            )

        # Count totals
        for category, items in result["strings_found"].items():
            if isinstance(items, list):
                result["total_count"] += len(items)

        result["status"] = "success"

    except Exception as e:
        logger.exception("String extraction failed")
        result["error"] = str(e)
        result["status"] = "failed"

    ArtifactRegistry.register("extract_apk_strings_deep", result)
    return result


# ============================================================================
# Tool 5: analyze_enhanced_binary_v2
# ============================================================================


@tool("analyze_enhanced_binary_v2", args_schema=BinaryAnalysisInput)
@standardize_tool_output
def analyze_enhanced_binary_v2(
    binary_path: str,
    analysis_type: str = "full",
) -> Dict[str, Any]:
    """Perform enhanced binary analysis on native libraries (.so, ELF, PE, Mach-O)
    including:
    - Vulnerability detection (buffer overflow, format strings, etc.)
    - Symbol extraction and recovery
    - Control flow analysis
    - Instruction analysis
    - Code quality assessment

    Returns comprehensive binary security analysis.
    """
    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"Binary not found: {binary_path}"}

    result = {
        "tool": "analyze_enhanced_binary_v2",
        "binary_path": binary_path,
        "analysis_type": analysis_type,
        "analysis_results": {},
    }

    if not _HAS_ENHANCED_BINARY_V2:
        result["note"] = "EnhancedBinaryAnalyzerV2 backend unavailable"
        result["status"] = "degraded"
        ArtifactRegistry.register("analyze_enhanced_binary_v2", result)
        return result

    try:
        # Read binary file as bytes for validation
        binary_data = Path(binary_path).read_bytes()

        if len(binary_data) < 64:
            result["error"] = "Binary file too small (<64 bytes)"
            ArtifactRegistry.register("analyze_enhanced_binary_v2", result)
            return result

        analyzer = EnhancedBinaryAnalyzerV2()

        # analyze() 是唯一的公共分析方法, 内部包含漏洞检测/符号提取/控制流等
        options = {"analysis_type": analysis_type}
        full_result = analyzer.analyze(binary_path, options=options)

        # 从 AnalysisResult 提取各维度数据
        if hasattr(full_result, "to_dict"):
            full_data = full_result.to_dict()
        elif isinstance(full_result, dict):
            full_data = full_result
        else:
            full_data = {"raw": str(full_result)[:2000]}

        if analysis_type in ("full", "vulnerabilities"):
            result["analysis_results"]["vulnerabilities"] = full_data.get(
                "findings", full_data.get("vulnerabilities", [])
            )

        if analysis_type in ("full", "symbols"):
            result["analysis_results"]["symbols"] = full_data.get(
                "symbols", full_data.get("imports", {})
            )

        if analysis_type in ("full", "control_flow"):
            result["analysis_results"]["control_flow"] = full_data.get(
                "control_flow", full_data.get("cfg", {})
            )

        if analysis_type == "full":
            result["analysis_results"]["full_analysis"] = full_data

        result["status"] = "success"

    except Exception as e:
        logger.exception("Binary analysis failed")
        result["error"] = str(e)
        result["status"] = "failed"

    ArtifactRegistry.register("analyze_enhanced_binary_v2", result)
    return result
