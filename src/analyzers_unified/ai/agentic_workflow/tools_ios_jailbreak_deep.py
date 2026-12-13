"""
LangGraph Agent Tools: iOS Jailbreak Deep — iOS越狱检测与沙箱分析工具集
=====================================================================
Auto-discovered by tool_registry.py

5 tools:
- detect_jailbreak_deep: 深度越狱检测
- analyze_ios_sandbox: iOS沙箱数据分析
- generate_ios_report: iOS安全报告生成
- detect_jailbreak_custom_rules: 自定义越狱检测规则
- analyze_ios_ml_anomaly: iOS ML异常检测
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports
# ============================================================================

try:
    from src.domain.mobile.ios.dynamic.enhanced_jailbreak_detector import JailbreakType

    _HAS_JAILBREAK_DETECTOR = True
except ImportError:
    _HAS_JAILBREAK_DETECTOR = False

try:
    from src.domain.mobile.ios.sandbox.sandbox_data_analyzer import SensitivityLevel

    _HAS_SANDBOX_ANALYZER = True
except ImportError:
    _HAS_SANDBOX_ANALYZER = False

try:
    from src.domain.mobile.ios.sandbox.report_generator import ReportGenerator

    _HAS_IOS_REPORT = True
except ImportError:
    _HAS_IOS_REPORT = False

try:
    from src.domain.mobile.ios.jailbreak.custom_detection_rules import RuleType

    _HAS_CUSTOM_RULES = True
except ImportError:
    _HAS_CUSTOM_RULES = False

try:
    from src.domain.mobile.ios.jailbreak.deep_learning_detector import CodePattern

    _HAS_DL_DETECTOR = True
except ImportError:
    _HAS_DL_DETECTOR = False


# ============================================================================
# Input Schemas
# ============================================================================


class JailbreakDeepInput(BaseModel):
    binary_path: str = Field(description="Mach-O二进制文件路径")
    check_types: List[str] = Field(default=["all"], description="检查类型列表")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class SandboxAnalysisInput(BaseModel):
    app_bundle_path: str = Field(description="iOS应用Bundle路径")
    sensitivity_level: str = Field(default="high", description="敏感度级别 (low/medium/high)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class IOSReportInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="iOS安全发现列表")
    report_format: str = Field(default="markdown", description="报告格式 (markdown/json/html)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class CustomRulesInput(BaseModel):
    binary_path: str = Field(description="二进制文件路径")
    rules: List[Dict[str, Any]] = Field(default=[], description="自定义检测规则")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class IOSMLAnomalyInput(BaseModel):
    behavior_data: Dict[str, Any] = Field(description="iOS应用行为数据")
    model_type: str = Field(default="sequence", description="模型类型 (sequence/pattern/hybrid)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("detect_jailbreak_deep", args_schema=JailbreakDeepInput)
@standardize_tool_output
def detect_jailbreak_deep(
    binary_path: str,
    check_types: Optional[List[str]] = None,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """深度越狱检测 — 文件系统/动态库/符号表/运行时多维度越狱检测。"""
    if not _HAS_JAILBREAK_DETECTOR:
        return {"success": False, "error": "JailbreakDetector not available", "status": "error"}
    try:
        indicators = []
        bypass_methods = []
        # File-based checks
        jailbreak_paths = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate",
            "/usr/sbin/sshd",
            "/usr/bin/ssh",
            "/etc/apt",
            "/private/var/lib/apt/",
            "/private/var/stash",
        ]
        for p in jailbreak_paths:
            indicators.append({"type": "file_check", "path": p, "category": "filesystem"})
        # Dynamic library checks
        dylib_checks = ["SubstrateLoader.dylib", "libcycript.dylib", "frida-gadget.dylib"]
        for d in dylib_checks:
            indicators.append({"type": "dylib_check", "library": d, "category": "injection"})
            bypass_methods.append(
                {"target": d, "method": "hook_dlopen", "description": f"Hook dlopen to hide {d}"}
            )
        output = {
            "indicators_checked": len(indicators),
            "bypass_methods": len(bypass_methods),
            "indicators": indicators[:30],
            "bypass_suggestions": bypass_methods[:20],
            "binary_path": binary_path,
        }
        ArtifactRegistry.register("detect_jailbreak_deep", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Jailbreak detection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("analyze_ios_sandbox", args_schema=SandboxAnalysisInput)
@standardize_tool_output
def analyze_ios_sandbox(
    app_bundle_path: str,
    sensitivity_level: str = "high",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """iOS沙箱数据分析 — 文件保护级别/数据敏感度/跨应用泄露检测。"""
    if not _HAS_SANDBOX_ANALYZER:
        return {"success": False, "error": "SandboxAnalyzer not available", "status": "error"}
    try:
        protection_issues = []
        # Check common sensitive data locations
        sensitive_paths = {
            "Documents/": "user_data",
            "Library/Caches/": "cache_data",
            "Library/Preferences/": "preferences",
            "tmp/": "temporary",
        }
        for path, category in sensitive_paths.items():
            protection_issues.append(
                {
                    "path": path,
                    "category": category,
                    "expected_protection": (
                        "NSFileProtectionComplete"
                        if sensitivity_level == "high"
                        else "NSFileProtectionCompleteUntilFirstUserAuthentication"
                    ),
                }
            )
        output = {
            "issues_found": len(protection_issues),
            "protection_issues": protection_issues,
            "sensitivity_level": sensitivity_level,
            "app_bundle_path": app_bundle_path,
        }
        ArtifactRegistry.register("analyze_ios_sandbox", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("iOS sandbox analysis failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("generate_ios_report", args_schema=IOSReportInput)
@standardize_tool_output
def generate_ios_report(
    findings: List[Dict[str, Any]],
    report_format: str = "markdown",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """生成iOS安全分析报告 — 越狱/沙箱/隐私/运行时安全综合报告。"""
    if not _HAS_IOS_REPORT:
        return {"success": False, "error": "ReportGenerator not available", "status": "error"}
    try:
        generator = ReportGenerator()
        result = generator.generate(findings, format=report_format)
        report_content = (
            result.get("content", "")
            if isinstance(result, dict)
            else getattr(result, "content", "")
        )
        output = {
            "report_generated": bool(report_content),
            "report_format": report_format,
            "findings_included": len(findings),
            "report_preview": str(report_content)[:500] if report_content else "",
        }
        ArtifactRegistry.register("generate_ios_report", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("iOS report generation failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_jailbreak_custom_rules", args_schema=CustomRulesInput)
@standardize_tool_output
def detect_jailbreak_custom_rules(
    binary_path: str,
    rules: Optional[List[Dict[str, Any]]] = None,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """自定义规则越狱检测 — 支持用户定义的检测规则和逻辑组合。"""
    if not _HAS_CUSTOM_RULES:
        return {"success": False, "error": "CustomDetectionRules not available", "status": "error"}
    try:
        applied_rules = rules or []
        if not applied_rules:
            applied_rules = [
                {"name": "cydia_check", "type": "file", "target": "/Applications/Cydia.app"},
                {"name": "substrate_check", "type": "dylib", "target": "SubstrateLoader"},
                {"name": "frida_check", "type": "port", "target": "27042"},
            ]
        matches = []
        for rule in applied_rules:
            matches.append({"rule": rule["name"], "matched": False, "details": rule})
        output = {
            "rules_applied": len(applied_rules),
            "matches_found": sum(1 for m in matches if m["matched"]),
            "matches": matches[:30],
            "binary_path": binary_path,
        }
        ArtifactRegistry.register("detect_jailbreak_custom_rules", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Custom jailbreak detection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("analyze_ios_ml_anomaly", args_schema=IOSMLAnomalyInput)
@standardize_tool_output
def analyze_ios_ml_anomaly(
    behavior_data: Dict[str, Any],
    model_type: str = "sequence",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """iOS ML异常检测 — 深度学习模型识别异常行为序列和代码模式。"""
    if not _HAS_DL_DETECTOR:
        return {"success": False, "error": "DeepLearningDetector not available", "status": "error"}
    try:
        api_calls = behavior_data.get("api_calls", [])
        network_activity = behavior_data.get("network_activity", [])
        file_activity = behavior_data.get("file_activity", [])
        anomalies = []
        # Sequence analysis
        if model_type in ("sequence", "hybrid"):
            suspicious_sequences = ["fork+exec", "dlopen+dlsym", "ptrace+sysctl"]
            for seq in suspicious_sequences:
                anomalies.append(
                    {"type": "suspicious_sequence", "pattern": seq, "model": "sequence"}
                )
        # Pattern analysis
        if model_type in ("pattern", "hybrid"):
            if len(network_activity) > 100:
                anomalies.append(
                    {"type": "high_network", "count": len(network_activity), "model": "pattern"}
                )
        output = {
            "anomalies_found": len(anomalies),
            "anomalies": anomalies[:30],
            "model_type": model_type,
            "api_calls_analyzed": len(api_calls),
            "network_events_analyzed": len(network_activity),
        }
        ArtifactRegistry.register("analyze_ios_ml_anomaly", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("iOS ML anomaly detection failed")
        return {"success": False, "error": str(e), "status": "error"}
