"""
LangGraph Agent Tools: iOS Security Analysis — iOS安全分析工具集
================================================================================
Auto-discovered by tool_registry.py

6 tools:
- scan_private_apis_static_ios: 静态私有API扫描
- assess_private_api_risk_ios: 私有API风险评估
- generate_frida_hooks_ios: Frida钩子脚本生成
- trace_runtime_behavior_ios: 运行时行为追踪分析
- audit_macho_entitlements: Mach-O Entitlements权限审计
- detect_gatekeeper_bypass: Gatekeeper绕过检测
"""

from __future__ import annotations

import json
import logging
import os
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


from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# Import blocks with fallback handling
try:
    from src.domain.mobile.ios.private_api.private_api_scanner import PrivateAPIScanner

    _HAS_PRIVATE_API_SCANNER = True
except ImportError:
    _HAS_PRIVATE_API_SCANNER = False
    logger.debug("PrivateAPIScanner not available")

try:
    from src.domain.mobile.ios.private_api.api_risk_assessor import APIRiskAssessor

    _HAS_API_RISK_ASSESSOR = True
except ImportError:
    _HAS_API_RISK_ASSESSOR = False
    logger.debug("APIRiskAssessor not available")

try:
    from src.domain.mobile.ios.dynamic.api_hooking import HookConfiguration, HookManager, HookType

    _HAS_HOOK_MANAGER = True
except ImportError:
    _HAS_HOOK_MANAGER = False
    logger.debug("HookManager not available")

try:
    from src.domain.mobile.ios.dynamic.behavior_analyzer import BehaviorAnalyzer

    _HAS_BEHAVIOR_ANALYZER = True
except ImportError:
    _HAS_BEHAVIOR_ANALYZER = False
    logger.debug("BehaviorAnalyzer not available")

try:
    from src.analyzers_unified.formats.macho.entitlements_auditor import EntitlementsAuditor

    _HAS_ENTITLEMENTS_AUDITOR = True
except ImportError:
    _HAS_ENTITLEMENTS_AUDITOR = False
    logger.debug("EntitlementsAuditor not available")

try:
    from src.analyzers_unified.formats.macho.gatekeeper_bypass_detector import (
        GatekeeperBypassDetector,
    )

    _HAS_GATEKEEPER_DETECTOR = True
except ImportError:
    _HAS_GATEKEEPER_DETECTOR = False
    logger.debug("GatekeeperBypassDetector not available")


# ============================================================================
# Pydantic Input Schemas
# ============================================================================


class PrivateAPIStaticScanInput(BaseModel):
    """静态私有API扫描输入参数"""

    binary_path: str = Field(description="二进制文件路径 (Mach-O或IPA)")
    workspace_dir: str = Field(description="工作空间目录路径")
    check_frameworks: bool = Field(default=True, description="是否检查私有framework框架")
    include_selectors: bool = Field(default=True, description="是否提取ObjC selector信息")


class PrivateAPIRiskAssessmentInput(BaseModel):
    """私有API风险评估输入参数"""

    findings: List[Dict[str, Any]] = Field(description="私有API扫描发现列表")
    workspace_dir: str = Field(description="工作空间目录路径")
    compliance_mode: str = Field(
        default="app_store", description="合规模式: app_store|enterprise|custom"
    )


class FridaHooksGenerationInput(BaseModel):
    """Frida钩子脚本生成输入参数"""

    target_apis: List[str] = Field(
        description="目标API列表 (格式: ClassName.methodName或function_name)"
    )
    ios_version: str = Field(default="17.0", description="目标iOS版本")
    workspace_dir: str = Field(description="工作空间目录路径")
    hook_type: str = Field(
        default="objc_method", description="钩子类型: objc_method|c_function|swift_method"
    )


class RuntimeBehaviorTraceInput(BaseModel):
    """运行时行为追踪输入参数"""

    trace_data: Dict[str, Any] = Field(description="追踪数据 (API调用、系统操作等)")
    workspace_dir: str = Field(description="工作空间目录路径")
    analyze_sequences: bool = Field(default=True, description="是否分析API调用序列")
    correlate_behaviors: bool = Field(default=True, description="是否进行行为关联分析")


class MachoEntitlementsAuditInput(BaseModel):
    """Mach-O Entitlements审计输入参数"""

    binary_path: str = Field(description="Mach-O二进制文件路径")
    workspace_dir: str = Field(description="工作空间目录路径")
    check_combinations: bool = Field(default=True, description="是否检查危险权限组合")
    include_app_store: bool = Field(default=True, description="是否包含App Store限制权限")


class GatekeeperBypassDetectionInput(BaseModel):
    """Gatekeeper绕过检测输入参数"""

    binary_path: str = Field(description="二进制文件或应用路径")
    workspace_dir: str = Field(description="工作空间目录路径")
    check_all_techniques: bool = Field(default=True, description="是否检查所有已知绕过技术")


# ============================================================================
# Tool Functions
# ============================================================================


@tool("scan_private_apis_static_ios", args_schema=PrivateAPIStaticScanInput)
@standardize_tool_output
def scan_private_apis_static_ios(
    binary_path: str,
    workspace_dir: str,
    check_frameworks: bool = True,
    include_selectors: bool = True,
) -> Dict[str, Any]:
    """在iOS应用二进制中扫描私有API使用 (iter52+)。

    输出: 私有API发现列表 + 风险等级 + 修复建议
    """
    try:
        if not binary_path or not os.path.exists(binary_path):
            return {
                "success": False,
                "error": f"二进制路径不存在: {binary_path}",
                "status": "error",
            }
        if not _HAS_PRIVATE_API_SCANNER:
            return {"success": False, "error": "PrivateAPIScanner 不可用", "status": "error"}

        scanner = PrivateAPIScanner()
        scan_result = scanner.scan_app(
            binary_path, check_frameworks=check_frameworks, include_selectors=include_selectors
        )

        private_apis = (
            scan_result.get("private_apis", [])
            if isinstance(scan_result, dict)
            else getattr(scan_result, "private_apis", [])
        )
        risk_distribution = (
            scan_result.get("risk_distribution", {})
            if isinstance(scan_result, dict)
            else getattr(scan_result, "risk_distribution", {})
        )
        total_found = (
            scan_result.get("total_found", 0)
            if isinstance(scan_result, dict)
            else getattr(scan_result, "total_found", 0)
        )
        critical_count = (
            scan_result.get("critical_count", 0)
            if isinstance(scan_result, dict)
            else getattr(scan_result, "critical_count", 0)
        )

        if private_apis:
            ArtifactRegistry.register(
                "scan_private_apis_static_ios",
                {
                    "private_apis": private_apis,
                    "total_found": total_found,
                    "risk_distribution": risk_distribution,
                },
            )

        return {
            "success": True,
            "status": "completed",
            "binary_path": binary_path,
            "private_apis": private_apis,
            "total_found": total_found,
            "critical_count": critical_count,
            "risk_distribution": risk_distribution,
            "summary": f"发现{total_found}个私有API，其中{critical_count}个关键级别",
        }
    except Exception as e:
        logger.exception(f"iOS私有API扫描失败: {binary_path}")
        return {"success": False, "error": str(e), "status": "error"}


@tool("assess_private_api_risk_ios", args_schema=PrivateAPIRiskAssessmentInput)
@standardize_tool_output
def assess_private_api_risk_ios(
    findings: List[Dict[str, Any]], workspace_dir: str, compliance_mode: str = "app_store"
) -> Dict[str, Any]:
    """评估iOS应用的私有API使用风险等级 (iter52+)。输出: 风险评分 + 补救建议 + 优先级排序"""
    try:
        if not findings:
            return {"success": False, "error": "发现列表为空", "status": "error"}
        if not _HAS_API_RISK_ASSESSOR:
            return {"success": False, "error": "APIRiskAssessor 不可用", "status": "error"}

        assessor = APIRiskAssessor()
        assessment_result = assessor.assess_risk(findings, compliance_mode=compliance_mode)

        risk_scores = (
            assessment_result.get("risk_scores", [])
            if isinstance(assessment_result, dict)
            else getattr(assessment_result, "risk_scores", [])
        )
        overall_risk_level = (
            assessment_result.get("overall_risk_level", "unknown")
            if isinstance(assessment_result, dict)
            else getattr(assessment_result, "overall_risk_level", "unknown")
        )
        recommendations = (
            assessment_result.get("recommendations", [])
            if isinstance(assessment_result, dict)
            else getattr(assessment_result, "recommendations", [])
        )
        rejection_probability = (
            assessment_result.get("rejection_probability", 0.0)
            if isinstance(assessment_result, dict)
            else getattr(assessment_result, "rejection_probability", 0.0)
        )

        if risk_scores:
            ArtifactRegistry.register(
                "assess_private_api_risk_ios",
                {
                    "risk_scores": risk_scores,
                    "overall_risk_level": overall_risk_level,
                    "recommendations": recommendations,
                    "rejection_probability": rejection_probability,
                },
            )

        return {
            "success": True,
            "status": "completed",
            "risk_scores": risk_scores,
            "overall_risk_level": overall_risk_level,
            "rejection_probability": rejection_probability,
            "recommendations": recommendations,
            "recommendation_count": len(recommendations),
            "summary": f"风险等级: {overall_risk_level}, 拒绝概率: {rejection_probability * 100:.1f}%",
        }
    except Exception as e:
        logger.exception("iOS私有API风险评估失败")
        return {"success": False, "error": str(e), "status": "error"}


@tool("generate_frida_hooks_ios", args_schema=FridaHooksGenerationInput)
@standardize_tool_output
def generate_frida_hooks_ios(
    target_apis: List[str],
    ios_version: str = "17.0",
    workspace_dir: str = "",
    hook_type: str = "objc_method",
) -> Dict[str, Any]:
    """为iOS目标API生成Frida钩子脚本 (iter52+)。输出: 生成的Frida脚本 + 配置JSON + 集成指南"""
    try:
        if not target_apis:
            return {"success": False, "error": "目标API列表为空", "status": "error"}
        if not _HAS_HOOK_MANAGER:
            return {"success": False, "error": "HookManager 不可用", "status": "error"}

        try:
            hook_manager = HookManager()
        except Exception as e:
            logger.warning(f"HookManager初始化失败: {e}")
            hook_manager = HookConfiguration()

        generated_hooks = []
        frida_scripts = []

        for api in target_apis:
            try:
                if hook_type == "objc_method" and hasattr(hook_manager, "add_objc_hook"):
                    hook_script = hook_manager.add_objc_hook(
                        api, capture_arguments=True, capture_return=True
                    )
                elif hook_type == "c_function" and hasattr(hook_manager, "add_c_hook"):
                    hook_script = hook_manager.add_c_hook(api, capture_arguments=True)
                elif hook_type == "swift_method" and hasattr(hook_manager, "add_swift_hook"):
                    hook_script = hook_manager.add_swift_hook(api, capture_arguments=True)
                else:
                    hook_script = f"// {hook_type} hook for {api}"

                generated_hooks.append({"api": api, "hook_type": hook_type, "status": "generated"})
                frida_scripts.append(hook_script)
            except Exception as e:
                logger.warning(f"为API {api} 生成钩子失败: {e}")
                generated_hooks.append(
                    {"api": api, "hook_type": hook_type, "status": "failed", "error": str(e)}
                )

        combined_script = "\n\n".join(frida_scripts) if frida_scripts else ""

        if frida_scripts:
            ArtifactRegistry.register(
                "generate_frida_hooks_ios",
                {
                    "frida_scripts": frida_scripts,
                    "combined_script": combined_script,
                    "hooks_count": len(generated_hooks),
                },
            )

        return {
            "success": True,
            "status": "completed",
            "ios_version": ios_version,
            "hook_type": hook_type,
            "hooks_generated": len([h for h in generated_hooks if h["status"] == "generated"]),
            "hooks_failed": len([h for h in generated_hooks if h["status"] == "failed"]),
            "generated_hooks": generated_hooks,
            "frida_script_size": len(combined_script),
            "combined_script_preview": (
                (combined_script[:500] + "...") if len(combined_script) > 500 else combined_script
            ),
            "summary": f"生成{len([h for h in generated_hooks if h['status'] == 'generated'])}/{len(target_apis)}个钩子",
        }
    except Exception as e:
        logger.exception("iOS Frida钩子生成失败")
        return {"success": False, "error": str(e), "status": "error"}


@tool("trace_runtime_behavior_ios", args_schema=RuntimeBehaviorTraceInput)
@standardize_tool_output
def trace_runtime_behavior_ios(
    trace_data: Dict[str, Any],
    workspace_dir: str,
    analyze_sequences: bool = True,
    correlate_behaviors: bool = True,
) -> Dict[str, Any]:
    """分析iOS应用运行时行为模式 (iter52+)。输出: 行为模式 + 异常标记 + 安全影响评分"""
    try:
        if not trace_data:
            return {"success": False, "error": "追踪数据为空", "status": "error"}
        if not _HAS_BEHAVIOR_ANALYZER:
            return {"success": False, "error": "BehaviorAnalyzer 不可用", "status": "error"}

        analyzer = BehaviorAnalyzer()
        behaviors = []
        sequence_patterns = []
        correlations = []

        if analyze_sequences:
            try:
                sequence_patterns = analyzer.analyze_sequences(trace_data)
            except Exception as e:
                logger.warning(f"API序列分析失败: {e}")

        if correlate_behaviors:
            try:
                correlations = analyzer.get_correlation_analysis(trace_data)
            except Exception as e:
                logger.warning(f"行为关联分析失败: {e}")

        try:
            behaviors = analyzer.get_behaviors(trace_data)
        except Exception as e:
            logger.warning(f"行为提取失败: {e}")

        behavior_risk_score = 0.0
        if behaviors:
            high_risk_count = len(
                [b for b in behaviors if getattr(b, "risk_level", "").lower() == "high"]
            )
            behavior_risk_score = min(1.0, high_risk_count / max(len(behaviors), 1))

        if behaviors or sequence_patterns or correlations:
            ArtifactRegistry.register(
                "trace_runtime_behavior_ios",
                {
                    "behaviors": behaviors,
                    "sequence_patterns": sequence_patterns,
                    "correlations": correlations,
                    "behavior_risk_score": behavior_risk_score,
                },
            )

        return {
            "success": True,
            "status": "completed",
            "behaviors_detected": len(behaviors),
            "sequence_patterns": len(sequence_patterns),
            "correlations_found": len(correlations),
            "behavior_risk_score": behavior_risk_score,
            "summary": f"检测到{len(behaviors)}个行为，{len(sequence_patterns)}个序列模式，{len(correlations)}个关联",
        }
    except Exception as e:
        logger.exception("iOS运行时行为追踪失败")
        return {"success": False, "error": str(e), "status": "error"}


@tool("audit_macho_entitlements", args_schema=MachoEntitlementsAuditInput)
@standardize_tool_output
def audit_macho_entitlements(
    binary_path: str,
    workspace_dir: str,
    check_combinations: bool = True,
    include_app_store: bool = True,
) -> Dict[str, Any]:
    """审计Mach-O二进制的Entitlements权限配置 (iter52+)。输出: 权限清单 + 风险评级 + 修复建议"""
    try:
        if not binary_path or not os.path.exists(binary_path):
            return {
                "success": False,
                "error": f"二进制路径不存在: {binary_path}",
                "status": "error",
            }
        if not _HAS_ENTITLEMENTS_AUDITOR:
            return {"success": False, "error": "EntitlementsAuditor 不可用", "status": "error"}

        auditor = EntitlementsAuditor()
        audit_result = auditor.audit(binary_path)

        entitlements = (
            audit_result.get("entitlements", [])
            if isinstance(audit_result, dict)
            else getattr(audit_result, "entitlements", [])
        )
        findings = (
            audit_result.get("findings", [])
            if isinstance(audit_result, dict)
            else getattr(audit_result, "findings", [])
        )
        risk_score = (
            audit_result.get("risk_score", 0.0)
            if isinstance(audit_result, dict)
            else getattr(audit_result, "risk_score", 0.0)
        )
        dangerous_combinations = (
            audit_result.get("dangerous_combinations", [])
            if isinstance(audit_result, dict)
            else getattr(audit_result, "dangerous_combinations", [])
        )

        critical_count = len(
            [f for f in findings if getattr(f, "severity", "").lower() == "critical"]
        )
        high_count = len([f for f in findings if getattr(f, "severity", "").lower() == "high"])

        if findings:
            ArtifactRegistry.register(
                "audit_macho_entitlements",
                {
                    "entitlements": entitlements,
                    "findings": findings,
                    "risk_score": risk_score,
                    "dangerous_combinations": dangerous_combinations,
                },
            )

        return {
            "success": True,
            "status": "completed",
            "binary_path": binary_path,
            "total_entitlements": len(entitlements),
            "findings_count": len(findings),
            "critical_count": critical_count,
            "high_count": high_count,
            "risk_score": risk_score,
            "dangerous_combinations": len(dangerous_combinations),
            "summary": f"审计发现{len(findings)}个问题，{critical_count}个关键级，风险分数: {risk_score:.1f}/10",
        }
    except Exception as e:
        logger.exception(f"Mach-O Entitlements审计失败: {binary_path}")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_gatekeeper_bypass", args_schema=GatekeeperBypassDetectionInput)
@standardize_tool_output
def detect_gatekeeper_bypass(
    binary_path: str, workspace_dir: str, check_all_techniques: bool = True
) -> Dict[str, Any]:
    """检测macOS Gatekeeper安全绕过技术 (iter52+)。输出: 检测到的绕过技术 + 风险等级 + 缓解建议"""
    try:
        if not binary_path or not os.path.exists(binary_path):
            return {"success": False, "error": f"路径不存在: {binary_path}", "status": "error"}
        if not _HAS_GATEKEEPER_DETECTOR:
            return {"success": False, "error": "GatekeeperBypassDetector 不可用", "status": "error"}

        # 从二进制文件提取字符串
        try:
            with open(binary_path, "rb") as f:
                binary_content = f.read()
            # 简单的字符串提取：读取可打印的ASCII字符序列
            strings = []
            current_string = b""
            for byte in binary_content:
                if 32 <= byte <= 126:  # 可打印ASCII字符
                    current_string += bytes([byte])
                else:
                    if len(current_string) >= 6:  # 最小字符串长度
                        strings.append(current_string.decode("ascii", errors="ignore"))
                    current_string = b""
            if len(current_string) >= 6:
                strings.append(current_string.decode("ascii", errors="ignore"))
        except Exception:
            strings = []

        detector = GatekeeperBypassDetector()
        detection_result = detector.analyze(
            strings, binary_content=binary_content if "binary_content" in locals() else None
        )

        bypass_techniques = (
            detection_result.get("techniques", [])
            if isinstance(detection_result, dict)
            else getattr(detection_result, "techniques", [])
        )
        risk_level = (
            detection_result.get("risk_level", "unknown")
            if isinstance(detection_result, dict)
            else getattr(detection_result, "risk_level", "unknown")
        )
        total_detections = (
            detection_result.get("total_detections", 0)
            if isinstance(detection_result, dict)
            else getattr(detection_result, "total_detections", 0)
        )

        critical_techniques = [
            t for t in bypass_techniques if getattr(t, "risk", "").lower() == "critical"
        ]
        high_techniques = [t for t in bypass_techniques if getattr(t, "risk", "").lower() == "high"]

        if bypass_techniques:
            ArtifactRegistry.register(
                "detect_gatekeeper_bypass",
                {
                    "bypass_techniques": bypass_techniques,
                    "risk_level": risk_level,
                    "total_detections": total_detections,
                },
            )

        return {
            "success": True,
            "status": "completed",
            "binary_path": binary_path,
            "bypass_techniques": len(bypass_techniques),
            "critical_count": len(critical_techniques),
            "high_count": len(high_techniques),
            "overall_risk_level": risk_level,
            "total_detections": total_detections,
            "summary": f"检测到{len(bypass_techniques)}种绕过技术，{len(critical_techniques)}个关键，{len(high_techniques)}个高风险",
        }
    except Exception as e:
        logger.exception(f"Gatekeeper绕过检测失败: {binary_path}")
        return {"success": False, "error": str(e), "status": "error"}
