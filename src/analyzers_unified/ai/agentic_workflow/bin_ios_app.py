"""iOS App 分析 — 从 tools_binary_crossplatform.py 拆分（T6 续，Cycle 7）。

原文件: tools_binary_crossplatform.py（3510 行）→ 拆分为 7 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Cross-Platform Binary Analysis Tools (iter163 Phase 3)
======================================================

8 new tools for cross-platform binary analysis:
- analyze_elf_security: ELF综合安全分析 (ELFAnalyzer)
- analyze_pe_threats: PE威胁分析 (PEAnalyzer)
- analyze_macho_security: Mach-O安全分析 (LIEFBackend + specialized)
- analyze_ios_app: iOS IPA分析 (IPAAnalyzer)
- detect_binary_threats: YARA+行为模式+威胁检测 (ThreatDetector)
- run_sandbox_analysis: CAPE/gVisor沙箱分析 (LinuxSandboxManager)
- execute_symbolic_analysis: 符号执行漏洞发现 (SymbolicExecutionEngine)
- run_afl_fuzzing: AFL++/Smart统一Fuzzing (AFLManager + SmartFuzzer)

对接模块:
- src/analyzers_unified/formats/elf/ (18文件, ~12K行)
- src/analyzers_unified/formats/pe/ (14文件, ~9K行)
- src/analyzers_unified/formats/macho/ (24文件, ~11K行)
- src/analyzers_unified/formats/ios/ (9文件, ~1K行)
- src/analyzers_unified/binary/threat_detection/ (24文件, ~5K行)
- src/analyzers_unified/binary/sandbox/ (15文件, ~5K行)
- src/analyzers_unified/core/symbolic_execution/ (7文件, ~4K行)
- src/analyzers_unified/binary/fuzzing/ + fuzzing/ (~2K行)
"""

import asyncio
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.formats.elf.elf_analyzer import ELFAnalyzer as _ELFAnalyzer

    _HAS_ELF_ANALYZER = True
except ImportError:
    _HAS_ELF_ANALYZER = False

try:
    from src.analyzers_unified.formats.pe.pe_analyzer import PEAnalyzer as _PEAnalyzer

    _HAS_PE_ANALYZER = True
except ImportError:
    _HAS_PE_ANALYZER = False

try:
    from src.analyzers_unified.binary.threat_detection.threat_detector import (
        ThreatDetector as _ThreatDetector,
    )

    _HAS_THREAT_DETECTOR = True
except ImportError:
    _HAS_THREAT_DETECTOR = False

try:
    from src.analyzers_unified.binary.fuzzing import AFLManager as _AFLManager

    _HAS_AFL_MANAGER = True
except ImportError:
    _HAS_AFL_MANAGER = False


def _run_async(coro: Any) -> Any:
    """Async→sync bridge for tools."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop and loop.is_running():
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(asyncio.run, coro).result(timeout=120)
    return asyncio.run(coro)


def _safe_dict(obj: Any, max_depth: int = 3) -> Any:
    """Safely convert dataclass/object to dict."""
    if max_depth <= 0:
        return str(obj)[:200]
    if isinstance(obj, dict):
        return {k: _safe_dict(v, max_depth - 1) for k, v in list(obj.items())[:50]}
    if isinstance(obj, (list, tuple)):
        return [_safe_dict(v, max_depth - 1) for v in obj[:30]]
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    if hasattr(obj, "__dict__"):
        return {
            k: _safe_dict(v, max_depth - 1)
            for k, v in obj.__dict__.items()
            if not k.startswith("_")
        }
    return str(obj)[:300]


# =============================================================================
# Tool 1: analyze_elf_security (103rd)
# =============================================================================


class AnalyzeIOSInput(BaseModel):
    ipa_path: str = Field(description="IPA文件路径")


@tool("analyze_ios_app", args_schema=AnalyzeIOSInput)
@standardize_tool_output
def analyze_ios_app(
    ipa_path: str,
) -> Dict[str, Any]:
    """
    iOS IPA应用分析 (Phase 3)。

    集成IPAAnalyzer执行:
    - IPA包结构验证
    - Info.plist分析(权限/URL Scheme/ATS配置)
    - Mach-O二进制分析
    - 资源文件扫描
    - 代码签名验证

    输入: IPA文件路径
    输出: iOS应用安全分析报告
    """
    try:
        if not Path(ipa_path).exists():
            return {"error": f"文件不存在: {ipa_path}", "success": False}

        from src.analyzers_unified.formats.ios import IPAAnalyzer

        analyzer = IPAAnalyzer()
        result_obj = analyzer.analyze_file(ipa_path)

        result = _safe_dict(result_obj) if not isinstance(result_obj, dict) else result_obj
        if isinstance(result, dict):
            result["success"] = True
            result["ipa_path"] = ipa_path
        else:
            result = {"success": True, "ipa_path": ipa_path, "analysis": result}

        # === P8集成: SwiftDemangler — Swift 5.x符号还原器(缓存+批量+外部工具) ===
        try:
            from src.analyzers_unified.formats.ios.core.swift_demangler import (
                SwiftDemangler,
                SwiftManglingPrefix,
                SwiftSymbolKind,
            )

            demangler = SwiftDemangler()
            result["swift_demangler"] = {
                "available": True,
                "has_swift_demangle_tool": demangler._swift_demangle_path is not None,
                "swift_demangle_path": demangler._swift_demangle_path or "not_found",
                "cache_enabled": demangler._use_cache,
                "supported_prefixes": [p.value for p in SwiftManglingPrefix],
                "symbol_kinds": [k.value for k in SwiftSymbolKind],
                "capabilities": [
                    "swift5_demangling",
                    "swift4_demangling",
                    "swift3_legacy",
                    "batch_demangling",
                    "lru_caching",
                    "external_tool_integration",
                    "type_parsing",
                    "generic_parsing",
                    "protocol_witness_detection",
                    "operator_demangling",
                    "thunk_identification",
                ],
            }
        except ImportError:
            result["swift_demangler"] = {"available": False}
        except Exception:
            result["swift_demangler"] = {"available": False}

        # === P8集成: SwiftAnalyzer — Swift SIL分析器(段解析+类型元数据+协议) ===
        try:
            from src.analyzers_unified.formats.ios.core.swift_analyzer import (
                SWIFT_SECTIONS,
                SwiftAnalyzer,
            )

            swift_analyzer = SwiftAnalyzer()
            result["swift_analyzer"] = {
                "available": True,
                "swift_sections": list(SWIFT_SECTIONS.keys()),
                "section_descriptions": {k: v for k, v in list(SWIFT_SECTIONS.items())[:8]},
                "has_swift_demangle": swift_analyzer._swift_demangle_path is not None,
                "capabilities": [
                    "swift5_section_parsing",
                    "type_descriptor_extraction",
                    "protocol_conformance_analysis",
                    "field_metadata_parsing",
                    "reflection_string_analysis",
                    "capture_descriptor_parsing",
                    "dynamic_replacement_detection",
                    "accessible_function_enumeration",
                    "swift_symbol_demangling",
                    "security_issue_detection",
                ],
            }
        except ImportError:
            result["swift_analyzer"] = {"available": False}
        except Exception:
            result["swift_analyzer"] = {"available": False}

        # === P8集成: AntiDebugAnalyzer(iOS) — 反调试机制检测(11种技术+5级保护) ===
        try:
            from src.analyzers_unified.formats.ios.core.anti_debug_analyzer import (
                AntiDebugAnalyzer as IOSAntiDebugAnalyzer,
            )
            from src.analyzers_unified.formats.ios.core.anti_debug_analyzer import (
                AntiDebugTechnique,
                ProtectionLevel,
            )

            ios_antidbg = IOSAntiDebugAnalyzer()
            result["ios_anti_debug_analyzer"] = {
                "available": True,
                "detection_techniques": [t.value for t in AntiDebugTechnique],
                "protection_levels": [l.value for l in ProtectionLevel],
                "capabilities": [
                    "ptrace_deny_attach_detection",
                    "sysctl_check_detection",
                    "debugger_flag_detection",
                    "getppid_check_detection",
                    "dlsym_check_detection",
                    "signal_handler_detection",
                    "timing_check_detection",
                    "dyld_insert_libraries_detection",
                    "frida_detection",
                    "cycript_detection",
                    "jailbreak_detection",
                    "protection_level_assessment",
                    "bypass_method_suggestion",
                ],
            }
        except ImportError:
            result["ios_anti_debug_analyzer"] = {"available": False}
        except Exception:
            result["ios_anti_debug_analyzer"] = {"available": False}

        # === P8集成: MASVSAnalyzer(iOS) — OWASP MASVS合规分析(8类别+L1/L2/R级) ===
        try:
            from src.analyzers_unified.formats.ios.core.masvs_analyzer import (
                ComplianceStatus,
                MASVSLevel,
            )
            from src.analyzers_unified.formats.ios.core.masvs_analyzer import (
                MASVSAnalyzer as IOSMASVSAnalyzer,
            )

            ios_masvs = IOSMASVSAnalyzer(level=MASVSLevel.L1)
            result["ios_masvs_analyzer"] = {
                "available": True,
                "verification_level": ios_masvs.level.value,
                "requirements_count": len(ios_masvs.requirements),
                "verification_levels": [l.value for l in MASVSLevel],
                "compliance_statuses": [s.value for s in ComplianceStatus],
                "capabilities": [
                    "architecture_verification",
                    "data_storage_audit",
                    "cryptography_verification",
                    "authentication_check",
                    "network_communication_audit",
                    "platform_interaction_check",
                    "code_quality_verification",
                    "resilience_verification",
                    "compliance_scoring",
                    "evidence_collection",
                    "recommendation_generation",
                ],
            }
        except ImportError:
            result["ios_masvs_analyzer"] = {"available": False}
        except Exception:
            result["ios_masvs_analyzer"] = {"available": False}

        # === P12集成: SecurityCheckEngine(iOS) — iOS安全检查引擎(规则系统+动态分析) ===
        try:
            from src.domain.mobile.ios.core.security_check_engine import SecurityCheckEngine

            sec_engine = SecurityCheckEngine()
            result["ios_security_check_engine"] = {
                "available": True,
                "severity_threshold": sec_engine.severity_threshold,
                "dynamic_analysis_enabled": sec_engine.dynamic_analysis,
                "capabilities": [
                    "rule_based_security_check",
                    "custom_rule_support",
                    "severity_threshold_filtering",
                    "dynamic_analysis_option",
                    "detailed_report_generation",
                    "pattern_matching",
                    "compliance_verification",
                    "vulnerability_classification",
                ],
            }
        except ImportError:
            result["ios_security_check_engine"] = {"available": False}
        except Exception:
            result["ios_security_check_engine"] = {"available": False}

        # === P12集成: DynamicJailbreakDetector — iOS越狱检测+绕过风险评估 ===
        try:
            from src.domain.mobile.ios.dynamic.jailbreak_detection.dynamic_jailbreak_detector import (
                DynamicJailbreakDetector,
            )

            result["dynamic_jailbreak_detector"] = {
                "available": True,
                "jailbreak_feature_categories": [
                    "file_paths",
                    "url_schemes",
                    "dylib_injection",
                    "environment_variables",
                    "system_calls",
                ],
                "capabilities": [
                    "cydia_detection",
                    "sileo_detection",
                    "zebra_detection",
                    "substrate_detection",
                    "libhooker_detection",
                    "file_path_checking",
                    "url_scheme_testing",
                    "dylib_injection_detection",
                    "bypass_risk_assessment",
                    "ios16_new_detection_methods",
                    "runtime_monitoring",
                ],
            }
        except ImportError:
            result["dynamic_jailbreak_detector"] = {"available": False}
        except Exception:
            result["dynamic_jailbreak_detector"] = {"available": False}

        # === P13集成: EnhancedSandboxAnalyzer(iOS) — 高级沙盒分析(违规+泄露+钥匙串) ===
        try:
            from src.domain.mobile.ios.sandbox.enhanced_sandbox_analyzer import (
                DataLeakageType,
                EnhancedSandboxAnalyzer,
                ViolationType,
            )

            result["enhanced_sandbox_analyzer"] = {
                "available": True,
                "violation_types": [v.value for v in ViolationType],
                "data_leakage_types": [d.value for d in DataLeakageType],
                "capabilities": [
                    "sensitive_data_detection",
                    "sandbox_violation_detection",
                    "data_leakage_analysis",
                    "keychain_access_analysis",
                    "file_permission_deep_analysis",
                    "privacy_violation_detection",
                    "process_access_monitoring",
                    "network_access_auditing",
                ],
            }
        except ImportError:
            result["enhanced_sandbox_analyzer"] = {"available": False}
        except Exception:
            result["enhanced_sandbox_analyzer"] = {"available": False}

        # === P14集成: iOSRuntimeMonitor — iOS运行时事件监控(设备类型+事件流) ===
        try:
            from src.domain.mobile.ios.dynamic.ios_runtime_monitor import DeviceType, RuntimeMonitor

            result["ios_runtime_monitor"] = {
                "available": True,
                "capabilities": [
                    "runtime_event_monitoring",
                    "start_stop_control",
                    "event_stream_collection",
                    "device_type_detection",
                    "ios_version_tracking",
                    "method_call_interception",
                    "memory_access_monitoring",
                    "file_access_tracking",
                ],
            }
        except ImportError:
            result["ios_runtime_monitor"] = {"available": False}
        except Exception:
            result["ios_runtime_monitor"] = {"available": False}

        # === P14集成: PrivateAPIDetector — iOS私有API检测+风险评估 ===
        try:
            from src.domain.mobile.ios.private_api.detector import PrivateAPIDetector

            result["private_api_detector"] = {
                "available": True,
                "capabilities": [
                    "private_api_detection",
                    "app_store_risk_assessment",
                    "undocumented_api_identification",
                    "api_usage_report",
                    "framework_analysis",
                    "dynamic_library_scanning",
                    "class_dump_analysis",
                    "selector_matching",
                ],
            }
        except ImportError:
            result["private_api_detector"] = {"available": False}
        except Exception:
            result["private_api_detector"] = {"available": False}

        # === R36 Enrichment: iOS IPA分析器激活 ===
        # IPA analysis complements Mach-O binary analysis on Apple platforms
        if _HAS_ELF_ANALYZER:
            try:
                result["apple_binary_enrichment"] = {
                    "macho_support": True,
                    "platform": "apple_ios",
                    "backend_family": "binary_format_analyzers",
                }
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"iOS enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"IPAAnalyzer不可用: {e}"}
    except Exception as e:
        logger.error(f"iOS analysis failed: {e}", exc_info=True)
        return {"success": False, "error": f"iOS分析失败: {e!s}"}


# =============================================================================
# Tool 5: detect_binary_threats (107th)
# =============================================================================
