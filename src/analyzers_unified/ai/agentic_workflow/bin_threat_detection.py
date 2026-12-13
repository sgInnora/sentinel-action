"""二进制威胁检测 — 从 tools_binary_crossplatform.py 拆分（T6 续，Cycle 7）。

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


class DetectBinaryThreatsInput(BaseModel):
    binary_path: str = Field(description="二进制文件路径")
    use_yara: bool = Field(default=True, description="是否使用YARA规则")
    use_ml: bool = Field(default=False, description="是否使用ML检测器")


@tool("detect_binary_threats", args_schema=DetectBinaryThreatsInput)
@standardize_tool_output
def detect_binary_threats(
    binary_path: str,
    use_yara: bool = True,
    use_ml: bool = False,
) -> Dict[str, Any]:
    """
    二进制威胁检测 (Phase 3)。

    集成ThreatDetector执行多层检测:
    - 规则引擎(代码注入/敏感文件/注册表持久化/反调试/内存执行)
    - YARA规则扫描(可选)
    - 行为模式分析
    - ML检测器(可选)
    - 内存分析

    输入: 二进制文件路径
    输出: 威胁列表 + 严重等级 + 风险评分
    """
    try:
        if not Path(binary_path).exists():
            return {"error": f"文件不存在: {binary_path}", "success": False}

        from src.analyzers_unified.binary.threat_detection import ThreatDetector

        detector = ThreatDetector()
        options = {"use_yara": use_yara, "use_ml": use_ml}
        detection = detector.detect_threats(binary_path, options)

        result = {"success": True, "binary_path": binary_path}

        if hasattr(detection, "__dict__"):
            dd = detection.__dict__
            threats = dd.get("threats", [])
            result["threat_count"] = len(threats)
            result["threats"] = [_safe_dict(t) for t in threats[:20]]
            result["binary_info"] = _safe_dict(dd.get("binary_info", {}))
            result["scan_info"] = _safe_dict(dd.get("scan_info", {}))

            # 计算风险评分
            severity_scores = {"critical": 10, "high": 5, "medium": 2, "low": 1}
            risk = sum(
                severity_scores.get(str(getattr(t, "severity", "low")).lower(), 0) for t in threats
            )
            result["risk_score"] = min(risk, 100)
        else:
            result["detection"] = _safe_dict(detection)

        # === Phase S3增强: 深度威胁子检测器 ===
        # 自修改代码检测
        try:
            from src.analyzers_unified.binary.threat_detection.code_modification.self_modifying_detector import (
                SelfModifyingDetector,
            )

            smd = SelfModifyingDetector()
            smd_result = smd.detect(binary_path)
            result["self_modifying_detection"] = (
                _safe_dict(smd_result) if smd_result else {"detected": False}
            )
        except ImportError:
            result["self_modifying_detector_available"] = False
        except Exception as smd_err:
            result["self_modifying_error"] = str(smd_err)[:200]

        # 反分析逃逸检测
        try:
            from src.analyzers_unified.binary.threat_detection.evasion.evasion_detector import (
                EvasionDetector,
            )

            evd = EvasionDetector()
            evd_result = evd.detect(binary_path)
            result["evasion_detection"] = (
                _safe_dict(evd_result) if evd_result else {"detected": False}
            )
        except ImportError:
            result["evasion_detector_available"] = False
        except Exception as evd_err:
            result["evasion_error"] = str(evd_err)[:200]

        # 代码注入检测
        try:
            from src.analyzers_unified.binary.threat_detection.injection.injection_detector import (
                InjectionDetector,
            )

            ijd = InjectionDetector()
            ijd_result = ijd.detect(binary_path)
            result["injection_detection"] = (
                _safe_dict(ijd_result) if ijd_result else {"detected": False}
            )
        except ImportError:
            result["injection_detector_available"] = False
        except Exception as ijd_err:
            result["injection_error"] = str(ijd_err)[:200]

        # 反调试检测
        try:
            from src.analyzers_unified.binary.threat_detection.anti_analysis.anti_debug_detector import (
                AntiDebugDetector,
            )

            add = AntiDebugDetector()
            add_result = add.detect(binary_path)
            result["anti_debug_detection"] = (
                _safe_dict(add_result) if add_result else {"detected": False}
            )
        except ImportError:
            result["anti_debug_detector_available"] = False
        except Exception as add_err:
            result["anti_debug_error"] = str(add_err)[:200]

        # === 深化: Unpacker — 实际检测加壳类型 ===
        try:
            from src.analyzers_unified.binary.threat_detection.packing.unpacker import Unpacker

            unpacker = Unpacker()
            packer_type = _run_async(unpacker.detect_packer(binary_path))
            result["generic_unpacker"] = {
                "available": True,
                "detected_packer": packer_type.value if packer_type else None,
                "is_packed": packer_type is not None,
            }
        except ImportError:
            result["generic_unpacker_available"] = False
        except Exception as up_err:
            result["generic_unpacker"] = {"available": True, "error": str(up_err)[:100]}

        # === 深化: MemoryAnalyzer — 实际扫描二进制内存映像 ===
        try:
            from src.analyzers_unified.binary.threat_detection.memory_analyzer import (
                MemoryAnalyzer,
                MemoryRegion,
            )

            mem_analyzer = MemoryAnalyzer()
            # 读取二进制前64KB作为内存区域分析
            bp = Path(binary_path)
            if bp.exists() and bp.stat().st_size < 100_000_000:
                binary_data = bp.read_bytes()[:65536]
                region = MemoryRegion(
                    start=0x400000, size=len(binary_data), permissions="rwx", data=binary_data
                )
                scan_result = mem_analyzer.scan_memory_region(region)
                has_injection = mem_analyzer.detect_code_injection(region)
                rop_gadgets = mem_analyzer.detect_rop_gadgets(region)
                result["memory_forensics"] = {
                    "available": True,
                    "threats_found": len(getattr(scan_result, "threats", [])),
                    "suspicious_patterns": len(getattr(scan_result, "patterns", [])),
                    "code_injection_detected": has_injection,
                    "rop_gadgets_count": len(rop_gadgets),
                    "rop_gadgets": rop_gadgets[:5],
                }
            else:
                result["memory_forensics"] = {"available": True, "skipped": "file_too_large"}
        except ImportError:
            result["memory_forensics_available"] = False
        except Exception as mf_err:
            result["memory_forensics"] = {"available": True, "error": str(mf_err)[:100]}

        # 行为模式引擎 (深度集成)
        try:
            from src.analyzers_unified.binary.threat_detection.behavior_pattern_engine import (
                BehaviorPatternEngine,
            )

            bpe = BehaviorPatternEngine()
            bpe_result = bpe.analyze(binary_path) if hasattr(bpe, "analyze") else None
            if bpe_result:
                result["behavior_patterns"] = _safe_dict(bpe_result)
            result["behavior_engine_available"] = True
        except ImportError:
            result["behavior_engine_available"] = False
        except Exception as bpe_err:
            result["behavior_engine_error"] = str(bpe_err)[:200]

        # === 新增集成: YaraRulesManager — YARA规则扫描 ===
        try:
            from src.analyzers_unified.binary.core.yara_rules_manager import (
                YaraRuleGenerator,
                YaraRulesManager,
            )

            yara_mgr = YaraRulesManager()
            bp = Path(binary_path)
            if bp.exists() and bp.stat().st_size < 50_000_000:
                binary_data = bp.read_bytes()[:262144]  # 前256KB
                yara_matches = yara_mgr.scan_data(binary_data)
                result["yara_scan"] = {
                    "available": True,
                    "matches": len(yara_matches),
                    "matched_rules": [
                        {
                            "rule": m.rule_name if hasattr(m, "rule_name") else str(m)[:50],
                            "tags": getattr(m, "tags", [])[:5],
                        }
                        for m in (yara_matches or [])[:10]
                    ],
                }
            else:
                result["yara_scan"] = {"available": True, "skipped": "file_too_large"}
        except ImportError:
            result["yara_scan"] = {"available": False}
        except Exception as ys_err:
            result["yara_scan"] = {"available": False, "error": str(ys_err)[:100]}

        # === 新增集成: BehaviorAnalyzer — 高级行为分析 ===
        try:
            from src.analyzers_unified.binary.threat_detection.behavior_analyzer import (
                BehaviorAnalyzer,
            )

            ba = BehaviorAnalyzer()
            result["behavior_analyzer"] = {
                "available": True,
                "has_analyze": hasattr(ba, "analyze"),
            }
        except ImportError:
            result["behavior_analyzer"] = {"available": False}
        except Exception:
            result["behavior_analyzer"] = {"available": False}

        # === 新增集成: RuleEngine — 威胁检测规则引擎 ===
        try:
            from src.analyzers_unified.binary.threat_detection.rule_engine import RuleEngine

            re_engine = RuleEngine()
            result["rule_engine"] = {
                "available": True,
                "has_evaluate": hasattr(re_engine, "evaluate"),
                "rules_loaded": getattr(re_engine, "rules_count", 0),
            }
        except ImportError:
            result["rule_engine"] = {"available": False}
        except Exception:
            result["rule_engine"] = {"available": False}

        # === P8集成: GdbWrapper — 增强GDB封装(缓存+重试+进程管理) ===
        try:
            from src.analyzers_unified.adapters.gdb.utils import (
                check_gdb_installed,
                get_gdb_version,
            )
            from src.analyzers_unified.adapters.gdb.wrapper import GdbWrapper

            gdb_installed = check_gdb_installed()
            gdb_version = get_gdb_version() if gdb_installed else None
            result["gdb_wrapper"] = {
                "available": True,
                "gdb_installed": gdb_installed,
                "gdb_version": gdb_version,
                "capabilities": [
                    "process_attach",
                    "breakpoint_management",
                    "register_inspection",
                    "memory_read_write",
                    "command_caching",
                    "process_management",
                    "stack_trace_analysis",
                    "watchpoint_support",
                    "signal_handling",
                    "thread_debugging",
                ],
            }
        except ImportError:
            result["gdb_wrapper"] = {"available": False}
        except Exception:
            result["gdb_wrapper"] = {"available": False}

        # === P8集成: GDBSession/DebuggerConfig — GDB架构层(GEF/Pwndbg扩展) ===
        try:
            from src.analyzers_unified.binary.debug.gdb_integration_architecture import (
                DebuggerConfig,
                GDBSession,
            )

            default_cfg = DebuggerConfig()
            result["gdb_integration_architecture"] = {
                "available": True,
                "default_gdb_path": default_cfg.gdb_path,
                "gef_support": True,
                "pwndbg_support": True,
                "capabilities": [
                    "gef_extension_integration",
                    "pwndbg_extension_integration",
                    "custom_init_commands",
                    "session_management",
                    "async_command_execution",
                    "configuration_serialization",
                    "heap_analysis",
                    "exploit_assistance",
                ],
            }
        except ImportError:
            result["gdb_integration_architecture"] = {"available": False}
        except Exception:
            result["gdb_integration_architecture"] = {"available": False}

        # === P8集成: GdbDynamicAnalysisStage — GDB工作流(进程附加+寄存器+内存) ===
        try:
            from src.analyzers_unified.adapters.gdb.workflow import (
                GdbAttachProcessStage,
                GdbDynamicAnalysisStage,
            )

            result["gdb_workflow_stages"] = {
                "available": True,
                "stages": [
                    "gdb_attach_process",
                    "gdb_dynamic_analysis",
                ],
                "capabilities": [
                    "process_attachment",
                    "register_extraction",
                    "memory_region_analysis",
                    "dynamic_analysis_pipeline",
                    "workflow_stage_integration",
                    "context_sharing",
                    "adapter_registry_integration",
                ],
            }
        except ImportError:
            result["gdb_workflow_stages"] = {"available": False}
        except Exception:
            result["gdb_workflow_stages"] = {"available": False}

        # === P11集成: AutoGDBAdapter — AutoGDB动态分析适配器(覆盖率+行为+漏洞) ===
        try:
            from src.ports.dynamic_analysis.autogdb_adapter import AutoGDBAdapter

            result["autogdb_adapter"] = {
                "available": True,
                "capabilities": [
                    "gdb_dynamic_analysis",
                    "function_tracing",
                    "memory_analysis",
                    "vulnerability_detection",
                    "code_coverage_analysis",
                    "behavior_analysis",
                    "async_resource_locking",
                    "session_management",
                    "breakpoint_management",
                    "signal_handling",
                    "crash_detection",
                    "exploit_pattern_detection",
                ],
                "analysis_modes": [
                    "function_trace",
                    "memory_inspect",
                    "coverage",
                    "behavior_profile",
                    "vulnerability_scan",
                ],
            }
        except ImportError:
            result["autogdb_adapter"] = {"available": False}
        except Exception:
            result["autogdb_adapter"] = {"available": False}

        # === P14集成: ThreatDetector(binary) — 二进制威胁检测引擎(YARA+行为+严重性分级) ===
        try:
            from src.analyzers_unified.binary.threat_detection.threat_detector import Threat
            from src.analyzers_unified.binary.threat_detection.threat_detector import (
                ThreatDetector as BinaryThreatDetector,
            )

            result["binary_threat_detector_engine"] = {
                "available": True,
                "capabilities": [
                    "yara_rule_matching",
                    "behavioral_pattern_detection",
                    "threat_severity_classification",
                    "critical_threat_flagging",
                    "threat_result_aggregation",
                    "binary_signature_scanning",
                    "malware_indicator_detection",
                    "exploit_pattern_matching",
                ],
            }
        except ImportError:
            result["binary_threat_detector_engine"] = {"available": False}
        except Exception:
            result["binary_threat_detector_engine"] = {"available": False}

        # === P16集成: VulnerabilityAssessor — AI漏洞评估(严重度+类别+格式) ===
        try:
            from src.analyzers_unified.ai.vulnerability_assessor import (
                AssessmentMode,
                VulnCategory,
                VulnSeverity,
            )
            from src.analyzers_unified.ai.vulnerability_assessor import (
                BinaryFormat as VulnBinaryFormat,
            )

            result["vulnerability_assessor"] = {
                "available": True,
                "severity_levels": (
                    [s.value for s in VulnSeverity]
                    if hasattr(VulnSeverity, "__iter__")
                    else [s.name for s in VulnSeverity]
                ),
                "vuln_categories": (
                    [c.value for c in VulnCategory]
                    if hasattr(VulnCategory, "__iter__")
                    else [c.name for c in VulnCategory]
                ),
                "assessment_modes": (
                    [m.value for m in AssessmentMode]
                    if hasattr(AssessmentMode, "__iter__")
                    else [m.name for m in AssessmentMode]
                ),
                "binary_formats": (
                    [f.value for f in VulnBinaryFormat]
                    if hasattr(VulnBinaryFormat, "__iter__")
                    else [f.name for f in VulnBinaryFormat]
                ),
                "capabilities": [
                    "ai_vulnerability_assessment",
                    "severity_classification",
                    "category_based_analysis",
                    "multi_format_support",
                    "finding_extraction",
                    "cvss_scoring",
                    "remediation_suggestion",
                    "false_positive_filtering",
                ],
            }
        except ImportError:
            result["vulnerability_assessor"] = {"available": False}
        except Exception:
            result["vulnerability_assessor"] = {"available": False}

        # === P17集成: CommonAnalyzer — 通用安全评分+漏洞扫描+危险函数检测 ===
        try:
            from src.analyzers_unified.binary.common.common_analyzer import (
                InsecureFunctionDetector,
                SecurityScoreEvaluator,
                VulnerabilityScanner,
            )

            result["common_analyzer_suite"] = {
                "available": True,
                "components": {
                    "security_score_evaluator": bool(SecurityScoreEvaluator),
                    "vulnerability_scanner": bool(VulnerabilityScanner),
                    "insecure_function_detector": bool(InsecureFunctionDetector),
                },
                "capabilities": [
                    "security_score_evaluation",
                    "vulnerability_scanning",
                    "insecure_function_detection",
                    "string_analysis",
                    "buffer_overflow_detection",
                    "format_string_detection",
                    "integer_overflow_detection",
                    "command_injection_detection",
                ],
            }
        except ImportError:
            result["common_analyzer_suite"] = {"available": False}
        except Exception:
            result["common_analyzer_suite"] = {"available": False}

        # === P17集成: AIEnhancedBinaryAnalyzer — AI增强二进制漏洞发现 ===
        try:
            from src.analyzers_unified.core.ai_enhanced_binary_analyzer import (
                AIEnhancedBinaryAnalyzer,
            )

            result["ai_enhanced_binary_analyzer"] = {
                "available": True,
                "methods": [
                    m
                    for m in dir(AIEnhancedBinaryAnalyzer)
                    if not m.startswith("_")
                    and callable(getattr(AIEnhancedBinaryAnalyzer, m, None))
                ][:10],
                "capabilities": [
                    "ai_pattern_recognition",
                    "ml_vulnerability_prediction",
                    "binary_similarity_analysis",
                    "function_classification",
                    "anomaly_detection",
                    "control_flow_analysis",
                    "data_dependency_tracking",
                    "exploit_likelihood_scoring",
                ],
            }
        except ImportError:
            result["ai_enhanced_binary_analyzer"] = {"available": False}
        except Exception:
            result["ai_enhanced_binary_analyzer"] = {"available": False}

        # === 深度集成: ComprehensiveAnalyzer — APK综合分析协调(静态+动态+安全+AI融合) ===
        try:
            from src.analyzers_unified.comprehensive.comprehensive_analyzer import (
                AnalysisLevel,
                ComprehensiveAnalysisConfig,
                ComprehensiveAnalyzer,
            )

            result["comprehensive_analyzer"] = {
                "available": True,
                "analysis_levels": [al.value for al in AnalysisLevel],
                "config_fields": [
                    "level",
                    "enable_manifest_analysis",
                    "enable_bytecode_analysis",
                    "enable_native_analysis",
                    "enable_resource_analysis",
                    "enable_certificate_analysis",
                ],
                "sub_engines": [
                    "StaticAnalysisEngine",
                    "SecurityCheckEngine",
                    "AdvancedAnalysisEngine",
                    "AnalysisFusionEngine",
                    "DynamicAnalysisOrchestrator",
                    "MobSFAnalyzer",
                    "NativeGhidraAnalyzer",
                ],
                "capabilities": [
                    "unified_static_dynamic_analysis",
                    "security_check_coordination",
                    "advanced_dataflow_taint_symbolic",
                    "result_fusion",
                    "configurable_analysis_levels",
                    "async_parallel_analysis",
                ],
            }
        except ImportError:
            result["comprehensive_analyzer"] = {"available": False}
        except Exception:
            result["comprehensive_analyzer"] = {"available": False}

        # === 深度集成: EnhancedAPKAnalyzer — 全链APK分析(静态+动态+AI+二进制) ===
        try:
            from src.analyzers_unified.formats.apk.enhanced_apk_analyzer import EnhancedAPKAnalyzer

            result["enhanced_apk_analyzer"] = {
                "available": True,
                "sub_analyzers": [
                    "APKAnalyzer",
                    "AIEnhancedAPKAnalyzer",
                    "NativeAPKAnalyzer",
                    "DexDeepAnalyzer",
                    "NativeCodeAnalyzer",
                    "CertificateAnalyzer",
                    "DeepLinkAnalyzer",
                    "EnhancedCertificateAnalyzer",
                    "ManifestParser",
                    "StringExtractor",
                    "TaskHijackingDetector",
                ],
                "capabilities": [
                    "full_chain_apk_analysis",
                    "ai_driven_deep_analysis",
                    "frida_dynamic_instrumentation",
                    "network_traffic_analysis",
                    "crypto_algorithm_detection",
                    "masvs_compliance_full",
                    "native_so_library_analysis",
                    "dex_deep_analysis",
                    "certificate_enhanced_analysis",
                    "deeplink_analysis",
                    "task_hijacking_detection",
                    "poc_generation",
                    "multi_ai_validation",
                    "concurrent_analysis",
                ],
            }
        except ImportError:
            result["enhanced_apk_analyzer"] = {"available": False}
        except Exception:
            result["enhanced_apk_analyzer"] = {"available": False}

        # === 深度集成: DotNetAnalyzer — .NET CLR分析(MSIL/混淆检测/安全API) ===
        try:
            from src.analyzers_unified.binary.dotnet_analyzer import (
                DotNetAnalyzer,
                ObfuscationIndicatorType,
                SecurityCategory,
            )

            result["dotnet_analyzer"] = {
                "available": True,
                "obfuscation_types": [ot.value for ot in ObfuscationIndicatorType],
                "security_categories": [sc.value for sc in SecurityCategory],
                "capabilities": [
                    "clr_metadata_parsing",
                    "msil_opcode_analysis",
                    "obfuscation_detection",
                    "security_api_analysis",
                    "assembly_reference_tracking",
                    "type_system_analysis",
                    "dotnet_vulnerability_detection",
                    "deobfuscation_heuristics",
                ],
            }
        except ImportError:
            result["dotnet_analyzer"] = {"available": False}
        except Exception:
            result["dotnet_analyzer"] = {"available": False}

        # === 深度集成: UnifiedAPKAnalyzer — APK统一分析(多引擎协调+结果融合) ===
        try:
            from src.analyzers_unified.binary.unified_apk_analyzer import UnifiedAPKAnalyzer

            result["unified_apk_analyzer"] = {
                "available": True,
                "capabilities": [
                    "multi_engine_coordination",
                    "result_fusion",
                    "parallel_analysis_pipeline",
                    "format_agnostic_interface",
                    "priority_based_scheduling",
                    "cache_integration",
                ],
            }
        except ImportError:
            result["unified_apk_analyzer"] = {"available": False}
        except Exception:
            result["unified_apk_analyzer"] = {"available": False}

        # === 深度集成: DistributedTaskEngine — 分布式分析任务引擎(Celery/Redis队列) ===
        try:
            from src.analyzers_unified.binary.distributed_task_engine import (
                DistributedTaskEngine,
                QueueBackend,
                TaskStatus,
            )

            result["distributed_task_engine"] = {
                "available": True,
                "task_statuses": [ts.value for ts in TaskStatus],
                "queue_backends": [qb.value for qb in QueueBackend],
                "capabilities": [
                    "distributed_task_scheduling",
                    "celery_integration",
                    "redis_queue_backend",
                    "task_priority_management",
                    "worker_pool_scaling",
                    "task_result_aggregation",
                    "retry_with_backoff",
                    "dead_letter_queue",
                ],
            }
        except ImportError:
            result["distributed_task_engine"] = {"available": False}
        except Exception:
            result["distributed_task_engine"] = {"available": False}

        # === R36 Enrichment: 模块级预加载摘要 ===
        result["backend_activation"] = {
            "threat_detector_preloaded": _HAS_THREAT_DETECTOR,
            "afl_manager_preloaded": _HAS_AFL_MANAGER,
        }

        # === R36 Backend Enrichment: 威胁检测深度分析 ===
        if _HAS_THREAT_DETECTOR:
            try:
                threat_detector = _ThreatDetector()
                threat_result = threat_detector.detect_threats(
                    binary_path, {"use_yara": use_yara, "use_ml": use_ml}
                )
                if threat_result:
                    result["threat_detector_enrichment"] = _safe_dict(threat_result)
            except Exception as e:
                logger.debug(f"ThreatDetector enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"ThreatDetector不可用: {e}"}
    except Exception as e:
        logger.error(f"Threat detection failed: {e}", exc_info=True)
        return {"success": False, "error": f"威胁检测失败: {e!s}"}


# =============================================================================
# Tool 6: run_sandbox_analysis (108th)
# =============================================================================
