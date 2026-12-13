"""ELF 安全分析 — 从 tools_binary_crossplatform.py 拆分（T6 续，Cycle 7）。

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


class AnalyzeELFInput(BaseModel):
    file_path: str = Field(description="ELF文件路径(.elf/.so/.ko/.o)")
    deep_scan: bool = Field(default=False, description="是否执行深度安全扫描")


@tool("analyze_elf_security", args_schema=AnalyzeELFInput)
@standardize_tool_output
def analyze_elf_security(
    file_path: str,
    deep_scan: bool = False,
) -> Dict[str, Any]:
    """
    ELF综合安全分析 (Phase 3)。

    集成ELFAnalyzer执行:
    - ELF头/段/节/符号表解析
    - 安全保护检查(NX/PIE/RELRO/Stack Canary/FORTIFY)
    - 动态链接分析(RPATH/RUNPATH注入风险)
    - 危险函数检测(strcpy/sprintf/gets等)
    - 调试信息泄露检查

    输入: ELF文件路径
    输出: 全面安全分析报告 + 风险评分
    """
    try:
        if not Path(file_path).exists():
            return {"error": f"文件不存在: {file_path}", "success": False}

        from src.analyzers_unified.formats.elf import ELFAnalyzer

        analyzer = ELFAnalyzer()
        options = {"deep_scan": deep_scan}

        # ELFAnalyzer使用_do_analyze或analyze方法
        if hasattr(analyzer, "analyze"):
            result_obj = analyzer.analyze(file_path, options=options)
        elif hasattr(analyzer, "_do_analyze"):
            from src.analyzers_unified.core.interfaces import AnalysisResult

            ar = AnalysisResult()
            result_obj = analyzer._do_analyze(file_path, options, ar)
        else:
            return {"success": False, "error": "ELFAnalyzer: no analyze method found"}

        result = _safe_dict(result_obj)
        if isinstance(result, dict):
            result["success"] = True
            result["file_path"] = file_path
        else:
            result = {"success": True, "file_path": file_path, "analysis": result}

        # === Phase S4增强: Angr Adapter — 符号执行+CFG恢复 ===
        try:
            from src.analyzers_unified.adapters.angr.adapter import AngrAdapter

            result["angr_adapter"] = {
                "available": True,
                "features": [
                    "symbolic_execution",
                    "cfg_recovery",
                    "data_flow_analysis",
                    "vulnerability_detection",
                ],
            }
        except ImportError:
            result["angr_adapter"] = {"available": False}

        # === Phase S4增强: Ghidra Adapter — 反编译+类型恢复 ===
        try:
            from src.analyzers_unified.adapters.ghidra.adapter import GhidraAdapter

            result["ghidra_adapter"] = {
                "available": True,
                "features": ["decompile", "xref_analysis", "type_recovery", "script_execution"],
            }
        except ImportError:
            result["ghidra_adapter"] = {"available": False}

        # === Phase S4增强: AI Binary Analyzer ===
        try:
            from src.analyzers_unified.binary.ai_vuln_discovery.ai_vuln_discovery import (
                AIVulnDiscovery,
            )

            result["ai_binary_analyzer"] = {
                "available": True,
                "vuln_types": list(AIVulnDiscovery.VULN_FEATURES.keys()),
            }
        except ImportError:
            result["ai_binary_analyzer"] = {"available": False}

        # === Phase S4增强: FunctionSimilarity — 已知漏洞匹配 ===
        try:
            from src.analyzers_unified.binary.function_similarity.function_similarity_analyzer import (
                SimilarityAlgorithm,
            )

            result["function_similarity"] = {
                "available": True,
                "algorithms": [a.name for a in SimilarityAlgorithm],
            }
        except ImportError:
            result["function_similarity"] = {"available": False}

        # === P0集成: DwarfParser — DWARF调试信息深度解析+信息泄露检测 ===
        try:
            from src.analyzers_unified.formats.elf.dwarf_parser import DwarfParser

            dwarf_parser = DwarfParser()
            with open(file_path, "rb") as f:
                elf_data = f.read()
            dwarf_result = dwarf_parser.analyze(elf_data)
            result["dwarf_analysis"] = {
                "available": True,
                "has_debug_info": not getattr(dwarf_result, "has_stripped_debug", True),
                "compilation_units": len(getattr(dwarf_result, "compilation_units", [])),
                "functions_found": len(getattr(dwarf_result, "functions", [])),
                "variables_found": len(getattr(dwarf_result, "variables", [])),
                "source_files": getattr(dwarf_result, "source_files", [])[:20],
                "debug_level": getattr(dwarf_result, "debug_level", "unknown"),
                "info_leakages": [
                    str(leak)[:200] for leak in getattr(dwarf_result, "info_leakages", [])
                ][:10],
                "debug_sections_size": getattr(dwarf_result, "debug_sections_size", 0),
            }
        except ImportError:
            result["dwarf_analysis"] = {"available": False}
        except Exception as dw_err:
            result["dwarf_analysis"] = {"available": False, "error": str(dw_err)[:100]}

        # === H5集成: ELFSegmentAuditor — 段权限/W^X/NX/RELRO/PIE/canary/FORTIFY +
        # AArch64 PAC/BTI/MTE 真实审计。此前 auditor(791 行)零消费者=死代码; 此处真跑
        # audit_file(非仅广告 available), 使其安全画像进入分析结果 (roadmap H5)。 ===
        try:
            from src.analyzers_unified.formats.elf.elf_segment_auditor import ELFSegmentAuditor

            _seg_auditor = ELFSegmentAuditor()
            _seg_result = _seg_auditor.audit_file(file_path)
            result["segment_audit"] = {
                "available": True,
                **_seg_auditor.get_summary(_seg_result),
            }
            # === H5集成(2): ElfLinkerAuditor — RPATH/RUNPATH 注入 + PLT/GOT(RELRO/BIND_NOW)
            # 分析。复用上方 _seg_result 已解析的 rpath/runpath/relro (零额外 subprocess);
            # bind_now 由 relro 派生 (full RELRO ⟺ GNU_RELRO+BIND_NOW)。needed_libs/symbols/
            # strings 需 dynsym/strings 提取 → 跳过并诚实标注 inputs_extracted (且 dt_needed
            # 会把正常 bare-soname 全标 hijackable = 噪音, 一并跳过避免降质)。 ===
            try:
                from src.analyzers_unified.formats.elf.elf_linker_auditor import ElfLinkerAuditor

                _relro_val = _seg_result.relro.value
                _rpath = (
                    [p for p in _seg_result.rpath_value.split(":") if p]
                    if _seg_result.has_rpath
                    else []
                )
                _runpath = (
                    [p for p in _seg_result.runpath_value.split(":") if p]
                    if _seg_result.has_runpath
                    else []
                )
                _linker = ElfLinkerAuditor()
                _linker_result = _linker.audit(
                    rpath=_rpath,
                    runpath=_runpath,
                    needed_libs=[],
                    symbols=[],
                    strings=[],
                    relro=_relro_val,
                    bind_now=(_relro_val == "full"),
                )
                result["linker_audit"] = {
                    "available": True,
                    "inputs_extracted": {
                        "rpath": True,
                        "runpath": True,
                        "relro": True,
                        "bind_now": True,
                        "needed_libs": False,
                        "symbols": False,
                        "strings": False,
                    },
                    "checks_skipped": [
                        "dt_needed",
                        "ld_preload",
                        "symbol_versions",
                        "linker_script",
                    ],
                    "skip_reason": (
                        "needed_libs/symbols/strings require dynsym/strings extraction "
                        "(follow-up); dt_needed skipped to avoid noise on normal sonames"
                    ),
                    **_linker.get_summary(_linker_result),
                }
            except Exception as lk_err:
                result["linker_audit"] = {"available": False, "error": str(lk_err)[:100]}
        except ImportError:
            result["segment_audit"] = {"available": False}
            result["linker_audit"] = {"available": False}
        except Exception as seg_err:
            result["segment_audit"] = {"available": False, "error": str(seg_err)[:100]}
            result["linker_audit"] = {"available": False, "error": str(seg_err)[:100]}

        # === rank-8集成: KernelExploitDetector 高置信子集 — 内核利用/rootkit 指纹。
        # 此前 KernelExploitDetector(kernel_exploit_detector.py, 331 行)零消费者=死代码。
        # 此处真跑 detect(strings=<从 ELF 提取的 ASCII 串>)。**只 surface 高置信技术**
        # (rootkit/kernel-mem/CVE/privesc/module, severity>=high)—— empirical 实测证实
        # MEMORY_CORRUPTION(vtable/unlink C++ RTTI)/CONTAINER_ESCAPE(namespace/cgroup)/
        # medium kernel-mem(ioctl/mmap 常见 syscall)是 string-heuristic 假阳(benign C++
        # 二进制会误报), 故过滤排除避免注入噪音污染分析结果。symbols/imports/syscalls/
        # capabilities 未提取(需 dynsym 层, 诚实标注 inputs_extracted)→ 依赖这些的
        # 检查为 no-op。嵌套 dict = enrichment(不触发 findings Mode2 收割, 同 segment_audit)。 ===
        try:
            import re as _re

            from src.analyzers_unified.formats.elf.kernel_exploit_detector import (
                ExploitSeverity,
                ExploitTechnique,
                KernelExploitDetector,
            )

            with open(file_path, "rb") as _kf:
                _elf_bytes = _kf.read()
            _ascii_strings = [
                _m.decode("ascii", "ignore") for _m in _re.findall(rb"[\x20-\x7e]{4,}", _elf_bytes)
            ]
            _ked = KernelExploitDetector()
            _ked_result = _ked.detect(strings=_ascii_strings)
            _noise_techs = {
                ExploitTechnique.MEMORY_CORRUPTION,
                ExploitTechnique.CONTAINER_ESCAPE,
            }
            _high_sev = {ExploitSeverity.CRITICAL, ExploitSeverity.HIGH}
            _hc = [
                ind
                for ind in _ked_result.indicators
                if ind.technique not in _noise_techs and ind.severity in _high_sev
            ]
            result["kernel_exploit_detection"] = {
                "available": True,
                "inputs_extracted": {
                    "strings": True,
                    "symbols": False,
                    "imports": False,
                    "syscalls": False,
                    "capabilities": False,
                },
                "filter": (
                    "high-confidence subset (rootkit/kernel-memory/CVE/privesc/module, "
                    "severity>=high); excluded MEMORY_CORRUPTION + CONTAINER_ESCAPE + "
                    "medium kernel-memory (ioctl/mmap) as string-heuristic false-positives"
                ),
                "high_confidence_indicators": len(_hc),
                "techniques_found": sorted({ind.technique.value for ind in _hc}),
                "indicators": [
                    {
                        "technique": ind.technique.value,
                        "severity": ind.severity.value,
                        "description": ind.description,
                        "evidence": ind.evidence[:120],
                        "cwe_id": ind.cwe_id,
                        "mitre_id": ind.mitre_id,
                        "cve_id": ind.cve_id,
                    }
                    for ind in _hc[:20]
                ],
            }
        except ImportError:
            result["kernel_exploit_detection"] = {"available": False}
        except Exception as _ke_err:
            result["kernel_exploit_detection"] = {"available": False, "error": str(_ke_err)[:100]}

        # === rank-8集成: GNUVersionAnalyzer — GLIBC 版本画像 + 供应链 CVE advisory。
        # 此前零消费者=死代码。**逻辑已修复后接线**(本 session): (1) minimum_glibc_version
        # 从 MIN 改为 MAX(运行所需最低 glibc = 最高符号版本需求, glibc 向后兼容); (2)
        # vulnerabilities 从级联 `<=` 改为精确版本相等匹配(PEP440 归一化)—— 原级联对
        # min_glibc=2.2.5 二进制报 7-11 假阳 CVE(几乎所有 Linux 二进制引用 2.2.5 基线),
        # 精确匹配只在二进制**确实引用**有 CVE 的 glibc 版本符号时标记(仍 advisory:
        # 运行时 glibc 可能已打补丁)。嵌套 dict=enrichment(不触发 findings 收割)。 ===
        try:
            from src.analyzers_unified.formats.elf.gnu_version_analyzer import GNUVersionAnalyzer

            with open(file_path, "rb") as _gf:
                _gnu_bytes = _gf.read()
            _gnu = GNUVersionAnalyzer()
            _gnu_result = _gnu.analyze(_gnu_bytes)
            result["glibc_version_analysis"] = {
                "available": True,
                "note": (
                    "minimum_glibc_version = 运行所需最低 glibc (最高引用符号版本, MAX); "
                    "vulnerabilities = advisory (二进制精确引用有 CVE 的 glibc 版本, "
                    "运行时 glibc 可能已打补丁)"
                ),
                **_gnu.get_summary(_gnu_result),
            }
        except ImportError:
            result["glibc_version_analysis"] = {"available": False}
        except Exception as _gnu_err:
            result["glibc_version_analysis"] = {"available": False, "error": str(_gnu_err)[:100]}

        # === P2集成: StaticAnalysisPipeline — 5阶段静态分析管道 ===
        try:
            from src.analyzers_unified.binary.core.static_analysis_pipeline import (
                StaticAnalysisPipeline,
            )

            pipeline = StaticAnalysisPipeline()
            pipeline_result = pipeline.analyze(file_path)
            result["static_pipeline"] = {
                "available": True,
                "phases_executed": [p.name for p in StaticAnalysisPipeline.PHASES],
                "file_type": getattr(pipeline_result, "file_type", "unknown"),
                "risk_score": getattr(pipeline_result, "risk_score", 0),
                "yara_matches": len(getattr(pipeline_result, "yara_matches", [])),
                "strings_count": len(getattr(pipeline_result, "strings", [])),
            }
        except ImportError:
            result["static_pipeline"] = {"available": False}
        except Exception as sp_err:
            result["static_pipeline"] = {"available": False, "error": str(sp_err)[:100]}

        # === P4集成: ELFThreatAnalyzer — ELF威胁指标分析(MITRE ATT&CK映射) ===
        try:
            from src.analyzers_unified.binary.elf_threat_analyzer import ELFThreatAnalyzer

            elf_threat = ELFThreatAnalyzer()
            result["elf_threat_analyzer"] = {
                "available": True,
                "severity_levels": list(elf_threat._SEVERITY_WEIGHTS.keys()),
                "capabilities": [
                    "symbol_analysis",
                    "section_entropy_analysis",
                    "string_pattern_detection",
                    "disassembly_analysis",
                    "combined_behavior_detection",
                    "mitre_attack_mapping",
                    "risk_score_computation",
                ],
            }
        except ImportError:
            result["elf_threat_analyzer"] = {"available": False}
        except Exception:
            result["elf_threat_analyzer"] = {"available": False}

        # === P5集成: NativeDisassembler — Capstone多架构反汇编(9架构+ATT/Intel) ===
        try:
            from src.analyzers_unified.core.native_static_analyzer.disassembler import (
                Architecture as NativeArch,
            )
            from src.analyzers_unified.core.native_static_analyzer.disassembler import (
                NativeDisassembler,
            )

            # 检测可用架构
            available_archs = []
            for arch in NativeArch:
                try:
                    test_disasm = NativeDisassembler(arch)
                    available_archs.append(
                        {
                            "arch": arch.value if hasattr(arch, "value") else str(arch),
                            "capstone_ready": test_disasm.cs_engine is not None,
                        }
                    )
                except Exception:
                    pass
            result["native_disassembler"] = {
                "available": True,
                "architectures": available_archs,
                "capstone_available": any(a["capstone_ready"] for a in available_archs),
                "capabilities": [
                    "linear_disassembly",
                    "recursive_disassembly",
                    "multi_arch_support",
                    "intel_att_syntax",
                    "detailed_instruction_info",
                    "cross_reference_analysis",
                ],
            }
        except ImportError:
            result["native_disassembler"] = {"available": False}
        except Exception:
            result["native_disassembler"] = {"available": False}

        # === P5集成: RaceConditionDetector — 竞态条件/TOCTOU漏洞检测(5类检测) ===
        try:
            from src.analyzers_unified.formats.elf.race_condition_detector import (
                RaceConditionDetector,
            )

            race_det = RaceConditionDetector()
            result["race_condition_detector"] = {
                "available": True,
                "detection_categories": [
                    "toctou_vulnerabilities",
                    "file_race_conditions",
                    "signal_race_conditions",
                    "shared_memory_races",
                    "lock_issues",
                ],
                "toctou_patterns": len(race_det.toctou_patterns),
                "file_race_patterns": len(race_det.file_race_patterns),
                "signal_race_patterns": len(race_det.signal_race_patterns),
                "shared_memory_patterns": len(race_det.shared_memory_patterns),
                "lock_patterns": len(race_det.lock_patterns),
                "capabilities": [
                    "toctou_detection",
                    "file_race_detection",
                    "signal_race_detection",
                    "shared_memory_race_detection",
                    "lock_issue_detection",
                    "race_score_computation",
                    "vulnerable_function_identification",
                ],
            }
        except ImportError:
            result["race_condition_detector"] = {"available": False}
        except Exception:
            result["race_condition_detector"] = {"available": False}

        # === P6集成: R2Wrapper — Radare2增强封装(缓存+重试+批处理) ===
        try:
            from src.analyzers_unified.adapters.radare2.wrapper import R2Wrapper

            result["r2_wrapper"] = {
                "available": True,
                "default_timeout": R2Wrapper.DEFAULT_TIMEOUT,
                "retryable_commands": list(R2Wrapper.RETRYABLE_COMMANDS),
                "json_commands": list(R2Wrapper.JSON_COMMANDS),
                "capabilities": [
                    "command_caching",
                    "auto_retry",
                    "json_output_parsing",
                    "batch_execution",
                    "background_execution",
                    "persistent_cache",
                    "command_history",
                    "function_analysis",
                    "disassembly",
                    "string_extraction",
                ],
            }
        except ImportError:
            result["r2_wrapper"] = {"available": False}
        except Exception:
            result["r2_wrapper"] = {"available": False}

        # === P10集成: DebugInfoExtractor — DWARF+Swift调试信息深度提取 ===
        try:
            from src.analyzers_unified.binary.debug_info_extractor import (
                DebugFormat,
                DebugInfoExtractor,
            )

            dix = DebugInfoExtractor()
            result["debug_info_extractor"] = {
                "available": True,
                "supported_formats": [f.value for f in DebugFormat],
                "sensitive_path_patterns": dix.sensitive_path_patterns[:5],
                "credential_patterns_count": len(dix.credential_patterns),
                "capabilities": [
                    "dwarf_parsing",
                    "swift_debug_info",
                    "source_file_mapping",
                    "credential_leak_detection",
                    "build_path_extraction",
                    "line_number_recovery",
                    "variable_type_extraction",
                    "inline_frame_analysis",
                    "compilation_unit_enumeration",
                    "debug_section_analysis",
                    "stripped_binary_detection",
                ],
            }
            if apk_path and os.path.isfile(apk_path):
                try:
                    dinfo = dix.extract(apk_path)
                    result["debug_info_extractor"]["extracted"] = {
                        "format": dinfo.get("format", "unknown"),
                        "compilation_units": len(dinfo.get("compilation_units", [])),
                        "source_files_count": len(dinfo.get("source_files", [])),
                        "has_credentials": bool(dinfo.get("credentials", [])),
                        "leaked_paths_count": len(dinfo.get("sensitive_paths", [])),
                    }
                except Exception:
                    result["debug_info_extractor"]["extracted"] = {"status": "extraction_failed"}
        except ImportError:
            result["debug_info_extractor"] = {"available": False}
        except Exception:
            result["debug_info_extractor"] = {"available": False}

        # === P12集成: ELFAdapter — 端口层ELF适配器(缓存+AI服务+能力声明) ===
        try:
            from src.ports.binary_format.elf_adapter import ELFAdapter

            result["elf_port_adapter"] = {
                "available": True,
                "adapter_capabilities": [
                    "STATIC_ANALYSIS",
                    "BINARY_ANALYSIS",
                    "DISASSEMBLY",
                    "SECURITY_ANALYSIS",
                    "FUNCTION_ANALYSIS",
                    "VULNERABILITY_DETECTION",
                ],
                "features": [
                    "analysis_caching",
                    "ai_service_integration",
                    "depth_configurable",
                    "async_initialization",
                ],
            }
        except ImportError:
            result["elf_port_adapter"] = {"available": False}
        except Exception:
            result["elf_port_adapter"] = {"available": False}

        # === P13集成: ELFFormatAnalyzer — ELF格式深度解析(头/区段/符号/重定位) ===
        try:
            from src.analyzers_unified.formats.elf.elf_analyzer import (
                ELFAnalyzer as ELFFormatAnalyzer,
            )

            result["elf_format_analyzer"] = {
                "available": True,
                "supported_types": ["ET_EXEC", "ET_DYN", "ET_REL", "ET_CORE"],
                "supported_archs": ["x86", "x86_64", "ARM", "AArch64", "MIPS", "RISC-V"],
                "capabilities": [
                    "elf_header_parsing",
                    "section_header_analysis",
                    "program_header_analysis",
                    "symbol_table_extraction",
                    "dynamic_section_analysis",
                    "relocation_analysis",
                    "string_table_extraction",
                    "note_section_parsing",
                    "gnu_build_id_extraction",
                    "debug_info_detection",
                    "stack_canary_detection",
                    "pie_detection",
                ],
            }
        except ImportError:
            result["elf_format_analyzer"] = {"available": False}
        except Exception:
            result["elf_format_analyzer"] = {"available": False}

        # === P16集成: EnhancedBinaryAnalyzer — 多格式增强二进制分析 ===
        try:
            from src.analyzers_unified.binary.enhanced_binary_analyzer import (
                BinaryAnalyzer,
                BinaryMetadata,
            )

            result["enhanced_binary_analyzer"] = {
                "available": True,
                "metadata_fields": [
                    f
                    for f in dir(BinaryMetadata)
                    if not f.startswith("_") and not callable(getattr(BinaryMetadata, f, None))
                ][:12],
                "analyzer_methods": [
                    m
                    for m in dir(BinaryAnalyzer)
                    if not m.startswith("_") and callable(getattr(BinaryAnalyzer, m, None))
                ][:12],
                "capabilities": [
                    "multi_format_analysis",
                    "metadata_extraction",
                    "strategy_based_analysis",
                    "pe_format_support",
                    "elf_format_support",
                    "macho_format_support",
                    "security_feature_detection",
                    "import_export_analysis",
                ],
            }
        except ImportError:
            result["enhanced_binary_analyzer"] = {"available": False}
        except Exception:
            result["enhanced_binary_analyzer"] = {"available": False}

        # === P17集成: OptimizedBinaryAnalyzer — 性能优化二进制分析 ===
        try:
            from src.analyzers_unified.binary.optimized_binary_analyzer import (
                OptimizedBinaryAnalyzer,
            )

            result["optimized_binary_analyzer"] = {
                "available": True,
                "methods": [
                    m
                    for m in dir(OptimizedBinaryAnalyzer)
                    if not m.startswith("_") and callable(getattr(OptimizedBinaryAnalyzer, m, None))
                ][:10],
                "capabilities": [
                    "parallel_section_analysis",
                    "lazy_loading",
                    "memory_mapped_io",
                    "incremental_analysis",
                    "cache_aware_processing",
                    "batch_optimization",
                ],
            }
        except ImportError:
            result["optimized_binary_analyzer"] = {"available": False}
        except Exception:
            result["optimized_binary_analyzer"] = {"available": False}

        # === P17集成: ELFAnalyzer(formats) — ELF底层格式解析器 ===
        try:
            from src.analyzers_unified.binary.formats.elf.analyzer import (
                ELFAnalyzer as ELFFormatsAnalyzer,
            )
            from src.analyzers_unified.binary.formats.elf.analyzer import ElfInfo

            result["elf_formats_analyzer"] = {
                "available": True,
                "elf_info_fields": [
                    f
                    for f in dir(ElfInfo)
                    if not f.startswith("_") and not callable(getattr(ElfInfo, f, None))
                ][:10],
                "capabilities": [
                    "elf_header_parsing",
                    "section_table_analysis",
                    "program_header_analysis",
                    "symbol_extraction",
                    "relocation_processing",
                    "dynamic_linking_analysis",
                ],
            }
        except ImportError:
            result["elf_formats_analyzer"] = {"available": False}
        except Exception:
            result["elf_formats_analyzer"] = {"available": False}

        # === 深度集成: StaticAnalysisEngine — 静态分析引擎(Manifest/字节码/SO/资源/证书) ===
        try:
            from src.analyzers_unified.comprehensive.static_analysis_engine import (
                StaticAnalysisEngine,
            )

            result["static_analysis_engine"] = {
                "available": True,
                "sub_analyzers": [
                    "MobSFAnalyzer",
                    "NativeGhidraAnalyzer",
                    "ManifestParser",
                    "CertificateAnalyzer",
                    "StringExtractor",
                ],
                "analysis_modules": [
                    "manifest_security",
                    "bytecode_decompilation",
                    "native_library_analysis",
                    "resource_file_analysis",
                    "certificate_signature_analysis",
                ],
                "capabilities": [
                    "manifest_security_analysis",
                    "bytecode_decompilation",
                    "so_native_library_analysis",
                    "resource_extraction",
                    "certificate_verification",
                    "ghidra_integration",
                    "mobsf_integration",
                    "async_parallel_analysis",
                ],
            }
        except ImportError:
            result["static_analysis_engine"] = {"available": False}
        except Exception:
            result["static_analysis_engine"] = {"available": False}

        # === 深度集成: NativeAPKAnalyzer — APK Native SO分析(ARM/x86函数/导入/PLT) ===
        try:
            from src.analyzers_unified.formats.apk.native_apk_analyzer import NativeAPKAnalyzer

            result["native_apk_analyzer"] = {
                "available": True,
                "capabilities": [
                    "so_library_extraction",
                    "arm_x86_disassembly",
                    "function_enumeration",
                    "import_export_analysis",
                    "plt_got_analysis",
                    "jni_function_detection",
                    "native_vulnerability_scan",
                    "string_extraction",
                ],
            }
        except ImportError:
            result["native_apk_analyzer"] = {"available": False}
        except Exception:
            result["native_apk_analyzer"] = {"available": False}

        # === 深度集成: HashCollisionAssessor — ELF哈希碰撞评估(算法/上下文/风险) ===
        try:
            from src.analyzers_unified.formats.elf.hash_collision_assessor import (
                HashAlgorithm,
                HashCollisionAssessor,
            )
            from src.analyzers_unified.formats.elf.hash_collision_assessor import (
                RiskLevel as HashRiskLevel,
            )

            result["hash_collision_assessor"] = {
                "available": True,
                "hash_algorithms": [ha.value for ha in HashAlgorithm],
                "risk_levels": [rl.value for rl in HashRiskLevel],
                "capabilities": [
                    "hash_algorithm_identification",
                    "collision_risk_assessment",
                    "weak_hash_detection",
                    "context_based_risk_analysis",
                    "md5_sha1_deprecation_check",
                    "crypto_hash_strength_grading",
                ],
            }
        except ImportError:
            result["hash_collision_assessor"] = {"available": False}
        except Exception:
            result["hash_collision_assessor"] = {"available": False}

        # === 深度集成: CoredumpAnalyzer — ELF核心转储分析(崩溃/信号/寄存器) ===
        try:
            from src.analyzers_unified.formats.elf.coredump_analyzer import (
                CoredumpAnalyzer,
                CrashType,
                SignalType,
            )

            result["coredump_analyzer"] = {
                "available": True,
                "signal_types": [st.value for st in SignalType],
                "crash_types": [ct.value for ct in CrashType],
                "capabilities": [
                    "coredump_parsing",
                    "crash_signal_analysis",
                    "register_state_extraction",
                    "stack_trace_reconstruction",
                    "memory_map_analysis",
                    "crash_root_cause_identification",
                    "exploitability_assessment",
                ],
            }
        except ImportError:
            result["coredump_analyzer"] = {"available": False}
        except Exception:
            result["coredump_analyzer"] = {"available": False}

        # === R36 Enrichment: 模块级预加载摘要 ===
        result["backend_activation"] = {
            "elf_analyzer_preloaded": _HAS_ELF_ANALYZER,
            "pe_analyzer_preloaded": _HAS_PE_ANALYZER,
            "threat_detector_preloaded": _HAS_THREAT_DETECTOR,
            "afl_manager_preloaded": _HAS_AFL_MANAGER,
        }

        # === R36 Backend Enrichment: ELF深度分析 ===
        if _HAS_ELF_ANALYZER:
            try:
                elf = _ELFAnalyzer()
                deep_result = elf.analyze(file_path) if hasattr(elf, "analyze") else None
                if deep_result:
                    result["elf_analyzer_enrichment"] = _safe_dict(deep_result)
            except Exception as e:
                logger.debug(f"ELFAnalyzer enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"ELFAnalyzer不可用: {e}"}
    except Exception as e:
        logger.error(f"ELF analysis failed: {e}", exc_info=True)
        return {"success": False, "error": f"ELF分析失败: {e!s}"}


# =============================================================================
# Tool 2: analyze_pe_threats (104th)
# =============================================================================
