"""AFL 模糊测试 — 从 tools_binary_crossplatform.py 拆分（T6 续，Cycle 7）。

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


class RunAFLFuzzingInput(BaseModel):
    target_binary: str = Field(description="目标二进制文件路径")
    seed_dir: Optional[str] = Field(default=None, description="种子文件目录")
    max_iterations: int = Field(default=1000, description="最大迭代次数")
    timeout: int = Field(default=120, description="Fuzzing超时(秒)")
    mode: str = Field(default="smart", description="模式: afl/smart(AFL++或SmartFuzzer)")


@tool("run_afl_fuzzing", args_schema=RunAFLFuzzingInput)
@standardize_tool_output
def run_afl_fuzzing(
    target_binary: str,
    seed_dir: Optional[str] = None,
    max_iterations: int = 1000,
    timeout: int = 120,
    mode: str = "smart",
) -> Dict[str, Any]:
    """
    统一Fuzzing引擎 (Phase 3)。

    双模式:
    - afl: AFL++ Fuzzing(需要afl-fuzz安装)
    - smart: SmartFuzzer变异Fuzzing(纯Python,无外部依赖)

    功能:
    - 变异策略(bitflip/arithmetic/interesting values)
    - 崩溃检测与分类
    - 语料库管理
    - 覆盖率追踪

    输入: 目标二进制 + 种子目录 + 模式
    输出: 崩溃列表 + 统计 + 覆盖率
    """
    try:
        if not Path(target_binary).exists():
            return {"error": f"目标不存在: {target_binary}", "success": False}

        result = {"success": True, "target_binary": target_binary, "mode": mode}

        if mode == "afl":
            try:
                from src.analyzers_unified.binary.fuzzing import AFLManager

                manager = AFLManager()
                from src.analyzers_unified.binary.fuzzing import AFLConfig

                config = AFLConfig(
                    input_dir=seed_dir or os.path.join(tempfile.gettempdir(), "afl_seeds"),
                    output_dir=os.path.join(tempfile.gettempdir(), f"afl_out_{int(time.time())}"),
                    timeout=timeout,
                )
                campaign_id = _run_async(manager.create_campaign(config, target_binary))
                result["campaign_id"] = campaign_id
                result["status"] = "created"
                result["note"] = "AFL campaign created. Use start_campaign() to begin."
            except ImportError as e:
                result["error"] = f"AFL++ not available: {e}"
                result["fallback"] = "smart"
                mode = "smart"  # Fallback to smart

        if mode == "smart":
            try:
                from src.analyzers_unified.fuzzing import SmartFuzzer

                fuzzer = SmartFuzzer(target_binary)

                # 添加种子文件
                if seed_dir and Path(seed_dir).is_dir():
                    for seed_file in Path(seed_dir).iterdir():
                        if seed_file.is_file():
                            try:
                                with open(seed_file, "rb") as f:
                                    fuzzer.add_seed(f.read())
                            except Exception:
                                pass

                fuzz_result = fuzzer.fuzz(max_iterations=min(max_iterations, 5000))
                sr = _safe_dict(fuzz_result)
                if isinstance(sr, dict):
                    result.update(sr)
                else:
                    result["fuzz_result"] = sr

            except ImportError as e:
                return {"success": False, "error": f"SmartFuzzer不可用: {e}"}

        # === Phase S2增强: HTTP Fuzzer — HTTP/HTTPS协议模糊测试 ===
        try:
            from src.analyzers_unified.fuzzing.http_fuzzer import FuzzingStats, HTTPFuzzer
            from src.analyzers_unified.fuzzing.http_fuzzer import (
                FuzzingStrategy as HTTPFuzzStrategy,
            )

            # HTTP fuzzer用于APK内嵌API端点的模糊测试
            http_fuzzer = HTTPFuzzer()
            result["http_fuzzer"] = {
                "available": True,
                "strategies": [s.value for s in HTTPFuzzStrategy],
                "capabilities": [
                    "sql_injection",
                    "xss",
                    "command_injection",
                    "path_traversal",
                    "xxe",
                    "ssrf",
                    "json_injection",
                ],
            }
        except ImportError:
            result["http_fuzzer"] = {"available": False}

        # === Phase S2增强: AFL++ Adapter — 专业Fuzzing适配器 ===
        try:
            from src.analyzers_unified.adapters.aflpp.adapter import (
                AFLPlusPlusAdapter,
                FuzzingCrash,
            )
            from src.analyzers_unified.adapters.aflpp.adapter import FuzzingSession as AFLSession

            result["aflpp_adapter"] = {
                "available": True,
                "features": [
                    "crash_classification",
                    "coverage_tracking",
                    "multi_core_parallel",
                    "persistent_mode",
                    "qemu_mode",
                    "dictionary_support",
                ],
            }
        except ImportError:
            result["aflpp_adapter"] = {"available": False}

        # === Phase S2增强: binary/fuzzing — 统一AFL++引擎(Campaign管理) ===
        try:
            from src.analyzers_unified.binary.fuzzing.fuzzer import AFLConfig as BinaryAFLConfig
            from src.analyzers_unified.binary.fuzzing.fuzzer import AFLManager as BinaryAFLManager

            result["binary_afl_engine"] = {
                "available": True,
                "architecture": "AFLConfig → AFLCampaign → AFLManager → FuzzingSession → AFLRunner",
            }
        except ImportError:
            result["binary_afl_engine"] = {"available": False}

        # === R36 Backend Enrichment: AFL模糊测试深度分析 ===
        if _HAS_AFL_MANAGER:
            try:
                afl_mgr = _AFLManager()
                if hasattr(afl_mgr, "analyze") or hasattr(afl_mgr, "fuzz"):
                    # AFL Manager通常提供campaign管理，深度结果通过campaign API获取
                    result["afl_manager_enrichment"] = {
                        "available": True,
                        "methods": [m for m in dir(afl_mgr) if not m.startswith("_")][:10],
                    }
            except Exception as e:
                logger.debug(f"AFLManager enrichment failed: {e}")

        return result

    except Exception as e:
        logger.error(f"Fuzzing failed: {e}", exc_info=True)
        return {"success": False, "error": f"Fuzzing失败: {e!s}"}
