"""跨平台二进制分析工具 facade — 3510 行拆分为 7 个 ≤1500 行子模块（T6 续，Cycle 7）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - bin_elf_analysis.py       — ELF 安全分析
  - bin_pe_macho.py           — PE 威胁分析 + Mach-O 安全分析
  - bin_ios_app.py            — iOS App 分析
  - bin_threat_detection.py   — 二进制威胁检测
  - bin_sandbox_symbolic.py   — 沙箱分析 + 符号执行
  - bin_afl_fuzzing.py        — AFL 模糊测试

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

# ---- Mach-O 分析器正确类名（回归守卫: H6c——大小写敏感） ----
from src.analyzers_unified.binary.formats.macho_analyzer import (  # noqa: F401
    MachoAnalyzer as MachOBinaryFormatAnalyzer,
)

from .bin_afl_fuzzing import RunAFLFuzzingInput, run_afl_fuzzing  # noqa: F401

# ---- re-export（向后兼容） ----
from .bin_elf_analysis import AnalyzeELFInput, analyze_elf_security  # noqa: F401
from .bin_ios_app import AnalyzeIOSInput, analyze_ios_app  # noqa: F401
from .bin_pe_macho import (  # noqa: F401
    AnalyzeMachOInput,
    AnalyzePEInput,
    analyze_macho_security,
    analyze_pe_threats,
)
from .bin_sandbox_symbolic import (  # noqa: F401
    ExecuteSymbolicInput,
    RunSandboxInput,
    execute_symbolic_analysis,
    run_sandbox_analysis,
)
from .bin_threat_detection import DetectBinaryThreatsInput, detect_binary_threats  # noqa: F401


__all__ = [
    "AnalyzeELFInput",
    "AnalyzePEInput",
    "AnalyzeMachOInput",
    "AnalyzeIOSInput",
    "DetectBinaryThreatsInput",
    "RunSandboxInput",
    "ExecuteSymbolicInput",
    "RunAFLFuzzingInput",
    "analyze_elf_security",
    "analyze_pe_threats",
    "analyze_macho_security",
    "analyze_ios_app",
    "detect_binary_threats",
    "run_sandbox_analysis",
    "execute_symbolic_analysis",
    "run_afl_fuzzing",
]
