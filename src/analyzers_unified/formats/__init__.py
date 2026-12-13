# Format analyzers

# APKAnalyzer 已自动映射到 EnhancedAPKAnalyzer（通过 apk/__init__.py）
from typing import Any

from .apk import APKAnalyzer
from .elf import ELFAnalyzer
from .pe import PEAnalyzer


# iOS/Web3 使用懒导入 — 它们依赖 src.ios/src.web3 子包，不一定存在
# 直接 eager import 会在任何 `from src.analyzers_unified.formats import ...` 时
# 打印大量 warning（即使调用者只需要 APK/ELF/PE）
def __getattr__(name: Any) -> Any:
    if name in ("IOSAnalyzer", "IPAAnalyzer"):
        from .ios import IOSAnalyzer, IPAAnalyzer

        return {"IOSAnalyzer": IOSAnalyzer, "IPAAnalyzer": IPAAnalyzer}[name]
    if name in ("Web3Analyzer", "ContractAnalyzer", "DeFiAnalyzer"):
        from .web3 import ContractAnalyzer, DeFiAnalyzer, Web3Analyzer

        return {
            "Web3Analyzer": Web3Analyzer,
            "ContractAnalyzer": ContractAnalyzer,
            "DeFiAnalyzer": DeFiAnalyzer,
        }[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "APKAnalyzer",
    "ELFAnalyzer",
    "PEAnalyzer",
    "IOSAnalyzer",
    "IPAAnalyzer",
    "Web3Analyzer",
    "ContractAnalyzer",
    "DeFiAnalyzer",
]
