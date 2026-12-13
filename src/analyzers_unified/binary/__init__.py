# 初始化二进制分析包

from .dotnet_analyzer import (
    DotNetAnalysisResult,
    DotNetAnalyzer,
    DotNetAssemblyInfo,
    DotNetMethod,
    DotNetType,
    ObfuscationIndicator,
    SecurityFinding,
)
from .elf_threat_analyzer import (
    ELFThreatAnalyzer,
    ELFThreatResult,
    ELFType,
    ThreatCategory,
    ThreatIndicator,
)
from .function_recovery import (
    FunctionRecoveryEngine,
    FunctionType,
    RecoveredFunction,
    RecoveryMethod,
    RecoveryResult,
)
from .macho_threat_analyzer import MachOThreatAnalyzer, MachOThreatResult, MachOType
from .pe_packer_detector import (
    PackerConfidence,
    PackerDetection,
    PackerType,
    PEPackerDetector,
    PEPackerResult,
)
from .pe_threat_analyzer import (
    PEThreatAnalyzer,
    PEThreatCategory,
    PEThreatIndicator,
    PEThreatResult,
    PEType,
)


__all__ = [
    "FunctionRecoveryEngine",
    "RecoveredFunction",
    "RecoveryResult",
    "RecoveryMethod",
    "FunctionType",
    # ELF Threat Analyzer
    "ELFThreatAnalyzer",
    "ELFThreatResult",
    "ThreatCategory",
    "ThreatIndicator",
    "ELFType",
    # Mach-O Threat Analyzer
    "MachOThreatAnalyzer",
    "MachOThreatResult",
    "MachOType",
    # PE Threat Analyzer
    "PEThreatAnalyzer",
    "PEThreatResult",
    "PEThreatCategory",
    "PEThreatIndicator",
    "PEType",
    # PE Packer Detector
    "PEPackerDetector",
    "PEPackerResult",
    "PackerDetection",
    "PackerType",
    "PackerConfidence",
    # .NET CLR/MSIL Analyzer
    "DotNetAnalyzer",
    "DotNetAnalysisResult",
    "DotNetAssemblyInfo",
    "DotNetType",
    "DotNetMethod",
    "SecurityFinding",
    "ObfuscationIndicator",
]
