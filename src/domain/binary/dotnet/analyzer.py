"""
领域层: .NET 程序集分析器

集成 PE 分析和 ILSpy 反编译，实现 .NET Managed Code 深度分析。
当检测到 CLR 头 (IMAGE_COR20_HEADER) 时自动触发反编译。

核心功能:
- 自动识别 .NET 程序集
- 反编译并提取恶意指标 (IoC)
- 敏感字符串识别（API Key、URL、C2 地址等）

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-06
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set

from src.ports.binary.decompiler import (
    DecompilationFormat,
    DecompilationResult,
    DecompiledType,
    DotNetDecompilerPort,
)


class DotNetFramework(Enum):
    """目标框架类型"""

    NET_FRAMEWORK = "net_framework"  # .NET Framework (Windows-only)
    NET_CORE = "net_core"  # .NET Core / .NET 5+
    MONO = "mono"  # Mono 运行时
    UNKNOWN = "unknown"


class ObfuscatorType(Enum):
    """常见混淆器类型"""

    NONE = "none"
    CONFUSEREX = "ConfuserEx"
    SMARTASSEMBLY = "SmartAssembly"
    DOTFUSCATOR = "Dotfuscator"
    EAZFUSCATOR = "Eazfuscator.NET"
    CRYPTO_OBFUSCATOR = "Crypto Obfuscator"
    UNKNOWN = "unknown"


@dataclass
class DotNetIndicator:
    """恶意指标 (IoC)"""

    category: str  # url, api_key, c2, credential, crypto, registry
    value: str
    context: str = ""  # 出现位置/上下文
    confidence: float = 0.5  # 置信度 0.0-1.0


@dataclass
class DotNetAnalysisResult:
    """
    .NET 程序集分析结果

    包含元数据、类型列表、敏感字符串和恶意指标。
    """

    is_dotnet: bool = False
    framework: DotNetFramework = DotNetFramework.UNKNOWN
    clr_version: str = ""
    entry_point: Optional[str] = None

    # 程序集元数据
    assembly_name: str = ""
    assembly_version: str = ""

    # 类型分析
    types: List[DecompiledType] = field(default_factory=list)
    type_count: int = 0

    # 敏感信息
    sensitive_strings: List[str] = field(default_factory=list)
    indicators: List[DotNetIndicator] = field(default_factory=list)

    # 混淆检测
    obfuscator: ObfuscatorType = ObfuscatorType.NONE
    obfuscation_indicators: List[str] = field(default_factory=list)

    # 反编译结果
    decompiled_source: str = ""
    decompilation_success: bool = False
    decompilation_error: Optional[str] = None

    # 风险评估
    risk_score: float = 0.0  # 0.0-10.0
    risk_factors: List[str] = field(default_factory=list)


class DotNetAnalyzer:
    """
    .NET 程序集深度分析器

    整合 PE 元数据分析和 ILSpy 反编译，提供完整的 .NET 分析能力。
    """

    # 高风险 API 模式（常见于恶意软件）
    HIGH_RISK_APIS = [
        # 网络通信
        r"WebClient\.(Download|Upload)",
        r"HttpClient\.(Get|Post|Send)",
        r"TcpClient|UdpClient|Socket",
        r"WebRequest\.Create",
        # 进程/内存操作
        r"Process\.Start",
        r"ProcessStartInfo",
        r"VirtualAlloc|VirtualProtect",
        r"Marshal\.(Copy|Read|Write)",
        r"CreateRemoteThread",
        # 文件系统
        r"File\.(ReadAllBytes|WriteAllBytes)",
        r"Directory\.(GetFiles|CreateDirectory)",
        r"Path\.GetTempPath",
        # 注册表
        r"Registry\.(GetValue|SetValue)",
        r"RegistryKey\.(OpenSubKey|CreateSubKey)",
        # 加密
        r"(AES|RijndaelManaged|TripleDES)\.Create",
        r"RSACryptoServiceProvider",
        r"ProtectedData\.(Protect|Unprotect)",
        # 反调试/反分析
        r"Debugger\.IsAttached",
        r"IsDebuggerPresent",
        r"CheckRemoteDebuggerPresent",
        r"Environment\.GetEnvironmentVariable",
        # 数据窃取
        r"Clipboard\.(GetText|SetText)",
        r"SendKeys\.Send",
        r"GetAsyncKeyState",
        r"SystemParametersInfo",
    ]

    # 混淆器特征
    OBFUSCATOR_SIGNATURES = {
        ObfuscatorType.CONFUSEREX: [
            r"ConfuserEx",
            r"<Module>\.\w{8,}",  # 随机名称模式
            r"cctor.*?ldstr.*?ldc\.i4",
        ],
        ObfuscatorType.SMARTASSEMBLY: [
            r"SmartAssembly",
            r"Strings\..*?GetString",
            r"PoweredBy.*?RedGate",
        ],
        ObfuscatorType.DOTFUSCATOR: [
            r"Dotfuscator",
            r"DotfuscatorAttribute",
        ],
        ObfuscatorType.CRYPTO_OBFUSCATOR: [
            r"CryptoObfuscator",
            r"\{[0-9a-f]{8}-[0-9a-f]{4}",  # GUID 类名
        ],
    }

    def __init__(self, decompiler: DotNetDecompilerPort) -> None:
        """
        初始化分析器

        Args:
            decompiler: 反编译器端口实现（如 ILSpyAdapter）
        """
        self._decompiler = decompiler
        self._risk_patterns = [re.compile(p, re.IGNORECASE) for p in self.HIGH_RISK_APIS]

    def analyze(self, file_path: str, deep_decompile: bool = True) -> DotNetAnalysisResult:
        """
        执行完整 .NET 程序集分析

        Args:
            file_path: PE 文件路径
            deep_decompile: 是否执行深度反编译（耗时较长）

        Returns:
            DotNetAnalysisResult: 分析结果
        """
        result = DotNetAnalysisResult()

        if not Path(file_path).exists():
            result.decompilation_error = f"文件不存在: {file_path}"
            return result

        # 检查反编译器可用性
        if not self._decompiler.is_available():
            result.decompilation_error = "反编译器不可用"
            return result

        # Step 1: 获取类型列表
        types = self._decompiler.list_types(file_path)
        if types:
            result.is_dotnet = True
            result.types = types
            result.type_count = len(types)

        # Step 2: 深度反编译
        if deep_decompile:
            decompile_result = self._decompiler.decompile_assembly(
                file_path, DecompilationFormat.CSHARP
            )

            result.decompilation_success = decompile_result.success
            result.decompiled_source = decompile_result.source_code
            result.decompilation_error = decompile_result.error
            result.sensitive_strings = decompile_result.strings

            if decompile_result.success:
                # 深度分析源码
                self._analyze_source(decompile_result.source_code, result)

        # Step 3: 计算风险评分
        result.risk_score = self._calculate_risk_score(result)

        return result

    def _analyze_source(self, source_code: str, result: DotNetAnalysisResult) -> None:
        """分析反编译后的源码"""
        # 检测高风险 API 调用
        for pattern in self._risk_patterns:
            matches = pattern.findall(source_code)
            if matches:
                for match in matches:
                    result.indicators.append(
                        DotNetIndicator(category="suspicious_api", value=match, confidence=0.8)
                    )
                    result.risk_factors.append(f"检测到高风险 API: {match}")

        # 检测混淆器
        result.obfuscator = self._detect_obfuscator(source_code)
        if result.obfuscator != ObfuscatorType.NONE:
            result.risk_factors.append(f"检测到混淆器: {result.obfuscator.value}")

        # 提取 URL 作为 IoC
        url_pattern = re.compile(r'https?://[^\s"\'<>]+', re.IGNORECASE)
        for url in url_pattern.findall(source_code):
            result.indicators.append(DotNetIndicator(category="url", value=url, confidence=0.9))

        # 提取 IP 地址
        ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
        for ip in ip_pattern.findall(source_code):
            if not ip.startswith(("127.", "0.", "10.", "192.168.", "172.")):
                result.indicators.append(DotNetIndicator(category="c2", value=ip, confidence=0.7))

    def _detect_obfuscator(self, source_code: str) -> ObfuscatorType:
        """检测使用的混淆器"""
        for obf_type, patterns in self.OBFUSCATOR_SIGNATURES.items():
            for pattern_str in patterns:
                if re.search(pattern_str, source_code, re.IGNORECASE):
                    return obf_type

        # 检测通用混淆特征
        # 大量无意义短名称
        short_names = re.findall(r"\b[a-zA-Z]\b(?:\s*,\s*[a-zA-Z]\b){3,}", source_code)
        if len(short_names) > 10:
            return ObfuscatorType.UNKNOWN

        return ObfuscatorType.NONE

    def _calculate_risk_score(self, result: DotNetAnalysisResult) -> float:
        """计算风险评分 (0.0-10.0)"""
        score = 0.0

        # 基于 IoC 数量
        score += min(len(result.indicators) * 0.5, 3.0)

        # 混淆加分
        if result.obfuscator != ObfuscatorType.NONE:
            score += 2.0

        # 风险因素
        score += min(len(result.risk_factors) * 0.3, 3.0)

        # 敏感字符串
        score += min(len(result.sensitive_strings) * 0.1, 2.0)

        return min(score, 10.0)

    def quick_scan(self, file_path: str) -> Dict:
        """
        快速扫描（不执行完整反编译）

        仅获取类型列表和基本元数据，适用于大批量扫描。

        Returns:
            dict: 扫描摘要
        """
        types = self._decompiler.list_types(file_path)
        strings = self._decompiler.extract_strings(file_path, min_length=8)

        return {
            "is_dotnet": len(types) > 0,
            "type_count": len(types),
            "string_count": len(strings),
            "suspicious_strings": [s for s in strings if self._is_suspicious(s)],
        }

    def _is_suspicious(self, s: str) -> bool:
        """判断字符串是否可疑"""
        suspicious_keywords = [
            "password",
            "secret",
            "api_key",
            "token",
            "cmd.exe",
            "powershell",
            "base64",
            "\\AppData\\",
            "\\Temp\\",
        ]
        return any(kw.lower() in s.lower() for kw in suspicious_keywords)
