"""
.NET CLR/MSIL Deep Analysis Engine
====================================

从 dnSpy/ILSpy/monodis 输出中进行深度 .NET 二进制分析。
支持 CLR 元数据解析、MSIL 代码分析、混淆检测、安全分析。

覆盖技能点:
- Binary M26: .NET CLR 元数据解析 (P0)
- Binary M27: MSIL 操作码分析 (P0)
- Binary M28: 混淆检测 (P0)
- Binary M29: 安全 API 检测 (P0)

来源: dnSpy, ILSpy, monodis, Roslyn
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ObfuscationIndicatorType(Enum):
    """混淆指示器类型"""

    CONTROL_FLOW = "control_flow"  # 大量 switch/jump
    NAME_OBFUSCATION = "name_obfuscation"  # 非可打印字符、单字符名称
    STRING_ENCRYPTION = "string_encryption"  # 字符串加密模式
    ANTI_DEBUG = "anti_debug"  # 反调试
    ANTI_DECOMPILE = "anti_decompile"  # 反反编译
    REFLECTION_ABUSE = "reflection_abuse"  # 反射滥用


class SecurityCategory(Enum):
    """安全发现分类"""

    PINVOKE = "pinvoke"
    UNSAFE_CODE = "unsafe_code"
    REFLECTION = "reflection"
    CRYPTO = "cryptography"
    NETWORK = "network"
    FILESYSTEM = "filesystem"
    REGISTRY = "registry"
    PROCESS = "process"
    ENVIRONMENT = "environment"


class MILSeverity(Enum):
    """MSIL 方法严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AccessModifier(Enum):
    """访问修饰符"""

    PUBLIC = "public"
    PRIVATE = "private"
    INTERNAL = "internal"
    PROTECTED = "protected"
    PROTECTED_INTERNAL = "protected_internal"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class DotNetAssemblyInfo:
    """CLR 程序集信息"""

    name: str
    version: str
    culture: str = "neutral"
    public_key_token: str = "null"
    target_framework: str = ".NETFramework,Version=v4.8"
    is_mixed_mode: bool = False
    is_strong_named: bool = False


@dataclass
class DotNetMethod:
    """CLR 方法"""

    name: str
    return_type: str
    parameters: List[str] = field(default_factory=list)
    il_size: int = 0
    is_public: bool = True
    is_static: bool = False
    is_virtual: bool = False
    is_abstract: bool = False
    declaring_type: str = ""

    # Security & complexity metrics
    cyclomatic_complexity: int = 1
    has_pinvoke: bool = False
    has_unsafe: bool = False
    has_reflection: bool = False
    has_crypto: bool = False
    has_network: bool = False
    has_filesystem: bool = False
    security_note: str = ""


@dataclass
class DotNetField:
    """CLR 字段"""

    name: str
    type: str
    is_public: bool = False
    is_static: bool = False
    is_readonly: bool = False


@dataclass
class DotNetType:
    """CLR 类型（类、接口、枚举等）"""

    name: str
    namespace: str = ""
    base_type: str = "System.Object"
    is_public: bool = True
    is_interface: bool = False
    is_enum: bool = False
    is_struct: bool = False
    is_delegate: bool = False

    methods: List[DotNetMethod] = field(default_factory=list)
    fields: List[DotNetField] = field(default_factory=list)
    interfaces: List[str] = field(default_factory=list)

    # Security
    has_crypto_methods: bool = False
    has_network_methods: bool = False
    has_pinvoke: bool = False
    has_unsafe_code: bool = False
    security_findings: List[str] = field(default_factory=list)


@dataclass
class ObfuscationIndicator:
    """混淆指示器"""

    indicator_type: ObfuscationIndicatorType
    confidence: float  # 0.0 - 1.0
    evidence: List[str] = field(default_factory=list)
    description: str = ""
    affected_items: List[str] = field(default_factory=list)


@dataclass
class SecurityFinding:
    """安全发现"""

    category: SecurityCategory
    severity: MILSeverity
    description: str
    location: str  # method/type name
    cwe_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DotNetAnalysisResult:
    """完整的 .NET 分析结果"""

    assembly_info: DotNetAssemblyInfo
    types: List[DotNetType] = field(default_factory=list)
    methods_stats: Dict[str, Any] = field(default_factory=dict)
    obfuscation_indicators: List[ObfuscationIndicator] = field(default_factory=list)
    security_findings: List[SecurityFinding] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    resources: List[Dict[str, Any]] = field(default_factory=list)

    # Summary metrics
    total_types: int = 0
    total_methods: int = 0
    total_fields: int = 0
    obfuscation_level: float = 0.0  # 0.0 - 1.0
    risk_score: float = 0.0  # 0.0 - 100.0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "assembly": {
                "name": self.assembly_info.name,
                "version": self.assembly_info.version,
                "culture": self.assembly_info.culture,
                "public_key_token": self.assembly_info.public_key_token,
                "target_framework": self.assembly_info.target_framework,
                "is_mixed_mode": self.assembly_info.is_mixed_mode,
                "is_strong_named": self.assembly_info.is_strong_named,
            },
            "statistics": {
                "total_types": self.total_types,
                "total_methods": self.total_methods,
                "total_fields": self.total_fields,
                "obfuscation_level": round(self.obfuscation_level, 3),
                "risk_score": round(self.risk_score, 1),
            },
            "types_summary": [
                {
                    "name": t.name,
                    "namespace": t.namespace,
                    "base_type": t.base_type,
                    "methods": len(t.methods),
                    "fields": len(t.fields),
                    "is_public": t.is_public,
                    "security_findings": len(t.security_findings),
                }
                for t in self.types
            ],
            "methods_stats": self.methods_stats,
            "obfuscation_indicators": [
                {
                    "type": ind.indicator_type.value,
                    "confidence": round(ind.confidence, 3),
                    "description": ind.description,
                    "affected_items_count": len(ind.affected_items),
                }
                for ind in self.obfuscation_indicators
            ],
            "security_findings": [
                {
                    "category": sf.category.value,
                    "severity": sf.severity.value,
                    "description": sf.description,
                    "location": sf.location,
                    "cwe_id": sf.cwe_id,
                }
                for sf in self.security_findings
            ],
            "strings_count": len(self.strings),
            "resources_count": len(self.resources),
        }


# ---------------------------------------------------------------------------
# Security Patterns
# ---------------------------------------------------------------------------

SECURITY_API_PATTERNS: Dict[str, Dict[str, Any]] = {
    # P/Invoke
    "DllImport": {
        "category": SecurityCategory.PINVOKE,
        "severity": MILSeverity.HIGH,
        "description": "P/Invoke unmanaged code import",
    },
    "kernel32": {"category": SecurityCategory.PINVOKE, "severity": MILSeverity.HIGH},
    "advapi32": {"category": SecurityCategory.PINVOKE, "severity": MILSeverity.HIGH},
    "user32": {"category": SecurityCategory.PINVOKE, "severity": MILSeverity.MEDIUM},
    "ntdll": {"category": SecurityCategory.PINVOKE, "severity": MILSeverity.CRITICAL},
    # Reflection
    "Assembly.Load": {
        "category": SecurityCategory.REFLECTION,
        "severity": MILSeverity.HIGH,
        "description": "Dynamic assembly loading",
    },
    "Activator.CreateInstance": {
        "category": SecurityCategory.REFLECTION,
        "severity": MILSeverity.HIGH,
        "description": "Dynamic object instantiation",
    },
    "GetType": {"category": SecurityCategory.REFLECTION, "severity": MILSeverity.MEDIUM},
    "Invoke": {"category": SecurityCategory.REFLECTION, "severity": MILSeverity.MEDIUM},
    "MethodInfo": {"category": SecurityCategory.REFLECTION, "severity": MILSeverity.MEDIUM},
    # Cryptography
    "System.Security.Cryptography": {
        "category": SecurityCategory.CRYPTO,
        "severity": MILSeverity.MEDIUM,
        "description": "Cryptographic operations",
    },
    "Aes": {"category": SecurityCategory.CRYPTO, "severity": MILSeverity.MEDIUM},
    "RSA": {"category": SecurityCategory.CRYPTO, "severity": MILSeverity.MEDIUM},
    "SHA": {"category": SecurityCategory.CRYPTO, "severity": MILSeverity.MEDIUM},
    "MD5": {"category": SecurityCategory.CRYPTO, "severity": MILSeverity.LOW},
    # Network APIs
    "WebClient": {
        "category": SecurityCategory.NETWORK,
        "severity": MILSeverity.MEDIUM,
        "description": "HTTP client",
    },
    "HttpClient": {"category": SecurityCategory.NETWORK, "severity": MILSeverity.MEDIUM},
    "Socket": {"category": SecurityCategory.NETWORK, "severity": MILSeverity.MEDIUM},
    "TcpClient": {"category": SecurityCategory.NETWORK, "severity": MILSeverity.MEDIUM},
    "DownloadString": {"category": SecurityCategory.NETWORK, "severity": MILSeverity.HIGH},
    "DownloadFile": {"category": SecurityCategory.NETWORK, "severity": MILSeverity.HIGH},
    # File System
    "System.IO.File": {
        "category": SecurityCategory.FILESYSTEM,
        "severity": MILSeverity.MEDIUM,
        "description": "File system operations",
    },
    "File.Delete": {"category": SecurityCategory.FILESYSTEM, "severity": MILSeverity.MEDIUM},
    "File.WriteAllBytes": {"category": SecurityCategory.FILESYSTEM, "severity": MILSeverity.MEDIUM},
    "File.ReadAllBytes": {"category": SecurityCategory.FILESYSTEM, "severity": MILSeverity.LOW},
    "Directory.Delete": {"category": SecurityCategory.FILESYSTEM, "severity": MILSeverity.MEDIUM},
    # Registry
    "Microsoft.Win32.Registry": {
        "category": SecurityCategory.REGISTRY,
        "severity": MILSeverity.MEDIUM,
        "description": "Registry operations",
    },
    "RegistryKey": {"category": SecurityCategory.REGISTRY, "severity": MILSeverity.MEDIUM},
    "Registry.GetValue": {"category": SecurityCategory.REGISTRY, "severity": MILSeverity.MEDIUM},
    # Process
    "System.Diagnostics.Process": {
        "category": SecurityCategory.PROCESS,
        "severity": MILSeverity.HIGH,
        "description": "Process execution",
    },
    "Process.Start": {"category": SecurityCategory.PROCESS, "severity": MILSeverity.HIGH},
    "cmd.exe": {"category": SecurityCategory.PROCESS, "severity": MILSeverity.CRITICAL},
    "powershell": {"category": SecurityCategory.PROCESS, "severity": MILSeverity.CRITICAL},
}

# 反调试 markers
ANTI_DEBUG_MARKERS = [
    "IsAttached",
    "IsDebuggerPresent",
    "Debugger.Break",
    "Debugger.IsAttached",
    "DebuggerNonUserCodeAttribute",
    "DebuggerHidden",
    "CheckRemoteDebuggerPresent",
]

# 反反编译 markers
ANTI_DECOMPILE_MARKERS = [
    "ObfuscatedAttribute",
    "ConfusedByAttribute",
    "Obfuscation",
    "PackedByAttribute",
    "invalid",
    "junk",
    "placeholder",
]

# MSIL 操作码统计
IL_OPCODE_PATTERNS = {
    "switch": r"switch\s*\(",
    "br": r"\bbr\b|br\.s",
    "brtrue": r"brtrue|brfalse",
    "call": r"\bcall\b",
    "ldstr": r"ldstr\s+",
    "ldloc": r"ldloc",
    "stloc": r"stloc",
    "ldfld": r"ldfld",
    "stfld": r"stfld",
}


# ---------------------------------------------------------------------------
# .NET Analyzer
# ---------------------------------------------------------------------------


class DotNetAnalyzer:
    """
    .NET CLR/MSIL 深度分析引擎。

    从 dnSpy/ILSpy/monodis 输出进行：
    - CLR 元数据解析
    - MSIL 代码分析
    - 混淆检测
    - 安全 API 检测
    """

    def __init__(self) -> None:
        """初始化分析器"""
        self.result: Optional[DotNetAnalysisResult] = None
        self.il_statistics: Dict[str, int] = {}

    def analyze(self, dotnet_info: Dict[str, Any]) -> DotNetAnalysisResult:
        """
        执行完整的 .NET 分析。

        Parameters
        ----------
        dotnet_info : Dict[str, Any]
            包含 assembly、types、strings 等的字典

        Returns
        -------
        DotNetAnalysisResult
            完整的分析结果
        """
        # 初始化结果
        assembly_data = dotnet_info.get("assembly", {})
        assembly_info = DotNetAssemblyInfo(
            name=assembly_data.get("name", "Unknown"),
            version=assembly_data.get("version", "0.0.0.0"),
            culture=assembly_data.get("culture", "neutral"),
            public_key_token=assembly_data.get("public_key_token", "null"),
            target_framework=assembly_data.get("target_framework", ".NETFramework,Version=v4.8"),
            is_mixed_mode=assembly_data.get("is_mixed_mode", False),
        )

        self.result = DotNetAnalysisResult(assembly_info=assembly_info)

        # 解析类型
        types_data = dotnet_info.get("types", [])
        self.result.types = self._parse_types(types_data)

        # 解析字符串
        strings = dotnet_info.get("strings", [])
        self.result.strings = strings

        # 解析资源
        resources = dotnet_info.get("resources", [])
        self.result.resources = resources

        # 解析 P/Invoke
        pinvoke_imports = dotnet_info.get("pinvoke_imports", [])
        self._analyze_pinvoke(pinvoke_imports)

        # 解析 IL 代码
        il_samples = dotnet_info.get("il_code_samples", {})
        self._analyze_il_code(il_samples)

        # 解析属性
        attributes = dotnet_info.get("attributes", [])
        self._analyze_attributes(attributes)

        # 检测混淆
        self._detect_obfuscation()

        # 进行安全分析
        self._perform_security_analysis()

        # 计算统计信息
        self._calculate_statistics()

        return self.result

    def _parse_types(self, types_data: List[Dict[str, Any]]) -> List[DotNetType]:
        """解析类型定义"""
        types = []
        for type_data in types_data:
            type_obj = DotNetType(
                name=type_data.get("name", ""),
                namespace=type_data.get("namespace", ""),
                base_type=type_data.get("base_type", "System.Object"),
                is_public=type_data.get("is_public", True),
                is_interface=type_data.get("is_interface", False),
                is_enum=type_data.get("is_enum", False),
                is_struct=type_data.get("is_struct", False),
                is_delegate=type_data.get("is_delegate", False),
                interfaces=type_data.get("interfaces", []),
            )

            # 解析方法
            methods_data = type_data.get("methods", [])
            type_obj.methods = self._parse_methods(methods_data, type_obj.name)

            # 解析字段
            fields_data = type_data.get("fields", [])
            type_obj.fields = self._parse_fields(fields_data)

            types.append(type_obj)

        return types

    def _parse_methods(
        self, methods_data: List[Dict[str, Any]], declaring_type: str
    ) -> List[DotNetMethod]:
        """解析方法定义"""
        methods = []
        for method_data in methods_data:
            method = DotNetMethod(
                name=method_data.get("name", ""),
                return_type=method_data.get("return_type", "void"),
                parameters=method_data.get("parameters", []),
                il_size=method_data.get("il_size", 0),
                is_public=method_data.get("is_public", True),
                is_static=method_data.get("is_static", False),
                is_virtual=method_data.get("is_virtual", False),
                is_abstract=method_data.get("is_abstract", False),
                declaring_type=declaring_type,
            )
            methods.append(method)

        return methods

    def _parse_fields(self, fields_data: List[Dict[str, Any]]) -> List[DotNetField]:
        """解析字段定义"""
        fields = []
        for field_data in fields_data:
            field = DotNetField(
                name=field_data.get("name", ""),
                type=field_data.get("type", "object"),
                is_public=field_data.get("is_public", False),
                is_static=field_data.get("is_static", False),
                is_readonly=field_data.get("is_readonly", False),
            )
            fields.append(field)

        return fields

    def _analyze_pinvoke(self, pinvoke_imports: List[Dict[str, str]]) -> None:
        """分析 P/Invoke 导入"""
        for import_info in pinvoke_imports:
            method = import_info.get("method", "")
            dll = import_info.get("dll", "").lower()

            if method or dll:
                severity = self._get_pinvoke_severity(dll)
                finding = SecurityFinding(
                    category=SecurityCategory.PINVOKE,
                    severity=severity,
                    description=f"P/Invoke import: {method} from {dll}",
                    location=f"pinvoke:{method}",
                )
                self.result.security_findings.append(finding)

                # 标记包含 P/Invoke 的类型
                for type_obj in self.result.types:
                    type_obj.has_pinvoke = True

    def _get_pinvoke_severity(self, dll: str) -> MILSeverity:
        """根据 DLL 获取 P/Invoke 严重性"""
        critical_dlls = ["ntdll.dll", "kernel32.dll", "advapi32.dll"]
        if any(critical in dll for critical in critical_dlls):
            return MILSeverity.CRITICAL
        return MILSeverity.HIGH

    def _analyze_il_code(self, il_samples: Dict[str, str]) -> None:
        """分析 MSIL 代码"""
        self.il_statistics = {}

        for method_name, il_code in il_samples.items():
            # 统计操作码
            for opcode, pattern in IL_OPCODE_PATTERNS.items():
                matches = len(re.findall(pattern, il_code, re.IGNORECASE))
                if opcode not in self.il_statistics:
                    self.il_statistics[opcode] = 0
                self.il_statistics[opcode] += matches

            # 检测安全 API
            self._detect_security_apis_in_il(il_code, method_name)

            # 计算方法复杂度
            self._calculate_complexity(il_code, method_name)

    def _detect_security_apis_in_il(self, il_code: str, method_name: str) -> None:
        """在 IL 代码中检测安全 API"""
        for api_pattern, info in SECURITY_API_PATTERNS.items():
            if re.search(api_pattern, il_code, re.IGNORECASE):
                # 跳过已有的 P/Invoke 发现
                if info.get("category") != SecurityCategory.PINVOKE or method_name not in [
                    f.location for f in self.result.security_findings
                ]:
                    finding = SecurityFinding(
                        category=info.get("category", SecurityCategory.REFLECTION),
                        severity=info.get("severity", MILSeverity.MEDIUM),
                        description=info.get(
                            "description", f"Potential security-sensitive API: {api_pattern}"
                        ),
                        location=method_name,
                    )
                    # 避免重复
                    if not any(
                        f.location == finding.location and f.category == finding.category
                        for f in self.result.security_findings
                    ):
                        self.result.security_findings.append(finding)

    def _calculate_complexity(self, il_code: str, method_name: str) -> None:
        """计算 MSIL 方法的圈复杂度"""
        # 简化的圈复杂度计算：基于分支数量
        branches = len(re.findall(r"brtrue|brfalse|switch|br\.s", il_code, re.IGNORECASE))
        complexity = max(1, branches + 1)

        # 更新对应的方法对象
        for type_obj in self.result.types:
            for method in type_obj.methods:
                full_name = f"{type_obj.name}.{method.name}"
                if method_name.endswith(full_name) or method_name.endswith(method.name):
                    method.cyclomatic_complexity = complexity

    def _analyze_attributes(self, attributes: List[str]) -> None:
        """分析程序集属性"""
        for attr in attributes:
            # 检测混淆标记
            if any(marker in attr for marker in ANTI_DECOMPILE_MARKERS):
                indicator = ObfuscationIndicator(
                    indicator_type=ObfuscationIndicatorType.ANTI_DECOMPILE,
                    confidence=0.9,
                    evidence=[attr],
                    description=f"Potential anti-decompile attribute: {attr}",
                )
                self.result.obfuscation_indicators.append(indicator)

            # 检测强名称
            if "StrongNameKeyPair" in attr or "AssemblyKeyFile" in attr:
                self.result.assembly_info.is_strong_named = True

    def _detect_obfuscation(self) -> None:
        """检测混淆"""
        # 检测名称混淆
        self._detect_name_obfuscation()

        # 检测控制流混淀
        self._detect_control_flow_obfuscation()

        # 检测字符串加密
        self._detect_string_encryption()

        # 检测反调试
        self._detect_anti_debug()

    def _detect_name_obfuscation(self) -> None:
        """检测名称混淆"""
        suspicious_names = []
        single_char_names = 0
        non_printable_names = 0

        for type_obj in self.result.types:
            # 检查类型名称
            if len(type_obj.name) == 1 and type_obj.name.isalpha():
                single_char_names += 1
                suspicious_names.append(type_obj.name)

            # 检查方法名称
            for method in type_obj.methods:
                if len(method.name) == 1 and method.name.isalpha():
                    single_char_names += 1
                    suspicious_names.append(f"{type_obj.name}.{method.name}")
                # 检查非可打印字符
                if not all(c.isprintable() or c.isspace() for c in method.name):
                    non_printable_names += 1
                    suspicious_names.append(method.name)

            # 检查字段名称
            for field in type_obj.fields:
                if len(field.name) == 1 and field.name.isalpha():
                    single_char_names += 1
                    suspicious_names.append(f"{type_obj.name}.{field.name}")

        if single_char_names >= 3 or non_printable_names >= 2:
            confidence = min(1.0, (single_char_names + non_printable_names) / 8.0)
            indicator = ObfuscationIndicator(
                indicator_type=ObfuscationIndicatorType.NAME_OBFUSCATION,
                confidence=confidence,
                evidence=suspicious_names[:10],
                description=f"Suspicious names: {single_char_names} single-char, {non_printable_names} non-printable",
                affected_items=suspicious_names,
            )
            self.result.obfuscation_indicators.append(indicator)

    def _detect_control_flow_obfuscation(self) -> None:
        """检测控制流混淆"""
        if not self.il_statistics:
            return

        switch_count = self.il_statistics.get("switch", 0)
        br_count = self.il_statistics.get("br", 0) + self.il_statistics.get("brtrue", 0)

        # 高比例的分支指令表示混淆
        total_methods = len(self.result.types) * 2  # 粗略估计
        if total_methods > 0:
            branch_ratio = (switch_count + br_count) / max(1, total_methods)
            if branch_ratio > 0.3 or switch_count >= 5:
                indicator = ObfuscationIndicator(
                    indicator_type=ObfuscationIndicatorType.CONTROL_FLOW,
                    confidence=min(1.0, branch_ratio),
                    evidence=[f"switch: {switch_count}", f"branches: {br_count}"],
                    description="High ratio of branch instructions detected",
                )
                self.result.obfuscation_indicators.append(indicator)

    def _detect_string_encryption(self) -> None:
        """检测字符串加密"""
        encrypted_patterns = [
            r"System\.Text\.Encoding",
            r"System\.Security\.Cryptography",
            r"Convert\.FromBase64String",
            r"Decrypt",
            r"XOR",
        ]

        encrypted_strings = []
        for string in self.result.strings:
            # 检查是否为加密/编码迹象
            if re.search(r"[a-zA-Z0-9+/]{16,}", string):  # Base64-like
                encrypted_strings.append(string)
            elif len(string) > 20 and all(ord(c) < 128 for c in string):
                encrypted_strings.append(string)

        if len(encrypted_strings) > len(self.result.strings) * 0.3:
            indicator = ObfuscationIndicator(
                indicator_type=ObfuscationIndicatorType.STRING_ENCRYPTION,
                confidence=0.7,
                evidence=encrypted_strings[:5],
                description=f"Potential string encryption: {len(encrypted_strings)} suspicious strings",
                affected_items=encrypted_strings,
            )
            self.result.obfuscation_indicators.append(indicator)

    def _detect_anti_debug(self) -> None:
        """检测反调试"""
        anti_debug_found = []

        # 检查字符串中的反调试标记
        for string in self.result.strings:
            for marker in ANTI_DEBUG_MARKERS:
                if marker.lower() in string.lower():
                    anti_debug_found.append(string)

        # 检查方法名称
        for type_obj in self.result.types:
            for method in type_obj.methods:
                for marker in ANTI_DEBUG_MARKERS:
                    if marker.lower() in method.name.lower():
                        anti_debug_found.append(f"{type_obj.name}.{method.name}")

        if anti_debug_found:
            indicator = ObfuscationIndicator(
                indicator_type=ObfuscationIndicatorType.ANTI_DEBUG,
                confidence=0.9,
                evidence=anti_debug_found[:5],
                description="Anti-debugging detection code found",
                affected_items=anti_debug_found,
            )
            self.result.obfuscation_indicators.append(indicator)

    def _perform_security_analysis(self) -> None:
        """进行安全分析"""
        # 检查 unsafe 代码
        for type_obj in self.result.types:
            for method in type_obj.methods:
                # 通过启发式判断：large IL size + high complexity
                if method.il_size > 500 and method.cyclomatic_complexity > 10:
                    method.has_unsafe = True
                    type_obj.has_unsafe_code = True
                    finding = SecurityFinding(
                        category=SecurityCategory.UNSAFE_CODE,
                        severity=MILSeverity.MEDIUM,
                        description="Potentially unsafe code detected (high complexity)",
                        location=f"{type_obj.name}.{method.name}",
                    )
                    self.result.security_findings.append(finding)

        # 分析资源
        for resource in self.result.resources:
            if resource.get("size", 0) > 10000:
                finding = SecurityFinding(
                    category=SecurityCategory.REFLECTION,
                    severity=MILSeverity.LOW,
                    description=f"Large embedded resource: {resource.get('name', 'unknown')}",
                    location=f"resource:{resource.get('name', 'unknown')}",
                )
                self.result.security_findings.append(finding)

    def _calculate_statistics(self) -> None:
        """计算统计信息"""
        # 基本统计
        self.result.total_types = len(self.result.types)
        self.result.total_methods = sum(len(t.methods) for t in self.result.types)
        self.result.total_fields = sum(len(t.fields) for t in self.result.types)

        # 方法统计
        public_methods = sum(1 for t in self.result.types for m in t.methods if m.is_public)
        static_methods = sum(1 for t in self.result.types for m in t.methods if m.is_static)
        avg_complexity = sum(
            m.cyclomatic_complexity for t in self.result.types for m in t.methods
        ) / max(1, self.result.total_methods)

        self.result.methods_stats = {
            "total": self.result.total_methods,
            "public": public_methods,
            "static": static_methods,
            "average_complexity": round(avg_complexity, 2),
            "il_opcodes": self.il_statistics,
        }

        # 混淆等级
        obfuscation_score = 0.0
        for indicator in self.result.obfuscation_indicators:
            obfuscation_score += indicator.confidence
        self.result.obfuscation_level = min(1.0, obfuscation_score / 5.0)

        # 风险评分
        risk_score = 0.0
        risk_score += len(self.result.security_findings) * 5.0
        risk_score += self.result.obfuscation_level * 20.0

        # 根据发现的严重性调整
        for finding in self.result.security_findings:
            if finding.severity == MILSeverity.CRITICAL:
                risk_score += 15.0
            elif finding.severity == MILSeverity.HIGH:
                risk_score += 10.0
            elif finding.severity == MILSeverity.MEDIUM:
                risk_score += 5.0

        self.result.risk_score = min(100.0, risk_score)
