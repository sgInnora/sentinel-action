#!/usr/bin/env python3
"""
动态代码加载检测器
=================

检测APK中的动态代码加载行为，包括DEX加载、反射调用、native代码加载等。

支持检测:
- DexClassLoader / PathClassLoader / InMemoryDexClassLoader
- Runtime.exec / ProcessBuilder 命令执行
- 反射调用 (Class.forName, Method.invoke, getClassLoader)
- 下载执行模式 (URL + DexClassLoader)
- 加密DEX加载 (解密 + 加载)
- Native代码加载 (System.loadLibrary, dlopen)
- WebView JS Bridge 注入
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 枚举定义 ─────────────────────────────────────────────────────


class LoadingTechnique(Enum):
    """动态加载技术类型"""

    DEX_CLASS_LOADER = "DexClassLoader"
    PATH_CLASS_LOADER = "PathClassLoader"
    IN_MEMORY_DEX = "InMemoryDexClassLoader"
    REFLECTION = "Reflection"
    RUNTIME_EXEC = "Runtime.exec"
    NATIVE_LOAD = "Native Load"
    DOWNLOAD_EXECUTE = "Download+Execute"
    ENCRYPTED_DEX = "Encrypted DEX"
    WEBVIEW_JS_INTERFACE = "WebView JS Interface"


class DynLoadSeverity(Enum):
    """动态加载严重级别"""

    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


# ─── 数据类 ───────────────────────────────────────────────────────


@dataclass
class DynLoadIndicator:
    """动态加载指标"""

    technique: LoadingTechnique
    severity: DynLoadSeverity
    description: str
    evidence: str
    cwe_id: str = ""
    mitre_id: str = ""


@dataclass
class DynLoadResult:
    """检测结果"""

    indicators: List[DynLoadIndicator] = field(default_factory=list)
    techniques_found: Set[LoadingTechnique] = field(default_factory=set)
    loader_classes_used: Set[str] = field(default_factory=set)
    reflection_apis: Set[str] = field(default_factory=set)
    native_loads: Set[str] = field(default_factory=set)
    stats: Dict[str, int] = field(default_factory=dict)
    risk_score: float = 0.0  # 0-10
    risk_summary: str = ""


# ─── 常量定义 ─────────────────────────────────────────────────────


# DEX加载器及其危险性
DEX_LOADERS: Dict[str, tuple] = {
    "Ldalvik/system/DexClassLoader": (
        DynLoadSeverity.CRITICAL,
        "Dynamic DEX loading from file or network",
        "CWE-94",
        "T1407",
    ),
    "Ldalvik/system/PathClassLoader": (
        DynLoadSeverity.HIGH,
        "Dynamic class loading from file system",
        "CWE-427",
        "T1407",
    ),
    "Ldalvik/system/InMemoryDexClassLoader": (
        DynLoadSeverity.CRITICAL,
        "In-memory DEX loading without file storage",
        "CWE-94",
        "T1407",
    ),
    "Ljava/lang/ClassLoader": (
        DynLoadSeverity.MEDIUM,
        "Custom ClassLoader implementation",
        "CWE-427",
        "T1407",
    ),
}

# 反射API
REFLECTION_APIS: Dict[str, tuple] = {
    "Class.forName": (
        DynLoadSeverity.HIGH,
        "Dynamic class lookup via reflection",
        "CWE-470",
        "T1406",
    ),
    "Method.invoke": (
        DynLoadSeverity.HIGH,
        "Dynamic method invocation",
        "CWE-470",
        "T1406",
    ),
    "getClassLoader": (
        DynLoadSeverity.MEDIUM,
        "Access to ClassLoader object",
        "CWE-427",
        "T1406",
    ),
    "getMethod": (
        DynLoadSeverity.MEDIUM,
        "Reflection method retrieval",
        "CWE-470",
        "T1406",
    ),
    "getField": (
        DynLoadSeverity.MEDIUM,
        "Reflection field access",
        "CWE-470",
        "T1406",
    ),
    "getDeclaredMethod": (
        DynLoadSeverity.MEDIUM,
        "Access to private methods via reflection",
        "CWE-470",
        "T1406",
    ),
    "setAccessible": (
        DynLoadSeverity.HIGH,
        "Bypass access control via reflection",
        "CWE-470",
        "T1406",
    ),
}

# Native加载API
NATIVE_LOAD_APIS: Dict[str, tuple] = {
    "System.loadLibrary": (
        DynLoadSeverity.MEDIUM,
        "Native library loading from /system/lib",
        "CWE-427",
        "T1407",
    ),
    "System.load": (
        DynLoadSeverity.HIGH,
        "Native library loading from arbitrary path",
        "CWE-427",
        "T1407",
    ),
    "Runtime.exec": (
        DynLoadSeverity.CRITICAL,
        "Execute arbitrary commands",
        "CWE-78",
        "T1407",
    ),
    "ProcessBuilder": (
        DynLoadSeverity.CRITICAL,
        "Process execution with elevated privileges",
        "CWE-78",
        "T1407",
    ),
    "dlopen": (
        DynLoadSeverity.HIGH,
        "Dynamic native library loading (JNI)",
        "CWE-427",
        "T1407",
    ),
}

# 运行时执行模式
RUNTIME_EXEC_PATTERNS = [
    (r"Runtime\.getRuntime\(\)\.exec\s*\(", "Runtime.exec command execution"),
    (r"ProcessBuilder\s*\(", "ProcessBuilder process launch"),
    (r"java\.lang\.ProcessImpl", "Process creation"),
    (r"java\.lang\.Process", "Process invocation"),
]

# 下载执行组合模式
DOWNLOAD_EXECUTE_PATTERNS = [
    (r"HttpURLConnection.*\.openConnection\(\)", "HTTP connection"),
    (r"URL\s*\(.*http", "URL instantiation"),
    (r"URLClassLoader", "Remote class loading"),
    (r"new\s+URL\s*\(", "URL instantiation"),
]

# 加密DEX模式
ENCRYPTED_DEX_PATTERNS = [
    (r"javax\.crypto\.Cipher", "Encryption/decryption"),
    (r"Cipher\.getInstance\(", "Cipher initialization"),
    (r"javax\.crypto\.spec\.SecretKeySpec", "Secret key creation"),
]

# MITRE ATT&CK Mobile 映射
MITRE_MAPPING = {
    "T1407": "Download New Code at Runtime",
    "T1406": "Obfuscated Files or Information",
    "T1404": "Exploitation for Privilege Escalation",
}

# CWE 映射
CWE_MAP = {
    "CWE-94": "Improper Control of Generation of Code",
    "CWE-427": "Uncontrolled Search Path Element",
    "CWE-470": "Use of Externally-Controlled Input to Select Classes or Code",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command",
}


# ─── 检测引擎 ─────────────────────────────────────────────────────


class DynamicCodeDetector:
    """动态代码加载检测器"""

    def __init__(self) -> None:
        self.result = DynLoadResult()

    def detect(
        self,
        imports: Optional[List[str]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        smali_classes: Optional[List[str]] = None,
    ) -> DynLoadResult:
        """
        检测动态代码加载行为

        Args:
            imports: Dex imports/class references
            symbols: Exported symbols
            strings: 字符串常量
            smali_classes: Smali代码文本

        Returns:
            DynLoadResult检测结果
        """
        self.result = DynLoadResult()

        if imports:
            self._detect_from_imports(imports)

        if symbols:
            self._detect_from_symbols(symbols)

        if strings:
            self._detect_from_strings(strings)

        if smali_classes:
            self._detect_from_smali(smali_classes)

        self._calculate_risk_score()
        self._generate_statistics()

        return self.result

    def _detect_from_imports(self, imports: List[str]) -> None:
        """从imports检测加载器和API"""
        for imp in imports:
            # DEX加载器检测
            for loader_class, (severity, desc, cwe, mitre) in DEX_LOADERS.items():
                if loader_class in imp:
                    self.result.loader_classes_used.add(loader_class)
                    self.result.techniques_found.add(LoadingTechnique.DEX_CLASS_LOADER)
                    indicator = DynLoadIndicator(
                        technique=LoadingTechnique.DEX_CLASS_LOADER,
                        severity=severity,
                        description=desc,
                        evidence=f"Import: {imp}",
                        cwe_id=cwe,
                        mitre_id=mitre,
                    )
                    self.result.indicators.append(indicator)

            # 反射API检测 - 改进匹配逻辑
            for api_name, (severity, desc, cwe, mitre) in REFLECTION_APIS.items():
                # 支持多种格式: "Class.forName", "Ljava/lang/Class;->forName", "forName"等
                # 提取API的方法名称部分
                api_method = api_name.split(".")[-1] if "." in api_name else api_name
                if api_method in imp or api_name.lower() in imp.lower():
                    self.result.reflection_apis.add(api_name)
                    self.result.techniques_found.add(LoadingTechnique.REFLECTION)
                    indicator = DynLoadIndicator(
                        technique=LoadingTechnique.REFLECTION,
                        severity=severity,
                        description=desc,
                        evidence=f"Import: {imp}",
                        cwe_id=cwe,
                        mitre_id=mitre,
                    )
                    self.result.indicators.append(indicator)
                    break  # 避免重复

            # Native加载检测 - 改进匹配逻辑
            for native_api, (severity, desc, cwe, mitre) in NATIVE_LOAD_APIS.items():
                # 支持多种格式
                api_method = native_api.split(".")[-1] if "." in native_api else native_api
                if api_method in imp or native_api.lower() in imp.lower():
                    self.result.native_loads.add(native_api)
                    self.result.techniques_found.add(LoadingTechnique.NATIVE_LOAD)
                    indicator = DynLoadIndicator(
                        technique=LoadingTechnique.NATIVE_LOAD,
                        severity=severity,
                        description=desc,
                        evidence=f"Import: {imp}",
                        cwe_id=cwe,
                        mitre_id=mitre,
                    )
                    self.result.indicators.append(indicator)
                    break  # 避免重复

    def _detect_from_symbols(self, symbols: List[str]) -> None:
        """从symbols检测"""
        for symbol in symbols:
            # Runtime.exec
            if "Runtime" in symbol and "exec" in symbol:
                self.result.techniques_found.add(LoadingTechnique.RUNTIME_EXEC)
                indicator = DynLoadIndicator(
                    technique=LoadingTechnique.RUNTIME_EXEC,
                    severity=DynLoadSeverity.CRITICAL,
                    description="Command execution via Runtime.exec",
                    evidence=f"Symbol: {symbol}",
                    cwe_id="CWE-78",
                    mitre_id="T1407",
                )
                self.result.indicators.append(indicator)

            # ProcessBuilder
            if "ProcessBuilder" in symbol:
                self.result.techniques_found.add(LoadingTechnique.RUNTIME_EXEC)
                indicator = DynLoadIndicator(
                    technique=LoadingTechnique.RUNTIME_EXEC,
                    severity=DynLoadSeverity.CRITICAL,
                    description="Process creation via ProcessBuilder",
                    evidence=f"Symbol: {symbol}",
                    cwe_id="CWE-78",
                    mitre_id="T1407",
                )
                self.result.indicators.append(indicator)

    def _detect_from_strings(self, strings: List[str]) -> None:
        """从字符串检测下载、加密、WebView等模式"""
        for s in strings:
            # 下载执行检测
            for pattern, desc in DOWNLOAD_EXECUTE_PATTERNS:
                if re.search(pattern, s):
                    self.result.techniques_found.add(LoadingTechnique.DOWNLOAD_EXECUTE)
                    indicator = DynLoadIndicator(
                        technique=LoadingTechnique.DOWNLOAD_EXECUTE,
                        severity=DynLoadSeverity.CRITICAL,
                        description=f"Download and execute pattern: {desc}",
                        evidence=f"String: {s[:60]}...",
                        cwe_id="CWE-94",
                        mitre_id="T1407",
                    )
                    self.result.indicators.append(indicator)

            # 加密DEX检测
            for pattern, desc in ENCRYPTED_DEX_PATTERNS:
                if re.search(pattern, s):
                    self.result.techniques_found.add(LoadingTechnique.ENCRYPTED_DEX)
                    indicator = DynLoadIndicator(
                        technique=LoadingTechnique.ENCRYPTED_DEX,
                        severity=DynLoadSeverity.CRITICAL,
                        description=f"Encrypted code loading: {desc}",
                        evidence=f"String: {s[:60]}...",
                        cwe_id="CWE-94",
                        mitre_id="T1407",
                    )
                    self.result.indicators.append(indicator)

            # WebView JS Bridge检测
            if "addJavascriptInterface" in s or "javascript:void" in s:
                self.result.techniques_found.add(LoadingTechnique.WEBVIEW_JS_INTERFACE)
                indicator = DynLoadIndicator(
                    technique=LoadingTechnique.WEBVIEW_JS_INTERFACE,
                    severity=DynLoadSeverity.HIGH,
                    description="WebView JavaScript bridge for code execution",
                    evidence=f"String: {s}",
                    cwe_id="CWE-94",
                    mitre_id="T1407",
                )
                self.result.indicators.append(indicator)

    def _detect_from_smali(self, smali_classes: List[str]) -> None:
        """从Smali代码检测"""
        for smali_code in smali_classes:
            # Runtime.exec检测 - 更通用的模式
            if "Runtime" in smali_code and "exec" in smali_code:
                self.result.techniques_found.add(LoadingTechnique.RUNTIME_EXEC)
                indicator = DynLoadIndicator(
                    technique=LoadingTechnique.RUNTIME_EXEC,
                    severity=DynLoadSeverity.CRITICAL,
                    description="Command execution via Runtime.exec",
                    evidence="Smali contains Runtime.exec pattern",
                    cwe_id="CWE-78",
                    mitre_id="T1407",
                )
                self.result.indicators.append(indicator)

            # InMemoryDexClassLoader检测
            if "InMemoryDexClassLoader" in smali_code:
                self.result.techniques_found.add(LoadingTechnique.IN_MEMORY_DEX)
                self.result.loader_classes_used.add("Ldalvik/system/InMemoryDexClassLoader")
                indicator = DynLoadIndicator(
                    technique=LoadingTechnique.IN_MEMORY_DEX,
                    severity=DynLoadSeverity.CRITICAL,
                    description="In-memory DEX loading without file storage",
                    evidence="Smali contains InMemoryDexClassLoader",
                    cwe_id="CWE-94",
                    mitre_id="T1407",
                )
                self.result.indicators.append(indicator)

    def _calculate_risk_score(self) -> None:
        """计算风险评分 (0-10)"""
        if not self.result.indicators:
            self.result.risk_score = 0.0
            self.result.risk_summary = "No dynamic code loading detected"
            return

        # 基于最高严重级别计算
        max_severity = max(ind.severity.value for ind in self.result.indicators)

        # 风险评分 = (最高严重级别 / 5) * 10
        base_score = (max_severity / DynLoadSeverity.CRITICAL.value) * 10.0

        # 如果有多个关键指标，增加风险
        critical_count = sum(
            1 for ind in self.result.indicators if ind.severity == DynLoadSeverity.CRITICAL
        )
        if critical_count >= 2:
            base_score = min(base_score + 2.0, 10.0)

        self.result.risk_score = min(base_score, 10.0)

        # 生成风险摘要
        technique_count = len(self.result.techniques_found)
        critical_count = sum(
            1 for ind in self.result.indicators if ind.severity == DynLoadSeverity.CRITICAL
        )

        if self.result.risk_score >= 8.0:
            self.result.risk_summary = (
                f"CRITICAL: {critical_count} critical indicators, {technique_count} techniques"
            )
        elif self.result.risk_score >= 6.0:
            self.result.risk_summary = f"HIGH: {len(self.result.indicators)} indicators detected"
        elif self.result.risk_score >= 4.0:
            self.result.risk_summary = f"MEDIUM: {len(self.result.indicators)} indicators detected"
        else:
            self.result.risk_summary = f"LOW: {len(self.result.indicators)} minor indicators"

    def _generate_statistics(self) -> None:
        """生成统计信息"""
        self.result.stats = {
            "total_indicators": len(self.result.indicators),
            "techniques_found": len(self.result.techniques_found),
            "loader_classes": len(self.result.loader_classes_used),
            "reflection_apis": len(self.result.reflection_apis),
            "native_loads": len(self.result.native_loads),
            "critical_count": sum(
                1 for ind in self.result.indicators if ind.severity == DynLoadSeverity.CRITICAL
            ),
            "high_count": sum(
                1 for ind in self.result.indicators if ind.severity == DynLoadSeverity.HIGH
            ),
        }

    def get_summary(self, result: Optional[DynLoadResult] = None) -> Dict[str, Any]:
        """获取检测摘要"""
        res = result or self.result

        technique_names = [t.value for t in res.techniques_found]
        severity_dist = {}

        for ind in res.indicators:
            severity = ind.severity.name
            severity_dist[severity] = severity_dist.get(severity, 0) + 1

        return {
            "total_indicators": len(res.indicators),
            "techniques_found": technique_names,
            "severity_distribution": severity_dist,
            "loader_classes": list(res.loader_classes_used),
            "reflection_apis": list(res.reflection_apis),
            "native_loads": list(res.native_loads),
            "risk_score": f"{res.risk_score:.1f}/10.0",
            "risk_summary": res.risk_summary,
            "statistics": res.stats,
            "top_indicators": [
                {
                    "technique": ind.technique.value,
                    "severity": ind.severity.name,
                    "description": ind.description,
                    "cwe": ind.cwe_id,
                }
                for ind in sorted(res.indicators, key=lambda x: x.severity.value, reverse=True)[:5]
            ],
        }
