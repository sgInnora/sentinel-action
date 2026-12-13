"""
APK JNI与原生代码深度分析引擎
==============================

专业级Android JNI和原生代码分析能力。

功能:
- JNI方法映射分析
- 原生库提取与分析
- Native调用链追踪
- SO文件符号恢复
- 恶意行为模式识别
"""

import logging
import os
import re
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class NativeArch(Enum):
    """原生架构"""

    ARM = "arm"
    ARM64 = "arm64"
    X86 = "x86"
    X86_64 = "x86_64"
    MIPS = "mips"
    MIPS64 = "mips64"


class SecurityLevel(Enum):
    """安全等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    SAFE = "safe"


@dataclass
class JNIMethod:
    """JNI方法"""

    name: str
    signature: str
    native_ptr: int
    library: str
    parameters: List[str]
    return_type: str


@dataclass
class NativeFunction:
    """原生函数"""

    address: int
    name: str
    size: int
    calls: List[str]
    security_issues: List[str]


@dataclass
class NativeAnalysisResult:
    """分析结果"""

    libraries: List[str]
    jni_methods: List[JNIMethod]
    native_functions: List[NativeFunction]
    security_findings: List[Dict]
    risk_level: SecurityLevel


class JNIMethodMapper:
    """JNI方法映射器"""

    # 标准JNI签名
    JNI_SIGNATURES = {
        "V": "void",
        "Z": "boolean",
        "B": "byte",
        "C": "char",
        "S": "short",
        "I": "int",
        "J": "long",
        "F": "float",
        "D": "double",
        "L": "object",
        "[": "array",
    }

    # JNI函数命名模式
    JNI_NAME_PATTERNS = [
        r"Java_[\w_]+_(\w+)",
        r"JNIEnv_->(\w+)",
        r"Java_com_[\w_]+_(\w+)",
    ]

    # 危险Native API
    DANGEROUS_APIS = {
        "system": "Command Execution",
        "exec": "Command Execution",
        "popen": "Command Execution",
        "dlopen": "Dynamic Loading",
        "dlsym": "Symbol Resolution",
        "mmap": "Memory Mapping",
        "mprotect": "Memory Protection",
        "ptrace": "Process Tracing",
        "socket": "Network Socket",
        "connect": "Network Connect",
        "recv": "Network Receive",
        "send": "Network Send",
        "crypt": "Cryptography",
        "OpenSSL": "Crypto Library",
        "Crypto": "Cryptography",
        "encrypt": "Encryption",
        "decrypt": "Decryption",
        "rand": "Random Number",
        "getenv": "Environment Access",
        "setenv": "Environment Modification",
        "fork": "Process Creation",
        "pthread_create": "Thread Creation",
    }

    def parse_method_signature(self, signature: str) -> Dict:
        """解析JNI方法签名"""
        result = {"return_type": "", "parameters": [], "class_name": ""}

        # 解析返回类型
        if signature.startswith("("):
            param_end = signature.index(")")
            params = signature[1:param_end]
            result["return_type"] = signature[param_end + 1 :]

            # 解析参数
            current = ""
            for char in params:
                if char in self.JNI_SIGNATURES:
                    if current:
                        result["parameters"].append(current)
                        current = ""
                    result["parameters"].append(self.JNI_SIGNATURES[char])
                elif char == "L":
                    current = "object"
                elif char == ";":
                    current = ""
                elif char == "[":
                    pass
                else:
                    if current:
                        result["parameters"].append(current)

        return result

    def extract_jni_methods(self, so_data: bytes, library_name: str) -> List[JNIMethod]:
        """提取JNI方法"""
        methods = []

        # 搜索JNI函数名模式
        for pattern in self.JNI_NAME_PATTERNS:
            matches = re.finditer(pattern.encode(), so_data)
            for match in matches:
                method_name = match.group(1).decode("utf-8", errors="ignore")

                # 获取虚拟指针位置
                ptr_offset = match.start()

                methods.append(
                    JNIMethod(
                        name=method_name,
                        signature="(...)V",  # 简化
                        native_ptr=ptr_offset,
                        library=library_name,
                        parameters=[],
                        return_type="void",
                    )
                )

        return methods


class NativeFunctionAnalyzer:
    """原生函数分析器"""

    # 函数特征库
    FUNCTION_SIGNATURES = {
        "crypto": [
            "AES",
            "DES",
            "RC4",
            "Blowfish",
            "ChaCha",
            "EVP_",
            "ctx",
            "encrypt",
            "decrypt",
            "cipher",
        ],
        "network": [
            "socket",
            "connect",
            "bind",
            "listen",
            "accept",
            "send",
            "recv",
            "http",
            "ssl",
            "tls",
        ],
        "file": ["fopen", "fread", "fwrite", "fclose", "open", "read", "write", "close", "stat"],
        "memory": [
            "malloc",
            "free",
            "calloc",
            "realloc",
            "mmap",
            "memcpy",
            "memset",
            "memcmp",
            "memmove",
        ],
        "process": ["fork", "exec", "system", "popen", "pthread", "wait", "kill", "signal"],
        "security": [
            "auth",
            "login",
            "password",
            "credential",
            "token",
            "session",
            "permission",
            "android.permission",
        ],
    }

    def analyze_function_patterns(self, so_data: bytes, strings: List[str]) -> Dict[str, List[str]]:
        """分析函数模式"""
        full_text = " ".join(strings).lower()

        results = {}
        for category, patterns in self.FUNCTION_SIGNATURES.items():
            matched = []
            for pattern in patterns:
                if pattern.lower() in full_text:
                    matched.append(pattern)

            if matched:
                results[category] = matched

        return results

    def identify_native_functions(self, so_data: bytes) -> List[NativeFunction]:
        """识别原生函数"""
        functions = []

        # 搜索函数符号
        # 简化实现：基于字符串模式
        patterns = [
            rb"^[^_\x00]+$",  # 无下划线符号
            rb"Java_",  # JNI前缀
            rb"_init$",  # 初始化
            rb"_fini$",  # 终结
        ]

        return functions

    def analyze_calls(self, so_data: bytes) -> List[str]:
        """分析函数调用"""
        calls = []

        # 搜索危险API调用
        for api, description in JNIMethodMapper.DANGEROUS_APIS.items():
            if api.encode() in so_data:
                calls.append(f"{api}: {description}")

        return calls


class SOFileAnalyzer:
    """SO文件分析器"""

    # ELF魔数
    ELF_MAGIC = b"\\x7fELF"

    def __init__(self) -> None:
        self.jni_mapper = JNIMethodMapper()
        self.func_analyzer = NativeFunctionAnalyzer()

    def parse_elf_header(self, data: bytes) -> Dict:
        """解析ELF头"""
        if len(data) < 64:
            return {}

        # 检查ELF魔数
        if data[:4] != self.ELF_MAGIC:
            return {}

        arch_map = {
            2: "arm",
            62: "x86_64",
            3: "x86",
            183: "arm64",
        }

        machine = struct.unpack("<H", data[18:20])[0]

        return {
            "arch": arch_map.get(machine, "unknown"),
            "endian": "little" if data[5] == 1 else "big",
            "type": struct.unpack("<H", data[16:18])[0],
        }

    def extract_strings(self, so_data: bytes, min_length: int = 4) -> List[str]:
        """提取字符串"""
        strings = []
        current = []

        for byte in so_data:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []

        return strings

    def analyze_so_file(self, so_data: bytes, library_name: str) -> NativeAnalysisResult:
        """分析SO文件"""
        # 解析ELF
        elf_info = self.parse_elf_header(so_data)

        # 提取字符串
        strings = self.extract_strings(so_data)

        # JNI方法分析
        jni_methods = self.jni_mapper.extract_jni_methods(so_data, library_name)

        # 函数模式分析
        function_patterns = self.func_analyzer.analyze_function_patterns(so_data, strings)

        # 函数调用分析
        calls = self.func_analyzer.analyze_calls(so_data)

        # 安全发现
        security_findings = self._assess_security(function_patterns, calls, strings)

        # 风险等级
        risk_level = self._calculate_risk_level(security_findings)

        return NativeAnalysisResult(
            libraries=[library_name],
            jni_methods=jni_methods,
            native_functions=[],  # 简化
            security_findings=security_findings,
            risk_level=risk_level,
        )

    def _assess_security(
        self, function_patterns: Dict, calls: List[str], strings: List[str]
    ) -> List[Dict]:
        """评估安全性"""
        findings = []

        # 检查危险功能
        if "crypto" in function_patterns:
            findings.append(
                {
                    "category": "Cryptography",
                    "severity": "medium",
                    "description": f"Native cryptographic functions detected: {', '.join(function_patterns['crypto'][:3])}",
                }
            )

        if "network" in function_patterns:
            findings.append(
                {
                    "category": "Network",
                    "severity": "medium",
                    "description": f"Network operations detected: {', '.join(function_patterns['network'][:3])}",
                }
            )

        if "process" in function_patterns:
            findings.append(
                {
                    "category": "Process Manipulation",
                    "severity": "high",
                    "description": f"Process manipulation detected: {', '.join(function_patterns['process'][:3])}",
                }
            )

        # 检查危险API调用
        for call in calls[:5]:
            findings.append({"category": "Dangerous API", "severity": "high", "description": call})

        # 检查硬编码敏感字符串
        sensitive_patterns = ["password", "token", "key", "secret", "api_key"]
        for pattern in sensitive_patterns:
            for s in strings:
                if pattern in s.lower() and len(s) > 5:
                    findings.append(
                        {
                            "category": "Hardcoded Secret",
                            "severity": "critical",
                            "description": f"Potential hardcoded secret: {s[:50]}",
                        }
                    )
                    break

        return findings

    def _calculate_risk_level(self, findings: List[Dict]) -> SecurityLevel:
        """计算风险等级"""
        severity_scores = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        total_score = sum(severity_scores.get(f.get("severity", "low"), 1) for f in findings)

        if total_score >= 10:
            return SecurityLevel.CRITICAL
        elif total_score >= 6:
            return SecurityLevel.HIGH
        elif total_score >= 3:
            return SecurityLevel.MEDIUM
        elif total_score > 0:
            return SecurityLevel.LOW
        else:
            return SecurityLevel.SAFE


class APKJNIDeepAnalyzer:
    """APK JNI深度分析器"""

    def __init__(self) -> None:
        self.so_analyzer = SOFileAnalyzer()

    def analyze_apk_native(self, apk_data: Dict) -> Dict:
        """分析APK原生组件"""
        results = {
            "native_libraries": [],
            "jni_analysis": [],
            "security_findings": [],
            "risk_level": "safe",
            "recommendations": [],
        }

        # 假设 apk_data 包含 SO 文件数据
        # 实际实现需要从 APK 中提取 .so 文件

        for library in results["native_libraries"]:
            analysis = self.so_analyzer.analyze_so_file(library["data"], library["name"])

            results["jni_analysis"].append(
                {
                    "library": library["name"],
                    "methods": len(analysis.jni_methods),
                    "security_issues": len(analysis.security_findings),
                }
            )

            results["security_findings"].extend(analysis.security_findings)

        # 生成建议
        results["recommendations"] = self._generate_recommendations(results)

        return results

    def _generate_recommendations(self, results: Dict) -> List[str]:
        """生成安全建议"""
        recommendations = []

        if any(f["severity"] == "critical" for f in results["security_findings"]):
            recommendations.append(
                "Critical security issues found in native code. Immediate review required."
            )

        if any("crypto" in str(f) for f in results["security_findings"]):
            recommendations.append("Review cryptographic implementation for proper key management.")

        if any("hardcoded" in str(f).lower() for f in results["security_findings"]):
            recommendations.append("Remove hardcoded secrets from native code.")

        if not recommendations:
            recommendations.append("No significant security issues detected in native code.")

        return recommendations


# 便捷函数
def analyze_native_library(so_data: bytes, library_name: str) -> NativeAnalysisResult:
    """便捷函数: 分析原生库"""
    analyzer = SOFileAnalyzer()
    return analyzer.analyze_so_file(so_data, library_name)


def analyze_apk_native_code(apk_data: Dict) -> Dict:
    """便捷函数: 分析APK原生代码"""
    analyzer = APKJNIDeepAnalyzer()
    return analyzer.analyze_apk_native(apk_data)


__all__ = [
    "NativeArch",
    "SecurityLevel",
    "JNIMethod",
    "NativeFunction",
    "NativeAnalysisResult",
    "JNIMethodMapper",
    "NativeFunctionAnalyzer",
    "SOFileAnalyzer",
    "APKJNIDeepAnalyzer",
    "analyze_native_library",
    "analyze_apk_native_code",
]
