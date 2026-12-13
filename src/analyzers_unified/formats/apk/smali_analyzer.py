#!/usr/bin/env python3
"""
Smali 字节码安全分析器 (A2)
==========================

检测Smali字节码中的安全风险。

分析能力:
- 危险API调用检测 (invoke-virtual/direct/static)
- 反射调用检测 (Class.forName)
- JNI调用检测 (native方法和加载)
- 可疑方法链识别
- 密码学API使用
- 权限检查逃避
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class APIRiskLevel(Enum):
    """API风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class InvokeType(Enum):
    """调用类型"""

    INVOKE_VIRTUAL = "invoke-virtual"
    INVOKE_DIRECT = "invoke-direct"
    INVOKE_STATIC = "invoke-static"
    INVOKE_SUPER = "invoke-super"
    INVOKE_INTERFACE = "invoke-interface"


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class SmaliInstruction:
    """Smali指令"""

    opcode: str
    operands: List[str] = field(default_factory=list)
    method_ref: Optional[str] = None
    class_ref: Optional[str] = None
    line_number: int = 0
    raw_line: str = ""


@dataclass
class DangerousAPICall:
    """危险API调用"""

    api_name: str
    risk_level: APIRiskLevel
    description: str
    method_class: str
    invoke_type: InvokeType
    line_numbers: List[int] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)


@dataclass
class ReflectionCall:
    """反射调用"""

    pattern: str  # "Class.forName", "getDeclaredMethod", etc.
    class_name: str
    method_name: str
    line_numbers: List[int] = field(default_factory=list)
    description: str = ""


@dataclass
class JNICall:
    """JNI调用"""

    method_name: str
    method_class: str
    line_numbers: List[int] = field(default_factory=list)
    is_jni_onload: bool = False


@dataclass
class CryptoUsage:
    """密码学API使用"""

    crypto_class: str
    algorithm: str
    is_weak: bool
    line_numbers: List[int] = field(default_factory=list)
    evidence: str = ""


@dataclass
class SmaliAnalysisResult:
    """Smali分析结果"""

    dangerous_apis: List[DangerousAPICall] = field(default_factory=list)
    reflection_calls: List[ReflectionCall] = field(default_factory=list)
    jni_calls: List[JNICall] = field(default_factory=list)
    obfuscated_methods: List[str] = field(default_factory=list)
    crypto_usage: List[CryptoUsage] = field(default_factory=list)
    permission_checks: List[str] = field(default_factory=list)
    raw_content: str = ""
    total_instructions: int = 0

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        risk_counts = {level.value: 0 for level in APIRiskLevel}
        for api in self.dangerous_apis:
            risk_counts[api.risk_level.value] += 1

        return {
            "total_instructions": self.total_instructions,
            "dangerous_api_count": len(self.dangerous_apis),
            "api_risk_levels": risk_counts,
            "reflection_calls": len(self.reflection_calls),
            "jni_calls": len(self.jni_calls),
            "obfuscated_methods": len(self.obfuscated_methods),
            "crypto_usage": len(self.crypto_usage),
            "permission_checks": len(self.permission_checks),
        }


# ─── 危险API签名库 ────────────────────────────────────────────────────

DANGEROUS_APIS = {
    # 系统命令执行
    "java/lang/Runtime": {
        "exec": APIRiskLevel.CRITICAL,
    },
    "java/lang/ProcessBuilder": {
        "start": APIRiskLevel.CRITICAL,
    },
    # 反射机制
    "java/lang/Class": {
        "forName": APIRiskLevel.HIGH,
        "getDeclaredMethod": APIRiskLevel.HIGH,
        "getMethod": APIRiskLevel.HIGH,
        "newInstance": APIRiskLevel.MEDIUM,
    },
    # 文件操作
    "java/io/FileInputStream": {
        "<init>": APIRiskLevel.MEDIUM,
    },
    "java/io/FileOutputStream": {
        "<init>": APIRiskLevel.MEDIUM,
    },
    # 网络操作
    "java/net/Socket": {
        "<init>": APIRiskLevel.MEDIUM,
    },
    "java/net/ServerSocket": {
        "<init>": APIRiskLevel.MEDIUM,
    },
    # 密码学（危险算法）
    "javax/crypto/Cipher": {
        "getInstance": APIRiskLevel.HIGH,
    },
    # 设备信息获取
    "android/telephony/TelephonyManager": {
        "getDeviceId": APIRiskLevel.HIGH,
        "getSubscriberId": APIRiskLevel.HIGH,
        "getLine1Number": APIRiskLevel.HIGH,
    },
    # 位置获取
    "android/location/LocationManager": {
        "requestLocationUpdates": APIRiskLevel.HIGH,
    },
    # SMS操作
    "android/telephony/SmsManager": {
        "sendTextMessage": APIRiskLevel.CRITICAL,
    },
    # Intent操作
    "android/content/Intent": {
        "putExtra": APIRiskLevel.MEDIUM,
        "getStringExtra": APIRiskLevel.MEDIUM,
    },
    # SharedPreferences
    "android/content/SharedPreferences": {
        "getString": APIRiskLevel.MEDIUM,
    },
}

# 反射调用模式
REFLECTION_PATTERNS = [
    (r"Class\.forName", "Class.forName"),
    (r"getDeclaredMethod", "getDeclaredMethod"),
    (r"getMethod(?!\s*\()", "getMethod"),
    (r"getDeclaredConstructor", "getDeclaredConstructor"),
    (r"getConstructor", "getConstructor"),
]

# 密码学API
CRYPTO_APIS = {
    "javax/crypto/Cipher": "Cipher",
    "javax/crypto/KeyGenerator": "KeyGenerator",
    "java/security/MessageDigest": "MessageDigest",
    "java/security/Signature": "Signature",
    "java/security/SecureRandom": "SecureRandom",
    "javax/crypto/spec/SecretKeySpec": "SecretKeySpec",
}

# 不安全的密码学算法
WEAK_CRYPTO_ALGORITHMS = {
    "DES",
    "3DES",
    "RC4",
    "MD5",
    "SHA1",
    "MD2",
    "MD4",
    "RIPEMD-128",
    "RIPEMD-160",
}

# 可疑的方法名称模式（可能是混淆）
OBFUSCATION_PATTERNS = [
    r"^[a-z]$",  # 单个字母
    r"^[a-z]{2}$",  # 两个字母
    r"^[a-zA-Z]{1,3}$",  # 1-3个字母
    r"^_+\d+$",  # _123
    r"^\$\$?\w+$",  # $$var
]


# ─── 分析器 ───────────────────────────────────────────────────────


class SmaliAnalyzer:
    """Smali字节码分析器"""

    def __init__(self) -> None:
        self.result = SmaliAnalysisResult()
        self.current_class = ""
        self.current_method = ""

    def analyze(self, smali_content: str) -> SmaliAnalysisResult:
        """分析Smali字节码

        Args:
            smali_content: Smali文件内容（字符串）

        Returns:
            分析结果
        """
        self.result = SmaliAnalysisResult(raw_content=smali_content)
        lines = smali_content.split("\n")
        self.result.total_instructions = len(lines)

        for line_num, line in enumerate(lines, 1):
            self._process_line(line, line_num)

        return self.result

    def analyze_bytes(self, data: bytes) -> SmaliAnalysisResult:
        """分析bytes形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")
        return self.analyze(content)

    def _process_line(self, line: str, line_num: int) -> None:
        """处理单行Smali"""
        line = line.strip()
        if not line or line.startswith("#"):
            return

        # 提取类信息
        if line.startswith(".class"):
            # Smali: .class <access_flags> L<class_name>;
            match = re.search(r"(L\S+;)", line)
            if match:
                self.current_class = match.group(1)

        # 提取方法信息
        if line.startswith(".method"):
            # Smali: .method <access_flags> <method_name>(<params>)<return>
            match = re.search(r"(\S+\([^)]*\)\S+)", line)
            if match:
                self.current_method = match.group(1)
                # 在新方法时检测混淆
                self._check_obfuscation(self.current_method)

        # 检测JNI_OnLoad
        if "JNI_OnLoad" in line:
            jni_call = JNICall(
                method_name="JNI_OnLoad",
                method_class=self.current_class,
                line_numbers=[line_num],
                is_jni_onload=True,
            )
            self.result.jni_calls.append(jni_call)

        # 检测native方法
        if "native" in line and self.current_method:
            jni_call = JNICall(
                method_name=self.current_method,
                method_class=self.current_class,
                line_numbers=[line_num],
                is_jni_onload=False,
            )
            # 避免重复
            if not any(
                j.method_name == jni_call.method_name and j.method_class == jni_call.method_class
                for j in self.result.jni_calls
            ):
                self.result.jni_calls.append(jni_call)

        # 检测invoke指令
        if any(line.startswith(inv.value) for inv in InvokeType):
            self._analyze_invoke(line, line_num)

        # 检测反射调用
        self._analyze_reflection(line, line_num)

        # 检测密码学API
        self._analyze_crypto(line, line_num)

        # 检测权限检查
        if "checkPermission" in line or "checkSelfPermission" in line:
            self.result.permission_checks.append(line)

    def _analyze_invoke(self, line: str, line_num: int) -> None:
        """分析invoke指令"""
        # 提取被调用的类和方法
        # 格式: invoke-xxx {v0, v1}, Lcom/example/Class;->method(II)V
        # 或带范围: invoke-xxx {v0 .. v5}, Lcom/example/Class;->method(II)V
        # 更宽松的模式：查找 L...->...的模式
        match = re.search(r"(L[^\s;]*;)->([\w<>]+)", line)
        if not match:
            return

        class_name_raw = match.group(1)  # 格式: Ljava/lang/Runtime;
        method_sig = match.group(2)

        # 规范化类名：移除 L 和 ;
        class_name_normalized = class_name_raw.lstrip("L").rstrip(";")

        # 从方法签名中提取方法名
        method_name = re.sub(r"\(.*\)", "", method_sig)  # 移除参数部分

        # 检查是否是危险API
        if class_name_normalized in DANGEROUS_APIS:
            if method_name in DANGEROUS_APIS[class_name_normalized]:
                risk_level = DANGEROUS_APIS[class_name_normalized][method_name]
                api_call = DangerousAPICall(
                    api_name=f"{class_name_raw}->{method_name}",
                    risk_level=risk_level,
                    description=self._get_api_description(class_name_normalized, method_name),
                    method_class=class_name_raw,
                    invoke_type=self._get_invoke_type(line),
                    line_numbers=[line_num],
                    evidence=[line],
                )
                self.result.dangerous_apis.append(api_call)

    def _analyze_reflection(self, line: str, line_num: int) -> None:
        """分析反射调用"""
        for pattern, pattern_name in REFLECTION_PATTERNS:
            if re.search(pattern, line):
                reflection = ReflectionCall(
                    pattern=pattern_name,
                    class_name=self.current_class,
                    method_name=self.current_method,
                    line_numbers=[line_num],
                    description=f"Reflection: {pattern_name}",
                )
                self.result.reflection_calls.append(reflection)
                break

    def _analyze_crypto(self, line: str, line_num: int) -> None:
        """分析密码学API"""
        for crypto_class, crypto_name in CRYPTO_APIS.items():
            # 检查两种格式：java/security/X 和 Ljava/security/X;
            if crypto_class in line or f"L{crypto_class};" in line:
                # 检查是否使用了弱算法
                is_weak = False
                algorithm = "unknown"
                for weak_algo in WEAK_CRYPTO_ALGORITHMS:
                    if weak_algo.lower() in line.lower():
                        is_weak = True
                        algorithm = weak_algo
                        break

                crypto = CryptoUsage(
                    crypto_class=crypto_name,
                    algorithm=algorithm,
                    is_weak=is_weak,
                    line_numbers=[line_num],
                    evidence=line,
                )
                self.result.crypto_usage.append(crypto)
                break

    def _check_obfuscation(self, method_name: str) -> None:
        """检查方法名是否被混淆"""
        # 从完整方法签名提取仅方法名部分（去除返回类型）
        # 格式: methodName()V 或 a()V
        method_name_only = method_name.split("(")[0] if "(" in method_name else method_name

        for pattern in OBFUSCATION_PATTERNS:
            if (
                re.match(pattern, method_name_only)
                and method_name_only not in self.result.obfuscated_methods
            ):
                self.result.obfuscated_methods.append(method_name_only)
                break

    def _get_invoke_type(self, line: str) -> InvokeType:
        """获取调用类型"""
        if "invoke-virtual" in line:
            return InvokeType.INVOKE_VIRTUAL
        elif "invoke-direct" in line:
            return InvokeType.INVOKE_DIRECT
        elif "invoke-static" in line:
            return InvokeType.INVOKE_STATIC
        elif "invoke-super" in line:
            return InvokeType.INVOKE_SUPER
        elif "invoke-interface" in line:
            return InvokeType.INVOKE_INTERFACE
        return InvokeType.INVOKE_VIRTUAL

    @staticmethod
    def _get_api_description(class_name: str, method_name: str) -> str:
        """获取API描述"""
        descriptions = {
            "java/lang/Runtime": "系统命令执行",
            "java/lang/ProcessBuilder": "进程构建",
            "java/lang/Class": "反射机制",
            "java/io/FileInputStream": "文件读取",
            "java/io/FileOutputStream": "文件写入",
            "java/net/Socket": "网络连接",
            "android/telephony/SmsManager": "短信操作",
            "android/telephony/TelephonyManager": "设备信息获取",
            "android/location/LocationManager": "位置信息获取",
        }
        return descriptions.get(class_name, "Unknown API")

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()
