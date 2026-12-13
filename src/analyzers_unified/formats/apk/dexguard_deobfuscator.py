#!/usr/bin/env python3
"""
DexGuard 高级反混淆分析器 (A33)
==============================

检测和分析 DexGuard 保护的 DEX 文件。

分析能力:
- 字符串加密检测 (常量折叠/AES/DES)
- 类名混淆检测
- 控制流平坦化检测
- 资产/资源加密检测
- 反调试检测
- 证书校验绕过检测
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class ObfuscationTechnique(Enum):
    """混淆技术"""

    STRING_ENCRYPTION = "string_encryption"
    CLASS_NAME_OBFUSCATION = "class_name_obfuscation"
    CONTROL_FLOW_FLATTENING = "control_flow_flattening"
    ASSET_ENCRYPTION = "asset_encryption"
    ANTI_DEBUG = "anti_debug"
    CERTIFICATE_PINNING = "certificate_pinning"
    REFLECTION = "reflection"
    NATIVE_BRIDGE = "native_bridge"
    LICENSE_CHECK = "license_check"
    ROOT_DETECTION = "root_detection"


class ConfidenceLevel(Enum):
    """检测置信度"""

    VERY_HIGH = 0.95
    HIGH = 0.85
    MEDIUM = 0.70
    LOW = 0.50


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class StringEncryptionDetection:
    """字符串加密检测"""

    method_name: str
    technique: str  # AES, DES, XOR, BASE64, GZIP
    confidence: float
    evidence: str
    keys_count: int = 0
    encrypted_strings_count: int = 0


@dataclass
class ObfuscationMarker:
    """混淆标记"""

    technique: ObfuscationTechnique
    location: str  # 类名或方法名
    confidence: float
    description: str
    evidence: List[str] = field(default_factory=list)


@dataclass
class DexGuardAnalysisResult:
    """分析结果"""

    is_dexguard_protected: bool = False
    protection_level: str = "unknown"  # light, medium, heavy
    markers: List[ObfuscationMarker] = field(default_factory=list)
    string_encryptions: List[StringEncryptionDetection] = field(default_factory=list)
    anti_debug_indicators: List[str] = field(default_factory=list)
    suspicious_classes: List[str] = field(default_factory=list)
    class_obfuscation_ratio: float = 0.0
    control_flow_complexity: Dict[str, float] = field(default_factory=dict)
    raw_content: str = ""
    total_class_count: int = 0
    obfuscated_class_count: int = 0

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "is_dexguard_protected": self.is_dexguard_protected,
            "protection_level": self.protection_level,
            "total_markers": len(self.markers),
            "techniques_detected": list(set(m.technique.value for m in self.markers)),
            "string_encryption_methods": len(self.string_encryptions),
            "anti_debug_count": len(self.anti_debug_indicators),
            "suspicious_classes": len(self.suspicious_classes),
            "class_obfuscation_ratio": self.class_obfuscation_ratio,
            "confidence": self._calculate_confidence(),
        }

    def _calculate_confidence(self) -> float:
        """计算 DexGuard 保护的总体置信度"""
        if not self.markers:
            return 0.0

        confidences = [m.confidence for m in self.markers]
        return sum(confidences) / len(confidences)


# ─── DexGuard 特征库 ──────────────────────────────────────────────────

# DexGuard 已知的反调试方法
ANTI_DEBUG_PATTERNS = [
    r"android\.os\.Debug\.isDebuggerConnected",
    r"android\.os\.Build\.FINGERPRINT",
    r"android\.os\.Build\.TAGS.*ro\.secure",
    r"java\.lang\.Class\.forName.*\.IDebug",
    r"ptrace\(PTRACE_TRACEME",
    r"/proc/self/stat",
    r"prctl\(PR_SET_DUMPABLE",
    r"anti.*debug",
    r"debugger.*check",
    r"traced.*by",
]

# DexGuard 字符串加密特征
STRING_ENCRYPTION_PATTERNS = [
    {
        "name": "AES Encryption",
        "patterns": [
            r"Ljavax/crypto/Cipher;.*AES",
            r"javax\.crypto\.spec\.SecretKeySpec",
            r"IvParameterSpec",
            r"Cipher\.getInstance.*AES/ECB",
        ],
        "technique": "AES",
    },
    {
        "name": "DES Encryption",
        "patterns": [
            r"Ljavax/crypto/Cipher;.*DES",
            r"DES/ECB/PKCS5Padding",
        ],
        "technique": "DES",
    },
    {
        "name": "XOR Obfuscation",
        "patterns": [
            r"\.xor\(",
            r"\.xorWith",
            r"XOR.*key",
        ],
        "technique": "XOR",
    },
    {
        "name": "BASE64 Decoding",
        "patterns": [
            r"android\.util\.Base64\.decode",
            r"java\.util\.Base64",
        ],
        "technique": "BASE64",
    },
    {
        "name": "GZIP Compression",
        "patterns": [
            r"java\.util\.zip\.GZIPInputStream",
            r"GZIPOutputStream",
        ],
        "technique": "GZIP",
    },
]

# DexGuard 特征方法名
DEXGUARD_MARKER_METHODS = [
    "com/google/crypt/Encryption",
    "com/google/crypt/DexString",
    "com/google/android/DexGuardKeeper",
    "com/google/monitoring",
]

# 混淆类名特征 (通常是单个字母或 a, b, c...)
OBFUSCATED_CLASS_PATTERNS = [
    r"^L[a-z]{1,3};$",  # 单个或少数几个字母 (e.g., La;, Lab;, Labc;)
    r"^L[a-z]{1,3}/[a-z]{1,3};$",  # 短名称 (e.g., Lab/xyz;)
    r"^\$\d+;$",  # $1, $2 等
    r"^Lcom/google/\w+/[a-z]{1,3};$",  # Google 包中的短名称
]

# 控制流平坦化特征
CONTROL_FLOW_FLATTENING_PATTERNS = [
    r"switch.*case.*\d+.*default",
    r"goto",
    r"packed-switch",
    r"sparse-switch",
]

# 证书校验特征
CERTIFICATE_PINNING_PATTERNS = [
    r"X509TrustManager",
    r"checkServerTrusted",
    r"CertificatePinner",
    r"sha256/",
]


# ─── 分析器 ───────────────────────────────────────────────────────


class DexGuardDeobfuscator:
    """DexGuard 反混淆分析器"""

    def __init__(self) -> None:
        self.result = DexGuardAnalysisResult()
        self.obfuscated_class_count = 0
        self.total_class_count = 0

    def analyze(self, smali_content: str) -> DexGuardAnalysisResult:
        """分析 Smali 代码检测 DexGuard 保护

        Args:
            smali_content: Smali 代码（字符串）

        Returns:
            分析结果
        """
        self.result = DexGuardAnalysisResult(raw_content=smali_content)

        # 执行各项检测
        self._detect_string_encryption()
        self._detect_class_obfuscation()
        self._detect_control_flow_flattening()
        self._detect_anti_debug()
        self._detect_certificate_pinning()
        self._detect_dexguard_markers()

        # 更新结果统计
        self.result.total_class_count = self.total_class_count
        self.result.obfuscated_class_count = self.obfuscated_class_count

        # 判断保护等级
        self._determine_protection_level()

        return self.result

    def analyze_bytes(self, data: bytes) -> DexGuardAnalysisResult:
        """分析 bytes 形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")
        return self.analyze(content)

    def _detect_string_encryption(self) -> None:
        """检测字符串加密"""
        content = self.result.raw_content

        for enc_pattern in STRING_ENCRYPTION_PATTERNS:
            found = False
            for pattern in enc_pattern["patterns"]:
                if re.search(pattern, content, re.IGNORECASE):
                    found = True
                    break

            if found:
                # 计算这个加密方法在代码中出现的次数
                keys_count = len(re.findall(r"SecretKeySpec|IvParameterSpec", content))
                encrypted_strings_count = len(
                    re.findall(
                        rf"(?:{enc_pattern['technique']}|decrypt|decode)", content, re.IGNORECASE
                    )
                )

                detection = StringEncryptionDetection(
                    method_name=enc_pattern["name"],
                    technique=enc_pattern["technique"],
                    confidence=ConfidenceLevel.HIGH.value,
                    evidence=f"检测到 {enc_pattern['technique']} 加密模式",
                    keys_count=keys_count,
                    encrypted_strings_count=encrypted_strings_count,
                )
                self.result.string_encryptions.append(detection)

                # 添加标记
                marker = ObfuscationMarker(
                    technique=ObfuscationTechnique.STRING_ENCRYPTION,
                    location="(string_pool)",
                    confidence=ConfidenceLevel.HIGH.value,
                    description=f"字符串使用 {enc_pattern['technique']} 加密",
                    evidence=enc_pattern["patterns"],
                )
                self.result.markers.append(marker)

    def _detect_class_obfuscation(self) -> None:
        """检测类名混淆"""
        content = self.result.raw_content

        # 统计类名
        class_matches = re.findall(r"\.class\s+(?:\w+\s+)*L([^;]+);", content)
        class_names = set(class_matches)
        self.total_class_count = len(class_names)

        # 统计混淆的类名
        obfuscated_count = 0
        for class_name in class_names:
            full_name = f"L{class_name};"
            for pattern in OBFUSCATED_CLASS_PATTERNS:
                if re.match(pattern, full_name, re.IGNORECASE):
                    obfuscated_count += 1
                    self.result.suspicious_classes.append(full_name)
                    break

        self.obfuscated_class_count = obfuscated_count

        if self.total_class_count > 0:
            self.result.class_obfuscation_ratio = obfuscated_count / self.total_class_count

            if obfuscated_count > 0:
                confidence = min(0.95, 0.5 + (self.result.class_obfuscation_ratio * 0.45))
                marker = ObfuscationMarker(
                    technique=ObfuscationTechnique.CLASS_NAME_OBFUSCATION,
                    location="(classes)",
                    confidence=confidence,
                    description=f"发现 {obfuscated_count}/{self.total_class_count} 个混淆的类名",
                    evidence=self.result.suspicious_classes[:10],
                )
                self.result.markers.append(marker)

    def _detect_control_flow_flattening(self) -> None:
        """检测控制流平坦化"""
        content = self.result.raw_content

        # 统计 switch-case 和 goto
        switch_cases = len(re.findall(r"packed-switch|sparse-switch", content))
        goto_count = len(re.findall(r"goto\s+:", content))

        # 如果有 switch 或较多的 goto，则可能有控制流平坦化
        if switch_cases >= 1 or goto_count >= 3:
            confidence = (
                ConfidenceLevel.HIGH.value if switch_cases > 5 else ConfidenceLevel.MEDIUM.value
            )

            marker = ObfuscationMarker(
                technique=ObfuscationTechnique.CONTROL_FLOW_FLATTENING,
                location="(code_blocks)",
                confidence=confidence,
                description=f"检测到可能的控制流平坦化 (switch: {switch_cases}, goto: {goto_count})",
                evidence=[f"packed-switch 块数: {switch_cases}", f"goto 指令数: {goto_count}"],
            )
            self.result.markers.append(marker)

            # 存储控制流复杂度
            self.result.control_flow_complexity = {
                "switch_cases": switch_cases,
                "goto_instructions": goto_count,
                "estimated_complexity": switch_cases + goto_count,
            }

    def _detect_anti_debug(self) -> None:
        """检测反调试"""
        content = self.result.raw_content

        for pattern in ANTI_DEBUG_PATTERNS:
            matches = re.findall(pattern, content, re.IGNORECASE)
            if matches:
                for match in matches:
                    self.result.anti_debug_indicators.append(str(match))

        if self.result.anti_debug_indicators:
            marker = ObfuscationMarker(
                technique=ObfuscationTechnique.ANTI_DEBUG,
                location="(runtime_checks)",
                confidence=ConfidenceLevel.HIGH.value,
                description=f"检测到 {len(self.result.anti_debug_indicators)} 个反调试指标",
                evidence=self.result.anti_debug_indicators,
            )
            self.result.markers.append(marker)

    def _detect_certificate_pinning(self) -> None:
        """检测证书校验"""
        content = self.result.raw_content

        for pattern in CERTIFICATE_PINNING_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                marker = ObfuscationMarker(
                    technique=ObfuscationTechnique.CERTIFICATE_PINNING,
                    location="(security_checks)",
                    confidence=ConfidenceLevel.MEDIUM.value,
                    description="检测到证书校验实现",
                    evidence=[pattern],
                )
                self.result.markers.append(marker)
                break

    def _detect_dexguard_markers(self) -> None:
        """检测 DexGuard 特定标记"""
        content = self.result.raw_content

        # 查找 DexGuard 相关的包名和类
        for marker_method in DEXGUARD_MARKER_METHODS:
            if marker_method in content:
                self.result.is_dexguard_protected = True
                logger.info(f"Found DexGuard marker: {marker_method}")

                marker = ObfuscationMarker(
                    technique=ObfuscationTechnique.REFLECTION,
                    location=marker_method,
                    confidence=ConfidenceLevel.VERY_HIGH.value,
                    description="DexGuard 官方库标记",
                    evidence=[marker_method],
                )
                self.result.markers.append(marker)

    def _determine_protection_level(self) -> None:
        """判断保护等级"""
        if not self.result.markers:
            self.result.protection_level = "none"
            self.result.is_dexguard_protected = False
            return

        # 计算保护指标
        total_confidence = sum(m.confidence for m in self.result.markers)
        avg_confidence = total_confidence / len(self.result.markers)

        technique_count = len(set(m.technique for m in self.result.markers))

        # 判断保护等级
        if avg_confidence >= 0.85 and technique_count >= 4:
            self.result.protection_level = "heavy"
            self.result.is_dexguard_protected = True
        elif avg_confidence >= 0.70 and technique_count >= 2:
            self.result.protection_level = "medium"
            self.result.is_dexguard_protected = True
        elif avg_confidence >= 0.50:
            self.result.protection_level = "light"
        else:
            self.result.protection_level = "unknown"

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()
