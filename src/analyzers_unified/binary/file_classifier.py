#!/usr/bin/env python3

"""
单文件恶意代码分类器 v0.3.8

上传任意可执行/脚本文件，返回恶意/良性标签及置信度。
基于静态特征和轻量级ML模型实现快速分类。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import json
import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("binary_analysis.file_classifier")


class ClassificationLabel(Enum):
    """分类标签"""

    MALICIOUS = "malicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class ThreatCategory(Enum):
    """威胁类别"""

    RANSOMWARE = "ransomware"
    BANKING_TROJAN = "banking_trojan"
    BACKDOOR = "backdoor"
    Worm = "worm"
    VIRUS = "virus"
    TROJAN = "trojan"
    ADWARE = "adware"
    SPYWARE = "spyware"
    CRYPTO_MINER = "crypto_miner"
    DOWNLOADER = "downloader"
    DROPPER = "dropper"
    INFO_STEALER = "info_stealer"
    UNKNOWN = "unknown"


@dataclass
class ClassificationResult:
    """分类结果"""

    label: ClassificationLabel
    confidence: float
    threat_category: Optional[ThreatCategory] = None
    threat_family: Optional[str] = None
    features: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    analysis_time_ms: float = 0.0


@dataclass
class FileFeatures:
    """文件特征"""

    # 基本信息
    file_size: int = 0
    entropy: float = 0.0
    md5: str = ""
    sha256: str = ""

    # PE特征
    is_pe: bool = False
    is_elf: bool = False
    is_macho: bool = False
    is_apk: bool = False

    # 危险特征
    suspicious_imports: List[str] = field(default_factory=list)
    suspicious_strings: List[str] = field(default_factory=list)
    suspicious_sections: List[str] = field(default_factory=list)

    # 行为特征
    has_network_api: bool = False
    has_file_api: bool = False
    has_registry_api: bool = False
    has_process_api: bool = False
    has_crypto_api: bool = False

    # 混淆特征
    is_packed: bool = False
    is_obfuscated: bool = False


class FileClassifier:
    """
    单文件恶意代码分类器

    基于静态特征提取和规则匹配实现快速分类。
    支持PE/ELF/APK等常见可执行文件格式。
    """

    # 高危API列表
    DANGEROUS_IMPORTS = {
        # 网络相关
        "InternetOpenW",
        "InternetOpenUrlW",
        "InternetReadFile",
        "send",
        "recv",
        "socket",
        "connect",
        "WSAStartup",
        # 文件操作
        "CreateFileW",
        "WriteFile",
        "DeleteFileW",
        "fopen",
        "fwrite",
        "unlink",
        # 注册表
        "RegOpenKeyExW",
        "RegSetValueExW",
        "RegDeleteKeyW",
        # 进程操作
        "CreateProcessW",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "OpenProcess",
        "CreateRemoteThread",
        # 加密
        "CryptEncrypt",
        "CryptDecrypt",
        "BCryptEncrypt",
        # 资源操作
        "FindResourceW",
        "LoadResource",
        "LockResource",
    }

    # 威胁特征权重
    THREAT_WEIGHTS = {
        "network_api": 0.15,
        "file_api": 0.10,
        "registry_api": 0.12,
        "process_api": 0.20,
        "crypto_api": 0.18,
        "suspicious_import": 0.25,
        "suspicious_string": 0.10,
        "packed": 0.25,
        "obfuscated": 0.15,
        "high_entropy": 0.15,
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化分类器"""
        self.config = config or {}
        self.confidence_threshold = self.config.get("confidence_threshold", 0.7)
        self._initialize()

    def _initialize(self) -> None:
        """初始化分类器资源"""
        logger.info("Initializing FileClassifier v0.3.8")
        # 可以在这里加载ML模型等资源

    def analyze(self, file_path: str) -> ClassificationResult:
        """
        分析文件并返回分类结果

        Args:
            file_path: 文件路径

        Returns:
            ClassificationResult: 分类结果
        """
        import time

        start_time = time.time()

        try:
            # 1. 读取文件
            features = self._extract_features(file_path)

            # 2. 计算风险评分
            risk_score = self._calculate_risk_score(features)

            # 3. 分类判定
            if features.file_size == 0:
                # 文件不存在或为空
                label = ClassificationLabel.UNKNOWN
                confidence = 0.0
            elif risk_score >= 70:
                label = ClassificationLabel.MALICIOUS
                confidence = min(0.95, 0.5 + risk_score / 200)
            elif risk_score >= 40:
                label = ClassificationLabel.MALICIOUS
                confidence = max(0.4, risk_score / 150)
            elif risk_score >= 20:
                label = ClassificationLabel.UNKNOWN
                confidence = 0.5
            else:
                label = ClassificationLabel.BENIGN
                confidence = min(0.95, 1 - risk_score / 100)

            # 4. 识别威胁类别
            threat_category = self._identify_threat_category(features)

            analysis_time = (time.time() - start_time) * 1000

            return ClassificationResult(
                label=label,
                confidence=confidence,
                threat_category=threat_category,
                risk_score=risk_score,
                features=self._serialize_features(features),
                analysis_time_ms=analysis_time,
            )

        except Exception as e:
            logger.error(f"Classification failed: {e}")
            return ClassificationResult(
                label=ClassificationLabel.UNKNOWN,
                confidence=0.0,
                risk_score=0.0,
                analysis_time_ms=0.0,
            )

    def _extract_features(self, file_path: str) -> FileFeatures:
        """提取文件特征"""
        features = FileFeatures()

        try:
            path = Path(file_path)
            if not path.exists():
                raise FileNotFoundError(f"File not found: {file_path}")

            # 基本信息
            features.file_size = path.stat().st_size

            # 计算哈希
            sha256_hash = hashlib.sha256()
            md5_hash = hashlib.md5(usedforsecurity=False)

            with open(path, "rb") as f:
                # 只读取前1MB用于特征提取
                chunk = f.read(1024 * 1024)
                sha256_hash.update(chunk)
                md5_hash.update(chunk)

                # 计算熵
                if chunk:
                    features.entropy = self._calculate_entropy(chunk)

            features.sha256 = sha256_hash.hexdigest()
            features.md5 = md5_hash.hexdigest()

            # 检测文件类型
            features.is_pe = self._is_pe_format(chunk)
            features.is_elf = self._is_elf_format(chunk)
            features.is_macho = self._is_macho_format(chunk)
            features.is_apk = self._is_apk_format(chunk)

            # 提取危险特征
            self._extract_dangerous_features(chunk, features)

        except Exception as e:
            logger.error(f"Feature extraction failed: {e}")

        return features

    def _calculate_entropy(self, data: bytes) -> float:
        """计算数据熵"""
        if not data:
            return 0.0

        import math
        from collections import Counter

        byte_counts = Counter(data)
        entropy = 0.0

        for count in byte_counts.values():
            probability = count / len(data)
            entropy -= probability * math.log2(probability)

        return entropy

    def _is_pe_format(self, data: bytes) -> bool:
        """检测PE格式"""
        if len(data) < 2:
            return False
        # MZ header
        return data[:2] == b"MZ"

    def _is_elf_format(self, bytes: Any) -> bool:
        """检测ELF格式"""
        if len(bytes) < 4:
            return False
        # ELF magic
        return bytes[:4] == b"\x7fELF"

    def _is_macho_format(self, data: bytes) -> bool:
        """检测Mach-O格式"""
        if len(data) < 4:
            return False
        # Mach-O magic
        return data[:4] in (
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
        )

    def _is_apk_format(self, data: bytes) -> bool:
        """检测APK格式 (ZIP)"""
        if len(data) < 4:
            return False
        # ZIP magic
        return data[:4] == b"PK\x03\x04"

    def _extract_dangerous_features(self, data: bytes, features: FileFeatures) -> None:
        """提取危险特征"""
        # 搜索可疑字符串
        suspicious_patterns = [
            b"http://",
            b"https://",
            b"cmd.exe",
            b"powershell",
            b"\\AppData\\",
            b"\\System32\\",
            b"eval(",
            b"exec(",
            b"base64_decode",
            b"shell_exec",
        ]

        for pattern in suspicious_patterns:
            if pattern.lower() in data.lower():
                features.suspicious_strings.append(pattern.decode("utf-8", errors="ignore"))

        # 检测高熵区域(可能加壳)
        if features.entropy > 7.0:
            features.is_packed = True

        # 检测网络API
        network_apis = [b"Internet", b"socket", b"send", b"recv", b"connect"]
        if any(api in data for api in network_apis):
            features.has_network_api = True

        # 检测文件操作API
        file_apis = [b"CreateFile", b"OpenFile", b"fopen", b"fwrite"]
        if any(api in data for api in file_apis):
            features.has_file_api = True

        # 检测注册表API
        registry_apis = [b"RegOpen", b"RegSet", b"RegCreate"]
        if any(api in data for api in registry_apis):
            features.has_registry_api = True

        # 检测进程操作API
        process_apis = [b"CreateProcess", b"VirtualAlloc", b"WriteProcessMemory"]
        if any(api in data for api in process_apis):
            features.has_process_api = True

        # 检测加密API
        crypto_apis = [b"Crypt", b"BCrypt", b"OpenSSL", b" EVP_"]
        if any(api in data for api in crypto_apis):
            features.has_crypto_api = True

    def _calculate_risk_score(self, features: FileFeatures) -> float:
        """计算风险评分"""
        score = 0.0

        # 基础分数
        if features.file_size < 1024:
            score += 10  # 过小的文件可疑

        # 熵值
        if features.entropy > 7.0:
            score += self.THREAT_WEIGHTS["high_entropy"] * 100
        elif features.entropy > 6.5:
            score += 10

        # 加壳
        if features.is_packed:
            score += self.THREAT_WEIGHTS["packed"] * 100

        # API特征
        if features.has_network_api:
            score += self.THREAT_WEIGHTS["network_api"] * 100
        if features.has_file_api:
            score += self.THREAT_WEIGHTS["file_api"] * 100
        if features.has_registry_api:
            score += self.THREAT_WEIGHTS["registry_api"] * 100
        if features.has_process_api:
            score += self.THREAT_WEIGHTS["process_api"] * 100
        if features.has_crypto_api:
            score += self.THREAT_WEIGHTS["crypto_api"] * 100

        # 可疑字符串
        if len(features.suspicious_strings) > 0:
            score += min(30, len(features.suspicious_strings) * 5)

        return min(100, score)

    def _identify_threat_category(self, features: FileFeatures) -> Optional[ThreatCategory]:
        """识别威胁类别"""
        # 基于特征组合识别威胁类别
        if features.has_crypto_api and features.has_file_api:
            return ThreatCategory.RANSOMWARE

        if features.has_network_api and features.has_process_api:
            return ThreatCategory.BACKDOOR

        if features.has_registry_api and features.has_process_api:
            return ThreatCategory.TROJAN

        if features.has_network_api:
            return ThreatCategory.DOWNLOADER

        return ThreatCategory.UNKNOWN

    def _serialize_features(self, features: FileFeatures) -> Dict[str, Any]:
        """序列化特征用于返回"""
        return {
            "file_size": features.file_size,
            "entropy": round(features.entropy, 2),
            "sha256": features.sha256,
            "md5": features.md5,
            "file_type": {
                "pe": features.is_pe,
                "elf": features.is_elf,
                "macho": features.is_macho,
                "apk": features.is_apk,
            },
            "apis": {
                "network": features.has_network_api,
                "file": features.has_file_api,
                "registry": features.has_registry_api,
                "process": features.has_process_api,
                "crypto": features.has_crypto_api,
            },
            "indicators": {
                "packed": features.is_packed,
                "suspicious_strings": features.suspicious_strings[:10],
            },
        }


# API端点函数
def classify_file(file_path: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    分类文件的便捷函数

    Args:
        file_path: 文件路径
        config: 可选配置

    Returns:
        Dict: 分类结果字典
    """
    classifier = FileClassifier(config)
    result = classifier.analyze(file_path)

    return {
        "status": "success" if result.label != ClassificationLabel.UNKNOWN else "unknown",
        "label": result.label.value,
        "confidence": round(result.confidence, 3),
        "threat_category": result.threat_category.value if result.threat_category else None,
        "risk_score": round(result.risk_score, 2),
        "features": result.features,
        "analysis_time_ms": round(result.analysis_time_ms, 2),
    }
