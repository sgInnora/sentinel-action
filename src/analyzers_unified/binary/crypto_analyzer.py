"""
加密分析与破解模块
==================

提供二进制/APK中的加密算法识别、弱加密检测和密钥提取能力。

功能:
- 加密算法自动识别
- 弱加密检测
- 密钥提取辅助
- 加密模式分析
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class CryptoType(Enum):
    """加密类型"""

    SYMMETRIC = "symmetric"
    ASYMMETRIC = "asymmetric"
    HASH = "hash"
    KDF = "kdf"
    MAC = "mac"
    UNKNOWN = "unknown"


class CryptoAlgorithm(Enum):
    """加密算法"""

    # 对称加密
    AES = "AES"
    DES = "DES"
    TRIPLE_DES = "3DES"
    RC4 = "RC4"
    RC5 = "RC5"
    BLOWFISH = "Blowfish"
    CHACHA20 = "ChaCha20"
    XOR = "XOR"

    # 非对称加密
    RSA = "RSA"
    DSA = "DSA"
    ECC = "ECC"
    ELGAMAL = "ElGamal"

    # 哈希
    MD5 = "MD5"
    SHA1 = "SHA1"
    SHA256 = "SHA256"
    SHA512 = "SHA512"
    CRC32 = "CRC32"

    # KDF
    PBKDF2 = "PBKDF2"
    BCrypt = "BCrypt"
    Scrypt = "Scrypt"

    # MAC
    HMAC = "HMAC"
    CMAC = "CMAC"

    # 其他
    Custom = "custom"


class CryptoMode(Enum):
    """加密模式"""

    ECB = "ECB"
    CBC = "CBC"
    CTR = "CTR"
    GCM = "GCM"
    CCM = "CCM"
    OFB = "OFB"
    CFB = "CFB"
    XTS = "XTS"
    UNKNOWN = "unknown"


@dataclass
class CryptoFinding:
    """加密发现"""

    algorithm: CryptoAlgorithm
    crypto_type: CryptoType
    mode: Optional[CryptoMode] = None
    key_size: Optional[int] = None
    location: Optional[str] = None
    line_number: Optional[int] = None
    severity: str = "medium"
    description: str = ""
    is_weak: bool = False
    recommendation: str = ""


@dataclass
class CryptoAnalysis:
    """加密分析结果"""

    target: str
    findings: List[CryptoFinding] = field(default_factory=list)
    weak_algorithms: List[str] = field(default_factory=list)
    insecure_modes: List[str] = field(default_factory=list)
    hardcoded_keys: List[str] = field(default_factory=list)
    risk_score: float = 0.0


# 加密算法特征库
CRYPTO_SIGNATURES = {
    # 对称加密
    CryptoAlgorithm.AES: {
        "patterns": [
            rb"AES",
            rb"AES_encrypt",
            rb"AES_decrypt",
            rb"EVP_aes_256",
            rb"aes",
            rb"rijndael",
        ],
        "key_sizes": [128, 192, 256],
        "is_weak": False,
    },
    CryptoAlgorithm.DES: {
        "patterns": [rb"DES", rb"DES_encrypt", rb"EVP_des"],
        "key_sizes": [56],
        "is_weak": True,
        "reason": "DES key size is too small (56-bit)",
    },
    CryptoAlgorithm.RC4: {
        "patterns": [rb"RC4", b"arc4", b"ARC4", b"rc4"],
        "key_sizes": [40, 64, 128],
        "is_weak": True,
        "reason": "RC4 is cryptographically broken",
    },
    CryptoAlgorithm.MD5: {
        "patterns": [rb"MD5", rb"MD5_Init", rb"MD5_Update", rb"md5"],
        "is_weak": True,
        "reason": "MD5 is broken for collision resistance",
    },
    CryptoAlgorithm.SHA1: {
        "patterns": [rb"SHA1", rb"SHA_1", rb"SHA-1"],
        "is_weak": True,
        "reason": "SHA1 is deprecated due to collision attacks",
    },
    CryptoAlgorithm.RSA: {
        "patterns": [b"RSA", b"RSA_generate_key", b"RSA_public_encrypt", b"EVP_PKEY_RSA"],
        "key_sizes": [512, 1024, 2048, 4096],
        "is_weak": True,
        "reason": "RSA-512 is considered weak",
    },
}

# 不安全模式特征
INSECURE_MODES = {
    CryptoMode.ECB: "ECB mode reveals patterns in encrypted data",
    CryptoMode.UNKNOWN: "Unknown mode may be insecure",
}


class CryptoAnalyzer:
    """
    加密分析器

    扫描二进制/源代码中的加密使用。
    """

    def __init__(self) -> None:
        self.findings: List[CryptoFinding] = []
        self.hardcoded_secrets: List[str] = []

    def analyze_binary(self, binary_path: str) -> CryptoAnalysis:
        """
        分析二进制文件中的加密使用

        Args:
            binary_path: 二进制文件路径

        Returns:
            分析结果
        """
        analysis = CryptoAnalysis(target=binary_path)

        try:
            with open(binary_path, "rb") as f:
                data = f.read()

            # 扫描加密特征
            for algo, sig_info in CRYPTO_SIGNATURES.items():
                for pattern in sig_info["patterns"]:
                    if pattern.lower() in data.lower():
                        finding = CryptoFinding(
                            algorithm=algo,
                            crypto_type=self._get_crypto_type(algo),
                            is_weak=sig_info.get("is_weak", False),
                            description=f"Found {algo.value} usage",
                            recommendation=sig_info.get("reason", ""),
                        )
                        analysis.findings.append(finding)

                        if sig_info.get("is_weak"):
                            analysis.weak_algorithms.append(algo.value)

            # 检测硬编码密钥
            analysis.hardcoded_keys = self._find_hardcoded_keys(data)

            # 计算风险评分
            analysis.risk_score = self._calculate_risk_score(analysis)

        except Exception as e:
            logger.error(f"Analysis failed: {e}")

        return analysis

    def analyze_source(self, source_code: str, source_type: str = "c") -> CryptoAnalysis:
        """
        分析源代码中的加密使用

        Args:
            source_code: 源代码
            source_type: 语言类型 (c/java/python/etc)

        Returns:
            分析结果
        """
        analysis = CryptoAnalysis(target=f"source:{source_type}")

        # 简单正则匹配
        for algo, sig_info in CRYPTO_SIGNATURES.items():
            for pattern in sig_info["patterns"]:
                regex = re.compile(pattern, re.IGNORECASE)
                matches = regex.findall(source_code)
                if matches:
                    finding = CryptoFinding(
                        algorithm=algo,
                        crypto_type=self._get_crypto_type(algo),
                        is_weak=sig_info.get("is_weak", False),
                        description=f"Found {algo.value} usage {len(matches)} times",
                    )
                    analysis.findings.append(finding)

        return analysis

    def _get_crypto_type(self, algorithm: CryptoAlgorithm) -> CryptoType:
        """获取加密类型"""
        symmetric = [
            CryptoAlgorithm.AES,
            CryptoAlgorithm.DES,
            CryptoAlgorithm.RC4,
            CryptoAlgorithm.BLOWFISH,
        ]
        asymmetric = [CryptoAlgorithm.RSA, CryptoAlgorithm.DSA, CryptoAlgorithm.ECC]
        hash_algos = [
            CryptoAlgorithm.MD5,
            CryptoAlgorithm.SHA1,
            CryptoAlgorithm.SHA256,
            CryptoAlgorithm.SHA512,
        ]

        if algorithm in symmetric:
            return CryptoType.SYMMETRIC
        if algorithm in asymmetric:
            return CryptoType.ASYMMETRIC
        if algorithm in hash_algos:
            return CryptoType.HASH
        return CryptoType.UNKNOWN

    def _find_hardcoded_keys(self, data: bytes) -> List[str]:
        """查找硬编码密钥"""
        secrets = []

        # 常见密钥模式
        key_patterns = [
            rb"key\s*[=:]\s*['\"]([^'\"]+)['\"]",
            rb"password\s*[=:]\s*['\"]([^'\"]+)['\"]",
            rb"secret\s*[=:]\s*['\"]([^'\"]+)['\"]",
            rb"api[_-]?key\s*[=:]\s*['\"]([^'\"]+)['\"]",
            rb"0x[0-9a-fA-F]{8,}",  # 可能的32位密钥
        ]

        for pattern in key_patterns:
            matches = re.findall(pattern, data, re.IGNORECASE)
            secrets.extend(
                [
                    m.decode("utf-8", errors="ignore") if isinstance(m, bytes) else m
                    for m in matches[:10]
                ]
            )

        return secrets[:20]  # 限制返回数量

    def _calculate_risk_score(self, analysis: CryptoAnalysis) -> float:
        """计算风险评分"""
        score = 0.0

        # 弱算法
        score += len(analysis.weak_algorithms) * 2.0

        # 硬编码密钥
        score += len(analysis.hardcoded_keys) * 1.5

        # 不安全模式
        score += len(analysis.insecure_modes) * 1.0

        return min(score / 10.0, 10.0)


class KeyExtractor:
    """
    密钥提取辅助工具

    通过内存分析辅助密钥提取。
    """

    def __init__(self) -> None:
        self.potential_keys: List[Dict] = []

    def extract_from_memory(self, memory_dump: bytes) -> List[Dict]:
        """
        从内存Dump中提取可能密钥

        Args:
            memory_dump: 内存数据

        Returns:
            可能的密钥列表
        """
        keys = []

        # 常见密钥长度
        key_lengths = [16, 24, 32, 40, 48, 64, 128, 256]

        for length in key_lengths:
            # 搜索固定长度的随机数据
            # 简化实现：查找熵值高的区域
            for i in range(0, len(memory_dump) - length, 16):
                chunk = memory_dump[i : i + length]
                entropy = self._calculate_entropy(chunk)

                if entropy > 7.0:  # 高熵可能是加密数据
                    keys.append(
                        {
                            "offset": hex(i),
                            "length": length,
                            "entropy": entropy,
                            "data": chunk.hex()[:32] + "...",
                        }
                    )

        return keys

    def _calculate_entropy(self, data: bytes) -> float:
        """计算香农熵"""
        if not data:
            return 0.0

        from collections import Counter

        counter = Counter(data)
        length = len(data)

        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * (probability.bit_length() - 1)

        return entropy

    def find_xor_key(self, ciphertext: bytes, known_plaintext: bytes) -> Optional[int]:
        """
        尝试XOR解密并推断密钥

        Args:
            ciphertext: 密文
            known_plaintext: 已知明文

        Returns:
            可能的XOR密钥
        """
        if len(ciphertext) != len(known_plaintext):
            return None

        # 尝试每个字节的XOR密钥
        key_bytes = []
        for c, p in zip(ciphertext, known_plaintext):
            key_bytes.append(c ^ p)

        # 检查是否是重复密钥
        for key_len in range(1, len(key_bytes) + 1):
            key = bytes(key_bytes[:key_len])
            if self._is_repeating_key(key, key_bytes):
                return int.from_bytes(key, "big")

        return None

    def _is_repeating_key(self, key: bytes, data: bytes) -> bool:
        """检查是否是重复密钥"""
        key_len = len(key)
        for i in range(0, len(data), key_len):
            chunk = data[i : i + key_len]
            if len(chunk) == key_len:
                test_key = bytes([c ^ d for c, d in zip(chunk, key)])
                if all(b in range(32, 127) or b == 0 for b in test_key):
                    return True
        return False


# 便捷函数
def analyze_crypto(target: str, target_type: str = "binary") -> CryptoAnalysis:
    """
    便捷函数: 分析加密使用

    Args:
        target: 目标文件/代码
        target_type: binary/source

    Returns:
        分析结果
    """
    analyzer = CryptoAnalyzer()

    if target_type == "binary":
        return analyzer.analyze_binary(target)
    return analyzer.analyze_source(target)


__all__ = [
    "CryptoAnalyzer",
    "KeyExtractor",
    "CryptoType",
    "CryptoAlgorithm",
    "CryptoMode",
    "CryptoFinding",
    "CryptoAnalysis",
    "analyze_crypto",
]
