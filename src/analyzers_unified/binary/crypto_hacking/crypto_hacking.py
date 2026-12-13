"""
高级加密破解系统
==============

企业级加密分析和破解能力。

功能:
- 密文分析
- 密钥恢复
- 加密模式识别
- 侧信道分析准备
- 弱加密检测
"""

import base64
import logging
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class CryptoAlgorithm(Enum):
    """加密算法类型"""

    AES = "aes"
    DES = "des"
    RSA = "rsa"
    RC4 = "rc4"
    BLOWFISH = "blowfish"
    CHACHA20 = "chacha20"
    XOR = "xor"
    CUSTOM = "custom"


class CipherMode(Enum):
    """加密模式"""

    ECB = "ecb"
    CBC = "cbc"
    CTR = "ctr"
    GCM = "gcm"
    OFB = "ofb"
    CFB = "cfb"
    UNKNOWN = "unknown"


@dataclass
class CryptoFinding:
    """加密分析发现"""

    algorithm: CryptoAlgorithm
    mode: CipherMode
    severity: str
    description: str
    weakness: str
    recommendation: str


class CiphertextAnalyzer:
    """密文分析器"""

    # 加密算法特征常量
    AES_CONSTANTS = [
        bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),
        bytes.fromhex("0b01fc71397b4028bf25e9eae54236b1"),
    ]

    RSA_EXPONENTS = [3, 17, 65537]

    def analyze(self, ciphertext: bytes) -> Dict[str, Any]:
        """分析密文"""
        results = {
            "algorithm": self._detect_algorithm(ciphertext),
            "mode": self._detect_mode(ciphertext),
            "entropy": self._calculate_entropy(ciphertext),
            "block_size": self._estimate_block_size(ciphertext),
            "is_repeating": self._check_repeating_patterns(ciphertext),
        }

        return results

    def _detect_algorithm(self, data: bytes) -> CryptoAlgorithm:
        """检测加密算法"""
        # 检查长度
        if len(data) < 16:
            return CryptoAlgorithm.UNKNOWN

        # 检查RSA特征
        if self._looks_like_rsa(data):
            return CryptoAlgorithm.RSA

        # 检查熵
        entropy = self._calculate_entropy(data)

        if entropy > 7.5:
            # 高熵可能是AES/RC4
            if len(data) % 16 == 0:
                return CryptoAlgorithm.AES
            if len(data) % 8 == 0:
                return CryptoAlgorithm.DES
            return CryptoAlgorithm.RC4
        if entropy > 5.0:
            return CryptoAlgorithm.XOR

        return CryptoAlgorithm.UNKNOWN

    def _looks_like_rsa(self, data: bytes) -> bool:
        """检查是否像RSA"""
        # RSA密文通常128/256/512字节
        if len(data) in [128, 256, 512]:
            # 检查是否为有效的大整数
            return True
        return False

    def _detect_mode(self, ciphertext: bytes) -> CipherMode:
        """检测加密模式"""
        if len(ciphertext) < 32:
            return CipherMode.UNKNOWN

        # ECB模式: 相同明文块产生相同密文块
        block_size = 16
        blocks = [ciphertext[i : i + block_size] for i in range(0, len(ciphertext), block_size)]

        unique_blocks = set(blocks)
        if len(unique_blocks) < len(blocks) * 0.3:
            return CipherMode.ECB

        # CTR模式: 每次计数不同，随机访问
        # 简化检测

        return CipherMode.UNKNOWN

    def _calculate_entropy(self, data: bytes) -> float:
        """计算熵"""
        if not data:
            return 0.0

        from collections import Counter

        length = len(data)
        freq = Counter(data)

        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * (p.bit_length() - 1)

        return entropy

    def _estimate_block_size(self, data: bytes) -> int:
        """估计块大小"""
        # 常见块大小
        for size in [16, 8, 32]:
            if len(data) % size == 0:
                return size
        return 0

    def _check_repeating_patterns(self, data: bytes) -> bool:
        """检查重复模式"""
        if len(data) < 32:
            return False

        # 检查是否有重复块
        block_size = 16
        blocks = [data[i : i + block_size] for i in range(0, len(data), block_size)]

        return len(set(blocks)) < len(blocks)


class WeakCryptoDetector:
    """弱加密检测器"""

    WEAK_ALGORITHMS = {
        "DES": {
            "key_size": 56,
            "severity": "HIGH",
            "reason": "56-bit key can be brute-forced",
            "recommendation": "Use AES-256",
        },
        "RC4": {
            "key_size": 40,
            "severity": "HIGH",
            "reason": "Cryptographically broken",
            "recommendation": "Use ChaCha20 or AES-GCM",
        },
        "MD5": {
            "key_size": 128,
            "severity": "HIGH",
            "reason": "Collision attacks feasible",
            "recommendation": "Use SHA-256+",
        },
        "SHA1": {
            "key_size": 160,
            "severity": "MEDIUM",
            "reason": "Deprecated by NIST",
            "recommendation": "Use SHA-256",
        },
        "ECB": {
            "mode": "ECB",
            "severity": "HIGH",
            "reason": "Reveals patterns in plaintext",
            "recommendation": "Use GCM or CBC with random IV",
        },
    }

    def detect_weak_crypto(self, binary_data: bytes, strings: List[str]) -> List[CryptoFinding]:
        """检测弱加密"""
        findings = []

        data_str = binary_data.decode("utf-8", errors="ignore")

        # 检测弱算法
        for algo, info in self.WEAK_ALGORITHMS.items():
            if algo in data_str or algo in strings:
                findings.append(
                    CryptoFinding(
                        algorithm=CryptoAlgorithm.CUSTOM,
                        mode=CipherMode.UNKNOWN,
                        severity=info["severity"],
                        description=f"Weak algorithm detected: {algo}",
                        weakness=info["reason"],
                        recommendation=info["recommendation"],
                    )
                )

        # 检测硬编码密钥
        self._detect_hardcoded_keys(binary_data, findings)

        # 检测ECB模式
        if b"ECB" in binary_data:
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.AES,
                    mode=CipherMode.ECB,
                    severity="HIGH",
                    description="ECB mode detected",
                    weakness="Reveals encryption patterns",
                    recommendation="Use GCM or CBC mode",
                )
            )

        return findings

    def _detect_hardcoded_keys(self, binary_data: bytes, findings: List[CryptoFinding]) -> None:
        """检测硬编码密钥"""
        # 常见密钥模式
        key_patterns = [
            (16, "AES-128 key"),
            (24, "AES-192 key"),
            (32, "AES-256 key"),
            (8, "DES key"),
        ]

        data = binary_data

        # 简单检测: 查找熵值高的连续字节
        for length, algo_name in key_patterns:
            for i in range(len(data) - length):
                chunk = data[i : i + length]
                entropy = self._calculate_entropy(chunk)

                # 高熵字节序列可能是密钥
                if entropy > 7.0:
                    findings.append(
                        CryptoFinding(
                            algorithm=(
                                CryptoAlgorithm.AES if "AES" in algo_name else CryptoAlgorithm.DES
                            ),
                            mode=CipherMode.UNKNOWN,
                            severity="CRITICAL",
                            description=f"Possible hardcoded key: {algo_name}",
                            weakness="Key can be extracted",
                            recommendation="Use secure key management",
                        )
                    )
                    break

    def _calculate_entropy(self, data: bytes) -> float:
        """计算熵"""
        if not data:
            return 0.0

        from collections import Counter

        length = len(data)
        freq = Counter(data)

        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                import math

                entropy -= p * math.log2(p)

        return entropy


class KeyRecoveryAssistant:
    """密钥恢复助手"""

    def analyze_key_derivation(self, binary_data: bytes, disassembly: List[Dict]) -> Dict[str, Any]:
        """分析密钥派生"""
        results = {"key_sources": [], "derivation_functions": [], "weak_patterns": []}

        # 检测常见密钥来源
        key_sources = {
            "getSharedPreferences": "Android SharedPreferences",
            "getString": "Hardcoded string",
            "System.getProperty": "System property",
            "Environment": "Environment variable",
        }

        data_str = binary_data.decode("utf-8", errors="ignore")

        for source, desc in key_sources.items():
            if source in data_str:
                results["key_sources"].append({"source": source, "description": desc})

        # 检测PBKDF2/BCrypt使用
        if "PBKDF2" in data_str:
            results["derivation_functions"].append("PBKDF2")
        if "BCrypt" in data_str:
            results["derivation_functions"].append("BCrypt")

        # 检测弱模式
        if "MD5" in data_str or "SHA1" in data_str:
            results["weak_patterns"].append("Weak hash function for key derivation")

        return results


class EncryptionProtocolAnalyzer:
    """加密协议分析器"""

    # 常见协议特征
    PROTOCOL_SIGNATURES = {
        "TLS": [b"\x16\x03", b"\x80"],
        "HTTP": [b"GET ", b"POST ", b"HTTP/"],
        "WebSocket": [b"Upgrade:", b"Sec-WebSocket"],
        "SSH": [b"SSH-"],
        "SSL": [b"\x16\x03\x00", b"\x16\x03\x01"],
    }

    def analyze_protocol(self, data: bytes, is_encrypted: bool) -> Dict[str, Any]:
        """分析加密协议"""
        results = {
            "protocol": self._identify_protocol(data),
            "is_encrypted": is_encrypted,
            "issues": [],
        }

        # 检测问题
        if is_encrypted and results["protocol"] == "HTTP":
            results["issues"].append("Data appears to be encrypted HTTP")

        # 检测TLS版本
        if results["protocol"] == "TLS":
            results["tls_version"] = self._detect_tls_version(data)

        return results

    def _identify_protocol(self, data: bytes) -> str:
        """识别协议"""
        for proto, sigs in self.PROTOCOL_SIGNATURES.items():
            for sig in sigs:
                if sig in data[:50]:
                    return proto
        return "UNKNOWN"

    def _detect_tls_version(self, data: bytes) -> str:
        """检测TLS版本"""
        if len(data) < 3:
            return "UNKNOWN"

        version = data[1:3]

        if version == b"\x03\x00":
            return "SSL 3.0"
        if version == b"\x03\x01":
            return "TLS 1.0"
        if version == b"\x03\x02":
            return "TLS 1.1"
        if version == b"\x03\x03":
            return "TLS 1.2"
        if version == b"\x03\x04":
            return "TLS 1.3"

        return "UNKNOWN"


class CryptoAnalyzer:
    """加密分析主类"""

    def __init__(self) -> None:
        self.ciphertext_analyzer = CiphertextAnalyzer()
        self.weak_detector = WeakCryptoDetector()
        self.key_recovery = KeyRecoveryAssistant()
        self.protocol_analyzer = EncryptionProtocolAnalyzer()

    def analyze(
        self,
        binary_data: bytes,
        ciphertext: bytes = None,
        strings: List[str] = None,
        disassembly: List[Dict] = None,
    ) -> Dict[str, Any]:
        """完整加密分析"""
        results = {
            "ciphertext_analysis": None,
            "weak_crypto": [],
            "key_derivation": None,
            "protocol_analysis": None,
            "risk_level": "LOW",
        }

        # 1. 密文分析
        if ciphertext:
            results["ciphertext_analysis"] = self.ciphertext_analyzer.analyze(ciphertext)

        # 2. 弱加密检测
        results["weak_crypto"] = self.weak_detector.detect_weak_crypto(binary_data, strings or [])

        # 3. 密钥派生分析
        if disassembly:
            results["key_derivation"] = self.key_recovery.analyze_key_derivation(
                binary_data, disassembly
            )

        # 4. 协议分析
        results["protocol_analysis"] = self.protocol_analyzer.analyze_protocol(
            binary_data, bool(ciphertext)
        )

        # 5. 计算风险等级
        results["risk_level"] = self._calculate_risk(results["weak_crypto"])

        return results

    def _calculate_risk(self, weak_crypto: List[CryptoFinding]) -> str:
        """计算风险等级"""
        severity_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

        max_severity = 0
        for finding in weak_crypto:
            sev = severity_map.get(finding.severity.upper(), 0)
            max_severity = max(max_severity, sev)

        if max_severity >= 4:
            return "CRITICAL"
        if max_severity >= 3:
            return "HIGH"
        if max_severity >= 2:
            return "MEDIUM"
        return "LOW"


# 便捷函数
def analyze_crypto(
    binary_data: bytes, ciphertext: bytes = None, strings: List[str] = None
) -> Dict[str, Any]:
    """便捷函数: 加密分析"""
    analyzer = CryptoAnalyzer()
    return analyzer.analyze(binary_data, ciphertext, strings)


__all__ = [
    "CryptoAlgorithm",
    "CipherMode",
    "CryptoFinding",
    "CiphertextAnalyzer",
    "WeakCryptoDetector",
    "KeyRecoveryAssistant",
    "EncryptionProtocolAnalyzer",
    "CryptoAnalyzer",
    "analyze_crypto",
]
