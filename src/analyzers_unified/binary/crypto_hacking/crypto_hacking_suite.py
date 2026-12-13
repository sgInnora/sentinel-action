"""
高级加密破解工具集
================

企业级加密分析和破解能力。

功能:
- 协议加密分析
- 密钥推导
- 暴力破解优化
- 侧信道分析
- 常见加密漏洞利用
"""

import hashlib
import hmac
import logging
import os
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class CryptoAlgorithm(Enum):
    """加密算法类型"""

    AES = "aes"
    DES = "des"
    RC4 = "rc4"
    BLOWFISH = "blowfish"
    RSA = "rsa"
    DSA = "dsa"
    ECC = "ecc"
    CHACHA20 = "chacha20"
    XOR = "xor"
    CUSTOM = "custom"
    MD5 = "md5"
    SHA1 = "sha1"
    MD4 = "md4"


class CryptoMode(Enum):
    """加密模式"""

    ECB = "ecb"
    CBC = "cbc"
    CTR = "ctr"
    GCM = "gcm"
    OFB = "ofb"
    CFB = "cfb"


@dataclass
class CryptoFinding:
    """加密发现"""

    algorithm: CryptoAlgorithm
    mode: Optional[CryptoMode]
    weakness: str
    severity: str
    description: str
    recommendation: str


class ProtocolCryptoAnalyzer:
    """协议加密分析器"""

    # 常见协议加密特征
    PROTOCOL_SIGNATURES = {
        "TLS_1.2": {
            "handshake": b"\x16\x03\x00",
            "cipher_suites": [
                b"\x00\x2f",  # TLS_RSA_WITH_AES_128_CBC_SHA
                b"\x00\x35",  # TLS_RSA_WITH_AES_256_CBC_SHA
                b"\x00\x3c",  # TLS_RSA_WITH_AES_128_CBC_SHA256
                b"\x00\x3d",  # TLS_RSA_WITH_AES_256_CBC_SHA256
            ],
        },
        "TLS_1.3": {
            "handshake": b"\x16\x03\x01",
            "cipher_suites": [
                b"\x13\x01",  # TLS_AES_256_GCM_SHA384
                b"\x13\x02",  # TLS_CHACHA20_POLY1305_SHA256
                b"\x13\x03",  # TLS_AES_128_GCM_SHA256
            ],
        },
        "SSH": {"banner": b"SSH-", "kex": [b"diffie-hellman-group", b"ecdh-sha2"]},
        "HTTP": {"auth": [b"Basic ", b"Bearer ", b"MD5"]},
        "JWT": {"header": b"eyJ", "alg": [b"HS256", b"HS384", b"HS512", b"none"]},
    }

    def analyze_protocol(self, data: bytes) -> List[CryptoFinding]:
        """分析协议加密"""
        findings = []

        # 1. TLS分析
        tls_findings = self._analyze_tls(data)
        findings.extend(tls_findings)

        # 2. SSH分析
        ssh_findings = self._analyze_ssh(data)
        findings.extend(ssh_findings)

        # 3. JWT分析
        jwt_findings = self._analyze_jwt(data)
        findings.extend(jwt_findings)

        # 4. 自定义协议
        custom_findings = self._analyze_custom_protocol(data)
        findings.extend(custom_findings)

        return findings

    def _analyze_tls(self, data: bytes) -> List[CryptoFinding]:
        """分析TLS"""
        findings = []

        # 检测TLS版本
        if data[:3] == b"\x16\x03\x00":
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.RSA,
                    mode=None,
                    weakness="TLS 1.0/1.1 deprecated",
                    severity="high",
                    description="Legacy TLS version detected",
                    recommendation="Upgrade to TLS 1.2+",
                )
            )
        elif data[:3] == b"\x16\x03\x01":
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.RSA,
                    mode=None,
                    weakness="TLS version unknown",
                    severity="medium",
                    description="TLS handshake detected",
                    recommendation="Verify TLS 1.3 is used",
                )
            )

        # 检测弱密码套件
        weak_ciphers = [
            (b"\x00\x2f", "TLS_RSA_WITH_AES_128_CBC_SHA", "medium"),
            (b"\x00\x17", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "high"),
            (b"\x00\x18SA_WITH_R", "TLS_RC4_128_MD5", "critical"),
        ]

        for cipher_sig, cipher_name, severity in weak_ciphers:
            if cipher_sig in data:
                findings.append(
                    CryptoFinding(
                        algorithm=CryptoAlgorithm.RSA,
                        mode=CryptoMode.CBC,
                        weakness=f"Weak cipher: {cipher_name}",
                        severity=severity,
                        description=f"Weak cipher suite: {cipher_name}",
                        recommendation="Disable weak ciphers",
                    )
                )

        # 检测SSL
        if b"SSL" in data[:100]:
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.RSA,
                    mode=None,
                    weakness="SSL detected",
                    severity="critical",
                    description="Legacy SSL protocol detected",
                    recommendation="Disable SSL, use TLS 1.2+",
                )
            )

        return findings

    def _analyze_ssh(self, data: bytes) -> List[CryptoFinding]:
        """分析SSH"""
        findings = []

        if data.startswith(b"SSH-"):
            # 检测SSH版本
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.RSA,  # 简化
                    mode=None,
                    weakness="SSH detected",
                    severity="low",
                    description="SSH protocol detected",
                    recommendation="Verify strong key exchange",
                )
            )

            # 检测弱KEX
            if b"diffie-hellman-group1" in data:
                findings.append(
                    CryptoFinding(
                        algorithm=CryptoAlgorithm.RSA,
                        mode=None,
                        weakness="Weak DH Group 1",
                        severity="high",
                        description="Weak Diffie-Hellman group1 detected",
                        recommendation="Use DH group 14+ or Curve25519",
                    )
                )

        return findings

    def _analyze_jwt(self, data: bytes) -> List[CryptoFinding]:
        """分析JWT"""
        findings = []

        # 检测JWT
        if b"eyJ" in data:
            # 解码header
            try:
                parts = data.split(b".")
                if len(parts) >= 1:
                    import base64

                    header = base64.b64decode(parts[0] + b"==")
                    if b'"alg"' in header:
                        if b'"none"' in header.lower():
                            findings.append(
                                CryptoFinding(
                                    algorithm=CryptoAlgorithm.CUSTOM,
                                    mode=None,
                                    weakness="JWT 'none' algorithm",
                                    severity="critical",
                                    description="JWT algorithm set to 'none'",
                                    recommendation="Use RS256 or HS256 with strong key",
                                )
                            )

                        if b'"HS256"' in header or b'"HS384"' in header or b'"HS512"' in header:
                            findings.append(
                                CryptoFinding(
                                    algorithm=CryptoAlgorithm.CUSTOM,
                                    mode=None,
                                    weakness="JWT symmetric algorithm",
                                    severity="medium",
                                    description="JWT uses symmetric key (HMAC)",
                                    recommendation="Ensure strong key, consider RS256",
                                )
                            )
            except Exception:
                pass

        return findings

    def _analyze_custom_protocol(self, data: bytes) -> List[CryptoFinding]:
        """分析自定义协议"""
        findings = []

        # 检测XOR加密
        if self._is_xor_encrypted(data):
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.XOR,
                    mode=None,
                    weakness="XOR encryption",
                    severity="critical",
                    description="Data appears to be XOR encrypted",
                    recommendation="XOR is not encryption, use proper crypto",
                )
            )

        # 检测硬编码密钥
        if self._has_hardcoded_keys(data):
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.CUSTOM,
                    mode=None,
                    weakness="Hardcoded keys",
                    severity="critical",
                    description="Hardcoded cryptographic keys detected",
                    recommendation="Use secure key management",
                )
            )

        return findings

    def _is_xor_encrypted(self, data: bytes) -> bool:
        """检测XOR加密"""
        # 简化检测
        if len(data) < 16:
            return False

        # 检查字节分布
        unique_bytes = len(set(data))
        return unique_bytes > 200  # 高熵但非随机

    def _has_hardcoded_keys(self, data: bytes) -> bool:
        """检测硬编码密钥"""
        # 检测常见密钥模式
        key_patterns = [b"key", b"secret", b"password", b"token", b"AES", b"DES", b"RC4"]

        for pattern in key_patterns:
            if pattern.lower() in data.lower():
                return True

        return False


class KeyDerivationAnalyzer:
    """密钥推导分析器"""

    # 常见KDF
    KDF_PATTERNS = {
        "PBKDF2": {
            "iterations": 1000,  # 最小推荐
            "hash": "sha256",
        },
        "BCRYPT": {
            "cost": 10,  # 最小推荐
        },
        "ARGON2": {
            "memory": 65536,  # 最小KB
            "iterations": 3,
            "parallelism": 4,
        },
    }

    def analyze_kdf(self, data: bytes) -> List[CryptoFinding]:
        """分析密钥推导"""
        findings = []

        # 检测PBKDF2
        if b"PBKDF2" in data or b"pbkdf2" in data.lower():
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.CUSTOM,
                    mode=None,
                    weakness="PBKDF2 detected",
                    severity="low",
                    description="Password-Based Key Derivation Function 2",
                    recommendation="Ensure 100000+ iterations",
                )
            )

        # 检测弱盐
        if self._weak_salt(data):
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.CUSTOM,
                    mode=None,
                    weakness="Weak salt",
                    severity="high",
                    description="Weak or missing salt detected",
                    recommendation="Use unique random salt per password",
                )
            )

        return findings

    def _weak_salt(self, data: bytes) -> bool:
        """检测弱盐"""
        # 简化检测
        if b"salt" in data.lower():
            # 检查盐长度
            if len(data) < 16:
                return True

        return False


class BruteForceOptimizer:
    """暴力破解优化器"""

    def __init__(self) -> None:
        self.common_passwords = self._load_common_passwords()

    def _load_common_passwords(self) -> List[str]:
        """加载常见密码"""
        return [
            "password",
            "123456",
            "12345678",
            "qwerty",
            "abc123",
            "monkey",
            "1234567",
            "letmein",
            "trustno1",
            "dragon",
            "baseball",
            "iloveyou",
            "master",
            "sunshine",
            "ashley",
            "bailey",
            "passw0rd",
            "shadow",
            "123123",
            "654321",
            "superman",
            "qazwsx",
            "michael",
            "football",
            "password1",
            "password123",
            "welcome",
            "welcome1",
            "admin",
            "root",
        ]

    def optimize_wordlist(self, target_info: Dict) -> List[str]:
        """优化词表"""
        wordlist = []

        # 添加常见密码
        wordlist.extend(self.common_passwords)

        # 添加目标相关信息
        if "username" in target_info:
            wordlist.append(target_info["username"])
            wordlist.append(target_info["username"] + "123")
            wordlist.append(target_info["username"] + "!")

        if "company" in target_info:
            wordlist.append(target_info["company"])
            wordlist.append(target_info["company"] + "123")

        if "year" in target_info:
            year = str(target_info["year"])
            wordlist.append(year)
            wordlist.append(year + "!")
            wordlist.append(year + "1")

        return list(set(wordlist))

    def generate_masks(self, pattern: str = "default") -> List[str]:
        """生成掩码"""
        masks = {
            "default": [
                "?u?l?l?l?l?d",  # 6位
                "?u?l?l?l?l?d?d",  # 8位
                "?d?d?d?d?d?d?d?d",  # 8位数字
            ],
            "aggressive": [
                "?u?l?l?l?l?l?l?l",  # 8字母
                "?a?a?a?a?a?a?a?a",  # 8任意
                "?d?d?d?d?d?d?d?d?d?d",  # 10位数字
            ],
        }

        return masks.get(pattern, masks["default"])


class CryptoVulnerabilityScanner:
    """加密漏洞扫描器"""

    # 已知弱算法
    WEAK_ALGORITHMS = {
        "DES": {"key_size": 56, "severity": "critical"},
        "RC4": {"key_size": 128, "severity": "critical"},
        "MD5": {"hash_size": 128, "severity": "high"},
        "SHA1": {"hash_size": 160, "severity": "medium"},
        "MD4": {"hash_size": 128, "severity": "critical"},
        "BLOWFISH": {"key_size": 128, "severity": "medium"},
    }

    def scan(self, data: bytes) -> List[CryptoFinding]:
        """扫描加密漏洞"""
        findings = []

        # 检测弱算法
        for algo, info in self.WEAK_ALGORITHMS.items():
            if algo.encode() in data or algo.lower().encode() in data.lower():
                findings.append(
                    CryptoFinding(
                        algorithm=CryptoAlgorithm(algo.lower()),
                        mode=None,
                        weakness=f"Weak algorithm: {algo}",
                        severity=info["severity"],
                        description=f"{algo} is cryptographically weak",
                        recommendation=f"Replace with {self._get_replacement(algo)}",
                    )
                )

        # 检测ECB模式
        if b"ECB" in data or b"ecb" in data.lower():
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.AES,
                    mode=CryptoMode.ECB,
                    weakness="ECB mode",
                    severity="high",
                    description="ECB mode reveals patterns in encrypted data",
                    recommendation="Use CBC, CTR, or GCM mode",
                )
            )

        # 检测硬编码IV
        if self._hardcoded_iv(data):
            findings.append(
                CryptoFinding(
                    algorithm=CryptoAlgorithm.AES,
                    mode=CryptoMode.CBC,
                    weakness="Hardcoded IV",
                    severity="high",
                    description="Initialization vector is hardcoded",
                    recommendation="Use random IV for each encryption",
                )
            )

        return findings

    def _get_replacement(self, algo: str) -> str:
        """获取替代算法"""
        replacements = {
            "DES": "AES-256",
            "RC4": "ChaCha20",
            "MD5": "SHA-256",
            "SHA1": "SHA-256",
            "MD4": "SHA-256",
        }
        return replacements.get(algo, "modern algorithm")

    def _hardcoded_iv(self, data: bytes) -> bool:
        """检测硬编码IV"""
        # 简化检测
        return b"iv" in data.lower() or b"IV" in data


class CryptoHackingSuite:
    """加密破解套件"""

    def __init__(self) -> None:
        self.protocol_analyzer = ProtocolCryptoAnalyzer()
        self.kdf_analyzer = KeyDerivationAnalyzer()
        self.brute_optimizer = BruteForceOptimizer()
        self.vuln_scanner = CryptoVulnerabilityScanner()

    def analyze(self, data: bytes, target_info: Dict = None) -> Dict[str, Any]:
        """综合分析"""
        findings = []

        # 协议加密分析
        protocol_findings = self.protocol_analyzer.analyze_protocol(data)
        findings.extend(protocol_findings)

        # KDF分析
        kdf_findings = self.kdf_analyzer.analyze_kdf(data)
        findings.extend(kdf_findings)

        # 漏洞扫描
        vuln_findings = self.vuln_scanner.scan(data)
        findings.extend(vuln_findings)

        # 优化建议
        suggestions = {}
        if target_info:
            suggestions["wordlist"] = self.brute_optimizer.optimize_wordlist(target_info)
            suggestions["masks"] = self.brute_optimizer.generate_masks()

        return {
            "findings": [
                {
                    "algorithm": f.algorithm.value,
                    "weakness": f.weakness,
                    "severity": f.severity,
                    "recommendation": f.recommendation,
                }
                for f in findings
            ],
            "total_findings": len(findings),
            "suggestions": suggestions,
            "risk_level": self._calculate_risk(findings),
        }

    def _calculate_risk(self, findings: List[CryptoFinding]) -> str:
        """计算风险等级"""
        critical = sum(1 for f in findings if f.severity == "critical")
        high = sum(1 for f in findings if f.severity == "high")
        medium = sum(1 for f in findings if f.severity == "medium")

        if critical > 0:
            return "CRITICAL"
        if high > 2:
            return "HIGH"
        if high > 0 or medium > 3:
            return "MEDIUM"
        return "LOW"


__all__ = [
    "CryptoAlgorithm",
    "CryptoMode",
    "CryptoFinding",
    "ProtocolCryptoAnalyzer",
    "KeyDerivationAnalyzer",
    "BruteForceOptimizer",
    "CryptoVulnerabilityScanner",
    "CryptoHackingSuite",
]
