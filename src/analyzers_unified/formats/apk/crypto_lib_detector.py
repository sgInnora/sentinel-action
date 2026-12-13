#!/usr/bin/env python3
"""
加密库版本检测器 (A53)
====================

检测APK中使用的加密库及其版本，识别已知漏洞版本。

分析能力:
- 加密库识别 (BouncyCastle, SpongyCastle, OpenSSL, conscrypt, Tink, SQLCipher)
- 版本检测
- 已知CVE识别
- 不安全算法检测
- 风险等级评分
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class RiskLevel(Enum):
    """风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class CryptoLibrary:
    """加密库信息"""

    name: str
    version: Optional[str] = None
    cve_list: List[str] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.INFO
    evidence: List[str] = field(default_factory=list)


@dataclass
class CryptoLibDetectionResult:
    """加密库检测结果"""

    libraries: List[CryptoLibrary] = field(default_factory=list)
    vulnerable_libs: List[CryptoLibrary] = field(default_factory=list)
    outdated_libs: List[CryptoLibrary] = field(default_factory=list)
    insecure_algorithms: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    raw_content: str = ""

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "total_libraries": len(self.libraries),
            "vulnerable_count": len(self.vulnerable_libs),
            "outdated_count": len(self.outdated_libs),
            "insecure_algorithms": len(self.insecure_algorithms),
            "cve_count": sum(len(lib.cve_list) for lib in self.vulnerable_libs),
            "critical_risk": sum(
                1 for lib in self.vulnerable_libs if lib.risk_level == RiskLevel.CRITICAL
            ),
            "high_risk": sum(1 for lib in self.vulnerable_libs if lib.risk_level == RiskLevel.HIGH),
        }


# ─── 已知漏洞库数据库 ──────────────────────────────────────────────

CRYPTO_LIBRARY_PATTERNS = {
    "BouncyCastle": {
        "patterns": [
            r"org\.bouncycastle",
            r"bouncycastle-[\w-]+",
            r"bcprov-jdk",
            r"bcpkix-jdk",
        ],
        "vulnerable_versions": {
            "<1.46": {
                "cves": ["CVE-2015-4852", "CVE-2015-5146"],
                "risk": RiskLevel.CRITICAL,
                "description": "Buffer overflow and elliptic curve vulnerabilities",
            },
            "<1.70": {
                "cves": ["CVE-2020-26939"],
                "risk": RiskLevel.HIGH,
                "description": "ECDSA signature generation random value reuse",
            },
        },
        "latest_version": "1.78",
    },
    "SpongyCastle": {
        "patterns": [
            r"spongycastle",
            r"org\.bouncycastle\..*android",
        ],
        "vulnerable_versions": {
            "*": {
                "cves": ["DEPRECATED"],
                "risk": RiskLevel.HIGH,
                "description": "SpongyCastle is deprecated, use Conscrypt instead",
            },
        },
        "latest_version": "N/A",
    },
    "OpenSSL": {
        "patterns": [
            r"openssl",
            r"libssl",
            r"libcrypto",
            r"OpenSSL/1\.\d+[a-z]?",
            r"OpenSSL/3\.\d+",
        ],
        "vulnerable_versions": {
            "<1.0.2u": {
                "cves": ["CVE-2019-1563", "CVE-2019-1547"],
                "risk": RiskLevel.CRITICAL,
                "description": "Multiple vulnerabilities in OpenSSL 1.0.2",
            },
            "<1.1.1d": {
                "cves": ["CVE-2019-1547"],
                "risk": RiskLevel.HIGH,
                "description": "Side channel vulnerability in ECDSA signing",
            },
        },
        "latest_version": "3.3.0",
    },
    "Conscrypt": {
        "patterns": [
            r"conscrypt",
            r"org\.conscrypt",
        ],
        "vulnerable_versions": {
            "<1.2.0": {
                "cves": ["OUTDATED"],
                "risk": RiskLevel.MEDIUM,
                "description": "Old conscrypt version, update recommended",
            },
        },
        "latest_version": "1.13.0",
    },
    "Tink": {
        "patterns": [
            r"com\.google\.crypto\.tink",
            r"tink-[\w-]+",
        ],
        "vulnerable_versions": {
            "<1.4.0": {
                "cves": ["OUTDATED"],
                "risk": RiskLevel.LOW,
                "description": "Old Tink version, update recommended",
            },
        },
        "latest_version": "1.11.0",
    },
    "SQLCipher": {
        "patterns": [
            r"sqlcipher",
            r"net\.zetetic",
        ],
        "vulnerable_versions": {
            "<3.4.0": {
                "cves": ["CVE-2013-7373", "CVE-2013-7374"],
                "risk": RiskLevel.CRITICAL,
                "description": "Password derivation and encryption weaknesses",
            },
            "<4.0.0": {
                "cves": ["OUTDATED"],
                "risk": RiskLevel.MEDIUM,
                "description": "SQLCipher version 3.x is outdated",
            },
        },
        "latest_version": "4.6.0",
    },
}

# 不安全的密码学算法
INSECURE_ALGORITHMS = {
    "DES": {
        "risk": RiskLevel.CRITICAL,
        "description": "DES has 56-bit key space, too weak for modern use",
    },
    "3DES": {"risk": RiskLevel.HIGH, "description": "3DES is deprecated, use AES instead"},
    "RC4": {"risk": RiskLevel.CRITICAL, "description": "RC4 has known biases and vulnerabilities"},
    "MD5": {"risk": RiskLevel.CRITICAL, "description": "MD5 is cryptographically broken"},
    "SHA1": {"risk": RiskLevel.HIGH, "description": "SHA1 is deprecated for cryptographic use"},
    "MD2": {"risk": RiskLevel.CRITICAL, "description": "MD2 is cryptographically broken"},
    "RIPEMD": {
        "risk": RiskLevel.MEDIUM,
        "description": "RIPEMD is not recommended for new applications",
    },
}


# ─── 分析器 ───────────────────────────────────────────────────────


class CryptoLibDetector:
    """加密库版本检测器"""

    def __init__(self) -> None:
        self.result = CryptoLibDetectionResult()

    def analyze(
        self, dex_strings: List[str], lib_files: List[str] = None
    ) -> CryptoLibDetectionResult:
        """分析加密库

        Args:
            dex_strings: DEX文件中提取的字符串列表
            lib_files: 库文件名列表（可选）

        Returns:
            分析结果
        """
        self.result = CryptoLibDetectionResult(raw_content="\n".join(dex_strings))

        combined_content = "\n".join(dex_strings)
        if lib_files:
            combined_content += "\n" + "\n".join(lib_files)

        # 检测加密库
        self._detect_libraries(dex_strings, lib_files or [])

        # 检测不安全算法
        self._detect_insecure_algorithms(dex_strings)

        # 生成建议
        self._generate_recommendations()

        return self.result

    def analyze_bytes(self, data: bytes) -> CryptoLibDetectionResult:
        """分析bytes形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")

        strings = content.split("\n")
        return self.analyze(strings)

    def _detect_libraries(self, dex_strings: List[str], lib_files: List[str]) -> None:
        """检测加密库"""
        combined_content = "\n".join(dex_strings + lib_files)

        for lib_name, lib_info in CRYPTO_LIBRARY_PATTERNS.items():
            for pattern in lib_info.get("patterns", []):
                matches = [s for s in dex_strings if re.search(pattern, s, re.IGNORECASE)]

                if matches:
                    # 尝试提取版本
                    version = self._extract_version(lib_name, combined_content, matches)

                    crypto_lib = CryptoLibrary(
                        name=lib_name,
                        version=version,
                        evidence=matches[:3],  # 最多3个证据
                    )

                    # 检查是否是已知漏洞版本
                    is_vulnerable, cves, risk = self._check_vulnerabilities(lib_name, version)

                    if is_vulnerable:
                        crypto_lib.cve_list = cves
                        crypto_lib.risk_level = risk
                        self.result.vulnerable_libs.append(crypto_lib)
                    elif self._is_outdated(lib_name, version):
                        crypto_lib.risk_level = RiskLevel.MEDIUM
                        self.result.outdated_libs.append(crypto_lib)

                    self.result.libraries.append(crypto_lib)
                    break

    def _extract_version(self, lib_name: str, content: str, matches: List[str]) -> Optional[str]:
        """从内容中提取库版本"""
        # 查找版本号模式
        version_patterns = [
            r"(\d+\.\d+\.\d+[a-zA-Z0-9\-]*)",
            r"v(\d+\.\d+)",
            r"version[\"']?=?[\"']?(\d+\.\d+\.\d+)",
        ]

        for match_str in matches:
            for pattern in version_patterns:
                version_match = re.search(pattern, match_str)
                if version_match:
                    return version_match.group(1)

        # 在整个内容中查找
        for pattern in version_patterns:
            matches = re.findall(pattern, content)
            if matches:
                return matches[0]

        return None

    def _check_vulnerabilities(self, lib_name: str, version: Optional[str]) -> tuple:
        """检查已知漏洞"""
        if lib_name not in CRYPTO_LIBRARY_PATTERNS:
            return False, [], RiskLevel.INFO

        lib_info = CRYPTO_LIBRARY_PATTERNS[lib_name]
        vulnerable_versions = lib_info.get("vulnerable_versions", {})

        if not version:
            # 无版本信息，检查是否有通用漏洞
            if "*" in vulnerable_versions:
                vuln = vulnerable_versions["*"]
                return True, vuln.get("cves", []), vuln.get("risk", RiskLevel.MEDIUM)
            return False, [], RiskLevel.INFO

        for version_spec, vuln_info in vulnerable_versions.items():
            if version_spec == "*":
                continue

            if self._version_matches(version, version_spec):
                return True, vuln_info.get("cves", []), vuln_info.get("risk", RiskLevel.MEDIUM)

        return False, [], RiskLevel.INFO

    def _is_outdated(self, lib_name: str, version: Optional[str]) -> bool:
        """检查库是否过时"""
        if not version or lib_name not in CRYPTO_LIBRARY_PATTERNS:
            return False

        lib_info = CRYPTO_LIBRARY_PATTERNS[lib_name]
        latest = lib_info.get("latest_version")

        if latest and latest != "N/A":
            return self._compare_versions(version, latest) < 0

        return False

    def _detect_insecure_algorithms(self, dex_strings: List[str]) -> None:
        """检测不安全的密码学算法"""
        for algo, algo_info in INSECURE_ALGORITHMS.items():
            for dex_str in dex_strings:
                if algo.lower() in dex_str.lower():
                    if algo not in self.result.insecure_algorithms:
                        self.result.insecure_algorithms.append(algo)
                    break

    def _generate_recommendations(self) -> None:
        """生成建议"""
        recommendations = set()

        # 针对漏洞库的建议
        for lib in self.result.vulnerable_libs:
            latest = CRYPTO_LIBRARY_PATTERNS.get(lib.name, {}).get("latest_version")
            if latest and latest != "N/A":
                recommendations.add(f"更新 {lib.name} 到最新版本 {latest}")

        # 针对不安全算法的建议
        if "DES" in self.result.insecure_algorithms or "3DES" in self.result.insecure_algorithms:
            recommendations.add("停止使用DES/3DES，改用AES-256")

        if "RC4" in self.result.insecure_algorithms:
            recommendations.add("停止使用RC4，改用ChaCha20或AES")

        if "MD5" in self.result.insecure_algorithms or "SHA1" in self.result.insecure_algorithms:
            recommendations.add("停止使用MD5/SHA1，改用SHA256或更强的哈希算法")

        if not self.result.libraries:
            recommendations.add("未检测到任何加密库，考虑使用 Conscrypt 或 Tink")

        self.result.recommendations = list(recommendations)

    @staticmethod
    def _version_matches(actual: str, pattern: str) -> bool:
        """检查版本是否匹配模式"""
        if pattern.startswith("<="):
            threshold = pattern[2:].strip()
            return CryptoLibDetector._compare_versions(actual, threshold) <= 0
        elif pattern.startswith(">="):
            threshold = pattern[2:].strip()
            return CryptoLibDetector._compare_versions(actual, threshold) >= 0
        elif pattern.startswith("<"):
            threshold = pattern[1:].strip()
            return CryptoLibDetector._compare_versions(actual, threshold) < 0
        elif pattern.startswith(">"):
            threshold = pattern[1:].strip()
            return CryptoLibDetector._compare_versions(actual, threshold) > 0
        else:
            return actual == pattern

    @staticmethod
    def _compare_versions(v1: str, v2: str) -> int:
        """比较版本号"""

        def parse_version(v: Any) -> Any:
            parts = []
            for part in v.split("."):
                try:
                    parts.append(int(part))
                except ValueError:
                    # 处理版本号中的字母（如1.0.2a）
                    match = re.match(r"(\d+)", part)
                    if match:
                        parts.append(int(match.group(1)))
                    else:
                        parts.append(0)
            return parts

        parts1 = parse_version(v1)
        parts2 = parse_version(v2)

        # 补齐到相同长度
        max_len = max(len(parts1), len(parts2))
        parts1.extend([0] * (max_len - len(parts1)))
        parts2.extend([0] * (max_len - len(parts2)))

        if parts1 < parts2:
            return -1
        elif parts1 > parts2:
            return 1
        else:
            return 0

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()
