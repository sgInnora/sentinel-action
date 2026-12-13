#!/usr/bin/env python3
"""
哈希碰撞风险评估器
==================

分析 ELF 二进制中弱哈希算法的使用和碰撞风险。

分析能力:
- MD5/SHA1 使用检测（已知碰撞风险）
- 弱哈希算法识别（CRC32/Adler32/MD4/MD5/SHA1）
- 安全哈希推荐（SHA-256/SHA-3/BLAKE2）
- HMAC vs 裸哈希使用检测
- 密码存储哈希评估（bcrypt/scrypt/Argon2 vs MD5/SHA1）
- 碰撞攻击可行性评分
- 迁移建议生成
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 哈希算法分类 ────────────────────────────────────────────────


class HashAlgorithm(Enum):
    """哈希算法"""

    # 弱算法
    CRC32 = "crc32"
    ADLER32 = "adler32"
    MD4 = "md4"
    MD5 = "md5"
    SHA1 = "sha1"

    # 安全算法
    SHA256 = "sha256"
    SHA512 = "sha512"
    SHA3 = "sha3"
    BLAKE2 = "blake2"
    BLAKE3 = "blake3"

    # 特殊用途
    BCRYPT = "bcrypt"
    SCRYPT = "scrypt"
    ARGON2 = "argon2"
    PBKDF2 = "pbkdf2"

    UNKNOWN = "unknown"


class HashContext(Enum):
    """哈希使用上下文"""

    PASSWORD = "password"  # 密码哈希
    CHECKSUM = "checksum"  # 完整性检查
    SIGNATURE = "signature"  # 签名
    CACHE_KEY = "cache_key"  # 缓存键
    INTEGRITY = "integrity"  # 数据完整性
    UNKNOWN = "unknown"


class RiskLevel(Enum):
    """风险级别"""

    CRITICAL = "critical"  # 严重风险（立即修复）
    HIGH = "high"  # 高风险（需要修复）
    MEDIUM = "medium"  # 中等风险（建议修复）
    LOW = "low"  # 低风险（可接受）


# ─── 哈希强度数据 ────────────────────────────────────────────────

HASH_STRENGTH_MAP = {
    HashAlgorithm.CRC32: {
        "bits": 32,
        "strength": 0,
        "collision_risk": True,
        "status": "deprecated",
        "used_for": ["checksum"],
    },
    HashAlgorithm.ADLER32: {
        "bits": 32,
        "strength": 0,
        "collision_risk": True,
        "status": "deprecated",
        "used_for": ["checksum"],
    },
    HashAlgorithm.MD4: {
        "bits": 128,
        "strength": 0,
        "collision_risk": True,
        "status": "broken",
        "used_for": ["ntlm"],
    },
    HashAlgorithm.MD5: {
        "bits": 128,
        "strength": 20,
        "collision_risk": True,
        "status": "broken",
        "used_for": ["password", "checksum", "signature"],
    },
    HashAlgorithm.SHA1: {
        "bits": 160,
        "strength": 40,
        "collision_risk": True,
        "status": "broken",
        "used_for": ["password", "checksum", "signature"],
    },
    HashAlgorithm.SHA256: {
        "bits": 256,
        "strength": 128,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["signature", "password", "checksum"],
    },
    HashAlgorithm.SHA512: {
        "bits": 512,
        "strength": 256,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["signature", "password", "checksum"],
    },
    HashAlgorithm.SHA3: {
        "bits": 256,
        "strength": 256,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["signature", "password", "checksum"],
    },
    HashAlgorithm.BLAKE2: {
        "bits": 256,
        "strength": 256,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["signature", "password", "checksum"],
    },
    HashAlgorithm.BLAKE3: {
        "bits": 256,
        "strength": 256,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["signature", "password", "checksum"],
    },
    HashAlgorithm.BCRYPT: {
        "bits": 192,
        "strength": 72,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["password"],
    },
    HashAlgorithm.SCRYPT: {
        "bits": 256,
        "strength": 128,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["password"],
    },
    HashAlgorithm.ARGON2: {
        "bits": 256,
        "strength": 256,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["password"],
    },
    HashAlgorithm.PBKDF2: {
        "bits": 256,
        "strength": 128,
        "collision_risk": False,
        "status": "secure",
        "used_for": ["password"],
    },
}


# ─── 数据模型 ────────────────────────────────────────────────────────


@dataclass
class HashUsage:
    """哈希函数使用"""

    algorithm: HashAlgorithm
    count: int = 1
    contexts: List[HashContext] = field(default_factory=lambda: [HashContext.UNKNOWN])
    is_hmac: bool = False
    is_salted: bool = False
    line_references: List[int] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.LOW


@dataclass
class CollisionVulnerability:
    """碰撞漏洞"""

    algorithm: HashAlgorithm
    cve: str
    severity: str
    description: str
    practical: bool = True


@dataclass
class HashCollisionAssessmentResult:
    """哈希碰撞风险评估结果"""

    hash_usages: List[HashUsage] = field(default_factory=list)
    weak_algorithms: List[HashUsage] = field(default_factory=list)
    collision_risks: List[Dict[str, Any]] = field(default_factory=list)
    hmac_coverage: float = 0.0
    password_hash_strength: str = "weak"
    migration_recommendations: List[Dict[str, Any]] = field(default_factory=list)
    risk_score: float = 0.0
    critical_issues: List[Dict[str, Any]] = field(default_factory=list)


# ─── 哈希碰撞风险评估器 ────────────────────────────────────────────


class HashCollisionAssessor:
    """哈希碰撞风险评估器"""

    def __init__(self) -> None:
        """初始化评估器"""
        # 哈希函数检测模式
        self._hash_patterns = {
            HashAlgorithm.CRC32: [
                r"\bcrc32\b",
                r"\bCRC32\b",
                r"crc_32",
                r"compute_crc32",
                r"crc32_checksum",
            ],
            HashAlgorithm.ADLER32: [
                r"\badler32\b",
                r"\bADLER32\b",
                r"adler_32",
            ],
            HashAlgorithm.MD4: [
                r"\bmd4\b",
                r"\bMD4\b",
                r"md4_hash",
                r"NTLM",
                r"ntlm_hash",
            ],
            HashAlgorithm.MD5: [
                r"\bmd5\b",
                r"\bMD5\b",
                r"MD5_",
                r"MD5Init",
                r"md5_hash",
                r"md5sum",
                r"compute_md5",
                r"md5_update",
                r"md5_final",
            ],
            HashAlgorithm.SHA1: [
                r"\bsha1\b",
                r"\bSHA1\b",
                r"SHA_1",
                r"SHA1_",
                r"sha1_hash",
                r"sha1_digest",
                r"SHA1Init",
                r"sha1_update",
                r"sha1_final",
            ],
            HashAlgorithm.SHA256: [
                r"\bsha256\b",
                r"\bSHA256\b",
                r"SHA_256",
                r"SHA256_",
                r"sha256_hash",
                r"SHA256Init",
                r"sha256_update",
                r"sha256_final",
            ],
            HashAlgorithm.SHA512: [
                r"\bsha512\b",
                r"\bSHA512\b",
                r"SHA_512",
                r"SHA512_",
                r"sha512_hash",
                r"SHA512Init",
            ],
            HashAlgorithm.SHA3: [
                r"\bsha3\b",
                r"\bSHA3\b",
                r"SHA3_",
                r"keccak",
                r"sha3_hash",
            ],
            HashAlgorithm.BLAKE2: [
                r"\bblake2\b",
                r"\bBLAKE2\b",
                r"blake2_hash",
                r"blake2s",
                r"blake2b",
            ],
            HashAlgorithm.BLAKE3: [
                r"\bblake3\b",
                r"\bBLAKE3\b",
                r"blake3_hash",
            ],
            HashAlgorithm.BCRYPT: [
                r"\bbcrypt\b",
                r"\bBCRYPT\b",
                r"bcrypt_hash",
                r"crypt_blowfish",
                r"blowfish",
            ],
            HashAlgorithm.SCRYPT: [
                r"\bscrypt\b",
                r"\bSCRYPT\b",
                r"scrypt_hash",
            ],
            HashAlgorithm.ARGON2: [
                r"\bargon2\b",
                r"\bARGON2\b",
                r"argon2_hash",
                r"argon2i",
                r"argon2d",
                r"argon2id",
            ],
            HashAlgorithm.PBKDF2: [
                r"\bpbkdf2\b",
                r"\bPBKDF2\b",
                r"pbkdf2_hash",
                r"evp_pbkdf2",
            ],
        }

        # HMAC 模式
        self._hmac_patterns = [
            r"\bHMAC\b",
            r"\bhmac\b",
            r"HMAC-",
            r"hmac_",
            r"compute_hmac",
        ]

        # 已知 CVE
        self._known_cves = {
            HashAlgorithm.MD5: [
                CollisionVulnerability(
                    algorithm=HashAlgorithm.MD5,
                    cve="CVE-2004-2761",
                    severity="HIGH",
                    description="MD5 collision attack demonstrated",
                    practical=True,
                ),
            ],
            HashAlgorithm.SHA1: [
                CollisionVulnerability(
                    algorithm=HashAlgorithm.SHA1,
                    cve="CVE-2017-3735",
                    severity="CRITICAL",
                    description="SHA1 practical collision attack (SHAttered)",
                    practical=True,
                ),
            ],
        }

    def analyze(self, binary_data: bytes) -> HashCollisionAssessmentResult:
        """
        完整哈希碰撞风险评估

        Args:
            binary_data: ELF 二进制数据

        Returns:
            评估结果
        """
        result = HashCollisionAssessmentResult()

        # 检测哈希使用
        result.hash_usages = self._detect_hash_usages(binary_data)

        # 识别弱算法
        result.weak_algorithms = self._identify_weak_algorithms(result.hash_usages)

        # 检查碰撞风险
        result.collision_risks = self._assess_collision_risks(result.hash_usages)

        # 评估 HMAC 覆盖率
        result.hmac_coverage = self._assess_hmac_coverage(binary_data, result.hash_usages)

        # 评估密码哈希强度
        result.password_hash_strength = self._assess_password_hash_strength(result.hash_usages)

        # 生成迁移建议
        result.migration_recommendations = self._generate_migration_recommendations(
            result.weak_algorithms
        )

        # 识别严重问题
        result.critical_issues = self._identify_critical_issues(result)

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(result)

        return result

    def _detect_hash_usages(self, binary_data: bytes) -> List[HashUsage]:
        """
        检测哈希函数使用

        Args:
            binary_data: ELF 二进制数据

        Returns:
            哈希使用列表
        """
        usages = []
        binary_str = binary_data.decode("utf-8", errors="ignore")

        # 检测每个算法
        for algorithm, patterns in self._hash_patterns.items():
            count = 0
            for pattern in patterns:
                matches = re.finditer(pattern, binary_str, re.IGNORECASE)
                count += len(list(matches))

            if count > 0:
                # 检查是否使用了 HMAC
                is_hmac = any(
                    re.search(hmac_pat, binary_str, re.IGNORECASE)
                    for hmac_pat in self._hmac_patterns
                )

                # 检查是否使用了 salt
                is_salted = bool(re.search(r"\bsalt\b", binary_str, re.IGNORECASE))

                # 确定上下文
                contexts = self._infer_context(binary_str, algorithm)

                # 确定风险级别
                risk_level = self._assess_risk_level(algorithm, is_hmac, is_salted)

                usage = HashUsage(
                    algorithm=algorithm,
                    count=count,
                    contexts=contexts,
                    is_hmac=is_hmac,
                    is_salted=is_salted,
                    risk_level=risk_level,
                )
                usages.append(usage)

        return usages

    def _identify_weak_algorithms(self, usages: List[HashUsage]) -> List[HashUsage]:
        """
        识别弱算法

        Args:
            usages: 哈希使用列表

        Returns:
            弱算法列表
        """
        weak_set = {
            HashAlgorithm.CRC32,
            HashAlgorithm.ADLER32,
            HashAlgorithm.MD4,
            HashAlgorithm.MD5,
            HashAlgorithm.SHA1,
        }

        return [u for u in usages if u.algorithm in weak_set]

    def _assess_collision_risks(self, usages: List[HashUsage]) -> List[Dict[str, Any]]:
        """
        评估碰撞风险

        Args:
            usages: 哈希使用列表

        Returns:
            碰撞风险列表
        """
        risks = []

        for usage in usages:
            if not HASH_STRENGTH_MAP[usage.algorithm]["collision_risk"]:
                continue

            # 检查是否有已知 CVE
            if usage.algorithm in self._known_cves:
                for cve in self._known_cves[usage.algorithm]:
                    risks.append(
                        {
                            "algorithm": usage.algorithm.value,
                            "cve": cve.cve,
                            "severity": cve.severity,
                            "description": cve.description,
                            "practical": cve.practical,
                        }
                    )
            else:
                # 通用碰撞风险
                risks.append(
                    {
                        "algorithm": usage.algorithm.value,
                        "severity": "HIGH",
                        "description": f"{usage.algorithm.value} has known collision vulnerabilities",
                        "contexts": [c.value for c in usage.contexts],
                    }
                )

        return risks

    def _assess_hmac_coverage(self, binary_data: bytes, usages: List[HashUsage]) -> float:
        """
        评估 HMAC 覆盖率

        Args:
            binary_data: ELF 二进制数据
            usages: 哈希使用列表

        Returns:
            HMAC 覆盖率百分比
        """
        if not usages:
            return 100.0

        hmac_count = sum(1 for u in usages if u.is_hmac)
        return (hmac_count / len(usages)) * 100

    def _assess_password_hash_strength(self, usages: List[HashUsage]) -> str:
        """
        评估密码哈希强度

        Args:
            usages: 哈希使用列表

        Returns:
            强度级别字符串
        """
        password_usages = [u for u in usages if HashContext.PASSWORD in u.contexts]

        if not password_usages:
            return "unknown"

        # 检查是否使用了安全算法
        secure_algorithms = {
            HashAlgorithm.BCRYPT,
            HashAlgorithm.SCRYPT,
            HashAlgorithm.ARGON2,
            HashAlgorithm.PBKDF2,
        }

        secure_count = sum(1 for u in password_usages if u.algorithm in secure_algorithms)

        if secure_count == len(password_usages):
            return "strong"
        if secure_count > 0:
            return "mixed"
        return "weak"

    def _generate_migration_recommendations(
        self,
        weak_algorithms: List[HashUsage],
    ) -> List[Dict[str, Any]]:
        """
        生成迁移建议

        Args:
            weak_algorithms: 弱算法列表

        Returns:
            迁移建议列表
        """
        recommendations = []

        migration_map = {
            HashAlgorithm.MD5: ["SHA-256", "SHA-3", "BLAKE2"],
            HashAlgorithm.SHA1: ["SHA-256", "SHA-512", "SHA-3"],
            HashAlgorithm.CRC32: ["XXHash", "MurmurHash", "SHA-256"],
            HashAlgorithm.ADLER32: ["CRC32", "XXHash", "SHA-256"],
            HashAlgorithm.MD4: ["SHA-256", "SHA-3"],
        }

        for weak_algo in weak_algorithms:
            if weak_algo.algorithm in migration_map:
                recommendations.append(
                    {
                        "from": weak_algo.algorithm.value,
                        "to": migration_map[weak_algo.algorithm],
                        "context": [c.value for c in weak_algo.contexts],
                        "priority": (
                            "CRITICAL"
                            if weak_algo.algorithm
                            in [
                                HashAlgorithm.MD5,
                                HashAlgorithm.SHA1,
                            ]
                            else "HIGH"
                        ),
                        "effort": "low" if weak_algo.algorithm == HashAlgorithm.MD5 else "medium",
                    }
                )

        return recommendations

    def _identify_critical_issues(
        self, result: HashCollisionAssessmentResult
    ) -> List[Dict[str, Any]]:
        """
        识别严重问题

        Args:
            result: 评估结果

        Returns:
            严重问题列表
        """
        issues = []

        # MD5/SHA1 用于密码
        password_weak = [
            u
            for u in result.weak_algorithms
            if HashContext.PASSWORD in u.contexts
            and u.algorithm in [HashAlgorithm.MD5, HashAlgorithm.SHA1]
        ]

        if password_weak:
            issues.append(
                {
                    "type": "weak_password_hash",
                    "severity": "CRITICAL",
                    "description": "MD5/SHA1 used for password hashing",
                    "algorithms": [u.algorithm.value for u in password_weak],
                    "action": "Immediately migrate to bcrypt/scrypt/Argon2",
                }
            )

        # 无 HMAC 保护的加密
        no_hmac = [u for u in result.hash_usages if not u.is_hmac]
        if len(no_hmac) > len(result.hash_usages) / 2:
            issues.append(
                {
                    "type": "missing_hmac",
                    "severity": "HIGH",
                    "description": "Hash functions used without HMAC protection",
                    "count": len(no_hmac),
                    "action": "Use HMAC for all cryptographic hashing",
                }
            )

        # 有 CVE 的算法
        if result.collision_risks:
            for risk in result.collision_risks:
                if risk.get("severity") == "CRITICAL":
                    issues.append(
                        {
                            "type": "known_vulnerability",
                            "severity": "CRITICAL",
                            "cve": risk.get("cve"),
                            "algorithm": risk.get("algorithm"),
                            "description": risk.get("description"),
                        }
                    )

        return issues

    def _assess_risk_level(
        self,
        algorithm: HashAlgorithm,
        is_hmac: bool,
        is_salted: bool,
    ) -> RiskLevel:
        """
        评估单个使用的风险级别

        Args:
            algorithm: 算法
            is_hmac: 是否使用 HMAC
            is_salted: 是否使用 salt

        Returns:
            风险级别
        """
        strength = HASH_STRENGTH_MAP[algorithm]

        if not strength["collision_risk"]:
            return RiskLevel.LOW

        # 弱算法
        if algorithm in [HashAlgorithm.MD5, HashAlgorithm.SHA1]:
            return RiskLevel.CRITICAL if not is_hmac else RiskLevel.HIGH

        # 非常弱的算法
        if algorithm in [HashAlgorithm.CRC32, HashAlgorithm.ADLER32, HashAlgorithm.MD4]:
            return RiskLevel.CRITICAL

        return RiskLevel.MEDIUM

    def _infer_context(self, binary_str: str, algorithm: HashAlgorithm) -> List[HashContext]:
        """
        推断哈希使用上下文

        Args:
            binary_str: 二进制字符串
            algorithm: 算法

        Returns:
            上下文列表
        """
        contexts = []

        # 密码相关
        if re.search(r"\bpassword\b|\bpasswd\b|\bhash\b.*\bpass", binary_str, re.IGNORECASE):
            contexts.append(HashContext.PASSWORD)

        # 完整性检查
        if re.search(r"\bchecksum\b|\bintegrity\b|\bverify\b", binary_str, re.IGNORECASE):
            contexts.append(HashContext.INTEGRITY)

        # 签名
        if re.search(r"\bsignature\b|\bsign\b.*\bhash\b", binary_str, re.IGNORECASE):
            contexts.append(HashContext.SIGNATURE)

        # 缓存键
        if re.search(r"\bcache\b|\bkey\b", binary_str, re.IGNORECASE):
            contexts.append(HashContext.CACHE_KEY)

        # 默认
        if not contexts:
            contexts.append(HashContext.UNKNOWN)

        return contexts

    def _calculate_risk_score(self, result: HashCollisionAssessmentResult) -> float:
        """
        计算总体风险评分 (0-100)

        Args:
            result: 评估结果

        Returns:
            风险评分
        """
        score = 0.0

        # 弱算法使用数量
        weak_count = len(result.weak_algorithms)
        score += weak_count * 10

        # 碰撞风险
        score += len(result.collision_risks) * 5

        # HMAC 覆盖率
        score -= result.hmac_coverage * 0.5

        # 密码哈希强度
        if result.password_hash_strength == "weak":
            score += 30
        elif result.password_hash_strength == "mixed":
            score += 15

        # 严重问题
        score += len(result.critical_issues) * 15

        return min(100.0, max(0.0, score))

    def get_summary(self, result: HashCollisionAssessmentResult) -> Dict[str, Any]:
        """
        获取评估摘要

        Args:
            result: 评估结果

        Returns:
            摘要字典
        """
        return {
            "risk_score": round(result.risk_score, 2),
            "total_hash_usages": len(result.hash_usages),
            "weak_algorithms": len(result.weak_algorithms),
            "collision_risks": len(result.collision_risks),
            "hmac_coverage": round(result.hmac_coverage, 2),
            "password_hash_strength": result.password_hash_strength,
            "critical_issues": len(result.critical_issues),
            "algorithms_used": [u.algorithm.value for u in result.hash_usages],
            "recommendations": result.migration_recommendations,
            "critical_issues_list": result.critical_issues,
        }
