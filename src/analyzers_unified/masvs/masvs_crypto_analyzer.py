"""
OWASP MASVS 2.1 - MASVS-CRYPTO 加密安全分析器

本模块实现OWASP移动应用安全验证标准(MASVS) v2.1中的
MASVS-CRYPTO类别要求的自动化检测和验证。

主要检测内容:
- 弱加密算法(DES, RC4, 3DES等)
- 弱哈希函数(MD5, SHA1)
- 不安全的加密模式(ECB)
- 硬编码密钥
- 弱随机数生成器
- 密钥长度不足
- 证书验证问题
- 不安全的初始化向量(IV)

Author: Innora-Sentinel Team
Date: 2026-02-08
Version: 1.0.0
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set


class RiskLevel(Enum):
    """风险等级枚举"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CryptoCategory(Enum):
    """加密安全类别"""

    ALGORITHM_STRENGTH = "algorithm_strength"
    KEY_MANAGEMENT = "key_management"
    RANDOM_NUMBER = "random_number"
    HASH_FUNCTION = "hash_function"
    CERTIFICATE = "certificate"
    ENCRYPTION_MODE = "encryption_mode"


@dataclass
class CryptoRequirement:
    """加密安全要求"""

    id: str
    title: str
    description: str
    category: CryptoCategory
    risk_level: RiskLevel
    detection_patterns: List[str] = field(default_factory=list)
    remediation: str = ""
    references: List[str] = field(default_factory=list)


@dataclass
class CryptoFinding:
    """加密安全发现"""

    requirement_id: str
    title: str
    description: str
    risk_level: RiskLevel
    category: CryptoCategory
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""
    cwe_id: Optional[str] = None
    owasp_mobile: Optional[str] = None


class MASVSCryptoAnalyzer:
    """MASVS-CRYPTO加密安全分析器"""

    def __init__(self, apk_path: Optional[str] = None) -> None:
        self.apk_path = apk_path
        self.requirements = self._initialize_requirements()
        self.findings: List[CryptoFinding] = []

    def _initialize_requirements(self) -> List[CryptoRequirement]:
        """初始化MASVS-CRYPTO要求列表"""
        return [
            # CRYPTO-1: 弱加密算法
            CryptoRequirement(
                id="CRYPTO-1",
                title="不应使用弱加密算法",
                description="应用不应使用已知不安全的加密算法,如DES、3DES、RC4、Blowfish等",
                category=CryptoCategory.ALGORITHM_STRENGTH,
                risk_level=RiskLevel.HIGH,
                detection_patterns=[
                    r"\bDES\b",
                    r"\bDESede\b",
                    r"\b3DES\b",
                    r"\bRC4\b",
                    r"\bARCFOUR\b",
                    r"\bBlowfish\b",
                    r'Cipher\.getInstance\s*\(\s*["\'](?:DES|DESede|RC4|Blowfish)',
                ],
                remediation="使用现代安全的加密算法,如AES-256-GCM、ChaCha20-Poly1305",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-1",
                    "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
                    "NIST SP 800-131A Revision 2",
                ],
            ),
            # CRYPTO-2: 弱哈希函数
            CryptoRequirement(
                id="CRYPTO-2",
                title="不应使用弱哈希算法",
                description="应用不应使用MD5、SHA1等已知碰撞攻击的哈希算法用于安全场景",
                category=CryptoCategory.HASH_FUNCTION,
                risk_level=RiskLevel.HIGH,
                detection_patterns=[
                    r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
                    r'MessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']',
                    r"\.md5\s*\(",
                    r"\.sha1\s*\(",
                    r"\bMD5\b.*(?:hash|digest|password)",
                    r"\bSHA-?1\b.*(?:hash|digest|password)",
                ],
                remediation="使用SHA-256、SHA-384、SHA-512或SHA3系列哈希算法",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-2",
                    "CWE-328: Use of Weak Hash",
                    "NIST FIPS 180-4",
                ],
            ),
            # CRYPTO-3: ECB加密模式
            CryptoRequirement(
                id="CRYPTO-3",
                title="不应使用ECB加密模式",
                description="应用不应使用ECB(电子密码本)模式,该模式不提供消息完整性保护",
                category=CryptoCategory.ENCRYPTION_MODE,
                risk_level=RiskLevel.HIGH,
                detection_patterns=[
                    r'Cipher\.getInstance\s*\(\s*["\'][^"\']*?/ECB/',
                    r"AES/ECB",
                    r"DES/ECB",
                    r'\.createCipher\s*\(\s*["\'](?:aes|des)-(?:128|192|256)-ecb',
                ],
                remediation="使用CBC、CTR、GCM等提供完整性保护的加密模式,推荐使用GCM",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-3",
                    "CWE-326: Inadequate Encryption Strength",
                    "NIST SP 800-38A",
                ],
            ),
            # CRYPTO-4: 硬编码密钥
            CryptoRequirement(
                id="CRYPTO-4",
                title="加密密钥不应硬编码",
                description="应用不应在源代码中硬编码加密密钥、密码或盐值",
                category=CryptoCategory.KEY_MANAGEMENT,
                risk_level=RiskLevel.CRITICAL,
                detection_patterns=[
                    r'SecretKeySpec\s*\(\s*(?:["\']|new\s+byte\s*\[\s*\])',
                    r'PBEKeySpec\s*\(\s*["\']',
                    r'(?:password|passwd|pwd|secret|key)\s*=\s*["\'][^"\']{8,}',
                    r"\.getBytes\s*\(\s*\)\s*\)\s*;.*(?:Key|Cipher)",
                    r'(?:const|let|var)\s+(?:KEY|SECRET|PASSWORD)\s*=\s*["\']',
                ],
                remediation="使用Android Keystore或iOS Keychain安全存储密钥,或从安全服务器获取",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-4",
                    "CWE-321: Use of Hard-coded Cryptographic Key",
                    "Android Keystore System",
                ],
            ),
            # CRYPTO-5: 弱随机数生成器
            CryptoRequirement(
                id="CRYPTO-5",
                title="应使用安全随机数生成器",
                description="应用应使用密码学安全的随机数生成器,不应使用java.util.Random",
                category=CryptoCategory.RANDOM_NUMBER,
                risk_level=RiskLevel.HIGH,
                detection_patterns=[
                    r"\bnew\s+Random\s*\(",
                    r"java\.util\.Random",
                    r"Math\.random\s*\(",
                    r"System\.currentTimeMillis\s*\(\s*\).*(?:seed|rand)",
                ],
                remediation="使用java.security.SecureRandom或平台提供的安全随机数API",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-5",
                    "CWE-330: Use of Insufficiently Random Values",
                    "Java SecureRandom Documentation",
                ],
            ),
            # CRYPTO-6: 密钥长度不足
            CryptoRequirement(
                id="CRYPTO-6",
                title="密钥长度应满足最低要求",
                description="加密密钥长度应满足安全要求:AES≥128位,RSA≥2048位,ECC≥256位",
                category=CryptoCategory.KEY_MANAGEMENT,
                risk_level=RiskLevel.MEDIUM,
                detection_patterns=[
                    r"KeyGenerator\.getInstance.*(?:AES|DES)",
                    r"\.init\s*\(\s*(?:56|64|128)\s*\)",
                    r"KeyPairGenerator\.getInstance.*RSA",
                    r"\.initialize\s*\(\s*(?:512|1024)\s*\)",
                    r"SecretKeySpec\s*\([^,]+,\s*0\s*,\s*(?:8|16)\s*,",
                ],
                remediation="使用足够长的密钥:AES-256、RSA-3072或RSA-4096、ECC-384",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-6",
                    "NIST SP 800-57 Part 1 Rev. 5",
                    "CWE-326: Inadequate Encryption Strength",
                ],
            ),
            # CRYPTO-7: 证书验证
            CryptoRequirement(
                id="CRYPTO-7",
                title="不应禁用证书验证",
                description="应用不应禁用SSL/TLS证书验证或信任所有证书",
                category=CryptoCategory.CERTIFICATE,
                risk_level=RiskLevel.CRITICAL,
                detection_patterns=[
                    r"X509TrustManager.*checkServerTrusted\s*\([^)]*\)\s*\{\s*\}",
                    r"TrustManager\s*\[\s*\]\s*=.*new\s+X509TrustManager",
                    r"HostnameVerifier.*verify\s*\([^)]*\)\s*\{\s*return\s+true",
                    r"setHostnameVerifier\s*\(\s*.*ALLOW_ALL",
                    r"NSAllowsArbitraryLoads.*true",
                ],
                remediation="正确实现证书验证,使用certificate pinning增强安全性",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-7",
                    "CWE-295: Improper Certificate Validation",
                    "OWASP Certificate Pinning",
                ],
            ),
            # CRYPTO-8: 不安全的IV
            CryptoRequirement(
                id="CRYPTO-8",
                title="不应使用不安全的初始化向量",
                description="加密操作不应使用全零或固定的初始化向量(IV)",
                category=CryptoCategory.ENCRYPTION_MODE,
                risk_level=RiskLevel.HIGH,
                detection_patterns=[
                    r"IvParameterSpec\s*\(\s*new\s+byte\s*\[\s*(?:16|32)\s*\]\s*\)",
                    r'IvParameterSpec\s*\(\s*(?:["\']|new\s+byte\s*\[\s*\]\s*\{)',
                    r'\.init\s*\([^,]+,\s*[^,]+,\s*new\s+IvParameterSpec\s*\(\s*["\']',
                    r'createDecipheriv\s*\([^,]+,\s*[^,]+,\s*(?:"0+"|Buffer\.alloc)',
                ],
                remediation="每次加密使用SecureRandom生成唯一随机IV,或使用GCM模式自动管理",
                references=[
                    "OWASP MASVS v2.1 CRYPTO-8",
                    "CWE-329: Not Using a Random IV with CBC Mode",
                    "NIST SP 800-38A Section 8",
                ],
            ),
        ]

    def analyze(self, source_code: str, file_path: Optional[str] = None) -> Dict:
        """
        分析源代码中的加密安全问题

        Args:
            source_code: 要分析的源代码
            file_path: 源代码文件路径(可选)

        Returns:
            包含分析结果的字典
        """
        self.findings = []

        # 执行各项检查
        self._check_weak_algorithms(source_code, file_path)
        self._check_weak_hashes(source_code, file_path)
        self._check_ecb_mode(source_code, file_path)
        self._check_hardcoded_keys(source_code, file_path)
        self._check_weak_random(source_code, file_path)
        self._check_key_length(source_code, file_path)
        self._check_certificate_validation(source_code, file_path)
        self._check_insecure_iv(source_code, file_path)

        # 计算合规性
        checked_requirements = set()
        passed_requirements = set()

        for finding in self.findings:
            checked_requirements.add(finding.requirement_id)

        all_requirement_ids = {req.id for req in self.requirements}
        passed_requirements = all_requirement_ids - checked_requirements

        compliance_score = (
            len(passed_requirements) / len(all_requirement_ids) * 100
            if all_requirement_ids
            else 100.0
        )

        # 生成摘要
        summary = {
            "total_findings": len(self.findings),
            "critical": len([f for f in self.findings if f.risk_level == RiskLevel.CRITICAL]),
            "high": len([f for f in self.findings if f.risk_level == RiskLevel.HIGH]),
            "medium": len([f for f in self.findings if f.risk_level == RiskLevel.MEDIUM]),
            "low": len([f for f in self.findings if f.risk_level == RiskLevel.LOW]),
        }

        return {
            "findings": [self._finding_to_dict(f) for f in self.findings],
            "summary": summary,
            "compliance_score": round(compliance_score, 2),
            "checked_requirements": len(checked_requirements),
            "passed_requirements": len(passed_requirements),
            "total_requirements": len(all_requirement_ids),
        }

    def _check_weak_algorithms(self, source_code: str, file_path: Optional[str]) -> None:
        """检测弱加密算法"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-1")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    self.findings.append(
                        CryptoFinding(
                            requirement_id=requirement.id,
                            title=requirement.title,
                            description=f"检测到使用弱加密算法: {match.group()}",
                            risk_level=requirement.risk_level,
                            category=requirement.category,
                            file_path=file_path,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            evidence=[f"匹配模式: {pattern}", f"检测到: {match.group()}"],
                            remediation=requirement.remediation,
                            cwe_id="CWE-327",
                            owasp_mobile="M5: Insufficient Cryptography",
                        )
                    )

    def _check_weak_hashes(self, source_code: str, file_path: Optional[str]) -> None:
        """检测弱哈希函数"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-2")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    # 检查是否在安全上下文中使用
                    if any(
                        keyword in line.lower()
                        for keyword in ["password", "secret", "hash", "digest", "sign", "verify"]
                    ):
                        self.findings.append(
                            CryptoFinding(
                                requirement_id=requirement.id,
                                title=requirement.title,
                                description=f"检测到在安全场景使用弱哈希: {match.group()}",
                                risk_level=requirement.risk_level,
                                category=requirement.category,
                                file_path=file_path,
                                line_number=line_num,
                                code_snippet=line.strip(),
                                evidence=[f"匹配模式: {pattern}", f"检测到: {match.group()}"],
                                remediation=requirement.remediation,
                                cwe_id="CWE-328",
                                owasp_mobile="M5: Insufficient Cryptography",
                            )
                        )

    def _check_ecb_mode(self, source_code: str, file_path: Optional[str]) -> None:
        """检测ECB加密模式"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-3")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    self.findings.append(
                        CryptoFinding(
                            requirement_id=requirement.id,
                            title=requirement.title,
                            description=f"检测到使用ECB模式: {match.group()}",
                            risk_level=requirement.risk_level,
                            category=requirement.category,
                            file_path=file_path,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            evidence=[f"匹配模式: {pattern}", f"检测到: {match.group()}"],
                            remediation=requirement.remediation,
                            cwe_id="CWE-326",
                            owasp_mobile="M5: Insufficient Cryptography",
                        )
                    )

    def _check_hardcoded_keys(self, source_code: str, file_path: Optional[str]) -> None:
        """检测硬编码密钥"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-4")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    # 额外验证:检查是否确实包含密钥相关内容
                    if any(
                        keyword in line.lower()
                        for keyword in ["key", "secret", "password", "passwd", "cipher", "crypt"]
                    ):
                        self.findings.append(
                            CryptoFinding(
                                requirement_id=requirement.id,
                                title=requirement.title,
                                description=f"检测到硬编码密钥或密码: {match.group()[:50]}...",
                                risk_level=requirement.risk_level,
                                category=requirement.category,
                                file_path=file_path,
                                line_number=line_num,
                                code_snippet=(
                                    line.strip()[:100] + "..." if len(line) > 100 else line.strip()
                                ),
                                evidence=[f"匹配模式: {pattern}", "检测到硬编码密钥材料"],
                                remediation=requirement.remediation,
                                cwe_id="CWE-321",
                                owasp_mobile="M5: Insufficient Cryptography",
                            )
                        )

    def _check_weak_random(self, source_code: str, file_path: Optional[str]) -> None:
        """检测弱随机数生成器"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-5")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    self.findings.append(
                        CryptoFinding(
                            requirement_id=requirement.id,
                            title=requirement.title,
                            description=f"检测到使用弱随机数生成器: {match.group()}",
                            risk_level=requirement.risk_level,
                            category=requirement.category,
                            file_path=file_path,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            evidence=[f"匹配模式: {pattern}", f"检测到: {match.group()}"],
                            remediation=requirement.remediation,
                            cwe_id="CWE-330",
                            owasp_mobile="M5: Insufficient Cryptography",
                        )
                    )

    def _check_key_length(self, source_code: str, file_path: Optional[str]) -> None:
        """检测密钥长度不足"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-6")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            # 检测KeyGenerator初始化
            if (
                "KeyGenerator" in line
                and ".init" in source_code[max(0, line_num - 2) : line_num + 2]
            ):
                match = re.search(r"\.init\s*\(\s*(\d+)\s*\)", line)
                if match:
                    key_size = int(match.group(1))
                    if "AES" in line and key_size < 128:
                        self.findings.append(
                            CryptoFinding(
                                requirement_id=requirement.id,
                                title=requirement.title,
                                description=f"AES密钥长度不足: {key_size}位 (最低要求128位)",
                                risk_level=requirement.risk_level,
                                category=requirement.category,
                                file_path=file_path,
                                line_number=line_num,
                                code_snippet=line.strip(),
                                evidence=[f"检测到密钥长度: {key_size}位", "AES最低要求128位"],
                                remediation=requirement.remediation,
                                cwe_id="CWE-326",
                                owasp_mobile="M5: Insufficient Cryptography",
                            )
                        )

            # 检测RSA密钥生成
            if "RSA" in line and "initialize" in source_code[line_num : line_num + 5]:
                match = re.search(
                    r"\.initialize\s*\(\s*(\d+)\s*\)", source_code[line_num : line_num + 200]
                )
                if match:
                    key_size = int(match.group(1))
                    if key_size < 2048:
                        self.findings.append(
                            CryptoFinding(
                                requirement_id=requirement.id,
                                title=requirement.title,
                                description=f"RSA密钥长度不足: {key_size}位 (最低要求2048位)",
                                risk_level=requirement.risk_level,
                                category=requirement.category,
                                file_path=file_path,
                                line_number=line_num,
                                code_snippet=line.strip(),
                                evidence=[f"检测到密钥长度: {key_size}位", "RSA最低要求2048位"],
                                remediation=requirement.remediation,
                                cwe_id="CWE-326",
                                owasp_mobile="M5: Insufficient Cryptography",
                            )
                        )

    def _check_certificate_validation(self, source_code: str, file_path: Optional[str]) -> None:
        """检测证书验证问题"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-7")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    self.findings.append(
                        CryptoFinding(
                            requirement_id=requirement.id,
                            title=requirement.title,
                            description=f"检测到禁用证书验证: {match.group()[:50]}",
                            risk_level=requirement.risk_level,
                            category=requirement.category,
                            file_path=file_path,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            evidence=[f"匹配模式: {pattern}", "检测到不安全的证书验证实现"],
                            remediation=requirement.remediation,
                            cwe_id="CWE-295",
                            owasp_mobile="M3: Insecure Communication",
                        )
                    )

    def _check_insecure_iv(self, source_code: str, file_path: Optional[str]) -> None:
        """检测不安全的初始化向量"""
        requirement = next(req for req in self.requirements if req.id == "CRYPTO-8")

        lines = source_code.split("\n")
        for line_num, line in enumerate(lines, 1):
            for pattern in requirement.detection_patterns:
                matches = re.finditer(pattern, line, re.IGNORECASE)
                for match in matches:
                    self.findings.append(
                        CryptoFinding(
                            requirement_id=requirement.id,
                            title=requirement.title,
                            description=f"检测到使用不安全的IV: {match.group()[:50]}",
                            risk_level=requirement.risk_level,
                            category=requirement.category,
                            file_path=file_path,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            evidence=[f"匹配模式: {pattern}", "检测到全零或固定IV"],
                            remediation=requirement.remediation,
                            cwe_id="CWE-329",
                            owasp_mobile="M5: Insufficient Cryptography",
                        )
                    )

    def _finding_to_dict(self, finding: CryptoFinding) -> Dict:
        """将Finding对象转换为字典"""
        return {
            "requirement_id": finding.requirement_id,
            "title": finding.title,
            "description": finding.description,
            "risk_level": finding.risk_level.value,
            "category": finding.category.value,
            "file_path": finding.file_path,
            "line_number": finding.line_number,
            "code_snippet": finding.code_snippet,
            "evidence": finding.evidence,
            "remediation": finding.remediation,
            "cwe_id": finding.cwe_id,
            "owasp_mobile": finding.owasp_mobile,
        }


def analyze_file(file_path: str) -> Dict:
    """
    分析单个文件的加密安全问题

    Args:
        file_path: 文件路径

    Returns:
        分析结果字典
    """
    analyzer = MASVSCryptoAnalyzer()

    try:
        with open(file_path, encoding="utf-8", errors="ignore") as f:
            source_code = f.read()

        return analyzer.analyze(source_code, file_path)

    except Exception as e:
        return {
            "error": f"分析文件失败: {e!s}",
            "file_path": file_path,
            "findings": [],
            "summary": {},
            "compliance_score": 0.0,
        }


def analyze_directory(dir_path: str, extensions: Optional[List[str]] = None) -> Dict:
    """
    分析目录中所有匹配的文件

    Args:
        dir_path: 目录路径
        extensions: 要分析的文件扩展名列表,默认为['.java', '.kt', '.js', '.ts']

    Returns:
        聚合的分析结果字典
    """
    if extensions is None:
        extensions = [".java", ".kt", ".js", ".ts", ".swift", ".m"]

    analyzer = MASVSCryptoAnalyzer()
    all_findings = []
    analyzed_files = 0

    root_path = Path(dir_path)

    for ext in extensions:
        for file_path in root_path.rglob(f"*{ext}"):
            try:
                with open(file_path, encoding="utf-8", errors="ignore") as f:
                    source_code = f.read()

                result = analyzer.analyze(source_code, str(file_path))
                all_findings.extend(result["findings"])
                analyzed_files += 1

            except Exception:
                continue

    # 重新计算聚合统计
    summary = {
        "total_findings": len(all_findings),
        "critical": len([f for f in all_findings if f["risk_level"] == "critical"]),
        "high": len([f for f in all_findings if f["risk_level"] == "high"]),
        "medium": len([f for f in all_findings if f["risk_level"] == "medium"]),
        "low": len([f for f in all_findings if f["risk_level"] == "low"]),
        "analyzed_files": analyzed_files,
    }

    # 计算合规性分数(基于发现的问题密度)
    if analyzed_files > 0:
        issues_per_file = len(all_findings) / analyzed_files
        compliance_score = max(0, 100 - (issues_per_file * 10))
    else:
        compliance_score = 100.0

    return {
        "findings": all_findings,
        "summary": summary,
        "compliance_score": round(compliance_score, 2),
        "analyzed_files": analyzed_files,
    }


if __name__ == "__main__":
    # 简单的命令行测试
    import sys

    if len(sys.argv) < 2:
        print("Usage: python masvs_crypto_analyzer.py <file_or_directory>")
        sys.exit(1)

    target = sys.argv[1]

    if Path(target).is_file():
        result = analyze_file(target)
    elif Path(target).is_dir():
        result = analyze_directory(target)
    else:
        print(f"Error: {target} is not a valid file or directory")
        sys.exit(1)

    # 输出结果
    print("\n=== MASVS-CRYPTO 分析结果 ===")
    print(f"合规性评分: {result['compliance_score']}%")
    print(f"总发现数: {result['summary']['total_findings']}")
    print(f"  - Critical: {result['summary']['critical']}")
    print(f"  - High: {result['summary']['high']}")
    print(f"  - Medium: {result['summary']['medium']}")
    print(f"  - Low: {result['summary']['low']}")

    if result["findings"]:
        print("\n=== 详细发现 ===")
        for finding in result["findings"][:10]:  # 只显示前10个
            print(f"\n[{finding['risk_level'].upper()}] {finding['title']}")
            print(f"  文件: {finding['file_path']}:{finding['line_number']}")
            print(f"  描述: {finding['description']}")
            print(f"  代码: {finding['code_snippet']}")
