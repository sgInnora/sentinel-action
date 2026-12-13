"""
Supply Chain Attack Detector
===============================

软件供应链攻击检测引擎，识别：
- 依赖投毒指标（typosquatting包名、异常版本号、可疑来源）
- 构建篡改迹象（构建时间异常、签名不一致、额外payload）
- 后门注入模式（异常网络回调、隐蔽C2通信、数据外泄端点）
- 代码签名异常（自签名、过期证书、未知CA、证书链断裂）
- 打包异常（额外嵌入文件、异常section、UPX/混淆层）
- 更新劫持（不安全更新URL、缺少完整性校验）

MITRE ATT&CK映射: T1195 (Supply Chain Compromise) 系列
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class SupplyChainTechnique(Enum):
    """供应链攻击技术。"""

    DEPENDENCY_POISONING = "dependency_poisoning"
    BUILD_TAMPERING = "build_tampering"
    BACKDOOR_INJECTION = "backdoor_injection"
    SIGNATURE_ANOMALY = "signature_anomaly"
    PACKAGING_ANOMALY = "packaging_anomaly"
    UPDATE_HIJACK = "update_hijack"
    TYPOSQUATTING = "typosquatting"
    DATA_EXFIL = "data_exfil"


class Confidence(Enum):
    """置信度等级。"""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# 常见包名变体（typosquatting）
TYPOSQUATTING_PATTERNS = {
    "requests": ["requestss", "request-s", "requ3sts", "requests-lib"],
    "django": ["djan9o", "djang0", "django-core", "djangoproject"],
    "numpy": ["num-py", "np", "numpy-core", "scikit-numpy"],
    "pandas": ["pand@s", "pandas-py", "pandas-core", "data-frames"],
    "flask": ["flsk", "flask-web", "flask-app", "microframework"],
    "tensorflow": ["tensor-flow", "tf", "tensorflow-core", "tf-learn"],
    "pytorch": ["pytorch-core", "pt", "torch-learn", "py-torch"],
    "matplotlib": ["mpl", "plt", "matplotlib-core", "plotting-lib"],
    "scipy": ["scipy-core", "scientific-py", "sp", "scipy-lib"],
    "sqlalchemy": ["sql-alchemy", "sqlalchmy", "alchemy", "sql-orm"],
}

# 后门指标：C2回调、数据外泄特征
BACKDOOR_INDICATORS = [
    # C2通信
    r"http[s]?://[a-zA-Z0-9._-]+/[a-zA-Z0-9/]*(?:beacon|command|c2|callback|api|agent)",
    r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]{4,5}(?:/beacon|/c2|/callback)",
    # 隐蔽通信
    r"DNS\s+exfil|dns\s+tunnel|dns-over-https",
    r"DNSexfil|dns-exfiltration|doh-tunnel",
    # 数据外泄
    r"exfil(?:trate)?|data\s+(?:steal|leak|extract|ex[tf]il)",
    r"(?:upload|send|POST)\s+(?:password|credential|token|api.?key|secret)",
    # 隐蔽执行
    r"rundll32|powershell\s+-(?:enc|nop)|cmd\.exe\s+/c|sh\s+-c",
    r"reflective\s+dll|code\s+injection|process\s+hollowing",
    # 隐蔽存储
    r"alternate\s+data\s+stream|ADS|NTFS\s+stream",
]

# 可疑域名模式
SUSPICIOUS_URLS = [
    # 临时域名和可疑TLD
    r"http[s]?://.*\.(?:tk|ml|ga|cf|gq|party|xyz|shop|online|site|download|review|stream|win|loan|bid|click)",
    # IP直连（非内网）
    r"http[s]?://(?!127\.0\.0\.1|192\.168|10\.0|172\.1[6-9])[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",
    # 可疑子域名
    r"http[s]?://(?:api|update|check|report|beacon|c2|control|cmd)\.",
    # 非HTTPS的敏感操作
    r"http://[^/]*(?:token|credential|password|secret|key|auth)",
]

# 已知恶意包列表（示例）
KNOWN_MALICIOUS_PACKAGES = {
    "coa": "Typosquatting attack on 'co' package",
    "getcwd": "Typosquatting on 'os' package, contains backdoor",
    "3to2": "Compromised version with crypto stealer",
    "gentoo": "Fake package in Gentoo ecosystem",
    "zope.interface": "Several versions compromised with credential harvesting",
    "linux-modules-extra": "Potentially malicious package impersonating kernel modules",
    "discord-py-self": "Harvests Discord tokens from users",
    "sketchviz": "Crafted to upload files to attacker infrastructure",
}

# 签名问题检测模式
SIGNATURE_ISSUES = {
    "self_signed": ["self-signed", "self signed", "selfsigned"],
    "expired": ["expired", "validity period", "not valid after", "revoked"],
    "unknown_ca": ["unknown CA", "untrusted root", "invalid chain", "chain verification failed"],
    "weak_algorithm": ["MD5", "SHA1", "weak", "deprecated"],
    "missing": ["no signature", "unsigned", "signature missing"],
}

# 不安全更新机制
UPDATE_HIJACK_PATTERNS = {
    "http_update": r"http://[^/]*(?:update|download|release)",
    "no_verification": r"(?:skip|ignore)(?:\s+)?(?:signature|hash|checksum|verify)",
    "broad_permissions": r"chmod\s+777|chmod\s+666|permissions?\s+(?:777|666)",
    "insecure_channel": r"ftp://.*(?:update|download|release)",
    "dns_hijack": r"host\s+lookup|gethostbyname|DNS\s+resolution",
}

# API调用到函数类别的映射
API_TO_RISK = {
    # 网络
    "socket": 6,
    "connect": 6,
    "send": 5,
    "recv": 5,
    "bind": 6,
    "listen": 5,
    # 进程
    "execve": 8,
    "fork": 7,
    "system": 8,
    "exec": 8,
    "spawn": 7,
    # 文件
    "open": 4,
    "write": 4,
    "read": 3,
    "unlink": 5,
    # 权限
    "setuid": 9,
    "setgid": 8,
    "chmod": 5,
    # 内存
    "mmap": 6,
    "mprotect": 7,
    "malloc": 2,
    # 反调试
    "ptrace": 9,
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class SCFinding:
    """单个供应链攻击发现。"""

    technique: SupplyChainTechnique
    severity: Severity
    confidence: Confidence
    description: str
    evidence: List[str]
    cwe_id: str = ""
    mitre_id: str = "T1195"  # Supply Chain Compromise
    cve_references: List[str] = field(default_factory=list)


@dataclass
class SupplyChainResult:
    """供应链分析完整结果。"""

    findings: List[SCFinding]
    techniques_found: List[SupplyChainTechnique]
    suspicious_dependencies: List[str]
    signature_issues: Dict[str, List[str]]
    backdoor_indicators: List[str]
    technique_stats: Dict[str, int]
    risk_score: float  # 0-10
    risk_summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "risk_score": round(self.risk_score, 1),
            "risk_summary": self.risk_summary,
            "total_findings": len(self.findings),
            "findings": [
                {
                    "technique": f.technique.value,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "description": f.description,
                    "evidence": f.evidence,
                    "cwe_id": f.cwe_id,
                    "mitre_id": f.mitre_id,
                    "cve_references": f.cve_references,
                }
                for f in self.findings
            ],
            "techniques_found": [t.value for t in self.techniques_found],
            "suspicious_dependencies": self.suspicious_dependencies,
            "signature_issues": self.signature_issues,
            "backdoor_indicators": self.backdoor_indicators,
            "technique_stats": self.technique_stats,
        }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------


class SupplyChainDetector:
    """供应链攻击检测器。"""

    def detect(
        self,
        dependencies: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        signatures: Optional[Dict] = None,
        urls: Optional[List[str]] = None,
        imports: Optional[List[str]] = None,
        metadata: Optional[Dict] = None,
    ) -> SupplyChainResult:
        """
        检测供应链攻击指标。

        Args:
            dependencies: 依赖列表 (e.g., ["requests==2.28.1", "django>=3.0"])
            strings: 二进制字符串列表
            signatures: 签名信息 {"issuer", "subject", "valid_from", "valid_to", "algorithm"}
            urls: URL列表
            imports: 导入列表
            metadata: 元数据字典 (e.g., {"build_time", "source_repo", "packager"})

        Returns:
            SupplyChainResult对象
        """
        dependencies = dependencies or []
        strings = strings or []
        signatures = signatures or {}
        urls = urls or []
        imports = imports or []
        metadata = metadata or {}

        findings: List[SCFinding] = []
        techniques_set: set[SupplyChainTechnique] = set()
        suspicious_deps = []
        signature_issues = {}
        backdoor_indicators = []

        # 1. 检测依赖投毒
        findings.extend(self._detect_dependency_poisoning(dependencies, suspicious_deps))
        if findings[
            -len(
                [f for f in findings if f.technique == SupplyChainTechnique.DEPENDENCY_POISONING]
            ) :
        ]:
            techniques_set.add(SupplyChainTechnique.DEPENDENCY_POISONING)

        # 2. 检测构建篡改
        findings.extend(self._detect_build_tampering(metadata))
        if findings[
            -len([f for f in findings if f.technique == SupplyChainTechnique.BUILD_TAMPERING]) :
        ]:
            techniques_set.add(SupplyChainTechnique.BUILD_TAMPERING)

        # 3. 检测后门注入
        backdoor_findings, found_backdoors = self._detect_backdoor_injection(strings, urls, imports)
        findings.extend(backdoor_findings)
        backdoor_indicators.extend(found_backdoors)
        if backdoor_findings:
            techniques_set.add(SupplyChainTechnique.BACKDOOR_INJECTION)

        # 4. 检测代码签名异常
        sig_findings, sig_issues = self._detect_signature_anomaly(signatures)
        findings.extend(sig_findings)
        signature_issues.update(sig_issues)
        if sig_findings:
            techniques_set.add(SupplyChainTechnique.SIGNATURE_ANOMALY)

        # 5. 检测打包异常
        findings.extend(self._detect_packaging_anomaly(strings, metadata))
        if findings[
            -len([f for f in findings if f.technique == SupplyChainTechnique.PACKAGING_ANOMALY]) :
        ]:
            techniques_set.add(SupplyChainTechnique.PACKAGING_ANOMALY)

        # 6. 检测更新劫持
        findings.extend(self._detect_update_hijack(urls, strings))
        if findings[
            -len([f for f in findings if f.technique == SupplyChainTechnique.UPDATE_HIJACK]) :
        ]:
            techniques_set.add(SupplyChainTechnique.UPDATE_HIJACK)

        # 计算风险评分
        risk_score = self._calculate_risk_score(findings)
        risk_summary = self._generate_risk_summary(findings, risk_score)

        # 统计
        technique_stats = {
            t.value: len([f for f in findings if f.technique == t]) for t in techniques_set
        }

        return SupplyChainResult(
            findings=findings,
            techniques_found=list(techniques_set),
            suspicious_dependencies=suspicious_deps,
            signature_issues=signature_issues,
            backdoor_indicators=backdoor_indicators,
            technique_stats=technique_stats,
            risk_score=risk_score,
            risk_summary=risk_summary,
        )

    def _detect_dependency_poisoning(
        self, dependencies: List[str], suspicious_deps: List[str]
    ) -> List[SCFinding]:
        """检测依赖投毒（typosquatting、版本异常等）。"""
        findings = []

        for dep in dependencies:
            # 解析包名和版本
            dep_lower = dep.lower()
            pkg_name = re.split(r"[=!><\[\]()]", dep_lower)[0].strip()

            # 检查已知恶意包
            if pkg_name in KNOWN_MALICIOUS_PACKAGES:
                suspicious_deps.append(pkg_name)
                findings.append(
                    SCFinding(
                        technique=SupplyChainTechnique.DEPENDENCY_POISONING,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        description=f"Known malicious package: {pkg_name}",
                        evidence=[KNOWN_MALICIOUS_PACKAGES[pkg_name]],
                        cwe_id="CWE-1395",
                        mitre_id="T1195.002",
                        cve_references=["CVE-2021-3907"],  # 示例
                    )
                )

            # 检查typosquatting
            for legitimate, variants in TYPOSQUATTING_PATTERNS.items():
                if pkg_name in variants:
                    suspicious_deps.append(pkg_name)
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.TYPOSQUATTING,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            description=f"Potential typosquatting: '{pkg_name}' resembles '{legitimate}'",
                            evidence=[f"Package name is similar to '{legitimate}'"],
                            cwe_id="CWE-1395",
                            mitre_id="T1195.003",
                        )
                    )

            # 检查异常版本号
            version_match = re.search(r"==([0-9.a-z]+)", dep_lower)
            if version_match:
                version = version_match.group(1)
                # 检查异常版本（例如极高的版本号或奇怪的格式）
                parts = version.split(".")
                if len(parts) > 4 or any(not p.isdigit() and not p.isalpha() for p in parts):
                    suspicious_deps.append(pkg_name)
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.DEPENDENCY_POISONING,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.LOW,
                            description=f"Suspicious version format: {version}",
                            evidence=[f"Version '{version}' has unusual format"],
                            cwe_id="CWE-1395",
                        )
                    )

        return findings

    def _detect_build_tampering(self, metadata: Dict) -> List[SCFinding]:
        """检测构建篡改迹象。"""
        findings = []

        # 检查构建时间异常（例如构建在2099年）
        if "build_time" in metadata:
            build_time = metadata["build_time"]
            if isinstance(build_time, (int, float)):
                if build_time > 3000000000:  # 年份 > 2065
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.BUILD_TAMPERING,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            description="Build time is in the far future",
                            evidence=[f"Build timestamp: {build_time}"],
                            cwe_id="CWE-347",
                        )
                    )
                if build_time < 0:  # 负时间戳
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.BUILD_TAMPERING,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            description="Build time is invalid (negative timestamp)",
                            evidence=[f"Build timestamp: {build_time}"],
                            cwe_id="CWE-347",
                        )
                    )

        # 检查签名不一致
        if "signature_mismatch" in metadata and metadata["signature_mismatch"]:
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.BUILD_TAMPERING,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description="Signature mismatch detected",
                    evidence=["Package signature does not match expected hash"],
                    cwe_id="CWE-347",
                    mitre_id="T1195.001",
                )
            )

        # 检查额外payload
        if "extra_files" in metadata and metadata["extra_files"]:
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.BUILD_TAMPERING,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    description="Unexpected files detected in package",
                    evidence=metadata["extra_files"][:5],  # 显示前5个
                    cwe_id="CWE-347",
                )
            )

        return findings

    def _detect_backdoor_injection(
        self, strings: List[str], urls: List[str], imports: List[str]
    ) -> tuple[List[SCFinding], List[str]]:
        """检测后门注入模式。"""
        findings = []
        found_backdoors = []

        # 检查C2回调和数据外泄指标
        all_artifacts = strings + urls + imports
        for pattern in BACKDOOR_INDICATORS:
            for artifact in all_artifacts:
                if re.search(pattern, artifact, re.IGNORECASE):
                    found_backdoors.append(artifact)
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.BACKDOOR_INJECTION,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            description="Backdoor injection pattern detected",
                            evidence=[artifact],
                            cwe_id="CWE-98",
                            mitre_id="T1195.002",
                        )
                    )
                    break

        # 检查数据外泄特征
        data_exfil_patterns = [
            r"/proc/self/environ",
            r"\.ssh/id_rsa",
            r"\.gnupg",
            r"password\s*hash",
            r"api.?key",
            r"credentials?",
        ]
        for pattern in data_exfil_patterns:
            for artifact in strings:
                if re.search(pattern, artifact, re.IGNORECASE):
                    found_backdoors.append(artifact)
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.DATA_EXFIL,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            description="Potential data exfiltration path detected",
                            evidence=[artifact],
                            cwe_id="CWE-20",
                            mitre_id="T1041",
                        )
                    )

        return findings, found_backdoors

    def _detect_signature_anomaly(
        self, signatures: Dict
    ) -> tuple[List[SCFinding], Dict[str, List[str]]]:
        """检测代码签名异常。"""
        findings = []
        sig_issues = {}

        if not signatures:
            return findings, sig_issues

        # 检查自签名
        if signatures.get("self_signed"):
            sig_issues.setdefault("self_signed", []).append("Certificate is self-signed")
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.SIGNATURE_ANOMALY,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description="Self-signed certificate detected",
                    evidence=["Certificate is self-signed"],
                    cwe_id="CWE-295",
                    mitre_id="T1195.003",
                )
            )

        # 检查过期证书
        if signatures.get("expired"):
            sig_issues.setdefault("expired", []).append("Certificate has expired")
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.SIGNATURE_ANOMALY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    description="Expired certificate detected",
                    evidence=["Certificate validity period has passed"],
                    cwe_id="CWE-295",
                )
            )

        # 检查未知CA
        if signatures.get("unknown_ca"):
            sig_issues.setdefault("unknown_ca", []).append("Certificate chain cannot be verified")
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.SIGNATURE_ANOMALY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    description="Unknown or untrusted CA detected",
                    evidence=["Certificate chain verification failed"],
                    cwe_id="CWE-295",
                )
            )

        # 检查弱签名算法
        algorithm = signatures.get("algorithm", "").upper()
        if algorithm in ["MD5", "SHA1"]:
            sig_issues.setdefault("weak_algorithm", []).append(f"Weak algorithm: {algorithm}")
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.SIGNATURE_ANOMALY,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    description=f"Weak signature algorithm: {algorithm}",
                    evidence=[f"Algorithm: {algorithm}"],
                    cwe_id="CWE-327",
                )
            )

        # 检查缺少签名
        if signatures.get("missing"):
            sig_issues.setdefault("missing", []).append("No signature present")
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.SIGNATURE_ANOMALY,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description="Unsigned binary detected",
                    evidence=["No code signature found"],
                    cwe_id="CWE-347",
                )
            )

        return findings, sig_issues

    def _detect_packaging_anomaly(self, strings: List[str], metadata: Dict) -> List[SCFinding]:
        """检测打包异常（额外嵌入文件、异常section等）。"""
        findings = []

        # 检查额外嵌入文件
        if "embedded_files" in metadata and metadata["embedded_files"]:
            suspicious_files = [
                f
                for f in metadata["embedded_files"]
                if any(pattern in f.lower() for pattern in [".exe", ".bat", ".sh", ".ps1", ".dll"])
            ]
            if suspicious_files:
                findings.append(
                    SCFinding(
                        technique=SupplyChainTechnique.PACKAGING_ANOMALY,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        description="Suspicious embedded executables detected",
                        evidence=suspicious_files[:5],
                        cwe_id="CWE-98",
                        mitre_id="T1027",
                    )
                )

        # 检查异常section或混淆
        upx_patterns = [r"UPX\d{1}", r"\.UPX", r"upx signature"]
        for pattern in upx_patterns:
            for string in strings:
                if re.search(pattern, string, re.IGNORECASE):
                    findings.append(
                        SCFinding(
                            technique=SupplyChainTechnique.PACKAGING_ANOMALY,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            description="Packer or obfuscation layer detected",
                            evidence=["UPX or similar packer signature found"],
                            cwe_id="CWE-656",
                        )
                    )
                    break

        # 检查额外的非标准section
        if "sections" in metadata:
            suspicious_sections = [
                s
                for s in metadata["sections"]
                if any(
                    pattern in s.lower() for pattern in [".packed", ".crypted", ".obf", ".payload"]
                )
            ]
            if suspicious_sections:
                findings.append(
                    SCFinding(
                        technique=SupplyChainTechnique.PACKAGING_ANOMALY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        description="Suspicious sections detected",
                        evidence=suspicious_sections,
                        cwe_id="CWE-656",
                    )
                )

        return findings

    def _detect_update_hijack(self, urls: List[str], strings: List[str]) -> List[SCFinding]:
        """检测更新劫持（不安全更新URL、缺少完整性校验）。"""
        findings = []
        all_artifacts = urls + strings

        # 检查不安全的HTTP更新
        if any(
            re.search(UPDATE_HIJACK_PATTERNS["http_update"], a, re.IGNORECASE)
            for a in all_artifacts
        ):
            # 检查是否有HTTPS版本
            has_https = any(
                "https://" in a and ("update" in a.lower() or "download" in a.lower())
                for a in all_artifacts
            )
            if not has_https:
                findings.append(
                    SCFinding(
                        technique=SupplyChainTechnique.UPDATE_HIJACK,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        description="Insecure HTTP used for updates",
                        evidence=[
                            a
                            for a in all_artifacts
                            if "http://" in a and ("update" in a.lower() or "download" in a.lower())
                        ][:3],
                        cwe_id="CWE-295",
                        mitre_id="T1195.001",
                    )
                )

        # 检查缺少验证
        if any(
            re.search(UPDATE_HIJACK_PATTERNS["no_verification"], a, re.IGNORECASE)
            for a in all_artifacts
        ):
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.UPDATE_HIJACK,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    description="Update integrity verification is missing or disabled",
                    evidence=[
                        a
                        for a in all_artifacts
                        if re.search(UPDATE_HIJACK_PATTERNS["no_verification"], a, re.IGNORECASE)
                    ][:3],
                    cwe_id="CWE-347",
                )
            )

        # 检查权限过宽
        if any(
            re.search(UPDATE_HIJACK_PATTERNS["broad_permissions"], a, re.IGNORECASE)
            for a in all_artifacts
        ):
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.UPDATE_HIJACK,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    description="Overly broad file permissions detected",
                    evidence=[
                        a
                        for a in all_artifacts
                        if re.search(UPDATE_HIJACK_PATTERNS["broad_permissions"], a, re.IGNORECASE)
                    ][:3],
                    cwe_id="CWE-276",
                )
            )

        # 检查不安全通道(FTP)
        if any(
            re.search(UPDATE_HIJACK_PATTERNS["insecure_channel"], a, re.IGNORECASE)
            for a in all_artifacts
        ):
            findings.append(
                SCFinding(
                    technique=SupplyChainTechnique.UPDATE_HIJACK,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description="Insecure FTP channel used for updates",
                    evidence=[
                        a
                        for a in all_artifacts
                        if re.search(UPDATE_HIJACK_PATTERNS["insecure_channel"], a, re.IGNORECASE)
                    ][:3],
                    cwe_id="CWE-319",
                    mitre_id="T1195.001",
                )
            )

        return findings

    def _calculate_risk_score(self, findings: List[SCFinding]) -> float:
        """计算0-10的风险评分。"""
        if not findings:
            return 0.0

        score = 0.0
        severity_weights = {
            Severity.CRITICAL: 2.5,
            Severity.HIGH: 1.8,
            Severity.MEDIUM: 1.0,
            Severity.LOW: 0.4,
            Severity.INFO: 0.1,
        }
        confidence_multiplier = {
            Confidence.HIGH: 1.0,
            Confidence.MEDIUM: 0.7,
            Confidence.LOW: 0.4,
        }

        for finding in findings:
            weight = severity_weights.get(finding.severity, 1.0)
            multiplier = confidence_multiplier.get(finding.confidence, 0.7)
            score += weight * multiplier

        # 累积评分，上限10
        return min(10.0, score)

    def _generate_risk_summary(self, findings: List[SCFinding], risk_score: float) -> str:
        """生成风险摘要。"""
        if not findings:
            return "No supply chain threats detected."

        critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in findings if f.severity == Severity.HIGH)

        if critical_count > 0:
            return (
                f"CRITICAL: {critical_count} critical threats detected. Immediate action required."
            )
        if high_count > 0:
            return f"HIGH: {high_count} high-severity threats detected. Review and remediate."
        if risk_score > 5:
            return f"MEDIUM: Multiple threat indicators present (risk score: {risk_score:.1f}). Further investigation recommended."
        return f"LOW: Minor supply chain indicators detected (risk score: {risk_score:.1f})."

    def get_summary(self, result: SupplyChainResult) -> Dict[str, Any]:
        """获取结果摘要。"""
        return {
            "risk_score": result.risk_score,
            "risk_summary": result.risk_summary,
            "total_findings": len(result.findings),
            "critical_findings": sum(1 for f in result.findings if f.severity == Severity.CRITICAL),
            "high_findings": sum(1 for f in result.findings if f.severity == Severity.HIGH),
            "techniques": [t.value for t in result.techniques_found],
            "suspicious_dependencies": result.suspicious_dependencies,
        }
