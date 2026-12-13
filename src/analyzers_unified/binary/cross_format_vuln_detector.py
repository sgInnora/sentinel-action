#!/usr/bin/env python3
"""
Cross-Format Vulnerability Detector (S17: 跨格式漏洞检测增强)

统一的跨格式 (ELF/PE/Mach-O/APK) 漏洞模式检测引擎。
从符号、字符串、导入、段属性中检测通用安全漏洞模式。

支持:
- 危险函数使用检测 (strcpy, sprintf, gets 等)
- 加密弱点检测 (MD5, DES, ECB, 硬编码密钥)
- 内存安全问题 (缓冲区溢出模式, UAF模式)
- 网络安全问题 (硬编码URL, HTTP明文, 证书验证绕过)
- 认证/授权弱点 (硬编码凭证, 弱密码模式)
- 格式特定漏洞 (ELF: RELRO/PIE, PE: DEP/ASLR, Mach-O: W^X/PIE)
- CWE映射
- CVSS-like风险评分
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Vulnerability Categories
# ---------------------------------------------------------------------------


class VulnCategory(Enum):
    DANGEROUS_FUNCTION = "dangerous_function"
    CRYPTO_WEAKNESS = "crypto_weakness"
    MEMORY_SAFETY = "memory_safety"
    NETWORK_SECURITY = "network_security"
    AUTH_WEAKNESS = "auth_weakness"
    INFO_LEAK = "info_leak"
    INJECTION = "injection"
    FORMAT_SPECIFIC = "format_specific"


class VulnSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class BinaryFormat(Enum):
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    APK = "apk"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Vulnerability Patterns
# ---------------------------------------------------------------------------

DANGEROUS_FUNCTIONS: Dict[str, Tuple[VulnSeverity, str, str]] = {
    # Buffer overflow risks
    "strcpy": (VulnSeverity.HIGH, "Unbounded string copy", "CWE-120"),
    "strcat": (VulnSeverity.HIGH, "Unbounded string concatenation", "CWE-120"),
    "sprintf": (VulnSeverity.HIGH, "Unbounded formatted output", "CWE-120"),
    "vsprintf": (VulnSeverity.HIGH, "Unbounded formatted output (va_list)", "CWE-120"),
    "gets": (VulnSeverity.CRITICAL, "Unbounded stdin read (banned)", "CWE-120"),
    "scanf": (VulnSeverity.MEDIUM, "Potentially unsafe input parsing", "CWE-120"),
    "sscanf": (VulnSeverity.LOW, "Formatted input parsing", "CWE-120"),
    "strncpy": (VulnSeverity.LOW, "May not null-terminate", "CWE-170"),
    "strncat": (VulnSeverity.LOW, "Size parameter may be misused", "CWE-120"),
    # Format string
    "printf": (VulnSeverity.INFO, "May be used with user-controlled format", "CWE-134"),
    "fprintf": (VulnSeverity.INFO, "May be used with user-controlled format", "CWE-134"),
    "syslog": (VulnSeverity.MEDIUM, "May be used with user-controlled format", "CWE-134"),
    # Memory
    "alloca": (VulnSeverity.MEDIUM, "Stack allocation (potential overflow)", "CWE-770"),
    "realloc": (VulnSeverity.LOW, "Potential use-after-realloc", "CWE-416"),
    # Command execution
    "system": (VulnSeverity.HIGH, "Shell command execution", "CWE-78"),
    "popen": (VulnSeverity.HIGH, "Shell command via pipe", "CWE-78"),
    "execve": (VulnSeverity.MEDIUM, "Direct command execution", "CWE-78"),
    "execvp": (VulnSeverity.MEDIUM, "Command execution with path search", "CWE-78"),
    "WinExec": (VulnSeverity.HIGH, "Windows command execution", "CWE-78"),
    "ShellExecute": (VulnSeverity.HIGH, "Windows shell execution", "CWE-78"),
    "ShellExecuteEx": (VulnSeverity.HIGH, "Windows shell execution (extended)", "CWE-78"),
    "CreateProcess": (VulnSeverity.MEDIUM, "Windows process creation", "CWE-78"),
    # Temp files
    "tmpnam": (VulnSeverity.MEDIUM, "Insecure temp file name", "CWE-377"),
    "tempnam": (VulnSeverity.MEDIUM, "Insecure temp file name", "CWE-377"),
    "mktemp": (VulnSeverity.MEDIUM, "Insecure temp file", "CWE-377"),
    # Random
    "rand": (VulnSeverity.MEDIUM, "Weak PRNG", "CWE-338"),
    "srand": (VulnSeverity.LOW, "Weak PRNG seeding", "CWE-338"),
    "random": (VulnSeverity.LOW, "Weak PRNG", "CWE-338"),
}

CRYPTO_WEAKNESS_PATTERNS: List[Tuple[str, VulnSeverity, str, str]] = [
    # Weak algorithms
    (r"\bMD5\b", VulnSeverity.MEDIUM, "MD5 hash usage (collision-vulnerable)", "CWE-328"),
    (r"\bSHA1\b|SHA-1", VulnSeverity.LOW, "SHA-1 hash usage (deprecated)", "CWE-328"),
    (r"\bDES\b(?!3)", VulnSeverity.HIGH, "DES encryption (56-bit key, broken)", "CWE-327"),
    (r"\bRC4\b", VulnSeverity.HIGH, "RC4 stream cipher (broken)", "CWE-327"),
    (r"\bRC2\b", VulnSeverity.HIGH, "RC2 block cipher (weak)", "CWE-327"),
    (r"ECB\s*mode|MODE_ECB|ECB_MODE", VulnSeverity.HIGH, "ECB mode (no diffusion)", "CWE-327"),
    (r"Blowfish", VulnSeverity.LOW, "Blowfish cipher (limited block size)", "CWE-327"),
    # Hardcoded keys/IVs
    (
        r'(?:key|secret|password|token)\s*=\s*["\'][^"\']{8,}["\']',
        VulnSeverity.CRITICAL,
        "Hardcoded secret/key",
        "CWE-798",
    ),
    (r'(?:iv|nonce)\s*=\s*["\'][^"\']+["\']', VulnSeverity.HIGH, "Hardcoded IV/nonce", "CWE-329"),
    # SSL/TLS
    (r"SSLv[23]|TLSv1\b(?!\.)", VulnSeverity.HIGH, "Deprecated SSL/TLS version", "CWE-326"),
    (
        r"DISABLE_CERTIFICATE_VERIFICATION|CERT_NONE|verify\s*=\s*False",
        VulnSeverity.CRITICAL,
        "Certificate verification disabled",
        "CWE-295",
    ),
    (
        r"AllowsInvalidSSLCertificate|kCFStreamSSLAllowsExpiredCertificates",
        VulnSeverity.CRITICAL,
        "Invalid SSL certificate allowed",
        "CWE-295",
    ),
]

NETWORK_PATTERNS: List[Tuple[str, VulnSeverity, str, str]] = [
    (
        r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)",
        VulnSeverity.MEDIUM,
        "HTTP cleartext communication",
        "CWE-319",
    ),
    (
        r"(?:jdbc|mysql|postgres)://[^/]*:[^@]*@",
        VulnSeverity.HIGH,
        "Database connection string with credentials",
        "CWE-798",
    ),
    (r"ftp://[^/]*:[^@]*@", VulnSeverity.HIGH, "FTP credentials in URL", "CWE-798"),
    (r"\b0\.0\.0\.0\b", VulnSeverity.MEDIUM, "Binding to all interfaces", "CWE-668"),
    (r"SOCK_RAW", VulnSeverity.MEDIUM, "Raw socket usage", "CWE-250"),
]

AUTH_PATTERNS: List[Tuple[str, VulnSeverity, str, str]] = [
    (
        r"(?:admin|root|test|default)(?:_pass(?:word)?|_pwd)\s*=",
        VulnSeverity.CRITICAL,
        "Hardcoded default credentials",
        "CWE-798",
    ),
    (
        r'[Pp]assword\s*(?:==|!=)\s*["\']',
        VulnSeverity.HIGH,
        "Hardcoded password comparison",
        "CWE-798",
    ),
    (r"Basic\s+[A-Za-z0-9+/=]{20,}", VulnSeverity.HIGH, "Hardcoded Basic auth token", "CWE-798"),
    (r"Bearer\s+[A-Za-z0-9._-]{20,}", VulnSeverity.HIGH, "Hardcoded Bearer token", "CWE-798"),
    (
        r'(?:api[_-]?key|apikey)\s*[=:]\s*["\'][A-Za-z0-9]{16,}["\']',
        VulnSeverity.HIGH,
        "Hardcoded API key",
        "CWE-798",
    ),
    (
        r"(?:aws_access_key_id|AKIA)[A-Z0-9]{16,}",
        VulnSeverity.CRITICAL,
        "AWS access key",
        "CWE-798",
    ),
    (
        r"(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{36,}",
        VulnSeverity.CRITICAL,
        "GitHub personal access token",
        "CWE-798",
    ),
]

INFO_LEAK_PATTERNS: List[Tuple[str, VulnSeverity, str, str]] = [
    (
        r"(?:stack|buffer)\s*(?:overflow|smash)",
        VulnSeverity.INFO,
        "Stack protection string",
        "CWE-121",
    ),
    (r"__stack_chk_fail", VulnSeverity.INFO, "Stack canary handler", "CWE-121"),
    (r"DEBUG\s*=\s*(?:True|true|1|YES)", VulnSeverity.MEDIUM, "Debug mode enabled", "CWE-489"),
    (r"\.pdb\b", VulnSeverity.LOW, "Debug symbols (PDB) reference", "CWE-215"),
    (
        r"(?:VERBOSE|TRACE)\s*(?:=|:)\s*(?:True|true|1)",
        VulnSeverity.LOW,
        "Verbose logging enabled",
        "CWE-532",
    ),
]

# CWE descriptions
CWE_MAP: Dict[str, str] = {
    "CWE-78": "OS Command Injection",
    "CWE-120": "Buffer Copy without Checking Size",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-170": "Improper Null Termination",
    "CWE-215": "Insertion of Sensitive Information Into Debugging Code",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-295": "Improper Certificate Validation",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-328": "Use of Weak Hash",
    "CWE-329": "Generation of Predictable IV with CBC Mode",
    "CWE-338": "Use of Cryptographically Weak PRNG",
    "CWE-377": "Insecure Temporary File",
    "CWE-416": "Use After Free",
    "CWE-489": "Active Debug Code",
    "CWE-532": "Insertion of Sensitive Info into Log File",
    "CWE-668": "Exposure of Resource to Wrong Sphere",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-798": "Use of Hard-coded Credentials",
}


# ---------------------------------------------------------------------------
# Format-Specific Security Features
# ---------------------------------------------------------------------------

ELF_FEATURES = {
    "relro_full": (2.0, "Full RELRO (GOT read-only)"),
    "relro_partial": (1.0, "Partial RELRO"),
    "pie": (2.0, "Position Independent Executable"),
    "stack_canary": (1.5, "Stack canary protection"),
    "nx": (2.0, "Non-executable stack"),
    "fortify": (1.0, "FORTIFY_SOURCE"),
}

PE_FEATURES = {
    "aslr": (2.0, "Address Space Layout Randomization"),
    "dep": (2.0, "Data Execution Prevention"),
    "cfg": (1.5, "Control Flow Guard"),
    "seh": (1.0, "Structured Exception Handler overwrite protection"),
    "authenticode": (1.5, "Authenticode signature"),
    "high_entropy_aslr": (1.0, "High Entropy ASLR"),
}

MACHO_FEATURES = {
    "pie": (2.0, "Position Independent Executable"),
    "stack_canary": (1.5, "Stack canary protection"),
    "arc": (1.0, "Automatic Reference Counting"),
    "code_signature": (2.0, "Code signature present"),
    "hardened_runtime": (1.5, "Hardened Runtime"),
    "library_validation": (1.0, "Library Validation"),
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class VulnFinding:
    """漏洞发现。"""

    category: VulnCategory
    severity: VulnSeverity
    description: str
    evidence: str
    cwe_id: str = ""
    cwe_description: str = ""


@dataclass
class FormatSecurityScore:
    """格式特定安全评分。"""

    format_type: BinaryFormat
    features_present: Dict[str, bool] = field(default_factory=dict)
    score: float = 0.0
    max_score: float = 0.0
    missing_features: List[str] = field(default_factory=list)


@dataclass
class CrossFormatVulnResult:
    """跨格式漏洞检测结果。"""

    findings: List[VulnFinding] = field(default_factory=list)
    category_stats: Dict[str, int] = field(default_factory=dict)
    severity_stats: Dict[str, int] = field(default_factory=dict)
    cwe_stats: Dict[str, int] = field(default_factory=dict)
    format_security: Optional[FormatSecurityScore] = None
    risk_score: float = 0.0
    risk_summary: str = ""
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Cross-Format Vulnerability Detector
# ---------------------------------------------------------------------------


class CrossFormatVulnDetector:
    """跨格式漏洞模式检测引擎。"""

    def detect(
        self,
        imports: Optional[List[str]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        binary_format: BinaryFormat = BinaryFormat.UNKNOWN,
        security_features: Optional[Dict[str, bool]] = None,
    ) -> CrossFormatVulnResult:
        """检测跨格式漏洞模式。

        Args:
            imports: 导入函数名列表
            symbols: 符号名列表
            strings: 字符串列表
            binary_format: 二进制格式类型
            security_features: 格式特定安全特性 {feature_name: present}
        """
        result = CrossFormatVulnResult()

        all_names = set(imports or []) | set(symbols or [])
        all_strings = strings or []
        combined_text = " ".join(all_strings)

        # 1. Dangerous functions
        self._check_dangerous_functions(all_names, result)

        # 2. Crypto weaknesses
        self._check_patterns(
            combined_text, CRYPTO_WEAKNESS_PATTERNS, VulnCategory.CRYPTO_WEAKNESS, result
        )

        # 3. Network security
        self._check_patterns(combined_text, NETWORK_PATTERNS, VulnCategory.NETWORK_SECURITY, result)

        # 4. Auth weaknesses
        self._check_patterns(combined_text, AUTH_PATTERNS, VulnCategory.AUTH_WEAKNESS, result)

        # 5. Info leaks
        self._check_patterns(combined_text, INFO_LEAK_PATTERNS, VulnCategory.INFO_LEAK, result)

        # 6. Format-specific security
        if security_features is not None:
            result.format_security = self._assess_format_security(binary_format, security_features)

        # 7. Calculate stats and risk
        self._calculate_stats(result)
        self._assess_risk(result)

        return result

    def get_summary(self, result: CrossFormatVulnResult) -> Dict[str, Any]:
        """获取检测摘要。"""
        summary: Dict[str, Any] = {
            "finding_count": len(result.findings),
            "category_stats": dict(result.category_stats),
            "severity_stats": dict(result.severity_stats),
            "cwe_stats": dict(result.cwe_stats),
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "top_findings": [
                {
                    "category": f.category.value,
                    "severity": f.severity.value,
                    "description": f.description,
                    "cwe": f.cwe_id,
                }
                for f in sorted(
                    result.findings,
                    key=lambda x: list(VulnSeverity).index(x.severity),
                )[:15]
            ],
            "warnings": result.warnings,
        }
        if result.format_security:
            fs = result.format_security
            summary["format_security"] = {
                "format": fs.format_type.value,
                "score": round(fs.score, 1),
                "max_score": round(fs.max_score, 1),
                "missing_features": fs.missing_features,
            }
        return summary

    # -----------------------------------------------------------------------
    # Internal: Dangerous function check
    # -----------------------------------------------------------------------

    def _check_dangerous_functions(self, names: Set[str], result: CrossFormatVulnResult) -> None:
        for name in names:
            clean = name.lstrip("_")
            # Also handle A/W suffixes for Windows APIs
            base = re.sub(r"[AW]$", "", clean)
            lookup = (
                clean
                if clean in DANGEROUS_FUNCTIONS
                else (base if base in DANGEROUS_FUNCTIONS else None)
            )
            if lookup:
                sev, desc, cwe = DANGEROUS_FUNCTIONS[lookup]
                result.findings.append(
                    VulnFinding(
                        category=VulnCategory.DANGEROUS_FUNCTION,
                        severity=sev,
                        description=desc,
                        evidence=f"Function: {name}",
                        cwe_id=cwe,
                        cwe_description=CWE_MAP.get(cwe, ""),
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Pattern check
    # -----------------------------------------------------------------------

    def _check_patterns(
        self,
        text: str,
        patterns: List[Tuple],
        category: VulnCategory,
        result: CrossFormatVulnResult,
    ) -> None:
        for entry in patterns:
            pattern, sev, desc, cwe = entry[0], entry[1], entry[2], entry[3]
            if re.search(pattern, text, re.IGNORECASE):
                result.findings.append(
                    VulnFinding(
                        category=category,
                        severity=sev,
                        description=desc,
                        evidence=f"Pattern: {pattern}",
                        cwe_id=cwe,
                        cwe_description=CWE_MAP.get(cwe, ""),
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Format-specific security
    # -----------------------------------------------------------------------

    def _assess_format_security(
        self, fmt: BinaryFormat, features: Dict[str, bool]
    ) -> FormatSecurityScore:
        feature_db = {
            BinaryFormat.ELF: ELF_FEATURES,
            BinaryFormat.PE: PE_FEATURES,
            BinaryFormat.MACHO: MACHO_FEATURES,
        }.get(fmt, {})

        score = FormatSecurityScore(format_type=fmt)
        for feat_name, (weight, desc) in feature_db.items():
            score.max_score += weight
            present = features.get(feat_name, False)
            score.features_present[feat_name] = present
            if present:
                score.score += weight
            else:
                score.missing_features.append(f"{feat_name}: {desc}")

        return score

    # -----------------------------------------------------------------------
    # Internal: Statistics
    # -----------------------------------------------------------------------

    def _calculate_stats(self, result: CrossFormatVulnResult) -> None:
        cat_stats: Dict[str, int] = {}
        sev_stats: Dict[str, int] = {}
        cwe_stats: Dict[str, int] = {}

        for f in result.findings:
            cat_stats[f.category.value] = cat_stats.get(f.category.value, 0) + 1
            sev_stats[f.severity.value] = sev_stats.get(f.severity.value, 0) + 1
            if f.cwe_id:
                cwe_stats[f.cwe_id] = cwe_stats.get(f.cwe_id, 0) + 1

        result.category_stats = cat_stats
        result.severity_stats = sev_stats
        result.cwe_stats = cwe_stats

    # -----------------------------------------------------------------------
    # Internal: Risk assessment
    # -----------------------------------------------------------------------

    def _assess_risk(self, result: CrossFormatVulnResult) -> None:
        score = 0.0
        weights = {
            VulnSeverity.CRITICAL: 3.0,
            VulnSeverity.HIGH: 2.0,
            VulnSeverity.MEDIUM: 1.0,
            VulnSeverity.LOW: 0.3,
            VulnSeverity.INFO: 0.1,
        }

        for finding in result.findings:
            score += weights.get(finding.severity, 0.5)

        # Deduct for missing format security features
        if result.format_security and result.format_security.max_score > 0:
            missing_ratio = 1.0 - (result.format_security.score / result.format_security.max_score)
            score += missing_ratio * 3.0  # up to +3.0 for fully missing features

        result.risk_score = min(score, 10.0)

        if score >= 8.0:
            result.risk_summary = "CRITICAL: Multiple serious vulnerabilities detected"
        elif score >= 5.0:
            result.risk_summary = "HIGH: Significant security issues found"
        elif score >= 3.0:
            result.risk_summary = "MEDIUM: Some security concerns identified"
        elif score >= 1.0:
            result.risk_summary = "LOW: Minor security observations"
        else:
            result.risk_summary = "CLEAN: No significant vulnerabilities detected"
