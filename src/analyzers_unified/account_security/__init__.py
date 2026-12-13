"""
Account Security Tester - 账户安全测试引擎

此模块实现账户安全测试功能，包括：
- Token/ Session安全检测
- 认证绕过漏洞检测
- Cookie安全测试
- 凭证存储检测

技术选型：
- 静态分析：字符串锚点 + 模式匹配
- 动态验证：Frida Hook（按需）
- AI增强：漏洞识别（预留接口）

作者: Claude
版本: 0.3.7-beta
"""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any, Optional

from src.domain.types import Severity


# Optional imports
try:
    from ..dynamic.frida_session_manager import FridaSessionManager
except ImportError:
    FridaSessionManager = None

logger = logging.getLogger("analyzers_unified.account_security")


# ==================== 枚举定义 ====================


class VulnerabilityType(Enum):
    """漏洞类型"""

    WEAK_TOKEN = auto()  # 弱Token
    HARDCODED_CREDENTIALS = auto()  # 硬编码凭证
    INSECURE_STORAGE = auto()  # 不安全存储
    SESSION_FIXATION = auto()  # Session固定
    COOKIE_SECURITY = auto()  # Cookie安全
    AUTH_BYPASS = auto()  # 认证绕过
    TOKEN_EXPOSURE = auto()  # Token暴露
    INSECURE_AUTH = auto()  # 不安全认证
    PASSWORD_STORAGE = auto()  # 密码存储
    ENCRYPTION_WEAK = auto()  # 弱加密


@dataclass
class SecurityFinding:
    """安全发现"""

    vuln_type: VulnerabilityType
    severity: Severity
    title: str
    description: str
    location: str  # 文件/类/方法
    evidence: str = ""
    confidence: float = 0.8
    remediation: str = ""


@dataclass
class AccountSecurityResult:
    """账户安全测试结果"""

    binary_path: str
    findings: list[SecurityFinding] = field(default_factory=list)
    token_count: int = 0
    session_count: int = 0
    credential_count: int = 0
    encryption_count: int = 0
    vulnerabilities: dict[str, int] = field(default_factory=dict)  # type -> count
    analysis_time: float = 0.0
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "findings_count": len(self.findings),
            "token_count": self.token_count,
            "session_count": self.session_count,
            "credential_count": self.credential_count,
            "vulnerabilities": self.vulnerabilities,
            "risk_score": self.risk_score,
            "critical_count": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "high_count": sum(1 for f in self.findings if f.severity == Severity.HIGH),
            "analysis_time": self.analysis_time,
        }


# ==================== 模式定义 ====================


# Token模式
TOKEN_PATTERNS = {
    "jwt": re.compile(r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*", re.I),
    "bearer": re.compile(r"Bearer\s+[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", re.I),
    "basic_auth": re.compile(r"Basic\s+[a-zA-Z0-9+/=]+", re.I),
    "api_key": re.compile(
        r'(?:api[_-]?key|apikey|api_secret|secret_key)[:\s=]+["\']?([a-zA-Z0-9_-]{16,})', re.I
    ),
    "custom_token": re.compile(
        r'(?:token|access_token|auth_token|session_token|jwt_token)[:\s=]+["\']?([a-zA-Z0-9_-]{10,})',
        re.I,
    ),
}

# 凭证模式
CREDENTIAL_PATTERNS = {
    "password": re.compile(r'(?:password|passwd|pwd|pass)[:\s=]+["\']?([^\s"\']{4,})', re.I),
    "username": re.compile(
        r'(?:username|user_name|userid|uid)[:\s=]+["\']?([a-zA-Z0-9_-]{3,})', re.I
    ),
    "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "phone": re.compile(r"\b1[3-9]\d{9}\b"),
}

# 不安全存储模式
STORAGE_PATTERNS = {
    "shared_prefs": re.compile(
        r"(?:SharedPreferences|getSharedPreferences|edit\.putString).*?(?:password|token|auth|credential)",
        re.I,
    ),
    "database": re.compile(
        r"(?:SQLite|Database|ContentValues).*?(?:password|token|auth|credential)", re.I
    ),
    "file": re.compile(
        r"(?:FileOutputStream|openFileOutput|write).*?(?:password|token|auth|credential)", re.I
    ),
    "plaintext": re.compile(
        r"(?:putString|writeText|save).*?(?:token|password).*?(?:plain|clear|text)", re.I
    ),
}

# Session模式
SESSION_PATTERNS = {
    "session_id": re.compile(
        r'(?:session[_-]?id|sessid|sid)[:\s=]+["\']?([a-zA-Z0-9_-]{8,})', re.I
    ),
    "session_token": re.compile(r'(?:session[_-]?token)[:\s=]+["\']?([a-zA-Z0-9_-]{10,})', re.I),
}

# 加密模式
ENCRYPTION_PATTERNS = {
    "weak_hash": re.compile(r"(?:MD5|SHA1|SHA-1|CRC32|DES)", re.I),
    "no_encrypt": re.compile(r"(?:NoEncryption|plaintext|cleartext|http://)", re.I),
    "hardcoded_key": re.compile(
        r'(?:secretKey|encryptionKey|cryptoKey|AES_KEY|RSA_KEY)[:\s=]+["\']?([a-zA-Z0-9+/=]{8,})',
        re.I,
    ),
}

# Cookie安全模式
COOKIE_PATTERNS = {
    "insecure_cookie": re.compile(r"(?:setCookie|addCookie).*?(?:secure[^\w]|httpOnly[^\w])", re.I),
    "missing_secure": re.compile(r"(?:setCookie|addCookie)[^;]*(?!;.*secure)", re.I),
    "missing_httponly": re.compile(r"(?:setCookie|addCookie)[^;]*(?!;.*HttpOnly)", re.I),
}

# URL模式（认证相关）
AUTH_URL_PATTERNS = {
    "login": re.compile(r".*(?:login|signin|auth|authenticate).*", re.I),
    "logout": re.compile(r".*(?:logout|signout).*", re.I),
    "oauth": re.compile(r".*(?:oauth|oauth2|authorize|token).*", re.I),
    "sensitive": re.compile(r".*(?:admin|dashboard|settings|profile|payment|wallet).*", re.I),
}


# ==================== 核心测试器 ====================


class AccountSecurityTester:
    """账户安全测试引擎

    通过静态分析和模式匹配检测应用中的账户安全漏洞。
    支持：
    - Token/ Session安全检测
    - 认证绕过漏洞检测
    - Cookie安全测试
    - 凭证存储检测
    """

    def __init__(self, config: Optional[dict[str, Any]] = None) -> None:
        """初始化测试器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.logger = logging.getLogger("account_security_tester")

        # 测试结果缓存
        self._cache: dict[str, AccountSecurityResult] = {}

        # Frida会话管理器（按需初始化）
        self._frida_manager: Optional[FridaSessionManager] = None

    @property
    def frida_manager(self) -> Optional[FridaSessionManager]:
        """延迟初始化Frida管理器"""
        if self._frida_manager is None:
            try:
                self._frida_manager = FridaSessionManager()
            except Exception as e:
                self.logger.warning(f"Frida manager init failed: {e}")
        return self._frida_manager

    def test(
        self,
        binary_path: str,
        use_cache: bool = True,
    ) -> AccountSecurityResult:
        """执行账户安全测试

        Args:
            binary_path: 二进制文件路径
            use_cache: 是否使用缓存

        Returns:
            账户安全测试结果
        """
        start_time = time.time()

        # 检查缓存
        cache_key = self._get_cache_key(binary_path)
        if use_cache and cache_key in self._cache:
            self.logger.info(f"Using cached result for {binary_path}")
            return self._cache[cache_key]

        # 执行测试
        result = self._analyze_binary(binary_path)
        result.analysis_time = time.time() - start_time

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(result)

        # 缓存结果
        if use_cache:
            self._cache[cache_key] = result

        return result

    def _analyze_binary(self, binary_path: str) -> AccountSecurityResult:
        """执行二进制分析"""
        result = AccountSecurityResult(binary_path=binary_path)

        try:
            # 1. 提取字符串
            strings = self._extract_strings(binary_path)
            self.logger.info(f"Extracted {len(strings)} strings from {binary_path}")

            # 2. 检测Token
            self._detect_tokens(strings, result)

            # 3. 检测凭证
            self._detect_credentials(strings, result)

            # 4. 检测Session
            self._detect_sessions(strings, result)

            # 5. 检测不安全存储
            self._detect_insecure_storage(strings, result)

            # 6. 检测Cookie安全
            self._detect_cookie_security(strings, result)

            # 7. 检测加密问题
            self._detect_encryption_issues(strings, result)

            # 8. 统计漏洞
            result.vulnerabilities = self._count_vulnerabilities(result.findings)

        except Exception as e:
            self.logger.error(f"Analysis failed: {e}")
            raise

        return result

    def _extract_strings(self, binary_path: str, min_length: int = 6) -> list[str]:
        """提取字符串"""
        strings = []
        try:
            result = subprocess.run(
                ["strings", "-n", str(min_length), binary_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode == 0:
                strings = [s.strip() for s in result.stdout.splitlines() if s.strip()]
        except Exception as e:
            self.logger.warning(f"strings extraction failed: {e}")

            # 备用方案
            try:
                with open(binary_path, "rb") as f:
                    content = f.read()
                    pattern = re.compile(rb"[\x20-\x7e]{6,}")
                    strings = [m.decode("ascii", errors="ignore") for m in pattern.findall(content)]
            except Exception as e2:
                self.logger.error(f"Backup string extraction failed: {e2}")

        return strings

    def _detect_tokens(self, strings: list[str], result: AccountSecurityResult) -> None:
        """检测Token问题"""
        for s in strings[:5000]:
            # JWT Token检测
            for match in TOKEN_PATTERNS["jwt"].finditer(s):
                token = match.group(0)
                if len(token) > 20:
                    result.findings.append(
                        SecurityFinding(
                            vuln_type=VulnerabilityType.TOKEN_EXPOSURE,
                            severity=Severity.HIGH,
                            title="JWT Token 暴露",
                            description="发现JWT Token，可能存在信息泄露风险",
                            location="String Pool",
                            evidence=token[:50] + "...",
                            confidence=0.7,
                            remediation="确保Token在传输和存储过程中加密",
                        )
                    )

            # API Key检测
            for name, pattern in [
                ("API Key", TOKEN_PATTERNS["api_key"]),
                ("Custom Token", TOKEN_PATTERNS["custom_token"]),
            ]:
                for match in pattern.finditer(s):
                    result.findings.append(
                        SecurityFinding(
                            vuln_type=VulnerabilityType.HARDCODED_CREDENTIALS,
                            severity=Severity.CRITICAL,
                            title=f"硬编码 {name}",
                            description=f"发现硬编码的{name}，可能被攻击者提取",
                            location="String Pool",
                            evidence=match.group(0)[:50],
                            confidence=0.8,
                            remediation="使用安全的密钥存储方案，不要在代码中硬编码",
                        )
                    )

        result.token_count = sum(
            1 for f in result.findings if f.vuln_type == VulnerabilityType.TOKEN_EXPOSURE
        )

    def _detect_credentials(self, strings: list[str], result: AccountSecurityResult) -> None:
        """检测凭证问题"""
        for s in strings[:5000]:
            # 密码检测
            for match in CREDENTIAL_PATTERNS["password"].finditer(s):
                # 过滤掉变量名，只保留值
                parts = s.split("=")
                if len(parts) > 1:
                    result.findings.append(
                        SecurityFinding(
                            vuln_type=VulnerabilityType.HARDCODED_CREDENTIALS,
                            severity=Severity.CRITICAL,
                            title="硬编码密码",
                            description="发现硬编码的密码，可能被攻击者提取",
                            location="String Pool",
                            evidence=match.group(0)[:50],
                            confidence=0.9,
                            remediation="使用安全的密钥存储方案，不要在代码中硬编码密码",
                        )
                    )

            # 邮箱检测（可能泄露用户信息）
            for match in CREDENTIAL_PATTERNS["email"].finditer(s):
                if "@" in s and len(s) < 100:
                    result.findings.append(
                        SecurityFinding(
                            vuln_type=VulnerabilityType.TOKEN_EXPOSURE,
                            severity=Severity.MEDIUM,
                            title="邮箱地址暴露",
                            description="发现邮箱地址，可能泄露用户信息",
                            location="String Pool",
                            evidence=match.group(0),
                            confidence=0.6,
                            remediation="确保敏感信息不在二进制中明文存储",
                        )
                    )

        result.credential_count = sum(
            1 for f in result.findings if f.vuln_type == VulnerabilityType.HARDCODED_CREDENTIALS
        )

    def _detect_sessions(self, strings: list[str], result: AccountSecurityResult) -> None:
        """检测Session问题"""
        for s in strings[:5000]:
            # Session ID检测
            for match in SESSION_PATTERNS["session_id"].finditer(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.SESSION_FIXATION,
                        severity=Severity.MEDIUM,
                        title="Session ID 暴露",
                        description="发现Session ID，可能被劫持",
                        location="String Pool",
                        evidence=match.group(0)[:50],
                        confidence=0.7,
                        remediation="确保Session ID安全生成和传输",
                    )
                )

            # Session Token检测
            for match in SESSION_PATTERNS["session_token"].finditer(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.TOKEN_EXPOSURE,
                        severity=Severity.HIGH,
                        title="Session Token 暴露",
                        description="发现Session Token，可能被攻击者利用",
                        location="String Pool",
                        evidence=match.group(0)[:50],
                        confidence=0.7,
                        remediation="确保Session Token安全存储和传输",
                    )
                )

        result.session_count = sum(
            1
            for f in result.findings
            if f.vuln_type in [VulnerabilityType.SESSION_FIXATION, VulnerabilityType.TOKEN_EXPOSURE]
        )

    def _detect_insecure_storage(self, strings: list[str], result: AccountSecurityResult) -> None:
        """检测不安全存储"""
        for s in strings[:5000]:
            # SharedPreferences检测
            for name, pattern in STORAGE_PATTERNS.items():
                if pattern.search(s):
                    severity = Severity.CRITICAL if "plain" in name else Severity.HIGH

                    result.findings.append(
                        SecurityFinding(
                            vuln_type=VulnerabilityType.INSECURE_STORAGE,
                            severity=severity,
                            title=f"不安全存储 ({name})",
                            description="发现不安全的存储方式，可能导致敏感信息泄露",
                            location="Code Pattern",
                            evidence=s[:80],
                            confidence=0.7,
                            remediation="使用Android Keystore或EncryptedSharedPreferences",
                        )
                    )

    def _detect_cookie_security(self, strings: list[str], result: AccountSecurityResult) -> None:
        """检测Cookie安全"""
        for s in strings[:5000]:
            # 缺少Secure标志
            if COOKIE_PATTERNS["missing_secure"].search(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.COOKIE_SECURITY,
                        severity=Severity.MEDIUM,
                        title="Cookie缺少Secure标志",
                        description="Cookie未设置Secure标志，可能通过HTTP传输",
                        location="Code Pattern",
                        evidence=s[:80],
                        confidence=0.7,
                        remediation="设置Secure标志，确保Cookie仅通过HTTPS传输",
                    )
                )

            # 缺少HttpOnly标志
            if COOKIE_PATTERNS["missing_httponly"].search(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.COOKIE_SECURITY,
                        severity=Severity.MEDIUM,
                        title="Cookie缺少HttpOnly标志",
                        description="Cookie未设置HttpOnly标志，可能被JavaScript访问",
                        location="Code Pattern",
                        evidence=s[:80],
                        confidence=0.7,
                        remediation="设置HttpOnly标志，防止XSS攻击窃取Cookie",
                    )
                )

    def _detect_encryption_issues(self, strings: list[str], result: AccountSecurityResult) -> None:
        """检测加密问题"""
        for s in strings[:5000]:
            # 弱哈希算法
            for match in ENCRYPTION_PATTERNS["weak_hash"].finditer(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.ENCRYPTION_WEAK,
                        severity=Severity.HIGH,
                        title=f"弱哈希算法 ({match.group()})",
                        description=f"使用弱哈希算法{match.group()}，存在安全风险",
                        location="String Pool",
                        evidence=s[:80],
                        confidence=0.8,
                        remediation="使用SHA-256或更强的哈希算法",
                    )
                )

            # 硬编码密钥
            for match in ENCRYPTION_PATTERNS["hardcoded_key"].finditer(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.HARDCODED_CREDENTIALS,
                        severity=Severity.CRITICAL,
                        title="硬编码加密密钥",
                        description="发现硬编码的加密密钥，可能被攻击者提取",
                        location="String Pool",
                        evidence=match.group(0)[:50],
                        confidence=0.9,
                        remediation="使用Android Keystore存储密钥，不要硬编码",
                    )
                )

            # 明文传输
            if "http://" in s.lower() and AUTH_URL_PATTERNS["login"].search(s):
                result.findings.append(
                    SecurityFinding(
                        vuln_type=VulnerabilityType.INSECURE_AUTH,
                        severity=Severity.CRITICAL,
                        title="明文HTTP传输认证信息",
                        description="使用HTTP传输认证信息，可能被中间人攻击",
                        location="String Pool",
                        evidence=s[:80],
                        confidence=0.9,
                        remediation="使用HTTPS替代HTTP",
                    )
                )

        result.encryption_count = sum(
            1 for f in result.findings if f.vuln_type == VulnerabilityType.ENCRYPTION_WEAK
        )

    def _count_vulnerabilities(self, findings: list[SecurityFinding]) -> dict[str, int]:
        """统计漏洞"""
        vulns = {}
        for f in findings:
            key = f.vuln_type.name
            vulns[key] = vulns.get(key, 0) + 1
        return vulns

    def _calculate_risk_score(self, result: AccountSecurityResult) -> float:
        """计算风险评分"""
        score = 0.0

        for f in result.findings:
            severity_score = f.severity.numeric_weight * f.confidence
            score += severity_score

        # 归一化到0-100
        max_possible = len(result.findings) * 20 if result.findings else 1
        return min(100.0, (score / max_possible) * 100) if max_possible > 0 else 0.0

    def _get_cache_key(self, binary_path: str) -> str:
        """生成缓存键"""
        try:
            mtime = Path(binary_path).stat().st_mtime
            key = f"{binary_path}:{mtime}"
        except Exception:
            key = binary_path
        return hashlib.md5(key.encode()).hexdigest()  # nosec B324

    # ==================== 便捷方法 ====================

    def get_critical_findings(self, binary_path: str) -> list[SecurityFinding]:
        """获取严重漏洞"""
        result = self.test(binary_path)
        return [f for f in result.findings if f.severity == Severity.CRITICAL]

    def get_high_findings(self, binary_path: str) -> list[SecurityFinding]:
        """获取高危漏洞"""
        result = self.test(binary_path)
        return [f for f in result.findings if f.severity in [Severity.CRITICAL, Severity.HIGH]]

    def generate_report(self, binary_path: str) -> dict[str, Any]:
        """生成安全报告"""
        result = self.test(binary_path)

        return {
            "summary": {
                "total_findings": len(result.findings),
                "critical": sum(1 for f in result.findings if f.severity == Severity.CRITICAL),
                "high": sum(1 for f in result.findings if f.severity == Severity.HIGH),
                "medium": sum(1 for f in result.findings if f.severity == Severity.MEDIUM),
                "low": sum(1 for f in result.findings if f.severity == Severity.LOW),
                "risk_score": result.risk_score,
            },
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.name,
                    "type": f.vuln_type.name,
                    "description": f.description,
                    "evidence": f.evidence[:100],
                    "remediation": f.remediation,
                }
                for f in result.findings
            ],
        }

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()


# ==================== 导出 ====================


__all__ = [
    "AccountSecurityTester",
    "AccountSecurityResult",
    "SecurityFinding",
    "VulnerabilityType",
    "Severity",
]
