"""
APK深度分析引擎
==============

企业级Android应用深度安全分析。

功能:
- DEX深度分析
- JNI原生库分析
- 加密API追踪
- 敏感数据检测
- 隐私合规评估
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class APKSecurityLevel(Enum):
    """APK安全级别"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    SAFE = "safe"


@dataclass
class SecurityFinding:
    """安全发现"""

    category: str
    severity: APKSecurityLevel
    title: str
    description: str
    location: Dict[str, Any]
    evidence: List[str] = field(default_factory=list)
    cwe_id: str = ""


class DEXAnalyzer:
    """DEX深度分析器"""

    # 危险API映射
    DANGEROUS_APIS = {
        "Ljava/lang/Runtime;->exec": "command_injection",
        "Ljava/lang/ProcessBuilder;": "command_injection",
        "Ljava/net/Socket;": "network_socket",
        "Ljava/net/HttpURLConnection;": "network_http",
        "Ljavax/crypto/Cipher;": "crypto_usage",
        "Ljava/security/MessageDigest;": "crypto_hash",
        "Landroid/telephony/SmsManager;": "sms_send",
        "Landroid/location/LocationManager;": "location_access",
        "Landroid/hardware/Camera;": "camera_access",
        "Landroid/media/AudioRecord;": "microphone_access",
        "Landroid/content/pm/PackageManager;->installPackage": "package_install",
        "Landroid/app/ActivityManager;->killBackgroundProcesses": "process_kill",
    }

    def analyze_dex(self, dex_data: bytes) -> List[SecurityFinding]:
        """分析DEX文件"""
        findings = []

        # 1. 危险API检测
        api_findings = self._detect_dangerous_apis(dex_data)
        findings.extend(api_findings)

        # 2. 字符串分析
        string_findings = self._analyze_strings(dex_data)
        findings.extend(string_findings)

        # 3. 类结构分析
        class_findings = self._analyze_classes(dex_data)
        findings.extend(class_findings)

        return findings

    def _detect_dangerous_apis(self, dex_data: bytes) -> List[SecurityFinding]:
        """检测危险API"""
        findings = []
        dex_str = dex_data.decode("utf-8", errors="ignore")

        for api, vuln_type in self.DANGEROUS_APIS.items():
            if api.replace("->", ".") in dex_str or api.replace("/", ".") in dex_str:
                findings.append(
                    SecurityFinding(
                        category="dangerous_api",
                        severity=APKSecurityLevel.HIGH,
                        title=f"Dangerous API: {vuln_type}",
                        description=f"Application uses potentially dangerous API: {api}",
                        location={"type": "dex", "api": api},
                        cwe_id=self._get_cwe(vuln_type),
                    )
                )

        return findings

    def _analyze_strings(self, dex_data: bytes) -> List[SecurityFinding]:
        """分析字符串"""
        findings = []

        # 检测敏感字符串
        sensitive_patterns = {
            "password": "hardcoded_password",
            "api_key": "hardcoded_api_key",
            "secret": "hardcoded_secret",
            "Bearer": "authorization_header",
            "Basic ": "basic_auth",
            "aws_access": "aws_credential",
            "private_key": "private_key",
            "BEGIN RSA": "rsa_key",
        }

        dex_str = dex_data.decode("utf-8", errors="ignore").lower()

        for pattern, vuln_type in sensitive_patterns.items():
            if pattern in dex_str:
                findings.append(
                    SecurityFinding(
                        category="sensitive_data",
                        severity=APKSecurityLevel.CRITICAL,
                        title=f"Hardcoded {vuln_type.replace('_', ' ')}",
                        description=f"Found hardcoded sensitive data: {pattern}",
                        location={"type": "string", "pattern": pattern},
                        cwe_id=(
                            "CWE-798"
                            if "key" in vuln_type or "password" in vuln_type
                            else "CWE-259"
                        ),
                    )
                )

        return findings

    def _analyze_classes(self, dex_data: bytes) -> List[SecurityFinding]:
        """分析类结构"""
        findings = []

        # 检测可疑类名
        suspicious_classes = [
            "com/android/internal/os/ZygoteInit",
            "dalvik/system/BaseDexClassLoader",
            "android/app/ActivityThread",
        ]

        dex_str = dex_data.decode("utf-8", errors="ignore")

        for cls in suspicious_classes:
            if cls in dex_str:
                findings.append(
                    SecurityFinding(
                        category="suspicious_class",
                        severity=APKSecurityLevel.MEDIUM,
                        title="Suspicious System Class Usage",
                        description=f"Application references system class: {cls}",
                        location={"type": "class", "name": cls},
                    )
                )

        return findings

    def _get_cwe(self, vuln_type: str) -> str:
        """获取CWE ID"""
        cwe_map = {
            "command_injection": "CWE-78",
            "crypto_usage": "CWE-327",
            "hardcoded_password": "CWE-259",
            "hardcoded_api_key": "CWE-798",
        }
        return cwe_map.get(vuln_type, "CWE-000")


class JNIAnalyzer:
    """JNI原生库分析器"""

    # 危险原生函数
    DANGEROUS_NATIVE_FUNCS = {
        "system": "command_injection",
        "popen": "command_injection",
        "exec": "command_injection",
        "dlopen": "dynamic_loading",
        "mmap": "memory_operations",
        "mprotect": "memory_protection",
        "ptrace": "process_debugging",
    }

    def analyze_so(self, so_data: bytes) -> List[SecurityFinding]:
        """分析SO库"""
        findings = []

        # 1. 危险函数检测
        func_findings = self._detect_dangerous_functions(so_data)
        findings.extend(func_findings)

        # 2. 字符串分析
        string_findings = self._analyze_native_strings(so_data)
        findings.extend(string_findings)

        # 3. 反调试检测
        antidebug_findings = self._detect_anti_debug(so_data)
        findings.extend(antidebug_findings)

        return findings

    def _detect_dangerous_functions(self, so_data: bytes) -> List[SecurityFinding]:
        """检测危险函数"""
        findings = []
        so_str = so_data.decode("utf-8", errors="ignore")

        for func, vuln_type in self.DANGEROUS_NATIVE_FUNCS.items():
            if f"_{func}" in so_str or f"{func}(" in so_str:
                findings.append(
                    SecurityFinding(
                        category="dangerous_native",
                        severity=APKSecurityLevel.HIGH,
                        title=f"Dangerous Native Function: {func}",
                        description=f"Native library uses dangerous function: {func}",
                        location={"type": "native", "function": func},
                        cwe_id=self._get_cwe(vuln_type),
                    )
                )

        return findings

    def _analyze_native_strings(self, so_data: bytes) -> List[SecurityFinding]:
        """分析原生字符串"""
        findings = []

        # 提取可打印字符串
        strings = self._extract_strings(so_data)

        # 检测URL
        for s in strings:
            if "http://" in s or "https://" in s:
                findings.append(
                    SecurityFinding(
                        category="network",
                        severity=APKSecurityLevel.MEDIUM,
                        title="Hardcoded URL",
                        description=f"Found hardcoded URL: {s[:50]}",
                        location={"type": "string", "value": s[:100]},
                    )
                )

        return findings

    def _detect_anti_debug(self, so_data: bytes) -> List[SecurityFinding]:
        """检测反调试"""
        findings = []

        anti_debug_patterns = {
            "ptrace": "anti_debug_ptrace",
            "prctl": "anti_debug_prctl",
            "/proc/self/status": "anti_debug_status",
            "TracerPid": "anti_debug_tracer",
        }

        so_str = so_data.decode("utf-8", errors="ignore")

        for pattern, vuln_type in anti_debug_patterns.items():
            if pattern in so_str:
                findings.append(
                    SecurityFinding(
                        category="anti_debug",
                        severity=APKSecurityLevel.LOW,
                        title="Anti-Detection Technique",
                        description=f"Library implements anti-debugging: {pattern}",
                        location={"type": "technique", "pattern": pattern},
                    )
                )

        return findings

    def _extract_strings(self, data: bytes, min_len: int = 4) -> List[str]:
        """提取字符串"""
        strings = []
        current = bytearray()

        for b in data:
            if 32 <= b <= 126:
                current.append(b)
            else:
                if len(current) >= min_len:
                    strings.append(current.decode("utf-8", errors="ignore"))
                current = bytearray()

        return strings

    def _get_cwe(self, vuln_type: str) -> str:
        cwe_map = {"command_injection": "CWE-78", "dynamic_loading": "CWE-265"}
        return cwe_map.get(vuln_type, "CWE-000")


class CryptoAPITracker:
    """加密API追踪器"""

    # 加密API模式
    CRYPTO_PATTERNS = {
        "Cipher": "javax.crypto.Cipher",
        "MessageDigest": "java.security.MessageDigest",
        "KeyGenerator": "javax.crypto.KeyGenerator",
        "SecretKey": "javax.crypto.SecretKey",
        "IvParameterSpec": "javax.crypto.spec.IvParameterSpec",
    }

    def track_crypto_usage(self, dex_data: bytes) -> List[Dict]:
        """追踪加密使用"""
        results = []

        dex_str = dex_data.decode("utf-8", errors="ignore")

        for api_name, api_path in self.CRYPTO_PATTERNS.items():
            if api_name in dex_str:
                results.append(
                    {
                        "api": api_path,
                        "category": "crypto",
                        "found": True,
                        "context": self._extract_context(dex_str, api_name),
                    }
                )

        return results

    def _extract_context(self, text: str, keyword: str) -> str:
        """提取上下文"""
        idx = text.find(keyword)
        if idx >= 0:
            start = max(0, idx - 50)
            end = min(len(text), idx + 100)
            return text[start:end]
        return ""


class PrivacyComplianceChecker:
    """隐私合规检查器"""

    # 权限与隐私风险映射
    PERMISSION_RISKS = {
        "READ_SMS": {"risk": "HIGH", "gdpr": "Article 9"},
        "SEND_SMS": {"risk": "CRITICAL", "gdpr": "Article 9"},
        "READ_CONTACTS": {"risk": "HIGH", "gdpr": "Article 9"},
        "WRITE_CONTACTS": {"risk": "HIGH", "gdpr": "Article 9"},
        "ACCESS_FINE_LOCATION": {"risk": "HIGH", "gdpr": "Article 9"},
        "ACCESS_COARSE_LOCATION": {"risk": "MEDIUM", "gdpr": "Article 9"},
        "RECORD_AUDIO": {"risk": "HIGH", "gdpr": "Article 9"},
        "CAMERA": {"risk": "HIGH", "gdpr": "Article 9"},
        "READ_PHONE_STATE": {"risk": "MEDIUM", "gdpr": "Article 6"},
        "READ_CALL_LOG": {"risk": "CRITICAL", "gdpr": "Article 9"},
        "INSTALL_PACKAGES": {"risk": "HIGH", "gdpr": "Article 6"},
        "BIND_DEVICE_ADMIN": {"risk": "HIGH", "gdpr": "Article 6"},
        "SYSTEM_ALERT_WINDOW": {"risk": "HIGH", "gdpr": "Article 6"},
        "WRITE_SECURE_SETTINGS": {"risk": "HIGH", "gdpr": "Article 6"},
        "READ_LOGS": {"risk": "HIGH", "gdpr": "Article 6"},
    }

    def check_permissions(self, manifest_data: bytes) -> List[SecurityFinding]:
        """检查权限隐私风险"""
        findings = []

        manifest_str = manifest_data.decode("utf-8", errors="ignore")

        for perm, risk_info in self.PERMISSION_RISKS.items():
            if perm in manifest_str.replace(".", "_"):
                severity = (
                    APKSecurityLevel.CRITICAL
                    if risk_info["risk"] == "CRITICAL"
                    else (
                        APKSecurityLevel.HIGH
                        if risk_info["risk"] == "HIGH"
                        else APKSecurityLevel.MEDIUM
                    )
                )

                findings.append(
                    SecurityFinding(
                        category="privacy",
                        severity=severity,
                        title=f"Privacy-Relevant Permission: {perm}",
                        description=f"Permission requires GDPR compliance: {risk_info['gdpr']}",
                        location={"type": "manifest", "permission": perm},
                        cwe_id="CWE-272",
                    )
                )

        return findings


class APKDeepAnalyzer:
    """APK深度分析主类"""

    def __init__(self) -> None:
        self.dex_analyzer = DEXAnalyzer()
        self.jni_analyzer = JNIAnalyzer()
        self.crypto_tracker = CryptoAPITracker()
        self.privacy_checker = PrivacyComplianceChecker()

    async def analyze(
        self, apk_path: str, dex_files: List[bytes], so_files: List[bytes], manifest: bytes
    ) -> Dict[str, Any]:
        """深度分析APK"""
        all_findings = []

        # 1. DEX分析
        for dex in dex_files:
            findings = self.dex_analyzer.analyze_dex(dex)
            all_findings.extend(findings)

        # 2. SO库分析
        for so in so_files:
            findings = self.jni_analyzer.analyze_so(so)
            all_findings.extend(findings)

        # 3. 加密追踪
        crypto_usage = []
        for dex in dex_files:
            usage = self.crypto_tracker.track_crypto_usage(dex)
            crypto_usage.extend(usage)

        # 4. 隐私合规
        privacy_findings = self.privacy_checker.check_permissions(manifest)
        all_findings.extend(privacy_findings)

        # 5. 计算安全评级
        rating = self._calculate_rating(all_findings)

        return {
            "findings": [f.__dict__ for f in all_findings],
            "crypto_usage": crypto_usage,
            "security_rating": rating,
            "total_findings": len(all_findings),
        }

    def _calculate_rating(self, findings: List[SecurityFinding]) -> APKSecurityLevel:
        """计算安全评级"""
        severity_counts = {
            APKSecurityLevel.CRITICAL: 0,
            APKSecurityLevel.HIGH: 0,
            APKSecurityLevel.MEDIUM: 0,
            APKSecurityLevel.LOW: 0,
        }

        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        if severity_counts[APKSecurityLevel.CRITICAL] > 0:
            return APKSecurityLevel.CRITICAL
        elif severity_counts[APKSecurityLevel.HIGH] > 2:
            return APKSecurityLevel.HIGH
        elif severity_counts[APKSecurityLevel.MEDIUM] > 5:
            return APKSecurityLevel.MEDIUM
        return APKSecurityLevel.SAFE


__all__ = [
    "APKSecurityLevel",
    "SecurityFinding",
    "DEXAnalyzer",
    "JNIAnalyzer",
    "CryptoAPITracker",
    "PrivacyComplianceChecker",
    "APKDeepAnalyzer",
]
