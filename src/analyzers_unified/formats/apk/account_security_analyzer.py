#!/usr/bin/env python3

"""
APK Account Security Analyzer - APK账户安全分析器

分析APK中的：
1. 账户注册/登录机制
2. 风控策略检测
3. 设备指纹
4. 行为检测
5. 认证API漏洞

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger("sentinel.apk_account")


class AccountMechanism(Enum):
    """账户机制类型"""

    PHONE = "phone"  # 手机号注册/登录
    EMAIL = "email"  # 邮箱注册/登录
    SOCIAL = "social"  # 第三方登录
    DEVICE = "device"  # 设备ID登录
    ANONYMOUS = "anonymous"  # 匿名/游客
    BIOMETRIC = "biometric"  # 生物识别


class RiskControlType(Enum):
    """风控类型"""

    DEVICE_FINGERPRINT = "device_fingerprint"  # 设备指纹
    BEHAVIOR_ANALYSIS = "behavior_analysis"  # 行为分析
    LOCATION_CHECK = "location_check"  # 位置检测
    IP_REPUTATION = "ip_reputation"  # IP信誉
    VELOCITY_CHECK = "velocity_check"  # 速度检测
    PATTERN_DETECTION = "pattern_detection"  # 模式检测
    RISK_SCORE = "risk_score"  # 风险评分


class AuthVulnerability(Enum):
    """认证漏洞类型"""

    WEAK_PASSWORD = "weak_password"  # 弱密码
    NO_RATE_LIMIT = "no_rate_limit"  # 无速率限制
    NO_CAPTCHA = "no_captcha"  # 无验证码
    NO_2FA = "no_2fa"  # 无双因素
    SESSION_FIXATION = "session_fixation"  # 会话固定
    TOKEN_LEAK = "token_leak"  # Token泄露
    ENUMERATION = "enumeration"  # 账户枚举


@dataclass
class AccountEndpoint:
    """账户相关API端点"""

    path: str
    method: str
    function: str  # 注册/登录/登出/重置密码等
    auth_type: str  # none/basic/jwt/oauth/session
    params: List[str] = field(default_factory=list)
    risk_level: str = "low"  # low/medium/high/critical
    vulnerabilities: List[str] = field(default_factory=list)


@dataclass
class RiskControl:
    """风控组件"""

    name: str
    category: RiskControlType
    implementation: str  # 代码位置/SDK名称
    is_detected: bool
    details: str = ""


@dataclass
class DeviceFingerprint:
    """设备指纹"""

    fingerprint_type: str  # IMEI/GAID/UUID/设备指纹
    collection_method: str  # 如何采集
    storage_location: str  # 存储位置
    is_encrypted: bool = False


@dataclass
class AccountSecurityAnalysis:
    """账户安全分析结果"""

    file_path: str

    # 发现的账户机制
    account_mechanisms: List[AccountMechanism] = field(default_factory=list)

    # 账户API端点
    account_endpoints: List[AccountEndpoint] = field(default_factory=list)

    # 风控组件
    risk_controls: List[RiskControl] = field(default_factory=list)

    # 设备指纹
    device_fingerprints: List[DeviceFingerprint] = field(default_factory=list)

    # 发现的漏洞
    vulnerabilities: List[str] = field(default_factory=list)

    # 风险评分
    risk_score: float = 0.0
    risk_level: str = "low"

    def calculate_risk_score(self) -> None:
        """计算风险评分"""
        score = 0.0

        # 账户端点风险
        for ep in self.account_endpoints:
            if ep.risk_level == "critical":
                score += 10
            elif ep.risk_level == "high":
                score += 7
            elif ep.risk_level == "medium":
                score += 4
            elif ep.risk_level == "low":
                score += 1

        # 漏洞加分
        score += len(self.vulnerabilities) * 5

        # 风控缺失扣分
        if not self.risk_controls:
            score += 3

        self.risk_score = min(score, 100.0)

        if score >= 80:
            self.risk_level = "critical"
        elif score >= 60:
            self.risk_level = "high"
        elif score >= 40:
            self.risk_level = "medium"
        else:
            self.risk_level = "low"


# ============================================================================
# 模式定义
# ============================================================================

# 账户相关API模式
ACCOUNT_API_PATTERNS = {
    # 注册
    "register": [
        r"/register",
        r"/sign-up",
        r"/signup",
        r"/create-account",
        r"/join",
    ],
    # 登录
    "login": [
        r"/login",
        r"/sign-in",
        r"/signin",
        r"/auth",
        r"/authenticate",
    ],
    # 登出
    "logout": [
        r"/logout",
        r"/sign-out",
        r"/signout",
        r"/exit",
    ],
    # 密码重置
    "reset_password": [
        r"/reset-password",
        r"/forgot-password",
        r"/password/reset",
        r"/account/recovery",
    ],
    # 密码修改
    "change_password": [
        r"/change-password",
        r"/password/change",
        r"/update-password",
    ],
    # 获取Token
    "token": [
        r"/token",
        r"/access-token",
        r"/refresh-token",
    ],
    # 第三方登录
    "social_login": [
        r"/oauth",
        r"/social",
        r"/google",
        r"/facebook",
        r"/apple",
        r"/wechat",
        r"/qq",
    ],
    # 双因素认证
    "twofa": [
        r"/2fa",
        r"/mfa",
        r"/otp",
        r"/verify-code",
        r"/sms-verify",
    ],
    # 用户信息
    "user_info": [
        r"/user",
        r"/profile",
        r"/account",
        r"/me",
    ],
}

# 风控相关模式
RISK_CONTROL_PATTERNS = {
    "device_fingerprint": [
        r"getDeviceId",
        r"getIMEI",
        r"getAndroidId",
        r"getFingerprint",
        r"deviceId",
        r"uniqueId",
        r"GAID",
        r"advertisingId",
    ],
    "behavior_analysis": [
        r"behavior",
        r"biometric",
        r"liveness",
        r"face",
        r"fingerprint",
        r"keystroke",
        r"touch",
    ],
    "location_check": [
        r"getLocation",
        r"GPS",
        r"LocationManager",
        r"latitude",
        r"longitude",
    ],
    "ip_check": [
        r"getIP",
        r"checkIp",
        r"ipBlacklist",
    ],
    "velocity_check": [
        r"velocity",
        r"frequency",
        r"times",
        r"count",
    ],
    "risk_score": [
        r"riskScore",
        r"riskLevel",
        r"riskLevel",
        r"trustScore",
        r"creditScore",
    ],
}

# 敏感存储模式
SENSITIVE_STORAGE_PATTERNS = [
    r"SharedPreferences",
    r"getSharedPreferences",
    r"SQLiteDatabase",
    r"file://",
    r"/data/data/",
    r"/files/",
    r"token",
    r"password",
    r"credential",
    r"session",
]


class APKAccountSecurityAnalyzer:
    """
    APK账户安全分析器
    """

    def __init__(self) -> None:
        self.analysis = None

    def analyze(
        self,
        file_path: str,
        smali_code: Optional[Dict[str, str]] = None,
        urls: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
    ) -> AccountSecurityAnalysis:
        """
        分析APK的账户安全

        Args:
            file_path: APK文件路径
            smali_code: Smali代码字典 {class_name: code}
            urls: 提取的URL列表
            strings: 字符串列表

        Returns:
            AccountSecurityAnalysis 分析结果
        """
        self.analysis = AccountSecurityAnalysis(file_path=file_path)

        # 1. 分析账户机制
        if urls:
            self._analyze_account_mechanisms(urls)

        # 2. 分析账户API端点
        if smali_code:
            self._analyze_account_endpoints(smali_code)

        # 3. 检测风控组件
        if smali_code or strings:
            self._detect_risk_controls(smali_code or {}, strings or [])

        # 4. 检测设备指纹
        if smali_code or strings:
            self._detect_device_fingerprint(smali_code or {}, strings or [])

        # 5. 分析漏洞
        self._analyze_vulnerabilities()

        # 6. 计算风险评分
        self.analysis.calculate_risk_score()

        return self.analysis

    def _analyze_account_mechanisms(self, urls: List[str]) -> None:
        """分析账户机制"""
        url_text = " ".join(urls).lower()

        # 手机号登录
        if any(p in url_text for p in ["phone", "mobile", "sms", "captcha"]):
            self.analysis.account_mechanisms.append(AccountMechanism.PHONE)

        # 邮箱登录
        if "email" in url_text:
            self.analysis.account_mechanisms.append(AccountMechanism.EMAIL)

        # 第三方登录
        social_patterns = ["oauth", "facebook", "google", "apple", "wechat", "qq"]
        if any(p in url_text for p in social_patterns):
            self.analysis.account_mechanisms.append(AccountMechanism.SOCIAL)

        # 设备ID登录
        if "device" in url_text:
            self.analysis.account_mechanisms.append(AccountMechanism.DEVICE)

    def _analyze_account_endpoints(self, smali_code: Dict[str, str]) -> None:
        """分析账户API端点"""
        for class_name, code in smali_code.items():
            code_lower = code.lower()

            for func_type, patterns in ACCOUNT_API_PATTERNS.items():
                for pattern in patterns:
                    if pattern in code_lower:
                        endpoint = AccountEndpoint(
                            path=self._extract_path(code, pattern),
                            method=self._extract_method(code),
                            function=func_type,
                            auth_type=self._detect_auth_type(code),
                            params=self._extract_params(code),
                            risk_level="medium",
                        )
                        self.analysis.account_endpoints.append(endpoint)

    def _detect_risk_controls(self, smali_code: Dict[str, str], strings: List[str]) -> None:
        """检测风控组件"""
        all_text = " ".join(smali_code.values()).lower() + " ".join(strings).lower()

        for control_type, patterns in RISK_CONTROL_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in all_text:
                    control = RiskControl(
                        name=pattern,
                        category=RiskControlType(control_type),
                        implementation="代码分析",
                        is_detected=True,
                        details=f"在代码中检测到{pattern}",
                    )
                    if control not in self.analysis.risk_controls:
                        self.analysis.risk_controls.append(control)

    def _detect_device_fingerprint(self, smali_code: Dict[str, str], strings: List[str]) -> None:
        """检测设备指纹"""
        # IMEI
        imei_patterns = ["getIMEI", "DeviceId", " telephony "]
        for pattern in imei_patterns:
            if any(pattern in code for code in smali_code.values()):
                fp = DeviceFingerprint(
                    fingerprint_type="IMEI", collection_method=pattern, storage_location="未知"
                )
                self.analysis.device_fingerprints.append(fp)

        # Android ID
        if any("AndroidId" in code for code in smali_code.values()):
            fp = DeviceFingerprint(
                fingerprint_type="Android ID",
                collection_method="Settings.Secure.ANDROID_ID",
                storage_location="SharedPreferences",
            )
            self.analysis.device_fingerprints.append(fp)

        # GAID
        if any("AdvertisingId" in s for s in strings):
            fp = DeviceFingerprint(
                fingerprint_type="GAID",
                collection_method="AdvertisingIdClient",
                storage_location="未知",
            )
            self.analysis.device_fingerprints.append(fp)

    def _analyze_vulnerabilities(self) -> None:
        """分析漏洞"""
        endpoints = self.analysis.account_endpoints

        # 检测无验证码/速率限制
        login_endpoints = [ep for ep in endpoints if ep.function == "login"]
        if login_endpoints:
            # 检查是否有验证码保护
            has_captcha = any("captcha" in ep.path.lower() for ep in endpoints)
            if not has_captcha:
                self.analysis.vulnerabilities.append("登录接口无验证码保护")

            # 检查是否有速率限制
            has_rate_limit = any(
                "rate" in ep.path.lower() or "limit" in ep.path.lower() for ep in endpoints
            )
            if not has_rate_limit:
                self.analysis.vulnerabilities.append("登录接口无速率限制")

        # 检测无双因素认证
        has_2fa = any(ep.function == "twofa" for ep in endpoints)
        if login_endpoints and not has_2fa:
            self.analysis.vulnerabilities.append("敏感操作无双因素认证")

        # 检测敏感信息存储
        for fp in self.analysis.device_fingerprints:
            if not fp.is_encrypted:
                self.analysis.vulnerabilities.append(f"设备指纹{fp.fingerprint_type}未加密存储")

    def _extract_path(self, code: str, pattern: str) -> str:
        """提取API路径"""
        # 简化实现
        return f"/api/{pattern.strip('/')}"

    def _extract_method(self, code: str) -> str:
        """提取HTTP方法"""
        code_lower = code.lower()
        if "post" in code_lower:
            return "POST"
        elif "get" in code_lower:
            return "GET"
        elif "put" in code_lower:
            return "PUT"
        elif "delete" in code_lower:
            return "DELETE"
        return "UNKNOWN"

    def _detect_auth_type(self, code: str) -> str:
        """检测认证类型"""
        code_lower = code.lower()
        if "jwt" in code_lower or "token" in code_lower:
            return "Bearer/JWT"
        elif "oauth" in code_lower:
            return "OAuth"
        elif "basic" in code_lower:
            return "Basic"
        elif "session" in code_lower:
            return "Session"
        return "Unknown"

    def _extract_params(self, code: str) -> List[str]:
        """提取参数"""
        # 简化实现
        params = []
        param_pattern = r"\b(\w+)\s*:"
        matches = re.findall(param_pattern, code)
        return matches[:10]  # 限制数量


# 便捷函数
def analyze_apk_account_security(
    file_path: str,
    smali_code: Optional[Dict[str, str]] = None,
    urls: Optional[List[str]] = None,
    strings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    便捷函数：分析APK账户安全

    Args:
        file_path: APK路径
        smali_code: Smali代码
        urls: URL列表
        strings: 字符串列表

    Returns:
        分析结果字典
    """
    analyzer = APKAccountSecurityAnalyzer()
    result = analyzer.analyze(file_path, smali_code, urls, strings)

    return {
        "file_path": result.file_path,
        "account_mechanisms": [m.value for m in result.account_mechanisms],
        "account_endpoints": [
            {
                "path": ep.path,
                "method": ep.method,
                "function": ep.function,
                "auth_type": ep.auth_type,
                "risk_level": ep.risk_level,
            }
            for ep in result.account_endpoints
        ],
        "risk_controls": [
            {"name": rc.name, "category": rc.category.value, "is_detected": rc.is_detected}
            for rc in result.risk_controls
        ],
        "device_fingerprints": [
            {
                "type": fp.fingerprint_type,
                "method": fp.collection_method,
                "storage": fp.storage_location,
                "encrypted": fp.is_encrypted,
            }
            for fp in result.device_fingerprints
        ],
        "vulnerabilities": result.vulnerabilities,
        "risk_score": result.risk_score,
        "risk_level": result.risk_level,
    }


if __name__ == "__main__":
    # 示例使用
    result = analyze_apk_account_security(
        file_path="sample.apk",
        urls=[
            "https://api.example.com/login",
            "https://api.example.com/register",
            "https://api.example.com/oauth/google",
        ],
        strings=["getDeviceId", "android.provider.Settings$Secure", "advertisingId"],
    )

    import json

    print(json.dumps(result, indent=2, ensure_ascii=False))
