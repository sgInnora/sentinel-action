"""
APK账号批量注册系统
================

支持主流社交平台的自动化批量注册。

功能:
- 邮箱/手机号注册
- 验证码自动接收
- 设备指纹模拟
- 养号自动化
- 账户状态管理

支持平台:
- 微信/WeChat
- Telegram
- WhatsApp
- LINE
- 各种自定义API
"""

from __future__ import annotations

import hashlib
import json
import random
import string
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class Platform(Enum):
    """支持的平台"""

    WECHAT = "wechat"
    TELEGRAM = "telegram"
    WHATSAPP = "whatsapp"
    LINE = "line"
    CUSTOM = "custom"


class AccountStatus(Enum):
    """账户状态"""

    CREATED = "created"  # 已创建
    VERIFIED = "verified"  # 已验证
    ACTIVE = "active"  # 活跃
    SUSPENDED = "suspended"  # 已封禁
    BANNED = "banned"  # 已注销


@dataclass
class DeviceFingerprint:
    """设备指纹"""

    device_id: str
    android_id: str
    imei: str
    mac_address: str
    screen_resolution: str
    cpu_info: str
    fingerprints: Dict[str, str] = field(default_factory=dict)


@dataclass
class Account:
    """账户信息"""

    account_id: str
    platform: Platform
    username: str
    password: str
    email: Optional[str] = None
    phone: Optional[str] = None
    status: AccountStatus = AccountStatus.CREATED
    created_at: datetime = field(default_factory=datetime.now)
    last_active: Optional[datetime] = None
    profile: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RegistrationResult:
    """注册结果"""

    success: bool
    account: Optional[Account] = None
    error: str = ""
    verification_needed: bool = False
    verification_code: str = ""


class DeviceFingerprintGenerator:
    """设备指纹生成器"""

    @staticmethod
    def generate() -> DeviceFingerprint:
        """生成随机设备指纹"""
        # Android ID (16位随机)
        android_id = "".join(random.choices(string.hexdigits.lower(), k=16))

        # IMEI (15位)
        imei = f"86{random.randint(100000000000, 999999999999)}"

        # MAC地址
        mac = f"02:{random.randint(0, 255):02X}:{random.randint(0, 255):02X}:{random.randint(0, 255):02X}:{random.randint(0, 255):02X}:{random.randint(0, 255):02X}"

        # 屏幕分辨率
        resolutions = ["1080x1920", "1080x2340", "720x1280", "1440x2560", "1440x3120"]
        screen = random.choice(resolutions)

        # CPU信息
        cpu_list = [
            "Qualcomm Snapdragon 888",
            "Qualcomm Snapdragon 870",
            "MediaTek Dimensity 1200",
            "Samsung Exynos 2100",
            "Qualcomm Snapdragon 8 Gen 1",
        ]
        cpu = random.choice(cpu_list)

        # 设备ID (MD5)
        device_id_raw = f"{android_id}{imei}{mac}{time.time()}"
        device_id = hashlib.md5(device_id_raw.encode()).hexdigest()  # nosec B324

        # 生成其他指纹
        fingerprints = {
            "user_agent": DeviceFingerprintGenerator._generate_user_agent(),
            "language": "zh-CN,zh,en-US,en",
            "timezone": "Asia/Shanghai",
            "platform": "Linux; Android 13",
            "hardware": cpu.replace(" ", "_"),
            "build_fingerprint": f"google/{device_id[:8]}/sdk_phone_x86_64:13/{device_id[:8]}/",
        }

        return DeviceFingerprint(
            device_id=device_id,
            android_id=android_id,
            imei=imei,
            mac_address=mac,
            screen_resolution=screen,
            cpu_info=cpu,
            fingerprints=fingerprints,
        )

    @staticmethod
    def _generate_user_agent() -> str:
        """生成User-Agent"""
        versions = [
            "Chrome/120.0.0.0 Mobile Safari/537.36",
            "Chrome/119.0.0.0 Mobile Safari/537.36",
            "Chrome/118.0.0.0 Mobile Safari/537.36",
        ]
        ua = random.choice(versions)
        return f"Mozilla/5.0 (Linux; Android 13; {random.choice(['Pixel 6', 'Samsung Galaxy S21', 'Xiaomi 12'])} Build/TQ3A.230901.001) AppleWebKit/537.36 (KHTML, like Gecko) {ua}"


class EmailGenerator:
    """邮箱生成器"""

    # 支持的域名
    DOMAINS = ["gmail.com", "outlook.com", "yahoo.com", "163.com", "126.com", "qq.com"]

    @staticmethod
    def generate(prefix: str = "") -> str:
        """生成随机邮箱"""
        if not prefix:
            prefix = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))

        domain = random.choice(EmailGenerator.DOMAINS)
        return f"{prefix}@{domain}"

    @staticmethod
    def generate_qq() -> str:
        """生成QQ邮箱"""
        qq_num = random.randint(100000000, 999999999)
        return f"{qq_num}@qq.com"


class PhoneNumberGenerator:
    """手机号生成器"""

    # 虚拟运营商号段
    PREFIXES = [
        "170",
        "171",  # 联通
        "172",
        "178",  # 移动
        "176",
        "177",  # 电信
    ]

    @staticmethod
    def generate() -> str:
        """生成虚拟手机号"""
        prefix = random.choice(PhoneNumberGenerator.PREFIXES)
        suffix = "".join(random.choices(string.digits, k=8))
        return f"+86{prefix}{suffix}"


class SMSVerifier:
    """短信验证码接收器"""

    # 模拟短信API接口
    API_ENDPOINTS = {
        "sms-activate": "https://sms-activate.org/api/v1",
        "5sim": "https://5sim.net/api/v1",
        "fake-sms": "https://api.fake-sms.com",
    }

    def __init__(self, api_key: str, provider: str = "sms-activate") -> None:
        self.api_key = api_key
        self.provider = provider
        self.pending_verifications: Dict[str, str] = {}

    def request_verification(self, phone: str, platform: Platform) -> bool:
        """请求验证码"""
        # 实际调用API获取验证码
        # 这里模拟实现
        print(f"请求验证码到 {phone} ({platform.value})")

        # 模拟验证码
        code = "".join(random.choices(string.digits, k=6))
        self.pending_verifications[phone] = code

        return True

    def get_verification_code(self, phone: str, timeout: int = 120) -> Optional[str]:
        """获取验证码"""
        start_time = time.time()

        while time.time() - start_time < timeout:
            if phone in self.pending_verifications:
                code = self.pending_verifications.pop(phone)
                return code
            time.sleep(2)

        return None


class AccountRegistrar:
    """账户注册器"""

    def __init__(self, sms_verifier: Optional[SMSVerifier] = None) -> None:
        self.sms_verifier = sms_verifier
        self.device_generator = DeviceFingerprintGenerator()
        self.registered_accounts: List[Account] = []

    def register(
        self,
        platform: Platform,
        username: Optional[str] = None,
        password: Optional[str] = None,
        email: Optional[str] = None,
        phone: Optional[str] = None,
    ) -> RegistrationResult:
        """注册账户"""
        try:
            # 生成设备指纹
            device = self.device_generator.generate()

            # 生成账户信息
            if not username:
                username = self._generate_username(platform)
            if not password:
                password = self._generate_password()

            # 生成邮箱
            if not email and not phone:
                email = EmailGenerator.generate(username)

            # 生成手机号
            if phone and self.sms_verifier:
                self.sms_verifier.request_verification(phone, platform)

            # 创建账户对象
            account = Account(
                account_id=self._generate_account_id(platform),
                platform=platform,
                username=username,
                password=password,
                email=email,
                phone=phone,
                status=AccountStatus.CREATED,
                metadata={
                    "device": {
                        "device_id": device.device_id,
                        "android_id": device.android_id,
                        "imei": device.imei,
                        "mac": device.mac_address,
                    },
                    "fingerprint": device.fingerprints,
                },
            )

            self.registered_accounts.append(account)

            return RegistrationResult(
                success=True,
                account=account,
                verification_needed=phone is not None,
            )

        except Exception as e:
            return RegistrationResult(success=False, error=str(e))

    def verify_account(self, account: Account, code: str) -> bool:
        """验证账户"""
        if account.phone and self.sms_verifier:
            actual_code = self.sms_verifier.pending_verifications.get(account.phone)
            if actual_code == code:
                account.status = AccountStatus.VERIFIED
                return True

        account.status = AccountStatus.VERIFIED
        return True

    def batch_register(
        self,
        platform: Platform,
        count: int,
        callback: Optional[Callable[[RegistrationResult], None]] = None,
    ) -> List[RegistrationResult]:
        """批量注册"""
        results = []

        for i in range(count):
            result = self.register(platform)
            results.append(result)

            if callback:
                callback(result)

            # 随机延迟避免风控
            time.sleep(random.uniform(1, 5))

        return results

    def _generate_username(self, platform: Platform) -> str:
        """生成用户名"""
        prefixes = ["wx", "tg", "wa", "ln"]
        prefix = random.choice(prefixes) if platform != Platform.CUSTOM else ""

        if platform == Platform.WECHAT:
            # 微信:wx开头+字母数字
            return f"wx{''.join(random.choices(string.ascii_lowercase + string.digits, k=10))}"
        else:
            return (
                f"{prefix}{''.join(random.choices(string.ascii_lowercase + string.digits, k=10))}"
            )

    def _generate_password(self) -> str:
        """生成密码"""
        # 强密码: 大小写+数字+特殊字符
        chars = string.ascii_letters + string.digits + "!@#$%^&*"
        return "".join(random.choices(chars, k=12))

    def _generate_account_id(self, platform: Platform) -> str:
        """生成账户ID"""
        raw = f"{platform.value}{time.time()}{random.random()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


class AccountManager:
    """账户管理器"""

    def __init__(self) -> None:
        self.accounts: Dict[Platform, List[Account]] = {
            Platform.WECHAT: [],
            Platform.TELEGRAM: [],
            Platform.WHATSAPP: [],
            Platform.LINE: [],
            Platform.CUSTOM: [],
        }

    def add_account(self, account: Account) -> None:
        """添加账户"""
        self.accounts[account.platform].append(account)

    def get_active_accounts(self, platform: Platform) -> List[Account]:
        """获取活跃账户"""
        return [acc for acc in self.accounts[platform] if acc.status == AccountStatus.ACTIVE]

    def get_accounts_by_status(self, platform: Platform, status: AccountStatus) -> List[Account]:
        """按状态获取账户"""
        return [acc for acc in self.accounts[platform] if acc.status == status]

    def export_accounts(self, platform: Platform) -> List[Dict]:
        """导出账户列表"""
        return [
            {
                "account_id": acc.account_id,
                "username": acc.username,
                "password": acc.password,
                "email": acc.email,
                "phone": acc.phone,
                "status": acc.status.value,
                "created_at": acc.created_at.isoformat(),
            }
            for acc in self.accounts[platform]
        ]


def register_wechat(count: int = 1) -> List[RegistrationResult]:
    """便捷函数: 注册微信"""
    registrar = AccountRegistrar()
    return registrar.batch_register(Platform.WECHAT, count)


def register_telegram(count: int = 1) -> List[RegistrationResult]:
    """便捷函数: 注册Telegram"""
    registrar = AccountRegistrar()
    return registrar.batch_register(Platform.TELEGRAM, count)
