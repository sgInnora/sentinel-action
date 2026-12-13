"""
Business Logic Analyzer - 业务逻辑还原引擎

此模块实现业务逻辑分析功能，包括：
- 登录流程识别
- 支付流程识别
- 风控检测点识别
- API端点发现
- 业务调用图生成

技术选型：
- 静态分析：字符串锚点 + API模式匹配
- 动态验证：Frida Hook（按需）
- AI增强：模式识别（预留接口）

作者: Claude
版本: 0.3.7-beta
"""

# from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any, Optional


# Optional imports - will be used if available
try:
    from ..dynamic.frida_session_manager import FridaSessionManager
except ImportError:
    FridaSessionManager = None

logger = logging.getLogger("analyzers_unified.business")


# ==================== 枚举定义 ====================


class BusinessType(Enum):
    """业务类型"""

    LOGIN = auto()  # 登录/认证
    PAYMENT = auto()  # 支付
    MESSAGE = auto()  # 消息通信
    SOCIAL = auto()  # 社交功能
    RISK_CONTROL = auto()  # 风控
    DEVICE_FINGERPRINT = auto()  # 设备指纹
    ENCRYPTION = auto()  # 加密/签名
    NETWORK = auto()  # 网络通信
    STORAGE = auto()  # 本地存储
    UNKNOWN = auto()  # 未知


class RiskLevel(Enum):
    """风险等级"""

    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


# ==================== 数据类定义 ====================


@dataclass
class BusinessComponent:
    """业务组件"""

    name: str
    business_type: BusinessType
    class_name: str
    method_name: str
    api_calls: list[str] = field(default_factory=list)
    parameters: dict[str, Any] = field(default_factory=dict)
    risk_level: RiskLevel = RiskLevel.INFO
    confidence: float = 0.8
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class BusinessFlow:
    """业务流"""

    name: str
    entry_points: list[str] = field(default_factory=list)
    components: list[BusinessComponent] = field(default_factory=list)
    api_sequence: list[str] = field(default_factory=list)
    risk_points: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class BusinessLogicResult:
    """业务逻辑分析结果"""

    binary_path: str
    business_flows: list[BusinessFlow] = field(default_factory=list)
    components: list[BusinessComponent] = field(default_factory=list)
    risk_indicators: list[dict[str, Any]] = field(default_factory=list)
    api_endpoints: list[str] = field(default_factory=list)
    analysis_time: float = 0.0
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "business_flows": [
                {
                    "name": f.name,
                    "entry_points": f.entry_points,
                    "components": len(f.components),
                    "api_sequence": f.api_sequence[:10],  # 限制数量
                    "risk_points": f.risk_points,
                }
                for f in self.business_flows
            ],
            "components": [
                {
                    "name": c.name,
                    "type": c.business_type.name,
                    "class_name": c.class_name,
                    "method_name": c.method_name,
                    "risk_level": c.risk_level.name,
                    "confidence": c.confidence,
                }
                for c in self.components
            ],
            "risk_indicators": self.risk_indicators,
            "api_endpoints": self.api_endpoints,
            "analysis_time": self.analysis_time,
            "confidence": self.confidence,
        }


# ==================== 模式定义 ====================


# 登录认证相关模式
LOGIN_PATTERNS = {
    "class_names": [
        r"Login.*",
        r"Auth.*",
        r"Account.*",
        r"User.*",
        r"Session.*",
        r"Verify.*",
        r"Token.*",
        r"Credential.*",
        r"SSO.*",
        r"OAuth.*",
    ],
    "method_names": [
        r"login",
        r"auth",
        r"verify",
        r"check.*login",
        r"get.*token",
        r"refresh.*token",
        r"logout",
        r"register",
        r"sign.*in",
        r"sign.*up",
        r"validate.*credential",
        r"get.*session",
        r"create.*account",
    ],
    "api_patterns": [
        r".*login.*",
        r".*auth.*",
        r".*token.*",
        r".*session.*",
        r".*credential.*",
        r".*password.*",
        r".*verify.*",
    ],
}

# 支付相关模式
PAYMENT_PATTERNS = {
    "class_names": [
        r"Pay.*",
        r"Wallet.*",
        r"Payment.*",
        r"Billing.*",
        r"Coin.*",
        r"Transaction.*",
        r"Order.*",
        r"Recharge.*",
        r"Withdraw.*",
    ],
    "method_names": [
        r"pay",
        r"payment",
        r"create.*order",
        r"submit.*order",
        r"get.*pay.*info",
        r"start.*pay",
        r"confirm.*pay",
        r"cancel.*pay",
        r"refund",
        r"transfer",
    ],
    "api_patterns": [
        r".*pay.*",
        r".*payment.*",
        r".*order.*",
        r".*transaction.*",
        r".*bill.*",
        r".*recharge.*",
        r".*withdraw.*",
    ],
}

# 风控相关模式
RISK_CONTROL_PATTERNS = {
    "class_names": [
        r"Risk.*",
        r"Security.*",
        r"Anti.*",
        r"Fraud.*",
        r"Detector.*",
        r"Monitor.*",
        r"Check.*",
        r"Validation.*",
        r"Policy.*",
    ],
    "method_names": [
        r"check.*risk",
        r"validate.*security",
        r"detect.*fraud",
        r"check.*device",
        r"get.*fingerprint",
        r"verify.*device",
        r"check.*environment",
        r"detect.*root",
        r"detect.*emulator",
    ],
    "api_patterns": [
        r".*risk.*",
        r".*security.*",
        r".*fraud.*",
        r".*device.*info.*",
        r".*fingerprint.*",
        r".*environment.*check.*",
    ],
}

# 设备指纹相关模式
DEVICE_FINGERPRINT_PATTERNS = {
    "class_names": [
        r"Device.*",
        r"DeviceInfo.*",
        r"Hardware.*",
        r"SystemInfo.*",
        r"Telephony.*",
        r"WifiInfo.*",
        r"Bluetooth.*",
        r"Location.*",
    ],
    "method_names": [
        r"getDeviceId",
        r"getIMEI",
        r"getAndroidId",
        r"getMacAddress",
        r"getSerialNumber",
        r"getModel",
        r"getManufacturer",
        r"getBrand",
        r"getSystemProperty",
        r"getBuild.*",
        r"getFingerprint",
    ],
    "api_patterns": [
        r".*device.*id.*",
        r".*imei.*",
        r".*android.*id.*",
        r".*mac.*address.*",
        r".*serial.*number.*",
    ],
}

# 加密/签名相关模式
ENCRYPTION_PATTERNS = {
    "class_names": [
        r"Crypto.*",
        r"Encrypt.*",
        r"Decrypt.*",
        r"Signature.*",
        r"Cipher.*",
        r"Key.*",
        r"Secret.*",
        r"Secure.*",
    ],
    "method_names": [
        r"encrypt",
        r"decrypt",
        r"sign",
        r"verify.*signature",
        r"generate.*key",
        r"import.*key",
        r"hmac",
        r"md5",
        r"sha",
        r"AES",
        r"RSA",
        r"DES",
        r"encrypt.*password",
        r"sign.*request",
    ],
    "api_patterns": [
        r".*encrypt.*",
        r".*decrypt.*",
        r".*signature.*",
        r".*crypto.*",
        r".*cipher.*",
        r".*hmac.*",
        r".*md5.*",
        r".*sha.*",
    ],
}

# 网络通信相关模式
NETWORK_PATTERNS = {
    "class_names": [
        r"Http.*",
        r"Network.*",
        r"Retrofit.*",
        r"OkHttp.*",
        r"URLConnection.*",
        r"WebSocket.*",
        r"Socket.*",
        r"Request.*",
        r"Response.*",
        r"API.*",
    ],
    "method_names": [
        r"sendRequest",
        r"sendHttp",
        r"post",
        r"get",
        r"put",
        r"delete",
        r"upload",
        r"download",
        r"connect",
        r"openConnection",
    ],
    "api_patterns": [
        r".*http.*",
        r".*https.*",
        r".*request.*",
        r".*response.*",
        r".*api.*",
        r".*endpoint.*",
        r".*url.*",
    ],
}


# ==================== 核心分析器 ====================


class BusinessLogicAnalyzer:
    """业务逻辑还原引擎

    通过静态分析和模式匹配识别应用中的业务逻辑组件。
    支持：
    - 登录/认证流程识别
    - 支付流程识别
    - 风控检测点识别
    - 设备指纹采集识别
    - 加密/签名识别
    """

    def __init__(self, config: Optional[dict[str, Any]] = None) -> None:
        """初始化分析器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.logger = logging.getLogger("business_logic_analyzer")

        # 模式库
        self.patterns = {
            BusinessType.LOGIN: LOGIN_PATTERNS,
            BusinessType.PAYMENT: PAYMENT_PATTERNS,
            BusinessType.RISK_CONTROL: RISK_CONTROL_PATTERNS,
            BusinessType.DEVICE_FINGERPRINT: DEVICE_FINGERPRINT_PATTERNS,
            BusinessType.ENCRYPTION: ENCRYPTION_PATTERNS,
            BusinessType.NETWORK: NETWORK_PATTERNS,
        }

        # 分析结果缓存
        self._cache: dict[str, BusinessLogicResult] = {}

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

    def analyze(
        self,
        binary_path: str,
        use_cache: bool = True,
    ) -> BusinessLogicResult:
        """分析二进制文件的业务逻辑

        Args:
            binary_path: 二进制文件路径
            use_cache: 是否使用缓存

        Returns:
            业务逻辑分析结果
        """
        start_time = time.time()

        # 检查缓存
        cache_key = self._get_cache_key(binary_path)
        if use_cache and cache_key in self._cache:
            self.logger.info(f"Using cached result for {binary_path}")
            return self._cache[cache_key]

        # 执行分析
        result = self._analyze_binary(binary_path)
        result.analysis_time = time.time() - start_time

        # 计算总体置信度
        if result.components:
            result.confidence = sum(c.confidence for c in result.components) / len(
                result.components
            )

        # 缓存结果
        if use_cache:
            self._cache[cache_key] = result

        return result

    def _analyze_binary(self, binary_path: str) -> BusinessLogicResult:
        """执行二进制分析"""
        result = BusinessLogicResult(binary_path=binary_path)

        try:
            # 1. 使用 strings 提取字符串（快速方法）
            strings = self._extract_strings(binary_path)
            self.logger.info(f"Extracted {len(strings)} strings from {binary_path}")

            # 2. 模式匹配识别业务组件
            for business_type, patterns in self.patterns.items():
                components = self._match_patterns(strings, business_type, patterns)
                result.components.extend(components)

            # 3. 识别业务流
            result.business_flows = self._identify_business_flows(result.components)

            # 4. 提取API端点
            result.api_endpoints = self._extract_api_endpoints(strings)

            # 5. 识别风险点
            result.risk_indicators = self._identify_risk_indicators(result.components)

        except Exception as e:
            self.logger.error(f"Analysis failed: {e}")
            raise

        return result

    def _extract_strings(self, binary_path: str, min_length: int = 6) -> list[str]:
        """提取字符串"""
        strings = []
        try:
            # 使用 strings 命令提取可读字符串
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

            # 备用方案：直接读取二进制文件提取字符串
            try:
                with open(binary_path, "rb") as f:
                    content = f.read()
                    # 简单的字符串提取
                    pattern = re.compile(rb"[\x20-\x7e]{6,}")
                    strings = [m.decode("ascii", errors="ignore") for m in pattern.findall(content)]
            except Exception as e2:
                self.logger.error(f"Backup string extraction failed: {e2}")

        return strings

    def _match_patterns(
        self,
        strings: list[str],
        business_type: BusinessType,
        patterns: dict[str, list[str]],
    ) -> list[BusinessComponent]:
        """模式匹配识别业务组件"""
        components = []

        # 编译正则表达式
        class_patterns = [re.compile(p, re.I) for p in patterns.get("class_names", [])]
        method_patterns = [re.compile(p, re.I) for p in patterns.get("method_names", [])]
        api_patterns = [re.compile(p, re.I) for p in patterns.get("api_patterns", [])]

        # 匹配类名和方法名
        for s in strings:
            # 跳过太短的字符串
            if len(s) < 4:
                continue

            # 检查类名模式
            for class_pattern in class_patterns:
                if class_pattern.search(s):
                    component = BusinessComponent(
                        name=s[:64],  # 限制长度
                        business_type=business_type,
                        class_name=s,
                        method_name="",
                        confidence=0.7,
                    )
                    components.append(component)
                    break

            # 检查方法名模式
            for method_pattern in method_patterns:
                if method_pattern.search(s):
                    component = BusinessComponent(
                        name=s[:64],
                        business_type=business_type,
                        class_name="",
                        method_name=s,
                        confidence=0.6,
                    )
                    components.append(component)
                    break

            # 检查API模式
            for api_pattern in api_patterns:
                if api_pattern.search(s):
                    component = BusinessComponent(
                        name=s[:64],
                        business_type=business_type,
                        class_name="",
                        method_name="",
                        api_calls=[s],
                        confidence=0.5,
                    )
                    components.append(component)
                    break

        # 去重
        seen = set()
        unique_components = []
        for c in components:
            key = (c.business_type, c.class_name or c.method_name)
            if key not in seen:
                seen.add(key)
                unique_components.append(c)

        return unique_components

    def _identify_business_flows(
        self,
        components: list[BusinessComponent],
    ) -> list[BusinessFlow]:
        """识别业务流"""
        flows = []

        # 按业务类型分组
        by_type: dict[BusinessType, list[BusinessComponent]] = {}
        for c in components:
            if c.business_type not in by_type:
                by_type[c.business_type] = []
            by_type[c.business_type].append(c)

        # 生成业务流
        for biz_type, comps in by_type.items():
            if len(comps) >= 2:  # 至少2个组件才算一个流
                flow = BusinessFlow(
                    name=f"{biz_type.name} Flow",
                    entry_points=[c.name for c in comps[:3]],
                    components=comps,
                    api_sequence=[c.name for c in comps if c.api_calls],
                )
                flows.append(flow)

        return flows

    def _extract_api_endpoints(self, strings: list[str]) -> list[str]:
        """提取API端点"""
        endpoints = []
        url_pattern = re.compile(
            r"(https?://[^\s\"'<>\)]+|/[a-zA-Z0-9_/.-]+)",
            re.I,
        )

        for s in strings[:1000]:  # 限制数量
            matches = url_pattern.findall(s)
            for match in matches:
                if len(match) > 10:  # 过滤太短的
                    endpoints.append(match)

        # 去重并限制数量
        unique_endpoints = list(set(endpoints))[:50]
        return unique_endpoints

    def _identify_risk_indicators(
        self,
        components: list[BusinessComponent],
    ) -> list[dict[str, Any]]:
        """识别风险指标"""
        risk_indicators = []

        # 风险类型映射
        risk_mappings = {
            BusinessType.DEVICE_FINGERPRINT: {
                "type": "设备指纹采集",
                "severity": "medium",
                "description": "应用收集设备唯一标识符",
            },
            BusinessType.ENCRYPTION: {
                "type": "加密操作",
                "severity": "low",
                "description": "应用使用加密技术",
            },
            BusinessType.RISK_CONTROL: {
                "type": "风控检测",
                "severity": "info",
                "description": "应用包含风控检测机制",
            },
        }

        for c in components:
            if c.business_type in risk_mappings:
                risk_info = risk_mappings[c.business_type].copy()
                risk_info["component"] = c.name
                risk_info["confidence"] = c.confidence
                risk_indicators.append(risk_info)

        return risk_indicators

    def _get_cache_key(self, binary_path: str) -> str:
        """生成缓存键"""
        # 使用文件路径和修改时间
        try:
            mtime = Path(binary_path).stat().st_mtime
            key = f"{binary_path}:{mtime}"
        except Exception:
            key = binary_path
        return hashlib.md5(key.encode()).hexdigest()  # nosec B324

    # ==================== 便捷方法 ====================

    def identify_login_flow(
        self,
        binary_path: str,
    ) -> BusinessFlow | None:
        """识别登录流程"""
        result = self.analyze(binary_path)
        for flow in result.business_flows:
            if flow.name.startswith("LOGIN"):
                return flow
        return None

    def identify_payment_flow(
        self,
        binary_path: str,
    ) -> BusinessFlow | None:
        """识别支付流程"""
        result = self.analyze(binary_path)
        for flow in result.business_flows:
            if flow.name.startswith("PAYMENT"):
                return flow
        return None

    def identify_risk_control(
        self,
        binary_path: str,
    ) -> list[BusinessComponent]:
        """识别风控检测点"""
        result = self.analyze(binary_path)
        return [c for c in result.components if c.business_type == BusinessType.RISK_CONTROL]

    def get_high_value_targets(
        self,
        binary_path: str,
    ) -> list[BusinessComponent]:
        """获取高价值Hook目标

        返回与安全相关的组件，可用于动态分析验证
        """
        result = self.analyze(binary_path)

        # 按风险等级排序
        priority_types = [
            BusinessType.PAYMENT,
            BusinessType.ENCRYPTION,
            BusinessType.RISK_CONTROL,
            BusinessType.DEVICE_FINGERPRINT,
            BusinessType.LOGIN,
            BusinessType.NETWORK,
        ]

        targets = []
        for biz_type in priority_types:
            for c in result.components:
                if c.business_type == biz_type:
                    targets.append(c)

        return targets[:20]  # 限制数量

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()


# ==================== 导出 ====================


__all__ = [
    "BusinessLogicAnalyzer",
    "BusinessLogicResult",
    "BusinessFlow",
    "BusinessComponent",
    "BusinessType",
    "RiskLevel",
]
