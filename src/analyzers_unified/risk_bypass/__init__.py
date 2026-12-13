"""
Risk Control Bypass Assessor - 风控绕过评估引擎

此模块实现风控绕过评估功能，包括：
- 设备指纹检测点识别
- 模拟器检测识别
- 调试检测识别
- Root/越狱检测识别
- 虚拟机检测识别
- 绕过方案建议

技术选型：
- 静态分析：字符串锚点 + 模式匹配
- 动态验证：Frida Hook（按需）
- AI增强：绕过方案识别（预留接口）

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


# Optional imports
try:
    from ..dynamic.frida_session_manager import FridaSessionManager
except ImportError:
    FridaSessionManager = None

logger = logging.getLogger("analyzers_unified.risk_bypass")


# ==================== 枚举定义 ====================


class DetectionType(Enum):
    """检测类型"""

    DEVICE_FINGERPRINT = auto()  # 设备指纹
    EMULATOR_DETECTION = auto()  # 模拟器检测
    DEBUG_DETECTION = auto()  # 调试检测
    ROOT_DETECTION = auto()  # Root检测
    VM_DETECTION = auto()  # 虚拟机检测
    ENVIRONMENT_CHECK = auto()  # 环境检测
    NETWORK_CHECK = auto()  # 网络检测
    GPS_SPOOFING = auto()  # GPS伪造检测
    SIMULATOR_BYPASS = auto()  # 模拟器绕过


class BypassDifficulty(Enum):
    """绕过难度"""

    TRIVIAL = 1  # 极易绕过
    EASY = 2  # 容易绕过
    MEDIUM = 3  # 中等难度
    HARD = 4  # 困难
    EXPERT = 5  # 专家级


# ==================== 数据类定义 ====================


@dataclass
class DetectionPoint:
    """检测点"""

    detection_type: DetectionType
    name: str
    description: str
    location: str  # 类/方法
    api_calls: list[str] = field(default_factory=list)
    bypass_difficulty: BypassDifficulty = BypassDifficulty.MEDIUM
    confidence: float = 0.8
    remediation: str = ""


@dataclass
class BypassAssessmentResult:
    """风控绕过评估结果"""

    binary_path: str
    detection_points: list[DetectionPoint] = field(default_factory=list)
    detection_count: int = 0
    bypass_count: int = 0
    critical_points: list[dict[str, Any]] = field(default_factory=list)
    assessment: dict[str, Any] = field(default_factory=dict)
    analysis_time: float = 0.0
    risk_level: str = "MEDIUM"  # LOW/MEDIUM/HIGH/CRITICAL

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "detection_count": self.detection_count,
            "bypass_count": self.bypass_count,
            "critical_points_count": len(self.critical_points),
            "detection_types": self._count_types(),
            "risk_level": self.risk_level,
            "assessment": self.assessment,
            "analysis_time": self.analysis_time,
        }

    def _count_types(self) -> dict[str, int]:
        types = {}
        for dp in self.detection_points:
            key = dp.detection_type.name
            types[key] = types.get(key, 0) + 1
        return types


# ==================== 模式定义 ====================


# 设备指纹检测模式
DEVICE_FINGERPRINT_PATTERNS = {
    "imei": re.compile(
        r"getDeviceId|getIMEI|android\.telephony\.TelephonyManager\.getDeviceId", re.I
    ),
    "android_id": re.compile(
        r"android\.os\.Build\.SERIAL|Settings\.Secure\.ANDROID_ID|getAndroidId", re.I
    ),
    "mac_address": re.compile(
        r"getMacAddress|WiFi\.Info\.getMacAddress|NetworkInterface\.getHardwareAddress", re.I
    ),
    "device_info": re.compile(
        r"android\.os\.Build|Build\.MODEL|Build\.MANUFACTURER|Build\.BRAND", re.I
    ),
    "fingerprint": re.compile(r"getFingerprint|android\.os\.Build\.FINGERPRINT", re.I),
    "advertising_id": re.compile(r"AdvertisingIdClient|getAdvertisingId|GAID", re.I),
}

# 模拟器检测模式
EMULATOR_PATTERNS = {
    "qemu": re.compile(r"qemu|goldfish|ranchu|emulator", re.I),
    "genymotion": re.compile(r"genymotion|vbox86|VMirtualBox", re.I),
    "bluestacks": re.compile(r"bluestacks|ldbox|Andy", re.I),
    "sdk": re.compile(r"android\.sdk|Build\.HARDWARE.*sdk", re.I),
    "cpu_abi": re.compile(r"x86|x64|armeabi-v7a.*x86", re.I),
}

# 调试检测模式
DEBUG_PATTERNS = {
    "debuggable": re.compile(r"debuggable|isDebuggable|ApplicationInfo\.FLAG_DEBUGGABLE", re.I),
    "debug_port": re.compile(r"jdwp|debug port|5020|8700", re.I),
    "tracer_pid": re.compile(r"tracerPid|ptrace\(TRACEME", re.I),
    "stack_trace": re.compile(r"printStackTrace|getStackTrace|Thread\.getStackTrace", re.I),
}

# Root检测模式
ROOT_PATTERNS = {
    "su_binary": re.compile(r"/system/app/Superuser\.apk|/system/xbin/su|/system/bin/su", re.I),
    "root_app": re.compile(r"com\.topjohnwu|com\.magisk|eu\.chainfire|com\.koushikdutta", re.I),
    "root_check": re.compile(r"checkRoot|isRooted|rootAccess|RootUtil", re.I),
    "write_system": re.compile(r"/system/write|sudo|su -c", re.I),
    "package": re.compile(r"android\.permission\.INSTALL_PACKAGES|package.*root", re.I),
}

# 虚拟机检测模式
VM_PATTERNS = {
    "virtual_box": re.compile(r"VirtualBox|VBox|vboxguest|vboxsf", re.I),
    "vmware": re.compile(r"vmware|VirtualPlatform|vmx.*", re.I),
    "qemu_vm": re.compile(r"QEMU|QNX|parallels", re.I),
    "vm_files": re.compile(r"/proc/self/cgroup.*virtualbox|/proc/vz|procsc", re.I),
}

# 环境检测模式
ENVIRONMENT_PATTERNS = {
    "hook_framework": re.compile(r"frida|xposed|substrate|hook|cydia", re.I),
    "custom_rom": re.compile(r"custom.*rom|lineage|resurrection|custom.*recovery", re.I),
    "safety_detect": re.compile(r"SafetyNet|PlayIntegrity|DeviceVerification", re.I),
    "proxy": re.compile(r"Proxy|proxy\.host|proxy\.port|SystemProxy", re.I),
    "vpn": re.compile(r"vpn|VpnService|isVPN|ovpn", re.I),
    "dns": re.compile(r"dns|8\.8\.8\.8|1\.1\.1\.1|114\.114\.114", re.I),
}

# GPS检测模式
GPS_PATTERNS = {
    "location": re.compile(r"LocationManager|getLastKnownLocation|requestLocationUpdates", re.I),
    "gps_status": re.compile(r"GPS_PROVIDER|isProviderEnabled|LocationManager\.GPS", re.I),
    "mock_location": re.compile(r"setMockLocation|isMockLocation|allowMockLocation", re.I),
}


# ==================== 核心评估器 ====================


class RiskBypassAssessor:
    """风控绕过评估引擎

    通过静态分析和模式匹配识别应用中的风控检测点。
    支持：
    - 设备指纹检测点识别
    - 模拟器检测识别
    - 调试检测识别
    - Root/越狱检测识别
    - 虚拟机检测识别
    - 绕过难度评估
    """

    def __init__(self, config: Optional[dict[str, Any]] = None) -> None:
        """初始化评估器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.logger = logging.getLogger("risk_bypass_assessor")

        # 评估结果缓存
        self._cache: dict[str, BypassAssessmentResult] = {}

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

    def assess(
        self,
        binary_path: str,
        use_cache: bool = True,
    ) -> BypassAssessmentResult:
        """执行风控绕过评估

        Args:
            binary_path: 二进制文件路径
            use_cache: 是否使用缓存

        Returns:
            风控绕过评估结果
        """
        start_time = time.time()

        # 检查缓存
        cache_key = self._get_cache_key(binary_path)
        if use_cache and cache_key in self._cache:
            self.logger.info(f"Using cached result for {binary_path}")
            return self._cache[cache_key]

        # 执行评估
        result = self._analyze_binary(binary_path)
        result.analysis_time = time.time() - start_time

        # 计算风险等级
        result.risk_level = self._calculate_risk_level(result)

        # 缓存结果
        if use_cache:
            self._cache[cache_key] = result

        return result

    def _analyze_binary(self, binary_path: str) -> BypassAssessmentResult:
        """执行二进制分析"""
        result = BypassAssessmentResult(binary_path=binary_path)

        try:
            # 1. 提取字符串
            strings = self._extract_strings(binary_path)
            self.logger.info(f"Extracted {len(strings)} strings from {binary_path}")

            # 2. 检测设备指纹点
            self._detect_device_fingerprint(strings, result)

            # 3. 检测模拟器检测点
            self._detect_emulator_detection(strings, result)

            # 4. 检测调试检测点
            self._detect_debug_detection(strings, result)

            # 5. 检测Root检测点
            self._detect_root_detection(strings, result)

            # 6. 检测虚拟机检测点
            self._detect_vm_detection(strings, result)

            # 7. 检测环境检测点
            self._detect_environment_check(strings, result)

            # 8. 检测GPS相关
            self._detect_gps_check(strings, result)

            # 9. 识别关键检测点
            result.critical_points = self._identify_critical_points(result.detection_points)

            # 10. 生成评估报告
            result.assessment = self._generate_assessment(result)

            result.detection_count = len(result.detection_points)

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

    def _detect_device_fingerprint(
        self, strings: list[str], result: BypassAssessmentResult
    ) -> None:
        """检测设备指纹检测点"""
        for s in strings[:5000]:
            for name, pattern in DEVICE_FINGERPRINT_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.DEVICE_FINGERPRINT,
                            name=f"设备指纹检测 ({name})",
                            description=f"应用收集{name}信息用于设备识别",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.EASY,
                            confidence=0.7,
                            remediation="Hook getDeviceId/getAndroidId等API返回伪造值",
                        )
                    )
                    break

    def _detect_emulator_detection(
        self, strings: list[str], result: BypassAssessmentResult
    ) -> None:
        """检测模拟器检测点"""
        for s in strings[:5000]:
            for name, pattern in EMULATOR_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.EMULATOR_DETECTION,
                            name=f"模拟器检测 ({name})",
                            description=f"应用检测{name}特征判断是否在模拟器中运行",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.MEDIUM,
                            confidence=0.7,
                            remediation="修改Build.HARDWARE等属性绕过检测",
                        )
                    )
                    break

    def _detect_debug_detection(self, strings: list[str], result: BypassAssessmentResult) -> None:
        """检测调试检测点"""
        for s in strings[:5000]:
            for name, pattern in DEBUG_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.DEBUG_DETECTION,
                            name=f"调试检测 ({name})",
                            description=f"应用检测{name}特征判断是否被调试",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.EASY,
                            confidence=0.8,
                            remediation="Hook isDebuggable/ptrace等API绕过检测",
                        )
                    )
                    break

    def _detect_root_detection(self, strings: list[str], result: BypassAssessmentResult) -> None:
        """检测Root检测点"""
        for s in strings[:5000]:
            for name, pattern in ROOT_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.ROOT_DETECTION,
                            name=f"Root检测 ({name})",
                            description=f"应用检测{name}特征判断设备是否已Root",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.MEDIUM,
                            confidence=0.7,
                            remediation="隐藏Root/使用Magisk Hide绕过检测",
                        )
                    )
                    break

    def _detect_vm_detection(self, strings: list[str], result: BypassAssessmentResult) -> None:
        """检测虚拟机检测点"""
        for s in strings[:5000]:
            for name, pattern in VM_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.VM_DETECTION,
                            name=f"虚拟机检测 ({name})",
                            description=f"应用检测{name}特征判断是否在虚拟机中运行",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.HARD,
                            confidence=0.7,
                            remediation="使用专业虚拟机检测绕过方案",
                        )
                    )
                    break

    def _detect_environment_check(self, strings: list[str], result: BypassAssessmentResult) -> None:
        """检测环境检测点"""
        for s in strings[:5000]:
            for name, pattern in ENVIRONMENT_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.ENVIRONMENT_CHECK,
                            name=f"环境检测 ({name})",
                            description=f"应用检测{name}特征判断环境安全性",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.MEDIUM,
                            confidence=0.7,
                            remediation="Hook相关API返回安全值",
                        )
                    )
                    break

    def _detect_gps_check(self, strings: list[str], result: BypassAssessmentResult) -> None:
        """检测GPS相关检测点"""
        for s in strings[:5000]:
            for name, pattern in GPS_PATTERNS.items():
                if pattern.search(s):
                    result.detection_points.append(
                        DetectionPoint(
                            detection_type=DetectionType.GPS_SPOOFING,
                            name=f"GPS检测 ({name})",
                            description="应用检测GPS位置真实性或支持位置伪造",
                            location="String Pool",
                            bypass_difficulty=BypassDifficulty.EASY,
                            confidence=0.7,
                            remediation="Hook LocationManager返回伪造位置",
                        )
                    )
                    break

    def _identify_critical_points(
        self, detection_points: list[DetectionPoint]
    ) -> list[dict[str, Any]]:
        """识别关键检测点"""
        critical = []

        # 高优先级检测类型
        # SAFETY_DETECT is not a DetectionType enum member; SafetyNet/PlayIntegrity
        # are classified under ENVIRONMENT_CHECK by ENVIRONMENT_PATTERNS.
        priority_types = [
            DetectionType.ENVIRONMENT_CHECK,
            DetectionType.DEBUG_DETECTION,
            DetectionType.ROOT_DETECTION,
        ]

        for dp in detection_points:
            if dp.detection_type in priority_types or dp.bypass_difficulty == BypassDifficulty.HARD:
                critical.append(
                    {
                        "name": dp.name,
                        "type": dp.detection_type.name,
                        "difficulty": dp.bypass_difficulty.name,
                        "remediation": dp.remediation,
                    }
                )

        return critical

    def _generate_assessment(self, result: BypassAssessmentResult) -> dict[str, Any]:
        """生成评估报告"""
        return {
            "summary": {
                "total_detection_points": len(result.detection_points),
                "device_fingerprint_count": sum(
                    1
                    for dp in result.detection_points
                    if dp.detection_type == DetectionType.DEVICE_FINGERPRINT
                ),
                "emulator_count": sum(
                    1
                    for dp in result.detection_points
                    if dp.detection_type == DetectionType.EMULATOR_DETECTION
                ),
                "debug_count": sum(
                    1
                    for dp in result.detection_points
                    if dp.detection_type == DetectionType.DEBUG_DETECTION
                ),
                "root_count": sum(
                    1
                    for dp in result.detection_points
                    if dp.detection_type == DetectionType.ROOT_DETECTION
                ),
                "vm_count": sum(
                    1
                    for dp in result.detection_points
                    if dp.detection_type == DetectionType.VM_DETECTION
                ),
            },
            "bypass_recommendations": self._generate_bypass_recommendations(
                result.detection_points
            ),
        }

    def _generate_bypass_recommendations(
        self, detection_points: list[DetectionPoint]
    ) -> list[dict[str, str]]:
        """生成绕过建议"""
        recommendations = []

        # 按检测类型分组
        by_type: dict[DetectionType, list[DetectionPoint]] = {}
        for dp in detection_points:
            if dp.detection_type not in by_type:
                by_type[dp.detection_type] = []
            by_type[dp.detection_type].append(dp)

        # 生成建议
        for dtype, points in by_type.items():
            rec = {
                "type": dtype.name,
                "description": self._get_bypass_description(dtype),
                "tools": self._get_bypass_tools(dtype),
            }
            recommendations.append(rec)

        return recommendations

    def _get_bypass_description(self, dtype: DetectionType) -> str:
        """获取绕过描述"""
        descriptions = {
            DetectionType.DEVICE_FINGERPRINT: "Hook设备信息API返回伪造值",
            DetectionType.EMULATOR_DETECTION: "修改系统属性隐藏模拟器特征",
            DetectionType.DEBUG_DETECTION: "绕过调试状态检测",
            DetectionType.ROOT_DETECTION: "隐藏Root/Magisk Hide",
            DetectionType.VM_DETECTION: "使用专业虚拟机检测绕过",
            DetectionType.ENVIRONMENT_CHECK: "Hook环境检测API",
            DetectionType.GPS_SPOOFING: "伪造GPS位置",
        }
        return descriptions.get(dtype, "需要针对具体检测点分析")

    def _get_bypass_tools(self, dtype: DetectionType) -> str:
        """获取绕过工具"""
        tools = {
            DetectionType.DEVICE_FINGERPRINT: "Frida, Xposed, Magisk",
            DetectionType.EMULATOR_DETECTION: "Frida, Genymotion, Nox",
            DetectionType.DEBUG_DETECTION: "Frida, adb disable-debug",
            DetectionType.ROOT_DETECTION: "Magisk Hide, Shamiko",
            DetectionType.VM_DETECTION: "专业VM检测绕过工具",
            DetectionType.ENVIRONMENT_CHECK: "Frida, JustTrustMe",
            DetectionType.GPS_SPOOFING: "FakeGPS, Mock Locations",
        }
        return tools.get(dtype, "需要针对具体检测点选择")

    def _calculate_risk_level(self, result: BypassAssessmentResult) -> str:
        """计算风险等级"""
        if not result.detection_points:
            return "LOW"

        # 统计各类型数量
        counts = {}
        for dp in result.detection_points:
            key = dp.detection_type.name
            counts[key] = counts.get(key, 0) + 1

        # 计算难度加权
        difficulty_score = 0
        for dp in result.detection_points:
            difficulty_score += dp.bypass_difficulty.value

        avg_difficulty = difficulty_score / len(result.detection_points)

        # 判断风险等级
        if len(result.detection_points) >= 5 and avg_difficulty >= 3:
            return "CRITICAL"
        if len(result.detection_points) >= 3 or avg_difficulty >= 2.5:
            return "HIGH"
        if len(result.detection_points) >= 1:
            return "MEDIUM"
        return "LOW"

    def _get_cache_key(self, binary_path: str) -> str:
        """生成缓存键"""
        try:
            mtime = Path(binary_path).stat().st_mtime
            key = f"{binary_path}:{mtime}"
        except Exception:
            key = binary_path
        return hashlib.md5(key.encode()).hexdigest()  # nosec B324

    # ==================== 便捷方法 ====================

    def get_detection_points(self, binary_path: str) -> list[DetectionPoint]:
        """获取所有检测点"""
        result = self.assess(binary_path)
        return result.detection_points

    def get_critical_detections(self, binary_path: str) -> list[dict[str, Any]]:
        """获取关键检测点"""
        result = self.assess(binary_path)
        return result.critical_points

    def get_bypass_plan(self, binary_path: str) -> dict[str, Any]:
        """获取绕过方案"""
        result = self.assess(binary_path)
        return {
            "risk_level": result.risk_level,
            "detection_count": len(result.detection_points),
            "critical_points": result.critical_points,
            "recommendations": result.assessment.get("bypass_recommendations", []),
        }

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()


# ==================== 导出 ====================


__all__ = [
    "RiskBypassAssessor",
    "BypassAssessmentResult",
    "DetectionPoint",
    "DetectionType",
    "BypassDifficulty",
]
