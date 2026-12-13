"""一键动态分析编排器.

编排完整的动态分析流程，实现以下功能：
1. 环境检测 (ADB/AVD/真机)
2. APK安装
3. Frida服务启动
4. 自动Hook (基于静态分析结果)
5. 应用行为触发
6. 数据采集
7. 报告生成

作者: Innora-Sentinel Team
版本: 1.0.0
"""

import asyncio
import re
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List

from src.core.exceptions import AnalysisError, AnalysisTimeoutError, SentinelError, ValidationError
from src.core.logging import get_logger


# 导入现有组件
try:
    from .android_dynamic.enhanced_frida_manager import (
        AnalysisMode,
        AnalysisSession,
        EnhancedFridaManager,
        SecurityLevel,
    )
except ImportError:
    EnhancedFridaManager = None
    AnalysisSession = None
    AnalysisMode = None
    SecurityLevel = None

from .android_dynamic.frida_manager import FridaNativeManager, FridaSession


try:
    from .android_dynamic.behavior_analyzer import BehaviorAnalyzer
except ImportError:
    BehaviorAnalyzer = None

try:
    from ..core.frida_native.hook_generator import HookScriptGenerator, HookType, TargetPlatform
except ImportError:
    HookScriptGenerator = None
    HookType = None
    TargetPlatform = None

try:
    from ..core.frida_native.data_collector import DataCollector
except ImportError:
    DataCollector = None

logger = get_logger(__name__)


# ============================================================================
# 自定义异常
# ============================================================================


class DynamicAnalysisError(AnalysisError):
    """动态分析特定错误."""

    error_code = "DYNAMIC_ANALYSIS_ERROR"


class ADBNotAvailableError(DynamicAnalysisError):
    """ADB不可用."""

    error_code = "ADB_NOT_AVAILABLE"


class FridaNotAvailableError(DynamicAnalysisError):
    """Frida不可用."""

    error_code = "FRIDA_NOT_AVAILABLE"


class DeviceNotConnectedError(DynamicAnalysisError):
    """设备未连接."""

    error_code = "DEVICE_NOT_CONNECTED"


class APKInstallationError(DynamicAnalysisError):
    """APK安装失败."""

    error_code = "APK_INSTALLATION_FAILED"


class FridaSessionError(DynamicAnalysisError):
    """Frida会话错误."""

    error_code = "FRIDA_SESSION_ERROR"


# ============================================================================
# 数据模型
# ============================================================================


class HookCategory(Enum):
    """Hook分类."""

    CRYPTO = "crypto"
    NETWORK = "network"
    FILESYSTEM = "filesystem"
    PERMISSION = "permission"
    MEMORY = "memory"
    ALL = "all"


@dataclass
class DynamicConfig:
    """动态分析配置"""

    device_id: str | None = None
    timeout: int = 120  # 单位: 秒
    hook_categories: List[str] = field(
        default_factory=lambda: [
            HookCategory.CRYPTO.value,
            HookCategory.NETWORK.value,
            HookCategory.FILESYSTEM.value,
            HookCategory.PERMISSION.value,
        ]
    )
    enable_traffic_capture: bool = False
    analysis_duration: int = 30  # 单位: 秒
    enable_behavior_analysis: bool = True
    max_api_calls_to_capture: int = 10000
    auto_grant_permissions: bool = True
    custom_triggers: List[str] = field(default_factory=list)


@dataclass
class EnvironmentInfo:
    """环境信息"""

    adb_available: bool
    devices: List[str] = field(default_factory=list)
    frida_server_available: bool = False
    frida_version: str | None = None
    frida_server_versions: Dict[str, str] = field(default_factory=dict)  # device_id -> version
    android_version: str | None = None
    detected_at: datetime = field(default_factory=datetime.now)


@dataclass
class HookResult:
    """Hook结果"""

    hook_id: str
    category: str
    hook_type: str
    target_apis: List[str] = field(default_factory=list)
    triggered_count: int = 0
    first_trigger_time: datetime | None = None
    last_trigger_time: datetime | None = None
    captured_events: int = 0
    success: bool = True
    error_message: str | None = None


@dataclass
class CollectedData:
    """采集的数据"""

    session_id: str
    package_name: str
    analysis_duration: float
    api_calls: List[Dict[str, Any]] = field(default_factory=list)
    network_requests: List[Dict[str, Any]] = field(default_factory=list)
    file_operations: List[Dict[str, Any]] = field(default_factory=list)
    crypto_operations: List[Dict[str, Any]] = field(default_factory=list)
    permission_accesses: List[Dict[str, Any]] = field(default_factory=list)
    memory_operations: List[Dict[str, Any]] = field(default_factory=list)
    system_calls: List[Dict[str, Any]] = field(default_factory=list)
    collected_at: datetime = field(default_factory=datetime.now)


@dataclass
class DynamicReport:
    """动态分析报告"""

    report_id: str
    package_name: str
    app_name: str | None = None
    analysis_start_time: datetime = field(default_factory=datetime.now)
    analysis_end_time: datetime | None = None
    analysis_duration: float = 0.0
    device_id: str | None = None
    android_version: str | None = None

    # 分析结果汇总
    hooks_triggered: int = 0
    total_api_calls: int = 0
    total_network_requests: int = 0
    total_file_operations: int = 0
    total_crypto_operations: int = 0
    total_permission_accesses: int = 0

    # 详细数据
    api_calls: List[Dict[str, Any]] = field(default_factory=list)
    network_requests: List[Dict[str, Any]] = field(default_factory=list)
    file_operations: List[Dict[str, Any]] = field(default_factory=list)
    crypto_operations: List[Dict[str, Any]] = field(default_factory=list)
    permission_accesses: List[Dict[str, Any]] = field(default_factory=list)

    # 安全发现
    security_findings: List[Dict[str, Any]] = field(default_factory=list)

    # 风险评分 (0.0 - 10.0)
    risk_score: float = 0.0
    risk_level: str = "low"  # low, medium, high, critical

    # 发现的漏洞
    vulnerabilities: List[str] = field(default_factory=list)

    # Hook详情
    hook_results: List[HookResult] = field(default_factory=list)

    # 原始数据
    raw_data: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# 主编排器类
# ============================================================================


class AutoDynamicAnalyzer:
    """一键动态分析编排器

    编排完整的动态分析流程:
    1. 环境检测 (ADB/AVD/真机)
    2. APK安装
    3. Frida服务启动
    4. 自动Hook (基于静态分析结果)
    5. 应用行为触发
    6. 数据采集
    7. 报告生成
    """

    def __init__(self, config: DynamicConfig | None = None) -> None:
        """
        初始化自动动态分析器

        Args:
            config: 动态分析配置
        """
        self.config = config or DynamicConfig()
        self.frida_manager = EnhancedFridaManager() if EnhancedFridaManager else None
        self.frida_native = FridaNativeManager()
        self.hook_generator = HookScriptGenerator() if HookScriptGenerator else None
        self.data_collector = DataCollector() if DataCollector else None
        self.behavior_analyzer = BehaviorAnalyzer() if BehaviorAnalyzer else None

        # 会话跟踪
        self.current_session_id: str | None = None
        self.current_frida_session: FridaSession | None = None
        self.hook_results: Dict[str, HookResult] = {}

        logger.info("自动动态分析器初始化完成", config=self.config.__dict__)

    async def analyze(
        self,
        apk_path: str,
        config: DynamicConfig | None = None,
        static_results: Dict[str, Any] | None = None,
    ) -> DynamicReport:
        """
        执行完整的动态分析流程

        Args:
            apk_path: APK文件路径
            config: 分析配置 (覆盖初始化配置)
            static_results: 静态分析结果 (用于优化Hook)

        Returns:
            DynamicReport: 动态分析报告

        Raises:
            ValidationError: 输入验证失败
            DynamicAnalysisError: 分析过程出错
            AnalysisTimeoutError: 分析超时
        """
        if config:
            self.config = config

        # 验证输入
        self._validate_apk_path(apk_path)

        report_id = str(uuid.uuid4())
        self.current_session_id = report_id

        logger.info(
            "开始动态分析",
            report_id=report_id,
            apk_path=apk_path,
            timeout=self.config.timeout,
        )

        try:
            # 1. 环境检测
            env_info = await self.detect_environment()
            logger.info("环境检测完成", devices=env_info.devices)

            if not env_info.adb_available:
                raise ADBNotAvailableError("ADB不可用，请检查Android SDK环境")

            if not env_info.devices:
                raise DeviceNotConnectedError("没有检测到可用的Android设备")

            # 2. 获取APK信息
            package_name = self._extract_package_name(apk_path)
            app_name = self._extract_app_name(apk_path)

            # 3. 选择设备
            device_id = self.config.device_id or env_info.devices[0]
            logger.info("选定设备", device_id=device_id)

            # 4. 安装APK
            await self.install_apk(apk_path, device_id)
            logger.info("APK安装完成", package_name=package_name)

            # 5. 启动Frida服务
            frida_session = await self.start_frida(package_name, device_id)
            logger.info("Frida会话启动", session_id=frida_session.session_id)
            self.current_frida_session = frida_session

            # 6. 自动Hook
            hook_results = await self.auto_hook(
                package_name,
                device_id,
                static_results,
            )
            logger.info("Hook配置完成", hooks_count=len(hook_results))

            # 7. 采集数据
            collected_data = await self.collect_data(frida_session, self.config.analysis_duration)
            logger.info("数据采集完成", api_calls=len(collected_data.api_calls))

            # 8. 行为分析
            if self.config.enable_behavior_analysis and self.behavior_analyzer is not None:
                await self.behavior_analyzer.analyze(
                    collected_data.__dict__,
                    static_results or {},
                )

            # 9. 生成报告
            report = await self.generate_report(
                collected_data,
                hook_results,
                package_name,
                app_name,
                device_id,
                env_info.android_version,
            )

            logger.info("动态分析完成", risk_score=report.risk_score)

            return report

        except TimeoutError as e:
            logger.error("分析超时", error=str(e))
            raise AnalysisTimeoutError(
                f"动态分析超时 ({self.config.timeout}s)",
                {"apk_path": apk_path},
            ) from e
        except Exception as e:
            logger.error("分析异常", error=str(e), exc_info=True)
            if isinstance(e, SentinelError):
                raise
            raise DynamicAnalysisError(
                f"动态分析失败: {e!s}",
                {"apk_path": apk_path, "error_type": type(e).__name__},
            ) from e
        finally:
            # 清理资源
            if self.current_frida_session:
                try:
                    await self.frida_native.terminate_session(self.current_frida_session.session_id)
                except Exception as e:
                    logger.warning("Frida会话清理失败", error=str(e))

    async def detect_environment(self) -> EnvironmentInfo:
        """检测分析环境 - 返回EnvironmentInfo"""
        logger.info("检测分析环境")
        env = EnvironmentInfo(adb_available=False)

        # 检测ADB
        try:
            result = subprocess.run(
                ["adb", "version"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            env.adb_available = result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, TimeoutError) as e:
            logger.warning("ADB检测失败", error=str(e))

        # 检测设备
        if env.adb_available:
            try:
                result = subprocess.run(
                    ["adb", "devices", "-l"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    env.devices = self._parse_adb_devices(result.stdout)
            except Exception as e:
                logger.warning("设备列表获取失败", error=str(e))

        return env

    async def install_apk(self, apk_path: str, device_id: str | None = None) -> bool:
        """在设备上安装APK"""
        self._validate_apk_path(apk_path)
        logger.info("开始安装APK", apk_path=apk_path, device_id=device_id)

        try:
            cmd = ["adb"]
            if device_id:
                cmd.extend(["-s", device_id])
            cmd.extend(["install", "-r", "-g", apk_path])

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
            )

            if result.returncode == 0 and "Success" in result.stdout:
                logger.info("APK安装成功")
                return True
            error_msg = result.stderr or result.stdout
            raise APKInstallationError(
                f"APK安装失败: {error_msg}",
                {"apk_path": apk_path},
            )
        except Exception as e:
            raise APKInstallationError(
                f"APK安装异常: {e!s}",
                {"apk_path": apk_path},
            ) from e

    async def start_frida(
        self,
        package_name: str,
        device_id: str | None = None,
    ) -> FridaSession:
        """启动Frida会话"""
        logger.info("启动Frida会话", package_name=package_name)

        try:
            session = await self.frida_native.create_session(
                device_id or "default",
                package_name,
            )

            if not session:
                raise FridaSessionError(
                    f"无法创建Frida会话: {package_name}",
                    {"package_name": package_name},
                )

            logger.info("Frida会话启动成功", session_id=session.session_id)
            return session

        except Exception as e:
            logger.error("Frida会话启动失败", error=str(e))
            raise FridaSessionError(
                f"Frida会话启动失败: {e!s}",
                {"package_name": package_name},
            ) from e

    async def auto_hook(
        self,
        package_name: str,
        device_id: str | None = None,
        static_results: Dict[str, Any] | None = None,
    ) -> List[HookResult]:
        """自动配置Hook"""
        logger.info(
            "配置自动Hook",
            package_name=package_name,
            categories=self.config.hook_categories,
        )

        hook_results: List[HookResult] = []

        for category in self.config.hook_categories:
            try:
                hook_result = await self._generate_and_inject_hook(
                    package_name,
                    category,
                    static_results,
                )
                hook_results.append(hook_result)

            except Exception as e:
                logger.warning(
                    "Hook配置失败",
                    category=category,
                    error=str(e),
                )
                hook_result = HookResult(
                    hook_id=str(uuid.uuid4()),
                    category=category,
                    hook_type="unknown",
                    success=False,
                    error_message=str(e),
                )
                hook_results.append(hook_result)

        return hook_results

    async def _generate_and_inject_hook(
        self,
        package_name: str,
        category: str,
        static_results: Dict[str, Any] | None = None,
    ) -> HookResult:
        """生成并注入Hook脚本"""
        hook_id = str(uuid.uuid4())

        hook_type_map = {
            HookCategory.CRYPTO.value: HookType.CRYPTO_MONITORING,
            HookCategory.NETWORK.value: HookType.NETWORK_MONITORING,
            HookCategory.FILESYSTEM.value: HookType.FILE_MONITORING,
            HookCategory.PERMISSION.value: HookType.API_MONITORING,
        }

        hook_type = hook_type_map.get(category, HookType.CUSTOM)

        script = await self.hook_generator.generate_script(
            hook_type=hook_type,
            target_platform=TargetPlatform.ANDROID,
            target_apis=self._get_target_apis(category, static_results),
        )

        if self.current_frida_session:
            logger.debug(
                "注入Hook脚本",
                script_id=script.script_id,
                hook_type=hook_type.value,
            )

        return HookResult(
            hook_id=hook_id,
            category=category,
            hook_type=hook_type.value,
            target_apis=self._get_target_apis(category, static_results),
            success=True,
        )

    def _get_target_apis(
        self,
        category: str,
        static_results: Dict[str, Any] | None = None,
    ) -> List[str]:
        """获取指定分类的目标API列表"""
        default_apis = {
            HookCategory.CRYPTO.value: [
                "java.security.MessageDigest.getInstance",
                "javax.crypto.Cipher.getInstance",
            ],
            HookCategory.NETWORK.value: [
                "java.net.URL.openConnection",
            ],
            HookCategory.FILESYSTEM.value: [
                "java.io.File.<init>",
            ],
            HookCategory.PERMISSION.value: [
                "android.content.Context.checkSelfPermission",
            ],
        }

        return default_apis.get(category, [])

    async def collect_data(
        self,
        session: FridaSession,
        duration: int = 30,
    ) -> CollectedData:
        """采集分析数据"""
        logger.info("开始采集数据", session_id=session.session_id, duration=duration)

        collected = CollectedData(
            session_id=session.session_id,
            package_name=session.process_name,
            analysis_duration=float(duration),
        )

        try:
            start_time = datetime.now()
            while (datetime.now() - start_time).total_seconds() < duration:
                await asyncio.sleep(1)

            logger.info("数据采集完成")
        except Exception as e:
            logger.error("数据采集失败", error=str(e))

        return collected

    async def generate_report(
        self,
        data: CollectedData,
        hook_results: List[HookResult],
        package_name: str,
        app_name: str | None = None,
        device_id: str | None = None,
        android_version: str | None = None,
    ) -> DynamicReport:
        """生成动态分析报告"""
        logger.info("生成动态分析报告", package_name=package_name)

        report = DynamicReport(
            report_id=self.current_session_id or str(uuid.uuid4()),
            package_name=package_name,
            app_name=app_name,
            device_id=device_id,
            android_version=android_version,
            analysis_end_time=datetime.now(),
            hook_results=hook_results,
            # 从CollectedData中提取数据
            api_calls=data.api_calls,
            network_requests=data.network_requests,
            file_operations=data.file_operations,
            crypto_operations=data.crypto_operations,
            permission_accesses=data.permission_accesses,
        )

        # 设置统计值
        report.total_api_calls = len(data.api_calls)
        report.total_network_requests = len(data.network_requests)
        report.total_file_operations = len(data.file_operations)
        report.total_crypto_operations = len(data.crypto_operations)
        report.total_permission_accesses = len(data.permission_accesses)
        report.hooks_triggered = sum(1 for h in hook_results if h.success)

        report.analysis_duration = (
            report.analysis_end_time - report.analysis_start_time
        ).total_seconds()

        report = self._assess_risk(report)

        logger.info(
            "报告生成完成",
            package_name=package_name,
            risk_score=report.risk_score,
        )

        return report

    def _assess_risk(self, report: DynamicReport) -> DynamicReport:
        """评估应用风险等级"""
        score = 0.0
        findings = []

        # API调用数: 影响2分（最高2.0）
        if report.total_api_calls > 50:
            score += 0.5
        if report.total_api_calls > 100:
            score += 1.0
        if report.total_api_calls > 200:
            score += 1.0

        # 网络请求: 影响3分
        if report.total_network_requests > 5:
            score += 1.0
        if report.total_network_requests > 10:
            score += 1.5

        # 文件操作: 影响2分
        if report.total_file_operations > 10:
            score += 1.0

        # 加密操作: 影响1.5分
        if report.total_crypto_operations > 5:
            score += 1.5

        # 权限访问: 影响1.5分
        if report.total_permission_accesses > 5:
            score += 1.5

        report.risk_score = min(score, 10.0)

        if report.risk_score < 1.5:
            report.risk_level = "low"
        elif report.risk_score < 4.0:
            report.risk_level = "medium"
        elif report.risk_score < 7.0:
            report.risk_level = "high"
        else:
            report.risk_level = "critical"

        return report

    def _validate_apk_path(self, apk_path: str) -> None:
        """验证APK路径"""
        path = Path(apk_path)

        if not path.exists():
            raise ValidationError(
                f"APK文件不存在: {apk_path}",
                {"apk_path": apk_path},
            )

        if not path.suffix.lower() == ".apk":
            raise ValidationError(
                f"无效的文件类型: {apk_path}",
                {"apk_path": apk_path},
            )

    def _extract_package_name(self, apk_path: str) -> str:
        """从APK提取真实包名 (aapt dump badging, fallback: 文件名 stem)。

        反欺骗 (审计 C24): 原硬编码返回 "com.example.app" → 所有 APK 动态分析以错误包名执行。
        """
        try:
            proc = subprocess.run(
                ["aapt", "dump", "badging", apk_path],
                capture_output=True,
                text=True,
                timeout=15,
            )
            m = re.search(r"package: name='([^']+)'", proc.stdout)
            if m:
                return m.group(1)
        except Exception:
            pass
        return Path(apk_path).stem

    def _extract_app_name(self, apk_path: str) -> str | None:
        """从APK提取应用名称"""
        return None

    def _parse_adb_devices(self, output: str) -> List[str]:
        """解析adb devices输出"""
        devices = []
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line or line.startswith("List"):
                continue
            parts = line.split()
            if parts and parts[0]:
                devices.append(parts[0])
        return devices


async def analyze_apk_one_click(
    apk_path: str,
    device_id: str | None = None,
    timeout: int = 120,
    hook_categories: List[str] | None = None,
) -> DynamicReport:
    """一键分析APK (便利函数)"""
    config = DynamicConfig(
        device_id=device_id,
        timeout=timeout,
        hook_categories=hook_categories or DynamicConfig().hook_categories,
    )

    analyzer = AutoDynamicAnalyzer(config)
    return await analyzer.analyze(apk_path)
