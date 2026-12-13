#!/usr/bin/env python3
"""
AVD + Frida集成
===============

将Android虚拟设备(AVD)与Frida深度集成，实现自动化动态分析。

主要功能:
- AVD与Frida的无缝集成
- 自动化分析流水线
- 实时监控和数据收集
- AI增强的行为分析
- 完整的分析报告生成
"""

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ..frida_native.behavior_analyzer import BehaviorPatternAnalyzer
from ..frida_native.frida_manager import FridaNativeManager
from ..frida_native.realtime_monitor import RealtimeMonitor
from .apk_installer import APKInstaller

# 导入相关组件
from .avd_manager import AVDConfig, AVDManager
from .enhanced_filesystem_monitor import EnhancedFilesystemMonitor
from .enhanced_memory_monitor import EnhancedMemoryMonitor
from .enhanced_network_monitor import EnhancedNetworkMonitor


logger = logging.getLogger(__name__)


class AnalysisPhase(Enum):
    """分析阶段"""

    SETUP = "setup"
    INSTALLATION = "installation"
    MONITORING = "monitoring"
    INTERACTION = "interaction"
    COLLECTION = "collection"
    ANALYSIS = "analysis"
    CLEANUP = "cleanup"
    COMPLETED = "completed"
    ERROR = "error"


@dataclass
class DynamicAnalysisConfig:
    """动态分析配置"""

    # AVD配置
    avd_name: str = "analysis_device"
    android_version: int = 11  # API 30
    clean_snapshot: str = "clean_state"

    # 分析配置
    analysis_duration: int = 300  # 5分钟
    interaction_enabled: bool = True
    screenshot_interval: int = 30  # 截图间隔（秒）

    # Frida配置
    frida_scripts: List[str] = None
    custom_hooks: Dict[str, Any] = None

    # 监控配置
    monitor_network: bool = True
    monitor_file_system: bool = True
    monitor_crypto: bool = True
    monitor_behavior: bool = True
    monitor_memory: bool = True

    # AI分析配置
    ai_analysis_enabled: bool = True
    ai_models: List[str] = None

    def __post_init__(self) -> None:
        if self.frida_scripts is None:
            # Update paths to new unified location
            self.frida_scripts = [
                "api_monitor",
                "crypto_hooks",
                "root_detection_bypass",
                "anti_debug_bypass",
                "behavior_trace",
            ]
        if self.ai_models is None:
            self.ai_models = ["claude", "gpt", "qwen"]


class AVDFridaIntegration:
    """AVD + Frida集成分析平台"""

    def __init__(self, sdk_path: Optional[str] = None) -> None:
        """
        初始化集成平台

        Args:
            sdk_path: Android SDK路径
        """
        self.avd_manager = AVDManager(sdk_path)
        self.apk_installer = APKInstaller(self.avd_manager.adb_path)
        self.frida_manager = FridaNativeManager()

        # 增强监控器
        self.network_monitor: Optional[EnhancedNetworkMonitor] = None
        self.filesystem_monitor: Optional[EnhancedFilesystemMonitor] = None
        self.memory_monitor: Optional[EnhancedMemoryMonitor] = None

        # 分析状态
        self.current_analysis: Optional[Dict[str, Any]] = None
        self.analysis_results: Dict[str, Any] = {}

        # Update script paths in FridaNativeManager if needed or load from unified path
        # Assuming FridaNativeManager handles script loading logic

    async def analyze_apk_dynamically(
        self, apk_path: str, config: Optional[DynamicAnalysisConfig] = None
    ) -> Dict[str, Any]:
        """
        APK动态分析完整流程

        Args:
            apk_path: APK文件路径
            config: 分析配置

        Returns:
            分析结果
        """
        if config is None:
            config = DynamicAnalysisConfig()

        analysis_id = f"analysis_{int(time.time())}"
        logger.info(f"Starting dynamic analysis {analysis_id} for {apk_path}")

        # 初始化分析状态
        self.current_analysis = {
            "id": analysis_id,
            "apk_path": apk_path,
            "config": config,
            "phase": AnalysisPhase.SETUP,
            "start_time": time.time(),
            "results": {},
        }

        try:
            # 1. 环境准备
            await self._setup_analysis_environment(config)

            # 2. 安装APK
            package_name = await self._install_and_prepare_apk(apk_path)
            if not package_name:
                raise RuntimeError("Failed to install APK")

            # 3. 启动Frida监控
            monitor_session = await self._start_frida_monitoring(package_name, config)

            # 4. 启动应用并交互
            await self._launch_and_interact(package_name, config)

            # 5. 收集分析结果
            analysis_results = await self._collect_analysis_results(monitor_session, config)

            # 6. AI增强分析
            if config.ai_analysis_enabled:
                analysis_results = await self._enhance_with_ai_analysis(analysis_results, config)

            # 7. 清理环境
            await self._cleanup_analysis_environment(package_name)

            # 记录完成
            self.current_analysis["phase"] = AnalysisPhase.COMPLETED
            self.current_analysis["end_time"] = time.time()
            self.current_analysis["results"] = analysis_results

            # 保存结果
            self.analysis_results[analysis_id] = self.current_analysis

            return analysis_results

        except Exception as e:
            logger.error(f"Dynamic analysis failed: {e}")
            self.current_analysis["phase"] = AnalysisPhase.ERROR
            self.current_analysis["error"] = str(e)

            # 紧急清理
            await self._emergency_cleanup()

            raise

    async def _setup_analysis_environment(self, config: DynamicAnalysisConfig) -> None:
        """设置分析环境"""
        logger.info("Setting up analysis environment")
        self.current_analysis["phase"] = AnalysisPhase.SETUP

        # 检查或创建AVD
        if not await self.avd_manager.avd_exists(config.avd_name):
            logger.info(f"Creating AVD {config.avd_name}")
            avd_config = AVDConfig(
                name=config.avd_name,
                api_level=33 if config.android_version == 13 else 30,
                ram_size=4096,
                heap_size=1024,
                headless=True,
            )

            if not await self.avd_manager.create_avd(avd_config):
                raise RuntimeError("Failed to create AVD")

        # 启动AVD
        logger.info(f"Starting AVD {config.avd_name}")
        avd_instance = await self.avd_manager.start_avd(
            config.avd_name, snapshot_name=config.clean_snapshot
        )

        if not avd_instance:
            raise RuntimeError("Failed to start AVD")

        self.current_analysis["avd_instance"] = avd_instance

        # 等待设备完全启动
        await asyncio.sleep(5)

        # 设置Frida服务
        await self._setup_frida_on_device(avd_instance.serial)

    async def _setup_frida_on_device(self, device_serial: str) -> None:
        """在设备上设置Frida"""
        logger.info(f"Setting up Frida on device {device_serial}")

        # 检查设备架构
        success, stdout, _ = await self.avd_manager.execute_adb_command(
            self.current_analysis["avd_instance"].name, ["shell", "getprop", "ro.product.cpu.abi"]
        )

        if not success:
            raise RuntimeError("Failed to get device architecture")

        arch = stdout.strip()
        logger.info(f"Device architecture: {arch}")

        # 推送Frida服务器
        frida_server = f"frida-server-{arch}"
        frida_server_path = f"/data/local/tmp/{frida_server}"

        # 这里应该从配置或下载获取frida-server
        # 暂时跳过实际推送，假设已经存在

        # 启动Frida服务器
        # await self.avd_manager.execute_adb_command(
        #     self.current_analysis['avd_instance'].name,
        #     ["shell", f"chmod 755 {frida_server_path}"]
        # )

        # 后台启动Frida
        # await self.avd_manager.execute_adb_command(
        #     self.current_analysis['avd_instance'].name,
        #     ["shell", f"{frida_server_path} &"]
        # )

        logger.info("Frida setup completed")

    async def _install_and_prepare_apk(self, apk_path: str) -> Optional[str]:
        """安装并准备APK"""
        logger.info("Installing APK")
        self.current_analysis["phase"] = AnalysisPhase.INSTALLATION

        device_serial = self.current_analysis["avd_instance"].serial

        # 安装APK
        package_name = await self.apk_installer.install_apk(
            apk_path, device_serial, grant_permissions=True, replace_existing=True
        )

        if not package_name:
            return None

        self.current_analysis["package_name"] = package_name

        # 等待安装完成
        await asyncio.sleep(2)

        return package_name

    async def _start_frida_monitoring(
        self, package_name: str, config: DynamicAnalysisConfig
    ) -> Dict[str, Any]:
        """启动Frida监控"""
        logger.info("Starting Frida monitoring")
        self.current_analysis["phase"] = AnalysisPhase.MONITORING

        # 获取设备
        device_serial = self.current_analysis["avd_instance"].serial
        device = await self.frida_manager.get_device(device_serial)

        if not device:
            raise RuntimeError(f"Device {device_serial} not found")

        # 创建监控会话
        monitor = RealtimeMonitor(self.frida_manager)

        # 配置监控 - Update to resolve script paths
        script_dir = os.path.join(os.path.dirname(__file__), "frida_scripts")
        resolved_scripts = []
        for script in config.frida_scripts:
            # Check if script is a file name or just a name
            if not script.endswith(".js"):
                script += ".js"

            script_path = os.path.join(script_dir, script)
            if os.path.exists(script_path):
                resolved_scripts.append(script_path)
            else:
                logger.warning(f"Frida script not found: {script_path}")

        monitor_config = {
            "package": package_name,
            "scripts": resolved_scripts,  # Use resolved paths
            "options": {"spawn": True, "resume": True},
            "custom_hooks": config.custom_hooks or {},
        }

        # 启动监控
        session_id = await monitor.start_monitoring(device.id, monitor_config)

        if not session_id:
            raise RuntimeError("Failed to start monitoring session")

        logger.info(f"Monitoring session started: {session_id}")

        # 启动增强监控器
        await self._start_enhanced_monitors(device_serial, config)

        return {"session_id": session_id, "monitor": monitor, "start_time": time.time()}

    async def _start_enhanced_monitors(
        self, device_serial: str, config: DynamicAnalysisConfig
    ) -> None:
        """启动增强监控器"""
        logger.info("Starting enhanced monitors")

        try:
            # 启动网络监控器
            if config.monitor_network:
                self.network_monitor = EnhancedNetworkMonitor(device_serial)
                await self.network_monitor.start_monitoring()
                logger.info("Network monitor started")

            # 启动文件系统监控器
            if config.monitor_file_system:
                self.filesystem_monitor = EnhancedFilesystemMonitor(device_serial)
                await self.filesystem_monitor.start_monitoring()
                logger.info("Filesystem monitor started")

            # 启动内存监控器
            if config.monitor_memory:
                self.memory_monitor = EnhancedMemoryMonitor(device_serial)
                await self.memory_monitor.start_monitoring()
                logger.info("Memory monitor started")

        except Exception as e:
            logger.error(f"Failed to start enhanced monitors: {e}")
            # 继续执行，不中断分析

    async def _launch_and_interact(self, package_name: str, config: DynamicAnalysisConfig) -> None:
        """启动应用并执行交互"""
        logger.info("Launching app and performing interactions")
        self.current_analysis["phase"] = AnalysisPhase.INTERACTION

        device_serial = self.current_analysis["avd_instance"].serial

        # 启动应用
        if not await self.apk_installer.start_app(package_name, device_serial):
            logger.warning("Failed to start app")

        # 等待应用启动
        await asyncio.sleep(5)

        # 执行自动化交互
        if config.interaction_enabled:
            from .automated_interactor import AutomatedInteractor

            interactor = AutomatedInteractor(self.avd_manager.adb_path)

            # 执行基本交互
            interaction_results = await interactor.perform_basic_interactions(
                device_serial, duration=config.analysis_duration
            )

            self.current_analysis["interaction_results"] = interaction_results

        else:
            # 仅等待分析时长
            logger.info(f"Waiting {config.analysis_duration} seconds for analysis...")
            await asyncio.sleep(config.analysis_duration)

    async def _collect_analysis_results(
        self, monitor_session: Dict[str, Any], config: DynamicAnalysisConfig
    ) -> Dict[str, Any]:
        """收集分析结果"""
        logger.info("Collecting analysis results")
        self.current_analysis["phase"] = AnalysisPhase.COLLECTION

        monitor = monitor_session["monitor"]
        session_id = monitor_session["session_id"]

        # 停止监控
        await monitor.stop_monitoring(session_id)

        # 获取监控数据
        monitoring_data = await monitor.get_session_data(session_id)

        # 分析行为模式
        behavior_analyzer = BehaviorPatternAnalyzer()
        behavior_analysis = await behavior_analyzer.analyze_collected_data(monitoring_data)

        # 收集其他数据
        device_serial = self.current_analysis["avd_instance"].serial

        # 停止增强监控器并收集数据
        network_data = {}
        filesystem_data = {}
        memory_data = {}

        # 网络流量
        if config.monitor_network and self.network_monitor:
            await self.network_monitor.stop_monitoring()
            network_data = self.network_monitor.get_monitoring_summary()

        # 文件系统变化
        if config.monitor_file_system and self.filesystem_monitor:
            await self.filesystem_monitor.stop_monitoring()
            filesystem_data = self.filesystem_monitor.get_monitoring_summary()

        # 内存分析
        if config.monitor_memory and self.memory_monitor:
            await self.memory_monitor.stop_monitoring()
            memory_data = self.memory_monitor.get_monitoring_summary()

        # 截图
        screenshots = []
        if config.screenshot_interval > 0:
            screenshots = await self._collect_screenshots(device_serial)

        # 构建完整结果
        analysis_results = {
            "summary": {
                "package_name": self.current_analysis["package_name"],
                "analysis_duration": time.time() - monitor_session["start_time"],
                "total_api_calls": len(monitoring_data.get("api_calls", [])),
                "total_network_requests": len(monitoring_data.get("network_requests", [])),
                "risk_score": behavior_analysis.get("risk_score", 0),
            },
            "monitoring_data": monitoring_data,
            "behavior_analysis": behavior_analysis,
            "network_analysis": network_data,
            "filesystem_analysis": filesystem_data,
            "memory_analysis": memory_data,
            "screenshots": screenshots,
            "interaction_results": self.current_analysis.get("interaction_results", {}),
        }

        return analysis_results

    async def _enhance_with_ai_analysis(
        self, analysis_results: Dict[str, Any], config: DynamicAnalysisConfig
    ) -> Dict[str, Any]:
        """使用AI增强分析结果"""
        logger.info("Enhancing results with AI analysis")
        self.current_analysis["phase"] = AnalysisPhase.ANALYSIS

        # M-fix (止血→真实 LLM): 原硬编码 malicious_probability=0.15 等已止血; 本 M-fix wire
        # AIServiceFactory 对 dynamic analysis_results 做真实 LLM 安全研判 (同 comprehensive 模式)。
        # malicious_probability 保持 None (LLM 给定性评级非校准概率, 不伪造数字);
        # behavior_classification/recommendations 来自真实 LLM; backend_status=real 仅服务可用且
        # 真实响应; 无服务/失败 graceful unavailable, 不伪造。
        analysis_results["ai_analysis"] = await self._real_ai_enhance(analysis_results)
        return analysis_results

    @staticmethod
    def _ai_enhance_unavailable(note: str) -> Dict[str, Any]:
        """诚实的 AI 增强 unavailable 返回 (无伪造)。"""
        return {
            "malicious_probability": None,
            "behavior_classification": None,
            "security_recommendations": [],
            "ai_consensus": {"models_agreed": 0, "confidence": None},
            "backend_status": "unavailable",
            "note": note,
        }

    @staticmethod
    def _summarize_for_ai(analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """从 dynamic 结果提取摘要喂 LLM (count+sample 截断防 prompt 爆炸, 排除 ai_analysis)。"""
        summary: Dict[str, Any] = {}
        for k, v in (analysis_results or {}).items():
            if k == "ai_analysis":
                continue
            if isinstance(v, list):
                summary[k] = {"count": len(v), "sample": v[:3]}
            elif isinstance(v, dict):
                summary[k] = {
                    kk: (len(vv) if isinstance(vv, (list, dict)) else vv)
                    for kk, vv in list(v.items())[:15]
                }
            else:
                summary[k] = v
        return summary

    async def _real_ai_enhance(self, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """真实 LLM 动态行为安全 narrative (AIServiceFactory.analyze_binary)。"""
        try:
            from src.infrastructure.ai_clients.ai_service_factory import AIServiceFactory
        except Exception as e:  # pragma: no cover - 依赖缺失诚实降级
            return self._ai_enhance_unavailable(f"AI service factory import failed: {e}")

        try:
            service = AIServiceFactory.create_default_service()
        except Exception as e:
            return self._ai_enhance_unavailable(f"AI service init failed: {e}")
        if service is None:
            return self._ai_enhance_unavailable("no AI service configured (no API key env)")

        binary_info = {
            "file_type": "Android APK (dynamic behavior)",
            "analysis_type": "dynamic_behavior",
            "summary": self._summarize_for_ai(analysis_results),
        }
        try:
            result = await service.analyze_binary(binary_info, analysis_type="security")
        except Exception as e:
            return self._ai_enhance_unavailable(f"AI analysis call failed: {e}")
        finally:
            close = getattr(service, "close", None)
            if close is not None:
                try:
                    await close()
                except Exception:
                    pass

        if not isinstance(result, dict) or result.get("error"):
            err = result.get("error") if isinstance(result, dict) else "invalid response"
            return self._ai_enhance_unavailable(f"AI analysis returned error: {err}")

        if "raw_analysis" in result:
            recommendations: List[str] = []
            classification = None
            insights = [str(result["raw_analysis"])[:2000]]
        else:
            recommendations = list(result.get("recommendations", []) or [])
            rating = result.get("security_rating")
            classification = {"高": "high_risk", "中": "medium_risk", "低": "low_risk"}.get(
                rating, rating
            )
            insights = list(result.get("risk_factors", []) or [])

        return {
            "malicious_probability": None,  # LLM 给定性评级, 不伪造校准概率
            "behavior_classification": classification,
            "security_recommendations": recommendations,
            "ai_insights": insights,
            "ai_consensus": {
                "models_agreed": 1 if (classification or recommendations or insights) else 0,
                "confidence": None,
            },
            "backend_status": "real",
            "note": "LLM dynamic-behavior security narrative (analyze_binary); "
            "malicious_probability qualitative via behavior_classification (not fabricated numeric)",
        }

    async def _cleanup_analysis_environment(self, package_name: str) -> None:
        """清理分析环境"""
        logger.info("Cleaning up analysis environment")
        self.current_analysis["phase"] = AnalysisPhase.CLEANUP

        device_serial = self.current_analysis["avd_instance"].serial
        avd_name = self.current_analysis["avd_instance"].name

        try:
            # 停止应用
            await self.apk_installer.stop_app(package_name, device_serial)

            # 卸载应用
            await self.apk_installer.uninstall_package(package_name, device_serial)

            # 创建干净快照（可选）
            # await self.avd_manager.create_snapshot(avd_name, "post_analysis")

            # 停止AVD
            await self.avd_manager.stop_avd(avd_name)

        except Exception as e:
            logger.error(f"Error during cleanup: {e}")

    async def _emergency_cleanup(self) -> None:
        """紧急清理"""
        logger.warning("Performing emergency cleanup")

        try:
            if self.current_analysis and "avd_instance" in self.current_analysis:
                avd_name = self.current_analysis["avd_instance"].name
                await self.avd_manager.stop_avd(avd_name)
        except Exception as e:
            logger.error(f"Emergency cleanup failed: {e}")

    async def _collect_network_data(self, device_serial: str) -> Dict[str, Any]:
        """收集网络数据"""
        # 简化实现，实际应该使用tcpdump或其他工具
        return {
            "total_requests": 0,
            "domains_contacted": [],
            "data_uploaded": 0,
            "data_downloaded": 0,
        }

    async def _collect_filesystem_changes(self, device_serial: str) -> Dict[str, Any]:
        """收集文件系统变化"""
        # 简化实现，实际应该比较前后快照
        return {
            "files_created": [],
            "files_modified": [],
            "files_deleted": [],
            "suspicious_paths": [],
        }

    async def _collect_screenshots(self, device_serial: str) -> List[str]:
        """收集截图"""
        screenshots = []

        # 创建截图目录
        screenshot_dir = Path(f"screenshots/{self.current_analysis['id']}")
        screenshot_dir.mkdir(parents=True, exist_ok=True)

        # 简化实现，实际应该定期截图
        for i in range(3):
            screenshot_path = screenshot_dir / f"screenshot_{i}.png"
            success, _, _ = await self.avd_manager.execute_adb_command(
                self.current_analysis["avd_instance"].name,
                ["shell", "screencap", "-p", f"/sdcard/screenshot_{i}.png"],
            )

            if success:
                # 拉取截图
                success, _, _ = await self.avd_manager.execute_adb_command(
                    self.current_analysis["avd_instance"].name,
                    ["pull", f"/sdcard/screenshot_{i}.png", str(screenshot_path)],
                )

                if success:
                    screenshots.append(str(screenshot_path))

        return screenshots

    def get_analysis_status(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """获取分析状态"""
        if analysis_id in self.analysis_results:
            analysis = self.analysis_results[analysis_id]
            return {
                "id": analysis_id,
                "phase": analysis["phase"].value,
                "start_time": analysis["start_time"],
                "end_time": analysis.get("end_time"),
                "error": analysis.get("error"),
            }
        return None

    def get_analysis_result(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """获取分析结果"""
        return self.analysis_results.get(analysis_id)
