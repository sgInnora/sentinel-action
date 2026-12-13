"""
实时监控器
=========

提供Frida实时监控的完整管理和协调功能。

主要功能:
- 实时监控会话管理
- 多组件协调和数据流控制
- 自动化监控配置和优化
- 事件驱动的分析流程
- 监控结果聚合和报告
- 异常检测和自动恢复
"""

import asyncio
import json
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from .frida_manager import FridaNativeManager


try:
    from ...core.frida_native.data_collector import RealtimeDataCollector, RiskLevel
except (ImportError, ModuleNotFoundError):

    class RiskLevel:
        LOW = "low"
        MEDIUM = "medium"
        HIGH = "high"
        CRITICAL = "critical"

    class RealtimeDataCollector:
        pass


from .behavior_analyzer import BehaviorPatternAnalyzer, SecurityAssessment
from .hook_generator import HookConfig, HookScriptGenerator, HookType, TargetPlatform


logger = logging.getLogger(__name__)


class MonitorState(Enum):
    """监控状态"""

    INITIALIZING = "initializing"
    ACTIVE = "active"
    PAUSED = "paused"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ERROR = "error"


class MonitoringMode(Enum):
    """监控模式"""

    PASSIVE = "passive"  # 被动监控，只收集数据
    ACTIVE = "active"  # 主动监控，包含分析
    COMPREHENSIVE = "comprehensive"  # 全面监控，包含深度分析
    STEALTH = "stealth"  # 隐蔽监控，最小化影响


@dataclass
class MonitoringConfig:
    """监控配置"""

    target_package: str
    monitoring_mode: MonitoringMode = MonitoringMode.ACTIVE
    duration_minutes: int = 30
    analysis_interval_minutes: int = 5
    hook_types: List[HookType] = field(
        default_factory=lambda: [
            HookType.API_MONITORING,
            HookType.NETWORK_MONITORING,
            HookType.CRYPTO_MONITORING,
        ]
    )
    auto_analysis: bool = True
    real_time_alerts: bool = True
    performance_optimization: bool = True
    data_collection_limit: int = 10000


@dataclass
class MonitoringSession:
    """监控会话"""

    session_id: str
    monitor_id: str
    frida_session_id: str
    config: MonitoringConfig
    state: MonitorState = MonitorState.INITIALIZING
    start_time: datetime = field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    data_collector: Optional[RealtimeDataCollector] = None
    loaded_scripts: List[str] = field(default_factory=list)
    analysis_results: List[SecurityAssessment] = field(default_factory=list)
    alert_count: int = 0
    error_count: int = 0
    last_activity: datetime = field(default_factory=datetime.now)


class RealtimeMonitor:
    """实时监控器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化实时监控器

        Args:
            config: 监控器配置
        """
        self.config = config or {}

        # 核心组件
        self.frida_manager = FridaNativeManager(config.get("frida_config", {}))
        self.hook_generator = HookScriptGenerator(config.get("hook_config", {}))
        self.behavior_analyzer = BehaviorPatternAnalyzer(config.get("analyzer_config", {}))

        # 监控会话管理
        self.active_sessions: Dict[str, MonitoringSession] = {}
        self.session_history: List[MonitoringSession] = []

        # 事件处理
        self.event_handlers: Dict[str, List[Callable]] = {}
        self.alert_handlers: List[Callable] = []

        # 性能统计
        self.performance_stats = {
            "total_sessions": 0,
            "successful_sessions": 0,
            "failed_sessions": 0,
            "total_events_processed": 0,
            "total_alerts_generated": 0,
            "average_session_duration": 0.0,
        }

        # 自动化任务
        self.periodic_tasks: Set[asyncio.Task] = set()

        logger.info("实时监控器初始化完成")

    async def initialize(self) -> bool:
        """
        初始化监控器和所有组件

        Returns:
            初始化是否成功
        """
        try:
            # 初始化Frida管理器
            if not await self.frida_manager.initialize():
                raise RuntimeError("Frida管理器初始化失败")

            logger.info("实时监控器初始化成功")
            return True

        except Exception as e:
            logger.error(f"实时监控器初始化失败: {e}")
            return False

    async def start_monitoring(self, config: MonitoringConfig) -> str:
        """
        启动实时监控

        Args:
            config: 监控配置

        Returns:
            监控ID
        """
        try:
            # 生成监控ID
            monitor_id = f"monitor_{uuid.uuid4().hex[:8]}_{int(datetime.now().timestamp())}"

            logger.info(f"启动实时监控: {monitor_id} -> {config.target_package}")

            # 创建Frida会话
            frida_session_id = await self.frida_manager.create_session(
                process_name=config.target_package,
                spawn=False,  # 附加到现有进程
            )

            # 创建数据收集器
            collector = RealtimeDataCollector(
                session_id=frida_session_id,
                config={
                    "max_events": config.data_collection_limit,
                    "performance_mode": config.performance_optimization,
                },
            )

            # 创建监控会话
            session = MonitoringSession(
                session_id=frida_session_id,
                monitor_id=monitor_id,
                frida_session_id=frida_session_id,
                config=config,
                data_collector=collector,
            )

            # 生成并加载Hook脚本
            await self._setup_monitoring_hooks(session)

            # 设置事件处理
            await self._setup_event_handling(session)

            # 启动自动化任务
            await self._start_automated_tasks(session)

            # 注册会话
            session.state = MonitorState.ACTIVE
            self.active_sessions[monitor_id] = session

            # 更新统计
            self.performance_stats["total_sessions"] += 1

            logger.info(f"实时监控启动成功: {monitor_id}")
            return monitor_id

        except Exception as e:
            logger.error(f"启动实时监控失败: {e}")
            self.performance_stats["failed_sessions"] += 1
            raise

    async def _setup_monitoring_hooks(self, session: MonitoringSession) -> None:
        """设置监控Hook"""
        config = session.config

        # 根据监控模式调整Hook配置
        if config.monitoring_mode == MonitoringMode.STEALTH:
            hook_config = HookConfig(
                hook_type=HookType.API_MONITORING,
                target_platform=TargetPlatform.ANDROID,  # 假设Android平台
                performance_mode=True,
                enable_stack_trace=False,
                enable_args_capture=False,
            )
        elif config.monitoring_mode == MonitoringMode.COMPREHENSIVE:
            hook_config = HookConfig(
                hook_type=HookType.API_MONITORING,
                target_platform=TargetPlatform.ANDROID,
                enable_stack_trace=True,
                enable_args_capture=True,
                enable_return_capture=True,
            )
        else:
            hook_config = HookConfig(
                hook_type=HookType.API_MONITORING,
                target_platform=TargetPlatform.ANDROID,
                performance_mode=config.performance_optimization,
            )

        # 为每个Hook类型生成脚本
        for hook_type in config.hook_types:
            hook_config.hook_type = hook_type

            # 生成Hook脚本
            generated_script = self.hook_generator.generate_script(hook_config)

            # 加载脚本到Frida会话
            script_id = await self.frida_manager.load_script(
                session.frida_session_id, generated_script.script_code, f"{hook_type.value}_script"
            )

            session.loaded_scripts.append(script_id)
            logger.debug(f"Hook脚本加载成功: {hook_type.value} -> {script_id}")

        logger.info(f"监控Hook设置完成: {len(session.loaded_scripts)}个脚本")

    async def _setup_event_handling(self, session: MonitoringSession) -> None:
        """设置事件处理"""
        collector = session.data_collector

        # 注册数据处理器
        collector.register_event_handler("api_call", self._handle_api_event)
        collector.register_event_handler("network_request", self._handle_network_event)
        collector.register_event_handler("crypto_operation", self._handle_crypto_event)
        collector.register_event_handler("file_operation", self._handle_file_event)
        collector.register_event_handler("memory_operation", self._handle_memory_event)

        # 设置实时告警处理
        if session.config.real_time_alerts:
            collector.register_event_handler(
                "high_risk_event", lambda event: self._trigger_alert(session, event)
            )

        logger.debug("事件处理设置完成")

    async def _start_automated_tasks(self, session: MonitoringSession) -> None:
        """启动自动化任务"""
        config = session.config

        # 定期分析任务
        if config.auto_analysis and config.analysis_interval_minutes > 0:
            analysis_task = asyncio.create_task(
                self._periodic_analysis(session, config.analysis_interval_minutes)
            )
            self.periodic_tasks.add(analysis_task)

        # 监控超时任务
        if config.duration_minutes > 0:
            timeout_task = asyncio.create_task(
                self._monitoring_timeout(session, config.duration_minutes)
            )
            self.periodic_tasks.add(timeout_task)

        # 健康检查任务
        health_task = asyncio.create_task(self._health_check(session))
        self.periodic_tasks.add(health_task)

        logger.debug(f"自动化任务启动完成: {len(self.periodic_tasks)}个任务")

    async def _periodic_analysis(self, session: MonitoringSession, interval_minutes: int) -> None:
        """定期分析任务"""
        while session.state == MonitorState.ACTIVE:
            try:
                await asyncio.sleep(interval_minutes * 60)

                if session.state != MonitorState.ACTIVE:
                    break

                # 执行行为分析
                assessment = await self.behavior_analyzer.analyze_runtime_behavior(
                    session.data_collector, duration_minutes=interval_minutes
                )

                session.analysis_results.append(assessment)

                # 检查高风险模式
                if assessment.overall_risk_score > 0.7:
                    await self._trigger_high_risk_alert(session, assessment)

                logger.debug(
                    f"定期分析完成: {session.monitor_id}, 风险评分: {assessment.overall_risk_score:.2f}"
                )

            except Exception as e:
                logger.error(f"定期分析失败: {e}")
                session.error_count += 1

    async def _monitoring_timeout(self, session: MonitoringSession, duration_minutes: int) -> None:
        """监控超时处理"""
        await asyncio.sleep(duration_minutes * 60)

        if session.state == MonitorState.ACTIVE:
            logger.info(f"监控超时，自动停止: {session.monitor_id}")
            await self.stop_monitoring(session.monitor_id)

    async def _health_check(self, session: MonitoringSession) -> None:
        """健康检查任务"""
        while session.state == MonitorState.ACTIVE:
            try:
                await asyncio.sleep(30)  # 每30秒检查一次

                # 检查Frida会话状态
                session_status = self.frida_manager.get_session_status(session.frida_session_id)
                if not session_status or session_status["state"] != "active":
                    logger.warning(f"Frida会话异常: {session.monitor_id}")
                    session.error_count += 1

                    if session.error_count > 5:
                        logger.error(f"会话错误过多，停止监控: {session.monitor_id}")
                        await self.stop_monitoring(session.monitor_id)
                        break

                # 更新活动时间
                session.last_activity = datetime.now()

            except Exception as e:
                logger.error(f"健康检查失败: {e}")
                session.error_count += 1

    async def _handle_api_event(self, event: Any) -> None:
        """处理API事件"""
        # 检查高风险API调用
        if event.risk_level == RiskLevel.HIGH:
            await self._process_high_risk_event(event)

        # 更新统计
        self.performance_stats["total_events_processed"] += 1

    async def _handle_network_event(self, event: Any) -> None:
        """处理网络事件"""
        # 检查敏感数据传输
        if hasattr(event, "tags") and any("sensitive" in tag for tag in event.tags):
            await self._process_sensitive_data_event(event)

    async def _handle_crypto_event(self, event: Any) -> None:
        """处理加密事件"""
        # 检查弱加密算法
        if hasattr(event, "tags") and "weak_algorithm" in event.tags:
            await self._process_weak_crypto_event(event)

    async def _handle_file_event(self, event: Any) -> None:
        """处理文件事件"""
        # 检查敏感文件访问
        if hasattr(event, "is_sensitive_location") and event.is_sensitive_location:
            await self._process_sensitive_file_event(event)

    async def _handle_memory_event(self, event: Any) -> None:
        """处理内存事件"""
        # 检查可疑内存操作
        if hasattr(event, "tags") and "executable_memory" in event.tags:
            await self._process_suspicious_memory_event(event)

    async def _process_high_risk_event(self, event: Any) -> None:
        """处理高风险事件"""
        logger.warning(f"检测到高风险事件: {event.event_type.value}")

        # 触发实时告警
        await self._trigger_real_time_alert(
            "high_risk_api",
            {
                "event_type": event.event_type.value,
                "risk_level": event.risk_level.value,
                "timestamp": event.timestamp.isoformat(),
                "details": event.raw_data,
            },
        )

    async def _process_sensitive_data_event(self, event: Any) -> None:
        """处理敏感数据事件"""
        logger.warning(f"检测到敏感数据传输: {event.event_id}")

        await self._trigger_real_time_alert(
            "sensitive_data",
            {
                "event_id": event.event_id,
                "data_types": list(event.tags),
                "timestamp": event.timestamp.isoformat(),
            },
        )

    async def _process_weak_crypto_event(self, event: Any) -> None:
        """处理弱加密事件"""
        logger.warning(f"检测到弱加密算法: {getattr(event, 'algorithm', 'unknown')}")

        await self._trigger_real_time_alert(
            "weak_crypto",
            {
                "algorithm": getattr(event, "algorithm", "unknown"),
                "operation": getattr(event, "operation", "unknown"),
                "timestamp": event.timestamp.isoformat(),
            },
        )

    async def _process_sensitive_file_event(self, event: Any) -> None:
        """处理敏感文件事件"""
        logger.warning(f"检测到敏感文件访问: {getattr(event, 'file_path', 'unknown')}")

        await self._trigger_real_time_alert(
            "sensitive_file",
            {
                "file_path": getattr(event, "file_path", "unknown"),
                "operation": getattr(event, "operation", "unknown"),
                "timestamp": event.timestamp.isoformat(),
            },
        )

    async def _process_suspicious_memory_event(self, event: Any) -> None:
        """处理可疑内存事件"""
        logger.warning(f"检测到可疑内存操作: {getattr(event, 'address', 'unknown')}")

        await self._trigger_real_time_alert(
            "suspicious_memory",
            {
                "address": getattr(event, "address", "unknown"),
                "operation": getattr(event, "operation", "unknown"),
                "timestamp": event.timestamp.isoformat(),
            },
        )

    async def _trigger_alert(self, session: MonitoringSession, event: Any) -> None:
        """触发告警"""
        session.alert_count += 1
        self.performance_stats["total_alerts_generated"] += 1

        alert_data = {
            "monitor_id": session.monitor_id,
            "session_id": session.session_id,
            "alert_type": "event_alert",
            "event_data": event,
            "timestamp": datetime.now().isoformat(),
        }

        # 调用告警处理器
        for handler in self.alert_handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(alert_data)
                else:
                    handler(alert_data)
            except Exception as e:
                logger.error(f"告警处理器执行失败: {e}")

    async def _trigger_high_risk_alert(
        self, session: MonitoringSession, assessment: SecurityAssessment
    ) -> None:
        """触发高风险告警"""
        alert_data = {
            "monitor_id": session.monitor_id,
            "alert_type": "high_risk_assessment",
            "risk_score": assessment.overall_risk_score,
            "detected_patterns": [
                {
                    "type": pattern.pattern_type,
                    "category": pattern.category.value,
                    "confidence": pattern.confidence,
                    "risk_score": pattern.risk_score,
                }
                for pattern in assessment.detected_patterns
            ],
            "recommendations": assessment.recommendations,
            "timestamp": datetime.now().isoformat(),
        }

        # 调用告警处理器
        for handler in self.alert_handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(alert_data)
                else:
                    handler(alert_data)
            except Exception as e:
                logger.error(f"高风险告警处理器执行失败: {e}")

    async def _trigger_real_time_alert(self, alert_type: str, alert_data: Dict[str, Any]) -> None:
        """触发实时告警"""
        full_alert_data = {
            "alert_type": alert_type,
            "timestamp": datetime.now().isoformat(),
            **alert_data,
        }

        logger.warning(f"实时告警: {alert_type}")

        # 调用告警处理器
        for handler in self.alert_handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(full_alert_data)
                else:
                    handler(full_alert_data)
            except Exception as e:
                logger.error(f"实时告警处理器执行失败: {e}")

    async def stop_monitoring(self, monitor_id: str) -> bool:
        """
        停止监控

        Args:
            monitor_id: 监控ID

        Returns:
            停止是否成功
        """
        session = self.active_sessions.get(monitor_id)
        if not session:
            logger.warning(f"监控会话不存在: {monitor_id}")
            return False

        try:
            logger.info(f"停止监控: {monitor_id}")

            # 更新状态
            session.state = MonitorState.STOPPING

            # 停止自动化任务
            for task in self.periodic_tasks:
                if not task.done():
                    task.cancel()
            self.periodic_tasks.clear()

            # 执行最终分析
            if session.config.auto_analysis and session.data_collector:
                try:
                    final_assessment = await self.behavior_analyzer.analyze_runtime_behavior(
                        session.data_collector, duration_minutes=30
                    )
                    session.analysis_results.append(final_assessment)
                    logger.info(
                        f"最终分析完成，风险评分: {final_assessment.overall_risk_score:.2f}"
                    )
                except Exception as e:
                    logger.error(f"最终分析失败: {e}")

            # 关闭Frida会话
            await self.frida_manager.close_session(session.frida_session_id)

            # 更新会话状态
            session.state = MonitorState.STOPPED
            session.end_time = datetime.now()

            # 移动到历史记录
            self.session_history.append(session)
            del self.active_sessions[monitor_id]

            # 更新统计
            duration = (session.end_time - session.start_time).total_seconds() / 60
            self.performance_stats["successful_sessions"] += 1
            self.performance_stats["average_session_duration"] = (
                self.performance_stats["average_session_duration"]
                * (self.performance_stats["successful_sessions"] - 1)
                + duration
            ) / self.performance_stats["successful_sessions"]

            logger.info(f"监控停止成功: {monitor_id}, 持续时间: {duration:.1f}分钟")
            return True

        except Exception as e:
            logger.error(f"停止监控失败: {e}")
            session.state = MonitorState.ERROR
            self.performance_stats["failed_sessions"] += 1
            return False

    async def pause_monitoring(self, monitor_id: str) -> bool:
        """暂停监控"""
        session = self.active_sessions.get(monitor_id)
        if not session or session.state != MonitorState.ACTIVE:
            return False

        session.state = MonitorState.PAUSED
        logger.info(f"监控已暂停: {monitor_id}")
        return True

    async def resume_monitoring(self, monitor_id: str) -> bool:
        """恢复监控"""
        session = self.active_sessions.get(monitor_id)
        if not session or session.state != MonitorState.PAUSED:
            return False

        session.state = MonitorState.ACTIVE
        logger.info(f"监控已恢复: {monitor_id}")
        return True

    def get_monitoring_status(self, monitor_id: str) -> Optional[Dict[str, Any]]:
        """获取监控状态"""
        session = self.active_sessions.get(monitor_id)
        if not session:
            # 检查历史记录
            for hist_session in self.session_history:
                if hist_session.monitor_id == monitor_id:
                    session = hist_session
                    break

            if not session:
                return None

        duration = datetime.now() - session.start_time
        if session.end_time:
            duration = session.end_time - session.start_time

        status = {
            "monitor_id": session.monitor_id,
            "target_package": session.config.target_package,
            "state": session.state.value,
            "monitoring_mode": session.config.monitoring_mode.value,
            "start_time": session.start_time.isoformat(),
            "end_time": session.end_time.isoformat() if session.end_time else None,
            "duration_minutes": duration.total_seconds() / 60,
            "loaded_scripts": len(session.loaded_scripts),
            "analysis_count": len(session.analysis_results),
            "alert_count": session.alert_count,
            "error_count": session.error_count,
            "last_activity": session.last_activity.isoformat(),
        }

        # 添加数据收集器状态
        if session.data_collector:
            collector_summary = session.data_collector.get_events_summary()
            status["data_collection"] = collector_summary

        # 添加最新分析结果
        if session.analysis_results:
            latest_analysis = session.analysis_results[-1]
            status["latest_analysis"] = {
                "risk_score": latest_analysis.overall_risk_score,
                "detected_patterns": len(latest_analysis.detected_patterns),
                "recommendations": latest_analysis.recommendations[:3],
            }

        return status

    def list_active_sessions(self) -> List[Dict[str, Any]]:
        """列出活动会话"""
        return [
            {
                "monitor_id": session.monitor_id,
                "target_package": session.config.target_package,
                "state": session.state.value,
                "duration_minutes": (datetime.now() - session.start_time).total_seconds() / 60,
                "alert_count": session.alert_count,
            }
            for session in self.active_sessions.values()
        ]

    def register_alert_handler(self, handler: Callable) -> None:
        """注册告警处理器"""
        self.alert_handlers.append(handler)

    def get_monitor_stats(self) -> Dict[str, Any]:
        """获取监控器统计信息"""
        return {
            "active_sessions": len(self.active_sessions),
            "historical_sessions": len(self.session_history),
            "performance_stats": self.performance_stats.copy(),
            "frida_manager_stats": self.frida_manager.get_manager_stats(),
            "periodic_tasks": len(self.periodic_tasks),
        }

    async def shutdown(self) -> None:
        """关闭监控器"""
        logger.info("关闭实时监控器...")

        # 停止所有活动会话
        session_ids = list(self.active_sessions.keys())
        for session_id in session_ids:
            await self.stop_monitoring(session_id)

        # 取消所有定期任务
        for task in self.periodic_tasks:
            if not task.done():
                task.cancel()
        self.periodic_tasks.clear()

        # 关闭Frida管理器
        await self.frida_manager.shutdown()

        logger.info("实时监控器已关闭")
