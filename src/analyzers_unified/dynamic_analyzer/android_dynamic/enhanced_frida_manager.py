#!/usr/bin/env python3

"""
增强的Frida集成管理器
====================

整合所有专业Hook模块，提供统一的动态分析管理接口，包括：
- 四大Hook模块集成（crypto, network, filesystem, permission）
- 实时数据流处理和WebSocket推送
- JavaScript脚本热更新机制
- 多进程并发Hook性能优化
- 智能事件路由和过滤
- 综合安全分析报告生成
"""

import asyncio
import json
import logging
import time
import weakref
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

# 导入各个Hook模块
from .crypto_hooks.crypto_hook_manager import CryptoHookManager
from .filesystem_hooks.filesystem_hook_manager import FileSystemHookManager
from .frida_manager import FridaNativeManager
from .network_hooks.network_hook_manager import NetworkHookManager
from .permission_hooks.permission_hook_manager import PermissionHookManager


logger = logging.getLogger(__name__)


class AnalysisMode(Enum):
    """分析模式"""

    BASIC = "basic"  # 基础监控
    COMPREHENSIVE = "comprehensive"  # 全面监控
    TARGETED = "targeted"  # 针对性监控
    REALTIME = "realtime"  # 实时监控


class EventPriority(Enum):
    """事件优先级"""

    LOW = 0
    NORMAL = 1
    HIGH = 2
    CRITICAL = 3


class SecurityLevel(Enum):
    """整体安全级别"""

    SECURE = "secure"
    WARNING = "warning"
    DANGEROUS = "dangerous"
    CRITICAL = "critical"


@dataclass
class AnalysisSession:
    """分析会话"""

    session_id: str
    target_app: str
    mode: AnalysisMode
    start_time: datetime = field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    status: str = "active"
    total_events: int = 0
    security_score: float = 100.0
    security_level: SecurityLevel = SecurityLevel.SECURE
    enabled_modules: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class UnifiedEvent:
    """统一事件格式"""

    event_id: str
    event_type: str  # crypto, network, filesystem, permission
    module: str
    priority: EventPriority
    timestamp: datetime
    session_id: str
    data: Dict[str, Any]
    analysis: Dict[str, Any]
    risk_score: float = 0.0
    vulnerabilities: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class EnhancedFridaManager:
    """增强的Frida集成管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化增强Frida管理器

        Args:
            config: 配置选项
        """
        self.config = config or {}

        # 核心组件
        self.frida_manager = FridaNativeManager(self.config.get("frida", {}))

        # Hook管理器
        self.crypto_manager = CryptoHookManager(self.config.get("crypto", {}))
        self.network_manager = NetworkHookManager(self.config.get("network", {}))
        self.filesystem_manager = FileSystemHookManager(self.config.get("filesystem", {}))
        self.permission_manager = PermissionHookManager(self.config.get("permission", {}))

        # 会话管理
        self.active_sessions: Dict[str, AnalysisSession] = {}
        self.session_counter = 0

        # 事件处理
        self.event_queue = asyncio.Queue()
        self.event_processors: List[Callable] = []
        self.event_filters: Dict[str, Callable] = {}
        self.unified_events: List[UnifiedEvent] = []

        # 实时通信
        self.websocket_clients: Set[Any] = set()
        self.realtime_enabled = self.config.get("realtime", True)

        # 性能优化
        self.executor = ThreadPoolExecutor(max_workers=self.config.get("max_workers", 4))
        self.batch_size = self.config.get("batch_size", 10)
        self.batch_timeout = self.config.get("batch_timeout", 1.0)

        # 脚本管理
        self.loaded_scripts: Dict[str, Dict[str, Any]] = {}
        self.script_cache: Dict[str, str] = {}
        self.hot_reload_enabled = self.config.get("hot_reload", True)

        # 统计信息
        self.performance_stats = {
            "total_events": 0,
            "events_per_second": 0.0,
            "processing_latency": 0.0,
            "websocket_clients": 0,
            "active_sessions": 0,
            "script_reload_count": 0,
        }

        # 初始化状态
        self.is_initialized = False
        self._shutdown_event = asyncio.Event()

        # 设置Hook管理器回调
        self._setup_hook_callbacks()

        logger.info("增强Frida管理器初始化完成")

    def _setup_hook_callbacks(self) -> None:
        """设置Hook管理器回调"""
        # Crypto Hook回调
        self.crypto_manager.add_operation_callback(lambda op: self._handle_crypto_event(op))
        self.crypto_manager.add_vulnerability_callback(
            lambda op: self._handle_crypto_vulnerability(op)
        )

        # Network Hook回调
        self.network_manager.add_request_callback(lambda req: self._handle_network_event(req))
        self.network_manager.add_vulnerability_callback(
            lambda req: self._handle_network_vulnerability(req)
        )

        # Filesystem Hook回调
        self.filesystem_manager.add_event_callback(
            lambda event: self._handle_filesystem_event(event)
        )
        self.filesystem_manager.add_vulnerability_callback(
            lambda event: self._handle_filesystem_vulnerability(event)
        )

        # Permission Hook回调
        self.permission_manager.add_event_callback(
            lambda event: self._handle_permission_event(event)
        )
        self.permission_manager.add_vulnerability_callback(
            lambda event: self._handle_permission_vulnerability(event)
        )

    async def initialize(self) -> bool:
        """初始化管理器"""
        try:
            if self.is_initialized:
                return True

            # 初始化Frida管理器
            await self.frida_manager.initialize()

            # 启动事件处理任务
            asyncio.create_task(self._event_processing_loop())
            asyncio.create_task(self._performance_monitoring_loop())

            self.is_initialized = True
            logger.info("增强Frida管理器初始化成功")
            return True

        except Exception as e:
            logger.error(f"增强Frida管理器初始化失败: {e}")
            return False

    async def start_analysis_session(
        self,
        target_app: str,
        mode: AnalysisMode = AnalysisMode.COMPREHENSIVE,
        enabled_modules: Optional[List[str]] = None,
    ) -> str:
        """
        开始分析会话

        Args:
            target_app: 目标应用包名
            mode: 分析模式
            enabled_modules: 启用的模块列表

        Returns:
            会话ID
        """
        if not self.is_initialized:
            await self.initialize()

        # 生成会话ID
        self.session_counter += 1
        session_id = f"enhanced_session_{self.session_counter}_{int(time.time())}"

        # 创建会话
        session = AnalysisSession(
            session_id=session_id,
            target_app=target_app,
            mode=mode,
            enabled_modules=enabled_modules or ["crypto", "network", "filesystem", "permission"],
        )

        try:
            # 创建Frida会话
            frida_session_id = await self.frida_manager.create_session(target_app)
            session.metadata["frida_session_id"] = frida_session_id

            # 加载Hook脚本
            await self._load_analysis_scripts(session_id, session.enabled_modules)

            # 注册会话
            self.active_sessions[session_id] = session

            # 更新统计
            self.performance_stats["active_sessions"] = len(self.active_sessions)

            logger.info(f"分析会话启动成功: {session_id}")
            return session_id

        except Exception as e:
            logger.error(f"启动分析会话失败: {e}")
            raise

    async def _load_analysis_scripts(self, session_id: str, enabled_modules: List[str]) -> None:
        """加载分析脚本"""
        scripts = {}

        # 生成各模块脚本
        if "crypto" in enabled_modules:
            crypto_script = self.crypto_manager.generate_crypto_hook_script()
            scripts["crypto"] = crypto_script

        if "network" in enabled_modules:
            network_script = self.network_manager.generate_network_hook_script()
            scripts["network"] = network_script

        if "filesystem" in enabled_modules:
            filesystem_script = self.filesystem_manager.generate_filesystem_hook_script()
            scripts["filesystem"] = filesystem_script

        if "permission" in enabled_modules:
            permission_script = self.permission_manager.generate_permission_hook_script()
            scripts["permission"] = permission_script

        # 合并脚本
        combined_script = self._combine_scripts(scripts)

        # 加载到Frida会话
        session = self.active_sessions[session_id]
        frida_session_id = session.metadata["frida_session_id"]

        script_id = await self.frida_manager.load_script(
            frida_session_id, combined_script, f"enhanced_analysis_{session_id}"
        )

        # 保存脚本信息
        self.loaded_scripts[session_id] = {
            "script_id": script_id,
            "modules": enabled_modules,
            "combined_script": combined_script,
            "individual_scripts": scripts,
            "load_time": datetime.now(),
        }

        logger.info(f"分析脚本加载完成: {session_id}")

    def _combine_scripts(self, scripts: Dict[str, str]) -> str:
        """合并多个Hook脚本"""
        combined_parts = [
            "// 增强Frida分析脚本",
            f"// 生成时间: {datetime.now().isoformat()}",
            f"// 包含模块: {', '.join(scripts.keys())}",
            "",
            "console.log('🚀 增强Frida分析脚本已加载');",
            "",
        ]

        # 添加各模块脚本
        for module_name, script_content in scripts.items():
            combined_parts.append(f"// ============= {module_name.upper()} MODULE =============")
            combined_parts.append(script_content)
            combined_parts.append("")

        # 添加统一事件处理
        combined_parts.append(self._get_unified_event_handler())

        combined_parts.append("console.log('✅ 所有分析模块已激活');")

        return "\n".join(combined_parts)

    def _get_unified_event_handler(self) -> str:
        """获取统一事件处理器"""
        return """
// ============= 统一事件处理器 =============

var unifiedEventHandler = {
    sessionId: "unified_session",
    eventCounter: 0,

    // 包装和发送事件
    wrapAndSend: function(eventType, module, data, analysis) {
        this.eventCounter++;

        var unifiedEvent = {
            event_id: "unified_" + this.eventCounter + "_" + Date.now(),
            event_type: eventType,
            module: module,
            priority: this.calculatePriority(data, analysis),
            timestamp: new Date().toISOString(),
            session_id: this.sessionId,
            data: data,
            analysis: analysis,
            risk_score: analysis.risk_score || 0,
            vulnerabilities: analysis.vulnerabilities || [],
            metadata: {
                counter: this.eventCounter,
                processing_time: Date.now()
            }
        };

        // 发送统一事件
        send({
            type: "unified_event",
            event: unifiedEvent
        });
    },

    // 计算事件优先级
    calculatePriority: function(data, analysis) {
        var riskScore = analysis.risk_score || 0;
        var vulnCount = (analysis.vulnerabilities || []).length;

        if (riskScore >= 8 || vulnCount >= 3) {
            return "critical";
        } else if (riskScore >= 6 || vulnCount >= 2) {
            return "high";
        } else if (riskScore >= 3 || vulnCount >= 1) {
            return "normal";
        } else {
            return "low";
        }
    }
};

// 重写原始的send函数来集成统一处理
var originalSend = send;
send = function(data) {
    // 检查是否为模块特定事件
    if (data.type === "crypto_operation") {
        unifiedEventHandler.wrapAndSend("crypto", "crypto_hooks", data.operation, data.analysis);
    } else if (data.type === "network_request") {
        unifiedEventHandler.wrapAndSend("network", "network_hooks", data.request, data.analysis);
    } else if (data.type === "filesystem_event") {
        unifiedEventHandler.wrapAndSend("filesystem", "filesystem_hooks", data.event, data.analysis);
    } else if (data.type === "permission_event") {
        unifiedEventHandler.wrapAndSend("permission", "permission_hooks", data.event, data.analysis);
    }

    // 同时发送原始事件
    originalSend(data);
};
        """

    async def reload_scripts(self, session_id: str, module: Optional[str] = None) -> bool:
        """
        热重载脚本

        Args:
            session_id: 会话ID
            module: 要重载的模块，None表示重载所有

        Returns:
            重载是否成功
        """
        if not self.hot_reload_enabled:
            logger.warning("脚本热重载功能未启用")
            return False

        if session_id not in self.active_sessions:
            logger.error(f"会话不存在: {session_id}")
            return False

        try:
            session = self.active_sessions[session_id]

            # 确定要重载的模块
            if module:
                modules_to_reload = [module] if module in session.enabled_modules else []
            else:
                modules_to_reload = session.enabled_modules

            if not modules_to_reload:
                logger.warning(f"没有需要重载的模块: {session_id}")
                return False

            # 重新生成脚本
            await self._load_analysis_scripts(session_id, modules_to_reload)

            # 更新统计
            self.performance_stats["script_reload_count"] += 1

            logger.info(f"脚本重载成功: {session_id}, 模块: {modules_to_reload}")
            return True

        except Exception as e:
            logger.error(f"脚本重载失败: {e}")
            return False

    def _handle_crypto_event(self, operation: Any) -> None:
        """处理加密事件"""
        try:
            event_data = {"event_type": "crypto", "module": "crypto_hooks", "operation": operation}
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理加密事件失败: {e}")

    def _handle_crypto_vulnerability(self, operation: Any) -> None:
        """处理加密漏洞"""
        try:
            event_data = {
                "event_type": "crypto_vulnerability",
                "module": "crypto_hooks",
                "operation": operation,
                "priority": EventPriority.HIGH,
            }
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理加密漏洞失败: {e}")

    def _handle_network_event(self, request: Any) -> None:
        """处理网络事件"""
        try:
            event_data = {"event_type": "network", "module": "network_hooks", "request": request}
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理网络事件失败: {e}")

    def _handle_network_vulnerability(self, request: Any) -> None:
        """处理网络漏洞"""
        try:
            event_data = {
                "event_type": "network_vulnerability",
                "module": "network_hooks",
                "request": request,
                "priority": EventPriority.HIGH,
            }
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理网络漏洞失败: {e}")

    def _handle_filesystem_event(self, event: Any) -> None:
        """处理文件系统事件"""
        try:
            event_data = {"event_type": "filesystem", "module": "filesystem_hooks", "event": event}
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理文件系统事件失败: {e}")

    def _handle_filesystem_vulnerability(self, event: Any) -> None:
        """处理文件系统漏洞"""
        try:
            event_data = {
                "event_type": "filesystem_vulnerability",
                "module": "filesystem_hooks",
                "event": event,
                "priority": EventPriority.HIGH,
            }
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理文件系统漏洞失败: {e}")

    def _handle_permission_event(self, event: Any) -> None:
        """处理权限事件"""
        try:
            event_data = {"event_type": "permission", "module": "permission_hooks", "event": event}
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理权限事件失败: {e}")

    def _handle_permission_vulnerability(self, event: Any) -> None:
        """处理权限漏洞"""
        try:
            event_data = {
                "event_type": "permission_vulnerability",
                "module": "permission_hooks",
                "event": event,
                "priority": EventPriority.HIGH,
            }
            asyncio.create_task(self.event_queue.put(event_data))
        except Exception as e:
            logger.error(f"处理权限漏洞失败: {e}")

    async def _event_processing_loop(self) -> None:
        """事件处理循环"""
        event_batch = []
        last_batch_time = time.time()

        while not self._shutdown_event.is_set():
            try:
                # 尝试获取事件（带超时）
                try:
                    event_data = await asyncio.wait_for(
                        self.event_queue.get(), timeout=self.batch_timeout
                    )
                    event_batch.append(event_data)
                except TimeoutError:
                    pass

                # 检查是否需要处理批次
                current_time = time.time()
                should_process = len(event_batch) >= self.batch_size or (
                    event_batch and (current_time - last_batch_time) >= self.batch_timeout
                )

                if should_process and event_batch:
                    await self._process_event_batch(event_batch)
                    event_batch.clear()
                    last_batch_time = current_time

                # 更新性能统计
                self.performance_stats["total_events"] += len(event_batch) if should_process else 0

            except Exception as e:
                logger.error(f"事件处理循环出错: {e}")
                await asyncio.sleep(1.0)

    async def _process_event_batch(self, event_batch: List[Dict[str, Any]]) -> None:
        """处理事件批次"""
        try:
            # 并发处理事件
            tasks = []
            for event_data in event_batch:
                task = asyncio.create_task(self._process_single_event(event_data))
                tasks.append(task)

            # 等待所有事件处理完成
            await asyncio.gather(*tasks, return_exceptions=True)

        except Exception as e:
            logger.error(f"批次事件处理失败: {e}")

    async def _process_single_event(self, event_data: Dict[str, Any]) -> None:
        """处理单个事件"""
        try:
            # 创建统一事件
            unified_event = self._create_unified_event(event_data)

            # 应用事件过滤器
            if not self._apply_event_filters(unified_event):
                return

            # 存储事件
            self.unified_events.append(unified_event)

            # 更新会话统计
            self._update_session_stats(unified_event)

            # 调用事件处理器
            for processor in self.event_processors:
                try:
                    await processor(unified_event)
                except Exception as e:
                    logger.error(f"事件处理器执行失败: {e}")

            # 实时推送
            if self.realtime_enabled:
                await self._push_realtime_event(unified_event)

        except Exception as e:
            logger.error(f"单个事件处理失败: {e}")

    def _create_unified_event(self, event_data: Dict[str, Any]) -> UnifiedEvent:
        """创建统一事件"""
        event_id = f"unified_{int(time.time())}_{len(self.unified_events)}"

        # 确定优先级
        priority = event_data.get("priority", EventPriority.NORMAL)

        # 提取风险评分和漏洞
        risk_score = 0.0
        vulnerabilities = []

        if "operation" in event_data:
            risk_score = getattr(event_data["operation"], "risk_score", 0.0)
            vulnerabilities = [
                v.value for v in getattr(event_data["operation"], "vulnerabilities", [])
            ]
        elif "request" in event_data:
            risk_score = getattr(event_data["request"], "risk_score", 0.0)
            vulnerabilities = [
                v.value for v in getattr(event_data["request"], "vulnerabilities", [])
            ]
        elif "event" in event_data:
            risk_score = getattr(event_data["event"], "risk_score", 0.0)
            vulnerabilities = [v.value for v in getattr(event_data["event"], "vulnerabilities", [])]

        return UnifiedEvent(
            event_id=event_id,
            event_type=event_data["event_type"],
            module=event_data["module"],
            priority=priority,
            timestamp=datetime.now(),
            session_id="default",  # 实际应从事件数据中获取
            data=event_data,
            analysis={},
            risk_score=risk_score,
            vulnerabilities=vulnerabilities,
        )

    def _apply_event_filters(self, event: UnifiedEvent) -> bool:
        """应用事件过滤器"""
        for filter_name, filter_func in self.event_filters.items():
            try:
                if not filter_func(event):
                    return False
            except Exception as e:
                logger.error(f"事件过滤器 {filter_name} 执行失败: {e}")

        return True

    def _update_session_stats(self, event: UnifiedEvent) -> None:
        """更新会话统计"""
        session_id = event.session_id
        if session_id in self.active_sessions:
            session = self.active_sessions[session_id]
            session.total_events += 1

            # 更新安全评分
            if event.risk_score > 7.0:
                session.security_score = max(0, session.security_score - 2.0)
            elif event.risk_score > 4.0:
                session.security_score = max(0, session.security_score - 1.0)

            # 更新安全级别
            if session.security_score < 40:
                session.security_level = SecurityLevel.CRITICAL
            elif session.security_score < 60:
                session.security_level = SecurityLevel.DANGEROUS
            elif session.security_score < 80:
                session.security_level = SecurityLevel.WARNING
            else:
                session.security_level = SecurityLevel.SECURE

    async def _push_realtime_event(self, event: UnifiedEvent) -> None:
        """推送实时事件"""
        if not self.websocket_clients:
            return

        try:
            event_json = {
                "type": "realtime_event",
                "event_id": event.event_id,
                "event_type": event.event_type,
                "module": event.module,
                "priority": event.priority.name,
                "timestamp": event.timestamp.isoformat(),
                "risk_score": event.risk_score,
                "vulnerabilities": event.vulnerabilities,
                "summary": self._generate_event_summary(event),
            }

            # 发送给所有WebSocket客户端
            disconnected_clients = []
            for client in self.websocket_clients:
                try:
                    await client.send(json.dumps(event_json))
                except Exception:
                    disconnected_clients.append(client)

            # 清理断开的客户端
            for client in disconnected_clients:
                self.websocket_clients.discard(client)

            # 更新统计
            self.performance_stats["websocket_clients"] = len(self.websocket_clients)

        except Exception as e:
            logger.error(f"推送实时事件失败: {e}")

    def _generate_event_summary(self, event: UnifiedEvent) -> str:
        """生成事件摘要"""
        if event.event_type == "crypto":
            return f"加密操作: {event.data.get('operation', {}).operation_type if 'operation' in event.data else '未知'}"
        if event.event_type == "network":
            return f"网络请求: {event.data.get('request', {}).method.value if 'request' in event.data else '未知'}"
        if event.event_type == "filesystem":
            return f"文件操作: {event.data.get('event', {}).operation.value if 'event' in event.data else '未知'}"
        if event.event_type == "permission":
            return f"权限使用: {event.data.get('event', {}).permission_name if 'event' in event.data else '未知'}"
        return f"{event.event_type}事件"

    async def _performance_monitoring_loop(self) -> None:
        """性能监控循环"""
        last_event_count = 0
        last_time = time.time()

        while not self._shutdown_event.is_set():
            try:
                await asyncio.sleep(10.0)  # 每10秒更新一次

                current_time = time.time()
                current_event_count = self.performance_stats["total_events"]

                # 计算事件处理速率
                time_diff = current_time - last_time
                event_diff = current_event_count - last_event_count

                if time_diff > 0:
                    self.performance_stats["events_per_second"] = event_diff / time_diff

                last_event_count = current_event_count
                last_time = current_time

                # 更新其他统计
                self.performance_stats["active_sessions"] = len(self.active_sessions)
                self.performance_stats["websocket_clients"] = len(self.websocket_clients)

            except Exception as e:
                logger.error(f"性能监控循环出错: {e}")

    def add_websocket_client(self, client: Any) -> None:
        """添加WebSocket客户端"""
        self.websocket_clients.add(client)
        self.performance_stats["websocket_clients"] = len(self.websocket_clients)
        logger.info(f"WebSocket客户端已连接，当前连接数: {len(self.websocket_clients)}")

    def remove_websocket_client(self, client: Any) -> None:
        """移除WebSocket客户端"""
        self.websocket_clients.discard(client)
        self.performance_stats["websocket_clients"] = len(self.websocket_clients)
        logger.info(f"WebSocket客户端已断开，当前连接数: {len(self.websocket_clients)}")

    def add_event_processor(self, processor: Callable) -> None:
        """添加事件处理器"""
        self.event_processors.append(processor)

    def add_event_filter(self, name: str, filter_func: Callable) -> None:
        """添加事件过滤器"""
        self.event_filters[name] = filter_func

    def get_comprehensive_analysis_report(self) -> Dict[str, Any]:
        """获取综合分析报告"""
        # 获取各模块报告
        crypto_report = self.crypto_manager.get_crypto_analysis_report()
        network_report = self.network_manager.get_network_analysis_report()
        filesystem_report = self.filesystem_manager.get_filesystem_analysis_report()
        permission_report = self.permission_manager.get_permission_analysis_report()

        # 计算整体评分
        module_scores = [
            crypto_report.get("summary", {}).get("security_score", 100),
            network_report.get("summary", {}).get("security_score", 100),
            filesystem_report.get("summary", {}).get("security_score", 100),
            permission_report.get("summary", {}).get("security_score", 100),
        ]

        overall_score = sum(module_scores) / len(module_scores)

        # 统计事件分布
        event_distribution = defaultdict(int)
        vulnerability_distribution = defaultdict(int)

        for event in self.unified_events:
            event_distribution[event.event_type] += 1
            for vuln in event.vulnerabilities:
                vulnerability_distribution[vuln] += 1

        return {
            "metadata": {
                "generation_time": datetime.now().isoformat(),
                "total_events": len(self.unified_events),
                "active_sessions": len(self.active_sessions),
                "analysis_duration": "未知",  # 需要从会话计算
            },
            "overall_assessment": {
                "security_score": round(overall_score, 1),
                "risk_level": self._get_overall_risk_level(overall_score),
                "total_vulnerabilities": sum(vulnerability_distribution.values()),
                "critical_issues": sum(
                    1 for event in self.unified_events if event.priority == EventPriority.CRITICAL
                ),
            },
            "module_reports": {
                "crypto": crypto_report,
                "network": network_report,
                "filesystem": filesystem_report,
                "permission": permission_report,
            },
            "event_distribution": dict(event_distribution),
            "vulnerability_distribution": dict(vulnerability_distribution),
            "performance_stats": self.performance_stats.copy(),
            "recommendations": self._generate_comprehensive_recommendations(),
            "compliance_summary": self._generate_compliance_summary(),
        }

    def _get_overall_risk_level(self, score: float) -> str:
        """获取整体风险等级"""
        if score >= 80:
            return "低风险"
        if score >= 60:
            return "中风险"
        if score >= 40:
            return "高风险"
        return "极高风险"

    def _generate_comprehensive_recommendations(self) -> List[str]:
        """生成综合安全建议"""
        recommendations = [
            "实施全面的安全监控和审计机制",
            "定期更新和审查安全配置",
            "对高风险操作实施额外的安全控制",
            "建立完善的事件响应和处理流程",
            "加强用户教育和安全意识培训",
            "实施持续的安全评估和改进",
        ]

        # 基于发现的漏洞添加特定建议
        vulnerability_counts = defaultdict(int)
        for event in self.unified_events:
            for vuln in event.vulnerabilities:
                vulnerability_counts[vuln] += 1

        if vulnerability_counts.get("weak_algorithm", 0) > 0:
            recommendations.append("升级到强加密算法和安全配置")

        if vulnerability_counts.get("unencrypted_data", 0) > 0:
            recommendations.append("确保所有敏感数据传输都使用加密")

        if vulnerability_counts.get("sensitive_data_leak", 0) > 0:
            recommendations.append("加强敏感数据保护和访问控制")

        return recommendations

    def _generate_compliance_summary(self) -> Dict[str, Any]:
        """生成合规性摘要"""
        return {
            "privacy_compliance": {
                "gdpr_issues": 0,  # 需要根据实际事件计算
                "ccpa_issues": 0,
                "data_minimization": "需要评估",
            },
            "security_standards": {
                "owasp_compliance": "部分符合",
                "nist_compliance": "需要评估",
                "iso27001_alignment": "需要评估",
            },
            "mobile_specific": {
                "masvs_compliance": "需要详细评估",
                "store_policy_compliance": "需要检查",
            },
        }

    async def stop_analysis_session(self, session_id: str) -> bool:
        """停止分析会话"""
        if session_id not in self.active_sessions:
            logger.error(f"会话不存在: {session_id}")
            return False

        try:
            session = self.active_sessions[session_id]

            # 关闭Frida会话
            frida_session_id = session.metadata.get("frida_session_id")
            if frida_session_id:
                await self.frida_manager.close_session(frida_session_id)

            # 更新会话状态
            session.end_time = datetime.now()
            session.status = "completed"

            # 移除活跃会话
            del self.active_sessions[session_id]

            # 清理脚本
            if session_id in self.loaded_scripts:
                del self.loaded_scripts[session_id]

            # 更新统计
            self.performance_stats["active_sessions"] = len(self.active_sessions)

            logger.info(f"分析会话已停止: {session_id}")
            return True

        except Exception as e:
            logger.error(f"停止分析会话失败: {e}")
            return False

    async def shutdown(self) -> None:
        """关闭管理器"""
        logger.info("关闭增强Frida管理器...")

        # 设置关闭标志
        self._shutdown_event.set()

        # 停止所有活跃会话
        session_ids = list(self.active_sessions.keys())
        for session_id in session_ids:
            await self.stop_analysis_session(session_id)

        # 关闭Frida管理器
        await self.frida_manager.shutdown()

        # 关闭线程池
        self.executor.shutdown(wait=True)

        # 清理资源
        self.websocket_clients.clear()
        self.unified_events.clear()
        self.loaded_scripts.clear()

        logger.info("增强Frida管理器已关闭")

    def get_manager_status(self) -> Dict[str, Any]:
        """获取管理器状态"""
        return {
            "is_initialized": self.is_initialized,
            "active_sessions": len(self.active_sessions),
            "total_events": len(self.unified_events),
            "websocket_clients": len(self.websocket_clients),
            "loaded_scripts": len(self.loaded_scripts),
            "performance_stats": self.performance_stats.copy(),
            "frida_status": self.frida_manager.get_manager_stats(),
        }
