#!/usr/bin/env python3
"""
级联故障恢复框架
提供统一的故障恢复、熔断、降级和健康检查机制
"""

import asyncio
import json
import logging
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class ServiceStatus(Enum):
    """服务状态枚举"""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


class FailureType(Enum):
    """故障类型枚举"""

    TIMEOUT = "timeout"
    CONNECTION_ERROR = "connection_error"
    SERVICE_ERROR = "service_error"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    DEPENDENCY_FAILURE = "dependency_failure"
    UNKNOWN = "unknown"


@dataclass
class ServiceDependency:
    """服务依赖定义"""

    name: str
    critical: bool = True
    health_check_url: Optional[str] = None
    timeout: float = 5.0
    fallback_service: Optional[str] = None


@dataclass
class ServiceHealth:
    """服务健康状态"""

    service_name: str
    status: ServiceStatus
    last_check: datetime
    error_count: int = 0
    success_count: int = 0
    response_time: float = 0.0
    error_rate: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FailureEvent:
    """故障事件"""

    service_name: str
    failure_type: FailureType
    timestamp: datetime
    error_message: str
    cascaded_from: Optional[str] = None
    recovery_action: Optional[str] = None


class CascadeFailureRecovery:
    """级联故障恢复管理器"""

    def __init__(
        self,
        service_name: str,
        dependencies: List[ServiceDependency] = None,
        health_check_interval: float = 30.0,
        failure_threshold: int = 3,
        recovery_timeout: float = 60.0,
        enable_auto_recovery: bool = True,
    ):
        """
        初始化级联故障恢复管理器

        Args:
            service_name: 当前服务名称
            dependencies: 服务依赖列表
            health_check_interval: 健康检查间隔（秒）
            failure_threshold: 故障阈值
            recovery_timeout: 恢复超时时间（秒）
            enable_auto_recovery: 是否启用自动恢复
        """
        self.service_name = service_name
        self.dependencies = dependencies or []
        self.health_check_interval = health_check_interval
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.enable_auto_recovery = enable_auto_recovery

        # 服务健康状态
        self.service_health: Dict[str, ServiceHealth] = {}
        self.failure_events: deque = deque(maxlen=1000)

        # 熔断器状态
        self.circuit_breakers: Dict[str, Dict[str, Any]] = {}
        self.circuit_breaker_lock = threading.Lock()

        # 降级策略
        self.fallback_handlers: Dict[str, Callable] = {}

        # 健康检查任务
        self.health_check_task: Optional[asyncio.Task] = None
        self.is_running = False

        # 级联故障检测
        self.cascade_detection_window = timedelta(seconds=30)
        self.cascade_threshold = 0.5  # 50%的依赖故障触发级联

        # 恢复策略
        self.recovery_strategies: Dict[FailureType, Callable] = {
            FailureType.TIMEOUT: self._recover_from_timeout,
            FailureType.CONNECTION_ERROR: self._recover_from_connection_error,
            FailureType.SERVICE_ERROR: self._recover_from_service_error,
            FailureType.RESOURCE_EXHAUSTED: self._recover_from_resource_exhausted,
            FailureType.DEPENDENCY_FAILURE: self._recover_from_dependency_failure,
        }

        # 监控指标
        self.metrics = {
            "total_failures": 0,
            "total_recoveries": 0,
            "cascade_events": 0,
            "current_unhealthy_services": 0,
            "avg_recovery_time": 0.0,
        }

        self._initialize_services()
        logger.info(f"级联故障恢复管理器初始化完成: {service_name}")

    def _initialize_services(self) -> None:
        """初始化服务健康状态"""
        # 初始化自身服务
        self.service_health[self.service_name] = ServiceHealth(
            service_name=self.service_name, status=ServiceStatus.HEALTHY, last_check=datetime.now()
        )

        # 初始化依赖服务
        for dep in self.dependencies:
            self.service_health[dep.name] = ServiceHealth(
                service_name=dep.name, status=ServiceStatus.UNKNOWN, last_check=datetime.now()
            )

            # 初始化熔断器
            self._init_circuit_breaker(dep.name)

    def _init_circuit_breaker(self, service_name: str) -> None:
        """初始化服务的熔断器"""
        with self.circuit_breaker_lock:
            self.circuit_breakers[service_name] = {
                "state": "CLOSED",  # CLOSED, OPEN, HALF_OPEN
                "failure_count": 0,
                "last_failure_time": None,
                "last_success_time": None,
                "next_retry_time": None,
            }

    async def start(self) -> None:
        """启动故障恢复管理器"""
        if self.is_running:
            logger.warning("故障恢复管理器已在运行")
            return

        self.is_running = True
        self.health_check_task = asyncio.create_task(self._health_check_loop())
        logger.info(f"故障恢复管理器已启动: {self.service_name}")

    async def stop(self) -> None:
        """停止故障恢复管理器"""
        self.is_running = False

        if self.health_check_task:
            self.health_check_task.cancel()
            try:
                await self.health_check_task
            except asyncio.CancelledError:
                pass

        logger.info(f"故障恢复管理器已停止: {self.service_name}")

    async def _health_check_loop(self) -> None:
        """健康检查循环"""
        while self.is_running:
            try:
                await self._check_all_services()
                await asyncio.sleep(self.health_check_interval)
            except Exception as e:
                logger.error(f"健康检查循环错误: {e}")
                await asyncio.sleep(5)

    async def _check_all_services(self) -> None:
        """检查所有服务健康状态"""
        tasks = []

        # 检查所有依赖服务
        for dep in self.dependencies:
            task = asyncio.create_task(self._check_service_health(dep))
            tasks.append(task)

        # 并发执行健康检查
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        # 检测级联故障
        self._detect_cascade_failure()

        # 更新指标
        self._update_metrics()

    async def _check_service_health(self, dependency: ServiceDependency) -> ServiceHealth:
        """检查单个服务健康状态"""
        start_time = time.time()
        health = self.service_health[dependency.name]

        try:
            if dependency.health_check_url:
                # 执行HTTP健康检查
                import aiohttp

                async with aiohttp.ClientSession() as session:
                    async with session.get(
                        dependency.health_check_url,
                        timeout=aiohttp.ClientTimeout(total=dependency.timeout),
                    ) as response:
                        if response.status == 200:
                            health.status = ServiceStatus.HEALTHY
                            health.success_count += 1
                        else:
                            health.status = ServiceStatus.UNHEALTHY
                            health.error_count += 1
            else:
                # 使用自定义健康检查逻辑
                # 这里可以根据实际需求实现
                health.status = ServiceStatus.HEALTHY
                health.success_count += 1

            # 更新熔断器状态
            self._update_circuit_breaker(dependency.name, success=True)

        except TimeoutError:
            health.status = ServiceStatus.UNHEALTHY
            health.error_count += 1
            self._record_failure(dependency.name, FailureType.TIMEOUT, "Health check timeout")
            self._update_circuit_breaker(dependency.name, success=False)

        except Exception as e:
            health.status = ServiceStatus.UNHEALTHY
            health.error_count += 1
            self._record_failure(dependency.name, FailureType.CONNECTION_ERROR, str(e))
            self._update_circuit_breaker(dependency.name, success=False)

        # 更新健康状态
        health.last_check = datetime.now()
        health.response_time = time.time() - start_time

        # 计算错误率
        total_checks = health.success_count + health.error_count
        if total_checks > 0:
            health.error_rate = health.error_count / total_checks

        # 判断是否降级
        if health.error_rate > 0.5 and health.error_count > self.failure_threshold:
            health.status = ServiceStatus.DEGRADED

        return health

    def _update_circuit_breaker(self, service_name: str, success: bool) -> None:
        """更新熔断器状态"""
        with self.circuit_breaker_lock:
            cb = self.circuit_breakers.get(service_name)
            if not cb:
                return

            current_time = datetime.now()

            if success:
                cb["failure_count"] = 0
                cb["last_success_time"] = current_time

                # 如果处于半开状态且成功，则关闭熔断器
                if cb["state"] == "HALF_OPEN":
                    cb["state"] = "CLOSED"
                    logger.info(f"熔断器关闭: {service_name}")
            else:
                cb["failure_count"] += 1
                cb["last_failure_time"] = current_time

                # 检查是否需要打开熔断器
                if cb["state"] == "CLOSED" and cb["failure_count"] >= self.failure_threshold:
                    cb["state"] = "OPEN"
                    cb["next_retry_time"] = current_time + timedelta(seconds=self.recovery_timeout)
                    logger.warning(f"熔断器打开: {service_name}")

                    # 触发降级
                    self._trigger_fallback(service_name)

                # 如果处于半开状态且失败，则重新打开
                elif cb["state"] == "HALF_OPEN":
                    cb["state"] = "OPEN"
                    cb["next_retry_time"] = current_time + timedelta(seconds=self.recovery_timeout)
                    logger.warning(f"熔断器重新打开: {service_name}")

            # 检查是否可以进入半开状态
            if (
                cb["state"] == "OPEN"
                and cb["next_retry_time"]
                and current_time >= cb["next_retry_time"]
            ):
                cb["state"] = "HALF_OPEN"
                logger.info(f"熔断器进入半开状态: {service_name}")

    def is_circuit_open(self, service_name: str) -> bool:
        """检查熔断器是否打开"""
        with self.circuit_breaker_lock:
            cb = self.circuit_breakers.get(service_name)
            if not cb:
                return False

            # 检查是否可以进入半开状态
            if (
                cb["state"] == "OPEN"
                and cb["next_retry_time"]
                and datetime.now() >= cb["next_retry_time"]
            ):
                cb["state"] = "HALF_OPEN"

            return cb["state"] == "OPEN"

    def _detect_cascade_failure(self) -> None:
        """检测级联故障"""
        unhealthy_services = []
        critical_failures = []

        for dep in self.dependencies:
            health = self.service_health.get(dep.name)
            if health and health.status in [ServiceStatus.UNHEALTHY, ServiceStatus.DEGRADED]:
                unhealthy_services.append(dep.name)
                if dep.critical:
                    critical_failures.append(dep.name)

        # 计算故障比例
        if self.dependencies:
            failure_ratio = len(unhealthy_services) / len(self.dependencies)

            # 检测级联故障
            if failure_ratio >= self.cascade_threshold or critical_failures:
                self._handle_cascade_failure(unhealthy_services, critical_failures)

    def _handle_cascade_failure(
        self, unhealthy_services: List[str], critical_failures: List[str]
    ) -> None:
        """处理级联故障"""
        logger.error(
            f"检测到级联故障! 不健康服务: {unhealthy_services}, 关键故障: {critical_failures}"
        )

        # 记录级联故障事件
        event = FailureEvent(
            service_name=self.service_name,
            failure_type=FailureType.DEPENDENCY_FAILURE,
            timestamp=datetime.now(),
            error_message=f"级联故障: {', '.join(unhealthy_services)}",
            cascaded_from=", ".join(critical_failures) if critical_failures else None,
        )
        self.failure_events.append(event)
        self.metrics["cascade_events"] += 1

        # 触发恢复策略
        if self.enable_auto_recovery:
            asyncio.create_task(
                self._execute_recovery_strategy(FailureType.DEPENDENCY_FAILURE, event)
            )

        # 更新自身服务状态
        self.service_health[self.service_name].status = ServiceStatus.DEGRADED

    def _record_failure(
        self, service_name: str, failure_type: FailureType, error_message: str
    ) -> None:
        """记录故障事件"""
        event = FailureEvent(
            service_name=service_name,
            failure_type=failure_type,
            timestamp=datetime.now(),
            error_message=error_message,
        )
        self.failure_events.append(event)
        self.metrics["total_failures"] += 1

        logger.error(f"故障记录: {service_name} - {failure_type.value} - {error_message}")

    def _trigger_fallback(self, service_name: str) -> None:
        """触发降级策略"""
        # 查找降级服务
        for dep in self.dependencies:
            if dep.name == service_name and dep.fallback_service:
                logger.info(f"触发降级: {service_name} -> {dep.fallback_service}")

                # 执行降级处理器
                handler = self.fallback_handlers.get(service_name)
                if handler:
                    try:
                        handler(service_name, dep.fallback_service)
                    except Exception as e:
                        logger.error(f"降级处理器执行失败: {e}")

                break

    async def _execute_recovery_strategy(
        self, failure_type: FailureType, event: FailureEvent
    ) -> None:
        """执行恢复策略"""
        strategy = self.recovery_strategies.get(failure_type)
        if not strategy:
            logger.warning(f"未找到故障类型 {failure_type.value} 的恢复策略")
            return

        try:
            start_time = time.time()
            await strategy(event)
            recovery_time = time.time() - start_time

            # 更新恢复指标
            self.metrics["total_recoveries"] += 1
            self.metrics["avg_recovery_time"] = (
                self.metrics["avg_recovery_time"] * (self.metrics["total_recoveries"] - 1)
                + recovery_time
            ) / self.metrics["total_recoveries"]

            logger.info(f"恢复策略执行成功: {failure_type.value}, 耗时: {recovery_time:.2f}秒")

        except Exception as e:
            logger.error(f"恢复策略执行失败: {failure_type.value} - {e}")

    async def _recover_from_timeout(self, event: FailureEvent) -> None:
        """从超时故障恢复"""
        logger.info(f"执行超时恢复策略: {event.service_name}")

        # 增加超时时间
        for dep in self.dependencies:
            if dep.name == event.service_name:
                dep.timeout *= 1.5
                logger.info(f"增加服务 {dep.name} 的超时时间至 {dep.timeout}秒")
                break

        # 等待一段时间后重试
        await asyncio.sleep(5)

    async def _recover_from_connection_error(self, event: FailureEvent) -> None:
        """从连接错误恢复"""
        logger.info(f"执行连接错误恢复策略: {event.service_name}")

        # 清理连接池
        # 这里可以调用实际的连接池清理逻辑

        # 指数退避重试
        retry_delay = 1
        for i in range(3):
            await asyncio.sleep(retry_delay)

            # 尝试重新连接
            dep = next((d for d in self.dependencies if d.name == event.service_name), None)
            if dep:
                health = await self._check_service_health(dep)
                if health.status == ServiceStatus.HEALTHY:
                    logger.info(f"服务 {event.service_name} 已恢复")
                    return

            retry_delay *= 2

    async def _recover_from_service_error(self, event: FailureEvent) -> None:
        """从服务错误恢复"""
        logger.info(f"执行服务错误恢复策略: {event.service_name}")

        # 触发服务重启或重新加载
        # 这里可以调用实际的服务管理逻辑

        await asyncio.sleep(10)

    async def _recover_from_resource_exhausted(self, event: FailureEvent) -> None:
        """从资源耗尽恢复"""
        logger.info(f"执行资源耗尽恢复策略: {event.service_name}")

        # 触发资源清理
        # 这里可以调用实际的资源管理逻辑

        # 减少负载
        logger.info("降低系统负载，等待资源恢复")
        await asyncio.sleep(30)

    async def _recover_from_dependency_failure(self, event: FailureEvent) -> None:
        """从依赖故障恢复"""
        logger.info(f"执行依赖故障恢复策略: {event.service_name}")

        # 启用所有降级服务
        for dep in self.dependencies:
            if dep.fallback_service:
                self._trigger_fallback(dep.name)

        # 等待依赖恢复
        await asyncio.sleep(self.recovery_timeout)

    def _update_metrics(self) -> None:
        """更新监控指标"""
        unhealthy_count = sum(
            1
            for health in self.service_health.values()
            if health.status in [ServiceStatus.UNHEALTHY, ServiceStatus.DEGRADED]
        )
        self.metrics["current_unhealthy_services"] = unhealthy_count

    def register_fallback_handler(self, service_name: str, handler: Callable) -> None:
        """注册降级处理器"""
        self.fallback_handlers[service_name] = handler
        logger.info(f"注册降级处理器: {service_name}")

    @asynccontextmanager
    async def protected_call(self, service_name: str, fallback: Optional[Callable] = None) -> None:
        """
        受保护的服务调用

        Args:
            service_name: 服务名称
            fallback: 降级函数

        Usage:
            async with recovery.protected_call("api_service", fallback=lambda: "default"):
                result = await call_api_service()
        """
        # 检查熔断器状态
        if self.is_circuit_open(service_name):
            logger.warning(f"服务 {service_name} 熔断器打开，执行降级")
            if fallback:
                yield fallback()
            else:
                raise Exception(f"Service {service_name} is unavailable")
            return

        try:
            # 记录调用开始
            start_time = time.time()
            yield

            # 调用成功，更新状态
            self._update_circuit_breaker(service_name, success=True)

        except Exception as e:
            # 记录故障
            failure_type = self._classify_failure(e)
            self._record_failure(service_name, failure_type, str(e))
            self._update_circuit_breaker(service_name, success=False)

            # 执行降级
            if fallback:
                logger.warning(f"服务 {service_name} 调用失败，执行降级")
                yield fallback()
            else:
                raise

    def _classify_failure(self, exception: Exception) -> FailureType:
        """分类故障类型"""
        error_str = str(exception).lower()

        if "timeout" in error_str:
            return FailureType.TIMEOUT
        if "connection" in error_str or "network" in error_str:
            return FailureType.CONNECTION_ERROR
        if "resource" in error_str or "memory" in error_str:
            return FailureType.RESOURCE_EXHAUSTED
        if "dependency" in error_str:
            return FailureType.DEPENDENCY_FAILURE
        return FailureType.SERVICE_ERROR

    def get_status_report(self) -> Dict[str, Any]:
        """获取状态报告"""
        report = {
            "service_name": self.service_name,
            "timestamp": datetime.now().isoformat(),
            "metrics": self.metrics,
            "service_health": {},
            "circuit_breakers": {},
            "recent_failures": [],
        }

        # 服务健康状态
        for name, health in self.service_health.items():
            report["service_health"][name] = {
                "status": health.status.value,
                "error_rate": f"{health.error_rate:.2%}",
                "response_time": f"{health.response_time:.3f}s",
                "last_check": health.last_check.isoformat(),
            }

        # 熔断器状态
        with self.circuit_breaker_lock:
            for name, cb in self.circuit_breakers.items():
                report["circuit_breakers"][name] = {
                    "state": cb["state"],
                    "failure_count": cb["failure_count"],
                }

        # 最近的故障
        recent_failures = list(self.failure_events)[-10:]
        for event in recent_failures:
            report["recent_failures"].append(
                {
                    "service": event.service_name,
                    "type": event.failure_type.value,
                    "time": event.timestamp.isoformat(),
                    "message": event.error_message,
                }
            )

        return report

    def save_report(self, filename: str = None) -> None:
        """保存状态报告"""
        if filename is None:
            filename = f"cascade_failure_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        report = self.get_status_report()

        try:
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            logger.info(f"状态报告已保存至: {filename}")
            return filename
        except Exception as e:
            logger.error(f"保存报告失败: {e}")
            return None


# 使用示例
async def example_usage() -> Any:
    """使用示例"""
    # 定义服务依赖
    dependencies = [
        ServiceDependency(
            name="database",
            critical=True,
            health_check_url="http://localhost:5432/health",
            timeout=5.0,
            fallback_service="cache",
        ),
        ServiceDependency(
            name="redis",
            critical=False,
            health_check_url="http://localhost:6379/health",
            timeout=3.0,
        ),
        ServiceDependency(
            name="ai_service",
            critical=True,
            health_check_url="http://localhost:8080/health",
            timeout=10.0,
            fallback_service="simple_analyzer",
        ),
    ]

    # 创建故障恢复管理器
    recovery = CascadeFailureRecovery(
        service_name="api_service",
        dependencies=dependencies,
        health_check_interval=10.0,
        failure_threshold=3,
        recovery_timeout=60.0,
        enable_auto_recovery=True,
    )

    # 注册降级处理器
    def database_fallback(service_name: str, fallback_service: str) -> None:
        logger.info(f"切换到缓存服务: {service_name} -> {fallback_service}")

    recovery.register_fallback_handler("database", database_fallback)

    # 启动故障恢复管理器
    await recovery.start()

    try:
        # 使用受保护的调用
        async def get_user_data(user_id: int) -> Any:
            # 模拟数据库调用
            return {"id": user_id, "name": "test_user"}

        # 带降级的服务调用
        async with recovery.protected_call(
            "database", fallback=lambda: {"id": 0, "name": "cached_user"}
        ):
            user_data = await get_user_data(123)
            print(f"用户数据: {user_data}")

        # 等待一段时间观察健康检查
        await asyncio.sleep(30)

        # 生成报告
        report = recovery.get_status_report()
        print(f"状态报告: {json.dumps(report, indent=2)}")

    finally:
        # 停止故障恢复管理器
        await recovery.stop()


if __name__ == "__main__":
    # 运行示例
    asyncio.run(example_usage())
