#!/usr/bin/env python3

"""
Innora_Revealer适配器注册系统
================================

统一的工具适配器注册和管理系统，支持Innora_Revealer的各种逆向工程工具适配器，
提供能力发现、实例管理和统一访问接口。
"""

import importlib
import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Type


logger = logging.getLogger(__name__)


class AdapterCapability(Enum):
    """适配器能力枚举"""

    STATIC_ANALYSIS = "static_analysis"
    DYNAMIC_ANALYSIS = "dynamic_analysis"
    SYMBOLIC_EXECUTION = "symbolic_execution"
    DECOMPILATION = "decompilation"
    SCRIPTING = "scripting"
    BINARY_ANALYSIS = "binary_analysis"
    CFG_ANALYSIS = "cfg_analysis"
    MEMORY_ACCESS = "memory_access"
    DEBUGGING = "debugging"
    DISASSEMBLY = "disassembly"
    FUZZING = "fuzzing"
    COVERAGE_ANALYSIS = "coverage_analysis"
    STRING_ANALYSIS = "string_analysis"
    CROSS_REFERENCE = "cross_reference"
    PATCH_GENERATION = "patch_generation"
    BINARY_COMPARISON = "binary_comparison"


class AdapterStatus(Enum):
    """适配器状态枚举"""

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    LOADING = "loading"
    ERROR = "error"
    DISABLED = "disabled"


@dataclass
class AdapterInfo:
    """适配器信息"""

    name: str
    adapter_class: Type
    capabilities: Set[AdapterCapability]
    description: str = ""
    version: str = "unknown"
    author: str = ""
    homepage: str = ""
    dependencies: List[str] = field(default_factory=list)
    status: AdapterStatus = AdapterStatus.AVAILABLE
    last_check: Optional[datetime] = None
    error_message: Optional[str] = None
    priority: int = 50  # 0-100, 较高数字表示更高优先级

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.last_check is None:
            self.last_check = datetime.now()


class AdapterRegistry:
    """统一适配器注册系统"""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls) -> Any:
        """单例模式"""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self) -> None:
        """初始化注册系统"""
        if hasattr(self, "_initialized"):
            return

        self._adapters: Dict[str, AdapterInfo] = {}
        self._instances: Dict[str, Any] = {}
        self._capability_map: Dict[AdapterCapability, Set[str]] = {}
        self._lock = threading.Lock()
        self._initialized = True

        # 初始化能力映射
        for capability in AdapterCapability:
            self._capability_map[capability] = set()

        logger.info("适配器注册系统初始化完成")

    def register_adapter(
        self,
        name: str,
        adapter_class: Type,
        capabilities: List[AdapterCapability],
        description: str = "",
        version: str = "unknown",
        author: str = "",
        homepage: str = "",
        dependencies: Optional[List[str]] = None,
        priority: int = 50,
    ) -> bool:
        """注册适配器

        Args:
            name: 适配器名称
            adapter_class: 适配器类
            capabilities: 适配器能力列表
            description: 适配器描述
            version: 版本信息
            author: 作者信息
            homepage: 主页地址
            dependencies: 依赖列表
            priority: 优先级 (0-100)

        Returns:
            是否注册成功
        """
        with self._lock:
            try:
                # 检查是否已经注册
                if name in self._adapters:
                    logger.warning(f"适配器 {name} 已经注册，将覆盖")

                # 检查适配器可用性
                status = self._check_adapter_availability(adapter_class)

                # 创建适配器信息
                adapter_info = AdapterInfo(
                    name=name,
                    adapter_class=adapter_class,
                    capabilities=set(capabilities),
                    description=description,
                    version=version,
                    author=author,
                    homepage=homepage,
                    dependencies=dependencies or [],
                    status=status,
                    priority=priority,
                )

                # 注册适配器
                self._adapters[name] = adapter_info

                # 更新能力映射
                for capability in capabilities:
                    self._capability_map[capability].add(name)

                logger.info(f"成功注册适配器: {name} (状态: {status.value})")
                return True

            except Exception as e:
                logger.error(f"注册适配器 {name} 失败: {e}")
                return False

    def _check_adapter_availability(self, adapter_class: Type) -> AdapterStatus:
        """检查适配器可用性

        Args:
            adapter_class: 适配器类

        Returns:
            适配器状态
        """
        try:
            # 检查是否有is_available静态方法
            if hasattr(adapter_class, "is_available"):
                if callable(adapter_class.is_available):
                    if adapter_class.is_available():
                        return AdapterStatus.AVAILABLE
                    return AdapterStatus.UNAVAILABLE

            # 如果没有is_available方法，假设可用
            return AdapterStatus.AVAILABLE

        except Exception as e:
            logger.warning(f"检查适配器可用性时出错: {e}")
            return AdapterStatus.ERROR

    def get_adapter(self, name: str, **kwargs: Any) -> Optional[Any]:
        """获取适配器实例

        Args:
            name: 适配器名称
            **kwargs: 适配器初始化参数

        Returns:
            适配器实例或None
        """
        with self._lock:
            try:
                if name not in self._adapters:
                    logger.error(f"未找到适配器: {name}")
                    return None

                adapter_info = self._adapters[name]

                # 检查状态
                if adapter_info.status not in [AdapterStatus.AVAILABLE]:
                    logger.warning(f"适配器 {name} 不可用 (状态: {adapter_info.status.value})")
                    return None

                # 检查是否已有实例（单例模式）
                instance_key = f"{name}_{id(kwargs) if kwargs else 'default'}"
                if instance_key not in self._instances:
                    try:
                        # 创建新实例
                        instance = adapter_info.adapter_class(**kwargs)
                        self._instances[instance_key] = instance
                        logger.debug(f"创建适配器实例: {name}")
                    except Exception as e:
                        logger.error(f"创建适配器 {name} 实例失败: {e}")
                        # 更新状态为错误
                        adapter_info.status = AdapterStatus.ERROR
                        adapter_info.error_message = str(e)
                        return None

                return self._instances[instance_key]

            except Exception as e:
                logger.error(f"获取适配器 {name} 失败: {e}")
                return None

    def get_adapters_by_capability(self, capability: AdapterCapability) -> List[str]:
        """根据能力获取适配器列表

        Args:
            capability: 所需能力

        Returns:
            具有该能力的适配器名称列表（按优先级排序）
        """
        with self._lock:
            adapter_names = self._capability_map.get(capability, set())

            # 过滤可用的适配器并按优先级排序
            available_adapters = []
            for name in adapter_names:
                adapter_info = self._adapters[name]
                if adapter_info.status == AdapterStatus.AVAILABLE:
                    available_adapters.append((name, adapter_info.priority))

            # 按优先级降序排序
            available_adapters.sort(key=lambda x: x[1], reverse=True)

            return [name for name, _ in available_adapters]

    def get_best_adapter_for_capability(self, capability: AdapterCapability) -> Optional[str]:
        """获取特定能力的最佳适配器

        Args:
            capability: 所需能力

        Returns:
            最佳适配器名称或None
        """
        adapters = self.get_adapters_by_capability(capability)
        return adapters[0] if adapters else None

    def get_available_adapters(self) -> List[str]:
        """获取所有可用适配器列表

        Returns:
            可用适配器名称列表
        """
        with self._lock:
            available = []
            for name, info in self._adapters.items():
                if info.status == AdapterStatus.AVAILABLE:
                    available.append(name)
            return sorted(available)

    def get_adapter_info(self, name: str) -> Optional[AdapterInfo]:
        """获取适配器详细信息

        Args:
            name: 适配器名称

        Returns:
            适配器信息或None
        """
        return self._adapters.get(name)

    def list_all_adapters(self) -> Dict[str, AdapterInfo]:
        """列出所有适配器信息

        Returns:
            所有适配器信息字典
        """
        with self._lock:
            return dict(self._adapters)

    def refresh_adapter_status(self, name: Optional[str] = None) -> Dict[str, AdapterStatus]:
        """刷新适配器状态

        Args:
            name: 特定适配器名称，None表示刷新所有

        Returns:
            适配器状态字典
        """
        with self._lock:
            results = {}

            adapters_to_check = [name] if name else list(self._adapters.keys())

            for adapter_name in adapters_to_check:
                if adapter_name not in self._adapters:
                    continue

                adapter_info = self._adapters[adapter_name]
                old_status = adapter_info.status

                try:
                    # 重新检查可用性
                    new_status = self._check_adapter_availability(adapter_info.adapter_class)
                    adapter_info.status = new_status
                    adapter_info.last_check = datetime.now()
                    adapter_info.error_message = None

                    if old_status != new_status:
                        logger.info(
                            f"适配器 {adapter_name} 状态变更: {old_status.value} -> {new_status.value}"
                        )

                    results[adapter_name] = new_status

                except Exception as e:
                    adapter_info.status = AdapterStatus.ERROR
                    adapter_info.error_message = str(e)
                    adapter_info.last_check = datetime.now()
                    results[adapter_name] = AdapterStatus.ERROR
                    logger.error(f"刷新适配器 {adapter_name} 状态失败: {e}")

            return results

    def unregister_adapter(self, name: str) -> bool:
        """取消注册适配器

        Args:
            name: 适配器名称

        Returns:
            是否成功取消注册
        """
        with self._lock:
            try:
                if name not in self._adapters:
                    logger.warning(f"适配器 {name} 未注册")
                    return False

                adapter_info = self._adapters[name]

                # 从能力映射中移除
                for capability in adapter_info.capabilities:
                    self._capability_map[capability].discard(name)

                # 移除实例
                instances_to_remove = [
                    key for key in self._instances.keys() if key.startswith(f"{name}_")
                ]
                for key in instances_to_remove:
                    instance = self._instances.pop(key)
                    # 如果实例有清理方法，调用它
                    if hasattr(instance, "close"):
                        try:
                            instance.close()
                        except Exception as e:
                            logger.warning(f"关闭适配器实例时出错: {e}")

                # 移除适配器信息
                del self._adapters[name]

                logger.info(f"成功取消注册适配器: {name}")
                return True

            except Exception as e:
                logger.error(f"取消注册适配器 {name} 失败: {e}")
                return False

    def get_capabilities_summary(self) -> Dict[str, List[str]]:
        """获取能力摘要

        Returns:
            能力到适配器列表的映射
        """
        with self._lock:
            summary = {}
            for capability, adapter_names in self._capability_map.items():
                available_adapters = [
                    name
                    for name in adapter_names
                    if self._adapters[name].status == AdapterStatus.AVAILABLE
                ]
                if available_adapters:
                    summary[capability.value] = sorted(available_adapters)
            return summary

    def clear_all(self) -> None:
        """清空所有注册的适配器"""
        with self._lock:
            # 关闭所有实例
            for instance in self._instances.values():
                if hasattr(instance, "close"):
                    try:
                        instance.close()
                    except Exception as e:
                        logger.warning(f"关闭适配器实例时出错: {e}")

            self._adapters.clear()
            self._instances.clear()

            # 重新初始化能力映射
            for capability in AdapterCapability:
                self._capability_map[capability] = set()

            logger.info("已清空所有适配器注册")

    def get_statistics(self) -> Dict[str, Any]:
        """获取注册统计信息

        Returns:
            统计信息字典
        """
        with self._lock:
            stats = {
                "total_adapters": len(self._adapters),
                "available_adapters": len(
                    [a for a in self._adapters.values() if a.status == AdapterStatus.AVAILABLE]
                ),
                "unavailable_adapters": len(
                    [a for a in self._adapters.values() if a.status == AdapterStatus.UNAVAILABLE]
                ),
                "error_adapters": len(
                    [a for a in self._adapters.values() if a.status == AdapterStatus.ERROR]
                ),
                "active_instances": len(self._instances),
                "capabilities_covered": len(
                    [c for c, adapters in self._capability_map.items() if adapters]
                ),
                "status_distribution": {},
            }

            # 状态分布
            for status in AdapterStatus:
                count = len([a for a in self._adapters.values() if a.status == status])
                stats["status_distribution"][status.value] = count

            return stats


# 全局注册表实例
registry = AdapterRegistry()


def register_revealer_adapters() -> Dict[str, bool]:
    """注册所有Innora_Revealer适配器

    Returns:
        注册结果字典
    """
    results = {}

    try:
        # 注册原生静态分析器适配器（最高优先级）
        try:
            from .native_static import NativeStaticAdapter

            success = registry.register_adapter(
                name="native_static",
                adapter_class=NativeStaticAdapter,
                capabilities=[
                    AdapterCapability.STATIC_ANALYSIS,
                    AdapterCapability.DECOMPILATION,
                    AdapterCapability.BINARY_ANALYSIS,
                    AdapterCapability.CFG_ANALYSIS,
                    AdapterCapability.DISASSEMBLY,
                    AdapterCapability.STRING_ANALYSIS,
                    AdapterCapability.CROSS_REFERENCE,
                    AdapterCapability.BINARY_COMPARISON,
                ],
                description="原生静态分析器，纯Python实现，完全替代Ghidra功能",
                version="1.0.0",
                author="Innora-Sentinel Team",
                homepage="https://github.com/innora/sentinel",
                dependencies=[],  # 零外部依赖
                priority=100,  # 最高优先级
            )
            results["native_static"] = success
            if success:
                logger.info("原生静态分析器适配器注册成功 - 完全替代Ghidra")
        except ImportError as e:
            logger.warning(f"原生静态分析器适配器导入失败: {e}")
            results["native_static"] = False

        # 注册Ghidra适配器（作为备选）
        try:
            from unireplatform.adapters.ghidra.adapter import GhidraAdapter

            success = registry.register_adapter(
                name="ghidra",
                adapter_class=GhidraAdapter,
                capabilities=[
                    AdapterCapability.STATIC_ANALYSIS,
                    AdapterCapability.DECOMPILATION,
                    AdapterCapability.SCRIPTING,
                    AdapterCapability.BINARY_ANALYSIS,
                    AdapterCapability.CFG_ANALYSIS,
                    AdapterCapability.DISASSEMBLY,
                    AdapterCapability.STRING_ANALYSIS,
                    AdapterCapability.CROSS_REFERENCE,
                    AdapterCapability.PATCH_GENERATION,
                    AdapterCapability.BINARY_COMPARISON,
                ],
                description="Ghidra反向工程平台适配器，提供静态分析和反编译功能",
                version="10.3+",
                author="NSA",
                homepage="https://ghidra-sre.org/",
                dependencies=["ghidra"],
                priority=85,  # 降低优先级，原生实现优先
            )
            results["ghidra"] = success
            if success:
                logger.info("Ghidra适配器注册成功（备选）")
        except ImportError as e:
            logger.warning(f"Ghidra适配器导入失败: {e}")
            results["ghidra"] = False

        # 注册Angr适配器
        try:
            from unireplatform.adapters.angr.adapter import AngrAdapter

            success = registry.register_adapter(
                name="angr",
                adapter_class=AngrAdapter,
                capabilities=[
                    AdapterCapability.STATIC_ANALYSIS,
                    AdapterCapability.SYMBOLIC_EXECUTION,
                    AdapterCapability.BINARY_ANALYSIS,
                    AdapterCapability.CFG_ANALYSIS,
                    AdapterCapability.STRING_ANALYSIS,
                    AdapterCapability.CROSS_REFERENCE,
                ],
                description="Angr符号执行引擎适配器，提供静态分析和符号执行功能",
                version="9.2+",
                author="UC Santa Barbara",
                homepage="https://angr.io/",
                dependencies=["angr", "claripy"],
                priority=85,
            )
            results["angr"] = success
            if success:
                logger.info("Angr适配器注册成功")
        except ImportError as e:
            logger.warning(f"Angr适配器导入失败: {e}")
            results["angr"] = False

        # 注册GDB适配器
        try:
            from unireplatform.adapters.gdb.adapter import GdbAdapter

            success = registry.register_adapter(
                name="gdb",
                adapter_class=GdbAdapter,
                capabilities=[
                    AdapterCapability.DYNAMIC_ANALYSIS,
                    AdapterCapability.DEBUGGING,
                    AdapterCapability.MEMORY_ACCESS,
                    AdapterCapability.DISASSEMBLY,
                ],
                description="GDB调试器适配器，提供动态分析和调试功能",
                version="7.0+",
                author="GNU Project",
                homepage="https://www.gnu.org/software/gdb/",
                dependencies=["gdb"],
                priority=80,
            )
            results["gdb"] = success
            if success:
                logger.info("GDB适配器注册成功")
        except ImportError as e:
            logger.warning(f"GDB适配器导入失败: {e}")
            results["gdb"] = False

        # 注册Radare2适配器（如果存在）
        try:
            from unireplatform.adapters.radare2.adapter import Radare2Adapter

            success = registry.register_adapter(
                name="radare2",
                adapter_class=Radare2Adapter,
                capabilities=[
                    AdapterCapability.STATIC_ANALYSIS,
                    AdapterCapability.BINARY_ANALYSIS,
                    AdapterCapability.DISASSEMBLY,
                    AdapterCapability.STRING_ANALYSIS,
                    AdapterCapability.CROSS_REFERENCE,
                ],
                description="Radare2逆向工程框架适配器",
                version="5.0+",
                author="Radare2 Community",
                homepage="https://rada.re/",
                dependencies=["radare2"],
                priority=75,
            )
            results["radare2"] = success
            if success:
                logger.info("Radare2适配器注册成功")
        except ImportError as e:
            logger.debug(f"Radare2适配器导入失败（可选）: {e}")
            results["radare2"] = False

        # 注册AFL++适配器（如果存在）
        try:
            from unireplatform.adapters.afl.adapter import AFLAdapter

            success = registry.register_adapter(
                name="afl",
                adapter_class=AFLAdapter,
                capabilities=[AdapterCapability.FUZZING, AdapterCapability.COVERAGE_ANALYSIS],
                description="AFL++模糊测试器适配器",
                version="4.0+",
                author="AFL++ Team",
                homepage="https://aflplus.plus/",
                dependencies=["afl++"],
                priority=70,
            )
            results["afl"] = success
            if success:
                logger.info("AFL++适配器注册成功")
        except ImportError as e:
            logger.debug(f"AFL++适配器导入失败（可选）: {e}")
            results["afl"] = False

        # 统计注册结果
        successful_count = sum(1 for success in results.values() if success)
        total_count = len(results)

        logger.info(f"Innora_Revealer适配器注册完成: {successful_count}/{total_count} 成功")

        return results

    except Exception as e:
        logger.error(f"注册Innora_Revealer适配器时出现错误: {e}")
        return results


def get_registry() -> AdapterRegistry:
    """获取全局适配器注册表实例

    Returns:
        适配器注册表实例
    """
    return registry


def auto_register_adapters() -> Dict[str, bool]:
    """自动注册所有可用的适配器

    Returns:
        注册结果字典
    """
    logger.info("开始自动注册适配器...")

    results = {}

    # 注册Innora_Revealer适配器
    revealer_results = register_revealer_adapters()
    results.update(revealer_results)

    # 这里可以添加其他适配器的注册逻辑

    # 刷新所有适配器状态
    registry.refresh_adapter_status()

    # 显示统计信息
    stats = registry.get_statistics()
    logger.info(f"适配器注册统计: {stats}")

    return results


# 使用示例
if __name__ == "__main__":
    # 设置日志
    logging.basicConfig(level=logging.INFO)

    # 自动注册适配器
    results = auto_register_adapters()

    # 显示结果
    print("适配器注册结果:")
    for name, success in results.items():
        status = "✅ 成功" if success else "❌ 失败"
        print(f"  {name}: {status}")

    # 显示可用适配器
    available = registry.get_available_adapters()
    print(f"\n可用适配器: {available}")

    # 显示能力摘要
    capabilities = registry.get_capabilities_summary()
    print("\n能力摘要:")
    for capability, adapters in capabilities.items():
        print(f"  {capability}: {adapters}")
