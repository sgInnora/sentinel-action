"""
轻量级依赖注入容器
-------------------

提供服务注册、解析和生命周期管理。
支持 transient（每次新建）和 singleton（单例）两种模式。
"""

import logging
from collections.abc import Callable
from typing import Any, Dict, Optional, Type

from .exceptions import ServiceResolutionException


logger = logging.getLogger(__name__)


class ServiceProvider:
    """服务提供者基类，用于自定义服务创建逻辑"""

    def get_service(self, service_type: Type) -> Any:
        raise NotImplementedError


class Container:
    """
    简单依赖注入容器

    用法::

        container = Container()
        container.register(IService, lambda: MyService(), singleton=True)
        service = container.resolve(IService)
    """

    def __init__(self) -> None:
        self._factories: Dict[Any, Callable] = {}
        self._singletons: Dict[Any, Any] = {}
        self._is_singleton: Dict[Any, bool] = {}

    def register(self, service_type: Any, factory: Callable, singleton: bool = False) -> None:
        """
        注册服务

        Args:
            service_type: 服务类型标识（通常是类或字符串）
            factory: 创建服务实例的工厂函数
            singleton: 是否为单例模式
        """
        self._factories[service_type] = factory
        self._is_singleton[service_type] = singleton

    def resolve(self, service_type: Any) -> Any:
        """
        解析服务实例

        Args:
            service_type: 服务类型标识

        Returns:
            服务实例

        Raises:
            ServiceResolutionException: 服务未注册时抛出
        """
        if service_type not in self._factories:
            raise ServiceResolutionException(
                f"Service not registered: {service_type}",
                service_type=service_type,
            )

        if self._is_singleton.get(service_type, False):
            if service_type not in self._singletons:
                self._singletons[service_type] = self._factories[service_type]()
            return self._singletons[service_type]

        return self._factories[service_type]()

    def is_registered(self, service_type: Any) -> bool:
        """检查服务是否已注册"""
        return service_type in self._factories

    def reset(self) -> None:
        """重置容器，清除所有注册和单例"""
        self._factories.clear()
        self._singletons.clear()
        self._is_singleton.clear()
