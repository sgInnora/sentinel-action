"""
Sentinel Frida 基础设施
========================

基于自研 Certus (stnel) Frida v17.6.2

全局统一入口:
    from src.infrastructure.frida import get_frida_module, STNEL_CONFIG
    frida = get_frida_module()  # 返回 stnel 或 frida
"""

from __future__ import annotations


# 全局 stnel 配置 (所有模块的统一入口)
# Sentinel 增强封装
#
# import-safe guard: 无 certus(stnel)/frida 时 (如 CI 无隐身工具), sentinel_frida 在 import
# 抛 ImportError。此前该异常令**整个 frida 包**不可导入 → import-safe 的子模块
# (device_registry/device_snapshot 用 subprocess mock, 不需 frida 运行时) 也无法在 CI 被测。
# 改 try/except: 包仍可导入; 真正需要 frida 的消费者访问下列名字时经 __getattr__ 得清晰
# ImportError, 不静默吞错。
try:
    from .sentinel_frida import (
        DeviceInfo,
        DeviceType,
        SentinelConfig,
        SentinelFrida,
        SentinelHook,
        create_frida_session,
        get_sentinel_frida,
    )
    from .stnel_global import (
        FRIDA_AVAILABLE,
        FRIDA_MODULE,
        STNEL_AVAILABLE,
        STNEL_CONFIG,
        STNEL_PATH,
        get_device_manager,
        get_frida_module,
        get_remote_device,
        get_stnel_config,
        get_usb_device,
        is_stnel_ready,
    )
except ImportError as _frida_import_err:  # certus/frida 缺失
    _FRIDA_IMPORT_ERROR = _frida_import_err

    def __getattr__(name: Any):  # PEP 562 -> None: 仅当属性未在模块定义时触发
        if name in __all__:
            raise ImportError(
                f"src.infrastructure.frida.{name} 需要 certus(stnel)/frida, "
                f"当前环境不可用: {_FRIDA_IMPORT_ERROR}"
            )
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    # 全局配置 (推荐使用)
    "get_frida_module",
    "get_stnel_config",
    "is_stnel_ready",
    "get_device_manager",
    "get_usb_device",
    "get_remote_device",
    "STNEL_AVAILABLE",
    "FRIDA_AVAILABLE",
    "FRIDA_MODULE",
    "STNEL_CONFIG",
    "STNEL_PATH",
    # Sentinel 封装
    "SentinelFrida",
    "SentinelHook",
    "SentinelConfig",
    "DeviceInfo",
    "DeviceType",
    "get_sentinel_frida",
    "create_frida_session",
]
