#!/usr/bin/env python3

"""
Innora_Revealer适配器包装器
==========================

解决MRO（方法解析顺序）冲突，提供统一的适配器接口。
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Type


logger = logging.getLogger(__name__)


class RevealerAdapterWrapper:
    """包装Innora_Revealer适配器，解决多重继承问题"""

    def __init__(self, adapter_class: Type, name: str) -> None:
        """初始化包装器

        Args:
            adapter_class: 原始适配器类
            name: 适配器名称
        """
        self.adapter_class = adapter_class
        self.name = name
        self._instance = None
        self._available = None

    def is_available(self) -> bool:
        """检查适配器是否可用"""
        if self._available is None:
            try:
                # 检查原始适配器的is_available方法
                if hasattr(self.adapter_class, "is_available"):
                    self._available = self.adapter_class.is_available()
                else:
                    # 尝试创建实例来测试
                    test_instance = self.adapter_class()
                    self._available = True
            except Exception as e:
                logger.debug(f"{self.name}适配器不可用: {e}")
                self._available = False

        return self._available

    def get_instance(self) -> None:
        """获取适配器实例"""
        if self._instance is None and self.is_available():
            try:
                self._instance = self.adapter_class()
            except Exception as e:
                logger.error(f"创建{self.name}适配器实例失败: {e}")
                return None
        return self._instance

    def __getattr__(self, name: Any) -> Any:
        """代理到实际适配器实例"""
        instance = self.get_instance()
        if instance:
            return getattr(instance, name)
        raise AttributeError(f"{self.name}适配器不可用或方法{name}不存在")


def create_safe_adapters() -> Any:
    """创建安全的适配器包装器，避免MRO冲突

    Returns:
        字典，包含所有可用的适配器包装器
    """
    adapters = {}

    # 原生静态分析器适配器（替代Ghidra）
    try:
        from .native_static import NativeStaticAdapter

        adapters["native_static"] = RevealerAdapterWrapper(
            NativeStaticAdapter, "Native Static Analyzer"
        )
        logger.info("原生静态分析器适配器包装器创建成功 - 完全替代Ghidra功能")
    except ImportError as e:
        logger.debug(f"原生静态分析器适配器不可用: {e}")
    except Exception as e:
        logger.warning(f"创建原生静态分析器适配器包装器失败: {e}")

    # Ghidra适配器（保留作为备选）
    try:
        from unireplatform.adapters.ghidra.adapter import GhidraAdapter

        adapters["ghidra"] = RevealerAdapterWrapper(GhidraAdapter, "Ghidra")
        logger.info("Ghidra适配器包装器创建成功")
    except ImportError as e:
        logger.debug(f"Ghidra适配器不可用: {e}")
    except Exception as e:
        logger.warning(f"创建Ghidra适配器包装器失败: {e}")

    # Angr适配器
    try:
        from unireplatform.adapters.angr.adapter import AngrAdapter

        adapters["angr"] = RevealerAdapterWrapper(AngrAdapter, "Angr")
        logger.info("Angr适配器包装器创建成功")
    except ImportError as e:
        logger.debug(f"Angr适配器不可用: {e}")
    except Exception as e:
        logger.warning(f"创建Angr适配器包装器失败: {e}")

    # GDB适配器
    try:
        from unireplatform.adapters.gdb.adapter import GDBAdapter

        adapters["gdb"] = RevealerAdapterWrapper(GDBAdapter, "GDB")
        logger.info("GDB适配器包装器创建成功")
    except ImportError as e:
        logger.debug(f"GDB适配器不可用: {e}")
    except Exception as e:
        logger.warning(f"创建GDB适配器包装器失败: {e}")

    # Radare2适配器
    try:
        from unireplatform.adapters.radare2.adapter import Radare2Adapter

        adapters["radare2"] = RevealerAdapterWrapper(Radare2Adapter, "Radare2")
        logger.info("Radare2适配器包装器创建成功")
    except ImportError as e:
        logger.debug(f"Radare2适配器不可用: {e}")
    except Exception as e:
        logger.warning(f"创建Radare2适配器包装器失败: {e}")

    # AFL++适配器
    try:
        from unireplatform.adapters.afl.adapter import AFLAdapter

        adapters["afl"] = RevealerAdapterWrapper(AFLAdapter, "AFL++")
        logger.info("AFL++适配器包装器创建成功")
    except ImportError as e:
        logger.debug(f"AFL++适配器不可用: {e}")
    except Exception as e:
        logger.warning(f"创建AFL++适配器包装器失败: {e}")

    return adapters


def test_adapter_availability() -> Any:
    """测试所有适配器的可用性

    Returns:
        测试结果字典
    """
    results = {}
    adapters = create_safe_adapters()

    for name, wrapper in adapters.items():
        try:
            available = wrapper.is_available()
            results[name] = {
                "available": available,
                "status": "可用" if available else "不可用",
                "error": None,
            }
            logger.info(f"{name}适配器: {results[name]['status']}")
        except Exception as e:
            results[name] = {"available": False, "status": "错误", "error": str(e)}
            logger.error(f"{name}适配器测试失败: {e}")

    return results


if __name__ == "__main__":
    # 测试适配器
    logging.basicConfig(level=logging.INFO)

    print("测试Innora_Revealer适配器可用性...")
    print("-" * 50)

    results = test_adapter_availability()

    print("\n测试结果:")
    for name, result in results.items():
        status = "✅" if result["available"] else "❌"
        print(f"{status} {name}: {result['status']}")
        if result["error"]:
            print(f"   错误: {result['error']}")

    available_count = sum(1 for r in results.values() if r["available"])
    total_count = len(results)
    print(f"\n总计: {available_count}/{total_count} 个适配器可用")
