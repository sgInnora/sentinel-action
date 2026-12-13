"""
AngrPool — Per-Binary angr.Project 连接池 (Phase 18)
=====================================================

避免每个工具函数独立创建angr.Project(~0.3s/次),
通过缓存+mtime验证实现复用。

Usage:
    from .angr_pool import AngrPool
    proj = AngrPool.get_project("/path/to/binary")

线程安全, LRU淘汰(最多5个Project避免内存膨胀)。
"""

import logging
import os
import threading
import time
from typing import Any, Dict, Optional, Tuple


logger = logging.getLogger(__name__)

_angr = None


def _ensure_angr() -> Any:
    global _angr
    if _angr is None:
        import angr as _a

        _angr = _a
    return _angr


class AngrPool:
    """Per-binary angr.Project 缓存池。"""

    _cache: Dict[str, Tuple[Any, float, float]] = {}  # path → (project, mtime, last_access)
    _lock = threading.Lock()
    MAX_SIZE = 5

    @classmethod
    def get_project(cls, binary_path: str, **kwargs: Any) -> Any:
        """获取或创建 angr.Project, 自动缓存。

        Args:
            binary_path: 二进制文件路径
            **kwargs: 传递给 angr.Project 的额外参数
                      默认 auto_load_libs=False

        Returns:
            angr.Project 实例
        """
        angr = _ensure_angr()

        # Normalize path
        binary_path = os.path.abspath(binary_path)

        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        current_mtime = os.path.getmtime(binary_path)

        with cls._lock:
            # Cache hit with mtime validation
            if binary_path in cls._cache:
                proj, cached_mtime, _ = cls._cache[binary_path]
                if cached_mtime == current_mtime:
                    cls._cache[binary_path] = (proj, cached_mtime, time.time())
                    logger.debug("AngrPool HIT: %s", binary_path)
                    return proj
                logger.debug("AngrPool STALE (mtime changed): %s", binary_path)
                del cls._cache[binary_path]

            # LRU eviction if at capacity
            if len(cls._cache) >= cls.MAX_SIZE:
                oldest_key = min(cls._cache, key=lambda k: cls._cache[k][2])
                logger.debug("AngrPool EVICT: %s", oldest_key)
                del cls._cache[oldest_key]

        # Create new Project outside lock (may take ~0.3s)
        kwargs.setdefault("auto_load_libs", False)
        try:
            proj = angr.Project(binary_path, **kwargs)
        except Exception as e:
            logger.error("AngrPool: Failed to create Project for %s: %s", binary_path, e)
            raise

        with cls._lock:
            cls._cache[binary_path] = (proj, current_mtime, time.time())

        logger.debug("AngrPool NEW: %s (cache size: %d)", binary_path, len(cls._cache))
        return proj

    @classmethod
    def clear(cls) -> None:
        """清空缓存。"""
        with cls._lock:
            cls._cache.clear()
        logger.debug("AngrPool: cache cleared")

    @classmethod
    def stats(cls) -> Dict[str, Any]:
        """获取池状态。"""
        with cls._lock:
            return {
                "size": len(cls._cache),
                "max_size": cls.MAX_SIZE,
                "cached_binaries": list(cls._cache.keys()),
            }
