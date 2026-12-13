"""
Enhanced Performance Optimization Module for Knowledge Graph Inference Engine.

This module provides comprehensive performance optimization capabilities for the knowledge graph inference engine.
It includes parallel processing, caching mechanisms, query optimization, memory management, and resource adaptation.

Classes:
    ParallelInferenceProcessor: Implements parallel processing for inference tasks
    ResultCache: Provides caching and incremental update mechanisms
    LargeGraphOptimizer: Optimizes inference strategies for large-scale knowledge graphs
    QueryOptimizer: Implements query optimization and execution planning
    MemoryManager: Provides memory usage optimization and garbage collection
    ResourceAdaptationManager: Implements resource-adaptive scheduling and allocation
    EnhancedPerformanceOptimizer: Main class that integrates all performance optimization capabilities
"""

import concurrent.futures
import gc
import hashlib
import heapq
import json
import logging
import os
import pickle
import queue
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Generator
from datetime import datetime, timedelta
from functools import lru_cache, wraps
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import networkx as nx
import numpy as np
import psutil


# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class MemoryManager:
    """
    Provides memory usage optimization and garbage collection for inference engine.

    This class implements strategies for reducing memory usage during inference,
    including object pooling, targeted garbage collection, and memory monitoring.
    """

    def __init__(
        self,
        max_memory_percent: float = 75.0,
        gc_threshold: float = 80.0,
        pool_sizes: Dict[str, int] = None,
    ):
        """
        Initialize the memory manager.

        Args:
            max_memory_percent: Maximum allowed memory usage percentage
            gc_threshold: Memory percentage threshold for triggering garbage collection
            pool_sizes: Dictionary mapping object types to pool sizes
        """
        self.max_memory_percent = max_memory_percent
        self.gc_threshold = gc_threshold
        self.pool_sizes = pool_sizes or {
            "entity": 1000,
            "relation": 5000,
            "path": 500,
            "result": 2000,
        }

        # Initialize object pools
        self.object_pools = defaultdict(list)
        self.pool_locks = defaultdict(threading.RLock)

        # Memory usage monitoring
        self.last_memory_check = time.time()
        self.memory_check_interval = 5.0  # seconds
        self.memory_stats = {
            "checks": 0,
            "gc_calls": 0,
            "last_usage": 0.0,
            "peak_usage": 0.0,
            "average_usage": 0.0,
        }

        # Set up GC configuration
        gc.set_threshold(700, 10, 5)  # Adjust GC thresholds for better performance

    def get_object(self, object_type: str, create_func: Callable = None) -> Any:
        """
        Get an object from the pool or create a new one.

        Args:
            object_type: Type of object to get
            create_func: Function to create a new object if none available

        Returns:
            Object from pool or newly created
        """
        with self.pool_locks[object_type]:
            pool = self.object_pools[object_type]

            if pool:
                # Get object from pool
                obj = pool.pop()
                return obj
            if create_func:
                # Create new object
                return create_func()
            return None

    def return_object(self, object_type: str, obj: Any) -> bool:
        """
        Return an object to the pool.

        Args:
            object_type: Type of object to return
            obj: Object to return to the pool

        Returns:
            True if object was returned to pool, False if pool is full
        """
        with self.pool_locks[object_type]:
            pool = self.object_pools[object_type]

            # Check if pool is full
            if len(pool) >= self.pool_sizes.get(object_type, 1000):
                return False

            # Return object to pool
            pool.append(obj)
            return True

    def clear_object(self, obj: Any) -> Any:
        """
        Clear an object's data to prepare for reuse.

        Args:
            obj: Object to clear

        Returns:
            Cleared object
        """
        if isinstance(obj, dict):
            obj.clear()
        elif isinstance(obj, list):
            obj.clear()
        elif hasattr(obj, "clear") and callable(obj.clear):
            obj.clear()
        elif hasattr(obj, "reset") and callable(obj.reset):
            obj.reset()

        return obj

    def check_memory_usage(self, force_gc: bool = False) -> float:
        """
        Check current memory usage and perform GC if needed.

        Args:
            force_gc: Whether to force garbage collection

        Returns:
            Current memory usage percentage
        """
        # Check if it's time to check memory usage
        now = time.time()
        if now - self.last_memory_check < self.memory_check_interval and not force_gc:
            return self.memory_stats["last_usage"]

        self.last_memory_check = now
        self.memory_stats["checks"] += 1

        # Get current memory usage
        if not psutil:
            return 0.0

        memory = psutil.virtual_memory()
        memory_percent = memory.percent

        # Update memory stats
        self.memory_stats["last_usage"] = memory_percent
        self.memory_stats["peak_usage"] = max(self.memory_stats["peak_usage"], memory_percent)

        # Update average (cumulative moving average)
        n = self.memory_stats["checks"]
        self.memory_stats["average_usage"] = ((n - 1) / n) * self.memory_stats[
            "average_usage"
        ] + memory_percent / n

        # Check if GC should be triggered
        if memory_percent > self.gc_threshold or force_gc:
            self._perform_garbage_collection()

        return memory_percent

    def _perform_garbage_collection(self) -> None:
        """Perform garbage collection to free memory."""
        # Update stats
        self.memory_stats["gc_calls"] += 1

        # Clear smaller object pools first if memory is critical
        memory_percent = psutil.virtual_memory().percent if psutil else 0

        if memory_percent > 90:
            # Critical memory situation - clear all pools
            self.clear_pools()
        elif memory_percent > 85:
            # High memory - clear some pools
            for object_type, pool in self.object_pools.items():
                if len(pool) > 10:  # Leave a few objects in the pool
                    with self.pool_locks[object_type]:
                        # Clear half the pool
                        half_size = len(pool) // 2
                        self.object_pools[object_type] = pool[:half_size]

        # Run Python's garbage collector
        collected = gc.collect()
        logger.debug(f"Garbage collection: collected {collected} objects")

    def clear_pools(self) -> None:
        """Clear all object pools to free memory."""
        for object_type in list(self.object_pools.keys()):
            with self.pool_locks[object_type]:
                self.object_pools[object_type].clear()

    def get_pool_stats(self) -> Dict:
        """
        Get statistics about object pools.

        Returns:
            Dictionary with pool statistics
        """
        stats = {}

        for object_type, pool in self.object_pools.items():
            with self.pool_locks[object_type]:
                pool_size = len(pool)
                max_size = self.pool_sizes.get(object_type, 1000)
                stats[object_type] = {
                    "current_size": pool_size,
                    "max_size": max_size,
                    "usage_percent": (pool_size / max_size) * 100 if max_size > 0 else 0,
                }

        return stats

    def get_memory_stats(self) -> Dict:
        """
        Get memory usage statistics.

        Returns:
            Dictionary with memory statistics
        """
        # Get current stats
        memory_percent = self.check_memory_usage()

        # Get GC stats
        gc_stats = {
            "gc_counts": gc.get_count(),
            "gc_threshold": gc.get_threshold(),
            "objects_tracked": len(gc.get_objects()),
        }

        return {
            **self.memory_stats,
            "current_usage": memory_percent,
            "gc_stats": gc_stats,
            "pools": self.get_pool_stats(),
        }

    def reduce_memory_usage(self, target_percent: float = None) -> bool:
        """
        Attempt to reduce memory usage to target percentage.

        Args:
            target_percent: Target memory usage percentage (default: max_memory_percent - 10)

        Returns:
            True if memory was reduced to target, False otherwise
        """
        if not psutil:
            return False

        # Set target percent if not provided
        if target_percent is None:
            target_percent = self.max_memory_percent - 10

        # Get current memory usage
        current_percent = psutil.virtual_memory().percent

        # Already below target
        if current_percent <= target_percent:
            return True

        # Try to reduce memory usage
        # 1. Clear caches and pools
        self.clear_pools()

        # 2. Run garbage collection
        self._perform_garbage_collection()

        # 3. Check memory usage again
        current_percent = psutil.virtual_memory().percent
        return current_percent <= target_percent

    def monitor_operation(self, operation: Callable, *args: Any, **kwargs: Any) -> Any:
        """
        Monitor memory usage during an operation.

        Args:
            operation: Function to monitor
            *args: Arguments for the operation
            **kwargs: Keyword arguments for the operation

        Returns:
            Result of the operation
        """
        # Check memory before operation
        memory_before = self.check_memory_usage()

        # Run operation
        try:
            result = operation(*args, **kwargs)
        except Exception as e:
            # Force garbage collection on exception
            self._perform_garbage_collection()
            raise e

        # Check memory after operation
        memory_after = self.check_memory_usage()

        # Log memory change
        memory_change = memory_after - memory_before
        if memory_change > 5.0:  # Significant change
            logger.info(f"Operation caused significant memory increase: {memory_change:.1f}%")

            # Try to recover memory if usage is high
            if memory_after > self.max_memory_percent:
                self.reduce_memory_usage()

        return result

    def optimize_for_large_operation(self) -> Dict:
        """
        Optimize memory for a large operation.

        Returns:
            Dictionary with optimization results
        """
        # Record initial state
        initial_memory = self.check_memory_usage()

        # 1. Clear all object pools
        self.clear_pools()

        # 2. Run garbage collection
        self._perform_garbage_collection()

        # 3. Suggest memory limit for operation
        available_memory = 100 - psutil.virtual_memory().percent if psutil else 20
        suggested_limit = int(psutil.virtual_memory().available * 0.8) if psutil else 1_000_000_000

        # Return optimization results
        return {
            "initial_memory_percent": initial_memory,
            "current_memory_percent": self.check_memory_usage(),
            "memory_freed": initial_memory - self.memory_stats["last_usage"],
            "available_memory_percent": available_memory,
            "suggested_memory_limit": suggested_limit,
        }
