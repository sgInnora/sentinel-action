"""
Memory Optimization for AI Service

This module provides memory optimization strategies for AI models and services,
including efficient resource allocation, garbage collection, and memory usage monitoring.
"""

import gc
import logging
import os
import threading
import time
import weakref
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Union

import numpy as np
import psutil


# Configure logging
logging.basicConfig(level=logging.INFO)
from .. import config


logger = logging.getLogger(__name__)

try:
    import torch

    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    logger.warning("PyTorch not available, some memory optimizations will be disabled")

try:
    import tensorflow as tf

    HAS_TF = True
except ImportError:
    HAS_TF = False
    logger.warning("TensorFlow not available, some memory optimizations will be disabled")

try:
    import onnxruntime as ort

    HAS_ONNX = True
except ImportError:
    HAS_ONNX = False
    logger.warning("ONNX Runtime not available, some memory optimizations will be disabled")


class MemoryStats:
    """Class for collecting and monitoring memory usage stats."""

    def __init__(self) -> None:
        """Initialize memory stats."""
        self.process = psutil.Process(os.getpid())
        self.history = []
        self.max_history_size = 100
        self.start_time = time.time()
        self._lock = threading.Lock()

    def capture(self) -> Dict[str, Any]:
        """Capture current memory usage stats.

        Returns:
            Dict: Memory usage statistics
        """
        stats = {
            "timestamp": time.time(),
            "elapsed_seconds": time.time() - self.start_time,
            "system": {},
            "process": {},
            "python": {},
        }

        # System memory
        vm = psutil.virtual_memory()
        stats["system"] = {
            "total_gb": vm.total / (1024**3),
            "available_gb": vm.available / (1024**3),
            "used_gb": vm.used / (1024**3),
            "used_percent": vm.percent,
        }

        # Process memory
        process_info = self.process.memory_info()
        stats["process"] = {
            "rss_gb": process_info.rss / (1024**3),  # Resident Set Size
            "vms_gb": process_info.vms / (1024**3),  # Virtual Memory Size
            "shared_gb": getattr(process_info, "shared", 0) / (1024**3),
            "cpu_percent": self.process.cpu_percent(),
        }

        # Python memory
        import sys

        stats["python"] = {
            "gc_objects": len(gc.get_objects()),
            "gc_collected": sum(gc.get_count()),
        }

        # Framework-specific memory
        stats["frameworks"] = {}

        # PyTorch memory stats
        if HAS_TORCH and torch.cuda.is_available():
            stats["frameworks"]["pytorch"] = {
                "allocated_gb": torch.cuda.memory_allocated() / (1024**3),
                "cached_gb": torch.cuda.memory_reserved() / (1024**3),
                "max_allocated_gb": torch.cuda.max_memory_allocated() / (1024**3),
            }

        # TensorFlow memory stats
        if HAS_TF:
            try:
                gpus = tf.config.experimental.list_physical_devices("GPU")
                if gpus:
                    tf_stats = {}
                    for i, gpu in enumerate(gpus):
                        try:
                            gpu_info = tf.config.experimental.get_memory_info(f"GPU:{i}")
                            tf_stats[f"gpu_{i}"] = {
                                "current_gb": gpu_info["current"] / (1024**3),
                                "peak_gb": gpu_info["peak"] / (1024**3),
                            }
                        except Exception:
                            pass
                    stats["frameworks"]["tensorflow"] = tf_stats
            except Exception:
                pass

        # ONNX runtime memory stats - not directly available

        # Store in history
        with self._lock:
            self.history.append(stats)
            if len(self.history) > self.max_history_size:
                self.history = self.history[-self.max_history_size :]

        return stats

    def get_history(self) -> List[Dict[str, Any]]:
        """Get memory usage history.

        Returns:
            List[Dict]: History of memory usage statistics
        """
        with self._lock:
            return list(self.history)

    def get_summary(self) -> Dict[str, Any]:
        """Get summary of memory usage.

        Returns:
            Dict: Summary of memory usage statistics
        """
        if not self.history:
            return {"error": "No memory stats available"}

        with self._lock:
            latest = self.history[-1]

            # Calculate peak memory usage
            peak_process_rss = max(stat["process"]["rss_gb"] for stat in self.history)

            # Calculate memory growth rate (GB per hour)
            if len(self.history) >= 2:
                first, last = self.history[0], self.history[-1]
                hours = (last["timestamp"] - first["timestamp"]) / 3600
                if hours > 0:
                    growth_rate = (last["process"]["rss_gb"] - first["process"]["rss_gb"]) / hours
                else:
                    growth_rate = 0
            else:
                growth_rate = 0

            return {
                "current": {
                    "system_memory_used_percent": latest["system"]["used_percent"],
                    "process_rss_gb": latest["process"]["rss_gb"],
                    "process_cpu_percent": latest["process"]["cpu_percent"],
                },
                "peak": {
                    "process_rss_gb": peak_process_rss,
                },
                "growth": {
                    "rss_gb_per_hour": growth_rate,
                },
                "pytorch": latest.get("frameworks", {}).get("pytorch", {}),
                "tensorflow": latest.get("frameworks", {}).get("tensorflow", {}),
                "timestamp": latest["timestamp"],
                "uptime_seconds": latest["elapsed_seconds"],
            }

    def reset(self) -> None:
        """Reset memory stats history."""
        with self._lock:
            self.history = []
            self.start_time = time.time()


class MemoryOptimizer:
    """Memory optimization strategies for AI models and services."""

    def __init__(
        self,
        enable_gc_optimization: bool = True,
        enable_torch_optimization: bool = True,
        enable_tf_optimization: bool = True,
        enable_onnx_optimization: bool = True,
        monitoring_interval: int = 60,  # seconds
        gc_threshold: Optional[tuple] = None,
        max_cache_size_gb: float = 2.0,
        clear_torch_cache_threshold_gb: float = 1.0,
    ):
        """Initialize memory optimizer.

        Args:
            enable_gc_optimization: Whether to enable garbage collection optimization
            enable_torch_optimization: Whether to enable PyTorch memory optimization
            enable_tf_optimization: Whether to enable TensorFlow memory optimization
            enable_onnx_optimization: Whether to enable ONNX memory optimization
            monitoring_interval: Interval for monitoring memory usage in seconds
            gc_threshold: Custom garbage collection threshold (count0, count1, count2)
            max_cache_size_gb: Maximum size of model cache in GB
            clear_torch_cache_threshold_gb: Threshold to clear PyTorch cache in GB
        """
        self.enable_gc_optimization = enable_gc_optimization
        self.enable_torch_optimization = enable_torch_optimization and HAS_TORCH
        self.enable_tf_optimization = enable_tf_optimization and HAS_TF
        self.enable_onnx_optimization = enable_onnx_optimization and HAS_ONNX
        self.monitoring_interval = monitoring_interval
        self.max_cache_size_gb = max_cache_size_gb
        self.clear_torch_cache_threshold_gb = clear_torch_cache_threshold_gb

        # Setup garbage collection
        if enable_gc_optimization:
            if gc_threshold:
                gc.set_threshold(*gc_threshold)
            else:
                # Use a more aggressive threshold for AI workloads
                current = gc.get_threshold()
                gc.set_threshold(current[0] // 2, current[1] // 2, current[2] // 2)

        # Memory statistics
        self.memory_stats = MemoryStats()

        # Cached models (using weak references)
        self.model_cache: Dict[str, weakref.ref] = {}
        self.model_cache_sizes: Dict[str, float] = {}  # Estimated size in GB
        self.model_cache_access_times: Dict[str, float] = {}
        self._model_cache_lock = threading.Lock()

        # GPU memory monitoring
        self.gpu_memory_event = threading.Event()
        self.gpu_memory_thread = None
        if self.enable_torch_optimization or self.enable_tf_optimization:
            self._start_gpu_memory_monitoring()

    def _start_gpu_memory_monitoring(self) -> None:
        """Start GPU memory monitoring thread."""

        def monitor_gpu_memory() -> None:
            while not self.gpu_memory_event.is_set():
                try:
                    # Capture memory stats
                    self.memory_stats.capture()

                    # Check if PyTorch cache needs to be cleared
                    if (
                        self.enable_torch_optimization
                        and torch.cuda.is_available()
                        and torch.cuda.memory_reserved() / (1024**3)
                        > self.clear_torch_cache_threshold_gb
                    ):
                        logger.info(
                            f"PyTorch CUDA cache exceeds threshold ({self.clear_torch_cache_threshold_gb:.2f} GB), clearing cache"
                        )
                        torch.cuda.empty_cache()
                except Exception as e:
                    logger.error(f"Error in GPU memory monitoring: {e}")

                # Wait for next monitoring interval
                self.gpu_memory_event.wait(self.monitoring_interval)

        self.gpu_memory_thread = threading.Thread(target=monitor_gpu_memory, daemon=True)
        self.gpu_memory_thread.start()

    def optimize_torch_memory(self) -> None:
        """Optimize PyTorch memory usage."""
        if not self.enable_torch_optimization or not HAS_TORCH:
            return

        if torch.cuda.is_available():
            # Empty cache if needed
            torch.cuda.empty_cache()

            # Set memory allocation strategies
            # For older PyTorch versions
            try:
                torch.backends.cudnn.benchmark = True
            except Exception:
                pass

            # For newer PyTorch versions
            try:
                torch.backends.cuda.matmul.allow_tf32 = True
                torch.backends.cudnn.allow_tf32 = True
            except Exception:
                pass

    def optimize_tf_memory(self) -> None:
        """Optimize TensorFlow memory usage."""
        if not self.enable_tf_optimization or not HAS_TF:
            return

        # Configure memory growth for GPUs
        try:
            gpus = tf.config.experimental.list_physical_devices("GPU")
            if gpus:
                for gpu in gpus:
                    tf.config.experimental.set_memory_growth(gpu, True)

                # Set soft device placement
                tf.config.set_soft_device_placement(True)
        except Exception:
            pass

    def optimize_onnx_memory(self) -> None:
        """Optimize ONNX Runtime memory usage."""
        if not self.enable_onnx_optimization or not HAS_ONNX:
            return

        # Set global thread pool size based on system resources
        try:
            cpu_count = os.cpu_count() or 4
            ort.set_default_logger_severity(3)  # Warning level

            # Ensure we don't use too many threads per session
            threads = max(1, min(cpu_count - 1, 4))
            os.environ["OMP_NUM_THREADS"] = str(threads)
            os.environ["OMP_WAIT_POLICY"] = "PASSIVE"
        except Exception:
            pass

    def run_gc(self, force: bool = False) -> None:
        """Run garbage collection.

        Args:
            force: Whether to force garbage collection
        """
        if not self.enable_gc_optimization and not force:
            return

        # Run garbage collection
        collected = gc.collect()
        logger.debug(f"Garbage collection: collected {collected} objects")

    def load_model_with_cache(
        self,
        model_id: str,
        load_function: Callable,
        estimated_size_gb: float = 0.5,
        force_reload: bool = False,
    ) -> Any:
        """Load model with cache.

        Args:
            model_id: Unique model identifier
            load_function: Function to load the model
            estimated_size_gb: Estimated size of the model in GB
            force_reload: Whether to force reload the model

        Returns:
            The loaded model
        """
        with self._model_cache_lock:
            # Check if model is in cache
            if not force_reload and model_id in self.model_cache:
                model_ref = self.model_cache[model_id]
                model = model_ref() if model_ref else None

                if model is not None:
                    # Update access time
                    self.model_cache_access_times[model_id] = time.time()
                    logger.debug(f"Model {model_id} loaded from cache")
                    return model

            # Check cache size and evict if necessary
            if not force_reload:
                current_cache_size = sum(self.model_cache_sizes.values())
                if current_cache_size + estimated_size_gb > self.max_cache_size_gb:
                    self._evict_cache_models(needed_space_gb=estimated_size_gb)

            # Load the model
            model = load_function()

            # Add to cache
            self.model_cache[model_id] = weakref.ref(model)
            self.model_cache_sizes[model_id] = estimated_size_gb
            self.model_cache_access_times[model_id] = time.time()

            # Run optimize routines
            self.optimize_memory_for_inference()

            return model

    def _evict_cache_models(self, needed_space_gb: float = 0.0) -> None:
        """Evict models from cache to free up space.

        Args:
            needed_space_gb: Amount of space needed in GB
        """
        # Estimate current cache size
        current_cache_size = sum(self.model_cache_sizes.values())

        # If we have enough space, no need to evict
        if current_cache_size + needed_space_gb <= self.max_cache_size_gb:
            return

        # Sort models by last access time (oldest first)
        sorted_models = sorted(self.model_cache_access_times.items(), key=lambda x: x[1])

        # Evict models until we have enough space
        space_to_free = needed_space_gb - (self.max_cache_size_gb - current_cache_size)
        freed_space = 0.0

        for model_id, _ in sorted_models:
            if freed_space >= space_to_free:
                break

            # Get model size
            model_size = self.model_cache_sizes.get(model_id, 0.0)

            # Remove from cache
            if model_id in self.model_cache:
                # Clear reference to allow garbage collection
                self.model_cache.pop(model_id)
                self.model_cache_sizes.pop(model_id, None)
                self.model_cache_access_times.pop(model_id, None)

                # Update freed space
                freed_space += model_size

                logger.info(f"Evicted model {model_id} from cache, freed {model_size:.2f} GB")

        # Run garbage collection to free memory
        self.run_gc(force=True)

    def optimize_memory_for_inference(self) -> None:
        """Optimize memory for inference workloads."""
        # Run framework-specific optimizations
        if self.enable_torch_optimization:
            self.optimize_torch_memory()

        if self.enable_tf_optimization:
            self.optimize_tf_memory()

        if self.enable_onnx_optimization:
            self.optimize_onnx_memory()

        # Run garbage collection
        self.run_gc()

    def get_memory_stats(self) -> Dict[str, Any]:
        """Get memory usage statistics.

        Returns:
            Dict: Memory usage statistics
        """
        # Capture current stats
        self.memory_stats.capture()

        # Get cache stats
        with self._model_cache_lock:
            cache_stats = {
                "total_size_gb": sum(self.model_cache_sizes.values()),
                "max_size_gb": self.max_cache_size_gb,
                "utilization_percent": sum(self.model_cache_sizes.values())
                / max(0.001, self.max_cache_size_gb)
                * 100,
                "model_count": len(self.model_cache),
                "models": {
                    model_id: {
                        "size_gb": size,
                        "last_access": self.model_cache_access_times.get(model_id, 0),
                    }
                    for model_id, size in self.model_cache_sizes.items()
                },
            }

        # Get optimization settings
        optimization_settings = {
            "gc_optimization": self.enable_gc_optimization,
            "torch_optimization": self.enable_torch_optimization,
            "tf_optimization": self.enable_tf_optimization,
            "onnx_optimization": self.enable_onnx_optimization,
            "monitoring_interval": self.monitoring_interval,
            "max_cache_size_gb": self.max_cache_size_gb,
            "clear_torch_cache_threshold_gb": self.clear_torch_cache_threshold_gb,
        }

        return {
            "memory": self.memory_stats.get_summary(),
            "cache": cache_stats,
            "settings": optimization_settings,
        }

    def cleanup(self) -> None:
        """Clean up resources and stop monitoring threads."""
        # Stop GPU memory monitoring
        if self.gpu_memory_thread is not None:
            self.gpu_memory_event.set()
            self.gpu_memory_thread.join(timeout=1.0)
            self.gpu_memory_thread = None

        # Clear model cache
        with self._model_cache_lock:
            self.model_cache.clear()
            self.model_cache_sizes.clear()
            self.model_cache_access_times.clear()

        # Run garbage collection
        self.run_gc(force=True)


# Create singleton instance with default settings
memory_optimizer = MemoryOptimizer(
    enable_gc_optimization=True,
    enable_torch_optimization=True,
    enable_tf_optimization=True,
    enable_onnx_optimization=True,
    monitoring_interval=60,  # Check every minute
    max_cache_size_gb=4.0,  # 4GB model cache
    clear_torch_cache_threshold_gb=1.0,  # Clear when PyTorch cache exceeds 1GB
)
