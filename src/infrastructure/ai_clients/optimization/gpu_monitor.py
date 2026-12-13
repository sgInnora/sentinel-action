"""
GPU Resource Monitoring and Allocation System

This module provides comprehensive GPU resource monitoring and allocation capabilities
for the AI service, including metrics collection, workload distribution, and adaptive
resource management strategies.
"""

import asyncio
import json
import logging
import os
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Set, Type, Union

import numpy as np


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Check for GPU libraries
try:
    import torch

    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    logger.warning("PyTorch not available, CUDA resource monitoring will be limited")

try:
    import tensorflow as tf

    HAS_TF = True
except ImportError:
    HAS_TF = False
    logger.warning("TensorFlow not available, TF resource monitoring will be limited")

try:
    import nvml_monitor

    HAS_NVML = True
except ImportError:
    try:
        import pynvml

        HAS_NVML = True
    except ImportError:
        HAS_NVML = False
        logger.warning("NVML not available, GPU system monitoring will be limited")


class GPUStatus(Enum):
    """Enum for GPU status."""

    AVAILABLE = "available"
    BUSY = "busy"
    OVERLOADED = "overloaded"
    OFFLINE = "offline"
    UNKNOWN = "unknown"


@dataclass
class GPUInfo:
    """Class representing GPU information."""

    id: int
    name: str
    total_memory: int  # Memory in MB
    free_memory: int  # Memory in MB
    used_memory: int  # Memory in MB
    temperature: int  # Temperature in °C
    utilization: int  # Utilization in %
    power_usage: float  # Power usage in W
    power_limit: float  # Power limit in W
    status: GPUStatus
    processes: List[Dict[str, Any]]
    performance_state: str


class GPUAllocationStrategy(Enum):
    """Enum for GPU allocation strategies."""

    ROUND_ROBIN = "round_robin"
    MEMORY_BASED = "memory_based"
    UTILIZATION_BASED = "utilization_based"
    TEMPERATURE_BASED = "temperature_based"
    WEIGHTED = "weighted"
    DEDICATED = "dedicated"


class GPUResourceMonitor:
    """
    GPU Resource Monitoring and Allocation System

    This class monitors GPU resources and provides allocation strategies
    for optimized GPU resource usage in AI workloads.
    """

    def __init__(
        self,
        monitoring_interval: float = 5.0,
        allocation_strategy: GPUAllocationStrategy = GPUAllocationStrategy.WEIGHTED,
        utilization_threshold: int = 80,
        memory_threshold: int = 85,
        temperature_threshold: int = 80,
        enable_process_tracking: bool = True,
        enable_metrics_history: bool = True,
        metrics_history_size: int = 120,  # Store 10 minutes of data at 5-second intervals
        dedicated_gpus: Optional[Dict[str, List[int]]] = None,
    ):
        """Initialize the GPU resource monitor.

        Args:
            monitoring_interval: Interval for monitoring GPU resources in seconds
            allocation_strategy: Strategy for allocating GPUs to workloads
            utilization_threshold: Threshold for GPU utilization in %
            memory_threshold: Threshold for GPU memory usage in %
            temperature_threshold: Threshold for GPU temperature in °C
            enable_process_tracking: Whether to track processes using GPUs
            enable_metrics_history: Whether to store metrics history
            metrics_history_size: Number of history data points to store
            dedicated_gpus: Mapping of workload types to dedicated GPU IDs
        """
        self.monitoring_interval = monitoring_interval
        self.allocation_strategy = allocation_strategy
        self.utilization_threshold = utilization_threshold
        self.memory_threshold = memory_threshold
        self.temperature_threshold = temperature_threshold
        self.enable_process_tracking = enable_process_tracking
        self.enable_metrics_history = enable_metrics_history
        self.metrics_history_size = metrics_history_size
        self.dedicated_gpus = dedicated_gpus or {}

        # State variables
        self.is_running = False
        self.nvml_initialized = False
        self.gpu_count = 0
        self.current_info: Dict[int, GPUInfo] = {}
        self.gpu_metrics_history: Dict[int, deque] = defaultdict(
            lambda: deque(maxlen=metrics_history_size)
        )
        self.active_allocations: Dict[str, int] = {}  # workload_id -> gpu_id

        # Locks and events
        self._lock = threading.Lock()
        self._monitor_event = threading.Event()
        self._monitor_thread = None

        # Initialize NVML if available
        self._initialize_nvml()

        # Detect available GPUs
        self._detect_gpus()

    def get_metrics(self) -> Any:
        """Get current system metrics"""
        import psutil

        metrics = {
            "cpu_percent": psutil.cpu_percent(interval=0.1),
            "memory_percent": psutil.virtual_memory().percent,
            "gpu_count": self.gpu_count,
            "gpu_devices": [],
        }

        # Add GPU metrics if available
        if HAS_TORCH and torch.cuda.is_available():
            for i in range(torch.cuda.device_count()):
                device = torch.cuda.get_device_properties(i)
                metrics["gpu_devices"].append(
                    {
                        "index": i,
                        "name": device.name,
                        "memory_total": device.total_memory,
                        "memory_allocated": torch.cuda.memory_allocated(i),
                    }
                )

        return metrics

    def _initialize_nvml(self) -> None:
        """Initialize NVIDIA Management Library (NVML)."""
        if HAS_NVML:
            try:
                if "pynvml" in globals():
                    pynvml.nvmlInit()
                else:
                    nvml_monitor.nvmlInit()
                self.nvml_initialized = True
                logger.info("NVML initialized successfully")
            except Exception as e:
                logger.error(f"Failed to initialize NVML: {e}")

    def _detect_gpus(self) -> None:
        """Detect available GPUs."""
        # First try to detect using PyTorch
        if HAS_TORCH:
            self.gpu_count = torch.cuda.device_count()
            if self.gpu_count > 0:
                logger.info(f"Detected {self.gpu_count} GPUs using PyTorch")
                return

        # Then try TensorFlow
        if HAS_TF:
            try:
                gpus = tf.config.list_physical_devices("GPU")
                self.gpu_count = len(gpus)
                if self.gpu_count > 0:
                    logger.info(f"Detected {self.gpu_count} GPUs using TensorFlow")
                    return
            except Exception:
                pass

        # Finally try NVML
        if self.nvml_initialized:
            try:
                if "pynvml" in globals():
                    self.gpu_count = pynvml.nvmlDeviceGetCount()
                else:
                    self.gpu_count = nvml_monitor.nvmlDeviceGetCount()
                logger.info(f"Detected {self.gpu_count} GPUs using NVML")
                return
            except Exception as e:
                logger.error(f"Failed to detect GPUs using NVML: {e}")

        logger.warning("No GPUs detected")
        self.gpu_count = 0

    def _update_gpu_info(self) -> None:
        """Update GPU information."""
        if self.gpu_count == 0:
            return

        with self._lock:
            self.current_info = {}

            # Get current info using PyTorch
            if HAS_TORCH and torch.cuda.is_available():
                for i in range(self.gpu_count):
                    try:
                        # Basic PyTorch info
                        props = torch.cuda.get_device_properties(i)
                        name = props.name
                        total_memory = props.total_memory // (1024 * 1024)  # Convert to MB

                        # Get memory usage
                        torch.cuda.set_device(i)
                        allocated = torch.cuda.memory_allocated() // (1024 * 1024)  # Convert to MB
                        reserved = torch.cuda.memory_reserved() // (1024 * 1024)  # Convert to MB
                        free_memory = total_memory - reserved

                        # Get additional info from NVML if available
                        temp = 0
                        util = 0
                        power_usage = 0
                        power_limit = 0
                        processes = []
                        performance_state = "unknown"

                        if self.nvml_initialized:
                            try:
                                if "pynvml" in globals():
                                    handle = pynvml.nvmlDeviceGetHandleByIndex(i)
                                    temp = pynvml.nvmlDeviceGetTemperature(
                                        handle, pynvml.NVML_TEMPERATURE_GPU
                                    )
                                    util = pynvml.nvmlDeviceGetUtilizationRates(handle).gpu
                                    power_usage = (
                                        pynvml.nvmlDeviceGetPowerUsage(handle) / 1000.0
                                    )  # Convert to W
                                    power_limit = (
                                        pynvml.nvmlDeviceGetPowerManagementLimit(handle) / 1000.0
                                    )  # Convert to W
                                    performance_state = pynvml.nvmlDeviceGetPerformanceState(handle)

                                    if self.enable_process_tracking:
                                        proc_info = pynvml.nvmlDeviceGetComputeRunningProcesses(
                                            handle
                                        )
                                        for proc in proc_info:
                                            try:
                                                process_name = pynvml.nvmlSystemGetProcessName(
                                                    proc.pid
                                                )
                                                processes.append(
                                                    {
                                                        "pid": proc.pid,
                                                        "name": process_name.decode("utf-8"),
                                                        "memory_usage": proc.usedGpuMemory
                                                        // (1024 * 1024),  # Convert to MB
                                                    }
                                                )
                                            except Exception:
                                                pass
                                else:
                                    handle = nvml_monitor.nvmlDeviceGetHandleByIndex(i)
                                    temp = nvml_monitor.nvmlDeviceGetTemperature(
                                        handle, 0
                                    )  # NVML_TEMPERATURE_GPU = 0
                                    util = nvml_monitor.nvmlDeviceGetUtilizationRates(handle).gpu
                                    power_usage = (
                                        nvml_monitor.nvmlDeviceGetPowerUsage(handle) / 1000.0
                                    )  # Convert to W
                                    power_limit = (
                                        nvml_monitor.nvmlDeviceGetPowerManagementLimit(handle)
                                        / 1000.0
                                    )  # Convert to W
                                    performance_state = str(
                                        nvml_monitor.nvmlDeviceGetPerformanceState(handle)
                                    )

                                    if self.enable_process_tracking:
                                        proc_info = (
                                            nvml_monitor.nvmlDeviceGetComputeRunningProcesses(
                                                handle
                                            )
                                        )
                                        for proc in proc_info:
                                            try:
                                                process_name = (
                                                    nvml_monitor.nvmlSystemGetProcessName(proc.pid)
                                                )
                                                processes.append(
                                                    {
                                                        "pid": proc.pid,
                                                        "name": process_name.decode("utf-8"),
                                                        "memory_usage": proc.usedGpuMemory
                                                        // (1024 * 1024),  # Convert to MB
                                                    }
                                                )
                                            except Exception:
                                                pass
                            except Exception as e:
                                logger.warning(f"Error getting NVML info for GPU {i}: {e}")

                        # Determine GPU status
                        status = GPUStatus.AVAILABLE
                        memory_usage_percent = 100 * (total_memory - free_memory) / total_memory

                        if (
                            memory_usage_percent > self.memory_threshold
                            or util > self.utilization_threshold
                        ):
                            status = GPUStatus.BUSY

                        if (
                            memory_usage_percent > 95
                            or util > 95
                            or temp > self.temperature_threshold
                        ):
                            status = GPUStatus.OVERLOADED

                        # Create GPUInfo object
                        gpu_info = GPUInfo(
                            id=i,
                            name=name,
                            total_memory=total_memory,
                            free_memory=free_memory,
                            used_memory=total_memory - free_memory,
                            temperature=temp,
                            utilization=util,
                            power_usage=power_usage,
                            power_limit=power_limit,
                            status=status,
                            processes=processes,
                            performance_state=str(performance_state),
                        )

                        self.current_info[i] = gpu_info

                        # Store in history if enabled
                        if self.enable_metrics_history:
                            self.gpu_metrics_history[i].append(
                                {
                                    "timestamp": time.time(),
                                    "utilization": util,
                                    "memory_used": total_memory - free_memory,
                                    "memory_total": total_memory,
                                    "temperature": temp,
                                    "power_usage": power_usage,
                                }
                            )

                    except Exception as e:
                        logger.error(f"Error updating info for GPU {i}: {e}")
                        self.current_info[i] = GPUInfo(
                            id=i,
                            name="Unknown (Error)",
                            total_memory=0,
                            free_memory=0,
                            used_memory=0,
                            temperature=0,
                            utilization=0,
                            power_usage=0,
                            power_limit=0,
                            status=GPUStatus.UNKNOWN,
                            processes=[],
                            performance_state="unknown",
                        )

            # If no PyTorch or no GPUs detected, try NVML directly
            elif self.nvml_initialized:
                for i in range(self.gpu_count):
                    try:
                        if "pynvml" in globals():
                            handle = pynvml.nvmlDeviceGetHandleByIndex(i)
                            name = pynvml.nvmlDeviceGetName(handle).decode("utf-8")
                            mem_info = pynvml.nvmlDeviceGetMemoryInfo(handle)
                            total_memory = mem_info.total // (1024 * 1024)  # Convert to MB
                            free_memory = mem_info.free // (1024 * 1024)  # Convert to MB
                            used_memory = mem_info.used // (1024 * 1024)  # Convert to MB
                            temp = pynvml.nvmlDeviceGetTemperature(
                                handle, pynvml.NVML_TEMPERATURE_GPU
                            )
                            util = pynvml.nvmlDeviceGetUtilizationRates(handle).gpu
                            power_usage = (
                                pynvml.nvmlDeviceGetPowerUsage(handle) / 1000.0
                            )  # Convert to W
                            power_limit = (
                                pynvml.nvmlDeviceGetPowerManagementLimit(handle) / 1000.0
                            )  # Convert to W
                            performance_state = pynvml.nvmlDeviceGetPerformanceState(handle)

                            processes = []
                            if self.enable_process_tracking:
                                proc_info = pynvml.nvmlDeviceGetComputeRunningProcesses(handle)
                                for proc in proc_info:
                                    try:
                                        process_name = pynvml.nvmlSystemGetProcessName(proc.pid)
                                        processes.append(
                                            {
                                                "pid": proc.pid,
                                                "name": process_name.decode("utf-8"),
                                                "memory_usage": proc.usedGpuMemory
                                                // (1024 * 1024),  # Convert to MB
                                            }
                                        )
                                    except Exception:
                                        pass
                        else:
                            handle = nvml_monitor.nvmlDeviceGetHandleByIndex(i)
                            name = nvml_monitor.nvmlDeviceGetName(handle).decode("utf-8")
                            mem_info = nvml_monitor.nvmlDeviceGetMemoryInfo(handle)
                            total_memory = mem_info.total // (1024 * 1024)  # Convert to MB
                            free_memory = mem_info.free // (1024 * 1024)  # Convert to MB
                            used_memory = mem_info.used // (1024 * 1024)  # Convert to MB
                            temp = nvml_monitor.nvmlDeviceGetTemperature(
                                handle, 0
                            )  # NVML_TEMPERATURE_GPU = 0
                            util = nvml_monitor.nvmlDeviceGetUtilizationRates(handle).gpu
                            power_usage = (
                                nvml_monitor.nvmlDeviceGetPowerUsage(handle) / 1000.0
                            )  # Convert to W
                            power_limit = (
                                nvml_monitor.nvmlDeviceGetPowerManagementLimit(handle) / 1000.0
                            )  # Convert to W
                            performance_state = str(
                                nvml_monitor.nvmlDeviceGetPerformanceState(handle)
                            )

                            processes = []
                            if self.enable_process_tracking:
                                proc_info = nvml_monitor.nvmlDeviceGetComputeRunningProcesses(
                                    handle
                                )
                                for proc in proc_info:
                                    try:
                                        process_name = nvml_monitor.nvmlSystemGetProcessName(
                                            proc.pid
                                        )
                                        processes.append(
                                            {
                                                "pid": proc.pid,
                                                "name": process_name.decode("utf-8"),
                                                "memory_usage": proc.usedGpuMemory
                                                // (1024 * 1024),  # Convert to MB
                                            }
                                        )
                                    except Exception:
                                        pass

                        # Determine GPU status
                        status = GPUStatus.AVAILABLE
                        memory_usage_percent = (
                            100 * used_memory / total_memory if total_memory > 0 else 0
                        )

                        if (
                            memory_usage_percent > self.memory_threshold
                            or util > self.utilization_threshold
                        ):
                            status = GPUStatus.BUSY

                        if (
                            memory_usage_percent > 95
                            or util > 95
                            or temp > self.temperature_threshold
                        ):
                            status = GPUStatus.OVERLOADED

                        # Create GPUInfo object
                        gpu_info = GPUInfo(
                            id=i,
                            name=name,
                            total_memory=total_memory,
                            free_memory=free_memory,
                            used_memory=used_memory,
                            temperature=temp,
                            utilization=util,
                            power_usage=power_usage,
                            power_limit=power_limit,
                            status=status,
                            processes=processes,
                            performance_state=str(performance_state),
                        )

                        self.current_info[i] = gpu_info

                        # Store in history if enabled
                        if self.enable_metrics_history:
                            self.gpu_metrics_history[i].append(
                                {
                                    "timestamp": time.time(),
                                    "utilization": util,
                                    "memory_used": used_memory,
                                    "memory_total": total_memory,
                                    "temperature": temp,
                                    "power_usage": power_usage,
                                }
                            )

                    except Exception as e:
                        logger.error(f"Error updating info for GPU {i} with NVML: {e}")
                        self.current_info[i] = GPUInfo(
                            id=i,
                            name="Unknown (Error)",
                            total_memory=0,
                            free_memory=0,
                            used_memory=0,
                            temperature=0,
                            utilization=0,
                            power_usage=0,
                            power_limit=0,
                            status=GPUStatus.UNKNOWN,
                            processes=[],
                            performance_state="unknown",
                        )

    def _monitor_loop(self) -> None:
        """GPU monitoring loop."""
        while not self._monitor_event.is_set():
            try:
                # Update GPU info
                self._update_gpu_info()

                # Log GPU status (debug level)
                for gpu_id, gpu_info in self.current_info.items():
                    logger.debug(
                        f"GPU {gpu_id} ({gpu_info.name}): {gpu_info.status.value}, "
                        f"Mem: {gpu_info.used_memory}/{gpu_info.total_memory}MB, "
                        f"Util: {gpu_info.utilization}%, Temp: {gpu_info.temperature}°C"
                    )

                # Check for overloaded GPUs (warning level)
                overloaded_gpus = [
                    gpu_id
                    for gpu_id, info in self.current_info.items()
                    if info.status == GPUStatus.OVERLOADED
                ]
                if overloaded_gpus:
                    logger.warning(f"Overloaded GPUs detected: {overloaded_gpus}")

            except Exception as e:
                logger.error(f"Error in GPU monitoring loop: {e}")

            # Wait for next interval or event
            self._monitor_event.wait(self.monitoring_interval)

    def start_monitoring(self) -> None:
        """Start GPU monitoring thread."""
        if self.is_running:
            return

        # Reset event
        self._monitor_event.clear()

        # Start monitoring thread
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()

        self.is_running = True
        logger.info("GPU monitoring started")

    def stop_monitoring(self) -> None:
        """Stop GPU monitoring thread."""
        if not self.is_running:
            return

        # Set event to stop thread
        self._monitor_event.set()

        # Wait for thread to stop
        if self._monitor_thread:
            self._monitor_thread.join(timeout=2.0)
            self._monitor_thread = None

        self.is_running = False
        logger.info("GPU monitoring stopped")

    def get_gpu_info(
        self, gpu_id: Optional[int] = None
    ) -> Union[Dict[int, GPUInfo], Optional[GPUInfo]]:
        """Get GPU information.

        Args:
            gpu_id: ID of the GPU to get info for, or None for all GPUs

        Returns:
            GPUInfo for the specified GPU, or dict of all GPUs if gpu_id is None
        """
        # Force update if not running in monitoring thread
        if not self.is_running:
            self._update_gpu_info()

        with self._lock:
            if gpu_id is not None:
                return self.current_info.get(gpu_id)
            return dict(self.current_info)

    def get_available_gpus(self) -> List[int]:
        """Get list of available GPU IDs.

        Returns:
            List of GPU IDs that are available
        """
        with self._lock:
            return [
                gpu_id
                for gpu_id, info in self.current_info.items()
                if info.status == GPUStatus.AVAILABLE
            ]

    def get_best_gpu(
        self, workload_type: Optional[str] = None, memory_required: Optional[int] = None
    ) -> Optional[int]:
        """Get the best GPU for a workload using the current allocation strategy.

        Args:
            workload_type: Type of workload for dedicated GPU allocation
            memory_required: Memory required for the workload in MB

        Returns:
            ID of the best GPU for the workload, or None if no suitable GPU is available
        """
        with self._lock:
            # Check for dedicated GPUs first
            if workload_type and workload_type in self.dedicated_gpus:
                dedicated_ids = self.dedicated_gpus[workload_type]
                available_dedicated = [
                    gpu_id
                    for gpu_id in dedicated_ids
                    if gpu_id in self.current_info
                    and self.current_info[gpu_id].status != GPUStatus.OVERLOADED
                    and (
                        memory_required is None
                        or self.current_info[gpu_id].free_memory >= memory_required
                    )
                ]
                if available_dedicated:
                    return self._select_from_candidates(available_dedicated)

            # No suitable dedicated GPU, use allocation strategy
            # First filter GPUs by memory requirement and not overloaded
            candidates = [
                gpu_id
                for gpu_id, info in self.current_info.items()
                if info.status != GPUStatus.OVERLOADED
                and (memory_required is None or info.free_memory >= memory_required)
            ]

            if not candidates:
                return None

            # Apply allocation strategy
            if self.allocation_strategy == GPUAllocationStrategy.ROUND_ROBIN:
                # Simple round-robin (use the next GPU after the last used one)
                last_used = (
                    max(self.active_allocations.values(), default=-1)
                    if self.active_allocations
                    else -1
                )
                for i in range(1, self.gpu_count + 1):
                    gpu_id = (last_used + i) % self.gpu_count
                    if gpu_id in candidates:
                        return gpu_id
                return candidates[0]  # Fallback

            if self.allocation_strategy == GPUAllocationStrategy.MEMORY_BASED:
                # Select GPU with most free memory
                return max(candidates, key=lambda gpu_id: self.current_info[gpu_id].free_memory)

            if self.allocation_strategy == GPUAllocationStrategy.UTILIZATION_BASED:
                # Select GPU with lowest utilization
                return min(candidates, key=lambda gpu_id: self.current_info[gpu_id].utilization)

            if self.allocation_strategy == GPUAllocationStrategy.TEMPERATURE_BASED:
                # Select GPU with lowest temperature
                return min(candidates, key=lambda gpu_id: self.current_info[gpu_id].temperature)

            if self.allocation_strategy == GPUAllocationStrategy.WEIGHTED:
                # Use weighted scoring based on multiple factors
                return self._weighted_allocation(candidates)

            # Default to memory-based
            return max(candidates, key=lambda gpu_id: self.current_info[gpu_id].free_memory)

    def _weighted_allocation(self, candidates: List[int]) -> int:
        """Use weighted scoring to select the best GPU.

        Args:
            candidates: List of candidate GPU IDs

        Returns:
            The selected GPU ID
        """
        if not candidates:
            return None

        scores = {}
        for gpu_id in candidates:
            info = self.current_info[gpu_id]

            # Calculate normalized scores (higher is better)
            memory_score = info.free_memory / max(1, info.total_memory)
            util_score = 1.0 - (info.utilization / 100.0)
            temp_score = 1.0 - (info.temperature / max(1, self.temperature_threshold))

            # Get process count
            process_count = len(info.processes)
            process_score = 1.0 / (process_count + 1)  # +1 to avoid division by zero

            # Combined weighted score
            # Weights can be adjusted based on importance
            scores[gpu_id] = (
                0.4 * memory_score + 0.3 * util_score + 0.2 * temp_score + 0.1 * process_score
            )

        # Return GPU with highest score
        return max(scores.items(), key=lambda x: x[1])[0]

    def _select_from_candidates(self, candidates: List[int]) -> int:
        """Select a GPU from candidates based on the current allocation strategy.

        Args:
            candidates: List of candidate GPU IDs

        Returns:
            The selected GPU ID
        """
        if not candidates:
            return None

        if len(candidates) == 1:
            return candidates[0]

        # Apply allocation strategy to the candidates
        if self.allocation_strategy == GPUAllocationStrategy.MEMORY_BASED:
            return max(candidates, key=lambda gpu_id: self.current_info[gpu_id].free_memory)

        if self.allocation_strategy == GPUAllocationStrategy.UTILIZATION_BASED:
            return min(candidates, key=lambda gpu_id: self.current_info[gpu_id].utilization)

        if self.allocation_strategy == GPUAllocationStrategy.TEMPERATURE_BASED:
            return min(candidates, key=lambda gpu_id: self.current_info[gpu_id].temperature)

        if self.allocation_strategy == GPUAllocationStrategy.WEIGHTED:
            return self._weighted_allocation(candidates)

        # Round-robin or default
        last_used = (
            max(self.active_allocations.values(), default=-1) if self.active_allocations else -1
        )
        for i in range(1, len(candidates) + 1):
            idx = (last_used + i) % len(candidates)
            if idx < len(candidates):
                return candidates[idx]
        return candidates[0]  # Fallback

    def allocate_gpu(
        self,
        workload_id: str,
        workload_type: Optional[str] = None,
        memory_required: Optional[int] = None,
    ) -> Optional[int]:
        """Allocate a GPU for a workload.

        Args:
            workload_id: Unique identifier for the workload
            workload_type: Type of workload for dedicated GPU allocation
            memory_required: Memory required for the workload in MB

        Returns:
            ID of the allocated GPU, or None if no suitable GPU is available
        """
        with self._lock:
            # Check if workload already has an allocation
            if workload_id in self.active_allocations:
                return self.active_allocations[workload_id]

            # Get best GPU
            gpu_id = self.get_best_gpu(workload_type, memory_required)

            if gpu_id is not None:
                # Record allocation
                self.active_allocations[workload_id] = gpu_id
                logger.info(f"Allocated GPU {gpu_id} for workload {workload_id}")
            else:
                logger.warning(f"No suitable GPU available for workload {workload_id}")

            return gpu_id

    def release_gpu(self, workload_id: str) -> bool:
        """Release a GPU allocation.

        Args:
            workload_id: Unique identifier for the workload

        Returns:
            True if the allocation was released, False if not found
        """
        with self._lock:
            if workload_id in self.active_allocations:
                gpu_id = self.active_allocations.pop(workload_id)
                logger.info(f"Released GPU {gpu_id} from workload {workload_id}")
                return True
            return False

    def get_active_allocations(self) -> Dict[str, int]:
        """Get active GPU allocations.

        Returns:
            Dict mapping workload IDs to GPU IDs
        """
        with self._lock:
            return dict(self.active_allocations)

    def get_gpu_metrics(self, gpu_id: Optional[int] = None) -> Dict[str, Any]:
        """Get GPU metrics.

        Args:
            gpu_id: ID of the GPU to get metrics for, or None for all GPUs

        Returns:
            Dict containing GPU metrics
        """
        with self._lock:
            if gpu_id is not None:
                if gpu_id not in self.current_info:
                    return {"error": f"GPU {gpu_id} not found"}

                info = self.current_info[gpu_id]

                # Get history for this GPU
                history = []
                if self.enable_metrics_history:
                    history = list(self.gpu_metrics_history[gpu_id])

                # Current metrics
                result = {
                    "gpu_id": gpu_id,
                    "name": info.name,
                    "status": info.status.value,
                    "memory": {
                        "total_mb": info.total_memory,
                        "used_mb": info.used_memory,
                        "free_mb": info.free_memory,
                        "utilization_percent": round(
                            100 * info.used_memory / max(1, info.total_memory), 2
                        ),
                    },
                    "utilization_percent": info.utilization,
                    "temperature_c": info.temperature,
                    "power": {
                        "usage_watts": info.power_usage,
                        "limit_watts": info.power_limit,
                        "utilization_percent": round(
                            100 * info.power_usage / max(1, info.power_limit), 2
                        ),
                    },
                    "performance_state": info.performance_state,
                    "processes": info.processes,
                    "history": history,
                }

                # Calculate trends
                if len(history) >= 2:
                    # Simple linear regression for utilization trend
                    utilization = [point["utilization"] for point in history]
                    memory_used = [point["memory_used"] for point in history]
                    memory_used_percent = [
                        point["memory_used"] / point["memory_total"] * 100 for point in history
                    ]
                    temperature = [point["temperature"] for point in history]

                    # Calculate change over time
                    util_trend = utilization[-1] - utilization[0]
                    mem_trend = memory_used_percent[-1] - memory_used_percent[0]
                    temp_trend = temperature[-1] - temperature[0]

                    result["trends"] = {
                        "utilization": util_trend,
                        "memory_usage": mem_trend,
                        "temperature": temp_trend,
                    }

                return result

            # Metrics for all GPUs
            results = {}
            for gpu_id in self.current_info:
                results[gpu_id] = self.get_gpu_metrics(gpu_id)
            return results

    def get_summary(self) -> Dict[str, Any]:
        """Get summary of GPU resources.

        Returns:
            Dict containing GPU resource summary
        """
        with self._lock:
            # Force update if not running in monitoring thread
            if not self.is_running:
                self._update_gpu_info()

            if not self.current_info:
                return {"gpu_count": 0, "status": "No GPUs detected"}

            # Count GPUs by status
            status_counts = {status.value: 0 for status in GPUStatus}
            for info in self.current_info.values():
                status_counts[info.status.value] += 1

            # Calculate aggregate metrics
            total_memory = sum(info.total_memory for info in self.current_info.values())
            used_memory = sum(info.used_memory for info in self.current_info.values())
            avg_utilization = sum(info.utilization for info in self.current_info.values()) / len(
                self.current_info
            )
            avg_temperature = sum(info.temperature for info in self.current_info.values()) / len(
                self.current_info
            )
            total_power = sum(info.power_usage for info in self.current_info.values())

            # Get busiest GPU
            if self.current_info:
                busiest_gpu_id = max(
                    self.current_info.keys(),
                    key=lambda gpu_id: self.current_info[gpu_id].utilization,
                )
                busiest_gpu = self.current_info[busiest_gpu_id]
            else:
                busiest_gpu = None

            return {
                "gpu_count": self.gpu_count,
                "status_counts": status_counts,
                "aggregate": {
                    "total_memory_mb": total_memory,
                    "used_memory_mb": used_memory,
                    "memory_utilization_percent": round(
                        100 * used_memory / max(1, total_memory), 2
                    ),
                    "avg_utilization_percent": round(avg_utilization, 2),
                    "avg_temperature_c": round(avg_temperature, 2),
                    "total_power_watts": round(total_power, 2),
                },
                "busiest_gpu": (
                    {
                        "id": busiest_gpu_id,
                        "name": busiest_gpu.name,
                        "utilization_percent": busiest_gpu.utilization,
                        "memory_utilization_percent": round(
                            100 * busiest_gpu.used_memory / max(1, busiest_gpu.total_memory), 2
                        ),
                    }
                    if busiest_gpu
                    else None
                ),
                "active_allocations": len(self.active_allocations),
                "allocation_strategy": self.allocation_strategy.value,
                "monitoring_active": self.is_running,
            }

    def update_configuration(
        self,
        allocation_strategy: Optional[GPUAllocationStrategy] = None,
        utilization_threshold: Optional[int] = None,
        memory_threshold: Optional[int] = None,
        temperature_threshold: Optional[int] = None,
        monitoring_interval: Optional[float] = None,
        dedicated_gpus: Optional[Dict[str, List[int]]] = None,
    ) -> Dict[str, Any]:
        """Update configuration parameters.

        Args:
            allocation_strategy: Strategy for allocating GPUs to workloads
            utilization_threshold: Threshold for GPU utilization in %
            memory_threshold: Threshold for GPU memory usage in %
            temperature_threshold: Threshold for GPU temperature in °C
            monitoring_interval: Interval for monitoring GPU resources in seconds
            dedicated_gpus: Mapping of workload types to dedicated GPU IDs

        Returns:
            Dict containing current configuration
        """
        with self._lock:
            if allocation_strategy is not None:
                self.allocation_strategy = allocation_strategy

            if utilization_threshold is not None:
                self.utilization_threshold = max(0, min(100, utilization_threshold))

            if memory_threshold is not None:
                self.memory_threshold = max(0, min(100, memory_threshold))

            if temperature_threshold is not None:
                self.temperature_threshold = max(0, temperature_threshold)

            if monitoring_interval is not None:
                self.monitoring_interval = max(0.1, monitoring_interval)

            if dedicated_gpus is not None:
                self.dedicated_gpus = dedicated_gpus

            return {
                "allocation_strategy": self.allocation_strategy.value,
                "utilization_threshold": self.utilization_threshold,
                "memory_threshold": self.memory_threshold,
                "temperature_threshold": self.temperature_threshold,
                "monitoring_interval": self.monitoring_interval,
                "dedicated_gpus": self.dedicated_gpus,
                "process_tracking": self.enable_process_tracking,
                "metrics_history": self.enable_metrics_history,
                "metrics_history_size": self.metrics_history_size,
            }

    def cleanup(self) -> None:
        """Clean up resources."""
        self.stop_monitoring()

        # Clear active allocations
        with self._lock:
            self.active_allocations.clear()
            self.gpu_metrics_history.clear()

        # Shutdown NVML if initialized
        if self.nvml_initialized:
            try:
                if "pynvml" in globals():
                    pynvml.nvmlShutdown()
                else:
                    nvml_monitor.nvmlShutdown()
                logger.info("NVML shutdown successfully")
            except Exception as e:
                logger.error(f"Failed to shutdown NVML: {e}")


# Create singleton instance with default settings
gpu_resource_monitor = GPUResourceMonitor(
    monitoring_interval=5.0,
    allocation_strategy=GPUAllocationStrategy.WEIGHTED,
    utilization_threshold=80,
    memory_threshold=85,
    temperature_threshold=80,
    enable_process_tracking=True,
    enable_metrics_history=True,
    metrics_history_size=120,  # 10 minutes of history at 5-second intervals
)

# Start monitoring automatically if GPUs are detected
if gpu_resource_monitor.gpu_count > 0:
    gpu_resource_monitor.start_monitoring()
    logger.info(f"Started GPU monitoring for {gpu_resource_monitor.gpu_count} GPUs")
else:
    logger.warning("No GPUs detected, GPU monitoring not started automatically")


# Async wrapper for GPUResourceMonitor
class AsyncGPUResourceMonitor:
    """Async wrapper for GPUResourceMonitor."""

    def __init__(
        self, monitor: GPUResourceMonitor, event_loop: Optional[asyncio.AbstractEventLoop] = None
    ):
        """Initialize the async GPU resource monitor wrapper.

        Args:
            monitor: The GPU resource monitor to wrap
            event_loop: Event loop to use
        """
        self.monitor = monitor
        try:
            self.loop = event_loop or asyncio.get_running_loop()
        except RuntimeError:
            self.loop = asyncio.new_event_loop()

    async def get_gpu_info(
        self, gpu_id: Optional[int] = None
    ) -> Union[Dict[int, GPUInfo], Optional[GPUInfo]]:
        """Get GPU information asynchronously.

        Args:
            gpu_id: ID of the GPU to get info for, or None for all GPUs

        Returns:
            GPUInfo for the specified GPU, or dict of all GPUs if gpu_id is None
        """
        return await self.loop.run_in_executor(None, lambda: self.monitor.get_gpu_info(gpu_id))

    async def get_available_gpus(self) -> List[int]:
        """Get list of available GPU IDs asynchronously.

        Returns:
            List of GPU IDs that are available
        """
        return await self.loop.run_in_executor(None, self.monitor.get_available_gpus)

    async def get_best_gpu(
        self, workload_type: Optional[str] = None, memory_required: Optional[int] = None
    ) -> Optional[int]:
        """Get the best GPU for a workload asynchronously.

        Args:
            workload_type: Type of workload for dedicated GPU allocation
            memory_required: Memory required for the workload in MB

        Returns:
            ID of the best GPU for the workload, or None if no suitable GPU is available
        """
        return await self.loop.run_in_executor(
            None, lambda: self.monitor.get_best_gpu(workload_type, memory_required)
        )

    async def allocate_gpu(
        self,
        workload_id: str,
        workload_type: Optional[str] = None,
        memory_required: Optional[int] = None,
    ) -> Optional[int]:
        """Allocate a GPU for a workload asynchronously.

        Args:
            workload_id: Unique identifier for the workload
            workload_type: Type of workload for dedicated GPU allocation
            memory_required: Memory required for the workload in MB

        Returns:
            ID of the allocated GPU, or None if no suitable GPU is available
        """
        return await self.loop.run_in_executor(
            None, lambda: self.monitor.allocate_gpu(workload_id, workload_type, memory_required)
        )

    async def release_gpu(self, workload_id: str) -> bool:
        """Release a GPU allocation asynchronously.

        Args:
            workload_id: Unique identifier for the workload

        Returns:
            True if the allocation was released, False if not found
        """
        return await self.loop.run_in_executor(None, lambda: self.monitor.release_gpu(workload_id))

    async def get_active_allocations(self) -> Dict[str, int]:
        """Get active GPU allocations asynchronously.

        Returns:
            Dict mapping workload IDs to GPU IDs
        """
        return await self.loop.run_in_executor(None, self.monitor.get_active_allocations)

    async def get_gpu_metrics(self, gpu_id: Optional[int] = None) -> Dict[str, Any]:
        """Get GPU metrics asynchronously.

        Args:
            gpu_id: ID of the GPU to get metrics for, or None for all GPUs

        Returns:
            Dict containing GPU metrics
        """
        return await self.loop.run_in_executor(None, lambda: self.monitor.get_gpu_metrics(gpu_id))

    async def get_summary(self) -> Dict[str, Any]:
        """Get summary of GPU resources asynchronously.

        Returns:
            Dict containing GPU resource summary
        """
        return await self.loop.run_in_executor(None, self.monitor.get_summary)

    async def update_configuration(self, **kwargs: Any) -> Dict[str, Any]:
        """Update configuration parameters asynchronously.

        Args:
            **kwargs: Configuration parameters to update

        Returns:
            Dict containing current configuration
        """
        return await self.loop.run_in_executor(
            None, lambda: self.monitor.update_configuration(**kwargs)
        )


# Create async wrapper for the singleton monitor
async_gpu_resource_monitor = AsyncGPUResourceMonitor(gpu_resource_monitor)
