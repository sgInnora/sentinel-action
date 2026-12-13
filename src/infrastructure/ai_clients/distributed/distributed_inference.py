"""
Distributed Inference Module for AI Service

This module enables distributed inference across multiple GPUs, improving throughput
and latency for AI workloads through intelligent task distribution, load balancing,
and parallel execution.
"""

import asyncio
import json
import logging
import os
import queue
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import numpy as np


# Configure logging
logging.basicConfig(level=logging.INFO)


logger = logging.getLogger(__name__)

# Try to import GPU resource monitor
try:
    from ..optimization.gpu_monitor import GPUAllocationStrategy, gpu_resource_monitor

    HAS_GPU_MONITOR = True
except ImportError:
    HAS_GPU_MONITOR = False
    logger.warning("GPU resource monitor not available, will use basic GPU distribution")

# Try to import required ML frameworks
try:
    import torch

    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    logger.warning("PyTorch not available, some distributed features will be limited")

try:
    import tensorflow as tf

    HAS_TF = True
except ImportError:
    HAS_TF = False
    logger.warning("TensorFlow not available, some distributed features will be limited")


class DistributionStrategy(Enum):
    """Enum for inference distribution strategies."""

    ROUND_ROBIN = "round_robin"
    DATA_PARALLEL = "data_parallel"
    MODEL_PARALLEL = "model_parallel"
    PIPELINE = "pipeline"
    DYNAMIC = "dynamic"


class ModelParallelType(Enum):
    """Enum for model parallel distribution types."""

    LAYER_WISE = "layer_wise"
    TENSOR_PARALLEL = "tensor_parallel"
    SEQUENCE_PARALLEL = "sequence_parallel"


@dataclass
class DistributedInferenceConfig:
    """Configuration for distributed inference."""

    strategy: DistributionStrategy = DistributionStrategy.DATA_PARALLEL
    model_parallel_type: Optional[ModelParallelType] = None
    num_workers: int = 2
    batch_size: int = 8
    max_concurrency: int = 4
    timeout: float = 30.0
    enable_fallback: bool = True
    priority_workloads: Dict[str, int] = (
        None  # workload_type -> priority (higher is more important)
    )
    dedicated_devices: Dict[str, List[int]] = None  # workload_type -> list of device IDs
    device_weights: Dict[int, float] = None  # device_id -> weight (higher means more work)


class InferenceTask:
    """A single inference task that can be distributed."""

    def __init__(
        self,
        task_id: str,
        model_id: str,
        inputs: Any,
        workload_type: str = "default",
        priority: int = 0,
        timeout: Optional[float] = None,
        callback: Optional[Callable] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Initialize an inference task.

        Args:
            task_id: Unique identifier for the task
            model_id: ID of the model to use for inference
            inputs: Input data for inference
            workload_type: Type of workload for allocation decisions
            priority: Priority of the task (higher is more important)
            timeout: Timeout for the task in seconds
            callback: Callback function to call with results
            metadata: Additional metadata for the task
        """
        self.task_id = task_id
        self.model_id = model_id
        self.inputs = inputs
        self.workload_type = workload_type
        self.priority = priority
        self.created_at = time.time()
        self.timeout = timeout
        self.callback = callback
        self.metadata = metadata or {}
        self.result = None
        self.error = None
        self.status = "created"
        self.device_id = None
        self.worker_id = None
        self.completed_at = None
        self.processing_time = None


class InferenceWorker:
    """Worker for processing inference tasks on a specific device."""

    def __init__(
        self,
        worker_id: str,
        device_id: int,
        model_cache: Dict[str, Any],
        load_model_fn: Callable,
        run_inference_fn: Callable,
        max_batch_size: int = 8,
        preload_models: Optional[List[str]] = None,
    ):
        """Initialize an inference worker.

        Args:
            worker_id: Unique identifier for the worker
            device_id: ID of the device to use
            model_cache: Shared model cache
            load_model_fn: Function to load a model
            run_inference_fn: Function to run inference
            max_batch_size: Maximum batch size for this worker
            preload_models: List of model IDs to preload
        """
        self.worker_id = worker_id
        self.device_id = device_id
        self.model_cache = model_cache
        self.load_model_fn = load_model_fn
        self.run_inference_fn = run_inference_fn
        self.max_batch_size = max_batch_size
        self.active = False
        self.current_task = None
        self.current_batch = []
        self.tasks_processed = 0
        self.errors = 0
        self.total_processing_time = 0.0
        self.start_time = None
        self.lock = threading.Lock()
        self.task_queue = queue.PriorityQueue()
        self.thread = None
        self.preloaded_models = set()
        self.device_type = "cpu"

        # Initialize device
        self._initialize_device()

        # Preload models if specified
        if preload_models:
            for model_id in preload_models:
                self._preload_model(model_id)

    def _initialize_device(self) -> None:
        """Initialize the device for inference."""
        try:
            if HAS_TORCH:
                if self.device_id >= 0 and torch.cuda.is_available():
                    self.device_type = f"cuda:{self.device_id}"
                    # Set device for this thread
                    torch.cuda.set_device(self.device_id)
                    logger.info(
                        f"Worker {self.worker_id} using CUDA device {self.device_id}: {torch.cuda.get_device_name(self.device_id)}"
                    )
                else:
                    self.device_type = "cpu"
                    logger.info(f"Worker {self.worker_id} using CPU")

            elif HAS_TF:
                # For TensorFlow, we use the TF-specific device naming
                if self.device_id >= 0:
                    self.device_type = f"/device:GPU:{self.device_id}"
                    # Limit to this GPU only
                    gpus = tf.config.list_physical_devices("GPU")
                    if gpus and self.device_id < len(gpus):
                        tf.config.set_visible_devices(gpus[self.device_id], "GPU")
                        logger.info(
                            f"Worker {self.worker_id} using TensorFlow GPU {self.device_id}"
                        )
                    else:
                        self.device_type = "/device:CPU:0"
                        logger.info(
                            f"Worker {self.worker_id} using TensorFlow CPU (requested GPU {self.device_id} not available)"
                        )
                else:
                    self.device_type = "/device:CPU:0"
                    logger.info(f"Worker {self.worker_id} using TensorFlow CPU")

            else:
                # Fall back to CPU
                self.device_type = "cpu"
                logger.info(f"Worker {self.worker_id} using CPU (no ML frameworks detected)")

        except Exception as e:
            logger.error(f"Error initializing device for worker {self.worker_id}: {e}")
            self.device_type = "cpu"
            logger.info(f"Worker {self.worker_id} falling back to CPU")

    def _preload_model(self, model_id: str) -> bool:
        """Preload a model for inference.

        Args:
            model_id: ID of the model to preload

        Returns:
            True if the model was preloaded successfully, False otherwise
        """
        if model_id in self.preloaded_models:
            return True

        try:
            # Check if model is already in cache
            if model_id in self.model_cache:
                self.preloaded_models.add(model_id)
                return True

            # Load model
            self.load_model_fn(model_id, self.device_type)
            self.preloaded_models.add(model_id)
            logger.info(
                f"Worker {self.worker_id} preloaded model {model_id} on device {self.device_type}"
            )
            return True

        except Exception as e:
            logger.error(f"Error preloading model {model_id} for worker {self.worker_id}: {e}")
            return False

    def start(self) -> None:
        """Start the worker thread."""
        if self.active:
            return

        self.active = True
        self.start_time = time.time()
        self.thread = threading.Thread(target=self._worker_loop, daemon=True)
        self.thread.start()
        logger.info(f"Worker {self.worker_id} started on device {self.device_type}")

    def stop(self) -> None:
        """Stop the worker thread."""
        if not self.active:
            return

        self.active = False
        if self.thread:
            self.thread.join(timeout=2.0)
            self.thread = None

        logger.info(f"Worker {self.worker_id} stopped")

    def add_task(self, task: InferenceTask) -> None:
        """Add a task to the worker's queue.

        Args:
            task: The inference task to add
        """
        with self.lock:
            # Update task status and device
            task.status = "queued"
            task.device_id = self.device_id
            task.worker_id = self.worker_id

            # Add to queue with priority
            self.task_queue.put((-task.priority, task.created_at, task))

            logger.debug(
                f"Worker {self.worker_id} queued task {task.task_id} (priority {task.priority})"
            )

    def get_stats(self) -> Dict[str, Any]:
        """Get worker statistics.

        Returns:
            Dict containing worker statistics
        """
        with self.lock:
            uptime = time.time() - (self.start_time or time.time())
            tasks_per_second = self.tasks_processed / max(1.0, uptime)

            return {
                "worker_id": self.worker_id,
                "device_id": self.device_id,
                "device_type": self.device_type,
                "status": "active" if self.active else "inactive",
                "tasks_processed": self.tasks_processed,
                "errors": self.errors,
                "error_rate": (
                    self.errors / max(1, self.tasks_processed) if self.tasks_processed > 0 else 0
                ),
                "avg_processing_time": self.total_processing_time / max(1, self.tasks_processed),
                "uptime_seconds": uptime,
                "throughput_tasks_per_second": tasks_per_second,
                "queue_size": self.task_queue.qsize(),
                "current_task": self.current_task.task_id if self.current_task else None,
                "preloaded_models": list(self.preloaded_models),
            }

    def _worker_loop(self) -> None:
        """Main worker loop for processing tasks."""
        while self.active:
            try:
                # Get tasks for a batch
                batch = self._collect_batch()

                if not batch:
                    # No tasks to process, sleep briefly
                    time.sleep(0.01)
                    continue

                # Process the batch
                self._process_batch(batch)

            except Exception as e:
                logger.error(f"Error in worker {self.worker_id} loop: {e}")
                time.sleep(0.1)  # Sleep briefly to avoid tight loop on persistent errors

    def _collect_batch(self) -> List[InferenceTask]:
        """Collect tasks for a batch.

        Returns:
            List of tasks for the batch
        """
        batch = []
        max_size = self.max_batch_size

        with self.lock:
            # Try to fill the batch with up to max_batch_size tasks
            while len(batch) < max_size and not self.task_queue.empty():
                try:
                    # Get the highest priority task
                    _, _, task = self.task_queue.get_nowait()

                    # Check if task has timed out
                    if task.timeout and (time.time() - task.created_at) > task.timeout:
                        # Task timed out, mark as error
                        task.status = "timeout"
                        task.error = "Task timed out before processing"
                        task.completed_at = time.time()

                        # Call callback if provided
                        if task.callback:
                            try:
                                task.callback(task)
                            except Exception as e:
                                logger.error(f"Error in task callback for {task.task_id}: {e}")

                        continue

                    # Check if all tasks in batch are for the same model
                    # For simplicity, currently we only batch tasks for the same model
                    if batch and task.model_id != batch[0].model_id:
                        # Different model, put back in queue for next batch
                        self.task_queue.put((-task.priority, task.created_at, task))
                        break

                    # Add to batch
                    batch.append(task)
                    task.status = "batched"

                except queue.Empty:
                    break

        return batch

    def _process_batch(self, batch: List[InferenceTask]) -> None:
        """Process a batch of tasks.

        Args:
            batch: List of tasks to process
        """
        if not batch:
            return

        # Update current batch
        self.current_batch = batch
        start_time = time.time()

        # Use the first task for logging and tracking
        self.current_task = batch[0]
        model_id = batch[0].model_id

        try:
            # Load model if not preloaded
            if model_id not in self.preloaded_models:
                self._preload_model(model_id)

            # Prepare batch inputs
            # This is a simplified example; in practice, this would depend on the model type
            batch_inputs = [task.inputs for task in batch]

            # Update task status
            for task in batch:
                task.status = "processing"

            # Run inference
            results = self.run_inference_fn(model_id, batch_inputs, self.device_type)

            # Update task results
            for i, task in enumerate(batch):
                task.result = results[i] if i < len(results) else None
                task.status = "completed"
                task.completed_at = time.time()
                task.processing_time = task.completed_at - start_time

                # Call callback if provided
                if task.callback:
                    try:
                        task.callback(task)
                    except Exception as e:
                        logger.error(f"Error in task callback for {task.task_id}: {e}")

            # Update statistics
            processing_time = time.time() - start_time

            with self.lock:
                self.tasks_processed += len(batch)
                self.total_processing_time += processing_time

            logger.debug(
                f"Worker {self.worker_id} processed batch of {len(batch)} tasks for model {model_id} "
                f"in {processing_time:.3f}s ({len(batch) / processing_time:.2f} tasks/s)"
            )

        except Exception as e:
            logger.error(
                f"Error processing batch for model {model_id} on worker {self.worker_id}: {e}"
            )

            # Mark all tasks as error
            for task in batch:
                task.status = "error"
                task.error = str(e)
                task.completed_at = time.time()

                # Call callback if provided
                if task.callback:
                    try:
                        task.callback(task)
                    except Exception as callback_error:
                        logger.error(f"Error in task callback for {task.task_id}: {callback_error}")

            with self.lock:
                self.errors += len(batch)

        finally:
            # Clear current batch and task
            self.current_batch = []
            self.current_task = None


class DistributedInferenceManager:
    """Manager for distributed inference across multiple devices."""

    def __init__(
        self,
        config: DistributedInferenceConfig = None,
        load_model_fn: Optional[Callable] = None,
        run_inference_fn: Optional[Callable] = None,
    ):
        """Initialize the distributed inference manager.

        Args:
            config: Configuration for distributed inference
            load_model_fn: Function to load a model
            run_inference_fn: Function to run inference
        """
        self.config = config or DistributedInferenceConfig()
        self.load_model_fn = load_model_fn
        self.run_inference_fn = run_inference_fn
        self.workers: Dict[str, InferenceWorker] = {}
        self.model_cache: Dict[str, Any] = {}
        self.active = False
        self.tasks: Dict[str, InferenceTask] = {}
        self.task_results = {}
        self.lock = threading.Lock()
        self.workers_lock = threading.Lock()
        self.executor = ThreadPoolExecutor(max_workers=self.config.max_concurrency)
        self.start_time = None
        self.total_tasks = 0
        self.completed_tasks = 0
        self.errors = 0
        self.workload_stats: Dict[str, Dict[str, Any]] = {}

        # Initialize workers based on available GPUs
        self._initialize_workers()

    def _initialize_workers(self) -> None:
        """Initialize inference workers based on available devices."""
        with self.workers_lock:
            if HAS_GPU_MONITOR and gpu_resource_monitor.gpu_count > 0:
                # Use GPU monitor to initialize workers with proper GPU selection
                for i in range(min(self.config.num_workers, gpu_resource_monitor.gpu_count)):
                    # Worker ID format: worker-{device_id}-{timestamp}
                    worker_id = f"worker-{i}-{int(time.time())}"
                    worker = InferenceWorker(
                        worker_id=worker_id,
                        device_id=i,
                        model_cache=self.model_cache,
                        load_model_fn=self.load_model_fn or self._default_load_model,
                        run_inference_fn=self.run_inference_fn or self._default_run_inference,
                        max_batch_size=self.config.batch_size,
                    )
                    self.workers[worker_id] = worker

                logger.info(f"Initialized {len(self.workers)} workers using GPU monitoring")

            elif HAS_TORCH and torch.cuda.is_available():
                # Use PyTorch to detect GPUs
                num_gpus = torch.cuda.device_count()
                for i in range(min(self.config.num_workers, num_gpus)):
                    worker_id = f"worker-{i}-{int(time.time())}"
                    worker = InferenceWorker(
                        worker_id=worker_id,
                        device_id=i,
                        model_cache=self.model_cache,
                        load_model_fn=self.load_model_fn or self._default_load_model,
                        run_inference_fn=self.run_inference_fn or self._default_run_inference,
                        max_batch_size=self.config.batch_size,
                    )
                    self.workers[worker_id] = worker

                logger.info(f"Initialized {len(self.workers)} workers using PyTorch CUDA detection")

            elif HAS_TF:
                # Use TensorFlow to detect GPUs
                gpus = tf.config.list_physical_devices("GPU")
                for i in range(min(self.config.num_workers, len(gpus))):
                    worker_id = f"worker-{i}-{int(time.time())}"
                    worker = InferenceWorker(
                        worker_id=worker_id,
                        device_id=i,
                        model_cache=self.model_cache,
                        load_model_fn=self.load_model_fn or self._default_load_model,
                        run_inference_fn=self.run_inference_fn or self._default_run_inference,
                        max_batch_size=self.config.batch_size,
                    )
                    self.workers[worker_id] = worker

                logger.info(
                    f"Initialized {len(self.workers)} workers using TensorFlow GPU detection"
                )

            # Fallback to CPU workers if no GPUs detected
            if not self.workers:
                for i in range(self.config.num_workers):
                    worker_id = f"cpu-worker-{i}-{int(time.time())}"
                    worker = InferenceWorker(
                        worker_id=worker_id,
                        device_id=-1,  # -1 indicates CPU
                        model_cache=self.model_cache,
                        load_model_fn=self.load_model_fn or self._default_load_model,
                        run_inference_fn=self.run_inference_fn or self._default_run_inference,
                        max_batch_size=self.config.batch_size,
                    )
                    self.workers[worker_id] = worker

                logger.info(f"Initialized {len(self.workers)} CPU workers as fallback")

    def _default_load_model(self, model_id: str, device_type: str) -> Any:
        """Default model loading function.

        Args:
            model_id: ID of the model to load
            device_type: Device type to load the model on

        Returns:
            The loaded model
        """
        # This is a simplified placeholder. In a real implementation,
        # this would load models based on the model ID and device type.
        logger.warning(f"Using default model loading function for {model_id} on {device_type}")

        # Simple dummy model
        class DummyModel:
            def __init__(self, model_id: Any, device_type: Any) -> None:
                self.model_id = model_id
                self.device_type = device_type

            def __call__(self, inputs: Any) -> Any:
                return [f"Dummy output for {input}" for input in inputs]

        # Cache the model
        if model_id not in self.model_cache:
            self.model_cache[model_id] = DummyModel(model_id, device_type)

        return self.model_cache[model_id]

    def _default_run_inference(
        self, model_id: str, inputs: List[Any], device_type: str
    ) -> List[Any]:
        """Default inference function.

        Args:
            model_id: ID of the model to use
            inputs: Input data for inference
            device_type: Device type to run inference on

        Returns:
            List of inference results
        """
        # This is a simplified placeholder. In a real implementation,
        # this would run inference using the specified model and inputs.
        logger.warning(f"Using default inference function for {model_id} on {device_type}")

        # Load model if not in cache
        if model_id not in self.model_cache:
            self._default_load_model(model_id, device_type)

        # Get model from cache and run inference
        model = self.model_cache[model_id]
        return model(inputs)

    def start(self) -> None:
        """Start the distributed inference manager."""
        if self.active:
            return

        self.active = True
        self.start_time = time.time()

        # Start all workers
        with self.workers_lock:
            for worker in self.workers.values():
                worker.start()

        logger.info(f"Distributed inference manager started with {len(self.workers)} workers")

    def stop(self) -> None:
        """Stop the distributed inference manager."""
        if not self.active:
            return

        self.active = False

        # Stop all workers
        with self.workers_lock:
            for worker in self.workers.values():
                worker.stop()

        # Shutdown executor
        self.executor.shutdown(wait=False)

        logger.info("Distributed inference manager stopped")

    def submit_task(
        self,
        model_id: str,
        inputs: Any,
        workload_type: str = "default",
        priority: int = 0,
        timeout: Optional[float] = None,
        callback: Optional[Callable] = None,
        metadata: Optional[Dict[str, Any]] = None,
        task_id: Optional[str] = None,
    ) -> str:
        """Submit a task for distributed inference.

        Args:
            model_id: ID of the model to use
            inputs: Input data for inference
            workload_type: Type of workload for allocation decisions
            priority: Priority of the task (higher is more important)
            timeout: Timeout for the task in seconds
            callback: Callback function to call with results
            metadata: Additional metadata for the task
            task_id: Optional task ID, will be generated if not provided

        Returns:
            Task ID
        """
        if not self.active:
            raise RuntimeError("Distributed inference manager is not running")

        task_id = task_id or str(uuid.uuid4())

        # Create task
        task = InferenceTask(
            task_id=task_id,
            model_id=model_id,
            inputs=inputs,
            workload_type=workload_type,
            priority=priority,
            timeout=timeout or self.config.timeout,
            callback=callback,
            metadata=metadata,
        )

        # Store task
        with self.lock:
            self.tasks[task_id] = task
            self.total_tasks += 1

            # Update workload stats
            if workload_type not in self.workload_stats:
                self.workload_stats[workload_type] = {
                    "total": 0,
                    "completed": 0,
                    "errors": 0,
                    "avg_processing_time": 0.0,
                    "total_processing_time": 0.0,
                }
            self.workload_stats[workload_type]["total"] += 1

        # Submit task to worker
        self._distribute_task(task)

        return task_id

    def _distribute_task(self, task: InferenceTask) -> None:
        """Distribute a task to a worker based on the distribution strategy.

        Args:
            task: The task to distribute
        """
        strategy = self.config.strategy

        if strategy == DistributionStrategy.ROUND_ROBIN:
            self._distribute_round_robin(task)
        elif strategy == DistributionStrategy.DATA_PARALLEL:
            self._distribute_data_parallel(task)
        elif strategy == DistributionStrategy.MODEL_PARALLEL:
            self._distribute_model_parallel(task)
        elif strategy == DistributionStrategy.PIPELINE:
            self._distribute_pipeline(task)
        elif strategy == DistributionStrategy.DYNAMIC:
            self._distribute_dynamic(task)
        else:
            # Default to round-robin
            self._distribute_round_robin(task)

    def _distribute_round_robin(self, task: InferenceTask) -> None:
        """Distribute task using round-robin strategy.

        Args:
            task: The task to distribute
        """
        with self.workers_lock:
            if not self.workers:
                self._handle_distribution_failure(task, "No workers available")
                return

            # Check for dedicated devices first
            if (
                self.config.dedicated_devices
                and task.workload_type in self.config.dedicated_devices
                and self.config.dedicated_devices[task.workload_type]
            ):
                dedicated_devices = self.config.dedicated_devices[task.workload_type]
                dedicated_workers = [
                    w for w in self.workers.values() if w.device_id in dedicated_devices
                ]

                if dedicated_workers:
                    # Use round-robin among dedicated workers based on task count
                    worker_idx = self.total_tasks % len(dedicated_workers)
                    worker = dedicated_workers[worker_idx]
                    worker.add_task(task)
                    return

            # No dedicated worker available or no match, use regular round-robin
            worker_list = list(self.workers.values())
            worker_idx = self.total_tasks % len(worker_list)
            worker = worker_list[worker_idx]
            worker.add_task(task)

    def _distribute_data_parallel(self, task: InferenceTask) -> None:
        """Distribute task using data-parallel strategy.

        In data-parallel mode, we replicate the model across workers and
        divide the input data among them.

        Args:
            task: The task to distribute
        """
        # For now, this is similar to round-robin, but in a real implementation
        # would split the input data across workers and then combine results
        self._distribute_round_robin(task)

    def _distribute_model_parallel(self, task: InferenceTask) -> None:
        """Distribute task using model-parallel strategy.

        In model-parallel mode, we split the model across workers and
        chain the processing.

        Args:
            task: The task to distribute
        """
        # This requires a specialized implementation based on the model and framework
        # For now, fall back to round-robin
        logger.warning(
            "Model parallel distribution not fully implemented, falling back to round-robin"
        )
        self._distribute_round_robin(task)

    def _distribute_pipeline(self, task: InferenceTask) -> None:
        """Distribute task using pipeline strategy.

        In pipeline mode, we create a processing pipeline across workers,
        with each stage handled by different workers.

        Args:
            task: The task to distribute
        """
        # This requires a specialized implementation based on the model and framework
        # For now, fall back to round-robin
        logger.warning("Pipeline distribution not fully implemented, falling back to round-robin")
        self._distribute_round_robin(task)

    def _distribute_dynamic(self, task: InferenceTask) -> None:
        """Distribute task using dynamic strategy based on worker load and task requirements.

        Args:
            task: The task to distribute
        """
        with self.workers_lock:
            if not self.workers:
                self._handle_distribution_failure(task, "No workers available")
                return

            # Check for dedicated devices first
            if (
                self.config.dedicated_devices
                and task.workload_type in self.config.dedicated_devices
                and self.config.dedicated_devices[task.workload_type]
            ):
                dedicated_devices = self.config.dedicated_devices[task.workload_type]
                dedicated_workers = [
                    w for w in self.workers.values() if w.device_id in dedicated_devices
                ]

                if dedicated_workers:
                    # Find worker with the smallest queue
                    worker = min(dedicated_workers, key=lambda w: w.task_queue.qsize())
                    worker.add_task(task)
                    return

            # No dedicated worker available or no match
            # Calculate worker scores based on queue size, task history, and device weights
            worker_scores = {}

            for worker_id, worker in self.workers.items():
                # Base score inversely proportional to queue size
                queue_size = worker.task_queue.qsize()
                queue_score = 1.0 / (queue_size + 1.0)

                # Performance score based on processing speed
                stats = worker.get_stats()
                performance_score = 1.0
                if stats["tasks_processed"] > 0:
                    # Inverse of average processing time (faster is better)
                    avg_time = stats["avg_processing_time"]
                    performance_score = 1.0 / max(0.001, avg_time)

                # Device weight from configuration
                device_weight = 1.0
                if self.config.device_weights and worker.device_id in self.config.device_weights:
                    device_weight = self.config.device_weights[worker.device_id]

                # Combine scores with weights
                worker_scores[worker_id] = (
                    0.5 * queue_score + 0.3 * performance_score + 0.2 * device_weight
                )

            # Select worker with highest score
            best_worker_id = max(worker_scores.items(), key=lambda x: x[1])[0]
            self.workers[best_worker_id].add_task(task)

    def _handle_distribution_failure(self, task: InferenceTask, error_message: str) -> None:
        """Handle failure to distribute a task.

        Args:
            task: The task that failed to be distributed
            error_message: Error message explaining the failure
        """
        logger.error(f"Failed to distribute task {task.task_id}: {error_message}")

        task.status = "error"
        task.error = error_message
        task.completed_at = time.time()

        with self.lock:
            self.completed_tasks += 1
            self.errors += 1

            if task.workload_type in self.workload_stats:
                self.workload_stats[task.workload_type]["errors"] += 1

        # Call callback if provided
        if task.callback:
            try:
                task.callback(task)
            except Exception as e:
                logger.error(f"Error in task callback for {task.task_id}: {e}")

    def get_task_result(
        self, task_id: str, wait: bool = True, timeout: Optional[float] = None
    ) -> Optional[InferenceTask]:
        """Get the result of a task.

        Args:
            task_id: ID of the task
            wait: Whether to wait for the task to complete
            timeout: Timeout for waiting in seconds

        Returns:
            Task with results, or None if task not found or timed out
        """
        with self.lock:
            if task_id not in self.tasks:
                return None

            task = self.tasks[task_id]

            if task.status in ["completed", "error", "timeout"]:
                return task

            if not wait:
                return task

        # Wait for task to complete
        start_time = time.time()
        while True:
            with self.lock:
                task = self.tasks[task_id]

                if task.status in ["completed", "error", "timeout"]:
                    return task

            # Check timeout
            if timeout and (time.time() - start_time) > timeout:
                return None

            # Sleep briefly
            time.sleep(0.01)

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a task.

        Args:
            task_id: ID of the task to cancel

        Returns:
            True if the task was canceled, False otherwise
        """
        with self.lock:
            if task_id not in self.tasks:
                return False

            task = self.tasks[task_id]

            # Check if task is already complete
            if task.status in ["completed", "error", "timeout"]:
                return False

            # Update task status
            task.status = "canceled"
            task.error = "Task canceled by user"
            task.completed_at = time.time()

            self.completed_tasks += 1

            # Update workload stats
            if task.workload_type in self.workload_stats:
                self.workload_stats[task.workload_type]["errors"] += 1

            # Call callback if provided
            if task.callback:
                try:
                    task.callback(task)
                except Exception as e:
                    logger.error(f"Error in task callback for {task.task_id}: {e}")

            return True

    def get_stats(self) -> Dict[str, Any]:
        """Get distributed inference statistics.

        Returns:
            Dict containing inference statistics
        """
        with self.lock, self.workers_lock:
            uptime = time.time() - (self.start_time or time.time())
            tasks_per_second = self.total_tasks / max(1.0, uptime)

            # Collect worker stats
            worker_stats = {
                worker_id: worker.get_stats() for worker_id, worker in self.workers.items()
            }

            return {
                "manager": {
                    "status": "active" if self.active else "inactive",
                    "distribution_strategy": self.config.strategy.value,
                    "uptime_seconds": uptime,
                    "total_tasks": self.total_tasks,
                    "completed_tasks": self.completed_tasks,
                    "pending_tasks": self.total_tasks - self.completed_tasks,
                    "errors": self.errors,
                    "error_rate": (
                        self.errors / max(1, self.total_tasks) if self.total_tasks > 0 else 0
                    ),
                    "throughput_tasks_per_second": tasks_per_second,
                    "worker_count": len(self.workers),
                },
                "workers": worker_stats,
                "workloads": self.workload_stats,
                "config": {
                    "strategy": self.config.strategy.value,
                    "model_parallel_type": (
                        self.config.model_parallel_type.value
                        if self.config.model_parallel_type
                        else None
                    ),
                    "num_workers": self.config.num_workers,
                    "batch_size": self.config.batch_size,
                    "max_concurrency": self.config.max_concurrency,
                    "timeout": self.config.timeout,
                    "enable_fallback": self.config.enable_fallback,
                    "priority_workloads": self.config.priority_workloads,
                    "dedicated_devices": self.config.dedicated_devices,
                    "device_weights": self.config.device_weights,
                },
            }


# Create a singleton instance
distributed_inference_manager = DistributedInferenceManager(
    config=DistributedInferenceConfig(
        strategy=DistributionStrategy.DYNAMIC,
        batch_size=8,
        num_workers=1,  # Will be adjusted based on available GPUs
        max_concurrency=4,
        timeout=30.0,
        enable_fallback=True,
    )
)


# Async wrapper for the distributed inference manager
class AsyncDistributedInferenceManager:
    """Async wrapper for the distributed inference manager."""

    def __init__(self, manager: DistributedInferenceManager) -> None:
        """Initialize the async distributed inference manager.

        Args:
            manager: The distributed inference manager to wrap
        """
        self.manager = manager

    async def submit_task(
        self,
        model_id: str,
        inputs: Any,
        workload_type: str = "default",
        priority: int = 0,
        timeout: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
        task_id: Optional[str] = None,
    ) -> str:
        """Submit a task for distributed inference asynchronously.

        Args:
            model_id: ID of the model to use
            inputs: Input data for inference
            workload_type: Type of workload for allocation decisions
            priority: Priority of the task (higher is more important)
            timeout: Timeout for the task in seconds
            metadata: Additional metadata for the task
            task_id: Optional task ID, will be generated if not provided

        Returns:
            Task ID
        """
        task_id = task_id or str(uuid.uuid4())

        # Use an asyncio event for coordination
        event = asyncio.Event()
        task_result = {}

        def callback(task: Any) -> None:
            task_result["task"] = task
            event.set()

        # Submit task with callback
        self.manager.submit_task(
            model_id=model_id,
            inputs=inputs,
            workload_type=workload_type,
            priority=priority,
            timeout=timeout,
            callback=callback,
            metadata=metadata,
            task_id=task_id,
        )

        return task_id

    async def get_task_result(
        self, task_id: str, wait: bool = True, timeout: Optional[float] = None
    ) -> Optional[InferenceTask]:
        """Get the result of a task asynchronously.

        Args:
            task_id: ID of the task
            wait: Whether to wait for the task to complete
            timeout: Timeout for waiting in seconds

        Returns:
            Task with results, or None if task not found or timed out
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.manager.get_task_result(task_id, wait, timeout)
        )

    async def submit_and_wait(
        self,
        model_id: str,
        inputs: Any,
        workload_type: str = "default",
        priority: int = 0,
        timeout: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Optional[InferenceTask]:
        """Submit a task and wait for the result asynchronously.

        Args:
            model_id: ID of the model to use
            inputs: Input data for inference
            workload_type: Type of workload for allocation decisions
            priority: Priority of the task (higher is more important)
            timeout: Timeout for the task in seconds
            metadata: Additional metadata for the task

        Returns:
            Task with results, or None if timed out
        """
        # Use an asyncio event for coordination
        event = asyncio.Event()
        task_result = {}

        def callback(task: Any) -> None:
            task_result["task"] = task
            event.set()

        # Submit task with callback
        task_id = self.manager.submit_task(
            model_id=model_id,
            inputs=inputs,
            workload_type=workload_type,
            priority=priority,
            timeout=timeout,
            callback=callback,
            metadata=metadata,
        )

        # Wait for the event with timeout
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
            return task_result.get("task")
        except TimeoutError:
            return None

    async def cancel_task(self, task_id: str) -> bool:
        """Cancel a task asynchronously.

        Args:
            task_id: ID of the task to cancel

        Returns:
            True if the task was canceled, False otherwise
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: self.manager.cancel_task(task_id))

    async def get_stats(self) -> Dict[str, Any]:
        """Get distributed inference statistics asynchronously.

        Returns:
            Dict containing inference statistics
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.manager.get_stats)


# Create a singleton async instance
async_distributed_inference_manager = AsyncDistributedInferenceManager(
    distributed_inference_manager
)
