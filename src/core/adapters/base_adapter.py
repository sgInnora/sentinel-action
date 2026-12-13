#!/usr/bin/env python3
"""
Base Adapter Module
-----------------

This module provides base classes for all adapters in the Innora-Sentinel system.
Adapters provide a unified interface to different analysis tools, allowing them
to be used interchangeably within the analysis pipeline.
"""

import json
import logging
import os
import tempfile
import threading
import time
import traceback
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# Configure logging
logger = logging.getLogger(__name__)


class AdapterCapability(Enum):
    """Capabilities that adapters can provide"""

    STATIC_ANALYSIS = auto()
    DYNAMIC_ANALYSIS = auto()
    DECOMPILATION = auto()
    DISASSEMBLY = auto()
    CODE_ANALYSIS = auto()
    BINARY_ANALYSIS = auto()
    MEMORY_ANALYSIS = auto()
    FUNCTION_ANALYSIS = auto()
    SECURITY_ANALYSIS = auto()
    VULNERABILITY_DETECTION = auto()
    MALWARE_DETECTION = auto()
    CODE_FLOW_ANALYSIS = auto()
    SYMBOL_RESOLUTION = auto()
    COVERAGE_ANALYSIS = auto()  # 覆盖率分析能力
    BEHAVIOR_ANALYSIS = auto()  # 行为分析能力


class AdapterStatus(Enum):
    """Status of an adapter"""

    READY = "ready"
    INITIALIZING = "initializing"
    ANALYZING = "analyzing"
    ERROR = "error"
    DISABLED = "disabled"


@dataclass
class AdapterConfig:
    """Configuration for an adapter"""

    # Adapter identity
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = "base_adapter"
    version: str = "1.0.0"
    description: str = "Base adapter"

    # Resource paths
    tool_path: Optional[str] = None
    temp_dir: Optional[str] = None
    cache_dir: Optional[str] = None

    # Behavior settings
    timeout: int = 300  # seconds
    max_retries: int = 3
    cache_results: bool = True
    use_threads: bool = True

    # Additional settings
    settings: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AdapterConfig":
        """Create from dictionary"""
        # Filter keys to only include ones that exist in the class
        filtered_data = {k: v for k, v in data.items() if k in cls.__annotations__}
        return cls(**filtered_data)


class AdapterException(Exception):
    """Base exception for all adapter errors"""

    def __init__(
        self, message: str, adapter_name: str = "unknown", cause: Optional[Exception] = None
    ):
        self.adapter_name = adapter_name
        self.cause = cause
        self.timestamp = datetime.now()

        # Construct detailed message
        detail = f"[{adapter_name}] {message}"
        if cause:
            detail += f" (Caused by: {type(cause).__name__}: {cause!s})"

        super().__init__(detail)


class InitializationError(AdapterException):
    """Error during adapter initialization"""

    pass


class AnalysisError(AdapterException):
    """Error during analysis"""

    pass


class ValidationError(AdapterException):
    """Error during input validation"""

    pass


class TimeoutError(AdapterException):
    """Timeout during operation"""

    pass


class UnsupportedOperationError(AdapterException):
    """Operation not supported by this adapter"""

    pass


class ResourceNotFoundError(AdapterException):
    """Required resource not found"""

    pass


class BaseAnalysisResult:
    """Base class for analysis results"""

    def __init__(
        self,
        adapter_id: str,
        analysis_id: str = None,
        status: str = "success",
        data: Dict[str, Any] = None,
        error: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        **kwargs: Any,
    ):
        """
        Initialize analysis result

        Args:
            adapter_id: ID of the adapter that produced this result
            analysis_id: Unique ID for this analysis (generated if None)
            status: Status of the analysis ("success", "error", "timeout", etc.)
            data: Analysis result data
            error: Error message if status is not "success"
            start_time: Start time of analysis as Unix timestamp
            end_time: End time of analysis as Unix timestamp
            **kwargs: Additional metadata
        """
        self.adapter_id = adapter_id
        self.analysis_id = analysis_id or str(uuid.uuid4())
        self.status = status
        self.data = data or {}
        self.error = error
        self.start_time = start_time or time.time()
        self.end_time = end_time or time.time()
        self.metadata = kwargs

    @property
    def duration(self) -> float:
        """Duration of analysis in seconds"""
        return self.end_time - self.start_time

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary"""
        result = {
            "adapter_id": self.adapter_id,
            "analysis_id": self.analysis_id,
            "status": self.status,
            "data": self.data,
            "error": self.error,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
        }

        # Add additional metadata
        for key, value in self.metadata.items():
            result[key] = value

        return result

    def to_json(self, indent: int = 2) -> str:
        """Convert result to JSON string"""
        return json.dumps(self.to_dict(), indent=indent, default=str)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BaseAnalysisResult":
        """Create result from dictionary"""
        # Extract basic fields
        adapter_id = data.pop("adapter_id", "unknown")
        analysis_id = data.pop("analysis_id", None)
        status = data.pop("status", "success")
        result_data = data.pop("data", {})
        error = data.pop("error", None)
        start_time = data.pop("start_time", None)
        end_time = data.pop("end_time", None)

        # Remove calculated fields
        data.pop("duration", None)

        # Create instance with remaining fields as metadata
        return cls(
            adapter_id=adapter_id,
            analysis_id=analysis_id,
            status=status,
            data=result_data,
            error=error,
            start_time=start_time,
            end_time=end_time,
            **data,
        )

    @classmethod
    def from_json(cls, json_str: str) -> "BaseAnalysisResult":
        """Create result from JSON string"""
        data = json.loads(json_str)
        return cls.from_dict(data)

    @classmethod
    def create_error(cls, adapter_id: str, error: str, **kwargs: Any) -> "BaseAnalysisResult":
        """Create an error result"""
        return cls(adapter_id=adapter_id, status="error", error=error, data={}, **kwargs)

    @classmethod
    def create_timeout(cls, adapter_id: str, timeout: int, **kwargs: Any) -> "BaseAnalysisResult":
        """Create a timeout result"""
        error_msg = kwargs.pop("error", f"Analysis timed out after {timeout} seconds")
        return cls(adapter_id=adapter_id, status="timeout", error=error_msg, data={}, **kwargs)


class BaseAdapter(ABC):
    """
    Base class for all adapters

    This class provides common functionality for all adapters, including:
    - Configuration and initialization
    - Resource management
    - Error handling
    - Result caching
    - Status tracking
    """

    def __init__(self, config: Optional[Union[Dict[str, Any], AdapterConfig]] = None) -> None:
        """
        Initialize adapter

        Args:
            config: Adapter configuration as dictionary or AdapterConfig object
        """
        # Convert dictionary config to AdapterConfig
        if isinstance(config, dict):
            self.config = AdapterConfig.from_dict(config)
        elif isinstance(config, AdapterConfig):
            self.config = config
        else:
            self.config = AdapterConfig()

        # Set up resource paths
        self._setup_resource_paths()

        # Initialize status and lock
        self._status = AdapterStatus.INITIALIZING
        self._lock = threading.RLock()

        # Initialize cache
        self._cache = {}

        # Validate and prepare
        try:
            self._validate_config()
            self._prepare()
            self._status = AdapterStatus.READY
        except Exception as e:
            self._status = AdapterStatus.ERROR
            logger.error(f"Failed to initialize adapter {self.name}: {e}")
            raise InitializationError(f"Failed to initialize adapter: {e}", self.name, e)

    def _setup_resource_paths(self) -> None:
        """Set up resource paths"""
        # Set up temp directory
        if not self.config.temp_dir:
            self.config.temp_dir = os.path.join(
                tempfile.gettempdir(), f"innora_sentinel_{self.name}_{self.config.id[:8]}"
            )

        # Create temp directory if it doesn't exist
        os.makedirs(self.config.temp_dir, exist_ok=True)

        # Set up cache directory
        if not self.config.cache_dir and self.config.cache_results:
            self.config.cache_dir = os.path.join(self.config.temp_dir, "cache")
            os.makedirs(self.config.cache_dir, exist_ok=True)

    @property
    def name(self) -> str:
        """Name of the adapter"""
        return self.config.name

    @property
    def id(self) -> str:
        """ID of the adapter"""
        return self.config.id

    @property
    def status(self) -> AdapterStatus:
        """Current status of the adapter"""
        return self._status

    @abstractmethod
    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        Get capabilities of this adapter

        Returns:
            Set of capabilities
        """
        pass

    def has_capability(self, capability: AdapterCapability) -> bool:
        """
        Check if adapter has a specific capability

        Args:
            capability: Capability to check

        Returns:
            True if adapter has capability, False otherwise
        """
        return capability in self.get_capabilities()

    def _validate_config(self) -> None:
        """
        Validate adapter configuration

        Raises:
            ValidationError: If configuration is invalid
        """
        # Check tool path if required
        if self.config.tool_path and not os.path.exists(self.config.tool_path):
            raise ValidationError(f"Tool path not found: {self.config.tool_path}", self.name)

    def _prepare(self) -> None:
        """
        Prepare adapter for use

        This method should be overridden by subclasses to perform
        any necessary setup before the adapter can be used.

        Raises:
            InitializationError: If preparation fails
        """
        # Base implementation does nothing
        pass

    def _cache_key(self, *args: Any, **kwargs: Any) -> str:
        """
        Generate cache key for given arguments

        Args:
            *args: Positional arguments
            **kwargs: Keyword arguments

        Returns:
            Cache key string
        """
        # Create a string representation of args and kwargs
        args_str = str(args)
        kwargs_str = str(sorted(kwargs.items()))

        # Combine and hash
        combined = f"{args_str}{kwargs_str}"
        return str(hash(combined))

    def _get_cached_result(self, cache_key: str) -> Optional[BaseAnalysisResult]:
        """
        Get cached result for cache key

        Args:
            cache_key: Cache key

        Returns:
            Cached result or None if not found
        """
        if not self.config.cache_results:
            return None

        if cache_key in self._cache:
            return self._cache[cache_key]

        if self.config.cache_dir:
            cache_file = os.path.join(self.config.cache_dir, f"{cache_key}.json")
            if os.path.exists(cache_file):
                try:
                    with open(cache_file, encoding="utf-8") as f:
                        result = BaseAnalysisResult.from_json(f.read())
                    return result
                except Exception as e:
                    logger.warning(f"Failed to load cached result: {e}")

        return None

    def _cache_result(self, cache_key: str, result: BaseAnalysisResult) -> None:
        """
        Cache result for cache key

        Args:
            cache_key: Cache key
            result: Result to cache
        """
        if not self.config.cache_results:
            return

        # Cache in memory
        self._cache[cache_key] = result

        # Cache to disk if cache directory is set
        if self.config.cache_dir:
            cache_file = os.path.join(self.config.cache_dir, f"{cache_key}.json")
            try:
                with open(cache_file, "w", encoding="utf-8") as f:
                    f.write(result.to_json())
            except Exception as e:
                logger.warning(f"Failed to cache result to disk: {e}")

    def _clear_cache(self) -> None:
        """Clear the cache"""
        self._cache = {}

        if self.config.cache_dir and os.path.exists(self.config.cache_dir):
            try:
                for file in os.listdir(self.config.cache_dir):
                    if file.endswith(".json"):
                        os.remove(os.path.join(self.config.cache_dir, file))
            except Exception as e:
                logger.warning(f"Failed to clear cache directory: {e}")

    def analyze(self, *args: Any, **kwargs: Any) -> BaseAnalysisResult:
        """
        Analyze with error handling, caching, and retries

        This method wraps the _analyze method with error handling,
        caching, and retries.

        Args:
            *args: Positional arguments for _analyze
            **kwargs: Keyword arguments for _analyze

        Returns:
            Analysis result

        Raises:
            AdapterException: If analysis fails
        """
        # Check if adapter is ready
        if self._status != AdapterStatus.READY:
            return BaseAnalysisResult.create_error(
                self.id, f"Adapter not ready, current status: {self._status.value}"
            )

        # Extract or generate analysis ID
        analysis_id = kwargs.pop("analysis_id", str(uuid.uuid4()))

        # Get cache parameters
        use_cache = kwargs.pop("use_cache", self.config.cache_results)
        force_refresh = kwargs.pop("force_refresh", False)

        # Get retry parameters
        retries = kwargs.pop("retries", self.config.max_retries)

        # Get timeout
        timeout = kwargs.pop("timeout", self.config.timeout)

        # Create cache key if caching is enabled
        cache_key = None
        if use_cache and not force_refresh:
            cache_key = self._cache_key(*args, **kwargs)

            # Check cache
            cached_result = self._get_cached_result(cache_key)
            if cached_result:
                logger.debug(f"Using cached result for {self.name} analysis")
                return cached_result

        # Set status to analyzing
        with self._lock:
            self._status = AdapterStatus.ANALYZING

        # Initialize result
        result = None
        start_time = time.time()

        try:
            # Try to analyze with retries
            for attempt in range(retries + 1):
                try:
                    # Check timeout
                    if time.time() - start_time > timeout:
                        result = BaseAnalysisResult.create_timeout(
                            self.id, timeout, analysis_id=analysis_id, start_time=start_time
                        )
                        break

                    # Perform analysis
                    result = self._analyze(*args, analysis_id=analysis_id, **kwargs)
                    break
                except TimeoutError as e:
                    # Don't retry on timeout
                    result = BaseAnalysisResult.create_timeout(
                        self.id,
                        timeout,
                        analysis_id=analysis_id,
                        start_time=start_time,
                        error=str(e),
                    )
                    break
                except Exception as e:
                    if attempt < retries:
                        # Retry on other exceptions
                        logger.warning(
                            f"Analysis attempt {attempt + 1}/{retries + 1} failed for {self.name}: {e}. Retrying..."
                        )
                        continue
                    else:
                        # Last attempt failed
                        result = BaseAnalysisResult.create_error(
                            self.id,
                            f"Analysis failed after {attempt + 1} attempts: {e}",
                            analysis_id=analysis_id,
                            start_time=start_time,
                        )

                        # Log the error
                        logger.error(
                            f"Analysis failed for {self.name}: {e}\n{traceback.format_exc()}"
                        )
                        break

            # Cache result if needed
            if use_cache and cache_key and result and result.status == "success":
                self._cache_result(cache_key, result)

            return result

        finally:
            # Reset status to ready
            with self._lock:
                self._status = AdapterStatus.READY

    @abstractmethod
    def _analyze(self, *args: Any, **kwargs: Any) -> BaseAnalysisResult:
        """
        Perform analysis

        This method should be implemented by subclasses to perform
        the actual analysis.

        Args:
            *args: Positional arguments
            **kwargs: Keyword arguments

        Returns:
            Analysis result

        Raises:
            AdapterException: If analysis fails
        """
        pass

    def cleanup(self) -> None:
        """
        Clean up resources

        This method should be called when the adapter is no longer needed.
        """
        # Clear cache
        self._clear_cache()

        # Remove temp directory
        if self.config.temp_dir and os.path.exists(self.config.temp_dir):
            try:
                for file in os.listdir(self.config.temp_dir):
                    file_path = os.path.join(self.config.temp_dir, file)
                    if os.path.isfile(file_path):
                        os.remove(file_path)
            except Exception as e:
                logger.warning(f"Failed to clean up temp directory: {e}")

    def __enter__(self) -> Any:
        """Context manager entry"""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit"""
        self.cleanup()

    def get_info(self) -> Dict[str, Any]:
        """
        Get adapter information

        Returns:
            Dictionary with adapter information
        """
        return {
            "id": self.id,
            "name": self.name,
            "version": self.config.version,
            "description": self.config.description,
            "status": self._status.value,
            "capabilities": [cap.name for cap in self.get_capabilities()],
            "config": self.config.to_dict(),
        }
