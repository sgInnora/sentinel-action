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


class ResultCache:
    """
    Provides caching and incremental update mechanisms for inference results.

    This class implements a multi-level caching system for inference results, with
    support for time-based and dependency-based invalidation, incremental updates,
    and cache statistics.
    """

    def __init__(self, max_size: int = 10000, ttl: int = 3600) -> None:
        """
        Initialize the result cache.

        Args:
            max_size: Maximum number of entries in the cache
            ttl: Default time-to-live for cache entries in seconds
        """
        self.max_size = max_size
        self.default_ttl = ttl
        self.cache = {}  # key -> CacheEntry
        self.expiry_heap = []  # heap of (expiry_time, key) for TTL-based eviction
        self.access_times = {}  # key -> last_access_time for LRU eviction
        self.dependents = defaultdict(set)  # key -> set of dependent keys
        self.dependencies = defaultdict(set)  # key -> set of dependency keys
        self.incremental_data = {}  # key -> incremental update data
        self.lock = threading.RLock()
        self.stats = {"hits": 0, "misses": 0, "evictions": 0, "invalidations": 0, "updates": 0}

    class CacheEntry:
        """Inner class representing a cache entry."""

        def __init__(self, key: str, value: Any, ttl: int, metadata: Optional[Dict] = None) -> None:
            """
            Initialize a cache entry.

            Args:
                key: Cache key
                value: Cached value
                ttl: Time-to-live in seconds
                metadata: Optional metadata for the entry
            """
            self.key = key
            self.value = value
            self.created_at = time.time()
            self.expires_at = self.created_at + ttl if ttl > 0 else None
            self.last_accessed = self.created_at
            self.access_count = 0
            self.metadata = metadata or {}
            self.version = 1

        def is_expired(self) -> bool:
            """Check if the entry has expired."""
            if self.expires_at is None:
                return False
            return time.time() > self.expires_at

        def touch(self) -> None:
            """Update the last access time."""
            self.last_accessed = time.time()
            self.access_count += 1

        def update_value(self, value: Any) -> None:
            """Update the cached value."""
            self.value = value
            self.version += 1

        def update_ttl(self, ttl: int) -> None:
            """Update the time-to-live."""
            self.expires_at = time.time() + ttl if ttl > 0 else None

        def to_dict(self) -> Dict:
            """Convert entry to dictionary."""
            return {
                "key": self.key,
                "created_at": self.created_at,
                "expires_at": self.expires_at,
                "last_accessed": self.last_accessed,
                "access_count": self.access_count,
                "version": self.version,
                "metadata": self.metadata,
            }

    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a value from the cache.

        Args:
            key: Cache key
            default: Default value if key not found

        Returns:
            Cached value or default
        """
        with self.lock:
            entry = self.cache.get(key)

            if entry is None:
                self.stats["misses"] += 1
                return default

            if entry.is_expired():
                self._remove_entry(key)
                self.stats["misses"] += 1
                return default

            # Update access stats
            entry.touch()
            self.access_times[key] = time.time()
            self.stats["hits"] += 1

            return entry.value

    def get_with_metadata(self, key: str) -> Tuple[Any, Dict]:
        """
        Get a value and its metadata from the cache.

        Args:
            key: Cache key

        Returns:
            Tuple of (value, metadata) or (None, None) if not found
        """
        with self.lock:
            entry = self.cache.get(key)

            if entry is None or entry.is_expired():
                if entry and entry.is_expired():
                    self._remove_entry(key)
                self.stats["misses"] += 1
                return None, None

            # Update access stats
            entry.touch()
            self.access_times[key] = time.time()
            self.stats["hits"] += 1

            return entry.value, entry.metadata

    def put(
        self,
        key: str,
        value: Any,
        ttl: Optional[int] = None,
        metadata: Optional[Dict] = None,
        dependencies: Optional[List[str]] = None,
    ) -> bool:
        """
        Put a value in the cache.

        Args:
            key: Cache key
            value: Value to cache
            ttl: Time-to-live in seconds (None for default)
            metadata: Optional metadata for the entry
            dependencies: Optional list of keys this entry depends on

        Returns:
            True if the value was cached, False otherwise
        """
        with self.lock:
            # Check if we need to evict entries to make room
            if len(self.cache) >= self.max_size and key not in self.cache:
                self._evict_entries()

            # If we still can't make room, don't cache
            if len(self.cache) >= self.max_size and key not in self.cache:
                return False

            ttl = self.default_ttl if ttl is None else ttl

            if key in self.cache:
                # Update existing entry
                entry = self.cache[key]
                entry.update_value(value)
                entry.update_ttl(ttl)
                if metadata:
                    entry.metadata.update(metadata)

                # Update expiry heap
                if ttl > 0:
                    expiry_time = time.time() + ttl
                    # Remove old expiry entry and add new one
                    self._update_expiry_heap(key, expiry_time)
            else:
                # Create new entry
                entry = self.CacheEntry(key, value, ttl, metadata)
                self.cache[key] = entry

                # Add to expiry heap if TTL is set
                if ttl > 0:
                    expiry_time = time.time() + ttl
                    heapq.heappush(self.expiry_heap, (expiry_time, key))

            # Update access time
            self.access_times[key] = time.time()

            # Update dependencies
            if dependencies:
                self._update_dependencies(key, dependencies)

            self.stats["updates"] += 1
            return True

    def invalidate(self, key: str, cascade: bool = True) -> int:
        """
        Invalidate a cache entry and optionally its dependents.

        Args:
            key: Cache key to invalidate
            cascade: Whether to invalidate dependent entries

        Returns:
            Number of entries invalidated
        """
        with self.lock:
            count = 0

            if key in self.cache:
                self._remove_entry(key)
                count += 1

                # Cascade invalidation to dependents if requested
                if cascade:
                    dependent_keys = list(self.dependents.get(key, set()))
                    for dep_key in dependent_keys:
                        count += self.invalidate(dep_key, cascade=True)

                self.stats["invalidations"] += count

            return count

    def invalidate_by_pattern(self, pattern: str, cascade: bool = True) -> int:
        """
        Invalidate cache entries matching a pattern.

        Args:
            pattern: Glob pattern to match against keys
            cascade: Whether to invalidate dependent entries

        Returns:
            Number of entries invalidated
        """
        import fnmatch

        with self.lock:
            matching_keys = [key for key in self.cache.keys() if fnmatch.fnmatch(key, pattern)]
            count = 0

            for key in matching_keys:
                count += self.invalidate(key, cascade=cascade)

            return count

    def invalidate_by_dependency(self, dependency_key: str) -> int:
        """
        Invalidate all entries that depend on the given key.

        Args:
            dependency_key: Dependency key

        Returns:
            Number of entries invalidated
        """
        with self.lock:
            dependent_keys = list(self.dependents.get(dependency_key, set()))
            count = 0

            for key in dependent_keys:
                count += self.invalidate(key, cascade=True)

            return count

    def update_incrementally(
        self, key: str, incremental_data: Any, merge_function: Callable[[Any, Any], Any]
    ) -> bool:
        """
        Update a cache entry incrementally.

        Args:
            key: Cache key
            incremental_data: Incremental data to apply
            merge_function: Function to merge current value with incremental data

        Returns:
            True if the update was successful, False otherwise
        """
        with self.lock:
            entry = self.cache.get(key)
            if entry is None or entry.is_expired():
                return False

            # Apply incremental update
            try:
                new_value = merge_function(entry.value, incremental_data)
                entry.update_value(new_value)

                # Store incremental data for potential replay
                if key not in self.incremental_data:
                    self.incremental_data[key] = []
                self.incremental_data[key].append(incremental_data)

                # Trim incremental data if too large
                if len(self.incremental_data[key]) > 100:  # Arbitrary limit
                    self.incremental_data[key] = self.incremental_data[key][-100:]

                self.stats["updates"] += 1
                return True
            except Exception as e:
                logger.error(f"Error in incremental update for key {key}: {e}")
                return False

    def clear(self) -> int:
        """
        Clear all entries from the cache.

        Returns:
            Number of entries cleared
        """
        with self.lock:
            count = len(self.cache)
            self.cache.clear()
            self.expiry_heap.clear()
            self.access_times.clear()
            self.dependents.clear()
            self.dependencies.clear()
            self.incremental_data.clear()
            return count

    def cleanup_expired(self) -> int:
        """
        Remove all expired entries from the cache.

        Returns:
            Number of entries removed
        """
        with self.lock:
            now = time.time()
            count = 0

            # Clean up entries with TTL
            while self.expiry_heap and self.expiry_heap[0][0] <= now:
                _, key = heapq.heappop(self.expiry_heap)
                if key in self.cache and self.cache[key].is_expired():
                    self._remove_entry(key)
                    count += 1

            # Also clean up any expired entries that might have been missed
            expired_keys = [key for key, entry in self.cache.items() if entry.is_expired()]
            for key in expired_keys:
                self._remove_entry(key)
                count += 1

            return count

    def _evict_entries(self, count: int = 1) -> int:
        """
        Evict entries to free up space.

        Args:
            count: Number of entries to evict

        Returns:
            Number of entries evicted
        """
        evicted = 0

        # First try to cleanup expired entries
        evicted += self.cleanup_expired()
        if evicted >= count or len(self.cache) < self.max_size:
            return evicted

        # If we still need to evict, use LRU strategy
        lru_items = sorted(self.access_times.items(), key=lambda x: x[1])
        for key, _ in lru_items:
            if key in self.cache:  # Check again as it might have been removed in cleanup
                self._remove_entry(key)
                evicted += 1
                if evicted >= count or len(self.cache) < self.max_size:
                    break

        self.stats["evictions"] += evicted
        return evicted

    def _remove_entry(self, key: str) -> None:
        """
        Remove an entry from the cache and update dependencies.

        Args:
            key: Cache key to remove
        """
        if key in self.cache:
            del self.cache[key]
        if key in self.access_times:
            del self.access_times[key]

        # Remove dependencies
        if key in self.dependencies:
            for dep_key in self.dependencies[key]:
                if dep_key in self.dependents:
                    self.dependents[dep_key].discard(key)
                    if not self.dependents[dep_key]:
                        del self.dependents[dep_key]
            del self.dependencies[key]

        # Clear from dependents
        if key in self.dependents:
            del self.dependents[key]

        # Clear incremental data
        if key in self.incremental_data:
            del self.incremental_data[key]

    def _update_dependencies(self, key: str, dependencies: List[str]) -> None:
        """
        Update dependencies for a cache entry.

        Args:
            key: Cache key
            dependencies: List of dependency keys
        """
        # Remove old dependencies
        if key in self.dependencies:
            for old_dep in self.dependencies[key]:
                if old_dep in self.dependents:
                    self.dependents[old_dep].discard(key)
                    if not self.dependents[old_dep]:
                        del self.dependents[old_dep]

        # Add new dependencies
        self.dependencies[key] = set(dependencies)
        for dep in dependencies:
            self.dependents[dep].add(key)

    def _update_expiry_heap(self, key: str, expiry_time: float) -> None:
        """
        Update the expiry heap for a key.

        Args:
            key: Cache key
            expiry_time: New expiry time
        """
        # This is inefficient but simple - we could use a more complex data structure
        # to make this O(log n) instead of O(n), but keeping it simple for now
        self.expiry_heap = [(t, k) for t, k in self.expiry_heap if k != key]
        heapq.heapify(self.expiry_heap)
        heapq.heappush(self.expiry_heap, (expiry_time, key))

    def get_stats(self) -> Dict:
        """
        Get cache statistics.

        Returns:
            Dictionary with cache statistics
        """
        with self.lock:
            total_requests = self.stats["hits"] + self.stats["misses"]
            hit_ratio = self.stats["hits"] / total_requests if total_requests > 0 else 0

            return {
                **self.stats,
                "size": len(self.cache),
                "max_size": self.max_size,
                "hit_ratio": hit_ratio,
                "dependent_keys": sum(len(deps) for deps in self.dependents.values()),
            }

    def get_keys(self) -> List[str]:
        """
        Get all cache keys.

        Returns:
            List of cache keys
        """
        with self.lock:
            return list(self.cache.keys())

    def get_entry_info(self, key: str) -> Optional[Dict]:
        """
        Get information about a cache entry.

        Args:
            key: Cache key

        Returns:
            Dictionary with entry information or None if not found
        """
        with self.lock:
            entry = self.cache.get(key)
            if entry is None:
                return None

            return {
                **entry.to_dict(),
                "dependencies": list(self.dependencies.get(key, set())),
                "dependents": list(self.dependents.get(key, set())),
                "has_incremental_data": key in self.incremental_data,
                "incremental_updates": len(self.incremental_data.get(key, [])),
            }

    def export_to_file(self, filepath: str) -> bool:
        """
        Export the cache to a file.

        Args:
            filepath: Path to export file

        Returns:
            True if export was successful, False otherwise
        """
        try:
            with self.lock:
                # Create a serializable representation of the cache
                export_data = {"timestamp": time.time(), "stats": self.stats, "entries": {}}

                for key, entry in self.cache.items():
                    # Skip entries that can't be pickled
                    try:
                        pickle.dumps(entry.value)
                        export_data["entries"][key] = {
                            "value": entry.value,
                            "metadata": entry.metadata,
                            "created_at": entry.created_at,
                            "expires_at": entry.expires_at,
                            "version": entry.version,
                        }
                    except Exception:
                        logger.warning(f"Skipping non-serializable entry: {key}")

                with open(filepath, "wb") as f:
                    pickle.dump(export_data, f)

                return True
        except Exception as e:
            logger.error(f"Error exporting cache to {filepath}: {e}")
            return False

    def import_from_file(self, filepath: str, clear_existing: bool = False) -> int:
        """
        Import the cache from a file.

        Args:
            filepath: Path to import file
            clear_existing: Whether to clear existing cache before import

        Returns:
            Number of entries imported
        """
        try:
            if clear_existing:
                self.clear()

            with open(filepath, "rb") as f:
                import_data = pickle.load(f)

            now = time.time()
            imported = 0

            with self.lock:
                # Import non-expired entries
                for key, entry_data in import_data["entries"].items():
                    if entry_data["expires_at"] is None or entry_data["expires_at"] > now:
                        ttl = entry_data["expires_at"] - now if entry_data["expires_at"] else None
                        self.put(key, entry_data["value"], ttl=ttl, metadata=entry_data["metadata"])
                        imported += 1

                return imported
        except Exception as e:
            logger.error(f"Error importing cache from {filepath}: {e}")
            return 0
