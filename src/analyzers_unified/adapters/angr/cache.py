"""
Advanced caching system for angr operations.

Provides more control over caching behavior than a simple LRU cache,
including time-based expiration, selective caching based on operation types,
and cache persistence to disk for reuse between sessions.
"""

import hashlib
import json
import logging
import os
import tempfile
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class AdvancedCache:
    """Advanced caching system for angr operations.

    Provides more control over caching behavior than a simple LRU cache,
    including time-based expiration, selective caching based on operation types,
    and cache persistence to disk for reuse between sessions.
    """

    def __init__(
        self,
        max_size: int = 1000,
        ttl: Optional[int] = 3600,
        persistent: bool = False,
        cache_dir: Optional[str] = None,
        excluded_types: Optional[Set[str]] = None,
    ):
        """Initialize the advanced cache.

        Args:
            max_size: Maximum number of entries in the cache
            ttl: Time-to-live in seconds (None for no expiration)
            persistent: Whether to persist cache to disk
            cache_dir: Directory for persistent cache
            excluded_types: Operation types to exclude from caching
        """
        self.cache = OrderedDict()
        self.max_size = max_size
        self.ttl = ttl
        self.persistent = persistent
        self.cache_dir = cache_dir
        self.excluded_types = excluded_types or {"symbolically_execute_function"}
        self.lock = threading.Lock()

        # Create cache directory if needed
        if self.persistent and not self.cache_dir:
            self.cache_dir = os.path.join(tempfile.gettempdir(), "angrwrapper_cache")
            os.makedirs(self.cache_dir, exist_ok=True)

        # Load persistent cache if available
        if self.persistent and self.cache_dir:
            self._load_persistent_cache()

    def get(self, key: str) -> Optional[Tuple[Any, float]]:
        """Get a value from the cache if it exists and is not expired.

        Args:
            key: Cache key

        Returns:
            Tuple of (value, timestamp) or None if not found or expired
        """
        with self.lock:
            # Check if key is in cache
            if key not in self.cache:
                return None

            value, timestamp = self.cache[key]

            # Check expiration
            if self.ttl is not None and time.time() - timestamp > self.ttl:
                # Expired, remove from cache
                del self.cache[key]
                return None

            # Move to end to maintain LRU order
            self.cache.move_to_end(key)

            return (value, timestamp)

    def put(self, key: str, value: Any) -> None:
        """Add a value to the cache.

        Args:
            key: Cache key
            value: Value to cache
        """
        with self.lock:
            # Check if key should be excluded from caching
            if self._should_exclude(key):
                return

            # Add/update the cache
            timestamp = time.time()
            self.cache[key] = (value, timestamp)

            # Move to end to maintain LRU order
            self.cache.move_to_end(key)

            # Evict oldest entries if cache is too large
            while len(self.cache) > self.max_size:
                self.cache.popitem(last=False)

            # Update persistent cache if enabled
            if self.persistent and self.cache_dir:
                self._update_persistent_cache(key, value, timestamp)

    def clear(self) -> None:
        """Clear the cache."""
        with self.lock:
            self.cache.clear()

            # Clear persistent cache if enabled
            if self.persistent and self.cache_dir:
                self._clear_persistent_cache()

    def _should_exclude(self, key: str) -> bool:
        """Check if a key should be excluded from caching.

        Args:
            key: Cache key

        Returns:
            True if key should be excluded, False otherwise
        """
        # Check if key contains any excluded operation type
        return any(excluded_type in key for excluded_type in self.excluded_types)

    def _load_persistent_cache(self) -> None:
        """Load persistent cache from disk."""
        if not self.cache_dir:
            return

        index_file = os.path.join(self.cache_dir, "cache_index.json")
        if not os.path.exists(index_file):
            return

        try:
            with open(index_file, encoding="utf-8") as f:
                index = json.load(f)

            for key, entry in index.items():
                cache_file = os.path.join(self.cache_dir, entry["file"])
                timestamp = entry["timestamp"]

                # Skip expired entries
                if self.ttl is not None and time.time() - timestamp > self.ttl:
                    continue

                # Skip if the cache file doesn't exist
                if not os.path.exists(cache_file):
                    continue

                # Load the value from the cache file
                try:
                    with open(cache_file, encoding="utf-8") as f:
                        value_json = f.read()
                        try:
                            value = json.loads(value_json)
                        except json.JSONDecodeError:
                            # If not JSON, store as string
                            value = value_json

                    # Add to in-memory cache
                    self.cache[key] = (value, timestamp)
                except Exception as e:
                    logger.warning(f"Failed to load cache entry {key}: {e}")

        except Exception as e:
            logger.warning(f"Failed to load persistent cache: {e}")

    def _update_persistent_cache(self, key: str, value: Any, timestamp: float) -> None:
        """Update persistent cache for a key.

        Args:
            key: Cache key
            value: Value to cache
            timestamp: Timestamp of the cache entry
        """
        if not self.cache_dir:
            return

        # Generate a file name based on the key
        file_name = f"cache_{hashlib.md5(key.encode()).hexdigest()}.json"  # nosec B324
        cache_file = os.path.join(self.cache_dir, file_name)

        try:
            # Convert value to JSON if possible
            try:
                value_json = json.dumps(value)
            except (TypeError, ValueError, OverflowError):
                # If value can't be serialized to JSON, convert to string
                value_json = str(value)

            # Write the value to the cache file
            with open(cache_file, "w", encoding="utf-8") as f:
                f.write(value_json)

            # Update the index
            index_file = os.path.join(self.cache_dir, "cache_index.json")

            # Load existing index or create a new one
            if os.path.exists(index_file):
                with open(index_file, encoding="utf-8") as f:
                    index = json.load(f)
            else:
                index = {}

            # Update the index
            index[key] = {"file": file_name, "timestamp": timestamp}

            # Write the updated index
            with open(index_file, "w", encoding="utf-8") as f:
                json.dump(index, f)

        except Exception as e:
            logger.warning(f"Failed to update persistent cache for {key}: {e}")

    def _clear_persistent_cache(self) -> None:
        """Clear persistent cache."""
        if not self.cache_dir:
            return

        index_file = os.path.join(self.cache_dir, "cache_index.json")
        if os.path.exists(index_file):
            try:
                # Load the index
                with open(index_file, encoding="utf-8") as f:
                    index = json.load(f)

                # Delete cache files
                for key, entry in index.items():
                    cache_file = os.path.join(self.cache_dir, entry["file"])
                    if os.path.exists(cache_file):
                        os.remove(cache_file)

                # Delete the index
                os.remove(index_file)

            except Exception as e:
                logger.warning(f"Failed to clear persistent cache: {e}")
