#!/usr/bin/env python3
"""
Memory Manager
-------------

This module provides intelligent memory management for AI learning systems,
implementing both working memory and long-term memory with smart forgetting
mechanisms, prioritization, and retrieval optimization.
"""

import heapq
import json
import logging
import os
import random
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import numpy as np


# Configure logging
logger = logging.getLogger(__name__)


class MemoryPriority(Enum):
    """Memory item priority levels"""

    CRITICAL = 5  # Highest priority, never forgotten
    HIGH = 4  # High priority, rarely forgotten
    MEDIUM = 3  # Medium priority
    LOW = 2  # Low priority, easily forgotten
    BACKGROUND = 1  # Lowest priority, used for context


class MemoryType(Enum):
    """Types of memory items"""

    FACT = "fact"  # Factual knowledge
    RULE = "rule"  # Rules or patterns
    FEEDBACK = "feedback"  # Feedback on performance
    EXAMPLE = "example"  # Example for learning
    ERROR = "error"  # Previous error or mistake
    METAKNOWLEDGE = "metaknowledge"  # Knowledge about knowledge


class MemoryManager:
    """
    Manages AI system memory with working memory and long-term memory,
    implementing intelligent forgetting, prioritization, and efficient retrieval.
    """

    def __init__(
        self,
        data_dir: str = None,
        working_memory_capacity: int = 100,
        long_term_memory_capacity: int = 10000,
        enable_forgetting: bool = True,
        retention_factor: float = 0.8,
        similarity_threshold: float = 0.7,
    ):
        """
        Initialize the memory manager

        Args:
            data_dir: Directory for storing memory data
            working_memory_capacity: Maximum items in working memory
            long_term_memory_capacity: Maximum items in long-term memory
            enable_forgetting: Whether to enable intelligent forgetting
            retention_factor: Factor for memory retention (0.0-1.0)
            similarity_threshold: Threshold for determining similar items
        """
        # Set data directory
        self.data_dir = data_dir or os.path.join(
            os.getenv("DATA_DIR", "data"), "learning", "memory"
        )

        # Ensure directory exists
        os.makedirs(self.data_dir, exist_ok=True)

        # Set memory capacities
        self.working_memory_capacity = working_memory_capacity
        self.long_term_memory_capacity = long_term_memory_capacity

        # Configuration
        self.enable_forgetting = enable_forgetting
        self.retention_factor = retention_factor
        self.similarity_threshold = similarity_threshold

        # Memory stores
        self.working_memory = []  # Items currently in active use
        self.long_term_memory = []  # Items stored for later retrieval
        self.forgotten_memory = []  # Items that have been forgotten (for recovery)

        # Indexing for efficient retrieval
        self.tag_index = defaultdict(list)  # Tag-based index
        self.type_index = defaultdict(list)  # Memory type index
        self.domain_index = defaultdict(list)  # Domain index
        self.priority_index = defaultdict(list)  # Priority index

        # Activity tracking
        self.access_history = {}  # Track access counts and times

        # Statistics
        self.stats = {
            "total_items_added": 0,
            "total_items_forgotten": 0,
            "working_memory_hits": 0,
            "long_term_memory_hits": 0,
            "memory_misses": 0,
        }

        # Load memory if available
        self._load_memory()

        logger.info(
            f"Memory Manager initialized with {len(self.working_memory)} working memory items and {len(self.long_term_memory)} long-term memory items"
        )

    def add_memory(
        self,
        content: Any,
        memory_type: MemoryType,
        priority: MemoryPriority = MemoryPriority.MEDIUM,
        tags: List[str] = None,
        domain: str = None,
        metadata: Dict[str, Any] = None,
    ) -> str:
        """
        Add a new item to memory

        Args:
            content: The content to remember
            memory_type: Type of memory item
            priority: Priority level
            tags: Tags for categorization and retrieval
            domain: Knowledge domain
            metadata: Additional information

        Returns:
            Memory item ID
        """
        # Check for duplicates first
        existing_id = self._check_duplicate(content, similarity_threshold=self.similarity_threshold)
        if existing_id:
            # Update existing item instead of adding duplicate
            self._update_existing_memory(existing_id, priority, tags, domain, metadata)

            # Update access time
            self._update_access_stats(existing_id)

            logger.debug(f"Updated existing memory item instead of adding duplicate: {existing_id}")
            return existing_id

        # Generate unique ID
        memory_id = f"mem_{int(time.time())}_{random.randint(1000, 9999)}"

        # Normalize tags
        normalized_tags = self._normalize_tags(tags or [])

        # Create memory item
        memory_item = {
            "id": memory_id,
            "content": content,
            "type": memory_type.value,
            "priority": priority.value,
            "tags": normalized_tags,
            "domain": domain,
            "metadata": metadata or {},
            "created_at": datetime.now().isoformat(),
            "last_accessed": datetime.now().isoformat(),
            "access_count": 1,
            "reinforcement_count": 0,
        }

        # Add to working memory
        self.working_memory.append(memory_item)

        # Update indexes
        self._index_memory_item(memory_item)

        # Update access history
        self.access_history[memory_id] = {"access_times": [time.time()], "access_count": 1}

        # Update statistics
        self.stats["total_items_added"] += 1

        # Check if working memory is over capacity
        if len(self.working_memory) > self.working_memory_capacity:
            self._consolidate_memory()

        logger.debug(f"Added new memory item: {memory_id}")
        return memory_id

    def retrieve_memory(
        self,
        query: Optional[str] = None,
        memory_type: Optional[MemoryType] = None,
        tags: Optional[List[str]] = None,
        domain: Optional[str] = None,
        priority_minimum: Optional[MemoryPriority] = None,
        limit: int = 10,
        include_forgotten: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve memory items matching criteria

        Args:
            query: Text query to match against content
            memory_type: Type of memory to retrieve
            tags: Tags to filter by
            domain: Domain to filter by
            priority_minimum: Minimum priority level
            limit: Maximum number of items to return
            include_forgotten: Whether to include forgotten items

        Returns:
            List of matching memory items
        """
        # Start with all memory
        candidates = list(self.working_memory)
        candidates.extend(self.long_term_memory)

        if include_forgotten:
            candidates.extend(self.forgotten_memory)

        # Filter by memory type
        if memory_type:
            candidates = [item for item in candidates if item.get("type") == memory_type.value]

        # Filter by tags
        if tags:
            normalized_tags = self._normalize_tags(tags)
            candidates = [
                item
                for item in candidates
                if any(tag in item.get("tags", []) for tag in normalized_tags)
            ]

        # Filter by domain
        if domain:
            candidates = [item for item in candidates if item.get("domain") == domain]

        # Filter by minimum priority
        if priority_minimum:
            min_priority_value = priority_minimum.value
            candidates = [
                item for item in candidates if item.get("priority", 1) >= min_priority_value
            ]

        # Text search if query provided
        if query:
            # Convert query to lowercase
            query = query.lower()

            # Calculate relevance scores
            scored_candidates = []
            for item in candidates:
                # Calculate relevance score
                score = self._calculate_relevance(item, query)

                # Add to scored candidates if above threshold
                if score > 0:
                    scored_candidates.append((item, score))

            # Sort by relevance score (descending)
            scored_candidates.sort(key=lambda x: x[1], reverse=True)

            # Take top 'limit' items
            results = [item for item, _ in scored_candidates[:limit]]
        else:
            # No query - prioritize by recency and access count
            for item in candidates:
                item["_temp_score"] = (
                    item.get("priority", 1) * 10  # Priority is most important
                    + item.get("access_count", 0) * 0.1  # Then access count
                    + (1.0 if item in self.working_memory else 0.0) * 5  # Boost working memory
                )

            # Sort by temporary score (descending)
            candidates.sort(key=lambda x: x.get("_temp_score", 0), reverse=True)

            # Take top 'limit' items
            results = candidates[:limit]

            # Remove temporary score
            for item in results:
                if "_temp_score" in item:
                    del item["_temp_score"]

        # Update memory access statistics
        for item in results:
            # Update access time and count
            item["last_accessed"] = datetime.now().isoformat()
            item["access_count"] = item.get("access_count", 0) + 1

            # Update access history
            memory_id = item.get("id")
            if memory_id:
                if memory_id in self.access_history:
                    self.access_history[memory_id]["access_count"] += 1
                    self.access_history[memory_id]["access_times"].append(time.time())
                else:
                    self.access_history[memory_id] = {
                        "access_times": [time.time()],
                        "access_count": 1,
                    }

                # Update statistics based on where the item was found
                if any(wm["id"] == memory_id for wm in self.working_memory):
                    self.stats["working_memory_hits"] += 1
                elif any(ltm["id"] == memory_id for ltm in self.long_term_memory):
                    self.stats["long_term_memory_hits"] += 1
                else:
                    self.stats["memory_misses"] += 1

        return results

    def reinforce_memory(self, memory_id: str, reinforcement_value: float = 1.0) -> bool:
        """
        Reinforce a memory item to make it more likely to be retained

        Args:
            memory_id: ID of the memory item
            reinforcement_value: Strength of reinforcement

        Returns:
            Success status
        """
        # Find the memory item
        memory_item = self._find_memory_item(memory_id)

        if not memory_item:
            logger.warning(f"Memory item not found: {memory_id}")
            return False

        # Update reinforcement count
        memory_item["reinforcement_count"] = memory_item.get("reinforcement_count", 0) + 1

        # Update last accessed time
        memory_item["last_accessed"] = datetime.now().isoformat()

        # If item is in forgotten memory, move it back to long-term memory
        if any(item.get("id") == memory_id for item in self.forgotten_memory):
            # Remove from forgotten memory
            self.forgotten_memory = [
                item for item in self.forgotten_memory if item.get("id") != memory_id
            ]

            # Add to long-term memory
            self.long_term_memory.append(memory_item)

            logger.debug(f"Restored forgotten memory item: {memory_id}")

        # Consider elevating priority if repeatedly reinforced
        if memory_item.get("reinforcement_count", 0) > 3:
            current_priority = memory_item.get("priority", 1)

            # Increase priority if not already at maximum
            if current_priority < MemoryPriority.CRITICAL.value:
                memory_item["priority"] = min(MemoryPriority.CRITICAL.value, current_priority + 1)

                # Update priority index
                self._update_index_for_item(memory_item)

                logger.debug(
                    f"Elevated priority for memory item {memory_id} to {memory_item['priority']}"
                )

        return True

    def forget_memory(self, memory_id: str, permanent: bool = False) -> bool:
        """
        Explicitly forget a memory item

        Args:
            memory_id: ID of the memory item
            permanent: Whether to permanently delete (True) or move to forgotten (False)

        Returns:
            Success status
        """
        # Find the memory item
        memory_item = self._find_memory_item(memory_id)

        if not memory_item:
            logger.warning(f"Memory item not found: {memory_id}")
            return False

        # Check if item is CRITICAL priority and not forced
        if memory_item.get("priority") == MemoryPriority.CRITICAL.value and not permanent:
            logger.warning(f"Cannot forget CRITICAL priority item: {memory_id}")
            return False

        # Remove from working memory if present
        self.working_memory = [item for item in self.working_memory if item.get("id") != memory_id]

        # Remove from long-term memory if present
        self.long_term_memory = [
            item for item in self.long_term_memory if item.get("id") != memory_id
        ]

        # If permanent, don't add to forgotten memory
        if permanent:
            # Remove from forgotten memory if present
            self.forgotten_memory = [
                item for item in self.forgotten_memory if item.get("id") != memory_id
            ]

            # Remove from all indexes
            self._remove_from_indexes(memory_item)

            logger.info(f"Permanently deleted memory item: {memory_id}")
        else:
            # Add to forgotten memory (if not already there)
            if not any(item.get("id") == memory_id for item in self.forgotten_memory):
                self.forgotten_memory.append(memory_item)

            # Update statistics
            self.stats["total_items_forgotten"] += 1

            logger.debug(f"Moved memory item to forgotten: {memory_id}")

        return True

    def update_memory(
        self,
        memory_id: str,
        content: Any = None,
        memory_type: Optional[MemoryType] = None,
        priority: Optional[MemoryPriority] = None,
        tags: Optional[List[str]] = None,
        domain: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Update a memory item's content or metadata

        Args:
            memory_id: ID of the memory item
            content: New content (if updating)
            memory_type: New memory type (if updating)
            priority: New priority (if updating)
            tags: New tags (if updating)
            domain: New domain (if updating)
            metadata: New or updated metadata

        Returns:
            Success status
        """
        # Find the memory item
        memory_item = self._find_memory_item(memory_id)

        if not memory_item:
            logger.warning(f"Memory item not found: {memory_id}")
            return False

        # Update content if provided
        if content is not None:
            memory_item["content"] = content

        # Update memory type if provided
        if memory_type is not None:
            memory_item["type"] = memory_type.value

        # Update priority if provided
        old_priority = memory_item.get("priority")
        if priority is not None:
            memory_item["priority"] = priority.value

        # Update tags if provided
        if tags is not None:
            memory_item["tags"] = self._normalize_tags(tags)

        # Update domain if provided
        if domain is not None:
            memory_item["domain"] = domain

        # Update metadata if provided
        if metadata is not None:
            # Merge with existing metadata
            if "metadata" not in memory_item:
                memory_item["metadata"] = {}

            memory_item["metadata"].update(metadata)

        # Update last modified timestamp
        memory_item["last_modified"] = datetime.now().isoformat()

        # Update indexes if key fields changed
        if (
            (priority is not None and old_priority != priority.value)
            or tags is not None
            or domain is not None
        ):
            self._update_index_for_item(memory_item)

        logger.debug(f"Updated memory item: {memory_id}")
        return True

    def run_maintenance(self, force_consolidation: bool = False) -> Dict[str, Any]:
        """
        Run memory maintenance tasks (consolidation, forgetting)

        Args:
            force_consolidation: Force consolidation even if not needed

        Returns:
            Maintenance result summary
        """
        result = {
            "working_memory_size_before": len(self.working_memory),
            "long_term_memory_size_before": len(self.long_term_memory),
            "forgotten_memory_size_before": len(self.forgotten_memory),
            "consolidated_count": 0,
            "forgotten_count": 0,
            "working_memory_size_after": 0,
            "long_term_memory_size_after": 0,
            "forgotten_memory_size_after": 0,
        }

        # Check if working memory consolidation is needed
        if force_consolidation or len(self.working_memory) > self.working_memory_capacity * 0.8:
            consolidated = self._consolidate_memory()
            result["consolidated_count"] = consolidated

        # Check if long-term memory forgetting is needed
        if (
            self.enable_forgetting
            and len(self.long_term_memory) > self.long_term_memory_capacity * 0.8
        ):
            forgotten = self._forget_memory_items()
            result["forgotten_count"] = forgotten

        # Save memory state
        self._save_memory()

        # Update result
        result["working_memory_size_after"] = len(self.working_memory)
        result["long_term_memory_size_after"] = len(self.long_term_memory)
        result["forgotten_memory_size_after"] = len(self.forgotten_memory)

        logger.info(
            f"Memory maintenance completed: consolidated {result['consolidated_count']} items, forgot {result['forgotten_count']} items"
        )
        return result

    def get_memory_stats(self) -> Dict[str, Any]:
        """
        Get memory statistics

        Returns:
            Memory statistics
        """
        # Calculate memory usage
        working_memory_usage = len(self.working_memory) / max(1, self.working_memory_capacity)
        long_term_memory_usage = len(self.long_term_memory) / max(1, self.long_term_memory_capacity)

        # Calculate memory type distribution
        memory_types = {}
        all_memory = self.working_memory + self.long_term_memory

        for memory_type in MemoryType:
            type_count = sum(1 for item in all_memory if item.get("type") == memory_type.value)
            memory_types[memory_type.value] = type_count

        # Calculate priority distribution
        priority_levels = {}
        for priority in MemoryPriority:
            priority_count = sum(1 for item in all_memory if item.get("priority") == priority.value)
            priority_levels[priority.value] = priority_count

        # Calculate domain distribution
        domains = {}
        for item in all_memory:
            domain = item.get("domain")
            if domain:
                domains[domain] = domains.get(domain, 0) + 1

        # Get most frequently accessed items
        access_counts = {item.get("id"): item.get("access_count", 0) for item in all_memory}
        most_accessed = heapq.nlargest(5, access_counts.items(), key=lambda x: x[1])
        most_accessed_ids = [item_id for item_id, _ in most_accessed]

        # Get most recently accessed items
        recency = {}
        for item in all_memory:
            try:
                if "last_accessed" in item:
                    last_accessed = datetime.fromisoformat(item["last_accessed"])
                    recency[item.get("id")] = last_accessed.timestamp()
            except (ValueError, TypeError):
                continue

        most_recent = heapq.nlargest(5, recency.items(), key=lambda x: x[1])
        most_recent_ids = [item_id for item_id, _ in most_recent]

        # Return statistics
        return {
            "working_memory_count": len(self.working_memory),
            "long_term_memory_count": len(self.long_term_memory),
            "forgotten_memory_count": len(self.forgotten_memory),
            "working_memory_capacity": self.working_memory_capacity,
            "long_term_memory_capacity": self.long_term_memory_capacity,
            "working_memory_usage": working_memory_usage,
            "long_term_memory_usage": long_term_memory_usage,
            "memory_type_distribution": memory_types,
            "priority_distribution": priority_levels,
            "domain_distribution": domains,
            "most_accessed_ids": most_accessed_ids,
            "most_recent_ids": most_recent_ids,
            "total_items_added": self.stats["total_items_added"],
            "total_items_forgotten": self.stats["total_items_forgotten"],
            "working_memory_hits": self.stats["working_memory_hits"],
            "long_term_memory_hits": self.stats["long_term_memory_hits"],
            "memory_misses": self.stats["memory_misses"],
            "timestamp": datetime.now().isoformat(),
        }

    def export_memory(
        self, output_file: Optional[str] = None, include_forgotten: bool = False
    ) -> str:
        """
        Export memory to a file

        Args:
            output_file: Path to output file (default: generated)
            include_forgotten: Whether to include forgotten items

        Returns:
            Path to the exported file
        """
        # Generate default output file if not provided
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.data_dir, f"memory_export_{timestamp}.json")

        # Combine working and long-term memory
        all_memory = list(self.working_memory) + list(self.long_term_memory)

        # Include forgotten memory if requested
        if include_forgotten:
            all_memory.extend(self.forgotten_memory)

        # Export data
        export_data = {
            "memory_items": all_memory,
            "stats": self.stats,
            "metadata": {
                "working_memory_capacity": self.working_memory_capacity,
                "long_term_memory_capacity": self.long_term_memory_capacity,
                "export_time": datetime.now().isoformat(),
                "working_memory_count": len(self.working_memory),
                "long_term_memory_count": len(self.long_term_memory),
                "forgotten_memory_count": len(self.forgotten_memory),
                "include_forgotten": include_forgotten,
            },
        }

        try:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(export_data, f, ensure_ascii=False, indent=2)

            logger.info(f"Exported {len(all_memory)} memory items to {output_file}")
            return output_file

        except Exception as e:
            logger.error(f"Failed to export memory: {e}")
            return ""

    def import_memory(self, input_file: str, overwrite_existing: bool = False) -> Dict[str, Any]:
        """
        Import memory from a file

        Args:
            input_file: Path to input file
            overwrite_existing: Whether to overwrite existing items

        Returns:
            Import results
        """
        if not os.path.exists(input_file):
            logger.error(f"Import file not found: {input_file}")
            return {"success": False, "error": "File not found"}

        try:
            with open(input_file, encoding="utf-8") as f:
                import_data = json.load(f)

            memory_items = import_data.get("memory_items", [])

            # Track results
            result = {
                "total_items": len(memory_items),
                "imported_items": 0,
                "skipped_items": 0,
                "errors": 0,
            }

            # Process each item
            for item in memory_items:
                try:
                    # Check if item already exists
                    item_id = item.get("id")
                    existing_item = None

                    if item_id:
                        existing_item = self._find_memory_item(item_id)

                    if existing_item and not overwrite_existing:
                        result["skipped_items"] += 1
                        continue

                    # Extract key fields
                    content = item.get("content")
                    type_str = item.get("type")
                    priority_val = item.get("priority")
                    tags = item.get("tags", [])
                    domain = item.get("domain")
                    metadata = item.get("metadata", {})

                    # Validate required fields
                    if content is None or type_str is None:
                        result["errors"] += 1
                        continue

                    # Convert type and priority to enum values
                    try:
                        memory_type = next(
                            (t for t in MemoryType if t.value == type_str), MemoryType.FACT
                        )
                    except Exception:
                        memory_type = MemoryType.FACT

                    try:
                        priority = next(
                            (p for p in MemoryPriority if p.value == priority_val),
                            MemoryPriority.MEDIUM,
                        )
                    except Exception:
                        priority = MemoryPriority.MEDIUM

                    # If overwriting, remove existing item
                    if existing_item:
                        self.forget_memory(item_id, permanent=True)

                    # Add the item with original ID if possible
                    if item_id and not self._find_memory_item(item_id):
                        # Create memory item with original ID
                        memory_item = {
                            "id": item_id,
                            "content": content,
                            "type": memory_type.value,
                            "priority": priority.value,
                            "tags": tags,
                            "domain": domain,
                            "metadata": metadata,
                            "created_at": item.get("created_at", datetime.now().isoformat()),
                            "last_accessed": datetime.now().isoformat(),
                            "access_count": item.get("access_count", 1),
                            "reinforcement_count": item.get("reinforcement_count", 0),
                        }

                        # Add to working memory
                        self.working_memory.append(memory_item)

                        # Update indexes
                        self._index_memory_item(memory_item)

                        result["imported_items"] += 1
                    else:
                        # Add as new item
                        self.add_memory(
                            content=content,
                            memory_type=memory_type,
                            priority=priority,
                            tags=tags,
                            domain=domain,
                            metadata=metadata,
                        )

                        result["imported_items"] += 1

                except Exception as e:
                    logger.error(f"Error importing memory item: {e}")
                    result["errors"] += 1

            # Check if maintenance is needed
            if len(self.working_memory) > self.working_memory_capacity:
                self._consolidate_memory()

            # Save updated memory
            self._save_memory()

            logger.info(f"Imported {result['imported_items']} memory items from {input_file}")
            result["success"] = True
            return result

        except Exception as e:
            logger.error(f"Failed to import memory: {e}")
            return {"success": False, "error": str(e)}

    def clear_memory(
        self,
        clear_working: bool = True,
        clear_long_term: bool = True,
        clear_forgotten: bool = True,
        backup: bool = True,
    ) -> bool:
        """
        Clear memory stores

        Args:
            clear_working: Whether to clear working memory
            clear_long_term: Whether to clear long-term memory
            clear_forgotten: Whether to clear forgotten memory
            backup: Whether to create a backup before clearing

        Returns:
            Success status
        """
        try:
            # Create backup if requested
            if backup:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                backup_file = os.path.join(self.data_dir, f"memory_backup_{timestamp}.json")
                self.export_memory(backup_file, include_forgotten=True)

            # Clear working memory
            if clear_working:
                self.working_memory = []

            # Clear long-term memory
            if clear_long_term:
                self.long_term_memory = []

            # Clear forgotten memory
            if clear_forgotten:
                self.forgotten_memory = []

            # Reset indexes if they were cleared
            if clear_working or clear_long_term:
                # Reset indexes
                self.tag_index = defaultdict(list)
                self.type_index = defaultdict(list)
                self.domain_index = defaultdict(list)
                self.priority_index = defaultdict(list)

                # Rebuild indexes for remaining items
                remaining_items = []
                if not clear_working:
                    remaining_items.extend(self.working_memory)
                if not clear_long_term:
                    remaining_items.extend(self.long_term_memory)

                for item in remaining_items:
                    self._index_memory_item(item)

            # Save empty memory
            self._save_memory()

            logger.info(
                f"Cleared memory: working={clear_working}, long_term={clear_long_term}, forgotten={clear_forgotten}"
            )
            return True

        except Exception as e:
            logger.error(f"Failed to clear memory: {e}")
            return False

    def _consolidate_memory(self) -> int:
        """
        Move less frequently used items from working memory to long-term memory

        Returns:
            Number of items moved
        """
        if not self.working_memory:
            return 0

        # Number of items to move
        target_size = int(self.working_memory_capacity * 0.7)  # Target 70% capacity
        items_to_move = max(0, len(self.working_memory) - target_size)

        if items_to_move <= 0:
            return 0

        # Calculate recency scores for working memory items
        recency_scores = {}

        for item in self.working_memory:
            item_id = item.get("id")
            if not item_id:
                continue

            # Calculate recency score (lower is better candidate for moving)

            # Get priority factor (higher priority = less likely to move)
            priority = item.get("priority", MemoryPriority.MEDIUM.value)
            priority_factor = priority / MemoryPriority.CRITICAL.value

            # Get access pattern
            access_history = self.access_history.get(
                item_id, {"access_count": 0, "access_times": []}
            )
            access_count = access_history.get("access_count", 0)
            access_times = access_history.get("access_times", [])

            # Get most recent access
            most_recent = max(access_times) if access_times else 0
            time_since_access = time.time() - most_recent if most_recent else 999999

            # Calculate recency score (higher = more recent/important)
            recency_score = (
                priority_factor * 10  # Priority is most important factor
                + min(1.0, access_count / 10) * 5  # More accesses = more important
                - min(1.0, time_since_access / (3600 * 24))
                * 3  # Less time since access = more important
            )

            recency_scores[item_id] = recency_score

        # Sort working memory by recency score (ascending)
        self.working_memory.sort(key=lambda x: recency_scores.get(x.get("id"), 0))

        # Move least recently used items to long-term memory
        moved_items = 0
        for _ in range(items_to_move):
            if not self.working_memory:
                break

            # Get least recently used item
            item = self.working_memory.pop(0)

            # Add to long-term memory
            self.long_term_memory.append(item)

            moved_items += 1

        # Check if long-term memory is over capacity
        if len(self.long_term_memory) > self.long_term_memory_capacity and self.enable_forgetting:
            self._forget_memory_items()

        logger.debug(f"Consolidated memory: moved {moved_items} items to long-term memory")
        return moved_items

    def _forget_memory_items(self) -> int:
        """
        Apply forgetting to least important items in long-term memory

        Returns:
            Number of items forgotten
        """
        if not self.long_term_memory or not self.enable_forgetting:
            return 0

        # Number of items to forget
        target_size = int(self.long_term_memory_capacity * 0.7)  # Target 70% capacity
        items_to_forget = max(0, len(self.long_term_memory) - target_size)

        if items_to_forget <= 0:
            return 0

        # Calculate importance scores for long-term memory items
        importance_scores = {}

        for item in self.long_term_memory:
            item_id = item.get("id")
            if not item_id:
                continue

            # Never forget CRITICAL priority items
            if item.get("priority") == MemoryPriority.CRITICAL.value:
                importance_scores[item_id] = float("inf")
                continue

            # Calculate importance score (higher = more important)

            # Get priority factor
            priority = item.get("priority", MemoryPriority.MEDIUM.value)
            priority_factor = priority / MemoryPriority.CRITICAL.value

            # Get access pattern
            access_history = self.access_history.get(
                item_id, {"access_count": 0, "access_times": []}
            )
            access_count = access_history.get("access_count", 0)
            access_times = access_history.get("access_times", [])

            # Get recency
            most_recent = max(access_times) if access_times else 0
            time_since_access = time.time() - most_recent if most_recent else 999999
            recency_factor = 1.0 / (1.0 + time_since_access / (3600 * 24 * 7))  # Normalize to weeks

            # Get reinforcement
            reinforcement_count = item.get("reinforcement_count", 0)
            reinforcement_factor = min(1.0, reinforcement_count / 5)

            # Calculate importance score (higher = more important)
            importance_score = (
                priority_factor * 10  # Priority is most important factor
                + min(1.0, access_count / 20) * 5  # More accesses = more important
                + recency_factor * 3  # More recent = more important
                + reinforcement_factor * 8  # More reinforcement = more important
            )

            # Apply retention factor (memory decay over time)
            decay = (1.0 - self.retention_factor) * (
                time_since_access / (3600 * 24 * 30)
            )  # Normalize to months
            importance_score -= min(importance_score * 0.9, decay)

            importance_scores[item_id] = max(0, importance_score)

        # Sort long-term memory by importance score (ascending)
        self.long_term_memory.sort(key=lambda x: importance_scores.get(x.get("id"), 0))

        # Move least important items to forgotten memory
        forgotten_items = 0
        for _ in range(items_to_forget):
            if not self.long_term_memory:
                break

            # Skip CRITICAL priority items
            if self.long_term_memory[0].get("priority") == MemoryPriority.CRITICAL.value:
                # Move to end of list and continue
                self.long_term_memory.append(self.long_term_memory.pop(0))
                continue

            # Get least important item
            item = self.long_term_memory.pop(0)

            # Add to forgotten memory
            self.forgotten_memory.append(item)

            forgotten_items += 1

        # Limit size of forgotten memory
        max_forgotten = min(self.long_term_memory_capacity, 1000)
        if len(self.forgotten_memory) > max_forgotten:
            # Keep most recent forgotten items
            self.forgotten_memory = sorted(
                self.forgotten_memory,
                key=lambda x: datetime.fromisoformat(
                    x.get("last_accessed", "1970-01-01T00:00:00")
                ).timestamp(),
                reverse=True,
            )[:max_forgotten]

        logger.debug(f"Applied forgetting: moved {forgotten_items} items to forgotten memory")
        return forgotten_items

    def _find_memory_item(self, memory_id: str) -> Optional[Dict[str, Any]]:
        """Find a memory item by ID"""
        # Check working memory
        for item in self.working_memory:
            if item.get("id") == memory_id:
                return item

        # Check long-term memory
        for item in self.long_term_memory:
            if item.get("id") == memory_id:
                return item

        # Check forgotten memory
        for item in self.forgotten_memory:
            if item.get("id") == memory_id:
                return item

        return None

    def _check_duplicate(self, content: Any, similarity_threshold: float = 0.7) -> Optional[str]:
        """Check if content is duplicate of existing memory item"""
        # Convert content to string for comparison
        if not isinstance(content, str):
            try:
                content_str = json.dumps(content)
            except Exception:
                content_str = str(content)
        else:
            content_str = content

        # Normalize content
        content_normalized = self._normalize_text(content_str)

        # Check against all memory items
        all_memory = self.working_memory + self.long_term_memory

        for item in all_memory:
            item_content = item.get("content")

            # Skip if no content
            if item_content is None:
                continue

            # Convert to string if needed
            if not isinstance(item_content, str):
                try:
                    item_content_str = json.dumps(item_content)
                except Exception:
                    item_content_str = str(item_content)
            else:
                item_content_str = item_content

            # Normalize item content
            item_normalized = self._normalize_text(item_content_str)

            # Check similarity
            similarity = self._calculate_text_similarity(content_normalized, item_normalized)

            if similarity >= similarity_threshold:
                return item.get("id")

        return None

    def _update_existing_memory(
        self,
        memory_id: str,
        priority: Optional[MemoryPriority],
        tags: Optional[List[str]],
        domain: Optional[str],
        metadata: Optional[Dict[str, Any]],
    ) -> None:
        """Update an existing memory item with new metadata"""
        # Find the item
        memory_item = self._find_memory_item(memory_id)

        if not memory_item:
            return

        # Update fields if provided
        if priority is not None:
            memory_item["priority"] = priority.value

        if tags is not None:
            memory_item["tags"] = self._normalize_tags(tags)

        if domain is not None:
            memory_item["domain"] = domain

        if metadata is not None:
            # Merge with existing metadata
            if "metadata" not in memory_item:
                memory_item["metadata"] = {}

            memory_item["metadata"].update(metadata)

        # Update access statistics
        memory_item["access_count"] = memory_item.get("access_count", 0) + 1
        memory_item["last_accessed"] = datetime.now().isoformat()

        # Increment reinforcement count
        memory_item["reinforcement_count"] = memory_item.get("reinforcement_count", 0) + 1

        # Update indexes
        self._update_index_for_item(memory_item)

    def _update_access_stats(self, memory_id: str) -> None:
        """Update access statistics for a memory item"""
        # Update access history
        if memory_id in self.access_history:
            self.access_history[memory_id]["access_count"] += 1
            self.access_history[memory_id]["access_times"].append(time.time())

            # Limit number of timestamps stored
            max_timestamps = 100
            if len(self.access_history[memory_id]["access_times"]) > max_timestamps:
                self.access_history[memory_id]["access_times"] = self.access_history[memory_id][
                    "access_times"
                ][-max_timestamps:]
        else:
            self.access_history[memory_id] = {"access_times": [time.time()], "access_count": 1}

    def _normalize_tags(self, tags: List[str]) -> List[str]:
        """Normalize tags for consistent indexing"""
        # Ensure list
        if not isinstance(tags, list):
            if isinstance(tags, str):
                tags = [tags]
            else:
                return []

        # Normalize tags
        normalized = []
        for tag in tags:
            if tag:
                # Convert to lowercase and remove whitespace
                normalized_tag = tag.lower().strip()
                if normalized_tag:
                    normalized.append(normalized_tag)

        # Remove duplicates while preserving order
        seen = set()
        return [tag for tag in normalized if not (tag in seen or seen.add(tag))]

    def _index_memory_item(self, item: Dict[str, Any]) -> None:
        """Add a memory item to indexes"""
        item_id = item.get("id")
        if not item_id:
            return

        # Remove from all indexes first (to prevent duplicates)
        self._remove_from_indexes(item)

        # Index by tags
        for tag in item.get("tags", []):
            if tag and item_id not in self.tag_index[tag]:
                self.tag_index[tag].append(item_id)

        # Index by type
        memory_type = item.get("type")
        if memory_type and item_id not in self.type_index[memory_type]:
            self.type_index[memory_type].append(item_id)

        # Index by domain
        domain = item.get("domain")
        if domain and item_id not in self.domain_index[domain]:
            self.domain_index[domain].append(item_id)

        # Index by priority
        priority = item.get("priority")
        if priority and item_id not in self.priority_index[priority]:
            self.priority_index[priority].append(item_id)

    def _remove_from_indexes(self, item: Dict[str, Any]) -> None:
        """Remove a memory item from all indexes"""
        item_id = item.get("id")
        if not item_id:
            return

        # Remove from tag index
        for tag, ids in self.tag_index.items():
            if item_id in ids:
                self.tag_index[tag] = [id for id in ids if id != item_id]

        # Remove from type index
        for type_key, ids in self.type_index.items():
            if item_id in ids:
                self.type_index[type_key] = [id for id in ids if id != item_id]

        # Remove from domain index
        for domain, ids in self.domain_index.items():
            if item_id in ids:
                self.domain_index[domain] = [id for id in ids if id != item_id]

        # Remove from priority index
        for priority, ids in self.priority_index.items():
            if item_id in ids:
                self.priority_index[priority] = [id for id in ids if id != item_id]

    def _update_index_for_item(self, item: Dict[str, Any]) -> None:
        """Update indexes for a modified item"""
        # Simply remove and re-add to all indexes
        self._remove_from_indexes(item)
        self._index_memory_item(item)

    def _calculate_relevance(self, item: Dict[str, Any], query: str) -> float:
        """Calculate relevance score of an item to a query"""
        # Get item content
        content = item.get("content")
        if content is None:
            return 0.0

        # Convert to string if needed
        if not isinstance(content, str):
            try:
                content = json.dumps(content)
            except Exception:
                content = str(content)

        # Normalize query and content
        query_normalized = self._normalize_text(query)
        content_normalized = self._normalize_text(content)

        # Split into words
        query_words = set(query_normalized.split())
        content_words = set(content_normalized.split())

        # Calculate word overlap
        common_words = query_words.intersection(content_words)
        if not query_words:
            return 0.0

        word_overlap = len(common_words) / len(query_words)

        # Check for exact phrase matches
        phrase_match_bonus = 0.0
        if len(query_words) > 1:
            # For multi-word queries, check for phrase matches
            if query.lower() in content.lower():
                phrase_match_bonus = 0.5

        # Check tag relevance
        tag_relevance = 0.0
        tags = item.get("tags", [])
        for tag in tags:
            if not tag:
                continue

            tag_normalized = tag.lower()
            for query_word in query_words:
                if query_word in tag_normalized or tag_normalized in query_word:
                    tag_relevance = 0.3
                    break

        # Get overall relevance score (0.0-1.0)
        relevance = min(1.0, 0.5 * word_overlap + phrase_match_bonus + tag_relevance)

        # Apply priority boost
        priority = item.get("priority", MemoryPriority.MEDIUM.value)
        priority_boost = (priority / MemoryPriority.CRITICAL.value) * 0.2

        # Apply recency boost
        recency_boost = 0.0
        try:
            if "last_accessed" in item:
                last_accessed = datetime.fromisoformat(item["last_accessed"])
                time_diff = (datetime.now() - last_accessed).total_seconds()
                recency_boost = max(
                    0.0, 0.1 - (time_diff / (3600 * 24 * 7) * 0.1)
                )  # Up to 0.1 boost for recent items
        except Exception:
            pass

        # Calculate final relevance score
        final_relevance = min(1.0, relevance + priority_boost + recency_boost)

        return final_relevance

    def _calculate_text_similarity(self, text1: str, text2: str) -> float:
        """Calculate similarity between two texts"""
        # Tokenize into words
        words1 = set(text1.split())
        words2 = set(text2.split())

        # Calculate Jaccard similarity
        if not words1 or not words2:
            return 0.0

        intersection = words1.intersection(words2)
        union = words1.union(words2)

        return len(intersection) / len(union)

    def _normalize_text(self, text: str) -> str:
        """Normalize text for comparison"""
        # Convert to lowercase
        text = text.lower()

        # Remove punctuation
        for char in ",.;:!?()[]{}\"'":
            text = text.replace(char, " ")

        # Replace multiple whitespace with single space
        import re

        text = re.sub(r"\s+", " ", text).strip()

        return text

    def _save_memory(self) -> None:
        """Save memory state to disk"""
        memory_file = os.path.join(self.data_dir, "memory.json")

        try:
            memory_data = {
                "working_memory": self.working_memory,
                "long_term_memory": self.long_term_memory,
                "forgotten_memory": self.forgotten_memory,
                "stats": self.stats,
                "metadata": {
                    "working_memory_capacity": self.working_memory_capacity,
                    "long_term_memory_capacity": self.long_term_memory_capacity,
                    "enable_forgetting": self.enable_forgetting,
                    "retention_factor": self.retention_factor,
                    "saved_at": datetime.now().isoformat(),
                },
            }

            with open(memory_file, "w", encoding="utf-8") as f:
                json.dump(memory_data, f, ensure_ascii=False, indent=2)

            # Save access history separately (can be large)
            history_file = os.path.join(self.data_dir, "access_history.json")
            with open(history_file, "w", encoding="utf-8") as f:
                json.dump(self.access_history, f, ensure_ascii=False)

            logger.debug("Memory state saved")
        except Exception as e:
            logger.error(f"Failed to save memory state: {e}")

    def _load_memory(self) -> None:
        """Load memory state from disk"""
        memory_file = os.path.join(self.data_dir, "memory.json")

        if not os.path.exists(memory_file):
            logger.info(f"No memory file found at {memory_file}")
            return

        try:
            with open(memory_file, encoding="utf-8") as f:
                memory_data = json.load(f)

            self.working_memory = memory_data.get("working_memory", [])
            self.long_term_memory = memory_data.get("long_term_memory", [])
            self.forgotten_memory = memory_data.get("forgotten_memory", [])
            self.stats = memory_data.get("stats", self.stats)

            # Load additional configuration if available
            metadata = memory_data.get("metadata", {})
            if "working_memory_capacity" in metadata:
                self.working_memory_capacity = metadata["working_memory_capacity"]
            if "long_term_memory_capacity" in metadata:
                self.long_term_memory_capacity = metadata["long_term_memory_capacity"]
            if "enable_forgetting" in metadata:
                self.enable_forgetting = metadata["enable_forgetting"]
            if "retention_factor" in metadata:
                self.retention_factor = metadata["retention_factor"]

            # Rebuild indexes
            self.tag_index = defaultdict(list)
            self.type_index = defaultdict(list)
            self.domain_index = defaultdict(list)
            self.priority_index = defaultdict(list)

            for item in self.working_memory + self.long_term_memory:
                self._index_memory_item(item)

            # Try to load access history
            history_file = os.path.join(self.data_dir, "access_history.json")
            if os.path.exists(history_file):
                try:
                    with open(history_file, encoding="utf-8") as f:
                        self.access_history = json.load(f)
                except Exception:
                    logger.warning("Failed to load access history, using empty history")
                    self.access_history = {}

            logger.info(
                f"Loaded memory state: {len(self.working_memory)} working memory items, {len(self.long_term_memory)} long-term memory items"
            )
        except Exception as e:
            logger.error(f"Failed to load memory state: {e}")
