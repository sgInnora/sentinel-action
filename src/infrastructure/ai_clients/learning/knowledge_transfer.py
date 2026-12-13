#!/usr/bin/env python3
"""
Knowledge Transfer System
-----------------------

This module provides functionality to extract, organize, and transfer knowledge
from high-capability models (like Claude) to more efficient local models (like Ollama).
It implements a learning framework that systematically improves the capabilities of
local models through targeted knowledge distillation.
"""

import hashlib
import json
import logging
import os
import random
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# Configure logging
logger = logging.getLogger(__name__)


class KnowledgeItem:
    """Representation of a knowledge item for transfer"""

    def __init__(
        self,
        content: str,
        source: str,
        result: str,
        metadata: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        importance: float = 0.5,
        created_at: Optional[float] = None,
    ):
        """
        Initialize a knowledge item

        Args:
            content: The content that was analyzed
            source: Source model that generated the knowledge
            result: Analysis result or knowledge content
            metadata: Additional metadata
            tags: Tags for categorization
            importance: Importance score (0.0-1.0)
            created_at: Creation timestamp
        """
        self.content = content
        self.source = source
        self.result = result
        self.metadata = metadata or {}
        self.tags = tags or []
        self.importance = importance
        self.created_at = created_at or time.time()
        self.id = self._generate_id()
        self.used_count = 0
        self.last_used = None
        self.success_rate = 1.0  # Success rate when applied

    def _generate_id(self) -> str:
        """Generate a unique ID for the knowledge item"""
        # Use content and result to generate a hash
        hash_input = f"{self.content[:1000]}|{self.result[:1000]}|{self.source}"
        return hashlib.md5(hash_input.encode("utf-8")).hexdigest()  # nosec B324

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage"""
        return {
            "id": self.id,
            "content": self.content,
            "source": self.source,
            "result": self.result,
            "metadata": self.metadata,
            "tags": self.tags,
            "importance": self.importance,
            "created_at": self.created_at,
            "used_count": self.used_count,
            "last_used": self.last_used,
            "success_rate": self.success_rate,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnowledgeItem":
        """Create from dictionary"""
        item = cls(
            content=data["content"],
            source=data["source"],
            result=data["result"],
            metadata=data.get("metadata", {}),
            tags=data.get("tags", []),
            importance=data.get("importance", 0.5),
            created_at=data.get("created_at", time.time()),
        )
        # Override generated ID with stored one
        item.id = data.get("id", item.id)
        item.used_count = data.get("used_count", 0)
        item.last_used = data.get("last_used")
        item.success_rate = data.get("success_rate", 1.0)
        return item

    def record_usage(self, success: bool = True) -> None:
        """Record usage of this knowledge item"""
        self.used_count += 1
        self.last_used = time.time()

        # Update success rate with exponential smoothing
        alpha = 0.3  # Smoothing factor
        new_success = 1.0 if success else 0.0
        self.success_rate = (1 - alpha) * self.success_rate + alpha * new_success


class KnowledgeBank:
    """Storage and organization of knowledge items"""

    def __init__(
        self,
        storage_dir: Optional[str] = None,
        max_items: int = 10000,
        auto_save: bool = True,
        save_interval: int = 300,
    ):  # 5 minutes
        """
        Initialize knowledge bank

        Args:
            storage_dir: Directory for persistent storage
            max_items: Maximum number of items to store
            auto_save: Whether to automatically save changes
            save_interval: Interval between auto-saves (seconds)
        """
        self.storage_dir = storage_dir or "data/knowledge_bank"
        self.max_items = max_items
        self.auto_save = auto_save
        self.save_interval = save_interval

        # Create storage directory if it doesn't exist
        os.makedirs(self.storage_dir, exist_ok=True)

        # Initialize item storage
        self.items: Dict[str, KnowledgeItem] = {}

        # Initialize indices
        self.tag_index: Dict[str, Set[str]] = {}  # tag -> item_ids
        self.source_index: Dict[str, Set[str]] = {}  # source -> item_ids

        # Auto-save timer
        self.last_save_time = time.time()
        self.save_lock = threading.Lock()

        # Load existing items
        self._load_items()

        logger.info(f"Initialized KnowledgeBank with {len(self.items)} items")

    def _load_items(self) -> None:
        """Load knowledge items from storage"""
        items_file = os.path.join(self.storage_dir, "knowledge_items.json")
        if not os.path.exists(items_file):
            return

        try:
            with open(items_file, encoding="utf-8") as f:
                items_data = json.load(f)

            for item_data in items_data:
                try:
                    item = KnowledgeItem.from_dict(item_data)
                    self._add_item_to_indices(item)
                    self.items[item.id] = item
                except Exception as e:
                    logger.warning(f"Error loading knowledge item: {e}")

        except Exception as e:
            logger.error(f"Error loading knowledge items: {e}")

    def _add_item_to_indices(self, item: KnowledgeItem) -> None:
        """Add item to search indices"""
        # Add to tag index
        for tag in item.tags:
            if tag not in self.tag_index:
                self.tag_index[tag] = set()
            self.tag_index[tag].add(item.id)

        # Add to source index
        if item.source not in self.source_index:
            self.source_index[item.source] = set()
        self.source_index[item.source].add(item.id)

    def _remove_item_from_indices(self, item: KnowledgeItem) -> None:
        """Remove item from search indices"""
        # Remove from tag index
        for tag in item.tags:
            if tag in self.tag_index and item.id in self.tag_index[tag]:
                self.tag_index[tag].remove(item.id)
                # Clean up empty sets
                if not self.tag_index[tag]:
                    del self.tag_index[tag]

        # Remove from source index
        if item.source in self.source_index and item.id in self.source_index[item.source]:
            self.source_index[item.source].remove(item.id)
            # Clean up empty sets
            if not self.source_index[item.source]:
                del self.source_index[item.source]

    def save(self) -> bool:
        """Save knowledge items to storage"""
        with self.save_lock:
            items_file = os.path.join(self.storage_dir, "knowledge_items.json")
            temp_file = os.path.join(self.storage_dir, "knowledge_items.tmp.json")

            try:
                # Convert items to serializable format
                items_data = [item.to_dict() for item in self.items.values()]

                # Write to temporary file first
                with open(temp_file, "w", encoding="utf-8") as f:
                    json.dump(items_data, f, ensure_ascii=False, indent=2)

                # Replace the original file
                if os.path.exists(items_file):
                    backup_file = os.path.join(
                        self.storage_dir, f"knowledge_items.bak.{int(time.time())}.json"
                    )
                    os.rename(items_file, backup_file)

                os.rename(temp_file, items_file)
                self.last_save_time = time.time()

                # Clean up old backups
                self._cleanup_backups()

                logger.info(f"Saved {len(self.items)} knowledge items")
                return True

            except Exception as e:
                logger.error(f"Error saving knowledge items: {e}")
                return False

    def _cleanup_backups(self, max_backups: int = 5) -> None:
        """Clean up old backup files"""
        try:
            # Find all backup files
            backup_files = []
            for filename in os.listdir(self.storage_dir):
                if filename.startswith("knowledge_items.bak.") and filename.endswith(".json"):
                    backup_path = os.path.join(self.storage_dir, filename)
                    backup_files.append((backup_path, os.path.getmtime(backup_path)))

            # Sort by modification time (newest first)
            backup_files.sort(key=lambda x: x[1], reverse=True)

            # Remove excess backups
            for backup_path, _ in backup_files[max_backups:]:
                os.remove(backup_path)

        except Exception as e:
            logger.warning(f"Error cleaning up backups: {e}")

    def add_item(self, item: KnowledgeItem) -> bool:
        """
        Add a knowledge item to the bank

        Args:
            item: The knowledge item to add

        Returns:
            Whether the item was added successfully
        """
        # Check if we already have this item
        if item.id in self.items:
            # Update existing item if needed
            existing_item = self.items[item.id]
            if item.importance > existing_item.importance:
                # Remove from indices
                self._remove_item_from_indices(existing_item)
                # Update with new item
                self.items[item.id] = item
                # Add to indices
                self._add_item_to_indices(item)
                logger.debug(f"Updated existing knowledge item: {item.id}")
            return True

        # Check if we need to make room
        if len(self.items) >= self.max_items:
            self._prune_items()

        # Add the new item
        self.items[item.id] = item
        self._add_item_to_indices(item)

        # Auto-save if needed
        if self.auto_save and (time.time() - self.last_save_time) > self.save_interval:
            # Save in a background thread to not block
            threading.Thread(target=self.save).start()

        logger.debug(f"Added new knowledge item: {item.id}")
        return True

    def get_item(self, item_id: str) -> Optional[KnowledgeItem]:
        """Get a knowledge item by ID"""
        return self.items.get(item_id)

    def remove_item(self, item_id: str) -> bool:
        """Remove a knowledge item by ID"""
        if item_id not in self.items:
            return False

        item = self.items[item_id]
        self._remove_item_from_indices(item)
        del self.items[item_id]

        # Auto-save if needed
        if self.auto_save and (time.time() - self.last_save_time) > self.save_interval:
            threading.Thread(target=self.save).start()

        return True

    def get_items_by_tag(self, tag: str) -> List[KnowledgeItem]:
        """Get all items with a specific tag"""
        if tag not in self.tag_index:
            return []

        return [self.items[item_id] for item_id in self.tag_index[tag] if item_id in self.items]

    def get_items_by_source(self, source: str) -> List[KnowledgeItem]:
        """Get all items from a specific source"""
        if source not in self.source_index:
            return []

        return [
            self.items[item_id] for item_id in self.source_index[source] if item_id in self.items
        ]

    def search_items(self, query: str, max_results: int = 10) -> List[KnowledgeItem]:
        """
        Search for items containing the query string

        This is a simple substring search. For more advanced search,
        consider implementing vector search.
        """
        query = query.lower()
        results = []

        for item in self.items.values():
            score = 0

            # Check content
            if query in item.content.lower():
                score += 2

            # Check result
            if query in item.result.lower():
                score += 3

            # Check tags
            if any(query in tag.lower() for tag in item.tags):
                score += 1

            if score > 0:
                results.append((item, score))

        # Sort by score and return top results
        results.sort(key=lambda x: x[1], reverse=True)
        return [item for item, _ in results[:max_results]]

    def _prune_items(self, remove_count: int = 100) -> None:
        """
        Remove low-value items to make room for new ones

        Uses a scoring function that considers:
        - Importance
        - Usage count
        - Recency
        - Success rate
        """
        if len(self.items) <= self.max_items - remove_count:
            return

        # Calculate score for each item
        current_time = time.time()
        scored_items = []

        for item in self.items.values():
            # Base score is the importance
            score = item.importance * 2.0

            # Adjust for usage
            if item.used_count > 0:
                # More use is better (log scale)
                score += min(1.0, 0.2 * (1 + item.used_count / 5))

                # Recency bonus (decay over 30 days)
                if item.last_used:
                    days_since_used = (current_time - item.last_used) / (24 * 3600)
                    recency_factor = max(0, 1 - days_since_used / 30)
                    score += recency_factor * 0.5

                # Success rate bonus
                score += item.success_rate * 0.5

            # Age penalty (decay over 90 days)
            days_since_created = (current_time - item.created_at) / (24 * 3600)
            age_penalty = min(0.5, days_since_created / 90 * 0.5)
            score -= age_penalty

            scored_items.append((item.id, score))

        # Sort by score (ascending) and remove the lowest scoring items
        scored_items.sort(key=lambda x: x[1])
        for item_id, _ in scored_items[:remove_count]:
            self.remove_item(item_id)

        logger.info(f"Pruned {remove_count} low-value knowledge items")

    def get_stats(self) -> Dict[str, Any]:
        """Get statistics about the knowledge bank"""
        source_counts = {source: len(ids) for source, ids in self.source_index.items()}
        tag_counts = {tag: len(ids) for tag, ids in self.tag_index.items()}

        # Calculate average success rate
        success_rates = [item.success_rate for item in self.items.values() if item.used_count > 0]
        avg_success_rate = sum(success_rates) / len(success_rates) if success_rates else 0

        # Calculate usage stats
        used_items = [item for item in self.items.values() if item.used_count > 0]
        unused_items = [item for item in self.items.values() if item.used_count == 0]

        return {
            "total_items": len(self.items),
            "used_items": len(used_items),
            "unused_items": len(unused_items),
            "average_success_rate": avg_success_rate,
            "sources": source_counts,
            "top_tags": dict(sorted(tag_counts.items(), key=lambda x: x[1], reverse=True)[:10]),
        }


class KnowledgeTransfer:
    """
    Knowledge transfer system for improving model capabilities

    This system extracts knowledge from high-capability models (like Claude)
    and organizes it for transfer to more efficient local models (like Ollama).
    """

    def __init__(
        self,
        learning_manager: Any,  # Avoid circular import
        storage_dir: Optional[str] = None,
        max_items: int = 10000,
        extraction_batch_size: int = 10,
    ):
        """
        Initialize knowledge transfer system

        Args:
            learning_manager: The learning manager instance
            storage_dir: Directory for knowledge storage
            max_items: Maximum number of knowledge items to store
            extraction_batch_size: Number of items to extract in a batch
        """
        self.learning_manager = learning_manager
        self.extraction_batch_size = extraction_batch_size

        # Initialize knowledge bank
        self.knowledge_bank = KnowledgeBank(
            storage_dir=storage_dir or os.path.join("data", "knowledge_bank"),
            max_items=max_items,
            auto_save=True,
        )

        # Transfer stats
        self.extraction_stats = {
            "total_attempted": 0,
            "total_extracted": 0,
            "last_extraction": None,
            "batches_processed": 0,
        }

        logger.info("Initialized KnowledgeTransfer system")

    def extract_knowledge_from_claude(self, limit: int = 10) -> Dict[str, Any]:
        """
        Extract knowledge from Claude analysis results

        Args:
            limit: Maximum number of samples to process

        Returns:
            Extraction statistics
        """
        # Get Claude analysis samples from learning manager
        samples = self.learning_manager.get_claude_samples(limit)
        if not samples:
            return {"error": "No Claude samples available", "extracted": 0, "attempted": 0}

        extracted = 0
        attempted = 0

        for sample in samples:
            attempted += 1

            try:
                # Extract content and result
                content = sample.get("input", "")
                result = sample.get("output", "")
                metadata = sample.get("metadata", {})

                if not content or not result:
                    continue

                # Create knowledge item
                importance = self._calculate_importance(content, result, metadata)
                tags = self._generate_tags(content, result, metadata)

                knowledge_item = KnowledgeItem(
                    content=content,
                    source="claude",
                    result=result,
                    metadata=metadata,
                    tags=tags,
                    importance=importance,
                )

                # Add to knowledge bank
                if self.knowledge_bank.add_item(knowledge_item):
                    extracted += 1

            except Exception as e:
                logger.error(f"Error extracting knowledge: {e}")

        # Update stats
        self.extraction_stats["total_attempted"] += attempted
        self.extraction_stats["total_extracted"] += extracted
        self.extraction_stats["last_extraction"] = time.time()
        self.extraction_stats["batches_processed"] += 1

        # Save knowledge bank
        self.knowledge_bank.save()

        return {
            "extracted": extracted,
            "attempted": attempted,
            "total_extracted": self.extraction_stats["total_extracted"],
            "total_attempted": self.extraction_stats["total_attempted"],
        }

    def _calculate_importance(self, content: str, result: str, metadata: Dict[str, Any]) -> float:
        """Calculate importance score for a knowledge item"""
        importance = 0.5  # Base importance

        # Adjust based on content length - longer content is often more valuable
        content_length = len(content)
        if content_length > 5000:
            importance += 0.2
        elif content_length > 1000:
            importance += 0.1

        # Adjust based on result length - more detailed results are more valuable
        result_length = len(result)
        if result_length > 3000:
            importance += 0.15
        elif result_length > 1000:
            importance += 0.05

        # Adjust based on metadata
        if "task_type" in metadata:
            # Security-related tasks are often more valuable
            task_type = metadata["task_type"].lower()
            if "security" in task_type or "vulnerability" in task_type:
                importance += 0.1
            elif "binary" in task_type or "function" in task_type:
                importance += 0.05

        # Cap at 1.0
        return min(1.0, importance)

    def _generate_tags(self, content: str, result: str, metadata: Dict[str, Any]) -> List[str]:
        """Generate tags for a knowledge item"""
        tags = []

        # Add task type tag if available
        if "task_type" in metadata:
            tags.append(f"task:{metadata['task_type']}")

        # Add language tag if available
        if "language" in metadata:
            tags.append(f"lang:{metadata['language']}")

        # Add content-based tags
        content_lower = content.lower()

        # Check for security-related content
        security_terms = [
            "vulnerability",
            "exploit",
            "attack",
            "security",
            "malware",
            "injection",
            "overflow",
            "leak",
            "authentication",
        ]
        for term in security_terms:
            if term in content_lower:
                tags.append(term)
                break

        # Check for binary analysis
        binary_terms = [
            "binary",
            "assembly",
            "disassembly",
            "function",
            "memory",
            "register",
            "instruction",
            "pointer",
        ]
        if any(term in content_lower for term in binary_terms):
            tags.append("binary_analysis")

        # Check for networking
        network_terms = ["network", "protocol", "packet", "socket", "http", "tcp", "udp"]
        if any(term in content_lower for term in network_terms):
            tags.append("networking")

        return list(set(tags))  # Deduplicate

    def enhance_ollama_prompt(self, prompt: str, context: Optional[Dict[str, Any]] = None) -> str:
        """
        Enhance an Ollama prompt with relevant knowledge

        Args:
            prompt: Original prompt
            context: Optional context information

        Returns:
            Enhanced prompt
        """
        # Search for relevant knowledge items
        relevant_items = self._find_relevant_knowledge(prompt, context)
        if not relevant_items:
            return prompt

        # Format knowledge for inclusion
        knowledge_section = "\n\nHelpful knowledge from similar analyses:\n\n"
        for i, item in enumerate(relevant_items, 1):
            # Add a condensed version of the knowledge
            condensed = self._condense_knowledge(item)
            knowledge_section += f"{i}. {condensed}\n"

            # Record usage
            item.record_usage()

        # Add knowledge section to prompt
        enhanced_prompt = f"{prompt}\n{knowledge_section}"

        return enhanced_prompt

    def _find_relevant_knowledge(
        self, prompt: str, context: Optional[Dict[str, Any]] = None
    ) -> List[KnowledgeItem]:
        """Find knowledge items relevant to the prompt"""
        # Start with basic search
        initial_results = self.knowledge_bank.search_items(prompt[:100], max_results=5)

        # If we have context, use it to find more relevant items
        if context:
            # Context-based tagging
            potential_tags = []

            if "task_type" in context:
                potential_tags.append(f"task:{context['task_type']}")

            if "language" in context:
                potential_tags.append(f"lang:{context['language']}")

            # Add items with matching tags
            for tag in potential_tags:
                tag_items = self.knowledge_bank.get_items_by_tag(tag)
                if tag_items:
                    # Add a random subset to avoid always using the same items
                    additional = random.sample(tag_items, min(2, len(tag_items)))
                    initial_results.extend(additional)

        # Deduplicate
        seen_ids = set()
        unique_results = []

        for item in initial_results:
            if item.id not in seen_ids:
                seen_ids.add(item.id)
                unique_results.append(item)

        # Sort by importance
        unique_results.sort(key=lambda x: x.importance, reverse=True)

        # Limit to 3 items to keep prompt manageable
        return unique_results[:3]

    def _condense_knowledge(self, item: KnowledgeItem) -> str:
        """Condense knowledge item to a concise format"""
        # Extract the most useful parts of the result
        result = item.result

        # If result is too long, extract key insights
        if len(result) > 500:
            # Look for sections that might contain insights
            insight_sections = []

            # Try to find conclusion or summary sections
            lower_result = result.lower()

            # Look for conclusion
            conclusion_pos = lower_result.find("conclusion")
            if conclusion_pos != -1:
                # Extract the conclusion section
                end_pos = lower_result.find("\n\n", conclusion_pos)
                if end_pos == -1:
                    end_pos = len(result)

                insight_sections.append(result[conclusion_pos:end_pos])

            # Look for summary
            summary_pos = lower_result.find("summary")
            if summary_pos != -1 and (conclusion_pos == -1 or summary_pos != conclusion_pos):
                # Extract the summary section
                end_pos = lower_result.find("\n\n", summary_pos)
                if end_pos == -1:
                    end_pos = len(result)

                insight_sections.append(result[summary_pos:end_pos])

            # If no structured sections found, take the beginning and end
            if not insight_sections:
                insight_sections.append(result[:250])
                if len(result) > 500:
                    insight_sections.append(result[-250:])

            # Join insights
            condensed = "... ".join(insight_sections)

            # Truncate if still too long
            if len(condensed) > 500:
                condensed = condensed[:500] + "..."
        else:
            condensed = result

        return condensed

    def optimize_transfer_system(self) -> Dict[str, Any]:
        """
        Optimize the knowledge transfer system

        Returns:
            Optimization results
        """
        # Extract new knowledge if available
        extraction_result = self.extract_knowledge_from_claude(self.extraction_batch_size)

        # Get knowledge bank stats
        bank_stats = self.knowledge_bank.get_stats()

        # Save knowledge bank to ensure persistence
        self.knowledge_bank.save()

        # Update learning manager stats
        self.learning_manager.update_stats()

        return {
            "extraction": extraction_result,
            "knowledge_bank": bank_stats,
            "optimized": extraction_result.get("extracted", 0) > 0,
        }

    def get_status(self) -> Dict[str, Any]:
        """
        Get current status of the knowledge transfer system

        Returns:
            Status information
        """
        return {
            "extraction_stats": self.extraction_stats,
            "knowledge_bank": self.knowledge_bank.get_stats(),
        }
