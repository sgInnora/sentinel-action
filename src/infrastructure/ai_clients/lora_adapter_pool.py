"""
Dynamic LoRA Adapter Pool for Innora-Sentinel

Features:
- Hot-swappable adapters
- LRU cache management
- Complexity range matching
"""

import json
import logging
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import torch
from peft import PeftConfig, PeftModel


logger = logging.getLogger(__name__)


@dataclass
class LoRAAdapter:
    """LoRA adapter metadata"""

    name: str
    path: str
    complexity_range: Tuple[float, float]
    loaded_at: Optional[float] = None
    load_count: int = 0
    model: Optional[Any] = None


class DynamicLoRAAdapterPool:
    """
    Dynamic LoRA Adapter Pool

    Manages hot-swappable LoRA adapters with:
    - LRU cache eviction
    - Complexity-based routing
    - Automatic loading/unloading
    """

    def __init__(
        self,
        base_model_path: str,
        max_adapters: int = 5,
        device: str = "cuda" if torch.cuda.is_available() else "cpu",
    ):
        self.base_model_path = base_model_path
        self.max_adapters = max_adapters
        self.device = device

        # Adapter storage
        self.adapters: Dict[str, LoRAAdapter] = {}
        self.loaded_pool: OrderedDict[str, LoRAAdapter] = OrderedDict()

        # Base model (lazy loaded)
        self._base_model = None
        self._base_model_lock = threading.Lock()

        # Stats
        self.stats = {"total_loads": 0, "total_unloads": 0, "cache_hits": 0, "cache_misses": 0}

    def register_adapter(self, name: str, path: str, complexity_range: Tuple[float, float]) -> None:
        """
        Register a LoRA adapter

        Args:
            name: Adapter name
            path: Path to adapter weights
            complexity_range: (min, max) complexity this adapter handles
        """
        adapter = LoRAAdapter(name=name, path=path, complexity_range=complexity_range)

        self.adapters[name] = adapter
        logger.info(f"Registered adapter: {name} ({complexity_range})")

    def _load_base_model(self) -> None:
        """Lazy load base model"""
        if self._base_model is not None:
            return

        with self._base_model_lock:
            if self._base_model is None:
                logger.info(f"Loading base model: {self.base_model_path}")
                from transformers import AutoModelForCausalLM

                self._base_model = AutoModelForCausalLM.from_pretrained(
                    self.base_model_path,
                    torch_dtype=torch.float16,
                    device_map="auto" if self.device == "cuda" else None,
                )
                self._base_model.eval()

    def load_adapter(self, adapter_name: str) -> bool:
        """
        Load an adapter into memory

        Args:
            adapter_name: Name of adapter to load

        Returns:
            True if successful
        """
        if adapter_name not in self.adapters:
            logger.error(f"Unknown adapter: {adapter_name}")
            return False

        adapter = self.adapters[adapter_name]

        # Already loaded?
        if adapter_name in self.loaded_pool:
            # Move to end (most recently used)
            self.loaded_pool.move_to_end(adapter_name)
            self.stats["cache_hits"] += 1
            return True

        # Need to load
        self._load_base_model()

        try:
            # Load adapter weights
            peft_config = PeftConfig.from_pretrained(adapter.path)
            adapter.model = PeftModel.from_pretrained(
                self._base_model, adapter.path, torch_dtype=torch.float16
            )

            if self.device == "cuda" and adapter.model:
                adapter.model = adapter.model.to(self.device)

            # Update metadata
            adapter.loaded_at = time.time()
            adapter.load_count += 1
            adapter.model.eval()

            # Add to loaded pool
            self.loaded_pool[adapter_name] = adapter

            # Evict if necessary
            if len(self.loaded_pool) > self.max_adapters:
                self._evict_lru()

            self.stats["total_loads"] += 1
            logger.info(f"Loaded adapter: {adapter_name}")

            return True

        except Exception as e:
            logger.error(f"Failed to load adapter {adapter_name}: {e}")
            return False

    def unload_adapter(self, adapter_name: str) -> None:
        """Unload adapter from memory"""
        if adapter_name not in self.loaded_pool:
            return

        adapter = self.loaded_pool[adapter_name]

        # Unload model
        if adapter.model:
            del adapter.model
            adapter.model = None

        # Remove from loaded pool
        del self.loaded_pool[adapter_name]

        # Clear GPU memory
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

        self.stats["total_unloads"] += 1
        logger.info(f"Unloaded adapter: {adapter_name}")

    def _evict_lru(self) -> None:
        """Evict least recently used adapter"""
        if not self.loaded_pool:
            return

        # Find oldest ready adapter
        oldest_name, oldest_adapter = self.loaded_pool.popitem(last=False)
        self.unload_adapter(oldest_name)
        logger.info(f"Evicted adapter: {oldest_name}")

    def get_adapter(self, complexity: float) -> Optional[LoRAAdapter]:
        """
        Get adapter matching complexity

        Args:
            complexity: Complexity score (0-1)

        Returns:
            Matching adapter, or None
        """
        # Find compatible adapters
        compatible = [
            a
            for a in self.adapters.values()
            if a.complexity_range[0] <= complexity <= a.complexity_range[1]
        ]

        if not compatible:
            self.stats["cache_misses"] += 1
            logger.warning(f"No adapter for complexity: {complexity}")
            return None

        # Select best match (middle of range closest to complexity)
        best = min(
            compatible,
            key=lambda a: abs((a.complexity_range[0] + a.complexity_range[1]) / 2 - complexity),
        )

        # Load if not loaded
        if best.name not in self.loaded_pool:
            self.load_adapter(best.name)

        # Move to end (most recently used)
        if best.name in self.loaded_pool:
            self.loaded_pool.move_to_end(best.name)

        return best

    def get_adapter_model(self, adapter_name: str) -> Optional[Any]:
        """Get loaded adapter model"""
        if adapter_name in self.loaded_pool:
            return self.loaded_pool[adapter_name].model
        return None

    def get_stats(self) -> Dict[str, Any]:
        """Get pool statistics"""
        return {
            "total_adapters": len(self.adapters),
            "loaded_adapters": len(self.loaded_pool),
            "loaded_names": list(self.loaded_pool.keys()),
            "stats": self.stats,
        }

    def list_adapters(self) -> List[Dict]:
        """List all registered adapters"""
        return [
            {
                "name": a.name,
                "complexity_range": a.complexity_range,
                "loaded": a.name in self.loaded_pool,
                "load_count": a.load_count,
            }
            for a in self.adapters.values()
        ]


# Example usage
def create_default_pool() -> DynamicLoRAAdapterPool:
    """Create default adapter pool"""
    pool = DynamicLoRAAdapterPool(base_model_path="Qwen/Qwen2-7B", max_adapters=3)

    # Register default adapters
    pool.register_adapter("simple_qa", "./adapters/simple", (0.0, 0.3))

    pool.register_adapter("code_gen", "./adapters/code", (0.3, 0.6))

    pool.register_adapter("reasoning", "./adapters/reasoning", (0.6, 1.0))

    return pool
