#!/usr/bin/env python3
"""
Adaptive Strategy Selector
-----------------------

This module provides functionality to dynamically select and adapt learning strategies
based on performance feedback and current system state. It enables self-optimizing
learning behavior in the AI system.
"""

import json
import logging
import os
import random
import time
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


# Configure logging
logger = logging.getLogger(__name__)


class LearningStrategy(Enum):
    """Learning strategy types"""

    EXPLORATION = "exploration"  # Focus on exploring new areas
    EXPLOITATION = "exploitation"  # Focus on refining existing knowledge
    BALANCED = "balanced"  # Balance between exploration and exploitation
    TARGETED = "targeted"  # Target specific domains or problem types
    RECOVERY = "recovery"  # Focus on recovering from performance drops


class AdaptiveStrategySelector:
    """
    Selects and adapts learning strategies based on performance feedback
    and current system state.
    """

    def __init__(
        self,
        strategy_history_file: str = None,
        exploration_rate: float = 0.3,
        adaptation_speed: float = 0.1,
        min_samples_for_adaptation: int = 10,
    ):
        """
        Initialize the adaptive strategy selector

        Args:
            strategy_history_file: File to store strategy history
            exploration_rate: Base rate for exploring new strategies (0.0-1.0)
            adaptation_speed: How quickly to adapt strategies (0.0-1.0)
            min_samples_for_adaptation: Minimum samples before adaptation
        """
        # Setup history file
        self.strategy_history_file = strategy_history_file or os.path.join(
            os.getenv("DATA_DIR", "data"), "learning", "strategy_history.jsonl"
        )

        # Ensure directory exists
        os.makedirs(os.path.dirname(self.strategy_history_file), exist_ok=True)

        # Configuration
        self.exploration_rate = exploration_rate
        self.adaptation_speed = adaptation_speed
        self.min_samples_for_adaptation = min_samples_for_adaptation

        # Strategy state
        self.current_strategy = LearningStrategy.BALANCED
        self.strategy_performance = {
            strategy: {
                "success_rate": 0.5,  # Initial neutral rating
                "sample_count": 0,
                "last_used": None,
                "cumulative_score": 0.0,
            }
            for strategy in LearningStrategy
        }

        # Performance tracking
        self.performance_window = []  # Recent performance metrics
        self.window_size = 20  # Number of samples to track

        # Load history
        self._load_strategy_history()

        logger.info(
            f"Adaptive Strategy Selector initialized with strategy: {self.current_strategy.value}"
        )

    def select_strategy(self, context: Dict[str, Any] = None) -> LearningStrategy:
        """
        Select the best strategy for the current context

        Args:
            context: Optional context information to inform selection

        Returns:
            Selected learning strategy
        """
        # Check for specific contextual overrides
        if context:
            # If performance is dropping rapidly, switch to recovery mode
            if context.get("performance_trend", 0) < -0.2:
                logger.info("Performance dropping: switching to RECOVERY strategy")
                return LearningStrategy.RECOVERY

            # If targeting a specific domain, use targeted strategy
            if context.get("target_domain"):
                logger.info(f"Targeting domain {context['target_domain']}: using TARGETED strategy")
                return LearningStrategy.TARGETED

            # If we have very few samples in a category, explore
            if context.get("category_sample_count", 1000) < 5:
                logger.info("Few samples in category: using EXPLORATION strategy")
                return LearningStrategy.EXPLORATION

        # Explore with probability exploration_rate
        if random.random() < self.exploration_rate:
            # Pick a random strategy, weighted by past performance
            strategies = list(LearningStrategy)
            weights = [self.strategy_performance[s]["success_rate"] for s in strategies]

            # Normalize weights
            total = sum(weights)
            if total > 0:
                weights = [w / total for w in weights]
            else:
                weights = [1.0 / len(strategies)] * len(strategies)

            # Select strategy
            selected = random.choices(strategies, weights=weights, k=1)[0]
            logger.info(f"Exploration selected: {selected.value}")
            return selected

        # Otherwise, use the current best strategy
        best_strategy = self._get_best_strategy()
        logger.info(f"Using best strategy: {best_strategy.value}")
        return best_strategy

    def record_strategy_result(
        self, strategy: LearningStrategy, success_score: float, metadata: Dict[str, Any] = None
    ) -> None:
        """
        Record the result of using a strategy

        Args:
            strategy: The strategy that was used
            success_score: Score indicating success (0.0-1.0)
            metadata: Additional information about the learning event
        """
        # Update strategy performance
        perf = self.strategy_performance[strategy]
        perf["sample_count"] += 1
        perf["last_used"] = time.time()
        perf["cumulative_score"] += success_score

        # Apply exponential moving average for success rate
        if perf["sample_count"] == 1:
            perf["success_rate"] = success_score
        else:
            alpha = min(
                1.0,
                self.adaptation_speed * (perf["sample_count"] / self.min_samples_for_adaptation),
            )
            perf["success_rate"] = (1 - alpha) * perf["success_rate"] + alpha * success_score

        # Update performance window
        self.performance_window.append(
            {"strategy": strategy.value, "score": success_score, "timestamp": time.time()}
        )

        # Trim window to size
        if len(self.performance_window) > self.window_size:
            self.performance_window = self.performance_window[-self.window_size :]

        # Log strategy result
        self._log_strategy_result(strategy, success_score, metadata)

        # Update current strategy if we have enough data
        self._update_current_strategy()

    def get_performance_trend(self, window_size: int = None) -> float:
        """
        Calculate the trend in recent performance

        Args:
            window_size: Number of recent results to consider (default: use all available)

        Returns:
            Trend value (-1.0 to 1.0) indicating performance trend
        """
        if not self.performance_window:
            return 0.0

        # Get scores from window
        if window_size is None or window_size > len(self.performance_window):
            window_size = len(self.performance_window)

        recent_scores = [item["score"] for item in self.performance_window[-window_size:]]

        if len(recent_scores) < 2:
            return 0.0

        # Calculate simple linear regression slope
        x = np.arange(len(recent_scores))
        slope, _ = np.polyfit(x, recent_scores, 1)

        # Normalize to -1.0 to 1.0 range
        normalized_slope = max(-1.0, min(1.0, slope * len(recent_scores)))

        return normalized_slope

    def get_strategy_stats(self) -> Dict[str, Any]:
        """
        Get statistics about strategy performance

        Returns:
            Dictionary with strategy statistics
        """
        stats = {
            "current_strategy": self.current_strategy.value,
            "performance_trend": self.get_performance_trend(),
            "strategy_performance": {
                strategy.value: {
                    "success_rate": self.strategy_performance[strategy]["success_rate"],
                    "sample_count": self.strategy_performance[strategy]["sample_count"],
                    "last_used": self.strategy_performance[strategy]["last_used"],
                }
                for strategy in LearningStrategy
            },
            "recent_performance": self.performance_window,
            "timestamp": datetime.now().isoformat(),
        }

        return stats

    def _get_best_strategy(self) -> LearningStrategy:
        """
        Get the best performing strategy

        Returns:
            Best strategy based on success rate
        """
        # Find best strategy with at least min_samples
        best_strategy = self.current_strategy
        best_score = -1.0

        for strategy, perf in self.strategy_performance.items():
            if perf["sample_count"] >= self.min_samples_for_adaptation:
                score = perf["success_rate"]
                if score > best_score:
                    best_score = score
                    best_strategy = strategy

        return best_strategy

    def _update_current_strategy(self) -> None:
        """Update the current strategy based on performance data"""
        # Only adapt if we have enough samples
        for strategy, perf in self.strategy_performance.items():
            if perf["sample_count"] >= self.min_samples_for_adaptation:
                # We have enough data for at least one strategy
                best_strategy = self._get_best_strategy()

                # Only change if it's different
                if best_strategy != self.current_strategy:
                    logger.info(
                        f"Adapting strategy from {self.current_strategy.value} to {best_strategy.value}"
                    )
                    self.current_strategy = best_strategy

                return

    def _log_strategy_result(
        self, strategy: LearningStrategy, success_score: float, metadata: Dict[str, Any] = None
    ) -> None:
        """
        Log strategy result to history file

        Args:
            strategy: Strategy that was used
            success_score: Success score
            metadata: Additional metadata
        """
        # Create log entry
        entry = {
            "timestamp": datetime.now().isoformat(),
            "strategy": strategy.value,
            "success_score": success_score,
            "metadata": metadata or {},
        }

        # Append to history file
        try:
            with open(self.strategy_history_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.error(f"Error logging strategy result: {e}")

    def _load_strategy_history(self) -> None:
        """Load strategy history from file"""
        if not os.path.exists(self.strategy_history_file):
            return

        try:
            # Process each line as a separate JSON object
            with open(self.strategy_history_file, encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue

                    try:
                        entry = json.loads(line)

                        # Extract data
                        strategy_name = entry.get("strategy")
                        success_score = entry.get("success_score", 0.5)

                        # Update stats if valid
                        if strategy_name:
                            try:
                                strategy = LearningStrategy(strategy_name)

                                # Update stats but don't log again
                                perf = self.strategy_performance[strategy]
                                perf["sample_count"] += 1
                                perf["cumulative_score"] += success_score

                                # Last used timestamp from entry or fallback to now
                                timestamp = entry.get("timestamp")
                                if timestamp:
                                    try:
                                        dt = datetime.fromisoformat(timestamp)
                                        perf["last_used"] = dt.timestamp()
                                    except Exception:
                                        perf["last_used"] = time.time()
                                else:
                                    perf["last_used"] = time.time()

                                # Update success rate
                                if perf["sample_count"] > 0:
                                    perf["success_rate"] = (
                                        perf["cumulative_score"] / perf["sample_count"]
                                    )

                                # Add to performance window if recent
                                if (
                                    perf["last_used"]
                                    and time.time() - perf["last_used"] < 7 * 24 * 3600
                                ):  # last 7 days
                                    self.performance_window.append(
                                        {
                                            "strategy": strategy.value,
                                            "score": success_score,
                                            "timestamp": perf["last_used"],
                                        }
                                    )

                            except ValueError:
                                # Invalid strategy name
                                logger.warning(f"Invalid strategy name in history: {strategy_name}")
                                continue
                    except json.JSONDecodeError:
                        logger.warning(f"Invalid JSON in strategy history: {line}")
                        continue

            # Trim performance window
            if len(self.performance_window) > self.window_size:
                self.performance_window = sorted(
                    self.performance_window, key=lambda x: x.get("timestamp", 0), reverse=True
                )[: self.window_size]

            # Update current strategy
            self._update_current_strategy()

            logger.info(
                f"Loaded {sum(p['sample_count'] for p in self.strategy_performance.values())} strategy results from history"
            )

        except Exception as e:
            logger.error(f"Error loading strategy history: {e}")
