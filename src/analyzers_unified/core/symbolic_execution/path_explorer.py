#!/usr/bin/env python3

"""
路径探索器
==========

实现多种路径探索策略，包括深度优先、广度优先、启发式探索等。
提供智能路径剪枝和优先级调度功能。
"""

import asyncio
import heapq
import logging
import math
import random
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .state_manager import ExecutionState, ExecutionStateStatus, StateManager


logger = logging.getLogger(__name__)


class ExplorationStrategy(Enum):
    """路径探索策略"""

    DFS = "dfs"  # 深度优先搜索
    BFS = "bfs"  # 广度优先搜索
    RANDOM = "random"  # 随机探索
    GUIDED = "guided"  # 启发式引导探索
    HYBRID = "hybrid"  # 混合策略
    COVERAGE_GUIDED = "coverage_guided"  # 覆盖率引导
    VULNERABILITY_GUIDED = "vulnerability_guided"  # 漏洞引导


@dataclass
class ExplorationMetrics:
    """探索指标"""

    total_states: int = 0
    active_states: int = 0
    completed_states: int = 0
    error_states: int = 0
    coverage_blocks: int = 0
    unique_paths: int = 0
    exploration_time: float = 0.0
    average_path_length: float = 0.0
    max_path_length: int = 0


@dataclass
class PathPriority:
    """路径优先级"""

    state: ExecutionState
    priority: float
    timestamp: float = field(default_factory=time.time)

    def __lt__(self, other: Any) -> Any:
        # 优先级高的先执行（heapq是最小堆）
        return self.priority > other.priority


class PathExplorationStrategy(ABC):
    """路径探索策略抽象基类"""

    def __init__(self, max_depth: int = 100, max_paths: int = 1000) -> None:
        self.max_depth = max_depth
        self.max_paths = max_paths
        self.metrics = ExplorationMetrics()
        self.start_time: Optional[float] = None

    @abstractmethod
    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """选择下一个要探索的状态"""
        pass

    @abstractmethod
    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """判断是否继续探索当前状态"""
        pass

    def update_metrics(self, states: List[ExecutionState]) -> None:
        """更新探索指标"""
        self.metrics.total_states = len(states)
        self.metrics.active_states = len(
            [s for s in states if s.status == ExecutionStateStatus.ACTIVE]
        )
        self.metrics.completed_states = len(
            [s for s in states if s.status == ExecutionStateStatus.DEADENDED]
        )
        self.metrics.error_states = len(
            [s for s in states if s.status == ExecutionStateStatus.ERRORED]
        )

        if self.start_time:
            self.metrics.exploration_time = time.time() - self.start_time

        # 计算覆盖率
        all_coverage = set()
        path_lengths = []
        for state in states:
            all_coverage.update(state.get_coverage())
            path_lengths.append(state.execution_depth)

        self.metrics.coverage_blocks = len(all_coverage)
        self.metrics.unique_paths = len(set(tuple(state.instruction_history) for state in states))

        if path_lengths:
            self.metrics.average_path_length = sum(path_lengths) / len(path_lengths)
            self.metrics.max_path_length = max(path_lengths)


class DFSExplorationStrategy(PathExplorationStrategy):
    """深度优先搜索策略"""

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """选择执行深度最大的状态"""
        if not states:
            return None

        # 选择深度最大的状态
        return max(states, key=lambda s: s.execution_depth)

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        return (
            current_state.execution_depth < self.max_depth
            and current_state.status == ExecutionStateStatus.ACTIVE
        )


class BFSExplorationStrategy(PathExplorationStrategy):
    """广度优先搜索策略"""

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """选择执行深度最小的状态"""
        if not states:
            return None

        # 选择深度最小的状态
        return min(states, key=lambda s: s.execution_depth)

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        return (
            current_state.execution_depth < self.max_depth
            and current_state.status == ExecutionStateStatus.ACTIVE
        )


class RandomExplorationStrategy(PathExplorationStrategy):
    """随机探索策略"""

    def __init__(
        self, max_depth: int = 100, max_paths: int = 1000, seed: Optional[int] = None
    ) -> None:
        super().__init__(max_depth, max_paths)
        if seed is not None:
            random.seed(seed)

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """随机选择状态"""
        if not states:
            return None

        return random.choice(states)

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        return (
            current_state.execution_depth < self.max_depth
            and current_state.status == ExecutionStateStatus.ACTIVE
        )


class GuidedExplorationStrategy(PathExplorationStrategy):
    """启发式引导探索策略"""

    def __init__(self, max_depth: int = 100, max_paths: int = 1000) -> None:
        super().__init__(max_depth, max_paths)
        self.target_addresses: Set[int] = set()
        self.interesting_functions: Set[str] = set()
        self.heuristic_weights = {
            "coverage": 0.3,
            "target_distance": 0.4,
            "complexity": 0.2,
            "novelty": 0.1,
        }

    def set_targets(self, target_addresses: List[int]) -> None:
        """设置目标地址"""
        self.target_addresses = set(target_addresses)

    def set_interesting_functions(self, functions: List[str]) -> None:
        """设置感兴趣的函数"""
        self.interesting_functions = set(functions)

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """基于启发式函数选择最优状态"""
        if not states:
            return None

        scored_states = []
        for state in states:
            score = await self._calculate_heuristic_score(state, states)
            scored_states.append((score, state))

        # 选择得分最高的状态
        scored_states.sort(key=lambda x: x[0], reverse=True)
        return scored_states[0][1]

    async def _calculate_heuristic_score(
        self, state: ExecutionState, all_states: List[ExecutionState]
    ) -> float:
        """计算启发式得分"""
        score = 0.0

        # 覆盖率得分
        coverage_score = len(state.get_coverage()) / max(1, state.execution_depth)
        score += self.heuristic_weights["coverage"] * coverage_score

        # 目标距离得分
        if self.target_addresses:
            min_distance = min(
                abs(state.current_address - target) for target in self.target_addresses
            )
            # 距离越近得分越高
            distance_score = 1.0 / (1.0 + min_distance / 1000.0)
            score += self.heuristic_weights["target_distance"] * distance_score

        # 复杂度得分（约束数量和符号变量数量）
        complexity = len(state.constraints) + len(state.symbolic_variables)
        complexity_score = 1.0 / (1.0 + complexity * 0.1)
        score += self.heuristic_weights["complexity"] * complexity_score

        # 新颖性得分（相对于其他状态的独特性）
        novelty_score = self._calculate_novelty_score(state, all_states)
        score += self.heuristic_weights["novelty"] * novelty_score

        return score

    def _calculate_novelty_score(
        self, state: ExecutionState, all_states: List[ExecutionState]
    ) -> float:
        """计算新颖性得分"""
        if len(all_states) <= 1:
            return 1.0

        # 计算与其他状态的平均相似度
        similarities = []
        for other_state in all_states:
            if other_state.state_id == state.state_id:
                continue

            # 基于指令历史的相似度
            common_instructions = len(
                set(state.instruction_history) & set(other_state.instruction_history)
            )
            total_instructions = len(
                set(state.instruction_history) | set(other_state.instruction_history)
            )

            similarity = common_instructions / max(1, total_instructions)
            similarities.append(similarity)

        if not similarities:
            return 1.0

        avg_similarity = sum(similarities) / len(similarities)
        return 1.0 - avg_similarity  # 相似度越低，新颖性越高

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        return (
            current_state.execution_depth < self.max_depth
            and current_state.status == ExecutionStateStatus.ACTIVE
        )


class CoverageGuidedStrategy(PathExplorationStrategy):
    """覆盖率引导探索策略"""

    def __init__(self, max_depth: int = 100, max_paths: int = 1000) -> None:
        super().__init__(max_depth, max_paths)
        self.global_coverage: Set[int] = set()
        self.coverage_feedback: Dict[int, float] = {}

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """选择能最大化覆盖率的状态"""
        if not states:
            return None

        scored_states = []
        for state in states:
            score = await self._calculate_coverage_score(state)
            scored_states.append((score, state))

        # 选择覆盖率得分最高的状态
        scored_states.sort(key=lambda x: x[0], reverse=True)
        return scored_states[0][1]

    async def _calculate_coverage_score(self, state: ExecutionState) -> float:
        """计算覆盖率得分"""
        state_coverage = state.get_coverage()

        # 新覆盖的基本块数量
        new_coverage = state_coverage - self.global_coverage
        new_coverage_score = len(new_coverage) * 10.0  # 新覆盖权重高

        # 总覆盖率
        total_coverage_score = len(state_coverage)

        # 覆盖率密度（相对于路径长度）
        density_score = len(state_coverage) / max(1, state.execution_depth)

        return new_coverage_score + total_coverage_score * 0.1 + density_score

    def update_global_coverage(self, state: ExecutionState) -> None:
        """更新全局覆盖率"""
        self.global_coverage.update(state.get_coverage())

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        return (
            current_state.execution_depth < self.max_depth
            and current_state.status == ExecutionStateStatus.ACTIVE
        )


class VulnerabilityGuidedStrategy(PathExplorationStrategy):
    """漏洞引导探索策略"""

    def __init__(self, max_depth: int = 100, max_paths: int = 1000) -> None:
        super().__init__(max_depth, max_paths)
        self.vulnerability_hotspots: Set[int] = set()
        self.dangerous_functions = {
            "strcpy",
            "strcat",
            "sprintf",
            "gets",
            "scanf",
            "malloc",
            "free",
            "memcpy",
            "memmove",
        }

    def set_vulnerability_hotspots(self, addresses: List[int]) -> None:
        """设置漏洞热点地址"""
        self.vulnerability_hotspots = set(addresses)

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """选择最可能发现漏洞的状态"""
        if not states:
            return None

        scored_states = []
        for state in states:
            score = await self._calculate_vulnerability_score(state)
            scored_states.append((score, state))

        # 选择漏洞得分最高的状态
        scored_states.sort(key=lambda x: x[0], reverse=True)
        return scored_states[0][1]

    async def _calculate_vulnerability_score(self, state: ExecutionState) -> float:
        """计算漏洞发现得分"""
        score = 0.0

        # 漏洞热点距离得分
        if self.vulnerability_hotspots:
            min_distance = min(
                abs(state.current_address - hotspot) for hotspot in self.vulnerability_hotspots
            )
            hotspot_score = 10.0 / (1.0 + min_distance / 100.0)
            score += hotspot_score

        # 危险函数调用得分
        dangerous_calls = 0
        for frame in state.call_stack:
            # 这里应该检查函数名，简化实现中使用地址
            dangerous_calls += 1
        score += dangerous_calls * 5.0

        # 符号变量复杂度得分（更多符号变量可能意味着更多约束）
        symbolic_complexity = len(state.symbolic_variables) * 2.0
        score += symbolic_complexity

        # 约束复杂度得分
        constraint_complexity = len(state.constraints) * 1.0
        score += constraint_complexity

        return score

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        return (
            current_state.execution_depth < self.max_depth
            and current_state.status == ExecutionStateStatus.ACTIVE
        )


class HybridExplorationStrategy(PathExplorationStrategy):
    """混合探索策略"""

    def __init__(self, max_depth: int = 100, max_paths: int = 1000) -> None:
        super().__init__(max_depth, max_paths)
        self.strategies = {
            ExplorationStrategy.DFS: DFSExplorationStrategy(max_depth, max_paths),
            ExplorationStrategy.BFS: BFSExplorationStrategy(max_depth, max_paths),
            ExplorationStrategy.GUIDED: GuidedExplorationStrategy(max_depth, max_paths),
            ExplorationStrategy.COVERAGE_GUIDED: CoverageGuidedStrategy(max_depth, max_paths),
        }
        self.current_strategy = ExplorationStrategy.DFS
        self.strategy_switch_threshold = 50  # 状态数阈值
        self.last_coverage_increase = 0

    async def select_next_state(self, states: List[ExecutionState]) -> Optional[ExecutionState]:
        """根据当前情况选择最优策略"""
        # 动态切换策略
        await self._adapt_strategy(states)

        # 使用当前策略选择状态
        strategy = self.strategies[self.current_strategy]
        return await strategy.select_next_state(states)

    async def _adapt_strategy(self, states: List[ExecutionState]) -> None:
        """自适应策略调整"""
        current_coverage = len(set().union(*(s.get_coverage() for s in states)))

        # 如果覆盖率停止增长，切换策略
        if current_coverage == self.last_coverage_increase:
            if self.current_strategy == ExplorationStrategy.DFS:
                self.current_strategy = ExplorationStrategy.COVERAGE_GUIDED
                logger.info("切换到覆盖率引导策略")
            elif self.current_strategy == ExplorationStrategy.COVERAGE_GUIDED:
                self.current_strategy = ExplorationStrategy.GUIDED
                logger.info("切换到启发式引导策略")
            elif self.current_strategy == ExplorationStrategy.GUIDED:
                self.current_strategy = ExplorationStrategy.BFS
                logger.info("切换到广度优先策略")
            else:
                self.current_strategy = ExplorationStrategy.DFS
                logger.info("切换到深度优先策略")

        self.last_coverage_increase = current_coverage

    async def should_continue_exploration(self, current_state: ExecutionState) -> bool:
        """检查是否继续探索"""
        strategy = self.strategies[self.current_strategy]
        return await strategy.should_continue_exploration(current_state)


class PathExplorer:
    """路径探索器主类"""

    def __init__(self, strategy: ExplorationStrategy = ExplorationStrategy.DFS) -> None:
        self.strategy_type = strategy
        self.strategy = self._create_strategy(strategy)
        self.state_manager = StateManager()
        self.pruning_enabled = True
        self.loop_detection_enabled = True

        # 路径剪枝配置
        self.max_loop_iterations = 3
        self.similarity_threshold = 0.95
        self.timeout_per_path = 300  # 5分钟

        logger.info(f"路径探索器初始化完成，策略: {strategy.value}")

    def _create_strategy(self, strategy: ExplorationStrategy) -> PathExplorationStrategy:
        """创建探索策略实例"""
        strategy_classes = {
            ExplorationStrategy.DFS: DFSExplorationStrategy,
            ExplorationStrategy.BFS: BFSExplorationStrategy,
            ExplorationStrategy.RANDOM: RandomExplorationStrategy,
            ExplorationStrategy.GUIDED: GuidedExplorationStrategy,
            ExplorationStrategy.COVERAGE_GUIDED: CoverageGuidedStrategy,
            ExplorationStrategy.VULNERABILITY_GUIDED: VulnerabilityGuidedStrategy,
            ExplorationStrategy.HYBRID: HybridExplorationStrategy,
        }

        strategy_class = strategy_classes.get(strategy, DFSExplorationStrategy)
        return strategy_class()

    async def explore_paths(
        self, initial_state: ExecutionState, max_paths: int = 1000, max_time: int = 3600
    ) -> List[ExecutionState]:
        """执行路径探索

        Args:
            initial_state: 初始执行状态
            max_paths: 最大路径数
            max_time: 最大执行时间（秒）

        Returns:
            探索到的执行状态列表
        """
        start_time = time.time()
        self.strategy.start_time = start_time

        # 初始化状态管理器
        self.state_manager.add_state(initial_state)
        explored_states = []

        logger.info(f"开始路径探索，策略: {self.strategy_type.value}")

        try:
            while (
                len(explored_states) < max_paths
                and time.time() - start_time < max_time
                and self.state_manager.active_states
            ):
                # 选择下一个要探索的状态
                current_state = await self.strategy.select_next_state(
                    self.state_manager.active_states
                )

                if not current_state:
                    break

                # 检查是否应该继续探索
                if not await self.strategy.should_continue_exploration(current_state):
                    current_state.status = ExecutionStateStatus.DEADENDED
                    self.state_manager.remove_state(current_state)
                    explored_states.append(current_state)
                    continue

                # 执行路径剪枝
                if self.pruning_enabled:
                    if await self._should_prune_path(current_state):
                        current_state.status = ExecutionStateStatus.DEADENDED
                        self.state_manager.remove_state(current_state)
                        explored_states.append(current_state)
                        continue

                # 模拟符号执行一步
                next_states = await self._symbolic_step(current_state)

                # 处理生成的新状态
                for new_state in next_states:
                    self.state_manager.add_state(new_state)

                # 移除当前状态
                self.state_manager.remove_state(current_state)
                explored_states.append(current_state)

                # 更新探索指标
                self.strategy.update_metrics(explored_states + self.state_manager.active_states)

                # 定期打印进度
                if len(explored_states) % 100 == 0:
                    logger.info(
                        f"已探索 {len(explored_states)} 条路径，"
                        f"活跃状态: {len(self.state_manager.active_states)}"
                    )

        except Exception as e:
            logger.error(f"路径探索过程中发生错误: {e}")

        # 添加剩余的活跃状态
        explored_states.extend(self.state_manager.active_states)

        logger.info(f"路径探索完成，总计探索 {len(explored_states)} 条路径")

        return explored_states

    async def _symbolic_step(self, state: ExecutionState) -> List[ExecutionState]:
        """执行符号执行一步"""
        # 简化实现：模拟分支生成
        if random.random() < 0.3:  # 30%概率产生分支
            # 创建分支状态
            branch_state = state.fork(
                branch_address=state.current_address + 4,
                condition=f"branch_condition_{len(state.children)}",
            )

            # 更新当前状态
            state.step(state.current_address + 4)

            return [branch_state]
        # 直接执行下一步
        state.step(state.current_address + 4)
        return []

    async def _should_prune_path(self, state: ExecutionState) -> bool:
        """判断是否应该剪枝路径"""
        # 循环检测
        if self.loop_detection_enabled:
            if await self._detect_infinite_loop(state):
                logger.debug(f"检测到无限循环，剪枝状态: {state.state_id}")
                return True

        # 路径相似性检测
        if await self._is_similar_to_existing_path(state):
            logger.debug(f"检测到相似路径，剪枝状态: {state.state_id}")
            return True

        # 约束可满足性检测
        if not state.is_satisfiable():
            logger.debug(f"路径约束不可满足，剪枝状态: {state.state_id}")
            return True

        return False

    async def _detect_infinite_loop(self, state: ExecutionState) -> bool:
        """检测无限循环"""
        if len(state.instruction_history) < 10:
            return False

        # 检查最近的指令是否重复出现
        recent_instructions = state.instruction_history[-10:]
        unique_instructions = set(recent_instructions)

        # 如果最近10个指令中重复地址过多，可能是循环
        if len(unique_instructions) < 3:
            return True

        return False

    async def _is_similar_to_existing_path(self, state: ExecutionState) -> bool:
        """检查是否与现有路径相似"""
        for existing_state in self.state_manager.active_states:
            if existing_state.state_id == state.state_id:
                continue

            similarity = self._calculate_path_similarity(state, existing_state)
            if similarity > self.similarity_threshold:
                return True

        return False

    def _calculate_path_similarity(self, state1: ExecutionState, state2: ExecutionState) -> float:
        """计算路径相似度"""
        # 基于指令历史的相似度
        hist1 = set(state1.instruction_history)
        hist2 = set(state2.instruction_history)

        if not hist1 and not hist2:
            return 1.0

        intersection = len(hist1 & hist2)
        union = len(hist1 | hist2)

        return intersection / max(1, union)

    def get_exploration_statistics(self) -> ExplorationMetrics:
        """获取探索统计信息"""
        return self.strategy.metrics

    def set_pruning_enabled(self, enabled: bool) -> None:
        """设置是否启用路径剪枝"""
        self.pruning_enabled = enabled
        logger.info(f"路径剪枝: {'启用' if enabled else '禁用'}")

    def set_loop_detection_enabled(self, enabled: bool) -> None:
        """设置是否启用循环检测"""
        self.loop_detection_enabled = enabled
        logger.info(f"循环检测: {'启用' if enabled else '禁用'}")

    def configure_strategy(self, **kwargs: Any) -> None:
        """配置探索策略参数"""
        if isinstance(self.strategy, GuidedExplorationStrategy):
            if "target_addresses" in kwargs:
                self.strategy.set_targets(kwargs["target_addresses"])
            if "interesting_functions" in kwargs:
                self.strategy.set_interesting_functions(kwargs["interesting_functions"])

        elif isinstance(self.strategy, VulnerabilityGuidedStrategy):
            if "vulnerability_hotspots" in kwargs:
                self.strategy.set_vulnerability_hotspots(kwargs["vulnerability_hotspots"])

        logger.info("探索策略配置已更新")


# 工厂函数
def create_path_explorer(
    strategy: ExplorationStrategy = ExplorationStrategy.DFS, **kwargs: Any
) -> PathExplorer:
    """创建路径探索器的工厂函数

    Args:
        strategy: 探索策略
        **kwargs: 策略特定参数

    Returns:
        配置好的路径探索器
    """
    explorer = PathExplorer(strategy)

    if kwargs:
        explorer.configure_strategy(**kwargs)

    return explorer
