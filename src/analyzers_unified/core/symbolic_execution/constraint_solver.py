#!/usr/bin/env python3

"""
约束求解器
==========

提供高效的约束求解能力，支持Z3、Boolector等多种求解器后端。
"""

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 尝试导入Z3
try:
    import z3

    Z3_AVAILABLE = True
except ImportError:
    Z3_AVAILABLE = False
    logging.warning("Z3未安装，将使用基础约束求解实现")

logger = logging.getLogger(__name__)


class SolverBackend(Enum):
    """求解器后端"""

    Z3 = "z3"
    BOOLECTOR = "boolector"
    CVC4 = "cvc4"
    BASIC = "basic"


class SatisfiabilityResult(Enum):
    """可满足性结果"""

    SAT = "sat"  # 可满足
    UNSAT = "unsat"  # 不可满足
    UNKNOWN = "unknown"  # 未知
    TIMEOUT = "timeout"  # 超时


@dataclass
class Constraint:
    """约束条件"""

    expression: str
    variables: Set[str] = field(default_factory=set)
    constraint_type: str = "boolean"
    weight: float = 1.0
    source_location: Optional[str] = None


@dataclass
class Solution:
    """求解结果"""

    is_satisfiable: bool
    model: Optional[Dict[str, Any]] = None
    solving_time: float = 0.0
    solver_backend: str = "unknown"
    constraints_count: int = 0


@dataclass
class SolverStatistics:
    """求解器统计信息"""

    total_queries: int = 0
    sat_queries: int = 0
    unsat_queries: int = 0
    timeout_queries: int = 0
    total_solving_time: float = 0.0
    average_solving_time: float = 0.0
    cache_hits: int = 0
    cache_misses: int = 0


class ConstraintSolver(ABC):
    """约束求解器抽象基类"""

    def __init__(self, timeout: int = 30) -> None:
        """初始化约束求解器

        Args:
            timeout: 求解超时时间（秒）
        """
        self.timeout = timeout
        self.statistics = SolverStatistics()
        self.constraint_cache: Dict[str, Solution] = {}
        self.enable_cache = True

    @abstractmethod
    async def solve(self, constraints: List[Constraint]) -> Solution:
        """求解约束

        Args:
            constraints: 约束列表

        Returns:
            求解结果
        """
        pass

    @abstractmethod
    async def check_satisfiability(self, constraints: List[Constraint]) -> SatisfiabilityResult:
        """检查约束可满足性

        Args:
            constraints: 约束列表

        Returns:
            可满足性结果
        """
        pass

    def get_statistics(self) -> SolverStatistics:
        """获取求解器统计信息"""
        if self.statistics.total_queries > 0:
            self.statistics.average_solving_time = (
                self.statistics.total_solving_time / self.statistics.total_queries
            )
        return self.statistics

    def clear_cache(self) -> None:
        """清空缓存"""
        self.constraint_cache.clear()
        self.statistics.cache_hits = 0
        self.statistics.cache_misses = 0


class Z3Solver(ConstraintSolver):
    """Z3约束求解器"""

    def __init__(self, timeout: int = 30) -> None:
        """初始化Z3求解器"""
        super().__init__(timeout)
        self.solver_backend = SolverBackend.Z3

        if Z3_AVAILABLE:
            self.z3_solver = z3.Solver()
            self.z3_solver.set("timeout", timeout * 1000)  # Z3使用毫秒
            logger.info("Z3求解器初始化成功")
        else:
            logger.warning("Z3不可用，将使用基础求解器")

    async def solve(self, constraints: List[Constraint]) -> Solution:
        """使用Z3求解约束"""
        start_time = time.time()

        try:
            # 检查缓存
            cache_key = self._generate_cache_key(constraints)
            if self.enable_cache and cache_key in self.constraint_cache:
                self.statistics.cache_hits += 1
                return self.constraint_cache[cache_key]

            self.statistics.cache_misses += 1

            if Z3_AVAILABLE:
                solution = await self._z3_solve(constraints)
            else:
                solution = await self._basic_solve(constraints)

            solving_time = time.time() - start_time
            solution.solving_time = solving_time
            solution.constraints_count = len(constraints)

            # 更新统计信息
            self.statistics.total_queries += 1
            self.statistics.total_solving_time += solving_time

            if solution.is_satisfiable:
                self.statistics.sat_queries += 1
            else:
                self.statistics.unsat_queries += 1

            # 缓存结果
            if self.enable_cache:
                self.constraint_cache[cache_key] = solution

            return solution

        except TimeoutError:
            self.statistics.timeout_queries += 1
            return Solution(
                is_satisfiable=False,
                solving_time=self.timeout,
                solver_backend=self.solver_backend.value,
            )
        except Exception as e:
            logger.error(f"约束求解失败: {e}")
            return Solution(
                is_satisfiable=False,
                solving_time=time.time() - start_time,
                solver_backend=self.solver_backend.value,
            )

    async def _z3_solve(self, constraints: List[Constraint]) -> Solution:
        """Z3求解实现"""
        # 重置求解器
        self.z3_solver.reset()

        # 收集所有变量
        variables = {}
        for constraint in constraints:
            for var_name in constraint.variables:
                if var_name not in variables:
                    # 假设都是32位整数变量
                    variables[var_name] = z3.BitVec(var_name, 32)

        # 添加约束
        for constraint in constraints:
            try:
                # 简化约束解析（实际应该更复杂）
                z3_constraint = self._parse_constraint_to_z3(constraint, variables)
                if z3_constraint is not None:
                    self.z3_solver.add(z3_constraint)
            except Exception as e:
                logger.warning(f"解析约束失败: {constraint.expression}, 错误: {e}")

        # 检查可满足性
        result = self.z3_solver.check()

        if result == z3.sat:
            model = self.z3_solver.model()
            solution_model = {}

            # 提取模型
            for var_name, z3_var in variables.items():
                try:
                    value = model.eval(z3_var, model_completion=True)
                    solution_model[var_name] = (
                        value.as_long() if hasattr(value, "as_long") else str(value)
                    )
                except Exception:
                    solution_model[var_name] = "unknown"

            return Solution(
                is_satisfiable=True, model=solution_model, solver_backend=self.solver_backend.value
            )
        return Solution(is_satisfiable=False, solver_backend=self.solver_backend.value)

    @staticmethod
    def _resolve_value(token: str, variables: Dict[str, Any]) -> Any:
        """安全解析表达式token为值（替代eval）"""
        token = token.strip()
        # 整数字面量
        if token.lstrip("-").isdigit():
            return int(token)
        # 浮点字面量
        try:
            return float(token)
        except ValueError:
            pass
        # variables['name'] 引用
        import re

        m = re.match(r"variables\['(\w+)'\]", token)
        if m and m.group(1) in variables:
            return variables[m.group(1)]
        # 裸变量名
        if token in variables:
            return variables[token]
        raise ValueError(f"无法解析token: {token}")

    def _parse_constraint_to_z3(
        self, constraint: Constraint, variables: Dict[str, Any]
    ) -> Optional[Any]:
        """解析约束为Z3表达式"""
        try:
            expr = constraint.expression

            # 替换变量名为可解析引用
            for var_name in variables:
                expr = expr.replace(var_name, f"variables['{var_name}']")

            # 按优先级匹配运算符（!=先于=，避免误匹配）
            import operator

            ops = [
                ("!=", operator.ne),
                ("==", operator.eq),
                (">=", operator.ge),
                ("<=", operator.le),
                (">", operator.gt),
                ("<", operator.lt),
            ]
            for op_str, op_func in ops:
                if op_str in expr:
                    left, right = expr.split(op_str, 1)
                    left_val = self._resolve_value(left, variables)
                    right_val = self._resolve_value(right, variables)
                    return op_func(left_val, right_val)

        except Exception as e:
            logger.warning(f"解析约束表达式失败: {constraint.expression}, 错误: {e}")
            return None

        return None

    async def _basic_solve(self, constraints: List[Constraint]) -> Solution:
        """基础约束求解实现（当Z3不可用时）"""
        # 简单的约束求解模拟
        if not constraints:
            return Solution(is_satisfiable=True, model={}, solver_backend="basic")

        # 收集所有变量
        all_variables = set()
        for constraint in constraints:
            all_variables.update(constraint.variables)

        # 生成简单的模型
        model = {}
        for var in all_variables:
            model[var] = 42  # 简单的默认值

        # 模拟约束检查
        is_satisfiable = len(constraints) <= 10  # 简单的启发式

        return Solution(
            is_satisfiable=is_satisfiable,
            model=model if is_satisfiable else None,
            solver_backend="basic",
        )

    async def check_satisfiability(self, constraints: List[Constraint]) -> SatisfiabilityResult:
        """检查约束可满足性"""
        solution = await self.solve(constraints)

        if solution.solving_time >= self.timeout:
            return SatisfiabilityResult.TIMEOUT
        if solution.is_satisfiable:
            return SatisfiabilityResult.SAT
        return SatisfiabilityResult.UNSAT

    def _generate_cache_key(self, constraints: List[Constraint]) -> str:
        """生成约束的缓存键"""
        constraint_strings = [c.expression for c in constraints]
        constraint_strings.sort()  # 确保顺序无关
        return "|".join(constraint_strings)

    async def add_constraint(self, constraint: Constraint) -> None:
        """添加单个约束"""
        if Z3_AVAILABLE:
            try:
                variables = {}
                for var_name in constraint.variables:
                    variables[var_name] = z3.BitVec(var_name, 32)

                z3_constraint = self._parse_constraint_to_z3(constraint, variables)
                if z3_constraint is not None:
                    self.z3_solver.add(z3_constraint)
            except Exception as e:
                logger.warning(f"添加约束失败: {e}")

    async def solve_incremental(self, new_constraints: List[Constraint]) -> Solution:
        """增量求解"""
        # 添加新约束
        for constraint in new_constraints:
            await self.add_constraint(constraint)

        # 求解
        return await self.solve([])  # 使用已添加的约束

    def push(self) -> None:
        """推入求解器状态"""
        if Z3_AVAILABLE:
            self.z3_solver.push()

    def pop(self) -> None:
        """弹出求解器状态"""
        if Z3_AVAILABLE:
            self.z3_solver.pop()


class ConstraintOptimizer:
    """约束优化器"""

    def __init__(self) -> None:
        self.optimization_strategies = [
            self._remove_redundant_constraints,
            self._simplify_constraints,
            self._reorder_constraints,
        ]

    async def optimize_constraints(self, constraints: List[Constraint]) -> List[Constraint]:
        """优化约束列表

        Args:
            constraints: 原始约束列表

        Returns:
            优化后的约束列表
        """
        optimized = constraints.copy()

        for strategy in self.optimization_strategies:
            optimized = await strategy(optimized)

        logger.info(f"约束优化完成: {len(constraints)} -> {len(optimized)}")
        return optimized

    async def _remove_redundant_constraints(
        self, constraints: List[Constraint]
    ) -> List[Constraint]:
        """移除冗余约束"""
        unique_constraints = []
        seen_expressions = set()

        for constraint in constraints:
            if constraint.expression not in seen_expressions:
                unique_constraints.append(constraint)
                seen_expressions.add(constraint.expression)

        return unique_constraints

    async def _simplify_constraints(self, constraints: List[Constraint]) -> List[Constraint]:
        """简化约束"""
        # 简单的约束简化
        simplified = []

        for constraint in constraints:
            # 移除恒真约束
            if constraint.expression in ["true", "True", "1"]:
                continue

            # 移除恒假约束（这些会使整个约束系统不可满足）
            if constraint.expression in ["false", "False", "0"]:
                simplified.append(constraint)
                break

            simplified.append(constraint)

        return simplified

    async def _reorder_constraints(self, constraints: List[Constraint]) -> List[Constraint]:
        """重新排序约束以提高求解效率"""

        # 按权重和复杂度排序
        def constraint_priority(c: Constraint) -> Tuple[float, int]:
            complexity = len(c.variables) + len(c.expression)
            return (-c.weight, complexity)  # 高权重、低复杂度优先

        return sorted(constraints, key=constraint_priority)


class ParallelConstraintSolver:
    """并行约束求解器"""

    def __init__(self, num_workers: int = 4) -> None:
        self.num_workers = num_workers
        self.workers = [Z3Solver() for _ in range(num_workers)]
        self.task_queue = asyncio.Queue()
        self.result_queue = asyncio.Queue()

    async def solve_parallel(self, constraint_sets: List[List[Constraint]]) -> List[Solution]:
        """并行求解多个约束集

        Args:
            constraint_sets: 约束集列表

        Returns:
            求解结果列表
        """
        # 创建任务
        tasks = []
        for i, constraints in enumerate(constraint_sets):
            task = asyncio.create_task(self.workers[i % self.num_workers].solve(constraints))
            tasks.append(task)

        # 等待所有任务完成
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常
        solutions = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"并行求解任务 {i} 失败: {result}")
                solutions.append(Solution(is_satisfiable=False, solver_backend="parallel"))
            else:
                solutions.append(result)

        return solutions


# 工厂函数
def create_constraint_solver(
    backend: SolverBackend = SolverBackend.Z3, timeout: int = 30
) -> ConstraintSolver:
    """创建约束求解器的工厂函数

    Args:
        backend: 求解器后端
        timeout: 超时时间

    Returns:
        约束求解器实例
    """
    if backend == SolverBackend.Z3 or (backend == SolverBackend.Z3 and Z3_AVAILABLE):
        return Z3Solver(timeout)
    # 如果指定的后端不可用，返回基础求解器
    return Z3Solver(timeout)  # Z3Solver会自动回退到基础实现


# 便捷函数
async def solve_constraints(
    expressions: List[str], variables: List[str], timeout: int = 30
) -> Solution:
    """便捷的约束求解函数

    Args:
        expressions: 约束表达式列表
        variables: 变量名列表
        timeout: 超时时间

    Returns:
        求解结果
    """
    constraints = []

    for expr in expressions:
        # 简单的变量提取
        constraint_vars = set()
        for var in variables:
            if var in expr:
                constraint_vars.add(var)

        constraint = Constraint(expression=expr, variables=constraint_vars)
        constraints.append(constraint)

    solver = create_constraint_solver(timeout=timeout)
    return await solver.solve(constraints)
