#!/usr/bin/env python3

"""
符号执行引擎
============

现代逆向工程的核心技术，提供：
- 路径探索和约束求解
- 自动化漏洞发现
- 高覆盖率测试用例生成
- 程序验证和分析

基于angr框架，集成Z3约束求解器，提供企业级符号执行能力。
"""

from .concolic_executor import ConcolicExecutor
from .constraint_solver import Constraint, ConstraintSolver, Z3Solver
from .path_explorer import ExplorationStrategy, PathExplorer
from .state_manager import ExecutionState, StateManager
from .symbolic_engine import SymbolicExecutionConfig, SymbolicExecutionEngine
from .vulnerability_finder import SymbolicVulnerability, VulnerabilityFinder


__all__ = [
    "SymbolicExecutionEngine",
    "SymbolicExecutionConfig",
    "ConstraintSolver",
    "Z3Solver",
    "Constraint",
    "StateManager",
    "ExecutionState",
    "PathExplorer",
    "ExplorationStrategy",
    "VulnerabilityFinder",
    "SymbolicVulnerability",
    "ConcolicExecutor",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"
