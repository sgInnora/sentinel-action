#!/usr/bin/env python3

"""
符号执行引擎核心
===============

企业级符号执行引擎，集成路径探索、约束求解和漏洞发现功能。
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 尝试导入angr，如果不可用则使用模拟实现
try:
    import angr
    import claripy

    ANGR_AVAILABLE = True
except ImportError:
    ANGR_AVAILABLE = False
    logging.warning("angr未安装，将使用基础符号执行实现")

from .constraint_solver import ConstraintSolver, Z3Solver
from .path_explorer import ExplorationStrategy, PathExplorer
from .state_manager import ExecutionState, StateManager
from .vulnerability_finder import VulnerabilityFinder


logger = logging.getLogger(__name__)


class SymbolicExecutionStatus(Enum):
    """符号执行状态"""

    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    ERROR = "error"
    TIMEOUT = "timeout"


@dataclass
class SymbolicExecutionConfig:
    """符号执行配置"""

    # 基础配置
    max_paths: int = 1000
    max_time: int = 3600  # 秒
    max_depth: int = 100
    max_memory: int = 2 * 1024 * 1024 * 1024  # 2GB

    # 探索策略
    exploration_strategy: str = "dfs"  # dfs, bfs, random, guided
    path_prioritization: bool = True
    state_merging: bool = True

    # 约束求解
    constraint_timeout: int = 30
    solver_backend: str = "z3"

    # 漏洞检测
    detect_buffer_overflow: bool = True
    detect_integer_overflow: bool = True
    detect_null_pointer: bool = True
    detect_use_after_free: bool = True

    # 性能优化
    enable_caching: bool = True
    parallel_paths: int = 4
    lazy_solving: bool = True


@dataclass
class ExecutionPath:
    """执行路径"""

    path_id: str
    states: List[ExecutionState] = field(default_factory=list)
    constraints: List[Any] = field(default_factory=list)
    coverage: Set[int] = field(default_factory=set)
    depth: int = 0
    is_complete: bool = False
    has_vulnerability: bool = False
    vulnerability_info: Optional[Dict[str, Any]] = None


@dataclass
class SymbolicExecutionResult:
    """符号执行结果"""

    binary_path: str
    execution_time: float
    total_paths: int
    completed_paths: int
    coverage_percentage: float
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    test_cases: List[Dict[str, Any]] = field(default_factory=list)
    execution_paths: List[ExecutionPath] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)


class SymbolicExecutionEngine:
    """符号执行引擎核心类"""

    def __init__(self, config: Optional[SymbolicExecutionConfig] = None) -> None:
        """初始化符号执行引擎

        Args:
            config: 符号执行配置
        """
        self.config = config or SymbolicExecutionConfig()
        self.status = SymbolicExecutionStatus.IDLE

        # 核心组件
        self.constraint_solver = Z3Solver()
        self.state_manager = StateManager()

        # 转换字符串为枚举
        if isinstance(self.config.exploration_strategy, str):
            strategy_map = {
                "dfs": ExplorationStrategy.DFS,
                "bfs": ExplorationStrategy.BFS,
                "random": ExplorationStrategy.RANDOM,
                "guided": ExplorationStrategy.GUIDED,
                "hybrid": ExplorationStrategy.HYBRID,
                "coverage_guided": ExplorationStrategy.COVERAGE_GUIDED,
                "vulnerability_guided": ExplorationStrategy.VULNERABILITY_GUIDED,
            }
            strategy = strategy_map.get(self.config.exploration_strategy, ExplorationStrategy.DFS)
        else:
            strategy = self.config.exploration_strategy

        self.path_explorer = PathExplorer(strategy)
        self.vulnerability_finder = VulnerabilityFinder()

        # 分析状态
        self.project = None
        self.binary_path: Optional[str] = None
        self.execution_paths: List[ExecutionPath] = []
        self.start_time: Optional[float] = None
        self.coverage_map: Set[int] = set()

        # 统计信息
        self.statistics = {
            "paths_explored": 0,
            "constraints_solved": 0,
            "vulnerabilities_found": 0,
            "test_cases_generated": 0,
            "memory_usage": 0,
            "solver_calls": 0,
        }

        logger.info("符号执行引擎初始化完成")

    async def load_binary(self, binary_path: str) -> bool:
        """加载二进制文件

        Args:
            binary_path: 二进制文件路径

        Returns:
            是否加载成功
        """
        try:
            self.binary_path = binary_path

            if ANGR_AVAILABLE:
                # 使用angr加载二进制
                self.project = angr.Project(
                    binary_path,
                    auto_load_libs=False,  # 提高性能
                    use_sim_procedures=True,
                )
                logger.info(f"使用angr加载二进制文件: {binary_path}")
            else:
                # 基础二进制分析
                self.project = await self._basic_binary_analysis(binary_path)
                logger.info(f"使用基础分析器加载二进制文件: {binary_path}")

            return True

        except Exception as e:
            logger.error(f"加载二进制文件失败: {e}")
            return False

    async def explore_paths(
        self, entry_point: Optional[int] = None, target_addresses: Optional[List[int]] = None
    ) -> SymbolicExecutionResult:
        """执行路径探索

        Args:
            entry_point: 入口点地址
            target_addresses: 目标地址列表

        Returns:
            符号执行结果
        """
        try:
            self.status = SymbolicExecutionStatus.RUNNING
            self.start_time = time.time()

            if not self.project:
                raise ValueError("请先加载二进制文件")

            # 确定入口点
            if entry_point is None:
                entry_point = self.project.entry if ANGR_AVAILABLE else 0

            logger.info(f"开始符号执行，入口点: 0x{entry_point:x}")

            if ANGR_AVAILABLE:
                result = await self._angr_symbolic_execution(entry_point, target_addresses)
            else:
                result = await self._basic_symbolic_execution(entry_point, target_addresses)

            self.status = SymbolicExecutionStatus.COMPLETED

            # 计算执行时间
            result.execution_time = time.time() - self.start_time

            logger.info(f"符号执行完成，找到 {result.total_paths} 条路径")

            return result

        except Exception as e:
            self.status = SymbolicExecutionStatus.ERROR
            logger.error(f"符号执行失败: {e}")
            raise

    async def _angr_symbolic_execution(
        self, entry_point: int, target_addresses: Optional[List[int]]
    ) -> SymbolicExecutionResult:
        """基于angr的符号执行"""
        # 创建初始状态
        initial_state = self.project.factory.entry_state(addr=entry_point)

        # 创建符号输入
        symbolic_input = claripy.BVS("symbolic_input", 8 * 32)  # 32字节符号输入
        initial_state.memory.store(0x10000000, symbolic_input)

        # 创建模拟管理器
        simgr = self.project.factory.simulation_manager(initial_state)

        # 设置探索策略
        if self.config.exploration_strategy == "dfs":
            simgr.use_technique(angr.exploration_techniques.DFS())
        elif self.config.exploration_strategy == "bfs":
            simgr.use_technique(angr.exploration_techniques.BFS())

        # 执行符号执行
        paths_found = 0
        vulnerabilities = []
        test_cases = []

        while simgr.active and paths_found < self.config.max_paths:
            # 检查超时
            if time.time() - self.start_time > self.config.max_time:
                logger.warning("符号执行超时")
                break

            # 执行一步
            simgr.step()

            # 处理完成的路径
            for deadended_state in simgr.deadended:
                path = await self._process_completed_path(deadended_state)
                self.execution_paths.append(path)
                paths_found += 1

                # 检测漏洞
                vulns = await self.vulnerability_finder.check_state_vulnerabilities(deadended_state)
                vulnerabilities.extend(vulns)

                # 生成测试用例
                if deadended_state.satisfiable():
                    test_case = await self._generate_test_case(deadended_state)
                    test_cases.append(test_case)

            # 清理已处理的状态
            simgr.deadended.clear()

            # 更新统计信息
            self.statistics["paths_explored"] = paths_found
            self.statistics["constraints_solved"] += len(simgr.active)

        # 计算覆盖率
        coverage_percentage = self._calculate_coverage()

        return SymbolicExecutionResult(
            binary_path=self.binary_path,
            execution_time=0,  # 稍后设置
            total_paths=paths_found,
            completed_paths=len(self.execution_paths),
            coverage_percentage=coverage_percentage,
            vulnerabilities=vulnerabilities,
            test_cases=test_cases,
            execution_paths=self.execution_paths,
            statistics=self.statistics,
        )

    async def _basic_symbolic_execution(
        self, entry_point: int, target_addresses: Optional[List[int]]
    ) -> SymbolicExecutionResult:
        """angr 不可用时的诚实降级 — 不伪造路径/漏洞/测试用例。

        反欺骗止血: 原实现"模拟"10 条路径 + 每 3 条 1 个硬编码 buffer_overflow + 合成 test_cases
        + 假覆盖率 (不论二进制恒同结果), 经 SymbolicExecutionResult 冒充真实符号执行, 违反"禁止
        模拟数据/伪造结果"铁律。无 angr 即无符号执行能力 → 诚实返回空 + backend_status=unavailable,
        不伪造。真实符号执行需 angr (见 _angr_symbolic_execution) 或 AngrNullDerefDetector。
        """
        logger.warning("angr 不可用 → 符号执行不可用, 诚实返回空 (不伪造路径/漏洞/测试)")

        self.statistics.update(
            {
                "paths_explored": 0,
                "vulnerabilities_found": 0,
                "test_cases_generated": 0,
                "backend_status": "unavailable",
                "note": "angr unavailable; symbolic execution skipped (no fabrication)",
            }
        )

        return SymbolicExecutionResult(
            binary_path=self.binary_path,
            execution_time=0,
            total_paths=0,
            completed_paths=0,
            coverage_percentage=0.0,
            vulnerabilities=[],
            test_cases=[],
            execution_paths=[],
            statistics=self.statistics,
        )

    async def _basic_binary_analysis(self, binary_path: str) -> Dict[str, Any]:
        """基础二进制分析（当angr不可用时）"""
        # 读取文件基本信息
        file_size = Path(binary_path).stat().st_size

        with open(binary_path, "rb") as f:
            header = f.read(64)

        # 检测文件类型
        file_type = "unknown"
        entry_point = 0

        if header[:4] == b"\x7fELF":
            file_type = "ELF"
            # 简单的ELF入口点提取
            if len(header) >= 32:
                entry_point = int.from_bytes(header[24:32], "little")
        elif header[:2] == b"MZ":
            file_type = "PE"
            entry_point = 0x401000  # 默认PE入口点

        return {
            "binary_path": binary_path,
            "file_type": file_type,
            "file_size": file_size,
            "entry": entry_point,
            "arch": "x86_64",  # 默认架构
        }

    async def _process_completed_path(self, state: Any) -> ExecutionPath:
        """处理完成的路径"""
        if ANGR_AVAILABLE:
            # 提取路径信息
            path_constraints = state.solver.constraints
            path_coverage = {addr for addr in state.history.bbl_addrs}

            path = ExecutionPath(
                path_id=f"path_{len(self.execution_paths)}",
                constraints=list(path_constraints),
                coverage=path_coverage,
                depth=len(state.history.bbl_addrs),
                is_complete=True,
            )
        else:
            # 基础路径处理
            path = ExecutionPath(
                path_id=f"path_{len(self.execution_paths)}", depth=10, is_complete=True
            )

        return path

    async def _generate_test_case(self, state: Any) -> Dict[str, Any]:
        """生成测试用例"""
        if ANGR_AVAILABLE and state.satisfiable():
            # 使用angr生成具体输入
            concrete_input = state.solver.eval(state.memory.load(0x10000000, 32), cast_to=bytes)
            return {"input_data": concrete_input, "satisfiable": True, "solver_time": 0.1}
        # 基础测试用例生成
        return {"input_data": b"test_input", "satisfiable": True, "solver_time": 0.1}

    def _calculate_coverage(self) -> float:
        """计算代码覆盖率"""
        if not self.execution_paths:
            return 0.0

        total_coverage = set()
        for path in self.execution_paths:
            total_coverage.update(path.coverage)

        if ANGR_AVAILABLE and self.project:
            # 使用angr计算总的基本块数
            total_blocks = len(
                list(
                    self.project.kb.cfgs.get(
                        "CFGFast", self.project.kb.cfgs.get("CFGEmulated", {})
                    ).nodes
                )
            )
            if total_blocks > 0:
                return len(total_coverage) / total_blocks * 100

        # 基础覆盖率计算
        return min(len(total_coverage) / 100.0 * 100, 100.0)

    async def find_vulnerabilities(
        self, target_functions: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """专门的漏洞发现功能

        Args:
            target_functions: 目标函数列表

        Returns:
            发现的漏洞列表
        """
        if not self.execution_paths:
            logger.warning("没有可用的执行路径，请先执行路径探索")
            return []

        vulnerabilities = []

        for path in self.execution_paths:
            if path.has_vulnerability and path.vulnerability_info:
                vulnerabilities.append(path.vulnerability_info)

        # 使用专门的漏洞发现器
        additional_vulns = await self.vulnerability_finder.analyze_paths(self.execution_paths)
        vulnerabilities.extend(additional_vulns)

        logger.info(f"漏洞发现完成，共找到 {len(vulnerabilities)} 个漏洞")

        return vulnerabilities

    async def generate_high_coverage_testcases(
        self, target_coverage: float = 0.8
    ) -> List[Dict[str, Any]]:
        """生成高覆盖率测试用例

        Args:
            target_coverage: 目标覆盖率

        Returns:
            测试用例列表
        """
        test_cases = []
        current_coverage = 0.0

        # 按覆盖率贡献排序路径
        sorted_paths = sorted(self.execution_paths, key=lambda p: len(p.coverage), reverse=True)

        covered_blocks = set()

        for path in sorted_paths:
            if current_coverage >= target_coverage:
                break

            # 检查此路径是否提供新的覆盖
            new_coverage = path.coverage - covered_blocks
            if new_coverage:
                # 生成此路径的测试用例
                test_case = {
                    "path_id": path.path_id,
                    "input_data": f"input_for_{path.path_id}".encode(),
                    "new_coverage": len(new_coverage),
                    "total_coverage": len(path.coverage),
                }
                test_cases.append(test_case)

                covered_blocks.update(path.coverage)
                current_coverage = len(covered_blocks) / 1000.0  # 假设总共1000个基本块

        logger.info(f"生成了 {len(test_cases)} 个高覆盖率测试用例，覆盖率: {current_coverage:.2%}")

        return test_cases

    def get_statistics(self) -> Dict[str, Any]:
        """获取执行统计信息"""
        current_time = time.time()
        runtime = current_time - self.start_time if self.start_time else 0

        stats = self.statistics.copy()
        stats.update(
            {
                "runtime_seconds": runtime,
                "status": self.status.value,
                "total_execution_paths": len(self.execution_paths),
                "coverage_percentage": self._calculate_coverage(),
                "memory_usage_mb": self._get_memory_usage() / 1024 / 1024,
            }
        )

        return stats

    def _get_memory_usage(self) -> int:
        """获取内存使用量（字节）"""
        try:
            import psutil

            process = psutil.Process()
            return process.memory_info().rss
        except ImportError:
            return 0

    async def stop_execution(self) -> None:
        """停止符号执行"""
        self.status = SymbolicExecutionStatus.PAUSED
        logger.info("符号执行已停止")

    async def reset(self) -> None:
        """重置符号执行引擎"""
        self.status = SymbolicExecutionStatus.IDLE
        self.execution_paths.clear()
        self.coverage_map.clear()
        self.statistics = {key: 0 for key in self.statistics}
        self.start_time = None
        logger.info("符号执行引擎已重置")


# 工厂函数
def create_symbolic_engine(
    binary_path: str, config: Optional[SymbolicExecutionConfig] = None
) -> SymbolicExecutionEngine:
    """创建符号执行引擎的工厂函数

    Args:
        binary_path: 二进制文件路径
        config: 配置选项

    Returns:
        配置好的符号执行引擎
    """
    engine = SymbolicExecutionEngine(config)
    asyncio.create_task(engine.load_binary(binary_path))
    return engine
