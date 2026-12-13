#!/usr/bin/env python3

"""
符号执行分析器

此模块实现了基于符号执行技术的动态分析功能，使用angr框架。
符号执行允许分析程序的多个执行路径，并自动发现输入条件。

作者: Claude
日期: 2025-04-10
"""

import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union, cast


try:
    import angr
    import claripy

    ANGR_AVAILABLE = True
except ImportError:
    ANGR_AVAILABLE = False

from ..core.binary_format_analyzer import (
    BinaryAnalysisResult,
    BinaryArch,
    BinaryInfo,
    BinaryType,
    binary_analyzer_factory,
)
from .dynamic_analyzer_base import (
    ApiCall,
    ControlFlow,
    DynamicAnalysisContext,
    DynamicAnalysisResult,
    DynamicAnalyzer,
    ExecutionMode,
    ExecutionState,
    ExecutionTrace,
    Instruction,
    MemoryAccess,
    RegisterAccess,
)


logger = logging.getLogger("binary_analysis.dynamic.symbolic")


# 符号执行策略枚举
class ExplorationStrategy(Enum):
    """符号执行探索策略"""

    BFS = "bfs"  # 广度优先搜索
    DFS = "dfs"  # 深度优先搜索
    PATH_GROUP = "group"  # 路径分组策略
    VERITESTING = "veritesting"  # Veritesting策略
    CUSTOM = "custom"  # 自定义策略


class SymbolicContext(DynamicAnalysisContext):
    """符号执行上下文"""

    def __init__(self, binary_path: str, binary_info: BinaryInfo, **kwargs: Any) -> None:
        """初始化符号执行上下文

        Args:
            binary_path: 二进制文件路径
            binary_info: 二进制信息
            **kwargs: 其他参数传递给父类
        """
        super().__init__(binary_path, binary_info, **kwargs)

        # Angr项目
        self.project = None

        # 符号状态和路径
        self.simgr = None  # 模拟管理器
        self.initial_state = None  # 初始状态
        self.states = []  # 所有生成的状态
        self.active_states = []  # 活动状态
        self.deadended_states = []  # 终止状态
        self.errored_states = []  # 错误状态

        # 符号变量和约束
        self.symbolic_variables = {}  # 符号变量
        self.path_constraints = {}  # 路径约束
        self.solutions = {}  # 约束求解结果

        # 探索设置
        self.strategy = ExplorationStrategy.BFS  # 默认策略
        self.max_paths = 100  # 最大路径数
        self.max_depth = 1000  # 最大探索深度
        self.avoid_addresses = set()  # 避免的地址
        self.find_addresses = set()  # 目标地址

        # 初始化
        self._init_angr()

    def _init_angr(self) -> None:
        """初始化Angr引擎"""
        if not ANGR_AVAILABLE:
            logger.error("Angr框架不可用，请安装angr和claripy库")
            return

        try:
            # 加载二进制并创建项目
            logger.info(f"加载二进制文件: {self.binary_path}")
            self.project = angr.Project(
                self.binary_path,
                auto_load_libs=False,  # 不自动加载库
                load_options={"auto_load_libs": False},
            )

            logger.info(f"Angr项目创建成功: {self.project}")

            # 保存基本信息
            if self.project:
                self.binary_info.arch = self._map_angr_arch(self.project.arch)
                self.binary_info.bit_width = self.project.arch.bits
                self.binary_info.entry_point = self.project.entry

                logger.info(
                    f"二进制文件信息: {self.binary_info.binary_type.name}, "
                    f"{self.binary_info.arch.name}, {self.binary_info.bit_width}位, "
                    f"入口点: 0x{self.binary_info.entry_point:x}"
                )

        except Exception as e:
            logger.error(f"初始化Angr引擎失败: {e!s}")

    def _map_angr_arch(self, angr_arch: Any) -> BinaryArch:
        """将Angr架构映射到BinaryArch

        Args:
            angr_arch: Angr架构对象

        Returns:
            对应的BinaryArch枚举值
        """
        if "x86" in angr_arch.name and angr_arch.bits == 32:
            return BinaryArch.X86
        if "amd64" in angr_arch.name or ("x86" in angr_arch.name and angr_arch.bits == 64):
            return BinaryArch.X86_64
        if "arm" in angr_arch.name and angr_arch.bits == 32:
            return BinaryArch.ARM
        if "aarch64" in angr_arch.name or ("arm" in angr_arch.name and angr_arch.bits == 64):
            return BinaryArch.ARM64
        logger.warning(f"未知Angr架构: {angr_arch.name}, 默认使用X86_64")
        return BinaryArch.X86_64

    def create_initial_state(self, symbolic_args: bool = True, symbolic_stdin: bool = True) -> None:
        """创建初始状态

        Args:
            symbolic_args: 是否使用符号参数
            symbolic_stdin: 是否使用符号标准输入
        """
        if not self.project:
            logger.error("项目未初始化")
            return

        try:
            # 创建初始状态
            self.initial_state = self.project.factory.entry_state(
                add_options={
                    angr.options.SYMBOLIC_WRITE_ADDRESSES,  # 符号化写入地址
                    angr.options.SYMBOLIC_MEMORY,  # 符号化内存访问
                    angr.options.LAZY_SOLVES,  # 延迟约束求解
                }
            )

            # 设置符号参数
            if symbolic_args:
                # 创建符号参数
                sym_arg_size = 64  # 每个参数最大长度

                # 创建符号参数数组
                sym_argc = claripy.BVS("argc", 64)
                sym_argv = []

                # 程序名称参数
                sym_argv.append(self.project.filename.encode())

                # 添加符号参数
                for i in range(3):  # 添加3个符号参数
                    sym_arg = claripy.BVS(f"arg{i}", sym_arg_size * 8)  # 符号位向量
                    sym_argv.append(sym_arg)

                    # 记录符号变量
                    self.symbolic_variables[f"arg{i}"] = sym_arg

                # 设置参数约束
                self.initial_state.add_constraints(sym_argc >= 1)  # 至少一个参数(程序名)
                self.initial_state.add_constraints(
                    sym_argc <= len(sym_argv)
                )  # 最多len(sym_argv)个参数

                # 设置参数终止符为null
                for arg in sym_argv:
                    if isinstance(arg, claripy.ast.Base):
                        self.initial_state.add_constraints(
                            arg[-1] == ord("\0")
                        )  # 确保每个参数以null结束

                # 设置参数
                self.initial_state.globals["argc"] = sym_argc
                self.initial_state.globals["argv"] = sym_argv

            # 设置符号标准输入
            if symbolic_stdin:
                sym_stdin = claripy.BVS("stdin", 256 * 8)  # 256字节符号输入
                self.initial_state.posix.stdin.symbolic = True
                self.initial_state.posix.stdin.content = sym_stdin

                # 记录符号变量
                self.symbolic_variables["stdin"] = sym_stdin

            # 创建模拟管理器
            self.simgr = self.project.factory.simulation_manager(self.initial_state)

            logger.info("初始状态和模拟管理器创建成功")

        except Exception as e:
            logger.error(f"创建初始状态时出错: {e!s}")

    def set_exploration_strategy(
        self,
        strategy: ExplorationStrategy,
        find_addrs: Optional[List[int]] = None,
        avoid_addrs: Optional[List[int]] = None,
        max_paths: int = 100,
        max_depth: int = 1000,
    ) -> None:
        """设置探索策略

        Args:
            strategy: 探索策略
            find_addrs: 要查找的地址列表
            avoid_addrs: 要避免的地址列表
            max_paths: 最大路径数
            max_depth: 最大探索深度
        """
        self.strategy = strategy
        self.max_paths = max_paths
        self.max_depth = max_depth

        if find_addrs:
            self.find_addresses = set(find_addrs)

        if avoid_addrs:
            self.avoid_addresses = set(avoid_addrs)

        logger.info(
            f"设置探索策略: {strategy.name}, 最大路径数: {max_paths}, 最大探索深度: {max_depth}"
        )

    def explore(self, step_limit: int = 1000) -> Dict[str, Any]:
        """执行符号探索

        Args:
            step_limit: 最大步数限制

        Returns:
            探索结果统计
        """
        if not self.simgr:
            logger.error("模拟管理器未初始化")
            return {}

        if not self.current_trace:
            logger.warning("当前轨迹未初始化，创建新轨迹")
            self.current_trace = self.start_new_trace()
            self.current_trace.state = ExecutionState.RUNNING

        logger.info(f"开始符号执行探索 (策略: {self.strategy.name})")

        # W1-B10: wall-clock 截止时间 — step 边界协作停止 (防止单步卡死时无限烧 CPU)
        # 根因: angr step/explore 在 C 层执行不响应 Python 信号, 原实现仅 max_paths/max_depth
        # 无时间维度 → 90s 超时后线程仍持续烧 CPU 并持有 Project (线程泄漏)
        deadline = getattr(self, "_deadline", None)

        # 定义步进钩子函数
        def step_hook(simgr: Any) -> bool:
            # 记录状态数量
            stats = {
                "active": len(simgr.active),
                "deadended": len(simgr.deadended) if hasattr(simgr, "deadended") else 0,
                "errored": len(simgr.errored) if hasattr(simgr, "errored") else 0,
                "found": len(simgr.found) if hasattr(simgr, "found") else 0,
                "total_paths": sum(
                    len(getattr(simgr, stash)) for stash in simgr.stashes if hasattr(simgr, stash)
                ),
            }

            # 当前所有活动状态的地址
            if simgr.active:
                addresses = [hex(s.addr) for s in simgr.active]
                instructions = [self._get_instruction_str(s.addr, s) for s in simgr.active]
                logger.debug(f"活动状态: {len(simgr.active)}, 地址: {addresses}")
                logger.debug(f"当前指令: {instructions}")

                # 记录执行轨迹
                self._record_states(simgr.active)

            # W1-B10: wall-clock 截止检查 — 超时后在 step 边界协作停止
            if deadline is not None and time.monotonic() > deadline:
                logger.info(f"符号执行达到 wall-clock 截止 (deadline={deadline:.0f}) → 协作停止")
                return False

            # 检查是否超过最大探索深度或路径数
            if stats["total_paths"] > self.max_paths:
                logger.info(f"达到最大路径数: {stats['total_paths']} > {self.max_paths}")
                return False

            # 统计当前探索的最大深度
            max_depth_reached = (
                max((s.history.depth for s in simgr.active), default=0) if simgr.active else 0
            )

            if max_depth_reached > self.max_depth:
                logger.info(f"达到最大探索深度: {max_depth_reached} > {self.max_depth}")
                return False

            return True

        try:
            # 根据策略进行探索
            if self.strategy == ExplorationStrategy.BFS:
                # 广度优先搜索
                self.simgr.explore(
                    find=self.find_addresses or None,
                    avoid=self.avoid_addresses or None,
                    n=step_limit,
                    step_func=step_hook,
                )

            elif self.strategy == ExplorationStrategy.DFS:
                # 深度优先搜索
                self.simgr.use_technique(angr.exploration_techniques.DFS())
                self.simgr.explore(
                    find=self.find_addresses or None,
                    avoid=self.avoid_addresses or None,
                    n=step_limit,
                    step_func=step_hook,
                )

            elif self.strategy == ExplorationStrategy.VERITESTING:
                # Veritesting策略
                self.simgr.use_technique(angr.exploration_techniques.Veritesting())
                self.simgr.explore(
                    find=self.find_addresses or None,
                    avoid=self.avoid_addresses or None,
                    n=step_limit,
                    step_func=step_hook,
                )

            elif self.strategy == ExplorationStrategy.PATH_GROUP:
                # 路径分组探索策略
                self.simgr.use_technique(
                    angr.exploration_techniques.Explorer(
                        find=self.find_addresses or None,
                        avoid=self.avoid_addresses or None,
                    )
                )
                self.simgr.run(n=step_limit)

            else:
                # 默认策略
                self.simgr.explore(n=step_limit, step_func=step_hook)

            # 更新状态
            self.states = []
            self.active_states = list(self.simgr.active)
            self.deadended_states = (
                list(self.simgr.deadended) if hasattr(self.simgr, "deadended") else []
            )
            self.errored_states = list(self.simgr.errored) if hasattr(self.simgr, "errored") else []

            # 计算统计信息
            stats = {
                "active": len(self.active_states),
                "deadended": len(self.deadended_states),
                "errored": len(self.errored_states),
                "found": len(self.simgr.found) if hasattr(self.simgr, "found") else 0,
                "avoided": len(self.simgr.avoided) if hasattr(self.simgr, "avoided") else 0,
                "total_paths": len(self.active_states)
                + len(self.deadended_states)
                + len(self.errored_states),
            }

            logger.info(f"符号执行探索完成，统计信息: {stats}")

            # 收集路径约束
            self._collect_path_constraints()

            # 完成当前轨迹
            if self.current_trace:
                self.current_trace.complete(ExecutionState.STOPPED)

            return stats

        except Exception as e:
            logger.error(f"符号执行探索时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

            if self.current_trace:
                self.current_trace.complete(ExecutionState.ERROR)

            return {"error": str(e)}

    def _record_states(self, states: List) -> None:
        """记录状态到执行轨迹

        Args:
            states: 状态列表
        """
        if not self.current_trace:
            return

        for state in states:
            try:
                # 获取当前指令地址
                addr = state.addr

                # 记录指令
                try:
                    # 获取指令字节
                    block = self.project.factory.block(addr)
                    insn = block.instruction_addrs[0]  # 当前块的第一个指令
                    disasm = block.capstone.insns[0]  # 反汇编的指令

                    # 创建指令记录
                    instruction = Instruction(
                        address=addr,
                        mnemonic=disasm.mnemonic,
                        operands=disasm.op_str,
                        bytes_data=bytes(block.bytes[: disasm.size]),
                    )

                    # 添加到轨迹
                    self.current_trace.add_instruction(instruction)

                except Exception as e:
                    logger.debug(f"记录指令时出错: {e}")

                # 记录内存访问
                self._record_memory_accesses(state)

                # 记录控制流
                self._record_control_flow(state)

            except Exception as e:
                logger.debug(f"记录状态时出错: {e}")

    def _record_memory_accesses(self, state: Any) -> None:
        """记录内存访问

        Args:
            state: 符号执行状态
        """
        if not self.current_trace:
            return

        # 获取最近的内存访问
        try:
            for action in state.history.recent_actions:
                if action.type == "mem":
                    if action.action == "read":
                        # 处理读取操作
                        addr = action.addr
                        if not isinstance(addr, int):
                            # 尝试将符号地址具体化
                            try:
                                concrete_addr = state.solver.eval(addr)
                            except Exception:
                                continue  # 无法具体化，跳过
                        else:
                            concrete_addr = addr

                        size = (
                            action.size.concrete
                            if hasattr(action.size, "concrete")
                            else action.size
                        )

                        # 尝试读取内存值
                        try:
                            if state.solver.symbolic(action.data):
                                # 符号值，尝试具体化
                                value = b""
                            else:
                                # 具体值
                                value_int = state.solver.eval(action.data)
                                value = value_int.to_bytes(size, byteorder="little")
                        except Exception:
                            value = b""

                        # 创建内存访问记录
                        access = MemoryAccess(
                            address=concrete_addr,
                            size=size,
                            value=value,
                            is_read=True,
                            instruction_addr=state.addr,
                        )

                        # 添加到轨迹
                        self.current_trace.add_memory_access(access)

                    elif action.action == "write":
                        # 处理写入操作
                        addr = action.addr
                        if not isinstance(addr, int):
                            # 尝试将符号地址具体化
                            try:
                                concrete_addr = state.solver.eval(addr)
                            except Exception:
                                continue  # 无法具体化，跳过
                        else:
                            concrete_addr = addr

                        size = (
                            action.size.concrete
                            if hasattr(action.size, "concrete")
                            else action.size
                        )

                        # 尝试获取写入的值
                        try:
                            if state.solver.symbolic(action.data):
                                # 符号值，尝试具体化
                                value = b""
                            else:
                                # 具体值
                                value_int = state.solver.eval(action.data)
                                value = value_int.to_bytes(size, byteorder="little")
                        except Exception:
                            value = b""

                        # 创建内存访问记录
                        access = MemoryAccess(
                            address=concrete_addr,
                            size=size,
                            value=value,
                            is_read=False,
                            instruction_addr=state.addr,
                        )

                        # 添加到轨迹
                        self.current_trace.add_memory_access(access)

        except Exception as e:
            logger.debug(f"记录内存访问时出错: {e}")

    def _record_control_flow(self, state: Any) -> None:
        """记录控制流

        Args:
            state: 符号执行状态
        """
        if not self.current_trace or state.history.depth <= 0:
            return

        try:
            # 获取前一个状态的地址
            prev_addr = state.history.bbl_addrs[-2] if len(state.history.bbl_addrs) >= 2 else None

            if prev_addr is None:
                return

            current_addr = state.addr

            # 确定控制流类型
            flow_type = "jump"
            condition = None

            # 尝试获取跳转条件
            for constraint in state.history.jump_guards:
                condition = str(constraint)
                break

            # 创建控制流记录
            flow = ControlFlow(
                from_addr=prev_addr, to_addr=current_addr, flow_type=flow_type, condition=condition
            )

            # 添加到轨迹
            self.current_trace.add_control_flow(flow)

        except Exception as e:
            logger.debug(f"记录控制流时出错: {e}")

    def _collect_path_constraints(self) -> None:
        """收集路径约束"""
        # 收集所有状态的路径约束
        self.path_constraints = {}

        # 处理可达终点的路径
        for i, state in enumerate(self.deadended_states):
            key = f"path_deadended_{i}"
            self.path_constraints[key] = {
                "constraints": [str(c) for c in state.solver.constraints],
                "address": hex(state.addr),
                "depth": state.history.depth,
            }

        # 处理当前活动路径
        for i, state in enumerate(self.active_states):
            key = f"path_active_{i}"
            self.path_constraints[key] = {
                "constraints": [str(c) for c in state.solver.constraints],
                "address": hex(state.addr),
                "depth": state.history.depth,
            }

        # 处理错误路径
        for i, error in enumerate(self.errored_states):
            if hasattr(error, "state") and error.state:
                key = f"path_error_{i}"
                self.path_constraints[key] = {
                    "constraints": [str(c) for c in error.state.solver.constraints],
                    "address": hex(error.state.addr) if hasattr(error.state, "addr") else "0x0",
                    "depth": (
                        error.state.history.depth if hasattr(error.state.history, "depth") else 0
                    ),
                    "error": str(error.error),
                }

        logger.info(f"收集到 {len(self.path_constraints)} 条路径约束")

    def find_input_for_path(self, path_id: str) -> Dict[str, Any]:
        """为特定路径查找满足约束的输入

        Args:
            path_id: 路径ID

        Returns:
            满足约束的输入字典
        """
        if path_id not in self.path_constraints:
            logger.error(f"找不到路径: {path_id}")
            return {}

        # 查找对应的状态
        state = None
        if path_id.startswith("path_deadended_"):
            idx = int(path_id.split("_")[-1])
            if idx < len(self.deadended_states):
                state = self.deadended_states[idx]

        elif path_id.startswith("path_active_"):
            idx = int(path_id.split("_")[-1])
            if idx < len(self.active_states):
                state = self.active_states[idx]

        elif path_id.startswith("path_error_"):
            idx = int(path_id.split("_")[-1])
            if idx < len(self.errored_states) and hasattr(self.errored_states[idx], "state"):
                state = self.errored_states[idx].state

        if not state:
            logger.error(f"找不到状态: {path_id}")
            return {}

        # 解析符号变量和约束
        solution = {}
        try:
            for var_name, var in self.symbolic_variables.items():
                if var_name.startswith("arg"):
                    # 处理命令行参数
                    try:
                        # 求解生成字符串
                        val = state.solver.eval(var, cast_to=bytes)
                        # 清除null字节并转为字符串
                        val_str = val.rstrip(b"\x00").decode("utf-8", errors="replace")
                        solution[var_name] = val_str
                    except Exception as e:
                        solution[var_name] = f"<解析失败: {e}>"

                elif var_name == "stdin":
                    # 处理标准输入
                    try:
                        # 求解生成字符串
                        val = state.solver.eval(var, cast_to=bytes)
                        # 清除null字节并转为字符串
                        val_str = val.rstrip(b"\x00").decode("utf-8", errors="replace")
                        solution[var_name] = val_str
                    except Exception as e:
                        solution[var_name] = f"<解析失败: {e}>"

                else:
                    # 处理其他符号变量
                    try:
                        # 尝试求解数值
                        val = state.solver.eval(var)
                        solution[var_name] = val
                    except Exception as e:
                        solution[var_name] = f"<解析失败: {e}>"

            # 保存结果
            self.solutions[path_id] = solution
            logger.info(f"为路径 {path_id} 找到满足约束的输入")

            return solution

        except Exception as e:
            logger.error(f"求解约束时出错: {e}")
            return {}

    def _get_instruction_str(self, addr: int, state: Any) -> str:
        """获取指令字符串

        Args:
            addr: 指令地址
            state: 执行状态

        Returns:
            指令字符串
        """
        try:
            block = self.project.factory.block(addr)
            disasm = block.capstone.insns[0]  # 第一条指令
            return f"{hex(addr)}: {disasm.mnemonic} {disasm.op_str}"
        except Exception:
            return hex(addr)

    def get_path_coverage(self) -> Dict[str, Any]:
        """获取路径覆盖率信息

        Returns:
            覆盖率字典
        """
        # 统计所有访问过的地址
        all_addrs = set()

        # 从所有状态中收集地址
        for state in self.active_states:
            all_addrs.update(state.history.bbl_addrs)

        for state in self.deadended_states:
            all_addrs.update(state.history.bbl_addrs)

        for error in self.errored_states:
            if hasattr(error, "state") and error.state:
                all_addrs.update(error.state.history.bbl_addrs)

        # 统计基本块覆盖率
        total_blocks = 0
        covered_blocks = len(all_addrs)

        # 如果有静态分析结果，使用它来获取总块数
        if self.static_result:
            # 这里需要根据实际静态分析结果的结构进行调整
            # 假设静态分析结果中有函数数量信息
            if hasattr(self.static_result, "functions"):
                total_blocks = max(
                    covered_blocks, len(self.static_result.functions) * 3
                )  # 估计：每个函数平均3个块
            else:
                total_blocks = max(covered_blocks, 100)  # 默认估计
        else:
            total_blocks = max(covered_blocks, 100)  # 默认估计

        # 计算覆盖率百分比
        coverage_percent = (covered_blocks / max(1, total_blocks)) * 100

        return {
            "total_blocks": total_blocks,
            "covered_blocks": covered_blocks,
            "coverage_percent": coverage_percent,
            "paths_explored": len(self.active_states)
            + len(self.deadended_states)
            + len(self.errored_states),
        }


class SymbolicAnalyzer(DynamicAnalyzer):
    """基于符号执行的动态分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        super().__init__("symbolic")

    def can_analyze(self, binary_path: str) -> bool:
        """检查是否可以分析给定的二进制文件

        Args:
            binary_path: 二进制文件路径

        Returns:
            如果可以分析则返回True，否则返回False
        """
        if not ANGR_AVAILABLE:
            return False

        # 检查文件是否存在
        if not os.path.exists(binary_path) or not os.path.isfile(binary_path):
            return False

        # 获取静态分析结果
        try:
            result = binary_analyzer_factory.analyze(binary_path, include_common_analysis=False)
            if not result:
                return False

            # 检查架构是否支持
            arch = result.binary_info.arch
            return arch in [BinaryArch.X86, BinaryArch.X86_64, BinaryArch.ARM, BinaryArch.ARM64]

        except Exception as e:
            self.logger.error(f"检查文件时出错: {e}")
            return False

    def create_context(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.SYMBOLIC,
        timeout: Optional[float] = None,
    ) -> SymbolicContext:
        """创建分析上下文

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)

        Returns:
            符号执行上下文
        """
        # 获取静态分析结果(如果未提供)
        if not static_result:
            try:
                static_result = binary_analyzer_factory.analyze(
                    binary_path, include_common_analysis=False
                )
            except Exception as e:
                self.logger.error(f"获取静态分析结果时出错: {e}")

        # 创建上下文
        context = SymbolicContext(
            binary_path=binary_path,
            binary_info=static_result.binary_info if static_result else None,
            static_result=static_result,
            mode=mode,
            timeout=timeout,
        )

        return context

    def execute(
        self,
        context: SymbolicContext,
        entry_point: Optional[int] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> ExecutionState:
        """执行二进制文件

        Args:
            context: 分析上下文
            entry_point: 入口点地址
            args: 命令行参数
            env: 环境变量

        Returns:
            执行状态
        """
        if not isinstance(context, SymbolicContext):
            self.logger.error("无效的上下文类型")
            return ExecutionState.ERROR

        # W1-B10: wall-clock 截止 — step_hook 在 step 边界协作停止 (线程泄漏修复)
        # 注意: explore()/step_hook 定义在 SymbolicContext 上, deadline 必须设在 context
        _timeout = context.timeout if context.timeout is not None else 90
        context._deadline = time.monotonic() + _timeout

        if not context.project:
            self.logger.error("Angr项目未初始化")
            return ExecutionState.ERROR

        # 创建初始状态
        context.create_initial_state()

        # 设置入口点(如果未提供)
        if entry_point is not None and entry_point != context.binary_info.entry_point:
            self.logger.info(f"使用自定义入口点: 0x{entry_point:x}")
            # 创建从指定地址开始的状态
            context.initial_state = context.project.factory.blank_state(
                addr=entry_point,
                add_options={
                    angr.options.SYMBOLIC_WRITE_ADDRESSES,
                    angr.options.SYMBOLIC_MEMORY,
                    angr.options.LAZY_SOLVES,
                },
            )
            context.simgr = context.project.factory.simulation_manager(context.initial_state)

        # 开始新的轨迹
        trace = context.start_new_trace()
        trace.state = ExecutionState.RUNNING

        # 触发事件
        context.trigger_event(
            "execution_start", {"entry_point": entry_point or context.binary_info.entry_point}
        )

        # 执行线程函数
        def execution_thread() -> None:
            try:
                # 使用默认策略进行探索
                stats = context.explore()

                # 更新执行状态
                if "error" in stats:
                    trace.complete(ExecutionState.ERROR)
                    context.state = ExecutionState.ERROR
                    context.trigger_event(
                        "execution_stop", {"state": "error", "error": stats["error"]}
                    )
                else:
                    trace.complete(ExecutionState.STOPPED)
                    context.state = ExecutionState.STOPPED
                    context.trigger_event("execution_stop", {"state": "stopped", "stats": stats})

            except Exception as e:
                trace.complete(ExecutionState.ERROR)
                context.state = ExecutionState.ERROR
                context.trigger_event("execution_stop", {"state": "error", "error": str(e)})

                self.logger.error(f"执行过程中发生异常: {e}")

        # 创建并启动执行线程
        context.execution_thread = threading.Thread(target=execution_thread)
        context.execution_thread.daemon = True
        context.execution_thread.start()

        # 如果不需要等待，直接返回
        if context.timeout is None:
            return ExecutionState.RUNNING

        # 等待执行完成或超时
        context.execution_thread.join(context.timeout)

        # 检查是否超时
        if context.execution_thread.is_alive():
            self.stop(context)
            return ExecutionState.TIMEOUT

        return context.state

    def stop(self, context: SymbolicContext) -> None:
        """停止执行

        Args:
            context: 分析上下文
        """
        if not isinstance(context, SymbolicContext):
            return

        # 终止线程
        if context.execution_thread and context.execution_thread.is_alive():
            # 无法直接终止angr的执行，需要依赖超时机制
            # 更新状态
            if context.current_trace and context.current_trace.state == ExecutionState.RUNNING:
                context.current_trace.complete(ExecutionState.STOPPED)

            context.state = ExecutionState.STOPPED
            context.trigger_event("execution_force_stop", {})

            # 等待线程自然结束(最多1秒)
            context.execution_thread.join(1.0)

            # W1-B10: 线程仍存活 → 断开重资源引用 (Project/simgr 持有 CLE 符号表,
            # 线程不死时这些对象无法被 GC — 主动置 None 让已停止的探索可被回收)
            if context.execution_thread.is_alive():
                self.logger.warning(
                    "符号执行线程超时后仍存活 (angr C 层不可中断) — "
                    "断开 project/simgr 引用以释放内存"
                )
                context.simgr = None
                context.project = None

    def analyze(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.SYMBOLIC,
        timeout: Optional[float] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> DynamicAnalysisResult:
        """分析二进制文件

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)
            args: 命令行参数
            env: 环境变量

        Returns:
            动态分析结果
        """
        # 获取静态分析结果(如果未提供)
        if not static_result:
            try:
                static_result = binary_analyzer_factory.analyze(
                    binary_path, include_common_analysis=False
                )
            except Exception as e:
                self.logger.error(f"获取静态分析结果时出错: {e}")

        # 创建分析结果
        result = DynamicAnalysisResult(binary_path, static_result)

        # 创建上下文
        context = self.create_context(
            binary_path=binary_path, static_result=static_result, mode=mode, timeout=timeout
        )

        try:
            # 设置探索策略
            if mode == ExecutionMode.SYMBOLIC:
                context.set_exploration_strategy(ExplorationStrategy.BFS)
            else:
                context.set_exploration_strategy(ExplorationStrategy.PATH_GROUP)

            # 执行分析
            exec_state = self.execute(context)

            # 等待执行完成
            if context.execution_thread and context.execution_thread.is_alive():
                context.execution_thread.join(timeout or 30.0)

            # 获取轨迹
            for trace in context.get_all_traces():
                result.add_trace(trace)

            # 获取路径覆盖率
            coverage = context.get_path_coverage()
            result.coverage.update(coverage)

            # 获取总指令数
            result.total_instructions = sum(
                trace.instruction_count for trace in context.get_all_traces()
            )

            # 为每个终止路径找到输入
            for i, state in enumerate(context.deadended_states[:5]):  # 只处理前5个路径
                path_id = f"path_deadended_{i}"
                solution = context.find_input_for_path(path_id)

                if solution:
                    # 添加可疑行为(如果输入导致程序崩溃)
                    if "crash" in context.path_constraints.get(path_id, {}).get("address", ""):
                        result.suspicious_behaviors.append(
                            {
                                "type": "CRASH_INPUT",
                                "description": "发现可能导致程序崩溃的输入",
                                "severity": "high",
                                "path_id": path_id,
                                "input": solution,
                            }
                        )

            # 分析行为
            result.analyze_behaviors()

            # 添加符号执行特有的分析结果
            result.symbolic_analysis = {
                "paths_explored": coverage.get("paths_explored", 0),
                "path_coverage": coverage.get("coverage_percent", 0),
                "symbolic_variables": list(context.symbolic_variables.keys()),
                "path_constraints_count": len(context.path_constraints),
                "solutions_count": len(context.solutions),
            }

            return result

        except Exception as e:
            self.logger.error(f"分析过程中发生异常: {e}")
            import traceback

            self.logger.debug(traceback.format_exc())

            # 尝试收集部分结果
            if context and context.get_all_traces():
                for trace in context.get_all_traces():
                    result.add_trace(trace)

                # 分析行为
                result.analyze_behaviors()

            return result

        finally:
            # 清理资源
            if context:
                context.cleanup()

    def analyze_with_hooks(
        self,
        binary_path: str,
        hooks: Dict[int, Callable],
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.SYMBOLIC,
        timeout: Optional[float] = None,
    ) -> DynamicAnalysisResult:
        """使用钩子函数分析二进制文件

        Args:
            binary_path: 二进制文件路径
            hooks: 地址到钩子函数的映射
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)

        Returns:
            动态分析结果
        """
        # 获取静态分析结果(如果未提供)
        if not static_result:
            try:
                static_result = binary_analyzer_factory.analyze(
                    binary_path, include_common_analysis=False
                )
            except Exception as e:
                self.logger.error(f"获取静态分析结果时出错: {e}")

        # 创建分析结果
        result = DynamicAnalysisResult(binary_path, static_result)

        # 创建上下文
        context = self.create_context(
            binary_path=binary_path, static_result=static_result, mode=mode, timeout=timeout
        )

        try:
            # 如果上下文初始化失败
            if not context.project:
                return result

            # 创建初始状态
            context.create_initial_state()

            # 添加钩子
            for address, hook_func in hooks.items():
                # 将用户钩子函数转换为angr钩子函数
                def angr_hook(
                    state: Any, _hook_func: Any = hook_func, _address: Any = address
                ) -> None:
                    # 创建包装器上下文与状态
                    _hook_func(context, _address, state)

                # 安装钩子
                context.project.hook(address, angr_hook)
                self.logger.info(f"在地址 0x{address:x} 添加钩子")

            # 设置探索策略
            context.set_exploration_strategy(ExplorationStrategy.BFS)

            # 执行分析
            context.explore()

            # 获取轨迹
            for trace in context.get_all_traces():
                result.add_trace(trace)

            # 计算覆盖率
            coverage = context.get_path_coverage()
            result.coverage.update(coverage)

            # 分析行为
            result.analyze_behaviors()

            return result

        except Exception as e:
            self.logger.error(f"带钩子分析时出错: {e}")
            return result

        finally:
            # 清理资源
            context.cleanup()


# 注册分析器
if ANGR_AVAILABLE:
    from .dynamic_analyzer_base import dynamic_analyzer_registry

    dynamic_analyzer_registry.register(SymbolicAnalyzer())
