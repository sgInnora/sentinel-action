#!/usr/bin/env python3

"""
符号执行状态管理器
================

管理符号执行过程中的程序状态，包括寄存器、内存、约束等。
"""

import copy
import logging
import weakref
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger(__name__)


class ExecutionStateStatus(Enum):
    """执行状态状态"""

    ACTIVE = "active"
    DEADENDED = "deadended"
    ERRORED = "errored"
    UNCONSTRAINED = "unconstrained"
    SUSPENDED = "suspended"


@dataclass
class MemoryRegion:
    """内存区域"""

    start_address: int
    size: int
    permissions: str = "rwx"  # r=read, w=write, x=execute
    content: Optional[bytes] = None
    symbolic_data: Dict[int, str] = field(default_factory=dict)  # offset -> symbolic_var


@dataclass
class RegisterState:
    """寄存器状态"""

    name: str
    value: Union[int, str]  # 具体值或符号变量名
    size: int = 32  # 位数
    is_symbolic: bool = False


@dataclass
class StackFrame:
    """栈帧"""

    function_address: int
    return_address: int
    local_variables: Dict[str, Any] = field(default_factory=dict)
    arguments: List[Any] = field(default_factory=list)


class ExecutionState:
    """符号执行状态"""

    def __init__(
        self,
        address: int = 0,
        parent: Optional["ExecutionState"] = None,
        state_id: Optional[str] = None,
    ):
        """初始化执行状态

        Args:
            address: 当前指令地址
            parent: 父状态
            state_id: 状态ID
        """
        self.state_id = state_id or f"state_{id(self)}"
        self.current_address = address
        self.status = ExecutionStateStatus.ACTIVE

        # 父子关系
        self.parent = parent
        self.children: List[ExecutionState] = []
        if parent:
            parent.children.append(self)

        # 程序状态
        self.registers: Dict[str, RegisterState] = {}
        self.memory_regions: List[MemoryRegion] = []
        self.call_stack: List[StackFrame] = []

        # 符号执行相关
        self.constraints: List[str] = []
        self.symbolic_variables: Dict[str, Any] = {}
        self.path_condition: List[str] = []

        # 执行历史
        self.instruction_history: List[int] = []
        self.branch_history: List[Tuple[int, str]] = []  # (address, decision)
        self.execution_depth = 0

        # 统计信息
        self.memory_accesses = 0
        self.constraint_checks = 0
        self.solving_time = 0.0

        # 初始化默认寄存器
        self._initialize_default_registers()

        logger.debug(f"创建执行状态: {self.state_id}")

    def _initialize_default_registers(self) -> None:
        """初始化默认寄存器"""
        # x86_64 通用寄存器
        default_registers = [
            "rax",
            "rbx",
            "rcx",
            "rdx",
            "rsi",
            "rdi",
            "rsp",
            "rbp",
            "r8",
            "r9",
            "r10",
            "r11",
            "r12",
            "r13",
            "r14",
            "r15",
            "rip",
            "rflags",
        ]

        for reg_name in default_registers:
            self.registers[reg_name] = RegisterState(
                name=reg_name, value=0, size=64, is_symbolic=False
            )

        # 设置默认栈指针
        self.registers["rsp"].value = 0x7FFF0000
        self.registers["rbp"].value = 0x7FFF0000

    def step(self, next_address: int) -> None:
        """执行一步

        Args:
            next_address: 下一个指令地址
        """
        self.instruction_history.append(self.current_address)
        self.current_address = next_address
        self.execution_depth += 1

        logger.debug(f"状态 {self.state_id} 执行到 0x{next_address:x}")

    def fork(self, branch_address: int, condition: str) -> "ExecutionState":
        """分叉状态

        Args:
            branch_address: 分支地址
            condition: 分支条件

        Returns:
            新的执行状态
        """
        # 创建新状态
        new_state = ExecutionState(
            address=branch_address,
            parent=self,
            state_id=f"{self.state_id}_fork_{len(self.children)}",
        )

        # 复制当前状态
        new_state.registers = copy.deepcopy(self.registers)
        new_state.memory_regions = copy.deepcopy(self.memory_regions)
        new_state.call_stack = copy.deepcopy(self.call_stack)
        new_state.constraints = self.constraints.copy()
        new_state.symbolic_variables = self.symbolic_variables.copy()
        new_state.path_condition = self.path_condition.copy()
        new_state.instruction_history = self.instruction_history.copy()
        new_state.branch_history = self.branch_history.copy()
        new_state.execution_depth = self.execution_depth

        # 添加分支条件
        new_state.path_condition.append(condition)
        new_state.branch_history.append((self.current_address, condition))

        logger.debug(f"状态 {self.state_id} 分叉为 {new_state.state_id}")

        return new_state

    def add_constraint(self, constraint: str) -> None:
        """添加约束

        Args:
            constraint: 约束表达式
        """
        self.constraints.append(constraint)
        self.constraint_checks += 1

        logger.debug(f"状态 {self.state_id} 添加约束: {constraint}")

    def set_register(
        self, register_name: str, value: Union[int, str], is_symbolic: bool = False
    ) -> None:
        """设置寄存器值

        Args:
            register_name: 寄存器名
            value: 寄存器值
            is_symbolic: 是否为符号值
        """
        if register_name not in self.registers:
            self.registers[register_name] = RegisterState(
                name=register_name, value=value, is_symbolic=is_symbolic
            )
        else:
            self.registers[register_name].value = value
            self.registers[register_name].is_symbolic = is_symbolic

        logger.debug(f"状态 {self.state_id} 设置寄存器 {register_name} = {value}")

    def get_register(self, register_name: str) -> Optional[RegisterState]:
        """获取寄存器值

        Args:
            register_name: 寄存器名

        Returns:
            寄存器状态
        """
        return self.registers.get(register_name)

    def write_memory(self, address: int, data: bytes, is_symbolic: bool = False) -> None:
        """写入内存

        Args:
            address: 内存地址
            data: 数据
            is_symbolic: 是否为符号数据
        """
        # 查找对应的内存区域
        region = self._find_memory_region(address)

        if not region:
            # 创建新的内存区域
            region = MemoryRegion(
                start_address=address & ~0xFFF,  # 页对齐
                size=0x1000,  # 4KB页
                content=bytearray(0x1000),
            )
            self.memory_regions.append(region)

        # 写入数据
        offset = address - region.start_address
        if isinstance(region.content, bytearray):
            region.content[offset : offset + len(data)] = data

        if is_symbolic:
            for i, byte in enumerate(data):
                region.symbolic_data[offset + i] = f"sym_byte_{address + i}"

        self.memory_accesses += 1

        logger.debug(f"状态 {self.state_id} 写入内存 0x{address:x}: {data.hex()}")

    def read_memory(self, address: int, size: int) -> Optional[bytes]:
        """读取内存

        Args:
            address: 内存地址
            size: 读取大小

        Returns:
            内存数据
        """
        region = self._find_memory_region(address)

        if not region or not region.content:
            return None

        offset = address - region.start_address
        self.memory_accesses += 1

        logger.debug(f"状态 {self.state_id} 读取内存 0x{address:x}, 大小: {size}")

        return bytes(region.content[offset : offset + size])

    def _find_memory_region(self, address: int) -> Optional[MemoryRegion]:
        """查找包含指定地址的内存区域

        Args:
            address: 内存地址

        Returns:
            内存区域或None
        """
        for region in self.memory_regions:
            if region.start_address <= address < region.start_address + region.size:
                return region
        return None

    def create_symbolic_variable(self, name: str, size: int = 32) -> str:
        """创建符号变量

        Args:
            name: 变量名
            size: 变量大小（位）

        Returns:
            符号变量名
        """
        sym_name = f"{name}_{self.state_id}_{len(self.symbolic_variables)}"
        self.symbolic_variables[sym_name] = {"size": size, "type": "bitvector", "constraints": []}

        logger.debug(f"状态 {self.state_id} 创建符号变量: {sym_name}")

        return sym_name

    def push_call_frame(
        self, function_address: int, return_address: int, arguments: List[Any] = None
    ):
        """推入调用栈帧

        Args:
            function_address: 函数地址
            return_address: 返回地址
            arguments: 参数列表
        """
        frame = StackFrame(
            function_address=function_address,
            return_address=return_address,
            arguments=arguments or [],
        )
        self.call_stack.append(frame)

        logger.debug(f"状态 {self.state_id} 推入栈帧: func=0x{function_address:x}")

    def pop_call_frame(self) -> Optional[StackFrame]:
        """弹出调用栈帧

        Returns:
            弹出的栈帧
        """
        if self.call_stack:
            frame = self.call_stack.pop()
            logger.debug(f"状态 {self.state_id} 弹出栈帧: func=0x{frame.function_address:x}")
            return frame
        return None

    def is_satisfiable(self) -> bool:
        """检查当前路径条件是否可满足

        Returns:
            是否可满足
        """
        # 简化实现：假设路径条件不超过10个时可满足
        return len(self.path_condition) <= 10

    def get_path_constraints(self) -> List[str]:
        """获取路径约束

        Returns:
            路径约束列表
        """
        return self.constraints + self.path_condition

    def calculate_priority(self) -> float:
        """计算状态优先级

        Returns:
            优先级值（越高越优先）
        """
        # 基于多个因素计算优先级
        base_priority = 1.0

        # 执行深度因子（越深优先级越低）
        depth_factor = 1.0 / (1.0 + self.execution_depth * 0.1)

        # 约束数量因子（约束越多优先级越低）
        constraint_factor = 1.0 / (1.0 + len(self.constraints) * 0.05)

        # 内存访问因子
        memory_factor = 1.0 / (1.0 + self.memory_accesses * 0.01)

        return base_priority * depth_factor * constraint_factor * memory_factor

    def clone(self) -> "ExecutionState":
        """克隆当前状态

        Returns:
            克隆的状态
        """
        cloned = ExecutionState(
            address=self.current_address, parent=self.parent, state_id=f"{self.state_id}_clone"
        )

        # 深拷贝所有状态信息
        cloned.registers = copy.deepcopy(self.registers)
        cloned.memory_regions = copy.deepcopy(self.memory_regions)
        cloned.call_stack = copy.deepcopy(self.call_stack)
        cloned.constraints = self.constraints.copy()
        cloned.symbolic_variables = self.symbolic_variables.copy()
        cloned.path_condition = self.path_condition.copy()
        cloned.instruction_history = self.instruction_history.copy()
        cloned.branch_history = self.branch_history.copy()
        cloned.execution_depth = self.execution_depth
        cloned.memory_accesses = self.memory_accesses
        cloned.constraint_checks = self.constraint_checks
        cloned.solving_time = self.solving_time

        return cloned

    def get_coverage(self) -> Set[int]:
        """获取代码覆盖情况

        Returns:
            覆盖的地址集合
        """
        return set(self.instruction_history)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式

        Returns:
            状态字典
        """
        return {
            "state_id": self.state_id,
            "current_address": hex(self.current_address),
            "status": self.status.value,
            "execution_depth": self.execution_depth,
            "constraints_count": len(self.constraints),
            "symbolic_variables_count": len(self.symbolic_variables),
            "memory_regions_count": len(self.memory_regions),
            "call_stack_depth": len(self.call_stack),
            "coverage_size": len(self.instruction_history),
            "memory_accesses": self.memory_accesses,
            "constraint_checks": self.constraint_checks,
            "solving_time": self.solving_time,
        }

    def __str__(self) -> str:
        return f"State({self.state_id}, 0x{self.current_address:x}, {self.status.value})"

    def __repr__(self) -> str:
        return self.__str__()


class StateManager:
    """状态管理器"""

    def __init__(self, max_states: int = 1000) -> None:
        """初始化状态管理器

        Args:
            max_states: 最大状态数量
        """
        self.max_states = max_states
        self.active_states: List[ExecutionState] = []
        self.deadended_states: List[ExecutionState] = []
        self.errored_states: List[ExecutionState] = []
        self.all_states: Dict[str, ExecutionState] = {}

        # 状态统计
        self.total_states_created = 0
        self.total_states_merged = 0
        self.total_forks = 0

        logger.info("状态管理器初始化完成")

    def create_initial_state(self, address: int) -> ExecutionState:
        """创建初始状态

        Args:
            address: 初始地址

        Returns:
            初始执行状态
        """
        state = ExecutionState(address=address, state_id="initial_state")
        self.add_state(state)
        self.total_states_created += 1

        logger.info(f"创建初始状态: 0x{address:x}")

        return state

    def add_state(self, state: ExecutionState) -> None:
        """添加状态

        Args:
            state: 执行状态
        """
        if len(self.active_states) >= self.max_states:
            # 移除优先级最低的状态
            self._remove_lowest_priority_state()

        self.active_states.append(state)
        self.all_states[state.state_id] = state

        logger.debug(f"添加状态: {state.state_id}")

    def remove_state(self, state: ExecutionState) -> None:
        """移除状态

        Args:
            state: 执行状态
        """
        if state in self.active_states:
            self.active_states.remove(state)

        if state.status == ExecutionStateStatus.DEADENDED:
            self.deadended_states.append(state)
        elif state.status == ExecutionStateStatus.ERRORED:
            self.errored_states.append(state)

        logger.debug(f"移除状态: {state.state_id}")

    def fork_state(
        self, state: ExecutionState, branch_address: int, condition: str
    ) -> ExecutionState:
        """分叉状态

        Args:
            state: 原状态
            branch_address: 分支地址
            condition: 分支条件

        Returns:
            新状态
        """
        new_state = state.fork(branch_address, condition)
        self.add_state(new_state)
        self.total_forks += 1

        logger.debug(f"分叉状态: {state.state_id} -> {new_state.state_id}")

        return new_state

    def get_next_state(self, strategy: str = "dfs") -> Optional[ExecutionState]:
        """获取下一个要执行的状态

        Args:
            strategy: 选择策略

        Returns:
            下一个状态
        """
        if not self.active_states:
            return None

        if strategy == "dfs":
            # 深度优先：选择最深的状态
            return max(self.active_states, key=lambda s: s.execution_depth)
        if strategy == "bfs":
            # 广度优先：选择最浅的状态
            return min(self.active_states, key=lambda s: s.execution_depth)
        if strategy == "priority":
            # 优先级：选择优先级最高的状态
            return max(self.active_states, key=lambda s: s.calculate_priority())
        if strategy == "random":
            # 随机选择
            import random

            return random.choice(self.active_states)
        # 默认返回第一个
        return self.active_states[0]

    def merge_similar_states(self, threshold: float = 0.9) -> int:
        """合并相似状态

        Args:
            threshold: 相似度阈值

        Returns:
            合并的状态数量
        """
        merged_count = 0
        states_to_remove = []

        for i, state1 in enumerate(self.active_states):
            for j, state2 in enumerate(self.active_states[i + 1 :], i + 1):
                similarity = self._calculate_state_similarity(state1, state2)

                if similarity >= threshold:
                    # 合并状态
                    merged_state = self._merge_states(state1, state2)
                    states_to_remove.extend([state1, state2])
                    self.add_state(merged_state)
                    merged_count += 1
                    break

        # 移除被合并的状态
        for state in states_to_remove:
            if state in self.active_states:
                self.active_states.remove(state)

        self.total_states_merged += merged_count

        if merged_count > 0:
            logger.info(f"合并了 {merged_count} 对相似状态")

        return merged_count

    def _calculate_state_similarity(self, state1: ExecutionState, state2: ExecutionState) -> float:
        """计算状态相似度

        Args:
            state1: 状态1
            state2: 状态2

        Returns:
            相似度 [0, 1]
        """
        # 简化的相似度计算
        factors = []

        # 地址相似度
        if state1.current_address == state2.current_address:
            factors.append(1.0)
        else:
            factors.append(0.0)

        # 路径长度相似度
        len_diff = abs(len(state1.instruction_history) - len(state2.instruction_history))
        len_similarity = 1.0 / (1.0 + len_diff * 0.1)
        factors.append(len_similarity)

        # 约束数量相似度
        constraint_diff = abs(len(state1.constraints) - len(state2.constraints))
        constraint_similarity = 1.0 / (1.0 + constraint_diff * 0.2)
        factors.append(constraint_similarity)

        return sum(factors) / len(factors)

    def _merge_states(self, state1: ExecutionState, state2: ExecutionState) -> ExecutionState:
        """合并两个状态

        Args:
            state1: 状态1
            state2: 状态2

        Returns:
            合并后的状态
        """
        # 创建新的合并状态
        merged = state1.clone()
        merged.state_id = f"merged_{state1.state_id}_{state2.state_id}"

        # 合并约束
        merged.constraints.extend(state2.constraints)
        merged.path_condition.extend(state2.path_condition)

        # 合并符号变量
        merged.symbolic_variables.update(state2.symbolic_variables)

        # 合并执行历史
        merged.instruction_history.extend(state2.instruction_history)
        merged.branch_history.extend(state2.branch_history)

        return merged

    def _remove_lowest_priority_state(self) -> None:
        """移除优先级最低的状态"""
        if not self.active_states:
            return

        lowest_priority_state = min(self.active_states, key=lambda s: s.calculate_priority())
        lowest_priority_state.status = ExecutionStateStatus.SUSPENDED
        self.remove_state(lowest_priority_state)

        logger.debug(f"移除低优先级状态: {lowest_priority_state.state_id}")

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息

        Returns:
            统计信息字典
        """
        return {
            "active_states": len(self.active_states),
            "deadended_states": len(self.deadended_states),
            "errored_states": len(self.errored_states),
            "total_states": len(self.all_states),
            "total_states_created": self.total_states_created,
            "total_states_merged": self.total_states_merged,
            "total_forks": self.total_forks,
            "max_states": self.max_states,
        }

    def cleanup_finished_states(self) -> None:
        """清理已完成的状态"""
        # 将非活跃状态移到相应列表
        active_states = []

        for state in self.active_states:
            if state.status == ExecutionStateStatus.ACTIVE:
                active_states.append(state)
            elif state.status == ExecutionStateStatus.DEADENDED:
                self.deadended_states.append(state)
            elif state.status == ExecutionStateStatus.ERRORED:
                self.errored_states.append(state)

        self.active_states = active_states

        logger.debug("清理已完成状态")

    def reset(self) -> None:
        """重置状态管理器"""
        self.active_states.clear()
        self.deadended_states.clear()
        self.errored_states.clear()
        self.all_states.clear()

        self.total_states_created = 0
        self.total_states_merged = 0
        self.total_forks = 0

        logger.info("状态管理器已重置")
