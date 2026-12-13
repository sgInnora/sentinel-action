#!/usr/bin/env python3

"""
控制流分析器
===========

分析二进制代码的控制流，构建控制流图(CFG)和调用图。
"""

import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from ..revealer_models import (
    EnhancedAddress,
    EnhancedBasicBlock,
    EnhancedFunction,
    EnhancedInstruction,
)


logger = logging.getLogger(__name__)


class BlockType(Enum):
    """基本块类型"""

    ENTRY = "entry"  # 函数入口
    EXIT = "exit"  # 函数出口
    NORMAL = "normal"  # 普通块
    CALL = "call"  # 包含调用
    CONDITIONAL = "conditional"  # 条件分支
    SWITCH = "switch"  # switch语句
    LOOP_HEAD = "loop_head"  # 循环头
    LOOP_BODY = "loop_body"  # 循环体
    EXCEPTION = "exception"  # 异常处理


@dataclass
class Edge:
    """控制流边"""

    source: int  # 源地址
    target: int  # 目标地址
    type: str  # 边类型: fall-through, jump, call, return
    condition: Optional[str] = None  # 条件（对于条件跳转）


@dataclass
class ControlFlowGraph:
    """控制流图"""

    function_address: int
    basic_blocks: Dict[int, EnhancedBasicBlock] = field(default_factory=dict)
    edges: List[Edge] = field(default_factory=list)
    entry_points: Set[int] = field(default_factory=set)
    exit_points: Set[int] = field(default_factory=set)

    def add_edge(self, source: int, target: int, edge_type: str, condition: str = None) -> None:
        """添加边"""
        edge = Edge(source, target, edge_type, condition)
        self.edges.append(edge)

        # 更新基本块的前驱后继
        if source in self.basic_blocks and target in self.basic_blocks:
            source_block = self.basic_blocks[source]
            target_block = self.basic_blocks[target]

            if target_block not in source_block.successors:
                source_block.successors.append(target_block)
            if source_block not in target_block.predecessors:
                target_block.predecessors.append(source_block)

    def get_dominators(self) -> Dict[int, Set[int]]:
        """计算支配节点

        Returns:
            每个节点的支配节点集合
        """
        # 初始化
        dominators = {}
        all_nodes = set(self.basic_blocks.keys())

        # 入口节点只被自己支配
        for entry in self.entry_points:
            dominators[entry] = {entry}

        # 其他节点初始被所有节点支配
        for node in all_nodes - self.entry_points:
            dominators[node] = all_nodes.copy()

        # 迭代计算不动点
        changed = True
        while changed:
            changed = False

            for node in all_nodes - self.entry_points:
                block = self.basic_blocks[node]

                # 计算所有前驱的支配节点的交集
                new_dom = all_nodes.copy()
                for pred in block.predecessors:
                    if pred.address.value in dominators:
                        new_dom &= dominators[pred.address.value]

                # 加上自己
                new_dom.add(node)

                # 检查是否改变
                if dominators[node] != new_dom:
                    dominators[node] = new_dom
                    changed = True

        return dominators

    def find_loops(self) -> List[Dict[str, Any]]:
        """查找循环

        Returns:
            循环信息列表
        """
        loops = []
        dominators = self.get_dominators()

        # 查找回边（target支配source的边）
        for edge in self.edges:
            if edge.target in dominators.get(edge.source, set()):
                # 找到回边，edge.target是循环头
                loop_head = edge.target
                loop_tail = edge.source

                # 收集循环体中的所有节点
                loop_body = {loop_head}
                queue = deque([loop_tail])

                while queue:
                    node = queue.popleft()
                    if node not in loop_body:
                        loop_body.add(node)
                        block = self.basic_blocks[node]
                        for pred in block.predecessors:
                            if pred.address.value != loop_head:
                                queue.append(pred.address.value)

                loops.append(
                    {"head": loop_head, "tail": loop_tail, "body": loop_body, "back_edge": edge}
                )

        return loops


class ControlFlowAnalyzer:
    """控制流分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logging.getLogger(self.__class__.__name__)

    def build_cfg(
        self, instructions: Dict[int, EnhancedInstruction], function_address: int
    ) -> ControlFlowGraph:
        """构建控制流图

        Args:
            instructions: 指令字典（地址->指令）
            function_address: 函数地址

        Returns:
            控制流图
        """
        cfg = ControlFlowGraph(function_address)

        # 1. 识别基本块边界
        block_starts = self._find_block_starts(instructions)

        # 2. 构建基本块
        basic_blocks = self._build_basic_blocks(instructions, block_starts)
        cfg.basic_blocks = {bb.address.value: bb for bb in basic_blocks}

        # 3. 添加控制流边
        self._add_control_flow_edges(cfg, instructions)

        # 4. 识别入口和出口
        cfg.entry_points = {function_address}
        cfg.exit_points = self._find_exit_points(cfg)

        # 5. 分析块类型
        self._analyze_block_types(cfg)

        # 6. 检测循环
        loops = cfg.find_loops()
        for loop in loops:
            # 标记循环头和循环体
            head_block = cfg.basic_blocks[loop["head"]]
            head_block.type = BlockType.LOOP_HEAD.value

            for addr in loop["body"]:
                if addr != loop["head"]:
                    block = cfg.basic_blocks[addr]
                    block.type = BlockType.LOOP_BODY.value
                    block.loop_depth += 1

        return cfg

    def _find_block_starts(self, instructions: Dict[int, EnhancedInstruction]) -> Set[int]:
        """查找基本块的起始地址

        基本块起始于：
        1. 函数入口
        2. 跳转目标
        3. 条件跳转的下一条指令
        """
        block_starts = set()

        # 添加第一条指令
        if instructions:
            block_starts.add(min(instructions.keys()))

        # 遍历所有指令
        sorted_addrs = sorted(instructions.keys())

        for i, addr in enumerate(sorted_addrs):
            inst = instructions[addr]

            if inst.is_jump or inst.is_call:
                # 跳转/调用的目标是基本块开始
                target = self._extract_target(inst)
                if target and target in instructions:
                    block_starts.add(target)

                # 条件跳转的下一条指令也是基本块开始
                if inst.is_conditional and i + 1 < len(sorted_addrs):
                    next_addr = sorted_addrs[i + 1]
                    block_starts.add(next_addr)

            elif inst.is_ret:
                # 返回指令的下一条是基本块开始（如果存在）
                if i + 1 < len(sorted_addrs):
                    next_addr = sorted_addrs[i + 1]
                    block_starts.add(next_addr)

        return block_starts

    def _build_basic_blocks(
        self, instructions: Dict[int, EnhancedInstruction], block_starts: Set[int]
    ) -> List[EnhancedBasicBlock]:
        """构建基本块

        Args:
            instructions: 指令字典
            block_starts: 基本块起始地址集合

        Returns:
            基本块列表
        """
        basic_blocks = []
        sorted_addrs = sorted(instructions.keys())
        sorted_starts = sorted(block_starts)

        for i, start_addr in enumerate(sorted_starts):
            # 确定基本块的结束地址
            if i + 1 < len(sorted_starts):
                end_addr = sorted_starts[i + 1]
            else:
                end_addr = sorted_addrs[-1] + instructions[sorted_addrs[-1]].size

            # 收集基本块中的指令
            block_instructions = []
            for addr in sorted_addrs:
                if start_addr <= addr < end_addr:
                    block_instructions.append(instructions[addr])

            if block_instructions:
                block = EnhancedBasicBlock(
                    address=EnhancedAddress(value=start_addr), instructions=block_instructions
                )
                basic_blocks.append(block)

        return basic_blocks

    def _add_control_flow_edges(
        self, cfg: ControlFlowGraph, instructions: Dict[int, EnhancedInstruction]
    ):
        """添加控制流边"""
        for block_addr, block in cfg.basic_blocks.items():
            if not block.instructions:
                continue

            last_inst = block.terminator
            if not last_inst:
                continue

            if last_inst.is_jump:
                # 跳转指令
                target = self._extract_target(last_inst)
                if target and target in cfg.basic_blocks:
                    if last_inst.is_conditional:
                        # 条件跳转：添加两条边
                        cfg.add_edge(block_addr, target, "jump", "taken")

                        # Fall-through边
                        next_addr = last_inst.address.value + last_inst.size
                        next_block = self._find_block_at(cfg, next_addr)
                        if next_block:
                            cfg.add_edge(
                                block_addr, next_block.address.value, "fall-through", "not-taken"
                            )
                    else:
                        # 无条件跳转
                        cfg.add_edge(block_addr, target, "jump")

            elif last_inst.is_call:
                # 调用指令：添加到下一个块的边
                next_addr = last_inst.address.value + last_inst.size
                next_block = self._find_block_at(cfg, next_addr)
                if next_block:
                    cfg.add_edge(block_addr, next_block.address.value, "fall-through")

            elif not last_inst.is_ret:
                # 普通指令：fall-through到下一个块
                next_addr = last_inst.address.value + last_inst.size
                next_block = self._find_block_at(cfg, next_addr)
                if next_block:
                    cfg.add_edge(block_addr, next_block.address.value, "fall-through")

    def _find_exit_points(self, cfg: ControlFlowGraph) -> Set[int]:
        """查找函数出口点"""
        exit_points = set()

        for addr, block in cfg.basic_blocks.items():
            if block.terminator and block.terminator.is_ret:
                exit_points.add(addr)
            elif not block.successors:
                # 没有后继的块也是出口
                exit_points.add(addr)

        return exit_points

    def _analyze_block_types(self, cfg: ControlFlowGraph) -> None:
        """分析基本块类型"""
        for addr, block in cfg.basic_blocks.items():
            # 入口块
            if addr in cfg.entry_points:
                block.type = BlockType.ENTRY.value

            # 出口块
            elif addr in cfg.exit_points:
                block.type = BlockType.EXIT.value

            # 调用块
            elif any(inst.is_call for inst in block.instructions):
                block.type = BlockType.CALL.value

            # 条件分支块
            elif block.terminator and block.terminator.is_conditional:
                block.type = BlockType.CONDITIONAL.value

            # 默认为普通块
            else:
                block.type = BlockType.NORMAL.value

    def _extract_target(self, inst: EnhancedInstruction) -> Optional[int]:
        """从指令中提取目标地址"""
        # 简单实现：假设操作数是十六进制地址
        if inst.operands and inst.operands.startswith("0x"):
            try:
                return int(inst.operands.split()[0], 16)
            except ValueError:
                pass
        return None

    def _find_block_at(self, cfg: ControlFlowGraph, address: int) -> Optional[EnhancedBasicBlock]:
        """查找包含指定地址的基本块"""
        for block in cfg.basic_blocks.values():
            if block.contains_address(EnhancedAddress(value=address)):
                return block
        return None

    def build_call_graph(self, functions: Dict[int, EnhancedFunction]) -> Dict[str, Any]:
        """构建调用图

        Args:
            functions: 函数字典

        Returns:
            调用图信息
        """
        call_graph = {
            "nodes": {},  # 函数节点
            "edges": [],  # 调用边
            "stats": {},  # 统计信息
        }

        # 添加函数节点
        for addr, func in functions.items():
            call_graph["nodes"][addr] = {
                "name": func.name,
                "address": addr,
                "size": func.size,
                "instruction_count": func.instruction_count,
                "is_leaf": True,  # 初始假设是叶子函数
                "callers": [],
                "callees": [],
            }

        # 分析调用关系
        for addr, func in functions.items():
            callees = func.get_callees()

            for callee_addr, callee_name in callees.items():
                # 更新调用图
                if callee_addr.value in call_graph["nodes"]:
                    # 内部调用
                    call_graph["edges"].append(
                        {"source": addr, "target": callee_addr.value, "type": "internal"}
                    )

                    # 更新节点信息
                    call_graph["nodes"][addr]["callees"].append(callee_addr.value)
                    call_graph["nodes"][callee_addr.value]["callers"].append(addr)
                    call_graph["nodes"][addr]["is_leaf"] = False
                else:
                    # 外部调用
                    call_graph["edges"].append(
                        {
                            "source": addr,
                            "target": callee_addr.value,
                            "type": "external",
                            "name": callee_name,
                        }
                    )
                    call_graph["nodes"][addr]["is_leaf"] = False

        # 计算统计信息
        call_graph["stats"] = {
            "total_functions": len(call_graph["nodes"]),
            "leaf_functions": sum(1 for n in call_graph["nodes"].values() if n["is_leaf"]),
            "total_calls": len(call_graph["edges"]),
            "internal_calls": sum(1 for e in call_graph["edges"] if e["type"] == "internal"),
            "external_calls": sum(1 for e in call_graph["edges"] if e["type"] == "external"),
        }

        return call_graph
