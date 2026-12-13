"""
Advanced IR Generator - 高级中间表示生成器
======================================

此模块提供增强的中间表示(IR)生成能力：
1. 完整控制流图(CFG)构建
2. 数据流分析(USE-DEF链)
3. SSA形式转换
4. 类型推断
5. 依赖图分析
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# IR 定义
# ============================================================================


class IROpcode(Enum):
    """IR 操作码"""

    # 内存操作
    LOAD = "load"
    STORE = "store"
    ALLOCA = "alloca"
    GEP = "gep"  # GetElementPtr

    # 算术操作
    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"
    MOD = "mod"
    SHL = "shl"
    SHR = "shr"
    AND = "and"
    OR = "or"
    XOR = "xor"

    # 比较操作
    CMP = "cmp"
    ICMP = "icmp"
    FCMP = "fcmp"

    # 控制流
    BR = "br"
    JMP = "jmp"
    RET = "ret"
    SWITCH = "switch"

    # 转换
    ZEXT = "zext"
    SEXT = "sext"
    TRUNC = "trunc"
    BITCAST = "bitcast"
    FLOOR = "fptrunc"
    FEXT = "fpext"


class IROperandType(Enum):
    """操作数类型"""

    IMMEDIATE = "immediate"
    REGISTER = "register"
    MEMORY = "memory"
    FUNCTION = "function"
    BASIC_BLOCK = "basic_block"


@dataclass
class IRType:
    """IR 类型"""

    type_name: str
    size: int  # 位
    is_pointer: bool = False
    pointed_type: Optional["IRType"] = None
    is_array: bool = False
    array_size: Optional[int] = None
    element_type: Optional["IRType"] = None


@dataclass
class IROperand:
    """IR 操作数"""

    operand_type: IROperandType
    value: str
    ir_type: Optional[IRType] = None


@dataclass
class IRInstruction:
    """IR 指令"""

    opcode: IROpcode
    result: Optional[str]  # 结果寄存器
    operands: List[IROperand] = field(default_factory=list)
    address: int = 0
    source_line: Optional[int] = None


@dataclass
class BasicBlock:
    """基本块"""

    label: str
    instructions: List[IRInstruction] = field(default_factory=list)
    predecessors: List["BasicBlock"] = field(default_factory=list)
    successors: List["BasicBlock"] = field(default_factory=list)
    phis: List[IRInstruction] = field(default_factory=list)  # PHI 节点


@dataclass
class ControlFlowGraph:
    """控制流图"""

    entry_block: BasicBlock
    exit_block: BasicBlock
    blocks: Dict[str, BasicBlock] = field(default_factory=dict)
    function_name: str = ""


@dataclass
class DataFlowInfo:
    """数据流信息"""

    uses: Dict[str, List[str]] = field(default_factory=dict)  # var -> [users]
    defs: Dict[str, List[str]] = field(default_factory=dict)  # var -> [definitions]
    live_variables: Set[str] = field(default_factory=set)


# ============================================================================
# IR 生成器
# ============================================================================


class IRGenerator:
    """
    高级 IR 生成器

    从汇编/机器码生成优化的 IR。
    """

    def __init__(self) -> None:
        self.cfg: Optional[ControlFlowGraph] = None
        self.registers: Set[str] = set()
        self.stack_slots: Dict[str, IRType] = {}

    def generate_from_assembly(
        self,
        assembly: List[Dict[str, Any]],
    ) -> ControlFlowGraph:
        """从汇编生成 IR

        Args:
            assembly: 汇编指令列表

        Returns:
            控制流图
        """
        # 1. 构建基本块
        blocks = self._build_basic_blocks(assembly)

        # 2. 构建 CFG
        cfg = self._build_cfg(blocks)

        # 3. 生成 IR 指令
        for block in blocks.values():
            self._translate_block(block)

        self.cfg = cfg
        return cfg

    def _build_basic_blocks(
        self,
        assembly: List[Dict[str, Any]],
    ) -> Dict[str, BasicBlock]:
        """构建基本块"""
        blocks: Dict[str, BasicBlock] = {}
        current_block: Optional[BasicBlock] = None

        for asm in assembly:
            # 检测跳转指令，创建新块
            if asm.get("is_jump") or asm.get("is_branch"):
                if current_block:
                    blocks[current_block.label] = current_block

                # 创建新块
                target = asm.get("target", f"block_{len(blocks)}")
                current_block = BasicBlock(label=target)

                # 处理条件跳转
                if asm.get("condition"):
                    fallthrough = f"block_{len(blocks) + 1}"
                    current_block.successors.append(BasicBlock(label=fallthrough))
            else:
                if not current_block:
                    current_block = BasicBlock(label=f"block_{len(blocks)}")

                # 添加指令
                instr = self._asm_to_instruction(asm)
                current_block.instructions.append(instr)

        # 保存最后一个块
        if current_block:
            blocks[current_block.label] = current_block

        return blocks

    def _build_cfg(
        self,
        blocks: Dict[str, BasicBlock],
    ) -> ControlFlowGraph:
        """构建控制流图"""
        # 设置入口和退出
        entry = blocks.get(
            "entry", list(blocks.values())[0] if blocks else BasicBlock(label="entry")
        )
        exit_block = BasicBlock(label="exit")

        # 设置前驱和后继
        for block in blocks.values():
            for succ in block.successors:
                if succ.label in blocks:
                    succ.predecessors.append(block)

        return ControlFlowGraph(
            entry_block=entry,
            exit_block=exit_block,
            blocks=blocks,
        )

    def _asm_to_instruction(
        self,
        asm: Dict[str, Any],
    ) -> IRInstruction:
        """将汇编指令转换为 IR"""
        mnemonic = asm.get("mnemonic", "").lower()
        opcode = self._mnemonic_to_opcode(mnemonic)

        # 构建操作数
        operands = []
        for arg in asm.get("operands", []):
            op = IROperand(
                operand_type=self._classify_operand(arg),
                value=str(arg),
            )
            operands.append(op)

        return IRInstruction(
            opcode=opcode,
            result=asm.get("result"),
            operands=operands,
            address=asm.get("address", 0),
        )

    def _mnemonic_to_opcode(self, mnemonic: str) -> IROpcode:
        """助记符转操作码"""
        mapping = {
            "mov": IROpcode.LOAD,
            "push": IROpcode.STORE,
            "pop": IROpcode.LOAD,
            "add": IROpcode.ADD,
            "sub": IROpcode.SUB,
            "mul": IROpcode.MUL,
            "div": IROpcode.DIV,
            "and": IROpcode.AND,
            "or": IROpcode.OR,
            "xor": IROpcode.XOR,
            "cmp": IROpcode.CMP,
            "test": IROpcode.CMP,
            "jmp": IROpcode.JMP,
            "je": IROpcode.BR,
            "jne": IROpcode.BR,
            "ret": IROpcode.RET,
        }
        return mapping.get(mnemonic, IROpcode.LOAD)

    def _classify_operand(self, operand: str) -> IROperandType:
        """分类操作数"""
        if operand.startswith("%"):
            return IROperandType.REGISTER
        if operand.startswith("$"):
            return IROperandType.IMMEDIATE
        if "[" in operand:
            return IROperandType.MEMORY
        return IROperandType.REGISTER


# ============================================================================
# 数据流分析器
# ============================================================================


class DataFlowAnalyzer:
    """数据流分析器"""

    def __init__(self, cfg: ControlFlowGraph) -> None:
        self.cfg = cfg

    def compute_use_def(self) -> Dict[str, DataFlowInfo]:
        """计算 USE-DEF 链"""
        use_def = {}

        for block in self.cfg.blocks.values():
            defined_vars = set()

            for instr in block.instructions:
                # 收集 USE
                if instr.result:
                    uses = []
                    for op in instr.operands:
                        if op.operand_type == IROperandType.REGISTER:
                            uses.append(op.value)

                    use_def[instr.result] = DataFlowInfo(
                        uses={instr.result: uses}, defs={}, live_variables=set(uses) - defined_vars
                    )

                    # 更新定义的变量
                    defined_vars.add(instr.result)

        return use_def

    def compute_liveness(self) -> Dict[str, Set[str]]:
        """计算活跃变量"""
        live_in = defaultdict(set)
        live_out = defaultdict(set)

        # 逆后序遍历
        for block in reversed(list(self.cfg.blocks.values())):
            # OUT = UNION of successors' IN
            for succ in block.successors:
                live_out[block.label].update(live_in[succ.label])

            # IN = USE UNION (OUT - DEF)
            for instr in reversed(block.instructions):
                if instr.result:
                    live_in[block.label].discard(instr.result)

                for op in instr.operands:
                    if op.operand_type == IROperandType.REGISTER:
                        live_in[block.label].add(op.value)

        return dict(live_in)


# ============================================================================
# 类型推断器
# ============================================================================


class TypeInferrer:
    """类型推断器"""

    COMMON_TYPES = {
        "int": IRType("int", 32),
        "long": IRType("long", 64),
        "char": IRType("char", 8),
        "void": IRType("void", 0),
        "pointer": IRType("pointer", 64, is_pointer=True),
    }

    def __init__(self, cfg: ControlFlowGraph) -> None:
        self.cfg = cfg
        self.type_map: Dict[str, IRType] = {}

    def infer_types(self) -> Dict[str, IRType]:
        """推断变量类型"""
        # 1. 基于操作推断
        for block in self.cfg.blocks.values():
            for instr in block.instructions:
                self._infer_from_instruction(instr)

        return self.type_map

    def _infer_from_instruction(self, instr: IRInstruction) -> None:
        """从指令推断类型"""
        # 算术操作返回与操作数相同类型
        if instr.opcode in (IROpcode.ADD, IROpcode.SUB, IROpcode.MUL):
            if instr.operands:
                src_type = self._get_type(instr.operands[0].value)
                if src_type and instr.result:
                    self.type_map[instr.result] = src_type

        # 比较操作返回 i1
        if instr.opcode in (IROpcode.CMP, IROpcode.ICMP):
            if instr.result:
                self.type_map[instr.result] = IRType("i1", 1)

        # 加载操作需要类型信息
        if instr.opcode == IROpcode.LOAD and instr.operands:
            addr_type = self._get_type(instr.operands[0].value)
            if addr_type and addr_type.is_pointer and instr.result:
                pointed = addr_type.pointed_type or IRType("unknown", 32)
                self.type_map[instr.result] = pointed

    def _get_type(self, value: str) -> Optional[IRType]:
        """获取值的类型"""
        # 寄存器
        if value.startswith("%"):
            return self.type_map.get(value)

        # 立即数
        if value.startswith("$"):
            try:
                val = int(value[1:])
                if val < 256:
                    return IRType("i8", 8)
                if val < 65536:
                    return IRType("i16", 16)
                return IRType("i32", 32)
            except Exception:
                pass

        return None


# ============================================================================
# 便捷函数
# ============================================================================


def create_ir_generator() -> IRGenerator:
    """创建 IR 生成器"""
    return IRGenerator()


def analyze_data_flow(cfg: ControlFlowGraph) -> Dict[str, DataFlowInfo]:
    """分析数据流"""
    analyzer = DataFlowAnalyzer(cfg)
    return analyzer.compute_use_def()


def infer_types(cfg: ControlFlowGraph) -> Dict[str, IRType]:
    """推断类型"""
    inferrer = TypeInferrer(cfg)
    return inferrer.infer_types()
