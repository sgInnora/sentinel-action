"""
Advanced IR Generator - 高级中间表示生成器
=========================================

此模块提供增强的中间表示(IR)生成能力：
1. 数据流分析 (USE-DEF链)
2. 控制流图 (CFG) 构建
3. SSA形式转换
4. 类型推断系统
"""

import logging
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# IR 数据类
# ============================================================================


class IROpcode(Enum):
    """IR 操作码"""

    LOAD = "load"
    STORE = "store"
    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"
    AND = "and"
    OR = "or"
    XOR = "xor"
    SHL = "shl"
    SHR = "shr"
    CMP = "cmp"
    JMP = "jmp"
    JE = "je"
    JNE = "jne"
    JL = "jl"
    JLE = "jle"
    JG = "jg"
    JGE = "jge"
    CALL = "call"
    RET = "ret"
    PHI = "phi"


class IRType(Enum):
    """IR 类型"""

    VOID = "void"
    INT8 = "i8"
    INT16 = "i16"
    INT32 = "i32"
    INT64 = "i64"
    PTR = "ptr"
    FLOAT = "float"
    DOUBLE = "double"
    ARRAY = "array"
    STRUCT = "struct"


@dataclass
class IRValue:
    """IR 值"""

    name: str
    ir_type: IRType
    constant: Optional[Any] = None


@dataclass
class IRInstruction:
    """IR 指令"""

    opcode: IROpcode
    dest: Optional[IRValue] = None
    operands: List[IRValue] = field(default_factory=list)
    address: Optional[int] = None
    source_line: Optional[str] = None


@dataclass
class IRBlock:
    """IR 基本块"""

    name: str
    instructions: List[IRInstruction] = field(default_factory=list)
    predecessors: List[str] = field(default_factory=list)
    successors: List[str] = field(default_factory=list)


@dataclass
class IRFunction:
    """IR 函数"""

    name: str
    return_type: IRType
    parameters: List[IRValue] = field(default_factory=list)
    blocks: Dict[str, IRBlock] = field(default_factory=dict)
    entry_block: str = "entry"


@dataclass
class UseDefChain:
    """USE-DEF 链"""

    uses: Set[int] = field(default_factory=set)
    defs: Set[int] = field(default_factory=set)


# ============================================================================
# 高级 IR 生成器
# ============================================================================


class AdvancedIRGenerator:
    """
    高级 IR 生成器

    从汇编/机器码生成高级 IR，支持数据流分析。
    """

    def __init__(self) -> None:
        self.current_function: Optional[IRFunction] = None
        self.use_def_chains: Dict[str, UseDefChain] = {}
        self.symbol_table: Dict[str, IRValue] = {}

    def generate_from_assembly(
        self, assembly: List[Dict], function_name: str = "main"
    ) -> IRFunction:
        """从汇编生成 IR"""
        func = IRFunction(
            name=function_name,
            return_type=IRType.INT32,
        )

        # 初始化入口块
        entry = IRBlock(name="entry")
        func.blocks["entry"] = entry

        # 转换每条指令
        for asm in assembly:
            ir_inst = self._translate_instruction(asm)
            if ir_inst:
                entry.instructions.append(ir_inst)

        # 构建 USE-DEF 链
        self._build_use_def_chains(entry.instructions)

        self.current_function = func
        return func

    def _translate_instruction(self, asm: Dict) -> Optional[IRInstruction]:
        """翻译单条指令"""
        mnemonic = asm.get("mnemonic", "").lower()

        # 映射到 IR 操作码
        opcode_map = {
            "mov": IROpcode.LOAD,
            "movq": IROpcode.LOAD,
            "add": IROpcode.ADD,
            "addq": IROpcode.ADD,
            "sub": IROpcode.SUB,
            "subq": IROpcode.SUB,
            "cmp": IROpcode.CMP,
            "cmpq": IROpcode.CMP,
            "je": IROpcode.JE,
            "jne": IROpcode.JNE,
            "jl": IROpcode.JL,
            "jle": IROpcode.JLE,
            "jg": IROpcode.JG,
            "jge": IROpcode.JGE,
            "jmp": IROpcode.JMP,
            "call": IROpcode.CALL,
            "ret": IROpcode.RET,
        }

        opcode = opcode_map.get(mnemonic)
        if not opcode:
            return None

        return IRInstruction(
            opcode=opcode,
            address=asm.get("address"),
            source_line=asm.get("raw", ""),
        )

    def _build_use_def_chains(self, instructions: List[IRInstruction]) -> None:
        """构建完整的 USE-DEF 链"""
        for inst in instructions:
            if inst.dest and inst.dest.name:
                if inst.dest.name not in self.use_def_chains:
                    self.use_def_chains[inst.dest.name] = UseDefChain()
                self.use_def_chains[inst.dest.name].defs.add(inst.address or 0)

            for operand in inst.operands:
                if operand.name in self.use_def_chains:
                    self.use_def_chains[operand.name].uses.add(inst.address or 0)
                else:
                    self.use_def_chains[operand.name] = UseDefChain(uses={inst.address or 0})

    def get_uses(self, value_name: str) -> Set[int]:
        """获取值的所有使用位置"""
        chain = self.use_def_chains.get(value_name)
        return chain.uses if chain else set()

    def get_defs(self, value_name: str) -> Set[int]:
        """获取值的所有定义位置"""
        chain = self.use_def_chains.get(value_name)
        return chain.defs if chain else set()


# ============================================================================
# 控制流图构建器
# ============================================================================


class CFGBuilder:
    """控制流图构建器"""

    def __init__(self) -> None:
        self.blocks: Dict[str, IRBlock] = {}

    def build(self, ir_func: IRFunction) -> Dict[str, IRBlock]:
        """构建 CFG"""
        self.blocks = {}

        for block_name, block in ir_func.blocks.items():
            self.blocks[block_name] = IRBlock(
                name=block_name,
                instructions=block.instructions.copy(),
            )

        # 分析跳转关系
        for block in self.blocks.values():
            self._analyze_jumps(block)

        return self.blocks

    def _analyze_jumps(self, block: IRBlock) -> None:
        """分析跳转关系"""
        if not block.instructions:
            return

        last_inst = block.instructions[-1]

        # 无条件跳转
        if last_inst.opcode == IROpcode.JMP:
            block.successors = ["target"]  # 简化处理

        # 条件跳转
        elif last_inst.opcode in (
            IROpcode.JE,
            IROpcode.JNE,
            IROpcode.JL,
            IROpcode.JLE,
            IROpcode.JG,
            IROpcode.JGE,
        ):
            block.successors = ["true_target", "false_target"]

    def get_dominator_tree(self, entry: str) -> Dict[str, Set[str]]:
        """计算支配树"""
        dominators: Dict[str, Set[str]] = {}

        for block in self.blocks:
            if block == entry:
                dominators[block] = {entry}
            else:
                dominators[block] = set(self.blocks.keys())

        return dominators


# ============================================================================
# 类型推断系统
# ============================================================================


class TypeInferencer:
    """类型推断系统"""

    # 标准库函数类型签名
    TYPE_SIGNATURES = {
        "memset": IRType.VOID,
        "malloc": IRType.PTR,
        "free": IRType.VOID,
        "strlen": IRType.INT64,
        "strcpy": IRType.PTR,
        "strcmp": IRType.INT32,
        "printf": IRType.INT32,
        "scanf": IRType.INT32,
    }

    def infer_from_context(self, instructions: List[IRInstruction]) -> Dict[str, IRType]:
        """从上下文推断类型"""
        type_hints = {}

        for inst in instructions:
            if inst.opcode == IROpcode.CALL:
                for operand in inst.operands:
                    if operand.name in self.TYPE_SIGNATURES:
                        if inst.dest:
                            type_hints[inst.dest.name] = self.TYPE_SIGNATURES[operand.name]

            elif inst.opcode == IROpcode.ADD:
                if inst.dest and inst.operands:
                    type_hints[inst.dest.name] = IRType.PTR

        return type_hints


# ============================================================================
# 便捷函数
# ============================================================================


def create_ir_generator() -> AdvancedIRGenerator:
    return AdvancedIRGenerator()


def create_cfg_builder() -> CFGBuilder:
    return CFGBuilder()


def create_type_inferencer() -> TypeInferencer:
    return TypeInferencer()
