#!/usr/bin/env python3

"""
原生反编译引擎
=============

将汇编代码转换为高级语言表示。
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..revealer_models import (
    EnhancedAddress,
    EnhancedBasicBlock,
    EnhancedFunction,
    EnhancedInstruction,
)
from .architecture import Architecture, ArchitectureSpec
from .control_flow import ControlFlowAnalyzer, ControlFlowGraph


logger = logging.getLogger(__name__)


class ExpressionType(Enum):
    """表达式类型"""

    CONSTANT = "constant"
    REGISTER = "register"
    MEMORY = "memory"
    BINARY_OP = "binary_op"
    UNARY_OP = "unary_op"
    CALL = "call"
    PHI = "phi"
    CAST = "cast"


class StatementType(Enum):
    """语句类型"""

    ASSIGNMENT = "assignment"
    CALL = "call"
    RETURN = "return"
    BRANCH = "branch"
    JUMP = "jump"
    NOP = "nop"


@dataclass
class Expression:
    """表达式"""

    type: ExpressionType
    value: Any = None
    operator: Optional[str] = None
    operands: List["Expression"] = field(default_factory=list)
    size: int = 0  # 大小（位）

    def __str__(self) -> str:
        if self.type == ExpressionType.CONSTANT:
            if isinstance(self.value, int):
                return f"0x{self.value:x}" if self.value >= 16 else str(self.value)
            return str(self.value)

        if self.type == ExpressionType.REGISTER:
            return str(self.value)

        if self.type == ExpressionType.MEMORY:
            if self.operands:
                return f"*({self.operands[0]})"
            return "*(?)"

        if self.type == ExpressionType.BINARY_OP:
            if len(self.operands) >= 2:
                return f"({self.operands[0]} {self.operator} {self.operands[1]})"
            return f"({self.operator} ?)"

        if self.type == ExpressionType.UNARY_OP:
            if self.operands:
                return f"{self.operator}({self.operands[0]})"
            return f"{self.operator}(?)"

        if self.type == ExpressionType.CALL:
            args = ", ".join(str(op) for op in self.operands)
            return f"{self.value}({args})"

        if self.type == ExpressionType.CAST:
            if self.operands:
                return f"({self.value}){self.operands[0]}"
            return f"({self.value})?)"

        return f"{self.type.value}(?)"


@dataclass
class Statement:
    """语句"""

    type: StatementType
    address: int
    destination: Optional[Expression] = None
    source: Optional[Expression] = None
    condition: Optional[Expression] = None
    targets: List[int] = field(default_factory=list)

    def to_c_code(self) -> str:
        """转换为C代码"""
        if self.type == StatementType.ASSIGNMENT:
            return f"{self.destination} = {self.source};"

        if self.type == StatementType.CALL:
            return f"{self.source};"

        if self.type == StatementType.RETURN:
            if self.source:
                return f"return {self.source};"
            return "return;"

        if self.type == StatementType.BRANCH:
            if len(self.targets) >= 2:
                return f"if ({self.condition}) goto L_{self.targets[0]:x}; else goto L_{self.targets[1]:x};"
            return f"if ({self.condition}) goto L_{self.targets[0]:x};"

        if self.type == StatementType.JUMP:
            if self.targets:
                return f"goto L_{self.targets[0]:x};"
            return "goto ?;"

        return "/* nop */"


@dataclass
class Variable:
    """变量"""

    name: str
    type: str
    size: int  # 字节
    is_parameter: bool = False
    is_local: bool = False
    is_global: bool = False
    offset: Optional[int] = None  # 栈偏移（对于局部变量）
    address: Optional[int] = None  # 地址（对于全局变量）


@dataclass
class DecompiledFunction:
    """反编译后的函数"""

    name: str
    address: int
    return_type: str = "int"
    parameters: List[Variable] = field(default_factory=list)
    local_variables: List[Variable] = field(default_factory=list)
    statements: List[Statement] = field(default_factory=list)

    def to_c_code(self) -> str:
        """生成C代码"""
        # 函数签名
        params = ", ".join(f"{p.type} {p.name}" for p in self.parameters)
        if not params:
            params = "void"

        code = f"{self.return_type} {self.name}({params})\n{{\n"

        # 局部变量声明
        for var in self.local_variables:
            code += f"    {var.type} {var.name};\n"

        if self.local_variables:
            code += "\n"

        # 语句
        for stmt in self.statements:
            # 添加标签（如果是跳转目标）
            if any(
                stmt.address in s.targets
                for s in self.statements
                if s.type in [StatementType.BRANCH, StatementType.JUMP]
            ):
                code += f"\nL_{stmt.address:x}:\n"

            code += f"    {stmt.to_c_code()}\n"

        code += "}\n"
        return code


class NativeDecompiler:
    """原生反编译器"""

    def __init__(self, arch_spec: ArchitectureSpec) -> None:
        """初始化反编译器

        Args:
            arch_spec: 架构规范
        """
        self.arch_spec = arch_spec
        self.cf_analyzer = ControlFlowAnalyzer()

        # 寄存器分配映射
        self.register_vars = {}
        self.stack_vars = {}
        self.var_counter = 0

    def decompile_function(
        self, function: EnhancedFunction, instructions: Dict[int, EnhancedInstruction]
    ) -> DecompiledFunction:
        """反编译函数

        Args:
            function: 函数对象
            instructions: 函数内的所有指令

        Returns:
            反编译后的函数
        """
        # 构建控制流图
        cfg = self.cf_analyzer.build_cfg(instructions, function.address.value)

        # 初始化反编译结果
        decompiled = DecompiledFunction(name=function.name, address=function.address.value)

        # 分析函数签名
        self._analyze_function_signature(function, decompiled)

        # 识别局部变量
        self._identify_local_variables(cfg, decompiled)

        # 生成中间表示
        ir_statements = self._generate_ir(cfg)

        # 优化和简化
        optimized_ir = self._optimize_ir(ir_statements)

        # 转换为高级语句
        decompiled.statements = self._ir_to_statements(optimized_ir)

        # 类型推断
        self._infer_types(decompiled)

        return decompiled

    def _analyze_function_signature(
        self, function: EnhancedFunction, decompiled: DecompiledFunction
    ):
        """分析函数签名"""
        # 简化处理：根据调用约定推断参数
        if self.arch_spec.arch == Architecture.X86_64:
            # System V AMD64 ABI
            param_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            for i, reg in enumerate(param_regs[:4]):  # 假设最多4个参数
                param = Variable(name=f"arg{i + 1}", type="long", size=8, is_parameter=True)
                decompiled.parameters.append(param)
                self.register_vars[reg] = param

        elif self.arch_spec.arch == Architecture.X86:
            # cdecl调用约定，参数在栈上
            for i in range(4):  # 假设最多4个参数
                param = Variable(
                    name=f"arg{i + 1}",
                    type="int",
                    size=4,
                    is_parameter=True,
                    offset=8 + i * 4,  # 跳过返回地址和保存的ebp
                )
                decompiled.parameters.append(param)
                self.stack_vars[param.offset] = param

    def _identify_local_variables(
        self, cfg: ControlFlowGraph, decompiled: DecompiledFunction
    ) -> None:
        """识别局部变量"""
        # 分析栈帧使用
        stack_accesses = defaultdict(set)  # offset -> set of access types

        for block in cfg.basic_blocks.values():
            for inst in block.instructions:
                # 简化：查找栈相关的内存访问
                if self.arch_spec.sp_register in inst.operands:
                    # 提取栈偏移（这是简化实现）
                    try:
                        # 假设格式如 [rsp+0x10]
                        if "[" in inst.operands and "]" in inst.operands:
                            offset_str = inst.operands.split("+")[1].split("]")[0]
                            offset = int(offset_str, 16)

                            access_type = (
                                "write"
                                if inst.mnemonic.startswith("mov") and inst.operands.startswith("[")
                                else "read"
                            )
                            stack_accesses[offset].add(access_type)
                    except Exception:
                        pass

        # 为每个栈位置创建变量
        for offset, accesses in stack_accesses.items():
            if offset not in self.stack_vars:
                var = Variable(
                    name=f"var_{len(decompiled.local_variables) + 1}",
                    type="int",  # 默认类型
                    size=8 if self.arch_spec.arch == Architecture.X86_64 else 4,
                    is_local=True,
                    offset=offset,
                )
                decompiled.local_variables.append(var)
                self.stack_vars[offset] = var

    def _generate_ir(self, cfg: ControlFlowGraph) -> List[Statement]:
        """生成中间表示"""
        ir_statements = []

        # 按拓扑顺序处理基本块
        visited = set()
        queue = list(cfg.entry_points)

        while queue:
            block_addr = queue.pop(0)
            if block_addr in visited:
                continue

            visited.add(block_addr)
            block = cfg.basic_blocks[block_addr]

            # 转换基本块中的指令
            for inst in block.instructions:
                stmt = self._instruction_to_ir(inst)
                if stmt:
                    ir_statements.append(stmt)

            # 添加控制流语句
            if block.terminator:
                term = block.terminator

                if term.is_ret:
                    # 返回语句
                    ret_stmt = Statement(
                        type=StatementType.RETURN,
                        address=term.address.value,
                        source=self._get_return_value(),
                    )
                    ir_statements.append(ret_stmt)

                elif term.is_jump:
                    if term.is_conditional:
                        # 条件分支
                        targets = [succ.address.value for succ in block.successors]
                        branch_stmt = Statement(
                            type=StatementType.BRANCH,
                            address=term.address.value,
                            condition=self._get_condition(term),
                            targets=targets,
                        )
                        ir_statements.append(branch_stmt)
                    else:
                        # 无条件跳转
                        if block.successors:
                            jump_stmt = Statement(
                                type=StatementType.JUMP,
                                address=term.address.value,
                                targets=[block.successors[0].address.value],
                            )
                            ir_statements.append(jump_stmt)

            # 添加后继块到队列
            for succ in block.successors:
                if succ.address.value not in visited:
                    queue.append(succ.address.value)

        return ir_statements

    def _instruction_to_ir(self, inst: EnhancedInstruction) -> Optional[Statement]:
        """将指令转换为IR语句"""
        # 简化实现：只处理部分指令

        if inst.mnemonic == "mov":
            # MOV指令 -> 赋值语句
            parts = inst.operands.split(",", 1)
            if len(parts) == 2:
                dst = self._parse_operand(parts[0].strip())
                src = self._parse_operand(parts[1].strip())

                return Statement(
                    type=StatementType.ASSIGNMENT,
                    address=inst.address.value,
                    destination=dst,
                    source=src,
                )

        elif inst.mnemonic in ["add", "sub", "and", "or", "xor"]:
            # 算术/逻辑指令
            parts = inst.operands.split(",", 1)
            if len(parts) == 2:
                dst = self._parse_operand(parts[0].strip())
                src = self._parse_operand(parts[1].strip())

                # 生成 dst = dst op src
                op_expr = Expression(
                    type=ExpressionType.BINARY_OP, operator=inst.mnemonic, operands=[dst, src]
                )

                return Statement(
                    type=StatementType.ASSIGNMENT,
                    address=inst.address.value,
                    destination=dst,
                    source=op_expr,
                )

        elif inst.mnemonic == "call":
            # 调用指令
            target = self._parse_operand(inst.operands)
            call_expr = Expression(
                type=ExpressionType.CALL, value=target, operands=self._get_call_arguments()
            )

            return Statement(type=StatementType.CALL, address=inst.address.value, source=call_expr)

        elif inst.mnemonic == "push":
            # PUSH指令（简化处理）
            pass

        elif inst.mnemonic == "pop":
            # POP指令（简化处理）
            pass

        return None

    def _parse_operand(self, operand: str) -> Expression:
        """解析操作数为表达式"""
        operand = operand.strip()

        # 寄存器
        if operand in self.arch_spec.registers:
            return Expression(
                type=ExpressionType.REGISTER,
                value=operand,
                size=self.arch_spec.registers[operand].size,
            )

        # 立即数
        if operand.startswith("0x"):
            try:
                value = int(operand, 16)
                return Expression(type=ExpressionType.CONSTANT, value=value)
            except ValueError:
                pass

        # 内存引用 [base+offset]
        if operand.startswith("[") and operand.endswith("]"):
            # 简化解析
            inner = operand[1:-1]

            # 查找栈变量
            if self.arch_spec.sp_register in inner:
                # 提取偏移
                try:
                    if "+" in inner:
                        offset = int(inner.split("+")[1], 16)
                        if offset in self.stack_vars:
                            return Expression(
                                type=ExpressionType.REGISTER, value=self.stack_vars[offset].name
                            )
                except Exception:
                    pass

            # 通用内存引用
            base_expr = Expression(
                type=ExpressionType.REGISTER, value=inner.split("+")[0] if "+" in inner else inner
            )

            return Expression(type=ExpressionType.MEMORY, operands=[base_expr])

        # 默认返回未知表达式
        return Expression(type=ExpressionType.REGISTER, value=operand)

    def _get_return_value(self) -> Optional[Expression]:
        """获取返回值表达式"""
        # 根据调用约定
        if self.arch_spec.arch == Architecture.X86_64:
            return Expression(type=ExpressionType.REGISTER, value="rax")
        if self.arch_spec.arch == Architecture.X86:
            return Expression(type=ExpressionType.REGISTER, value="eax")
        return None

    def _get_condition(self, inst: EnhancedInstruction) -> Expression:
        """从条件跳转指令获取条件表达式"""
        # 简化：返回标志寄存器
        return Expression(type=ExpressionType.REGISTER, value="FLAGS")

    def _get_call_arguments(self) -> List[Expression]:
        """获取调用参数"""
        args = []

        # 根据调用约定
        if self.arch_spec.arch == Architecture.X86_64:
            # System V AMD64 ABI
            param_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            for reg in param_regs[:4]:  # 假设最多4个参数
                args.append(Expression(type=ExpressionType.REGISTER, value=reg))

        return args

    def _optimize_ir(self, statements: List[Statement]) -> List[Statement]:
        """优化IR（简化实现）"""
        return statements

    def _ir_to_statements(self, ir_statements: List[Statement]) -> List[Statement]:
        """将IR转换为高级语句"""
        # 简化：直接返回
        return ir_statements

    def _infer_types(self, decompiled: DecompiledFunction) -> None:
        """类型推断"""
        pass
