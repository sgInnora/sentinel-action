#!/usr/bin/env python3

"""
Innora_Revealer集成数据模型
=============================

扩展现有数据模型以支持Innora_Revealer接口的完全兼容性。
提供统一的数据结构，支持多种逆向工程工具的数据格式。
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union

from .models import Address as BaseAddress
from .models import Binary as BaseBinary
from .models import Section as BaseSection


class RevealerBinaryType(Enum):
    """Innora_Revealer兼容的二进制类型"""

    UNKNOWN = "unknown"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    DEX = "dex"
    APK = "apk"
    JAR = "jar"
    CLASS = "class"
    WASM = "wasm"

    @classmethod
    def from_revealer_type(cls, revealer_type: Any) -> Any:
        """从Innora_Revealer的BinaryType转换"""
        try:
            # 尝试直接映射
            return cls(revealer_type.name.lower())
        except (AttributeError, ValueError):
            # 处理字符串类型或未知类型
            if isinstance(revealer_type, str):
                type_str = revealer_type.lower()
                for bt in cls:
                    if bt.value == type_str:
                        return bt
            return cls.UNKNOWN


@dataclass
class EnhancedAddress:
    """增强的地址模型，兼容Innora_Revealer"""

    value: int
    is_virtual: bool = True
    is_relative: bool = False
    base: Optional[int] = None
    segment: Optional[str] = None

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.value < 0:
            raise ValueError("Address value cannot be negative")

    def __str__(self) -> str:
        return f"0x{self.value:x}"

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, (EnhancedAddress, int)):
            return False
        if isinstance(other, int):
            return self.value == other
        return self.value == other.value

    def __hash__(self) -> int:
        return hash(self.value)

    def to_revealer_format(self) -> Any:
        """转换为Innora_Revealer Address格式"""
        try:
            from unireplatform.core.interfaces import Address

            return Address(
                value=self.value,
                is_virtual=self.is_virtual,
                is_relative=self.is_relative,
                base=self.base,
            )
        except ImportError:
            # 如果Innora_Revealer不可用，返回字典格式
            return {
                "value": self.value,
                "is_virtual": self.is_virtual,
                "is_relative": self.is_relative,
                "base": self.base,
            }

    @classmethod
    def from_revealer_address(cls, revealer_addr: Any) -> Any:
        """从Innora_Revealer Address创建"""
        if hasattr(revealer_addr, "value"):
            return cls(
                value=revealer_addr.value,
                is_virtual=getattr(revealer_addr, "is_virtual", True),
                is_relative=getattr(revealer_addr, "is_relative", False),
                base=getattr(revealer_addr, "base", None),
            )
        if isinstance(revealer_addr, dict):
            return cls(
                value=revealer_addr.get("value", 0),
                is_virtual=revealer_addr.get("is_virtual", True),
                is_relative=revealer_addr.get("is_relative", False),
                base=revealer_addr.get("base", None),
            )
        # 假设是整数地址
        return cls(value=int(revealer_addr))


@dataclass
class EnhancedInstruction:
    """增强的指令模型"""

    address: EnhancedAddress
    bytes: bytes
    mnemonic: str
    operands: str
    size: int = 0
    groups: List[str] = field(default_factory=list)
    implicit_regs_read: List[str] = field(default_factory=list)
    implicit_regs_written: List[str] = field(default_factory=list)
    comment: Optional[str] = None

    # AI分析结果
    ai_analysis: Optional[Dict[str, Any]] = None
    security_flags: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.size == 0 and self.bytes:
            self.size = len(self.bytes)

    @property
    def text(self) -> str:
        """获取指令的文本表示"""
        text = f"{self.mnemonic} {self.operands}" if self.operands else self.mnemonic
        if self.comment:
            text += f" ; {self.comment}"
        return text

    @property
    def is_call(self) -> bool:
        """检查是否为调用指令"""
        return "call" in self.groups or self.mnemonic.lower().startswith("call")

    @property
    def is_jump(self) -> bool:
        """检查是否为跳转指令"""
        return "jump" in self.groups or any(
            self.mnemonic.lower().startswith(prefix) for prefix in ["j", "b"]
        )

    @property
    def is_ret(self) -> bool:
        """检查是否为返回指令"""
        return "ret" in self.groups or self.mnemonic.lower().startswith("ret")

    @property
    def is_branch(self) -> bool:
        """检查是否为分支指令"""
        return self.is_call or self.is_jump

    @property
    def is_conditional(self) -> bool:
        """检查是否为条件指令"""
        conditional_mnemonics = [
            "je",
            "jne",
            "jz",
            "jnz",
            "ja",
            "jb",
            "jg",
            "jl",
            "beq",
            "bne",
            "blt",
            "bgt",
            "ble",
            "bge",
        ]
        return any(self.mnemonic.lower().startswith(prefix) for prefix in conditional_mnemonics)

    def to_revealer_format(self) -> Any:
        """转换为Innora_Revealer Instruction格式"""
        try:
            from unireplatform.core.interfaces import Instruction

            return Instruction(
                address=self.address.to_revealer_format(),
                bytes=self.bytes,
                mnemonic=self.mnemonic,
                operands=self.operands,
                size=self.size,
                groups=self.groups,
                implicit_regs_read=self.implicit_regs_read,
                implicit_regs_written=self.implicit_regs_written,
                comment=self.comment,
            )
        except ImportError:
            return {
                "address": self.address.to_revealer_format(),
                "bytes": self.bytes.hex() if self.bytes else "",
                "mnemonic": self.mnemonic,
                "operands": self.operands,
                "size": self.size,
                "groups": self.groups,
                "comment": self.comment,
            }


@dataclass
class EnhancedBasicBlock:
    """增强的基本块模型"""

    address: EnhancedAddress
    instructions: List[EnhancedInstruction]
    successors: List["EnhancedBasicBlock"] = field(default_factory=list)
    predecessors: List["EnhancedBasicBlock"] = field(default_factory=list)
    type: str = "normal"  # normal, entry, exit, call, loop_header, etc.
    loop_depth: int = 0
    dominators: Set[int] = field(default_factory=set)

    # AI分析结果
    ai_analysis: Optional[Dict[str, Any]] = None
    complexity_score: Optional[float] = None

    @property
    def size(self) -> int:
        """获取基本块的大小（字节）"""
        return sum(inst.size for inst in self.instructions)

    @property
    def end_address(self) -> EnhancedAddress:
        """获取基本块的结束地址"""
        if not self.instructions:
            return self.address

        last_inst = self.instructions[-1]
        return EnhancedAddress(
            value=last_inst.address.value + last_inst.size,
            is_virtual=self.address.is_virtual,
            is_relative=self.address.is_relative,
            base=self.address.base,
        )

    @property
    def terminator(self) -> Optional[EnhancedInstruction]:
        """获取基本块的终止指令"""
        return self.instructions[-1] if self.instructions else None

    @property
    def is_entry(self) -> bool:
        """检查是否为入口块"""
        return self.type == "entry" or not self.predecessors

    @property
    def is_exit(self) -> bool:
        """检查是否为出口块"""
        return self.type == "exit" or not self.successors

    @property
    def is_call_site(self) -> bool:
        """检查是否包含调用指令"""
        return any(inst.is_call for inst in self.instructions)

    @property
    def is_loop_header(self) -> bool:
        """检查是否为循环头"""
        return any(succ.address.value in self.dominators for succ in self.successors)

    def contains_address(self, addr: EnhancedAddress) -> bool:
        """检查是否包含指定地址"""
        return self.address.value <= addr.value < self.end_address.value

    def get_instruction_at(self, addr: EnhancedAddress) -> Optional[EnhancedInstruction]:
        """获取指定地址的指令"""
        if not self.contains_address(addr):
            return None

        current_addr = self.address.value
        for inst in self.instructions:
            if current_addr <= addr.value < current_addr + inst.size:
                return inst
            current_addr += inst.size

        return None


@dataclass
class EnhancedFunction:
    """增强的函数模型"""

    name: str
    address: EnhancedAddress
    basic_blocks: List[EnhancedBasicBlock] = field(default_factory=list)

    # 传统属性
    is_imported: bool = False
    is_exported: bool = False
    signature: Optional[str] = None
    calling_convention: Optional[str] = None
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    local_variables: List[Dict[str, Any]] = field(default_factory=list)
    return_type: Optional[str] = None
    stack_frame_size: Optional[int] = None
    is_variadic: bool = False
    is_recursive: bool = False
    tags: List[str] = field(default_factory=list)

    # AI增强属性
    decompiled_code: Optional[str] = None
    ai_analysis: Optional[Dict[str, Any]] = None
    security_analysis: Optional[Dict[str, Any]] = None
    crypto_analysis: Optional[Dict[str, Any]] = None
    vulnerability_assessment: Optional[Dict[str, Any]] = None
    complexity_metrics: Optional[Dict[str, float]] = None

    # 分析元数据
    analysis_timestamp: Optional[datetime] = None
    analysis_tools: List[str] = field(default_factory=list)
    confidence_score: Optional[float] = None

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.analysis_timestamp is None:
            self.analysis_timestamp = datetime.now()

    @property
    def size(self) -> int:
        """获取函数大小（字节）"""
        return sum(bb.size for bb in self.basic_blocks)

    @property
    def instruction_count(self) -> int:
        """获取指令总数"""
        return sum(len(bb.instructions) for bb in self.basic_blocks)

    @property
    def entry_block(self) -> Optional[EnhancedBasicBlock]:
        """获取入口块"""
        # 寻找显式标记的入口块
        for bb in self.basic_blocks:
            if bb.type == "entry":
                return bb

        # 寻找地址匹配的块
        for bb in self.basic_blocks:
            if bb.address == self.address:
                return bb

        # 寻找没有前驱的块
        for bb in self.basic_blocks:
            if not bb.predecessors:
                return bb

        # 返回第一个块
        return self.basic_blocks[0] if self.basic_blocks else None

    @property
    def exit_blocks(self) -> List[EnhancedBasicBlock]:
        """获取所有出口块"""
        # 寻找显式标记的出口块
        exit_blocks = [bb for bb in self.basic_blocks if bb.type == "exit"]
        if exit_blocks:
            return exit_blocks

        # 寻找没有后继的块
        return [bb for bb in self.basic_blocks if not bb.successors]

    def get_block_containing(self, address: EnhancedAddress) -> Optional[EnhancedBasicBlock]:
        """获取包含指定地址的基本块"""
        for bb in self.basic_blocks:
            if bb.contains_address(address):
                return bb
        return None

    def get_all_instructions(self) -> List[EnhancedInstruction]:
        """获取所有指令，按地址排序"""
        all_insts = []
        for bb in self.basic_blocks:
            all_insts.extend(bb.instructions)

        return sorted(all_insts, key=lambda inst: inst.address.value)

    def get_callees(self) -> Dict[EnhancedAddress, str]:
        """获取所有被调用的函数"""
        callees = {}
        for bb in self.basic_blocks:
            for inst in bb.instructions:
                if inst.is_call:
                    # 简化的目标地址提取
                    if inst.operands.startswith("0x"):
                        try:
                            target = int(inst.operands.split()[0], 16)
                            callees[EnhancedAddress(value=target)] = f"func_{target:x}"
                        except ValueError:
                            pass
        return callees

    def to_revealer_format(self) -> Any:
        """转换为Innora_Revealer Function格式"""
        try:
            from unireplatform.core.interfaces import Function

            return Function(
                name=self.name,
                address=self.address.to_revealer_format(),
                basic_blocks=[bb.to_revealer_format() for bb in self.basic_blocks],
                is_imported=self.is_imported,
                is_exported=self.is_exported,
                signature=self.signature,
                calling_convention=self.calling_convention,
                parameters=self.parameters,
                local_variables=self.local_variables,
                return_type=self.return_type,
                stack_frame_size=self.stack_frame_size,
                is_variadic=self.is_variadic,
                is_recursive=self.is_recursive,
                tags=self.tags,
            )
        except ImportError:
            return {
                "name": self.name,
                "address": self.address.to_revealer_format(),
                "basic_blocks": [bb.to_revealer_format() for bb in self.basic_blocks],
                "is_imported": self.is_imported,
                "signature": self.signature,
                "ai_analysis": self.ai_analysis,
            }


@dataclass
class EnhancedSection(BaseSection):
    """增强的节模型"""

    # 扩展分析结果
    ai_analysis: Optional[Dict[str, Any]] = None
    entropy: Optional[float] = None
    suspicious_patterns: List[str] = field(default_factory=list)

    def calculate_entropy(self, data: bytes) -> float:
        """计算节的熵值"""
        if not data:
            return 0.0

        # 统计字节频率
        freq = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1

        # 计算熵
        import math

        entropy = 0.0
        data_len = len(data)

        for count in freq.values():
            if count > 0:
                prob = count / data_len
                entropy -= prob * math.log2(prob)

        self.entropy = entropy
        return entropy


@dataclass
class EnhancedBinary:
    """增强的二进制模型"""

    path: str
    binary_type: RevealerBinaryType
    arch: str
    bits: int
    entry_point: EnhancedAddress

    # 核心数据
    functions: Dict[EnhancedAddress, EnhancedFunction] = field(default_factory=dict)
    strings: Dict[EnhancedAddress, str] = field(default_factory=dict)
    imports: Dict[str, EnhancedAddress] = field(default_factory=dict)
    exports: Dict[str, EnhancedAddress] = field(default_factory=dict)
    sections: Dict[str, EnhancedSection] = field(default_factory=dict)

    # 分析结果
    ai_analysis: Optional[Dict[str, Any]] = None
    rag_context: Optional[Dict[str, Any]] = None
    revealer_metadata: Optional[Dict[str, Any]] = None
    security_assessment: Optional[Dict[str, Any]] = None

    # 性能和缓存
    analysis_cache: Dict[str, Any] = field(default_factory=dict)
    analysis_timestamp: datetime = field(default_factory=datetime.now)
    tools_used: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 确保binary_type是正确的枚举类型
        if not isinstance(self.binary_type, RevealerBinaryType):
            if isinstance(self.binary_type, str):
                self.binary_type = RevealerBinaryType(self.binary_type.lower())
            else:
                self.binary_type = RevealerBinaryType.from_revealer_type(self.binary_type)

    @property
    def file_hash(self) -> str:
        """计算文件哈希"""
        cache_key = "file_hash"
        if cache_key not in self.analysis_cache:
            try:
                with open(self.path, "rb") as f:
                    file_data = f.read()
                self.analysis_cache[cache_key] = hashlib.sha256(file_data).hexdigest()
            except Exception:
                self.analysis_cache[cache_key] = "unknown"

        return self.analysis_cache[cache_key]

    @property
    def file_size(self) -> int:
        """获取文件大小"""
        cache_key = "file_size"
        if cache_key not in self.analysis_cache:
            try:
                import os

                self.analysis_cache[cache_key] = os.path.getsize(self.path)
            except Exception:
                self.analysis_cache[cache_key] = 0

        return self.analysis_cache[cache_key]

    def get_function_by_name(self, name: str) -> Optional[EnhancedFunction]:
        """根据名称获取函数"""
        for func in self.functions.values():
            if func.name == name:
                return func
        return None

    def get_function_by_address(
        self, address: Union[int, EnhancedAddress]
    ) -> Optional[EnhancedFunction]:
        """根据地址获取函数"""
        if isinstance(address, int):
            address = EnhancedAddress(value=address)

        return self.functions.get(address)

    def add_analysis_result(self, tool_name: str, result: Dict[str, Any]) -> None:
        """添加分析结果"""
        if tool_name not in self.tools_used:
            self.tools_used.append(tool_name)

        # 存储到缓存
        self.analysis_cache[f"{tool_name}_result"] = result
        self.analysis_timestamp = datetime.now()

    def get_analysis_result(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """获取分析结果"""
        return self.analysis_cache.get(f"{tool_name}_result")

    def to_revealer_format(self) -> Any:
        """转换为Innora_Revealer Binary格式"""
        try:
            from unireplatform.core.interfaces import Binary, BinaryType

            # 映射二进制类型
            revealer_type = BinaryType.UNKNOWN
            try:
                revealer_type = getattr(BinaryType, self.binary_type.name)
            except AttributeError:
                pass

            return Binary(
                path=self.path,
                binary_type=revealer_type,
                arch=self.arch,
                bits=self.bits,
                entry_point=self.entry_point.to_revealer_format(),
                functions={
                    addr.to_revealer_format(): func.to_revealer_format()
                    for addr, func in self.functions.items()
                },
            )
        except ImportError:
            return {
                "path": self.path,
                "binary_type": self.binary_type.value,
                "arch": self.arch,
                "bits": self.bits,
                "entry_point": self.address.to_revealer_format(),
                "function_count": len(self.functions),
                "file_hash": self.file_hash,
                "file_size": self.file_size,
            }

    @classmethod
    def from_revealer_binary(cls, revealer_binary: Any) -> Any:
        """从Innora_Revealer Binary创建"""
        # 处理地址
        entry_point = EnhancedAddress.from_revealer_address(revealer_binary.entry_point)

        # 处理二进制类型
        binary_type = RevealerBinaryType.from_revealer_type(revealer_binary.binary_type)

        # 创建实例
        enhanced_binary = cls(
            path=revealer_binary.path,
            binary_type=binary_type,
            arch=revealer_binary.arch,
            bits=revealer_binary.bits,
            entry_point=entry_point,
        )

        # 转换函数
        if hasattr(revealer_binary, "functions") and revealer_binary.functions:
            for addr, func in revealer_binary.functions.items():
                enhanced_addr = EnhancedAddress.from_revealer_address(addr)
                enhanced_func = EnhancedFunction(
                    name=func.name,
                    address=enhanced_addr,
                    is_imported=getattr(func, "is_imported", False),
                    is_exported=getattr(func, "is_exported", False),
                    signature=getattr(func, "signature", None),
                )
                enhanced_binary.functions[enhanced_addr] = enhanced_func

        return enhanced_binary

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "path": self.path,
            "binary_type": self.binary_type.value,
            "arch": self.arch,
            "bits": self.bits,
            "entry_point": str(self.entry_point),
            "file_hash": self.file_hash,
            "file_size": self.file_size,
            "function_count": len(self.functions),
            "string_count": len(self.strings),
            "import_count": len(self.imports),
            "export_count": len(self.exports),
            "section_count": len(self.sections),
            "analysis_timestamp": self.analysis_timestamp.isoformat(),
            "tools_used": self.tools_used,
            "ai_analysis_available": self.ai_analysis is not None,
            "security_assessment_available": self.security_assessment is not None,
        }


# 工具函数
def create_enhanced_binary_from_path(file_path: str) -> EnhancedBinary:
    """从文件路径创建增强二进制对象"""
    # 基本检测文件类型
    binary_type = RevealerBinaryType.UNKNOWN

    if file_path.lower().endswith(".apk"):
        binary_type = RevealerBinaryType.APK
    elif file_path.lower().endswith(".exe"):
        binary_type = RevealerBinaryType.PE
    elif file_path.lower().endswith(".so"):
        binary_type = RevealerBinaryType.ELF
    elif file_path.lower().endswith(".dylib"):
        binary_type = RevealerBinaryType.MACHO

    return EnhancedBinary(
        path=file_path,
        binary_type=binary_type,
        arch="unknown",
        bits=64,
        entry_point=EnhancedAddress(value=0),
    )


def merge_analysis_results(binary: EnhancedBinary, tool_results: Dict[str, Any]) -> EnhancedBinary:
    """合并多个工具的分析结果"""
    for tool_name, result in tool_results.items():
        binary.add_analysis_result(tool_name, result)

        # 根据工具类型处理特定结果
        if tool_name == "ghidra" and "functions" in result:
            # 处理Ghidra的函数结果
            for func_data in result["functions"]:
                addr = EnhancedAddress(value=func_data.get("address", 0))
                if addr not in binary.functions:
                    func = EnhancedFunction(
                        name=func_data.get("name", f"func_{addr.value:x}"),
                        address=addr,
                        decompiled_code=func_data.get("decompiled_code"),
                        signature=func_data.get("signature"),
                    )
                    func.analysis_tools.append(tool_name)
                    binary.functions[addr] = func
                else:
                    # 更新现有函数
                    existing_func = binary.functions[addr]
                    if not existing_func.decompiled_code and func_data.get("decompiled_code"):
                        existing_func.decompiled_code = func_data["decompiled_code"]
                    if tool_name not in existing_func.analysis_tools:
                        existing_func.analysis_tools.append(tool_name)

    return binary
