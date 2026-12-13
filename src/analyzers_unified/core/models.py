#!/usr/bin/env python3

"""
统一分析器核心数据模型 (Unified Facade)
=====================================

此模块作为统一入口，导出了 `interfaces` 和 `models_extended` 定义的所有核心模型。
同时保留了为了兼容性所需的工厂函数和旧类定义。
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

# 导入所有接口定义 (Base Types)
from .interfaces import (
    Address,
    AnalysisType,
    BasicBlock,
    Binary,
    BinaryAdapter,
    BinaryType,
    DynamicAnalysisAdapter,
    Function,
    Instruction,
    StaticAnalysisAdapter,
)

# 导入扩展模型 (Extended Functionality)
from .models_extended import (
    AnalysisResult,
    CallGraph,
    ControlFlowGraph,
    ExtendedBinary,
    Project,
    Reference,
    Section,
    Symbol,
    calculate_function_hash,
    find_sequence,
    get_function_complexity,
)


# --- 兼容性工厂函数 ---


def create_binary(path: str, binary_type: Union[str, BinaryType] = BinaryType.UNKNOWN) -> Binary:
    """创建二进制对象的工厂函数"""
    if isinstance(binary_type, str):
        try:
            binary_type = BinaryType[binary_type.upper()]
        except KeyError:
            binary_type = BinaryType.UNKNOWN

    return Binary(
        path=path, binary_type=binary_type, arch="unknown", bits=64, entry_point=Address(value=0)
    )


def create_function(name: str, address: Union[int, Address]) -> Function:
    """创建函数对象的工厂函数"""
    if isinstance(address, int):
        address = Address(value=address)
    return Function(name=name, address=address)


def create_instruction(
    address: Union[int, Address], mnemonic: str, operands: str = "", bytes_data: bytes = b""
) -> Instruction:
    """创建指令对象的工厂函数"""
    if isinstance(address, int):
        address = Address(value=address)
    return Instruction(address=address, bytes=bytes_data, mnemonic=mnemonic, operands=operands)


# --- 兼容性旧类定义 (Backwards Compatibility) ---


@dataclass
class SecurityIssue:
    """安全问题模型 (兼容旧代码)"""

    title: str
    description: str
    severity: str  # Critical, High, Medium, Low, Info
    category: str
    location: Optional[str] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    cwe_id: Optional[str] = None


# 别名兼容性
SecurityFinding = SecurityIssue

# 别名兼容
SecurityFinding = SecurityIssue


@dataclass
class AnalysisContext:
    """分析上下文 (兼容旧代码)"""

    scan_id: str
    target_path: str
    options: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = 0.0
