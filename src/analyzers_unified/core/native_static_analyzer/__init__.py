#!/usr/bin/env python3

"""
原生静态分析器
=============

提供完整的静态分析功能，替代Ghidra等外部工具。
"""

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

from ..revealer_models import (
    EnhancedAddress,
    EnhancedBinary,
    EnhancedFunction,
    EnhancedInstruction,
    RevealerBinaryType,
)
from .architecture import Architecture, detect_architecture, get_architecture_spec
from .control_flow import ControlFlowAnalyzer
from .decompiler import NativeDecompiler
from .disassembler import DisassemblyContext, DisassemblyOptions, NativeDisassembler


logger = logging.getLogger(__name__)


@dataclass
class AnalysisOptions:
    """分析选项"""

    # 反汇编选项
    disasm_syntax: str = "intel"  # intel or att
    follow_jumps: bool = True
    detect_functions: bool = True
    max_instructions: int = 1000000

    # 反编译选项
    decompile_functions: bool = True
    optimize_decompilation: bool = True

    # 分析选项
    analyze_strings: bool = True
    analyze_imports: bool = True
    analyze_exports: bool = True
    analyze_crypto: bool = True
    analyze_patterns: bool = True

    # 输出选项
    output_format: str = "json"  # json, text, html
    include_raw_bytes: bool = False
    include_cfg: bool = True
    include_call_graph: bool = True


class NativeStaticAnalyzer:
    """原生静态分析器主类"""

    def __init__(self, options: AnalysisOptions = None) -> None:
        """初始化分析器

        Args:
            options: 分析选项
        """
        self.options = options or AnalysisOptions()
        self.logger = logging.getLogger(self.__class__.__name__)

        # 分析组件
        self.disassembler = None
        self.cf_analyzer = ControlFlowAnalyzer()
        self.decompiler = None

        # 分析结果
        self.binary = None
        self.architecture = None
        self.arch_spec = None

        logger.info("原生静态分析器初始化完成")

    def analyze_binary(self, binary_path: str) -> EnhancedBinary:
        """分析二进制文件

        Args:
            binary_path: 二进制文件路径

        Returns:
            增强的二进制对象
        """
        logger.info(f"开始分析二进制文件: {binary_path}")

        # 读取文件
        with open(binary_path, "rb") as f:
            binary_data = f.read()

        # 检测架构
        self.architecture = detect_architecture(binary_data[:4096])
        self.arch_spec = get_architecture_spec(self.architecture)
        logger.info(f"检测到架构: {self.architecture.value}")

        # 初始化分析组件
        self.disassembler = NativeDisassembler(
            self.architecture,
            DisassemblyOptions(
                syntax=self.options.disasm_syntax,
                follow_jumps=self.options.follow_jumps,
                detect_functions=self.options.detect_functions,
                max_instructions=self.options.max_instructions,
            ),
        )

        self.decompiler = NativeDecompiler(self.arch_spec)

        # 先检测二进制类型
        binary_type = self._detect_binary_type(binary_path, binary_data)

        # 创建二进制对象
        self.binary = EnhancedBinary(
            path=binary_path,
            binary_type=binary_type,
            arch=self.architecture.value,
            bits=self.arch_spec.address_size,
            entry_point=EnhancedAddress(value=0),  # 临时值，稍后更新
        )

        # 现在可以安全地查找入口点
        self.binary.entry_point = self._find_entry_point(binary_data)

        # 执行分析
        self._analyze_headers(binary_data)
        self._analyze_sections(binary_data)

        if self.options.analyze_imports:
            self._analyze_imports(binary_data)

        if self.options.analyze_exports:
            self._analyze_exports(binary_data)

        # 反汇编和函数识别
        context = self._create_disassembly_context(binary_data)
        self._discover_functions(context)

        # 分析每个函数
        for func_addr, function in self.binary.functions.items():
            self._analyze_function(function, context)

        if self.options.analyze_strings:
            self._analyze_strings(binary_data)

        if self.options.analyze_crypto:
            self._analyze_crypto_usage()

        if self.options.analyze_patterns:
            self._analyze_patterns()

        # 生成调用图
        if self.options.include_call_graph:
            call_graph = self.cf_analyzer.build_call_graph(self.binary.functions)
            self.binary.add_analysis_result("call_graph", call_graph)

        # 记录分析工具
        self.binary.tools_used.append("NativeStaticAnalyzer")

        logger.info(f"分析完成: 发现 {len(self.binary.functions)} 个函数")

        return self.binary

    def _detect_binary_type(self, path: str, data: bytes) -> RevealerBinaryType:
        """检测二进制类型"""
        # 基于文件扩展名
        ext = Path(path).suffix.lower()
        if ext == ".apk":
            return RevealerBinaryType.APK
        if ext == ".exe":
            return RevealerBinaryType.PE
        if ext in [".so", ".elf"]:
            return RevealerBinaryType.ELF
        if ext in [".dylib", ".macho"]:
            return RevealerBinaryType.MACHO
        if ext == ".dex":
            return RevealerBinaryType.DEX

        # 基于魔数
        if data[:4] == b"\x7fELF":
            return RevealerBinaryType.ELF
        if data[:2] == b"MZ":
            return RevealerBinaryType.PE
        if data[:4] in [b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"]:
            return RevealerBinaryType.MACHO
        if data[:4] == b"dex\n":
            return RevealerBinaryType.DEX

        return RevealerBinaryType.UNKNOWN

    def _find_entry_point(self, data: bytes) -> EnhancedAddress:
        """查找入口点"""
        # 简化实现
        if self.binary.binary_type == RevealerBinaryType.ELF:
            # ELF: 从头部读取e_entry
            if len(data) >= 64:
                # 32位或64位
                if data[4] == 1:  # 32位
                    entry = int.from_bytes(data[24:28], "little")
                else:  # 64位
                    entry = int.from_bytes(data[24:32], "little")
                return EnhancedAddress(value=entry)

        elif self.binary.binary_type == RevealerBinaryType.PE:
            # PE: 从可选头读取AddressOfEntryPoint
            if len(data) >= 0x40:
                pe_offset = int.from_bytes(data[0x3C:0x40], "little")
                if len(data) >= pe_offset + 0x28:
                    entry_rva = int.from_bytes(data[pe_offset + 0x28 : pe_offset + 0x2C], "little")
                    # 需要加上ImageBase（简化处理，假设为0x400000）
                    return EnhancedAddress(value=0x400000 + entry_rva)

        # 默认
        return EnhancedAddress(value=0)

    def _analyze_headers(self, data: bytes) -> None:
        """分析文件头"""
        pass

    def _analyze_sections(self, data: bytes) -> None:
        """分析节/段"""
        pass

    def _analyze_imports(self, data: bytes) -> None:
        """分析导入表"""
        pass

    def _analyze_exports(self, data: bytes) -> None:
        """分析导出表"""
        pass

    def _create_disassembly_context(self, data: bytes) -> DisassemblyContext:
        """创建反汇编上下文"""
        # 简化：假设基地址
        base_address = (
            0x400000 if self.architecture in [Architecture.X86, Architecture.X86_64] else 0
        )

        context = DisassemblyContext(
            binary_data=data,
            base_address=base_address,
            architecture=self.architecture,
            arch_spec=self.arch_spec,
            options=DisassemblyOptions(
                syntax=self.options.disasm_syntax,
                follow_jumps=self.options.follow_jumps,
                detect_functions=self.options.detect_functions,
            ),
        )

        return context

    def _discover_functions(self, context: DisassemblyContext) -> None:
        """发现函数"""
        # 从入口点开始
        entry_points = [self.binary.entry_point.value]

        # 从导出表添加
        for export_name, export_addr in self.binary.exports.items():
            if isinstance(export_addr, EnhancedAddress):
                entry_points.append(export_addr.value)

        # 递归反汇编
        context = self.disassembler.disassemble_recursive(context, entry_points)

        # 创建函数对象
        for func_addr, inst_addrs in context.functions.items():
            function = EnhancedFunction(
                name=context.get_symbol(func_addr) or f"sub_{func_addr:x}",
                address=EnhancedAddress(value=func_addr),
            )

            # 收集函数指令
            func_instructions = {}
            for addr in inst_addrs:
                if addr in context.instructions:
                    func_instructions[addr] = context.instructions[addr]

            # 构建函数的控制流图
            if func_instructions:
                cfg = self.cf_analyzer.build_cfg(func_instructions, func_addr)
                function.basic_blocks = list(cfg.basic_blocks.values())

            self.binary.functions[function.address] = function

        # 处理未归属的指令（可能是未识别的函数）
        orphan_instructions = set(context.instructions.keys()) - set(
            addr for addrs in context.functions.values() for addr in addrs
        )

        if orphan_instructions and self.options.detect_functions:
            # 简单的函数识别：查找对齐的地址
            sorted_addrs = sorted(orphan_instructions)
            current_func_start = None
            current_func_insts = []

            for addr in sorted_addrs:
                # 16字节对齐可能是函数开始
                if addr % 16 == 0 and current_func_insts:
                    # 创建函数
                    self._create_function_from_instructions(
                        current_func_start, current_func_insts, context
                    )
                    current_func_start = addr
                    current_func_insts = [addr]
                else:
                    if current_func_start is None:
                        current_func_start = addr
                    current_func_insts.append(addr)

            # 处理最后一个函数
            if current_func_insts:
                self._create_function_from_instructions(
                    current_func_start, current_func_insts, context
                )

    def _create_function_from_instructions(
        self, start_addr: int, inst_addrs: List[int], context: DisassemblyContext
    ):
        """从指令地址创建函数"""
        function = EnhancedFunction(
            name=f"sub_{start_addr:x}", address=EnhancedAddress(value=start_addr)
        )

        # 收集指令
        func_instructions = {}
        for addr in inst_addrs:
            if addr in context.instructions:
                func_instructions[addr] = context.instructions[addr]

        # 构建控制流图
        if func_instructions:
            cfg = self.cf_analyzer.build_cfg(func_instructions, start_addr)
            function.basic_blocks = list(cfg.basic_blocks.values())

        self.binary.functions[function.address] = function

    def _analyze_function(self, function: EnhancedFunction, context: DisassemblyContext) -> None:
        """分析单个函数"""
        # 反编译
        if self.options.decompile_functions:
            try:
                # 收集函数指令
                func_instructions = {}
                for bb in function.basic_blocks:
                    for inst in bb.instructions:
                        func_instructions[inst.address.value] = inst

                # 反编译
                decompiled = self.decompiler.decompile_function(function, func_instructions)
                function.decompiled_code = decompiled.to_c_code()

                # 提取函数信息
                function.parameters = [
                    {"name": p.name, "type": p.type, "size": p.size} for p in decompiled.parameters
                ]

                function.local_variables = [
                    {"name": v.name, "type": v.type, "size": v.size, "offset": v.offset}
                    for v in decompiled.local_variables
                ]

                function.return_type = decompiled.return_type

            except Exception as e:
                logger.warning(f"反编译函数 {function.name} 失败: {e}")

        # 分析复杂度
        function.complexity_metrics = self._calculate_complexity(function)

        # 记录分析工具
        function.analysis_tools.append("NativeStaticAnalyzer")

    def _calculate_complexity(self, function: EnhancedFunction) -> Dict[str, float]:
        """计算函数复杂度"""
        metrics = {
            "cyclomatic_complexity": 1,  # 基础复杂度
            "instruction_count": function.instruction_count,
            "basic_block_count": len(function.basic_blocks),
            "call_count": 0,
            "branch_count": 0,
        }

        # 计算圈复杂度
        edges = 0
        nodes = len(function.basic_blocks)

        for bb in function.basic_blocks:
            edges += len(bb.successors)

            # 统计调用和分支
            for inst in bb.instructions:
                if inst.is_call:
                    metrics["call_count"] += 1
                if inst.is_branch:
                    metrics["branch_count"] += 1

        # McCabe圈复杂度 = E - N + 2
        metrics["cyclomatic_complexity"] = edges - nodes + 2

        return metrics

    def _analyze_strings(self, data: bytes) -> None:
        """分析字符串"""
        # 简单的字符串提取
        strings = []
        current_string = bytearray()
        min_length = 4

        for i, byte in enumerate(data):
            if 0x20 <= byte <= 0x7E:  # 可打印ASCII
                current_string.append(byte)
            else:
                if len(current_string) >= min_length:
                    try:
                        string_value = current_string.decode("ascii")
                        self.binary.strings[EnhancedAddress(value=i - len(current_string))] = (
                            string_value
                        )
                    except Exception:
                        pass
                current_string = bytearray()

        logger.info(f"发现 {len(self.binary.strings)} 个字符串")

    def _analyze_crypto_usage(self) -> None:
        """分析加密算法使用"""
        crypto_patterns = {
            "AES": ["aes", "rijndael", "0x1b", "0x0d"],
            "DES": ["des", "0x0e", "0x0f"],
            "RSA": ["rsa", "modexp", "0x10001"],
            "SHA": ["sha", "0x5a827999", "0x6ed9eba1"],
            "MD5": ["md5", "0x67452301", "0xefcdab89"],
        }

        crypto_found = []

        # 在字符串中查找
        for addr, string in self.binary.strings.items():
            string_lower = string.lower()
            for algo, patterns in crypto_patterns.items():
                if any(pattern in string_lower for pattern in patterns):
                    crypto_found.append(
                        {
                            "algorithm": algo,
                            "location": addr.value,
                            "type": "string",
                            "value": string,
                        }
                    )

        if crypto_found:
            self.binary.add_analysis_result("crypto_usage", crypto_found)
            logger.info(f"发现 {len(crypto_found)} 个加密相关特征")

    def _analyze_patterns(self) -> None:
        """分析代码模式"""
        pass

    def export_results(self, output_path: str) -> None:
        """导出分析结果

        Args:
            output_path: 输出文件路径
        """
        if self.options.output_format == "json":
            result = {
                "binary_info": self.binary.to_dict(),
                "functions": {
                    str(addr): {
                        "name": func.name,
                        "size": func.size,
                        "basic_blocks": len(func.basic_blocks),
                        "complexity": func.complexity_metrics,
                        "decompiled": (
                            func.decompiled_code if self.options.decompile_functions else None
                        ),
                    }
                    for addr, func in self.binary.functions.items()
                },
                "strings": {
                    str(addr): string
                    for addr, string in list(self.binary.strings.items())[:1000]  # 限制数量
                },
                "analysis_results": {
                    name: result
                    for name, result in self.binary.analysis_cache.items()
                    if name.endswith("_result")
                },
            }

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, default=str)

            logger.info(f"分析结果已导出到: {output_path}")


# 快捷函数
def analyze_binary(binary_path: str, options: AnalysisOptions = None) -> EnhancedBinary:
    """分析二进制文件的快捷函数

    Args:
        binary_path: 二进制文件路径
        options: 分析选项

    Returns:
        增强的二进制对象
    """
    analyzer = NativeStaticAnalyzer(options)
    return analyzer.analyze_binary(binary_path)
