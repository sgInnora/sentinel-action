#!/usr/bin/env python3
"""
增强型二进制反编译器
----------------

提供更精确的代码结构化、类型推断和控制流分析。
集成多种反编译引擎，通过后处理优化输出结果。
"""

import json
import logging
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 导入基础反编译器
try:
    from src.core.binary_analysis.decompiler import Decompiler
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    Decompiler = None

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("enhanced-decompiler")


@dataclass
class CodeStructure:
    """代码结构信息"""

    # 基本信息
    name: str
    address: str
    size: int = 0

    # 结构信息
    structure_type: str = "function"  # function, structure, enum, global, etc.
    parent: Optional[str] = None
    children: List[str] = field(default_factory=list)

    # 代码部分
    signature: str = ""
    body: str = ""
    decompiled_code: str = ""

    # 分析信息
    calls: List[str] = field(default_factory=list)
    called_by: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    local_variables: List[Dict[str, Any]] = field(default_factory=list)
    return_type: str = "void"

    # 控制流信息
    has_loops: bool = False
    has_switches: bool = False
    complexity: int = 0  # 循环体嵌套深度或McCabe复杂度

    # 类型信息
    inferred_types: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "name": self.name,
            "address": self.address,
            "size": self.size,
            "structure_type": self.structure_type,
            "parent": self.parent,
            "children": self.children,
            "signature": self.signature,
            "body": self.body,
            "decompiled_code": self.decompiled_code,
            "calls": self.calls,
            "called_by": self.called_by,
            "references": self.references,
            "parameters": self.parameters,
            "local_variables": self.local_variables,
            "return_type": self.return_type,
            "has_loops": self.has_loops,
            "has_switches": self.has_switches,
            "complexity": self.complexity,
            "inferred_types": self.inferred_types,
        }


class EnhancedDecompiler:
    """
    增强型二进制反编译器

    提供更精确的代码结构化和高级分析功能
    """

    def __init__(self) -> None:
        """初始化增强型反编译器"""
        self.decompiler = Decompiler()
        self.temp_dir = tempfile.mkdtemp()

        # 类型映射
        self.type_mapping = {
            # C类型映射
            "int8_t": "int8_t",
            "int16_t": "int16_t",
            "int32_t": "int32_t",
            "int64_t": "int64_t",
            "uint8_t": "uint8_t",
            "uint16_t": "uint16_t",
            "uint32_t": "uint32_t",
            "uint64_t": "uint64_t",
            "byte": "uint8_t",
            "word": "uint16_t",
            "dword": "uint32_t",
            "qword": "uint64_t",
            # 常见类型别名
            "size_t": "size_t",
            "undefined": "void",
            "undefined1": "uint8_t",
            "undefined2": "uint16_t",
            "undefined4": "uint32_t",
            "undefined8": "uint64_t",
        }

        # 控制流关键字
        self.control_flow_keywords = {
            "loop": ["while", "for", "do"],
            "branch": ["if", "else", "switch", "case"],
            "exception": ["try", "catch", "throw", "except"],
        }

    def _parse_function_signature(self, code: str) -> Tuple[str, str, List[Dict[str, str]]]:
        """
        解析函数签名

        Args:
            code: 函数代码

        Returns:
            (返回类型, 函数名, 参数列表)
        """
        # 提取函数签名 - 处理多行签名情况
        signature_pattern = r"([\w\s\*]+?)\s+(\w+)\s*\(([\s\S]*?)\)\s*{"
        match = re.search(signature_pattern, code)

        if not match:
            return "void", "unknown", []

        return_type = match.group(1).strip()
        func_name = match.group(2).strip()
        params_str = match.group(3).strip()

        # 解析参数
        params = []
        if params_str and params_str != "void":
            # 处理多行参数
            params_str = re.sub(r"\s+", " ", params_str)

            # 分割参数列表，处理逗号在字符串或结构体初始化中的情况
            param_parts = []
            bracket_level = 0
            current_part = ""

            for char in params_str:
                if char == "(" or char == "{" or char == "[":
                    bracket_level += 1
                    current_part += char
                elif char == ")" or char == "}" or char == "]":
                    bracket_level -= 1
                    current_part += char
                elif char == "," and bracket_level == 0:
                    param_parts.append(current_part.strip())
                    current_part = ""
                else:
                    current_part += char

            if current_part.strip():
                param_parts.append(current_part.strip())

            # 解析每个参数
            for param in param_parts:
                param = param.strip()
                if not param:
                    continue

                # 处理数组参数
                array_match = re.search(r"([\w\s\*]+?)\s+(\w+)\s*\[(.*?)\]", param)
                if array_match:
                    param_type = array_match.group(1).strip() + "[]"
                    param_name = array_match.group(2).strip()
                    params.append({"type": param_type, "name": param_name})
                    continue

                # 处理普通参数
                parts = param.split()
                if len(parts) >= 2:
                    param_name = parts[-1].replace("*", "").strip()
                    param_type = " ".join(parts[:-1]).strip()

                    # 处理指针
                    if "*" in parts[-1]:
                        param_type += " *"

                    params.append({"type": param_type, "name": param_name})

        return return_type, func_name, params

    def _parse_local_variables(self, code: str) -> List[Dict[str, str]]:
        """
        解析函数中的局部变量

        Args:
            code: 函数代码

        Returns:
            局部变量列表
        """
        # 去除注释
        code_no_comments = re.sub(r"//.*?\n|/\*.*?\*/", "", code, flags=re.DOTALL)

        # 提取函数体
        body_match = re.search(r"\{([\s\S]*)\}", code_no_comments)
        if not body_match:
            return []

        body = body_match.group(1)

        # 查找局部变量声明
        local_vars = []

        # 匹配变量声明，但排除for循环初始化中的声明
        var_pattern = r"(?<![=;])\s*([\w\s\*]+?)\s+(\w+)(?:\s*\[(.*?)\])?(?:\s*=\s*([^;]+))?;"

        for match in re.finditer(var_pattern, body):
            var_type = match.group(1).strip()
            var_name = match.group(2).strip()
            array_size = match.group(3)
            initial_value = match.group(4)

            # 跳过不是变量声明的情况（如函数调用）
            if var_type in ["if", "while", "for", "switch", "return"]:
                continue

            # 构建变量信息
            var_info = {
                "type": var_type + ("[]" if array_size else ""),
                "name": var_name,
            }

            if array_size:
                var_info["array_size"] = array_size

            if initial_value:
                var_info["initial_value"] = initial_value.strip()

            local_vars.append(var_info)

        return local_vars

    def _analyze_control_flow(self, code: str) -> Dict[str, Any]:
        """
        分析函数的控制流

        Args:
            code: 函数代码

        Returns:
            控制流分析结果
        """
        # 去除注释
        code_no_comments = re.sub(r"//.*?\n|/\*.*?\*/", "", code, flags=re.DOTALL)

        # 初始化结果
        result = {
            "has_loops": False,
            "has_switches": False,
            "loop_count": 0,
            "if_count": 0,
            "switch_count": 0,
            "complexity": 0,
            "max_nesting_depth": 0,
        }

        # 检查循环
        for keyword in self.control_flow_keywords["loop"]:
            if re.search(rf"\b{keyword}\b", code_no_comments):
                result["has_loops"] = True
                result["loop_count"] += len(re.findall(rf"\b{keyword}\b", code_no_comments))

        # 检查分支
        if_count = len(re.findall(r"\bif\b", code_no_comments))
        result["if_count"] = if_count

        # 检查switch
        switch_count = len(re.findall(r"\bswitch\b", code_no_comments))
        result["switch_count"] = switch_count
        result["has_switches"] = switch_count > 0

        # 计算McCabe复杂度（粗略估计）
        # 基础复杂度为1，每个if、while、for、case等增加1
        complexity = 1
        complexity += if_count
        complexity += result["loop_count"]
        complexity += len(re.findall(r"\bcase\b", code_no_comments))
        complexity += len(re.findall(r"\bcatch\b", code_no_comments))
        complexity += len(re.findall(r"\b&&\b", code_no_comments))
        complexity += len(re.findall(r"\b\|\|\b", code_no_comments))

        result["complexity"] = complexity

        # 估算最大嵌套深度
        lines = code_no_comments.split("\n")
        current_depth = 0
        max_depth = 0

        for line in lines:
            # 当前行的左括号数量
            left_count = line.count("{")
            # 当前行的右括号数量
            right_count = line.count("}")

            # 更新当前深度
            current_depth += left_count - right_count
            # 更新最大深度
            max_depth = max(max_depth, current_depth)

        result["max_nesting_depth"] = max_depth

        return result

    def _infer_types(self, code: str, local_vars: List[Dict[str, Any]]) -> Dict[str, str]:
        """
        推断变量类型

        Args:
            code: 函数代码
            local_vars: 局部变量信息

        Returns:
            类型推断结果
        """
        inferred_types = {}

        # 首先添加已知的局部变量类型
        for var in local_vars:
            var_name = var["name"]
            var_type = var["type"]

            # 将变量类型映射为标准类型
            if var_type in self.type_mapping:
                inferred_types[var_name] = self.type_mapping[var_type]
            else:
                inferred_types[var_name] = var_type

        # 分析函数体中的类型转换
        cast_pattern = r"\((\w+[\s\*]*)\)\s*(\w+)"
        for match in re.finditer(cast_pattern, code):
            cast_type = match.group(1).strip()
            var_name = match.group(2).strip()

            # 如果变量不在局部变量列表中，可能是一个表达式或者全局变量
            if var_name not in inferred_types and var_name.isalnum():
                if cast_type in self.type_mapping:
                    inferred_types[var_name] = self.type_mapping[cast_type]
                else:
                    inferred_types[var_name] = cast_type

        # 分析函数调用参数来推断类型
        # 这里需要一个函数签名数据库，暂时跳过

        return inferred_types

    def _extract_function_calls(self, code: str) -> List[str]:
        """
        提取函数调用

        Args:
            code: 函数代码

        Returns:
            调用的函数列表
        """
        # 去除注释
        code_no_comments = re.sub(r"//.*?\n|/\*.*?\*/", "", code, flags=re.DOTALL)

        # 提取函数调用 - 简单版本，不处理复杂嵌套
        call_pattern = r"(\w+)\s*\([^{]*?(?:\)|$)"
        calls = set()

        for match in re.finditer(call_pattern, code_no_comments):
            func_name = match.group(1).strip()

            # 过滤掉控制流关键字和局部变量
            if func_name in ["if", "while", "for", "switch", "return", "sizeof"]:
                continue

            calls.add(func_name)

        return list(calls)

    def analyze_function(self, decompiled_code: str) -> CodeStructure:
        """
        分析反编译后的函数代码，进行结构化处理

        Args:
            decompiled_code: 反编译后的函数代码

        Returns:
            函数的结构化信息
        """
        logger.debug("分析函数代码...")

        # 解析函数签名
        return_type, func_name, params = self._parse_function_signature(decompiled_code)
        logger.debug(f"识别到函数: {func_name}, 返回类型: {return_type}, 参数数量: {len(params)}")

        # 提取函数地址
        addr_match = re.search(r"// Address: (0x[0-9a-fA-F]+)", decompiled_code)
        address = addr_match.group(1) if addr_match else "unknown"

        # 提取局部变量
        local_vars = self._parse_local_variables(decompiled_code)
        logger.debug(f"识别到 {len(local_vars)} 个局部变量")

        # 控制流分析
        control_flow = self._analyze_control_flow(decompiled_code)
        logger.debug(
            f"控制流分析: 复杂度={control_flow['complexity']}, 嵌套深度={control_flow['max_nesting_depth']}"
        )

        # 提取函数调用
        calls = self._extract_function_calls(decompiled_code)
        logger.debug(f"识别到 {len(calls)} 个函数调用")

        # 类型推断
        inferred_types = self._infer_types(decompiled_code, local_vars)

        # 创建结构化信息
        structure = CodeStructure(
            name=func_name,
            address=address,
            signature=f"{return_type} {func_name}(...)",
            decompiled_code=decompiled_code,
            calls=calls,
            parameters=params,
            local_variables=local_vars,
            return_type=return_type,
            has_loops=control_flow["has_loops"],
            has_switches=control_flow["has_switches"],
            complexity=control_flow["complexity"],
            inferred_types=inferred_types,
        )

        return structure

    def analyze_binary(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        分析整个二进制文件，提取结构化信息

        Args:
            file_path: 二进制文件路径
            options: 分析选项

        Returns:
            结构化分析结果
        """
        if options is None:
            options = {}

        logger.info(f"开始分析二进制文件: {file_path}")

        # 使用基础反编译器获取初始结果
        decompile_result = self.decompiler.decompile(file_path, options)

        # 初始化结构化结果
        result = {
            "file_path": file_path,
            "file_name": os.path.basename(file_path),
            "decompiler_used": decompile_result["decompiler_used"],
            "structures": [],  # 结构化的代码结构
            "functions": {},  # 原始结果保留，以便兼容
            "global_variables": decompile_result["global_variables"],
            "data_structures": decompile_result["structures"],
            "entry_point": None,
            "decompile_time": decompile_result["decompile_time"],
            "analysis_time": 0,
        }

        # 记录分析开始时间
        start_time = time.time()

        # 处理入口点
        if decompile_result["entry_point_code"]:
            entry_structure = self.analyze_function(decompile_result["entry_point_code"])
            entry_structure.structure_type = "entry_point"
            result["entry_point"] = entry_structure.to_dict()
            result["structures"].append(entry_structure.to_dict())

        # 处理所有函数
        function_addresses = list(decompile_result["functions"].keys())
        logger.info(f"分析 {len(function_addresses)} 个函数的结构...")

        for addr in function_addresses:
            func_data = decompile_result["functions"][addr]
            decompiled_code = func_data.get("decompiled_code", "")

            if not decompiled_code:
                logger.warning(f"函数 {addr} 没有反编译代码，跳过分析")
                continue

            # 分析函数结构
            try:
                structure = self.analyze_function(decompiled_code)
                structure.size = func_data.get("size", 0)
                structure.address = addr

                # 保存结构化结果
                result["structures"].append(structure.to_dict())

                # 更新原始函数数据
                func_data["structure"] = structure.to_dict()
                result["functions"][addr] = func_data

            except Exception as e:
                logger.error(f"分析函数 {addr} 时出错: {e!s}")
                # 保留原始函数数据
                result["functions"][addr] = func_data

        # 添加分析时间
        result["analysis_time"] = time.time() - start_time
        logger.info(f"二进制分析完成，耗时: {result['analysis_time']:.2f}秒")

        return result

    def get_function_structure(
        self, file_path: str, function_address: str, options: Dict[str, Any] = None
    ) -> CodeStructure:
        """
        获取特定函数的结构化信息

        Args:
            file_path: 二进制文件路径
            function_address: 函数地址
            options: 分析选项

        Returns:
            函数的结构化信息
        """
        if options is None:
            options = {}

        logger.info(f"获取函数 {function_address} 的结构...")

        # 反编译特定函数
        decompiled_code = self.decompiler.decompile_function(file_path, function_address, options)

        # 分析函数结构
        structure = self.analyze_function(decompiled_code)
        structure.address = function_address

        return structure


if __name__ == "__main__":
    # 简单的命令行测试
    import argparse

    parser = argparse.ArgumentParser(description="增强型二进制文件分析工具")
    parser.add_argument("file", help="要分析的文件路径")
    parser.add_argument("--address", help="要分析的函数地址（可选）")
    parser.add_argument("--output", help="输出结果的JSON文件路径（可选）")

    args = parser.parse_args()

    decompiler = EnhancedDecompiler()

    if args.address:
        # 分析特定函数
        structure = decompiler.get_function_structure(args.file, args.address)
        print(json.dumps(structure.to_dict(), indent=2))

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(structure.to_dict(), f, indent=2)
    else:
        # 分析整个文件
        result = decompiler.analyze_binary(args.file)

        print(f"分析完成，使用反编译器: {result['decompiler_used']}")
        print(f"发现 {len(result['structures'])} 个代码结构")
        print(f"包括 {len(result['functions'])} 个函数")

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            print(f"结果已保存到: {args.output}")
