#!/usr/bin/env python3
"""
反编译结果处理器

统一处理和标准化来自不同反编译器的输出，提供一致的数据格式。
支持多种反编译器输出格式，包括Ghidra、Radare2、RetDec等。
"""

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger("binary_analyzer.result_processor")


class DecompilerResultProcessor:
    """反编译结果处理器，用于标准化不同反编译器的输出格式"""

    def __init__(
        self,
        detect_types: bool = True,
        normalize_names: bool = True,
        extract_comments: bool = True,
        include_metadata: bool = True,
    ):
        """
        初始化反编译结果处理器

        Args:
            detect_types: 是否检测和标准化类型
            normalize_names: 是否标准化变量和函数名
            extract_comments: 是否提取注释
            include_metadata: 是否包含元数据
        """
        self.detect_types = detect_types
        self.normalize_names = normalize_names
        self.extract_comments = extract_comments
        self.include_metadata = include_metadata

        # 初始化类型映射
        self._init_type_mappings()

        logger.debug("反编译结果处理器初始化")

    def _init_type_mappings(self) -> None:
        """初始化类型映射表"""
        # 基本类型映射
        self.type_mappings = {
            # C/C++ 基本类型 -> 标准化类型
            "void": "void",
            "char": "int8",
            "signed char": "int8",
            "unsigned char": "uint8",
            "short": "int16",
            "short int": "int16",
            "signed short": "int16",
            "unsigned short": "uint16",
            "int": "int32",
            "signed int": "int32",
            "unsigned int": "uint32",
            "long": "int32",
            "long int": "int32",
            "signed long": "int32",
            "unsigned long": "uint32",
            "long long": "int64",
            "long long int": "int64",
            "signed long long": "int64",
            "unsigned long long": "uint64",
            "float": "float32",
            "double": "float64",
            "long double": "float80",
            "size_t": "uint64",
            "ssize_t": "int64",
            "intptr_t": "int64",
            "uintptr_t": "uint64",
            "bool": "bool",
            "_Bool": "bool",
            "boolean": "bool",
            "byte": "uint8",
            "wchar_t": "wchar",
            "char16_t": "uint16",
            "char32_t": "uint32",
            # 指针类型
            "pointer": "ptr",
            "ptr": "ptr",
            # 未知类型
            "undefined": "unknown",
            "unknown": "unknown",
            # 数组类型
            "array": "array",
            # 结构体和类
            "struct": "struct",
            "class": "class",
            "union": "union",
            "enum": "enum",
        }

        # Ghidra特定类型映射
        self.ghidra_types = {
            "undefined": "unknown",
            "undefined1": "uint8",
            "undefined2": "uint16",
            "undefined4": "uint32",
            "undefined8": "uint64",
            "byte": "int8",
            "word": "int16",
            "dword": "int32",
            "qword": "int64",
            "char": "int8",
            "short": "int16",
            "int": "int32",
            "long": "int32",
            "longlong": "int64",
            "float": "float32",
            "double": "float64",
            "pointer": "ptr",
            "ptr": "ptr",
        }

        # Radare2特定类型映射
        self.radare2_types = {
            "void": "void",
            "char": "int8",
            "int8_t": "int8",
            "uint8_t": "uint8",
            "int16_t": "int16",
            "uint16_t": "uint16",
            "int32_t": "int32",
            "uint32_t": "uint32",
            "int64_t": "int64",
            "uint64_t": "uint64",
            "float": "float32",
            "double": "float64",
        }

        # RetDec特定类型映射
        self.retdec_types = {
            "void": "void",
            "char": "int8",
            "int8_t": "int8",
            "uint8_t": "uint8",
            "int16_t": "int16",
            "uint16_t": "uint16",
            "int32_t": "int32",
            "uint32_t": "uint32",
            "int64_t": "int64",
            "uint64_t": "uint64",
            "float": "float32",
            "double": "float64",
            "unknown": "unknown",
            "i8": "int8",
            "u8": "uint8",
            "i16": "int16",
            "u16": "uint16",
            "i32": "int32",
            "u32": "uint32",
            "i64": "int64",
            "u64": "uint64",
            "f32": "float32",
            "f64": "float64",
        }

    def process_result(
        self,
        decompiler_output: str,
        engine: str,
        binary_path: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        处理反编译结果

        Args:
            decompiler_output: 反编译器输出的代码
            engine: 反编译引擎名称 ("ghidra", "radare2", "retdec")
            binary_path: 二进制文件路径
            options: 反编译选项

        Returns:
            标准化的反编译结果
        """
        if not decompiler_output:
            return {"error": "Empty decompiler output", "success": False}

        # 根据引擎选择处理方法
        engine = engine.lower()
        if engine == "ghidra":
            result = self._process_ghidra_output(decompiler_output)
        elif engine == "radare2":
            result = self._process_radare2_output(decompiler_output)
        elif engine == "retdec":
            result = self._process_retdec_output(decompiler_output)
        else:
            # 默认处理方法
            result = self._process_generic_output(decompiler_output)

        # 添加元数据
        if self.include_metadata:
            metadata = {
                "engine": engine,
                "binary_path": binary_path if binary_path else "unknown",
                "options": options if options else {},
                "success": True,
                "version": "1.0",
            }
            result["metadata"] = metadata

        return result

    def _process_ghidra_output(self, output: str) -> Dict[str, Any]:
        """处理Ghidra反编译输出"""
        # 基本结果结构
        result = {
            "code": output,
            "success": True,
            "functions": [],
            "includes": [],
            "types": [],
            "variables": [],
        }

        # 清理代码（删除Ghidra注释和特殊标记）
        cleaned_code = self._clean_ghidra_code(output)
        result["cleaned_code"] = cleaned_code

        # 提取函数签名
        functions = self._extract_ghidra_functions(cleaned_code)
        if functions:
            result["functions"] = functions

        # 提取变量
        variables = self._extract_ghidra_variables(cleaned_code)
        if variables:
            result["variables"] = variables

        # 提取注释（如果启用）
        if self.extract_comments:
            comments = self._extract_comments(output)
            if comments:
                result["comments"] = comments

        # 提取类型定义
        types = self._extract_ghidra_types(cleaned_code)
        if types:
            result["types"] = types

        return result

    def _clean_ghidra_code(self, code: str) -> str:
        """清理Ghidra代码，删除特殊标记和注释"""
        # 删除Ghidra内联注释（// @xxxx:）
        code = re.sub(r"//\s*@[a-fA-F0-9]+:", "", code)

        # 删除Ghidra特有的地址注释（/* 0x12345 */）
        code = re.sub(r"/\*\s*0x[a-fA-F0-9]+\s*\*/", "", code)

        # 删除Ghidra自动变量命名前缀（如DAT_, LAB_, FUN_）
        # 这里不删除，因为可能会影响代码正确性，而是在变量提取时标准化

        # 删除连续空行
        code = re.sub(r"\n\s*\n+", "\n\n", code)

        return code.strip()

    def _extract_ghidra_functions(self, code: str) -> List[Dict[str, Any]]:
        """从Ghidra代码中提取函数信息"""
        functions = []

        # 匹配函数声明/定义
        # 形如: "return_type function_name(param_type param_name, ...)"
        function_pattern = r"(\w+(?:\s+\w+)*)\s+(\w+)\s*\(([^)]*)\)"
        matches = re.finditer(function_pattern, code)

        for match in matches:
            return_type, func_name, params_str = match.groups()

            # 标准化返回类型
            if self.detect_types:
                return_type = self._normalize_type(return_type, "ghidra")

            # 处理参数
            params = []
            if params_str.strip():
                param_items = [p.strip() for p in params_str.split(",")]
                for param in param_items:
                    if not param:
                        continue

                    # 尝试解析参数类型和名称
                    param_parts = param.split()
                    if len(param_parts) >= 2:
                        param_type = " ".join(param_parts[:-1])
                        param_name = param_parts[-1]

                        # 删除参数名称中的指针符号
                        param_name = param_name.replace("*", "")

                        # 标准化参数类型
                        if self.detect_types:
                            param_type = self._normalize_type(param_type, "ghidra")

                        params.append({"name": param_name, "type": param_type})
                    else:
                        # 只有类型没有名称
                        params.append(
                            {
                                "name": f"param{len(params)}",
                                "type": (
                                    param
                                    if self.detect_types
                                    else self._normalize_type(param, "ghidra")
                                ),
                            }
                        )

            # 查找函数体范围（简单启发式方法）
            # 在实际应用中，可能需要更复杂的括号匹配算法
            func_pos = match.start()
            open_brace_pos = code.find("{", func_pos)
            if open_brace_pos != -1:
                # 找到对应的闭括号
                open_count = 1
                close_brace_pos = -1

                for i in range(open_brace_pos + 1, len(code)):
                    if code[i] == "{":
                        open_count += 1
                    elif code[i] == "}":
                        open_count -= 1
                        if open_count == 0:
                            close_brace_pos = i
                            break

                if close_brace_pos != -1:
                    body = code[open_brace_pos : close_brace_pos + 1]
                else:
                    body = ""
            else:
                body = ""

            # 构建函数信息
            function_info = {
                "name": func_name,
                "return_type": return_type,
                "parameters": params,
                "signature": f"{return_type} {func_name}({params_str})",
                "body_length": len(body),
            }

            # 尝试检测函数是否为内联函数
            if "inline" in code[:func_pos].split("\n")[-1]:
                function_info["is_inline"] = True

            functions.append(function_info)

        return functions

    def _extract_ghidra_variables(self, code: str) -> List[Dict[str, Any]]:
        """从Ghidra代码中提取变量信息"""
        variables = []

        # 匹配全局变量声明
        # 形如: "type name;" 或 "type name = value;"
        var_pattern = r"(\w+(?:\s+\w+)*)\s+(\w+)(?:\s*=\s*([^;]+))?\s*;"

        matches = re.finditer(var_pattern, code)
        for match in matches:
            var_type, var_name, var_value = match.groups()

            # 过滤掉函数声明（通常后面跟着括号）
            if code[match.end() :].lstrip().startswith("("):
                continue

            # 标准化类型
            if self.detect_types:
                var_type = self._normalize_type(var_type, "ghidra")

            var_info = {"name": var_name, "type": var_type, "global": True}

            if var_value:
                var_info["initial_value"] = var_value.strip()

            variables.append(var_info)

        # 匹配局部变量声明
        # 首先找到所有函数
        function_pattern = r"(\w+(?:\s+\w+)*)\s+(\w+)\s*\(([^)]*)\)\s*{"
        func_matches = list(re.finditer(function_pattern, code))

        for i, func_match in enumerate(func_matches):
            func_start = func_match.end()

            # 确定函数结束位置
            if i < len(func_matches) - 1:
                next_func_start = func_matches[i + 1].start()
                func_code = code[func_start:next_func_start]
            else:
                func_code = code[func_start:]

            # 在函数体内匹配局部变量
            local_vars = re.finditer(var_pattern, func_code)
            for local_var in local_vars:
                var_type, var_name, var_value = local_var.groups()

                # 过滤掉函数声明
                if func_code[local_var.end() :].lstrip().startswith("("):
                    continue

                # 标准化类型
                if self.detect_types:
                    var_type = self._normalize_type(var_type, "ghidra")

                var_info = {
                    "name": var_name,
                    "type": var_type,
                    "global": False,
                    "function": func_match.group(2),  # 函数名
                }

                if var_value:
                    var_info["initial_value"] = var_value.strip()

                variables.append(var_info)

        return variables

    def _extract_ghidra_types(self, code: str) -> List[Dict[str, Any]]:
        """从Ghidra代码中提取类型定义"""
        types = []

        # 匹配结构体定义
        struct_pattern = r"struct\s+(\w+)\s*{([^}]*)}"
        struct_matches = re.finditer(struct_pattern, code)

        for match in struct_matches:
            struct_name, struct_body = match.groups()

            # 解析结构体成员
            members = []
            for line in struct_body.split(";"):
                line = line.strip()
                if not line:
                    continue

                # 简单解析成员（类型和名称）
                parts = line.split()
                if len(parts) >= 2:
                    member_type = " ".join(parts[:-1])
                    member_name = parts[-1]

                    # 标准化类型
                    if self.detect_types:
                        member_type = self._normalize_type(member_type, "ghidra")

                    members.append({"name": member_name, "type": member_type})

            types.append({"name": struct_name, "kind": "struct", "members": members})

        # 匹配枚举定义
        enum_pattern = r"enum\s+(\w+)\s*{([^}]*)}"
        enum_matches = re.finditer(enum_pattern, code)

        for match in enum_matches:
            enum_name, enum_body = match.groups()

            # 解析枚举值
            values = []
            for item in enum_body.split(","):
                item = item.strip()
                if not item:
                    continue

                # 处理形如 "NAME = VALUE" 的枚举项
                parts = item.split("=")
                enum_item_name = parts[0].strip()

                enum_item = {"name": enum_item_name}

                if len(parts) > 1:
                    enum_item["value"] = parts[1].strip()

                values.append(enum_item)

            types.append({"name": enum_name, "kind": "enum", "values": values})

        # 匹配typedef
        typedef_pattern = r"typedef\s+([^;]+)\s+(\w+);"
        typedef_matches = re.finditer(typedef_pattern, code)

        for match in typedef_matches:
            original_type, new_type = match.groups()

            # 标准化类型
            if self.detect_types:
                original_type = self._normalize_type(original_type, "ghidra")

            types.append({"name": new_type, "kind": "typedef", "original_type": original_type})

        return types

    def _process_radare2_output(self, output: str) -> Dict[str, Any]:
        """处理Radare2反编译输出"""
        # 基本结果结构
        result = {
            "code": output,
            "success": True,
            "functions": [],
            "includes": [],
            "types": [],
            "variables": [],
        }

        # 清理代码
        cleaned_code = self._clean_radare2_code(output)
        result["cleaned_code"] = cleaned_code

        # 提取函数
        functions = self._extract_radare2_functions(cleaned_code)
        if functions:
            result["functions"] = functions

        # 提取变量
        variables = self._extract_radare2_variables(cleaned_code)
        if variables:
            result["variables"] = variables

        # 提取注释
        if self.extract_comments:
            comments = self._extract_comments(output)
            if comments:
                result["comments"] = comments

        return result

    def _clean_radare2_code(self, code: str) -> str:
        """清理Radare2代码"""
        # 删除注释行
        code = re.sub(r"//.*$", "", code, flags=re.MULTILINE)

        # 删除多行注释
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)

        # 删除Radare2特有的地址标签（如[0x12345]）
        code = re.sub(r"\[\s*0x[a-fA-F0-9]+\s*\]", "", code)

        # 删除连续空行
        code = re.sub(r"\n\s*\n+", "\n\n", code)

        return code.strip()

    def _extract_radare2_functions(self, code: str) -> List[Dict[str, Any]]:
        """从Radare2代码中提取函数信息"""
        functions = []

        # Radare2的函数定义通常是这样的形式：
        # "fcn.XXXXXXXX (arg1, arg2)"
        # 或者是已解析的符号："sym.func_name (arg1, arg2)"
        function_pattern = r"(fcn|sym)\.(\w+)\s*\(([^)]*)\)"
        matches = re.finditer(function_pattern, code)

        for match in matches:
            prefix, func_name, params_str = match.groups()

            # 构建函数信息
            function_info = {
                "name": f"{prefix}.{func_name}",
                "original_name": func_name,
                "parameters": [],
            }

            # 处理参数
            if params_str.strip():
                params = []
                param_items = [p.strip() for p in params_str.split(",")]
                for i, param in enumerate(param_items):
                    if not param:
                        continue

                    # Radare2通常不提供参数类型
                    params.append({"name": param, "type": "unknown"})

                function_info["parameters"] = params

            functions.append(function_info)

        return functions

    def _extract_radare2_variables(self, code: str) -> List[Dict[str, Any]]:
        """从Radare2代码中提取变量信息"""
        # Radare2的变量形式依赖于分析级别，可能是简单的地址引用或已解析的变量名
        # 这里实现一个简单的版本
        variables = []

        # 查找局部变量定义，形如 "local_XXh"
        var_pattern = r"local_([a-fA-F0-9]+)h"
        var_matches = set(re.findall(var_pattern, code))

        for var_offset in var_matches:
            variables.append(
                {
                    "name": f"local_{var_offset}h",
                    "type": "unknown",
                    "offset": int(var_offset, 16),
                    "global": False,
                }
            )

        # 查找全局变量/内存引用
        globals_pattern = r"(obj|addr|aav)\.\w+\s"
        global_matches = set(re.findall(globals_pattern, code))

        for global_var in global_matches:
            variables.append({"name": global_var.strip(), "type": "unknown", "global": True})

        return variables

    def _process_retdec_output(self, output: str) -> Dict[str, Any]:
        """处理RetDec反编译输出"""
        # 基本结果结构
        result = {
            "code": output,
            "success": True,
            "functions": [],
            "includes": [],
            "types": [],
            "variables": [],
        }

        # 清理代码
        cleaned_code = self._clean_retdec_code(output)
        result["cleaned_code"] = cleaned_code

        # 提取include语句
        includes = re.findall(r'#include\s+[<"]([^>"]+)[>"]', cleaned_code)
        if includes:
            result["includes"] = includes

        # 提取函数
        functions = self._extract_retdec_functions(cleaned_code)
        if functions:
            result["functions"] = functions

        # 提取变量
        variables = self._extract_retdec_variables(cleaned_code)
        if variables:
            result["variables"] = variables

        # 提取注释
        if self.extract_comments:
            comments = self._extract_comments(output)
            if comments:
                result["comments"] = comments

        # 提取类型定义
        types = self._extract_retdec_types(cleaned_code)
        if types:
            result["types"] = types

        return result

    def _clean_retdec_code(self, code: str) -> str:
        """清理RetDec代码"""
        # 删除单行注释
        code = re.sub(r"//.*$", "", code, flags=re.MULTILINE)

        # 删除多行注释
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)

        # 删除RetDec的地址注释（// [0x12345]）
        code = re.sub(r"//\s*\[\s*0x[a-fA-F0-9]+\s*\].*$", "", code, flags=re.MULTILINE)

        # 删除空行
        code = re.sub(r"\n\s*\n+", "\n\n", code)

        return code.strip()

    def _extract_retdec_functions(self, code: str) -> List[Dict[str, Any]]:
        """从RetDec代码中提取函数信息"""
        functions = []

        # RetDec的函数定义通常是标准C格式
        # "return_type function_name(param_type param_name, ...)"
        function_pattern = r"(\w+(?:\s+\w+)*)\s+(\w+)\s*\(([^)]*)\)"
        matches = re.finditer(function_pattern, code)

        for match in matches:
            return_type, func_name, params_str = match.groups()

            # 跳过没有函数体的声明（通常以分号结尾）
            if code[match.end() :].lstrip().startswith(";"):
                continue

            # 标准化返回类型
            if self.detect_types:
                return_type = self._normalize_type(return_type, "retdec")

            # 处理参数
            params = []
            if params_str.strip():
                param_items = [p.strip() for p in params_str.split(",")]
                for param in param_items:
                    if not param or param == "void":
                        continue

                    # 尝试解析参数类型和名称
                    param_parts = param.split()
                    if len(param_parts) >= 2:
                        param_type = " ".join(param_parts[:-1])
                        param_name = param_parts[-1]

                        # 删除参数名称中的指针符号
                        param_name = param_name.replace("*", "")

                        # 标准化参数类型
                        if self.detect_types:
                            param_type = self._normalize_type(param_type, "retdec")

                        params.append({"name": param_name, "type": param_type})
                    else:
                        # 只有类型没有名称
                        params.append(
                            {
                                "name": f"param{len(params)}",
                                "type": (
                                    param
                                    if not self.detect_types
                                    else self._normalize_type(param, "retdec")
                                ),
                            }
                        )

            # 构建函数信息
            function_info = {
                "name": func_name,
                "return_type": return_type,
                "parameters": params,
                "signature": f"{return_type} {func_name}({params_str})",
            }

            functions.append(function_info)

        return functions

    def _extract_retdec_variables(self, code: str) -> List[Dict[str, Any]]:
        """从RetDec代码中提取变量信息"""
        variables = []

        # 匹配全局变量声明
        var_pattern = r"(\w+(?:\s+\w+)*)\s+(\w+)(?:\s*=\s*([^;]+))?\s*;"

        # 找到所有函数定义
        function_pattern = r"(\w+(?:\s+\w+)*)\s+(\w+)\s*\(([^)]*)\)\s*{"
        func_matches = list(re.finditer(function_pattern, code))

        # 外部全局变量
        for i, func_match in enumerate(func_matches):
            if i == 0:
                global_section = code[: func_match.start()]
            else:
                continue

            global_vars = re.finditer(var_pattern, global_section)
            for var_match in global_vars:
                var_type, var_name, var_value = var_match.groups()

                # 过滤掉不是变量的声明
                if re.search(r"\b(typedef|struct|union|enum)\b", var_type):
                    continue

                # 标准化类型
                if self.detect_types:
                    var_type = self._normalize_type(var_type, "retdec")

                var_info = {"name": var_name, "type": var_type, "global": True}

                if var_value:
                    var_info["initial_value"] = var_value.strip()

                variables.append(var_info)

        # 局部变量
        for i, func_match in enumerate(func_matches):
            func_start = func_match.end()
            func_name = func_match.group(2)

            # 确定函数结束位置
            if i < len(func_matches) - 1:
                next_func_start = func_matches[i + 1].start()
                func_code = code[func_start:next_func_start]
            else:
                func_code = code[func_start:]

            # 在函数体内匹配局部变量
            local_vars = re.finditer(var_pattern, func_code)
            for local_var in local_vars:
                var_type, var_name, var_value = local_var.groups()

                # 过滤掉不是变量的声明
                if re.search(r"\b(typedef|struct|union|enum)\b", var_type):
                    continue

                # 标准化类型
                if self.detect_types:
                    var_type = self._normalize_type(var_type, "retdec")

                var_info = {
                    "name": var_name,
                    "type": var_type,
                    "global": False,
                    "function": func_name,
                }

                if var_value:
                    var_info["initial_value"] = var_value.strip()

                variables.append(var_info)

        return variables

    def _extract_retdec_types(self, code: str) -> List[Dict[str, Any]]:
        """从RetDec代码中提取类型定义"""
        # 类似于Ghidra类型提取
        return self._extract_ghidra_types(code)

    def _process_generic_output(self, output: str) -> Dict[str, Any]:
        """处理通用反编译输出"""
        # 基本结果结构
        result = {"code": output, "success": True}

        # 清理代码
        cleaned_code = self._clean_generic_code(output)
        result["cleaned_code"] = cleaned_code

        # 提取include语句
        includes = re.findall(r'#include\s+[<"]([^>"]+)[>"]', cleaned_code)
        if includes:
            result["includes"] = includes

        # 尝试通用函数提取
        functions = self._extract_generic_functions(cleaned_code)
        if functions:
            result["functions"] = functions

        # 尝试通用变量提取
        variables = self._extract_generic_variables(cleaned_code)
        if variables:
            result["variables"] = variables

        # 提取注释
        if self.extract_comments:
            comments = self._extract_comments(output)
            if comments:
                result["comments"] = comments

        return result

    def _clean_generic_code(self, code: str) -> str:
        """清理通用反编译代码"""
        # 删除单行注释
        code = re.sub(r"//.*$", "", code, flags=re.MULTILINE)

        # 删除多行注释
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)

        # 删除空行
        code = re.sub(r"\n\s*\n+", "\n\n", code)

        return code.strip()

    def _extract_generic_functions(self, code: str) -> List[Dict[str, Any]]:
        """从通用代码中提取函数信息"""
        # 尝试识别C风格函数
        return self._extract_ghidra_functions(code)

    def _extract_generic_variables(self, code: str) -> List[Dict[str, Any]]:
        """从通用代码中提取变量信息"""
        # 尝试识别C风格变量
        return self._extract_ghidra_variables(code)

    def _extract_comments(self, code: str) -> List[Dict[str, Any]]:
        """提取代码中的注释"""
        comments = []

        # 提取单行注释
        line_comments = re.finditer(r"//(.*)$", code, flags=re.MULTILINE)
        for match in line_comments:
            comment_text = match.group(1).strip()
            if comment_text:
                comments.append({"type": "line", "text": comment_text, "position": match.start()})

        # 提取多行注释
        block_comments = re.finditer(r"/\*(.*?)\*/", code, flags=re.DOTALL)
        for match in block_comments:
            comment_text = match.group(1).strip()
            if comment_text:
                comments.append({"type": "block", "text": comment_text, "position": match.start()})

        return comments

    def _normalize_type(self, type_str: str, engine: str = "generic") -> str:
        """标准化类型名称"""
        if not self.detect_types:
            return type_str

        # 预处理：删除const, volatile等修饰符
        type_str = re.sub(r"\bconst\b", "", type_str)
        type_str = re.sub(r"\bvolatile\b", "", type_str)
        type_str = type_str.strip()

        # 根据引擎选择类型映射
        if engine == "ghidra":
            type_map = self.ghidra_types
        elif engine == "radare2":
            type_map = self.radare2_types
        elif engine == "retdec":
            type_map = self.retdec_types
        else:
            type_map = self.type_mappings

        # 检查指针类型
        is_pointer = "*" in type_str
        pointer_count = type_str.count("*")

        # 去除指针符号进行查找
        base_type = type_str.replace("*", "").strip()

        # 在映射中查找
        if base_type in type_map:
            normalized = type_map[base_type]
        elif base_type in self.type_mappings:
            normalized = self.type_mappings[base_type]
        else:
            normalized = base_type

        # 添加指针修饰
        if is_pointer:
            if pointer_count == 1:
                return f"ptr<{normalized}>"
            return f"ptr<{pointer_count}, {normalized}>"

        return normalized


# 导出
__all__ = ["DecompilerResultProcessor"]
