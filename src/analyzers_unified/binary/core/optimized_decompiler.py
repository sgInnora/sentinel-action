#!/usr/bin/env python3
"""
优化型二进制反编译器
-----------------

提供高度优化的二进制反编译功能，专注于：
1. 更清晰的代码结构和变量命名
2. 提升类型推断精确度
3. 优化反编译结果的一致性和可读性
4. 高性能缓存机制和并行处理
5. 强大的错误恢复和备用方案
"""

import concurrent.futures
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 导入基础反编译器
try:
    from src.core.binary_analysis.decompiler import Decompiler
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    Decompiler = None
from src.analyzers_unified.binary.core.enhanced_decompiler import CodeStructure, EnhancedDecompiler


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("optimized-decompiler")


class DecompilationCache:
    """高性能反编译结果缓存"""

    def __init__(self, cache_dir: Optional[str] = None, max_size: int = 100) -> None:
        """
        初始化缓存

        Args:
            cache_dir: 缓存目录，默认使用系统临时目录下的子目录
            max_size: 最大缓存条目数
        """
        if cache_dir:
            self.cache_dir = Path(cache_dir)
        else:
            self.cache_dir = Path(tempfile.gettempdir()) / "decompiler_cache"

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.max_size = max_size
        self.index_file = self.cache_dir / "index.json"
        self.cache_index = self._load_index()

        logger.debug(f"缓存初始化于: {self.cache_dir}")

    def _load_index(self) -> Dict[str, Dict[str, Any]]:
        """加载缓存索引"""
        if self.index_file.exists():
            try:
                with open(self.index_file, encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"加载缓存索引失败: {e}, 将创建新索引")

        return {}

    def _save_index(self) -> None:
        """保存缓存索引"""
        try:
            with open(self.index_file, "w", encoding="utf-8") as f:
                json.dump(self.cache_index, f)
        except Exception as e:
            logger.warning(f"保存缓存索引失败: {e}")

    def _get_key(
        self,
        file_path: str,
        function_address: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> str:
        """生成缓存键"""
        # 计算文件的MD5
        try:
            with open(file_path, "rb") as f:
                file_hash = hashlib.md5(f.read()).hexdigest()  # nosec B324
        except Exception:
            # 如果无法读取文件，使用文件路径
            file_hash = hashlib.md5(file_path.encode()).hexdigest()  # nosec B324

        # 构建键
        key_parts = [file_hash]

        if function_address:
            key_parts.append(str(function_address))

        if options:
            # 确保选项的顺序一致，以便生成相同的键
            options_str = json.dumps(options, sort_keys=True)
            key_parts.append(hashlib.md5(options_str.encode()).hexdigest())  # nosec B324

        return "_".join(key_parts)

    def get(
        self,
        file_path: str,
        function_address: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        获取缓存的反编译结果

        Args:
            file_path: 二进制文件路径
            function_address: 可选的函数地址
            options: 反编译选项

        Returns:
            缓存的结果或None
        """
        key = self._get_key(file_path, function_address, options)

        if key in self.cache_index:
            cache_file = self.cache_dir / f"{key}.json"
            if cache_file.exists():
                try:
                    with open(cache_file, encoding="utf-8") as f:
                        cache_data = json.load(f)

                    # 更新访问时间
                    self.cache_index[key]["last_access"] = time.time()
                    self._save_index()

                    logger.debug(f"缓存命中: {os.path.basename(file_path)}")
                    return cache_data
                except Exception as e:
                    logger.warning(f"读取缓存文件失败: {e}")

        return None

    def put(
        self,
        file_path: str,
        result: Dict[str, Any],
        function_address: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        将反编译结果存入缓存

        Args:
            file_path: 二进制文件路径
            result: 反编译结果
            function_address: 可选的函数地址
            options: 反编译选项
        """
        key = self._get_key(file_path, function_address, options)
        cache_file = self.cache_dir / f"{key}.json"

        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(result, f)

            self.cache_index[key] = {
                "file_path": file_path,
                "function_address": function_address,
                "created": time.time(),
                "last_access": time.time(),
                "cache_file": str(cache_file),
                "file_size": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
            }

            self._save_index()
            logger.debug(f"缓存存储: {os.path.basename(file_path)}")

            # 清理缓存
            self._cleanup_cache()
        except Exception as e:
            logger.warning(f"保存到缓存失败: {e}")

    def invalidate(self, file_path: str) -> None:
        """
        使文件的所有缓存失效

        Args:
            file_path: 二进制文件路径
        """
        # 计算文件的MD5
        try:
            with open(file_path, "rb") as f:
                file_hash = hashlib.md5(f.read()).hexdigest()  # nosec B324
        except Exception:
            # 如果无法读取文件，使用文件路径
            file_hash = hashlib.md5(file_path.encode()).hexdigest()  # nosec B324

        # 删除所有与此文件相关的缓存
        keys_to_remove = []
        for key, info in self.cache_index.items():
            if key.startswith(file_hash):
                cache_file = Path(info["cache_file"])
                if cache_file.exists():
                    try:
                        cache_file.unlink()
                    except Exception as e:
                        logger.warning(f"删除缓存文件 {cache_file} 失败: {e}")

                keys_to_remove.append(key)

        # 更新索引
        for key in keys_to_remove:
            del self.cache_index[key]

        self._save_index()
        logger.debug(f"使文件缓存失效: {os.path.basename(file_path)}")

    def clear(self) -> None:
        """清空所有缓存"""
        for key, info in self.cache_index.items():
            cache_file = Path(info["cache_file"])
            if cache_file.exists():
                try:
                    cache_file.unlink()
                except Exception as e:
                    logger.warning(f"删除缓存文件 {cache_file} 失败: {e}")

        self.cache_index = {}
        self._save_index()
        logger.debug("清空所有缓存")

    def _cleanup_cache(self) -> None:
        """清理过期和超额的缓存项"""
        if len(self.cache_index) <= self.max_size:
            return

        # 根据最后访问时间排序
        sorted_items = sorted(self.cache_index.items(), key=lambda x: x[1]["last_access"])

        # 删除最旧的项
        to_remove = sorted_items[: len(sorted_items) - self.max_size]
        for key, info in to_remove:
            cache_file = Path(info["cache_file"])
            if cache_file.exists():
                try:
                    cache_file.unlink()
                except Exception as e:
                    logger.warning(f"删除缓存文件 {cache_file} 失败: {e}")

            del self.cache_index[key]

        self._save_index()
        logger.debug(f"清理了 {len(to_remove)} 个过期缓存项")


class CodeOptimizer:
    """反编译代码优化器"""

    def __init__(self) -> None:
        """初始化代码优化器"""
        # C语言运算符优先级
        self.operator_precedence = {
            "[]": 1,
            "()": 1,
            ".": 1,
            "->": 1,
            "!": 2,
            "~": 2,
            "++": 2,
            "--": 2,
            "+": 2,
            "-": 2,
            "&": 2,
            "*": 2,
            "*": 3,
            "/": 3,
            "%": 3,
            "+": 4,
            "-": 4,
            "<<": 5,
            ">>": 5,
            "<": 6,
            "<=": 6,
            ">": 6,
            ">=": 6,
            "==": 7,
            "!=": 7,
            "&": 8,
            "^": 9,
            "|": 10,
            "&&": 11,
            "||": 12,
            "?:": 13,
            "=": 14,
            "+=": 14,
            "-=": 14,
            "*=": 14,
            "/=": 14,
            "%=": 14,
            "<<=": 14,
            ">>=": 14,
            "&=": 14,
            "^=": 14,
            "|=": 14,
            ",": 15,
        }

        # 缩写变量名映射到更有意义的名称
        self.variable_name_improvements = {
            r"\bv\d+\b": "var",
            r"\bi\d*\b": "index",
            r"\bj\d*\b": "index2",
            r"\bk\d*\b": "index3",
            r"\bp\d*\b": "ptr",
            r"\bcnt\b": "count",
            r"\bidx\b": "index",
            r"\btmp\b": "temp",
            r"\bbuf\b": "buffer",
            r"\bsz\b": "size",
            r"\blen\b": "length",
            r"\bres\b": "result",
            r"\bret\b": "result",
            r"\bdst\b": "destination",
            r"\bsrc\b": "source",
        }

        # 已知的类型格式化样式
        self.type_formatting = {
            # 指针类型对齐
            r"(\w+)\s+\*": r"\1* ",
            # 多级指针对齐
            r"\*\s+\*": r"**",
            # unsigned简写
            r"unsigned int": r"uint32_t",
            r"unsigned short": r"uint16_t",
            r"unsigned char": r"uint8_t",
            r"unsigned long long": r"uint64_t",
        }

        # 常见函数匹配模式和更多有意义的命名
        self.function_patterns = {
            r"sub_([0-9a-fA-F]+)": lambda m: f"func_{m.group(1).lower()}",
            r"FUN_([0-9a-fA-F]+)": lambda m: f"function_{m.group(1).lower()}",
            r"j_(\w+)": lambda m: f"{m.group(1)}",  # 删除j_前缀（跳转）
        }

        # 常见的代码简化规则
        self.code_simplifications = [
            # 删除多余的括号，例如 ((x + y)) -> (x + y)
            (r"\(\(([^()]+)\)\)", r"(\1)"),
            # 简化不必要的强制类型转换，例如 (int)(int)x -> (int)x
            (
                r"\((int|char|short|long|float|double|void)\)\((int|char|short|long|float|double|void)\)",
                r"(\1)",
            ),
            # 简化布尔表达式，例如 (x != 0) == 1 -> x != 0
            (r"\(([^()]+) != 0\) == 1", r"\1 != 0"),
            (r"\(([^()]+) == 0\) == 0", r"\1 != 0"),
            # 简化内存分配和释放
            (r"malloc\(sizeof\((\w+)\) \* ([^)]+)\)", r"calloc(\2, sizeof(\1))"),
            # 简化一元操作符，例如 !(x == 0) -> x != 0
            (r"!\(([^()]+) == ([^()]+)\)", r"\1 != \2"),
            (r"!\(([^()]+) != ([^()]+)\)", r"\1 == \2"),
        ]

    def optimize_function_name(self, name: str) -> str:
        """
        优化函数名称

        Args:
            name: 原始函数名

        Returns:
            优化后的函数名
        """
        for pattern, replacement in self.function_patterns.items():
            if callable(replacement):
                match = re.match(pattern, name)
                if match:
                    return replacement(match)
            else:
                name = re.sub(pattern, replacement, name)

        return name

    def optimize_variable_names(self, code: str) -> str:
        """
        优化变量名称，使其更有意义

        Args:
            code: 原始代码

        Returns:
            优化后的代码
        """
        # 提取所有变量声明
        declarations = {}
        decl_pattern = r"((?:unsigned\s+)?(?:char|short|int|long|float|double|void|size_t|uint\d+_t|int\d+_t)[*\s]+)(\w+)(?:\[|\s*=|\s*;|\s*,)"

        for match in re.finditer(decl_pattern, code):
            var_type = match.group(1).strip()
            var_name = match.group(2).strip()
            declarations[var_name] = var_type

        # 对每个变量使用更有意义的名称
        result = code
        for pattern, new_base in self.variable_name_improvements.items():
            # 只替换声明的变量
            for var_name in declarations.keys():
                if re.match(pattern, var_name):
                    var_type = declarations[var_name]
                    # 根据类型自定义变量名
                    type_specific_name = self._get_type_specific_name(var_type, new_base)

                    # 在整个代码中替换变量名
                    result = re.sub(r"\b" + re.escape(var_name) + r"\b", type_specific_name, result)

        return result

    def _get_type_specific_name(self, var_type: str, base_name: str) -> str:
        """
        根据类型生成更具体的变量名

        Args:
            var_type: 变量类型
            base_name: 基础变量名

        Returns:
            自定义变量名
        """
        if "*" in var_type:
            if base_name != "ptr":
                return f"{base_name}_ptr"
            return base_name

        # 根据类型添加前缀
        if "char" in var_type:
            if "unsigned" in var_type or "uint8_t" in var_type:
                return f"byte_{base_name}" if base_name != "byte" else base_name
            return f"ch_{base_name}" if base_name != "char" else base_name

        if "int" in var_type or "short" in var_type or "long" in var_type:
            # 已经有合适名称的不修改
            if base_name in ["index", "count", "size", "length"]:
                return base_name
            return f"int_{base_name}"

        if "float" in var_type or "double" in var_type:
            return f"float_{base_name}"

        return base_name

    def format_code(self, code: str) -> str:
        """
        格式化和美化代码

        Args:
            code: 原始代码

        Returns:
            格式化后的代码
        """
        # 统一类型格式
        formatted = code
        for pattern, replacement in self.type_formatting.items():
            formatted = re.sub(pattern, replacement, formatted)

        # 应用代码简化规则
        for pattern, replacement in self.code_simplifications:
            formatted = re.sub(pattern, replacement, formatted)

        # 调整缩进和空格
        lines = formatted.split("\n")
        result_lines = []
        indent_level = 0

        for line in lines:
            # 调整大括号
            stripped = line.strip()

            # 减少缩进的情况 - 本行包含结束大括号且不包含开始大括号
            if "}" in stripped and "{" not in stripped:
                indent_level = max(0, indent_level - 1)

            # 构建带适当缩进的行
            indent = "  " * indent_level
            if stripped:
                result_lines.append(indent + stripped)
            else:
                # 保留空行
                result_lines.append("")

            # 增加缩进的情况 - 本行以开始大括号结束
            if stripped.endswith("{"):
                indent_level += 1

        return "\n".join(result_lines)

    def optimize_control_flow(self, code: str) -> str:
        """
        优化控制流结构

        Args:
            code: 原始代码

        Returns:
            优化后的代码
        """
        improved = code

        # 优化if-else链
        improved = self._optimize_if_else_chains(improved)

        # 优化循环结构
        improved = self._optimize_loops(improved)

        # 优化switch语句
        improved = self._optimize_switches(improved)

        # 移除冗余控制流
        improved = self._remove_redundant_control_flow(improved)

        return improved

    def _optimize_if_else_chains(self, code: str) -> str:
        """优化if-else链"""
        # 将复杂的if-else if-else链简化
        # 例如：if (x == 1) { ... } else { if (x == 2) { ... } else { ... } }
        # 替换为：if (x == 1) { ... } else if (x == 2) { ... } else { ... }

        pattern = r"else\s*{\s*if\s+"
        replacement = "else if "
        return re.sub(pattern, replacement, code)

    def _optimize_loops(self, code: str) -> str:
        """优化循环结构"""
        # 识别并重写常见的循环模式
        improved = code

        # 将 while(1) { if (condition) break; ... } 转换为 while(!condition) { ... }
        pattern = r"while\s*\(\s*1\s*\)\s*{\s*if\s*\(([^)]+)\)\s*break;\s*([\s\S]*?)\s*}"
        replacement = r"while(!(\1)) {\2}"
        improved = re.sub(pattern, replacement, improved)

        # 识别并改写常见的for循环模式，例如 int i = 0; while (i < n) { ... i++ }
        # 转为 for (int i = 0; i < n; i++) { ... }
        pattern = r"(int\s+(\w+)\s*=\s*([^;]+);)\s*while\s*\(\s*\2\s*<\s*([^)]+)\s*\)\s*{\s*([\s\S]*?)\s*\2\+\+;\s*}"
        replacement = r"for (\1 \2 < \4; \2++) {\5}"
        improved = re.sub(pattern, replacement, improved)

        return improved

    def _optimize_switches(self, code: str) -> str:
        """优化switch语句"""
        # 将一系列if-else if转换为switch语句
        # 例如：if (x == 1) { ... } else if (x == 2) { ... } else if (x == 3) { ... }
        # 转换为：switch(x) { case 1: ... break; case 2: ... break; case 3: ... break; }

        # 这需要复杂的分析，为简单起见，我们只做一些基本规整
        improved = code

        # 确保每个case后面有break
        pattern = r"(case\s+[^:]+:[\s\S]*?)(?=case|default|})(?!\s*break;)"
        replacement = r"\1break;"
        improved = re.sub(pattern, replacement, improved)

        return improved

    def _remove_redundant_control_flow(self, code: str) -> str:
        """移除冗余控制流"""
        improved = code

        # 移除空的if块：if (condition) { }
        pattern = r"if\s*\([^)]+\)\s*{\s*}"
        replacement = ""
        improved = re.sub(pattern, replacement, improved)

        # 移除无用的else块：else { }
        pattern = r"else\s*{\s*}"
        replacement = ""
        improved = re.sub(pattern, replacement, improved)

        # 合并相邻的if语句（如果条件相同）
        pattern = r"if\s*\(([^)]+)\)\s*{([\s\S]*?)}\s*if\s*\(\1\)\s*{([\s\S]*?)}"
        replacement = r"if (\1) {\2\3}"
        improved = re.sub(pattern, replacement, improved)

        return improved

    def optimize_type_information(self, code: str) -> str:
        """
        优化类型信息

        Args:
            code: 原始代码

        Returns:
            优化后的代码
        """
        # 用更具体的类型替换通用类型
        improved = code

        # 例如: 将char用于字符串时替换为char*
        pattern = r'char\s+(\w+)(?!\[)(?=\s*=\s*")'
        replacement = r"char* \1"
        improved = re.sub(pattern, replacement, improved)

        # 使用标准类型替换平台相关类型
        replacements = {
            "unsigned int": "uint32_t",
            "unsigned short": "uint16_t",
            "unsigned char": "uint8_t",
            "unsigned long long": "uint64_t",
            "signed int": "int32_t",
            "signed short": "int16_t",
            "signed char": "int8_t",
            "signed long long": "int64_t",
            "long long": "int64_t",
            "int ": "int32_t ",  # 注意空格，避免影响如int32_t的模式
            "short ": "int16_t ",
            "unsigned ": "uint32_t ",
        }

        for old, new in replacements.items():
            # 只替换类型声明，而不是变量名中包含这些字符串的情况
            pattern = r"\b" + re.escape(old) + r"\b(\s+\**\s*\w+)"
            replacement = new + r"\1"
            improved = re.sub(pattern, replacement, improved)

        return improved

    def optimize_code(self, code: str) -> str:
        """
        应用所有优化以提高代码质量

        Args:
            code: 原始反编译代码

        Returns:
            优化后的代码
        """
        if not code:
            return code

        # 应用优化步骤
        optimized = code

        # 1. 优化函数名
        for pattern, replacement in self.function_patterns.items():
            if callable(replacement):
                # 对函数调用应用优化
                for match in re.finditer(r"\b" + pattern + r"\b", optimized):
                    optimized = optimized.replace(match.group(0), replacement(match))
            else:
                optimized = re.sub(r"\b" + pattern + r"\b", replacement, optimized)

        # 2. 优化变量名
        optimized = self.optimize_variable_names(optimized)

        # 3. 优化类型信息
        optimized = self.optimize_type_information(optimized)

        # 4. 优化控制流
        optimized = self.optimize_control_flow(optimized)

        # 5. 格式化和美化代码
        optimized = self.format_code(optimized)

        return optimized


class OptimizedDecompiler:
    """高度优化的二进制反编译器"""

    def __init__(self, cache_dir: Optional[str] = None, concurrency: int = 4) -> None:
        """
        初始化优化型反编译器

        Args:
            cache_dir: 缓存目录，默认使用系统临时目录的子目录
            concurrency: 并发处理的线程数
        """
        # 初始化基础和增强型反编译器
        self.base_decompiler = Decompiler()
        self.enhanced_decompiler = EnhancedDecompiler()

        # 初始化缓存系统
        self.cache = DecompilationCache(cache_dir=cache_dir)

        # 初始化代码优化器
        self.optimizer = CodeOptimizer()

        # 配置并发处理
        self.executor = ThreadPoolExecutor(max_workers=concurrency)
        self.concurrency = concurrency

        logger.info(f"优化型反编译器初始化完成，并发度: {concurrency}")

    def decompile(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        反编译整个二进制文件，提供高度优化的结果

        Args:
            file_path: 二进制文件路径
            options: 反编译选项

        Returns:
            优化后的反编译结果
        """
        if options is None:
            options = {}

        # 检查缓存
        use_cache = options.get("use_cache", True)
        if use_cache:
            cached_result = self.cache.get(file_path, options=options)
            if cached_result:
                logger.info(f"从缓存获取反编译结果: {file_path}")
                return cached_result

        logger.info(f"开始优化反编译: {file_path}")
        start_time = time.time()

        # 获取基础反编译结果
        decompile_result = self.base_decompiler.decompile(file_path, options)

        # 处理结果
        result = {
            "file_path": file_path,
            "file_name": os.path.basename(file_path),
            "decompiler_used": decompile_result["decompiler_used"],
            "functions": {},
            "global_variables": decompile_result["global_variables"],
            "structures": decompile_result["structures"],
            "entry_point_code": None,
            "decompile_time": decompile_result["decompile_time"],
            "optimization_time": 0,
        }

        # 优化入口点代码
        if decompile_result["entry_point_code"]:
            result["entry_point_code"] = self.optimizer.optimize_code(
                decompile_result["entry_point_code"]
            )

        # 并行优化所有函数
        functions_to_optimize = list(decompile_result["functions"].items())

        # 根据函数大小将工作拆分为批次，避免大函数阻塞其他处理
        batches = self._create_batches(functions_to_optimize)
        optimized_functions = {}

        for batch in batches:
            # 提交批处理任务
            future_to_addr = {
                self.executor.submit(self._optimize_function, addr, func_data): addr
                for addr, func_data in batch
            }

            # 收集结果
            for future in concurrent.futures.as_completed(future_to_addr):
                addr = future_to_addr[future]
                try:
                    optimized_func = future.result()
                    optimized_functions[addr] = optimized_func
                except Exception as e:
                    logger.error(f"优化函数 {addr} 失败: {e!s}")
                    # 使用原始函数数据作为回退
                    original_func = next(f for a, f in functions_to_optimize if a == addr)
                    optimized_functions[addr] = original_func

        # 更新结果
        result["functions"] = optimized_functions

        # 计算优化时间
        result["optimization_time"] = time.time() - start_time

        # 缓存结果
        if use_cache:
            self.cache.put(file_path, result, options=options)

        logger.info(f"二进制优化完成，优化时间: {result['optimization_time']:.2f}秒")
        return result

    def _create_batches(
        self, functions: List[Tuple[str, Dict[str, Any]]]
    ) -> List[List[Tuple[str, Dict[str, Any]]]]:
        """
        根据函数复杂度将工作拆分为平衡的批次

        Args:
            functions: 函数地址和数据的列表

        Returns:
            批次列表
        """
        # 根据函数大小或复杂度排序
        sorted_functions = sorted(
            functions,
            key=lambda x: x[1].get("size", 0),  # 使用函数大小作为指标
            reverse=True,  # 大的函数先处理
        )

        # 创建平衡的批次
        batches = [[] for _ in range(self.concurrency)]

        # 使用贪心算法分配函数到批次
        for i, func_item in enumerate(sorted_functions):
            # 将函数分配给最小负载的批次
            min_batch = min(batches, key=lambda batch: sum(f[1].get("size", 0) for f in batch))
            min_batch.append(func_item)

        # 过滤空批次
        return [batch for batch in batches if batch]

    def _optimize_function(self, addr: str, func_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        优化单个函数

        Args:
            addr: 函数地址
            func_data: 函数数据

        Returns:
            优化后的函数数据
        """
        # 复制函数数据，避免修改原始数据
        optimized_func = func_data.copy()

        # 获取反编译代码
        decompiled_code = func_data.get("decompiled_code", "")

        if decompiled_code:
            # 应用代码优化
            optimized_code = self.optimizer.optimize_code(decompiled_code)
            optimized_func["decompiled_code"] = optimized_code

            # 优化函数名称
            if "name" in optimized_func:
                optimized_func["name"] = self.optimizer.optimize_function_name(
                    optimized_func["name"]
                )

            # 尝试提取更多的函数调用信息
            optimized_func["calls"] = self._extract_function_calls(optimized_code)

        return optimized_func

    def _extract_function_calls(self, code: str) -> List[str]:
        """
        从优化后的代码中提取函数调用

        Args:
            code: 优化后的代码

        Returns:
            调用的函数列表
        """
        # 使用更复杂的正则表达式提取函数调用
        pattern = r"(?<!\w)(\w+)\s*\("
        calls = set()

        for match in re.finditer(pattern, code):
            func_name = match.group(1)

            # 过滤掉控制流关键字和常见的标准库函数
            if func_name in ["if", "while", "for", "switch", "return", "sizeof"]:
                continue

            calls.add(func_name)

        return list(calls)

    def decompile_function(
        self, file_path: str, function_address: str, options: Dict[str, Any] = None
    ) -> str:
        """
        反编译特定地址的函数并优化结果

        Args:
            file_path: 二进制文件路径
            function_address: 函数地址
            options: 反编译选项

        Returns:
            优化后的函数反编译代码
        """
        if options is None:
            options = {}

        # 检查缓存
        use_cache = options.get("use_cache", True)
        if use_cache:
            cached_result = self.cache.get(
                file_path, function_address=function_address, options=options
            )
            if cached_result:
                logger.info(f"从缓存获取函数反编译结果: {function_address}")
                return cached_result.get("decompiled_code", "")

        logger.info(f"开始优化反编译函数: {function_address}")

        # 获取基础反编译结果
        decompiled_code = self.base_decompiler.decompile_function(
            file_path, function_address, options
        )

        # 应用优化
        optimized_code = self.optimizer.optimize_code(decompiled_code)

        # 缓存结果
        if use_cache:
            cache_data = {
                "decompiled_code": optimized_code,
                "function_address": function_address,
                "optimized": True,
            }
            self.cache.put(
                file_path, cache_data, function_address=function_address, options=options
            )

        return optimized_code

    def analyze_function_structure(
        self, file_path: str, function_address: str, options: Dict[str, Any] = None
    ) -> CodeStructure:
        """
        获取优化后的函数结构信息

        Args:
            file_path: 二进制文件路径
            function_address: 函数地址
            options: 分析选项

        Returns:
            优化后的函数结构信息
        """
        if options is None:
            options = {}

        # 反编译并优化函数
        optimized_code = self.decompile_function(file_path, function_address, options)

        # 使用增强型反编译器提取结构信息
        structure = self.enhanced_decompiler.analyze_function(optimized_code)
        structure.address = function_address

        # 优化函数名称
        structure.name = self.optimizer.optimize_function_name(structure.name)

        return structure

    def clear_cache(self) -> None:
        """清空反编译缓存"""
        self.cache.clear()
        logger.info("反编译缓存已清空")

    def invalidate_cache(self, file_path: str) -> None:
        """
        使文件的缓存失效

        Args:
            file_path: 二进制文件路径
        """
        self.cache.invalidate(file_path)
        logger.info(f"已使文件缓存失效: {file_path}")

    def shutdown(self) -> None:
        """关闭反编译器，释放资源"""
        self.executor.shutdown(wait=True)
        logger.info("优化型反编译器已关闭")


if __name__ == "__main__":
    # 命令行接口
    import argparse

    parser = argparse.ArgumentParser(description="优化型二进制反编译工具")
    parser.add_argument("file", help="要反编译的文件路径")
    parser.add_argument("--address", help="要反编译的函数地址（可选）")
    parser.add_argument("--output", help="输出结果的文件路径（可选）")
    parser.add_argument(
        "--decompiler", choices=["ghidra", "r2", "retdec"], help="指定使用的反编译器"
    )
    parser.add_argument("--no-cache", action="store_true", help="禁用缓存")
    parser.add_argument("--threads", type=int, default=4, help="并发线程数")
    parser.add_argument("--structure", action="store_true", help="获取函数结构信息而不是反编译代码")
    parser.add_argument("--clear-cache", action="store_true", help="清空反编译缓存")

    args = parser.parse_args()

    # 配置选项
    options = {}
    if args.decompiler:
        options["decompiler"] = args.decompiler

    if args.no_cache:
        options["use_cache"] = False

    # 创建优化型反编译器
    decompiler = OptimizedDecompiler(concurrency=args.threads)

    if args.clear_cache:
        decompiler.clear_cache()
        print("反编译缓存已清空")
        sys.exit(0)

    try:
        if args.address:
            if args.structure:
                # 获取函数结构
                structure = decompiler.analyze_function_structure(args.file, args.address, options)
                result = structure.to_dict()

                if args.output:
                    with open(args.output, "w", encoding="utf-8") as f:
                        json.dump(result, f, indent=2)
                else:
                    print(json.dumps(result, indent=2))
            else:
                # 反编译单个函数
                optimized_code = decompiler.decompile_function(args.file, args.address, options)

                if args.output:
                    with open(args.output, "w", encoding="utf-8") as f:
                        f.write(optimized_code)
                else:
                    print(optimized_code)
        else:
            # 反编译整个文件
            result = decompiler.decompile(args.file, options)

            if args.output:
                with open(args.output, "w", encoding="utf-8") as f:
                    json.dump(result, f, indent=2)
            else:
                print(f"反编译完成，使用反编译器: {result['decompiler_used']}")
                print(f"发现 {len(result['functions'])} 个函数")
                print(f"反编译时间: {result['decompile_time']:.2f}秒")
                print(f"优化时间: {result['optimization_time']:.2f}秒")

                # 打印入口点代码
                if result["entry_point_code"]:
                    print("\n入口点代码:")
                    print(
                        result["entry_point_code"][:500] + "..."
                        if len(result["entry_point_code"]) > 500
                        else result["entry_point_code"]
                    )

    finally:
        # 确保资源被释放
        decompiler.shutdown()
