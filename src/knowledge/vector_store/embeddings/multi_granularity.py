"""
多粒度向量化策略
提供对二进制文件和代码的多级粒度向量表示，支持字节码、函数、类和文件级别的向量化。
"""

import hashlib
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from .binary_embeddings import BinaryEmbedder, BinaryEmbeddingConfig, BinaryFeatureType
from .code_embeddings import CodeEmbedder, CodeEmbeddingConfig, CodeFeatureType


# 设置日志
logger = logging.getLogger(__name__)


class GranularityLevel(Enum):
    """粒度级别枚举"""

    BYTE_CHUNK = "byte_chunk"  # 字节块级别
    FUNCTION = "function"  # 函数级别
    CLASS = "class"  # 类级别
    FILE = "file"  # 文件级别
    INSTRUCTION = "instruction"  # 指令级别
    BASIC_BLOCK = "basic_block"  # 基本块级别


@dataclass
class MultiGranularityConfig:
    """多粒度向量化配置"""

    granularity_levels: List[GranularityLevel]  # 要处理的粒度级别列表
    embedding_dim: int = 768  # 嵌入维度
    chunk_size: int = 4096  # 字节块大小（针对BYTE_CHUNK级别）
    chunk_overlap: int = 512  # 字节块重叠大小
    binary_config: Optional[BinaryEmbeddingConfig] = None  # 二进制嵌入配置
    code_config: Optional[CodeEmbeddingConfig] = None  # 代码嵌入配置
    weight_schema: Dict[GranularityLevel, float] = None  # 粒度级别权重

    def __post_init__(self) -> None:
        """初始化后检查并设置默认值"""
        if self.weight_schema is None:
            # 默认将权重平均分配给每个粒度级别
            self.weight_schema = {
                level: 1.0 / len(self.granularity_levels) for level in self.granularity_levels
            }

        # 如果没有提供二进制嵌入配置，创建默认配置
        if self.binary_config is None:
            self.binary_config = BinaryEmbeddingConfig(
                feature_types=[
                    BinaryFeatureType.BYTE_NGRAM,
                    BinaryFeatureType.OPCODE_SEQUENCE,
                    BinaryFeatureType.API_USAGE,
                    BinaryFeatureType.STRING_PATTERN,
                ],
                embedding_dim=self.embedding_dim,
            )

        # 如果没有提供代码嵌入配置，创建默认配置
        if self.code_config is None:
            self.code_config = CodeEmbeddingConfig(
                feature_types=[
                    CodeFeatureType.TOKEN_FREQUENCY,
                    CodeFeatureType.FUNCTION_STRUCTURE,
                    CodeFeatureType.CONTROL_FLOW,
                    CodeFeatureType.API_USAGE,
                ],
                embedding_dim=self.embedding_dim,
            )


class MultiGranularityEmbedder:
    """多粒度嵌入器类"""

    def __init__(self, config: MultiGranularityConfig) -> None:
        """
        初始化多粒度嵌入器

        Args:
            config: 多粒度配置
        """
        self.config = config
        # 初始化二进制嵌入器
        self.binary_embedder = BinaryEmbedder(config.binary_config)
        # 初始化代码嵌入器
        self.code_embedder = CodeEmbedder(config.code_config)
        # 嵌入缓存
        self._embedding_cache = {}

        logger.info(f"初始化多粒度嵌入器，配置：{config}")

    def embed_binary_file(
        self, file_path: str, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> Dict[str, np.ndarray]:
        """
        对二进制文件进行多粒度向量化

        Args:
            file_path: 二进制文件路径
            disassembly: 反汇编代码（可选）
            metadata: 额外元数据（可选）

        Returns:
            各粒度级别的嵌入向量字典
        """
        # 计算文件哈希作为缓存键
        file_hash = self._get_file_hash(file_path)
        cache_key = f"binary_{file_hash}"

        if cache_key in self._embedding_cache:
            return self._embedding_cache[cache_key]

        # 读取二进制文件内容
        try:
            with open(file_path, "rb") as f:
                binary_data = f.read()
        except Exception as e:
            logger.error(f"读取文件失败: {e}")
            return {}

        # 根据配置的粒度级别生成嵌入
        embeddings = {}

        for level in self.config.granularity_levels:
            if level == GranularityLevel.FILE:
                # 文件级别：整个文件作为一个单元
                embeddings[level.value] = self.binary_embedder.embed_binary(
                    binary_data, disassembly, metadata
                )

            elif level == GranularityLevel.BYTE_CHUNK:
                # 字节块级别：将文件分成固定大小的块
                chunk_embeddings = self._embed_byte_chunks(binary_data)
                embeddings[level.value] = chunk_embeddings

            elif level == GranularityLevel.FUNCTION:
                # 函数级别：需要反汇编代码和函数元数据
                if metadata and "functions" in metadata:
                    function_embeddings = self._embed_functions(binary_data, disassembly, metadata)
                    embeddings[level.value] = function_embeddings
                else:
                    logger.warning("无法生成函数级别嵌入：缺少函数元数据")

            elif level == GranularityLevel.BASIC_BLOCK:
                # 基本块级别：需要基本块元数据
                if metadata and "basic_blocks" in metadata:
                    block_embeddings = self._embed_basic_blocks(binary_data, disassembly, metadata)
                    embeddings[level.value] = block_embeddings
                else:
                    logger.warning("无法生成基本块级别嵌入：缺少基本块元数据")

            elif level == GranularityLevel.INSTRUCTION:
                # 指令级别：需要指令元数据
                if metadata and "instructions" in metadata:
                    instruction_embeddings = self._embed_instructions(disassembly, metadata)
                    embeddings[level.value] = instruction_embeddings
                else:
                    logger.warning("无法生成指令级别嵌入：缺少指令元数据")

        # 缓存结果
        self._embedding_cache[cache_key] = embeddings
        return embeddings

    def embed_code_file(
        self, file_path: str, metadata: Optional[Dict] = None
    ) -> Dict[str, np.ndarray]:
        """
        对代码文件进行多粒度向量化

        Args:
            file_path: 代码文件路径
            metadata: 额外元数据（可选）

        Returns:
            各粒度级别的嵌入向量字典
        """
        # 计算文件哈希作为缓存键
        file_hash = self._get_file_hash(file_path)
        cache_key = f"code_{file_hash}"

        if cache_key in self._embedding_cache:
            return self._embedding_cache[cache_key]

        # 读取代码文件内容
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                code = f.read()
        except Exception as e:
            logger.error(f"读取文件失败: {e}")
            return {}

        # 根据配置的粒度级别生成嵌入
        embeddings = {}

        for level in self.config.granularity_levels:
            if level == GranularityLevel.FILE:
                # 文件级别：整个文件作为一个单元
                embeddings[level.value] = self.code_embedder.embed_code(code, metadata)

            elif level == GranularityLevel.FUNCTION:
                # 函数级别：识别并单独嵌入每个函数
                function_embeddings = self._embed_code_functions(code, metadata)
                if function_embeddings:
                    embeddings[level.value] = function_embeddings

            elif level == GranularityLevel.CLASS:
                # 类级别：识别并单独嵌入每个类
                class_embeddings = self._embed_code_classes(code, metadata)
                if class_embeddings:
                    embeddings[level.value] = class_embeddings

        # 缓存结果
        self._embedding_cache[cache_key] = embeddings
        return embeddings

    def _embed_byte_chunks(self, binary_data: bytes) -> Dict[str, np.ndarray]:
        """
        将二进制数据分块并嵌入

        Args:
            binary_data: 二进制数据

        Returns:
            块ID到嵌入向量的映射
        """
        chunks = {}
        data_len = len(binary_data)

        # 如果数据小于块大小，则直接作为一个块
        if data_len <= self.config.chunk_size:
            chunk_id = "chunk_0"
            chunks[chunk_id] = self.binary_embedder.embed_binary(binary_data)
            return chunks

        # 分块处理，包含重叠区域
        for i in range(0, data_len, self.config.chunk_size - self.config.chunk_overlap):
            chunk_end = min(i + self.config.chunk_size, data_len)
            chunk = binary_data[i:chunk_end]

            # 跳过太小的最后一个块
            if len(chunk) < self.config.chunk_size / 4 and i > 0:
                continue

            chunk_id = f"chunk_{i}"
            chunks[chunk_id] = self.binary_embedder.embed_binary(chunk)

            # 如果已经到达文件末尾，停止
            if chunk_end == data_len:
                break

        return chunks

    def _embed_functions(
        self, binary_data: bytes, disassembly: Optional[str], metadata: Dict
    ) -> Dict[str, np.ndarray]:
        """
        嵌入二进制文件中的函数

        Args:
            binary_data: 二进制数据
            disassembly: 反汇编代码
            metadata: 元数据（需要包含'functions'字段）

        Returns:
            函数ID到嵌入向量的映射
        """
        functions = metadata.get("functions", [])
        function_embeddings = {}

        for func in functions:
            func_id = func.get("id", "") or func.get("name", "")
            if not func_id:
                func_id = f"func_{len(function_embeddings)}"

            # 提取函数的二进制数据
            if "offset" in func and "size" in func:
                offset = func["offset"]
                size = func["size"]
                if offset >= 0 and size > 0 and offset + size <= len(binary_data):
                    func_data = binary_data[offset : offset + size]

                    # 提取函数的反汇编代码
                    func_disasm = None
                    if disassembly and "start_line" in func and "end_line" in func:
                        lines = disassembly.splitlines()
                        start_line = func["start_line"]
                        end_line = func["end_line"]
                        if 0 <= start_line < end_line <= len(lines):
                            func_disasm = "\n".join(lines[start_line:end_line])

                    # 嵌入函数
                    func_embedding = self.binary_embedder.embed_binary(func_data, func_disasm, func)
                    function_embeddings[func_id] = func_embedding

        return function_embeddings

    def _embed_basic_blocks(
        self, binary_data: bytes, disassembly: Optional[str], metadata: Dict
    ) -> Dict[str, np.ndarray]:
        """
        嵌入二进制文件中的基本块

        Args:
            binary_data: 二进制数据
            disassembly: 反汇编代码
            metadata: 元数据（需要包含'basic_blocks'字段）

        Returns:
            基本块ID到嵌入向量的映射
        """
        blocks = metadata.get("basic_blocks", [])
        block_embeddings = {}

        for block in blocks:
            block_id = block.get("id", "") or f"block_{len(block_embeddings)}"

            # 提取基本块的二进制数据
            if "offset" in block and "size" in block:
                offset = block["offset"]
                size = block["size"]
                if offset >= 0 and size > 0 and offset + size <= len(binary_data):
                    block_data = binary_data[offset : offset + size]

                    # 提取基本块的反汇编代码
                    block_disasm = None
                    if disassembly and "start_line" in block and "end_line" in block:
                        lines = disassembly.splitlines()
                        start_line = block["start_line"]
                        end_line = block["end_line"]
                        if 0 <= start_line < end_line <= len(lines):
                            block_disasm = "\n".join(lines[start_line:end_line])

                    # 嵌入基本块
                    block_embedding = self.binary_embedder.embed_binary(
                        block_data, block_disasm, block
                    )
                    block_embeddings[block_id] = block_embedding

        return block_embeddings

    def _embed_instructions(
        self, disassembly: Optional[str], metadata: Dict
    ) -> Dict[str, np.ndarray]:
        """
        嵌入反汇编中的指令

        Args:
            disassembly: 反汇编代码
            metadata: 元数据（需要包含'instructions'字段）

        Returns:
            指令ID到嵌入向量的映射
        """
        instructions = metadata.get("instructions", [])
        instruction_embeddings = {}

        if not disassembly:
            logger.warning("无法嵌入指令：缺少反汇编代码")
            return instruction_embeddings

        disasm_lines = disassembly.splitlines()

        for instr in instructions:
            instr_id = instr.get("id", "") or f"instr_{len(instruction_embeddings)}"

            # 提取指令的反汇编代码
            if "line_number" in instr:
                line_num = instr["line_number"]
                if 0 <= line_num < len(disasm_lines):
                    instr_disasm = disasm_lines[line_num]

                    # 将指令作为代码嵌入
                    instr_embedding = self.code_embedder.embed_code(instr_disasm, instr)
                    instruction_embeddings[instr_id] = instr_embedding

        return instruction_embeddings

    def _embed_code_functions(
        self, code: str, metadata: Optional[Dict] = None
    ) -> Dict[str, np.ndarray]:
        """
        识别并嵌入代码中的函数

        Args:
            code: 代码内容
            metadata: 元数据（可选）

        Returns:
            函数ID到嵌入向量的映射
        """
        function_embeddings = {}

        # 如果元数据中包含函数信息，使用它
        if metadata and "functions" in metadata:
            functions = metadata["functions"]
            for func in functions:
                func_id = func.get("id", "") or func.get("name", "")
                if not func_id:
                    func_id = f"func_{len(function_embeddings)}"

                # 如果函数包含代码
                if "code" in func:
                    func_code = func["code"]
                    func_embedding = self.code_embedder.embed_code(func_code, func)
                    function_embeddings[func_id] = func_embedding
                # 或者如果有行范围
                elif "start_line" in func and "end_line" in func:
                    lines = code.splitlines()
                    start_line = func["start_line"]
                    end_line = func["end_line"]
                    if 0 <= start_line < end_line <= len(lines):
                        func_code = "\n".join(lines[start_line:end_line])
                        func_embedding = self.code_embedder.embed_code(func_code, func)
                        function_embeddings[func_id] = func_embedding

            return function_embeddings

        # 否则尝试自动识别函数
        # 使用简单的启发式方法匹配各种语言的函数

        # 1. Python函数
        if self._looks_like_python(code):
            python_functions = self._extract_python_functions(code)
            for func_name, func_code in python_functions.items():
                func_id = f"func_{func_name}"
                func_embedding = self.code_embedder.embed_code(func_code)
                function_embeddings[func_id] = func_embedding

        # 2. JavaScript/TypeScript函数
        elif self._looks_like_javascript(code):
            js_functions = self._extract_javascript_functions(code)
            for func_name, func_code in js_functions.items():
                func_id = f"func_{func_name}"
                func_embedding = self.code_embedder.embed_code(func_code)
                function_embeddings[func_id] = func_embedding

        # 3. C/C++/Java函数
        elif self._looks_like_c_family(code):
            c_functions = self._extract_c_functions(code)
            for func_name, func_code in c_functions.items():
                func_id = f"func_{func_name}"
                func_embedding = self.code_embedder.embed_code(func_code)
                function_embeddings[func_id] = func_embedding

        return function_embeddings

    def _embed_code_classes(
        self, code: str, metadata: Optional[Dict] = None
    ) -> Dict[str, np.ndarray]:
        """
        识别并嵌入代码中的类

        Args:
            code: 代码内容
            metadata: 元数据（可选）

        Returns:
            类ID到嵌入向量的映射
        """
        class_embeddings = {}

        # 如果元数据中包含类信息，使用它
        if metadata and "classes" in metadata:
            classes = metadata["classes"]
            for cls in classes:
                cls_id = cls.get("id", "") or cls.get("name", "")
                if not cls_id:
                    cls_id = f"class_{len(class_embeddings)}"

                # 如果类包含代码
                if "code" in cls:
                    cls_code = cls["code"]
                    cls_embedding = self.code_embedder.embed_code(cls_code, cls)
                    class_embeddings[cls_id] = cls_embedding
                # 或者如果有行范围
                elif "start_line" in cls and "end_line" in cls:
                    lines = code.splitlines()
                    start_line = cls["start_line"]
                    end_line = cls["end_line"]
                    if 0 <= start_line < end_line <= len(lines):
                        cls_code = "\n".join(lines[start_line:end_line])
                        cls_embedding = self.code_embedder.embed_code(cls_code, cls)
                        class_embeddings[cls_id] = cls_embedding

            return class_embeddings

        # 否则尝试自动识别类

        # 1. Python类
        if self._looks_like_python(code):
            python_classes = self._extract_python_classes(code)
            for cls_name, cls_code in python_classes.items():
                cls_id = f"class_{cls_name}"
                cls_embedding = self.code_embedder.embed_code(cls_code)
                class_embeddings[cls_id] = cls_embedding

        # 2. JavaScript/TypeScript类
        elif self._looks_like_javascript(code):
            js_classes = self._extract_javascript_classes(code)
            for cls_name, cls_code in js_classes.items():
                cls_id = f"class_{cls_name}"
                cls_embedding = self.code_embedder.embed_code(cls_code)
                class_embeddings[cls_id] = cls_embedding

        # 3. C++/Java类
        elif self._looks_like_c_family(code):
            c_classes = self._extract_c_classes(code)
            for cls_name, cls_code in c_classes.items():
                cls_id = f"class_{cls_name}"
                cls_embedding = self.code_embedder.embed_code(cls_code)
                class_embeddings[cls_id] = cls_embedding

        return class_embeddings

    def _looks_like_python(self, code: str) -> bool:
        """
        判断代码是否可能是Python

        Args:
            code: 代码内容

        Returns:
            是否像Python代码
        """
        # 检查Python特有的语法特征
        python_patterns = [
            r"\bdef\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(.*\)\s*:",  # 函数定义
            r"\bclass\s+[a-zA-Z_][a-zA-Z0-9_]*.*:",  # 类定义
            r"\bimport\s+[a-zA-Z_][a-zA-Z0-9_.]*",  # 导入语句
            r"\bfrom\s+[a-zA-Z_][a-zA-Z0-9_.]*\s+import",  # from导入
            r'\s*if\s+__name__\s*==\s*[\'"]__main__[\'"]:',  # main检查
        ]

        for pattern in python_patterns:
            if re.search(pattern, code):
                return True

        # 检查缩进而不是大括号的代码块
        indented_blocks = re.search(r":\s*\n\s+[^\s]", code)

        return indented_blocks is not None

    def _looks_like_javascript(self, code: str) -> bool:
        """
        判断代码是否可能是JavaScript/TypeScript

        Args:
            code: 代码内容

        Returns:
            是否像JavaScript/TypeScript代码
        """
        # 检查JavaScript/TypeScript特有的语法特征
        js_patterns = [
            r"\bfunction\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(.*\)\s*{",  # 函数定义
            r"\bconst\s+[a-zA-Z_][a-zA-Z0-9_]*\s*=",  # const声明
            r"\blet\s+[a-zA-Z_][a-zA-Z0-9_]*\s*=",  # let声明
            r"\bvar\s+[a-zA-Z_][a-zA-Z0-9_]*\s*=",  # var声明
            r"=>",  # 箭头函数
            r"export\s+",  # export语句
            r'import\s+.*\s+from\s+[\'"]',  # import语句
            r"document\.",  # DOM操作
            r"window\.",  # 浏览器API
        ]

        for pattern in js_patterns:
            if re.search(pattern, code):
                return True

        return False

    def _looks_like_c_family(self, code: str) -> bool:
        """
        判断代码是否可能是C系语言（C/C++/Java等）

        Args:
            code: 代码内容

        Returns:
            是否像C系语言代码
        """
        # 检查C系语言特有的语法特征
        c_patterns = [
            r'#include\s+[<"][^>"]+[>"]',  # include语句
            r"\b(int|void|char|float|double|bool|long)\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(",  # 函数定义
            r"(public|private|protected)\s+",  # 访问修饰符
            r"class\s+[a-zA-Z_][a-zA-Z0-9_]*\s*{",  # 类定义
            r"struct\s+[a-zA-Z_][a-zA-Z0-9_]*\s*{",  # 结构体定义
            r"namespace\s+",  # 命名空间
            r"#define\s+",  # 宏定义
            r"template\s*<",  # 模板
        ]

        for pattern in c_patterns:
            if re.search(pattern, code):
                return True

        # 分号结尾的大括号块是C系语言的强烈指示
        c_style_blocks = re.search(r"{\s*[^{}]*;\s*}", code)

        return c_style_blocks is not None

    def _extract_python_functions(self, code: str) -> Dict[str, str]:
        """
        从Python代码中提取函数

        Args:
            code: Python代码

        Returns:
            函数名到函数代码的映射
        """
        functions = {}

        # 匹配Python函数定义
        function_pattern = r"^def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*?)\)(?:\s*->.*?)?\s*:(.*?)(?=^\S|^def\s+|^class\s+|\Z)"
        matches = re.finditer(function_pattern, code, re.MULTILINE | re.DOTALL)

        for match in matches:
            func_name = match.group(1)
            func_body = match.group(0)

            # 保持缩进的情况下提取函数体
            functions[func_name] = func_body.strip()

        return functions

    def _extract_javascript_functions(self, code: str) -> Dict[str, str]:
        """
        从JavaScript/TypeScript代码中提取函数

        Args:
            code: JavaScript/TypeScript代码

        Returns:
            函数名到函数代码的映射
        """
        functions = {}

        # 匹配JavaScript传统函数定义
        func_pattern1 = r"function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*?)\)\s*{(.*?)}"
        matches1 = re.finditer(func_pattern1, code, re.MULTILINE | re.DOTALL)

        for match in matches1:
            func_name = match.group(1)
            func_body = match.group(0)
            functions[func_name] = func_body.strip()

        # 匹配变量形式的函数
        func_pattern2 = (
            r"(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*function\s*\((.*?)\)\s*{(.*?)};"
        )
        matches2 = re.finditer(func_pattern2, code, re.MULTILINE | re.DOTALL)

        for match in matches2:
            func_name = match.group(1)
            func_body = match.group(0)
            functions[func_name] = func_body.strip()

        # 匹配箭头函数
        func_pattern3 = (
            r"(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\((.*?)\)\s*=>\s*{(.*?)};"
        )
        matches3 = re.finditer(func_pattern3, code, re.MULTILINE | re.DOTALL)

        for match in matches3:
            func_name = match.group(1)
            func_body = match.group(0)
            functions[func_name] = func_body.strip()

        return functions

    def _extract_c_functions(self, code: str) -> Dict[str, str]:
        """
        从C/C++/Java代码中提取函数

        Args:
            code: C系语言代码

        Returns:
            函数名到函数代码的映射
        """
        functions = {}

        # 匹配C/C++/Java风格的函数定义
        # 包括返回类型、函数名、参数和函数体
        func_pattern = r"((?:public|private|protected|static|final|abstract|synchronized|native)?\s*[a-zA-Z_][a-zA-Z0-9_<>]*\*?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(.*?\)\s*(?:const|override|final)?\s*(?:throws\s+[a-zA-Z_][a-zA-Z0-9_.,\s]*)*\s*{(?:{[^{}]*}|[^{}]|(?R))*})"

        # 由于上面的正则表达式很复杂，可能会在某些解析器上失败
        # 下面提供一个简化版本，但准确性降低
        func_pattern_simple = r"((?:public|private|protected|static)?\s*[a-zA-Z_][a-zA-Z0-9_<>]*\*?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^{]*\)\s*(?:const|override)?\s*{[^{}]*(?:{[^{}]*}[^{}]*)*})"

        try:
            matches = re.finditer(func_pattern, code, re.MULTILINE | re.DOTALL)
            for match in matches:
                func_name = match.group(2)
                func_body = match.group(1)
                functions[func_name] = func_body.strip()
        except Exception as e:
            logger.warning(f"复杂C函数提取失败，尝试简化版本: {e}")
            matches = re.finditer(func_pattern_simple, code, re.MULTILINE | re.DOTALL)
            for match in matches:
                try:
                    func_name = match.group(2)
                    func_body = match.group(1)
                    functions[func_name] = func_body.strip()
                except Exception:
                    continue

        return functions

    def _extract_python_classes(self, code: str) -> Dict[str, str]:
        """
        从Python代码中提取类

        Args:
            code: Python代码

        Returns:
            类名到类代码的映射
        """
        classes = {}

        # 匹配Python类定义
        class_pattern = (
            r"^class\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\([^)]*\))?\s*:(.*?)(?=^\S|^class\s+|\Z)"
        )
        matches = re.finditer(class_pattern, code, re.MULTILINE | re.DOTALL)

        for match in matches:
            class_name = match.group(1)
            class_body = match.group(0)

            # 保持缩进的情况下提取类体
            classes[class_name] = class_body.strip()

        return classes

    def _extract_javascript_classes(self, code: str) -> Dict[str, str]:
        """
        从JavaScript/TypeScript代码中提取类

        Args:
            code: JavaScript/TypeScript代码

        Returns:
            类名到类代码的映射
        """
        classes = {}

        # 匹配JavaScript/TypeScript类定义
        class_pattern = (
            r"class\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:extends\s+[a-zA-Z_][a-zA-Z0-9_.]*\s*)?{(.*?)}"
        )
        matches = re.finditer(class_pattern, code, re.MULTILINE | re.DOTALL)

        for match in matches:
            class_name = match.group(1)
            class_body = match.group(0)
            classes[class_name] = class_body.strip()

        return classes

    def _extract_c_classes(self, code: str) -> Dict[str, str]:
        """
        从C++/Java代码中提取类

        Args:
            code: C++/Java代码

        Returns:
            类名到类代码的映射
        """
        classes = {}

        # 匹配C++/Java类定义
        class_pattern = r"(?:public|private|protected|final|abstract)?\s*class\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:extends\s+[a-zA-Z_][a-zA-Z0-9_<>]*\s*)?(?:implements\s+[a-zA-Z_][a-zA-Z0-9_<>.,\s]*\s*)?{(?:{[^{}]*}|[^{}]|(?R))*}"

        # 简化版本
        class_pattern_simple = (
            r"class\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::[^{]*)?{[^{}]*(?:{[^{}]*}[^{}]*)*}"
        )

        try:
            matches = re.finditer(class_pattern, code, re.MULTILINE | re.DOTALL)
            for match in matches:
                class_name = match.group(1)
                class_body = match.group(0)
                classes[class_name] = class_body.strip()
        except Exception as e:
            logger.warning(f"复杂C类提取失败，尝试简化版本: {e}")
            matches = re.finditer(class_pattern_simple, code, re.MULTILINE | re.DOTALL)
            for match in matches:
                try:
                    class_name = match.group(1)
                    class_body = match.group(0)
                    classes[class_name] = class_body.strip()
                except Exception:
                    continue

        return classes

    def _get_file_hash(self, file_path: str) -> str:
        """
        计算文件的哈希值

        Args:
            file_path: 文件路径

        Returns:
            文件哈希值
        """
        if not os.path.exists(file_path):
            return ""

        hasher = hashlib.md5(usedforsecurity=False)

        try:
            with open(file_path, "rb") as f:
                # 读取文件的前1MB用于计算哈希
                # 对于大文件，这通常足够识别文件，并且速度更快
                buf = f.read(1024 * 1024)
                hasher.update(buf)

            # 添加文件大小和修改时间，以便在文件内容变化时更新哈希
            file_stat = os.stat(file_path)
            size_time = f"{file_stat.st_size}_{file_stat.st_mtime}"
            hasher.update(size_time.encode())

            return hasher.hexdigest()
        except Exception as e:
            logger.error(f"计算文件哈希失败: {e}")
            return ""
