"""
文档分块器模块
提供多种文档分块策略，支持特定于二进制分析的内容分块。
"""

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class ChunkingStrategy(Enum):
    """分块策略枚举"""

    FIXED_SIZE = "fixed_size"  # 固定大小分块
    PARAGRAPH = "paragraph"  # 段落分块
    SEMANTIC = "semantic"  # 语义分块
    OVERLAP = "overlap"  # 重叠分块
    BINARY_FUNCTION = "binary_function"  # 二进制函数级分块
    BINARY_SECTION = "binary_section"  # 二进制节区级分块
    CODE_BLOCK = "code_block"  # 代码块分块


@dataclass
class ChunkerConfig:
    """分块器配置"""

    strategy: ChunkingStrategy = ChunkingStrategy.PARAGRAPH  # 分块策略
    chunk_size: int = 500  # 块大小（单词数或字符数）
    chunk_overlap: int = 50  # 块重叠大小
    min_chunk_size: int = 100  # 最小块大小
    max_chunk_size: int = 1000  # 最大块大小
    respect_sentences: bool = True  # 是否尊重句子边界
    respect_paragraphs: bool = True  # 是否尊重段落边界
    custom_splitter: Optional[Callable[[str], List[str]]] = None  # 自定义分割函数
    preserve_metadata: bool = True  # 是否在每个块中保留元数据
    custom_params: Dict[str, Any] = field(default_factory=dict)  # 自定义参数


@dataclass
class DocumentChunk:
    """文档块"""

    content: str  # 块内容
    metadata: Dict[str, Any]  # 元数据
    index: int  # 块索引
    total_chunks: int  # 块总数
    chunk_type: str = "text"  # 块类型
    source_document: Optional[str] = None  # 源文档ID

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "content": self.content,
            "metadata": self.metadata,
            "index": self.index,
            "total_chunks": self.total_chunks,
            "chunk_type": self.chunk_type,
            "source_document": self.source_document,
        }


class DocumentChunker:
    """文档分块器类，提供多种文档分块策略"""

    def __init__(self, config: ChunkerConfig = None) -> None:
        """
        初始化文档分块器

        Args:
            config: 分块器配置
        """
        self.config = config or ChunkerConfig()
        logger.info(f"初始化文档分块器，策略：{self.config.strategy.value}")

        # 注册分块策略
        self._chunking_strategies = {
            ChunkingStrategy.FIXED_SIZE: self._fixed_size_chunking,
            ChunkingStrategy.PARAGRAPH: self._paragraph_chunking,
            ChunkingStrategy.SEMANTIC: self._semantic_chunking,
            ChunkingStrategy.OVERLAP: self._overlap_chunking,
            ChunkingStrategy.BINARY_FUNCTION: self._binary_function_chunking,
            ChunkingStrategy.BINARY_SECTION: self._binary_section_chunking,
            ChunkingStrategy.CODE_BLOCK: self._code_block_chunking,
        }

    def chunk_document(
        self,
        document: str,
        metadata: Optional[Dict[str, Any]] = None,
        source_id: Optional[str] = None,
        strategy_override: Optional[ChunkingStrategy] = None,
    ) -> List[DocumentChunk]:
        """
        将文档分块

        Args:
            document: 文档内容
            metadata: 文档元数据
            source_id: 源文档ID
            strategy_override: 覆盖默认分块策略

        Returns:
            文档块列表
        """
        if not document.strip():
            logger.warning("接收到空文档")
            return []

        # 使用指定策略或默认策略
        chunking_strategy = strategy_override or self.config.strategy

        # 获取对应的分块函数
        chunk_func = self._chunking_strategies.get(chunking_strategy)
        if not chunk_func:
            logger.warning(f"未知的分块策略: {chunking_strategy}")
            chunk_func = self._paragraph_chunking

        # 执行分块
        try:
            chunks = chunk_func(document, metadata or {})
        except Exception as e:
            logger.error(f"文档分块过程中出错: {e}")
            # 失败时回退到简单固定大小分块
            chunks = self._fixed_size_chunking(document, metadata or {})

        # 初始化块对象
        return self._initialize_chunks(chunks, metadata or {}, source_id, chunking_strategy.value)

    def chunk_documents(
        self, documents: List[Tuple[str, Dict[str, Any], str]]
    ) -> List[DocumentChunk]:
        """
        批量分块多个文档

        Args:
            documents: 文档列表，每个元素为 (文档内容, 元数据, 源文档ID)

        Returns:
            所有文档块的组合列表
        """
        all_chunks = []

        for doc, meta, source_id in documents:
            try:
                chunks = self.chunk_document(doc, meta, source_id)
                all_chunks.extend(chunks)
            except Exception as e:
                logger.error(f"处理文档 {source_id} 时出错: {e}")

        return all_chunks

    def _initialize_chunks(
        self,
        text_chunks: List[str],
        metadata: Dict[str, Any],
        source_id: Optional[str],
        chunk_type: str,
    ) -> List[DocumentChunk]:
        """初始化文档块对象"""
        chunks = []
        total_chunks = len(text_chunks)

        for i, chunk_text in enumerate(text_chunks):
            # 创建块元数据
            chunk_metadata = metadata.copy() if self.config.preserve_metadata else {}
            chunk_metadata.update(
                {"chunk_index": i, "total_chunks": total_chunks, "chunk_type": chunk_type}
            )

            # 创建文档块
            chunk = DocumentChunk(
                content=chunk_text,
                metadata=chunk_metadata,
                index=i,
                total_chunks=total_chunks,
                chunk_type=chunk_type,
                source_document=source_id,
            )

            chunks.append(chunk)

        return chunks

    def _fixed_size_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """固定大小分块"""
        chunk_size = self.config.chunk_size

        # 分割文档为单词
        words = document.split()
        chunks = []

        # 按照固定单词数分块
        for i in range(0, len(words), chunk_size):
            chunk = " ".join(words[i : i + chunk_size])
            chunks.append(chunk)

        return chunks

    def _paragraph_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """段落分块"""
        # 分割文档为段落
        paragraphs = re.split(r"\n\s*\n", document)
        chunks = []
        current_chunk = []
        current_size = 0

        for paragraph in paragraphs:
            paragraph = paragraph.strip()
            if not paragraph:
                continue

            # 计算段落大小
            paragraph_size = len(paragraph.split())

            # 如果段落本身超过了最大块大小，可以单独分割
            if paragraph_size > self.config.max_chunk_size:
                # 先添加当前累积的块
                if current_chunk:
                    chunks.append(" ".join(current_chunk))
                    current_chunk = []
                    current_size = 0

                # 单独处理大段落
                para_chunks = self._split_large_paragraph(paragraph)
                chunks.extend(para_chunks)
                continue

            # 如果添加当前段落会超过最大块大小，则先保存当前块
            if current_size + paragraph_size > self.config.max_chunk_size and current_chunk:
                chunks.append(" ".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加段落到当前块
            current_chunk.append(paragraph)
            current_size += paragraph_size

            # 如果达到目标块大小，保存当前块
            if current_size >= self.config.chunk_size:
                chunks.append(" ".join(current_chunk))
                current_chunk = []
                current_size = 0

        # 添加最后一个块
        if current_chunk:
            chunks.append(" ".join(current_chunk))

        return chunks

    def _split_large_paragraph(self, paragraph: str) -> List[str]:
        """分割大段落"""
        # 尝试按句子分割
        sentences = re.split(r"(?<=[.!?])\s+", paragraph)
        chunks = []
        current_chunk = []
        current_size = 0

        for sentence in sentences:
            sentence_size = len(sentence.split())

            # 如果单个句子超过最大块大小，直接按固定大小分割
            if sentence_size > self.config.max_chunk_size:
                words = sentence.split()
                for i in range(0, len(words), self.config.chunk_size):
                    chunks.append(" ".join(words[i : i + self.config.chunk_size]))
                continue

            # 如果添加当前句子会超过目标块大小，则保存当前块
            if current_size + sentence_size > self.config.chunk_size and current_chunk:
                chunks.append(" ".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加句子到当前块
            current_chunk.append(sentence)
            current_size += sentence_size

        # 添加最后一个块
        if current_chunk:
            chunks.append(" ".join(current_chunk))

        return chunks

    def _semantic_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """语义分块"""
        # 如果有自定义分割函数，优先使用
        if self.config.custom_splitter:
            try:
                return self.config.custom_splitter(document)
            except Exception as e:
                logger.error(f"自定义分割函数出错: {e}")

        # 否则使用基于文本结构的启发式方法
        # 寻找可能的小节标题和段落结构
        section_pattern = r"^(?:\d+\.?|[A-Z][.)]\s+|#+\s+|第[一二三四五六七八九十]+[章节]\s+|[一二三四五六七八九十]+[、.]\s+)(.+)$"
        sections = re.finditer(section_pattern, document, re.MULTILINE)

        # 提取可能的分割点
        split_points = []
        for match in sections:
            split_points.append(match.start())

        # 如果没有找到明显的节标题，则回退到段落分块
        if not split_points:
            return self._paragraph_chunking(document, metadata)

        # 根据分割点切分文档
        chunks = []
        for i in range(len(split_points)):
            start = split_points[i]
            end = split_points[i + 1] if i < len(split_points) - 1 else len(document)

            section_text = document[start:end].strip()
            if section_text:
                # 检查节大小
                if len(section_text.split()) > self.config.max_chunk_size:
                    # 大节继续分割为段落
                    section_chunks = self._paragraph_chunking(section_text, metadata)
                    chunks.extend(section_chunks)
                else:
                    chunks.append(section_text)

        # 处理第一个分割点之前的内容
        if split_points[0] > 0:
            intro_text = document[: split_points[0]].strip()
            if intro_text:
                chunks.insert(0, intro_text)

        return chunks

    def _overlap_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """重叠分块"""
        chunk_size = self.config.chunk_size
        overlap_size = self.config.chunk_overlap

        # 分割文档为单词
        words = document.split()
        chunks = []

        # 边界检查
        if overlap_size >= chunk_size:
            logger.warning(
                f"重叠大小 {overlap_size} 大于或等于块大小 {chunk_size}，调整为块大小的一半"
            )
            overlap_size = chunk_size // 2

        # 创建重叠块
        for i in range(0, len(words), chunk_size - overlap_size):
            end_idx = min(i + chunk_size, len(words))
            chunk = " ".join(words[i:end_idx])
            chunks.append(chunk)

            # 如果已经处理完所有单词，退出循环
            if end_idx == len(words):
                break

        return chunks

    def _binary_function_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """二进制函数级分块"""
        # 检查是否是反汇编代码
        if not self._is_disassembly(document):
            logger.warning("输入不是反汇编代码，回退到段落分块")
            return self._paragraph_chunking(document, metadata)

        # 提取函数
        functions = self._extract_functions(document)

        if not functions:
            logger.warning("未找到函数，回退到基本分块")
            return self._fixed_size_chunking(document, metadata)

        chunks = []

        # 处理每个函数
        for func_name, func_content in functions.items():
            # 添加函数名作为开头
            chunk = f"函数: {func_name}\n\n{func_content}"

            # 如果函数太大，进一步分割
            if len(func_content.split()) > self.config.max_chunk_size:
                # 分割大函数并添加函数名前缀
                func_chunks = self._split_large_function(func_content)
                for i, sub_chunk in enumerate(func_chunks):
                    chunks.append(
                        f"函数: {func_name} (部分 {i + 1}/{len(func_chunks)})\n\n{sub_chunk}"
                    )
            else:
                chunks.append(chunk)

        return chunks

    def _extract_functions(self, disassembly: str) -> Dict[str, str]:
        """从反汇编代码中提取函数"""
        functions = {}
        current_func = None
        current_content = []

        # 简单函数匹配模式
        func_start_pattern = r"^[0-9a-fA-F]+\s+<([^>]+)>:$"

        for line in disassembly.splitlines():
            # 检查是否是函数开始
            match = re.match(func_start_pattern, line)
            if match:
                # 保存之前的函数
                if current_func and current_content:
                    functions[current_func] = "\n".join(current_content)

                # 开始新函数
                current_func = match.group(1)
                current_content = [line]
            elif current_func:
                # 继续添加到当前函数
                current_content.append(line)

        # 保存最后一个函数
        if current_func and current_content:
            functions[current_func] = "\n".join(current_content)

        return functions

    def _split_large_function(self, func_content: str) -> List[str]:
        """分割大函数"""
        # 尝试按基本块分割
        basic_blocks = []
        current_block = []

        for line in func_content.splitlines():
            # 检查是否是基本块开始（通常是标签）
            if re.match(r"^\s*[0-9a-fA-F]+\s+<.*?>:$", line) and current_block:
                basic_blocks.append("\n".join(current_block))
                current_block = []

            current_block.append(line)

        # 添加最后一个块
        if current_block:
            basic_blocks.append("\n".join(current_block))

        # 如果没有找到基本块，回退到固定大小分块
        if not basic_blocks:
            return self._fixed_size_chunking(func_content, {})

        # 组合基本块成适当大小的块
        chunks = []
        current_chunk = []
        current_size = 0

        for block in basic_blocks:
            block_size = len(block.split())

            # 如果单个基本块已经超过最大块大小，单独处理
            if block_size > self.config.max_chunk_size:
                if current_chunk:
                    chunks.append("\n".join(current_chunk))
                    current_chunk = []
                    current_size = 0

                # 分割大基本块
                for i in range(0, len(block.split()), self.config.chunk_size):
                    chunks.append(" ".join(block.split()[i : i + self.config.chunk_size]))

                continue

            # 如果当前块已经接近目标大小，保存并开始新块
            if current_size + block_size > self.config.chunk_size and current_chunk:
                chunks.append("\n".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加当前基本块
            current_chunk.append(block)
            current_size += block_size

        # 保存最后一个块
        if current_chunk:
            chunks.append("\n".join(current_chunk))

        return chunks

    def _binary_section_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """二进制节区级分块"""
        # 检查是否包含节区信息
        if not self._has_section_info(document):
            logger.warning("未找到节区信息，回退到函数分块")
            return self._binary_function_chunking(document, metadata)

        # 提取节区
        sections = self._extract_sections(document)

        if not sections:
            logger.warning("未找到有效节区，回退到函数分块")
            return self._binary_function_chunking(document, metadata)

        chunks = []

        # 处理每个节区
        for section_name, section_content in sections.items():
            # 添加节区名作为开头
            chunk = f"节区: {section_name}\n\n{section_content}"

            # 如果节区太大，进一步分割为函数
            if len(section_content.split()) > self.config.max_chunk_size:
                # 尝试分割为函数
                section_functions = self._extract_functions(section_content)

                if section_functions:
                    # 按函数分割
                    for func_name, func_content in section_functions.items():
                        chunks.append(f"节区: {section_name}, 函数: {func_name}\n\n{func_content}")
                else:
                    # 如果没有找到函数，按固定大小分割
                    section_chunks = self._fixed_size_chunking(section_content, {})
                    for i, sub_chunk in enumerate(section_chunks):
                        chunks.append(
                            f"节区: {section_name} (部分 {i + 1}/{len(section_chunks)})\n\n{sub_chunk}"
                        )
            else:
                chunks.append(chunk)

        return chunks

    def _extract_sections(self, document: str) -> Dict[str, str]:
        """从二进制分析中提取节区"""
        sections = {}
        current_section = None
        current_content = []

        # 节区开始模式
        section_patterns = [
            r"^Section\s+\'([^\']+)\'",  # IDA风格
            r"^Disassembly of section\s+([^\s:]+)",  # objdump风格
            r"^\.([^\s:]+)\s+segment",  # 其他常见格式
            r"^Contents of section\s+([^\s:]+)",  # readelf风格
        ]

        for line in document.splitlines():
            # 检查是否是节区开始
            is_section_start = False
            for pattern in section_patterns:
                match = re.match(pattern, line)
                if match:
                    # 保存之前的节区
                    if current_section and current_content:
                        sections[current_section] = "\n".join(current_content)

                    # 开始新节区
                    current_section = match.group(1)
                    current_content = [line]
                    is_section_start = True
                    break

            if not is_section_start and current_section:
                # 继续添加到当前节区
                current_content.append(line)

        # 保存最后一个节区
        if current_section and current_content:
            sections[current_section] = "\n".join(current_content)

        return sections

    def _code_block_chunking(self, document: str, metadata: Dict[str, Any]) -> List[str]:
        """代码块分块"""
        # 检查是否包含代码块
        if not self._has_code_blocks(document):
            logger.warning("未找到代码块，回退到段落分块")
            return self._paragraph_chunking(document, metadata)

        # 提取代码块
        code_blocks = self._extract_code_blocks(document)
        text_blocks = self._extract_text_blocks(document)

        # 组合代码块和文本块
        combined_blocks = []

        # 如果文本块和代码块数量相同，则交替组合
        if len(text_blocks) == len(code_blocks):
            for i in range(len(text_blocks)):
                combined_blocks.append(text_blocks[i])
                combined_blocks.append(code_blocks[i])
        elif len(text_blocks) == len(code_blocks) + 1:
            # 文本块比代码块多一个（开头有文本）
            for i in range(len(code_blocks)):
                combined_blocks.append(text_blocks[i])
                combined_blocks.append(code_blocks[i])
            combined_blocks.append(text_blocks[-1])
        else:
            # 其他情况，先添加所有文本块，再添加所有代码块
            combined_blocks.extend(text_blocks)
            combined_blocks.extend(code_blocks)

        # 组合相邻的块，尽量不超过最大块大小
        chunks = []
        current_chunk = []
        current_size = 0

        for block in combined_blocks:
            block_size = len(block.split())

            # 如果单个块已经超过最大块大小，单独处理
            if block_size > self.config.max_chunk_size:
                if current_chunk:
                    chunks.append("\n\n".join(current_chunk))
                    current_chunk = []
                    current_size = 0

                # 分割大块
                block_chunks = self._fixed_size_chunking(block, {})
                chunks.extend(block_chunks)
                continue

            # 如果当前组合块已经接近目标大小，保存并开始新组合
            if current_size + block_size > self.config.chunk_size and current_chunk:
                chunks.append("\n\n".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加当前块
            current_chunk.append(block)
            current_size += block_size

        # 保存最后一个组合块
        if current_chunk:
            chunks.append("\n\n".join(current_chunk))

        return chunks

    def _extract_code_blocks(self, document: str) -> List[str]:
        """提取代码块"""
        # 常见代码块标记
        code_patterns = [
            (r"```[a-zA-Z]*\n(.*?)\n```", re.DOTALL),  # Markdown代码块
            (r"<pre><code>(.*?)</code></pre>", re.DOTALL),  # HTML代码块
            (r"<source>(.*?)</source>", re.DOTALL),  # XML源码标签
            (r"    .*(\n    .*)*", re.MULTILINE),  # 缩进代码块
        ]

        blocks = []
        remaining_doc = document

        for pattern, flags in code_patterns:
            matches = re.finditer(pattern, remaining_doc, flags)
            for match in matches:
                # 获取代码块内容
                if len(match.groups()) > 0:
                    code_content = match.group(1)
                else:
                    code_content = match.group(0)

                blocks.append(code_content)
                # 从文档中删除已找到的代码块，避免重复
                remaining_doc = remaining_doc.replace(match.group(0), "", 1)

        return blocks

    def _extract_text_blocks(self, document: str) -> List[str]:
        """提取文本块（非代码块部分）"""
        # 替换所有代码块为标记
        marked_doc = document

        # 常见代码块标记
        code_patterns = [
            (r"```[a-zA-Z]*\n(.*?)\n```", re.DOTALL),  # Markdown代码块
            (r"<pre><code>(.*?)</code></pre>", re.DOTALL),  # HTML代码块
            (r"<source>(.*?)</source>", re.DOTALL),  # XML源码标签
            (r"    .*(\n    .*)*", re.MULTILINE),  # 缩进代码块
        ]

        # 标记所有代码块
        for i, (pattern, flags) in enumerate(code_patterns):
            marked_doc = re.sub(pattern, f"__CODE_BLOCK_{i}__", marked_doc, flags=flags)

        # 按代码块标记分割文本
        parts = re.split(r"__CODE_BLOCK_\d+__", marked_doc)

        # 过滤空白文本块
        return [part.strip() for part in parts if part.strip()]

    def _is_disassembly(self, document: str) -> bool:
        """检查文本是否是反汇编代码"""
        # 反汇编代码的特征模式
        patterns = [
            r"^\s*[0-9a-fA-F]+:\s+[0-9a-fA-F]+",  # 地址: 机器码
            r"^\s*[0-9a-fA-F]+\s+<[^>]+>:",  # 地址 <函数名>:
            r"\b(?:mov|push|pop|call|jmp|add|sub|and|or|xor|cmp)\b",  # 常见汇编指令
            r"\b(?:LDR|STR|MOV|PUSH|POP|BL|B|ADD|SUB|AND|ORR|EOR|CMP)\b",  # ARM汇编指令
        ]

        # 检查每一行是否包含反汇编特征
        lines = document.splitlines()
        disasm_lines = 0

        for line in lines:
            for pattern in patterns:
                if re.search(pattern, line):
                    disasm_lines += 1
                    break

        # 如果超过30%的行包含反汇编特征，认为是反汇编代码
        return disasm_lines / max(1, len(lines)) > 0.3

    def _has_section_info(self, document: str) -> bool:
        """检查是否包含节区信息"""
        # 节区信息的特征模式
        patterns = [
            r"Section\s+\'[^\']+\'",
            r"Disassembly of section\s+[^\s:]+",
            r"\.[a-zA-Z0-9_]+\s+segment",
            r"Contents of section\s+[^\s:]+",
        ]

        for pattern in patterns:
            if re.search(pattern, document):
                return True

        return False

    def _has_code_blocks(self, document: str) -> bool:
        """检查是否包含代码块"""
        # 代码块的特征模式
        patterns = [
            r"```[a-zA-Z]*\n.*?\n```",
            r"<pre><code>.*?</code></pre>",
            r"<source>.*?</source>",
            r"    .*(\n    .*)*",
        ]

        for pattern in patterns:
            if re.search(pattern, document, re.DOTALL):
                return True

        return False
