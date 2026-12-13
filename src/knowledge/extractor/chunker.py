"""
文本分块工具
----------

将文本分割成适合嵌入的块。
"""

import enum
import logging
import re
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class ChunkingStrategy(enum.Enum):
    """文本分块策略"""

    FIXED_SIZE = "fixed_size"  # 固定大小分块
    SENTENCE = "sentence"  # 按句子分块
    PARAGRAPH = "paragraph"  # 按段落分块
    OVERLAP = "overlap"  # 重叠分块
    INTELLIGENT = "intelligent"  # 智能分块（保留语义完整性）
    HEADING = "heading"  # 按标题分块
    CODE_BLOCK = "code_block"  # 代码块分块
    DOCUMENT_STRUCTURE = "structure"  # 文档结构分块


class TextChunker:
    """文本分块工具，支持多种分块策略"""

    def __init__(
        self,
        strategy: ChunkingStrategy = ChunkingStrategy.PARAGRAPH,
        chunk_size: int = 1024,
        chunk_overlap: int = 200,
    ):
        """
        初始化文本分块器

        Args:
            strategy: 分块策略
            chunk_size: 块大小（字符数）
            chunk_overlap: 块重叠大小（字符数）
        """
        self.strategy = strategy
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap

    def chunk_text(self, text: str) -> List[str]:
        """
        将文本分割成块

        Args:
            text: 要分块的文本

        Returns:
            文本块列表
        """
        if not text:
            return []

        # 根据策略选择分块方法
        if self.strategy == ChunkingStrategy.FIXED_SIZE:
            return self._chunk_fixed_size(text)
        if self.strategy == ChunkingStrategy.SENTENCE:
            return self._chunk_by_sentence(text)
        if self.strategy == ChunkingStrategy.PARAGRAPH:
            return self._chunk_by_paragraph(text)
        if self.strategy == ChunkingStrategy.OVERLAP:
            return self._chunk_with_overlap(text)
        if self.strategy == ChunkingStrategy.INTELLIGENT:
            return self._chunk_intelligently(text)
        if self.strategy == ChunkingStrategy.HEADING:
            return self._chunk_by_heading(text)
        if self.strategy == ChunkingStrategy.CODE_BLOCK:
            return self._chunk_code_blocks(text)
        if self.strategy == ChunkingStrategy.DOCUMENT_STRUCTURE:
            return self._chunk_by_structure(text)
        logger.warning(f"未知的分块策略: {self.strategy}，使用段落分块")
        return self._chunk_by_paragraph(text)

    def _chunk_fixed_size(self, text: str) -> List[str]:
        """固定大小分块"""
        chunks = []

        # 按固定大小分块
        for i in range(0, len(text), self.chunk_size - self.chunk_overlap):
            # 避免重复第一个块
            if i > 0:
                chunk = text[i : i + self.chunk_size]
            else:
                chunk = text[: self.chunk_size]

            # 只添加非空块
            if chunk.strip():
                chunks.append(chunk)

        return chunks

    def _chunk_by_sentence(self, text: str) -> List[str]:
        """按句子分块"""
        # 分割成句子
        sentences = re.split(r"(?<=[.!?])\s+", text)

        chunks = []
        current_chunk = []
        current_size = 0

        for sentence in sentences:
            sentence_size = len(sentence)

            # 如果加上这个句子超过块大小并且当前块非空，则开始新块
            if current_size + sentence_size > self.chunk_size and current_chunk:
                chunks.append(" ".join(current_chunk))
                # 保留重叠
                overlap_start = max(0, len(current_chunk) - self.chunk_overlap)
                current_chunk = current_chunk[overlap_start:]
                current_size = sum(len(s) for s in current_chunk) + len(current_chunk) - 1

            # 添加句子到当前块
            current_chunk.append(sentence)
            current_size += sentence_size + 1  # +1 for space

        # 添加最后一个块
        if current_chunk:
            chunks.append(" ".join(current_chunk))

        return chunks

    def _chunk_by_paragraph(self, text: str) -> List[str]:
        """按段落分块"""
        # 分割成段落
        paragraphs = re.split(r"\n\s*\n", text)

        chunks = []
        current_chunk = []
        current_size = 0

        for paragraph in paragraphs:
            paragraph = paragraph.strip()
            if not paragraph:
                continue

            paragraph_size = len(paragraph)

            # 如果单个段落超过块大小，按句子拆分
            if paragraph_size > self.chunk_size:
                for sub_chunk in self._chunk_by_sentence(paragraph):
                    chunks.append(sub_chunk)
                continue

            # 如果加上这个段落超过块大小并且当前块非空，则开始新块
            if current_size + paragraph_size > self.chunk_size and current_chunk:
                chunks.append("\n\n".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加段落到当前块
            current_chunk.append(paragraph)
            current_size += paragraph_size + 4  # +4 for \n\n

        # 添加最后一个块
        if current_chunk:
            chunks.append("\n\n".join(current_chunk))

        return chunks

    def _chunk_with_overlap(self, text: str) -> List[str]:
        """重叠分块"""
        chunks = []

        # 计算步长
        stride = self.chunk_size - self.chunk_overlap

        # 按步长滑动窗口
        for i in range(0, len(text), stride):
            chunk = text[i : i + self.chunk_size]

            # 只添加非空块
            if chunk.strip():
                chunks.append(chunk)

        return chunks

    def _chunk_intelligently(self, text: str) -> List[str]:
        """智能分块（保留语义完整性）"""
        # 智能分块结合多种策略

        # 1. 首先检测文档类型
        if self._is_code_dominant(text):
            # 如果是代码为主，使用代码块分块
            return self._chunk_code_blocks(text)
        if self._has_headings(text):
            # 如果有标题，按标题分块
            return self._chunk_by_heading(text)
        # 默认按段落分块，但保持语义完整性

        # 分割成段落
        paragraphs = re.split(r"\n\s*\n", text)

        chunks = []
        current_chunk = []
        current_size = 0

        for paragraph in paragraphs:
            paragraph = paragraph.strip()
            if not paragraph:
                continue

            paragraph_size = len(paragraph)

            # 如果单个段落超过块大小，根据语义边界拆分
            if paragraph_size > self.chunk_size:
                # 按句子拆分大段落，但尝试保持相关句子在一起
                semantic_chunks = self._split_by_semantic_boundaries(paragraph)
                for sem_chunk in semantic_chunks:
                    if len(sem_chunk) > self.chunk_size:
                        # 如果语义块太大，按句子分块
                        for sent_chunk in self._chunk_by_sentence(sem_chunk):
                            chunks.append(sent_chunk)
                    else:
                        chunks.append(sem_chunk)
                continue

            # 如果加上这个段落超过块大小并且当前块非空，则开始新块
            if current_size + paragraph_size > self.chunk_size and current_chunk:
                chunks.append("\n\n".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加段落到当前块
            current_chunk.append(paragraph)
            current_size += paragraph_size + 4  # +4 for \n\n

        # 添加最后一个块
        if current_chunk:
            chunks.append("\n\n".join(current_chunk))

        return chunks

    def _chunk_by_heading(self, text: str) -> List[str]:
        """按标题分块"""
        # 标题模式（Markdown和类似格式）
        heading_pattern = r"^(#+|\d+\.|\*\*|\b(?:Section|Chapter)\b)\s+.+$"

        # 分割文本
        lines = text.split("\n")

        chunks = []
        current_section = []
        current_size = 0

        for line in lines:
            line_size = len(line) + 1  # +1 for \n

            # 检查是否为标题行
            if re.match(heading_pattern, line, re.MULTILINE):
                # 如果已有内容，保存当前块
                if current_section:
                    chunks.append("\n".join(current_section))
                    current_section = []
                    current_size = 0

                # 开始新块
                current_section.append(line)
                current_size = line_size
            else:
                # 如果当前块加上这行超过大小，开始新块
                if current_size + line_size > self.chunk_size and current_section:
                    chunks.append("\n".join(current_section))

                    # 如果有上一个标题，重新包含它以保持上下文
                    for i, prev_line in enumerate(current_section):
                        if re.match(heading_pattern, prev_line, re.MULTILINE):
                            current_section = [prev_line]
                            current_size = len(prev_line) + 1
                            break
                    else:
                        current_section = []
                        current_size = 0

                # 添加行到当前块
                current_section.append(line)
                current_size += line_size

        # 添加最后一个块
        if current_section:
            chunks.append("\n".join(current_section))

        # 如果某些块太大，进一步分割
        final_chunks = []
        for chunk in chunks:
            if len(chunk) > self.chunk_size:
                # 尝试按段落分割大块
                final_chunks.extend(self._chunk_by_paragraph(chunk))
            else:
                final_chunks.append(chunk)

        return final_chunks

    def _chunk_code_blocks(self, text: str) -> List[str]:
        """代码块分块"""
        # 代码块模式
        code_block_pattern = r"```[\w]*\n[\s\S]*?```"

        # 查找所有代码块
        code_blocks = re.finditer(code_block_pattern, text)

        # 记录所有代码块的位置
        code_block_positions = []
        for match in code_blocks:
            code_block_positions.append((match.start(), match.end()))

        # 如果没有代码块，按段落分块
        if not code_block_positions:
            return self._chunk_by_paragraph(text)

        # 分块，保持代码块完整
        chunks = []
        last_end = 0

        for start, end in code_block_positions:
            # 处理代码块前的文本
            if start > last_end:
                non_code_text = text[last_end:start]

                # 如果非代码文本较大，单独分块
                if len(non_code_text) > self.chunk_size / 2:
                    for para_chunk in self._chunk_by_paragraph(non_code_text):
                        chunks.append(para_chunk)
                else:
                    # 将小段非代码文本与前一个块合并
                    if chunks and len(chunks[-1]) + len(non_code_text) <= self.chunk_size:
                        chunks[-1] += "\n\n" + non_code_text
                    else:
                        chunks.append(non_code_text)

            # 处理代码块
            code_block = text[start:end]

            # 如果代码块太大，尝试拆分保持语法完整性
            if len(code_block) > self.chunk_size:
                # 按行分割代码块
                code_lines = code_block.split("\n")
                code_chunks = []
                current_chunk = []
                current_size = 0

                # 保留代码块开头标记
                if code_lines and code_lines[0].startswith("```"):
                    current_chunk.append(code_lines[0])
                    current_size = len(code_lines[0]) + 1
                    code_lines = code_lines[1:]

                for line in code_lines:
                    line_size = len(line) + 1  # +1 for \n

                    # 如果当前块加上这行超过大小，开始新块
                    if current_size + line_size > self.chunk_size and current_chunk:
                        # 添加结束标记
                        if not current_chunk[-1].endswith("```"):
                            current_chunk.append("```")

                        code_chunks.append("\n".join(current_chunk))

                        # 开始新块，添加开始标记
                        current_chunk = ["```"]
                        current_size = 4

                    # 添加行到当前块
                    current_chunk.append(line)
                    current_size += line_size

                # 添加最后一个块
                if current_chunk:
                    # 确保最后一行是结束标记
                    if not current_chunk[-1].endswith("```"):
                        current_chunk.append("```")

                    code_chunks.append("\n".join(current_chunk))

                # 添加所有代码块
                chunks.extend(code_chunks)
            else:
                # 代码块适合单个块
                chunks.append(code_block)

            last_end = end

        # 处理最后一段非代码文本
        if last_end < len(text):
            remaining_text = text[last_end:]

            # 如果剩余文本较大，单独分块
            if len(remaining_text) > self.chunk_size / 2:
                for para_chunk in self._chunk_by_paragraph(remaining_text):
                    chunks.append(para_chunk)
            else:
                # 将小段剩余文本与前一个块合并
                if chunks and len(chunks[-1]) + len(remaining_text) <= self.chunk_size:
                    chunks[-1] += "\n\n" + remaining_text
                else:
                    chunks.append(remaining_text)

        return chunks

    def _chunk_by_structure(self, text: str) -> List[str]:
        """按文档结构分块"""
        # 结合多种策略进行分块

        # 1. 首先识别文档的主要结构
        has_headings = self._has_headings(text)
        has_code = self._is_code_dominant(text)
        has_lists = self._has_lists(text)

        # 2. 根据结构选择策略
        if has_headings:
            # 先按标题分块
            heading_chunks = self._chunk_by_heading(text)

            # 进一步处理大块
            final_chunks = []
            for chunk in heading_chunks:
                if len(chunk) > self.chunk_size:
                    if has_code and self._is_code_dominant(chunk):
                        # 如果块中包含代码，按代码块分割
                        final_chunks.extend(self._chunk_code_blocks(chunk))
                    else:
                        # 否则按段落分割
                        final_chunks.extend(self._chunk_by_paragraph(chunk))
                else:
                    final_chunks.append(chunk)

            return final_chunks
        if has_code:
            # 按代码块分块
            return self._chunk_code_blocks(text)
        if has_lists:
            # 按列表项分块，尽量保持列表完整
            return self._chunk_by_list(text)
        # 默认按段落分块
        return self._chunk_by_paragraph(text)

    def _split_by_semantic_boundaries(self, text: str) -> List[str]:
        """按语义边界分割文本"""
        # 常见语义边界标记
        boundary_markers = [
            r"(?<=[.!?])\s+(?=[A-Z])",  # 句子边界
            r"\n\s*\n",  # 段落边界
            r"(?<=\.)(?=[A-Z][a-z]+ [A-Z][a-z]+)",  # 可能的专有名词边界
            r"(?<=[.:;])\s+(?=(?:However|Therefore|Furthermore|Moreover|In addition|Thus|Consequently|As a result|Nevertheless|Accordingly|Indeed))",  # 转折连接词
        ]

        # 合并成一个模式
        combined_pattern = "|".join(boundary_markers)

        # 分割文本
        segments = re.split(combined_pattern, text)

        # 合并小段
        chunks = []
        current_chunk = []
        current_size = 0

        for segment in segments:
            segment = segment.strip()
            if not segment:
                continue

            segment_size = len(segment)

            # 如果单个段太大，按句子拆分
            if segment_size > self.chunk_size:
                if current_chunk:
                    chunks.append(" ".join(current_chunk))
                    current_chunk = []
                    current_size = 0

                for sent_chunk in self._chunk_by_sentence(segment):
                    chunks.append(sent_chunk)
                continue

            # 如果加上这个段超过块大小，开始新块
            if current_size + segment_size > self.chunk_size and current_chunk:
                chunks.append(" ".join(current_chunk))
                current_chunk = []
                current_size = 0

            # 添加段到当前块
            current_chunk.append(segment)
            current_size += segment_size + 1  # +1 for space

        # 添加最后一个块
        if current_chunk:
            chunks.append(" ".join(current_chunk))

        return chunks

    def _is_code_dominant(self, text: str) -> bool:
        """检测文本是否以代码为主"""
        # 简单启发式：检测代码块和常见代码特征
        code_markers = [
            "```",
            "function",
            "class",
            "def ",
            "import ",
            "from ",
            "var ",
            "let ",
            "const ",
            "{ ",
            "} ",
            "; ",
            "/*",
            "*/",
            "//",
            "#include",
            "public:",
            "private:",
        ]

        # 计算代码相关行
        code_lines = 0
        total_lines = 0

        for line in text.split("\n"):
            total_lines += 1
            line = line.strip()
            if line and any(marker in line for marker in code_markers):
                code_lines += 1

        # 至少30%的行包含代码标记，且总行数至少5行
        return total_lines >= 5 and code_lines / total_lines >= 0.3

    def _has_headings(self, text: str) -> bool:
        """检测文本是否包含标题"""
        # 检测Markdown和类似格式的标题
        heading_patterns = [
            r"^#+\s+.+$",  # Markdown标题
            r"^.+\n[=\-]{2,}$",  # 下划线式标题
            r"^\d+\.\s+[A-Z]",  # 编号标题
            r"^(?:Section|Chapter)\b",  # 文字标题
        ]

        # 合并成一个模式
        combined_pattern = "|".join(heading_patterns)

        # 检查是否有匹配
        return bool(re.search(combined_pattern, text, re.MULTILINE))

    def _has_lists(self, text: str) -> bool:
        """检测文本是否包含列表"""
        # 检测列表标记
        list_patterns = [
            r"^\s*[-*+]\s",  # 无序列表
            r"^\s*\d+\.\s",  # 有序列表
            r"^\s*[a-z]\)\s",  # 字母列表
            r"^\s*\[\s*[xX\s]\s*\]\s",  # 任务列表
        ]

        # 合并成一个模式
        combined_pattern = "|".join(list_patterns)

        # 检查是否有多个匹配（至少2个列表项）
        matches = re.findall(combined_pattern, text, re.MULTILINE)
        return len(matches) >= 2

    def _chunk_by_list(self, text: str) -> List[str]:
        """按列表分块，尽量保持列表完整"""
        # 列表项开始模式
        list_item_pattern = r"^\s*(?:[-*+]|\d+\.|[a-z]\)|\[\s*[xX\s]\s*\])\s"

        # 分割文本
        lines = text.split("\n")

        chunks = []
        current_chunk = []
        current_size = 0
        in_list = False
        list_indent = 0

        for line in lines:
            line_with_newline = line + "\n"
            line_size = len(line_with_newline)

            # 检测列表项开始
            list_match = re.match(list_item_pattern, line)
            if list_match:
                # 当前行是列表项
                current_indent = len(line) - len(line.lstrip())

                # 检查是否是新列表
                if not in_list:
                    in_list = True
                    list_indent = current_indent
                elif current_indent < list_indent:
                    # 缩进减小，可能是新列表
                    list_indent = current_indent
            else:
                # 检查是否是列表的延续内容
                if in_list and line.strip() and len(line) - len(line.lstrip()) > list_indent:
                    # 是嵌套内容，保持在当前列表
                    pass
                else:
                    # 不是列表内容
                    in_list = False

            # 处理分块
            if in_list:
                # 列表内容，尽量保持在一起
                if (
                    current_size + line_size > self.chunk_size * 1.1 and current_chunk
                ):  # 允许10%的超出
                    chunks.append("\n".join(current_chunk))
                    current_chunk = []
                    current_size = 0

                    # 列表中断了，但尝试保持上下文
                    in_list = False
            else:
                # 非列表内容，按普通内容处理
                if current_size + line_size > self.chunk_size and current_chunk:
                    chunks.append("\n".join(current_chunk))
                    current_chunk = []
                    current_size = 0

            # 添加行到当前块
            current_chunk.append(line)
            current_size += line_size

        # 添加最后一个块
        if current_chunk:
            chunks.append("\n".join(current_chunk))

        return chunks
