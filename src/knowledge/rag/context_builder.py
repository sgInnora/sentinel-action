"""
上下文构建器模块
将检索到的文档转换为适合LLM输入的上下文，并提供二进制分析特定的增强。
"""

import json
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from .retriever import RetrievalResult


logger = logging.getLogger(__name__)


class ContextFormat(Enum):
    """上下文格式枚举"""

    TEXT = "text"  # 纯文本
    JSON = "json"  # JSON格式
    XML = "xml"  # XML格式
    MARKDOWN = "markdown"  # Markdown格式
    TEXT_WITH_SOURCES = "text_with_sources"  # 带源信息的文本
    BINARY_ENHANCED = "binary_enhanced"  # 二进制分析增强格式


@dataclass
class ContextConfig:
    """上下文构建配置"""

    format: ContextFormat = ContextFormat.TEXT_WITH_SOURCES  # 上下文格式
    max_tokens: int = 4000  # 最大上下文长度
    num_documents: int = 5  # 使用的文档数量
    include_metadata: bool = True  # 是否包含元数据
    truncate_mode: str = "bottom"  # 截断方式 (top, bottom, middle)
    separator: str = "\n\n"  # 文档间分隔符
    include_content_sources: bool = True  # 是否包含内容来源信息
    merge_strategy: str = "simple_concat"  # 合并策略
    sort_by_relevance: bool = True  # 是否按相关性排序
    custom_params: Dict[str, Any] = field(default_factory=dict)  # 自定义参数


class ContextBuilder:
    """上下文构建器类，将检索结果构建为适合LLM的上下文"""

    def __init__(self, config: ContextConfig = None) -> None:
        """
        初始化上下文构建器

        Args:
            config: 上下文构建配置
        """
        self.config = config or ContextConfig()
        logger.info(f"初始化上下文构建器，格式：{self.config.format.value}")

        # 注册格式处理器
        self._format_handlers = {
            ContextFormat.TEXT: self._format_as_text,
            ContextFormat.JSON: self._format_as_json,
            ContextFormat.XML: self._format_as_xml,
            ContextFormat.MARKDOWN: self._format_as_markdown,
            ContextFormat.TEXT_WITH_SOURCES: self._format_as_text_with_sources,
            ContextFormat.BINARY_ENHANCED: self._format_as_binary_enhanced,
        }

    def build_context(
        self,
        retrieval_results: List[RetrievalResult],
        query: Optional[str] = None,
        format_override: Optional[ContextFormat] = None,
    ) -> str:
        """
        构建上下文

        Args:
            retrieval_results: 检索结果列表
            query: 原始查询（可选）
            format_override: 覆盖配置中的格式（可选）

        Returns:
            构建好的上下文字符串
        """
        # 使用指定格式或默认格式
        context_format = format_override or self.config.format

        # 对检索结果进行预处理
        processed_results = self._preprocess_results(retrieval_results)

        # 获取对应的格式处理函数
        format_handler = self._format_handlers.get(context_format)
        if not format_handler:
            logger.warning(f"未知的上下文格式: {context_format}")
            format_handler = self._format_as_text_with_sources

        # 执行格式化
        try:
            context = format_handler(processed_results, query)
        except Exception as e:
            logger.error(f"上下文构建过程中出错: {e}")
            # 失败时回退到简单文本格式
            context = self._format_as_text(processed_results, query)

        # 确保不超过最大长度
        context = self._truncate_context(context)

        return context

    def _preprocess_results(self, results: List[RetrievalResult]) -> List[RetrievalResult]:
        """预处理检索结果"""
        if not results:
            return []

        # 限制数量
        limited_results = results[: self.config.num_documents]

        # 按相关性排序
        if self.config.sort_by_relevance:
            limited_results.sort(key=lambda x: x.score, reverse=True)

        return limited_results

    def _truncate_context(self, context: str) -> str:
        """截断上下文到最大长度"""
        # 简单估计token数量（实际使用时应使用具体LLM的tokenizer）
        approx_tokens = len(context.split())

        if approx_tokens <= self.config.max_tokens:
            return context

        mode = self.config.truncate_mode

        if mode == "top":
            # 保留开头部分
            words = context.split()
            return " ".join(words[: self.config.max_tokens])
        if mode == "bottom":
            # 保留结尾部分
            words = context.split()
            return " ".join(words[-self.config.max_tokens :])
        if mode == "middle":
            # 保留开头和结尾
            words = context.split()
            half = self.config.max_tokens // 2
            return " ".join(words[:half] + ["..."] + words[-half:])
        # 默认保留开头
        words = context.split()
        return " ".join(words[: self.config.max_tokens])

    def _format_as_text(self, results: List[RetrievalResult], query: Optional[str] = None) -> str:
        """格式化为纯文本"""
        if not results:
            return ""

        # 提取内容并用分隔符连接
        texts = []
        for result in results:
            if isinstance(result.content, str):
                texts.append(result.content)
            elif isinstance(result.content, dict) and "text" in result.content:
                texts.append(result.content["text"])
            elif isinstance(result.content, dict) and "content" in result.content:
                texts.append(result.content["content"])
            else:
                texts.append(str(result.content))

        return self.config.separator.join(texts)

    def _format_as_json(self, results: List[RetrievalResult], query: Optional[str] = None) -> str:
        """格式化为JSON"""
        if not results:
            return json.dumps({"contexts": []})

        contexts = []
        for result in results:
            context = {"content": result.content, "score": result.score, "source": result.source}

            # 添加元数据
            if self.config.include_metadata:
                context["metadata"] = result.metadata

            contexts.append(context)

        # 构建完整结构
        structure = {"query": query, "contexts": contexts}

        return json.dumps(structure, ensure_ascii=False, indent=2)

    def _format_as_xml(self, results: List[RetrievalResult], query: Optional[str] = None) -> str:
        """格式化为XML"""
        if not results:
            return "<contexts></contexts>"

        xml_parts = ["<contexts>"]

        if query:
            xml_parts.append(f"<query>{query}</query>")

        for i, result in enumerate(results):
            xml_parts.append(f'<context id="{i + 1}">')

            # 添加内容
            if isinstance(result.content, str):
                xml_parts.append(f"<content>{self._escape_xml(result.content)}</content>")
            elif isinstance(result.content, dict):
                xml_parts.append("<content>")
                for key, value in result.content.items():
                    if isinstance(value, str):
                        xml_parts.append(f"<{key}>{self._escape_xml(value)}</{key}>")
                xml_parts.append("</content>")
            else:
                xml_parts.append(f"<content>{self._escape_xml(str(result.content))}</content>")

            # 添加分数和来源
            xml_parts.append(f"<score>{result.score}</score>")
            xml_parts.append(f"<source>{result.source}</source>")

            # 添加元数据
            if self.config.include_metadata:
                xml_parts.append("<metadata>")
                for key, value in result.metadata.items():
                    if isinstance(value, (str, int, float, bool)):
                        xml_parts.append(f"<{key}>{self._escape_xml(str(value))}</{key}>")
                xml_parts.append("</metadata>")

            xml_parts.append("</context>")

        xml_parts.append("</contexts>")

        return "\n".join(xml_parts)

    def _format_as_markdown(
        self, results: List[RetrievalResult], query: Optional[str] = None
    ) -> str:
        """格式化为Markdown"""
        if not results:
            return ""

        md_parts = []

        if query:
            md_parts.append(f"# 相关上下文: {query}\n")

        for i, result in enumerate(results):
            md_parts.append(f"## 文档 {i + 1}")

            # 添加内容
            if isinstance(result.content, str):
                md_parts.append(result.content)
            elif isinstance(result.content, dict) and "text" in result.content:
                md_parts.append(result.content["text"])
            elif isinstance(result.content, dict) and "content" in result.content:
                md_parts.append(result.content["content"])
            else:
                md_parts.append(str(result.content))

            # 添加元数据
            if self.config.include_metadata:
                md_parts.append("\n### 元数据")
                for key, value in result.metadata.items():
                    md_parts.append(f"- **{key}**: {value}")

            # 添加相似度和来源
            md_parts.append(f"\n相似度: {result.score:.4f}")
            md_parts.append(f"来源: {result.source}")

            # 添加分隔符
            md_parts.append("\n---\n")

        return "\n".join(md_parts)

    def _format_as_text_with_sources(
        self, results: List[RetrievalResult], query: Optional[str] = None
    ) -> str:
        """格式化为带源信息的文本"""
        if not results:
            return ""

        parts = []

        for i, result in enumerate(results):
            # 添加内容
            content = ""
            if isinstance(result.content, str):
                content = result.content
            elif isinstance(result.content, dict) and "text" in result.content:
                content = result.content["text"]
            elif isinstance(result.content, dict) and "content" in result.content:
                content = result.content["content"]
            else:
                content = str(result.content)

            # 添加源信息
            source_info = []

            if self.config.include_content_sources:
                # 从元数据中获取源信息
                source = result.metadata.get("source", "")
                if source:
                    source_info.append(f"Source: {source}")

                # 获取文档ID
                doc_id = result.document_id
                if doc_id:
                    source_info.append(f"Document ID: {doc_id}")

            # 添加相似度分数
            source_info.append(f"Relevance: {result.score:.4f}")

            # 添加关键元数据字段
            if self.config.include_metadata:
                important_fields = ["title", "author", "created_at", "updated_at", "language"]
                for field in important_fields:
                    if field in result.metadata:
                        source_info.append(f"{field.capitalize()}: {result.metadata[field]}")

            # 构建这个结果的完整文本
            if source_info:
                source_text = " | ".join(source_info)
                parts.append(f"{content}\n[{source_text}]")
            else:
                parts.append(content)

        return self.config.separator.join(parts)

    def _format_as_binary_enhanced(
        self, results: List[RetrievalResult], query: Optional[str] = None
    ) -> str:
        """格式化为二进制分析增强格式"""
        if not results:
            return ""

        parts = []

        if query:
            parts.append(f"# Binary Analysis Context for: {query}\n")

        for i, result in enumerate(results):
            parts.append(f"## Sample {i + 1}")

            # 添加内容
            content = ""
            if isinstance(result.content, str):
                content = result.content
            elif isinstance(result.content, dict) and "text" in result.content:
                content = result.content["text"]
            elif isinstance(result.content, dict) and "content" in result.content:
                content = result.content["content"]
            else:
                content = str(result.content)

            parts.append(content)

            # 添加增强元数据
            if self.config.include_metadata:
                parts.append("\n### Binary Analysis Metadata")

                # 提取二进制分析特定的元数据字段
                binary_fields = {
                    "file_type": "文件类型",
                    "architecture": "架构",
                    "entropy": "熵值",
                    "is_executable": "是否可执行",
                    "hash_md5": "MD5哈希",
                    "hash_sha256": "SHA256哈希",
                    "size": "文件大小",
                    "imports": "导入函数",
                    "exports": "导出函数",
                    "sections": "节区信息",
                    "strings": "关键字符串",
                    "function_count": "函数数量",
                    "vulnerabilities": "漏洞信息",
                }

                for eng_field, cn_field in binary_fields.items():
                    if eng_field in result.metadata:
                        value = result.metadata[eng_field]
                        if isinstance(value, list) and len(value) > 10:
                            value = value[:10] + ["...（更多）"]
                        parts.append(f"- **{cn_field}**: {value}")

                # 添加分析结果摘要
                if "analysis_summary" in result.metadata:
                    parts.append("\n#### 分析摘要")
                    parts.append(result.metadata["analysis_summary"])

                # 添加检测到的漏洞
                if "vulnerabilities" in result.metadata and result.metadata["vulnerabilities"]:
                    parts.append("\n#### 检测到的漏洞")
                    for vuln in result.metadata["vulnerabilities"]:
                        parts.append(f"- **{vuln.get('name')}**: {vuln.get('description')}")
                        parts.append(
                            f"  严重性: {vuln.get('severity')}, 位置: {vuln.get('location')}"
                        )

            # 添加相似度和来源
            parts.append(f"\n相似度: {result.score:.4f}")
            parts.append(f"来源: {result.source}")
            parts.append("\n---\n")

        return "\n".join(parts)

    def _escape_xml(self, text: str) -> str:
        """转义XML特殊字符"""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&apos;")
        )
