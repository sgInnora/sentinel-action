"""
RAG管理器模块
集成检索器、上下文构建器和查询转换器，提供完整的RAG流程实现。
"""

import hashlib
import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from ..vector_store.base_store import VectorStore
from .context_builder import ContextBuilder, ContextConfig, ContextFormat
from .document_chunker import ChunkerConfig, DocumentChunk, DocumentChunker
from .query_transformer import QueryTransformer, QueryTransformerConfig
from .retriever import RetrievalConfig, RetrievalResult, RetrievalStrategy, Retriever


logger = logging.getLogger(__name__)


@dataclass
class RAGConfig:
    """RAG配置"""

    retrieval_config: RetrievalConfig = field(default_factory=RetrievalConfig)
    context_config: ContextConfig = field(default_factory=ContextConfig)
    query_transformer_config: QueryTransformerConfig = field(default_factory=QueryTransformerConfig)
    chunker_config: ChunkerConfig = field(default_factory=ChunkerConfig)

    # RAG特定配置
    cache_results: bool = True  # 是否缓存结果
    cache_dir: str = ".rag_cache"  # 缓存目录
    max_cache_size: int = 1000  # 最大缓存条目数
    cache_ttl: int = 86400  # 缓存过期时间（秒）
    reranking_enabled: bool = False  # 是否启用重排序
    binary_enhancement: bool = True  # 是否启用二进制分析增强
    debug_mode: bool = False  # 是否启用调试模式
    custom_params: Dict[str, Any] = field(default_factory=dict)  # 自定义参数


@dataclass
class RAGResult:
    """RAG结果"""

    query: str  # 原始查询
    transformed_queries: List[str]  # 转换后的查询
    retrieval_results: List[RetrievalResult]  # 检索结果
    context: str  # 构建的上下文
    process_time: float  # 处理时间（秒）
    stats: Dict[str, Any] = field(default_factory=dict)  # 处理统计信息
    cache_hit: bool = False  # 是否命中缓存

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "query": self.query,
            "transformed_queries": self.transformed_queries,
            "retrieval_results": [r.to_dict() for r in self.retrieval_results],
            "context": self.context,
            "process_time": self.process_time,
            "stats": self.stats,
            "cache_hit": self.cache_hit,
        }


class RAGManager:
    """RAG管理器类，提供完整的RAG流程实现"""

    def __init__(self, vector_store: VectorStore, config: RAGConfig = None) -> None:
        """
        初始化RAG管理器

        Args:
            vector_store: 向量存储实例
            config: RAG配置
        """
        self.vector_store = vector_store
        self.config = config or RAGConfig()

        # 初始化组件
        self.retriever = Retriever(vector_store, self.config.retrieval_config)
        self.context_builder = ContextBuilder(self.config.context_config)
        self.query_transformer = QueryTransformer(self.config.query_transformer_config)
        self.document_chunker = DocumentChunker(self.config.chunker_config)

        # 初始化缓存
        if self.config.cache_results:
            os.makedirs(self.config.cache_dir, exist_ok=True)
            self._cleanup_cache()

        logger.info("初始化RAG管理器完成")

    def process_query(
        self,
        query: str,
        filters: Optional[Dict[str, Any]] = None,
        context_format: Optional[ContextFormat] = None,
    ) -> RAGResult:
        """
        处理查询

        Args:
            query: 用户查询
            filters: 元数据过滤条件
            context_format: 上下文格式

        Returns:
            RAG处理结果
        """
        if not query.strip():
            logger.warning("接收到空查询")
            return RAGResult(
                query="",
                transformed_queries=[],
                retrieval_results=[],
                context="",
                process_time=0,
                stats={"error": "空查询"},
            )

        start_time = time.time()

        # 检查缓存
        cache_key = self._generate_cache_key(query, filters, context_format)
        cache_result = self._check_cache(cache_key) if self.config.cache_results else None

        if cache_result:
            logger.info(f"命中缓存: {query}")
            result = cache_result
            result.cache_hit = True
            return result

        stats = {}

        # 1. 转换查询
        transform_start = time.time()
        transformed_queries = self.query_transformer.transform_query(query)
        stats["query_transform_time"] = time.time() - transform_start
        stats["transformed_query_count"] = len(transformed_queries)

        # 2. 检索文档
        retrieval_start = time.time()
        all_results = []

        # 对每个转换后的查询执行检索
        for transformed_query in transformed_queries:
            results = self.retriever.retrieve(
                query=transformed_query,
                filters=filters,
                strategy=None,  # 使用配置中的默认策略
                top_k=None,  # 使用配置中的默认值
            )
            all_results.extend(results)

        # 去重和合并结果
        unique_results = self._merge_results(all_results)
        stats["retrieval_time"] = time.time() - retrieval_start
        stats["total_retrieved"] = len(all_results)
        stats["unique_retrieved"] = len(unique_results)

        # 3. 重排序（如果启用）
        if self.config.reranking_enabled and hasattr(self, "_rerank_results"):
            rerank_start = time.time()
            unique_results = self._rerank_results(unique_results, query)
            stats["reranking_time"] = time.time() - rerank_start

        # 4. 二进制分析增强（如果启用）
        if self.config.binary_enhancement:
            enhance_start = time.time()
            unique_results = self._enhance_binary_results(unique_results)
            stats["binary_enhancement_time"] = time.time() - enhance_start

        # 5. 构建上下文
        context_start = time.time()
        context = self.context_builder.build_context(
            retrieval_results=unique_results, query=query, format_override=context_format
        )
        stats["context_build_time"] = time.time() - context_start
        stats["context_length"] = len(context.split())

        # 创建结果对象
        process_time = time.time() - start_time
        result = RAGResult(
            query=query,
            transformed_queries=transformed_queries,
            retrieval_results=unique_results,
            context=context,
            process_time=process_time,
            stats=stats,
        )

        # 缓存结果
        if self.config.cache_results:
            self._cache_result(cache_key, result)

        return result

    def add_documents(
        self, documents: List[Tuple[str, Dict[str, Any], Optional[str]]], chunk: bool = True
    ) -> List[str]:
        """
        添加文档到向量存储

        Args:
            documents: 文档列表，每个元素为 (文档内容, 元数据, 源文档ID)
            chunk: 是否对文档进行分块

        Returns:
            文档ID列表
        """
        doc_ids = []

        if chunk:
            # 对文档进行分块处理
            chunks = self.document_chunker.chunk_documents(documents)

            # 添加每个块到向量存储
            for chunk in chunks:
                # 合并块特定元数据和文档元数据
                chunk_metadata = chunk.metadata.copy()

                doc_id = self.vector_store.add_document(
                    content=chunk.content,
                    metadata=chunk_metadata,
                    document_id=None,  # 自动生成ID
                )
                doc_ids.append(doc_id)
        else:
            # 直接添加完整文档
            for content, metadata, source_id in documents:
                doc_id = self.vector_store.add_document(
                    content=content, metadata=metadata, document_id=source_id
                )
                doc_ids.append(doc_id)

        return doc_ids

    def process_binary_file(
        self, file_path: str, metadata: Dict[str, Any], analysis_results: Dict[str, Any]
    ) -> List[str]:
        """
        处理二进制文件分析结果

        Args:
            file_path: 二进制文件路径
            metadata: 文件元数据
            analysis_results: 分析结果

        Returns:
            文档ID列表
        """
        documents = []

        # 处理反汇编代码
        if "disassembly" in analysis_results:
            disasm = analysis_results["disassembly"]
            disasm_metadata = metadata.copy()
            disasm_metadata.update(
                {"content_type": "disassembly", "file_path": file_path, "analysis_type": "static"}
            )
            documents.append((disasm, disasm_metadata, None))

        # 处理函数信息
        if "functions" in analysis_results:
            for func_name, func_info in analysis_results["functions"].items():
                func_content = func_info.get("disassembly", "")
                if not func_content:
                    continue

                func_metadata = metadata.copy()
                func_metadata.update(
                    {
                        "content_type": "function",
                        "function_name": func_name,
                        "function_address": func_info.get("address"),
                        "function_size": func_info.get("size"),
                        "file_path": file_path,
                        "analysis_type": "static",
                    }
                )
                documents.append((func_content, func_metadata, None))

        # 处理字符串信息
        if "strings" in analysis_results:
            strings_content = "\n".join(f"{s}" for s in analysis_results["strings"])
            strings_metadata = metadata.copy()
            strings_metadata.update(
                {
                    "content_type": "strings",
                    "file_path": file_path,
                    "analysis_type": "static",
                    "string_count": len(analysis_results["strings"]),
                }
            )
            documents.append((strings_content, strings_metadata, None))

        # 处理导入/API信息
        if "imports" in analysis_results:
            imports_content = "\n".join(f"{imp}" for imp in analysis_results["imports"])
            imports_metadata = metadata.copy()
            imports_metadata.update(
                {
                    "content_type": "imports",
                    "file_path": file_path,
                    "analysis_type": "static",
                    "import_count": len(analysis_results["imports"]),
                }
            )
            documents.append((imports_content, imports_metadata, None))

        # 处理节区信息
        if "sections" in analysis_results:
            for section_name, section_info in analysis_results["sections"].items():
                section_content = section_info.get("disassembly", "")
                if not section_content:
                    section_content = json.dumps(section_info, indent=2)

                section_metadata = metadata.copy()
                section_metadata.update(
                    {
                        "content_type": "section",
                        "section_name": section_name,
                        "section_address": section_info.get("address"),
                        "section_size": section_info.get("size"),
                        "section_permissions": section_info.get("permissions"),
                        "file_path": file_path,
                        "analysis_type": "static",
                    }
                )
                documents.append((section_content, section_metadata, None))

        # 处理分析摘要
        if "summary" in analysis_results:
            summary_content = analysis_results["summary"]
            summary_metadata = metadata.copy()
            summary_metadata.update(
                {"content_type": "summary", "file_path": file_path, "analysis_type": "static"}
            )
            documents.append((summary_content, summary_metadata, None))

        # 处理漏洞信息
        if "vulnerabilities" in analysis_results:
            vulns = analysis_results["vulnerabilities"]
            vulns_content = json.dumps(vulns, indent=2)
            vulns_metadata = metadata.copy()
            vulns_metadata.update(
                {
                    "content_type": "vulnerabilities",
                    "file_path": file_path,
                    "analysis_type": "static",
                    "vulnerability_count": len(vulns),
                }
            )
            documents.append((vulns_content, vulns_metadata, None))

        # 添加所有文档到向量存储
        return self.add_documents(documents, chunk=True)

    def process_dynamic_analysis(
        self, file_path: str, metadata: Dict[str, Any], dynamic_results: Dict[str, Any]
    ) -> List[str]:
        """
        处理动态分析结果

        Args:
            file_path: 二进制文件路径
            metadata: 文件元数据
            dynamic_results: 动态分析结果

        Returns:
            文档ID列表
        """
        documents = []

        # 处理执行跟踪日志
        if "execution_trace" in dynamic_results:
            trace = dynamic_results["execution_trace"]
            trace_metadata = metadata.copy()
            trace_metadata.update(
                {
                    "content_type": "execution_trace",
                    "file_path": file_path,
                    "analysis_type": "dynamic",
                }
            )
            documents.append((trace, trace_metadata, None))

        # 处理系统调用信息
        if "syscalls" in dynamic_results:
            syscalls = dynamic_results["syscalls"]
            if isinstance(syscalls, list):
                syscalls_content = "\n".join(f"{call}" for call in syscalls)
            else:
                syscalls_content = str(syscalls)

            syscalls_metadata = metadata.copy()
            syscalls_metadata.update(
                {
                    "content_type": "syscalls",
                    "file_path": file_path,
                    "analysis_type": "dynamic",
                    "syscall_count": len(syscalls) if isinstance(syscalls, list) else 0,
                }
            )
            documents.append((syscalls_content, syscalls_metadata, None))

        # 处理网络活动
        if "network_activity" in dynamic_results:
            network = dynamic_results["network_activity"]
            if isinstance(network, list) or isinstance(network, dict):
                network_content = json.dumps(network, indent=2)
            else:
                network_content = str(network)

            network_metadata = metadata.copy()
            network_metadata.update(
                {
                    "content_type": "network_activity",
                    "file_path": file_path,
                    "analysis_type": "dynamic",
                }
            )
            documents.append((network_content, network_metadata, None))

        # 处理内存分析
        if "memory_analysis" in dynamic_results:
            memory = dynamic_results["memory_analysis"]
            if isinstance(memory, dict):
                memory_content = json.dumps(memory, indent=2)
            else:
                memory_content = str(memory)

            memory_metadata = metadata.copy()
            memory_metadata.update(
                {
                    "content_type": "memory_analysis",
                    "file_path": file_path,
                    "analysis_type": "dynamic",
                }
            )
            documents.append((memory_content, memory_metadata, None))

        # 处理行为摘要
        if "behavior_summary" in dynamic_results:
            behavior = dynamic_results["behavior_summary"]
            behavior_metadata = metadata.copy()
            behavior_metadata.update(
                {
                    "content_type": "behavior_summary",
                    "file_path": file_path,
                    "analysis_type": "dynamic",
                }
            )
            documents.append((behavior, behavior_metadata, None))

        # 添加所有文档到向量存储
        return self.add_documents(documents, chunk=True)

    def _merge_results(self, results: List[RetrievalResult]) -> List[RetrievalResult]:
        """合并检索结果，去除重复项"""
        # 通过document_id去重
        unique_docs = {}

        for result in results:
            doc_id = result.document_id
            if doc_id not in unique_docs or result.score > unique_docs[doc_id].score:
                unique_docs[doc_id] = result

        # 按相关性排序
        merged_results = list(unique_docs.values())
        merged_results.sort(key=lambda x: x.score, reverse=True)

        # 限制返回结果数量
        k = self.config.retrieval_config.top_k
        return merged_results[:k]

    def _enhance_binary_results(self, results: List[RetrievalResult]) -> List[RetrievalResult]:
        """增强二进制分析结果，添加额外上下文"""
        enhanced_results = []

        for result in results:
            # 检查是否是二进制分析相关内容
            content_type = result.metadata.get("content_type", "")

            if content_type in ["function", "disassembly", "section"]:
                # 增强函数和反汇编内容
                enhanced_result = self._enhance_binary_content(result)
                enhanced_results.append(enhanced_result)
            elif content_type == "summary":
                # 为摘要内容添加额外上下文
                enhanced_result = self._enhance_summary_content(result)
                enhanced_results.append(enhanced_result)
            else:
                # 其他内容保持不变
                enhanced_results.append(result)

        return enhanced_results

    def _enhance_binary_content(self, result: RetrievalResult) -> RetrievalResult:
        """增强二进制内容，添加额外上下文"""
        content_type = result.metadata.get("content_type", "")

        # 深拷贝结果以避免修改原始数据
        enhanced_result = RetrievalResult(
            document_id=result.document_id,
            content=result.content,
            metadata=result.metadata.copy(),
            score=result.score,
            source=result.source,
        )

        try:
            # 增强函数内容
            if content_type == "function":
                func_name = result.metadata.get("function_name", "")

                # 尝试找到相关的调用者和被调用者
                func_refs = self._find_function_references(func_name)

                if func_refs:
                    # 添加调用关系信息
                    enhanced_content = f"函数: {func_name}\n\n"

                    if func_refs.get("callers"):
                        enhanced_content += "被调用者:\n"
                        enhanced_content += "\n".join(
                            f"- {caller}" for caller in func_refs["callers"][:5]
                        )
                        enhanced_content += "\n\n"

                    if func_refs.get("callees"):
                        enhanced_content += "调用函数:\n"
                        enhanced_content += "\n".join(
                            f"- {callee}" for callee in func_refs["callees"][:5]
                        )
                        enhanced_content += "\n\n"

                    # 添加原始内容
                    enhanced_content += result.content

                    # 更新内容和元数据
                    enhanced_result.content = enhanced_content
                    enhanced_result.metadata["enhanced"] = True
                    enhanced_result.metadata["enhancement_type"] = "function_references"

            # 增强反汇编内容
            elif content_type == "disassembly":
                # 尝试添加文件元数据摘要
                file_path = result.metadata.get("file_path", "")
                file_metadata = self._get_file_metadata(file_path)

                if file_metadata:
                    # 添加文件摘要
                    enhanced_content = "文件摘要:\n"
                    for key, value in file_metadata.items():
                        enhanced_content += f"- {key}: {value}\n"
                    enhanced_content += "\n\n"

                    # 添加原始内容
                    enhanced_content += result.content

                    # 更新内容和元数据
                    enhanced_result.content = enhanced_content
                    enhanced_result.metadata["enhanced"] = True
                    enhanced_result.metadata["enhancement_type"] = "file_metadata"

        except Exception as e:
            logger.error(f"增强二进制内容时出错: {e}")

        return enhanced_result

    def _enhance_summary_content(self, result: RetrievalResult) -> RetrievalResult:
        """增强摘要内容，添加额外上下文"""
        # 深拷贝结果以避免修改原始数据
        enhanced_result = RetrievalResult(
            document_id=result.document_id,
            content=result.content,
            metadata=result.metadata.copy(),
            score=result.score,
            source=result.source,
        )

        try:
            file_path = result.metadata.get("file_path", "")

            # 尝试找到安全评分信息
            security_score = self._get_security_score(file_path)

            if security_score:
                # 添加安全评分信息
                enhanced_content = "安全评分:\n"
                for category, score in security_score.items():
                    enhanced_content += f"- {category}: {score}/10\n"
                enhanced_content += "\n\n"

                # 添加原始内容
                enhanced_content += result.content

                # 更新内容和元数据
                enhanced_result.content = enhanced_content
                enhanced_result.metadata["enhanced"] = True
                enhanced_result.metadata["enhancement_type"] = "security_score"

        except Exception as e:
            logger.error(f"增强摘要内容时出错: {e}")

        return enhanced_result

    def _find_function_references(self, func_name: str) -> Dict[str, List[str]]:
        """查找函数的调用关系"""
        # 在实际实现中，这里应该查询数据库或进行分析
        # 这里只是示例实现
        return {
            "callers": [],  # 调用该函数的函数列表
            "callees": [],  # 该函数调用的函数列表
        }

    def _get_file_metadata(self, file_path: str) -> Dict[str, Any]:
        """获取文件元数据"""
        # 在实际实现中，这里应该查询数据库
        # 这里只是示例实现
        return {}

    def _get_security_score(self, file_path: str) -> Dict[str, float]:
        """获取安全评分"""
        # 在实际实现中，这里应该查询安全评分系统
        # 这里只是示例实现
        return {}

    def _rerank_results(self, results: List[RetrievalResult], query: str) -> List[RetrievalResult]:
        """重排序检索结果"""
        # 实际实现中应该使用更复杂的重排序算法
        # 这里只是简单示例

        # 基于查询词频调整分数
        query_terms = set(query.lower().split())

        for result in results:
            content = result.content.lower()

            # 计算查询词在内容中的频率
            term_freq = sum(1 for term in query_terms if term in content)

            # 调整分数
            boost = term_freq / max(1, len(query_terms)) * 0.2
            result.score += boost

        # 重新排序
        results.sort(key=lambda x: x.score, reverse=True)

        return results

    def _generate_cache_key(
        self,
        query: str,
        filters: Optional[Dict[str, Any]] = None,
        context_format: Optional[ContextFormat] = None,
    ) -> str:
        """生成缓存键"""
        # 创建包含所有查询参数的字典
        cache_data = {
            "query": query,
            "filters": filters or {},
            "format": context_format.value if context_format else None,
        }

        # 序列化并计算哈希
        cache_str = json.dumps(cache_data, sort_keys=True)
        return hashlib.md5(cache_str.encode()).hexdigest()  # nosec B324

    def _check_cache(self, cache_key: str) -> Optional[RAGResult]:
        """检查缓存是否命中"""
        cache_file = os.path.join(self.config.cache_dir, f"{cache_key}.json")

        if not os.path.exists(cache_file):
            return None

        # 检查缓存是否过期
        if self.config.cache_ttl > 0:
            file_age = time.time() - os.path.getmtime(cache_file)
            if file_age > self.config.cache_ttl:
                # 删除过期缓存
                try:
                    os.remove(cache_file)
                except Exception:
                    pass
                return None

        # 读取缓存
        try:
            with open(cache_file, encoding="utf-8") as f:
                cache_data = json.load(f)

            # 构建结果对象
            result = RAGResult(
                query=cache_data["query"],
                transformed_queries=cache_data["transformed_queries"],
                retrieval_results=[
                    RetrievalResult(
                        document_id=r["document_id"],
                        content=r["content"],
                        metadata=r["metadata"],
                        score=r["score"],
                        source=r["source"],
                    )
                    for r in cache_data["retrieval_results"]
                ],
                context=cache_data["context"],
                process_time=cache_data["process_time"],
                stats=cache_data["stats"],
            )

            return result
        except Exception as e:
            logger.warning(f"读取缓存时出错: {e}")
            return None

    def _cache_result(self, cache_key: str, result: RAGResult) -> None:
        """缓存查询结果"""
        cache_file = os.path.join(self.config.cache_dir, f"{cache_key}.json")

        try:
            # 序列化结果
            cache_data = result.to_dict()

            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(cache_data, f, ensure_ascii=False, indent=2)

        except Exception as e:
            logger.warning(f"写入缓存时出错: {e}")

    def _cleanup_cache(self) -> None:
        """清理过期缓存和控制缓存大小"""
        try:
            # 获取所有缓存文件
            cache_files = [
                os.path.join(self.config.cache_dir, f)
                for f in os.listdir(self.config.cache_dir)
                if f.endswith(".json")
            ]

            # 按修改时间排序
            cache_files.sort(key=lambda f: os.path.getmtime(f))

            # 删除过期缓存
            if self.config.cache_ttl > 0:
                current_time = time.time()
                expired_files = [
                    f
                    for f in cache_files
                    if current_time - os.path.getmtime(f) > self.config.cache_ttl
                ]

                for f in expired_files:
                    try:
                        os.remove(f)
                    except Exception:
                        pass

                # 更新剩余缓存文件列表
                cache_files = [f for f in cache_files if f not in expired_files]

            # 如果缓存文件数量超过限制，删除最旧的文件
            if len(cache_files) > self.config.max_cache_size:
                files_to_remove = cache_files[: len(cache_files) - self.config.max_cache_size]

                for f in files_to_remove:
                    try:
                        os.remove(f)
                    except Exception:
                        pass

        except Exception as e:
            logger.warning(f"清理缓存时出错: {e}")
