"""
ToolRetriever — Phase 16 智能工具选择引擎 (Tool RAG)

3-LLM CIC共识:
- Opus: BM25+MiniLM混合检索 + RRF融合 (纯语义不够,关键词匹配至关重要)
- Gemini: ChromaDB向量存储 + 动态Top-K + 分析场景自适应
- Sonnet: 工具能力fingerprint作为检索特征(不仅仅是description)

替代硬编码策略:
- 旧: STRATEGY_TOOL_SETS YAML → 固定工具名列表
- 新: query="APK deeplink劫持" → 语义+关键词检索 → Top-K动态工具

用法:
    from src.analyzers_unified.ai.agentic_workflow.tool_retriever import ToolRetriever

    retriever = ToolRetriever()
    tools = retriever.retrieve("分析APK的SSL证书验证", top_k=15)
    tools = retriever.retrieve_for_finding(unified_finding, top_k=10)
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)

# 预计算的IDF常量(BM25参数)
_BM25_K1 = 1.2
_BM25_B = 0.75

# RRF融合常量
_RRF_K = 60  # CIC共识: k=60平衡BM25和语义


class ToolDocument:
    """工具索引文档 — 每个LangGraph工具的检索特征"""

    __slots__ = (
        "_text",
        "capabilities",
        "cwe_coverage",
        "description",
        "fingerprint",
        "keywords",
        "module",
        "name",
        "output_keys",
    )

    def __init__(
        self,
        name: str,
        description: str = "",
        module: str = "",
        keywords: Optional[List[str]] = None,
        capabilities: Optional[List[str]] = None,
        output_keys: Optional[List[str]] = None,
        cwe_coverage: Optional[List[str]] = None,
    ):
        self.name = name
        self.description = description
        self.module = module
        self.keywords = keywords or []
        self.capabilities = capabilities or []
        self.output_keys = output_keys or []
        self.cwe_coverage = cwe_coverage or []
        # 检索文本 = name + description + keywords + capabilities
        self.fingerprint = self._build_fingerprint()
        self._text = ""

    def _build_fingerprint(self) -> str:
        """构建工具能力fingerprint (Sonnet建议)"""
        parts = [self.name, self.description]
        parts.extend(self.keywords)
        parts.extend(self.capabilities)
        parts.extend(self.cwe_coverage)
        return " ".join(parts).lower()

    @property
    def text(self) -> str:
        """检索文本(缓存)"""
        if not self._text:
            self._text = f"{self.name} {self.description} {' '.join(self.keywords)}"
        return self._text

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "module": self.module,
            "keywords": self.keywords,
            "capabilities": self.capabilities,
            "cwe_coverage": self.cwe_coverage,
        }


class BM25Index:
    """BM25关键词检索索引"""

    def __init__(self) -> None:
        self._docs: List[ToolDocument] = []
        self._doc_freqs: Dict[str, int] = Counter()  # df(t)
        self._doc_lens: List[int] = []
        self._avg_dl: float = 0.0
        self._inverted: Dict[str, List[Tuple[int, int]]] = defaultdict(
            list
        )  # term → [(doc_idx, tf)]
        self._built = False

    @staticmethod
    def _tokenize(text: str) -> List[str]:
        """分词: 小写 + 下划线拆分 + 字母数字"""
        text = text.lower()
        # 先按非字母数字拆分
        tokens = re.findall(r"[a-z0-9]+", text)
        # 驼峰/下划线拆分
        expanded = []
        for t in tokens:
            # camelCase拆分
            parts = re.findall(r"[a-z]+|[0-9]+", t)
            expanded.extend(parts)
        return expanded

    def build(self, docs: List[ToolDocument]) -> None:
        """构建索引"""
        self._docs = docs
        self._inverted.clear()
        self._doc_freqs.clear()
        self._doc_lens = []

        for idx, doc in enumerate(docs):
            tokens = self._tokenize(doc.fingerprint)
            self._doc_lens.append(len(tokens))
            seen: Set[str] = set()
            tf_counter = Counter(tokens)
            for term, freq in tf_counter.items():
                self._inverted[term].append((idx, freq))
                if term not in seen:
                    self._doc_freqs[term] += 1
                    seen.add(term)

        total = sum(self._doc_lens)
        self._avg_dl = total / max(len(docs), 1)
        self._built = True

    def search(self, query: str, top_k: int = 20) -> List[Tuple[int, float]]:
        """BM25检索，返回 [(doc_index, score)]"""
        if not self._built:
            return []

        tokens = self._tokenize(query)
        if not tokens:
            return []

        n = len(self._docs)
        scores: Dict[int, float] = defaultdict(float)

        for term in set(tokens):  # 去重
            postings = self._inverted.get(term, [])
            df = self._doc_freqs.get(term, 0)
            if df == 0:
                continue
            idf = math.log((n - df + 0.5) / (df + 0.5) + 1)
            for doc_idx, tf in postings:
                dl = self._doc_lens[doc_idx]
                numerator = tf * (_BM25_K1 + 1)
                denominator = tf + _BM25_K1 * (1 - _BM25_B + _BM25_B * dl / self._avg_dl)
                scores[doc_idx] += idf * numerator / denominator

        ranked = sorted(scores.items(), key=lambda x: -x[1])
        return ranked[:top_k]


class ToolRetriever:
    """Tool RAG: BM25 + 语义向量混合检索 + RRF融合

    用于替代硬编码的STRATEGY_TOOL_SETS，根据分析目标动态选择最优工具集。
    """

    def __init__(
        self,
        embedding_model: str = "all-MiniLM-L6-v2",
        use_vector: bool = True,
        cache_dir: Optional[str] = None,
    ):
        self._docs: List[ToolDocument] = []
        self._bm25 = BM25Index()
        self._embedding_model_name = embedding_model
        self._use_vector = use_vector
        self._encoder = None  # lazy load
        self._embeddings: Optional[Any] = None  # numpy array
        self._tool_name_to_idx: Dict[str, int] = {}
        self._cache_dir = cache_dir or os.path.join(
            os.path.expanduser("~"), ".sentinel", "tool_rag_cache"
        )
        self._built = False

    def _load_encoder(self) -> None:
        """惰性加载SentenceTransformer"""
        if self._encoder is not None:
            return
        try:
            from sentence_transformers import SentenceTransformer

            self._encoder = SentenceTransformer(self._embedding_model_name)
            logger.info("ToolRetriever: loaded %s", self._embedding_model_name)
        except ImportError:
            logger.warning("sentence-transformers not installed, vector search disabled")
            self._use_vector = False
        except Exception as e:
            logger.warning("Failed to load embedding model: %s", e)
            self._use_vector = False

    def build_index(self, tools: Optional[List[Callable]] = None) -> int:
        """从tool_registry构建索引

        Args:
            tools: 工具列表。如果为None，从tool_registry自动加载。

        Returns:
            索引的工具数量
        """
        if tools is None:
            from .tool_registry import get_all_tools

            tools = get_all_tools()

        self._docs = []
        self._tool_name_to_idx = {}

        for tool in tools:
            name = getattr(tool, "name", getattr(tool, "__name__", ""))
            desc = getattr(tool, "description", "") or ""
            module = getattr(tool, "__module__", "").split(".")[-1]

            # 从description提取关键词
            keywords = self._extract_keywords(name, desc)
            # 从description提取CWE覆盖
            cwe_ids = re.findall(r"CWE-\d+", desc)
            # 从名称推断capabilities
            caps = self._infer_capabilities(name)

            doc = ToolDocument(
                name=name,
                description=desc[:500],
                module=module,
                keywords=keywords,
                capabilities=caps,
                cwe_coverage=cwe_ids,
            )
            self._tool_name_to_idx[name] = len(self._docs)
            self._docs.append(doc)

        # 构建BM25索引
        self._bm25.build(self._docs)

        # 构建向量索引(如果启用)
        if self._use_vector and self._docs:
            self._build_vector_index()

        self._built = True
        logger.info("ToolRetriever: indexed %d tools", len(self._docs))
        return len(self._docs)

    def _extract_keywords(self, name: str, desc: str) -> List[str]:
        """从工具名和描述提取关键词"""
        keywords = []
        # 名称拆分
        parts = re.findall(r"[a-z]+", name.lower())
        keywords.extend(parts)
        # 描述中的技术术语
        tech_terms = re.findall(
            r"\b(?:apk|elf|pe|macho|dex|smali|frida|r2|radare2|angr|"
            r"ssl|tls|xss|sqli|rce|lfi|xxe|ssrf|csrf|idor|"
            r"crypto|aes|rsa|sha|md5|base64|"
            r"hook|intercept|bypass|deobfusc|decrypt|unpack|"
            r"permission|intent|deeplink|broadcast|provider|service|"
            r"native|jni|ndk|arm|x86|mips|"
            r"network|http|websocket|grpc|mqtt|bluetooth|wifi|nfc)\b",
            desc.lower(),
        )
        keywords.extend(tech_terms)
        return list(set(keywords))

    def _infer_capabilities(self, name: str) -> List[str]:
        """从工具名推断能力标签"""
        caps = []
        name_lower = name.lower()
        cap_map = {
            "scan": "scanning",
            "audit": "auditing",
            "detect": "detection",
            "analyze": "analysis",
            "fuzz": "fuzzing",
            "hook": "hooking",
            "intercept": "interception",
            "decrypt": "decryption",
            "deobfusc": "deobfuscation",
            "exploit": "exploitation",
            "reverse": "reverse_engineering",
            "monitor": "monitoring",
            "extract": "extraction",
            "verify": "verification",
        }
        for prefix, cap in cap_map.items():
            if prefix in name_lower:
                caps.append(cap)
        return caps

    def _build_vector_index(self) -> None:
        """构建向量索引"""
        self._load_encoder()
        if self._encoder is None:
            return
        try:
            import numpy as np

            texts = [doc.fingerprint for doc in self._docs]
            self._embeddings = self._encoder.encode(
                texts,
                batch_size=64,
                show_progress_bar=False,
                normalize_embeddings=True,
            )
            logger.info("ToolRetriever: vector index built (%d dims)", self._embeddings.shape[1])
        except Exception as e:
            logger.warning("Vector index build failed: %s", e)
            self._embeddings = None

    def _vector_search(self, query: str, top_k: int = 20) -> List[Tuple[int, float]]:
        """向量语义检索"""
        if self._encoder is None or self._embeddings is None:
            return []
        try:
            import numpy as np

            q_emb = self._encoder.encode(
                [query],
                normalize_embeddings=True,
            )
            scores = np.dot(self._embeddings, q_emb.T).flatten()
            top_indices = np.argsort(scores)[::-1][:top_k]
            return [(int(idx), float(scores[idx])) for idx in top_indices if scores[idx] > 0]
        except Exception:
            return []

    def retrieve(
        self,
        query: str,
        top_k: int = 15,
        strategy: str = "",
        required_tools: Optional[Set[str]] = None,
    ) -> List[ToolDocument]:
        """混合检索 + RRF融合

        Args:
            query: 分析查询 (如"APK SSL证书验证漏洞")
            top_k: 返回工具数
            strategy: 可选策略名(优先从策略获取基础集)
            required_tools: 必须包含的工具名集合

        Returns:
            排序后的ToolDocument列表
        """
        if not self._built:
            self.build_index()

        # BM25检索
        bm25_results = self._bm25.search(query, top_k=top_k * 2)

        # 语义检索
        vector_results = []
        if self._use_vector:
            vector_results = self._vector_search(query, top_k=top_k * 2)

        # RRF融合
        fused_scores: Dict[int, float] = defaultdict(float)

        for rank, (idx, _score) in enumerate(bm25_results):
            fused_scores[idx] += 1.0 / (rank + _RRF_K)

        for rank, (idx, _score) in enumerate(vector_results):
            fused_scores[idx] += 1.0 / (rank + _RRF_K)

        # 排序
        ranked = sorted(fused_scores.items(), key=lambda x: -x[1])

        # 构建结果
        results: List[ToolDocument] = []
        seen: Set[str] = set()

        # 先加入required_tools
        if required_tools:
            for name in required_tools:
                idx = self._tool_name_to_idx.get(name)
                if idx is not None:
                    results.append(self._docs[idx])
                    seen.add(name)

        # 再加入RRF排序结果
        for idx, _score in ranked:
            if len(results) >= top_k:
                break
            doc = self._docs[idx]
            if doc.name not in seen:
                results.append(doc)
                seen.add(doc.name)

        return results

    def retrieve_for_finding(
        self,
        finding: Any,
        top_k: int = 10,
    ) -> List[ToolDocument]:
        """根据UnifiedFinding选择验证/深化工具

        用于MOAT验证闭环: 给定一个漏洞发现，检索最适合验证它的工具。
        """
        parts = []
        if hasattr(finding, "title") and finding.title:
            parts.append(finding.title)
        if hasattr(finding, "cwe_id") and finding.cwe_id:
            parts.append(finding.cwe_id)
        if hasattr(finding, "description") and finding.description:
            parts.append(finding.description[:200])
        if hasattr(finding, "mitre_technique") and finding.mitre_technique:
            parts.append(finding.mitre_technique)
        if hasattr(finding, "target") and hasattr(finding.target, "path"):
            path = finding.target.path or ""
            if path.endswith(".apk"):
                parts.append("apk android mobile")
            elif path.endswith((".so", ".elf")):
                parts.append("elf binary native")
            elif path.endswith((".exe", ".dll", ".pe")):
                parts.append("pe windows binary")
        query = " ".join(parts)
        return self.retrieve(query, top_k=top_k)

    def retrieve_tool_names(
        self,
        query: str,
        top_k: int = 15,
        **kwargs: Any,
    ) -> List[str]:
        """便捷方法: 返回工具名列表(直接可传给get_tools_for_strategy)"""
        docs = self.retrieve(query, top_k=top_k, **kwargs)
        return [d.name for d in docs]

    def get_doc(self, tool_name: str) -> Optional[ToolDocument]:
        """按名称获取工具文档"""
        idx = self._tool_name_to_idx.get(tool_name)
        if idx is not None:
            return self._docs[idx]
        return None

    def stats(self) -> Dict[str, Any]:
        """索引统计"""
        return {
            "total_tools": len(self._docs),
            "bm25_terms": len(self._bm25._doc_freqs),
            "vector_enabled": self._use_vector and self._embeddings is not None,
            "vector_dims": self._embeddings.shape[1] if self._embeddings is not None else 0,
            "capabilities": Counter(
                cap for doc in self._docs for cap in doc.capabilities
            ).most_common(10),
        }
