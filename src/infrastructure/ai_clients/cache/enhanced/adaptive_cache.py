"""
自适应语义缓存
-----------------

提供高级语义缓存功能，包括自适应阈值、预热、重要性加权等特性。
"""

import logging
import os
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from ..semantic_cache import CacheEntry, SemanticCache, SimilarityMethod


# 配置日志
logger = logging.getLogger(__name__)


class AdaptiveCache(SemanticCache):
    """
    自适应语义缓存系统，扩展基本语义缓存功能并增加更高级的缓存管理策略
    """

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        embedding_model: str = "all-MiniLM-L6-v2",
        similarity_threshold: float = 0.85,
        max_entries: int = 10000,
        similarity_method: SimilarityMethod = SimilarityMethod.HYBRID,
        ttl: Optional[int] = 86400,  # 默认缓存24小时
        preload: bool = True,
        use_index: bool = True,
        vector_dimension: int = 384,  # 默认维度，与all-MiniLM-L6-v2匹配
        auto_save: bool = True,
        # 自适应缓存特定参数
        enable_adaptive_threshold: bool = True,
        min_threshold: float = 0.65,
        max_threshold: float = 0.95,
        importance_weighting: bool = True,
        cache_partitioning: bool = True,
        partition_ttls: Optional[Dict[str, int]] = None,
        hit_boost_factor: float = 0.02,
        miss_penalty_factor: float = 0.01,
        periodic_optimization: bool = True,
        optimization_interval: int = 86400,  # 默认每天优化一次
        context_importance: float = 0.4,  # 上下文在相似度计算中的权重
        enable_feedback_loop: bool = True,
    ):
        """
        初始化自适应语义缓存

        Args:
            cache_dir: 缓存存储目录
            embedding_model: 嵌入模型名称
            similarity_threshold: 初始相似度阈值
            max_entries: 最大缓存条目数
            similarity_method: 相似度计算方法
            ttl: 默认缓存生存时间(秒)
            preload: 是否在初始化时预加载缓存
            use_index: 是否使用FAISS索引加速相似度搜索
            vector_dimension: 向量维度
            auto_save: 是否自动保存缓存
            enable_adaptive_threshold: 是否启用自适应阈值
            min_threshold: 最小相似度阈值
            max_threshold: 最大相似度阈值
            importance_weighting: 是否启用重要性加权
            cache_partitioning: 是否启用缓存分区
            partition_ttls: 各分区的TTL设置
            hit_boost_factor: 缓存命中时阈值减少因子
            miss_penalty_factor: 缓存未命中时阈值增加因子
            periodic_optimization: 是否启用定期优化
            optimization_interval: 优化间隔(秒)
            context_importance: 上下文在相似度计算中的权重
            enable_feedback_loop: 是否启用反馈循环
        """
        # 调用父类构造函数
        super().__init__(
            cache_dir=cache_dir,
            embedding_model=embedding_model,
            similarity_threshold=similarity_threshold,
            max_entries=max_entries,
            similarity_method=similarity_method,
            ttl=ttl,
            preload=preload,
            use_index=use_index,
            vector_dimension=vector_dimension,
            auto_save=auto_save,
        )

        # 自适应缓存特有属性
        self.enable_adaptive_threshold = enable_adaptive_threshold
        self.min_threshold = min_threshold
        self.max_threshold = max_threshold
        self.importance_weighting = importance_weighting
        self.cache_partitioning = cache_partitioning
        self.hit_boost_factor = hit_boost_factor
        self.miss_penalty_factor = miss_penalty_factor
        self.periodic_optimization = periodic_optimization
        self.optimization_interval = optimization_interval
        self.context_importance = context_importance
        self.enable_feedback_loop = enable_feedback_loop

        # 默认分区TTL
        self.partition_ttls = partition_ttls or {
            "critical": 30 * 86400,  # 重要数据保留30天
            "standard": 7 * 86400,  # 标准数据保留7天
            "transient": 1 * 86400,  # 临时数据保留1天
        }

        # 分区缓存
        self.partitions: Dict[str, Dict[str, CacheEntry]] = {
            "critical": {},
            "standard": {},
            "transient": {},
        }

        # 查询特定阈值
        self.query_specific_thresholds: Dict[str, float] = {}

        # 阈值调整历史
        self.threshold_history: List[Dict[str, Any]] = []

        # 反馈记录
        self.feedback_records: Dict[str, Dict[str, Any]] = {}

        # 缓存使用频率统计
        self.entry_access_count: Dict[str, int] = {}

        # 缓存命中质量评分
        self.hit_quality_scores: Dict[str, float] = {}

        # 最后优化时间
        self.last_optimization_time = time.time()

        # 启动优化线程（如果启用）
        if self.periodic_optimization:
            self._start_optimization_thread()

        logger.info(f"自适应语义缓存初始化完成，启用自适应阈值: {enable_adaptive_threshold}")

    def _start_optimization_thread(self) -> None:
        """启动定期优化线程"""

        def optimization_worker() -> None:
            while True:
                # 等待优化间隔
                time.sleep(self.optimization_interval)

                # 执行优化
                try:
                    self.optimize_cache()
                except Exception as e:
                    logger.error(f"缓存优化失败: {e}")

        # 创建并启动线程
        thread = threading.Thread(target=optimization_worker, daemon=True)
        thread.start()
        logger.debug("已启动缓存优化后台线程")

    def _compute_similarity(
        self,
        query1: str,
        query2: str,
        embedding1: Optional[List[float]] = None,
        embedding2: Optional[List[float]] = None,
        context1: Optional[Dict[str, Any]] = None,
        context2: Optional[Dict[str, Any]] = None,
    ) -> float:
        """
        增强的相似度计算，考虑上下文权重和重要性

        Args:
            query1: 第一个查询
            query2: 第二个查询
            embedding1: 第一个查询的嵌入向量
            embedding2: 第二个查询的嵌入向量
            context1: 第一个查询的上下文
            context2: 第二个查询的上下文

        Returns:
            相似度分数 [0, 1]
        """
        # 使用父类方法计算基本相似度
        base_similarity = super()._compute_similarity(
            query1, query2, embedding1, embedding2, context1, context2
        )

        # 如果不使用重要性加权，直接返回基本相似度
        if not self.importance_weighting:
            return base_similarity

        # 应用重要性加权
        final_similarity = base_similarity

        # 1. 考虑查询长度（长查询通常更重要）
        len_weight = min(1.0, max(0.5, len(query1) / 1000))  # 最大1000字符

        # 2. 考虑上下文匹配度
        context_weight = 1.0
        if context1 and context2 and self.context_importance > 0:
            context_sim = self._compute_context_similarity(context1, context2)
            # 调整上下文权重 - 考虑上下文重要性
            context_weight = (1.0 - self.context_importance) + (
                self.context_importance * context_sim
            )

        # 3. 考虑缓存项使用频率（常用项更重要）
        usage_weight = 1.0
        cache_key = self._compute_key(query2, context2)
        if cache_key in self.entry_access_count:
            # 标准化使用计数 (1-10之间)
            count = self.entry_access_count[cache_key]
            usage_weight = min(1.1, max(0.9, 1.0 + (count / 1000)))  # 小幅度调整

        # 4. 考虑缓存条目质量
        quality_weight = 1.0
        if cache_key in self.hit_quality_scores:
            quality = self.hit_quality_scores[cache_key]
            quality_weight = min(1.2, max(0.8, quality))  # 根据质量调整权重

        # 组合所有权重
        combined_weight = len_weight * context_weight * usage_weight * quality_weight

        # 调整相似度（确保仍在0-1范围内）
        final_similarity = min(1.0, max(0.0, base_similarity * combined_weight))

        return final_similarity

    def _get_adaptive_threshold(
        self, query: str, context: Optional[Dict[str, Any]] = None
    ) -> float:
        """
        获取特定查询的自适应阈值

        Args:
            query: 查询文本
            context: 查询上下文

        Returns:
            相似度阈值
        """
        if not self.enable_adaptive_threshold:
            return self.similarity_threshold

        query_key = self._compute_key(query, context)

        # 检查是否有特定于查询的阈值
        if query_key in self.query_specific_thresholds:
            return self.query_specific_thresholds[query_key]

        # 提取查询特征用于阈值调整
        features = self._extract_query_features(query, context)

        # 根据特征调整阈值
        adjusted_threshold = self.similarity_threshold

        # 1. 查询长度 - 长查询需要更高的匹配度
        if features["length"] > 200:  # 长查询
            adjusted_threshold += 0.02
        elif features["length"] < 50:  # 短查询
            adjusted_threshold -= 0.02

        # 2. 查询复杂度 - 复杂查询需要更精确的匹配
        if features["complexity"] > 0.7:  # 高复杂度
            adjusted_threshold += 0.03
        elif features["complexity"] < 0.3:  # 低复杂度
            adjusted_threshold -= 0.02

        # 3. 上下文依赖 - 有上下文的查询更需要精确匹配
        if features["context_dependency"] > 0.5:
            adjusted_threshold += 0.02

        # 确保阈值在合理范围内
        adjusted_threshold = min(self.max_threshold, max(self.min_threshold, adjusted_threshold))

        return adjusted_threshold

    def _extract_query_features(
        self, query: str, context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, float]:
        """
        提取查询特征用于阈值调整

        Args:
            query: 查询文本
            context: 查询上下文

        Returns:
            特征字典
        """
        # 查询长度
        length = len(query)

        # 查询复杂度 (使用字词数量和独特字词的比率作为简单估计)
        words = query.split()
        unique_words = set(words)
        complexity = len(unique_words) / max(1, len(words)) if words else 0

        # 上下文依赖 (简单估计)
        context_dependency = 0.7 if context and len(context) > 0 else 0.2

        # 技术性 (检测常见技术词汇)
        tech_words = {"code", "function", "error", "api", "debug", "log", "data", "file", "memory"}
        tech_count = sum(1 for word in unique_words if word.lower() in tech_words)
        technicality = min(1.0, tech_count / 10)  # 标准化

        # 特异性 (检测特定标识符、数字等)
        specificity = 0.0
        if any(c.isdigit() for c in query):
            specificity += 0.3
        if any(word.startswith(("0x", "0b")) for word in words):  # 十六进制或二进制
            specificity += 0.4

        # 提取上下文相关信息
        domain_specificity = 0.0
        if context:
            # 检查是否包含二进制分析特定字段
            if "binary_hash" in context or "analysis_type" in context:
                domain_specificity = 0.8

        return {
            "length": length,
            "complexity": complexity,
            "context_dependency": context_dependency,
            "technicality": technicality,
            "specificity": min(1.0, specificity),
            "domain_specificity": domain_specificity,
        }

    def _update_access_stats(
        self, key: str, hit: bool = True, quality_score: Optional[float] = None
    ):
        """
        更新缓存条目访问统计

        Args:
            key: 缓存键
            hit: 是否命中
            quality_score: 命中质量评分 (0-1)
        """
        # 更新访问计数
        if key in self.entry_access_count:
            self.entry_access_count[key] += 1
        else:
            self.entry_access_count[key] = 1

        # 更新质量评分
        if hit and quality_score is not None:
            # 使用移动平均更新质量评分
            if key in self.hit_quality_scores:
                current_score = self.hit_quality_scores[key]
                # 90%旧值，10%新值
                self.hit_quality_scores[key] = 0.9 * current_score + 0.1 * quality_score
            else:
                self.hit_quality_scores[key] = quality_score

    def _adjust_threshold(
        self,
        query: str,
        context: Optional[Dict[str, Any]] = None,
        hit: bool = True,
        similarity: float = 0.0,
    ):
        """
        根据命中情况动态调整阈值

        Args:
            query: 查询文本
            context: 查询上下文
            hit: 是否命中
            similarity: 相似度分数
        """
        if not self.enable_adaptive_threshold:
            return

        query_key = self._compute_key(query, context)

        # 获取当前阈值
        current_threshold = self.query_specific_thresholds.get(query_key, self.similarity_threshold)

        # 新阈值
        new_threshold = current_threshold

        if hit:
            # 缓存命中 - 如果相似度高于当前阈值很多，可以适当降低阈值
            if similarity > current_threshold + 0.1:
                # 很好的匹配，可以降低阈值以提高命中率
                new_threshold = max(self.min_threshold, current_threshold - self.hit_boost_factor)
        else:
            # 缓存未命中 - 如果有接近但未达到阈值的匹配，可以考虑降低阈值
            if similarity > 0 and similarity > current_threshold - 0.1:
                # 接近阈值的匹配，考虑降低阈值
                new_threshold = max(
                    self.min_threshold, current_threshold - self.hit_boost_factor / 2
                )
            else:
                # 没有接近的匹配，略微提高阈值以提高准确性
                new_threshold = min(
                    self.max_threshold, current_threshold + self.miss_penalty_factor
                )

        # 如果阈值有变化，更新并记录
        if new_threshold != current_threshold:
            self.query_specific_thresholds[query_key] = new_threshold

            # 记录调整历史
            self.threshold_history.append(
                {
                    "timestamp": time.time(),
                    "query_key": query_key,
                    "old_threshold": current_threshold,
                    "new_threshold": new_threshold,
                    "hit": hit,
                    "similarity": similarity,
                }
            )

            # 限制历史记录大小
            if len(self.threshold_history) > 1000:
                self.threshold_history = self.threshold_history[-1000:]

    def _determine_partition(self, entry: CacheEntry) -> str:
        """
        确定缓存条目应该属于哪个分区

        Args:
            entry: 缓存条目

        Returns:
            分区名称: "critical", "standard", 或 "transient"
        """
        if not self.cache_partitioning:
            return "standard"

        # 1. 检查标签
        tags = entry.tags
        if "critical" in tags or "important" in tags or "persist" in tags:
            return "critical"
        if "temporary" in tags or "transient" in tags:
            return "transient"

        # 2. 检查访问频率
        key = self._compute_key(entry.query, entry.query_context)
        access_count = self.entry_access_count.get(key, 0)
        if access_count > 10:  # 高频访问
            return "critical"
        if access_count < 2:  # 低频访问
            return "transient"

        # 3. 检查质量评分
        quality_score = self.hit_quality_scores.get(key, 0.5)
        if quality_score > 0.8:  # 高质量缓存
            return "critical"
        if quality_score < 0.4:  # 低质量缓存
            return "transient"

        # 默认为标准分区
        return "standard"

    def _add_to_partition(self, key: str, entry: CacheEntry) -> None:
        """
        将缓存条目添加到适当的分区

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        if not self.cache_partitioning:
            return

        # 确定分区
        partition = self._determine_partition(entry)

        # 添加到分区
        self.partitions[partition][key] = entry

    def _is_entry_expired(self, entry: CacheEntry) -> bool:
        """
        检查缓存条目是否过期，考虑分区特定的TTL

        Args:
            entry: 缓存条目

        Returns:
            是否过期
        """
        if self.ttl is None:
            return False

        now = time.time()

        # 获取分区特定的TTL
        if self.cache_partitioning:
            key = self._compute_key(entry.query, entry.query_context)

            # 查找条目所在的分区
            partition = None
            for p_name, p_entries in self.partitions.items():
                if key in p_entries:
                    partition = p_name
                    break

            # 使用分区特定的TTL
            if partition and partition in self.partition_ttls:
                ttl = self.partition_ttls[partition]
                return entry.created_at + ttl < now

        # 使用默认TTL
        return entry.created_at + self.ttl < now

    def get(
        self, query: str, model: Optional[str] = None, context: Optional[Dict[str, Any]] = None
    ) -> Optional[CacheEntry]:
        """
        增强版获取缓存响应

        Args:
            query: 查询文本
            model: 模型名称
            context: 查询上下文

        Returns:
            缓存条目，如果没有匹配则返回None
        """
        # 更新统计信息
        self.stats["total_queries"] += 1

        # 清理过期条目
        if time.time() - self.stats["last_cleanup"] > 3600:  # 每小时最多清理一次
            self._cleanup_expired()

        # 获取自适应阈值
        adaptive_threshold = self._get_adaptive_threshold(query, context)

        # 暂存原始阈值
        original_threshold = self.similarity_threshold

        try:
            # 应用自适应阈值
            self.similarity_threshold = adaptive_threshold

            # 调用父类方法获取缓存
            entry = super().get(query, model, context)

            # 更新访问统计
            if entry:
                key = self._compute_key(query, context)
                self._update_access_stats(key, hit=True)

                # 计算命中质量（如相似度）
                query_embedding = self._compute_embedding(query)
                if query_embedding and entry.embedding:
                    similarity = self._compute_similarity(
                        query,
                        entry.query,
                        query_embedding,
                        entry.embedding,
                        context,
                        entry.query_context,
                    )
                    # 更新质量评分
                    self._update_access_stats(key, hit=True, quality_score=similarity)

                    # 调整阈值
                    self._adjust_threshold(query, context, hit=True, similarity=similarity)
            else:
                # 缓存未命中，检查是否有接近但未达到阈值的匹配
                close_match_similarity = 0.0
                query_embedding = self._compute_embedding(query)

                if query_embedding:
                    # 寻找最接近的匹配
                    best_similarity = 0.0

                    for entry_key, entry_obj in self.entries.items():
                        # 检查模型匹配
                        if model and entry_obj.model and model != entry_obj.model:
                            continue

                        # 计算相似度
                        similarity = self._compute_similarity(
                            query,
                            entry_obj.query,
                            query_embedding,
                            entry_obj.embedding,
                            context,
                            entry_obj.query_context,
                        )

                        if similarity > best_similarity:
                            best_similarity = similarity

                    close_match_similarity = best_similarity

                # 调整阈值
                self._adjust_threshold(query, context, hit=False, similarity=close_match_similarity)

            return entry

        finally:
            # 恢复原始阈值
            self.similarity_threshold = original_threshold

    def put(
        self,
        query: str,
        response: str,
        model: Optional[str] = None,
        token_count: int = 0,
        metadata: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        importance: str = "standard",
    ) -> str:
        """
        增强版添加缓存项

        Args:
            query: 查询文本
            response: AI响应
            model: 模型名称
            token_count: 响应使用的token数量
            metadata: 额外元数据
            context: 查询上下文
            tags: 标签列表
            importance: 重要性级别 ("critical", "standard", "transient")

        Returns:
            缓存键
        """
        # 确保标签包含重要性
        tag_set = set(tags) if tags else set()
        if importance == "critical" and "critical" not in tag_set:
            tag_set.add("critical")
        elif importance == "transient" and "transient" not in tag_set:
            tag_set.add("transient")

        # 调用父类方法添加缓存
        key = super().put(query, response, model, token_count, metadata, context, list(tag_set))

        # 获取刚添加的条目
        entry = self.entries.get(key)
        if entry and self.cache_partitioning:
            # 添加到分区
            self._add_to_partition(key, entry)

        return key

    def add_feedback(
        self,
        query: str,
        context: Optional[Dict[str, Any]] = None,
        positive: bool = True,
        details: Optional[Dict[str, Any]] = None,
    ):
        """
        添加缓存条目反馈

        Args:
            query: 查询文本
            context: 查询上下文
            positive: 是否积极反馈
            details: 反馈详情
        """
        if not self.enable_feedback_loop:
            return

        key = self._compute_key(query, context)

        # 记录反馈
        if key not in self.feedback_records:
            self.feedback_records[key] = {
                "positive_count": 0,
                "negative_count": 0,
                "feedback_history": [],
            }

        # 更新计数
        if positive:
            self.feedback_records[key]["positive_count"] += 1
        else:
            self.feedback_records[key]["negative_count"] += 1

        # 添加详细反馈
        feedback_entry = {"timestamp": time.time(), "positive": positive, "details": details or {}}

        self.feedback_records[key]["feedback_history"].append(feedback_entry)

        # 限制历史大小
        history = self.feedback_records[key]["feedback_history"]
        if len(history) > 10:
            self.feedback_records[key]["feedback_history"] = history[-10:]

        # 根据反馈调整分区
        if key in self.entries:
            entry = self.entries[key]

            # 大量积极反馈，提升重要性
            if self.feedback_records[key]["positive_count"] > 3:
                # 添加critical标签
                if "critical" not in entry.tags:
                    entry.tags.add("critical")
                    # 重新确定分区
                    if self.cache_partitioning:
                        self._add_to_partition(key, entry)

            # 消极反馈，降低重要性
            elif self.feedback_records[key]["negative_count"] > 2:
                # 添加transient标签
                if "transient" not in entry.tags:
                    entry.tags.add("transient")
                    # 重新确定分区
                    if self.cache_partitioning:
                        self._add_to_partition(key, entry)

    def seed_cache(self, entries: List[Dict[str, Any]]) -> None:
        """
        预填充缓存，用于缓存预热

        Args:
            entries: 缓存条目列表，每个条目应包含query、response和可选的其他字段
        """
        for entry_data in entries:
            query = entry_data.get("query")
            response = entry_data.get("response")

            if not query or not response:
                continue

            # 提取其他字段
            model = entry_data.get("model")
            token_count = entry_data.get("token_count", 0)
            metadata = entry_data.get("metadata", {})
            context = entry_data.get("context")
            tags = entry_data.get("tags", [])
            importance = entry_data.get("importance", "standard")

            # 添加到缓存
            self.put(query, response, model, token_count, metadata, context, tags, importance)

        logger.info(f"已预热缓存，添加 {len(entries)} 条条目")

    def optimize_cache(self) -> Dict[str, Any]:
        """
        优化缓存性能和准确性

        Returns:
            优化结果
        """
        with self.lock:
            start_time = time.time()
            results = {"optimized": False, "actions": [], "stats": {}}

            # 1. 清理过期条目
            expired_count = self._cleanup_expired()
            if expired_count > 0:
                results["actions"].append(f"清理了 {expired_count} 条过期条目")

            # 2. 清理低质量缓存
            low_quality_keys = []
            for key, score in self.hit_quality_scores.items():
                if score < 0.3 and key in self.entries:  # 非常低的质量评分
                    low_quality_keys.append(key)

            # 删除低质量缓存（最多20个）
            for key in low_quality_keys[:20]:
                if key in self.entries:
                    del self.entries[key]
                    if key in self.key_to_id:
                        del self.key_to_id[key]

            if low_quality_keys:
                results["actions"].append(f"清理了 {len(low_quality_keys[:20])} 条低质量缓存条目")

            # 3. 重新平衡分区
            if self.cache_partitioning:
                # 转移分区条目计数
                transfers = {
                    "critical_to_standard": 0,
                    "standard_to_critical": 0,
                    "standard_to_transient": 0,
                    "transient_to_standard": 0,
                }

                # 重新评估所有条目的分区
                for key, entry in list(self.entries.items()):
                    # 找到当前分区
                    current_partition = None
                    for p_name, p_entries in self.partitions.items():
                        if key in p_entries:
                            current_partition = p_name
                            break

                    if not current_partition:
                        continue

                    # 重新确定分区
                    new_partition = self._determine_partition(entry)

                    # 如果分区改变，进行转移
                    if new_partition != current_partition:
                        # 从旧分区删除
                        if key in self.partitions[current_partition]:
                            del self.partitions[current_partition][key]

                        # 添加到新分区
                        self.partitions[new_partition][key] = entry

                        # 统计转移
                        transfer_key = f"{current_partition}_to_{new_partition}"
                        if transfer_key in transfers:
                            transfers[transfer_key] += 1

                # 记录转移结果
                for transfer_type, count in transfers.items():
                    if count > 0:
                        results["actions"].append(
                            f"{transfer_type.replace('_', ' ')}: {count} 条条目"
                        )

            # 4. 重建向量索引
            if self.use_index and self.index is not None:
                self._rebuild_index()
                results["actions"].append("重建了向量索引")

            # 5. 重置旧的访问统计（保留频繁访问的）
            old_count = len(self.entry_access_count)

            # 保留访问次数超过3的条目
            self.entry_access_count = {k: v for k, v in self.entry_access_count.items() if v > 3}

            # 记录清理的统计数
            cleaned_stats = old_count - len(self.entry_access_count)
            if cleaned_stats > 0:
                results["actions"].append(f"清理了 {cleaned_stats} 条旧的访问统计")

            # 6. 保存缓存（如果启用）
            if self.auto_save:
                self._save_cache()
                results["actions"].append("保存了缓存到磁盘")

            # 更新最后优化时间
            self.last_optimization_time = time.time()
            self.stats["last_cleanup"] = time.time()

            # 收集统计信息
            results["stats"] = {
                "partition_sizes": {
                    name: len(entries) for name, entries in self.partitions.items()
                },
                "total_entries": len(self.entries),
                "vector_index_size": self.index.ntotal if self.use_index and self.index else 0,
                "optimization_time": time.time() - start_time,
            }

            # 标记为已优化
            results["optimized"] = True

            logger.info(f"缓存优化完成，执行了 {len(results['actions'])} 个操作")
            return results

    def analyze_performance(self) -> Dict[str, Any]:
        """
        分析缓存性能并给出改进建议

        Returns:
            性能分析和建议
        """
        with self.lock:
            stats = self.get_stats()

            analysis = {
                "hit_rate": stats.get("hit_rate", 0),
                "entry_count": len(self.entries),
                "recommendations": [],
                "insights": [],
            }

            # 分析缓存命中率
            hit_rate = stats.get("hit_rate", 0)
            if hit_rate < 0.3:
                analysis["recommendations"].append("缓存命中率较低，考虑降低相似度阈值")

                # 推荐阈值
                if self.similarity_threshold > 0.8:
                    analysis["recommendations"].append(
                        f"建议将相似度阈值从 {self.similarity_threshold:.2f} 降低到 {max(0.75, self.similarity_threshold - 0.1):.2f}"
                    )

            elif hit_rate > 0.9:
                # 检查缓存准确性
                if stats.get("semantic_matches", 0) > stats.get("exact_matches", 0) * 2:
                    analysis["recommendations"].append(
                        "缓存命中率很高，但可能存在过多的语义匹配，考虑提高相似度阈值以提高准确性"
                    )

            # 分析分区平衡
            if self.cache_partitioning:
                partition_sizes = {name: len(entries) for name, entries in self.partitions.items()}
                total = sum(partition_sizes.values())

                if total > 0:
                    critical_ratio = partition_sizes.get("critical", 0) / total
                    transient_ratio = partition_sizes.get("transient", 0) / total

                    if critical_ratio > 0.5:
                        analysis["recommendations"].append(
                            "'critical'分区过大，占总缓存的50%以上，考虑调整分区标准"
                        )

                    if transient_ratio < 0.1:
                        analysis["recommendations"].append(
                            "'transient'分区过小，建议更积极地将低频条目归类为临时"
                        )

                # 添加分区统计洞察
                analysis["insights"].append({"name": "分区统计", "data": partition_sizes})

            # 分析阈值调整历史
            if self.threshold_history:
                # 计算阈值变化趋势
                threshold_changes = [
                    h["new_threshold"] - h["old_threshold"] for h in self.threshold_history[-50:]
                ]
                avg_change = (
                    sum(threshold_changes) / len(threshold_changes) if threshold_changes else 0
                )

                if abs(avg_change) > 0.01:
                    direction = "上升" if avg_change > 0 else "下降"
                    analysis["insights"].append(
                        {
                            "name": "阈值趋势",
                            "data": f"阈值总体呈{direction}趋势 ({avg_change:.3f}/操作)",
                        }
                    )

                    if avg_change > 0.01:
                        analysis["recommendations"].append(
                            "阈值持续上升，表明缓存匹配可能过于宽松，考虑提高基准阈值"
                        )
                    elif avg_change < -0.01:
                        analysis["recommendations"].append(
                            "阈值持续下降，表明缓存匹配可能过于严格，考虑降低基准阈值"
                        )

            # 分析索引性能
            if self.use_index and self.index:
                if len(self.entries) > 1000 and self.index.ntotal < len(self.entries) * 0.9:
                    analysis["recommendations"].append(
                        "向量索引大小与缓存条目数不匹配，建议重建索引"
                    )

            # 如果没有建议，添加一个积极反馈
            if not analysis["recommendations"]:
                if hit_rate > 0.7:
                    analysis["insights"].append(
                        {"name": "性能良好", "data": "缓存性能良好，命中率高且配置合理"}
                    )
                else:
                    analysis["recommendations"].append(
                        "缓存运行正常，但命中率可进一步提高，考虑增加常用查询的预热"
                    )

            return analysis

    def get_stats(self) -> Dict[str, Any]:
        """
        获取增强版缓存统计信息

        Returns:
            统计信息字典
        """
        # 获取基本统计
        stats = super().get_stats()

        # 添加自适应缓存特有统计
        adaptive_stats = {
            # 阈值统计
            "threshold_stats": {
                "global_threshold": self.similarity_threshold,
                "adaptive_threshold_enabled": self.enable_adaptive_threshold,
                "min_threshold": self.min_threshold,
                "max_threshold": self.max_threshold,
                "specific_thresholds_count": len(self.query_specific_thresholds),
                "avg_threshold": (
                    sum(self.query_specific_thresholds.values())
                    / len(self.query_specific_thresholds)
                    if self.query_specific_thresholds
                    else self.similarity_threshold
                ),
            },
            # 分区统计
            "partition_stats": {
                "partitioning_enabled": self.cache_partitioning,
                "partition_sizes": {
                    name: len(entries) for name, entries in self.partitions.items()
                },
                "partition_ttls": self.partition_ttls,
            },
            # 反馈统计
            "feedback_stats": {
                "feedback_enabled": self.enable_feedback_loop,
                "feedback_count": len(self.feedback_records),
                "total_positive": sum(r["positive_count"] for r in self.feedback_records.values()),
                "total_negative": sum(r["negative_count"] for r in self.feedback_records.values()),
            },
            # 访问统计
            "access_stats": {
                "tracked_entries": len(self.entry_access_count),
                "frequently_accessed": sum(
                    1 for count in self.entry_access_count.values() if count >= 5
                ),
                "rarely_accessed": sum(
                    1 for count in self.entry_access_count.values() if count == 1
                ),
            },
            # 优化统计
            "optimization_stats": {
                "periodic_optimization": self.periodic_optimization,
                "optimization_interval": self.optimization_interval,
                "time_since_last_optimization": time.time() - self.last_optimization_time,
            },
        }

        # 合并统计
        stats["adaptive_cache"] = adaptive_stats

        return stats
