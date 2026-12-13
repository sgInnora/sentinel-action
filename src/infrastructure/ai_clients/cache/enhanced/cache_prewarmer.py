"""
缓存预热器
---------

提供缓存预热和验证功能，帮助提高冷启动性能和保持缓存准确性。
"""

import hashlib
import json
import logging
import os
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from ..semantic_cache import CacheEntry, SemanticCache, SimilarityMethod
from .adaptive_cache import AdaptiveCache


# 配置日志
logger = logging.getLogger(__name__)


class CachePrewarmer:
    """缓存预热器，用于智能预热和验证缓存"""

    def __init__(
        self,
        cache: Union[SemanticCache, AdaptiveCache],
        samples_dir: Optional[str] = None,
        max_workers: int = 4,
        similarity_deviation: float = 0.05,
    ):
        """
        初始化缓存预热器

        Args:
            cache: 语义缓存实例
            samples_dir: 样本目录，用于存储和加载示例
            max_workers: 并行处理的最大工作线程数
            similarity_deviation: 相似度偏差范围，用于生成变体
        """
        self.cache = cache
        self.samples_dir = samples_dir
        if samples_dir:
            os.makedirs(samples_dir, exist_ok=True)
        self.max_workers = max_workers
        self.similarity_deviation = similarity_deviation

        # 缓存验证统计
        self.validation_stats = {
            "total_validations": 0,
            "successful_validations": 0,
            "failed_validations": 0,
            "last_validation": None,
            "validation_history": [],
        }

    def extract_representative_samples(self, count: int = 20) -> List[Dict[str, Any]]:
        """
        从现有缓存中提取代表性样本

        Args:
            count: 要提取的样本数量

        Returns:
            代表性样本列表
        """
        if not self.cache.entries:
            logger.warning("缓存为空，无法提取样本")
            return []

        samples = []
        all_entries = list(self.cache.entries.values())

        # 如果条目少于请求的数量，返回所有条目
        if len(all_entries) <= count:
            for entry in all_entries:
                samples.append(
                    {
                        "query": entry.query,
                        "response": entry.response,
                        "model": entry.model,
                        "metadata": entry.metadata,
                        "tags": list(entry.tags) if entry.tags else [],
                        "context": entry.query_context,
                        "importance": "standard",  # 默认重要性
                    }
                )
            return samples

        # 尝试通过聚类获取代表性样本
        try:
            # 收集所有有嵌入的条目
            entries_with_embeddings = [e for e in all_entries if e.embedding is not None]

            if len(entries_with_embeddings) < count:
                # 嵌入不足，随机选择
                selected_entries = random.sample(all_entries, count)
            else:
                # 有足够嵌入，使用K-means聚类
                embeddings = np.array([e.embedding for e in entries_with_embeddings])

                # 标准化嵌入
                norms = np.linalg.norm(embeddings, axis=1, keepdims=True)
                norms[norms == 0] = 1  # 避免除以零
                normalized_embeddings = embeddings / norms

                # 使用K-means聚类
                from sklearn.cluster import KMeans

                kmeans = KMeans(n_clusters=count, random_state=42, n_init=10)
                kmeans.fit(normalized_embeddings)

                # 找到每个簇的中心最近的样本
                selected_entries = []
                for cluster_idx in range(count):
                    # 获取该簇的所有样本索引
                    cluster_samples = np.where(kmeans.labels_ == cluster_idx)[0]

                    if len(cluster_samples) == 0:
                        continue

                    # 计算到中心的距离
                    cluster_center = kmeans.cluster_centers_[cluster_idx]
                    distances = np.linalg.norm(
                        normalized_embeddings[cluster_samples] - cluster_center, axis=1
                    )

                    # 找到最近的样本
                    closest_idx = cluster_samples[np.argmin(distances)]
                    selected_entries.append(entries_with_embeddings[closest_idx])

                # 如果选出的样本不足，补充随机样本
                if len(selected_entries) < count:
                    remaining = count - len(selected_entries)
                    available = [e for e in all_entries if e not in selected_entries]
                    if available:
                        selected_entries.extend(
                            random.sample(available, min(remaining, len(available)))
                        )

        except Exception as e:
            logger.warning(f"使用聚类提取代表性样本失败: {e}，回退到随机抽样")
            selected_entries = random.sample(all_entries, count)

        # 转换为样本格式
        for entry in selected_entries:
            # 确定重要性
            importance = "standard"
            if "critical" in entry.tags or "important" in entry.tags:
                importance = "critical"
            elif "transient" in entry.tags or "temporary" in entry.tags:
                importance = "transient"

            samples.append(
                {
                    "query": entry.query,
                    "response": entry.response,
                    "model": entry.model,
                    "metadata": entry.metadata,
                    "tags": list(entry.tags) if entry.tags else [],
                    "context": entry.query_context,
                    "importance": importance,
                }
            )

        return samples

    def save_samples(self, samples: List[Dict[str, Any]], filename: Optional[str] = None) -> bool:
        """
        保存样本到文件

        Args:
            samples: 样本列表
            filename: 文件名（可选，默认使用时间戳）
        """
        if not self.samples_dir:
            logger.warning("未配置样本目录，无法保存样本")
            return False

        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"cache_samples_{timestamp}.json"

        file_path = os.path.join(self.samples_dir, filename)

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(samples, f, ensure_ascii=False, indent=2)

            logger.info(f"已保存 {len(samples)} 个样本到 {file_path}")
            return True

        except Exception as e:
            logger.error(f"保存样本失败: {e}")
            return False

    def load_samples(self, filename: str) -> List[Dict[str, Any]]:
        """
        从文件加载样本

        Args:
            filename: 样本文件名

        Returns:
            样本列表
        """
        if not self.samples_dir:
            logger.warning("未配置样本目录，无法加载样本")
            return []

        file_path = os.path.join(self.samples_dir, filename)

        try:
            with open(file_path, encoding="utf-8") as f:
                samples = json.load(f)

            logger.info(f"已加载 {len(samples)} 个样本从 {file_path}")
            return samples

        except Exception as e:
            logger.error(f"加载样本失败: {e}")
            return []

    def list_sample_files(self) -> List[str]:
        """
        列出可用的样本文件

        Returns:
            样本文件名列表
        """
        if not self.samples_dir:
            logger.warning("未配置样本目录，无法列出样本文件")
            return []

        try:
            # 查找所有json文件
            files = [f for f in os.listdir(self.samples_dir) if f.endswith(".json")]
            return files

        except Exception as e:
            logger.error(f"列出样本文件失败: {e}")
            return []

    def generate_query_variants(self, query: str, count: int = 3) -> List[str]:
        """
        生成查询变体，用于验证缓存的鲁棒性

        Args:
            query: 原始查询
            count: 要生成的变体数量

        Returns:
            查询变体列表
        """
        variants = []

        # 1. 生成添加噪声的变体
        for _ in range(count):
            variant = self._add_noise_to_query(query)
            if variant != query and variant not in variants:
                variants.append(variant)

        # 2. 生成重新格式化的变体
        reformatted = self._reformat_query(query)
        if reformatted != query and reformatted not in variants:
            variants.append(reformatted)

        # 3. 生成同义词替换的变体
        for _ in range(count // 2):
            variant = self._replace_with_synonyms(query)
            if variant != query and variant not in variants:
                variants.append(variant)

        # 确保返回要求的数量（如果可能）
        while len(variants) < count and len(variants) < 10:  # 设置上限防止无限循环
            variant = self._combine_transformations(query)
            if variant != query and variant not in variants:
                variants.append(variant)

        # 截断到请求的数量
        return variants[:count]

    def _add_noise_to_query(self, query: str) -> str:
        """添加噪声到查询（如拼写错误、标点变化等）"""
        words = query.split()
        result = []

        for word in words:
            # 随机决定是否修改该词
            if random.random() < 0.1 and len(word) > 3:
                # 几种可能的修改
                change_type = random.choice(["typo", "case", "repeat"])

                if change_type == "typo" and len(word) > 3:
                    # 模拟拼写错误
                    pos = random.randint(1, len(word) - 2)
                    word = (
                        word[:pos] + random.choice("abcdefghijklmnopqrstuvwxyz") + word[pos + 1 :]
                    )

                elif change_type == "case":
                    # 改变大小写
                    if word.islower():
                        word = word.capitalize()
                    else:
                        word = word.lower()

                elif change_type == "repeat" and len(word) > 2:
                    # 重复字母
                    pos = random.randint(0, len(word) - 1)
                    word = word[:pos] + word[pos] + word[pos:]

            result.append(word)

        # 随机添加或删除空格
        if random.random() < 0.2:
            pos = random.randint(0, len(result) - 1)
            if random.random() < 0.5 and pos > 0:
                # 合并两个词
                result[pos - 1] = result[pos - 1] + result[pos]
                result.pop(pos)
            else:
                # 添加多余空格
                result.insert(pos, "")

        # 随机更改标点符号
        if random.random() < 0.3:
            if query.endswith((".", "!", "?")):
                # 更改结束标点
                new_ending = random.choice([".", "!", "?", "..."])
                query_without_punct = query[:-1]
                return " ".join(result) + new_ending
            if random.random() < 0.5:
                # 添加标点
                return " ".join(result) + random.choice([".", "!", "?"])

        return " ".join(result)

    def _reformat_query(self, query: str) -> str:
        """重新格式化查询（如大小写、间距等）"""
        # 随机选择重新格式化策略
        format_type = random.choice(["uppercase", "lowercase", "titlecase", "spacing"])

        if format_type == "uppercase":
            return query.upper()

        if format_type == "lowercase":
            return query.lower()

        if format_type == "titlecase":
            return query.title()

        if format_type == "spacing":
            # 修改空格
            words = query.split()

            if random.random() < 0.5:
                # 去除多余空格
                return " ".join(w for w in words if w)
            # 添加额外空格
            spaced = "  ".join(words)
            if random.random() < 0.5:
                # 添加缩进
                spaced = "    " + spaced
            return spaced

        return query

    def _replace_with_synonyms(self, query: str) -> str:
        """用同义词替换查询中的部分词汇"""
        # 简单的同义词词典
        synonyms = {
            "error": ["mistake", "bug", "issue", "fault", "defect"],
            "function": ["method", "routine", "procedure", "subroutine"],
            "variable": ["var", "field", "parameter", "property"],
            "code": ["program", "script", "source", "implementation"],
            "memory": ["storage", "RAM", "buffer", "heap"],
            "file": ["document", "resource", "data", "archive"],
            "debug": ["troubleshoot", "trace", "diagnose", "fix"],
            "data": ["information", "content", "values", "records"],
            "api": ["interface", "service", "endpoint", "library"],
            "problem": ["issue", "challenge", "difficulty", "complication"],
        }

        words = query.split()
        result = []

        # 替换几个词
        replacements = 0

        for word in words:
            lower_word = word.lower()

            # 检查是否有同义词
            if lower_word in synonyms and random.random() < 0.4 and replacements < 2:
                # 选择一个同义词
                replacement = random.choice(synonyms[lower_word])

                # 保持原始大小写格式
                if word.isupper():
                    replacement = replacement.upper()
                elif word[0].isupper():
                    replacement = replacement.capitalize()

                result.append(replacement)
                replacements += 1
            else:
                result.append(word)

        return " ".join(result)

    def _combine_transformations(self, query: str) -> str:
        """组合多种转换方法"""
        # 先应用一种转换
        transformed = random.choice(
            [self._add_noise_to_query, self._reformat_query, self._replace_with_synonyms]
        )(query)

        # 50%的概率再应用一种转换
        if random.random() < 0.5:
            transformed = random.choice(
                [self._add_noise_to_query, self._reformat_query, self._replace_with_synonyms]
            )(transformed)

        return transformed

    def precompute_embeddings(self, queries: List[str]) -> Dict[str, List[float]]:
        """
        预计算查询嵌入，加速批处理

        Args:
            queries: 查询列表

        Returns:
            查询到嵌入的映射
        """
        embeddings = {}

        # 检查是否可用嵌入模型
        if not self.cache.embedding_model:
            logger.warning("嵌入模型不可用，无法预计算嵌入")
            return embeddings

        try:
            # 批量计算嵌入
            batch_embeddings = self.cache.embedding_model.encode(queries)

            # 转换为字典
            for i, query in enumerate(queries):
                embeddings[query] = batch_embeddings[i].tolist()

            logger.debug(f"已预计算 {len(queries)} 个查询的嵌入")
            return embeddings

        except Exception as e:
            logger.error(f"预计算嵌入失败: {e}")
            return embeddings

    def prewarm_cache(
        self, samples: List[Dict[str, Any]], skip_existing: bool = True
    ) -> Dict[str, Any]:
        """
        使用样本预热缓存

        Args:
            samples: 样本列表
            skip_existing: 是否跳过已存在的条目

        Returns:
            预热结果
        """
        if not samples:
            logger.warning("没有提供样本，无法预热缓存")
            return {"success": False, "added": 0, "skipped": 0}

        start_time = time.time()
        added_count = 0
        skipped_count = 0
        failed_count = 0

        # 使用线程池并行处理
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_sample = {}

            for sample in samples:
                # 提取必要字段
                query = sample.get("query")
                response = sample.get("response")

                if not query or not response:
                    skipped_count += 1
                    continue

                # 检查是否跳过已存在的条目
                if skip_existing:
                    query_key = self.cache._compute_key(query, sample.get("context"))
                    if query_key in self.cache.entries:
                        skipped_count += 1
                        continue

                # 提交到线程池
                future = executor.submit(self._add_sample_to_cache, sample)
                future_to_sample[future] = sample

            # 收集结果
            for future in as_completed(future_to_sample):
                sample = future_to_sample[future]
                try:
                    result = future.result()
                    if result["success"]:
                        added_count += 1
                    else:
                        failed_count += 1
                except Exception as e:
                    logger.error(f"处理样本失败: {e}")
                    failed_count += 1

        elapsed_time = time.time() - start_time

        result = {
            "success": True,
            "added": added_count,
            "skipped": skipped_count,
            "failed": failed_count,
            "elapsed_time": elapsed_time,
        }

        logger.info(
            f"缓存预热完成: 添加 {added_count} 条, 跳过 {skipped_count} 条, 失败 {failed_count} 条, 耗时 {elapsed_time:.2f}秒"
        )
        return result

    def _add_sample_to_cache(self, sample: Dict[str, Any]) -> Dict[str, Any]:
        """
        将单个样本添加到缓存

        Args:
            sample: 样本字典

        Returns:
            添加结果
        """
        try:
            # 提取字段
            query = sample.get("query")
            response = sample.get("response")
            model = sample.get("model")
            token_count = sample.get("token_count", 0)
            metadata = sample.get("metadata", {})
            context = sample.get("context")
            tags = sample.get("tags", [])
            importance = sample.get("importance", "standard")

            # 使用适合的方法添加到缓存
            if hasattr(self.cache, "put") and callable(self.cache.put):
                if isinstance(self.cache, AdaptiveCache):
                    key = self.cache.put(
                        query, response, model, token_count, metadata, context, tags, importance
                    )
                else:
                    key = self.cache.put(
                        query, response, model, token_count, metadata, context, tags
                    )

                return {"success": True, "key": key}
            logger.error("缓存对象没有可用的put方法")
            return {"success": False, "error": "No put method available"}

        except Exception as e:
            logger.error(f"添加样本到缓存失败: {e}")
            return {"success": False, "error": str(e)}

    def validate_cache(
        self,
        samples: List[Dict[str, Any]],
        generate_variants: bool = True,
        variants_per_sample: int = 3,
    ) -> Dict[str, Any]:
        """
        验证缓存的准确性和鲁棒性

        Args:
            samples: 样本列表
            generate_variants: 是否生成变体查询进行测试
            variants_per_sample: 每个样本生成的变体数量

        Returns:
            验证结果
        """
        if not samples:
            logger.warning("没有提供样本，无法验证缓存")
            return {"success": False, "passed": 0, "failed": 0}

        start_time = time.time()
        passed_count = 0
        failed_count = 0
        variants_passed = 0
        variants_failed = 0
        total_variants = 0
        validation_results = []

        # 使用线程池并行处理
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_sample = {}

            for sample in samples:
                # 提取必要字段
                query = sample.get("query")
                response = sample.get("response")
                model = sample.get("model")
                context = sample.get("context")

                if not query or not response:
                    continue

                # 提交主样本验证
                future = executor.submit(self._validate_sample, query, response, model, context)
                future_to_sample[future] = ("original", sample)

                # 生成并提交变体查询
                if generate_variants:
                    variants = self.generate_query_variants(query, variants_per_sample)
                    total_variants += len(variants)

                    for variant in variants:
                        future = executor.submit(
                            self._validate_sample, variant, response, model, context
                        )
                        future_to_sample[future] = ("variant", sample, variant)

            # 收集结果
            for future in as_completed(future_to_sample):
                item = future_to_sample[future]
                sample_type = item[0]

                try:
                    result = future.result()
                    validation_results.append(result)

                    if sample_type == "original":
                        if result["matched"]:
                            passed_count += 1
                        else:
                            failed_count += 1
                    else:  # variant
                        if result["matched"]:
                            variants_passed += 1
                        else:
                            variants_failed += 1

                except Exception as e:
                    logger.error(f"验证样本失败: {e}")
                    if sample_type == "original":
                        failed_count += 1
                    else:
                        variants_failed += 1

        elapsed_time = time.time() - start_time

        # 计算整体准确率
        accuracy = (
            passed_count / (passed_count + failed_count) if (passed_count + failed_count) > 0 else 0
        )
        variant_accuracy = variants_passed / total_variants if total_variants > 0 else 0

        result = {
            "success": True,
            "accuracy": accuracy,
            "passed": passed_count,
            "failed": failed_count,
            "variants": {
                "total": total_variants,
                "passed": variants_passed,
                "failed": variants_failed,
                "accuracy": variant_accuracy,
            },
            "elapsed_time": elapsed_time,
            "detailed_results": validation_results[:10],  # 只保存部分详细结果
        }

        # 更新验证统计
        self.validation_stats["total_validations"] += 1
        self.validation_stats["successful_validations"] += passed_count
        self.validation_stats["failed_validations"] += failed_count
        self.validation_stats["last_validation"] = time.time()

        # 限制历史记录大小
        validation_summary = {
            "timestamp": time.time(),
            "accuracy": accuracy,
            "variant_accuracy": variant_accuracy,
            "sample_count": passed_count + failed_count,
            "variant_count": total_variants,
        }
        self.validation_stats["validation_history"].append(validation_summary)
        if len(self.validation_stats["validation_history"]) > 20:
            self.validation_stats["validation_history"] = self.validation_stats[
                "validation_history"
            ][-20:]

        logger.info(
            f"缓存验证完成: 准确率 {accuracy:.2%}, 变体准确率 {variant_accuracy:.2%}, 耗时 {elapsed_time:.2f}秒"
        )
        return result

    def _validate_sample(
        self,
        query: str,
        expected_response: str,
        model: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        验证单个样本的缓存准确性

        Args:
            query: 查询文本
            expected_response: 预期响应
            model: 模型名称
            context: 查询上下文

        Returns:
            验证结果
        """
        # 记录开始时间
        start_time = time.time()

        # 尝试从缓存获取响应
        cache_entry = self.cache.get(query, model, context)

        # 计算耗时
        retrieval_time = time.time() - start_time

        result = {
            "query": query,
            "matched": False,
            "cache_hit": cache_entry is not None,
            "retrieval_time": retrieval_time,
        }

        # 如果找到缓存条目，比较响应
        if cache_entry:
            cached_response = cache_entry.response

            # 计算相似度 (精确匹配或相似度高于阈值)
            if cached_response == expected_response:
                result["matched"] = True
                result["similarity"] = 1.0
            else:
                # 计算文本相似度
                similarity = self._compute_text_similarity(cached_response, expected_response)
                result["similarity"] = similarity

                # 相似度高于一定阈值视为匹配
                if similarity > 0.9:  # 使用较高的阈值判断响应匹配
                    result["matched"] = True

        return result

    def _compute_text_similarity(self, text1: str, text2: str) -> float:
        """
        计算两个文本之间的相似度

        Args:
            text1: 第一个文本
            text2: 第二个文本

        Returns:
            相似度分数 [0, 1]
        """
        # 尝试使用向量嵌入计算相似度
        if self.cache.embedding_model:
            try:
                # 计算嵌入
                embedding1 = self.cache.embedding_model.encode(text1)
                embedding2 = self.cache.embedding_model.encode(text2)

                # 计算余弦相似度
                dot_product = np.dot(embedding1, embedding2)
                norm1 = np.linalg.norm(embedding1)
                norm2 = np.linalg.norm(embedding2)

                if norm1 == 0 or norm2 == 0:
                    return 0.0

                return max(0.0, min(1.0, dot_product / (norm1 * norm2)))

            except Exception as e:
                logger.warning(f"使用嵌入计算相似度失败: {e}，回退到词汇相似度")

        # 回退到Jaccard相似度
        words1 = set(text1.lower().split())
        words2 = set(text2.lower().split())

        intersection = len(words1.intersection(words2))
        union = len(words1.union(words2))

        if union == 0:
            return 0.0

        return intersection / union

    def get_validation_stats(self) -> Dict[str, Any]:
        """
        获取缓存验证统计信息

        Returns:
            验证统计信息
        """
        stats = self.validation_stats.copy()

        # 计算总体准确率
        total = stats["successful_validations"] + stats["failed_validations"]
        if total > 0:
            stats["overall_accuracy"] = stats["successful_validations"] / total
        else:
            stats["overall_accuracy"] = 0.0

        # 添加时间信息
        if stats["last_validation"]:
            stats["time_since_last_validation"] = time.time() - stats["last_validation"]

        return stats
