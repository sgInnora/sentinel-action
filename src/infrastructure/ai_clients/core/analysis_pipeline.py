"""
分析流水线
---------

集成各种分析组件，包括缓存、AI分析和知识传递，形成完整的分析流水线。
"""

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from ..cache.cache_manager import CacheManager
from ..learning.gdb_analyzer import GdbAnalyzer
from ..learning.knowledge_transfer import KnowledgeTransfer
from .model_selector import SmartModelSelector


# 配置日志
logger = logging.getLogger(__name__)


class AnalysisPipeline:
    """
    分析流水线，集成缓存、AI分析和知识转移
    """

    def __init__(
        self,
        claude_api_key: Optional[str] = None,
        claude_model: str = "claude-3.5-sonnet-20240620",
        ollama_base_url: str = "http://localhost:11434",
        ollama_model: str = "qwen2.5-coder",
        enable_cache: bool = True,
        enable_auto_learning: bool = True,
        enable_knowledge_transfer: bool = True,
        enable_smart_selection: bool = True,
        cache_config: Optional[Dict[str, Any]] = None,
        model_selector_config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化分析流水线

        Args:
            claude_api_key: Claude API密钥
            claude_model: Claude模型名称
            ollama_base_url: Ollama API基础URL
            ollama_model: Ollama模型名称
            enable_cache: 是否启用缓存
            enable_auto_learning: 是否启用自动学习
            enable_knowledge_transfer: 是否启用知识传递优化
            enable_smart_selection: 是否启用智能模型选择
            cache_config: 缓存配置
            model_selector_config: 模型选择器配置
        """
        # 初始化GDB分析器
        self.analyzer = GdbAnalyzer(
            claude_api_key=claude_api_key,
            claude_model=claude_model,
            ollama_base_url=ollama_base_url,
            ollama_model=ollama_model,
        )

        # 缓存配置
        self.enable_cache = enable_cache
        default_cache_config = {
            "semantic_threshold": 0.85,
            "max_entries": 10000,
            "ttl": 86400 * 7,  # 默认一周
            "similarity_method": "hybrid",
        }

        # 合并配置
        if cache_config:
            self.cache_config = {**default_cache_config, **cache_config}
        else:
            self.cache_config = default_cache_config

        # 初始化缓存管理器
        self.cache_manager = None
        if enable_cache:
            self.cache_manager = CacheManager(
                enable_semantic_cache=True,
                semantic_threshold=self.cache_config["semantic_threshold"],
                max_entries=self.cache_config["max_entries"],
                ttl=self.cache_config["ttl"],
                similarity_method=self.cache_config["similarity_method"],
            )

        # 自动学习配置
        self.enable_auto_learning = enable_auto_learning

        # 知识传递配置
        self.enable_knowledge_transfer = enable_knowledge_transfer

        # 初始化知识传递优化器
        self.knowledge_transfer = None
        if enable_knowledge_transfer:
            self.knowledge_transfer = KnowledgeTransfer(
                learning_manager=self.analyzer.learning_manager
            )

        # 智能模型选择配置
        self.enable_smart_selection = enable_smart_selection

        # 初始化模型选择器
        self.model_selector = None
        if enable_smart_selection:
            # 使用比较结果目录
            comparison_dir = None
            if self.enable_knowledge_transfer and self.knowledge_transfer:
                comparison_dir = self.knowledge_transfer.learning_manager.comparison_dir

            self.model_selector = SmartModelSelector(
                config=model_selector_config, comparison_dir=comparison_dir
            )

        # 统计信息
        self.stats = {
            "analyses": 0,
            "cache_hits": 0,
            "claude_calls": 0,
            "ollama_calls": 0,
            "smart_selections": 0,
            "knowledge_transfers": 0,
            "last_reset": time.time(),
        }

        logger.info(
            f"分析流水线初始化完成，缓存: {'启用' if enable_cache else '禁用'}, "
            + f"自动学习: {'启用' if enable_auto_learning else '禁用'}, "
            + f"知识传递: {'启用' if enable_knowledge_transfer else '禁用'}, "
            + f"智能选择: {'启用' if enable_smart_selection else '禁用'}"
        )

    def analyze(
        self,
        content: str,
        context: Optional[Dict[str, Any]] = None,
        model_preference: str = "auto",
        cache_tags: Optional[List[str]] = None,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """
        执行分析流水线

        Args:
            content: 要分析的内容
            context: 分析上下文
            model_preference: 模型偏好 (auto, claude, ollama)
            cache_tags: 缓存标签
            force_refresh: 是否强制忽略缓存

        Returns:
            分析结果
        """
        self.stats["analyses"] += 1

        # 构建元数据
        metadata = {
            "timestamp": time.time(),
            "model_preference": model_preference,
            "content_length": len(content),
        }

        # 1. 检查缓存
        cache_hit = False
        if self.enable_cache and self.cache_manager and not force_refresh:
            cache_key = content

            if context:
                # 添加上下文信息到元数据
                metadata["has_context"] = True
                metadata["context_keys"] = list(context.keys())

            # 获取缓存响应
            cache_response = self.cache_manager.get(cache_key, None, context)

            if cache_response:
                self.stats["cache_hits"] += 1
                cache_hit = True

                # 合并缓存元数据
                if "metadata" in cache_response:
                    metadata.update(cache_response["metadata"])

                # 标记为缓存命中
                metadata["cache_hit"] = True

                # 构建结果
                result = {
                    "result": cache_response["content"],
                    "model": cache_response.get("model", "unknown"),
                    "cached": True,
                    "metadata": metadata,
                    "success": True,
                }

                logger.debug(f"缓存命中: 内容长度={len(content)}")
                return result

        # 2. 选择分析模型
        # 用于记录模型选择信息
        selection_info = None

        if model_preference == "claude":
            # 明确指定使用Claude
            self.stats["claude_calls"] += 1
            analysis_result = self.analyzer.analyze_output(content, context)
            selected_model = "claude"
        elif model_preference == "ollama":
            # 明确指定使用Ollama
            self.stats["ollama_calls"] += 1
            analysis_result = self.analyzer.learning_manager.analyze_with_ollama(content, context)
            selected_model = "ollama"
        else:
            # 自动模式 - 使用智能选择或默认策略
            if self.enable_smart_selection and self.model_selector:
                # 使用智能模型选择器
                self.stats["smart_selections"] += 1

                # 获取模型选择决策
                decision = self.model_selector.select_model(content, context, model_preference)
                selection_info = {
                    "model": decision.model,
                    "confidence": decision.confidence,
                    "reasons": decision.reasons,
                    "fallback_threshold": decision.fallback_threshold,
                }

                # 记录选择决策到日志
                logger.info(f"智能模型选择: {decision.model}, 置信度: {decision.confidence:.2f}")
                if decision.reasons:
                    logger.debug(f"选择原因: {', '.join(decision.reasons)}")

                if decision.model == "claude":
                    # 使用Claude分析
                    self.stats["claude_calls"] += 1
                    analysis_result = self.analyzer.analyze_output(content, context)
                    selected_model = "claude"
                else:
                    # 使用Ollama分析，但设置回退阈值
                    try:
                        # 尝试使用Ollama
                        self.stats["ollama_calls"] += 1
                        start_time = time.time()
                        analysis_result = self.analyzer.learning_manager.analyze_with_ollama(
                            content, context
                        )
                        response_time = time.time() - start_time

                        # 检查结果是否有效
                        if not analysis_result.get("success", False) or "error" in analysis_result:
                            raise Exception("Ollama分析失败")

                        # 检查结果质量是否满足阈值
                        result_quality = self._assess_result_quality(analysis_result)
                        if result_quality < decision.fallback_threshold:
                            logger.warning(
                                f"Ollama结果质量 ({result_quality:.2f}) 低于回退阈值 ({decision.fallback_threshold:.2f})，回退到Claude"
                            )
                            raise Exception("Ollama结果质量不足，回退到Claude")

                        # 更新模型性能
                        self.model_selector.update_performance(
                            "ollama", result_quality, response_time
                        )
                        selected_model = "ollama"

                    except Exception as e:
                        logger.warning(f"无法使用Ollama，回退到Claude: {e}")
                        # 回退到Claude
                        self.stats["claude_calls"] += 1
                        start_time = time.time()
                        analysis_result = self.analyzer.analyze_output(content, context)
                        response_time = time.time() - start_time

                        # 更新模型性能
                        result_quality = self._assess_result_quality(analysis_result)
                        self.model_selector.update_performance(
                            "claude", result_quality, response_time
                        )

                        # 更新选择信息
                        if selection_info:
                            selection_info["fallback"] = True
                            selection_info["fallback_reason"] = str(e)

                        selected_model = "claude"
            else:
                # 使用默认的自动策略（优先Ollama，失败回退到Claude）
                try:
                    # 尝试使用Ollama
                    self.stats["ollama_calls"] += 1
                    analysis_result = self.analyzer.learning_manager.analyze_with_ollama(
                        content, context
                    )

                    # 检查结果是否有效
                    if not analysis_result.get("success", False) or "error" in analysis_result:
                        raise Exception("Ollama分析失败")

                    selected_model = "ollama"

                except Exception as e:
                    logger.warning(f"Ollama分析失败，回退到Claude: {e}")
                    # 回退到Claude
                    self.stats["claude_calls"] += 1
                    analysis_result = self.analyzer.analyze_output(content, context)
                    selected_model = "claude"

        # 3. 执行自动学习（如果启用）
        if self.enable_auto_learning:
            try:
                # 简化自学习逻辑，只检查是否需要使用Claude更新训练样本
                if model_preference != "claude" and analysis_result.get("success", False):
                    # 使用Claude检查结果
                    self.analyzer.learning_manager.analyze_with_claude(content, context)
            except Exception as e:
                logger.error(f"自动学习过程中出错: {e}")

        # 4. 更新缓存
        if self.enable_cache and self.cache_manager and analysis_result.get("success", False):
            try:
                # 获取需要缓存的内容
                cache_content = analysis_result.get("result", "")
                if isinstance(cache_content, dict):
                    cache_content = json.dumps(cache_content)

                # 设置标签
                tags = cache_tags or []

                # 添加默认标签
                if model_preference == "claude":
                    tags.append("claude")
                elif model_preference == "ollama":
                    tags.append("ollama")

                # 更新元数据
                cache_metadata = metadata.copy()
                cache_metadata["cache_time"] = time.time()

                # 保存到缓存
                self.cache_manager.put(
                    key=content,
                    response=cache_content,
                    model=analysis_result.get("model", ""),
                    token_count=0,  # 未知token数量
                    metadata=cache_metadata,
                    context=context,
                    tags=tags,
                )
            except Exception as e:
                logger.error(f"更新缓存时出错: {e}")

        # 添加元数据到结果
        if "metadata" not in analysis_result:
            analysis_result["metadata"] = {}

        # 更新元数据
        analysis_result["metadata"].update(metadata)

        # 如果有模型选择信息，添加到元数据
        if selection_info:
            analysis_result["metadata"]["model_selection"] = selection_info

        # 5. 进行知识传递优化（如果启用并且是成功的Claude分析）
        if (
            self.enable_knowledge_transfer
            and self.knowledge_transfer
            and model_preference == "claude"
            and analysis_result.get("success", False)
        ):
            try:
                # 在后台触发知识提取（不等待结果）
                self.stats["knowledge_transfers"] += 1

                # 实际应用中可以使用线程或任务队列
                # 这里简化为直接调用
                self.knowledge_transfer.extract_knowledge_from_claude(1)
            except Exception as e:
                logger.error(f"知识传递优化时出错: {e}")

        return analysis_result

    def get_stats(self) -> Dict[str, Any]:
        """
        获取流水线统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 计算缓存率
        if stats["analyses"] > 0:
            stats["cache_hit_rate"] = stats["cache_hits"] / stats["analyses"]
        else:
            stats["cache_hit_rate"] = 0.0

        # 添加缓存统计
        if self.enable_cache and self.cache_manager:
            cache_stats = self.cache_manager.get_stats()
            stats["cache"] = cache_stats

        # 添加活跃时间
        stats["active_time"] = time.time() - stats["last_reset"]

        return stats

    def reset_stats(self) -> None:
        """重置统计信息"""
        self.stats = {
            "analyses": 0,
            "cache_hits": 0,
            "claude_calls": 0,
            "ollama_calls": 0,
            "knowledge_transfers": 0,
            "last_reset": time.time(),
        }

        logger.info("已重置分析流水线统计信息")

    def optimize(self) -> Dict[str, Any]:
        """
        优化流水线性能

        Returns:
            优化结果
        """
        results = {"optimized": False, "actions": []}

        # 优化缓存
        if self.enable_cache and self.cache_manager:
            cache_result = self.cache_manager.optimize()
            if cache_result["optimized"]:
                results["optimized"] = True
                results["actions"].extend(cache_result["actions"])

        # 执行知识传递优化
        if self.enable_knowledge_transfer and self.knowledge_transfer:
            try:
                # 简化的优化
                extraction_stats = self.knowledge_transfer.extract_knowledge_from_claude(10)

                if "error" not in extraction_stats:
                    results["optimized"] = True
                    results["actions"].append(
                        f"提取了 {extraction_stats.get('extracted', 0)} 个知识条目"
                    )
            except Exception as e:
                logger.error(f"知识传递优化失败: {e}")

        # 如果没有执行任何优化操作，添加一条记录
        if not results["actions"]:
            results["actions"].append("无需优化操作")

        return results
