"""
智能模型选择器
-----------

基于比较结果和内容特征智能选择分析模型。
支持多Provider路由 (v0.2.0): mlx-local / ollama-cloud / zai / anthropic / gemini / openai。
"""

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class ModelDecision:
    """模型选择决策结果"""

    model: str
    """选择的模型名称（'claude' 或 'ollama' 或 provider:model 格式）"""

    confidence: float
    """决策置信度 (0-1)"""

    reasons: List[str]
    """选择原因列表"""

    fallback_threshold: float
    """失败时回退的阈值 (0-1)"""

    features: Dict[str, Any]
    """用于决策的特征"""

    provider: str = ""
    """Provider名称 (mlx-local/ollama-cloud/zai/anthropic 等)"""

    fallback_chain: List[str] = field(default_factory=list)
    """降级链 (provider:model 列表)"""

    analysis_mode: str = "standard"
    """分析模式 (standard/security-deep/fast-scan 等)"""


class SmartModelSelector:
    """智能模型选择器，基于内容特征和历史比较结果选择最合适的模型"""

    # 特征权重和阈值的默认配置
    DEFAULT_CONFIG = {
        "feature_weights": {
            "content_length": 0.15,  # 内容长度的权重
            "complexity": 0.25,  # 复杂度的权重
            "vulnerability_keywords": 0.2,  # 漏洞关键词的权重
            "historical_accuracy": 0.25,  # 历史准确率的权重
            "historical_efficiency": 0.15,  # 历史效率的权重
        },
        "thresholds": {
            "ollama_preference": 0.55,  # 倾向于选择Ollama的阈值
            "claude_preference": 0.65,  # 倾向于选择Claude的阈值
            "fallback_threshold": 0.75,  # 触发回退的阈值
        },
        "content_limits": {
            "ollama_max_tokens": 4000,  # Ollama处理的最大token数
            "ollama_max_chars": 16000,  # Ollama处理的最大字符数
        },
        "performance_metrics": {
            "min_accuracy": 0.7,  # 最低可接受准确率
            "max_response_time": 15.0,  # 最大可接受响应时间(秒)
        },
    }

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        comparison_dir: Optional[str] = None,
        task_profiles: Optional[Dict[str, Dict[str, Any]]] = None,
    ):
        """
        初始化智能模型选择器

        Args:
            config: 选择器配置
            comparison_dir: 比较结果目录
            task_profiles: 任务配置文件
        """
        # 加载配置
        self.config = self.DEFAULT_CONFIG.copy()
        if config:
            # 递归合并配置
            self._merge_config(self.config, config)

        # 设置比较结果目录
        default_comparison_dir = os.path.join(
            os.path.dirname(__file__), "../../../data/learning/comparisons"
        )
        self.comparison_dir = comparison_dir or default_comparison_dir

        # 加载任务配置文件
        self.task_profiles = task_profiles or self._load_default_task_profiles()

        # 加载比较历史
        self.comparison_history = self._load_comparison_history()

        # 模型选择历史
        self.selection_history = []

        # 模型性能缓存
        self.model_performance_cache = {
            "claude": {
                "avg_accuracy": 0.95,  # 初始假设高准确率
                "avg_time": 5.0,  # 初始假设5秒响应时间
            },
            "ollama": {
                "avg_accuracy": 0.75,  # 初始假设较低准确率
                "avg_time": 0.8,  # 初始假设0.8秒响应时间
            },
        }

        # 初始化漏洞关键词集合
        self.vulnerability_keywords = self._init_vulnerability_keywords()

        logger.info("智能模型选择器初始化完成")

    def _merge_config(self, target: Dict[str, Any], source: Dict[str, Any]) -> None:
        """递归合并配置字典"""
        for key, value in source.items():
            if isinstance(value, dict) and key in target and isinstance(target[key], dict):
                self._merge_config(target[key], value)
            else:
                target[key] = value

    def _load_default_task_profiles(self) -> Dict[str, Dict[str, Any]]:
        """加载默认任务配置文件"""
        return {
            "buffer_overflow": {
                "description": "缓冲区溢出分析",
                "model_preference": "ollama",  # 倾向于使用Ollama
                "keywords": ["buffer overflow", "stack overflow", "segmentation fault", "SIGSEGV"],
                "accuracy_threshold": 0.75,
            },
            "use_after_free": {
                "description": "释放后使用分析",
                "model_preference": "ollama",  # 倾向于使用Ollama
                "keywords": ["use after free", "double free", "SIGABRT", "malloc", "free"],
                "accuracy_threshold": 0.78,
            },
            "format_string": {
                "description": "格式字符串漏洞分析",
                "model_preference": "claude",  # 倾向于使用Claude
                "keywords": ["format string", "printf", "sprintf", "vsprintf", "fprintf"],
                "accuracy_threshold": 0.82,
            },
            "race_condition": {
                "description": "竞争条件分析",
                "model_preference": "claude",  # 倾向于使用Claude
                "keywords": ["race condition", "TOCTOU", "pthread", "SIGCHLD"],
                "accuracy_threshold": 0.85,
            },
            "default": {
                "description": "默认分析配置",
                "model_preference": "auto",
                "keywords": [],
                "accuracy_threshold": 0.7,
            },
        }

    def _init_vulnerability_keywords(self) -> Set[str]:
        """初始化漏洞关键词集合"""
        keywords = set()

        # 从任务配置文件中提取关键词
        for profile in self.task_profiles.values():
            keywords.update([kw.lower() for kw in profile.get("keywords", [])])

        # 添加额外的通用漏洞关键词
        additional_keywords = [
            "overflow",
            "segfault",
            "segmentation",
            "SIGSEGV",
            "SIGABRT",
            "null pointer",
            "dangling pointer",
            "memory leak",
            "heap corruption",
            "use after free",
            "double free",
            "buffer overflow",
            "stack overflow",
            "heap overflow",
            "integer overflow",
            "format string",
            "race condition",
        ]

        keywords.update([kw.lower() for kw in additional_keywords])
        return keywords

    def _load_comparison_history(self) -> List[Dict[str, Any]]:
        """加载比较历史"""
        history = []

        if not os.path.exists(self.comparison_dir):
            logger.warning(f"比较结果目录不存在: {self.comparison_dir}")
            return history

        try:
            # 查找所有比较结果文件
            comparison_files = [f for f in os.listdir(self.comparison_dir) if f.endswith(".json")]

            # 限制加载的文件数
            max_files = 50
            if len(comparison_files) > max_files:
                # 按文件名排序（通常包含时间戳）
                comparison_files = sorted(comparison_files, reverse=True)[:max_files]

            # 加载比较结果
            for filename in comparison_files:
                try:
                    with open(os.path.join(self.comparison_dir, filename), encoding="utf-8") as f:
                        data = json.load(f)

                    # 提取关键指标
                    if "metrics" in data:
                        metrics = data["metrics"]
                        timestamp = data.get("timestamp", "")

                        # 创建历史记录
                        record = {"timestamp": timestamp, "metrics": metrics, "file": filename}

                        # 如果有摘要信息，添加
                        if "summary" in data:
                            record["summary"] = data["summary"]

                        history.append(record)

                except Exception as e:
                    logger.warning(f"加载比较结果 {filename} 失败: {e}")

            logger.info(f"已加载 {len(history)} 条比较历史记录")

        except Exception as e:
            logger.error(f"加载比较历史失败: {e}")

        return history

    def select_model(
        self, content: str, context: Optional[Dict[str, Any]] = None, model_preference: str = "auto"
    ) -> ModelDecision:
        """
        选择最合适的分析模型

        Args:
            content: 要分析的内容
            context: 分析上下文
            model_preference: 模型偏好 (auto, claude, ollama)

        Returns:
            模型选择决策
        """
        # 如果明确指定了模型，直接返回
        if model_preference == "claude" or model_preference == "ollama":
            confidence = 1.0
            reasons = [f"用户明确指定使用{model_preference}模型"]
            fallback_threshold = (
                0.0
                if model_preference == "claude"
                else self.config["thresholds"]["fallback_threshold"]
            )

            features = self._extract_features(content, context)

            return ModelDecision(
                model=model_preference,
                confidence=confidence,
                reasons=reasons,
                fallback_threshold=fallback_threshold,
                features=features,
            )

        # 提取特征
        features = self._extract_features(content, context)

        # 计算各项因素的评分
        scores = self._calculate_scores(features)

        # 确定最终评分
        final_score = self._calculate_final_score(scores)

        # 根据评分和阈值决定模型
        ollama_preference = self.config["thresholds"]["ollama_preference"]
        claude_preference = self.config["thresholds"]["claude_preference"]

        reasons = []
        if final_score >= claude_preference:
            # 偏好使用Claude
            model = "claude"
            confidence = (final_score - ollama_preference) / (1.0 - ollama_preference)
            fallback_threshold = 0.0  # Claude不需要回退

            reasons.append(f"综合评分 {final_score:.2f} 高于Claude偏好阈值 {claude_preference:.2f}")

            # 添加高分因素作为原因
            for factor, score in scores.items():
                if score > 0.7:
                    if factor == "content_length" and score > 0.7:
                        reasons.append(
                            f"内容长度({features['content_length']}字符)较长，适合Claude处理"
                        )
                    elif factor == "complexity" and score > 0.7:
                        reasons.append("内容复杂度较高，Claude更适合处理")
                    elif factor == "vulnerability_keywords" and score > 0.7:
                        reasons.append(
                            f"包含多个关键漏洞术语({len(features['vulnerability_keywords'])})，需要更高准确率"
                        )
                    elif factor == "historical_accuracy" and score > 0.7:
                        reasons.append("基于历史比较，此类内容Claude准确率显著更高")

        elif final_score <= ollama_preference:
            # 偏好使用Ollama
            model = "ollama"
            confidence = 1.0 - (final_score / ollama_preference)
            fallback_threshold = self.config["thresholds"]["fallback_threshold"]

            reasons.append(f"综合评分 {final_score:.2f} 低于Ollama偏好阈值 {ollama_preference:.2f}")

            # 添加低分因素作为原因
            for factor, score in scores.items():
                if score < 0.4:
                    if factor == "content_length" and score < 0.4:
                        reasons.append(
                            f"内容较短({features['content_length']}字符)，适合Ollama快速处理"
                        )
                    elif factor == "complexity" and score < 0.4:
                        reasons.append("内容复杂度较低，Ollama可以高效处理")
                    elif factor == "vulnerability_keywords" and score < 0.4:
                        reasons.append("未检测到复杂漏洞术语，Ollama足够分析")
                    elif factor == "historical_efficiency" and score < 0.4:
                        reasons.append("基于历史比较，此类内容Ollama处理更高效")

        else:
            # 在阈值之间，使用Ollama但降低confidence
            model = "ollama"
            confidence = 0.5 + 0.5 * (claude_preference - final_score) / (
                claude_preference - ollama_preference
            )
            fallback_threshold = (
                self.config["thresholds"]["fallback_threshold"] * 0.8
            )  # 降低回退阈值

            reasons.append(f"综合评分 {final_score:.2f} 在两个阈值之间，优先使用Ollama但降低信心")
            reasons.append("准备在必要时快速回退到Claude")

        # 检查任务配置文件
        task_profile = self._match_task_profile(content)
        if task_profile and task_profile != "default":
            profile = self.task_profiles[task_profile]
            profile_pref = profile.get("model_preference", "auto")

            if profile_pref != "auto" and profile_pref != model:
                if confidence < 0.7:  # 如果当前决策置信度不太高
                    model = profile_pref
                    reasons.append(f"根据任务配置'{task_profile}'，优先使用{profile_pref}")
                    confidence = 0.65
                    fallback_threshold = (
                        0.0
                        if model == "claude"
                        else self.config["thresholds"]["fallback_threshold"]
                    )
                else:
                    reasons.append(
                        f"任务配置'{task_profile}'建议使用{profile_pref}，但当前决策更有信心"
                    )

        # 记录选择
        self._record_selection(model, confidence, features, reasons)

        return ModelDecision(
            model=model,
            confidence=confidence,
            reasons=reasons,
            fallback_threshold=fallback_threshold,
            features=features,
        )

    def select_for_task(
        self,
        task_type: str,
        content: str = "",
        context: Optional[Dict[str, Any]] = None,
    ) -> ModelDecision:
        """
        基于 ai_integration.json task_routing 选择模型 (v0.2.0)

        Args:
            task_type: 任务类型 (如 "malware_analysis", "decompilation" 等)
            content: 可选的分析内容 (用于敏感度检测)
            context: 分析上下文

        Returns:
            带有 provider/model/fallback_chain 的 ModelDecision
        """
        try:
            from src.infrastructure.ai_clients.core.security_model_router import SecurityModelRouter
        except ImportError:
            logger.warning("SecurityModelRouter 不可用，降级到 legacy select_model")
            return self.select_model(content or "", context)

        try:
            router = SecurityModelRouter()

            if content:
                decision = router.route_content(content, task_type=task_type)
            else:
                decision = router.route_task(task_type)

            # 映射到 legacy model 名称以保持兼容
            legacy_model = self._map_provider_to_legacy(decision.provider)

            features = self._extract_features(content, context) if content else {}

            reasons = [decision.reason] if decision.reason else []
            reasons.append(f"task_routing: {task_type} → {decision.provider}:{decision.model}")

            return ModelDecision(
                model=legacy_model,
                confidence=decision.confidence,
                reasons=reasons,
                fallback_threshold=0.0 if decision.provider == "mlx-local" else 0.75,
                features=features,
                provider=decision.provider,
                fallback_chain=decision.fallback_chain,
                analysis_mode=decision.analysis_mode,
            )
        except Exception as e:
            logger.warning(f"task_routing 失败 ({e})，降级到 legacy select_model")
            return self.select_model(content or "", context)

    @staticmethod
    def _map_provider_to_legacy(provider: str) -> str:
        """将 provider 映射到 legacy model 名称 (向后兼容)"""
        mapping = {
            "mlx-local": "ollama",
            "ollama-cloud": "ollama",
            "ollama-local": "ollama",
            "zai": "ollama",
            "anthropic": "claude",
            "openai": "claude",
            "gemini": "claude",
        }
        return mapping.get(provider, "ollama")

    def _extract_features(
        self, content: str, context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """提取内容特征"""
        features = {}

        # 内容长度
        features["content_length"] = len(content)
        features["estimated_tokens"] = len(content.split())

        # 包含的漏洞关键词
        vuln_keywords = []
        content_lower = content.lower()
        for keyword in self.vulnerability_keywords:
            if keyword in content_lower:
                vuln_keywords.append(keyword)

        features["vulnerability_keywords"] = vuln_keywords
        features["keyword_count"] = len(vuln_keywords)

        # 计算复杂度指标
        features["complexity"] = self._calculate_complexity(content)

        # 上下文信息
        if context:
            features["has_context"] = True
            features["context_keys"] = list(context.keys())
        else:
            features["has_context"] = False
            features["context_keys"] = []

        # 计算内容哈希，用于可能的历史匹配
        content_hash = hashlib.md5(content.encode()).hexdigest()  # nosec B324
        features["content_hash"] = content_hash

        # 匹配任务类型
        features["task_profile"] = self._match_task_profile(content)

        return features

    def _calculate_complexity(self, content: str) -> float:
        """
        计算内容复杂度指标

        Returns:
            复杂度评分 (0-1)
        """
        # 计算几个复杂度指标并综合

        # 1. 平均行长度
        lines = content.splitlines()
        if not lines:
            return 0.0

        avg_line_length = sum(len(line) for line in lines) / len(lines)

        # 2. 特殊字符比例
        special_chars = sum(1 for c in content if not c.isalnum() and not c.isspace())
        special_char_ratio = special_chars / max(1, len(content))

        # 3. 16进制地址和数字数量
        hex_pattern = r"0x[0-9a-fA-F]+"
        hex_addresses = len(re.findall(hex_pattern, content))

        # 4. 嵌套括号层数
        max_nesting = 0
        current_nesting = 0
        for c in content:
            if c in "({[":
                current_nesting += 1
                max_nesting = max(max_nesting, current_nesting)
            elif c in ")}]":
                current_nesting = max(0, current_nesting - 1)

        # 5. 综合评分
        # 标准化各指标到0-1范围
        norm_line_length = min(1.0, avg_line_length / 100)
        norm_special_ratio = min(1.0, special_char_ratio * 5)  # 乘以5使其更有区分度
        norm_hex_count = min(1.0, hex_addresses / 20)
        norm_nesting = min(1.0, max_nesting / 5)

        # 加权平均
        complexity = (
            0.25 * norm_line_length
            + 0.25 * norm_special_ratio
            + 0.3 * norm_hex_count
            + 0.2 * norm_nesting
        )

        return complexity

    def _match_task_profile(self, content: str) -> str:
        """
        匹配内容到最合适的任务配置文件

        Returns:
            任务配置文件名称
        """
        content_lower = content.lower()

        # 计算每个配置文件的关键词匹配数
        matches = {}
        for profile_name, profile in self.task_profiles.items():
            if profile_name == "default":
                continue

            keywords = profile.get("keywords", [])
            if not keywords:
                continue

            # 计算匹配的关键词数
            matched = sum(1 for kw in keywords if kw.lower() in content_lower)
            if matched > 0:
                # 计算匹配分数 = 匹配数/关键词总数
                matches[profile_name] = matched / len(keywords)

        # 选择匹配度最高的配置文件
        if matches:
            best_match = max(matches.items(), key=lambda x: x[1])
            if best_match[1] >= 0.3:  # 至少30%的关键词匹配
                return best_match[0]

        # 没有明确匹配，返回默认配置
        return "default"

    def _calculate_scores(self, features: Dict[str, Any]) -> Dict[str, float]:
        """
        计算各项因素的评分

        Returns:
            因素评分字典 (值为0-1，较高的值更倾向于使用Claude)
        """
        scores = {}

        # 1. 内容长度评分
        content_length = features["content_length"]
        max_chars = self.config["content_limits"]["ollama_max_chars"]
        if content_length >= max_chars:
            scores["content_length"] = 1.0
        else:
            # 使用sigmoid函数将长度映射到[0,1]
            # 短内容得分低(倾向Ollama)，长内容得分高(倾向Claude)
            norm_length = content_length / (max_chars / 2)
            scores["content_length"] = 1 / (1 + 2.718281828459045 ** (-norm_length + 3))

        # 2. 复杂度评分
        complexity = features["complexity"]
        scores["complexity"] = complexity  # 复杂度直接作为评分

        # 3. 漏洞关键词评分
        keyword_count = features["keyword_count"]
        if keyword_count >= 5:
            scores["vulnerability_keywords"] = 0.9
        elif keyword_count >= 3:
            scores["vulnerability_keywords"] = 0.7
        elif keyword_count >= 1:
            scores["vulnerability_keywords"] = 0.5
        else:
            scores["vulnerability_keywords"] = 0.3

        # 4. 历史准确率评分
        scores["historical_accuracy"] = self._calculate_historical_score(features, "accuracy")

        # 5. 历史效率评分
        scores["historical_efficiency"] = self._calculate_historical_score(features, "efficiency")

        return scores

    def _calculate_historical_score(self, features: Dict[str, Any], score_type: str) -> float:
        """
        计算基于历史数据的评分

        Args:
            features: 内容特征
            score_type: 评分类型 ('accuracy' 或 'efficiency')

        Returns:
            历史评分 (0-1)
        """
        # 没有历史记录时使用默认值
        if not self.comparison_history:
            if score_type == "accuracy":
                return 0.6  # 稍微偏向Claude
            # efficiency
            return 0.4  # 稍微偏向Ollama

        # 找出历史上与当前内容相似的记录
        similar_records = []

        # 匹配任务配置文件
        task_profile = features.get("task_profile", "default")
        vuln_keywords = features.get("vulnerability_keywords", [])

        # 遍历历史记录
        for record in self.comparison_history:
            metrics = record.get("metrics", {})

            # 如果包含替代评级，可以直接使用
            summary = record.get("summary", {})
            replace_rating = summary.get("replace_rating", "")

            if replace_rating:
                similarity = 0.5  # 默认中等相似度
                similar_records.append((record, similarity))
                continue

            # 否则尝试匹配基于特征
            if task_profile != "default":
                # 如果任务配置文件不是默认的，可能有足够的相似性
                similarity = 0.3
                similar_records.append((record, similarity))

        # 如果没有找到相似记录，返回默认值
        if not similar_records:
            if score_type == "accuracy":
                return 0.6
            # efficiency
            return 0.4

        # 计算加权平均评分
        total_weight = sum(similarity for _, similarity in similar_records)
        weighted_score = 0.0

        for record, similarity in similar_records:
            metrics = record.get("metrics", {})

            if score_type == "accuracy":
                # 使用ollama_score的补数作为Claude的相对精确度评分
                accuracy_score = 1.0 - metrics.get("ollama_score", 0.5)
                # 对评分进行调整，使其分布更合理
                accuracy_score = 0.5 + (accuracy_score - 0.5) * 1.5
            else:  # efficiency
                # 高效率评分表示Ollama更高效
                efficiency_score = metrics.get("ollama_efficiency", 0.5)
                # 转换为Claude评分（低值表示Ollama更高效）
                efficiency_score = 1.0 - efficiency_score

            # 累加加权评分
            if score_type == "accuracy":
                weighted_score += similarity * accuracy_score
            else:
                weighted_score += similarity * efficiency_score

        # 计算最终加权平均
        final_score = weighted_score / total_weight if total_weight > 0 else 0.5

        # 限制在0-1范围内
        return max(0.0, min(1.0, final_score))

    def _calculate_final_score(self, scores: Dict[str, float]) -> float:
        """
        计算最终评分

        Returns:
            最终评分 (0-1，高分倾向于使用Claude)
        """
        # 获取特征权重
        weights = self.config["feature_weights"]

        # 计算加权平均
        weighted_sum = 0.0
        total_weight = 0.0

        for factor, score in scores.items():
            if factor in weights:
                weight = weights[factor]
                weighted_sum += weight * score
                total_weight += weight

        # 如果没有有效的权重，返回默认值0.5
        if total_weight == 0:
            return 0.5

        # 计算最终加权平均
        final_score = weighted_sum / total_weight

        return final_score

    def _record_selection(
        self, model: str, confidence: float, features: Dict[str, Any], reasons: List[str]
    ) -> None:
        """记录模型选择结果"""
        # 创建记录
        record = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "model": model,
            "confidence": confidence,
            "features": {
                "content_length": features["content_length"],
                "estimated_tokens": features["estimated_tokens"],
                "complexity": features["complexity"],
                "keyword_count": features["keyword_count"],
                "task_profile": features["task_profile"],
            },
            "reasons": reasons,
        }

        # 添加到历史记录
        self.selection_history.append(record)

        # 限制历史记录大小
        max_history = 1000
        if len(self.selection_history) > max_history:
            self.selection_history = self.selection_history[-max_history:]

    def update_performance(self, model: str, accuracy: float, response_time: float) -> None:
        """
        更新模型性能记录

        Args:
            model: 模型名称（'claude' 或 'ollama'）
            accuracy: 分析准确率 (0-1)
            response_time: 响应时间(秒)
        """
        if model not in self.model_performance_cache:
            return

        # 获取当前平均值
        current_accuracy = self.model_performance_cache[model]["avg_accuracy"]
        current_time = self.model_performance_cache[model]["avg_time"]

        # 计算新的指数加权移动平均
        alpha = 0.2  # 平滑因子
        new_accuracy = current_accuracy * (1 - alpha) + accuracy * alpha
        new_time = current_time * (1 - alpha) + response_time * alpha

        # 更新性能缓存
        self.model_performance_cache[model]["avg_accuracy"] = new_accuracy
        self.model_performance_cache[model]["avg_time"] = new_time

        logger.debug(f"更新{model}性能记录: 准确率={new_accuracy:.2f}, 响应时间={new_time:.2f}秒")

    def get_selection_stats(self) -> Dict[str, Any]:
        """
        获取选择统计信息

        Returns:
            选择统计信息
        """
        if not self.selection_history:
            return {
                "total_selections": 0,
                "claude_selections": 0,
                "ollama_selections": 0,
                "claude_percentage": 0,
                "average_confidence": 0,
            }

        # 计算统计信息
        total = len(self.selection_history)
        claude_count = sum(1 for record in self.selection_history if record["model"] == "claude")
        ollama_count = total - claude_count

        # 计算百分比
        claude_percentage = claude_count / total if total > 0 else 0
        ollama_percentage = ollama_count / total if total > 0 else 0

        # 计算平均置信度
        avg_confidence = (
            sum(record["confidence"] for record in self.selection_history) / total
            if total > 0
            else 0
        )

        # 按任务配置文件分类
        task_profile_stats = {}
        for record in self.selection_history:
            profile = record["features"].get("task_profile", "default")
            model = record["model"]

            if profile not in task_profile_stats:
                task_profile_stats[profile] = {"claude": 0, "ollama": 0, "total": 0}

            task_profile_stats[profile][model] += 1
            task_profile_stats[profile]["total"] += 1

        # 计算每个配置文件的百分比
        for profile, stats in task_profile_stats.items():
            if stats["total"] > 0:
                stats["claude_percentage"] = stats["claude"] / stats["total"]
                stats["ollama_percentage"] = stats["ollama"] / stats["total"]

        return {
            "total_selections": total,
            "claude_selections": claude_count,
            "ollama_selections": ollama_count,
            "claude_percentage": claude_percentage,
            "ollama_percentage": ollama_percentage,
            "average_confidence": avg_confidence,
            "by_task_profile": task_profile_stats,
            "model_performance": self.model_performance_cache,
        }
