"""
AI模型选择器
-----------

动态选择最适合特定任务的AI模型和提供者。
"""

import enum
import json
import logging
import os
from typing import Any, Dict, List, Optional, Set, Tuple

from .providers import AIRequestConfig, BaseProvider, get_provider


# 配置日志
logger = logging.getLogger(__name__)


class ModelTier(enum.Enum):
    """模型能力等级"""

    BASIC = "basic"  # 基础级（低能力）
    STANDARD = "standard"  # 标准级（中等能力）
    ADVANCED = "advanced"  # 高级级（高能力）


class TaskType(enum.Enum):
    """任务类型"""

    CHAT = "chat"  # 普通聊天
    CODE = "code"  # 代码生成与分析
    BINARY_ANALYSIS = "binary"  # 二进制分析
    VULNERABILITY = "vulnerability"  # 漏洞分析
    MALWARE = "malware"  # 恶意软件分析
    SECURITY = "security"  # 安全分析
    REASONING = "reasoning"  # 复杂推理
    EMBEDDING = "embedding"  # 文本嵌入


class ModelSelector:
    """AI模型选择器，负责选择最合适的模型和提供者"""

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        初始化模型选择器

        Args:
            config_path: 模型配置文件路径
        """
        self.config_path = config_path
        self.config = self._load_config()
        self.default_model_map = self._create_default_model_map()
        self.default_provider = os.getenv("DEFAULT_AI_PROVIDER", "openai")

    def select_model(
        self,
        task_type: TaskType,
        tier: Optional[ModelTier] = None,
        max_cost: Optional[float] = None,
        provider: Optional[str] = None,
    ) -> Tuple[str, str]:
        """
        为特定任务选择模型和提供者

        Args:
            task_type: 任务类型
            tier: 模型能力等级
            max_cost: 最大成本上限
            provider: 指定提供者（可选）

        Returns:
            (模型名称, 提供者名称)的元组
        """
        # 默认使用标准等级
        tier = tier or ModelTier.STANDARD

        # 如果指定了提供者，优先使用
        if provider:
            selected_provider = provider
            model = self._select_model_for_provider(selected_provider, task_type, tier, max_cost)
            return model, selected_provider

        # 检查配置中的优先级
        if task_type.value in self.config.get("task_priorities", {}):
            priorities = self.config["task_priorities"][task_type.value]

            for priority in priorities:
                provider_name = priority.get("provider")
                model_name = priority.get("model")

                # 检查成本限制
                if max_cost is not None and priority.get("cost_per_1k_tokens", 0) * 1000 > max_cost:
                    continue

                # 检查等级要求
                if "tier" in priority and ModelTier(priority["tier"]) != tier:
                    continue

                # 如果满足要求，使用此模型和提供者
                if model_name and provider_name:
                    return model_name, provider_name

        # 使用默认映射
        selected_provider = self.default_provider
        model = self._select_model_for_provider(selected_provider, task_type, tier, max_cost)

        return model, selected_provider

    def get_provider_instance(self, provider_name: str) -> BaseProvider:
        """
        获取提供者实例

        Args:
            provider_name: 提供者名称

        Returns:
            提供者实例
        """
        return get_provider(provider_name)

    def get_default_model(
        self, provider: str, task_type: TaskType, tier: ModelTier = ModelTier.STANDARD
    ) -> str:
        """
        获取特定提供者的默认模型

        Args:
            provider: 提供者名称
            task_type: 任务类型
            tier: 模型等级

        Returns:
            默认模型名称
        """
        # 查找配置中的默认模型
        if provider in self.config.get("provider_defaults", {}):
            provider_config = self.config["provider_defaults"][provider]

            # 检查任务类型特定的默认值
            if task_type.value in provider_config:
                task_config = provider_config[task_type.value]

                # 检查等级特定的默认值
                if tier.value in task_config:
                    return task_config[tier.value]

                # 使用任务的通用默认值
                if "default" in task_config:
                    return task_config["default"]

            # 使用提供者的通用默认值
            if "default" in provider_config:
                return provider_config["default"]

        # 使用内置的默认映射
        if provider in self.default_model_map:
            provider_map = self.default_model_map[provider]

            if task_type in provider_map:
                task_map = provider_map[task_type]

                if tier in task_map:
                    return task_map[tier]

                # 默认使用标准等级
                return task_map.get(ModelTier.STANDARD, "")

        # 返回已知的通用默认值
        if provider == "openai":
            return "gpt-3.5-turbo"
        if provider == "ollama":
            return "llama3"
        if provider == "anthropic":
            return "claude-3-sonnet-20240229"

        raise ValueError(f"无法为提供者 {provider} 找到默认模型")

    def get_model_config(self, model_name: str, provider: str) -> Dict[str, Any]:
        """
        获取模型配置信息

        Args:
            model_name: 模型名称
            provider: 提供者名称

        Returns:
            模型配置信息
        """
        # 查找配置中的模型信息
        if "models" in self.config:
            for model in self.config["models"]:
                if model.get("name") == model_name and model.get("provider") == provider:
                    return model

        # 返回基本信息
        return {
            "name": model_name,
            "provider": provider,
            "context_window": 4096,  # 默认上下文窗口大小
            "cost_per_1k_tokens": 0.0,  # 默认成本
        }

    def filter_models(self, criteria: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        根据条件筛选模型

        Args:
            criteria: 筛选条件

        Returns:
            满足条件的模型列表
        """
        results = []

        if "models" not in self.config:
            return results

        for model in self.config["models"]:
            matches = True

            for key, value in criteria.items():
                if key not in model or model[key] != value:
                    matches = False
                    break

            if matches:
                results.append(model)

        return results

    def get_model_providers(self) -> Dict[str, Set[str]]:
        """
        获取每个提供者支持的模型集合

        Returns:
            提供者到模型集合的映射
        """
        providers = {}

        if "models" in self.config:
            for model in self.config["models"]:
                provider = model.get("provider")
                name = model.get("name")

                if provider and name:
                    if provider not in providers:
                        providers[provider] = set()

                    providers[provider].add(name)

        return providers

    def get_fallback_chain(
        self, task_type: TaskType, tier: ModelTier = ModelTier.STANDARD
    ) -> List[Tuple[str, str]]:
        """
        获取任务的故障转移链

        Args:
            task_type: 任务类型
            tier: 模型等级

        Returns:
            (模型,提供者)元组的列表，按优先级排序
        """
        fallbacks = []

        # 检查配置中的故障转移链
        if "fallback_chains" in self.config and task_type.value in self.config["fallback_chains"]:
            chain = self.config["fallback_chains"][task_type.value]

            for entry in chain:
                provider = entry.get("provider")
                model = entry.get("model")
                entry_tier = ModelTier(entry.get("tier", tier.value))

                # 只添加符合或超过请求等级的模型
                if self._compare_tiers(entry_tier, tier) >= 0:
                    if provider and model:
                        fallbacks.append((model, provider))
                    elif provider:
                        # 如果只指定了提供者，使用默认模型
                        model = self.get_default_model(provider, task_type, tier)
                        fallbacks.append((model, provider))

        # 如果没有配置故障转移链或链为空，使用默认
        if not fallbacks:
            # OpenAI为主要选择
            model = self.get_default_model("openai", task_type, tier)
            fallbacks.append((model, "openai"))

            # Ollama为本地备份
            try:
                model = self.get_default_model("ollama", task_type, tier)
                fallbacks.append((model, "ollama"))
            except ValueError:
                pass

        return fallbacks

    def create_request_config(
        self, model: str, provider: str, task_type: TaskType
    ) -> AIRequestConfig:
        """
        创建适合模型和任务的请求配置

        Args:
            model: 模型名称
            provider: 提供者名称
            task_type: 任务类型

        Returns:
            请求配置对象
        """
        # 基础配置
        config = AIRequestConfig()

        # 根据任务类型设置参数
        if task_type == TaskType.CODE:
            config.temperature = 0.2
            config.max_tokens = 4096
        elif task_type == TaskType.BINARY_ANALYSIS:
            config.temperature = 0.1
            config.max_tokens = 8192
        elif task_type == TaskType.VULNERABILITY:
            config.temperature = 0.0
            config.max_tokens = 4096
        elif task_type == TaskType.REASONING:
            config.temperature = 0.1
            config.max_tokens = 8192
        elif task_type == TaskType.EMBEDDING:
            pass  # 使用默认值
        else:
            config.temperature = 0.7
            config.max_tokens = 2048

        # 查找模型特定的配置
        model_config = self.get_model_config(model, provider)

        # 应用模型特定的限制
        if "max_tokens" in model_config:
            config.max_tokens = min(config.max_tokens, model_config["max_tokens"])

        if "recommended_temperature" in model_config:
            config.temperature = model_config["recommended_temperature"]

        return config

    def _select_model_for_provider(
        self, provider: str, task_type: TaskType, tier: ModelTier, max_cost: Optional[float] = None
    ) -> str:
        """
        为特定提供者选择适合任务的模型

        Args:
            provider: 提供者名称
            task_type: 任务类型
            tier: 模型等级
            max_cost: 最大成本限制

        Returns:
            模型名称
        """
        # 获取该提供者支持的所有符合条件的模型
        models = self.filter_models({"provider": provider, "task_types": task_type.value})

        # 按成本和能力等级筛选
        eligible_models = []
        for model in models:
            # 检查成本限制
            if max_cost is not None and model.get("cost_per_1k_tokens", 0) * 1000 > max_cost:
                continue

            # 检查能力等级
            if "tier" in model and self._compare_tiers(ModelTier(model["tier"]), tier) < 0:
                continue

            eligible_models.append(model)

        # 如果有符合条件的模型，选择成本最低的
        if eligible_models:
            eligible_models.sort(key=lambda m: m.get("cost_per_1k_tokens", 0))
            return eligible_models[0]["name"]

        # 没有符合条件的模型，使用默认模型
        return self.get_default_model(provider, task_type, tier)

    def _compare_tiers(self, tier1: ModelTier, tier2: ModelTier) -> int:
        """
        比较两个等级

        Args:
            tier1: 第一个等级
            tier2: 第二个等级

        Returns:
            -1表示tier1<tier2，0表示相等，1表示tier1>tier2
        """
        tier_values = {ModelTier.BASIC: 0, ModelTier.STANDARD: 1, ModelTier.ADVANCED: 2}

        return tier_values[tier1] - tier_values[tier2]

    def _load_config(self) -> Dict[str, Any]:
        """
        加载模型配置

        Returns:
            配置字典
        """
        if not self.config_path or not os.path.exists(self.config_path):
            # 使用内置的默认配置
            return self._create_default_config()

        try:
            with open(self.config_path, encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"加载模型配置失败: {e}")
            return self._create_default_config()

    def _create_default_config(self) -> Dict[str, Any]:
        """
        创建默认配置

        Returns:
            默认配置字典
        """
        return {
            "provider_defaults": {
                "openai": {
                    "default": "gpt-3.5-turbo",
                    "binary": {"default": "gpt-4", "advanced": "gpt-4-turbo"},
                    "vulnerability": {"default": "gpt-4", "advanced": "gpt-4-turbo"},
                    "reasoning": {"default": "gpt-4", "advanced": "gpt-4-turbo"},
                    "embedding": {"default": "text-embedding-3-small"},
                },
                "ollama": {
                    "default": "llama3",
                    "binary": {"default": "binary-sentinel"},
                    "code": {"default": "llama3"},
                },
            },
            "task_priorities": {
                "binary": [
                    {
                        "provider": "openai",
                        "model": "gpt-4-turbo",
                        "tier": "advanced",
                        "cost_per_1k_tokens": 0.01,
                    },
                    {
                        "provider": "openai",
                        "model": "gpt-4",
                        "tier": "standard",
                        "cost_per_1k_tokens": 0.03,
                    },
                    {
                        "provider": "ollama",
                        "model": "binary-sentinel",
                        "tier": "standard",
                        "cost_per_1k_tokens": 0.0,
                    },
                ],
                "vulnerability": [
                    {
                        "provider": "openai",
                        "model": "gpt-4-turbo",
                        "tier": "advanced",
                        "cost_per_1k_tokens": 0.01,
                    },
                    {
                        "provider": "openai",
                        "model": "gpt-4",
                        "tier": "standard",
                        "cost_per_1k_tokens": 0.03,
                    },
                ],
                "embedding": [
                    {
                        "provider": "openai",
                        "model": "text-embedding-3-small",
                        "tier": "standard",
                        "cost_per_1k_tokens": 0.0001,
                    }
                ],
            },
            "models": [
                {
                    "name": "gpt-4-turbo",
                    "provider": "openai",
                    "tier": "advanced",
                    "context_window": 128000,
                    "cost_per_1k_tokens": 0.01,
                    "task_types": [
                        "chat",
                        "code",
                        "binary",
                        "vulnerability",
                        "malware",
                        "security",
                        "reasoning",
                    ],
                },
                {
                    "name": "gpt-4",
                    "provider": "openai",
                    "tier": "standard",
                    "context_window": 8192,
                    "cost_per_1k_tokens": 0.03,
                    "task_types": [
                        "chat",
                        "code",
                        "binary",
                        "vulnerability",
                        "malware",
                        "security",
                        "reasoning",
                    ],
                },
                {
                    "name": "gpt-3.5-turbo",
                    "provider": "openai",
                    "tier": "basic",
                    "context_window": 16385,
                    "cost_per_1k_tokens": 0.001,
                    "task_types": ["chat", "code"],
                },
                {
                    "name": "text-embedding-3-small",
                    "provider": "openai",
                    "tier": "standard",
                    "context_window": 8191,
                    "cost_per_1k_tokens": 0.0001,
                    "task_types": ["embedding"],
                },
                {
                    "name": "binary-sentinel",
                    "provider": "ollama",
                    "tier": "standard",
                    "context_window": 8192,
                    "cost_per_1k_tokens": 0.0,
                    "task_types": ["chat", "binary", "vulnerability", "malware", "security"],
                },
                {
                    "name": "llama3",
                    "provider": "ollama",
                    "tier": "standard",
                    "context_window": 8192,
                    "cost_per_1k_tokens": 0.0,
                    "task_types": ["chat", "code"],
                },
            ],
            "fallback_chains": {
                "binary": [
                    {"provider": "openai", "model": "gpt-4-turbo", "tier": "advanced"},
                    {"provider": "openai", "model": "gpt-4", "tier": "standard"},
                    {"provider": "ollama", "model": "binary-sentinel", "tier": "standard"},
                ],
                "embedding": [
                    {"provider": "openai", "model": "text-embedding-3-small"},
                    {"provider": "ollama"},
                ],
            },
        }

    def _create_default_model_map(self) -> Dict[str, Dict[TaskType, Dict[ModelTier, str]]]:
        """
        创建内置的默认模型映射

        Returns:
            默认模型映射字典
        """
        return {
            "openai": {
                TaskType.CHAT: {
                    ModelTier.BASIC: "gpt-3.5-turbo",
                    ModelTier.STANDARD: "gpt-3.5-turbo",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.CODE: {
                    ModelTier.BASIC: "gpt-3.5-turbo",
                    ModelTier.STANDARD: "gpt-4",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.BINARY_ANALYSIS: {
                    ModelTier.BASIC: "gpt-4",
                    ModelTier.STANDARD: "gpt-4",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.VULNERABILITY: {
                    ModelTier.BASIC: "gpt-4",
                    ModelTier.STANDARD: "gpt-4",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.MALWARE: {
                    ModelTier.BASIC: "gpt-4",
                    ModelTier.STANDARD: "gpt-4",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.SECURITY: {
                    ModelTier.BASIC: "gpt-4",
                    ModelTier.STANDARD: "gpt-4",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.REASONING: {
                    ModelTier.BASIC: "gpt-4",
                    ModelTier.STANDARD: "gpt-4",
                    ModelTier.ADVANCED: "gpt-4-turbo",
                },
                TaskType.EMBEDDING: {
                    ModelTier.BASIC: "text-embedding-3-small",
                    ModelTier.STANDARD: "text-embedding-3-small",
                    ModelTier.ADVANCED: "text-embedding-3-large",
                },
            },
            "ollama": {
                TaskType.CHAT: {
                    ModelTier.BASIC: "llama3",
                    ModelTier.STANDARD: "llama3",
                    ModelTier.ADVANCED: "llama3",
                },
                TaskType.CODE: {
                    ModelTier.BASIC: "llama3",
                    ModelTier.STANDARD: "llama3",
                    ModelTier.ADVANCED: "llama3",
                },
                TaskType.BINARY_ANALYSIS: {
                    ModelTier.BASIC: "binary-sentinel",
                    ModelTier.STANDARD: "binary-sentinel",
                    ModelTier.ADVANCED: "binary-sentinel",
                },
                TaskType.VULNERABILITY: {
                    ModelTier.BASIC: "binary-sentinel",
                    ModelTier.STANDARD: "binary-sentinel",
                    ModelTier.ADVANCED: "binary-sentinel",
                },
                TaskType.MALWARE: {
                    ModelTier.BASIC: "binary-sentinel",
                    ModelTier.STANDARD: "binary-sentinel",
                    ModelTier.ADVANCED: "binary-sentinel",
                },
                TaskType.SECURITY: {
                    ModelTier.BASIC: "binary-sentinel",
                    ModelTier.STANDARD: "binary-sentinel",
                    ModelTier.ADVANCED: "binary-sentinel",
                },
                TaskType.REASONING: {
                    ModelTier.BASIC: "llama3",
                    ModelTier.STANDARD: "llama3",
                    ModelTier.ADVANCED: "llama3",
                },
                TaskType.EMBEDDING: {
                    ModelTier.BASIC: "llama3",
                    ModelTier.STANDARD: "llama3",
                    ModelTier.ADVANCED: "llama3",
                },
            },
        }
