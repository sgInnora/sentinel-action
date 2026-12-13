"""
微调参数管理与验证
--------------

负责管理微调参数配置、验证参数有效性和保存/加载参数设置。
提供一系列预设配置模板和自定义配置验证。
"""

import copy
import json
import logging
import os
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class TuningParameterType(Enum):
    """参数类型枚举"""

    STRING = "string"
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"
    LIST = "list"
    DICT = "dict"


@dataclass
class ParameterDefinition:
    """参数定义"""

    name: str
    """参数名称"""

    type: TuningParameterType
    """参数类型"""

    default: Any
    """默认值"""

    description: str = ""
    """描述"""

    required: bool = False
    """是否必需"""

    constraints: Dict[str, Any] = field(default_factory=dict)
    """约束条件"""

    def validate_value(self, value: Any) -> Tuple[bool, str]:
        """
        验证参数值

        Args:
            value: 要验证的值

        Returns:
            (是否有效, 错误消息)
        """
        # 检查是否为空
        if value is None:
            if self.required:
                return False, f"参数 {self.name} 是必需的"
            return True, ""

        # 检查类型
        valid_type = False

        if self.type == TuningParameterType.STRING:
            valid_type = isinstance(value, str)
        elif self.type == TuningParameterType.INTEGER:
            valid_type = isinstance(value, int) and not isinstance(value, bool)
        elif self.type == TuningParameterType.FLOAT:
            valid_type = isinstance(value, (int, float)) and not isinstance(value, bool)
        elif self.type == TuningParameterType.BOOLEAN:
            valid_type = isinstance(value, bool)
        elif self.type == TuningParameterType.LIST:
            valid_type = isinstance(value, list)
        elif self.type == TuningParameterType.DICT:
            valid_type = isinstance(value, dict)

        if not valid_type:
            return False, f"参数 {self.name} 类型错误，期望 {self.type.value}"

        # 检查约束条件
        if self.type in [TuningParameterType.INTEGER, TuningParameterType.FLOAT]:
            # 检查最小值和最大值
            if "min" in self.constraints and value < self.constraints["min"]:
                return False, f"参数 {self.name} 小于最小值 {self.constraints['min']}"

            if "max" in self.constraints and value > self.constraints["max"]:
                return False, f"参数 {self.name} 大于最大值 {self.constraints['max']}"

        elif self.type == TuningParameterType.STRING:
            # 检查字符串长度
            if "min_length" in self.constraints and len(value) < self.constraints["min_length"]:
                return False, f"参数 {self.name} 长度小于最小长度 {self.constraints['min_length']}"

            if "max_length" in self.constraints and len(value) > self.constraints["max_length"]:
                return False, f"参数 {self.name} 长度大于最大长度 {self.constraints['max_length']}"

            # 检查枚举值
            if "enum" in self.constraints and value not in self.constraints["enum"]:
                return False, f"参数 {self.name} 不在允许的值范围内: {self.constraints['enum']}"

        elif self.type == TuningParameterType.LIST:
            # 检查列表长度
            if "min_items" in self.constraints and len(value) < self.constraints["min_items"]:
                return False, f"参数 {self.name} 项目数小于最小数量 {self.constraints['min_items']}"

            if "max_items" in self.constraints and len(value) > self.constraints["max_items"]:
                return False, f"参数 {self.name} 项目数大于最大数量 {self.constraints['max_items']}"

            # 检查列表元素类型
            if "item_type" in self.constraints:
                item_type = self.constraints["item_type"]
                for i, item in enumerate(value):
                    if item_type == "string" and not isinstance(item, str):
                        return False, f"参数 {self.name} 第 {i + 1} 项不是字符串类型"
                    if item_type == "integer" and not (
                        isinstance(item, int) and not isinstance(item, bool)
                    ):
                        return False, f"参数 {self.name} 第 {i + 1} 项不是整数类型"
                    if item_type == "float" and not isinstance(item, (int, float)):
                        return False, f"参数 {self.name} 第 {i + 1} 项不是浮点数类型"
                    if item_type == "boolean" and not isinstance(item, bool):
                        return False, f"参数 {self.name} 第 {i + 1} 项不是布尔类型"

        return True, ""


@dataclass
class ParameterGroup:
    """参数组"""

    name: str
    """组名称"""

    description: str = ""
    """描述"""

    parameters: Dict[str, ParameterDefinition] = field(default_factory=dict)
    """参数定义字典"""

    def validate_group(self, values: Dict[str, Any]) -> List[Tuple[str, str]]:
        """
        验证参数组

        Args:
            values: 参数值字典

        Returns:
            错误列表 [(参数名, 错误消息)]
        """
        errors = []

        # 检查必需参数
        for name, param in self.parameters.items():
            if param.required and name not in values:
                errors.append((name, f"参数 {name} 是必需的"))

        # 验证每个参数
        for name, value in values.items():
            if name in self.parameters:
                valid, error_msg = self.parameters[name].validate_value(value)
                if not valid:
                    errors.append((name, error_msg))

        return errors


class ParameterManager:
    """微调参数管理器，负责验证和管理参数配置"""

    def __init__(self, config_dir: str = None) -> None:
        """
        初始化参数管理器

        Args:
            config_dir: 配置目录
        """
        self.config_dir = config_dir or "api_unified/core/tuning"
        os.makedirs(self.config_dir, exist_ok=True)

        # 参数组定义
        self.parameter_groups: Dict[str, ParameterGroup] = {}

        # 预设配置
        self.presets: Dict[str, Dict[str, Any]] = {}

        # 初始化默认参数组
        self._init_default_groups()

        # 加载预设配置
        self._load_presets()

    def _init_default_groups(self) -> None:
        """初始化默认参数组"""
        # 微调基本参数
        basic_params = ParameterGroup(name="basic", description="基本微调参数")

        basic_params.parameters["learning_rate"] = ParameterDefinition(
            name="learning_rate",
            type=TuningParameterType.FLOAT,
            default=2e-5,
            description="学习率",
            constraints={"min": 1e-7, "max": 1.0},
        )

        basic_params.parameters["num_epochs"] = ParameterDefinition(
            name="num_epochs",
            type=TuningParameterType.INTEGER,
            default=3,
            description="训练轮数",
            constraints={"min": 1, "max": 100},
        )

        basic_params.parameters["batch_size"] = ParameterDefinition(
            name="batch_size",
            type=TuningParameterType.INTEGER,
            default=4,
            description="批次大小",
            constraints={"min": 1, "max": 64},
        )

        basic_params.parameters["max_seq_length"] = ParameterDefinition(
            name="max_seq_length",
            type=TuningParameterType.INTEGER,
            default=2048,
            description="最大序列长度",
            constraints={"min": 128, "max": 8192},
        )

        basic_params.parameters["validation_split"] = ParameterDefinition(
            name="validation_split",
            type=TuningParameterType.FLOAT,
            default=0.2,
            description="验证集比例",
            constraints={"min": 0.0, "max": 0.5},
        )

        # 模型参数
        model_params = ParameterGroup(name="model", description="模型参数")

        model_params.parameters["model_type"] = ParameterDefinition(
            name="model_type",
            type=TuningParameterType.STRING,
            default="lora",
            description="微调类型",
            constraints={"enum": ["lora", "qlora", "full"]},
        )

        model_params.parameters["lora_rank"] = ParameterDefinition(
            name="lora_rank",
            type=TuningParameterType.INTEGER,
            default=16,
            description="LoRA秩",
            constraints={"min": 1, "max": 256},
        )

        model_params.parameters["lora_alpha"] = ParameterDefinition(
            name="lora_alpha",
            type=TuningParameterType.FLOAT,
            default=32.0,
            description="LoRA alpha",
            constraints={"min": 1.0, "max": 128.0},
        )

        model_params.parameters["lora_dropout"] = ParameterDefinition(
            name="lora_dropout",
            type=TuningParameterType.FLOAT,
            default=0.1,
            description="LoRA dropout",
            constraints={"min": 0.0, "max": 0.5},
        )

        # 优化器参数
        optimizer_params = ParameterGroup(name="optimizer", description="优化器参数")

        optimizer_params.parameters["optimizer_type"] = ParameterDefinition(
            name="optimizer_type",
            type=TuningParameterType.STRING,
            default="adamw",
            description="优化器类型",
            constraints={"enum": ["adam", "adamw", "sgd"]},
        )

        optimizer_params.parameters["weight_decay"] = ParameterDefinition(
            name="weight_decay",
            type=TuningParameterType.FLOAT,
            default=0.01,
            description="权重衰减",
            constraints={"min": 0.0, "max": 0.5},
        )

        optimizer_params.parameters["warmup_steps"] = ParameterDefinition(
            name="warmup_steps",
            type=TuningParameterType.INTEGER,
            default=100,
            description="预热步数",
            constraints={"min": 0, "max": 10000},
        )

        optimizer_params.parameters["gradient_accumulation_steps"] = ParameterDefinition(
            name="gradient_accumulation_steps",
            type=TuningParameterType.INTEGER,
            default=1,
            description="梯度累积步数",
            constraints={"min": 1, "max": 64},
        )

        # Ollama专有参数
        ollama_params = ParameterGroup(name="ollama", description="Ollama微调参数")

        ollama_params.parameters["max_eval_samples"] = ParameterDefinition(
            name="max_eval_samples",
            type=TuningParameterType.INTEGER,
            default=50,
            description="最大评估样本数",
            constraints={"min": 5, "max": 1000},
        )

        ollama_params.parameters["temperature"] = ParameterDefinition(
            name="temperature",
            type=TuningParameterType.FLOAT,
            default=0.1,
            description="生成温度",
            constraints={"min": 0.0, "max": 2.0},
        )

        ollama_params.parameters["mirostat"] = ParameterDefinition(
            name="mirostat",
            type=TuningParameterType.INTEGER,
            default=0,
            description="Mirostat算法模式",
            constraints={"min": 0, "max": 2},
        )

        ollama_params.parameters["num_ctx"] = ParameterDefinition(
            name="num_ctx",
            type=TuningParameterType.INTEGER,
            default=4096,
            description="上下文窗口大小",
            constraints={"min": 512, "max": 16384},
        )

        # 添加参数组
        self.parameter_groups["basic"] = basic_params
        self.parameter_groups["model"] = model_params
        self.parameter_groups["optimizer"] = optimizer_params
        self.parameter_groups["ollama"] = ollama_params

    def _load_presets(self) -> None:
        """加载预设配置"""
        preset_path = os.path.join(self.config_dir, "presets.json")

        if os.path.exists(preset_path):
            try:
                with open(preset_path, encoding="utf-8") as f:
                    self.presets = json.load(f)
                logger.info(f"已加载 {len(self.presets)} 个预设配置")
            except Exception as e:
                logger.error(f"加载预设配置失败: {e}")
                # 初始化预设
                self._init_default_presets()
        else:
            # 初始化预设
            self._init_default_presets()

            # 保存预设
            self._save_presets()

    def _init_default_presets(self) -> None:
        """初始化默认预设配置"""
        # 快速微调预设
        self.presets["quick_tuning"] = {
            "basic": {
                "learning_rate": 5e-5,
                "num_epochs": 1,
                "batch_size": 2,
                "max_seq_length": 1024,
                "validation_split": 0.1,
            },
            "model": {
                "model_type": "lora",
                "lora_rank": 8,
                "lora_alpha": 16.0,
                "lora_dropout": 0.05,
            },
            "optimizer": {
                "optimizer_type": "adamw",
                "weight_decay": 0.0,
                "warmup_steps": 0,
                "gradient_accumulation_steps": 4,
            },
            "ollama": {"max_eval_samples": 10, "temperature": 0.1, "mirostat": 0, "num_ctx": 2048},
        }

        # 标准微调预设
        self.presets["standard_tuning"] = {
            "basic": {
                "learning_rate": 2e-5,
                "num_epochs": 3,
                "batch_size": 4,
                "max_seq_length": 2048,
                "validation_split": 0.2,
            },
            "model": {
                "model_type": "lora",
                "lora_rank": 16,
                "lora_alpha": 32.0,
                "lora_dropout": 0.1,
            },
            "optimizer": {
                "optimizer_type": "adamw",
                "weight_decay": 0.01,
                "warmup_steps": 100,
                "gradient_accumulation_steps": 1,
            },
            "ollama": {"max_eval_samples": 50, "temperature": 0.1, "mirostat": 0, "num_ctx": 4096},
        }

        # 高质量微调预设
        self.presets["high_quality_tuning"] = {
            "basic": {
                "learning_rate": 1e-5,
                "num_epochs": 5,
                "batch_size": 2,
                "max_seq_length": 4096,
                "validation_split": 0.2,
            },
            "model": {
                "model_type": "lora",
                "lora_rank": 32,
                "lora_alpha": 64.0,
                "lora_dropout": 0.2,
            },
            "optimizer": {
                "optimizer_type": "adamw",
                "weight_decay": 0.01,
                "warmup_steps": 200,
                "gradient_accumulation_steps": 8,
            },
            "ollama": {
                "max_eval_samples": 100,
                "temperature": 0.05,
                "mirostat": 0,
                "num_ctx": 8192,
            },
        }

    def _save_presets(self) -> None:
        """保存预设配置"""
        preset_path = os.path.join(self.config_dir, "presets.json")

        try:
            with open(preset_path, "w", encoding="utf-8") as f:
                json.dump(self.presets, f, indent=2, ensure_ascii=False)
            logger.info(f"已保存 {len(self.presets)} 个预设配置")
        except Exception as e:
            logger.error(f"保存预设配置失败: {e}")

    def get_parameter_groups(self) -> Dict[str, Dict[str, Any]]:
        """
        获取所有参数组定义

        Returns:
            参数组定义字典
        """
        result = {}

        for group_name, group in self.parameter_groups.items():
            params = {}
            for param_name, param in group.parameters.items():
                params[param_name] = {
                    "type": param.type.value,
                    "default": param.default,
                    "description": param.description,
                    "required": param.required,
                    "constraints": param.constraints,
                }

            result[group_name] = {"description": group.description, "parameters": params}

        return result

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        """
        获取所有预设配置

        Returns:
            预设配置字典
        """
        return copy.deepcopy(self.presets)

    def get_preset(self, preset_name: str) -> Optional[Dict[str, Any]]:
        """
        获取预设配置

        Args:
            preset_name: 预设名称

        Returns:
            预设配置
        """
        return copy.deepcopy(self.presets.get(preset_name))

    def save_preset(
        self, preset_name: str, preset_config: Dict[str, Any], validate: bool = True
    ) -> Tuple[bool, List[str]]:
        """
        保存预设配置

        Args:
            preset_name: 预设名称
            preset_config: 预设配置
            validate: 是否验证

        Returns:
            (是否成功, 错误消息列表)
        """
        # 验证配置
        errors = []
        if validate:
            for group_name, group_config in preset_config.items():
                if group_name in self.parameter_groups:
                    group_errors = self.parameter_groups[group_name].validate_group(group_config)
                    errors.extend([(f"{group_name}.{param}", msg) for param, msg in group_errors])

        if errors:
            return False, [f"{param}: {msg}" for param, msg in errors]

        # 保存配置
        self.presets[preset_name] = copy.deepcopy(preset_config)

        # 保存到文件
        self._save_presets()

        return True, []

    def delete_preset(self, preset_name: str) -> bool:
        """
        删除预设配置

        Args:
            preset_name: 预设名称

        Returns:
            是否成功
        """
        if preset_name in self.presets:
            del self.presets[preset_name]
            self._save_presets()
            return True
        return False

    def validate_config(self, config: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        验证配置

        Args:
            config: 配置字典

        Returns:
            (是否有效, 错误消息列表)
        """
        errors = []

        for group_name, group_config in config.items():
            if group_name in self.parameter_groups:
                group_errors = self.parameter_groups[group_name].validate_group(group_config)
                errors.extend([(f"{group_name}.{param}", msg) for param, msg in group_errors])

        return len(errors) == 0, [f"{param}: {msg}" for param, msg in errors]

    def merge_configs(
        self, base_config: Dict[str, Any], override_config: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        合并配置

        Args:
            base_config: 基础配置
            override_config: 覆盖配置

        Returns:
            合并后的配置
        """
        result = copy.deepcopy(base_config)

        for group_name, group_config in override_config.items():
            if group_name not in result:
                result[group_name] = {}

            for param_name, param_value in group_config.items():
                result[group_name][param_name] = param_value

        return result

    def get_default_config(self) -> Dict[str, Any]:
        """
        获取默认配置

        Returns:
            默认配置
        """
        config = {}

        for group_name, group in self.parameter_groups.items():
            config[group_name] = {}

            for param_name, param in group.parameters.items():
                config[group_name][param_name] = param.default

        return config

    def expand_preset(self, preset_name: str) -> Dict[str, Any]:
        """
        展开预设配置，填充默认值

        Args:
            preset_name: 预设名称

        Returns:
            完整配置
        """
        # 获取默认配置
        config = self.get_default_config()

        # 获取预设配置
        preset = self.get_preset(preset_name)
        if not preset:
            return config

        # 合并配置
        return self.merge_configs(config, preset)
