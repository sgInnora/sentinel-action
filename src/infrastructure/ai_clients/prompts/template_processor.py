"""
提示模板处理器
------------

集成模板管理器和模型配置，处理提示模板的选择和渲染。
"""

import enum
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, Generic, List, Optional, TypeVar, Union

from .template_manager import TemplateManager


# 配置日志
logger = logging.getLogger(__name__)


class TemplateVariableType(enum.Enum):
    """模板变量类型枚举"""

    STRING = "string"
    NUMBER = "number"
    BOOLEAN = "boolean"
    ARRAY = "array"
    OBJECT = "object"
    CODE = "code"
    FILE_CONTENT = "file_content"

    @classmethod
    def from_value(cls, value: Any) -> Any:
        """从字符串值获取枚举类型"""
        if isinstance(value, cls):
            return value

        for item in cls:
            if item.value == value:
                return item

        # 默认为字符串类型
        return cls.STRING


T = TypeVar("T")


class TemplateVariable[T]:
    """
    模板变量定义

    用于描述模板中的变量，包括类型、描述、是否必需等属性
    """

    def __init__(
        self,
        name: str,
        type: Union[TemplateVariableType, str] = TemplateVariableType.STRING,
        description: str = "",
        required: bool = True,
        default: Optional[T] = None,
        enum_values: Optional[List[T]] = None,
        example: Optional[T] = None,
    ):
        """
        初始化模板变量

        Args:
            name: 变量名称
            type: 变量类型
            description: 变量描述
            required: 是否必需
            default: 默认值
            enum_values: 枚举值列表
            example: 示例值
        """
        self.name = name
        self.type = TemplateVariableType.from_value(type)
        self.description = description
        self.required = required
        self.default = default
        self.enum_values = enum_values
        self.example = example

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "name": self.name,
            "type": self.type.value,
            "description": self.description,
            "required": self.required,
            "default": self.default,
            "enum": self.enum_values,
            "example": self.example,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TemplateVariable":
        """从字典创建变量定义"""
        return cls(
            name=data.get("name", ""),
            type=data.get("type", TemplateVariableType.STRING),
            description=data.get("description", ""),
            required=data.get("required", True),
            default=data.get("default"),
            enum_values=data.get("enum"),
            example=data.get("example"),
        )


class TemplateProcessor:
    """
    提示模板处理器，处理模板选择、参数填充和优化
    """

    def __init__(
        self,
        templates_dir: Optional[str] = None,
        custom_templates_dir: Optional[str] = None,
        cache_templates: bool = True,
        default_model: str = "claude-3-opus-20240229",
    ):
        """
        初始化模板处理器

        Args:
            templates_dir: 内置模板目录
            custom_templates_dir: 自定义模板目录
            cache_templates: 是否缓存模板
            default_model: 默认模型名称
        """
        # 初始化模板管理器
        self.manager = TemplateManager(
            templates_dir=templates_dir,
            custom_templates_dir=custom_templates_dir,
            use_versioning=True,
            cache_templates=cache_templates,
            default_model=default_model,
        )

        self.default_model = default_model

        # 模型特定配置
        self.model_config = {
            # Claude模型
            "claude-3-opus-20240229": {
                "max_tokens": 200000,
                "preferred_templates": ["detailed", "comprehensive"],
                "supports_complex_templates": True,
            },
            "claude-3-sonnet-20240229": {
                "max_tokens": 150000,
                "preferred_templates": ["detailed", "standard"],
                "supports_complex_templates": True,
            },
            "claude-3-haiku-20240307": {
                "max_tokens": 75000,
                "preferred_templates": ["concise", "standard"],
                "supports_complex_templates": True,
            },
            # Ollama模型
            "qwen2-72b-instruct": {
                "max_tokens": 30000,
                "preferred_templates": ["ollama", "concise"],
                "supports_complex_templates": True,
            },
            "qwen2-7b-instruct": {
                "max_tokens": 10000,
                "preferred_templates": ["ollama", "minimal"],
                "supports_complex_templates": False,
            },
            "llama3-70b-instruct": {
                "max_tokens": 25000,
                "preferred_templates": ["ollama", "standard"],
                "supports_complex_templates": True,
            },
            "llama3-8b-instruct": {
                "max_tokens": 8000,
                "preferred_templates": ["ollama", "minimal"],
                "supports_complex_templates": False,
            },
        }

        # 任务类型到模板的映射
        self.task_templates = {
            "binary_analysis": "binary_analysis",
            "buffer_overflow": "vulnerability_assessment",
            "debug_crash": "debug_analysis",
            "memory_leak": "debug_analysis",
            "vulnerability_scan": "vulnerability_assessment",
            "code_audit": "vulnerability_assessment",
            "function_analysis": "binary_analysis",
            "crash_analysis": "debug_analysis",
        }

    def get_template_for_task(self, task_type: str, model: Optional[str] = None) -> Optional[str]:
        """
        根据任务类型获取合适的模板ID

        Args:
            task_type: 任务类型
            model: 模型名称（可选）

        Returns:
            模板ID
        """
        # 获取基础模板ID
        template_id = self.task_templates.get(task_type.lower())

        if not template_id:
            # 找不到匹配的模板，使用通用模板
            logger.warning(f"找不到匹配任务类型的模板: {task_type}")
            return "binary_analysis"  # 默认模板

        # 如果指定了模型，获取模型特定版本
        if model:
            model_name = model

            # 获取模型特定的模板ID
            model_template_id = self.manager.get_template_for_model(template_id, model_name)

            if model_template_id != template_id:
                logger.debug(f"使用模型特定模板: {model_template_id} 代替 {template_id}")
                return model_template_id

        return template_id

    def render_prompt(
        self, task_type: str, params: Dict[str, Any], model: Optional[str] = None
    ) -> Optional[str]:
        """
        为给定任务和模型渲染提示

        Args:
            task_type: 任务类型
            params: 提示参数
            model: 模型名称（可选）

        Returns:
            渲染后的提示文本
        """
        model_name = model or self.default_model

        # 获取合适的模板
        template_id = self.get_template_for_task(task_type, model_name)

        if not template_id:
            logger.error(f"找不到适合任务的模板: {task_type}")
            return None

        # 渲染模板
        prompt = self.manager.render_template(template_id, params, model_name)

        if not prompt:
            logger.error(f"模板渲染失败: {template_id}")
            return None

        # 应用模型特定的后处理
        prompt = self._post_process_prompt(prompt, model_name)

        return prompt

    def _post_process_prompt(self, prompt: str, model: str) -> str:
        """
        根据模型特性对提示进行后处理

        Args:
            prompt: 原始提示文本
            model: 模型名称

        Returns:
            处理后的提示文本
        """
        # 获取模型配置
        config = self.model_config.get(model, {})

        # 对于不支持复杂模板的模型，简化提示格式
        if not config.get("supports_complex_templates", True):
            # 移除复杂的Markdown格式
            prompt = prompt.replace("## ", "").replace("### ", "")

            # 简化指令格式
            lines = prompt.split("\n")
            simplified_lines = []
            for line in lines:
                # 保留基本内容，简化格式
                if line.strip() and not line.strip().startswith("#"):
                    simplified_lines.append(line)

            prompt = "\n".join(simplified_lines)

        # 检查并截断超长提示
        max_tokens = config.get("max_tokens", 8000)
        # 简单近似：平均每个标记4个字符
        approx_tokens = len(prompt) / 4

        if approx_tokens > max_tokens * 0.9:  # 留一些余量给输出
            logger.warning(f"提示可能超过模型最大标记限制 ({approx_tokens:.0f} > {max_tokens})")

            # 简单截断，保留开头和任务说明
            # 注意：这是非常粗略的处理，实际应用中应更智能地压缩提示
            parts = prompt.split("```")
            if len(parts) > 2:
                # 尝试保留代码块前的指令和部分代码
                max_chars = int(max_tokens * 0.8 * 4)  # 留出20%给其他部分

                preserved_text = parts[0] + "```" + parts[1][: max_chars // 2] + "..." + "```"

                # 添加重要的结尾指令（如果有）
                if "请提供以下分析" in prompt or "请按照以下结构进行分析" in prompt:
                    for line in prompt.split("\n"):
                        if "请提供以下分析" in line or "请按照以下结构进行分析" in line:
                            preserved_text += "\n\n" + line + "\n"
                            break

                prompt = preserved_text

        return prompt

    def get_required_params(self, template_id: str) -> List[str]:
        """
        获取模板所需的参数列表

        Args:
            template_id: 模板ID

        Returns:
            参数名称列表
        """
        return self.manager.get_required_params(template_id)

    def list_available_templates(self, category: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        列出可用的模板

        Args:
            category: 按类别过滤

        Returns:
            模板元数据列表
        """
        return self.manager.list_templates(category=category)

    def search_templates(self, query: str) -> List[Dict[str, Any]]:
        """
        搜索模板

        Args:
            query: 搜索查询

        Returns:
            匹配的模板元数据列表
        """
        return self.manager.search_templates(query)

    def refresh_templates(self) -> None:
        """刷新模板索引"""
        self.manager.refresh()

    def create_template(self, template_data: Dict[str, Any]) -> Optional[str]:
        """
        创建新模板

        Args:
            template_data: 模板数据

        Returns:
            新模板的ID
        """
        return self.manager.create_template(template_data)

    def update_template(
        self, template_id: str, updates: Dict[str, Any], create_new_version: bool = False
    ) -> Optional[str]:
        """
        更新现有模板

        Args:
            template_id: 模板ID
            updates: 更新内容
            create_new_version: 是否创建新版本

        Returns:
            更新后的模板ID
        """
        return self.manager.update_template(template_id, updates, create_new_version)

    def validate_template(self, template_data: Dict[str, Any]) -> bool:
        """
        验证模板数据

        Args:
            template_data: 模板数据

        Returns:
            是否有效
        """
        valid, errors = self.manager.validate_template(template_data)
        if not valid:
            for error in errors:
                logger.error(f"模板验证错误: {error}")
        return valid
