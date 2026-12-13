"""
提示模板验证器
-----------

提供全面的模板验证功能，用于检查模板的正确性、一致性和兼容性。
"""

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from src.infrastructure.ai_clients.prompts.template_manager import TemplateManager
from src.infrastructure.ai_clients.prompts.template_processor import TemplateProcessor


# 配置日志
logger = logging.getLogger(__name__)


class TemplateValidationResult:
    """模板验证结果"""

    def __init__(self, template_id: str) -> None:
        """
        初始化验证结果

        Args:
            template_id: 模板ID
        """
        self.template_id = template_id
        self.valid = True
        self.error_count = 0
        self.warning_count = 0
        self.errors = []
        self.warnings = []
        self.specific_issues = {}
        self.details = {}

    def add_error(self, error: str, category: str = "general") -> None:
        """
        添加错误信息

        Args:
            error: 错误信息
            category: 错误类别
        """
        self.valid = False
        self.error_count += 1
        self.errors.append(error)

        if category not in self.specific_issues:
            self.specific_issues[category] = {"errors": [], "warnings": []}

        self.specific_issues[category]["errors"].append(error)

    def add_warning(self, warning: str, category: str = "general") -> None:
        """
        添加警告信息

        Args:
            warning: 警告信息
            category: 警告类别
        """
        self.warning_count += 1
        self.warnings.append(warning)

        if category not in self.specific_issues:
            self.specific_issues[category] = {"errors": [], "warnings": []}

        self.specific_issues[category]["warnings"].append(warning)

    def add_detail(self, key: str, value: Any) -> None:
        """
        添加详细信息

        Args:
            key: 信息键
            value: 信息值
        """
        self.details[key] = value

    def get_summary(self) -> Dict[str, Any]:
        """
        获取验证结果摘要

        Returns:
            摘要字典
        """
        return {
            "template_id": self.template_id,
            "valid": self.valid,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "has_errors": len(self.errors) > 0,
            "has_warnings": len(self.warnings) > 0,
            "categories_with_issues": list(self.specific_issues.keys()),
        }

    def get_full_report(self) -> Dict[str, Any]:
        """
        获取完整验证报告

        Returns:
            完整报告
        """
        return {
            "template_id": self.template_id,
            "valid": self.valid,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "errors": self.errors,
            "warnings": self.warnings,
            "specific_issues": self.specific_issues,
            "details": self.details,
        }


class TemplateBatchValidationResult:
    """批量模板验证结果"""

    def __init__(self) -> None:
        """初始化批量验证结果"""
        self.results = {}
        self.valid_count = 0
        self.invalid_count = 0
        self.validation_time = 0

    def add_result(self, result: TemplateValidationResult) -> None:
        """
        添加单个模板的验证结果

        Args:
            result: 验证结果
        """
        self.results[result.template_id] = result
        if result.valid:
            self.valid_count += 1
        else:
            self.invalid_count += 1

    def get_summary(self) -> Dict[str, Any]:
        """
        获取批量验证结果摘要

        Returns:
            摘要字典
        """
        total = self.valid_count + self.invalid_count
        return {
            "total_templates": total,
            "valid_templates": self.valid_count,
            "invalid_templates": self.invalid_count,
            "pass_rate": self.valid_count / max(1, total),
            "validation_time": self.validation_time,
            "templates_with_errors": [
                template_id for template_id, result in self.results.items() if not result.valid
            ],
            "templates_with_warnings": [
                template_id
                for template_id, result in self.results.items()
                if result.warning_count > 0
            ],
        }

    def get_all_results(self) -> Dict[str, Dict[str, Any]]:
        """
        获取所有验证结果

        Returns:
            所有结果字典
        """
        return {
            template_id: result.get_full_report() for template_id, result in self.results.items()
        }


class TemplateValidator:
    """
    提示模板验证器

    提供静态和运行时验证功能，用于检查模板的有效性和一致性。
    """

    def __init__(
        self,
        template_manager: TemplateManager,
        template_processor: Optional[TemplateProcessor] = None,
        validation_rules: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化模板验证器

        Args:
            template_manager: 模板管理器
            template_processor: 模板处理器（可选）
            validation_rules: 自定义验证规则（可选）
        """
        self.template_manager = template_manager
        self.template_processor = template_processor

        # 加载内置验证规则
        self.rules = self._get_default_rules()

        # 合并自定义规则
        if validation_rules:
            self._merge_rules(validation_rules)

    def _get_default_rules(self) -> Dict[str, Any]:
        """
        获取默认验证规则

        Returns:
            规则字典
        """
        return {
            "syntax": {
                "max_template_length": 10000,  # 最大模板长度
                "required_fields": ["id", "name", "template"],  # 必需字段
                "valid_categories": [
                    "general",
                    "analysis",
                    "security",
                    "debug",
                    "api",
                    "binary",
                    "vulnerability",
                    "function",
                    "code",
                    "custom",
                ],
                "valid_models": [
                    "claude-3-opus-20240229",
                    "claude-3-sonnet-20240229",
                    "claude-3-haiku-20240307",
                    "qwen2-72b-instruct",
                    "qwen2-7b-instruct",
                    "llama3-70b-instruct",
                    "llama3-8b-instruct",
                ],
            },
            "variables": {
                "max_variables": 30,  # 最大变量数量
                "max_variable_length": 50,  # 最大变量名长度
                "reserved_variables": [
                    "template",
                    "model",
                    "version",
                    "name",
                    "description",
                ],  # 保留变量名
            },
            "content": {
                "min_instructions_length": 50,  # 最短指令长度
                "required_patterns": [],  # 必需的内容模式
                "excluded_patterns": [],  # 禁止的内容模式
            },
            "compatibility": {
                "check_small_models": True,  # 是否检查小型模型兼容性
                "simple_models": ["qwen2-7b-instruct", "llama3-8b-instruct"],  # 简单模型列表
                "max_token_limits": {  # 最大令牌限制
                    "claude-3-opus-20240229": 200000,
                    "claude-3-sonnet-20240229": 150000,
                    "claude-3-haiku-20240307": 75000,
                    "qwen2-72b-instruct": 30000,
                    "qwen2-7b-instruct": 10000,
                    "llama3-70b-instruct": 25000,
                    "llama3-8b-instruct": 8000,
                },
            },
        }

    def _merge_rules(self, custom_rules: Dict[str, Any]) -> None:
        """
        合并自定义规则

        Args:
            custom_rules: 自定义规则
        """
        for category, rules in custom_rules.items():
            if category in self.rules:
                # 更新现有规则
                self.rules[category].update(rules)
            else:
                # 添加新规则类别
                self.rules[category] = rules

    def validate_template(
        self,
        template_id: str,
        validate_syntax: bool = True,
        validate_variables: bool = True,
        validate_content: bool = True,
        validate_compatibility: bool = True,
        render_test: bool = False,
        render_params: Optional[Dict[str, Any]] = None,
        render_model: Optional[str] = None,
    ) -> TemplateValidationResult:
        """
        验证模板

        Args:
            template_id: 模板ID
            validate_syntax: 是否验证语法
            validate_variables: 是否验证变量
            validate_content: 是否验证内容
            validate_compatibility: 是否验证兼容性
            render_test: 是否进行渲染测试
            render_params: 渲染参数
            render_model: 渲染模型

        Returns:
            验证结果
        """
        # 加载模板
        template_data = self.template_manager.get_template(template_id)
        if not template_data:
            result = TemplateValidationResult(template_id)
            result.add_error(f"无法加载模板: {template_id}", "general")
            return result

        # 创建验证结果
        result = TemplateValidationResult(template_id)

        # 执行各项验证
        if validate_syntax:
            self._validate_syntax(template_data, result)

        if validate_variables:
            self._validate_variables(template_data, result)

        if validate_content:
            self._validate_content(template_data, result)

        if validate_compatibility:
            self._validate_compatibility(template_data, result)

        # 渲染测试
        if render_test and self.template_processor:
            self._test_render(template_id, render_params, render_model, result)

        return result

    def _validate_syntax(
        self, template_data: Dict[str, Any], result: TemplateValidationResult
    ) -> None:
        """
        验证模板语法

        Args:
            template_data: 模板数据
            result: 验证结果
        """
        # 检查必需字段
        required_fields = self.rules["syntax"]["required_fields"]
        for field in required_fields:
            if field not in template_data:
                result.add_error(f"缺少必需字段: {field}", "syntax")

        # 检查模板长度
        max_length = self.rules["syntax"]["max_template_length"]
        template_text = template_data.get("template", "")
        if len(template_text) > max_length:
            result.add_warning(
                f"模板文本过长 ({len(template_text)} 字符，超过建议的 {max_length} 字符)", "syntax"
            )

        # 检查类别
        if "category" in template_data:
            category = template_data["category"]
            valid_categories = self.rules["syntax"]["valid_categories"]
            if category not in valid_categories:
                result.add_warning(
                    f"未知类别: {category}，有效类别: {', '.join(valid_categories)}", "syntax"
                )

        # 检查模型列表
        if "models" in template_data:
            models = template_data["models"]
            valid_models = self.rules["syntax"]["valid_models"]
            for model in models:
                if model not in valid_models:
                    result.add_warning(
                        f"未知模型: {model}，有效模型: {', '.join(valid_models)}", "syntax"
                    )

        # 检查版本格式
        if "version" in template_data:
            version = template_data["version"]
            if not re.match(r"^\d+(\.\d+)*$", version):
                result.add_error(f"无效的版本号格式: {version}", "syntax")

        # 检查ID格式
        template_id = template_data.get("id", "")
        if not re.match(r"^[a-zA-Z0-9_-]+$", template_id):
            result.add_error(
                f"无效的模板ID: {template_id}，ID只能包含字母、数字、下划线和连字符", "syntax"
            )

        # 添加语法验证详情
        result.add_detail(
            "syntax_check",
            {
                "has_required_fields": all(field in template_data for field in required_fields),
                "template_length": len(template_text),
                "template_id_valid": bool(re.match(r"^[a-zA-Z0-9_-]+$", template_id)),
            },
        )

    def _validate_variables(
        self, template_data: Dict[str, Any], result: TemplateValidationResult
    ) -> None:
        """
        验证模板变量

        Args:
            template_data: 模板数据
            result: 验证结果
        """
        template_text = template_data.get("template", "")

        # 提取所有变量引用
        variable_pattern = r"{{(.*?)}}"
        variable_matches = re.findall(variable_pattern, template_text)

        # 提取所有条件变量
        condition_pattern = r"{%\s*if\s+([^%}]+)\s*%}"
        condition_matches = re.findall(condition_pattern, template_text)

        # 提取所有循环变量
        loop_pattern = r"{%\s*for\s+(\w+)\s+in\s+(\w+)\s*%}"
        loop_matches = re.findall(loop_pattern, template_text)

        # 处理变量引用
        variables = set()
        for match in variable_matches:
            var_name = match.strip()
            if "|" in var_name:
                var_name = var_name.split("|", 1)[0].strip()

            variables.add(var_name)

        # 处理条件变量
        for match in condition_matches:
            condition = match.strip()

            if condition.startswith("not "):
                condition = condition[4:].strip()

            if "==" in condition:
                var_name = condition.split("==", 1)[0].strip()
                variables.add(var_name)
            elif "!=" in condition:
                var_name = condition.split("!=", 1)[0].strip()
                variables.add(var_name)
            else:
                variables.add(condition)

        # 处理循环变量
        loop_item_vars = set()
        for item_var, collection_var in loop_matches:
            loop_item_vars.add(item_var)
            variables.add(collection_var)

        # 检查变量数量
        max_variables = self.rules["variables"]["max_variables"]
        if len(variables) > max_variables:
            result.add_warning(
                f"变量数量过多 ({len(variables)}，建议限制在 {max_variables} 个以内)", "variables"
            )

        # 检查变量名长度
        max_var_length = self.rules["variables"]["max_variable_length"]
        long_vars = [var for var in variables if len(var) > max_var_length]
        if long_vars:
            result.add_warning(
                f"变量名过长: {', '.join(long_vars[:3])}{'...' if len(long_vars) > 3 else ''}",
                "variables",
            )

        # 检查保留变量名
        reserved_vars = self.rules["variables"]["reserved_variables"]
        used_reserved = [var for var in variables if var in reserved_vars]
        if used_reserved:
            result.add_error(f"使用了保留变量名: {', '.join(used_reserved)}", "variables")

        # 检查循环项变量在模板中是否正确使用
        for item_var in loop_item_vars:
            if f"{{{{{item_var}}}}}" not in template_text:
                result.add_warning(f"循环项变量 '{item_var}' 在循环中未使用", "variables")

        # 添加变量验证详情
        result.add_detail(
            "variables_check",
            {
                "found_variables": list(variables),
                "variable_count": len(variables),
                "loop_variables": list(loop_item_vars),
                "used_reserved_variables": used_reserved,
            },
        )

    def _validate_content(
        self, template_data: Dict[str, Any], result: TemplateValidationResult
    ) -> None:
        """
        验证模板内容

        Args:
            template_data: 模板数据
            result: 验证结果
        """
        template_text = template_data.get("template", "")

        # 检查指令长度
        min_instructions = self.rules["content"]["min_instructions_length"]
        if len(template_text) < min_instructions:
            result.add_warning(
                f"模板指令过短 ({len(template_text)} 字符，建议至少 {min_instructions} 字符)",
                "content",
            )

        # 检查必需的内容模式
        required_patterns = self.rules["content"]["required_patterns"]
        for pattern_info in required_patterns:
            pattern = pattern_info.get("pattern", "")
            description = pattern_info.get("description", pattern)

            if pattern and not re.search(pattern, template_text, re.DOTALL):
                result.add_warning(f"缺少建议的内容模式: {description}", "content")

        # 检查禁止的内容模式
        excluded_patterns = self.rules["content"]["excluded_patterns"]
        for pattern_info in excluded_patterns:
            pattern = pattern_info.get("pattern", "")
            description = pattern_info.get("description", pattern)

            if pattern and re.search(pattern, template_text, re.DOTALL):
                result.add_error(f"包含不建议的内容模式: {description}", "content")

        # 检查模板结构
        sections_count = len(re.findall(r"#+\s+.+", template_text))
        if sections_count < 2:
            result.add_warning(
                f"模板结构可能不够清晰，只检测到 {sections_count} 个标题部分", "content"
            )

        # 添加内容验证详情
        result.add_detail(
            "content_check",
            {
                "template_length": len(template_text),
                "sections_count": sections_count,
                "has_code_blocks": "```" in template_text,
                "has_lists": bool(re.search(r"^\s*[*-]\s+", template_text, re.MULTILINE)),
            },
        )

    def _validate_compatibility(
        self, template_data: Dict[str, Any], result: TemplateValidationResult
    ):
        """
        验证模板兼容性

        Args:
            template_data: 模板数据
            result: 验证结果
        """
        template_text = template_data.get("template", "")

        # 检查模板长度与模型令牌限制
        token_limits = self.rules["compatibility"]["max_token_limits"]

        # 简单估计令牌数（每个单词约1个令牌，每4个字符约1个令牌）
        words = len(template_text.split())
        chars = len(template_text)
        estimated_tokens = max(words, chars // 4)

        # 检查每个模型的令牌限制
        for model, limit in token_limits.items():
            if estimated_tokens > limit * 0.5:  # 如果超过限制的50%
                result.add_warning(
                    f"模板可能对 {model} 过长 (估计 {estimated_tokens} 令牌，限制 {limit} 令牌)",
                    "compatibility",
                )

        # 检查小型模型兼容性
        if self.rules["compatibility"]["check_small_models"]:
            simple_models = self.rules["compatibility"]["simple_models"]

            # 检查复杂模板特性
            complex_features = []

            # 检查条件判断
            if re.search(r"{%\s*if\s+.*?%}", template_text):
                complex_features.append("条件语句")

            # 检查循环
            if re.search(r"{%\s*for\s+.*?%}", template_text):
                complex_features.append("循环语句")

            # 检查过滤器
            if re.search(r"{{.*?\|.*?}}", template_text):
                complex_features.append("变量过滤器")

            # 如果存在复杂特性，添加警告
            if complex_features and "models" in template_data:
                models = template_data["models"]
                incompatible_models = [m for m in models if m in simple_models]

                if incompatible_models:
                    result.add_warning(
                        f"模板包含可能不兼容的特性 ({', '.join(complex_features)}) "
                        + f"对于简单模型: {', '.join(incompatible_models)}",
                        "compatibility",
                    )

        # 添加兼容性验证详情
        result.add_detail(
            "compatibility_check",
            {
                "estimated_tokens": estimated_tokens,
                "has_complex_features": bool(re.search(r"{%.*?%}|{{.*?\|.*?}}", template_text)),
                "target_models": template_data.get("models", []),
            },
        )

    def _test_render(
        self,
        template_id: str,
        params: Optional[Dict[str, Any]],
        model: Optional[str],
        result: TemplateValidationResult,
    ):
        """
        测试模板渲染

        Args:
            template_id: 模板ID
            params: 渲染参数
            model: 渲染模型
            result: 验证结果
        """
        if not self.template_processor:
            result.add_warning("未提供模板处理器，无法进行渲染测试", "render")
            return

        # 获取所需参数
        required_params = self.template_processor.get_required_params(template_id)

        # 如果未提供参数，生成测试参数
        if not params:
            params = {}
            for param in required_params:
                params[param] = f"测试值_{param}"

        # 检查是否缺少必需参数
        missing_params = [p for p in required_params if p not in params]
        if missing_params:
            result.add_error(f"缺少必需的渲染参数: {', '.join(missing_params)}", "render")
            return

        # 尝试渲染
        try:
            rendered = self.template_processor.manager.render_template(template_id, params, model)

            if not rendered:
                result.add_error("模板渲染失败，返回空结果", "render")
            else:
                result.add_detail(
                    "render_test",
                    {
                        "success": True,
                        "rendered_length": len(rendered),
                        "parameters_used": list(params.keys()),
                    },
                )
        except Exception as e:
            result.add_error(f"模板渲染出错: {e!s}", "render")
            result.add_detail("render_test", {"success": False, "error": str(e)})

    def validate_all_templates(
        self,
        category: Optional[str] = None,
        tags: Optional[List[str]] = None,
        render_test: bool = False,
        render_sample_count: int = 0,  # 只对指定数量的模板进行渲染测试
    ) -> TemplateBatchValidationResult:
        """
        验证所有模板

        Args:
            category: 只验证特定类别（可选）
            tags: 只验证包含特定标签的模板（可选）
            render_test: 是否进行渲染测试
            render_sample_count: 渲染测试样本数量

        Returns:
            批量验证结果
        """
        # 获取模板列表
        templates = self.template_manager.list_templates(category=category, tags=tags)

        # 创建批量验证结果
        batch_result = TemplateBatchValidationResult()

        # 限制渲染测试数量
        templates_to_render = []
        if render_test and render_sample_count > 0 and render_sample_count < len(templates):
            import random

            templates_to_render = [t["id"] for t in random.sample(templates, render_sample_count)]

        # 验证每个模板
        import time

        start_time = time.time()

        for template in templates:
            template_id = template["id"]

            # 决定是否进行渲染测试
            do_render = render_test and (
                not templates_to_render or template_id in templates_to_render
            )

            # 验证模板
            result = self.validate_template(template_id=template_id, render_test=do_render)

            # 添加结果
            batch_result.add_result(result)

        # 记录验证时间
        batch_result.validation_time = time.time() - start_time

        return batch_result

    def create_validation_report(
        self, batch_result: TemplateBatchValidationResult, include_details: bool = False
    ) -> Dict[str, Any]:
        """
        创建验证报告

        Args:
            batch_result: 批量验证结果
            include_details: 是否包含详细信息

        Returns:
            验证报告
        """
        # 创建基本报告
        report = {"summary": batch_result.get_summary(), "templates": {}}

        # 添加每个模板的结果
        for template_id, result in batch_result.results.items():
            if include_details:
                report["templates"][template_id] = result.get_full_report()
            else:
                report["templates"][template_id] = result.get_summary()

        # 按问题类型分类
        issue_categories = {}
        for template_id, result in batch_result.results.items():
            if result.specific_issues:
                for category, issues in result.specific_issues.items():
                    if category not in issue_categories:
                        issue_categories[category] = {"errors": [], "warnings": []}

                    # 添加错误
                    for error in issues["errors"]:
                        issue_categories[category]["errors"].append(
                            {"template_id": template_id, "message": error}
                        )

                    # 添加警告
                    for warning in issues["warnings"]:
                        issue_categories[category]["warnings"].append(
                            {"template_id": template_id, "message": warning}
                        )

        report["issue_categories"] = issue_categories

        # 添加总体建议
        report["recommendations"] = self._generate_recommendations(batch_result)

        return report

    def _generate_recommendations(self, batch_result: TemplateBatchValidationResult) -> List[str]:
        """
        生成验证建议

        Args:
            batch_result: 批量验证结果

        Returns:
            建议列表
        """
        recommendations = []

        # 基本统计
        summary = batch_result.get_summary()
        invalid_count = summary["invalid_templates"]
        warning_count = len(summary["templates_with_warnings"])

        # 生成建议
        if invalid_count > 0:
            recommendations.append(f"修复 {invalid_count} 个无效模板中的错误")

        if warning_count > 0:
            recommendations.append(f"解决 {warning_count} 个模板中的警告")

        # 根据实际问题进行更具体的建议
        issue_categories = {}
        for result in batch_result.results.values():
            for category, issues in result.specific_issues.items():
                if category not in issue_categories:
                    issue_categories[category] = {"errors": 0, "warnings": 0}

                issue_categories[category]["errors"] += len(issues["errors"])
                issue_categories[category]["warnings"] += len(issues["warnings"])

        # 添加分类建议
        for category, counts in issue_categories.items():
            if counts["errors"] > 0:
                recommendations.append(f"修复 {counts['errors']} 个与'{category}'相关的错误")

            if counts["warnings"] > 0:
                recommendations.append(f"考虑解决 {counts['warnings']} 个与'{category}'相关的警告")

        return recommendations
