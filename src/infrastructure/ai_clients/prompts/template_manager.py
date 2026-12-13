"""
提示模板管理系统
--------------

管理和组织AI分析使用的提示模板，提供版本控制、模板选择和参数填充功能。
"""

import hashlib
import importlib.resources as pkg_resources
import json
import logging
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import yaml


# 配置日志
logger = logging.getLogger(__name__)


class TemplateManager:
    """
    提示模板管理器，用于管理各种AI分析任务的提示模板
    """

    def __init__(
        self,
        templates_dir: Optional[str] = None,
        custom_templates_dir: Optional[str] = None,
        use_versioning: bool = True,
        cache_templates: bool = True,
        default_model: str = "claude-3-opus-20240229",
    ):
        """
        初始化模板管理器

        Args:
            templates_dir: 内置模板目录
            custom_templates_dir: 自定义模板目录
            use_versioning: 是否使用版本控制
            cache_templates: 是否缓存模板
            default_model: 默认模型名称
        """
        # 设置模板目录
        self.templates_dir = templates_dir or str(Path(__file__).parent / "templates")
        self.custom_templates_dir = custom_templates_dir

        # 确保目录存在
        os.makedirs(self.templates_dir, exist_ok=True)
        if self.custom_templates_dir:
            os.makedirs(self.custom_templates_dir, exist_ok=True)

        # 其他设置
        self.use_versioning = use_versioning
        self.cache_templates = cache_templates
        self.default_model = default_model

        # 初始化模板缓存
        self.template_cache: Dict[str, Dict[str, Any]] = {}

        # 初始化模板元数据索引
        self.template_index: Dict[str, Dict[str, Any]] = {}

        # 版本控制索引
        self.version_index: Dict[str, Dict[str, Any]] = {}

        # 模型特定模板索引
        self.model_specific_templates: Dict[str, List[str]] = {}

        # 加载模板索引
        self._load_template_index()

    def _load_template_index(self) -> None:
        """加载模板索引"""
        # 清空当前索引
        self.template_index = {}
        self.version_index = {}
        self.model_specific_templates = {}

        # 加载内置模板索引
        self._scan_templates_directory(self.templates_dir, built_in=True)

        # 加载自定义模板索引
        if self.custom_templates_dir:
            self._scan_templates_directory(self.custom_templates_dir, built_in=False)

        logger.debug(f"已加载 {len(self.template_index)} 个模板")

    def _scan_templates_directory(self, directory: str, built_in: bool = False) -> None:
        """
        扫描目录加载模板索引

        Args:
            directory: 模板目录
            built_in: 是否内置模板
        """
        if not os.path.exists(directory):
            logger.warning(f"模板目录不存在: {directory}")
            return

        try:
            # 查找所有YAML和JSON文件
            template_files = []
            for root, _, files in os.walk(directory):
                for filename in files:
                    if filename.endswith((".yaml", ".yml", ".json")):
                        filepath = os.path.join(root, filename)
                        template_files.append(filepath)

            # 加载每个模板的元数据
            for filepath in template_files:
                try:
                    template_id, metadata = self._load_template_metadata(filepath, built_in)

                    if template_id:
                        # 添加到模板索引
                        self.template_index[template_id] = metadata

                        # 处理版本信息
                        if self.use_versioning:
                            base_id = metadata.get("base_id", template_id)
                            version = metadata.get("version", "1.0.0")

                            if base_id not in self.version_index:
                                self.version_index[base_id] = {}

                            self.version_index[base_id][version] = template_id

                        # 处理模型特定模板
                        models = metadata.get("models", [])
                        if models:
                            for model in models:
                                if model not in self.model_specific_templates:
                                    self.model_specific_templates[model] = []
                                self.model_specific_templates[model].append(template_id)

                except Exception as e:
                    logger.error(f"加载模板元数据失败 {filepath}: {e}")

        except Exception as e:
            logger.error(f"扫描模板目录失败 {directory}: {e}")

    def _load_template_metadata(
        self, filepath: str, built_in: bool = False
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        加载模板元数据

        Args:
            filepath: 模板文件路径
            built_in: 是否内置模板

        Returns:
            (模板ID, 元数据字典)
        """
        try:
            # 确定文件格式
            is_yaml = filepath.endswith((".yaml", ".yml"))

            # 读取文件
            with open(filepath, encoding="utf-8") as f:
                if is_yaml:
                    data = yaml.safe_load(f)
                else:
                    data = json.load(f)

            # 提取元数据
            if not isinstance(data, dict):
                logger.warning(f"模板格式无效 {filepath}: 不是字典")
                return None, {}

            # 创建元数据字典
            metadata = {
                "filepath": filepath,
                "built_in": built_in,
                "last_modified": os.path.getmtime(filepath),
                "format": "yaml" if is_yaml else "json",
            }

            # 提取核心字段
            fields = [
                "id",
                "name",
                "description",
                "version",
                "base_id",
                "category",
                "models",
                "tags",
                "author",
                "created_at",
            ]

            for field in fields:
                if field in data:
                    metadata[field] = data[field]

            # 确保必需字段存在
            if "id" not in metadata:
                # 如果没有ID，使用文件名作为ID
                template_id = os.path.splitext(os.path.basename(filepath))[0]
                metadata["id"] = template_id
            else:
                template_id = metadata["id"]

            # 设置默认值
            metadata.setdefault("name", template_id)
            metadata.setdefault("description", "")
            metadata.setdefault("version", "1.0.0")
            metadata.setdefault("category", "general")
            metadata.setdefault("tags", [])

            return template_id, metadata

        except Exception as e:
            logger.error(f"解析模板文件失败 {filepath}: {e}")
            return None, {}

    def _load_template_content(self, template_id: str) -> Optional[Dict[str, Any]]:
        """
        加载模板内容

        Args:
            template_id: 模板ID

        Returns:
            完整模板数据字典
        """
        # 检查缓存
        if self.cache_templates and template_id in self.template_cache:
            return self.template_cache[template_id]

        # 检查模板是否存在
        if template_id not in self.template_index:
            logger.warning(f"找不到模板: {template_id}")
            return None

        metadata = self.template_index[template_id]
        filepath = metadata.get("filepath")

        if not filepath or not os.path.exists(filepath):
            logger.warning(f"模板文件不存在: {filepath}")
            return None

        try:
            # 读取文件
            is_yaml = metadata.get("format") == "yaml"

            with open(filepath, encoding="utf-8") as f:
                if is_yaml:
                    template_data = yaml.safe_load(f)
                else:
                    template_data = json.load(f)

            # 验证基本结构
            if not isinstance(template_data, dict):
                logger.warning(f"模板格式无效: {filepath}")
                return None

            # 确保包含提示模板文本
            if "template" not in template_data:
                logger.warning(f"模板缺少'template'字段: {filepath}")
                return None

            # 添加到缓存
            if self.cache_templates:
                self.template_cache[template_id] = template_data

            return template_data

        except Exception as e:
            logger.error(f"加载模板内容失败 {filepath}: {e}")
            return None

    def get_template(self, template_id: str) -> Optional[Dict[str, Any]]:
        """
        获取模板数据

        Args:
            template_id: 模板ID

        Returns:
            模板数据字典
        """
        return self._load_template_content(template_id)

    def get_latest_version(self, base_id: str) -> Optional[str]:
        """
        获取模板的最新版本ID

        Args:
            base_id: 基础模板ID

        Returns:
            最新版本的模板ID
        """
        if not self.use_versioning or base_id not in self.version_index:
            return base_id

        versions = self.version_index[base_id]
        if not versions:
            return base_id

        # 按版本号排序（简单的字典序）
        latest_version = sorted(versions.keys())[-1]
        return versions[latest_version]

    def get_template_for_model(self, template_id: str, model_name: str) -> Optional[str]:
        """
        获取适合特定模型的模板ID

        Args:
            template_id: 请求的模板ID
            model_name: 模型名称

        Returns:
            最适合的模板ID
        """
        # 检查是否有专门为此模型设计的版本
        if model_name in self.model_specific_templates:
            model_templates = self.model_specific_templates[model_name]

            # 检查基础ID匹配
            for specific_id in model_templates:
                metadata = self.template_index.get(specific_id, {})
                if metadata.get("base_id") == template_id:
                    return specific_id

                # 检查直接ID匹配
                if specific_id == template_id:
                    return specific_id

        # 找不到模型特定版本，返回最新的常规版本
        if self.use_versioning:
            return self.get_latest_version(template_id)

        return template_id

    def render_template(
        self, template_id: str, params: Dict[str, Any], model: Optional[str] = None
    ) -> Optional[str]:
        """
        渲染提示模板

        Args:
            template_id: 模板ID
            params: 参数字典
            model: 模型名称（可选）

        Returns:
            渲染后的提示文本
        """
        # 使用模型特定版本（如果有）
        model_name = model or self.default_model
        actual_template_id = self.get_template_for_model(template_id, model_name)

        # 加载模板
        template_data = self.get_template(actual_template_id)
        if not template_data:
            logger.error(f"无法加载模板: {actual_template_id}")
            return None

        # 获取模板文本
        template_text = template_data.get("template", "")
        if not template_text:
            logger.warning(f"模板文本为空: {actual_template_id}")
            return ""

        # 处理参数验证
        required_params = template_data.get("required_params", [])
        for param in required_params:
            if param not in params:
                logger.warning(f"缺少必需参数 '{param}' 用于模板: {actual_template_id}")
                return None

        # 执行变量替换
        try:
            # 简单替换 {{variable}}
            pattern = r"{{(.*?)}}"

            def replace_var(match: Any) -> Any:
                var_name = match.group(1).strip()

                # 检查是否有过滤器，例如 {{variable|filter}}
                if "|" in var_name:
                    var_parts = var_name.split("|", 1)
                    var_name = var_parts[0].strip()
                    filter_name = var_parts[1].strip()

                    # 获取变量值
                    value = params.get(var_name, match.group(0))

                    # 应用过滤器
                    if filter_name == "upper":
                        return str(value).upper()
                    if filter_name == "lower":
                        return str(value).lower()
                    if filter_name == "title":
                        return str(value).title()
                    if filter_name == "json":
                        if isinstance(value, (dict, list)):
                            return json.dumps(value, ensure_ascii=False, indent=2)
                        return str(value)
                    # 未知过滤器
                    logger.warning(f"未知过滤器: {filter_name}")
                    return str(value)

                # 无过滤器的简单替换
                return str(params.get(var_name, match.group(0)))

            result = re.sub(pattern, replace_var, template_text)

            # 处理条件块 {% if condition %} ... {% endif %}
            pattern = r"{%\s*if\s+([^%}]+)\s*%}(.*?)(?:{%\s*else\s*%}(.*?))?{%\s*endif\s*%}"

            def replace_condition(match: Any) -> Any:
                condition = match.group(1).strip()
                if_block = match.group(2)
                else_block = match.group(3) or ""

                # 简单条件求值
                # 支持 var, not var, var == value, var != value 等
                negate = False
                if condition.startswith("not "):
                    negate = True
                    condition = condition[4:].strip()

                if "==" in condition:
                    var_name, value = [p.strip() for p in condition.split("==", 1)]
                    # 去除字符串值的引号
                    if value.startswith('"') and value.endswith('"'):
                        value = value[1:-1]
                    elif value.startswith("'") and value.endswith("'"):
                        value = value[1:-1]

                    # 比较
                    result = str(params.get(var_name, "")) == value
                    return (
                        else_block
                        if (result and negate) or (not result and not negate)
                        else if_block
                    )

                if "!=" in condition:
                    var_name, value = [p.strip() for p in condition.split("!=", 1)]
                    # 去除字符串值的引号
                    if value.startswith('"') and value.endswith('"'):
                        value = value[1:-1]
                    elif value.startswith("'") and value.endswith("'"):
                        value = value[1:-1]

                    # 比较
                    result = str(params.get(var_name, "")) != value
                    return (
                        if_block
                        if (result and not negate) or (not result and negate)
                        else else_block
                    )

                # 简单的变量存在性检查
                var_exists = condition in params and params[condition]
                return (
                    if_block
                    if (var_exists and not negate) or (not var_exists and negate)
                    else else_block
                )

            # 使用正则表达式的DOTALL模式使.匹配包括换行符
            result = re.sub(pattern, replace_condition, result, flags=re.DOTALL)

            # 处理循环块 {% for item in items %} ... {% endfor %}
            pattern = r"{%\s*for\s+(\w+)\s+in\s+(\w+)\s*%}(.*?){%\s*endfor\s*%}"

            def replace_loop(match: Any) -> str:
                item_var = match.group(1)
                items_var = match.group(2)
                loop_block = match.group(3)

                items = params.get(items_var, [])
                if not isinstance(items, (list, tuple)):
                    return ""

                result = []
                for item in items:
                    # 为循环创建一个新的参数上下文
                    loop_params = params.copy()
                    loop_params[item_var] = item

                    # 替换循环块中的变量
                    item_result = loop_block
                    item_pattern = r"{{(.*?)}}"

                    def replace_item_var(
                        m: Any, _item: Any = item, _loop_params: Any = loop_params
                    ) -> Any:
                        var_name = m.group(1).strip()

                        # 检查是否有过滤器
                        if "|" in var_name:
                            var_parts = var_name.split("|", 1)
                            var_name = var_parts[0].strip()
                            filter_name = var_parts[1].strip()

                            # 获取变量值
                            if var_name == item_var:
                                value = _item
                            else:
                                value = _loop_params.get(var_name, m.group(0))

                            # 应用过滤器
                            if filter_name == "upper":
                                return str(value).upper()
                            if filter_name == "lower":
                                return str(value).lower()
                            if filter_name == "title":
                                return str(value).title()
                            if filter_name == "json":
                                if isinstance(value, (dict, list)):
                                    return json.dumps(value, ensure_ascii=False, indent=2)
                                return str(value)
                            return str(value)

                        # 无过滤器
                        if var_name == item_var:
                            return str(_item)
                        return str(_loop_params.get(var_name, m.group(0)))

                    item_result = re.sub(item_pattern, replace_item_var, item_result)
                    result.append(item_result)

                return "".join(result)

            # 使用正则表达式的DOTALL模式
            result = re.sub(pattern, replace_loop, result, flags=re.DOTALL)

            # 最后清理模板注释
            result = re.sub(r"{#.*?#}", "", result)

            return result

        except Exception as e:
            logger.error(f"渲染模板失败 {actual_template_id}: {e}")
            return None

    def create_template(
        self, template_data: Dict[str, Any], target_dir: Optional[str] = None
    ) -> Optional[str]:
        """
        创建新模板

        Args:
            template_data: 模板数据字典
            target_dir: 目标目录（默认使用自定义模板目录）

        Returns:
            新模板的ID
        """
        # 检查必需字段
        required_fields = ["id", "name", "template"]
        for field in required_fields:
            if field not in template_data:
                logger.error(f"创建模板失败: 缺少必需字段 '{field}'")
                return None

        # 设置缺失字段的默认值
        template_data.setdefault("description", "")
        template_data.setdefault("version", "1.0.0")
        template_data.setdefault("category", "custom")
        template_data.setdefault("tags", [])
        template_data.setdefault("created_at", datetime.now().isoformat())

        # 确定目标目录
        if target_dir:
            save_dir = target_dir
        elif self.custom_templates_dir:
            save_dir = self.custom_templates_dir
        else:
            logger.error("创建模板失败: 未指定目标目录")
            return None

        # 确保目录存在
        os.makedirs(save_dir, exist_ok=True)

        # 创建文件名和路径
        template_id = template_data["id"]
        filename = f"{template_id}.yaml"
        filepath = os.path.join(save_dir, filename)

        # 检查是否已存在
        if os.path.exists(filepath):
            logger.warning(f"模板已存在: {filepath}")
            return None

        # 保存模板
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                yaml.dump(template_data, f, allow_unicode=True, sort_keys=False)

            # 更新索引
            self._load_template_index()

            logger.info(f"创建模板成功: {template_id}")
            return template_id

        except Exception as e:
            logger.error(f"保存模板失败: {e}")
            return None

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
        # 检查模板是否存在
        if template_id not in self.template_index:
            logger.warning(f"找不到模板: {template_id}")
            return None

        # 加载当前模板
        current_template = self.get_template(template_id)
        if not current_template:
            logger.error(f"加载模板失败: {template_id}")
            return None

        # 获取元数据
        metadata = self.template_index[template_id]
        filepath = metadata.get("filepath")

        if not filepath or not os.path.exists(filepath):
            logger.warning(f"模板文件不存在: {filepath}")
            return None

        # 决定是更新还是创建新版本
        if create_new_version and self.use_versioning:
            # 创建新版本
            new_template = current_template.copy()

            # 应用更新
            for key, value in updates.items():
                new_template[key] = value

            # 设置版本关系
            base_id = new_template.get("base_id", template_id)
            new_template["base_id"] = base_id

            # 增加版本号
            current_version = new_template.get("version", "1.0.0")
            parts = current_version.split(".")
            if len(parts) >= 3:
                # 增加补丁号
                parts[-1] = str(int(parts[-1]) + 1)
                new_version = ".".join(parts)
            else:
                # 添加补丁号
                new_version = current_version + ".1"

            new_template["version"] = new_version

            # 生成新ID
            new_id = f"{base_id}_v{new_version.replace('.', '_')}"
            new_template["id"] = new_id

            # 创建新模板
            return self.create_template(new_template)

        # 更新现有模板
        try:
            # 应用更新
            for key, value in updates.items():
                current_template[key] = value

            # 保存更新后的模板
            with open(filepath, "w", encoding="utf-8") as f:
                if filepath.endswith((".yaml", ".yml")):
                    yaml.dump(current_template, f, allow_unicode=True, sort_keys=False)
                else:
                    json.dump(current_template, f, ensure_ascii=False, indent=2)

            # 更新缓存和索引
            if self.cache_templates and template_id in self.template_cache:
                self.template_cache[template_id] = current_template

            # 重新加载索引
            self._load_template_index()

            logger.info(f"更新模板成功: {template_id}")
            return template_id

        except Exception as e:
            logger.error(f"更新模板失败: {e}")
            return None

    def delete_template(self, template_id: str) -> bool:
        """
        删除模板

        Args:
            template_id: 模板ID

        Returns:
            是否成功
        """
        # 检查模板是否存在
        if template_id not in self.template_index:
            logger.warning(f"找不到模板: {template_id}")
            return False

        # 获取元数据
        metadata = self.template_index[template_id]
        filepath = metadata.get("filepath")

        # 内置模板不能删除
        if metadata.get("built_in", False):
            logger.warning(f"内置模板不能删除: {template_id}")
            return False

        if not filepath or not os.path.exists(filepath):
            logger.warning(f"模板文件不存在: {filepath}")
            return False

        # 删除文件
        try:
            os.remove(filepath)

            # 更新缓存和索引
            if self.cache_templates and template_id in self.template_cache:
                del self.template_cache[template_id]

            # 从索引中删除
            if template_id in self.template_index:
                del self.template_index[template_id]

            # 更新版本索引
            if self.use_versioning:
                for base_id, versions in self.version_index.items():
                    for version, tid in list(versions.items()):
                        if tid == template_id:
                            del versions[version]

            # 更新模型特定模板索引
            for model, templates in self.model_specific_templates.items():
                if template_id in templates:
                    templates.remove(template_id)

            logger.info(f"删除模板成功: {template_id}")
            return True

        except Exception as e:
            logger.error(f"删除模板失败: {e}")
            return False

    def list_templates(
        self,
        category: Optional[str] = None,
        tags: Optional[List[str]] = None,
        model: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        列出可用的模板

        Args:
            category: 按类别过滤
            tags: 按标签过滤
            model: 按模型过滤

        Returns:
            模板元数据列表
        """
        results = []

        for template_id, metadata in self.template_index.items():
            # 按类别过滤
            if category and metadata.get("category") != category:
                continue

            # 按标签过滤
            if tags:
                template_tags = set(metadata.get("tags", []))
                if not all(tag in template_tags for tag in tags):
                    continue

            # 按模型过滤
            if model:
                template_models = metadata.get("models", [])
                if template_models and model not in template_models:
                    continue

            # 添加到结果
            results.append(metadata.copy())

        return results

    def search_templates(self, query: str) -> List[Dict[str, Any]]:
        """
        搜索模板

        Args:
            query: 搜索查询

        Returns:
            匹配的模板元数据列表
        """
        query = query.lower()
        results = []

        for template_id, metadata in self.template_index.items():
            # 检查ID
            if query in template_id.lower():
                results.append(metadata.copy())
                continue

            # 检查名称
            name = metadata.get("name", "").lower()
            if query in name:
                results.append(metadata.copy())
                continue

            # 检查描述
            description = metadata.get("description", "").lower()
            if query in description:
                results.append(metadata.copy())
                continue

            # 检查标签
            tags = metadata.get("tags", [])
            if any(query in tag.lower() for tag in tags):
                results.append(metadata.copy())
                continue

        return results

    def export_template(self, template_id: str, filepath: str) -> bool:
        """
        导出模板到文件

        Args:
            template_id: 模板ID
            filepath: 导出文件路径

        Returns:
            是否成功
        """
        # 加载模板
        template_data = self.get_template(template_id)
        if not template_data:
            logger.error(f"导出模板失败: 找不到模板 {template_id}")
            return False

        # 确定文件格式
        is_yaml = filepath.endswith((".yaml", ".yml"))

        # 导出文件
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                if is_yaml:
                    yaml.dump(template_data, f, allow_unicode=True, sort_keys=False)
                else:
                    json.dump(template_data, f, ensure_ascii=False, indent=2)

            logger.info(f"导出模板成功: {template_id} -> {filepath}")
            return True

        except Exception as e:
            logger.error(f"导出模板失败: {e}")
            return False

    def import_template(self, filepath: str, overwrite: bool = False) -> Optional[str]:
        """
        从文件导入模板

        Args:
            filepath: 导入文件路径
            overwrite: 是否覆盖现有模板

        Returns:
            导入的模板ID
        """
        # 检查文件是否存在
        if not os.path.exists(filepath):
            logger.error(f"导入模板失败: 文件不存在 {filepath}")
            return None

        # 读取文件
        try:
            is_yaml = filepath.endswith((".yaml", ".yml"))

            with open(filepath, encoding="utf-8") as f:
                if is_yaml:
                    template_data = yaml.safe_load(f)
                else:
                    template_data = json.load(f)

            # 验证基本结构
            if not isinstance(template_data, dict):
                logger.error(f"导入模板失败: 无效的模板格式 {filepath}")
                return None

            # 检查必需字段
            required_fields = ["id", "name", "template"]
            missing_fields = [field for field in required_fields if field not in template_data]

            if missing_fields:
                logger.error(f"导入模板失败: 缺少必需字段 {', '.join(missing_fields)}")
                return None

            template_id = template_data["id"]

            # 检查是否已存在
            if template_id in self.template_index and not overwrite:
                logger.warning(f"导入模板失败: 模板已存在 {template_id}")
                return None

            # 导入模板
            if overwrite and template_id in self.template_index:
                # 更新现有模板
                result = self.update_template(template_id, template_data)
            else:
                # 创建新模板
                result = self.create_template(template_data)

            return result

        except Exception as e:
            logger.error(f"导入模板失败: {e}")
            return None

    def validate_template(self, template_data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        验证模板数据

        Args:
            template_data: 模板数据字典

        Returns:
            (是否有效, 错误消息列表)
        """
        errors = []

        # 检查必需字段
        required_fields = ["id", "name", "template"]
        for field in required_fields:
            if field not in template_data:
                errors.append(f"缺少必需字段: '{field}'")

        # 验证ID格式
        if "id" in template_data:
            template_id = template_data["id"]
            if not re.match(r"^[a-zA-Z0-9_-]+$", template_id):
                errors.append(
                    f"无效的模板ID: '{template_id}'，ID只能包含字母、数字、下划线和连字符"
                )

        # 验证模板文本
        if "template" in template_data:
            template_text = template_data["template"]
            if not isinstance(template_text, str) or not template_text.strip():
                errors.append("模板文本不能为空")
            else:
                # 检查变量语法
                var_pattern = r"{{(.*?)}}"
                for match in re.finditer(var_pattern, template_text):
                    var_expr = match.group(1).strip()

                    # 检查过滤器语法
                    if "|" in var_expr:
                        var_parts = var_expr.split("|", 1)
                        var_name = var_parts[0].strip()
                        filter_name = var_parts[1].strip()

                        # 验证过滤器名称
                        valid_filters = ["upper", "lower", "title", "json"]
                        if filter_name not in valid_filters:
                            errors.append(f"未知的过滤器: '{filter_name}'")

                # 检查条件语法
                condition_pattern = r"{%\s*if\s+([^%}]+)\s*%}"
                for match in re.finditer(condition_pattern, template_text):
                    condition = match.group(1).strip()

                    # 简单语法检查
                    if "and" in condition or "or" in condition:
                        errors.append(f"不支持复合条件: '{condition}'")

                # 检查循环语法
                loop_pattern = r"{%\s*for\s+(\w+)\s+in\s+(\w+)\s*%}"
                for match in re.finditer(loop_pattern, template_text):
                    item_var = match.group(1)
                    items_var = match.group(2)

                    if item_var == items_var:
                        errors.append(f"循环变量不能与集合变量相同: '{item_var}'")

        # 验证版本格式
        if "version" in template_data:
            version = template_data["version"]
            if not re.match(r"^\d+(\.\d+)*$", version):
                errors.append(f"无效的版本号格式: '{version}'")

        # 验证模型名称
        if "models" in template_data:
            models = template_data["models"]
            if not isinstance(models, list):
                errors.append("'models'字段必须是列表")

        # 验证标签
        if "tags" in template_data:
            tags = template_data["tags"]
            if not isinstance(tags, list):
                errors.append("'tags'字段必须是列表")

        # 验证类别
        if "category" in template_data:
            category = template_data["category"]
            valid_categories = ["general", "analysis", "security", "debug", "api", "custom"]
            if category not in valid_categories:
                errors.append(f"无效的类别: '{category}'")

        return len(errors) == 0, errors

    def get_required_params(self, template_id: str) -> List[str]:
        """
        获取模板所需的参数列表

        Args:
            template_id: 模板ID

        Returns:
            参数名称列表
        """
        # 加载模板
        template_data = self.get_template(template_id)
        if not template_data:
            logger.warning(f"无法加载模板: {template_id}")
            return []

        # 获取显式声明的必需参数
        required_params = template_data.get("required_params", [])

        # 分析模板文本中的变量引用
        template_text = template_data.get("template", "")

        # 查找所有变量引用 {{variable}}
        var_pattern = r"{{(.*?)}}"
        for match in re.finditer(var_pattern, template_text):
            var_expr = match.group(1).strip()

            # 处理过滤器
            if "|" in var_expr:
                var_name = var_expr.split("|", 1)[0].strip()
            else:
                var_name = var_expr

            # 添加到参数列表（如果不是内部控制变量）
            if var_name and not var_name.startswith("_") and var_name not in required_params:
                required_params.append(var_name)

        # 查找条件语句中的变量
        condition_pattern = r"{%\s*if\s+([^%}]+)\s*%}"
        for match in re.finditer(condition_pattern, template_text):
            condition = match.group(1).strip()

            # 处理否定条件
            if condition.startswith("not "):
                condition = condition[4:].strip()

            # 提取变量名
            if "==" in condition:
                var_name = condition.split("==", 1)[0].strip()
            elif "!=" in condition:
                var_name = condition.split("!=", 1)[0].strip()
            else:
                var_name = condition

            # 添加到参数列表
            if var_name and not var_name.startswith("_") and var_name not in required_params:
                required_params.append(var_name)

        # 查找循环语句中的集合变量
        loop_pattern = r"{%\s*for\s+\w+\s+in\s+(\w+)\s*%}"
        for match in re.finditer(loop_pattern, template_text):
            items_var = match.group(1)

            # 添加到参数列表
            if items_var and not items_var.startswith("_") and items_var not in required_params:
                required_params.append(items_var)

        return required_params

    def refresh(self) -> None:
        """
        刷新模板索引和缓存
        """
        # 清空缓存
        self.template_cache.clear()

        # 重新加载索引
        self._load_template_index()

        logger.info(f"已刷新模板索引，加载了 {len(self.template_index)} 个模板")

    def get_template_categories(self) -> List[str]:
        """
        获取所有可用的模板类别

        Returns:
            类别列表
        """
        categories = set()

        for metadata in self.template_index.values():
            category = metadata.get("category")
            if category:
                categories.add(category)

        return sorted(list(categories))

    def get_template_tags(self) -> List[str]:
        """
        获取所有可用的模板标签

        Returns:
            标签列表
        """
        tags = set()

        for metadata in self.template_index.values():
            template_tags = metadata.get("tags", [])
            for tag in template_tags:
                tags.add(tag)

        return sorted(list(tags))
