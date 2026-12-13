"""
Prompt Template Manager
---------------------

管理AI提示词模板的加载、存储和检索。
"""

import json
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union

import yaml


# 配置日志
logger = logging.getLogger(__name__)


class PromptCategory(Enum):
    """提示词模板类别"""

    BINARY_ANALYSIS = "binary_analysis"
    """二进制分析相关提示词"""

    VULNERABILITY_DETECTION = "vulnerability_detection"
    """漏洞检测相关提示词"""

    CODE_GENERATION = "code_generation"
    """代码生成相关提示词"""

    REPORT_GENERATION = "report_generation"
    """报告生成相关提示词"""

    KNOWLEDGE_EXTRACTION = "knowledge_extraction"
    """知识提取相关提示词"""

    GENERAL = "general"
    """通用提示词"""


@dataclass
class PromptTemplate:
    """提示词模板"""

    id: str
    """模板唯一标识符"""

    name: str
    """模板名称"""

    description: str
    """模板描述"""

    template: str
    """模板内容，使用 {{变量名}} 格式的占位符"""

    category: PromptCategory
    """模板类别"""

    variables: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    """模板变量定义，键为变量名，值为变量配置"""

    examples: List[Dict[str, Any]] = field(default_factory=list)
    """使用示例"""

    models: List[str] = field(default_factory=list)
    """适用的模型列表"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """额外元数据"""

    version: str = "1.0"
    """模板版本"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """创建时间"""

    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """更新时间"""

    @classmethod
    def create(
        cls,
        id: str,
        name: str,
        description: str,
        template: str,
        category: Union[PromptCategory, str],
        variables: Optional[Dict[str, Dict[str, Any]]] = None,
        examples: Optional[List[Dict[str, Any]]] = None,
        models: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        version: str = "1.0",
    ) -> "PromptTemplate":
        """
        创建新的提示词模板

        Args:
            id: 模板ID
            name: 模板名称
            description: 模板描述
            template: 模板内容
            category: 模板类别
            variables: 模板变量定义
            examples: 使用示例
            models: 适用模型
            metadata: 元数据
            version: 版本

        Returns:
            新的提示词模板
        """
        # 处理类别
        if isinstance(category, str):
            try:
                category = PromptCategory(category)
            except ValueError:
                category = PromptCategory.GENERAL

        # 创建当前时间
        now = datetime.now().isoformat()

        return cls(
            id=id,
            name=name,
            description=description,
            template=template,
            category=category,
            variables=variables or {},
            examples=examples or [],
            models=models or [],
            metadata=metadata or {},
            version=version,
            created_at=now,
            updated_at=now,
        )

    def to_dict(self) -> Dict[str, Any]:
        """将模板转换为字典"""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "template": self.template,
            "category": self.category.value,
            "variables": self.variables,
            "examples": self.examples,
            "models": self.models,
            "metadata": self.metadata,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PromptTemplate":
        """从字典创建模板"""
        # 处理类别
        category_value = data.get("category", "general")
        try:
            category = PromptCategory(category_value)
        except ValueError:
            category = PromptCategory.GENERAL

        return cls(
            id=data["id"],
            name=data["name"],
            description=data["description"],
            template=data["template"],
            category=category,
            variables=data.get("variables", {}),
            examples=data.get("examples", []),
            models=data.get("models", []),
            metadata=data.get("metadata", {}),
            version=data.get("version", "1.0"),
            created_at=data.get("created_at", datetime.now().isoformat()),
            updated_at=data.get("updated_at", datetime.now().isoformat()),
        )

    def extract_variables(self) -> List[str]:
        """
        提取模板中的所有变量

        Returns:
            变量名列表
        """
        # 使用正则表达式提取 {{变量名}} 格式的变量
        pattern = r"\{\{\s*([^}]+?)\s*\}\}"
        matches = re.findall(pattern, self.template)

        return matches


class PromptManager:
    """提示词模板管理器"""

    def __init__(self, templates_dir: Optional[str] = None, preload: bool = True) -> None:
        """
        初始化提示词模板管理器

        Args:
            templates_dir: 模板存储目录
            preload: 是否在初始化时预加载模板
        """
        self.templates_dir = templates_dir

        # 模板存储
        self.templates: Dict[str, PromptTemplate] = {}

        # 预加载模板
        if preload and templates_dir:
            self.load_templates()

        # 如果未加载任何模板，加载内置模板
        if not self.templates:
            self._load_builtin_templates()

    def load_templates(self) -> int:
        """
        从目录加载模板

        Returns:
            加载的模板数量
        """
        if not self.templates_dir or not os.path.exists(self.templates_dir):
            logger.warning(f"模板目录不存在: {self.templates_dir}")
            return 0

        count = 0

        # 加载JSON模板
        json_files = self._find_files(self.templates_dir, ".json")
        for file_path in json_files:
            try:
                with open(file_path, encoding="utf-8") as f:
                    data = json.load(f)

                if isinstance(data, list):
                    # 多个模板
                    for template_data in data:
                        template = PromptTemplate.from_dict(template_data)
                        self.templates[template.id] = template
                        count += 1
                else:
                    # 单个模板
                    template = PromptTemplate.from_dict(data)
                    self.templates[template.id] = template
                    count += 1

            except Exception as e:
                logger.error(f"加载模板失败: {file_path}: {e}")

        # 加载YAML模板
        yaml_files = self._find_files(self.templates_dir, ".yaml") + self._find_files(
            self.templates_dir, ".yml"
        )
        for file_path in yaml_files:
            try:
                with open(file_path, encoding="utf-8") as f:
                    data = yaml.safe_load(f)

                if isinstance(data, list):
                    # 多个模板
                    for template_data in data:
                        template = PromptTemplate.from_dict(template_data)
                        self.templates[template.id] = template
                        count += 1
                else:
                    # 单个模板
                    template = PromptTemplate.from_dict(data)
                    self.templates[template.id] = template
                    count += 1

            except Exception as e:
                logger.error(f"加载模板失败: {file_path}: {e}")

        logger.info(f"已加载 {count} 个提示词模板")
        return count

    def _find_files(self, directory: str, extension: str) -> List[str]:
        """
        查找指定扩展名的文件

        Args:
            directory: 目录
            extension: 文件扩展名

        Returns:
            文件路径列表
        """
        result = []

        for root, _, files in os.walk(directory):
            for file in files:
                if file.endswith(extension):
                    result.append(os.path.join(root, file))

        return result

    def _load_builtin_templates(self) -> None:
        """加载内置模板"""
        # 二进制分析模板
        binary_analysis = PromptTemplate.create(
            id="binary_analysis_basic",
            name="基础二进制分析",
            description="分析二进制文件的基本结构和功能",
            template="""
分析以下二进制文件，提供关键信息和见解：

文件类型: {{file_type}}
文件名: {{file_name}}
文件大小: {{file_size}}

{{additional_context}}

请提供以下信息：
1. 文件基本结构分析
2. 主要功能识别
3. 潜在的安全问题或漏洞
4. 使用的库或依赖
5. 其他重要发现

分析结果应格式清晰，并按重要性排序。
""",
            category=PromptCategory.BINARY_ANALYSIS,
            variables={
                "file_type": {"description": "文件类型，如ELF、PE等", "required": True},
                "file_name": {"description": "文件名", "required": True},
                "file_size": {"description": "文件大小", "required": True},
                "additional_context": {"description": "额外的上下文信息", "required": False},
            },
            models=["gpt-4", "claude-3-opus", "llama3"],
        )

        # 漏洞检测模板
        vulnerability_detection = PromptTemplate.create(
            id="vulnerability_detection_standard",
            name="标准漏洞检测",
            description="检测代码或二进制文件中的常见漏洞",
            template="""
分析以下{{analysis_target_type}}，检测潜在的漏洞并提供详细报告：

{{analysis_target}}

{{context}}

请提供以下信息：
1. 发现的漏洞列表（按严重性排序）
2. 每个漏洞的详细说明：
   - 漏洞类型
   - CVSS评分（估计）
   - 漏洞代码位置
   - 漏洞成因分析
   - 利用条件
   - 潜在影响
3. 修复建议
4. 安全最佳实践建议

输出应采用结构化格式，并包含足够的技术细节供专业人员理解。
""",
            category=PromptCategory.VULNERABILITY_DETECTION,
            variables={
                "analysis_target_type": {
                    "description": "分析目标类型，如'代码'、'二进制文件'等",
                    "required": True,
                },
                "analysis_target": {"description": "待分析的内容", "required": True},
                "context": {"description": "额外的上下文信息", "required": False},
            },
            models=["gpt-4", "claude-3-opus"],
        )

        # 报告生成模板
        report_generation = PromptTemplate.create(
            id="security_report_comprehensive",
            name="综合安全分析报告",
            description="生成全面的安全分析报告",
            template="""
# 安全分析报告：{{target_name}}

## 执行摘要
{{summary}}

## 分析目标
- 名称：{{target_name}}
- 类型：{{target_type}}
- 版本/哈希：{{target_version}}
- 分析日期：{{analysis_date}}

## 分析方法
{{analysis_method}}

## 详细发现
{{findings}}

## 风险评估
{{risk_assessment}}

## 建议措施
{{recommendations}}

## 附录
{{appendix}}

---
报告生成日期：{{generation_date}}
分析工具：Innora-Sentinel
""",
            category=PromptCategory.REPORT_GENERATION,
            variables={
                "target_name": {"description": "分析目标名称", "required": True},
                "target_type": {"description": "分析目标类型", "required": True},
                "target_version": {"description": "目标版本或哈希", "required": True},
                "analysis_date": {"description": "分析日期", "required": True},
                "summary": {"description": "执行摘要", "required": True},
                "analysis_method": {"description": "分析方法描述", "required": True},
                "findings": {"description": "详细发现", "required": True},
                "risk_assessment": {"description": "风险评估", "required": True},
                "recommendations": {"description": "建议措施", "required": True},
                "appendix": {"description": "附录信息", "required": False},
                "generation_date": {"description": "报告生成日期", "required": True},
            },
            models=["gpt-4", "claude-3-opus", "claude-3-sonnet"],
        )

        # 知识提取模板
        knowledge_extraction = PromptTemplate.create(
            id="binary_knowledge_extraction",
            name="二进制知识提取",
            description="从二进制分析结果中提取结构化知识",
            template="""
从以下二进制分析结果中提取结构化知识：

{{analysis_result}}

请提取以下类别的知识并格式化为JSON：

1. 二进制特征
2. 功能模块
3. 安全相关组件
4. 算法识别
5. 依赖关系
6. 漏洞模式
7. 防护机制

对于每个类别，提取：
- 名称/标识符
- 描述
- 特征/属性
- 相关的其他知识项
- 置信度（0.0-1.0）

输出应为有效的JSON格式，每个类别使用数组表示多个知识项。
""",
            category=PromptCategory.KNOWLEDGE_EXTRACTION,
            variables={"analysis_result": {"description": "二进制分析结果", "required": True}},
            models=["gpt-4", "claude-3-opus"],
        )

        # 添加到模板集合
        self.templates[binary_analysis.id] = binary_analysis
        self.templates[vulnerability_detection.id] = vulnerability_detection
        self.templates[report_generation.id] = report_generation
        self.templates[knowledge_extraction.id] = knowledge_extraction

        logger.info("已加载4个内置提示词模板")

    def save_templates(self, output_format: str = "json") -> bool:
        """
        保存模板到目录

        Args:
            output_format: 输出格式，"json"或"yaml"

        Returns:
            是否保存成功
        """
        if not self.templates_dir:
            logger.warning("未指定模板目录，无法保存模板")
            return False

        # 创建目录
        os.makedirs(self.templates_dir, exist_ok=True)

        try:
            # 按类别分组模板
            templates_by_category = {}
            for template in self.templates.values():
                category = template.category.value
                if category not in templates_by_category:
                    templates_by_category[category] = []
                templates_by_category[category].append(template.to_dict())

            # 保存每个类别的模板
            for category, templates in templates_by_category.items():
                # 构建文件路径
                file_name = f"templates_{category}"
                file_path = os.path.join(self.templates_dir, f"{file_name}.{output_format}")

                # 保存模板
                if output_format == "json":
                    with open(file_path, "w", encoding="utf-8") as f:
                        json.dump(templates, f, ensure_ascii=False, indent=2)
                else:
                    with open(file_path, "w", encoding="utf-8") as f:
                        yaml.dump(templates, f, sort_keys=False, indent=2)

            logger.info(f"已保存 {len(self.templates)} 个模板到 {self.templates_dir}")
            return True

        except Exception as e:
            logger.error(f"保存模板失败: {e}")
            return False

    def get_template(self, template_id: str) -> Optional[PromptTemplate]:
        """
        获取指定ID的模板

        Args:
            template_id: 模板ID

        Returns:
            提示词模板，如果不存在则返回None
        """
        return self.templates.get(template_id)

    def find_templates(
        self,
        category: Optional[PromptCategory] = None,
        model: Optional[str] = None,
        search_text: Optional[str] = None,
    ) -> List[PromptTemplate]:
        """
        查找符合条件的模板

        Args:
            category: 模板类别
            model: 模型名称
            search_text: 搜索文本

        Returns:
            符合条件的模板列表
        """
        results = []

        for template in self.templates.values():
            # 类别过滤
            if category and template.category != category:
                continue

            # 模型过滤
            if model and model not in template.models:
                continue

            # 文本搜索
            if search_text:
                search_lower = search_text.lower()
                if (
                    search_lower not in template.name.lower()
                    and search_lower not in template.description.lower()
                    and search_lower not in template.template.lower()
                ):
                    continue

            results.append(template)

        return results

    def add_template(self, template: PromptTemplate) -> bool:
        """
        添加新模板

        Args:
            template: 提示词模板

        Returns:
            是否添加成功
        """
        if template.id in self.templates:
            logger.warning(f"模板ID已存在: {template.id}")
            return False

        self.templates[template.id] = template
        logger.info(f"已添加模板: {template.name} (ID: {template.id})")
        return True

    def update_template(self, template: PromptTemplate) -> bool:
        """
        更新现有模板

        Args:
            template: 提示词模板

        Returns:
            是否更新成功
        """
        if template.id not in self.templates:
            logger.warning(f"模板ID不存在: {template.id}")
            return False

        # 更新更新时间
        template.updated_at = datetime.now().isoformat()

        self.templates[template.id] = template
        logger.info(f"已更新模板: {template.name} (ID: {template.id})")
        return True

    def delete_template(self, template_id: str) -> bool:
        """
        删除模板

        Args:
            template_id: 模板ID

        Returns:
            是否删除成功
        """
        if template_id not in self.templates:
            logger.warning(f"模板ID不存在: {template_id}")
            return False

        del self.templates[template_id]
        logger.info(f"已删除模板: {template_id}")
        return True

    def get_categories(self) -> List[PromptCategory]:
        """
        获取所有模板类别

        Returns:
            类别列表
        """
        return list(PromptCategory)

    def get_templates_by_category(self, category: PromptCategory) -> List[PromptTemplate]:
        """
        获取指定类别的所有模板

        Args:
            category: 模板类别

        Returns:
            模板列表
        """
        return [t for t in self.templates.values() if t.category == category]
