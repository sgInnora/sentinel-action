"""
知识提取引擎模块

提供从各种数据源提取知识的功能，包括代码、文档、API规范和安全报告。
支持实体和关系的自动识别和提取，并转换为知识图谱格式。
"""

import asyncio
import json
import logging
import os
import re
import threading
import time
from collections.abc import Generator
from dataclasses import asdict, dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, TypeVar, Union, cast


try:
    import requests

    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import aiohttp

    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

try:
    from llm_client import LLMClient, LLMRequest

    LLM_CLIENT_AVAILABLE = True
except ImportError:
    LLM_CLIENT_AVAILABLE = False

from .entity_model import EntityModel, EntityType
from .relation_model import RelationModel, RelationType
from .utils import Singleton


logger = logging.getLogger(__name__)


class ExtractionSource(Enum):
    """提取源类型"""

    CODE = "code"  # 代码源
    DOCUMENTATION = "documentation"  # 文档源
    API_SPEC = "api_spec"  # API规范
    SECURITY_REPORT = "security_report"  # 安全报告
    DATABASE = "database"  # 数据库
    WEB_CONTENT = "web_content"  # 网页内容
    BINARY = "binary"  # 二进制文件
    TEXT = "text"  # 纯文本
    CUSTOM = "custom"  # 自定义源


@dataclass
class ExtractionConfig:
    """提取配置"""

    max_entities: int = 1000  # 最大提取实体数
    max_relations: int = 5000  # 最大提取关系数
    confidence_threshold: float = 0.7  # 置信度阈值
    batch_size: int = 10  # 批处理大小
    timeout_seconds: int = 300  # 超时时间
    extract_embeddings: bool = True  # 是否提取嵌入
    llm_model: str = "gpt-4"  # LLM模型名称
    extract_types: List[Union[EntityType, str]] = field(default_factory=list)  # 要提取的类型
    extract_relations: List[Union[RelationType, str]] = field(default_factory=list)  # 要提取的关系
    custom_extraction_rules: Dict[str, Any] = field(default_factory=dict)  # 自定义提取规则

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 格式化实体类型
        if self.extract_types:
            self.extract_types = [
                t if isinstance(t, EntityType) else EntityType(t) for t in self.extract_types
            ]

        # 格式化关系类型
        if self.extract_relations:
            self.extract_relations = [
                r if isinstance(r, RelationType) else RelationType(r)
                for r in self.extract_relations
            ]


@dataclass
class ExtractionResult:
    """提取结果"""

    entities: List[EntityModel] = field(default_factory=list)  # 提取的实体
    relations: List[RelationModel] = field(default_factory=list)  # 提取的关系
    errors: List[str] = field(default_factory=list)  # 错误信息
    stats: Dict[str, Any] = field(default_factory=dict)  # 统计信息

    def add_entity(self, entity: EntityModel) -> None:
        """添加实体"""
        self.entities.append(entity)

    def add_relation(self, relation: RelationModel) -> None:
        """添加关系"""
        self.relations.append(relation)

    def add_error(self, error: str) -> None:
        """添加错误信息"""
        self.errors.append(error)

    def merge(self, other: "ExtractionResult") -> None:
        """合并结果"""
        self.entities.extend(other.entities)
        self.relations.extend(other.relations)
        self.errors.extend(other.errors)

        # 合并统计信息
        for key, value in other.stats.items():
            if key in self.stats:
                if isinstance(value, (int, float)):
                    self.stats[key] += value
                elif isinstance(value, dict):
                    for k, v in value.items():
                        if k in self.stats[key]:
                            self.stats[key][k] += v
                        else:
                            self.stats[key][k] = v
                elif isinstance(value, list):
                    self.stats[key].extend(value)
            else:
                self.stats[key] = value

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "entities": [e.to_dict() for e in self.entities],
            "relations": [r.to_dict() for r in self.relations],
            "errors": self.errors,
            "stats": self.stats,
        }


class KnowledgeExtractionEngine(metaclass=Singleton):
    """
    知识提取引擎

    从各种数据源提取知识，构建实体和关系模型，
    支持基于规则和AI的提取方法。
    """

    def __init__(self, config: Optional[ExtractionConfig] = None) -> None:
        """
        初始化知识提取引擎

        Args:
            config: 提取配置
        """
        self.config = config or ExtractionConfig()
        self.llm_client = None
        self.lock = threading.Lock()

        # 初始化LLM客户端
        if LLM_CLIENT_AVAILABLE:
            try:
                self.llm_client = LLMClient()
                logger.info("LLM客户端初始化成功")
            except Exception as e:
                logger.error(f"初始化LLM客户端失败: {e}")
        else:
            logger.warning("LLM客户端未安装，基于LLM的提取功能将不可用")

        # 注册提取器
        self.extractors = {
            ExtractionSource.CODE: self._extract_from_code,
            ExtractionSource.DOCUMENTATION: self._extract_from_documentation,
            ExtractionSource.API_SPEC: self._extract_from_api_spec,
            ExtractionSource.SECURITY_REPORT: self._extract_from_security_report,
            ExtractionSource.WEB_CONTENT: self._extract_from_web_content,
            ExtractionSource.TEXT: self._extract_from_text,
            ExtractionSource.BINARY: self._extract_from_binary,
        }

        # 初始化提取规则
        self._init_extraction_rules()

    def _init_extraction_rules(self) -> None:
        """初始化提取规则"""
        # 代码提取规则
        self.code_patterns = {
            EntityType.CODE_FUNCTION: r"(?:def|function)\s+(\w+)\s*\(",
            EntityType.CODE_CLASS: r"(?:class)\s+(\w+)",
            EntityType.CODE_API: r"@(?:api|route|app\.route)\s*\(['\"](.*?)['\"]\)",
            EntityType.VULNERABILITY: r"(?i)(?:vulnerability|security\s+risk|exploit|attack)",
        }

        # API规范提取规则
        self.api_patterns = {
            EntityType.CODE_API: r"(?:paths|/[a-zA-Z0-9/]+):\s*\n",
            EntityType.PERMISSION: r"(?:security|permissions|scopes)",
        }

        # 安全报告提取规则
        self.security_patterns = {
            EntityType.VULNERABILITY: r"(?i)(?:CVE-\d{4}-\d{4,7}|vulnerability|security\s+issue)",
            EntityType.EXPLOIT: r"(?i)(?:exploit|attack\s+vector|attack\s+method)",
            EntityType.MITIGATION: r"(?i)(?:mitigation|fix|patch|resolution|recommendation)",
        }

        # 与自定义规则合并
        if self.config.custom_extraction_rules:
            for type_str, pattern in self.config.custom_extraction_rules.get("code", {}).items():
                try:
                    entity_type = EntityType(type_str)
                    self.code_patterns[entity_type] = pattern
                except ValueError:
                    logger.warning(f"未知实体类型: {type_str}")

            for type_str, pattern in self.config.custom_extraction_rules.get("api", {}).items():
                try:
                    entity_type = EntityType(type_str)
                    self.api_patterns[entity_type] = pattern
                except ValueError:
                    logger.warning(f"未知实体类型: {type_str}")

            for type_str, pattern in self.config.custom_extraction_rules.get(
                "security", {}
            ).items():
                try:
                    entity_type = EntityType(type_str)
                    self.security_patterns[entity_type] = pattern
                except ValueError:
                    logger.warning(f"未知实体类型: {type_str}")

    def extract(
        self,
        source_type: Union[ExtractionSource, str],
        source_data: Any,
        config: Optional[ExtractionConfig] = None,
    ) -> ExtractionResult:
        """
        从数据源提取知识

        Args:
            source_type: 提取源类型
            source_data: 源数据
            config: 提取配置，覆盖默认配置

        Returns:
            提取结果
        """
        start_time = time.time()

        # 解析提取源类型
        if isinstance(source_type, str):
            try:
                source_type = ExtractionSource(source_type)
            except ValueError:
                logger.error(f"未知提取源类型: {source_type}")
                result = ExtractionResult()
                result.add_error(f"未知提取源类型: {source_type}")
                return result

        # 使用配置
        extraction_config = config or self.config

        # 创建结果对象
        result = ExtractionResult()

        # 根据源类型选择提取器
        extractor = self.extractors.get(source_type)
        if not extractor:
            logger.error(f"不支持的提取源类型: {source_type.value}")
            result.add_error(f"不支持的提取源类型: {source_type.value}")
            return result

        try:
            # 执行提取
            extractor(source_data, extraction_config, result)

            # 添加统计信息
            duration = time.time() - start_time
            result.stats.update(
                {
                    "extracted_entities": len(result.entities),
                    "extracted_relations": len(result.relations),
                    "extraction_time": duration,
                    "source_type": source_type.value,
                }
            )

            # 按类型统计实体
            entity_types = {}
            for entity in result.entities:
                type_name = entity.entity_type.value
                entity_types[type_name] = entity_types.get(type_name, 0) + 1
            result.stats["entity_types"] = entity_types

            # 按类型统计关系
            relation_types = {}
            for relation in result.relations:
                type_name = relation.relation_type.value
                relation_types[type_name] = relation_types.get(type_name, 0) + 1
            result.stats["relation_types"] = relation_types

            return result

        except Exception as e:
            logger.error(f"提取知识失败: {e}")
            result.add_error(f"提取知识失败: {e}")
            return result

    async def extract_async(
        self,
        source_type: Union[ExtractionSource, str],
        source_data: Any,
        config: Optional[ExtractionConfig] = None,
    ) -> ExtractionResult:
        """
        异步从数据源提取知识

        Args:
            source_type: 提取源类型
            source_data: 源数据
            config: 提取配置，覆盖默认配置

        Returns:
            提取结果
        """
        # 解析提取源类型
        if isinstance(source_type, str):
            try:
                source_type = ExtractionSource(source_type)
            except ValueError:
                logger.error(f"未知提取源类型: {source_type}")
                result = ExtractionResult()
                result.add_error(f"未知提取源类型: {source_type}")
                return result

        # 使用线程池执行同步提取
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.extract, source_type, source_data, config)

    async def extract_batch_async(
        self,
        tasks: List[Tuple[Union[ExtractionSource, str], Any]],
        config: Optional[ExtractionConfig] = None,
    ) -> List[ExtractionResult]:
        """
        异步批量提取知识

        Args:
            tasks: 任务列表，每个任务是(源类型, 源数据)元组
            config: 提取配置，覆盖默认配置

        Returns:
            提取结果列表
        """
        # 创建异步任务
        async_tasks = []
        for source_type, source_data in tasks:
            task = self.extract_async(source_type, source_data, config)
            async_tasks.append(task)

        # 并行执行所有任务
        return await asyncio.gather(*async_tasks)

    def extract_batch(
        self,
        tasks: List[Tuple[Union[ExtractionSource, str], Any]],
        config: Optional[ExtractionConfig] = None,
    ) -> List[ExtractionResult]:
        """
        批量提取知识

        Args:
            tasks: 任务列表，每个任务是(源类型, 源数据)元组
            config: 提取配置，覆盖默认配置

        Returns:
            提取结果列表
        """
        results = []
        for source_type, source_data in tasks:
            result = self.extract(source_type, source_data, config)
            results.append(result)
        return results

    def _extract_from_code(
        self, source_data: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从代码提取知识

        Args:
            source_data: 代码内容
            config: 提取配置
            result: 提取结果
        """
        # 确定文件类型
        file_type = self._detect_file_type(source_data)

        # 提取函数和类
        extracted_entities = {}

        # 根据配置确定要提取的类型
        types_to_extract = (
            config.extract_types if config.extract_types else list(self.code_patterns.keys())
        )

        # 进行提取
        for entity_type, pattern in self.code_patterns.items():
            if entity_type not in types_to_extract:
                continue

            matches = re.finditer(pattern, source_data)
            for match in matches:
                if len(extracted_entities) >= config.max_entities:
                    break

                try:
                    name = match.group(1)
                    description = self._extract_docstring(source_data, match.start())

                    # 创建实体
                    entity = EntityModel.create_from_schema(
                        entity_type=entity_type, name=name, description=description
                    )

                    # 添加文件类型属性
                    entity.add_attribute("file_type", file_type, "string")

                    # 添加位置信息
                    entity.add_attribute("position", match.start(), "number")

                    # 生成ID (使用模式 type:name)
                    entity_id = f"{entity_type.value}:{name}"
                    entity.id = entity_id

                    # 存储已提取的实体
                    extracted_entities[entity_id] = entity
                    result.add_entity(entity)

                except Exception as e:
                    logger.error(f"提取实体失败: {e}")
                    result.add_error(f"提取实体失败: {e}")

        # 提取实体间的关系
        if config.extract_relations:
            self._extract_code_relations(source_data, extracted_entities, config, result)

    def _extract_docstring(self, code: str, position: int) -> str:
        """
        提取位置周围的文档字符串

        Args:
            code: 代码内容
            position: 位置

        Returns:
            文档字符串
        """
        # 简单实现，仅提取三引号文档字符串
        docstring_pattern = r'"""(.*?)"""'

        # 查找位置前后100个字符
        start = max(0, position - 100)
        end = min(len(code), position + 100)
        context = code[start:end]

        # 查找文档字符串
        match = re.search(docstring_pattern, context, re.DOTALL)
        if match:
            return match.group(1).strip()

        return ""

    def _detect_file_type(self, code: str) -> str:
        """
        检测代码文件类型

        Args:
            code: 代码内容

        Returns:
            文件类型
        """
        # 根据内容特征判断
        if re.search(r"import\s+java\.", code) or re.search(r"public\s+class\s+\w+", code):
            return "java"
        if re.search(r'#include\s+[<"]', code):
            return "c/c++"
        if re.search(r"import\s+{", code) or re.search(r"function\s+\w+\(", code):
            return "javascript"
        if re.search(r"import\s+React", code) or re.search(
            r"const\s+\w+\s*=\s*\(\)\s*=>\s*{", code
        ):
            return "react"
        if re.search(r"package\s+\w+", code) or re.search(r"func\s+\w+\(", code):
            return "go"
        if re.search(r"from\s+.+\s+import\s+", code) or re.search(r"def\s+\w+\(", code):
            return "python"
        return "unknown"

    def _extract_code_relations(
        self,
        code: str,
        entities: Dict[str, EntityModel],
        config: ExtractionConfig,
        result: ExtractionResult,
    ) -> None:
        """
        提取代码中的实体关系

        Args:
            code: 代码内容
            entities: 提取的实体字典
            config: 提取配置
            result: 提取结果
        """
        # 简单关系提取，比如函数调用关系
        relation_count = 0

        # 根据配置确定要提取的关系
        relations_to_extract = config.extract_relations if config.extract_relations else []

        # 提取函数调用关系
        if RelationType.CALLS in relations_to_extract:
            for entity_id, entity in entities.items():
                if entity.entity_type == EntityType.CODE_FUNCTION:
                    function_name = entity.name

                    # 查找代码中对该函数的调用
                    # 这里使用简单的正则表达式，实际应用需要更复杂的静态分析
                    for other_id, other in entities.items():
                        if other.entity_type == EntityType.CODE_FUNCTION and other.id != entity.id:
                            other_name = other.name

                            # 检查函数是否被调用
                            call_pattern = r"\b" + re.escape(other_name) + r"\s*\("
                            position = entity.get_attribute("position")
                            if position:
                                # 获取函数代码片段
                                start = int(position)
                                end = code.find("\n\n", start)
                                if end == -1:
                                    end = len(code)
                                function_code = code[start:end]

                                if re.search(call_pattern, function_code):
                                    # 创建调用关系
                                    relation = RelationModel.create(
                                        relation_type=RelationType.CALLS,
                                        source_id=entity.id,
                                        target_id=other.id,
                                        description=f"{function_name} calls {other_name}",
                                        confidence=0.8,
                                    )

                                    result.add_relation(relation)
                                    relation_count += 1

                                    if relation_count >= config.max_relations:
                                        return

    def _extract_from_documentation(
        self, source_data: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从文档提取知识

        Args:
            source_data: 文档内容
            config: 提取配置
            result: 提取结果
        """
        # 如果是LLM提取
        if self.llm_client:
            return self._extract_from_text_with_llm(source_data, config, result)

        # 否则使用规则提取
        self._extract_from_text(source_data, config, result)

    def _extract_from_text(
        self, source_data: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从文本提取知识

        Args:
            source_data: 文本内容
            config: 提取配置
            result: 提取结果
        """
        if not source_data:
            return

        # 获取实体类型和模式
        patterns = {}
        patterns.update(self.code_patterns)
        patterns.update(self.api_patterns)
        patterns.update(self.security_patterns)

        # 根据配置确定要提取的类型
        types_to_extract = config.extract_types if config.extract_types else list(patterns.keys())

        # 提取实体
        extracted_entities = {}
        for entity_type, pattern in patterns.items():
            if entity_type not in types_to_extract:
                continue

            matches = re.finditer(pattern, source_data)
            for match in matches:
                if len(extracted_entities) >= config.max_entities:
                    break

                try:
                    # 尝试获取名称
                    if match.groups():
                        name = match.group(1)
                    else:
                        # 如果没有捕获组，使用整个匹配
                        name = match.group(0).strip()

                    # 创建实体
                    entity = EntityModel.create_from_schema(
                        entity_type=entity_type,
                        name=name,
                        description=self._extract_context(source_data, match.start(), match.end()),
                    )

                    # 生成ID
                    entity_id = f"{entity_type.value}:{name}"
                    entity.id = entity_id

                    # 检查是否重复
                    if entity_id not in extracted_entities:
                        extracted_entities[entity_id] = entity
                        result.add_entity(entity)

                except Exception as e:
                    logger.error(f"提取实体失败: {e}")
                    result.add_error(f"提取实体失败: {e}")

    def _extract_context(self, text: str, start: int, end: int, context_size: int = 100) -> str:
        """
        提取文本上下文

        Args:
            text: 文本内容
            start: 起始位置
            end: 结束位置
            context_size: 上下文大小

        Returns:
            上下文文本
        """
        # 获取前后文本
        context_start = max(0, start - context_size)
        context_end = min(len(text), end + context_size)

        # 调整到句子边界
        while context_start > 0 and text[context_start] not in ".!?\n":
            context_start -= 1

        while context_end < len(text) - 1 and text[context_end] not in ".!?\n":
            context_end += 1

        # 提取上下文
        context = text[context_start:context_end].strip()

        return context

    def _extract_from_api_spec(
        self, source_data: Any, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从API规范提取知识

        Args:
            source_data: API规范内容
            config: 提取配置
            result: 提取结果
        """
        # 处理不同格式的API规范
        if isinstance(source_data, str):
            # 尝试解析JSON或YAML
            try:
                if source_data.strip().startswith("{"):
                    api_spec = json.loads(source_data)
                else:
                    # 尝试导入yaml
                    try:
                        import yaml

                        api_spec = yaml.safe_load(source_data)
                    except ImportError:
                        logger.error("YAML库未安装，无法解析YAML API规范")
                        result.add_error("YAML库未安装，无法解析YAML API规范")
                        return
            except Exception as e:
                logger.error(f"解析API规范失败: {e}")
                result.add_error(f"解析API规范失败: {e}")
                return
        elif isinstance(source_data, dict):
            # 已经是字典
            api_spec = source_data
        else:
            logger.error(f"不支持的API规范格式: {type(source_data)}")
            result.add_error(f"不支持的API规范格式: {type(source_data)}")
            return

        # 提取API端点
        extracted_entities = {}

        # 检查是否是OpenAPI规范
        if api_spec.get("swagger") or api_spec.get("openapi"):
            # 提取基本信息
            api_title = api_spec.get("info", {}).get("title", "Unknown API")
            api_version = api_spec.get("info", {}).get("version", "Unknown")

            # 创建API实体
            api_entity = EntityModel.create_from_schema(
                entity_type=EntityType.CODE_API,
                name=api_title,
                description=api_spec.get("info", {}).get("description", ""),
                version=api_version,
            )

            api_entity.id = f"api:{api_title.lower().replace(' ', '_')}"
            extracted_entities[api_entity.id] = api_entity
            result.add_entity(api_entity)

            # 提取端点
            paths = api_spec.get("paths", {})
            for path, path_info in paths.items():
                for method, operation in path_info.items():
                    if method in ["get", "post", "put", "delete", "patch"]:
                        endpoint_name = operation.get("operationId", f"{method}_{path}")
                        description = operation.get("description") or operation.get("summary", "")

                        # 创建端点实体
                        endpoint_entity = EntityModel.create_from_schema(
                            entity_type=EntityType.CODE_API,
                            name=endpoint_name,
                            description=description,
                            path=path,
                            method=method,
                        )

                        endpoint_entity.id = f"api_endpoint:{endpoint_name}"
                        extracted_entities[endpoint_entity.id] = endpoint_entity
                        result.add_entity(endpoint_entity)

                        # 创建API与端点的关系
                        relation = RelationModel.create(
                            relation_type=RelationType.CONTAINS,
                            source_id=api_entity.id,
                            target_id=endpoint_entity.id,
                            description=f"API contains endpoint {endpoint_name}",
                        )

                        result.add_relation(relation)

                        # 提取权限
                        security = operation.get("security", [])
                        for sec in security:
                            for scheme, scopes in sec.items():
                                # 创建权限实体
                                perm_name = scheme
                                scope_str = ", ".join(scopes) if scopes else ""

                                perm_entity = EntityModel.create_from_schema(
                                    entity_type=EntityType.PERMISSION,
                                    name=perm_name,
                                    description=f"Security scheme: {scheme}, Scopes: {scope_str}",
                                )

                                perm_entity.id = f"permission:{perm_name}"
                                if perm_entity.id not in extracted_entities:
                                    extracted_entities[perm_entity.id] = perm_entity
                                    result.add_entity(perm_entity)

                                # 创建端点与权限的关系
                                relation = RelationModel.create(
                                    relation_type=RelationType.REQUIRES,
                                    source_id=endpoint_entity.id,
                                    target_id=perm_entity.id,
                                    description=f"Endpoint requires permission {perm_name}",
                                )

                                result.add_relation(relation)

    def _extract_from_security_report(
        self, source_data: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从安全报告提取知识

        Args:
            source_data: 安全报告内容
            config: 提取配置
            result: 提取结果
        """
        # 使用LLM提取更复杂的安全信息
        if self.llm_client:
            self._extract_security_with_llm(source_data, config, result)
        else:
            # 基于规则的提取
            self._extract_from_text(source_data, config, result)

    def _extract_security_with_llm(
        self, source_data: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        使用LLM从安全报告提取知识

        Args:
            source_data: 安全报告内容
            config: 提取配置
            result: 提取结果
        """
        if not self.llm_client:
            logger.error("LLM客户端不可用")
            result.add_error("LLM客户端不可用")
            return

        # 构建提示
        prompt = """
        从以下安全报告中提取关键信息，包括漏洞、利用方式和缓解措施。
        以JSON格式返回，包含以下字段:

        {
          "vulnerabilities": [
            {
              "name": "漏洞名称",
              "description": "漏洞描述",
              "severity": "严重程度",
              "cve_id": "CVE ID (如有)",
              "affected_components": ["受影响组件列表"]
            }
          ],
          "exploits": [
            {
              "name": "利用方式名称",
              "description": "利用方式描述",
              "related_vulnerability": "相关漏洞名称"
            }
          ],
          "mitigations": [
            {
              "name": "缓解措施名称",
              "description": "缓解措施描述",
              "related_vulnerability": "相关漏洞名称"
            }
          ]
        }

        安全报告:
        """

        try:
            # 发送请求
            request = LLMRequest(
                model=config.llm_model,
                prompt=prompt + source_data,
                max_tokens=4000,
                temperature=0.1,
            )

            response = self.llm_client.generate(request)

            # 解析响应
            try:
                json_start = response.find("{")
                json_end = response.rfind("}") + 1
                if json_start >= 0 and json_end > json_start:
                    json_content = response[json_start:json_end]
                    extracted_data = json.loads(json_content)

                    # 处理漏洞
                    for vuln_data in extracted_data.get("vulnerabilities", []):
                        vuln_entity = EntityModel.create_from_schema(
                            entity_type=EntityType.VULNERABILITY,
                            name=vuln_data.get("name", "Unknown Vulnerability"),
                            description=vuln_data.get("description", ""),
                            severity=vuln_data.get("severity", "Unknown"),
                            cve_id=vuln_data.get("cve_id", ""),
                            affected_components=json.dumps(
                                vuln_data.get("affected_components", [])
                            ),
                        )

                        vuln_entity.id = (
                            f"vulnerability:{vuln_data.get('name', '').lower().replace(' ', '_')}"
                        )
                        result.add_entity(vuln_entity)

                    # 处理利用方式
                    for exploit_data in extracted_data.get("exploits", []):
                        exploit_entity = EntityModel.create_from_schema(
                            entity_type=EntityType.EXPLOIT,
                            name=exploit_data.get("name", "Unknown Exploit"),
                            description=exploit_data.get("description", ""),
                        )

                        exploit_entity.id = (
                            f"exploit:{exploit_data.get('name', '').lower().replace(' ', '_')}"
                        )
                        result.add_entity(exploit_entity)

                        # 创建利用关系
                        related_vuln = exploit_data.get("related_vulnerability")
                        if related_vuln:
                            vuln_id = f"vulnerability:{related_vuln.lower().replace(' ', '_')}"

                            relation = RelationModel.create(
                                relation_type=RelationType.EXPLOITS,
                                source_id=exploit_entity.id,
                                target_id=vuln_id,
                                description=f"Exploit for vulnerability {related_vuln}",
                                confidence=0.9,
                            )

                            result.add_relation(relation)

                    # 处理缓解措施
                    for mitigation_data in extracted_data.get("mitigations", []):
                        mitigation_entity = EntityModel.create_from_schema(
                            entity_type=EntityType.MITIGATION,
                            name=mitigation_data.get("name", "Unknown Mitigation"),
                            description=mitigation_data.get("description", ""),
                        )

                        mitigation_entity.id = f"mitigation:{mitigation_data.get('name', '').lower().replace(' ', '_')}"
                        result.add_entity(mitigation_entity)

                        # 创建缓解关系
                        related_vuln = mitigation_data.get("related_vulnerability")
                        if related_vuln:
                            vuln_id = f"vulnerability:{related_vuln.lower().replace(' ', '_')}"

                            relation = RelationModel.create(
                                relation_type=RelationType.MITIGATES,
                                source_id=mitigation_entity.id,
                                target_id=vuln_id,
                                description=f"Mitigation for vulnerability {related_vuln}",
                                confidence=0.9,
                            )

                            result.add_relation(relation)

            except json.JSONDecodeError as e:
                logger.error(f"解析LLM响应失败: {e}")
                result.add_error(f"解析LLM响应失败: {e}")

        except Exception as e:
            logger.error(f"使用LLM提取知识失败: {e}")
            result.add_error(f"使用LLM提取知识失败: {e}")

    def _extract_from_text_with_llm(
        self, source_data: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        使用LLM从文本提取知识

        Args:
            source_data: 文本内容
            config: 提取配置
            result: 提取结果
        """
        if not self.llm_client:
            logger.error("LLM客户端不可用")
            result.add_error("LLM客户端不可用")
            return

        # 构建提示
        entity_types = (
            [t.value for t in config.extract_types] if config.extract_types else ["concept", "tool"]
        )
        entity_types_str = ", ".join(entity_types)

        prompt = f"""
        从以下文本中提取以下类型的实体: {entity_types_str}。
        以JSON格式返回，包含entities数组:

        {{
          "entities": [
            {{
              "type": "实体类型",
              "name": "实体名称",
              "description": "实体描述",
              "attributes": {{
                "属性名": "属性值"
              }}
            }}
          ],
          "relations": [
            {{
              "type": "关系类型",
              "source": "源实体名称",
              "target": "目标实体名称",
              "description": "关系描述"
            }}
          ]
        }}

        文本内容:
        """

        try:
            # 发送请求
            request = LLMRequest(
                model=config.llm_model,
                prompt=prompt + source_data,
                max_tokens=4000,
                temperature=0.1,
            )

            response = self.llm_client.generate(request)

            # 解析响应
            try:
                json_start = response.find("{")
                json_end = response.rfind("}") + 1
                if json_start >= 0 and json_end > json_start:
                    json_content = response[json_start:json_end]
                    extracted_data = json.loads(json_content)

                    # 映射实体ID
                    entity_id_map = {}

                    # 处理实体
                    for entity_data in extracted_data.get("entities", []):
                        try:
                            entity_type = EntityType(entity_data.get("type", "concept"))
                        except ValueError:
                            entity_type = EntityType.CONCEPT

                        name = entity_data.get("name", "Unknown")
                        description = entity_data.get("description", "")

                        entity = EntityModel.create_from_schema(
                            entity_type=entity_type, name=name, description=description
                        )

                        # 添加属性
                        attributes = entity_data.get("attributes", {})
                        for attr_name, attr_value in attributes.items():
                            entity.add_attribute(attr_name, attr_value, "string")

                        # 生成ID
                        entity_id = f"{entity_type.value}:{name.lower().replace(' ', '_')}"
                        entity.id = entity_id
                        entity_id_map[name] = entity_id

                        result.add_entity(entity)

                    # 处理关系
                    for relation_data in extracted_data.get("relations", []):
                        try:
                            relation_type = RelationType(relation_data.get("type", "related_to"))
                        except ValueError:
                            relation_type = RelationType.RELATED_TO

                        source_name = relation_data.get("source")
                        target_name = relation_data.get("target")
                        description = relation_data.get("description", "")

                        if source_name in entity_id_map and target_name in entity_id_map:
                            source_id = entity_id_map[source_name]
                            target_id = entity_id_map[target_name]

                            relation = RelationModel.create(
                                relation_type=relation_type,
                                source_id=source_id,
                                target_id=target_id,
                                description=description,
                                confidence=0.8,
                            )

                            result.add_relation(relation)

            except json.JSONDecodeError as e:
                logger.error(f"解析LLM响应失败: {e}")
                result.add_error(f"解析LLM响应失败: {e}")

        except Exception as e:
            logger.error(f"使用LLM提取知识失败: {e}")
            result.add_error(f"使用LLM提取知识失败: {e}")

    def _extract_from_web_content(
        self,
        source_data: Union[str, Dict[str, Any]],
        config: ExtractionConfig,
        result: ExtractionResult,
    ) -> None:
        """
        从网页内容提取知识

        Args:
            source_data: 网页内容
            config: 提取配置
            result: 提取结果
        """
        # 处理不同格式的网页内容
        if isinstance(source_data, str):
            # 纯文本或HTML
            is_html = "<html" in source_data.lower() or "<body" in source_data.lower()

            if is_html:
                # 尝试提取纯文本内容
                try:
                    from bs4 import BeautifulSoup

                    soup = BeautifulSoup(source_data, "html.parser")
                    text = soup.get_text()
                except ImportError:
                    logger.warning("BeautifulSoup未安装，使用简单文本提取")
                    # 简单去除HTML标签
                    text = re.sub(r"<[^>]+>", " ", source_data)
                    text = re.sub(r"\s+", " ", text).strip()
            else:
                text = source_data

            # 使用文本提取
            if self.llm_client:
                self._extract_from_text_with_llm(text, config, result)
            else:
                self._extract_from_text(text, config, result)

        elif isinstance(source_data, dict):
            # 已处理的网页内容
            url = source_data.get("url", "")
            title = source_data.get("title", "")
            text = source_data.get("text", "")

            # 创建网页实体
            if url and title:
                web_entity = EntityModel.create_from_schema(
                    entity_type=EntityType.CONCEPT,
                    name=title,
                    description=f"Web content from {url}",
                )

                web_entity.id = f"webpage:{url.replace('://', '_').replace('/', '_')}"
                web_entity.add_attribute("url", url, "string")
                result.add_entity(web_entity)

            # 从内容提取
            if text:
                if self.llm_client:
                    self._extract_from_text_with_llm(text, config, result)
                else:
                    self._extract_from_text(text, config, result)
        else:
            logger.error(f"不支持的网页内容格式: {type(source_data)}")
            result.add_error(f"不支持的网页内容格式: {type(source_data)}")

    def _extract_from_binary(
        self, source_data: bytes, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从二进制文件提取知识

        Args:
            source_data: 二进制数据
            config: 提取配置
            result: 提取结果
        """
        # 检测文件类型
        file_type = self._detect_binary_type(source_data)

        logger.info(f"检测到的二进制文件类型: {file_type}")

        # 创建二进制文件实体
        binary_entity = EntityModel.create_from_schema(
            entity_type=EntityType.CUSTOM,
            name=f"Binary File ({file_type})",
            description=f"Binary file of type {file_type}, size {len(source_data)} bytes",
        )

        binary_entity.id = f"binary:{hash(source_data)}"
        binary_entity.add_attribute("file_type", file_type, "string")
        binary_entity.add_attribute("size", len(source_data), "number")

        # 提取简单的字符串
        strings = self._extract_strings(source_data)
        if strings:
            binary_entity.add_attribute("extracted_strings_count", len(strings), "number")
            binary_entity.add_attribute("sample_strings", json.dumps(strings[:10]), "object")

        result.add_entity(binary_entity)

        # 根据文件类型执行特定提取
        if file_type == "elf":
            self._extract_from_elf(source_data, binary_entity.id, config, result)
        elif file_type == "pe":
            self._extract_from_pe(source_data, binary_entity.id, config, result)

    def _detect_binary_type(self, data: bytes) -> str:
        """
        检测二进制文件类型

        Args:
            data: 二进制数据

        Returns:
            文件类型
        """
        # 检查文件魔数
        if data.startswith(b"\x7fELF"):
            return "elf"
        if data.startswith(b"MZ"):
            return "pe"
        if data.startswith(b"\xca\xfe\xba\xbe"):
            return "java_class"
        if data.startswith(b"PK\x03\x04"):
            return "zip"
        return "unknown"

    def _extract_strings(self, data: bytes, min_length: int = 4) -> List[str]:
        """
        从二进制数据提取字符串

        Args:
            data: 二进制数据
            min_length: 最小字符串长度

        Returns:
            提取的字符串列表
        """
        strings = []
        pattern = re.compile(b"[\\x20-\\x7E]{%d,}" % min_length)

        for match in pattern.finditer(data):
            try:
                string = match.group(0).decode("utf-8")
                strings.append(string)
            except UnicodeDecodeError:
                continue

        return strings

    def _extract_from_elf(
        self, data: bytes, binary_id: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从ELF文件提取知识

        Args:
            data: ELF数据
            binary_id: 二进制实体ID
            config: 提取配置
            result: 提取结果
        """
        # 提取字符串
        strings = self._extract_strings(data)

        # 从字符串中查找函数名
        function_pattern = re.compile(r"([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)")

        function_count = 0
        extracted_functions = set()

        for string in strings:
            if function_count >= 100:  # 限制函数数量
                break

            matches = function_pattern.finditer(string)
            for match in matches:
                func_name = match.group(1)

                # 排除太短或太通用的名称
                if len(func_name) < 4 or func_name in ["main", "init", "fini"]:
                    continue

                # 检查是否已提取
                if func_name in extracted_functions:
                    continue

                # 创建函数实体
                function_entity = EntityModel.create_from_schema(
                    entity_type=EntityType.CODE_FUNCTION,
                    name=func_name,
                    description="Function extracted from ELF binary",
                )

                function_entity.id = f"function:{func_name}"
                result.add_entity(function_entity)

                # 创建关系
                relation = RelationModel.create(
                    relation_type=RelationType.CONTAINS,
                    source_id=binary_id,
                    target_id=function_entity.id,
                    description=f"Binary contains function {func_name}",
                    confidence=0.7,
                )

                result.add_relation(relation)

                extracted_functions.add(func_name)
                function_count += 1

    def _extract_from_pe(
        self, data: bytes, binary_id: str, config: ExtractionConfig, result: ExtractionResult
    ) -> None:
        """
        从PE文件提取知识

        Args:
            data: PE数据
            binary_id: 二进制实体ID
            config: 提取配置
            result: 提取结果
        """
        # 类似于ELF提取
        strings = self._extract_strings(data)

        # 从字符串中查找函数名和DLL名
        function_pattern = re.compile(r"([a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*)")
        dll_pattern = re.compile(r"([a-zA-Z0-9_]+\.dll)", re.IGNORECASE)

        # 提取函数
        function_count = 0
        extracted_functions = set()

        for string in strings:
            if function_count >= 100:  # 限制函数数量
                break

            matches = function_pattern.finditer(string)
            for match in matches:
                func_name = match.group(1)

                # 排除太短或太通用的名称
                if len(func_name) < 4 or func_name.lower() in ["main", "winmain", "dllmain"]:
                    continue

                # 检查是否已提取
                if func_name in extracted_functions:
                    continue

                # 创建函数实体
                function_entity = EntityModel.create_from_schema(
                    entity_type=EntityType.CODE_FUNCTION,
                    name=func_name,
                    description="Function extracted from PE binary",
                )

                function_entity.id = f"function:{func_name}"
                result.add_entity(function_entity)

                # 创建关系
                relation = RelationModel.create(
                    relation_type=RelationType.CONTAINS,
                    source_id=binary_id,
                    target_id=function_entity.id,
                    description=f"Binary contains function {func_name}",
                    confidence=0.7,
                )

                result.add_relation(relation)

                extracted_functions.add(func_name)
                function_count += 1

        # 提取DLL
        dll_count = 0
        extracted_dlls = set()

        for string in strings:
            if dll_count >= 50:  # 限制DLL数量
                break

            matches = dll_pattern.finditer(string)
            for match in matches:
                dll_name = match.group(1)

                # 检查是否已提取
                if dll_name in extracted_dlls:
                    continue

                # 创建DLL实体
                dll_entity = EntityModel.create_from_schema(
                    entity_type=EntityType.CODE_MODULE,
                    name=dll_name,
                    description="DLL module referenced in PE binary",
                )

                dll_entity.id = f"module:{dll_name}"
                result.add_entity(dll_entity)

                # 创建关系
                relation = RelationModel.create(
                    relation_type=RelationType.IMPORTS,
                    source_id=binary_id,
                    target_id=dll_entity.id,
                    description=f"Binary imports module {dll_name}",
                    confidence=0.8,
                )

                result.add_relation(relation)

                extracted_dlls.add(dll_name)
                dll_count += 1
