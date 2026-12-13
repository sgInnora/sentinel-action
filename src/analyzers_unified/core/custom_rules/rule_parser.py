#!/usr/bin/env python3
"""
YAML规则解析器模块
================

解析YAML格式的自定义检测规则，支持复杂的规则定义和验证。
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml


logger = logging.getLogger(__name__)


@dataclass
class PatternDefinition:
    """模式定义"""

    id: str
    type: str  # regex, string, binary, hash, etc.
    value: str
    options: Dict[str, Any] = field(default_factory=dict)
    weight: float = 1.0
    description: str = ""


@dataclass
class RuleDefinition:
    """规则定义"""

    id: str
    name: str
    description: str
    type: str  # detection, bypass, behavior, etc.
    severity: str  # low, medium, high, critical
    patterns: List[PatternDefinition] = field(default_factory=list)
    match_logic: str = "any"  # any, all, majority
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    author: str = ""
    version: str = "1.0"
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)


class YAMLRuleParser:
    """
    YAML规则解析器
    ============

    功能：
    - 解析YAML格式的规则文件
    - 验证规则格式和内容
    - 支持规则模板和继承
    - 提供详细的错误报告
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.rule_templates: Dict[str, Dict[str, Any]] = {}
        self.validation_strict = self.config.get("validation_strict", True)
        self.allow_includes = self.config.get("allow_includes", True)
        self.max_include_depth = self.config.get("max_include_depth", 5)

        logger.info("YAML规则解析器初始化完成")

    async def parse_file(self, file_path: Union[str, Path]) -> List[RuleDefinition]:
        """解析规则文件"""
        file_path = Path(file_path)

        if not file_path.exists():
            raise FileNotFoundError(f"规则文件不存在: {file_path}")

        try:
            with open(file_path, encoding="utf-8", errors="replace") as f:
                content = f.read()

            # 处理include指令
            if self.allow_includes:
                content = await self._process_includes(content, file_path.parent)

            # 解析YAML
            yaml_data = yaml.safe_load(content)

            if not yaml_data:
                logger.warning(f"空的规则文件: {file_path}")
                return []

            # 解析规则
            rules = await self._parse_rules_from_dict(yaml_data, str(file_path))

            logger.info(f"从 {file_path} 解析了 {len(rules)} 个规则")
            return rules

        except yaml.YAMLError as e:
            logger.error(f"YAML解析错误 {file_path}: {e}")
            raise ValueError(f"YAML格式错误: {e}")
        except Exception as e:
            logger.error(f"解析规则文件失败 {file_path}: {e}")
            raise

    async def parse_dict(self, rule_dict: Dict[str, Any], source: str = "dict") -> RuleDefinition:
        """从字典解析单个规则"""
        try:
            rules = await self._parse_rules_from_dict({"rules": [rule_dict]}, source)
            if rules:
                return rules[0]
            raise ValueError("无法解析规则字典")

        except Exception as e:
            logger.error(f"解析规则字典失败: {e}")
            raise

    async def _parse_rules_from_dict(
        self, yaml_data: Union[Dict[str, Any], List[Dict[str, Any]]], source: str
    ) -> List[RuleDefinition]:
        """从字典或列表数据解析规则"""
        rules = []

        # 处理yaml_data是列表的情况（如android_rules.yaml）
        if isinstance(yaml_data, list):
            rules_data = yaml_data
        else:
            # 加载模板
            if "templates" in yaml_data:
                await self._load_templates(yaml_data["templates"])

            # 解析规则
            rules_data = yaml_data.get("rules", [])
            if not isinstance(rules_data, list):
                rules_data = [rules_data]

        for i, rule_data in enumerate(rules_data):
            try:
                rule = await self._parse_single_rule(rule_data, f"{source}[{i}]")
                if rule:
                    rules.append(rule)
            except Exception as e:
                logger.error(f"解析规则失败 {source}[{i}]: {e}")
                if self.validation_strict:
                    raise

        return rules

    async def _parse_single_rule(
        self, rule_data: Dict[str, Any], source: str
    ) -> Optional[RuleDefinition]:
        """解析单个规则"""
        # 验证必需字段
        required_fields = ["id", "name", "description", "type"]
        for field in required_fields:
            if field not in rule_data:
                raise ValueError(f"缺少必需字段: {field}")

        # 应用模板
        if "template" in rule_data:
            rule_data = await self._apply_template(rule_data)

        # 解析基本信息
        rule = RuleDefinition(
            id=rule_data["id"],
            name=rule_data["name"],
            description=rule_data["description"],
            type=rule_data["type"],
            severity=rule_data.get("severity", "medium"),
            match_logic=rule_data.get("match_logic", "any"),
            metadata=rule_data.get("metadata", {}),
            author=rule_data.get("author", ""),
            version=rule_data.get("version", "1.0"),
            tags=rule_data.get("tags", []),
            references=rule_data.get("references", []),
        )

        # 解析模式定义
        patterns_data = rule_data.get("patterns", [])
        for pattern_data in patterns_data:
            pattern = await self._parse_pattern(pattern_data)
            if pattern:
                rule.patterns.append(pattern)

        # 验证规则
        if self.validation_strict:
            await self._validate_rule(rule)

        return rule

    async def _parse_pattern(
        self, pattern_data: Union[Dict[str, Any], str]
    ) -> Optional[PatternDefinition]:
        """解析模式定义"""
        if isinstance(pattern_data, str):
            # 简单字符串模式
            return PatternDefinition(
                id=f"pattern_{hash(pattern_data)}",
                type="string",
                value=pattern_data,
                description=f"String pattern: {pattern_data[:50]}...",
            )

        if not isinstance(pattern_data, dict):
            logger.warning(f"无效的模式定义: {pattern_data}")
            return None

        # 验证必需字段
        if "type" not in pattern_data or "value" not in pattern_data:
            logger.warning(f"模式定义缺少必需字段: {pattern_data}")
            return None

        return PatternDefinition(
            id=pattern_data.get("id", f"pattern_{hash(str(pattern_data))}"),
            type=pattern_data["type"],
            value=pattern_data["value"],
            options=pattern_data.get("options", {}),
            weight=pattern_data.get("weight", 1.0),
            description=pattern_data.get("description", ""),
        )

    async def _load_templates(self, templates_data: Dict[str, Any]) -> None:
        """加载规则模板"""
        for template_name, template_data in templates_data.items():
            self.rule_templates[template_name] = template_data
            logger.debug(f"加载模板: {template_name}")

    async def _apply_template(self, rule_data: Dict[str, Any]) -> Dict[str, Any]:
        """应用规则模板"""
        template_name = rule_data.get("template")
        if template_name not in self.rule_templates:
            raise ValueError(f"未找到模板: {template_name}")

        template = self.rule_templates[template_name].copy()

        # 合并模板和规则数据
        merged_data = self._deep_merge(template, rule_data)

        # 移除template字段
        merged_data.pop("template", None)

        return merged_data

    def _deep_merge(self, base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        """深度合并字典"""
        result = base.copy()

        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value

        return result

    async def _process_includes(self, content: str, base_dir: Path, depth: int = 0) -> str:
        """处理include指令"""
        if depth > self.max_include_depth:
            raise ValueError(f"Include深度超过限制: {self.max_include_depth}")

        lines = content.split("\n")
        processed_lines = []

        for line in lines:
            stripped = line.strip()
            if stripped.startswith("!include "):
                # 处理include指令
                include_path = stripped[9:].strip().strip("\"'")
                full_path = base_dir / include_path

                if not full_path.exists():
                    logger.warning(f"Include文件不存在: {full_path}")
                    continue

                try:
                    with open(full_path, encoding="utf-8", errors="replace") as f:
                        include_content = f.read()

                    # 递归处理include
                    include_content = await self._process_includes(
                        include_content, full_path.parent, depth + 1
                    )
                    processed_lines.append(include_content)

                except Exception as e:
                    logger.error(f"处理include文件失败 {full_path}: {e}")
                    if self.validation_strict:
                        raise
            else:
                processed_lines.append(line)

        return "\n".join(processed_lines)

    async def _validate_rule(self, rule: RuleDefinition) -> None:
        """验证规则定义"""
        # 验证ID唯一性和格式
        if not rule.id or not isinstance(rule.id, str):
            raise ValueError("规则ID必须是非空字符串")

        if not rule.id.replace("_", "").replace("-", "").isalnum():
            raise ValueError("规则ID只能包含字母、数字、下划线和连字符")

        # 验证类型
        valid_types = ["detection", "bypass", "behavior", "signature", "heuristic"]
        if rule.type not in valid_types:
            raise ValueError(f"无效的规则类型: {rule.type}，有效类型: {valid_types}")

        # 验证严重程度
        valid_severities = ["low", "medium", "high", "critical"]
        if rule.severity not in valid_severities:
            raise ValueError(f"无效的严重程度: {rule.severity}，有效级别: {valid_severities}")

        # 验证匹配逻辑
        valid_logics = ["any", "all", "majority"]
        if rule.match_logic not in valid_logics:
            raise ValueError(f"无效的匹配逻辑: {rule.match_logic}，有效逻辑: {valid_logics}")

        # 验证模式
        if not rule.patterns:
            raise ValueError("规则必须包含至少一个模式")

        for pattern in rule.patterns:
            await self._validate_pattern(pattern)

    async def _validate_pattern(self, pattern: PatternDefinition) -> None:
        """验证模式定义"""
        # 验证模式类型
        valid_types = ["regex", "string", "binary", "hash", "yara", "signature"]
        if pattern.type not in valid_types:
            raise ValueError(f"无效的模式类型: {pattern.type}，有效类型: {valid_types}")

        # 验证模式值
        if not pattern.value:
            raise ValueError("模式值不能为空")

        # 验证权重
        if not (0.0 <= pattern.weight <= 10.0):
            raise ValueError("模式权重必须在0.0-10.0之间")

        # 特定类型验证
        if pattern.type == "regex":
            try:
                import re

                re.compile(pattern.value)
            except re.error as e:
                raise ValueError(f"无效的正则表达式: {e}")

        elif pattern.type == "hash":
            valid_hash_types = ["md5", "sha1", "sha256", "sha512"]
            hash_type = pattern.options.get("algorithm", "md5")
            if hash_type not in valid_hash_types:
                raise ValueError(f"无效的哈希算法: {hash_type}")

    def export_rule(self, rule: RuleDefinition, format_type: str = "yaml") -> str:
        """导出规则定义"""
        rule_dict = {
            "id": rule.id,
            "name": rule.name,
            "description": rule.description,
            "type": rule.type,
            "severity": rule.severity,
            "match_logic": rule.match_logic,
            "author": rule.author,
            "version": rule.version,
            "tags": rule.tags,
            "references": rule.references,
            "metadata": rule.metadata,
            "patterns": [
                {
                    "id": p.id,
                    "type": p.type,
                    "value": p.value,
                    "options": p.options,
                    "weight": p.weight,
                    "description": p.description,
                }
                for p in rule.patterns
            ],
        }

        if format_type == "yaml":
            return yaml.dump(
                {"rules": [rule_dict]}, default_flow_style=False, allow_unicode=True, indent=2
            )
        if format_type == "json":
            return json.dumps(rule_dict, indent=2, ensure_ascii=False)
        raise ValueError(f"不支持的导出格式: {format_type}")

    def get_rule_template(self, template_name: str) -> Optional[Dict[str, Any]]:
        """获取规则模板"""
        return self.rule_templates.get(template_name)

    def add_rule_template(self, template_name: str, template_data: Dict[str, Any]) -> None:
        """添加规则模板"""
        self.rule_templates[template_name] = template_data
        logger.info(f"添加规则模板: {template_name}")

    def get_parser_statistics(self) -> Dict[str, Any]:
        """获取解析器统计信息"""
        return {
            "templates_loaded": len(self.rule_templates),
            "validation_strict": self.validation_strict,
            "allow_includes": self.allow_includes,
            "max_include_depth": self.max_include_depth,
        }
