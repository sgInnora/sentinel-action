#!/usr/bin/env python3
"""
绕过策略生成器模块
================

基于检测到的模式自动生成对应的绕过策略，支持多种绕过技术和优化。
"""

import base64
import hashlib
import logging
import random
import string
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Union

from .pattern_matcher import MatchLocation, MatchResult
from .rule_parser import PatternDefinition, RuleDefinition


logger = logging.getLogger(__name__)


@dataclass
class BypassTechnique:
    """绕过技术定义"""

    name: str
    description: str
    effectiveness: float  # 0.0-1.0
    complexity: str  # low, medium, high
    technique_type: str  # encoding, obfuscation, evasion, etc.


@dataclass
class BypassStrategy:
    """绕过策略"""

    strategy_id: str
    rule_id: str
    technique: BypassTechnique
    confidence: float
    instructions: List[str] = field(default_factory=list)
    code_samples: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    generated_at: datetime = field(default_factory=datetime.now)


class BaseBypassGenerator(ABC):
    """绕过生成器基类"""

    @abstractmethod
    async def generate(
        self, rule: RuleDefinition, matches: List[MatchResult], context: Any
    ) -> List[BypassStrategy]:
        """生成绕过策略"""
        pass


class RegexBypassGenerator(BaseBypassGenerator):
    """正则表达式绕过生成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.techniques = self._initialize_regex_techniques()

    def _initialize_regex_techniques(self) -> List[BypassTechnique]:
        """初始化正则表达式绕过技术"""
        return [
            BypassTechnique(
                name="字符编码绕过",
                description="使用URL编码、Unicode编码等方式绕过字符匹配",
                effectiveness=0.8,
                complexity="medium",
                technique_type="encoding",
            ),
            BypassTechnique(
                name="大小写混合",
                description="混合大小写字符绕过区分大小写的匹配",
                effectiveness=0.7,
                complexity="low",
                technique_type="case_modification",
            ),
            BypassTechnique(
                name="字符插入",
                description="在关键字中插入无效字符或注释",
                effectiveness=0.6,
                complexity="medium",
                technique_type="insertion",
            ),
            BypassTechnique(
                name="同义词替换",
                description="使用功能相同的替代关键字",
                effectiveness=0.9,
                complexity="high",
                technique_type="substitution",
            ),
            BypassTechnique(
                name="分割拼接",
                description="将检测字符串分割后动态拼接",
                effectiveness=0.8,
                complexity="medium",
                technique_type="concatenation",
            ),
        ]

    async def generate(
        self, rule: RuleDefinition, matches: List[MatchResult], context: Any
    ) -> List[BypassStrategy]:
        """生成正则表达式绕过策略"""
        strategies = []

        for match in matches:
            if not match.matched:
                continue

            # 分析匹配的模式
            pattern = self._find_pattern_by_id(rule, match.pattern_id)
            if not pattern:
                continue

            # 为每种技术生成策略
            for technique in self.techniques:
                strategy = await self._generate_regex_strategy(
                    rule, pattern, match, technique, context
                )
                if strategy:
                    strategies.append(strategy)

        return strategies

    async def _generate_regex_strategy(
        self,
        rule: RuleDefinition,
        pattern: PatternDefinition,
        match: MatchResult,
        technique: BypassTechnique,
        context: Any,
    ) -> Optional[BypassStrategy]:
        """生成特定技术的正则绕过策略"""
        strategy_id = f"regex_{technique.technique_type}_{pattern.id}_{int(time.time())}"

        instructions = []
        code_samples = {}
        confidence = technique.effectiveness

        if technique.technique_type == "encoding":
            instructions = [
                "1. 识别正则表达式中的字符匹配模式",
                "2. 对关键字符进行URL编码或Unicode编码",
                "3. 测试编码后的字符串是否绕过检测",
                "4. 在运行时解码以恢复原始功能",
            ]

            # 生成编码示例
            if match.match_value:
                url_encoded = self._url_encode(match.match_value)
                unicode_encoded = self._unicode_encode(match.match_value)

                code_samples = {
                    "url_encoding": f"'{url_encoded}'",
                    "unicode_encoding": f"'{unicode_encoded}'",
                    "javascript": f"decodeURIComponent('{url_encoded}')",
                    "python": f"urllib.parse.unquote('{url_encoded}')",
                }

        elif technique.technique_type == "case_modification":
            instructions = [
                "1. 分析正则表达式是否区分大小写",
                "2. 随机混合字符串中的大小写",
                "3. 保持字符串的功能性不变",
                "4. 测试新字符串是否绕过检测",
            ]

            if match.match_value:
                mixed_case = self._generate_mixed_case(match.match_value)
                code_samples = {
                    "mixed_case": f"'{mixed_case}'",
                    "alternating": f"'{self._alternating_case(match.match_value)}'",
                }

        elif technique.technique_type == "insertion":
            instructions = [
                "1. 在关键字符间插入无效字符",
                "2. 使用注释、空白字符或特殊符号",
                "3. 确保插入的字符不影响功能",
                "4. 在执行时移除或忽略插入的字符",
            ]

            if match.match_value:
                with_comments = self._insert_comments(match.match_value)
                with_spaces = self._insert_spaces(match.match_value)

                code_samples = {
                    "comment_insertion": with_comments,
                    "space_insertion": with_spaces,
                    "javascript": f"'{match.match_value}'.replace(/\\/\\*.*?\\*\\//g, '')",
                }

        elif technique.technique_type == "concatenation":
            instructions = [
                "1. 将检测字符串分割为多个部分",
                "2. 在运行时动态拼接字符串",
                "3. 使用变量、函数调用等方式分散特征",
                "4. 确保拼接后的字符串功能正确",
            ]

            if match.match_value:
                parts = self._split_string(match.match_value)
                code_samples = {
                    "string_concat": " + ".join([f"'{part}'" for part in parts]),
                    "javascript": f"[{', '.join([f'"{part}"' for part in parts])}].join('')",
                    "python": f"''.join([{', '.join([f'"{part}"' for part in parts])}])",
                }

        return BypassStrategy(
            strategy_id=strategy_id,
            rule_id=rule.id,
            technique=technique,
            confidence=confidence,
            instructions=instructions,
            code_samples=code_samples,
            metadata={
                "pattern_type": pattern.type,
                "match_value": match.match_value,
                "match_locations": len(match.locations),
            },
        )

    def _find_pattern_by_id(
        self, rule: RuleDefinition, pattern_id: str
    ) -> Optional[PatternDefinition]:
        """根据ID查找模式定义"""
        for pattern in rule.patterns:
            if pattern.id == pattern_id:
                return pattern
        return None

    def _url_encode(self, text: str) -> str:
        """URL编码"""
        import urllib.parse

        return urllib.parse.quote(text)

    def _unicode_encode(self, text: str) -> str:
        """Unicode编码"""
        return "".join(f"\\u{ord(c):04x}" for c in text)

    def _generate_mixed_case(self, text: str) -> str:
        """生成混合大小写"""
        result = []
        for c in text:
            if c.isalpha():
                result.append(c.upper() if random.random() > 0.5 else c.lower())
            else:
                result.append(c)
        return "".join(result)

    def _alternating_case(self, text: str) -> str:
        """交替大小写"""
        result = []
        upper = True
        for c in text:
            if c.isalpha():
                result.append(c.upper() if upper else c.lower())
                upper = not upper
            else:
                result.append(c)
        return "".join(result)

    def _insert_comments(self, text: str) -> str:
        """插入注释"""
        if len(text) < 3:
            return text

        mid = len(text) // 2
        return f"{text[:mid]}/*bypass*/{text[mid:]}"

    def _insert_spaces(self, text: str) -> str:
        """插入空格"""
        if len(text) < 2:
            return text

        result = []
        for i, c in enumerate(text):
            result.append(c)
            if i < len(text) - 1 and random.random() > 0.7:
                result.append(" ")
        return "".join(result)

    def _split_string(self, text: str) -> List[str]:
        """分割字符串"""
        if len(text) < 4:
            return [text]

        # 随机分割点
        split_points = sorted(random.sample(range(1, len(text)), min(3, len(text) - 1)))

        parts = []
        start = 0
        for point in split_points:
            parts.append(text[start:point])
            start = point
        parts.append(text[start:])

        return [part for part in parts if part]


class StringBypassGenerator(BaseBypassGenerator):
    """字符串匹配绕过生成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.techniques = self._initialize_string_techniques()

    def _initialize_string_techniques(self) -> List[BypassTechnique]:
        """初始化字符串绕过技术"""
        return [
            BypassTechnique(
                name="Base64编码",
                description="使用Base64编码隐藏字符串特征",
                effectiveness=0.9,
                complexity="low",
                technique_type="base64_encoding",
            ),
            BypassTechnique(
                name="十六进制编码",
                description="将字符串转换为十六进制表示",
                effectiveness=0.8,
                complexity="low",
                technique_type="hex_encoding",
            ),
            BypassTechnique(
                name="字符替换",
                description="使用同义字符或相似字符替换",
                effectiveness=0.7,
                complexity="medium",
                technique_type="character_substitution",
            ),
            BypassTechnique(
                name="动态构造",
                description="运行时动态构造字符串",
                effectiveness=0.9,
                complexity="high",
                technique_type="dynamic_construction",
            ),
            BypassTechnique(
                name="加密混淆",
                description="使用简单加密算法混淆字符串",
                effectiveness=0.95,
                complexity="high",
                technique_type="encryption",
            ),
        ]

    async def generate(
        self, rule: RuleDefinition, matches: List[MatchResult], context: Any
    ) -> List[BypassStrategy]:
        """生成字符串绕过策略"""
        strategies = []

        for match in matches:
            if not match.matched:
                continue

            pattern = self._find_pattern_by_id(rule, match.pattern_id)
            if not pattern:
                continue

            for technique in self.techniques:
                strategy = await self._generate_string_strategy(
                    rule, pattern, match, technique, context
                )
                if strategy:
                    strategies.append(strategy)

        return strategies

    async def _generate_string_strategy(
        self,
        rule: RuleDefinition,
        pattern: PatternDefinition,
        match: MatchResult,
        technique: BypassTechnique,
        context: Any,
    ) -> Optional[BypassStrategy]:
        """生成字符串绕过策略"""
        strategy_id = f"string_{technique.technique_type}_{pattern.id}_{int(time.time())}"

        instructions = []
        code_samples = {}
        confidence = technique.effectiveness

        if technique.technique_type == "base64_encoding":
            instructions = [
                "1. 将敏感字符串进行Base64编码",
                "2. 在运行时解码恢复原始字符串",
                "3. 可以多次编码增加混淆程度",
                "4. 注意处理编码后的长度变化",
            ]

            if match.match_value:
                encoded = base64.b64encode(match.match_value.encode()).decode()
                double_encoded = base64.b64encode(encoded.encode()).decode()

                code_samples = {
                    "base64": f"'{encoded}'",
                    "double_base64": f"'{double_encoded}'",
                    "javascript": f"atob('{encoded}')",
                    "python": f"base64.b64decode('{encoded}').decode()",
                }

        elif technique.technique_type == "hex_encoding":
            instructions = [
                "1. 将字符串转换为十六进制表示",
                "2. 可以添加分隔符进一步混淆",
                "3. 在运行时解码恢复字符串",
                "4. 注意大小写和格式变化",
            ]

            if match.match_value:
                hex_encoded = match.match_value.encode().hex()
                hex_with_sep = "-".join(
                    [hex_encoded[i : i + 2] for i in range(0, len(hex_encoded), 2)]
                )

                code_samples = {
                    "hex": f"'{hex_encoded}'",
                    "hex_separated": f"'{hex_with_sep}'",
                    "javascript": f"decodeURIComponent('{hex_encoded}'.replace(/../g, '%$&'))",
                    "python": f"bytes.fromhex('{hex_encoded}').decode()",
                }

        elif technique.technique_type == "dynamic_construction":
            instructions = [
                "1. 将字符串分解为多个组件",
                "2. 使用函数、循环等动态构造",
                "3. 添加无关计算增加复杂度",
                "4. 确保最终结果正确",
            ]

            if match.match_value:
                # 生成动态构造代码
                chars = list(match.match_value)
                char_codes = [str(ord(c)) for c in chars]

                code_samples = {
                    "char_codes": f"String.fromCharCode({', '.join(char_codes)})",
                    "python": f"''.join([chr(c) for c in [{', '.join(char_codes)}]])",
                    "reverse": f"'{match.match_value[::-1]}'.split('').reverse().join('')",
                }

        return BypassStrategy(
            strategy_id=strategy_id,
            rule_id=rule.id,
            technique=technique,
            confidence=confidence,
            instructions=instructions,
            code_samples=code_samples,
            metadata={
                "pattern_type": pattern.type,
                "original_string": match.match_value,
                "string_length": len(match.match_value),
            },
        )

    def _find_pattern_by_id(
        self, rule: RuleDefinition, pattern_id: str
    ) -> Optional[PatternDefinition]:
        """根据ID查找模式定义"""
        for pattern in rule.patterns:
            if pattern.id == pattern_id:
                return pattern
        return None


class BinaryBypassGenerator(BaseBypassGenerator):
    """二进制模式绕过生成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.techniques = self._initialize_binary_techniques()

    def _initialize_binary_techniques(self) -> List[BypassTechnique]:
        """初始化二进制绕过技术"""
        return [
            BypassTechnique(
                name="字节填充",
                description="在二进制模式中插入无效字节",
                effectiveness=0.7,
                complexity="medium",
                technique_type="byte_padding",
            ),
            BypassTechnique(
                name="指令等价替换",
                description="使用功能等价的指令序列替换",
                effectiveness=0.9,
                complexity="high",
                technique_type="instruction_substitution",
            ),
            BypassTechnique(
                name="加密打包",
                description="对二进制内容进行加密和打包",
                effectiveness=0.95,
                complexity="high",
                technique_type="packing",
            ),
        ]

    async def generate(
        self, rule: RuleDefinition, matches: List[MatchResult], context: Any
    ) -> List[BypassStrategy]:
        """生成二进制绕过策略"""
        strategies = []

        for match in matches:
            if not match.matched:
                continue

            pattern = self._find_pattern_by_id(rule, match.pattern_id)
            if not pattern:
                continue

            for technique in self.techniques:
                strategy = await self._generate_binary_strategy(
                    rule, pattern, match, technique, context
                )
                if strategy:
                    strategies.append(strategy)

        return strategies

    async def _generate_binary_strategy(
        self,
        rule: RuleDefinition,
        pattern: PatternDefinition,
        match: MatchResult,
        technique: BypassTechnique,
        context: Any,
    ) -> Optional[BypassStrategy]:
        """生成二进制绕过策略"""
        strategy_id = f"binary_{technique.technique_type}_{pattern.id}_{int(time.time())}"

        instructions = []
        code_samples = {}
        confidence = technique.effectiveness

        if technique.technique_type == "byte_padding":
            instructions = [
                "1. 识别可以插入无效字节的位置",
                "2. 插入NOP指令或其他无影响字节",
                "3. 确保程序功能不受影响",
                "4. 测试修改后的程序正常运行",
            ]

            code_samples = {
                "nop_insertion": "0x90 (x86 NOP instruction)",
                "random_bytes": "插入随机无效字节",
                "alignment": "使用内存对齐填充",
            }

        elif technique.technique_type == "instruction_substitution":
            instructions = [
                "1. 分析检测的指令序列",
                "2. 查找功能等价的替代指令",
                "3. 重新编译或修改二进制",
                "4. 验证功能正确性",
            ]

            code_samples = {
                "mov_alternatives": "MOV -> PUSH/POP, XOR/XOR",
                "jump_alternatives": "JMP -> CALL/RET",
                "arithmetic": "ADD -> LEA, SUB -> NEG/ADD",
            }

        return BypassStrategy(
            strategy_id=strategy_id,
            rule_id=rule.id,
            technique=technique,
            confidence=confidence,
            instructions=instructions,
            code_samples=code_samples,
            metadata={"pattern_type": pattern.type, "binary_pattern": pattern.value},
        )

    def _find_pattern_by_id(
        self, rule: RuleDefinition, pattern_id: str
    ) -> Optional[PatternDefinition]:
        """根据ID查找模式定义"""
        for pattern in rule.patterns:
            if pattern.id == pattern_id:
                return pattern
        return None


class BypassGenerator:
    """
    绕过策略生成器主类
    ================

    功能：
    - 根据检测规则自动生成绕过策略
    - 支持多种绕过技术
    - 智能评估绕过效果
    - 提供详细的实施指导
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

        # 初始化生成器
        self.generators: Dict[str, BaseBypassGenerator] = {
            "regex": RegexBypassGenerator(self.config.get("regex", {})),
            "string": StringBypassGenerator(self.config.get("string", {})),
            "binary": BinaryBypassGenerator(self.config.get("binary", {})),
        }

        # 配置选项
        self.max_strategies_per_pattern = self.config.get("max_strategies_per_pattern", 5)
        self.min_confidence_threshold = self.config.get("min_confidence_threshold", 0.5)
        self.enable_optimization = self.config.get("enable_optimization", True)

        # 统计信息
        self.statistics = {
            "total_strategies_generated": 0,
            "successful_bypasses": 0,
            "average_confidence": 0.0,
            "technique_usage": {},
        }

        logger.info("绕过策略生成器初始化完成")

    async def generate_bypasses(
        self, rule: RuleDefinition, matches: List[MatchResult], context: Any
    ) -> List[BypassStrategy]:
        """生成绕过策略"""
        if not matches or not any(m.matched for m in matches):
            return []

        all_strategies = []

        # 按模式类型分组
        pattern_groups = self._group_matches_by_pattern_type(rule, matches)

        for pattern_type, pattern_matches in pattern_groups.items():
            generator = self.generators.get(pattern_type)
            if not generator:
                logger.warning(f"不支持的模式类型: {pattern_type}")
                continue

            try:
                strategies = await generator.generate(rule, pattern_matches, context)
                all_strategies.extend(strategies)
            except Exception as e:
                logger.error(f"生成绕过策略失败 {pattern_type}: {e}")

        # 过滤和优化策略
        if self.enable_optimization:
            all_strategies = self._optimize_strategies(all_strategies)

        # 更新统计信息
        self._update_statistics(all_strategies)

        logger.info(f"生成了 {len(all_strategies)} 个绕过策略")
        return all_strategies

    def _group_matches_by_pattern_type(
        self, rule: RuleDefinition, matches: List[MatchResult]
    ) -> Dict[str, List[MatchResult]]:
        """按模式类型分组匹配结果"""
        groups = {}

        for match in matches:
            if not match.matched:
                continue

            # 查找对应的模式定义
            pattern = self._find_pattern_by_id(rule, match.pattern_id)
            if pattern:
                pattern_type = pattern.type
                if pattern_type not in groups:
                    groups[pattern_type] = []
                groups[pattern_type].append(match)

        return groups

    def _find_pattern_by_id(
        self, rule: RuleDefinition, pattern_id: str
    ) -> Optional[PatternDefinition]:
        """根据ID查找模式定义"""
        for pattern in rule.patterns:
            if pattern.id == pattern_id:
                return pattern
        return None

    def _optimize_strategies(self, strategies: List[BypassStrategy]) -> List[BypassStrategy]:
        """优化绕过策略"""
        # 按置信度排序
        strategies.sort(key=lambda s: s.confidence, reverse=True)

        # 过滤低置信度策略
        filtered_strategies = [
            s for s in strategies if s.confidence >= self.min_confidence_threshold
        ]

        # 去除重复策略
        unique_strategies = self._remove_duplicate_strategies(filtered_strategies)

        # 限制每个规则的策略数量
        limited_strategies = self._limit_strategies_per_rule(unique_strategies)

        return limited_strategies

    def _remove_duplicate_strategies(
        self, strategies: List[BypassStrategy]
    ) -> List[BypassStrategy]:
        """去除重复策略"""
        seen = set()
        unique = []

        for strategy in strategies:
            # 创建策略指纹
            fingerprint = (
                f"{strategy.rule_id}_{strategy.technique.name}_{hash(str(strategy.code_samples))}"
            )

            if fingerprint not in seen:
                seen.add(fingerprint)
                unique.append(strategy)

        return unique

    def _limit_strategies_per_rule(self, strategies: List[BypassStrategy]) -> List[BypassStrategy]:
        """限制每个规则的策略数量"""
        rule_counts = {}
        limited = []

        for strategy in strategies:
            rule_id = strategy.rule_id
            current_count = rule_counts.get(rule_id, 0)

            if current_count < self.max_strategies_per_pattern:
                limited.append(strategy)
                rule_counts[rule_id] = current_count + 1

        return limited

    def _update_statistics(self, strategies: List[BypassStrategy]) -> None:
        """更新统计信息"""
        if not strategies:
            return

        self.statistics["total_strategies_generated"] += len(strategies)

        # 计算平均置信度
        total_confidence = sum(s.confidence for s in strategies)
        self.statistics["average_confidence"] = total_confidence / len(strategies)

        # 更新技术使用统计
        for strategy in strategies:
            technique_name = strategy.technique.name
            self.statistics["technique_usage"][technique_name] = (
                self.statistics["technique_usage"].get(technique_name, 0) + 1
            )

    def get_statistics(self) -> Dict[str, Any]:
        """获取生成器统计信息"""
        return {
            **self.statistics,
            "supported_pattern_types": list(self.generators.keys()),
            "max_strategies_per_pattern": self.max_strategies_per_pattern,
            "min_confidence_threshold": self.min_confidence_threshold,
        }

    def export_strategies(self, strategies: List[BypassStrategy], format_type: str = "json") -> str:
        """导出绕过策略"""
        if format_type == "json":
            import json

            strategy_data = []

            for strategy in strategies:
                strategy_data.append(
                    {
                        "strategy_id": strategy.strategy_id,
                        "rule_id": strategy.rule_id,
                        "technique": {
                            "name": strategy.technique.name,
                            "description": strategy.technique.description,
                            "effectiveness": strategy.technique.effectiveness,
                            "complexity": strategy.technique.complexity,
                            "type": strategy.technique.technique_type,
                        },
                        "confidence": strategy.confidence,
                        "instructions": strategy.instructions,
                        "code_samples": strategy.code_samples,
                        "metadata": strategy.metadata,
                        "generated_at": strategy.generated_at.isoformat(),
                    }
                )

            return json.dumps(strategy_data, indent=2, ensure_ascii=False)
        raise ValueError(f"不支持的导出格式: {format_type}")
