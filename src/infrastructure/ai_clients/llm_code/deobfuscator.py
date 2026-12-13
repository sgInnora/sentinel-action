#!/usr/bin/env python3

"""
AI反混淆引擎
============

基于大语言模型的智能代码反混淆，提供：
- 多种混淆技术的自动识别
- AI驱动的反混淆算法
- 混淆模式学习和适应
- 批量反混淆处理
- 反混淆效果评估
"""

import ast
import asyncio
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .code_llm_manager import CodeLanguage, CodeLLMManager, ModelType


logger = logging.getLogger(__name__)


class ObfuscationType(Enum):
    """混淆类型"""

    STRING_ENCRYPTION = "string_encryption"
    CONTROL_FLOW_FLATTENING = "control_flow_flattening"
    IDENTIFIER_RENAMING = "identifier_renaming"
    DEAD_CODE_INSERTION = "dead_code_insertion"
    OPAQUE_PREDICATES = "opaque_predicates"
    API_HIDING = "api_hiding"
    VIRTUALIZATION = "virtualization"
    PACKING = "packing"
    ARITHMETIC_OBFUSCATION = "arithmetic_obfuscation"
    JUNK_CODE = "junk_code"
    UNKNOWN = "unknown"


class DeobfuscationLevel(Enum):
    """反混淆级别"""

    BASIC = "basic"  # 基础反混淆（字符串、简单重命名）
    INTERMEDIATE = "intermediate"  # 中级反混淆（控制流、死代码）
    ADVANCED = "advanced"  # 高级反混淆（复杂混淆、AI辅助）
    EXPERT = "expert"  # 专家级反混淆（全AI驱动）


@dataclass
class ObfuscationPattern:
    """混淆模式"""

    obfuscation_type: ObfuscationType
    pattern_regex: str
    description: str
    confidence_threshold: float = 0.7
    reverse_method: str = "ai_analysis"
    complexity_score: float = 1.0


@dataclass
class DeobfuscationResult:
    """反混淆结果"""

    original_code: str
    deobfuscated_code: str
    obfuscation_types: List[ObfuscationType]
    confidence: float
    processing_time: float
    improvement_score: float
    analysis_report: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class AIDeobfuscator:
    """AI驱动的反混淆引擎"""

    def __init__(self, llm_manager: Optional[CodeLLMManager] = None) -> None:
        """初始化AI反混淆器

        Args:
            llm_manager: LLM管理器实例
        """
        self.llm_manager = llm_manager or CodeLLMManager()

        # 混淆模式库
        self.obfuscation_patterns = self._load_obfuscation_patterns()

        # 反混淆策略
        self.deobfuscation_strategies = {
            DeobfuscationLevel.BASIC: self._basic_deobfuscation,
            DeobfuscationLevel.INTERMEDIATE: self._intermediate_deobfuscation,
            DeobfuscationLevel.ADVANCED: self._advanced_deobfuscation,
            DeobfuscationLevel.EXPERT: self._expert_deobfuscation,
        }

        # 统计信息
        self.statistics = {
            "total_deobfuscations": 0,
            "successful_deobfuscations": 0,
            "obfuscation_type_counts": {},
            "average_improvement_score": 0.0,
            "total_processing_time": 0.0,
        }

        logger.info("AI反混淆引擎初始化完成")

    def _load_obfuscation_patterns(self) -> Dict[ObfuscationType, List[ObfuscationPattern]]:
        """加载混淆模式库"""
        patterns = {
            ObfuscationType.STRING_ENCRYPTION: [
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.STRING_ENCRYPTION,
                    pattern_regex=r"\\x[0-9a-fA-F]{2}",
                    description="十六进制字符串编码",
                    confidence_threshold=0.8,
                ),
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.STRING_ENCRYPTION,
                    pattern_regex=r"chr\(\d+\)",
                    description="字符码转换",
                    confidence_threshold=0.7,
                ),
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.STRING_ENCRYPTION,
                    pattern_regex=r"base64\.b64decode",
                    description="Base64编码字符串",
                    confidence_threshold=0.9,
                ),
            ],
            ObfuscationType.IDENTIFIER_RENAMING: [
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.IDENTIFIER_RENAMING,
                    pattern_regex=r"\b[a-zA-Z]{1,2}[0-9]{1,5}\b",
                    description="短随机标识符",
                    confidence_threshold=0.6,
                ),
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.IDENTIFIER_RENAMING,
                    pattern_regex=r"\b[lI1O0]{3,}\b",
                    description="视觉混淆标识符",
                    confidence_threshold=0.8,
                ),
            ],
            ObfuscationType.CONTROL_FLOW_FLATTENING: [
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.CONTROL_FLOW_FLATTENING,
                    pattern_regex=r"while.*?switch.*?case",
                    description="状态机控制流",
                    confidence_threshold=0.7,
                    complexity_score=3.0,
                )
            ],
            ObfuscationType.DEAD_CODE_INSERTION: [
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.DEAD_CODE_INSERTION,
                    pattern_regex=r"if\s+False\s*:|if\s+0\s*:",
                    description="永远不执行的代码块",
                    confidence_threshold=0.9,
                )
            ],
            ObfuscationType.ARITHMETIC_OBFUSCATION: [
                ObfuscationPattern(
                    obfuscation_type=ObfuscationType.ARITHMETIC_OBFUSCATION,
                    pattern_regex=r"\(\s*\d+\s*[\+\-\*\/\%]\s*\d+\s*\)",
                    description="复杂算术表达式",
                    confidence_threshold=0.6,
                )
            ],
        }

        return patterns

    def _ensure_language_enum(self, language: Any) -> "CodeLanguage":
        """将字符串语言参数安全转换为 CodeLanguage 枚举"""
        if isinstance(language, CodeLanguage):
            return language
        if isinstance(language, str):
            for lang in CodeLanguage:
                if lang.value.lower() == language.lower():
                    return lang
            return CodeLanguage.UNKNOWN
        return CodeLanguage.UNKNOWN

    async def analyze_obfuscation(self, code: str, language: Any) -> Dict[str, Any]:
        """分析代码中的混淆技术

        Args:
            code: 源代码
            language: 编程语言 (CodeLanguage枚举或字符串)

        Returns:
            混淆分析结果
        """
        language = self._ensure_language_enum(language)
        detected_obfuscations = []
        confidence_scores = {}

        try:
            # 1. 模式匹配检测
            for obfuscation_type, patterns in self.obfuscation_patterns.items():
                type_confidence = 0.0
                pattern_matches = []

                for pattern in patterns:
                    matches = re.findall(pattern.pattern_regex, code, re.IGNORECASE | re.DOTALL)
                    if matches:
                        match_confidence = min(1.0, len(matches) / 10.0)  # 基于匹配数量
                        if match_confidence >= pattern.confidence_threshold:
                            pattern_matches.append(
                                {
                                    "pattern": pattern.description,
                                    "matches": len(matches),
                                    "confidence": match_confidence,
                                }
                            )
                            type_confidence = max(type_confidence, match_confidence)

                if pattern_matches:
                    detected_obfuscations.append(obfuscation_type)
                    confidence_scores[obfuscation_type.value] = type_confidence

            # 2. AI增强分析
            ai_analysis = await self._ai_obfuscation_analysis(code, language)

            # 3. 综合评估
            obfuscation_complexity = self._calculate_obfuscation_complexity(
                detected_obfuscations, confidence_scores
            )

            return {
                "detected_obfuscations": [
                    obs.value if hasattr(obs, "value") else str(obs)
                    for obs in detected_obfuscations
                ],
                "confidence_scores": confidence_scores,
                "obfuscation_complexity": obfuscation_complexity,
                "ai_analysis": ai_analysis,
                "recommended_level": self._recommend_deobfuscation_level(obfuscation_complexity),
                "analysis_metadata": {
                    "code_length": len(code),
                    "language": language.value if hasattr(language, "value") else str(language),
                    "detection_time": time.time(),
                },
            }

        except Exception as e:
            logger.error(f"混淆分析失败: {e}")
            return {
                "detected_obfuscations": [],
                "confidence_scores": {},
                "obfuscation_complexity": 0.0,
                "error": str(e),
            }

    async def _ai_obfuscation_analysis(self, code: str, language: Any) -> Dict[str, Any]:
        """AI增强的混淆分析"""
        try:
            language = self._ensure_language_enum(language)
            # 使用LLM进行深度分析
            analysis_result = await self.llm_manager.analyze_code(
                code, language, ModelType.DEOBFUSCATION
            )

            # 提取AI分析结果
            ai_insights = {
                "obfuscation_detected": analysis_result.result.get("obfuscation_detected", False),
                "ai_confidence": analysis_result.confidence,
                "complexity_assessment": analysis_result.result.get(
                    "complexity_assessment", "unknown"
                ),
                "suggested_techniques": analysis_result.result.get("suggested_techniques", []),
                "model_reasoning": analysis_result.result.get("reasoning", ""),
            }

            return ai_insights

        except Exception as e:
            logger.error(f"AI混淆分析失败: {e}")
            return {"obfuscation_detected": False, "ai_confidence": 0.0, "error": str(e)}

    def _calculate_obfuscation_complexity(
        self, obfuscations: List[ObfuscationType], confidence_scores: Dict[str, float]
    ) -> float:
        """计算混淆复杂度"""
        if not obfuscations:
            return 0.0

        # 基础复杂度（基于混淆类型数量）
        base_complexity = len(obfuscations) * 0.2

        # 类型权重
        type_weights = {
            ObfuscationType.STRING_ENCRYPTION: 1.0,
            ObfuscationType.IDENTIFIER_RENAMING: 1.2,
            ObfuscationType.DEAD_CODE_INSERTION: 1.5,
            ObfuscationType.ARITHMETIC_OBFUSCATION: 2.0,
            ObfuscationType.CONTROL_FLOW_FLATTENING: 3.0,
            ObfuscationType.OPAQUE_PREDICATES: 3.5,
            ObfuscationType.API_HIDING: 4.0,
            ObfuscationType.VIRTUALIZATION: 5.0,
        }

        # 加权复杂度计算
        weighted_complexity = 0.0
        for obfuscation in obfuscations:
            weight = type_weights.get(obfuscation, 1.0)
            confidence = confidence_scores.get(obfuscation.value, 0.5)
            weighted_complexity += weight * confidence

        # 归一化到0-10范围
        total_complexity = base_complexity + weighted_complexity
        return min(10.0, total_complexity)

    def _recommend_deobfuscation_level(self, complexity: float) -> DeobfuscationLevel:
        """推荐反混淆级别"""
        if complexity < 2.0:
            return DeobfuscationLevel.BASIC
        if complexity < 5.0:
            return DeobfuscationLevel.INTERMEDIATE
        if complexity < 8.0:
            return DeobfuscationLevel.ADVANCED
        return DeobfuscationLevel.EXPERT

    async def deobfuscate_code(
        self, code: str, language: Optional[Any] = None, level: Optional[DeobfuscationLevel] = None
    ) -> DeobfuscationResult:
        """执行代码反混淆

        Args:
            code: 混淆的代码
            language: 编程语言 (CodeLanguage枚举或字符串)
            level: 反混淆级别（自动推荐如果未指定）

        Returns:
            反混淆结果
        """
        language = self._ensure_language_enum(language)
        start_time = time.time()

        try:
            # 1. 混淆分析
            obfuscation_analysis = await self.analyze_obfuscation(code, language)

            # 2. 确定反混淆级别
            if level is None:
                level = obfuscation_analysis.get("recommended_level", DeobfuscationLevel.BASIC)

            # 3. 执行反混淆
            deobfuscation_strategy = self.deobfuscation_strategies[level]
            deobfuscated_code = await deobfuscation_strategy(code, language, obfuscation_analysis)

            # 4. 计算改进分数
            improvement_score = await self._calculate_improvement_score(
                code, deobfuscated_code, language
            )

            # 5. 生成结果
            processing_time = time.time() - start_time

            result = DeobfuscationResult(
                original_code=code,
                deobfuscated_code=deobfuscated_code,
                obfuscation_types=[
                    (
                        obs
                        if isinstance(obs, ObfuscationType)
                        else (
                            ObfuscationType(obs)
                            if obs in [e.value for e in ObfuscationType]
                            else ObfuscationType.STRING_ENCRYPTION
                        )
                    )
                    for obs in obfuscation_analysis.get("detected_obfuscations", [])
                ],
                confidence=obfuscation_analysis.get("obfuscation_complexity", 0.0) / 10.0,
                processing_time=processing_time,
                improvement_score=improvement_score,
                analysis_report=obfuscation_analysis,
                metadata={
                    "deobfuscation_level": level.value if hasattr(level, "value") else str(level),
                    "original_length": len(code),
                    "deobfuscated_length": len(deobfuscated_code),
                    "language": language.value if hasattr(language, "value") else str(language),
                },
            )

            # 6. 更新统计
            self._update_statistics(result)

            logger.info(
                f"代码反混淆完成，改进分数: {improvement_score:.2f}，耗时: {processing_time:.2f}s"
            )

            return result

        except Exception as e:
            logger.error(f"代码反混淆失败: {e}")
            # 返回失败结果
            return DeobfuscationResult(
                original_code=code,
                deobfuscated_code=code,  # 返回原代码
                obfuscation_types=[],
                confidence=0.0,
                processing_time=time.time() - start_time,
                improvement_score=0.0,
                warnings=[f"反混淆失败: {e}"],
            )

    async def _basic_deobfuscation(
        self, code: str, language: CodeLanguage, analysis: Dict[str, Any]
    ) -> str:
        """基础反混淆"""
        deobfuscated = code

        try:
            # 1. 字符串反混淆
            deobfuscated = await self._deobfuscate_strings(deobfuscated, language)

            # 2. 简单标识符恢复
            deobfuscated = await self._restore_basic_identifiers(deobfuscated, language)

            # 3. 移除简单死代码
            deobfuscated = await self._remove_dead_code(deobfuscated, language)

            return deobfuscated

        except Exception as e:
            logger.error(f"基础反混淆失败: {e}")
            return code

    async def _intermediate_deobfuscation(
        self, code: str, language: CodeLanguage, analysis: Dict[str, Any]
    ) -> str:
        """中级反混淆"""
        deobfuscated = await self._basic_deobfuscation(code, language, analysis)

        try:
            # 4. 算术表达式简化
            deobfuscated = await self._simplify_arithmetic_expressions(deobfuscated, language)

            # 5. 控制流简化
            deobfuscated = await self._simplify_control_flow(deobfuscated, language)

            # 6. 不透明谓词移除
            deobfuscated = await self._remove_opaque_predicates(deobfuscated, language)

            return deobfuscated

        except Exception as e:
            logger.error(f"中级反混淆失败: {e}")
            return deobfuscated

    async def _advanced_deobfuscation(
        self, code: str, language: CodeLanguage, analysis: Dict[str, Any]
    ) -> str:
        """高级反混淆"""
        deobfuscated = await self._intermediate_deobfuscation(code, language, analysis)

        try:
            # 7. AI辅助反混淆
            ai_deobfuscated = await self._ai_assisted_deobfuscation(deobfuscated, language)
            if ai_deobfuscated:
                deobfuscated = ai_deobfuscated

            # 8. 语义分析恢复
            deobfuscated = await self._semantic_restoration(deobfuscated, language)

            return deobfuscated

        except Exception as e:
            logger.error(f"高级反混淆失败: {e}")
            return deobfuscated

    async def _expert_deobfuscation(
        self, code: str, language: CodeLanguage, analysis: Dict[str, Any]
    ) -> str:
        """专家级反混淆（全AI驱动）"""
        try:
            # 使用AI进行完全的反混淆
            result = await self.llm_manager.analyze_code(code, language, ModelType.DEOBFUSCATION)

            ai_deobfuscated = result.result.get("deobfuscated_code", "")

            if ai_deobfuscated and len(ai_deobfuscated) > 0:
                return ai_deobfuscated
            # 回退到高级反混淆
            return await self._advanced_deobfuscation(code, language, analysis)

        except Exception as e:
            logger.error(f"专家级反混淆失败: {e}")
            # 回退到高级反混淆
            return await self._advanced_deobfuscation(code, language, analysis)

    async def _deobfuscate_strings(self, code: str, language: CodeLanguage) -> str:
        """字符串反混淆"""
        # 处理十六进制编码字符串
        hex_pattern = r"\\x([0-9a-fA-F]{2})"

        def hex_replacer(match: Any) -> Any:
            hex_value = match.group(1)
            try:
                char = chr(int(hex_value, 16))
                return char if char.isprintable() else match.group(0)
            except ValueError:
                return match.group(0)

        deobfuscated = re.sub(hex_pattern, hex_replacer, code)

        # 处理chr()函数
        chr_pattern = r"chr\((\d+)\)"

        def chr_replacer(match: Any) -> Any:
            char_code = int(match.group(1))
            try:
                if 32 <= char_code <= 126:  # 可打印ASCII字符
                    return f'"{chr(char_code)}"'
            except ValueError:
                pass
            return match.group(0)

        deobfuscated = re.sub(chr_pattern, chr_replacer, deobfuscated)

        return deobfuscated

    async def _restore_basic_identifiers(self, code: str, language: CodeLanguage) -> str:
        """基础标识符恢复"""
        # 这里可以实现基于上下文的标识符恢复
        # 现在只是简单的示例实现

        # 恢复常见的混淆变量名
        common_mappings = {
            r"\bl{3,}\b": "long_var",
            r"\bI{3,}\b": "index_var",
            r"\bO{3,}\b": "object_var",
            r"\b[a-z]\d{3,}\b": lambda m: f"var_{m.group(0)[-3:]}",
        }

        deobfuscated = code
        for pattern, replacement in common_mappings.items():
            if callable(replacement):
                deobfuscated = re.sub(pattern, replacement, deobfuscated)
            else:
                deobfuscated = re.sub(pattern, replacement, deobfuscated)

        return deobfuscated

    async def _remove_dead_code(self, code: str, language: CodeLanguage) -> str:
        """移除死代码"""
        # 移除永远不会执行的代码块
        dead_patterns = [
            r"if\s+False\s*:.*?(?=\n[^\s])",  # if False: 块
            r"if\s+0\s*:.*?(?=\n[^\s])",  # if 0: 块
            r"while\s+False\s*:.*?(?=\n[^\s])",  # while False: 块
        ]

        deobfuscated = code
        for pattern in dead_patterns:
            deobfuscated = re.sub(pattern, "", deobfuscated, flags=re.DOTALL)

        return deobfuscated

    async def _simplify_arithmetic_expressions(self, code: str, language: CodeLanguage) -> str:
        """简化算术表达式"""
        # 计算简单的算术表达式
        arith_pattern = r"\(\s*(\d+)\s*([\+\-\*\/\%])\s*(\d+)\s*\)"

        def arith_replacer(match: Any) -> Any:
            try:
                left = int(match.group(1))
                op = match.group(2)
                right = int(match.group(3))

                if op == "+":
                    result = left + right
                elif op == "-":
                    result = left - right
                elif op == "*":
                    result = left * right
                elif op == "/":
                    result = left // right if right != 0 else left
                elif op == "%":
                    result = left % right if right != 0 else left
                else:
                    return match.group(0)

                return str(result)
            except (ValueError, ZeroDivisionError):
                return match.group(0)

        return re.sub(arith_pattern, arith_replacer, code)

    async def _simplify_control_flow(self, code: str, language: CodeLanguage) -> str:
        """简化控制流"""
        # 这里可以实现更复杂的控制流简化
        # 现在只是简单示例
        return code

    async def _remove_opaque_predicates(self, code: str, language: CodeLanguage) -> str:
        """移除不透明谓词"""
        # 移除总是为True或False的条件
        opaque_patterns = [
            (r"if\s+True\s*:", ""),
            (r"if\s+1\s*:", ""),
            (r"elif\s+False\s*:.*?(?=elif|else|$)", ""),
            (r"elif\s+0\s*:.*?(?=elif|else|$)", ""),
        ]

        deobfuscated = code
        for pattern, replacement in opaque_patterns:
            deobfuscated = re.sub(pattern, replacement, deobfuscated, flags=re.DOTALL)

        return deobfuscated

    async def _ai_assisted_deobfuscation(self, code: str, language: CodeLanguage) -> Optional[str]:
        """AI辅助反混淆"""
        try:
            result = await self.llm_manager.analyze_code(code, language, ModelType.DEOBFUSCATION)

            return result.result.get("deobfuscated_code", None)

        except Exception as e:
            logger.error(f"AI辅助反混淆失败: {e}")
            return None

    async def _semantic_restoration(self, code: str, language: CodeLanguage) -> str:
        """语义恢复"""
        # 这里可以实现基于语义分析的代码恢复
        # 现在只返回原代码
        return code

    async def _calculate_improvement_score(
        self, original: str, deobfuscated: str, language: CodeLanguage
    ) -> float:
        """计算反混淆改进分数"""
        try:
            # 1. 长度比较（一般反混淆后代码会变短）
            length_ratio = len(deobfuscated) / len(original) if original else 1.0
            length_score = max(0.0, 1.0 - abs(length_ratio - 0.8))  # 期望80%长度

            # 2. 可读性评估（基于关键词密度）
            readability_keywords = [
                "def ",
                "class ",
                "import ",
                "for ",
                "while ",
                "if ",
                "else:",
                "return",
                "print",
                "len(",
                "str(",
                "int(",
                "float(",
            ]

            original_keyword_count = sum(original.count(kw) for kw in readability_keywords)
            deobfuscated_keyword_count = sum(deobfuscated.count(kw) for kw in readability_keywords)

            keyword_improvement = (deobfuscated_keyword_count - original_keyword_count) / max(
                1, original_keyword_count
            )
            readability_score = max(0.0, min(1.0, 0.5 + keyword_improvement))

            # 3. 混淆特征减少
            obfuscation_indicators = [
                r"\\x[0-9a-fA-F]{2}",  # 十六进制编码
                r"chr\(\d+\)",  # chr函数
                r"[lI1O0]{3,}",  # 视觉混淆
                r"if\s+False\s*:",  # 死代码
            ]

            original_obf_count = sum(
                len(re.findall(pattern, original)) for pattern in obfuscation_indicators
            )
            deobfuscated_obf_count = sum(
                len(re.findall(pattern, deobfuscated)) for pattern in obfuscation_indicators
            )

            obfuscation_reduction = (original_obf_count - deobfuscated_obf_count) / max(
                1, original_obf_count
            )
            obfuscation_score = max(0.0, obfuscation_reduction)

            # 4. 综合分数
            total_score = length_score * 0.3 + readability_score * 0.4 + obfuscation_score * 0.3

            return round(total_score, 3)

        except Exception as e:
            logger.error(f"改进分数计算失败: {e}")
            return 0.0

    def _update_statistics(self, result: DeobfuscationResult) -> None:
        """更新统计信息"""
        self.statistics["total_deobfuscations"] += 1

        if result.improvement_score > 0.1:  # 认为有效的反混淆
            self.statistics["successful_deobfuscations"] += 1

        # 更新混淆类型统计
        for obf_type in result.obfuscation_types:
            type_name = obf_type.value
            self.statistics["obfuscation_type_counts"][type_name] = (
                self.statistics["obfuscation_type_counts"].get(type_name, 0) + 1
            )

        # 更新平均改进分数
        current_avg = self.statistics["average_improvement_score"]
        total_deobf = self.statistics["total_deobfuscations"]
        new_avg = (current_avg * (total_deobf - 1) + result.improvement_score) / total_deobf
        self.statistics["average_improvement_score"] = round(new_avg, 3)

        # 更新处理时间
        self.statistics["total_processing_time"] += result.processing_time

    async def batch_deobfuscate(
        self,
        code_samples: List[Tuple[str, CodeLanguage]],
        level: Optional[DeobfuscationLevel] = None,
    ) -> List[DeobfuscationResult]:
        """批量反混淆

        Args:
            code_samples: 代码样本列表 [(code, language), ...]
            level: 反混淆级别

        Returns:
            反混淆结果列表
        """
        results = []

        # 并发处理提高效率
        tasks = [self.deobfuscate_code(code, language, level) for code, language in code_samples]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"批量反混淆第 {i} 个样本失败: {result}")
                # 创建失败结果
                code, language = code_samples[i]
                error_result = DeobfuscationResult(
                    original_code=code,
                    deobfuscated_code=code,
                    obfuscation_types=[],
                    confidence=0.0,
                    processing_time=0.0,
                    improvement_score=0.0,
                    warnings=[f"处理失败: {result}"],
                )
                processed_results.append(error_result)
            else:
                processed_results.append(result)

        return processed_results

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = self.statistics.copy()

        # 计算成功率
        if stats["total_deobfuscations"] > 0:
            stats["success_rate"] = (
                stats["successful_deobfuscations"] / stats["total_deobfuscations"]
            )
        else:
            stats["success_rate"] = 0.0

        # 计算平均处理时间
        if stats["total_deobfuscations"] > 0:
            stats["average_processing_time"] = (
                stats["total_processing_time"] / stats["total_deobfuscations"]
            )
        else:
            stats["average_processing_time"] = 0.0

        # 添加支持的混淆类型
        stats["supported_obfuscation_types"] = [obf_type.value for obf_type in ObfuscationType]
        stats["deobfuscation_levels"] = [level.value for level in DeobfuscationLevel]

        return stats


# 便捷函数
async def deobfuscate_code_ai(
    code: str, language: str = "unknown", level: str = "basic"
) -> Dict[str, Any]:
    """便捷的AI反混淆函数

    Args:
        code: 混淆的代码
        language: 编程语言
        level: 反混淆级别

    Returns:
        反混淆结果字典
    """
    deobfuscator = AIDeobfuscator()

    # 转换参数
    lang_enum = CodeLanguage.UNKNOWN
    for lang in CodeLanguage:
        if lang.value.lower() == language.lower():
            lang_enum = lang
            break

    level_enum = DeobfuscationLevel.BASIC
    for deobf_level in DeobfuscationLevel:
        if deobf_level.value.lower() == level.lower():
            level_enum = deobf_level
            break

    result = await deobfuscator.deobfuscate_code(code, lang_enum, level_enum)

    # 转换为字典格式
    return {
        "original_code": result.original_code,
        "deobfuscated_code": result.deobfuscated_code,
        "obfuscation_types": [obf.value for obf in result.obfuscation_types],
        "confidence": result.confidence,
        "improvement_score": result.improvement_score,
        "processing_time": result.processing_time,
        "warnings": result.warnings,
        "metadata": result.metadata,
    }
