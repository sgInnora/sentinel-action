#!/usr/bin/env python3
"""
规则验证器模块
=============

验证自定义规则的正确性、安全性和性能，确保规则质量和系统稳定性。
"""

import asyncio
import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .rule_parser import PatternDefinition, RuleDefinition


logger = logging.getLogger(__name__)


@dataclass
class ValidationError:
    """验证错误"""

    error_type: str
    severity: str  # low, medium, high, critical
    message: str
    field: str = ""
    suggestion: str = ""


@dataclass
class ValidationResult:
    """验证结果"""

    is_valid: bool
    score: float  # 0.0-1.0
    errors: List[ValidationError] = field(default_factory=list)
    warnings: List[ValidationError] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    validation_time_ms: float = 0.0


class BaseValidator(ABC):
    """验证器基类"""

    @abstractmethod
    async def validate(self, rule: RuleDefinition) -> ValidationResult:
        """验证规则"""
        pass


class SyntaxValidator(BaseValidator):
    """语法验证器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.max_pattern_complexity = self.config.get("max_pattern_complexity", 1000)
        self.max_patterns_per_rule = self.config.get("max_patterns_per_rule", 100)

    async def validate(self, rule: RuleDefinition) -> ValidationResult:
        """验证规则语法"""
        start_time = time.time()
        errors = []
        warnings = []
        score = 1.0

        try:
            # 验证基本字段
            await self._validate_basic_fields(rule, errors)

            # 验证模式定义
            await self._validate_patterns(rule, errors, warnings)

            # 验证规则逻辑
            await self._validate_rule_logic(rule, errors, warnings)

            # 计算分数
            if errors:
                critical_errors = sum(1 for e in errors if e.severity == "critical")
                high_errors = sum(1 for e in errors if e.severity == "high")
                medium_errors = sum(1 for e in errors if e.severity == "medium")

                score = max(
                    0.0, 1.0 - (critical_errors * 0.5 + high_errors * 0.3 + medium_errors * 0.1)
                )

        except Exception as e:
            logger.error(f"语法验证异常: {e}")
            errors.append(
                ValidationError(
                    error_type="validation_exception",
                    severity="critical",
                    message=f"验证过程发生异常: {e}",
                    suggestion="检查规则格式和内容",
                )
            )
            score = 0.0

        execution_time = (time.time() - start_time) * 1000

        return ValidationResult(
            is_valid=len([e for e in errors if e.severity in ["critical", "high"]]) == 0,
            score=score,
            errors=errors,
            warnings=warnings,
            metadata={
                "validator": "syntax",
                "patterns_count": len(rule.patterns),
                "rule_complexity": self._calculate_rule_complexity(rule),
            },
            validation_time_ms=execution_time,
        )

    async def _validate_basic_fields(
        self, rule: RuleDefinition, errors: List[ValidationError]
    ) -> None:
        """验证基本字段"""
        # ID验证
        if not rule.id:
            errors.append(
                ValidationError(
                    error_type="missing_field",
                    severity="critical",
                    message="规则ID不能为空",
                    field="id",
                    suggestion="提供唯一的规则ID",
                )
            )
        elif not re.match(r"^[a-zA-Z0-9_-]+$", rule.id):
            errors.append(
                ValidationError(
                    error_type="invalid_format",
                    severity="high",
                    message="规则ID只能包含字母、数字、下划线和连字符",
                    field="id",
                    suggestion="使用符合要求的ID格式",
                )
            )

        # 名称验证
        if not rule.name:
            errors.append(
                ValidationError(
                    error_type="missing_field",
                    severity="high",
                    message="规则名称不能为空",
                    field="name",
                    suggestion="提供描述性的规则名称",
                )
            )
        elif len(rule.name) > 200:
            errors.append(
                ValidationError(
                    error_type="field_too_long",
                    severity="medium",
                    message="规则名称过长",
                    field="name",
                    suggestion="将名称控制在200字符以内",
                )
            )

        # 描述验证
        if not rule.description:
            errors.append(
                ValidationError(
                    error_type="missing_field",
                    severity="medium",
                    message="规则描述不能为空",
                    field="description",
                    suggestion="提供详细的规则描述",
                )
            )

        # 类型验证
        valid_types = ["detection", "bypass", "behavior", "signature", "heuristic", "custom"]
        if rule.type not in valid_types:
            errors.append(
                ValidationError(
                    error_type="invalid_value",
                    severity="high",
                    message=f"无效的规则类型: {rule.type}",
                    field="type",
                    suggestion=f"使用有效类型: {', '.join(valid_types)}",
                )
            )

        # 严重程度验证
        valid_severities = ["low", "medium", "high", "critical"]
        if rule.severity not in valid_severities:
            errors.append(
                ValidationError(
                    error_type="invalid_value",
                    severity="medium",
                    message=f"无效的严重程度: {rule.severity}",
                    field="severity",
                    suggestion=f"使用有效级别: {', '.join(valid_severities)}",
                )
            )

    async def _validate_patterns(
        self, rule: RuleDefinition, errors: List[ValidationError], warnings: List[ValidationError]
    ):
        """验证模式定义"""
        if not rule.patterns:
            errors.append(
                ValidationError(
                    error_type="missing_patterns",
                    severity="critical",
                    message="规则必须包含至少一个模式",
                    field="patterns",
                    suggestion="添加检测模式",
                )
            )
            return

        if len(rule.patterns) > self.max_patterns_per_rule:
            warnings.append(
                ValidationError(
                    error_type="too_many_patterns",
                    severity="medium",
                    message=f"模式数量过多: {len(rule.patterns)}",
                    field="patterns",
                    suggestion=f"建议控制在{self.max_patterns_per_rule}个以内",
                )
            )

        # 验证每个模式
        pattern_ids = set()
        for i, pattern in enumerate(rule.patterns):
            await self._validate_single_pattern(pattern, i, errors, warnings, pattern_ids)

    async def _validate_single_pattern(
        self,
        pattern: PatternDefinition,
        index: int,
        errors: List[ValidationError],
        warnings: List[ValidationError],
        pattern_ids: Set[str],
    ):
        """验证单个模式"""
        field_prefix = f"patterns[{index}]"

        # ID唯一性验证
        if pattern.id in pattern_ids:
            errors.append(
                ValidationError(
                    error_type="duplicate_id",
                    severity="high",
                    message=f"重复的模式ID: {pattern.id}",
                    field=f"{field_prefix}.id",
                    suggestion="确保模式ID唯一",
                )
            )
        else:
            pattern_ids.add(pattern.id)

        # 类型验证
        valid_types = ["regex", "string", "binary", "hash", "yara", "signature"]
        if pattern.type not in valid_types:
            errors.append(
                ValidationError(
                    error_type="invalid_type",
                    severity="high",
                    message=f"无效的模式类型: {pattern.type}",
                    field=f"{field_prefix}.type",
                    suggestion=f"使用有效类型: {', '.join(valid_types)}",
                )
            )

        # 值验证
        if not pattern.value:
            errors.append(
                ValidationError(
                    error_type="empty_value",
                    severity="critical",
                    message="模式值不能为空",
                    field=f"{field_prefix}.value",
                    suggestion="提供有效的模式值",
                )
            )
        else:
            await self._validate_pattern_value(pattern, field_prefix, errors, warnings)

        # 权重验证
        if not (0.0 <= pattern.weight <= 10.0):
            errors.append(
                ValidationError(
                    error_type="invalid_weight",
                    severity="medium",
                    message=f"模式权重超出范围: {pattern.weight}",
                    field=f"{field_prefix}.weight",
                    suggestion="权重应在0.0-10.0之间",
                )
            )

    async def _validate_pattern_value(
        self,
        pattern: PatternDefinition,
        field_prefix: str,
        errors: List[ValidationError],
        warnings: List[ValidationError],
    ):
        """验证模式值"""
        if pattern.type == "regex":
            await self._validate_regex_pattern(pattern, field_prefix, errors, warnings)
        elif pattern.type == "binary":
            await self._validate_binary_pattern(pattern, field_prefix, errors, warnings)
        elif pattern.type == "hash":
            await self._validate_hash_pattern(pattern, field_prefix, errors, warnings)

    async def _validate_regex_pattern(
        self,
        pattern: PatternDefinition,
        field_prefix: str,
        errors: List[ValidationError],
        warnings: List[ValidationError],
    ):
        """验证正则表达式模式"""
        try:
            compiled = re.compile(pattern.value)

            # 复杂度检查
            complexity = len(pattern.value)
            if complexity > self.max_pattern_complexity:
                warnings.append(
                    ValidationError(
                        error_type="high_complexity",
                        severity="medium",
                        message=f"正则表达式复杂度过高: {complexity}",
                        field=f"{field_prefix}.value",
                        suggestion="简化正则表达式或分解为多个模式",
                    )
                )

            # 危险模式检查
            dangerous_patterns = [
                (r"\.\*\.\*", "多个贪婪匹配可能导致回溯"),
                (r"\.\+\.\+", "多个贪婪匹配可能导致回溯"),
                (r"\([^)]*\)\+", "嵌套量词可能导致性能问题"),
            ]

            for danger_pattern, warning_msg in dangerous_patterns:
                if re.search(danger_pattern, pattern.value):
                    warnings.append(
                        ValidationError(
                            error_type="potential_performance_issue",
                            severity="medium",
                            message=warning_msg,
                            field=f"{field_prefix}.value",
                            suggestion="优化正则表达式避免性能问题",
                        )
                    )

        except re.error as e:
            errors.append(
                ValidationError(
                    error_type="invalid_regex",
                    severity="critical",
                    message=f"无效的正则表达式: {e}",
                    field=f"{field_prefix}.value",
                    suggestion="修正正则表达式语法错误",
                )
            )

    async def _validate_binary_pattern(
        self,
        pattern: PatternDefinition,
        field_prefix: str,
        errors: List[ValidationError],
        warnings: List[ValidationError],
    ):
        """验证二进制模式"""
        try:
            # 清理格式
            clean_pattern = pattern.value.replace(" ", "").replace("-", "").replace(":", "")

            # 长度检查
            if len(clean_pattern) % 2 != 0:
                errors.append(
                    ValidationError(
                        error_type="invalid_format",
                        severity="high",
                        message="二进制模式长度必须是偶数",
                        field=f"{field_prefix}.value",
                        suggestion="确保十六进制字符成对出现",
                    )
                )
                return

            # 十六进制验证
            bytes.fromhex(clean_pattern)

            # 长度警告
            if len(clean_pattern) > 200:
                warnings.append(
                    ValidationError(
                        error_type="long_pattern",
                        severity="low",
                        message="二进制模式较长，可能影响性能",
                        field=f"{field_prefix}.value",
                        suggestion="考虑使用较短的关键特征",
                    )
                )

        except ValueError as e:
            errors.append(
                ValidationError(
                    error_type="invalid_hex",
                    severity="high",
                    message=f"无效的十六进制格式: {e}",
                    field=f"{field_prefix}.value",
                    suggestion="使用有效的十六进制字符",
                )
            )

    async def _validate_hash_pattern(
        self,
        pattern: PatternDefinition,
        field_prefix: str,
        errors: List[ValidationError],
        warnings: List[ValidationError],
    ):
        """验证哈希模式"""
        algorithm = pattern.options.get("algorithm", "md5").lower()

        # 算法验证
        valid_algorithms = ["md5", "sha1", "sha256", "sha512"]
        if algorithm not in valid_algorithms:
            errors.append(
                ValidationError(
                    error_type="invalid_algorithm",
                    severity="high",
                    message=f"不支持的哈希算法: {algorithm}",
                    field=f"{field_prefix}.options.algorithm",
                    suggestion=f"使用支持的算法: {', '.join(valid_algorithms)}",
                )
            )
            return

        # 长度验证
        expected_lengths = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}

        expected_length = expected_lengths[algorithm]
        actual_length = len(pattern.value.replace(" ", "").replace("-", ""))

        if actual_length != expected_length:
            errors.append(
                ValidationError(
                    error_type="invalid_length",
                    severity="high",
                    message=f"{algorithm.upper()}哈希长度错误: {actual_length}, 期望: {expected_length}",
                    field=f"{field_prefix}.value",
                    suggestion=f"确保{algorithm.upper()}哈希值长度为{expected_length}字符",
                )
            )

        # 格式验证
        clean_hash = pattern.value.replace(" ", "").replace("-", "").lower()
        if not re.match(r"^[a-f0-9]+$", clean_hash):
            errors.append(
                ValidationError(
                    error_type="invalid_format",
                    severity="high",
                    message="哈希值包含无效字符",
                    field=f"{field_prefix}.value",
                    suggestion="哈希值只能包含0-9和a-f字符",
                )
            )

    async def _validate_rule_logic(
        self, rule: RuleDefinition, errors: List[ValidationError], warnings: List[ValidationError]
    ):
        """验证规则逻辑"""
        # 匹配逻辑验证
        valid_logics = ["any", "all", "majority"]
        if rule.match_logic not in valid_logics:
            errors.append(
                ValidationError(
                    error_type="invalid_logic",
                    severity="medium",
                    message=f"无效的匹配逻辑: {rule.match_logic}",
                    field="match_logic",
                    suggestion=f"使用有效逻辑: {', '.join(valid_logics)}",
                )
            )

        # 权重逻辑检查
        if rule.match_logic == "majority":
            total_patterns = len(rule.patterns)
            if total_patterns < 3:
                warnings.append(
                    ValidationError(
                        error_type="insufficient_patterns",
                        severity="low",
                        message="使用'majority'逻辑建议至少3个模式",
                        field="match_logic",
                        suggestion="增加更多模式或使用'any'/'all'逻辑",
                    )
                )

    def _calculate_rule_complexity(self, rule: RuleDefinition) -> int:
        """计算规则复杂度"""
        complexity = 0

        # 基础复杂度
        complexity += len(rule.patterns) * 10

        # 模式复杂度
        for pattern in rule.patterns:
            if pattern.type == "regex":
                complexity += len(pattern.value)
            elif pattern.type == "binary":
                complexity += len(pattern.value) // 2
            else:
                complexity += len(pattern.value) // 4

        return complexity


class PerformanceValidator(BaseValidator):
    """性能验证器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.max_execution_time_ms = self.config.get("max_execution_time_ms", 1000)
        self.test_data_size = self.config.get("test_data_size", 10 * 1024)  # 10KB

    async def validate(self, rule: RuleDefinition) -> ValidationResult:
        """验证规则性能"""
        start_time = time.time()
        errors = []
        warnings = []
        score = 1.0

        try:
            # 生成测试数据
            test_data = self._generate_test_data()

            # 性能测试
            execution_times = []
            for _ in range(5):  # 运行5次取平均值
                exec_start = time.time()

                # 模拟模式匹配
                await self._simulate_pattern_matching(rule, test_data)

                exec_time = (time.time() - exec_start) * 1000
                execution_times.append(exec_time)

            avg_execution_time = sum(execution_times) / len(execution_times)

            # 性能评估
            if avg_execution_time > self.max_execution_time_ms:
                errors.append(
                    ValidationError(
                        error_type="performance_issue",
                        severity="high",
                        message=f"执行时间过长: {avg_execution_time:.2f}ms",
                        suggestion="优化模式或减少复杂度",
                    )
                )
                score *= 0.5
            elif avg_execution_time > self.max_execution_time_ms * 0.7:
                warnings.append(
                    ValidationError(
                        error_type="performance_warning",
                        severity="medium",
                        message=f"执行时间较长: {avg_execution_time:.2f}ms",
                        suggestion="考虑优化性能",
                    )
                )
                score *= 0.8

        except Exception as e:
            logger.error(f"性能验证异常: {e}")
            errors.append(
                ValidationError(
                    error_type="performance_test_failed",
                    severity="medium",
                    message=f"性能测试失败: {e}",
                    suggestion="检查规则实现",
                )
            )
            score = 0.5

        validation_time = (time.time() - start_time) * 1000

        return ValidationResult(
            is_valid=len(errors) == 0,
            score=score,
            errors=errors,
            warnings=warnings,
            metadata={
                "validator": "performance",
                "avg_execution_time_ms": (
                    avg_execution_time if "avg_execution_time" in locals() else 0
                ),
                "test_data_size": self.test_data_size,
            },
            validation_time_ms=validation_time,
        )

    def _generate_test_data(self) -> bytes:
        """生成测试数据"""
        import random
        import string

        # 生成随机文本数据
        text_data = "".join(
            random.choices(
                string.ascii_letters + string.digits + string.punctuation + " \n\t",
                k=self.test_data_size // 2,
            )
        )

        # 生成随机二进制数据
        binary_data = bytes([random.randint(0, 255) for _ in range(self.test_data_size // 2)])

        return text_data.encode() + binary_data

    async def _simulate_pattern_matching(self, rule: RuleDefinition, test_data: bytes) -> None:
        """模拟模式匹配"""
        for pattern in rule.patterns:
            if pattern.type == "regex":
                try:
                    text_data = test_data.decode("utf-8", errors="ignore")
                    re.search(pattern.value, text_data)
                except Exception:
                    pass
            elif pattern.type == "string":
                try:
                    text_data = test_data.decode("utf-8", errors="ignore")
                    text_data.find(pattern.value)
                except Exception:
                    pass
            elif pattern.type == "binary":
                try:
                    pattern_bytes = bytes.fromhex(pattern.value.replace(" ", ""))
                    test_data.find(pattern_bytes)
                except Exception:
                    pass


class SecurityValidator(BaseValidator):
    """安全验证器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

    async def validate(self, rule: RuleDefinition) -> ValidationResult:
        """验证规则安全性"""
        start_time = time.time()
        errors = []
        warnings = []
        score = 1.0

        try:
            # 检查潜在的安全风险
            await self._check_code_injection(rule, errors, warnings)
            await self._check_resource_consumption(rule, errors, warnings)
            await self._check_information_leakage(rule, errors, warnings)

        except Exception as e:
            logger.error(f"安全验证异常: {e}")
            errors.append(
                ValidationError(
                    error_type="security_validation_failed",
                    severity="high",
                    message=f"安全验证失败: {e}",
                    suggestion="检查规则安全性",
                )
            )
            score = 0.5

        # 计算安全分数
        critical_issues = sum(1 for e in errors if e.severity == "critical")
        high_issues = sum(1 for e in errors if e.severity == "high")

        if critical_issues > 0:
            score = 0.0
        elif high_issues > 0:
            score *= 0.3

        validation_time = (time.time() - start_time) * 1000

        return ValidationResult(
            is_valid=critical_issues == 0 and high_issues == 0,
            score=score,
            errors=errors,
            warnings=warnings,
            metadata={"validator": "security", "security_issues": len(errors)},
            validation_time_ms=validation_time,
        )

    async def _check_code_injection(
        self, rule: RuleDefinition, errors: List[ValidationError], warnings: List[ValidationError]
    ):
        """检查代码注入风险"""
        dangerous_patterns = [
            "eval",
            "exec",
            "system",
            "shell_exec",
            "passthru",
            "__import__",
            "compile",
            "execfile",
        ]

        for pattern in rule.patterns:
            pattern_lower = pattern.value.lower()
            for dangerous in dangerous_patterns:
                if dangerous in pattern_lower:
                    warnings.append(
                        ValidationError(
                            error_type="potential_code_injection",
                            severity="medium",
                            message=f"模式包含潜在危险函数: {dangerous}",
                            field=f"patterns.{pattern.id}",
                            suggestion="确认模式安全性",
                        )
                    )

    async def _check_resource_consumption(
        self, rule: RuleDefinition, errors: List[ValidationError], warnings: List[ValidationError]
    ):
        """检查资源消耗风险"""
        # 检查正则表达式灾难性回溯
        for pattern in rule.patterns:
            if pattern.type == "regex":
                # 简单的灾难性回溯检测
                if re.search(r"\([^)]*\*[^)]*\)[*+]", pattern.value):
                    warnings.append(
                        ValidationError(
                            error_type="catastrophic_backtracking",
                            severity="high",
                            message="正则表达式可能导致灾难性回溯",
                            field=f"patterns.{pattern.id}",
                            suggestion="优化正则表达式避免性能问题",
                        )
                    )

    async def _check_information_leakage(
        self, rule: RuleDefinition, errors: List[ValidationError], warnings: List[ValidationError]
    ):
        """检查信息泄露风险"""
        sensitive_keywords = [
            "password",
            "secret",
            "key",
            "token",
            "credential",
            "private",
            "confidential",
            "api_key",
        ]

        # 检查规则描述和元数据
        text_to_check = f"{rule.description} {rule.metadata}"
        text_lower = text_to_check.lower()

        for sensitive in sensitive_keywords:
            if sensitive in text_lower:
                warnings.append(
                    ValidationError(
                        error_type="potential_info_leakage",
                        severity="low",
                        message=f"规则可能包含敏感信息: {sensitive}",
                        suggestion="避免在规则中包含敏感信息",
                    )
                )


class RuleValidator:
    """
    规则验证器主类
    ============

    功能：
    - 多维度规则验证
    - 综合质量评分
    - 详细错误报告
    - 性能和安全检查
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

        # 初始化验证器
        self.validators = [
            SyntaxValidator(self.config.get("syntax", {})),
            PerformanceValidator(self.config.get("performance", {})),
            SecurityValidator(self.config.get("security", {})),
        ]

        # 配置选项
        self.enable_all_validators = self.config.get("enable_all_validators", True)
        self.fail_on_critical = self.config.get("fail_on_critical", True)
        self.min_score_threshold = self.config.get("min_score_threshold", 0.7)

        # 统计信息
        self.statistics = {
            "total_validations": 0,
            "passed_validations": 0,
            "failed_validations": 0,
            "average_score": 0.0,
            "common_errors": {},
        }

        logger.info("规则验证器初始化完成")

    async def validate_rule(self, rule: RuleDefinition) -> ValidationResult:
        """验证单个规则"""
        start_time = time.time()

        all_errors = []
        all_warnings = []
        scores = []
        validation_metadata = {}

        # 运行所有验证器
        for validator in self.validators:
            try:
                result = await validator.validate(rule)

                all_errors.extend(result.errors)
                all_warnings.extend(result.warnings)
                scores.append(result.score)

                # 合并元数据
                validator_name = result.metadata.get("validator", "unknown")
                validation_metadata[validator_name] = result.metadata

            except Exception as e:
                logger.error(f"验证器执行失败: {e}")
                all_errors.append(
                    ValidationError(
                        error_type="validator_failed",
                        severity="high",
                        message=f"验证器执行失败: {e}",
                        suggestion="检查规则格式",
                    )
                )
                scores.append(0.0)

        # 计算综合分数
        overall_score = sum(scores) / len(scores) if scores else 0.0

        # 判断是否通过验证
        critical_errors = [e for e in all_errors if e.severity == "critical"]
        high_errors = [e for e in all_errors if e.severity == "high"]

        is_valid = True
        if self.fail_on_critical and critical_errors:
            is_valid = False
        elif overall_score < self.min_score_threshold:
            is_valid = False
        elif len(high_errors) > 5:  # 高严重性错误过多
            is_valid = False

        validation_time = (time.time() - start_time) * 1000

        # 更新统计信息
        self._update_statistics(is_valid, overall_score, all_errors)

        return ValidationResult(
            is_valid=is_valid,
            score=overall_score,
            errors=all_errors,
            warnings=all_warnings,
            metadata={
                "rule_id": rule.id,
                "validation_details": validation_metadata,
                "critical_errors": len(critical_errors),
                "high_errors": len(high_errors),
                "total_validators": len(self.validators),
            },
            validation_time_ms=validation_time,
        )

    async def validate_rules(self, rules: List[RuleDefinition]) -> List[ValidationResult]:
        """批量验证规则"""
        if not rules:
            return []

        logger.info(f"开始批量验证 {len(rules)} 个规则")

        # 并发验证
        tasks = [self.validate_rule(rule) for rule in rules]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常结果
        valid_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"规则验证异常 {rules[i].id}: {result}")
                valid_results.append(
                    ValidationResult(
                        is_valid=False,
                        score=0.0,
                        errors=[
                            ValidationError(
                                error_type="validation_exception",
                                severity="critical",
                                message=str(result),
                            )
                        ],
                        metadata={"rule_id": rules[i].id},
                    )
                )
            else:
                valid_results.append(result)

        logger.info(
            f"批量验证完成，通过: {sum(1 for r in valid_results if r.is_valid)}/{len(valid_results)}"
        )
        return valid_results

    def _update_statistics(
        self, is_valid: bool, score: float, errors: List[ValidationError]
    ) -> None:
        """更新统计信息"""
        self.statistics["total_validations"] += 1

        if is_valid:
            self.statistics["passed_validations"] += 1
        else:
            self.statistics["failed_validations"] += 1

        # 更新平均分数
        total = self.statistics["total_validations"]
        self.statistics["average_score"] = (
            self.statistics["average_score"] * (total - 1) + score
        ) / total

        # 统计常见错误
        for error in errors:
            error_type = error.error_type
            self.statistics["common_errors"][error_type] = (
                self.statistics["common_errors"].get(error_type, 0) + 1
            )

    def get_statistics(self) -> Dict[str, Any]:
        """获取验证统计信息"""
        total = self.statistics["total_validations"]
        return {
            **self.statistics,
            "pass_rate": (self.statistics["passed_validations"] / total if total > 0 else 0.0),
            "enabled_validators": len(self.validators),
            "min_score_threshold": self.min_score_threshold,
        }

    def generate_validation_report(self, results: List[ValidationResult]) -> str:
        """生成验证报告"""
        import json

        report_data = {
            "summary": {
                "total_rules": len(results),
                "passed": sum(1 for r in results if r.is_valid),
                "failed": sum(1 for r in results if not r.is_valid),
                "average_score": sum(r.score for r in results) / len(results) if results else 0.0,
            },
            "details": [],
        }

        for result in results:
            rule_id = result.metadata.get("rule_id", "unknown")
            report_data["details"].append(
                {
                    "rule_id": rule_id,
                    "is_valid": result.is_valid,
                    "score": result.score,
                    "errors": len(result.errors),
                    "warnings": len(result.warnings),
                    "validation_time_ms": result.validation_time_ms,
                }
            )

        return json.dumps(report_data, indent=2, ensure_ascii=False)
