#!/usr/bin/env python3
"""
自定义规则引擎核心模块
===================

实现智能的自定义规则处理引擎，支持动态规则加载、匹配和绕过策略生成。
"""

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

from .bypass_generator import BypassGenerator, BypassStrategy
from .pattern_matcher import MatchResult, PatternMatcher
from .rule_parser import RuleDefinition, YAMLRuleParser
from .rule_validator import RuleValidator, ValidationResult


logger = logging.getLogger(__name__)


@dataclass
class RuleExecutionContext:
    """规则执行上下文"""

    target_file: str
    file_content: bytes
    metadata: Dict[str, Any] = field(default_factory=dict)
    environment: Dict[str, Any] = field(default_factory=dict)
    execution_time: datetime = field(default_factory=datetime.now)


@dataclass
class RuleExecutionResult:
    """规则执行结果"""

    rule_id: str
    matched: bool
    confidence: float
    match_details: List[MatchResult] = field(default_factory=list)
    bypass_strategies: List[BypassStrategy] = field(default_factory=list)
    execution_time_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EngineStats:
    """引擎统计信息"""

    total_rules_loaded: int = 0
    total_executions: int = 0
    total_matches: int = 0
    total_bypasses_generated: int = 0
    average_execution_time_ms: float = 0.0
    last_update_time: datetime = field(default_factory=datetime.now)


class CustomRuleEngine:
    """
    自定义规则引擎
    ============

    核心功能：
    - 动态规则加载和管理
    - 智能模式匹配
    - 自动绕过策略生成
    - 规则执行优化
    - 统计和监控
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.rules: Dict[str, RuleDefinition] = {}
        self.rule_cache: Dict[str, Any] = {}
        self.execution_history: List[RuleExecutionResult] = []
        self.stats = EngineStats()

        # 初始化子模块
        self.rule_parser = YAMLRuleParser(self.config.get("parser_config", {}))
        self.pattern_matcher = PatternMatcher(self.config.get("matcher_config", {}))
        self.bypass_generator = BypassGenerator(self.config.get("bypass_config", {}))
        self.rule_validator = RuleValidator(self.config.get("validator_config", {}))

        # 配置选项
        self.enable_caching = self.config.get("enable_caching", True)
        self.max_cache_size = self.config.get("max_cache_size", 1000)
        self.enable_async = self.config.get("enable_async", True)
        self.max_concurrent_rules = self.config.get("max_concurrent_rules", 10)
        self.rule_timeout_seconds = self.config.get("rule_timeout_seconds", 30)

        logger.info(f"自定义规则引擎初始化完成，配置: {self.config}")

    async def load_rules_from_directory(self, rules_dir: Union[str, Path]) -> int:
        """从目录加载规则文件"""
        rules_dir = Path(rules_dir)
        if not rules_dir.exists():
            logger.error(f"规则目录不存在: {rules_dir}")
            return 0

        loaded_count = 0
        rule_files = list(rules_dir.glob("**/*.yaml")) + list(rules_dir.glob("**/*.yml"))

        logger.info(f"发现 {len(rule_files)} 个规则文件")

        for rule_file in rule_files:
            try:
                rules = await self.rule_parser.parse_file(rule_file)
                for rule in rules:
                    # 验证规则
                    validation_result = await self.rule_validator.validate_rule(rule)
                    if validation_result.is_valid:
                        self.rules[rule.id] = rule
                        loaded_count += 1
                        logger.debug(f"加载规则: {rule.id} from {rule_file}")
                    else:
                        logger.warning(f"规则验证失败: {rule.id}, 错误: {validation_result.errors}")

            except Exception as e:
                logger.error(f"加载规则文件失败 {rule_file}: {e}")

        self.stats.total_rules_loaded = len(self.rules)
        self.stats.last_update_time = datetime.now()

        logger.info(f"成功加载 {loaded_count} 个规则")
        return loaded_count

    async def load_rule_from_dict(self, rule_dict: Dict[str, Any]) -> bool:
        """从字典加载单个规则"""
        try:
            rule = await self.rule_parser.parse_dict(rule_dict)
            validation_result = await self.rule_validator.validate_rule(rule)

            if validation_result.is_valid:
                self.rules[rule.id] = rule
                self.stats.total_rules_loaded = len(self.rules)
                logger.info(f"成功加载规则: {rule.id}")
                return True
            logger.error(f"规则验证失败: {rule.id}, 错误: {validation_result.errors}")
            return False

        except Exception as e:
            logger.error(f"加载规则失败: {e}")
            return False

    async def execute_rules(
        self, context: RuleExecutionContext, rule_ids: Optional[List[str]] = None
    ) -> List[RuleExecutionResult]:
        """执行规则匹配"""
        start_time = time.time()

        # 确定要执行的规则
        if rule_ids:
            target_rules = {rid: self.rules[rid] for rid in rule_ids if rid in self.rules}
        else:
            target_rules = self.rules

        if not target_rules:
            logger.warning("没有找到要执行的规则")
            return []

        logger.info(f"开始执行 {len(target_rules)} 个规则")

        # 异步执行或同步执行
        if self.enable_async:
            results = await self._execute_rules_async(context, target_rules)
        else:
            results = await self._execute_rules_sync(context, target_rules)

        # 更新统计信息
        execution_time = (time.time() - start_time) * 1000
        self.stats.total_executions += len(results)
        self.stats.total_matches += sum(1 for r in results if r.matched)
        self.stats.total_bypasses_generated += sum(len(r.bypass_strategies) for r in results)

        # 更新平均执行时间
        if self.stats.total_executions > 0:
            self.stats.average_execution_time_ms = (
                self.stats.average_execution_time_ms * (self.stats.total_executions - len(results))
                + execution_time
            ) / self.stats.total_executions

        # 保存执行历史
        self.execution_history.extend(results)
        if len(self.execution_history) > 1000:  # 限制历史记录数量
            self.execution_history = self.execution_history[-1000:]

        logger.info(f"规则执行完成，匹配: {sum(1 for r in results if r.matched)}/{len(results)}")
        return results

    async def _execute_rules_async(
        self, context: RuleExecutionContext, rules: Dict[str, RuleDefinition]
    ) -> List[RuleExecutionResult]:
        """异步执行规则"""
        semaphore = asyncio.Semaphore(self.max_concurrent_rules)

        async def execute_single_rule(rule: RuleDefinition) -> RuleExecutionResult:
            async with semaphore:
                return await self._execute_single_rule(context, rule)

        tasks = [execute_single_rule(rule) for rule in rules.values()]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常结果
        valid_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                rule_id = list(rules.keys())[i]
                logger.error(f"规则执行异常 {rule_id}: {result}")
                # 创建失败结果
                valid_results.append(
                    RuleExecutionResult(
                        rule_id=rule_id,
                        matched=False,
                        confidence=0.0,
                        metadata={"error": str(result)},
                    )
                )
            else:
                valid_results.append(result)

        return valid_results

    async def _execute_rules_sync(
        self, context: RuleExecutionContext, rules: Dict[str, RuleDefinition]
    ) -> List[RuleExecutionResult]:
        """同步执行规则"""
        results = []
        for rule in rules.values():
            try:
                result = await self._execute_single_rule(context, rule)
                results.append(result)
            except Exception as e:
                logger.error(f"规则执行失败 {rule.id}: {e}")
                results.append(
                    RuleExecutionResult(
                        rule_id=rule.id, matched=False, confidence=0.0, metadata={"error": str(e)}
                    )
                )

        return results

    async def _execute_single_rule(
        self, context: RuleExecutionContext, rule: RuleDefinition
    ) -> RuleExecutionResult:
        """执行单个规则"""
        start_time = time.time()

        try:
            # 检查缓存
            cache_key = self._generate_cache_key(context, rule)
            if self.enable_caching and cache_key in self.rule_cache:
                cached_result = self.rule_cache[cache_key]
                logger.debug(f"使用缓存结果: {rule.id}")
                return cached_result

            # 执行模式匹配
            match_results = await self.pattern_matcher.match_patterns(
                rule.patterns, context.file_content, context.metadata
            )

            # 判断是否匹配
            matched = self._evaluate_match_logic(rule, match_results)
            confidence = self._calculate_confidence(rule, match_results)

            # 生成绕过策略
            bypass_strategies = []
            if matched:
                bypass_strategies = await self.bypass_generator.generate_bypasses(
                    rule, match_results, context
                )

            # 创建结果
            execution_time_ms = (time.time() - start_time) * 1000
            result = RuleExecutionResult(
                rule_id=rule.id,
                matched=matched,
                confidence=confidence,
                match_details=match_results,
                bypass_strategies=bypass_strategies,
                execution_time_ms=execution_time_ms,
                metadata={
                    "rule_type": rule.type,
                    "rule_severity": rule.severity,
                    "pattern_count": len(rule.patterns),
                },
            )

            # 缓存结果
            if self.enable_caching:
                self._cache_result(cache_key, result)

            return result

        except TimeoutError:
            logger.warning(f"规则执行超时: {rule.id}")
            return RuleExecutionResult(
                rule_id=rule.id,
                matched=False,
                confidence=0.0,
                metadata={"error": "execution_timeout"},
            )
        except Exception as e:
            logger.error(f"规则执行异常 {rule.id}: {e}")
            return RuleExecutionResult(
                rule_id=rule.id, matched=False, confidence=0.0, metadata={"error": str(e)}
            )

    def _evaluate_match_logic(self, rule: RuleDefinition, match_results: List[MatchResult]) -> bool:
        """评估匹配逻辑"""
        if not match_results:
            return False

        # 根据规则的匹配逻辑评估
        match_logic = rule.match_logic.lower()

        if match_logic == "any":
            return any(mr.matched for mr in match_results)
        if match_logic == "all":
            return all(mr.matched for mr in match_results)
        if match_logic == "majority":
            matched_count = sum(1 for mr in match_results if mr.matched)
            return matched_count > len(match_results) / 2
        # 默认为any逻辑
        return any(mr.matched for mr in match_results)

    def _calculate_confidence(
        self, rule: RuleDefinition, match_results: List[MatchResult]
    ) -> float:
        """计算匹配置信度"""
        if not match_results:
            return 0.0

        matched_results = [mr for mr in match_results if mr.matched]
        if not matched_results:
            return 0.0

        # 计算平均置信度
        total_confidence = sum(mr.confidence for mr in matched_results)
        avg_confidence = total_confidence / len(matched_results)

        # 根据匹配比例调整置信度
        match_ratio = len(matched_results) / len(match_results)
        adjusted_confidence = avg_confidence * (0.5 + 0.5 * match_ratio)

        return min(1.0, adjusted_confidence)

    def _generate_cache_key(self, context: RuleExecutionContext, rule: RuleDefinition) -> str:
        """生成缓存键"""
        content_hash = hashlib.md5(context.file_content, usedforsecurity=False).hexdigest()
        rule_hash = hashlib.md5(str(rule.patterns).encode()).hexdigest()  # nosec B324
        return f"{rule.id}_{content_hash[:8]}_{rule_hash[:8]}"

    def _cache_result(self, cache_key: str, result: RuleExecutionResult) -> None:
        """缓存结果"""
        if len(self.rule_cache) >= self.max_cache_size:
            # 删除最老的缓存项
            oldest_key = next(iter(self.rule_cache))
            del self.rule_cache[oldest_key]

        self.rule_cache[cache_key] = result

    def get_rule_by_id(self, rule_id: str) -> Optional[RuleDefinition]:
        """根据ID获取规则"""
        return self.rules.get(rule_id)

    def get_rules_by_type(self, rule_type: str) -> List[RuleDefinition]:
        """根据类型获取规则"""
        return [rule for rule in self.rules.values() if rule.type == rule_type]

    def get_rules_by_severity(self, severity: str) -> List[RuleDefinition]:
        """根据严重程度获取规则"""
        return [rule for rule in self.rules.values() if rule.severity == severity]

    def remove_rule(self, rule_id: str) -> bool:
        """删除规则"""
        if rule_id in self.rules:
            del self.rules[rule_id]
            self.stats.total_rules_loaded = len(self.rules)
            logger.info(f"删除规则: {rule_id}")
            return True
        return False

    def clear_cache(self) -> None:
        """清空缓存"""
        self.rule_cache.clear()
        logger.info("规则缓存已清空")

    def get_statistics(self) -> Dict[str, Any]:
        """获取引擎统计信息"""
        return {
            "total_rules_loaded": self.stats.total_rules_loaded,
            "total_executions": self.stats.total_executions,
            "total_matches": self.stats.total_matches,
            "total_bypasses_generated": self.stats.total_bypasses_generated,
            "average_execution_time_ms": self.stats.average_execution_time_ms,
            "match_rate": (
                self.stats.total_matches / self.stats.total_executions
                if self.stats.total_executions > 0
                else 0.0
            ),
            "cache_size": len(self.rule_cache),
            "last_update_time": self.stats.last_update_time.isoformat(),
        }

    def export_execution_history(self, format_type: str = "json") -> str:
        """导出执行历史"""
        if format_type == "json":
            history_data = []
            for result in self.execution_history[-100:]:  # 最近100条
                history_data.append(
                    {
                        "rule_id": result.rule_id,
                        "matched": result.matched,
                        "confidence": result.confidence,
                        "execution_time_ms": result.execution_time_ms,
                        "matches_count": len(result.match_details),
                        "bypasses_count": len(result.bypass_strategies),
                    }
                )
            return json.dumps(history_data, indent=2)
        raise ValueError(f"不支持的导出格式: {format_type}")


# 向后兼容别名
RuleEngine = CustomRuleEngine
