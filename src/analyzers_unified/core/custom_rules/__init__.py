#!/usr/bin/env python3
"""
自定义规则引擎
=============

为安全检测绕过提供智能的自定义规则系统，支持用户定义检测模式和绕过策略。

主要功能:
- 基于YAML的规则定义
- 动态规则加载和热更新
- 智能绕过策略生成
- 规则匹配和执行
- 绕过效果验证
"""

from .bypass_generator import BypassGenerator, BypassStrategy
from .pattern_matcher import MatchResult, PatternMatcher
from .rule_engine import CustomRuleEngine
from .rule_parser import RuleDefinition, YAMLRuleParser
from .rule_validator import RuleValidator, ValidationResult


# 别名支持向后兼容
RuleEngine = CustomRuleEngine

__all__ = [
    "CustomRuleEngine",
    "RuleEngine",  # 向后兼容别名
    "YAMLRuleParser",
    "RuleDefinition",
    "PatternMatcher",
    "MatchResult",
    "BypassGenerator",
    "BypassStrategy",
    "RuleValidator",
    "ValidationResult",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"
