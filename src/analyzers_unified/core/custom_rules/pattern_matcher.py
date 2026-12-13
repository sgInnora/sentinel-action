#!/usr/bin/env python3
"""
模式匹配器模块
=============

实现高性能的模式匹配功能，支持多种匹配算法和优化策略。
"""

import asyncio
import hashlib
import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .rule_parser import PatternDefinition


logger = logging.getLogger(__name__)


@dataclass
class MatchLocation:
    """匹配位置信息"""

    start: int
    end: int
    length: int
    context_before: str = ""
    context_after: str = ""


@dataclass
class MatchResult:
    """模式匹配结果"""

    pattern_id: str
    matched: bool
    confidence: float
    locations: List[MatchLocation] = field(default_factory=list)
    match_value: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    execution_time_ms: float = 0.0


class BasePatternMatcher(ABC):
    """模式匹配器基类"""

    @abstractmethod
    async def match(
        self, pattern: PatternDefinition, content: bytes, metadata: Dict[str, Any]
    ) -> MatchResult:
        """执行模式匹配"""
        pass


class RegexMatcher(BasePatternMatcher):
    """正则表达式匹配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.compiled_patterns: Dict[str, re.Pattern] = {}
        self.max_match_length = self.config.get("max_match_length", 10000)
        self.context_size = self.config.get("context_size", 100)

    async def match(
        self, pattern: PatternDefinition, content: bytes, metadata: Dict[str, Any]
    ) -> MatchResult:
        """执行正则表达式匹配"""
        start_time = time.time()

        try:
            # 编译正则表达式（带缓存）
            regex_pattern = self._get_compiled_pattern(pattern)

            # 转换内容为字符串
            try:
                text_content = content.decode("utf-8", errors="ignore")
            except Exception:
                text_content = str(content)

            # 执行匹配
            matches = []
            for match in regex_pattern.finditer(text_content):
                if len(matches) >= 1000:  # 限制匹配数量
                    break

                location = MatchLocation(
                    start=match.start(),
                    end=match.end(),
                    length=match.end() - match.start(),
                    context_before=self._get_context_before(text_content, match.start()),
                    context_after=self._get_context_after(text_content, match.end()),
                )
                matches.append(location)

            # 计算置信度
            confidence = self._calculate_regex_confidence(pattern, matches, text_content)

            execution_time = (time.time() - start_time) * 1000

            return MatchResult(
                pattern_id=pattern.id,
                matched=len(matches) > 0,
                confidence=confidence,
                locations=matches,
                match_value=(
                    matches[0].context_before
                    + text_content[matches[0].start : matches[0].end]
                    + matches[0].context_after
                    if matches
                    else ""
                ),
                metadata={
                    "match_count": len(matches),
                    "pattern_type": "regex",
                    "pattern_flags": pattern.options.get("flags", []),
                },
                execution_time_ms=execution_time,
            )

        except Exception as e:
            logger.error(f"正则表达式匹配失败 {pattern.id}: {e}")
            return MatchResult(
                pattern_id=pattern.id,
                matched=False,
                confidence=0.0,
                metadata={"error": str(e)},
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _get_compiled_pattern(self, pattern: PatternDefinition) -> re.Pattern:
        """获取编译后的正则表达式"""
        cache_key = f"{pattern.id}_{hash(pattern.value)}"

        if cache_key not in self.compiled_patterns:
            flags = 0
            flag_options = pattern.options.get("flags", [])

            for flag in flag_options:
                if hasattr(re, flag.upper()):
                    flags |= getattr(re, flag.upper())

            self.compiled_patterns[cache_key] = re.compile(pattern.value, flags)

        return self.compiled_patterns[cache_key]

    def _get_context_before(self, text: str, position: int) -> str:
        """获取匹配位置前的上下文"""
        start = max(0, position - self.context_size)
        return text[start:position]

    def _get_context_after(self, text: str, position: int) -> str:
        """获取匹配位置后的上下文"""
        end = min(len(text), position + self.context_size)
        return text[position:end]

    def _calculate_regex_confidence(
        self, pattern: PatternDefinition, matches: List[MatchLocation], text: str
    ) -> float:
        """计算正则表达式匹配置信度"""
        if not matches:
            return 0.0

        base_confidence = 0.8  # 正则表达式基础置信度

        # 根据匹配数量调整
        match_count_factor = min(1.0, len(matches) / 10.0)

        # 根据匹配长度调整
        total_match_length = sum(loc.length for loc in matches)
        length_factor = min(1.0, total_match_length / 100.0)

        # 根据模式权重调整
        weight_factor = min(1.0, pattern.weight / 5.0)

        confidence = base_confidence * (
            0.4 + 0.3 * match_count_factor + 0.2 * length_factor + 0.1 * weight_factor
        )

        return min(1.0, confidence)


class StringMatcher(BasePatternMatcher):
    """字符串匹配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.context_size = self.config.get("context_size", 100)

    async def match(
        self, pattern: PatternDefinition, content: bytes, metadata: Dict[str, Any]
    ) -> MatchResult:
        """执行字符串匹配"""
        start_time = time.time()

        try:
            # 转换内容
            text_content = content.decode("utf-8", errors="ignore")
            search_value = pattern.value

            # 处理匹配选项
            case_sensitive = pattern.options.get("case_sensitive", True)
            if not case_sensitive:
                text_content = text_content.lower()
                search_value = search_value.lower()

            # 查找所有匹配
            matches = []
            start_pos = 0

            while True:
                pos = text_content.find(search_value, start_pos)
                if pos == -1:
                    break

                location = MatchLocation(
                    start=pos,
                    end=pos + len(search_value),
                    length=len(search_value),
                    context_before=self._get_context_before(text_content, pos),
                    context_after=self._get_context_after(text_content, pos + len(search_value)),
                )
                matches.append(location)

                start_pos = pos + 1
                if len(matches) >= 1000:  # 限制匹配数量
                    break

            # 计算置信度
            confidence = self._calculate_string_confidence(pattern, matches, text_content)

            execution_time = (time.time() - start_time) * 1000

            return MatchResult(
                pattern_id=pattern.id,
                matched=len(matches) > 0,
                confidence=confidence,
                locations=matches,
                match_value=search_value if matches else "",
                metadata={
                    "match_count": len(matches),
                    "pattern_type": "string",
                    "case_sensitive": case_sensitive,
                },
                execution_time_ms=execution_time,
            )

        except Exception as e:
            logger.error(f"字符串匹配失败 {pattern.id}: {e}")
            return MatchResult(
                pattern_id=pattern.id,
                matched=False,
                confidence=0.0,
                metadata={"error": str(e)},
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _get_context_before(self, text: str, position: int) -> str:
        """获取匹配位置前的上下文"""
        start = max(0, position - self.context_size)
        return text[start:position]

    def _get_context_after(self, text: str, position: int) -> str:
        """获取匹配位置后的上下文"""
        end = min(len(text), position + self.context_size)
        return text[position:end]

    def _calculate_string_confidence(
        self, pattern: PatternDefinition, matches: List[MatchLocation], text: str
    ) -> float:
        """计算字符串匹配置信度"""
        if not matches:
            return 0.0

        base_confidence = 0.9  # 字符串匹配基础置信度较高

        # 根据匹配数量调整
        match_count_factor = min(1.0, len(matches) / 5.0)

        # 根据字符串长度调整（越长越可信）
        string_length = len(pattern.value)
        length_factor = min(1.0, string_length / 20.0)

        # 根据模式权重调整
        weight_factor = min(1.0, pattern.weight / 5.0)

        confidence = base_confidence * (
            0.5 + 0.2 * match_count_factor + 0.2 * length_factor + 0.1 * weight_factor
        )

        return min(1.0, confidence)


class BinaryMatcher(BasePatternMatcher):
    """二进制模式匹配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

    async def match(
        self, pattern: PatternDefinition, content: bytes, metadata: Dict[str, Any]
    ) -> MatchResult:
        """执行二进制模式匹配"""
        start_time = time.time()

        try:
            # 解析二进制模式
            binary_pattern = self._parse_binary_pattern(pattern.value)

            # 查找匹配
            matches = []
            for i in range(len(content) - len(binary_pattern) + 1):
                if self._match_binary_pattern(content[i : i + len(binary_pattern)], binary_pattern):
                    location = MatchLocation(
                        start=i, end=i + len(binary_pattern), length=len(binary_pattern)
                    )
                    matches.append(location)

                if len(matches) >= 1000:  # 限制匹配数量
                    break

            # 计算置信度
            confidence = self._calculate_binary_confidence(pattern, matches, content)

            execution_time = (time.time() - start_time) * 1000

            return MatchResult(
                pattern_id=pattern.id,
                matched=len(matches) > 0,
                confidence=confidence,
                locations=matches,
                match_value=binary_pattern.hex() if matches else "",
                metadata={
                    "match_count": len(matches),
                    "pattern_type": "binary",
                    "pattern_length": len(binary_pattern),
                },
                execution_time_ms=execution_time,
            )

        except Exception as e:
            logger.error(f"二进制匹配失败 {pattern.id}: {e}")
            return MatchResult(
                pattern_id=pattern.id,
                matched=False,
                confidence=0.0,
                metadata={"error": str(e)},
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def _parse_binary_pattern(self, pattern_value: str) -> bytes:
        """解析二进制模式字符串"""
        # 支持多种格式：hex字符串、空格分隔的hex等
        clean_pattern = pattern_value.replace(" ", "").replace("-", "").replace(":", "")

        if len(clean_pattern) % 2 != 0:
            raise ValueError(f"无效的二进制模式长度: {pattern_value}")

        return bytes.fromhex(clean_pattern)

    def _match_binary_pattern(self, data: bytes, pattern: bytes) -> bool:
        """匹配二进制模式（支持通配符）"""
        if len(data) != len(pattern):
            return False

        for i, (d, p) in enumerate(zip(data, pattern)):
            if p != 0xFF and d != p:  # 0xFF作为通配符
                return False

        return True

    def _calculate_binary_confidence(
        self, pattern: PatternDefinition, matches: List[MatchLocation], content: bytes
    ) -> float:
        """计算二进制匹配置信度"""
        if not matches:
            return 0.0

        base_confidence = 0.95  # 二进制匹配置信度最高

        # 根据模式长度调整（越长越可信）
        pattern_length = len(pattern.value.replace(" ", "")) // 2
        length_factor = min(1.0, pattern_length / 32.0)

        # 根据匹配数量调整
        match_count_factor = min(1.0, len(matches) / 3.0)

        # 根据模式权重调整
        weight_factor = min(1.0, pattern.weight / 5.0)

        confidence = base_confidence * (
            0.6 + 0.2 * length_factor + 0.1 * match_count_factor + 0.1 * weight_factor
        )

        return min(1.0, confidence)


class HashMatcher(BasePatternMatcher):
    """哈希值匹配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

    async def match(
        self, pattern: PatternDefinition, content: bytes, metadata: Dict[str, Any]
    ) -> MatchResult:
        """执行哈希匹配"""
        start_time = time.time()

        try:
            # 获取哈希算法
            algorithm = pattern.options.get("algorithm", "md5").lower()

            # 计算内容哈希
            if algorithm == "md5":
                content_hash = hashlib.md5(content, usedforsecurity=False).hexdigest()
            elif algorithm == "sha1":
                content_hash = hashlib.sha1(content, usedforsecurity=False).hexdigest()
            elif algorithm == "sha256":
                content_hash = hashlib.sha256(content).hexdigest()
            elif algorithm == "sha512":
                content_hash = hashlib.sha512(content).hexdigest()
            else:
                raise ValueError(f"不支持的哈希算法: {algorithm}")

            # 比较哈希值
            expected_hash = pattern.value.lower()
            matched = content_hash == expected_hash

            execution_time = (time.time() - start_time) * 1000

            return MatchResult(
                pattern_id=pattern.id,
                matched=matched,
                confidence=1.0 if matched else 0.0,
                locations=[MatchLocation(0, len(content), len(content))] if matched else [],
                match_value=content_hash if matched else "",
                metadata={
                    "algorithm": algorithm,
                    "expected_hash": expected_hash,
                    "actual_hash": content_hash,
                    "pattern_type": "hash",
                },
                execution_time_ms=execution_time,
            )

        except Exception as e:
            logger.error(f"哈希匹配失败 {pattern.id}: {e}")
            return MatchResult(
                pattern_id=pattern.id,
                matched=False,
                confidence=0.0,
                metadata={"error": str(e)},
                execution_time_ms=(time.time() - start_time) * 1000,
            )


class PatternMatcher:
    """
    模式匹配器主类
    ============

    功能：
    - 支持多种模式类型匹配
    - 高性能并发匹配
    - 智能缓存和优化
    - 详细的匹配统计
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

        # 初始化匹配器
        self.matchers: Dict[str, BasePatternMatcher] = {
            "regex": RegexMatcher(self.config.get("regex", {})),
            "string": StringMatcher(self.config.get("string", {})),
            "binary": BinaryMatcher(self.config.get("binary", {})),
            "hash": HashMatcher(self.config.get("hash", {})),
        }

        # 配置选项
        self.enable_caching = self.config.get("enable_caching", True)
        self.cache_size_limit = self.config.get("cache_size_limit", 10000)
        self.enable_parallel = self.config.get("enable_parallel", True)
        self.max_concurrent_patterns = self.config.get("max_concurrent_patterns", 20)

        # 缓存和统计
        self.match_cache: Dict[str, MatchResult] = {}
        self.statistics = {
            "total_matches": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "total_patterns_processed": 0,
            "average_match_time_ms": 0.0,
        }

        logger.info("模式匹配器初始化完成")

    async def match_patterns(
        self, patterns: List[PatternDefinition], content: bytes, metadata: Dict[str, Any]
    ) -> List[MatchResult]:
        """匹配多个模式"""
        if not patterns:
            return []

        start_time = time.time()

        if self.enable_parallel:
            results = await self._match_patterns_parallel(patterns, content, metadata)
        else:
            results = await self._match_patterns_sequential(patterns, content, metadata)

        # 更新统计信息
        execution_time = (time.time() - start_time) * 1000
        self.statistics["total_patterns_processed"] += len(patterns)
        self.statistics["total_matches"] += sum(1 for r in results if r.matched)

        # 更新平均执行时间
        total_processed = self.statistics["total_patterns_processed"]
        if total_processed > 0:
            self.statistics["average_match_time_ms"] = (
                self.statistics["average_match_time_ms"] * (total_processed - len(patterns))
                + execution_time
            ) / total_processed

        return results

    async def _match_patterns_parallel(
        self, patterns: List[PatternDefinition], content: bytes, metadata: Dict[str, Any]
    ) -> List[MatchResult]:
        """并行匹配模式"""
        semaphore = asyncio.Semaphore(self.max_concurrent_patterns)

        async def match_single_pattern(pattern: PatternDefinition) -> MatchResult:
            async with semaphore:
                return await self.match_single_pattern(pattern, content, metadata)

        tasks = [match_single_pattern(pattern) for pattern in patterns]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常
        valid_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"模式匹配异常 {patterns[i].id}: {result}")
                valid_results.append(
                    MatchResult(
                        pattern_id=patterns[i].id,
                        matched=False,
                        confidence=0.0,
                        metadata={"error": str(result)},
                    )
                )
            else:
                valid_results.append(result)

        return valid_results

    async def _match_patterns_sequential(
        self, patterns: List[PatternDefinition], content: bytes, metadata: Dict[str, Any]
    ) -> List[MatchResult]:
        """顺序匹配模式"""
        results = []
        for pattern in patterns:
            try:
                result = await self.match_single_pattern(pattern, content, metadata)
                results.append(result)
            except Exception as e:
                logger.error(f"模式匹配失败 {pattern.id}: {e}")
                results.append(
                    MatchResult(
                        pattern_id=pattern.id,
                        matched=False,
                        confidence=0.0,
                        metadata={"error": str(e)},
                    )
                )

        return results

    async def match_single_pattern(
        self, pattern: PatternDefinition, content: bytes, metadata: Dict[str, Any]
    ) -> MatchResult:
        """匹配单个模式"""
        # 检查缓存
        cache_key = self._generate_cache_key(pattern, content)
        if self.enable_caching and cache_key in self.match_cache:
            self.statistics["cache_hits"] += 1
            return self.match_cache[cache_key]

        self.statistics["cache_misses"] += 1

        # 获取匹配器
        matcher = self.matchers.get(pattern.type)
        if not matcher:
            raise ValueError(f"不支持的模式类型: {pattern.type}")

        # 执行匹配
        result = await matcher.match(pattern, content, metadata)

        # 缓存结果
        if self.enable_caching:
            self._cache_result(cache_key, result)

        return result

    def _generate_cache_key(self, pattern: PatternDefinition, content: bytes) -> str:
        """生成缓存键"""
        content_hash = hashlib.md5(content, usedforsecurity=False).hexdigest()[:16]
        pattern_hash = hashlib.md5(f"{pattern.id}_{pattern.value}".encode()).hexdigest()[:16]  # nosec B324
        return f"{pattern_hash}_{content_hash}"

    def _cache_result(self, cache_key: str, result: MatchResult) -> None:
        """缓存匹配结果"""
        if len(self.match_cache) >= self.cache_size_limit:
            # 删除最老的缓存项（简单FIFO）
            oldest_key = next(iter(self.match_cache))
            del self.match_cache[oldest_key]

        self.match_cache[cache_key] = result

    def clear_cache(self) -> None:
        """清空缓存"""
        self.match_cache.clear()
        logger.info("模式匹配缓存已清空")

    def get_statistics(self) -> Dict[str, Any]:
        """获取匹配统计信息"""
        cache_hit_rate = 0.0
        total_cache_operations = self.statistics["cache_hits"] + self.statistics["cache_misses"]
        if total_cache_operations > 0:
            cache_hit_rate = self.statistics["cache_hits"] / total_cache_operations

        return {
            **self.statistics,
            "cache_hit_rate": cache_hit_rate,
            "cache_size": len(self.match_cache),
            "supported_pattern_types": list(self.matchers.keys()),
        }
