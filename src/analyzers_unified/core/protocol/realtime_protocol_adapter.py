#!/usr/bin/env python3
"""
实时协议适应器
===============

实现实时协议检测和自动适应，包括未知协议识别、协议特征学习、
动态解析器生成等功能。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import base64
import hashlib
import json
import logging
import pickle
import re
import statistics
import struct
import threading
import time
from abc import ABC, abstractmethod
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np


# 配置日志
logger = logging.getLogger(__name__)


class ProtocolDetectionConfidence(Enum):
    """协议检测置信度"""

    VERY_LOW = 0.1
    LOW = 0.3
    MEDIUM = 0.5
    HIGH = 0.7
    VERY_HIGH = 0.9


class AdaptationStrategy(Enum):
    """适应策略"""

    PATTERN_MATCHING = "pattern_matching"
    STATISTICAL_ANALYSIS = "statistical_analysis"
    MACHINE_LEARNING = "machine_learning"
    HEURISTIC_RULES = "heuristic_rules"
    HYBRID = "hybrid"


class ProtocolCharacteristics(Enum):
    """协议特征类型"""

    BINARY = "binary"
    TEXT = "text"
    STRUCTURED = "structured"
    STREAMING = "streaming"
    REQUEST_RESPONSE = "request_response"
    STATEFUL = "stateful"
    ENCRYPTED = "encrypted"


@dataclass
class ProtocolPattern:
    """协议模式"""

    pattern_id: str
    name: str
    pattern_type: str  # 'regex', 'binary', 'statistical'
    pattern_data: Any  # 具体的模式数据
    confidence: float = 0.0
    match_count: int = 0
    last_seen: float = field(default_factory=time.time)
    description: str = ""

    def matches(self, data: bytes) -> bool:
        """检查数据是否匹配模式"""
        try:
            if self.pattern_type == "regex":
                # 正则表达式匹配
                if isinstance(self.pattern_data, str):
                    return bool(re.search(self.pattern_data.encode(), data))
                return bool(re.search(self.pattern_data, data))

            if self.pattern_type == "binary":
                # 二进制模式匹配
                if isinstance(self.pattern_data, bytes):
                    return self.pattern_data in data
                if isinstance(self.pattern_data, list):
                    # 多个可能的二进制模式
                    return any(pattern in data for pattern in self.pattern_data)

            elif self.pattern_type == "statistical":
                # 统计特征匹配
                return self._statistical_match(data)

            return False
        except Exception as e:
            logger.error(f"模式匹配失败 {self.pattern_id}: {e}")
            return False

    def _statistical_match(self, data: bytes) -> bool:
        """统计特征匹配"""
        if not isinstance(self.pattern_data, dict):
            return False

        # 计算数据的统计特征
        features = self._extract_statistical_features(data)
        expected = self.pattern_data

        # 检查特征是否在预期范围内
        for key, value in expected.items():
            if key not in features:
                continue

            if isinstance(value, dict) and "min" in value and "max" in value:
                if not (value["min"] <= features[key] <= value["max"]):
                    return False
            elif isinstance(value, (int, float)):
                # 允许20%的偏差
                if abs(features[key] - value) > abs(value) * 0.2:
                    return False

        return True

    def _extract_statistical_features(self, data: bytes) -> Dict[str, float]:
        """提取统计特征"""
        if not data:
            return {}

        # 基本统计
        byte_counts = Counter(data)
        entropy = self._calculate_entropy(byte_counts, len(data))

        # 字节分布
        ascii_count = sum(1 for b in data if 32 <= b <= 126)
        ascii_ratio = ascii_count / len(data)

        # 重复模式
        repeated_bytes = sum(1 for count in byte_counts.values() if count > 1)
        repetition_ratio = repeated_bytes / len(byte_counts)

        return {
            "entropy": entropy,
            "ascii_ratio": ascii_ratio,
            "repetition_ratio": repetition_ratio,
            "unique_bytes": len(byte_counts),
            "avg_byte_value": statistics.mean(data),
            "length": len(data),
        }

    def _calculate_entropy(self, byte_counts: Counter, total_length: int) -> float:
        """计算熵值"""
        entropy = 0.0
        for count in byte_counts.values():
            p = count / total_length
            if p > 0:
                entropy -= p * np.log2(p)
        return entropy

    def update_confidence(self, success: bool) -> None:
        """更新置信度"""
        if success:
            self.match_count += 1
            self.confidence = min(1.0, self.confidence + 0.1)
        else:
            self.confidence = max(0.0, self.confidence - 0.05)

        self.last_seen = time.time()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "pattern_id": self.pattern_id,
            "name": self.name,
            "pattern_type": self.pattern_type,
            "confidence": self.confidence,
            "match_count": self.match_count,
            "last_seen": self.last_seen,
            "description": self.description,
        }


@dataclass
class ProtocolProfile:
    """协议档案"""

    protocol_id: str
    name: str
    characteristics: Set[str] = field(default_factory=set)
    patterns: List[ProtocolPattern] = field(default_factory=list)
    parsers: List[Callable] = field(default_factory=list)
    confidence: float = 0.0
    samples_analyzed: int = 0
    creation_time: float = field(default_factory=time.time)
    last_updated: float = field(default_factory=time.time)

    # 统计信息
    successful_parses: int = 0
    failed_parses: int = 0
    total_bytes_processed: int = 0

    def add_pattern(self, pattern: ProtocolPattern) -> None:
        """添加模式"""
        # 移除同ID的旧模式
        self.patterns = [p for p in self.patterns if p.pattern_id != pattern.pattern_id]
        self.patterns.append(pattern)
        self.last_updated = time.time()

    def matches(self, data: bytes) -> float:
        """检查数据是否匹配协议，返回匹配度"""
        if not self.patterns:
            return 0.0

        total_score = 0.0
        total_weight = 0.0

        for pattern in self.patterns:
            weight = pattern.confidence
            if pattern.matches(data):
                total_score += weight
            total_weight += weight

        return total_score / total_weight if total_weight > 0 else 0.0

    def update_stats(self, success: bool, bytes_processed: int) -> None:
        """更新统计信息"""
        self.samples_analyzed += 1
        self.total_bytes_processed += bytes_processed

        if success:
            self.successful_parses += 1
            self.confidence = min(1.0, self.confidence + 0.05)
        else:
            self.failed_parses += 1
            self.confidence = max(0.0, self.confidence - 0.02)

        self.last_updated = time.time()

    def get_success_rate(self) -> float:
        """获取成功率"""
        if self.samples_analyzed == 0:
            return 0.0
        return self.successful_parses / self.samples_analyzed

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "protocol_id": self.protocol_id,
            "name": self.name,
            "characteristics": list(self.characteristics),
            "confidence": self.confidence,
            "samples_analyzed": self.samples_analyzed,
            "successful_parses": self.successful_parses,
            "failed_parses": self.failed_parses,
            "success_rate": self.get_success_rate(),
            "total_bytes_processed": self.total_bytes_processed,
            "creation_time": self.creation_time,
            "last_updated": self.last_updated,
            "patterns": [p.to_dict() for p in self.patterns],
        }


class ProtocolDetector(ABC):
    """协议检测器抽象基类"""

    @abstractmethod
    def detect(self, data: bytes) -> Tuple[str, float]:
        """
        检测协议类型

        Returns:
            (协议名称, 置信度)
        """
        pass

    @abstractmethod
    def learn_from_sample(self, data: bytes, protocol_hint: str = None) -> None:
        """从样本学习"""
        pass


class HeuristicProtocolDetector(ProtocolDetector):
    """启发式协议检测器"""

    def __init__(self) -> None:
        self.rules = self._initialize_heuristic_rules()

    def _initialize_heuristic_rules(self) -> List[Tuple[str, Callable[[bytes], bool], float]]:
        """初始化启发式规则"""
        rules = [
            # HTTP检测
            (
                "HTTP",
                lambda data: (
                    data.startswith(b"GET ")
                    or data.startswith(b"POST ")
                    or data.startswith(b"PUT ")
                    or data.startswith(b"DELETE ")
                ),
                0.9,
            ),
            # TLS/SSL检测
            ("TLS", lambda data: len(data) >= 5 and data[0] == 0x16 and data[1:3] == b"\x03", 0.8),
            # DNS检测
            ("DNS", lambda data: len(data) >= 12 and self._is_dns_packet(data), 0.7),
            # SSH检测
            ("SSH", lambda data: data.startswith(b"SSH-"), 0.95),
            # FTP检测
            (
                "FTP",
                lambda data: any(cmd in data for cmd in [b"USER ", b"PASS ", b"RETR ", b"STOR "]),
                0.8,
            ),
            # SMTP检测
            (
                "SMTP",
                lambda data: any(
                    cmd in data for cmd in [b"MAIL FROM:", b"RCPT TO:", b"HELO ", b"EHLO "]
                ),
                0.8,
            ),
            # JSON检测
            (
                "JSON",
                lambda data: data.strip().startswith(b"{") and data.strip().endswith(b"}"),
                0.6,
            ),
            # XML检测
            ("XML", lambda data: data.strip().startswith(b"<") and b">" in data, 0.6),
            # Protocol Buffer检测
            ("PROTOBUF", lambda data: self._is_protobuf_like(data), 0.5),
            # 二进制流检测
            ("BINARY", lambda data: self._is_binary_stream(data), 0.3),
        ]

        return rules

    def _is_dns_packet(self, data: bytes) -> bool:
        """检查是否为DNS包"""
        if len(data) < 12:
            return False

        # DNS头部检查
        flags = struct.unpack("!H", data[2:4])[0]
        qr = (flags >> 15) & 1
        opcode = (flags >> 11) & 15

        # 简单的DNS包特征检查
        return opcode in [0, 1, 2] and len(data) >= 12

    def _is_protobuf_like(self, data: bytes) -> bool:
        """检查是否类似Protocol Buffer"""
        if len(data) < 2:
            return False

        # 检查varint编码模式
        varint_count = 0
        i = 0
        while i < min(len(data), 10):
            if data[i] & 0x80:
                varint_count += 1
            i += 1

        return varint_count >= 2

    def _is_binary_stream(self, data: bytes) -> bool:
        """检查是否为二进制流"""
        if len(data) < 10:
            return False

        # 计算非可打印字符比例
        non_printable = sum(1 for b in data if b < 32 or b > 126)
        return non_printable / len(data) > 0.3

    def detect(self, data: bytes) -> Tuple[str, float]:
        """检测协议类型"""
        best_match = ("UNKNOWN", 0.0)

        for protocol, rule, base_confidence in self.rules:
            try:
                if rule(data):
                    confidence = base_confidence
                    if confidence > best_match[1]:
                        best_match = (protocol, confidence)
            except Exception as e:
                logger.debug(f"启发式规则失败 {protocol}: {e}")

        return best_match

    def learn_from_sample(self, data: bytes, protocol_hint: str = None) -> None:
        """从样本学习（启发式检测器不需要学习）"""
        pass


class StatisticalProtocolDetector(ProtocolDetector):
    """统计协议检测器"""

    def __init__(self) -> None:
        self.protocol_models: Dict[str, Dict[str, Any]] = {}
        self.feature_extractors = [
            self._extract_entropy_features,
            self._extract_byte_distribution_features,
            self._extract_pattern_features,
            self._extract_length_features,
        ]

    def detect(self, data: bytes) -> Tuple[str, float]:
        """基于统计模型检测协议"""
        if not self.protocol_models:
            return ("UNKNOWN", 0.0)

        # 提取特征
        features = self._extract_features(data)

        best_match = ("UNKNOWN", 0.0)

        for protocol, model in self.protocol_models.items():
            similarity = self._calculate_similarity(features, model)
            if similarity > best_match[1]:
                best_match = (protocol, similarity)

        return best_match

    def learn_from_sample(self, data: bytes, protocol_hint: str = None) -> None:
        """从样本学习"""
        if not protocol_hint:
            return

        features = self._extract_features(data)

        if protocol_hint not in self.protocol_models:
            self.protocol_models[protocol_hint] = {
                "features": features,
                "sample_count": 1,
                "feature_ranges": {k: {"min": v, "max": v} for k, v in features.items()},
            }
        else:
            model = self.protocol_models[protocol_hint]
            model["sample_count"] += 1

            # 更新特征范围
            for key, value in features.items():
                if key in model["feature_ranges"]:
                    model["feature_ranges"][key]["min"] = min(
                        model["feature_ranges"][key]["min"], value
                    )
                    model["feature_ranges"][key]["max"] = max(
                        model["feature_ranges"][key]["max"], value
                    )
                else:
                    model["feature_ranges"][key] = {"min": value, "max": value}

            # 更新平均特征
            alpha = 1.0 / model["sample_count"]
            for key, value in features.items():
                if key in model["features"]:
                    model["features"][key] = (1 - alpha) * model["features"][key] + alpha * value
                else:
                    model["features"][key] = value

    def _extract_features(self, data: bytes) -> Dict[str, float]:
        """提取特征"""
        features = {}

        for extractor in self.feature_extractors:
            try:
                features.update(extractor(data))
            except Exception as e:
                logger.debug(f"特征提取失败: {e}")

        return features

    def _extract_entropy_features(self, data: bytes) -> Dict[str, float]:
        """提取熵特征"""
        if not data:
            return {"entropy": 0.0}

        byte_counts = Counter(data)
        entropy = 0.0

        for count in byte_counts.values():
            p = count / len(data)
            if p > 0:
                entropy -= p * np.log2(p)

        return {
            "entropy": entropy,
            "entropy_normalized": entropy / 8.0,  # 归一化到0-1
        }

    def _extract_byte_distribution_features(self, data: bytes) -> Dict[str, float]:
        """提取字节分布特征"""
        if not data:
            return {}

        # ASCII字符比例
        ascii_count = sum(1 for b in data if 32 <= b <= 126)
        ascii_ratio = ascii_count / len(data)

        # 控制字符比例
        control_count = sum(1 for b in data if b < 32)
        control_ratio = control_count / len(data)

        # 扩展ASCII比例
        extended_count = sum(1 for b in data if b > 126)
        extended_ratio = extended_count / len(data)

        # 字节值统计
        byte_values = list(data)

        return {
            "ascii_ratio": ascii_ratio,
            "control_ratio": control_ratio,
            "extended_ratio": extended_ratio,
            "avg_byte_value": statistics.mean(byte_values),
            "byte_variance": statistics.variance(byte_values) if len(byte_values) > 1 else 0,
            "unique_bytes_ratio": len(set(data)) / len(data),
        }

    def _extract_pattern_features(self, data: bytes) -> Dict[str, float]:
        """提取模式特征"""
        if len(data) < 2:
            return {}

        # 连续重复字节
        repeat_count = 0
        for i in range(len(data) - 1):
            if data[i] == data[i + 1]:
                repeat_count += 1

        repeat_ratio = repeat_count / (len(data) - 1)

        # 周期性检测
        periodicity = self._detect_periodicity(data)

        return {"repeat_ratio": repeat_ratio, "periodicity": periodicity}

    def _extract_length_features(self, data: bytes) -> Dict[str, float]:
        """提取长度特征"""
        length = len(data)

        # 长度类别
        length_category = 0
        if length < 64:
            length_category = 1
        elif length < 256:
            length_category = 2
        elif length < 1024:
            length_category = 3
        elif length < 4096:
            length_category = 4
        else:
            length_category = 5

        return {
            "length": length,
            "length_log": np.log2(max(1, length)),
            "length_category": length_category,
        }

    def _detect_periodicity(self, data: bytes) -> float:
        """检测周期性"""
        if len(data) < 4:
            return 0.0

        max_period = min(len(data) // 2, 32)
        best_periodicity = 0.0

        for period in range(2, max_period + 1):
            matches = 0
            comparisons = 0

            for i in range(len(data) - period):
                if data[i] == data[i + period]:
                    matches += 1
                comparisons += 1

            if comparisons > 0:
                periodicity = matches / comparisons
                best_periodicity = max(best_periodicity, periodicity)

        return best_periodicity

    def _calculate_similarity(self, features1: Dict[str, float], model: Dict[str, Any]) -> float:
        """计算特征相似度"""
        model_features = model["features"]
        feature_ranges = model["feature_ranges"]

        similarities = []

        for key, value in features1.items():
            if key in model_features:
                model_value = model_features[key]

                # 基于范围的相似度计算
                if key in feature_ranges:
                    range_info = feature_ranges[key]
                    range_size = range_info["max"] - range_info["min"]

                    if range_size == 0:
                        similarity = 1.0 if value == model_value else 0.0
                    else:
                        # 在范围内的值得到高相似度
                        if range_info["min"] <= value <= range_info["max"]:
                            similarity = 1.0
                        else:
                            # 超出范围的惩罚
                            distance = min(
                                abs(value - range_info["min"]), abs(value - range_info["max"])
                            )
                            similarity = max(0.0, 1.0 - distance / range_size)
                else:
                    # 简单的数值相似度
                    if model_value == 0:
                        similarity = 1.0 if value == 0 else 0.0
                    else:
                        similarity = max(0.0, 1.0 - abs(value - model_value) / abs(model_value))

                similarities.append(similarity)

        return statistics.mean(similarities) if similarities else 0.0


class AdaptiveProtocolParser:
    """自适应协议解析器"""

    def __init__(self, protocol_id: str) -> None:
        self.protocol_id = protocol_id
        self.parsing_rules: List[Callable] = []
        self.field_extractors: List[Callable] = []
        self.success_count = 0
        self.failure_count = 0

    def add_parsing_rule(self, rule: Callable[[bytes], Optional[Dict[str, Any]]]) -> None:
        """添加解析规则"""
        self.parsing_rules.append(rule)

    def add_field_extractor(self, extractor: Callable[[bytes], Dict[str, Any]]) -> None:
        """添加字段提取器"""
        self.field_extractors.append(extractor)

    def parse(self, data: bytes) -> Optional[Dict[str, Any]]:
        """解析数据"""
        result = {
            "protocol": self.protocol_id,
            "raw_size": len(data),
            "timestamp": time.time(),
            "fields": {},
            "metadata": {},
        }

        # 应用解析规则
        for rule in self.parsing_rules:
            try:
                parsed = rule(data)
                if parsed:
                    result.update(parsed)
                    break
            except Exception as e:
                logger.debug(f"解析规则失败: {e}")

        # 应用字段提取器
        for extractor in self.field_extractors:
            try:
                fields = extractor(data)
                result["fields"].update(fields)
            except Exception as e:
                logger.debug(f"字段提取失败: {e}")

        # 更新统计
        if result["fields"] or "parsed_data" in result:
            self.success_count += 1
            return result
        self.failure_count += 1
        return None

    def get_success_rate(self) -> float:
        """获取成功率"""
        total = self.success_count + self.failure_count
        return self.success_count / total if total > 0 else 0.0


class RealtimeProtocolAdapter:
    """实时协议适配器主类"""

    def __init__(self, max_profiles: int = 100, learning_enabled: bool = True) -> None:
        """
        初始化实时协议适配器

        Args:
            max_profiles: 最大协议档案数
            learning_enabled: 是否启用学习功能
        """
        self.max_profiles = max_profiles
        self.learning_enabled = learning_enabled

        # 协议档案管理
        self.protocol_profiles: Dict[str, ProtocolProfile] = {}
        self.unknown_protocols: Dict[str, List[bytes]] = defaultdict(list)

        # 检测器
        self.detectors: List[ProtocolDetector] = [
            HeuristicProtocolDetector(),
            StatisticalProtocolDetector(),
        ]

        # 解析器
        self.parsers: Dict[str, AdaptiveProtocolParser] = {}

        # 学习数据
        self.learning_samples: Dict[str, List[bytes]] = defaultdict(list)
        self.adaptation_strategies = [
            AdaptationStrategy.HEURISTIC_RULES,
            AdaptationStrategy.STATISTICAL_ANALYSIS,
            AdaptationStrategy.PATTERN_MATCHING,
        ]

        # 统计信息
        self.stats = {
            "total_detections": 0,
            "successful_detections": 0,
            "unknown_protocols_discovered": 0,
            "adaptation_events": 0,
            "parsing_attempts": 0,
            "successful_parses": 0,
        }

        # 线程安全
        self.lock = threading.RLock()

        # 初始化内置协议档案
        self._initialize_builtin_profiles()

        logger.info("实时协议适配器初始化完成")

    def _initialize_builtin_profiles(self) -> None:
        """初始化内置协议档案"""

        # HTTP协议档案
        http_profile = ProtocolProfile(
            protocol_id="http",
            name="HTTP Protocol",
            characteristics={"text", "request_response", "stateful"},
        )

        # HTTP模式
        http_patterns = [
            ProtocolPattern(
                pattern_id="http_request",
                name="HTTP Request",
                pattern_type="regex",
                pattern_data=rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+.+\s+HTTP/\d\.\d",
                confidence=0.9,
            ),
            ProtocolPattern(
                pattern_id="http_response",
                name="HTTP Response",
                pattern_type="regex",
                pattern_data=rb"^HTTP/\d\.\d\s+\d{3}\s+",
                confidence=0.9,
            ),
        ]

        for pattern in http_patterns:
            http_profile.add_pattern(pattern)

        self.protocol_profiles["http"] = http_profile

        # TLS协议档案
        tls_profile = ProtocolProfile(
            protocol_id="tls",
            name="TLS/SSL Protocol",
            characteristics={"binary", "encrypted", "stateful"},
        )

        tls_patterns = [
            ProtocolPattern(
                pattern_id="tls_handshake",
                name="TLS Handshake",
                pattern_type="binary",
                pattern_data=[b"\x16\x03\x01", b"\x16\x03\x02", b"\x16\x03\x03"],
                confidence=0.95,
            )
        ]

        for pattern in tls_patterns:
            tls_profile.add_pattern(pattern)

        self.protocol_profiles["tls"] = tls_profile

        logger.info(f"初始化了{len(self.protocol_profiles)}个内置协议档案")

    def detect_protocol(self, data: bytes, hint: str = None) -> Tuple[str, float, Dict[str, Any]]:
        """
        检测协议类型

        Args:
            data: 协议数据
            hint: 协议提示

        Returns:
            (协议名称, 置信度, 检测元数据)
        """
        with self.lock:
            self.stats["total_detections"] += 1

            best_match = ("UNKNOWN", 0.0)
            detection_metadata = {
                "detection_methods": [],
                "profile_matches": [],
                "detector_results": [],
            }

            # 检查已知协议档案
            for profile_id, profile in self.protocol_profiles.items():
                match_score = profile.matches(data)
                if match_score > 0:
                    detection_metadata["profile_matches"].append(
                        {"protocol": profile_id, "score": match_score}
                    )

                    if match_score > best_match[1]:
                        best_match = (profile_id, match_score)
                        detection_metadata["detection_methods"].append("profile_matching")

            # 使用检测器
            for detector in self.detectors:
                try:
                    protocol, confidence = detector.detect(data)
                    detection_metadata["detector_results"].append(
                        {
                            "detector": detector.__class__.__name__,
                            "protocol": protocol,
                            "confidence": confidence,
                        }
                    )

                    if confidence > best_match[1]:
                        best_match = (protocol, confidence)
                        detection_metadata["detection_methods"].append(detector.__class__.__name__)
                except Exception as e:
                    logger.error(f"检测器失败 {detector.__class__.__name__}: {e}")

            # 更新统计
            if best_match[1] > 0.5:
                self.stats["successful_detections"] += 1

            # 学习处理
            if self.learning_enabled:
                self._learn_from_detection(data, best_match[0], hint)

            return best_match[0], best_match[1], detection_metadata

    def parse_protocol_data(self, protocol: str, data: bytes) -> Optional[Dict[str, Any]]:
        """解析协议数据"""
        with self.lock:
            self.stats["parsing_attempts"] += 1

            # 获取或创建解析器
            if protocol not in self.parsers:
                self.parsers[protocol] = self._create_adaptive_parser(protocol)

            parser = self.parsers[protocol]

            try:
                result = parser.parse(data)
                if result:
                    self.stats["successful_parses"] += 1

                    # 更新协议档案统计
                    if protocol in self.protocol_profiles:
                        self.protocol_profiles[protocol].update_stats(True, len(data))

                return result

            except Exception as e:
                logger.error(f"协议解析失败 {protocol}: {e}")

                # 更新协议档案统计
                if protocol in self.protocol_profiles:
                    self.protocol_profiles[protocol].update_stats(False, len(data))

                return None

    def _create_adaptive_parser(self, protocol: str) -> AdaptiveProtocolParser:
        """创建自适应解析器"""
        parser = AdaptiveProtocolParser(protocol)

        # 根据协议类型添加通用解析规则
        if protocol.lower() == "http":
            parser.add_parsing_rule(self._parse_http)
            parser.add_field_extractor(self._extract_http_fields)
        elif protocol.lower() == "json":
            parser.add_parsing_rule(self._parse_json)
        elif protocol.lower() == "xml":
            parser.add_parsing_rule(self._parse_xml)
        else:
            # 通用二进制解析
            parser.add_field_extractor(self._extract_binary_fields)

        return parser

    def _parse_http(self, data: bytes) -> Optional[Dict[str, Any]]:
        """解析HTTP数据"""
        try:
            text = data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            if not lines:
                return None

            first_line = lines[0]

            # 检查是请求还是响应
            if first_line.startswith(("GET ", "POST ", "PUT ", "DELETE ")):
                # HTTP请求
                parts = first_line.split(" ")
                if len(parts) >= 3:
                    return {
                        "type": "request",
                        "method": parts[0],
                        "path": parts[1],
                        "version": parts[2],
                        "first_line": first_line,
                    }
            elif first_line.startswith("HTTP/"):
                # HTTP响应
                parts = first_line.split(" ", 2)
                if len(parts) >= 3:
                    return {
                        "type": "response",
                        "version": parts[0],
                        "status_code": int(parts[1]),
                        "reason": parts[2],
                        "first_line": first_line,
                    }
        except Exception as e:
            logger.debug(f"HTTP解析失败: {e}")

        return None

    def _extract_http_fields(self, data: bytes) -> Dict[str, Any]:
        """提取HTTP字段"""
        fields = {}

        try:
            text = data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")

            headers = {}
            body_start = 0

            # 解析头部
            for i, line in enumerate(lines[1:], 1):
                if line == "":
                    body_start = i + 1
                    break
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()

            fields["headers"] = headers
            fields["header_count"] = len(headers)

            # 提取主体
            if body_start < len(lines):
                body = "\r\n".join(lines[body_start:])
                fields["body_size"] = len(body.encode("utf-8"))
                fields["has_body"] = len(body) > 0

        except Exception as e:
            logger.debug(f"HTTP字段提取失败: {e}")

        return fields

    def _parse_json(self, data: bytes) -> Optional[Dict[str, Any]]:
        """解析JSON数据"""
        try:
            text = data.decode("utf-8")
            parsed = json.loads(text)
            return {
                "type": "json",
                "parsed_data": parsed,
                "key_count": len(parsed) if isinstance(parsed, dict) else 0,
            }
        except Exception:
            return None

    def _parse_xml(self, data: bytes) -> Optional[Dict[str, Any]]:
        """解析XML数据"""
        try:
            text = data.decode("utf-8")
            if text.strip().startswith("<") and ">" in text:
                # 简单的XML检测
                tag_count = text.count("<")
                return {
                    "type": "xml",
                    "tag_count": tag_count,
                    "has_declaration": text.startswith("<?xml"),
                }
        except Exception:
            pass
        return None

    def _extract_binary_fields(self, data: bytes) -> Dict[str, Any]:
        """提取二进制字段"""
        fields = {}

        if len(data) >= 1:
            fields["first_byte"] = data[0]

        if len(data) >= 2:
            fields["first_word"] = struct.unpack("!H", data[:2])[0]

        if len(data) >= 4:
            fields["first_dword"] = struct.unpack("!I", data[:4])[0]

        fields["entropy"] = self._calculate_entropy(data)
        fields["binary_ratio"] = sum(1 for b in data if b < 32 or b > 126) / len(data)

        return fields

    def _calculate_entropy(self, data: bytes) -> float:
        """计算熵值"""
        if not data:
            return 0.0

        byte_counts = Counter(data)
        entropy = 0.0

        for count in byte_counts.values():
            p = count / len(data)
            if p > 0:
                entropy -= p * np.log2(p)

        return entropy

    def _learn_from_detection(self, data: bytes, detected_protocol: str, hint: str = None) -> None:
        """从检测结果学习"""
        # 使用提示或检测结果作为学习标签
        label = hint or detected_protocol

        if label == "UNKNOWN":
            # 收集未知协议样本
            data_hash = hashlib.md5(data, usedforsecurity=False).hexdigest()[:8]
            self.unknown_protocols[data_hash].append(data)

            # 如果收集足够样本，尝试创建新协议档案
            if len(self.unknown_protocols[data_hash]) >= 5:
                self._create_protocol_profile_from_samples(
                    data_hash, self.unknown_protocols[data_hash]
                )
        else:
            # 为已知协议添加学习样本
            self.learning_samples[label].append(data)

            # 更新检测器
            for detector in self.detectors:
                detector.learn_from_sample(data, label)

            # 如果有足够样本，更新协议档案
            if len(self.learning_samples[label]) >= 10:
                self._update_protocol_profile(label, self.learning_samples[label][-10:])

    def _create_protocol_profile_from_samples(self, protocol_id: str, samples: List[bytes]) -> None:
        """从样本创建协议档案"""
        profile = ProtocolProfile(
            protocol_id=f"unknown_{protocol_id}",
            name=f"Unknown Protocol {protocol_id}",
            characteristics={"unknown"},
        )

        # 分析样本特征
        common_patterns = self._find_common_patterns(samples)

        for i, pattern_data in enumerate(common_patterns):
            pattern = ProtocolPattern(
                pattern_id=f"pattern_{i}",
                name=f"Pattern {i}",
                pattern_type="binary",
                pattern_data=pattern_data,
                confidence=0.6,
            )
            profile.add_pattern(pattern)

        self.protocol_profiles[profile.protocol_id] = profile
        self.stats["unknown_protocols_discovered"] += 1
        self.stats["adaptation_events"] += 1

        logger.info(f"创建未知协议档案: {profile.protocol_id}")

    def _find_common_patterns(self, samples: List[bytes]) -> List[bytes]:
        """查找共同模式"""
        patterns = []

        # 查找共同前缀
        if samples:
            min_length = min(len(sample) for sample in samples)
            common_prefix_length = 0

            for i in range(min_length):
                if all(sample[i] == samples[0][i] for sample in samples):
                    common_prefix_length += 1
                else:
                    break

            if common_prefix_length >= 2:
                patterns.append(samples[0][:common_prefix_length])

        return patterns

    def _update_protocol_profile(self, protocol: str, samples: List[bytes]) -> None:
        """更新协议档案"""
        if protocol not in self.protocol_profiles:
            return

        profile = self.protocol_profiles[protocol]

        # 分析新样本
        for sample in samples:
            profile.samples_analyzed += 1

        self.stats["adaptation_events"] += 1
        logger.debug(f"更新协议档案: {protocol}")

    def get_protocol_profile(self, protocol_id: str) -> Optional[ProtocolProfile]:
        """获取协议档案"""
        with self.lock:
            return self.protocol_profiles.get(protocol_id)

    def get_all_profiles(self) -> List[ProtocolProfile]:
        """获取所有协议档案"""
        with self.lock:
            return list(self.protocol_profiles.values())

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()
            stats["protocol_profiles_count"] = len(self.protocol_profiles)
            stats["active_parsers"] = len(self.parsers)
            stats["detection_success_rate"] = self.stats["successful_detections"] / max(
                1, self.stats["total_detections"]
            )
            stats["parsing_success_rate"] = self.stats["successful_parses"] / max(
                1, self.stats["parsing_attempts"]
            )

            return stats

    def export_profile_data(self, protocol_id: str) -> Optional[Dict[str, Any]]:
        """导出协议档案数据"""
        profile = self.get_protocol_profile(protocol_id)
        if profile:
            return profile.to_dict()
        return None

    def save_learned_data(self, filepath: str) -> None:
        """保存学习数据"""
        try:
            data = {
                "protocol_profiles": {
                    pid: profile.to_dict() for pid, profile in self.protocol_profiles.items()
                },
                "stats": self.stats,
                "timestamp": time.time(),
            }

            with open(filepath, "wb") as f:
                pickle.dump(data, f)

            logger.info(f"学习数据已保存到: {filepath}")
        except Exception as e:
            logger.error(f"保存学习数据失败: {e}")

    def load_learned_data(self, filepath: str) -> None:
        """加载学习数据"""
        try:
            with open(filepath, "rb") as f:
                data = pickle.load(f)

            # 重建协议档案
            for pid, profile_data in data.get("protocol_profiles", {}).items():
                profile = ProtocolProfile(
                    protocol_id=profile_data["protocol_id"],
                    name=profile_data["name"],
                    characteristics=set(profile_data["characteristics"]),
                )
                profile.confidence = profile_data.get("confidence", 0.0)
                profile.samples_analyzed = profile_data.get("samples_analyzed", 0)

                # 重建模式
                for pattern_data in profile_data.get("patterns", []):
                    pattern = ProtocolPattern(
                        pattern_id=pattern_data["pattern_id"],
                        name=pattern_data["name"],
                        pattern_type=pattern_data["pattern_type"],
                        pattern_data=pattern_data.get("pattern_data"),
                        confidence=pattern_data.get("confidence", 0.0),
                    )
                    profile.add_pattern(pattern)

                self.protocol_profiles[pid] = profile

            logger.info(f"学习数据已从{filepath}加载")
        except Exception as e:
            logger.error(f"加载学习数据失败: {e}")


if __name__ == "__main__":
    # 简单测试
    adapter = RealtimeProtocolAdapter()

    # 测试HTTP检测
    http_data = b"GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n"
    protocol, confidence, metadata = adapter.detect_protocol(http_data)
    print(f"检测结果: {protocol}, 置信度: {confidence:.2f}")

    # 测试解析
    parsed = adapter.parse_protocol_data(protocol, http_data)
    if parsed:
        print(f"解析结果: {parsed['type']}, 方法: {parsed.get('method')}")

    # 测试TLS检测
    tls_data = b"\x16\x03\x03\x00\x65" + b"\x00" * 96
    protocol, confidence, metadata = adapter.detect_protocol(tls_data)
    print(f"TLS检测结果: {protocol}, 置信度: {confidence:.2f}")

    print(f"\n统计信息: {adapter.get_stats()}")
