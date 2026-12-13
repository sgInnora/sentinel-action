#!/usr/bin/env python3
"""
加密通道分析器
===============

实现加密通信通道的深度分析，包括流量模式分析、元数据提取、
侧信道分析、时序分析等功能。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import base64
import hashlib
import json
import logging
import statistics
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np
from scipy import stats
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler


# 配置日志
logger = logging.getLogger(__name__)


class EncryptionType(Enum):
    """加密类型"""

    TLS_SSL = "tls_ssl"
    VPN = "vpn"
    SSH = "ssh"
    IPSEC = "ipsec"
    HTTPS = "https"
    CUSTOM = "custom"
    UNKNOWN = "unknown"


class TrafficDirection(Enum):
    """流量方向"""

    UPSTREAM = "upstream"
    DOWNSTREAM = "downstream"
    BIDIRECTIONAL = "bidirectional"


class AnalysisType(Enum):
    """分析类型"""

    TRAFFIC_PATTERN = "traffic_pattern"
    TIMING_ANALYSIS = "timing_analysis"
    SIZE_ANALYSIS = "size_analysis"
    FREQUENCY_ANALYSIS = "frequency_analysis"
    METADATA_EXTRACTION = "metadata_extraction"
    BEHAVIORAL_ANALYSIS = "behavioral_analysis"


@dataclass
class EncryptedPacket:
    """加密数据包"""

    timestamp: float
    size: int
    direction: str
    sequence_number: Optional[int] = None
    source_ip: str = ""
    dest_ip: str = ""
    source_port: int = 0
    dest_port: int = 0
    payload: bytes = b""

    # 分析字段
    inter_arrival_time: Optional[float] = None
    payload_entropy: Optional[float] = None
    header_size: int = 0

    def __post_init__(self) -> None:
        if self.payload and self.payload_entropy is None:
            self.payload_entropy = self._calculate_entropy()

    def _calculate_entropy(self) -> float:
        """计算载荷熵值"""
        if not self.payload:
            return 0.0

        byte_counts = Counter(self.payload)
        entropy = 0.0

        for count in byte_counts.values():
            p = count / len(self.payload)
            if p > 0:
                entropy -= p * np.log2(p)

        return entropy

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "timestamp": self.timestamp,
            "size": self.size,
            "direction": self.direction,
            "sequence_number": self.sequence_number,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "source_port": self.source_port,
            "dest_port": self.dest_port,
            "payload_size": len(self.payload),
            "payload_entropy": self.payload_entropy,
            "header_size": self.header_size,
            "inter_arrival_time": self.inter_arrival_time,
        }


@dataclass
class TrafficPattern:
    """流量模式"""

    pattern_id: str
    name: str
    description: str
    packet_sizes: List[int] = field(default_factory=list)
    inter_arrival_times: List[float] = field(default_factory=list)
    directions: List[str] = field(default_factory=list)
    frequency: int = 0
    confidence: float = 0.0

    def matches(self, packets: List[EncryptedPacket], tolerance: float = 0.2) -> bool:
        """检查数据包序列是否匹配模式"""
        if len(packets) != len(self.packet_sizes):
            return False

        # 检查包大小模式
        for i, packet in enumerate(packets):
            expected_size = self.packet_sizes[i]
            if abs(packet.size - expected_size) > expected_size * tolerance:
                return False

        # 检查方向模式
        for i, packet in enumerate(packets):
            if packet.direction != self.directions[i]:
                return False

        return True

    def add_observation(self, packets: List[EncryptedPacket]) -> None:
        """添加观察到的模式实例"""
        self.frequency += 1

        # 更新统计
        if packets:
            sizes = [p.size for p in packets]
            directions = [p.direction for p in packets]

            if not self.packet_sizes:
                self.packet_sizes = sizes
                self.directions = directions
            else:
                # 更新平均值
                alpha = 1.0 / self.frequency
                for i in range(min(len(sizes), len(self.packet_sizes))):
                    self.packet_sizes[i] = (1 - alpha) * self.packet_sizes[i] + alpha * sizes[i]

        # 更新置信度
        self.confidence = min(1.0, self.frequency / 10.0)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "pattern_id": self.pattern_id,
            "name": self.name,
            "description": self.description,
            "packet_count": len(self.packet_sizes),
            "frequency": self.frequency,
            "confidence": self.confidence,
            "avg_packet_size": statistics.mean(self.packet_sizes) if self.packet_sizes else 0,
            "packet_sizes": self.packet_sizes,
            "directions": self.directions,
        }


@dataclass
class ChannelMetadata:
    """通道元数据"""

    channel_id: str
    encryption_type: str = EncryptionType.UNKNOWN.value
    established_time: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)

    # 连接信息
    client_ip: str = ""
    server_ip: str = ""
    client_port: int = 0
    server_port: int = 0

    # 流量统计
    total_packets: int = 0
    total_bytes: int = 0
    upstream_packets: int = 0
    downstream_packets: int = 0
    upstream_bytes: int = 0
    downstream_bytes: int = 0

    # 时序特征
    session_duration: Optional[float] = None
    avg_packet_size: float = 0.0
    packet_size_variance: float = 0.0
    avg_inter_arrival_time: float = 0.0

    # 加密特征
    entropy_values: List[float] = field(default_factory=list)
    avg_entropy: float = 0.0
    entropy_variance: float = 0.0

    def update_stats(self, packet: EncryptedPacket) -> None:
        """更新统计信息"""
        self.total_packets += 1
        self.total_bytes += packet.size
        self.last_activity = packet.timestamp

        if packet.direction == TrafficDirection.UPSTREAM.value:
            self.upstream_packets += 1
            self.upstream_bytes += packet.size
        else:
            self.downstream_packets += 1
            self.downstream_bytes += packet.size

        # 更新熵值
        if packet.payload_entropy is not None:
            self.entropy_values.append(packet.payload_entropy)
            if len(self.entropy_values) > 1000:  # 限制缓存大小
                self.entropy_values = self.entropy_values[-1000:]

            self.avg_entropy = statistics.mean(self.entropy_values)
            if len(self.entropy_values) > 1:
                self.entropy_variance = statistics.variance(self.entropy_values)

    def finalize_session(self) -> None:
        """完成会话统计"""
        self.session_duration = self.last_activity - self.established_time

        if self.total_packets > 0:
            self.avg_packet_size = self.total_bytes / self.total_packets

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "channel_id": self.channel_id,
            "encryption_type": self.encryption_type,
            "established_time": self.established_time,
            "last_activity": self.last_activity,
            "session_duration": self.session_duration,
            "client_ip": self.client_ip,
            "server_ip": self.server_ip,
            "client_port": self.client_port,
            "server_port": self.server_port,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "upstream_packets": self.upstream_packets,
            "downstream_packets": self.downstream_packets,
            "upstream_bytes": self.upstream_bytes,
            "downstream_bytes": self.downstream_bytes,
            "avg_packet_size": self.avg_packet_size,
            "packet_size_variance": self.packet_size_variance,
            "avg_inter_arrival_time": self.avg_inter_arrival_time,
            "avg_entropy": self.avg_entropy,
            "entropy_variance": self.entropy_variance,
        }


class TrafficPatternDetector:
    """流量模式检测器"""

    def __init__(self, window_size: int = 10, min_pattern_frequency: int = 3) -> None:
        self.window_size = window_size
        self.min_pattern_frequency = min_pattern_frequency
        self.patterns: Dict[str, TrafficPattern] = {}
        self.pattern_candidates: List[List[EncryptedPacket]] = []

    def detect_patterns(self, packets: List[EncryptedPacket]) -> List[TrafficPattern]:
        """检测流量模式"""
        detected = []

        # 滑动窗口检测
        for i in range(len(packets) - self.window_size + 1):
            window = packets[i : i + self.window_size]
            pattern_signature = self._create_pattern_signature(window)

            if pattern_signature in self.patterns:
                pattern = self.patterns[pattern_signature]
                pattern.add_observation(window)
                detected.append(pattern)
            else:
                # 新模式候选
                self.pattern_candidates.append(window)

                # 检查是否有足够的候选形成模式
                similar_candidates = self._find_similar_candidates(window)
                if len(similar_candidates) >= self.min_pattern_frequency:
                    new_pattern = self._create_pattern_from_candidates(similar_candidates)
                    self.patterns[pattern_signature] = new_pattern
                    detected.append(new_pattern)

        return detected

    def _create_pattern_signature(self, packets: List[EncryptedPacket]) -> str:
        """创建模式签名"""
        # 使用包大小和方向创建签名
        sizes = [p.size for p in packets]
        directions = [p.direction for p in packets]

        # 量化包大小（减少变化）
        quantized_sizes = [self._quantize_size(size) for size in sizes]

        signature_data = {"sizes": quantized_sizes, "directions": directions}

        return hashlib.md5(
            json.dumps(signature_data, sort_keys=True).encode(), usedforsecurity=False
        ).hexdigest()  # nosec B324

    def _quantize_size(self, size: int) -> int:
        """量化包大小"""
        # 按2的幂次分组
        if size <= 64:
            return 64
        if size <= 128:
            return 128
        if size <= 256:
            return 256
        if size <= 512:
            return 512
        if size <= 1024:
            return 1024
        if size <= 2048:
            return 2048
        return 4096

    def _find_similar_candidates(
        self, target: List[EncryptedPacket]
    ) -> List[List[EncryptedPacket]]:
        """查找相似的候选模式"""
        similar = [target]
        target_signature = self._create_pattern_signature(target)

        for candidate in self.pattern_candidates:
            if candidate != target:
                candidate_signature = self._create_pattern_signature(candidate)
                if candidate_signature == target_signature:
                    similar.append(candidate)

        return similar

    def _create_pattern_from_candidates(
        self, candidates: List[List[EncryptedPacket]]
    ) -> TrafficPattern:
        """从候选中创建模式"""
        pattern_id = f"pattern_{int(time.time() * 1000) % 100000}"

        # 计算平均特征
        avg_sizes = []
        common_directions = []

        if candidates:
            first_candidate = candidates[0]
            avg_sizes = [p.size for p in first_candidate]
            common_directions = [p.direction for p in first_candidate]

            # 计算其他候选的平均值
            for candidate in candidates[1:]:
                for i, packet in enumerate(candidate):
                    if i < len(avg_sizes):
                        avg_sizes[i] = (avg_sizes[i] + packet.size) / 2

        pattern = TrafficPattern(
            pattern_id=pattern_id,
            name=f"Pattern {pattern_id}",
            description=f"Detected pattern with {len(avg_sizes)} packets",
            packet_sizes=avg_sizes,
            directions=common_directions,
            frequency=len(candidates),
        )

        return pattern


class TimingAnalyzer:
    """时序分析器"""

    def __init__(self) -> None:
        self.timing_features = {}

    def analyze_timing(self, packets: List[EncryptedPacket]) -> Dict[str, Any]:
        """分析时序特征"""
        if len(packets) < 2:
            return {}

        # 计算到达间隔
        intervals = []
        for i in range(1, len(packets)):
            interval = packets[i].timestamp - packets[i - 1].timestamp
            intervals.append(interval)
            packets[i].inter_arrival_time = interval

        # 基本统计
        analysis = {
            "avg_interval": statistics.mean(intervals),
            "median_interval": statistics.median(intervals),
            "interval_variance": statistics.variance(intervals) if len(intervals) > 1 else 0,
            "min_interval": min(intervals),
            "max_interval": max(intervals),
        }

        # 周期性检测
        analysis["periodicity"] = self._detect_periodicity(intervals)

        # 突发检测
        analysis["bursts"] = self._detect_bursts(packets)

        # 时序模式
        analysis["temporal_patterns"] = self._analyze_temporal_patterns(intervals)

        return analysis

    def _detect_periodicity(self, intervals: List[float]) -> Dict[str, Any]:
        """检测周期性"""
        if len(intervals) < 10:
            return {"periodic": False}

        # 使用傅里叶变换检测周期性
        try:
            fft = np.fft.fft(intervals)
            freqs = np.fft.fftfreq(len(intervals))

            # 找到主要频率
            magnitudes = np.abs(fft)
            dominant_freq_idx = np.argmax(magnitudes[1:]) + 1  # 排除DC分量
            dominant_freq = freqs[dominant_freq_idx]

            # 检查是否显著
            signal_power = magnitudes[dominant_freq_idx]
            noise_power = np.mean(magnitudes)

            snr = signal_power / noise_power if noise_power > 0 else 0

            return {
                "periodic": snr > 3.0,  # 信噪比阈值
                "dominant_frequency": float(dominant_freq),
                "signal_to_noise_ratio": float(snr),
                "period_estimate": 1.0 / abs(dominant_freq) if dominant_freq != 0 else None,
            }
        except Exception as e:
            logger.debug(f"周期性检测失败: {e}")
            return {"periodic": False}

    def _detect_bursts(self, packets: List[EncryptedPacket]) -> List[Dict[str, Any]]:
        """检测突发"""
        bursts = []

        if len(packets) < 3:
            return bursts

        # 计算包间隔
        intervals = [
            packets[i].timestamp - packets[i - 1].timestamp for i in range(1, len(packets))
        ]

        # 使用自适应阈值检测突发
        mean_interval = statistics.mean(intervals)
        std_interval = statistics.stdev(intervals) if len(intervals) > 1 else 0
        threshold = mean_interval - 2 * std_interval  # 突发阈值

        current_burst = []
        for i, interval in enumerate(intervals):
            if interval < threshold:
                if not current_burst:
                    current_burst = [i, i + 1]  # 包索引
                current_burst.append(i + 1)
            else:
                if len(current_burst) >= 3:  # 至少3个包才算突发
                    burst_packets = [packets[j] for j in current_burst]
                    bursts.append(
                        {
                            "start_time": burst_packets[0].timestamp,
                            "end_time": burst_packets[-1].timestamp,
                            "packet_count": len(burst_packets),
                            "total_bytes": sum(p.size for p in burst_packets),
                            "avg_interval": statistics.mean(
                                [
                                    burst_packets[j].timestamp - burst_packets[j - 1].timestamp
                                    for j in range(1, len(burst_packets))
                                ]
                            ),
                        }
                    )
                current_burst = []

        return bursts

    def _analyze_temporal_patterns(self, intervals: List[float]) -> Dict[str, Any]:
        """分析时序模式"""
        if len(intervals) < 5:
            return {}

        patterns = {}

        # 自相关分析
        try:
            autocorr = np.correlate(intervals, intervals, mode="full")
            autocorr = autocorr[autocorr.size // 2 :]
            autocorr = autocorr / autocorr[0]  # 归一化

            # 查找显著的自相关峰
            significant_lags = []
            for i in range(1, min(len(autocorr), 20)):
                if autocorr[i] > 0.5:  # 显著性阈值
                    significant_lags.append(i)

            patterns["autocorrelation"] = {
                "significant_lags": significant_lags,
                "max_autocorr": float(np.max(autocorr[1:]) if len(autocorr) > 1 else 0),
            }
        except Exception as e:
            logger.debug(f"自相关分析失败: {e}")

        return patterns


class SizeAnalyzer:
    """包大小分析器"""

    def analyze_sizes(self, packets: List[EncryptedPacket]) -> Dict[str, Any]:
        """分析包大小分布"""
        if not packets:
            return {}

        sizes = [p.size for p in packets]

        analysis = {
            "total_packets": len(packets),
            "total_bytes": sum(sizes),
            "avg_size": statistics.mean(sizes),
            "median_size": statistics.median(sizes),
            "min_size": min(sizes),
            "max_size": max(sizes),
            "size_variance": statistics.variance(sizes) if len(sizes) > 1 else 0,
        }

        # 大小分布
        analysis["size_distribution"] = self._analyze_size_distribution(sizes)

        # 聚类分析
        analysis["size_clusters"] = self._cluster_sizes(sizes)

        # 异常检测
        analysis["size_anomalies"] = self._detect_size_anomalies(sizes)

        return analysis

    def _analyze_size_distribution(self, sizes: List[int]) -> Dict[str, Any]:
        """分析大小分布"""
        # 创建直方图
        hist, bin_edges = np.histogram(sizes, bins=20)

        # 找到主要的大小范围
        major_bins = []
        total_packets = sum(hist)

        for i, count in enumerate(hist):
            if count / total_packets > 0.1:  # 超过10%的包
                major_bins.append(
                    {
                        "range": [int(bin_edges[i]), int(bin_edges[i + 1])],
                        "count": int(count),
                        "percentage": float(count / total_packets),
                    }
                )

        # 统计分析
        try:
            # 偏度和峰度
            skewness = float(stats.skew(sizes))
            kurtosis = float(stats.kurtosis(sizes))
        except Exception:
            skewness = 0.0
            kurtosis = 0.0

        return {
            "major_size_ranges": major_bins,
            "skewness": skewness,
            "kurtosis": kurtosis,
            "distribution_type": self._classify_distribution(skewness, kurtosis),
        }

    def _classify_distribution(self, skewness: float, kurtosis: float) -> str:
        """分类分布类型"""
        if abs(skewness) < 0.5 and abs(kurtosis) < 0.5:
            return "normal"
        if skewness > 1:
            return "right_skewed"
        if skewness < -1:
            return "left_skewed"
        if kurtosis > 1:
            return "leptokurtic"
        if kurtosis < -1:
            return "platykurtic"
        return "unknown"

    def _cluster_sizes(self, sizes: List[int]) -> List[Dict[str, Any]]:
        """聚类包大小"""
        if len(sizes) < 10:
            return []

        try:
            # 准备数据
            X = np.array(sizes).reshape(-1, 1)
            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)

            # DBSCAN聚类
            clustering = DBSCAN(eps=0.5, min_samples=3)
            labels = clustering.fit_predict(X_scaled)

            # 分析聚类结果
            clusters = []
            unique_labels = set(labels)

            for label in unique_labels:
                if label == -1:  # 噪声点
                    continue

                cluster_sizes = [sizes[i] for i in range(len(sizes)) if labels[i] == label]
                clusters.append(
                    {
                        "cluster_id": int(label),
                        "size_count": len(cluster_sizes),
                        "avg_size": float(np.mean(cluster_sizes)),
                        "size_range": [int(min(cluster_sizes)), int(max(cluster_sizes))],
                        "percentage": float(len(cluster_sizes) / len(sizes)),
                    }
                )

            return clusters
        except Exception as e:
            logger.debug(f"大小聚类失败: {e}")
            return []

    def _detect_size_anomalies(self, sizes: List[int]) -> List[Dict[str, Any]]:
        """检测大小异常"""
        if len(sizes) < 10:
            return []

        anomalies = []

        # 使用IQR方法检测异常
        q1 = np.percentile(sizes, 25)
        q3 = np.percentile(sizes, 75)
        iqr = q3 - q1

        lower_bound = q1 - 1.5 * iqr
        upper_bound = q3 + 1.5 * iqr

        for i, size in enumerate(sizes):
            if size < lower_bound or size > upper_bound:
                anomalies.append(
                    {
                        "packet_index": i,
                        "size": size,
                        "deviation": "below_normal" if size < lower_bound else "above_normal",
                        "z_score": float((size - np.mean(sizes)) / np.std(sizes)),
                    }
                )

        return anomalies


class EncryptedChannelAnalyzer:
    """加密通道分析器主类"""

    def __init__(self, max_channels: int = 1000) -> None:
        """
        初始化加密通道分析器

        Args:
            max_channels: 最大通道数
        """
        self.max_channels = max_channels
        self.channels: Dict[str, ChannelMetadata] = {}
        self.channel_packets: Dict[str, List[EncryptedPacket]] = defaultdict(list)

        # 分析器组件
        self.pattern_detector = TrafficPatternDetector()
        self.timing_analyzer = TimingAnalyzer()
        self.size_analyzer = SizeAnalyzer()

        # 统计信息
        self.stats = {
            "total_channels": 0,
            "active_channels": 0,
            "total_packets_analyzed": 0,
            "patterns_detected": 0,
            "anomalies_detected": 0,
        }

        # 线程安全
        self.lock = threading.RLock()

        logger.info("加密通道分析器初始化完成")

    def add_encrypted_packet(self, channel_id: str, packet: EncryptedPacket) -> Dict[str, Any]:
        """
        添加加密数据包

        Args:
            channel_id: 通道ID
            packet: 加密数据包

        Returns:
            分析结果摘要
        """
        with self.lock:
            # 获取或创建通道
            if channel_id not in self.channels:
                self.channels[channel_id] = ChannelMetadata(
                    channel_id=channel_id,
                    client_ip=packet.source_ip,
                    server_ip=packet.dest_ip,
                    client_port=packet.source_port,
                    server_port=packet.dest_port,
                )
                self.stats["total_channels"] += 1

            channel = self.channels[channel_id]

            # 更新通道统计
            channel.update_stats(packet)

            # 存储数据包
            self.channel_packets[channel_id].append(packet)

            # 限制缓存大小
            if len(self.channel_packets[channel_id]) > 1000:
                self.channel_packets[channel_id] = self.channel_packets[channel_id][-1000:]

            self.stats["total_packets_analyzed"] += 1
            self.stats["active_channels"] = len(
                [c for c in self.channels.values() if time.time() - c.last_activity < 300]
            )

            # 实时分析
            analysis_result = self._perform_realtime_analysis(channel_id, packet)

            return analysis_result

    def _perform_realtime_analysis(
        self, channel_id: str, packet: EncryptedPacket
    ) -> Dict[str, Any]:
        """执行实时分析"""
        result = {
            "channel_id": channel_id,
            "packet_timestamp": packet.timestamp,
            "alerts": [],
            "observations": [],
        }

        packets = self.channel_packets[channel_id]

        # 检测异常大包
        if packet.size > 10000:  # 10KB阈值
            result["alerts"].append(
                {
                    "type": "large_packet",
                    "severity": "medium",
                    "description": f"Unusually large packet: {packet.size} bytes",
                }
            )

        # 检测低熵（可能的压缩或模式化数据）
        if packet.payload_entropy is not None and packet.payload_entropy < 3.0:
            result["alerts"].append(
                {
                    "type": "low_entropy",
                    "severity": "low",
                    "description": f"Low entropy packet: {packet.payload_entropy:.2f}",
                }
            )

        # 周期性分析（每50个包分析一次）
        if len(packets) % 50 == 0 and len(packets) >= 50:
            recent_packets = packets[-50:]
            timing_analysis = self.timing_analyzer.analyze_timing(recent_packets)

            if timing_analysis.get("periodicity", {}).get("periodic", False):
                result["observations"].append(
                    {
                        "type": "periodic_traffic",
                        "description": "Detected periodic traffic pattern",
                        "period": timing_analysis["periodicity"].get("period_estimate"),
                    }
                )

        return result

    def analyze_channel(self, channel_id: str) -> Optional[Dict[str, Any]]:
        """
        分析指定通道

        Args:
            channel_id: 通道ID

        Returns:
            完整分析结果
        """
        with self.lock:
            if channel_id not in self.channels:
                return None

            channel = self.channels[channel_id]
            packets = self.channel_packets[channel_id]

            if not packets:
                return None

            analysis = {
                "channel_metadata": channel.to_dict(),
                "packet_count": len(packets),
                "analysis_timestamp": time.time(),
            }

            # 时序分析
            timing_result = self.timing_analyzer.analyze_timing(packets)
            analysis["timing_analysis"] = timing_result

            # 大小分析
            size_result = self.size_analyzer.analyze_sizes(packets)
            analysis["size_analysis"] = size_result

            # 模式检测
            patterns = self.pattern_detector.detect_patterns(packets)
            analysis["traffic_patterns"] = [p.to_dict() for p in patterns]
            self.stats["patterns_detected"] += len(patterns)

            # 加密特征分析
            analysis["encryption_analysis"] = self._analyze_encryption_characteristics(packets)

            # 行为分析
            analysis["behavioral_analysis"] = self._analyze_behavior(packets)

            # 异常检测
            analysis["anomaly_detection"] = self._detect_anomalies(packets)

            return analysis

    def _analyze_encryption_characteristics(self, packets: List[EncryptedPacket]) -> Dict[str, Any]:
        """分析加密特征"""
        if not packets:
            return {}

        # 熵值分析
        entropy_values = [p.payload_entropy for p in packets if p.payload_entropy is not None]

        if not entropy_values:
            return {}

        analysis = {
            "avg_entropy": statistics.mean(entropy_values),
            "entropy_variance": (
                statistics.variance(entropy_values) if len(entropy_values) > 1 else 0
            ),
            "min_entropy": min(entropy_values),
            "max_entropy": max(entropy_values),
        }

        # 熵值分布
        high_entropy_count = sum(1 for e in entropy_values if e > 7.0)
        medium_entropy_count = sum(1 for e in entropy_values if 5.0 <= e <= 7.0)
        low_entropy_count = sum(1 for e in entropy_values if e < 5.0)

        total = len(entropy_values)
        analysis["entropy_distribution"] = {
            "high_entropy_ratio": high_entropy_count / total,
            "medium_entropy_ratio": medium_entropy_count / total,
            "low_entropy_ratio": low_entropy_count / total,
        }

        # 加密质量评估
        if analysis["avg_entropy"] > 7.5:
            analysis["encryption_quality"] = "high"
        elif analysis["avg_entropy"] > 6.0:
            analysis["encryption_quality"] = "medium"
        else:
            analysis["encryption_quality"] = "low"

        return analysis

    def _analyze_behavior(self, packets: List[EncryptedPacket]) -> Dict[str, Any]:
        """分析行为模式"""
        if len(packets) < 10:
            return {}

        # 会话活动模式
        start_time = packets[0].timestamp
        end_time = packets[-1].timestamp
        session_duration = end_time - start_time

        # 活动密度
        activity_density = len(packets) / session_duration if session_duration > 0 else 0

        # 流量方向分析
        upstream_count = sum(1 for p in packets if p.direction == TrafficDirection.UPSTREAM.value)
        downstream_count = len(packets) - upstream_count

        analysis = {
            "session_duration": session_duration,
            "activity_density": activity_density,  # 包/秒
            "upstream_ratio": upstream_count / len(packets),
            "downstream_ratio": downstream_count / len(packets),
        }

        # 活动突发检测
        bursts = self.timing_analyzer._detect_bursts(packets)
        analysis["burst_count"] = len(bursts)
        analysis["avg_burst_size"] = (
            statistics.mean([b["packet_count"] for b in bursts]) if bursts else 0
        )

        # 静默期分析
        intervals = [
            packets[i].timestamp - packets[i - 1].timestamp for i in range(1, len(packets))
        ]

        # 定义静默期阈值（5秒）
        silence_threshold = 5.0
        silence_periods = [interval for interval in intervals if interval > silence_threshold]

        analysis["silence_periods"] = {
            "count": len(silence_periods),
            "avg_duration": statistics.mean(silence_periods) if silence_periods else 0,
            "max_duration": max(silence_periods) if silence_periods else 0,
        }

        return analysis

    def _detect_anomalies(self, packets: List[EncryptedPacket]) -> Dict[str, Any]:
        """检测异常"""
        anomalies = {
            "size_anomalies": [],
            "timing_anomalies": [],
            "entropy_anomalies": [],
            "pattern_anomalies": [],
        }

        if len(packets) < 10:
            return anomalies

        # 大小异常
        size_anomalies = self.size_analyzer._detect_size_anomalies([p.size for p in packets])
        anomalies["size_anomalies"] = size_anomalies

        # 时序异常
        intervals = [
            packets[i].timestamp - packets[i - 1].timestamp for i in range(1, len(packets))
        ]

        if intervals:
            mean_interval = statistics.mean(intervals)
            std_interval = statistics.stdev(intervals) if len(intervals) > 1 else 0

            for i, interval in enumerate(intervals):
                z_score = (interval - mean_interval) / std_interval if std_interval > 0 else 0
                if abs(z_score) > 3:  # 3-sigma规则
                    anomalies["timing_anomalies"].append(
                        {
                            "packet_index": i + 1,
                            "interval": interval,
                            "z_score": z_score,
                            "type": "unusual_timing",
                        }
                    )

        # 熵值异常
        entropy_values = [p.payload_entropy for p in packets if p.payload_entropy is not None]
        if entropy_values:
            mean_entropy = statistics.mean(entropy_values)
            std_entropy = statistics.stdev(entropy_values) if len(entropy_values) > 1 else 0

            for i, entropy in enumerate(entropy_values):
                z_score = (entropy - mean_entropy) / std_entropy if std_entropy > 0 else 0
                if abs(z_score) > 2.5:
                    anomalies["entropy_anomalies"].append(
                        {
                            "packet_index": i,
                            "entropy": entropy,
                            "z_score": z_score,
                            "type": "unusual_entropy",
                        }
                    )

        self.stats["anomalies_detected"] += (
            len(size_anomalies)
            + len(anomalies["timing_anomalies"])
            + len(anomalies["entropy_anomalies"])
        )

        return anomalies

    def get_channel_summary(self, channel_id: str) -> Optional[Dict[str, Any]]:
        """获取通道摘要"""
        with self.lock:
            if channel_id not in self.channels:
                return None

            channel = self.channels[channel_id]
            packets = self.channel_packets[channel_id]

            return {
                "channel_id": channel_id,
                "packet_count": len(packets),
                "total_bytes": channel.total_bytes,
                "session_duration": channel.session_duration,
                "avg_packet_size": channel.avg_packet_size,
                "avg_entropy": channel.avg_entropy,
                "last_activity": channel.last_activity,
                "encryption_type": channel.encryption_type,
            }

    def get_all_channels(self) -> List[Dict[str, Any]]:
        """获取所有通道摘要"""
        with self.lock:
            return [self.get_channel_summary(cid) for cid in self.channels.keys()]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()
            stats["active_channels"] = len(
                [c for c in self.channels.values() if time.time() - c.last_activity < 300]
            )

            # 加密类型分布
            encryption_types = defaultdict(int)
            for channel in self.channels.values():
                encryption_types[channel.encryption_type] += 1
            stats["encryption_type_distribution"] = dict(encryption_types)

            return stats

    def export_channel_data(self, channel_id: str) -> Optional[Dict[str, Any]]:
        """导出通道数据"""
        analysis = self.analyze_channel(channel_id)
        if analysis:
            # 添加原始数据包信息
            packets = self.channel_packets[channel_id]
            analysis["raw_packets"] = [p.to_dict() for p in packets[-100:]]  # 最近100个包

        return analysis

    def cleanup_old_channels(self, max_age: int = 3600) -> None:
        """清理旧通道"""
        current_time = time.time()
        to_remove = []

        with self.lock:
            for channel_id, channel in self.channels.items():
                if (current_time - channel.last_activity) > max_age:
                    to_remove.append(channel_id)

            for channel_id in to_remove:
                del self.channels[channel_id]
                if channel_id in self.channel_packets:
                    del self.channel_packets[channel_id]

        if to_remove:
            logger.info(f"清理了{len(to_remove)}个旧加密通道")


if __name__ == "__main__":
    # 简单测试
    analyzer = EncryptedChannelAnalyzer()

    # 创建测试数据包
    test_packets = []
    base_time = time.time()

    for i in range(20):
        packet = EncryptedPacket(
            timestamp=base_time + i * 0.1,
            size=100 + i * 10,
            direction=(
                TrafficDirection.UPSTREAM.value if i % 2 == 0 else TrafficDirection.DOWNSTREAM.value
            ),
            source_ip="192.168.1.100",
            dest_ip="10.0.0.1",
            source_port=12345,
            dest_port=443,
            payload=b"\x00" * (100 + i * 10),  # 模拟加密载荷
        )

        result = analyzer.add_encrypted_packet("test_channel", packet)
        if i == 0:
            print(f"首次分析结果: {result}")

    # 执行完整分析
    analysis = analyzer.analyze_channel("test_channel")
    if analysis:
        print("\n完整分析结果:")
        print(f"数据包数量: {analysis['packet_count']}")
        print(f"平均熵值: {analysis['encryption_analysis'].get('avg_entropy', 0):.2f}")
        print(f"检测到的模式: {len(analysis['traffic_patterns'])}")
        print(f"检测到的异常: {len(analysis['anomaly_detection']['size_anomalies'])}")

    print(f"\n统计信息: {analyzer.get_stats()}")
