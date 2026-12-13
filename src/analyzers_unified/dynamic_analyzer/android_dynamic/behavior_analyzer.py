"""
行为模式分析器
=============

提供应用行为模式的深度分析和智能检测功能。

主要功能:
- 运行时行为模式识别和分类
- 恶意行为检测和风险评估
- 行为指纹生成和比较
- 异常模式检测和告警
- AI增强的行为分析
- 综合安全评估和建议
"""

import asyncio
import json
import logging
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np


try:
    from ...core.frida_native.data_collector import DataEventType, RiskLevel
except (ImportError, ModuleNotFoundError):

    class RiskLevel:
        LOW = "low"
        MEDIUM = "medium"
        HIGH = "high"
        CRITICAL = "critical"

    class DataEventType:
        pass


# 定义简化版本的DataEvent和RealtimeDataCollector


@dataclass
class DataEvent:
    """数据事件"""

    event_id: str = ""
    event_type: str = ""
    timestamp: str = ""
    session_id: str = ""
    raw_data: Dict[str, Any] = field(default_factory=dict)


class RealtimeDataCollector:
    """实时数据收集器"""

    def __init__(self) -> None:
        pass


logger = logging.getLogger(__name__)


class BehaviorCategory(Enum):
    """行为类别"""

    NORMAL = "normal"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    ANTI_ANALYSIS = "anti_analysis"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE = "persistence"
    EVASION = "evasion"


class AnalysisType(Enum):
    """分析类型"""

    FREQUENCY_ANALYSIS = "frequency_analysis"
    SEQUENCE_ANALYSIS = "sequence_analysis"
    PATTERN_MATCHING = "pattern_matching"
    ANOMALY_DETECTION = "anomaly_detection"
    TEMPORAL_ANALYSIS = "temporal_analysis"
    CORRELATION_ANALYSIS = "correlation_analysis"


@dataclass
class BehaviorPattern:
    """行为模式"""

    pattern_id: str
    pattern_type: str
    category: BehaviorCategory
    description: str
    confidence: float
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    risk_score: float = 0.0
    mitigation: List[str] = field(default_factory=list)
    tags: Set[str] = field(default_factory=set)


@dataclass
class BehaviorFingerprint:
    """行为指纹"""

    fingerprint_id: str
    session_id: str
    api_signature: Dict[str, float] = field(default_factory=dict)
    network_signature: Dict[str, float] = field(default_factory=dict)
    file_signature: Dict[str, float] = field(default_factory=dict)
    crypto_signature: Dict[str, float] = field(default_factory=dict)
    temporal_signature: Dict[str, float] = field(default_factory=dict)
    overall_hash: str = ""
    similarity_threshold: float = 0.85


@dataclass
class SecurityAssessment:
    """安全评估结果"""

    overall_risk_score: float
    risk_distribution: Dict[RiskLevel, int]
    detected_patterns: List[BehaviorPattern]
    behavioral_fingerprint: BehaviorFingerprint
    recommendations: List[str]
    threat_indicators: List[Dict[str, Any]]
    assessment_time: datetime = field(default_factory=datetime.now)


class BehaviorPatternAnalyzer:
    """行为模式分析器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化行为模式分析器

        Args:
            config: 分析器配置
        """
        self.config = config or {}

        # 分析配置
        self.analysis_window = timedelta(minutes=self.config.get("analysis_window_minutes", 30))
        self.confidence_threshold = self.config.get("confidence_threshold", 0.7)
        self.anomaly_threshold = self.config.get("anomaly_threshold", 2.0)  # 标准差倍数

        # 模式库
        self.known_patterns = self._initialize_pattern_library()
        self.behavioral_baselines = {}

        # 分析历史
        self.analysis_history: List[SecurityAssessment] = []
        self.detected_patterns: List[BehaviorPattern] = []

        # AI服务集成（可选）
        self.ai_service = None

        logger.info("行为模式分析器初始化完成")

    def _initialize_pattern_library(self) -> Dict[str, Dict[str, Any]]:
        """初始化已知模式库"""
        return {
            "root_detection_evasion": {
                "category": BehaviorCategory.EVASION,
                "api_patterns": ["checkCallingPermission", "getSystemService", "su", "busybox"],
                "sequence_patterns": [
                    ["Runtime.exec", "su"],
                    ["getSystemService", "checkCallingPermission"],
                ],
                "risk_score": 0.8,
                "description": "检测到Root检测规避行为",
            },
            "anti_debugging": {
                "category": BehaviorCategory.ANTI_ANALYSIS,
                "api_patterns": ["isDebuggerConnected", "ptrace", "kill", "exit"],
                "file_patterns": ["/proc/self/status", "/proc/self/stat"],
                "risk_score": 0.7,
                "description": "检测到反调试技术",
            },
            "data_exfiltration": {
                "category": BehaviorCategory.DATA_EXFILTRATION,
                "api_patterns": ["getDeviceId", "getSubscriberId", "getLocation"],
                "network_patterns": ["external_domains", "encrypted_uploads"],
                "risk_score": 0.9,
                "description": "检测到数据泄露行为",
            },
            "crypto_weakness": {
                "category": BehaviorCategory.SUSPICIOUS,
                "crypto_patterns": ["MD5", "SHA1", "DES", "hardcoded_key"],
                "risk_score": 0.6,
                "description": "检测到弱加密实现",
            },
            "privilege_escalation": {
                "category": BehaviorCategory.PRIVILEGE_ESCALATION,
                "api_patterns": ["setuid", "chmod", "su", "getShell"],
                "file_patterns": ["/system", "/data/data"],
                "risk_score": 0.9,
                "description": "检测到权限提升尝试",
            },
            "persistence_mechanism": {
                "category": BehaviorCategory.PERSISTENCE,
                "api_patterns": ["registerReceiver", "setRepeating", "startService"],
                "file_patterns": ["/system/app", "/data/app"],
                "risk_score": 0.7,
                "description": "检测到持久化机制",
            },
        }

    async def analyze_runtime_behavior(
        self, collector: RealtimeDataCollector, duration_minutes: int = 30
    ) -> SecurityAssessment:
        """
        分析运行时行为模式

        Args:
            collector: 数据收集器
            duration_minutes: 分析时间窗口（分钟）

        Returns:
            安全评估结果
        """
        try:
            logger.info(f"开始行为分析，时间窗口: {duration_minutes}分钟")

            # 执行多维度分析
            analysis_results = {}

            # 1. API调用模式分析
            analysis_results["api_analysis"] = await self._analyze_api_patterns(collector)

            # 2. 网络行为分析
            analysis_results["network_analysis"] = await self._analyze_network_patterns(collector)

            # 3. 加密操作分析
            analysis_results["crypto_analysis"] = await self._analyze_crypto_patterns(collector)

            # 4. 文件操作分析
            analysis_results["file_analysis"] = await self._analyze_file_patterns(collector)

            # 5. 内存操作分析
            analysis_results["memory_analysis"] = await self._analyze_memory_patterns(collector)

            # 6. 时序分析
            analysis_results["temporal_analysis"] = await self._analyze_temporal_patterns(collector)

            # 7. 异常检测
            analysis_results["anomaly_analysis"] = await self._detect_anomalies(collector)

            # 生成行为指纹
            fingerprint = await self._generate_behavioral_fingerprint(collector, analysis_results)

            # 模式匹配和检测
            detected_patterns = await self._detect_behavior_patterns(analysis_results)

            # 风险评估
            risk_assessment = await self._calculate_risk_score(analysis_results, detected_patterns)

            # 生成建议
            recommendations = await self._generate_recommendations(
                analysis_results, detected_patterns
            )

            # 创建安全评估结果
            assessment = SecurityAssessment(
                overall_risk_score=risk_assessment["overall_score"],
                risk_distribution=risk_assessment["distribution"],
                detected_patterns=detected_patterns,
                behavioral_fingerprint=fingerprint,
                recommendations=recommendations,
                threat_indicators=await self._extract_threat_indicators(analysis_results),
            )

            # 保存分析历史
            self.analysis_history.append(assessment)
            self.detected_patterns.extend(detected_patterns)

            logger.info(f"行为分析完成，风险评分: {assessment.overall_risk_score:.2f}")
            return assessment

        except Exception as e:
            logger.error(f"行为分析失败: {e}")
            raise

    async def _analyze_api_patterns(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """分析API调用模式"""
        api_calls = collector.api_calls

        if not api_calls:
            return {"status": "no_data", "patterns": []}

        analysis = {
            "total_calls": len(api_calls),
            "unique_methods": len(set(call.method_name for call in api_calls)),
            "frequency_distribution": {},
            "temporal_distribution": {},
            "suspicious_patterns": [],
            "risk_indicators": [],
        }

        # 频率分析
        method_frequency = Counter(call.method_name for call in api_calls)
        analysis["frequency_distribution"] = dict(method_frequency.most_common(20))

        # 检测高频调用异常
        if method_frequency:
            freq_values = list(method_frequency.values())
            mean_freq = statistics.mean(freq_values)
            std_freq = statistics.stdev(freq_values) if len(freq_values) > 1 else 0

            threshold = mean_freq + (self.anomaly_threshold * std_freq)
            high_freq_methods = [
                method for method, freq in method_frequency.items() if freq > threshold
            ]

            if high_freq_methods:
                analysis["suspicious_patterns"].append(
                    {
                        "type": "high_frequency_calls",
                        "methods": high_freq_methods,
                        "confidence": 0.7,
                    }
                )

        # 时序分析
        time_buckets = defaultdict(int)
        for call in api_calls:
            bucket = call.timestamp.strftime("%H:%M")
            time_buckets[bucket] += 1
        analysis["temporal_distribution"] = dict(time_buckets)

        # 检测已知恶意模式
        for pattern_name, pattern_config in self.known_patterns.items():
            api_patterns = pattern_config.get("api_patterns", [])
            if any(pattern in method_frequency for pattern in api_patterns):
                analysis["suspicious_patterns"].append(
                    {
                        "type": pattern_name,
                        "matched_apis": [api for api in api_patterns if api in method_frequency],
                        "confidence": 0.8,
                    }
                )

        # 风险指标
        high_risk_calls = [
            call for call in api_calls if call.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]
        analysis["risk_indicators"] = [
            {
                "method": call.method_name,
                "risk_level": call.risk_level.value,
                "tags": list(call.tags),
            }
            for call in high_risk_calls[:10]  # 限制数量
        ]

        return analysis

    async def _analyze_network_patterns(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """分析网络行为模式"""
        network_events = collector.network_events

        if not network_events:
            return {"status": "no_data", "patterns": []}

        analysis = {
            "total_requests": len(network_events),
            "unique_domains": len(set(self._extract_domain(event.url) for event in network_events)),
            "domain_distribution": {},
            "method_distribution": {},
            "suspicious_patterns": [],
            "data_leakage_indicators": [],
        }

        # 域名分析
        domain_frequency = Counter(self._extract_domain(event.url) for event in network_events)
        analysis["domain_distribution"] = dict(domain_frequency.most_common(10))

        # HTTP方法分析
        method_frequency = Counter(event.method for event in network_events)
        analysis["method_distribution"] = dict(method_frequency)

        # 检测可疑域名
        suspicious_domains = []
        for domain, count in domain_frequency.items():
            if self._is_suspicious_domain(domain):
                suspicious_domains.append({"domain": domain, "requests": count})

        if suspicious_domains:
            analysis["suspicious_patterns"].append(
                {"type": "suspicious_domains", "domains": suspicious_domains, "confidence": 0.8}
            )

        # 检测数据泄露
        large_uploads = [
            event
            for event in network_events
            if event.method.upper() in ["POST", "PUT"] and event.response_size > 1024 * 100  # 100KB
        ]

        if large_uploads:
            analysis["data_leakage_indicators"] = [
                {
                    "url": event.url,
                    "method": event.method,
                    "size": event.response_size,
                    "timestamp": event.timestamp.isoformat(),
                }
                for event in large_uploads[:5]
            ]

        # 检测未加密传输
        unencrypted_requests = [
            event for event in network_events if event.url.startswith("http://")
        ]
        if unencrypted_requests:
            analysis["suspicious_patterns"].append(
                {
                    "type": "unencrypted_transmission",
                    "count": len(unencrypted_requests),
                    "confidence": 0.6,
                }
            )

        return analysis

    def _extract_domain(self, url: str) -> str:
        """提取域名"""
        try:
            from urllib.parse import urlparse

            return urlparse(url).netloc
        except Exception:
            return "unknown"

    def _is_suspicious_domain(self, domain: str) -> bool:
        """检查是否为可疑域名"""
        suspicious_indicators = [
            ".tk",
            ".ml",
            ".ga",
            ".cf",  # 免费域名
            "bit.ly",
            "tinyurl.com",  # 短链接
            "ngrok.io",
            "localtunnel.me",  # 隧道服务
            "pastebin.com",
            "raw.githubusercontent.com",  # 代码分享
        ]
        return any(indicator in domain.lower() for indicator in suspicious_indicators)

    async def _analyze_crypto_patterns(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """分析加密操作模式"""
        crypto_events = collector.crypto_events

        if not crypto_events:
            return {"status": "no_data", "patterns": []}

        analysis = {
            "total_operations": len(crypto_events),
            "algorithm_distribution": {},
            "operation_distribution": {},
            "suspicious_patterns": [],
            "security_issues": [],
        }

        # 算法分析
        algorithm_frequency = Counter(event.algorithm for event in crypto_events)
        analysis["algorithm_distribution"] = dict(algorithm_frequency)

        # 操作类型分析
        operation_frequency = Counter(event.operation for event in crypto_events)
        analysis["operation_distribution"] = dict(operation_frequency)

        # 检测弱加密算法
        weak_algorithms = ["MD5", "SHA1", "DES", "RC4"]
        used_weak_algorithms = [
            alg for alg in algorithm_frequency.keys() if alg.upper() in weak_algorithms
        ]

        if used_weak_algorithms:
            analysis["security_issues"].append(
                {"type": "weak_algorithms", "algorithms": used_weak_algorithms, "confidence": 0.9}
            )

        # 检测硬编码密钥
        hardcoded_keys = [
            event for event in crypto_events if event.key_info.get("is_hardcoded", False)
        ]
        if hardcoded_keys:
            analysis["security_issues"].append(
                {"type": "hardcoded_keys", "count": len(hardcoded_keys), "confidence": 0.8}
            )

        # 检测自定义加密
        custom_crypto = [
            event for event in crypto_events if event.algorithm.lower() in ["custom", "unknown", ""]
        ]
        if custom_crypto:
            analysis["suspicious_patterns"].append(
                {"type": "custom_cryptography", "count": len(custom_crypto), "confidence": 0.7}
            )

        return analysis

    async def _analyze_file_patterns(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """分析文件操作模式"""
        file_events = collector.file_events

        if not file_events:
            return {"status": "no_data", "patterns": []}

        analysis = {
            "total_operations": len(file_events),
            "operation_distribution": {},
            "path_analysis": {},
            "suspicious_patterns": [],
            "security_violations": [],
        }

        # 操作类型分析
        operation_frequency = Counter(event.operation for event in file_events)
        analysis["operation_distribution"] = dict(operation_frequency)

        # 路径分析
        path_categories = defaultdict(int)
        for event in file_events:
            if "/data/data" in event.file_path:
                path_categories["app_data"] += 1
            elif "/system" in event.file_path:
                path_categories["system"] += 1
            elif "/sdcard" in event.file_path or "/storage" in event.file_path:
                path_categories["external_storage"] += 1
            else:
                path_categories["other"] += 1

        analysis["path_analysis"] = dict(path_categories)

        # 检测敏感位置访问
        sensitive_access = [event for event in file_events if event.is_sensitive_location]
        if sensitive_access:
            analysis["security_violations"].append(
                {
                    "type": "sensitive_location_access",
                    "count": len(sensitive_access),
                    "paths": list(set(event.file_path for event in sensitive_access[:5])),
                    "confidence": 0.8,
                }
            )

        # 检测权限变更
        permission_changes = [event for event in file_events if "chmod" in event.operation]
        if permission_changes:
            analysis["suspicious_patterns"].append(
                {
                    "type": "permission_modifications",
                    "count": len(permission_changes),
                    "confidence": 0.7,
                }
            )

        return analysis

    async def _analyze_memory_patterns(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """分析内存操作模式"""
        memory_events = collector.memory_events

        if not memory_events:
            return {"status": "no_data", "patterns": []}

        analysis = {
            "total_operations": len(memory_events),
            "operation_distribution": {},
            "memory_usage": {},
            "suspicious_patterns": [],
        }

        # 操作类型分析
        operation_frequency = Counter(event.operation for event in memory_events)
        analysis["operation_distribution"] = dict(operation_frequency)

        # 内存使用分析
        total_allocated = sum(
            event.size for event in memory_events if event.operation == "allocate"
        )
        total_freed = sum(event.size for event in memory_events if event.operation == "free")

        analysis["memory_usage"] = {
            "total_allocated": total_allocated,
            "total_freed": total_freed,
            "net_usage": total_allocated - total_freed,
        }

        # 检测可执行内存分配
        executable_allocations = [
            event
            for event in memory_events
            if event.operation == "allocate" and "x" in event.protection.lower()
        ]

        if executable_allocations:
            analysis["suspicious_patterns"].append(
                {
                    "type": "executable_memory_allocation",
                    "count": len(executable_allocations),
                    "confidence": 0.8,
                }
            )

        return analysis

    async def _analyze_temporal_patterns(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """分析时序模式"""
        events = collector.events

        if not events:
            return {"status": "no_data", "patterns": []}

        analysis = {
            "total_duration": 0,
            "event_rate": 0,
            "activity_distribution": {},
            "burst_patterns": [],
        }

        if len(events) >= 2:
            start_time = min(event.timestamp for event in events)
            end_time = max(event.timestamp for event in events)
            duration = (end_time - start_time).total_seconds()

            analysis["total_duration"] = duration
            analysis["event_rate"] = len(events) / max(duration, 1)

        # 活动分布分析
        time_buckets = defaultdict(int)
        for event in events:
            bucket = event.timestamp.strftime("%H")  # 按小时分组
            time_buckets[bucket] += 1

        analysis["activity_distribution"] = dict(time_buckets)

        # 检测突发活动
        if len(events) > 10:
            # 计算每分钟事件数
            minute_buckets = defaultdict(int)
            for event in events:
                bucket = event.timestamp.strftime("%Y-%m-%d %H:%M")
                minute_buckets[bucket] += 1

            event_counts = list(minute_buckets.values())
            if event_counts:
                mean_rate = statistics.mean(event_counts)
                threshold = mean_rate * 3  # 3倍平均值

                burst_minutes = [
                    minute for minute, count in minute_buckets.items() if count > threshold
                ]

                if burst_minutes:
                    analysis["burst_patterns"] = burst_minutes[:5]

        return analysis

    async def _detect_anomalies(self, collector: RealtimeDataCollector) -> Dict[str, Any]:
        """异常检测"""
        analysis = {
            "statistical_anomalies": [],
            "behavioral_anomalies": [],
            "pattern_anomalies": [],
        }

        # API调用频率异常
        api_frequencies = list(collector.api_frequency.values())
        if len(api_frequencies) > 1:
            mean_freq = statistics.mean(api_frequencies)
            std_freq = statistics.stdev(api_frequencies)
            threshold = mean_freq + (self.anomaly_threshold * std_freq)

            anomalous_apis = [
                api for api, freq in collector.api_frequency.items() if freq > threshold
            ]

            if anomalous_apis:
                analysis["statistical_anomalies"].append(
                    {
                        "type": "api_frequency_anomaly",
                        "apis": anomalous_apis,
                        "threshold": threshold,
                    }
                )

        # 网络请求大小异常
        network_sizes = [
            event.response_size for event in collector.network_events if event.response_size > 0
        ]
        if len(network_sizes) > 1:
            mean_size = statistics.mean(network_sizes)
            std_size = statistics.stdev(network_sizes)
            threshold = mean_size + (self.anomaly_threshold * std_size)

            large_requests = [
                event for event in collector.network_events if event.response_size > threshold
            ]

            if large_requests:
                analysis["behavioral_anomalies"].append(
                    {
                        "type": "large_network_transfer",
                        "count": len(large_requests),
                        "threshold_mb": threshold / (1024 * 1024),
                    }
                )

        return analysis

    async def _generate_behavioral_fingerprint(
        self, collector: RealtimeDataCollector, analysis_results: Dict[str, Any]
    ) -> BehaviorFingerprint:
        """生成行为指纹"""
        import hashlib

        fingerprint = BehaviorFingerprint(
            fingerprint_id=f"fp_{collector.session_id}_{int(datetime.now().timestamp())}",
            session_id=collector.session_id,
        )

        # API签名
        api_analysis = analysis_results.get("api_analysis", {})
        fingerprint.api_signature = {
            "total_calls": api_analysis.get("total_calls", 0),
            "unique_methods": api_analysis.get("unique_methods", 0),
            "top_methods": list(api_analysis.get("frequency_distribution", {}).keys())[:10],
        }

        # 网络签名
        network_analysis = analysis_results.get("network_analysis", {})
        fingerprint.network_signature = {
            "total_requests": network_analysis.get("total_requests", 0),
            "unique_domains": network_analysis.get("unique_domains", 0),
            "top_domains": list(network_analysis.get("domain_distribution", {}).keys())[:5],
        }

        # 文件签名
        file_analysis = analysis_results.get("file_analysis", {})
        fingerprint.file_signature = {
            "total_operations": file_analysis.get("total_operations", 0),
            "operation_types": list(file_analysis.get("operation_distribution", {}).keys()),
            "path_categories": file_analysis.get("path_analysis", {}),
        }

        # 加密签名
        crypto_analysis = analysis_results.get("crypto_analysis", {})
        fingerprint.crypto_signature = {
            "total_operations": crypto_analysis.get("total_operations", 0),
            "algorithms": list(crypto_analysis.get("algorithm_distribution", {}).keys()),
            "operations": list(crypto_analysis.get("operation_distribution", {}).keys()),
        }

        # 时序签名
        temporal_analysis = analysis_results.get("temporal_analysis", {})
        fingerprint.temporal_signature = {
            "event_rate": temporal_analysis.get("event_rate", 0),
            "activity_pattern": temporal_analysis.get("activity_distribution", {}),
            "burst_activity": len(temporal_analysis.get("burst_patterns", [])),
        }

        # 生成整体哈希
        signature_data = json.dumps(
            {
                "api": fingerprint.api_signature,
                "network": fingerprint.network_signature,
                "file": fingerprint.file_signature,
                "crypto": fingerprint.crypto_signature,
                "temporal": fingerprint.temporal_signature,
            },
            sort_keys=True,
        )

        fingerprint.overall_hash = hashlib.sha256(signature_data.encode()).hexdigest()[:16]

        return fingerprint

    async def _detect_behavior_patterns(
        self, analysis_results: Dict[str, Any]
    ) -> List[BehaviorPattern]:
        """检测行为模式"""
        detected_patterns = []

        # 遍历已知模式进行匹配
        for pattern_name, pattern_config in self.known_patterns.items():
            confidence = 0.0
            evidence = []

            # API模式匹配
            api_patterns = pattern_config.get("api_patterns", [])
            if api_patterns:
                api_analysis = analysis_results.get("api_analysis", {})
                freq_dist = api_analysis.get("frequency_distribution", {})
                matched_apis = [api for api in api_patterns if api in freq_dist]

                if matched_apis:
                    confidence += 0.3 * (len(matched_apis) / len(api_patterns))
                    evidence.append({"type": "api_match", "matched_patterns": matched_apis})

            # 网络模式匹配
            network_patterns = pattern_config.get("network_patterns", [])
            if network_patterns:
                network_analysis = analysis_results.get("network_analysis", {})
                suspicious_patterns = network_analysis.get("suspicious_patterns", [])

                for pattern in suspicious_patterns:
                    if pattern["type"] in network_patterns:
                        confidence += 0.2
                        evidence.append({"type": "network_match", "pattern": pattern})

            # 文件模式匹配
            file_patterns = pattern_config.get("file_patterns", [])
            if file_patterns:
                file_analysis = analysis_results.get("file_analysis", {})
                security_violations = file_analysis.get("security_violations", [])

                for violation in security_violations:
                    if any(fp in str(violation) for fp in file_patterns):
                        confidence += 0.2
                        evidence.append({"type": "file_match", "violation": violation})

            # 加密模式匹配
            crypto_patterns = pattern_config.get("crypto_patterns", [])
            if crypto_patterns:
                crypto_analysis = analysis_results.get("crypto_analysis", {})
                security_issues = crypto_analysis.get("security_issues", [])

                for issue in security_issues:
                    if any(cp in str(issue) for cp in crypto_patterns):
                        confidence += 0.3
                        evidence.append({"type": "crypto_match", "issue": issue})

            # 如果置信度超过阈值，添加到检测结果
            if confidence >= self.confidence_threshold:
                pattern = BehaviorPattern(
                    pattern_id=f"pattern_{pattern_name}_{int(datetime.now().timestamp())}",
                    pattern_type=pattern_name,
                    category=pattern_config["category"],
                    description=pattern_config["description"],
                    confidence=min(confidence, 1.0),
                    evidence=evidence,
                    risk_score=pattern_config["risk_score"],
                )
                detected_patterns.append(pattern)

        return detected_patterns

    async def _calculate_risk_score(
        self, analysis_results: Dict[str, Any], detected_patterns: List[BehaviorPattern]
    ) -> Dict[str, Any]:
        """计算风险评分"""
        base_score = 0.0
        risk_factors = []

        # 基于检测到的模式计算风险
        pattern_risk = sum(pattern.risk_score * pattern.confidence for pattern in detected_patterns)
        base_score += pattern_risk

        # 基于异常检测结果
        anomaly_analysis = analysis_results.get("anomaly_analysis", {})
        anomaly_count = (
            len(anomaly_analysis.get("statistical_anomalies", []))
            + len(anomaly_analysis.get("behavioral_anomalies", []))
            + len(anomaly_analysis.get("pattern_anomalies", []))
        )
        anomaly_risk = min(anomaly_count * 0.1, 0.3)
        base_score += anomaly_risk

        # 基于高风险事件比例
        # 这里需要从collector获取风险分布，简化处理
        base_score += 0.1  # 占位符

        # 标准化评分到0-1范围
        overall_score = min(base_score, 1.0)

        # 风险分布（模拟）
        risk_distribution = {
            RiskLevel.LOW: 70,
            RiskLevel.MEDIUM: 20,
            RiskLevel.HIGH: 8,
            RiskLevel.CRITICAL: 2,
        }

        return {
            "overall_score": overall_score,
            "distribution": risk_distribution,
            "risk_factors": risk_factors,
        }

    async def _generate_recommendations(
        self, analysis_results: Dict[str, Any], detected_patterns: List[BehaviorPattern]
    ) -> List[str]:
        """生成安全建议"""
        recommendations = []

        # 基于检测到的模式生成建议
        for pattern in detected_patterns:
            if pattern.category == BehaviorCategory.ANTI_ANALYSIS:
                recommendations.append("应用使用了反分析技术，建议进一步检查其恶意行为意图")
            elif pattern.category == BehaviorCategory.DATA_EXFILTRATION:
                recommendations.append("检测到数据泄露风险，建议审查应用的数据传输行为")
            elif pattern.category == BehaviorCategory.PRIVILEGE_ESCALATION:
                recommendations.append("应用尝试权限提升，建议检查其权限使用合理性")

        # 基于分析结果生成建议
        crypto_analysis = analysis_results.get("crypto_analysis", {})
        if crypto_analysis.get("security_issues"):
            recommendations.append("发现加密安全问题，建议审查应用的加密实现")

        network_analysis = analysis_results.get("network_analysis", {})
        if network_analysis.get("data_leakage_indicators"):
            recommendations.append("发现大量数据传输，建议检查是否存在敏感数据泄露")

        # 通用建议
        if not recommendations:
            recommendations.append("继续监控应用行为，关注异常活动")

        return recommendations

    async def _extract_threat_indicators(
        self, analysis_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """提取威胁指标"""
        indicators = []

        # API威胁指标
        api_analysis = analysis_results.get("api_analysis", {})
        for indicator in api_analysis.get("risk_indicators", []):
            indicators.append(
                {
                    "type": "api_threat",
                    "method": indicator["method"],
                    "risk_level": indicator["risk_level"],
                    "tags": indicator["tags"],
                }
            )

        # 网络威胁指标
        network_analysis = analysis_results.get("network_analysis", {})
        for pattern in network_analysis.get("suspicious_patterns", []):
            if pattern["type"] == "suspicious_domains":
                for domain_info in pattern["domains"]:
                    indicators.append(
                        {
                            "type": "network_threat",
                            "domain": domain_info["domain"],
                            "request_count": domain_info["requests"],
                        }
                    )

        return indicators

    def get_analysis_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        if not self.analysis_history:
            return {"status": "no_analysis_performed"}

        latest_assessment = self.analysis_history[-1]

        return {
            "total_analyses": len(self.analysis_history),
            "latest_risk_score": latest_assessment.overall_risk_score,
            "detected_patterns": len(latest_assessment.detected_patterns),
            "threat_indicators": len(latest_assessment.threat_indicators),
            "pattern_categories": [
                pattern.category.value for pattern in latest_assessment.detected_patterns
            ],
            "recommendations": latest_assessment.recommendations[:3],  # 前3个建议
        }
