"""静态+动态分析关联引擎

将静态分析发现与动态行为进行关联和映射。
支持以下关联类型：
- API调用关联（代码中调用的API vs 运行时实际调用）
- 加密操作关联（代码中的加密算法 vs 动态捕获的实际密钥/数据）
- 网络流量关联（代码中的URL vs 实际请求）
- 文件操作关联（代码中的文件路径 vs 实际操作）
- 权限使用关联（Manifest权限声明 vs 实际使用）

主要功能:
- 双向追踪（代码->行为 和 行为->代码）
- 关联置信度评分
- 行为证实和异常检测
- 风险链路分析

作者: Innora-Sentinel Team
版本: 1.0.0
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class CorrelationType(Enum):
    """关联类型"""

    API_CALL = "api_call"  # API调用
    CRYPTO_OPERATION = "crypto"  # 加密操作
    NETWORK_REQUEST = "network"  # 网络请求
    FILE_OPERATION = "file"  # 文件操作
    PERMISSION_USE = "permission"  # 权限使用
    REFLECTION = "reflection"  # 反射调用
    NATIVE_CALL = "native_call"  # 原生调用


class CorrelationConfidence(Enum):
    """关联置信度"""

    VERY_LOW = 0.1  # 非常低
    LOW = 0.3  # 低
    MEDIUM = 0.5  # 中
    HIGH = 0.75  # 高
    VERY_HIGH = 0.95  # 非常高


@dataclass
class StaticFinding:
    """静态分析发现"""

    finding_id: str
    finding_type: str  # API, Crypto, Network, File, Permission
    name: str  # API名称、函数名等
    location: str  # 代码位置 (e.g., "com.example.App.onCreate:123")
    signature: str  # 函数签名或特征
    metadata: Dict[str, Any] = field(default_factory=dict)
    severity: str = "medium"  # low, medium, high, critical
    evidence: Optional[str] = None


@dataclass
class DynamicFinding:
    """动态分析发现"""

    finding_id: str
    finding_type: str  # api_call, crypto, network, file, permission
    api_name: str  # 实际调用的API
    timestamp: datetime = field(default_factory=datetime.now)
    arguments: Dict[str, Any] = field(default_factory=dict)
    return_value: Optional[str] = None
    thread_id: Optional[int] = None
    stack_trace: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelationLink:
    """关联链接"""

    link_id: str
    static_finding_id: str
    dynamic_finding_id: str
    correlation_type: CorrelationType
    confidence: float  # 0.0-1.0
    static_finding: Optional[StaticFinding] = None
    dynamic_finding: Optional[DynamicFinding] = None
    description: str = ""
    verified: bool = False  # 是否已验证
    anomalies: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelationReport:
    """关联报告"""

    report_id: str
    total_static_findings: int
    total_dynamic_findings: int
    total_correlations: int
    correlation_links: List[CorrelationLink] = field(default_factory=list)
    verified_links: List[CorrelationLink] = field(default_factory=list)
    unmatched_static: List[StaticFinding] = field(default_factory=list)
    unmatched_dynamic: List[DynamicFinding] = field(default_factory=list)
    correlation_coverage: float = 0.0  # 0-100%, 被匹配的动态发现占比
    risk_chains: List[List[str]] = field(default_factory=list)  # 风险链路
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)


class StaticDynamicCorrelator:
    """静态+动态分析关联引擎

    通过多种匹配策略将静态分析结果与动态行为关联。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化关联引擎

        Args:
            config: 引擎配置
        """
        self.config = config or {}

        # 匹配规则：定义哪些静态发现应该关联到哪些动态发现
        self.matching_rules = self._load_matching_rules()

        logger.info("静态+动态关联引擎初始化完成")

    def _load_matching_rules(self) -> Dict[str, Dict[str, Any]]:
        """加载匹配规则"""
        return {
            "api_call": {
                "match_methods": ["exact_match", "signature_match"],
                "confidence_multipliers": {"exact_match": 0.95, "signature_match": 0.75},
            },
            "crypto": {
                "match_methods": ["algorithm_match", "algorithm_family_match"],
                "confidence_multipliers": {"algorithm_match": 0.95, "algorithm_family_match": 0.70},
            },
            "network": {
                "match_methods": ["url_match", "domain_match", "port_match"],
                "confidence_multipliers": {
                    "url_match": 0.95,
                    "domain_match": 0.85,
                    "port_match": 0.60,
                },
            },
            "file": {
                "match_methods": ["path_match", "directory_match"],
                "confidence_multipliers": {"path_match": 0.95, "directory_match": 0.70},
            },
            "permission": {
                "match_methods": ["exact_match", "permission_group_match"],
                "confidence_multipliers": {"exact_match": 0.95, "permission_group_match": 0.75},
            },
        }

    def correlate(
        self, static_findings: List[StaticFinding], dynamic_findings: List[DynamicFinding]
    ) -> CorrelationReport:
        """
        执行静态+动态关联分析

        Args:
            static_findings: 静态分析发现列表
            dynamic_findings: 动态分析发现列表

        Returns:
            CorrelationReport: 关联报告
        """
        import uuid

        report_id = str(uuid.uuid4())
        logger.info(
            "开始关联分析 (ID: %s) static_count=%s dynamic_count=%s",
            report_id,
            len(static_findings),
            len(dynamic_findings),
        )

        # 1. 执行多轮关联匹配
        correlation_links = []
        matched_dynamic_ids = set()

        # 第一轮：精确匹配
        for static_finding in static_findings:
            for dynamic_finding in dynamic_findings:
                link = self._try_match(static_finding, dynamic_finding)
                if link and link.confidence >= 0.75:
                    correlation_links.append(link)
                    matched_dynamic_ids.add(dynamic_finding.finding_id)
                    break

        # 第二轮：模糊匹配（仅对未匹配的动态发现）
        for static_finding in static_findings:
            for dynamic_finding in dynamic_findings:
                if dynamic_finding.finding_id in matched_dynamic_ids:
                    continue

                link = self._try_fuzzy_match(static_finding, dynamic_finding)
                if link and link.confidence >= 0.50:
                    correlation_links.append(link)
                    matched_dynamic_ids.add(dynamic_finding.finding_id)
                    break

        # 2. 检测异常和增强信息
        for link in correlation_links:
            link.anomalies = self._detect_anomalies(link)

        # 3. 识别未匹配的发现
        unmatched_static = [
            s
            for s in static_findings
            if not any(l.static_finding_id == s.finding_id for l in correlation_links)
        ]

        unmatched_dynamic = [d for d in dynamic_findings if d.finding_id not in matched_dynamic_ids]

        # 4. 计算覆盖率
        if dynamic_findings:
            coverage = len(matched_dynamic_ids) / len(dynamic_findings) * 100
        else:
            coverage = 0.0

        # 5. 构建风险链路
        risk_chains = self._build_risk_chains(correlation_links)

        report = CorrelationReport(
            report_id=report_id,
            total_static_findings=len(static_findings),
            total_dynamic_findings=len(dynamic_findings),
            total_correlations=len(correlation_links),
            correlation_links=correlation_links,
            verified_links=[l for l in correlation_links if l.verified],
            unmatched_static=unmatched_static,
            unmatched_dynamic=unmatched_dynamic,
            correlation_coverage=coverage,
            risk_chains=risk_chains,
            metadata={
                "static_count": len(static_findings),
                "dynamic_count": len(dynamic_findings),
                "matched_count": len(matched_dynamic_ids),
                "risk_chains_count": len(risk_chains),
            },
        )

        logger.info(
            "关联分析完成 correlations=%s coverage=%s risk_chains=%s",
            len(correlation_links),
            f"{coverage:.1f}%",
            len(risk_chains),
        )

        return report

    def _try_match(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding
    ) -> Optional[CorrelationLink]:
        """尝试匹配静态和动态发现（精确匹配）"""
        import uuid

        if static_finding.finding_type != dynamic_finding.finding_type:
            return None

        finding_type = static_finding.finding_type.lower()
        rules = self.matching_rules.get(finding_type, {})

        # 根据发现类型选择匹配策略
        if finding_type == "api_call":
            return self._match_api_call(static_finding, dynamic_finding, rules)
        if finding_type == "crypto":
            return self._match_crypto(static_finding, dynamic_finding, rules)
        if finding_type == "network":
            return self._match_network(static_finding, dynamic_finding, rules)
        if finding_type == "file":
            return self._match_file(static_finding, dynamic_finding, rules)
        if finding_type == "permission":
            return self._match_permission(static_finding, dynamic_finding, rules)

        return None

    def _try_fuzzy_match(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding
    ) -> Optional[CorrelationLink]:
        """尝试模糊匹配（降低置信度阈值）"""
        link = self._try_match(static_finding, dynamic_finding)
        if link:
            link.confidence *= 0.85  # 降低置信度
        return link

    def _match_api_call(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding, rules: Dict[str, Any]
    ) -> Optional[CorrelationLink]:
        """匹配API调用"""
        import uuid

        confidence = 0.0
        method = ""

        # 精确匹配
        if static_finding.name == dynamic_finding.api_name:
            confidence = 0.95
            method = "exact_match"
        # 签名匹配
        elif self._signature_matches(static_finding.signature, dynamic_finding.api_name):
            confidence = 0.75
            method = "signature_match"
        else:
            return None

        return CorrelationLink(
            link_id=str(uuid.uuid4()),
            static_finding_id=static_finding.finding_id,
            dynamic_finding_id=dynamic_finding.finding_id,
            correlation_type=CorrelationType.API_CALL,
            confidence=confidence,
            static_finding=static_finding,
            dynamic_finding=dynamic_finding,
            description=f"API调用匹配: {static_finding.name} -> {dynamic_finding.api_name}",
            verified=True if confidence >= 0.90 else False,
            metadata={"match_method": method},
        )

    def _match_crypto(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding, rules: Dict[str, Any]
    ) -> Optional[CorrelationLink]:
        """匹配加密操作"""
        import uuid

        confidence = 0.0
        method = ""

        # 提取算法信息
        static_algo = self._extract_crypto_algorithm(static_finding)
        dynamic_algo = self._extract_crypto_algorithm(dynamic_finding)

        if not static_algo or not dynamic_algo:
            return None

        # 精确算法匹配
        if static_algo == dynamic_algo:
            confidence = 0.95
            method = "algorithm_match"
        # 算法族匹配 (如 AES-* 匹配)
        elif self._same_crypto_family(static_algo, dynamic_algo):
            confidence = 0.70
            method = "algorithm_family_match"
        else:
            return None

        return CorrelationLink(
            link_id=str(uuid.uuid4()),
            static_finding_id=static_finding.finding_id,
            dynamic_finding_id=dynamic_finding.finding_id,
            correlation_type=CorrelationType.CRYPTO_OPERATION,
            confidence=confidence,
            static_finding=static_finding,
            dynamic_finding=dynamic_finding,
            description=f"加密操作匹配: {static_algo} (static) -> {dynamic_algo} (dynamic)",
            verified=True if confidence >= 0.90 else False,
            metadata={"match_method": method, "algorithm": dynamic_algo},
        )

    def _match_network(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding, rules: Dict[str, Any]
    ) -> Optional[CorrelationLink]:
        """匹配网络请求"""
        import uuid

        confidence = 0.0
        method = ""

        static_url = static_finding.name or static_finding.metadata.get("url", "")
        dynamic_url = dynamic_finding.arguments.get("url", "")

        if not static_url or not dynamic_url:
            return None

        # URL精确匹配
        if static_url == dynamic_url:
            confidence = 0.95
            method = "url_match"
        # 域名匹配
        elif self._domain_matches(static_url, dynamic_url):
            confidence = 0.85
            method = "domain_match"
        # 端口匹配
        elif self._port_matches(static_url, dynamic_url):
            confidence = 0.60
            method = "port_match"
        else:
            return None

        return CorrelationLink(
            link_id=str(uuid.uuid4()),
            static_finding_id=static_finding.finding_id,
            dynamic_finding_id=dynamic_finding.finding_id,
            correlation_type=CorrelationType.NETWORK_REQUEST,
            confidence=confidence,
            static_finding=static_finding,
            dynamic_finding=dynamic_finding,
            description=f"网络请求匹配: {static_url} -> {dynamic_url}",
            verified=True if confidence >= 0.85 else False,
            metadata={"match_method": method, "url": dynamic_url},
        )

    def _match_file(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding, rules: Dict[str, Any]
    ) -> Optional[CorrelationLink]:
        """匹配文件操作"""
        import uuid

        confidence = 0.0
        method = ""

        static_path = static_finding.name or static_finding.metadata.get("path", "")
        dynamic_path = dynamic_finding.arguments.get("path", "")

        if not static_path or not dynamic_path:
            return None

        # 路径精确匹配
        if static_path == dynamic_path:
            confidence = 0.95
            method = "path_match"
        # 目录匹配
        elif self._path_in_directory(static_path, dynamic_path):
            confidence = 0.70
            method = "directory_match"
        else:
            return None

        return CorrelationLink(
            link_id=str(uuid.uuid4()),
            static_finding_id=static_finding.finding_id,
            dynamic_finding_id=dynamic_finding.finding_id,
            correlation_type=CorrelationType.FILE_OPERATION,
            confidence=confidence,
            static_finding=static_finding,
            dynamic_finding=dynamic_finding,
            description=f"文件操作匹配: {static_path} -> {dynamic_path}",
            verified=True if confidence >= 0.90 else False,
            metadata={"match_method": method, "path": dynamic_path},
        )

    def _match_permission(
        self, static_finding: StaticFinding, dynamic_finding: DynamicFinding, rules: Dict[str, Any]
    ) -> Optional[CorrelationLink]:
        """匹配权限使用"""
        import uuid

        confidence = 0.0
        method = ""

        static_perm = static_finding.name
        dynamic_perm = dynamic_finding.arguments.get("permission", "")

        if not static_perm or not dynamic_perm:
            return None

        # 精确匹配
        if static_perm == dynamic_perm:
            confidence = 0.95
            method = "exact_match"
        # 权限组匹配
        elif self._same_permission_group(static_perm, dynamic_perm):
            confidence = 0.75
            method = "permission_group_match"
        else:
            return None

        return CorrelationLink(
            link_id=str(uuid.uuid4()),
            static_finding_id=static_finding.finding_id,
            dynamic_finding_id=dynamic_finding.finding_id,
            correlation_type=CorrelationType.PERMISSION_USE,
            confidence=confidence,
            static_finding=static_finding,
            dynamic_finding=dynamic_finding,
            description=f"权限使用匹配: {static_perm} (manifest) -> {dynamic_perm} (runtime)",
            verified=True if confidence >= 0.90 else False,
            metadata={"match_method": method, "permission": dynamic_perm},
        )

    def _signature_matches(self, static_sig: str, dynamic_name: str) -> bool:
        """检查签名是否匹配"""
        # 例如: "javax.crypto.Cipher.doFinal" 签名应该匹配 "javax.crypto.Cipher.doFinal"
        return static_sig in dynamic_name or dynamic_name in static_sig

    def _extract_crypto_algorithm(self, finding: Any) -> Optional[str]:
        """提取加密算法信息。

        Supports StaticFinding.name and DynamicFinding.api_name (and signature/evidence).
        Prefer explicit metadata.algorithm when present so family matches (AES vs AES-192)
        remain distinguishable from exact keyword matches.
        """
        meta = getattr(finding, "metadata", None) or {}
        if isinstance(meta, dict) and meta.get("algorithm"):
            return str(meta.get("algorithm")).upper()

        parts = [
            getattr(finding, "name", None),
            getattr(finding, "api_name", None),
            getattr(finding, "signature", None),
            getattr(finding, "evidence", None),
        ]
        blob = " ".join(str(p) for p in parts if p).lower()
        if not blob:
            return None
        # longer tokens first to avoid accidental short hits
        algo_keywords = ["aes", "des", "rsa", "hmac", "md5", "sha", "cipher", "ec"]
        for keyword in algo_keywords:
            if keyword in blob:
                return keyword.upper()
        return None

    def _same_crypto_family(self, algo1: str, algo2: str) -> bool:
        """检查是否来自同一加密族"""
        families = {
            "AES": ["AES-128", "AES-192", "AES-256", "AES"],
            "DES": ["DES", "3DES", "TRIPLE_DES"],
            "RSA": ["RSA", "RSA-2048", "RSA-4096"],
            "SHA": ["SHA", "SHA-1", "SHA-256", "SHA-512"],
            "MD": ["MD5", "HMAC-MD5"],
        }

        for family, algos in families.items():
            if algo1 in algos and algo2 in algos:
                return True

        return False

    def _domain_matches(self, url1: str, url2: str) -> bool:
        """检查域名是否匹配"""
        try:
            from urllib.parse import urlparse

            domain1 = urlparse(url1).netloc.lower()
            domain2 = urlparse(url2).netloc.lower()
            return domain1 == domain2
        except Exception:
            return False

    def _port_matches(self, url1: str, url2: str) -> bool:
        """检查端口是否匹配"""
        try:
            from urllib.parse import urlparse

            port1 = urlparse(url1).port or 443
            port2 = urlparse(url2).port or 443
            return port1 == port2
        except Exception:
            return False

    def _path_in_directory(self, static_path: str, dynamic_path: str) -> bool:
        """检查路径是否在目录中"""
        return dynamic_path.startswith(static_path) or static_path.startswith(dynamic_path)

    def _same_permission_group(self, perm1: str, perm2: str) -> bool:
        """检查权限是否来自同一组"""
        permission_groups = {
            "LOCATION": ["ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"],
            "CAMERA": ["CAMERA"],
            "MICROPHONE": ["RECORD_AUDIO"],
            "CONTACTS": ["READ_CONTACTS", "WRITE_CONTACTS"],
            "CALENDAR": ["READ_CALENDAR", "WRITE_CALENDAR"],
            "SMS": ["READ_SMS", "SEND_SMS", "RECEIVE_SMS"],
            "PHONE": ["CALL_PHONE", "READ_PHONE_STATE", "USE_PHONE"],
            "STORAGE": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"],
        }

        for group, perms in permission_groups.items():
            if perm1 in perms and perm2 in perms:
                return True

        return False

    def _detect_anomalies(self, link: CorrelationLink) -> List[str]:
        """检测关联异常"""
        anomalies = []

        if not link.static_finding or not link.dynamic_finding:
            return anomalies

        static = link.static_finding
        dynamic = link.dynamic_finding

        # 检查置信度异常
        if link.confidence < 0.5:
            anomalies.append("低置信度匹配")

        # 检查时间异常（如果有）
        if hasattr(dynamic, "timestamp") and dynamic.timestamp:
            time_diff = (datetime.now() - dynamic.timestamp).total_seconds()
            if time_diff > 3600:  # 超过1小时
                anomalies.append("时间延迟异常")

        # 检查线程异常
        if hasattr(dynamic, "thread_id") and dynamic.thread_id:
            if dynamic.thread_id == 1:  # 主线程以外
                anomalies.append("非主线程执行")

        # 检查参数异常
        if link.correlation_type == CorrelationType.CRYPTO_OPERATION:
            if dynamic.arguments.get("key_length", 0) < 128:
                anomalies.append("弱密钥强度")

        return anomalies

    def _build_risk_chains(self, correlation_links: List[CorrelationLink]) -> List[List[str]]:
        """构建风险链路（调用链）"""
        chains = []

        # 简化实现：按时间顺序组织链接
        sorted_links = sorted(
            correlation_links,
            key=lambda l: (
                l.dynamic_finding.timestamp
                if l.dynamic_finding and hasattr(l.dynamic_finding, "timestamp")
                else datetime.now()
            ),
        )

        # 分组相关链接
        current_chain = []
        for link in sorted_links:
            if not current_chain:
                current_chain.append(link.link_id)
            else:
                # 简单策略：如果在短时间内发生，视为同一链路
                current_chain.append(link.link_id)

                # 达到链路长度限制，开始新链
                if len(current_chain) >= 5:
                    chains.append(current_chain)
                    current_chain = []

        if current_chain:
            chains.append(current_chain)

        return chains

    def get_correlation_stats(self, report: CorrelationReport) -> Dict[str, Any]:
        """获取关联统计信息"""
        return {
            "total_correlations": report.total_correlations,
            "verified_count": len(report.verified_links),
            "coverage": f"{report.correlation_coverage:.1f}%",
            "unmatched_static": len(report.unmatched_static),
            "unmatched_dynamic": len(report.unmatched_dynamic),
            "risk_chains": len(report.risk_chains),
            "average_confidence": (
                sum(l.confidence for l in report.correlation_links) / len(report.correlation_links)
                if report.correlation_links
                else 0
            ),
            "correlation_types": self._get_type_distribution(report.correlation_links),
            "timestamp": report.timestamp.isoformat(),
        }

    def _get_type_distribution(self, links: List[CorrelationLink]) -> Dict[str, int]:
        """获取关联类型分布"""
        distribution = {}
        for link in links:
            type_name = link.correlation_type.value
            distribution[type_name] = distribution.get(type_name, 0) + 1
        return distribution

    def export_to_json(self, report: CorrelationReport) -> Dict[str, Any]:
        """导出为JSON格式"""
        return {
            "report_id": report.report_id,
            "timestamp": report.timestamp.isoformat(),
            "summary": {
                "total_static": report.total_static_findings,
                "total_dynamic": report.total_dynamic_findings,
                "total_correlations": report.total_correlations,
                "coverage": report.correlation_coverage,
            },
            "correlations": [
                {
                    "link_id": link.link_id,
                    "type": link.correlation_type.value,
                    "confidence": link.confidence,
                    "verified": link.verified,
                    "description": link.description,
                    "anomalies": link.anomalies,
                }
                for link in report.correlation_links
            ],
            "unmatched": {
                "static_count": len(report.unmatched_static),
                "dynamic_count": len(report.unmatched_dynamic),
            },
            "risk_chains": report.risk_chains,
            "stats": self.get_correlation_stats(report),
        }
