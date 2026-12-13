"""
分析结果融合引擎
===============

融合静态分析、动态分析、安全检查和高级分析的结果，提供统一的分析视图。

主要功能:
- 结果标准化: 将不同分析引擎的结果转换为统一格式
- 交叉验证: 通过多个分析结果交叉验证提高准确性
- 相关性分析: 识别不同分析结果之间的关联
- 优先级排序: 根据严重性和可信度对发现进行排序
- 去重和聚合: 合并相同或相似的发现
"""

import asyncio
import hashlib
import json
import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


logger = logging.getLogger(__name__)


class FindingType(Enum):
    """发现类型"""

    VULNERABILITY = "vulnerability"
    MALWARE = "malware"
    PRIVACY_LEAK = "privacy_leak"
    SECURITY_ISSUE = "security_issue"
    CODE_QUALITY = "code_quality"
    COMPLIANCE = "compliance"


from src.domain.types import Severity


@dataclass
class UnifiedFinding:
    """统一的发现格式"""

    id: str
    type: FindingType
    title: str
    description: str
    severity: Severity
    confidence: float  # 0-1之间的置信度
    source: List[str]  # 发现来源（哪些分析引擎）
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    location: Optional[str] = None
    cwe: Optional[str] = None
    cve: Optional[str] = None
    remediation: Optional[str] = None
    false_positive_probability: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "type": self.type.value,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "severity_name": self.severity.name,
            "confidence": self.confidence,
            "source": self.source,
            "evidence": self.evidence,
            "location": self.location,
            "cwe": self.cwe,
            "cve": self.cve,
            "remediation": self.remediation,
            "false_positive_probability": self.false_positive_probability,
        }


class AnalysisFusionEngine:
    """分析结果融合引擎"""

    def __init__(self) -> None:
        """初始化融合引擎"""
        # 相似度阈值
        self.similarity_threshold = 0.7

        # 权重配置
        self.source_weights = {
            "static_analysis": 0.9,
            "dynamic_analysis": 0.95,
            "security_checks": 0.85,
            "advanced_analysis": 0.8,
            "ai_analysis": 0.75,
        }

        # 严重性映射
        self.severity_mapping = {
            "info": Severity.INFO,
            "low": Severity.LOW,
            "medium": Severity.MEDIUM,
            "high": Severity.HIGH,
            "critical": Severity.CRITICAL,
        }

        # 发现缓存
        self.findings_cache = {}

    async def fuse(
        self,
        static_results: Dict[str, Any],
        dynamic_results: Dict[str, Any],
        security_results: Dict[str, Any],
        advanced_results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        融合所有分析结果

        Args:
            static_results: 静态分析结果
            dynamic_results: 动态分析结果
            security_results: 安全检查结果
            advanced_results: 高级分析结果

        Returns:
            融合后的分析结果
        """
        logger.info("Starting analysis fusion")

        try:
            # 1. 提取所有发现
            all_findings = await self._extract_all_findings(
                static_results, dynamic_results, security_results, advanced_results
            )

            # 2. 标准化发现格式
            standardized_findings = await self._standardize_findings(all_findings)

            # 3. 去重和聚合
            deduplicated_findings = await self._deduplicate_findings(standardized_findings)

            # 4. 交叉验证
            validated_findings = await self._cross_validate_findings(deduplicated_findings)

            # 5. 相关性分析
            correlation_results = await self._analyze_correlations(validated_findings)

            # 6. 优先级排序
            prioritized_findings = await self._prioritize_findings(validated_findings)

            # 7. 生成融合摘要
            fusion_summary = await self._generate_fusion_summary(
                prioritized_findings, correlation_results
            )

            # 8. 计算综合风险评分
            risk_assessment = await self._calculate_comprehensive_risk(
                prioritized_findings,
                static_results,
                dynamic_results,
                security_results,
                advanced_results,
            )

            return {
                "findings": [f.to_dict() for f in prioritized_findings],
                "summary": fusion_summary,
                "correlations": correlation_results,
                "risk_assessment": risk_assessment,
                "statistics": self._generate_statistics(prioritized_findings, all_findings),
            }

        except Exception as e:
            logger.error(f"Fusion process failed: {e}")
            raise

    async def _extract_all_findings(
        self,
        static_results: Dict[str, Any],
        dynamic_results: Dict[str, Any],
        security_results: Dict[str, Any],
        advanced_results: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """提取所有发现"""
        all_findings = []

        # 从静态分析提取
        static_findings = await self._extract_static_findings(static_results)
        all_findings.extend(static_findings)

        # 从动态分析提取
        dynamic_findings = await self._extract_dynamic_findings(dynamic_results)
        all_findings.extend(dynamic_findings)

        # 从安全检查提取
        security_findings = await self._extract_security_findings(security_results)
        all_findings.extend(security_findings)

        # 从高级分析提取
        advanced_findings = await self._extract_advanced_findings(advanced_results)
        all_findings.extend(advanced_findings)

        logger.info(f"Extracted total {len(all_findings)} findings")

        return all_findings

    async def _extract_static_findings(
        self, static_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """从静态分析提取发现"""
        findings = []

        # Manifest安全问题
        manifest_analysis = static_results.get("manifest_analysis", {})
        for issue in manifest_analysis.get("security_issues", []):
            findings.append(
                {
                    "source": "static_analysis_manifest",
                    "type": "security_issue",
                    "title": f"Manifest Security: {issue['type']}",
                    "description": issue.get("description", ""),
                    "severity": issue.get("severity", "medium"),
                    "location": "AndroidManifest.xml",
                }
            )

        # 证书问题
        cert_analysis = static_results.get("certificate_analysis", {})
        for issue in cert_analysis.get("security_issues", []):
            findings.append(
                {
                    "source": "static_analysis_certificate",
                    "type": "security_issue",
                    "title": f"Certificate Issue: {issue['type']}",
                    "description": issue.get("description", ""),
                    "severity": issue.get("severity", "high"),
                    "location": "APK Certificate",
                }
            )

        # 可疑API
        bytecode_analysis = static_results.get("bytecode_analysis", {})
        for api in bytecode_analysis.get("suspicious_apis", []):
            findings.append(
                {
                    "source": "static_analysis_bytecode",
                    "type": "security_issue",
                    "title": f"Suspicious API: {api['api']}",
                    "description": api.get("description", ""),
                    "severity": api.get("risk", "medium"),
                    "location": "Bytecode",
                }
            )

        return findings

    async def _extract_dynamic_findings(
        self, dynamic_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """从动态分析提取发现"""
        findings = []

        if "error" in dynamic_results:
            return findings

        # 运行时行为
        runtime_behavior = dynamic_results.get("runtime_behavior", {})

        # 网络行为
        for request in runtime_behavior.get("network_requests", []):
            if self._is_suspicious_network_request(request):
                findings.append(
                    {
                        "source": "dynamic_analysis_network",
                        "type": "privacy_leak",
                        "title": "Suspicious Network Request",
                        "description": f"Request to {request.get('url', 'unknown')}",
                        "severity": "high",
                        "evidence": [request],
                    }
                )

        # API调用
        for api_call in runtime_behavior.get("api_calls", []):
            if self._is_dangerous_api_call(api_call):
                findings.append(
                    {
                        "source": "dynamic_analysis_api",
                        "type": "security_issue",
                        "title": f"Dangerous API Call: {api_call.get('method', 'unknown')}",
                        "description": f"Called with arguments: {api_call.get('args', [])}",
                        "severity": "medium",
                        "evidence": [api_call],
                    }
                )

        return findings

    async def _extract_security_findings(
        self, security_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """从安全检查提取发现"""
        findings = []

        # 漏洞
        for vuln in security_results.get("vulnerabilities", []):
            findings.append(
                {
                    "source": "security_checks_vulnerability",
                    "type": "vulnerability",
                    "id": vuln.get("id", ""),
                    "title": vuln.get("title", ""),
                    "description": vuln.get("description", ""),
                    "severity": vuln.get("severity", "medium"),
                    "cwe": vuln.get("cwe", ""),
                    "location": vuln.get("location", ""),
                    "remediation": vuln.get("remediation", ""),
                }
            )

        # Root检测
        root_detection = security_results.get("root_detection", {})
        if root_detection.get("detected", False):
            findings.append(
                {
                    "source": "security_checks_root",
                    "type": "security_issue",
                    "title": "Root Detection Implemented",
                    "description": f"Found {len(root_detection.get('methods', []))} root detection methods",
                    "severity": "low",
                    "evidence": root_detection.get("methods", []),
                }
            )

        # 反调试
        anti_debugging = security_results.get("anti_debugging", {})
        if anti_debugging.get("detected", False):
            findings.append(
                {
                    "source": "security_checks_antidebug",
                    "type": "security_issue",
                    "title": "Anti-Debugging Protection",
                    "description": f"Protection strength: {anti_debugging.get('strength', 'unknown')}",
                    "severity": "medium",
                    "evidence": anti_debugging.get("techniques", []),
                }
            )

        # 恶意软件检查
        malware_check = security_results.get("malware_check", {})
        if malware_check.get("detected", False):
            findings.append(
                {
                    "source": "security_checks_malware",
                    "type": "malware",
                    "title": f"Potential Malware: {malware_check.get('type', 'unknown')}",
                    "description": f"Confidence: {malware_check.get('confidence', 0)}%",
                    "severity": "critical",
                    "evidence": malware_check.get("indicators", []),
                }
            )

        return findings

    async def _extract_advanced_findings(
        self, advanced_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """从高级分析提取发现"""
        findings = []

        # 数据流分析
        data_flow = advanced_results.get("data_flow", {})
        for leak in data_flow.get("data_leaks", []):
            findings.append(
                {
                    "source": "advanced_analysis_dataflow",
                    "type": "privacy_leak",
                    "title": "Data Leak Detected",
                    "description": leak.get("description", ""),
                    "severity": leak.get("severity", "high"),
                    "evidence": [leak],
                }
            )

        # 污点分析
        taint_analysis = advanced_results.get("taint_analysis", {})
        for privacy_leak in taint_analysis.get("privacy_leaks", []):
            findings.append(
                {
                    "source": "advanced_analysis_taint",
                    "type": "privacy_leak",
                    "title": privacy_leak.get("type", "privacy_leak"),
                    "description": privacy_leak.get("description", ""),
                    "severity": privacy_leak.get("severity", "critical"),
                    "evidence": [privacy_leak],
                }
            )

        for injection in taint_analysis.get("injection_risks", []):
            findings.append(
                {
                    "source": "advanced_analysis_taint",
                    "type": "vulnerability",
                    "title": injection.get("type", "injection"),
                    "description": injection.get("description", ""),
                    "severity": injection.get("severity", "high"),
                    "evidence": [injection],
                }
            )

        # 符号执行
        symbolic_execution = advanced_results.get("symbolic_execution", {})
        for vuln in symbolic_execution.get("vulnerabilities", []):
            findings.append(
                {
                    "source": "advanced_analysis_symbolic",
                    "type": "vulnerability",
                    "title": vuln.get("type", "vulnerability"),
                    "description": vuln.get("description", ""),
                    "severity": vuln.get("severity", "medium"),
                    "evidence": [vuln],
                }
            )

        return findings

    async def _standardize_findings(self, findings: List[Dict[str, Any]]) -> List[UnifiedFinding]:
        """标准化发现格式"""
        standardized = []

        for idx, finding in enumerate(findings):
            # 生成唯一ID
            content_hash = hashlib.md5(  # nosec B324
                f"{finding.get('title', '')}{finding.get('description', '')}".encode()
            ).hexdigest()[:8]
            finding_id = f"FIND-{idx:04d}-{content_hash}"

            # 转换类型
            finding_type = self._map_finding_type(finding.get("type", "unknown"))

            # 转换严重性
            severity = self._map_severity(finding.get("severity", "medium"))

            # 计算置信度
            confidence = self._calculate_confidence(finding)

            # 创建统一格式的发现
            unified_finding = UnifiedFinding(
                id=finding_id,
                type=finding_type,
                title=finding.get("title", "Unknown Finding"),
                description=finding.get("description", ""),
                severity=severity,
                confidence=confidence,
                source=[finding.get("source", "unknown")],
                evidence=finding.get("evidence", []),
                location=finding.get("location"),
                cwe=finding.get("cwe"),
                cve=finding.get("cve"),
                remediation=finding.get("remediation"),
            )

            standardized.append(unified_finding)

        return standardized

    async def _deduplicate_findings(self, findings: List[UnifiedFinding]) -> List[UnifiedFinding]:
        """去重和聚合相似发现"""
        if not findings:
            return []

        # 计算发现之间的相似度
        similarity_matrix = await self._calculate_similarity_matrix(findings)

        # 聚类相似发现
        clusters = await self._cluster_similar_findings(findings, similarity_matrix)

        # 合并每个聚类
        deduplicated = []
        for cluster in clusters:
            merged_finding = await self._merge_findings(cluster)
            deduplicated.append(merged_finding)

        logger.info(f"Deduplicated {len(findings)} findings to {len(deduplicated)}")

        return deduplicated

    async def _calculate_similarity_matrix(self, findings: List[UnifiedFinding]) -> np.ndarray:
        """计算发现之间的相似度矩阵"""
        # 创建文本表示
        texts = []
        for finding in findings:
            text = f"{finding.title} {finding.description} {finding.type.value} {finding.location or ''}"
            texts.append(text)

        # 使用TF-IDF计算相似度
        if len(texts) <= 1:
            return np.array([[1.0]])

        try:
            vectorizer = TfidfVectorizer()
            tfidf_matrix = vectorizer.fit_transform(texts)
            similarity_matrix = cosine_similarity(tfidf_matrix)
        except Exception:
            # 如果TF-IDF失败，使用简单的字符串相似度
            n = len(findings)
            similarity_matrix = np.zeros((n, n))
            for i in range(n):
                for j in range(n):
                    similarity_matrix[i][j] = self._simple_similarity(findings[i], findings[j])

        return similarity_matrix

    async def _cluster_similar_findings(
        self, findings: List[UnifiedFinding], similarity_matrix: np.ndarray
    ) -> List[List[UnifiedFinding]]:
        """聚类相似发现"""
        n = len(findings)
        visited = set()
        clusters = []

        for i in range(n):
            if i in visited:
                continue

            # 创建新聚类
            cluster = [findings[i]]
            visited.add(i)

            # 添加相似发现到聚类
            for j in range(i + 1, n):
                if j not in visited and similarity_matrix[i][j] >= self.similarity_threshold:
                    cluster.append(findings[j])
                    visited.add(j)

            clusters.append(cluster)

        return clusters

    async def _merge_findings(self, cluster: List[UnifiedFinding]) -> UnifiedFinding:
        """合并聚类中的发现"""
        if len(cluster) == 1:
            return cluster[0]

        # 选择最高严重性
        max_severity = max(cluster, key=lambda f: f.severity.numeric_weight).severity

        # 合并来源
        sources = []
        for finding in cluster:
            sources.extend(finding.source)
        sources = list(set(sources))

        # 计算平均置信度
        avg_confidence = sum(f.confidence for f in cluster) / len(cluster)

        # 合并证据
        all_evidence = []
        for finding in cluster:
            all_evidence.extend(finding.evidence)

        # 使用最详细的描述
        longest_desc = max(cluster, key=lambda f: len(f.description)).description

        # 创建合并后的发现
        merged = UnifiedFinding(
            id=cluster[0].id,  # 使用第一个ID
            type=cluster[0].type,
            title=cluster[0].title,
            description=longest_desc,
            severity=max_severity,
            confidence=avg_confidence,
            source=sources,
            evidence=all_evidence,
            location=cluster[0].location,
            cwe=cluster[0].cwe,
            cve=cluster[0].cve,
            remediation=cluster[0].remediation,
        )

        return merged

    async def _cross_validate_findings(
        self, findings: List[UnifiedFinding]
    ) -> List[UnifiedFinding]:
        """交叉验证发现"""
        validated = []

        for finding in findings:
            # 根据来源数量调整置信度
            source_count = len(set(finding.source))

            if source_count > 1:
                # 多个来源确认，提高置信度
                finding.confidence = min(finding.confidence * 1.2, 1.0)
                finding.false_positive_probability *= 0.5
            elif source_count == 1:
                # 检查来源可靠性
                source_reliability = self._get_source_reliability(finding.source[0])
                finding.confidence *= source_reliability

            # 验证是否与其他发现冲突
            conflicts = await self._check_conflicts(finding, findings)
            if conflicts:
                finding.confidence *= 0.8
                finding.false_positive_probability = min(
                    finding.false_positive_probability + 0.1, 0.9
                )

            validated.append(finding)

        return validated

    async def _analyze_correlations(self, findings: List[UnifiedFinding]) -> Dict[str, Any]:
        """分析发现之间的相关性"""
        correlations = {"attack_chains": [], "related_groups": [], "root_causes": []}

        # 识别攻击链
        attack_chains = await self._identify_attack_chains(findings)
        correlations["attack_chains"] = attack_chains

        # 识别相关发现组
        related_groups = await self._identify_related_groups(findings)
        correlations["related_groups"] = related_groups

        # 识别根本原因
        root_causes = await self._identify_root_causes(findings)
        correlations["root_causes"] = root_causes

        return correlations

    async def _identify_attack_chains(self, findings: List[UnifiedFinding]) -> List[Dict[str, Any]]:
        """识别潜在的攻击链"""
        attack_chains = []

        # 常见攻击模式
        attack_patterns = [
            {
                "name": "Data Exfiltration",
                "stages": ["user_input", "data_processing", "network_transmission"],
                "severity": "critical",
            },
            {
                "name": "Privilege Escalation",
                "stages": ["vulnerability_exploit", "permission_bypass", "root_access"],
                "severity": "critical",
            },
            {
                "name": "Code Injection",
                "stages": ["input_validation_bypass", "code_execution", "persistence"],
                "severity": "high",
            },
        ]

        # 匹配发现到攻击模式
        for pattern in attack_patterns:
            chain_findings = []

            for stage in pattern["stages"]:
                stage_findings = [f for f in findings if self._matches_attack_stage(f, stage)]
                if stage_findings:
                    chain_findings.append(
                        {"stage": stage, "findings": [f.id for f in stage_findings]}
                    )

            if len(chain_findings) >= 2:  # 至少匹配两个阶段
                attack_chains.append(
                    {
                        "name": pattern["name"],
                        "severity": pattern["severity"],
                        "stages": chain_findings,
                        "confidence": len(chain_findings) / len(pattern["stages"]),
                    }
                )

        return attack_chains

    async def _identify_related_groups(
        self, findings: List[UnifiedFinding]
    ) -> List[Dict[str, Any]]:
        """识别相关发现组"""
        groups = []

        # 按类型分组
        type_groups = defaultdict(list)
        for finding in findings:
            type_groups[finding.type].append(finding)

        # 按位置分组
        location_groups = defaultdict(list)
        for finding in findings:
            if finding.location:
                location_groups[finding.location].append(finding)

        # 创建相关组
        for group_type, group_findings in type_groups.items():
            if len(group_findings) > 1:
                groups.append(
                    {
                        "type": "by_type",
                        "name": f"{group_type.value} Issues",
                        "findings": [f.id for f in group_findings],
                        "common_severity": Counter(
                            f.severity.name for f in group_findings
                        ).most_common(1)[0][0],
                    }
                )

        for location, location_findings in location_groups.items():
            if len(location_findings) > 1:
                groups.append(
                    {
                        "type": "by_location",
                        "name": f"Issues in {location}",
                        "findings": [f.id for f in location_findings],
                        "location": location,
                    }
                )

        return groups

    async def _identify_root_causes(self, findings: List[UnifiedFinding]) -> List[Dict[str, Any]]:
        """识别根本原因"""
        root_causes = []

        # 常见根本原因模式
        root_cause_patterns = {
            "insecure_coding": ["injection", "validation", "sanitization"],
            "weak_authentication": ["auth", "session", "credential"],
            "insufficient_encryption": ["crypto", "encrypt", "plaintext"],
            "excessive_permissions": ["permission", "privilege", "access"],
            "missing_security_controls": ["debug", "backup", "export"],
        }

        # 匹配根本原因
        for cause, keywords in root_cause_patterns.items():
            related_findings = []

            for finding in findings:
                finding_text = f"{finding.title} {finding.description}".lower()
                if any(keyword in finding_text for keyword in keywords):
                    related_findings.append(finding)

            if related_findings:
                root_causes.append(
                    {
                        "cause": cause,
                        "findings": [f.id for f in related_findings],
                        "severity": max(f.severity.numeric_weight for f in related_findings),
                        "affected_count": len(related_findings),
                    }
                )

        # 按影响排序
        root_causes.sort(key=lambda x: (x["severity"], x["affected_count"]), reverse=True)

        return root_causes

    async def _prioritize_findings(self, findings: List[UnifiedFinding]) -> List[UnifiedFinding]:
        """对发现进行优先级排序"""
        # 计算每个发现的优先级分数
        for finding in findings:
            finding.priority_score = self._calculate_priority_score(finding)

        # 按优先级排序
        prioritized = sorted(
            findings,
            key=lambda f: (f.severity.numeric_weight, f.confidence, -f.false_positive_probability),
            reverse=True,
        )

        return prioritized

    async def _generate_fusion_summary(
        self, findings: List[UnifiedFinding], correlations: Dict[str, Any]
    ) -> Dict[str, Any]:
        """生成融合摘要"""
        summary = {
            "total_findings": len(findings),
            "critical_findings": len([f for f in findings if f.severity == Severity.CRITICAL]),
            "high_findings": len([f for f in findings if f.severity == Severity.HIGH]),
            "confirmed_findings": len([f for f in findings if f.confidence >= 0.8]),
            "multi_source_findings": len([f for f in findings if len(f.source) > 1]),
            "attack_chains_detected": len(correlations.get("attack_chains", [])),
            "top_risks": self._identify_top_risks(findings),
            "recommendations": self._generate_recommendations(findings, correlations),
        }

        return summary

    async def _calculate_comprehensive_risk(
        self,
        findings: List[UnifiedFinding],
        static_results: Dict[str, Any],
        dynamic_results: Dict[str, Any],
        security_results: Dict[str, Any],
        advanced_results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """计算综合风险评分"""
        # 基础风险分数
        base_risk = 0

        # 根据发现计算风险
        for finding in findings:
            risk_contribution = finding.severity.numeric_weight * finding.confidence * 5
            base_risk += risk_contribution

        # 考虑其他因素
        risk_factors = {
            "static_risk": static_results.get("risk_score", 0),
            "dynamic_risk": dynamic_results.get("summary", {}).get("risk_score", 0),
            "security_risk": security_results.get("overall_risk", 0),
            "advanced_risk": self._calculate_advanced_risk(advanced_results),
        }

        # 加权平均
        weighted_risk = (
            base_risk * 0.4
            + risk_factors["static_risk"] * 0.2
            + risk_factors["dynamic_risk"] * 0.2
            + risk_factors["security_risk"] * 0.15
            + risk_factors["advanced_risk"] * 0.05
        )

        # 归一化到0-100
        normalized_risk = min(weighted_risk, 100)

        return {
            "overall_risk_score": round(normalized_risk, 2),
            "risk_level": self._get_risk_level(normalized_risk),
            "risk_factors": risk_factors,
            "confidence": self._calculate_risk_confidence(findings),
            "trend": "increasing" if normalized_risk > 50 else "stable",
        }

    def _generate_statistics(
        self, prioritized_findings: List[UnifiedFinding], all_findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """生成统计信息"""
        return {
            "total_raw_findings": len(all_findings),
            "deduplicated_findings": len(prioritized_findings),
            "deduplication_rate": (
                (1 - len(prioritized_findings) / len(all_findings)) * 100 if all_findings else 0
            ),
            "finding_types": Counter(f.type.value for f in prioritized_findings),
            "severity_distribution": Counter(f.severity.name for f in prioritized_findings),
            "source_distribution": Counter(
                source for f in prioritized_findings for source in f.source
            ),
            "average_confidence": (
                sum(f.confidence for f in prioritized_findings) / len(prioritized_findings)
                if prioritized_findings
                else 0
            ),
        }

    def _map_finding_type(self, type_str: str) -> FindingType:
        """映射发现类型"""
        type_mapping = {
            "vulnerability": FindingType.VULNERABILITY,
            "malware": FindingType.MALWARE,
            "privacy_leak": FindingType.PRIVACY_LEAK,
            "security_issue": FindingType.SECURITY_ISSUE,
            "code_quality": FindingType.CODE_QUALITY,
            "compliance": FindingType.COMPLIANCE,
        }

        return type_mapping.get(type_str, FindingType.SECURITY_ISSUE)

    def _map_severity(self, severity_str: str) -> Severity:
        """映射严重性"""
        return self.severity_mapping.get(severity_str.lower(), Severity.MEDIUM)

    def _calculate_confidence(self, finding: Dict[str, Any]) -> float:
        """计算发现的置信度"""
        base_confidence = 0.7

        # 根据来源调整
        source = finding.get("source", "unknown")
        if source in self.source_weights:
            base_confidence = self.source_weights[source]

        # 根据证据调整
        evidence_count = len(finding.get("evidence", []))
        if evidence_count > 0:
            base_confidence = min(base_confidence + evidence_count * 0.05, 0.95)

        return base_confidence

    def _simple_similarity(self, finding1: UnifiedFinding, finding2: UnifiedFinding) -> float:
        """计算两个发现的简单相似度"""
        # 类型相同
        if finding1.type != finding2.type:
            return 0.0

        # 标题相似度
        title_similarity = self._string_similarity(finding1.title, finding2.title)

        # 位置相同
        location_bonus = 0.2 if finding1.location == finding2.location else 0.0

        # 严重性相近
        severity_diff = abs(finding1.severity.numeric_weight - finding2.severity.numeric_weight)
        severity_similarity = 1.0 - (severity_diff / 20.0)

        # 综合相似度
        similarity = title_similarity * 0.6 + severity_similarity * 0.2 + location_bonus * 0.2

        return similarity

    def _string_similarity(self, str1: str, str2: str) -> float:
        """计算字符串相似度"""
        # 简单的Jaccard相似度
        set1 = set(str1.lower().split())
        set2 = set(str2.lower().split())

        if not set1 and not set2:
            return 1.0
        if not set1 or not set2:
            return 0.0

        intersection = set1 & set2
        union = set1 | set2

        return len(intersection) / len(union)

    def _get_source_reliability(self, source: str) -> float:
        """获取来源可靠性"""
        return self.source_weights.get(source.split("_")[0], 0.5)

    async def _check_conflicts(
        self, finding: UnifiedFinding, all_findings: List[UnifiedFinding]
    ) -> List[UnifiedFinding]:
        """检查与其他发现的冲突"""
        conflicts = []

        # 这里可以实现更复杂的冲突检测逻辑
        # 简单示例：检查相互矛盾的发现

        return conflicts

    def _matches_attack_stage(self, finding: UnifiedFinding, stage: str) -> bool:
        """检查发现是否匹配攻击阶段"""
        stage_keywords = {
            "user_input": ["input", "intent", "parameter"],
            "data_processing": ["process", "parse", "decode"],
            "network_transmission": ["network", "send", "upload"],
            "vulnerability_exploit": ["vulnerability", "exploit", "injection"],
            "permission_bypass": ["permission", "privilege", "bypass"],
            "root_access": ["root", "su", "admin"],
        }

        keywords = stage_keywords.get(stage, [])
        finding_text = f"{finding.title} {finding.description}".lower()

        return any(keyword in finding_text for keyword in keywords)

    def _calculate_priority_score(self, finding: UnifiedFinding) -> float:
        """计算优先级分数"""
        # 基础分数 = 严重性 * 置信度
        base_score = finding.severity.numeric_weight * finding.confidence

        # 来源数量加成
        source_bonus = min(len(finding.source) * 0.1, 0.3)

        # 误报惩罚
        false_positive_penalty = finding.false_positive_probability * 0.5

        return base_score + source_bonus - false_positive_penalty

    def _identify_top_risks(self, findings: List[UnifiedFinding]) -> List[Dict[str, Any]]:
        """识别主要风险"""
        top_risks = []

        # 获取最严重的发现
        critical_and_high = [
            f
            for f in findings
            if f.severity in [Severity.CRITICAL, Severity.HIGH] and f.confidence >= 0.7
        ]

        for finding in critical_and_high[:5]:  # 前5个
            top_risks.append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity.name,
                    "confidence": finding.confidence,
                    "impact": self._assess_impact(finding),
                }
            )

        return top_risks

    def _generate_recommendations(
        self, findings: List[UnifiedFinding], correlations: Dict[str, Any]
    ) -> List[str]:
        """生成修复建议"""
        recommendations = []

        # 基于发现类型的建议
        finding_types = Counter(f.type for f in findings)

        if finding_types[FindingType.VULNERABILITY] > 0:
            recommendations.append("立即修复所有已识别的安全漏洞")

        if finding_types[FindingType.PRIVACY_LEAK] > 0:
            recommendations.append("审查并加强数据隐私保护措施")

        if finding_types[FindingType.MALWARE] > 0:
            recommendations.append("进行深入的恶意代码清理和系统加固")

        # 基于攻击链的建议
        if correlations.get("attack_chains"):
            recommendations.append("实施纵深防御策略以阻断潜在攻击链")

        # 基于根本原因的建议
        root_causes = correlations.get("root_causes", [])
        if root_causes:
            top_cause = root_causes[0]["cause"]
            if top_cause == "insecure_coding":
                recommendations.append("加强安全编码培训和代码审查流程")
            elif top_cause == "weak_authentication":
                recommendations.append("升级认证机制，实施多因素认证")

        return recommendations

    def _calculate_advanced_risk(self, advanced_results: Dict[str, Any]) -> float:
        """计算高级分析的风险分数"""
        risk = 0

        # 数据流风险
        data_flow = advanced_results.get("data_flow", {})
        risk += len(data_flow.get("data_leaks", [])) * 10

        # 污点分析风险
        taint = advanced_results.get("taint_analysis", {})
        risk += len(taint.get("privacy_leaks", [])) * 15
        risk += len(taint.get("injection_risks", [])) * 12

        # 符号执行风险
        symbolic = advanced_results.get("symbolic_execution", {})
        risk += len(symbolic.get("vulnerabilities", [])) * 8

        return min(risk, 100)

    def _get_risk_level(self, risk_score: float) -> str:
        """获取风险级别"""
        if risk_score >= 80:
            return "Critical"
        if risk_score >= 60:
            return "High"
        if risk_score >= 40:
            return "Medium"
        if risk_score >= 20:
            return "Low"
        return "Safe"

    def _calculate_risk_confidence(self, findings: List[UnifiedFinding]) -> float:
        """计算风险评估的置信度"""
        if not findings:
            return 0.5

        # 基于发现的平均置信度
        avg_confidence = sum(f.confidence for f in findings) / len(findings)

        # 基于多源验证的发现比例
        multi_source_ratio = len([f for f in findings if len(f.source) > 1]) / len(findings)

        return avg_confidence * 0.7 + multi_source_ratio * 0.3

    def _assess_impact(self, finding: UnifiedFinding) -> str:
        """评估发现的影响"""
        if finding.type == FindingType.MALWARE:
            return "Complete system compromise possible"
        if finding.type == FindingType.PRIVACY_LEAK and finding.severity == Severity.CRITICAL:
            return "Sensitive user data exposure"
        if finding.type == FindingType.VULNERABILITY and finding.severity == Severity.CRITICAL:
            return "Remote code execution risk"
        if finding.severity == Severity.HIGH:
            return "Significant security impact"
        return "Moderate security impact"
