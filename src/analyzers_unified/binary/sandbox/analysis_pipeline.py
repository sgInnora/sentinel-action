"""
Unified Analysis Pipeline - 统一分析管道
=====================================

此模块提供端到端的统一分析能力：
1. 多沙箱协调
2. 结果聚合
3. 置信度融合
4. 统一报告生成
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


@dataclass
class AnalysisRequest:
    """分析请求"""

    file_path: str
    options: Dict[str, Any] = field(default_factory=dict)
    preferred_sandbox: Optional[str] = None  # cape, cuckoo, auto
    timeout: int = 300


@dataclass
class AnalysisResult:
    """分析结果"""

    sandbox: str
    verdict: str
    score: float
    malware_family: str
    signatures: List[Dict]
    iocs: List[Dict]
    mitre_techniques: List[str]
    evasion_indicators: List[Dict]
    raw_report: Dict
    duration: float


@dataclass
class AggregatedResult:
    """聚合结果"""

    verdict: str
    confidence: float
    score: float
    sources: List[str]
    consensus: Dict[str, Any]
    combined_iocs: List[Dict]
    combined_mitre: List[str]
    evasion_warnings: List[str]
    recommendations: List[str]


# ============================================================================
# 分析管道
# ============================================================================


class AnalysisPipeline:
    """
    统一分析管道

    协调多个沙箱、融合结果、生成统一报告。
    """

    def __init__(self) -> None:
        self.sandboxes = {}
        self.default_sandbox = "cape"

    def register_sandbox(self, name: str, adapter: Any) -> None:
        """注册沙箱适配器"""
        self.sandboxes[name] = adapter
        logger.info(f"Registered sandbox: {name}")

    def set_default(self, name: str) -> None:
        """设置默认沙箱"""
        if name in self.sandboxes:
            self.default_sandbox = name

    def analyze(
        self,
        request: AnalysisRequest,
    ) -> AnalysisResult:
        """执行分析"""
        # 选择沙箱
        sandbox = request.preferred_sandbox or self.default_sandbox
        if sandbox not in self.sandboxes:
            raise ValueError(f"Sandbox not available: {sandbox}")

        adapter = self.sandboxes[sandbox]

        # 执行分析
        if hasattr(adapter, "submit_sample"):
            task_id = adapter.submit_sample(request.file_path, request.options)
            result = adapter.get_result(task_id)
        else:
            raise NotImplementedError(f"Sandbox {sandbox} doesn't support analyze")

        return result

    def analyze_multi(
        self,
        request: AnalysisRequest,
        sandboxes: Optional[List[str]] = None,
    ) -> List[AnalysisResult]:
        """多沙箱分析"""
        if not sandboxes:
            sandboxes = list(self.sandboxes.keys())

        results = []
        for sandbox_name in sandboxes:
            if sandbox_name in self.sandboxes:
                try:
                    req = AnalysisRequest(
                        file_path=request.file_path,
                        options=request.options,
                        preferred_sandbox=sandbox_name,
                    )
                    result = self.analyze(req)
                    results.append(result)
                except Exception as e:
                    logger.error(f"Analysis failed for {sandbox_name}: {e}")

        return results


# ============================================================================
# 结果聚合器
# ============================================================================


class ResultAggregator:
    """结果聚合器"""

    # 判定权重
    VERDICT_WEIGHTS = {
        "malicious": 1.0,
        "suspicious": 0.6,
        "benign": 0.0,
        "unknown": 0.3,
    }

    def aggregate(self, results: List[AnalysisResult]) -> AggregatedResult:
        """聚合多个分析结果"""
        if not results:
            return AggregatedResult(
                verdict="unknown",
                confidence=0.0,
                score=0.0,
                sources=[],
                consensus={},
                combined_iocs=[],
                combined_mitre=[],
                evasion_warnings=[],
                recommendations=["No analysis results available"],
            )

        # 收集所有判定
        verdicts = [r.verdict for r in results]
        scores = [r.score for r in results]

        # 计算加权得分
        weighted_scores = [self.VERDICT_WEIGHTS.get(v, 0.3) * s for v, s in zip(verdicts, scores)]
        avg_score = sum(weighted_scores) / len(weighted_scores)

        # 确定最终判定
        verdict = self._determine_verdict(verdicts, avg_score)

        # 合并 IOC
        all_iocs = []
        seen_iocs = set()
        for r in results:
            for ioc in r.iocs:
                key = f"{ioc.get('type')}:{ioc.get('value')}"
                if key not in seen_iocs:
                    seen_iocs.add(key)
                    all_iocs.append(ioc)

        # 合并 MITRE
        all_mitre = set()
        for r in results:
            all_mitre.update(r.mitre_techniques)

        # 收集逃逸警告
        evasion_warnings = []
        for r in results:
            if r.evasion_indicators:
                evasion_warnings.extend(
                    [
                        f"[{r.sandbox}] {e.get('description', 'Unknown evasion')}"
                        for e in r.evasion_indicators
                    ]
                )

        # 生成建议
        recommendations = self._generate_recommendations(verdict, all_mitre, evasion_warnings)

        return AggregatedResult(
            verdict=verdict,
            confidence=len(results) / 3.0,  # 基于源数量
            score=avg_score,
            sources=[r.sandbox for r in results],
            consensus={
                "verdicts": verdicts,
                "scores": scores,
                "agreement": len(set(verdicts)) == 1,
            },
            combined_iocs=all_iocs,
            combined_mitre=list(all_mitre),
            evasion_warnings=evasion_warnings,
            recommendations=recommendations,
        )

    def _determine_verdict(self, verdicts: List[str], score: float) -> str:
        """确定最终判定"""
        # 如果所有结果一致
        if len(set(verdicts)) == 1:
            return verdicts[0]

        # 多数投票
        from collections import Counter

        counts = Counter(verdicts)
        most_common = counts.most_common(1)[0]

        if most_common[1] >= 2:
            return most_common[0]

        # 基于得分
        if score >= 0.7:
            return "malicious"
        if score >= 0.4:
            return "suspicious"
        if score <= 0.2:
            return "benign"
        return "unknown"

    def _generate_recommendations(
        self,
        verdict: str,
        mitre_techniques: List[str],
        evasion_warnings: List[str],
    ) -> List[str]:
        """生成建议"""
        recs = []

        if verdict == "malicious":
            recs.append("⚠️ MALICIOUS: Isolate sample immediately")
            recs.append("Submit to threat intelligence for family identification")

        if evasion_warnings:
            recs.append("⚠️ Evasion detected: Consider running in dedicated hardware VM")

        if mitre_techniques:
            techniques = ", ".join(mitre_techniques[:5])
            recs.append(f"MITRE ATT&CK techniques: {techniques}")

        return recs


# ============================================================================
# 便捷函数
# ============================================================================


def create_pipeline() -> AnalysisPipeline:
    """创建分析管道"""
    return AnalysisPipeline()


def create_aggregator() -> ResultAggregator:
    """创建聚合器"""
    return ResultAggregator()
