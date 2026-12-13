"""
AccuracyBenchmark — Phase 28.1
精确度基准测试引擎: Ground Truth管理 + FPR/FNR量化 + 竞品对比

CIC共识(5-LLM Phase 28):
- 核心差距: 误报率未量化，无法与竞品对比
- 目标: 建立行业标准基准测试框架
- 扩展eval_benchmark.py: GroundTruth + AccuracyMetrics + 竞品对比
- KPI: >=450 labeled samples, Tier1 avg F1>=0.80
"""

from __future__ import annotations

import json
import logging
import math
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .eval_benchmark import BenchmarkCase, BenchmarkSuite, GroundTruthFinding, VulnLocation


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class SampleSource(StrEnum):
    """标注样本来源"""

    MANUAL = "manual"
    SAMATE = "samate"
    JULIET = "juliet"
    CVE_DB = "cve_db"
    SYNTHETIC = "synthetic"
    OWASP = "owasp"


class ComparisonVerdict(StrEnum):
    """竞品对比结论"""

    SENTINEL_BETTER = "sentinel_better"
    COMPETITOR_BETTER = "competitor_better"
    COMPARABLE = "comparable"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class ExpectedFinding:
    """单个预期发现"""

    cwe_id: str
    severity: str = "MEDIUM"
    location: VulnLocation = field(default_factory=VulnLocation)
    is_true_positive: bool = True
    confidence: float = 1.0
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cwe_id": self.cwe_id,
            "severity": self.severity,
            "location": self.location.to_dict(),
            "is_true_positive": self.is_true_positive,
            "confidence": self.confidence,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> ExpectedFinding:
        loc = VulnLocation(**d.get("location", {}))
        return cls(
            cwe_id=d["cwe_id"],
            severity=d.get("severity", "MEDIUM"),
            location=loc,
            is_true_positive=d.get("is_true_positive", True),
            confidence=d.get("confidence", 1.0),
            description=d.get("description", ""),
        )


@dataclass
class LabeledSample:
    """标注样本"""

    sample_id: str = ""
    sample_path: str = ""
    format: str = "apk"
    expected_findings: List[ExpectedFinding] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    source: SampleSource = SampleSource.MANUAL
    created_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.sample_id:
            self.sample_id = f"SAMPLE-{uuid.uuid4().hex[:8]}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def expected_cwes(self) -> Set[str]:
        return {f.cwe_id for f in self.expected_findings if f.is_true_positive}

    @property
    def clean_sample(self) -> bool:
        """是否为已知清洁样本(无漏洞)"""
        return all(not f.is_true_positive for f in self.expected_findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "sample_path": self.sample_path,
            "format": self.format,
            "expected_findings": [f.to_dict() for f in self.expected_findings],
            "tags": self.tags,
            "source": self.source.value if isinstance(self.source, SampleSource) else self.source,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> LabeledSample:
        findings = [ExpectedFinding.from_dict(f) for f in d.get("expected_findings", [])]
        source = d.get("source", "manual")
        if isinstance(source, str):
            try:
                source = SampleSource(source)
            except ValueError:
                source = SampleSource.MANUAL
        return cls(
            sample_id=d.get("sample_id", ""),
            sample_path=d.get("sample_path", ""),
            format=d.get("format", "apk"),
            expected_findings=findings,
            tags=d.get("tags", []),
            source=source,
            created_at=d.get("created_at", ""),
            metadata=d.get("metadata", {}),
        )


@dataclass
class AccuracyMetrics:
    """精确度指标"""

    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0

    @property
    def total(self) -> int:
        return (
            self.true_positives + self.false_positives + self.false_negatives + self.true_negatives
        )

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1_score(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def fpr(self) -> float:
        """False Positive Rate = FP / (FP + TN)"""
        denom = self.false_positives + self.true_negatives
        return self.false_positives / denom if denom > 0 else 0.0

    @property
    def fnr(self) -> float:
        """False Negative Rate = FN / (FN + TP)"""
        denom = self.false_negatives + self.true_positives
        return self.false_negatives / denom if denom > 0 else 0.0

    @property
    def accuracy(self) -> float:
        if self.total == 0:
            return 0.0
        return (self.true_positives + self.true_negatives) / self.total

    @property
    def mcc(self) -> float:
        """Matthews Correlation Coefficient"""
        tp, fp, fn, tn = (
            self.true_positives,
            self.false_positives,
            self.false_negatives,
            self.true_negatives,
        )
        num = tp * tn - fp * fn
        denom_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
        if denom_sq == 0:
            return 0.0
        return num / math.sqrt(denom_sq)

    def merge(self, other: AccuracyMetrics) -> AccuracyMetrics:
        """合并两个指标"""
        return AccuracyMetrics(
            true_positives=self.true_positives + other.true_positives,
            false_positives=self.false_positives + other.false_positives,
            false_negatives=self.false_negatives + other.false_negatives,
            true_negatives=self.true_negatives + other.true_negatives,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "fpr": round(self.fpr, 4),
            "fnr": round(self.fnr, 4),
            "accuracy": round(self.accuracy, 4),
            "mcc": round(self.mcc, 4),
        }


@dataclass
class ComparisonReport:
    """竞品对比报告"""

    sentinel_metrics: AccuracyMetrics = field(default_factory=AccuracyMetrics)
    competitor_name: str = ""
    competitor_metrics: AccuracyMetrics = field(default_factory=AccuracyMetrics)
    cwe_coverage_diff: Dict[str, Any] = field(default_factory=dict)
    severity_accuracy: Dict[str, Dict[str, float]] = field(default_factory=dict)
    verdict: ComparisonVerdict = ComparisonVerdict.COMPARABLE

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sentinel": self.sentinel_metrics.to_dict(),
            "competitor": {
                "name": self.competitor_name,
                **self.competitor_metrics.to_dict(),
            },
            "cwe_coverage_diff": self.cwe_coverage_diff,
            "severity_accuracy": self.severity_accuracy,
            "verdict": self.verdict.value,
        }


# ============================================================
# Ground Truth Dataset
# ============================================================


class GroundTruthDataset:
    """Ground Truth数据集管理"""

    def __init__(
        self,
        name: str = "default",
        version: str = "1.0",
    ):
        self.name = name
        self.version = version
        self.samples: List[LabeledSample] = []
        self._index: Dict[str, int] = {}  # sample_id -> list index

    def __len__(self) -> int:
        return len(self.samples)

    def add_sample(
        self,
        sample_path: str,
        cwe_ids: List[str],
        severity_map: Optional[Dict[str, str]] = None,
        format: str = "apk",
        source: SampleSource = SampleSource.MANUAL,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> LabeledSample:
        """添加标注样本"""
        severity_map = severity_map or {}
        findings = [
            ExpectedFinding(
                cwe_id=cwe_id,
                severity=severity_map.get(cwe_id, "MEDIUM"),
            )
            for cwe_id in cwe_ids
        ]
        sample = LabeledSample(
            sample_path=sample_path,
            format=format,
            expected_findings=findings,
            tags=tags or [],
            source=source,
            metadata=metadata or {},
        )
        self.samples.append(sample)
        self._index[sample.sample_id] = len(self.samples) - 1
        return sample

    def add_clean_sample(
        self,
        sample_path: str,
        format: str = "apk",
        source: SampleSource = SampleSource.MANUAL,
    ) -> LabeledSample:
        """添加已知清洁样本(无漏洞, 用于计算TN)"""
        sample = LabeledSample(
            sample_path=sample_path,
            format=format,
            expected_findings=[
                ExpectedFinding(
                    cwe_id="CLEAN",
                    is_true_positive=False,
                )
            ],
            tags=["clean"],
            source=source,
        )
        self.samples.append(sample)
        self._index[sample.sample_id] = len(self.samples) - 1
        return sample

    def get_sample(self, sample_id: str) -> Optional[LabeledSample]:
        """按ID获取样本"""
        idx = self._index.get(sample_id)
        if idx is not None and idx < len(self.samples):
            return self.samples[idx]
        return None

    def remove_sample(self, sample_id: str) -> bool:
        """移除样本"""
        idx = self._index.get(sample_id)
        if idx is not None:
            del self.samples[idx]
            self._rebuild_index()
            return True
        return False

    def stats(self) -> Dict[str, Any]:
        """数据集统计"""
        cwe_counts: Dict[str, int] = {}
        severity_counts: Dict[str, int] = {}
        format_counts: Dict[str, int] = {}
        source_counts: Dict[str, int] = {}
        clean_count = 0

        for sample in self.samples:
            fmt = sample.format
            format_counts[fmt] = format_counts.get(fmt, 0) + 1
            src = (
                sample.source.value
                if isinstance(sample.source, SampleSource)
                else str(sample.source)
            )
            source_counts[src] = source_counts.get(src, 0) + 1

            if sample.clean_sample:
                clean_count += 1
            for f in sample.expected_findings:
                if f.is_true_positive:
                    cwe_counts[f.cwe_id] = cwe_counts.get(f.cwe_id, 0) + 1
                    severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        return {
            "total_samples": len(self.samples),
            "clean_samples": clean_count,
            "vulnerable_samples": len(self.samples) - clean_count,
            "unique_cwes": len(cwe_counts),
            "cwe_distribution": dict(sorted(cwe_counts.items(), key=lambda x: -x[1])),
            "severity_distribution": severity_counts,
            "format_distribution": format_counts,
            "source_distribution": source_counts,
        }

    def filter(
        self,
        cwe_ids: Optional[List[str]] = None,
        severity: Optional[str] = None,
        format: Optional[str] = None,
        source: Optional[SampleSource] = None,
        tags: Optional[List[str]] = None,
    ) -> GroundTruthDataset:
        """过滤数据集"""
        filtered = GroundTruthDataset(
            name=f"{self.name}_filtered",
            version=self.version,
        )
        for sample in self.samples:
            if format and sample.format != format:
                continue
            if source and sample.source != source:
                continue
            if tags and not set(tags).issubset(set(sample.tags)):
                continue
            if cwe_ids:
                sample_cwes = sample.expected_cwes
                if not set(cwe_ids).intersection(sample_cwes):
                    continue
            if severity:
                has_severity = any(
                    f.severity == severity for f in sample.expected_findings if f.is_true_positive
                )
                if not has_severity:
                    continue
            filtered.samples.append(sample)
        filtered._rebuild_index()
        return filtered

    def export_json(self, path: str) -> str:
        """导出为JSON"""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "name": self.name,
            "version": self.version,
            "samples": [s.to_dict() for s in self.samples],
        }
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return str(p)

    @classmethod
    def load_json(cls, path: str) -> GroundTruthDataset:
        """从JSON加载"""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        ds = cls(
            name=data.get("name", "loaded"),
            version=data.get("version", "1.0"),
        )
        for sd in data.get("samples", []):
            sample = LabeledSample.from_dict(sd)
            ds.samples.append(sample)
        ds._rebuild_index()
        return ds

    def to_benchmark_suite(self) -> BenchmarkSuite:
        """转换为BenchmarkSuite(兼容eval_benchmark)"""
        cases = []
        for sample in self.samples:
            gts = [
                GroundTruthFinding(
                    cwe_id=f.cwe_id,
                    severity=f.severity,
                    location=f.location,
                    description=f.description,
                )
                for f in sample.expected_findings
                if f.is_true_positive
            ]
            cases.append(
                BenchmarkCase(
                    case_id=sample.sample_id,
                    sample_path=sample.sample_path,
                    format=sample.format,
                    ground_truth=gts,
                    tags=sample.tags,
                )
            )
        return BenchmarkSuite(
            name=self.name,
            version=self.version,
            cases=cases,
        )

    def _rebuild_index(self) -> None:
        self._index = {s.sample_id: i for i, s in enumerate(self.samples)}


# ============================================================
# AccuracyBenchmark Engine
# ============================================================


class AccuracyBenchmark:
    """
    精确度基准测试引擎

    评估安全分析工具的FPR/FNR,支持竞品对比。
    """

    def __init__(
        self,
        dataset: GroundTruthDataset,
        cwe_match_strict: bool = True,
    ):
        self.dataset = dataset
        self.cwe_match_strict = cwe_match_strict

    def evaluate_tool(
        self,
        tool_name: str,
        findings: List[Dict[str, Any]],
    ) -> AccuracyMetrics:
        """
        评估单个工具的准确度

        Args:
            tool_name: 工具名称
            findings: 工具产出的findings列表
                每个finding需有: cwe_id, severity, file_path(可选)

        Returns:
            AccuracyMetrics
        """
        tp, fp, fn, tn = 0, 0, 0, 0

        # 构建工具发现的CWE集合
        detected_cwes: Set[str] = {f.get("cwe_id", "") for f in findings if f.get("cwe_id")}

        for sample in self.dataset.samples:
            if sample.clean_sample:
                # 清洁样本: 任何检出都是FP
                sample_findings = self._match_findings_to_sample(findings, sample)
                if sample_findings:
                    fp += len(sample_findings)
                else:
                    tn += 1
            else:
                # 有漏洞的样本
                expected_cwes = sample.expected_cwes
                sample_findings = self._match_findings_to_sample(findings, sample)
                found_cwes = {f.get("cwe_id", "") for f in sample_findings}

                # TP: 预期的CWE被检出
                matched = expected_cwes & found_cwes
                tp += len(matched)

                # FN: 预期的CWE未检出
                missed = expected_cwes - found_cwes
                fn += len(missed)

                # FP: 检出了预期之外的CWE
                extra = found_cwes - expected_cwes
                fp += len(extra)

        metrics = AccuracyMetrics(
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            true_negatives=tn,
        )

        logger.info(
            "Tool %s: P=%.3f R=%.3f F1=%.3f FPR=%.3f",
            tool_name,
            metrics.precision,
            metrics.recall,
            metrics.f1_score,
            metrics.fpr,
        )
        return metrics

    def evaluate_all_tools(
        self,
        tool_results: Dict[str, List[Dict[str, Any]]],
    ) -> Dict[str, AccuracyMetrics]:
        """评估多个工具"""
        results: Dict[str, AccuracyMetrics] = {}
        for tool_name, findings in tool_results.items():
            results[tool_name] = self.evaluate_tool(tool_name, findings)
        return results

    def evaluate_by_cwe(
        self,
        findings: List[Dict[str, Any]],
    ) -> Dict[str, AccuracyMetrics]:
        """按CWE类别评估"""
        cwe_metrics: Dict[str, AccuracyMetrics] = {}

        # 收集所有预期CWE
        all_expected_cwes: Set[str] = set()
        for sample in self.dataset.samples:
            all_expected_cwes.update(sample.expected_cwes)

        for cwe_id in all_expected_cwes:
            tp, fp, fn = 0, 0, 0
            for sample in self.dataset.samples:
                if sample.clean_sample:
                    continue
                sample_findings = self._match_findings_to_sample(findings, sample)
                expected = cwe_id in sample.expected_cwes
                detected = any(f.get("cwe_id") == cwe_id for f in sample_findings)
                if expected and detected:
                    tp += 1
                elif expected and not detected:
                    fn += 1
                elif not expected and detected:
                    fp += 1

            cwe_metrics[cwe_id] = AccuracyMetrics(
                true_positives=tp,
                false_positives=fp,
                false_negatives=fn,
            )

        return cwe_metrics

    def compare_with_competitor(
        self,
        competitor_name: str,
        sentinel_findings: List[Dict[str, Any]],
        competitor_findings: List[Dict[str, Any]],
    ) -> ComparisonReport:
        """与竞品对比"""
        sentinel_metrics = self.evaluate_tool("sentinel", sentinel_findings)
        competitor_metrics = self.evaluate_tool(competitor_name, competitor_findings)

        # CWE覆盖差异
        sentinel_cwes = {f.get("cwe_id") for f in sentinel_findings if f.get("cwe_id")}
        competitor_cwes = {f.get("cwe_id") for f in competitor_findings if f.get("cwe_id")}
        cwe_diff = {
            "sentinel_only": sorted(sentinel_cwes - competitor_cwes),
            "competitor_only": sorted(competitor_cwes - sentinel_cwes),
            "both": sorted(sentinel_cwes & competitor_cwes),
        }

        # 判定
        f1_diff = sentinel_metrics.f1_score - competitor_metrics.f1_score
        if f1_diff > 0.05:
            verdict = ComparisonVerdict.SENTINEL_BETTER
        elif f1_diff < -0.05:
            verdict = ComparisonVerdict.COMPETITOR_BETTER
        else:
            verdict = ComparisonVerdict.COMPARABLE

        return ComparisonReport(
            sentinel_metrics=sentinel_metrics,
            competitor_name=competitor_name,
            competitor_metrics=competitor_metrics,
            cwe_coverage_diff=cwe_diff,
            verdict=verdict,
        )

    def identify_blind_spots(
        self,
        findings: List[Dict[str, Any]],
        fnr_threshold: float = 0.5,
    ) -> List[Dict[str, Any]]:
        """
        识别盲点: FNR高于阈值的CWE

        Returns:
            List of {cwe_id, fnr, expected_count, detected_count}
        """
        cwe_metrics = self.evaluate_by_cwe(findings)
        blind_spots = []
        for cwe_id, metrics in cwe_metrics.items():
            if metrics.fnr > fnr_threshold:
                blind_spots.append(
                    {
                        "cwe_id": cwe_id,
                        "fnr": round(metrics.fnr, 3),
                        "expected_count": (metrics.true_positives + metrics.false_negatives),
                        "detected_count": metrics.true_positives,
                        "f1_score": round(metrics.f1_score, 3),
                    }
                )
        return sorted(blind_spots, key=lambda x: -x["fnr"])

    def generate_report(
        self,
        tool_results: Dict[str, List[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        """生成综合报告"""
        metrics_by_tool = self.evaluate_all_tools(tool_results)
        rankings = sorted(
            metrics_by_tool.items(),
            key=lambda x: x[1].f1_score,
            reverse=True,
        )
        return {
            "dataset": {
                "name": self.dataset.name,
                "total_samples": len(self.dataset),
                "stats": self.dataset.stats(),
            },
            "rankings": [
                {
                    "rank": i + 1,
                    "tool": name,
                    **metrics.to_dict(),
                }
                for i, (name, metrics) in enumerate(rankings)
            ],
            "best_f1": rankings[0][1].f1_score if rankings else 0.0,
            "worst_fpr": max((m.fpr for m in metrics_by_tool.values()), default=0.0),
        }

    # ============================================================
    # 内部方法
    # ============================================================

    def _match_findings_to_sample(
        self,
        findings: List[Dict[str, Any]],
        sample: LabeledSample,
    ) -> List[Dict[str, Any]]:
        """匹配findings到特定样本"""
        matched = []
        for f in findings:
            # 按文件路径匹配
            f_path = f.get("file_path") or f.get("sample_path") or ""
            if f_path and sample.sample_path:
                # 完全匹配或包含匹配
                if (
                    f_path == sample.sample_path
                    or f_path.endswith(sample.sample_path)
                    or sample.sample_path.endswith(f_path)
                ):
                    matched.append(f)
            elif not f_path:
                # 无路径的finding: 通过sample_id匹配
                if f.get("sample_id") == sample.sample_id:
                    matched.append(f)
        return matched
