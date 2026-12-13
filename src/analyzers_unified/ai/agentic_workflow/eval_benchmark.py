"""
Eval Benchmark Engine — Phase 17 安全分析基准测试

3-LLM CIC共识 (kimi-k2-thinking + mistral-large-3:675b + Opus):
- "没有基准的Agent系统只能是玩具" — Oracle
- "先量化现状，再决定投资方向" — Architect
- "先证明能打" — Critic

核心功能:
1. BenchmarkCase — 标准化基准测试用例格式(样本+注入漏洞+ground truth)
2. EvalRunner — 驱动sentinel_analyze批量执行,超时控制
3. EvalScorer — TP/FP/FN模糊匹配(CWE+位置proximity+severity)
4. EvalReporter — 多维度报告(by CWE/severity/tool/chain)
5. RegressionDetector — CI回归检测(baseline对比)

指标体系:
- 基础: precision / recall / F1
- 进阶: chain_detection_rate / correlation_accuracy / verification_rate
- 对比: sentinel_score vs mobsf_score vs semgrep_score

用法:
    from src.analyzers_unified.ai.agentic_workflow.eval_benchmark import (
        BenchmarkSuite, EvalRunner, EvalScorer, EvalReporter,
    )

    suite = BenchmarkSuite.load("data/benchmark/")
    runner = EvalRunner(timeout_per_sample=300)
    results = await runner.run(suite)
    scores = EvalScorer.score(suite, results)
    EvalReporter.generate(scores, output="reports/benchmark.html")
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set, Tuple


logger = logging.getLogger(__name__)

# ============================================================================
# 1. Data Structures
# ============================================================================

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


@dataclass
class VulnLocation:
    """漏洞位置标记"""

    file_path: str = ""
    start_line: int = 0
    end_line: int = 0
    function_name: str = ""
    class_name: str = ""

    def proximity_match(self, other: VulnLocation, line_threshold: int = 10) -> bool:
        """位置邻近性匹配 — 同文件+行号在阈值内"""
        if not self.file_path or not other.file_path:
            return False
        # 归一化路径比较
        p1 = self.file_path.replace("\\", "/").rstrip("/")
        p2 = other.file_path.replace("\\", "/").rstrip("/")
        # 支持部分路径匹配(工具可能报相对路径)
        if not (p1.endswith(p2) or p2.endswith(p1) or p1 == p2):
            return False
        if self.start_line == 0 or other.start_line == 0:
            return True  # 没有行号时,文件匹配即可
        return abs(self.start_line - other.start_line) <= line_threshold

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "function_name": self.function_name,
            "class_name": self.class_name,
        }


@dataclass
class GroundTruthFinding:
    """单个ground truth漏洞"""

    cwe_id: str  # "CWE-89"
    severity: SeverityLevel = "MEDIUM"
    location: VulnLocation = field(default_factory=VulnLocation)
    description: str = ""
    chain_id: str = ""  # 攻击链分组ID, 空=孤立
    tool_hint: str = ""  # 期望哪些工具检出

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cwe_id": self.cwe_id,
            "severity": self.severity,
            "location": self.location.to_dict(),
            "description": self.description,
            "chain_id": self.chain_id,
        }


@dataclass
class BenchmarkCase:
    """单个基准测试用例"""

    case_id: str  # 唯一标识 "BENCH-001"
    sample_path: str  # 待分析样本路径
    format: str = "apk"  # apk/elf/pe/macho/source
    strategy: str = "FULL_PENTEST"  # 使用哪个分析策略
    ground_truth: List[GroundTruthFinding] = field(default_factory=list)
    attack_chains: List[List[str]] = field(default_factory=list)
    # e.g. [["CWE-798", "CWE-312", "CWE-319"]] = 一条攻击链
    tags: List[str] = field(default_factory=list)  # ["mobile", "crypto"]
    timeout: int = 300  # seconds
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def expected_cwes(self) -> Set[str]:
        return {gt.cwe_id for gt in self.ground_truth}

    @property
    def expected_severities(self) -> Dict[str, SeverityLevel]:
        return {gt.cwe_id: gt.severity for gt in self.ground_truth}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "sample_path": self.sample_path,
            "format": self.format,
            "strategy": self.strategy,
            "ground_truth": [gt.to_dict() for gt in self.ground_truth],
            "attack_chains": self.attack_chains,
            "tags": self.tags,
            "timeout": self.timeout,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> BenchmarkCase:
        gts = []
        for gt_d in d.get("ground_truth", []):
            loc = VulnLocation(**gt_d.get("location", {}))
            gts.append(
                GroundTruthFinding(
                    cwe_id=gt_d["cwe_id"],
                    severity=gt_d.get("severity", "MEDIUM"),
                    location=loc,
                    description=gt_d.get("description", ""),
                    chain_id=gt_d.get("chain_id", ""),
                )
            )
        return cls(
            case_id=d["case_id"],
            sample_path=d["sample_path"],
            format=d.get("format", "apk"),
            strategy=d.get("strategy", "FULL_PENTEST"),
            ground_truth=gts,
            attack_chains=d.get("attack_chains", []),
            tags=d.get("tags", []),
            timeout=d.get("timeout", 300),
            metadata=d.get("metadata", {}),
        )


@dataclass
class BenchmarkSuite:
    """基准测试套件"""

    name: str
    version: str = "1.0"
    cases: List[BenchmarkCase] = field(default_factory=list)
    description: str = ""

    @classmethod
    def load(cls, path: str) -> BenchmarkSuite:
        """从目录或JSON文件加载"""
        p = Path(path)
        if p.is_file() and p.suffix == ".json":
            return cls._load_json(p)
        if p.is_dir():
            return cls._load_dir(p)
        raise FileNotFoundError(f"Benchmark path not found: {path}")

    @classmethod
    def _load_json(cls, path: Path) -> BenchmarkSuite:
        data = json.loads(path.read_text(encoding="utf-8"))
        cases = [BenchmarkCase.from_dict(c) for c in data.get("cases", [])]
        return cls(
            name=data.get("name", path.stem),
            version=data.get("version", "1.0"),
            cases=cases,
            description=data.get("description", ""),
        )

    @classmethod
    def _load_dir(cls, dirpath: Path) -> BenchmarkSuite:
        cases = []
        for f in sorted(dirpath.glob("*.json")):
            if f.name.startswith("_"):
                continue
            data = json.loads(f.read_text(encoding="utf-8"))
            if "case_id" in data:
                cases.append(BenchmarkCase.from_dict(data))
            elif "cases" in data:
                cases.extend(BenchmarkCase.from_dict(c) for c in data["cases"])
        return cls(name=dirpath.name, cases=cases)

    def filter_by_tags(self, tags: Set[str]) -> BenchmarkSuite:
        filtered = [c for c in self.cases if tags & set(c.tags)]
        return BenchmarkSuite(
            name=f"{self.name}[{','.join(tags)}]",
            cases=filtered,
            version=self.version,
        )

    def ci_subset(self, max_cases: int = 20, seed: int = 42) -> BenchmarkSuite:
        """CI回归用子集 — 保证CWE多样性"""
        import random

        rng = random.Random(seed)
        # 按CWE分组,每组至少选1个
        cwe_groups: Dict[str, List[BenchmarkCase]] = {}
        for c in self.cases:
            for cwe in c.expected_cwes:
                cwe_groups.setdefault(cwe, []).append(c)

        selected: List[BenchmarkCase] = []
        selected_ids: Set[str] = set()
        # 每个CWE至少1个
        for cwe, group in sorted(cwe_groups.items()):
            if len(selected) >= max_cases:
                break
            pick = rng.choice(group)
            if pick.case_id not in selected_ids:
                selected.append(pick)
                selected_ids.add(pick.case_id)

        # 填充到max_cases
        remaining = [c for c in self.cases if c.case_id not in selected_ids]
        rng.shuffle(remaining)
        for c in remaining:
            if len(selected) >= max_cases:
                break
            selected.append(c)

        return BenchmarkSuite(
            name=f"{self.name}[ci-subset]",
            cases=selected,
            version=self.version,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "cases": [c.to_dict() for c in self.cases],
        }

    def save(self, path: str) -> None:
        Path(path).write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )


# ============================================================================
# 2. EvalRunner — 驱动分析引擎
# ============================================================================


@dataclass
class AnalysisResult:
    """单个样本的分析结果"""

    case_id: str
    findings: List[Dict[str, Any]] = field(default_factory=list)
    unified_findings: List[Dict[str, Any]] = field(default_factory=list)
    correlation: Dict[str, Any] = field(default_factory=dict)
    moat_verification: Dict[str, Any] = field(default_factory=dict)
    duration_s: float = 0.0
    peak_memory_mb: float = 0.0  # Critic P1: 性能基线
    tool_count: int = 0
    tools_used: List[str] = field(default_factory=list)
    timeout_triggered: bool = False  # Critic P1
    error: str = ""
    raw_result: Dict[str, Any] = field(default_factory=dict)


class EvalRunner:
    """驱动sentinel_analyze批量执行"""

    def __init__(
        self,
        timeout_per_sample: int = 300,
        max_concurrent: int = 2,
    ):
        self.timeout_per_sample = timeout_per_sample
        self.max_concurrent = max_concurrent

    async def run(self, suite: BenchmarkSuite) -> List[AnalysisResult]:
        """批量运行benchmark suite"""
        results = []
        sem = asyncio.Semaphore(self.max_concurrent)

        async def _run_one(case: BenchmarkCase) -> AnalysisResult:
            async with sem:
                return await self._analyze_case(case)

        tasks = [_run_one(c) for c in suite.cases]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        processed = []
        for i, r in enumerate(results):
            if isinstance(r, Exception):
                processed.append(
                    AnalysisResult(
                        case_id=suite.cases[i].case_id,
                        error=str(r),
                    )
                )
            else:
                processed.append(r)
        return processed

    async def _analyze_case(self, case: BenchmarkCase) -> AnalysisResult:
        """运行单个benchmark case"""
        t0 = time.monotonic()
        timeout = case.timeout or self.timeout_per_sample
        try:
            from .graph import sentinel_analyze

            raw = await asyncio.wait_for(
                sentinel_analyze(
                    apk_path=case.sample_path,
                    strategy=case.strategy,
                ),
                timeout=timeout,
            )
            duration = time.monotonic() - t0
            if not isinstance(raw, dict):
                raw = {"result": str(raw)}

            # 提取findings
            findings = raw.get("findings", [])
            unified = raw.get("unified_findings", [])
            if not unified:
                # 从messages提取
                unified = self._extract_unified_from_raw(raw)

            return AnalysisResult(
                case_id=case.case_id,
                findings=findings,
                unified_findings=unified,
                correlation=raw.get("correlation", {}),
                moat_verification=raw.get("moat_verification", {}),
                duration_s=duration,
                tool_count=raw.get("tool_count", 0),
                tools_used=raw.get("tools_used", []),
                raw_result=raw,
            )
        except TimeoutError:
            return AnalysisResult(
                case_id=case.case_id,
                duration_s=time.monotonic() - t0,
                timeout_triggered=True,
                error=f"Timeout after {timeout}s",
            )
        except Exception as e:
            return AnalysisResult(
                case_id=case.case_id,
                duration_s=time.monotonic() - t0,
                error=str(e),
            )

    @staticmethod
    def _extract_unified_from_raw(raw: Dict) -> List[Dict]:
        """从raw结果中提取unified findings"""
        unified = []
        # 从 FindingsStore 查询
        task_id = raw.get("task_id", "")
        if task_id:
            try:
                from .tool_output import FindingsStore

                stored = FindingsStore.get_unified_findings(task_id=task_id)
                unified = [f.to_dict() if hasattr(f, "to_dict") else f for f in stored]
            except Exception:
                pass
        return unified

    def run_sync(self, suite: BenchmarkSuite) -> List[AnalysisResult]:
        """同步版本(for CI/testing)"""
        return asyncio.run(self.run(suite))


# ============================================================================
# 3. EvalScorer — TP/FP/FN 模糊匹配
# ============================================================================

# CWE归一化: "CWE-89" == "CWE89" == "89"
_CWE_NUM_RE = re.compile(r"\d+")


def normalize_cwe(cwe: str) -> str:
    """归一化CWE编号 → 'CWE-89'"""
    if not cwe:
        return ""
    m = _CWE_NUM_RE.search(cwe)
    return f"CWE-{m.group()}" if m else cwe.upper()


# CWE层次兼容矩阵 (Critic P0: 允许祖先CWE匹配)
# 格式: child → {parent_set} — 子CWE匹配父CWE视为TP
CWE_HIERARCHY: Dict[str, Set[str]] = {
    # Injection family
    "CWE-89": {"CWE-943", "CWE-74"},  # SQL Injection → Query Injection → Injection
    "CWE-78": {"CWE-77", "CWE-74"},  # OS Command → Command Injection → Injection
    "CWE-79": {"CWE-74"},  # XSS → Injection
    "CWE-94": {"CWE-74"},  # Code Injection → Injection
    "CWE-77": {"CWE-74"},  # Command Injection → Injection
    # Crypto family
    "CWE-327": {"CWE-326", "CWE-310"},  # Broken Crypto → Inadequate Encryption → Crypto Issues
    "CWE-328": {"CWE-326", "CWE-310"},  # Weak Hash → Inadequate Encryption
    "CWE-295": {"CWE-310"},  # Improper Cert → Crypto Issues
    "CWE-312": {"CWE-311", "CWE-310"},  # Cleartext Storage → Missing Encryption
    "CWE-319": {"CWE-311", "CWE-310"},  # Cleartext Transmission → Missing Encryption
    # Auth family
    "CWE-287": {"CWE-284"},  # Improper Auth → Access Control
    "CWE-306": {"CWE-287"},  # Missing Auth → Improper Auth
    "CWE-862": {"CWE-284"},  # Missing Authorization → Access Control
    "CWE-863": {"CWE-284"},  # Incorrect Authorization → Access Control
    # Data exposure
    "CWE-200": {"CWE-668"},  # Info Exposure → Resource Exposure
    "CWE-532": {"CWE-200"},  # Log Info Leak → Info Exposure
    "CWE-798": {"CWE-259", "CWE-200"},  # Hardcoded Cred → Hardcoded Password
    # Android specific
    "CWE-926": {"CWE-284"},  # Exported Component → Access Control
    "CWE-925": {"CWE-284"},  # Improper Verification → Access Control
    "CWE-939": {"CWE-284"},  # Authorization Bypass → Access Control
    "CWE-749": {"CWE-668"},  # Exposed Dangerous Method → Resource Exposure
}


def cwe_compatible(detected: str, expected: str) -> bool:
    """CWE兼容性判定 — 精确匹配或层次匹配"""
    d = normalize_cwe(detected)
    e = normalize_cwe(expected)
    if d == e:
        return True
    # detected是expected的子CWE
    if e in CWE_HIERARCHY.get(d, set()):
        return True
    # expected是detected的子CWE
    if d in CWE_HIERARCHY.get(e, set()):
        return True
    return False


class MatchType(Enum):
    """匹配类型"""

    EXACT = "exact"  # CWE+位置+severity全匹配
    CWE_LOCATION = "cwe_location"  # CWE+位置匹配(severity不同)
    CWE_ONLY = "cwe_only"  # 仅CWE匹配(位置不同)
    NO_MATCH = "no_match"


@dataclass
class MatchResult:
    """单个finding的匹配结果"""

    detected_cwe: str
    ground_truth_cwe: str = ""
    match_type: MatchType = MatchType.NO_MATCH
    severity_match: bool = False
    location_match: bool = False
    confidence: float = 0.0


@dataclass
class CaseScore:
    """单个benchmark case的评分"""

    case_id: str
    true_positives: List[MatchResult] = field(default_factory=list)
    false_positives: List[MatchResult] = field(default_factory=list)
    false_negatives: List[str] = field(default_factory=list)  # 未检出的CWE
    chain_detected: bool = False
    chain_accuracy: float = 0.0
    moat_verified: int = 0
    moat_total: int = 0
    duration_s: float = 0.0
    tool_count: int = 0

    @property
    def tp(self) -> int:
        return len(self.true_positives)

    @property
    def fp(self) -> int:
        return len(self.false_positives)

    @property
    def fn(self) -> int:
        return len(self.false_negatives)

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d > 0 else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


class EvalScorer:
    """TP/FP/FN模糊匹配评分器"""

    def __init__(
        self,
        line_threshold: int = 10,
        allow_cwe_only: bool = True,
    ):
        self.line_threshold = line_threshold
        self.allow_cwe_only = allow_cwe_only

    def score(
        self,
        suite: BenchmarkSuite,
        results: List[AnalysisResult],
    ) -> List[CaseScore]:
        """对所有case打分"""
        result_map = {r.case_id: r for r in results}
        scores = []
        for case in suite.cases:
            ar = result_map.get(case.case_id)
            if not ar or ar.error:
                scores.append(
                    CaseScore(
                        case_id=case.case_id,
                        false_negatives=[gt.cwe_id for gt in case.ground_truth],
                    )
                )
                continue
            scores.append(self._score_case(case, ar))
        return scores

    def _score_case(self, case: BenchmarkCase, result: AnalysisResult) -> CaseScore:
        """单个case评分"""
        detected = self._extract_findings(result)
        gt_findings = list(case.ground_truth)
        gt_matched: Set[int] = set()
        det_matched: Set[int] = set()

        tps: List[MatchResult] = []
        fps: List[MatchResult] = []

        # Phase 1: 精确匹配(CWE+位置+severity)
        for di, det in enumerate(detected):
            for gi, gt in enumerate(gt_findings):
                if gi in gt_matched or di in det_matched:
                    continue
                mt = self._match(det, gt)
                if mt.match_type == MatchType.EXACT:
                    tps.append(mt)
                    gt_matched.add(gi)
                    det_matched.add(di)
                    break

        # Phase 2: CWE+位置匹配
        for di, det in enumerate(detected):
            if di in det_matched:
                continue
            for gi, gt in enumerate(gt_findings):
                if gi in gt_matched:
                    continue
                mt = self._match(det, gt)
                if mt.match_type == MatchType.CWE_LOCATION:
                    tps.append(mt)
                    gt_matched.add(gi)
                    det_matched.add(di)
                    break

        # Phase 3: 仅CWE匹配(如果启用)
        if self.allow_cwe_only:
            for di, det in enumerate(detected):
                if di in det_matched:
                    continue
                for gi, gt in enumerate(gt_findings):
                    if gi in gt_matched:
                        continue
                    mt = self._match(det, gt)
                    if mt.match_type == MatchType.CWE_ONLY:
                        tps.append(mt)
                        gt_matched.add(gi)
                        det_matched.add(di)
                        break

        # FP: 检出但不在ground truth中
        for di, det in enumerate(detected):
            if di not in det_matched:
                fps.append(
                    MatchResult(
                        detected_cwe=det.get("cwe", ""),
                        match_type=MatchType.NO_MATCH,
                    )
                )

        # FN: ground truth中未检出的
        fns = [gt_findings[gi].cwe_id for gi in range(len(gt_findings)) if gi not in gt_matched]

        # 攻击链评估
        chain_detected, chain_accuracy = self._eval_chains(case, result)

        # MOAT评估
        moat = result.moat_verification
        moat_verified = moat.get("confirmed", 0)
        moat_total = moat.get("total", 0)

        return CaseScore(
            case_id=case.case_id,
            true_positives=tps,
            false_positives=fps,
            false_negatives=fns,
            chain_detected=chain_detected,
            chain_accuracy=chain_accuracy,
            moat_verified=moat_verified,
            moat_total=moat_total,
            duration_s=result.duration_s,
            tool_count=result.tool_count,
        )

    def _match(self, detected: Dict, gt: GroundTruthFinding) -> MatchResult:
        """匹配单个detected finding与ground truth (CWE层次兼容)"""
        det_cwe = normalize_cwe(detected.get("cwe", "") or detected.get("cwe_id", ""))
        gt_cwe = normalize_cwe(gt.cwe_id)

        if not det_cwe or not cwe_compatible(det_cwe, gt_cwe):
            return MatchResult(detected_cwe=det_cwe, match_type=MatchType.NO_MATCH)

        # CWE匹配 → 检查位置
        det_loc = VulnLocation(
            file_path=detected.get("file_path", "")
            or detected.get("target_path", "")
            or (detected.get("target", {}) or {}).get("path", ""),
            start_line=int(detected.get("line_number", 0) or detected.get("start_line", 0) or 0),
        )
        loc_match = gt.location.proximity_match(det_loc, self.line_threshold)

        # 检查severity
        det_sev = (detected.get("severity", "") or "").upper()
        sev_match = det_sev == gt.severity

        if loc_match and sev_match:
            mt = MatchType.EXACT
        elif loc_match:
            mt = MatchType.CWE_LOCATION
        else:
            mt = MatchType.CWE_ONLY

        return MatchResult(
            detected_cwe=det_cwe,
            ground_truth_cwe=gt_cwe,
            match_type=mt,
            severity_match=sev_match,
            location_match=loc_match,
            confidence=detected.get("confidence", 0.0),
        )

    def _extract_findings(self, result: AnalysisResult) -> List[Dict]:
        """从分析结果中提取findings列表"""
        # 优先unified_findings
        if result.unified_findings:
            return result.unified_findings
        return result.findings

    def _eval_chains(self, case: BenchmarkCase, result: AnalysisResult) -> Tuple[bool, float]:
        """评估攻击链检出"""
        if not case.attack_chains:
            return False, 0.0

        corr = result.correlation
        if not corr:
            return False, 0.0

        detected_chains = corr.get("attack_chains", [])
        if not detected_chains:
            return False, 0.0

        # 检查每条期望链是否被检出
        total_chains = len(case.attack_chains)
        matched_chains = 0

        for expected_chain in case.attack_chains:
            expected_cwes = {normalize_cwe(c) for c in expected_chain}
            for det_chain in detected_chains:
                det_cwes = set()
                for src in det_chain.get("source_findings", []):
                    if isinstance(src, dict):
                        c = normalize_cwe(src.get("cwe_id", "") or src.get("cwe", ""))
                        if c:
                            det_cwes.add(c)
                # 期望链的CWE ⊆ 检出链的CWE
                if expected_cwes and expected_cwes <= det_cwes:
                    matched_chains += 1
                    break

        accuracy = matched_chains / total_chains if total_chains > 0 else 0.0
        return matched_chains > 0, accuracy


# ============================================================================
# 4. Aggregate Metrics
# ============================================================================


@dataclass
class AggregateMetrics:
    """汇总指标"""

    total_cases: int = 0
    total_tp: int = 0
    total_fp: int = 0
    total_fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    chain_detection_rate: float = 0.0
    correlation_accuracy: float = 0.0
    verification_rate: float = 0.0
    avg_duration_s: float = 0.0
    avg_tool_count: float = 0.0
    by_cwe: Dict[str, Dict[str, float]] = field(default_factory=dict)
    by_severity: Dict[str, Dict[str, float]] = field(default_factory=dict)
    error_cases: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "total_tp": self.total_tp,
            "total_fp": self.total_fp,
            "total_fn": self.total_fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "chain_detection_rate": round(self.chain_detection_rate, 4),
            "correlation_accuracy": round(self.correlation_accuracy, 4),
            "verification_rate": round(self.verification_rate, 4),
            "avg_duration_s": round(self.avg_duration_s, 1),
            "avg_tool_count": round(self.avg_tool_count, 1),
            "by_cwe": self.by_cwe,
            "by_severity": self.by_severity,
            "error_cases": self.error_cases,
        }

    @classmethod
    def from_scores(cls, scores: List[CaseScore]) -> AggregateMetrics:
        """从CaseScore列表计算汇总指标"""
        m = cls(total_cases=len(scores))

        total_tp = sum(s.tp for s in scores)
        total_fp = sum(s.fp for s in scores)
        total_fn = sum(s.fn for s in scores)

        m.total_tp = total_tp
        m.total_fp = total_fp
        m.total_fn = total_fn

        d_p = total_tp + total_fp
        m.precision = total_tp / d_p if d_p > 0 else 0.0
        d_r = total_tp + total_fn
        m.recall = total_tp / d_r if d_r > 0 else 0.0
        m.f1 = (
            2 * m.precision * m.recall / (m.precision + m.recall)
            if (m.precision + m.recall) > 0
            else 0.0
        )

        # 链检出率
        chain_cases = [s for s in scores if s.chain_detected is not None]
        chain_hits = sum(1 for s in chain_cases if s.chain_detected)
        m.chain_detection_rate = chain_hits / len(chain_cases) if chain_cases else 0.0

        # 关联准确率(平均)
        acc_vals = [s.chain_accuracy for s in scores if s.chain_accuracy > 0]
        m.correlation_accuracy = sum(acc_vals) / len(acc_vals) if acc_vals else 0.0

        # 验证率
        total_moat = sum(s.moat_total for s in scores)
        total_verified = sum(s.moat_verified for s in scores)
        m.verification_rate = total_verified / total_moat if total_moat > 0 else 0.0

        # 耗时
        durations = [s.duration_s for s in scores if s.duration_s > 0]
        m.avg_duration_s = sum(durations) / len(durations) if durations else 0.0

        tools = [s.tool_count for s in scores if s.tool_count > 0]
        m.avg_tool_count = sum(tools) / len(tools) if tools else 0.0

        m.error_cases = sum(
            1 for s in scores if s.fn == len(s.false_negatives) and s.tp == 0 and s.fp == 0
        )

        # By CWE
        cwe_tp: Dict[str, int] = {}
        cwe_fn: Dict[str, int] = {}
        for s in scores:
            for tp in s.true_positives:
                cwe = tp.ground_truth_cwe or tp.detected_cwe
                cwe_tp[cwe] = cwe_tp.get(cwe, 0) + 1
            for fn_cwe in s.false_negatives:
                c = normalize_cwe(fn_cwe)
                cwe_fn[c] = cwe_fn.get(c, 0) + 1

        all_cwes = set(cwe_tp.keys()) | set(cwe_fn.keys())
        for cwe in sorted(all_cwes):
            tp_c = cwe_tp.get(cwe, 0)
            fn_c = cwe_fn.get(cwe, 0)
            total = tp_c + fn_c
            m.by_cwe[cwe] = {
                "tp": tp_c,
                "fn": fn_c,
                "recall": round(tp_c / total, 4) if total > 0 else 0.0,
            }

        # By severity
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            sev_tp = sum(
                1
                for s in scores
                for tp in s.true_positives
                if tp.severity_match and tp.ground_truth_cwe
            )
            m.by_severity[sev] = {"tp": sev_tp}

        return m


# ============================================================================
# 5. EvalReporter — 报告生成
# ============================================================================


class EvalReporter:
    """多维度评估报告生成"""

    @staticmethod
    def generate(
        metrics: AggregateMetrics,
        case_scores: List[CaseScore],
        output: str = "benchmark_report.json",
    ) -> str:
        """生成JSON报告"""
        report = {
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "summary": metrics.to_dict(),
            "cases": [],
        }

        for s in case_scores:
            report["cases"].append(
                {
                    "case_id": s.case_id,
                    "tp": s.tp,
                    "fp": s.fp,
                    "fn": s.fn,
                    "precision": round(s.precision, 4),
                    "recall": round(s.recall, 4),
                    "f1": round(s.f1, 4),
                    "chain_detected": s.chain_detected,
                    "chain_accuracy": round(s.chain_accuracy, 4),
                    "moat_verified": s.moat_verified,
                    "moat_total": s.moat_total,
                    "duration_s": round(s.duration_s, 1),
                    "tool_count": s.tool_count,
                    "false_negatives": s.false_negatives,
                }
            )

        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        logger.info(f"Benchmark report → {path}")
        return str(path)

    @staticmethod
    def compare(
        sentinel_metrics: AggregateMetrics,
        competitor_metrics: Dict[str, AggregateMetrics],
        output: str = "comparison_report.json",
    ) -> str:
        """竞品对比报告"""
        report = {
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "sentinel": sentinel_metrics.to_dict(),
            "competitors": {name: m.to_dict() for name, m in competitor_metrics.items()},
            "comparison": {},
        }

        # 计算对比差异
        for name, comp in competitor_metrics.items():
            report["comparison"][name] = {
                "precision_delta": round(sentinel_metrics.precision - comp.precision, 4),
                "recall_delta": round(sentinel_metrics.recall - comp.recall, 4),
                "f1_delta": round(sentinel_metrics.f1 - comp.f1, 4),
                "sentinel_wins": sentinel_metrics.f1 > comp.f1,
            }

        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return str(path)


# ============================================================================
# 6. RegressionDetector — CI回归检测
# ============================================================================


class RegressionDetector:
    """对比baseline检测退步"""

    def __init__(self, baseline_path: str = "data/benchmark/baseline.json") -> None:
        self.baseline_path = Path(baseline_path)

    def load_baseline(self) -> Optional[AggregateMetrics]:
        """加载baseline指标"""
        if not self.baseline_path.exists():
            return None
        data = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        m = AggregateMetrics()
        m.precision = data.get("precision", 0.0)
        m.recall = data.get("recall", 0.0)
        m.f1 = data.get("f1", 0.0)
        m.chain_detection_rate = data.get("chain_detection_rate", 0.0)
        m.total_tp = data.get("total_tp", 0)
        m.total_fp = data.get("total_fp", 0)
        m.total_fn = data.get("total_fn", 0)
        return m

    def save_baseline(self, metrics: AggregateMetrics) -> None:
        """保存当前结果为baseline"""
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        self.baseline_path.write_text(
            json.dumps(metrics.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def check_regression(
        self,
        current: AggregateMetrics,
        threshold: float = 0.05,
    ) -> Dict[str, Any]:
        """检查是否有退步

        Returns:
            {"passed": bool, "regressions": [...]}
        """
        baseline = self.load_baseline()
        if not baseline:
            return {"passed": True, "message": "No baseline found, skipping regression check"}

        regressions = []

        if current.precision < baseline.precision - threshold:
            regressions.append(
                {
                    "metric": "precision",
                    "baseline": baseline.precision,
                    "current": current.precision,
                    "delta": current.precision - baseline.precision,
                }
            )

        if current.recall < baseline.recall - threshold:
            regressions.append(
                {
                    "metric": "recall",
                    "baseline": baseline.recall,
                    "current": current.recall,
                    "delta": current.recall - baseline.recall,
                }
            )

        if current.f1 < baseline.f1 - threshold:
            regressions.append(
                {
                    "metric": "f1",
                    "baseline": baseline.f1,
                    "current": current.f1,
                    "delta": current.f1 - baseline.f1,
                }
            )

        if current.chain_detection_rate < baseline.chain_detection_rate - threshold:
            regressions.append(
                {
                    "metric": "chain_detection_rate",
                    "baseline": baseline.chain_detection_rate,
                    "current": current.chain_detection_rate,
                    "delta": current.chain_detection_rate - baseline.chain_detection_rate,
                }
            )

        return {
            "passed": len(regressions) == 0,
            "regressions": regressions,
            "metrics_compared": 4,
        }
