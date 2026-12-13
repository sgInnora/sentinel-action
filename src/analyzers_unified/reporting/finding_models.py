"""
Unified Finding Models + Deduplication + Report Generation
==========================================================

基于50轮CIC讨论的共识设计 (2026-03-20):
- FindingDeduplicator: CWE+file+line去重 + ≥2工具交叉验证
- ReportGenerator: Markdown安全报告
- 从FullScanReport.results提取/去重/生成报告
"""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================
# 数据模型
# ============================================================


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_str(cls, s: str) -> "Severity":
        s = s.strip().lower()
        for member in cls:
            if member.value == s:
                return member
        return cls.INFO

    def __lt__(self, other: Any) -> Any:
        order = [self.CRITICAL, self.HIGH, self.MEDIUM, self.LOW, self.INFO]
        return order.index(self) < order.index(other)


class Confidence(Enum):
    HIGH = "high"  # ≥2工具确认
    MEDIUM = "medium"  # 1工具确认
    LOW = "low"  # 推测/AI生成

    @classmethod
    def from_tool_count(cls, count: int) -> "Confidence":
        if count >= 2:
            return cls.HIGH
        elif count == 1:
            return cls.MEDIUM
        return cls.LOW

    def __lt__(self, other: Any) -> Any:
        # 2026-05-23 (吸自 WSL Ron): Severity 排序支持 (HIGH < MEDIUM < LOW)
        order = [self.HIGH, self.MEDIUM, self.LOW]
        return order.index(self) < order.index(other)


@dataclass
class UnifiedFinding:
    """标准化安全发现，去重后的最终形态。"""

    title: str
    severity: Severity
    confidence: Confidence
    cwe_id: str = ""
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    file_path: str = ""
    line_number: int = 0
    source_tools: List[str] = field(default_factory=list)
    raw_data: Optional[Dict[str, Any]] = None
    # 验证闭环 (MOAT): full_scan 多模型共识核准写入 confirmed/false_positive/unverified
    verification_status: str = "unverified"
    # CVSS 富化: full_scan cvss_estimator 写入
    cvss_score: Optional[float] = None
    # H1 pipeline 富化 (full_scan 全 findings 接入): FindingQualityScorer 写入
    quality_score: Optional[int] = None  # FQS 0-100 质量分
    submit_decision: str = ""  # SUBMIT_IMMEDIATELY/SUBMIT_WITH_CAUTION/NEEDS_WORK/NO_SUBMIT
    # H1 CrossValidator (gated 3-LLM) 写入
    cross_validation_verdict: str = (
        ""  # FAST_TRACK/SUBMIT_WITH_CAUTION/MANUAL_REVIEW/NEEDS_WORK/REJECT
    )
    cross_validation_confidence: Optional[float] = None
    # I-39c (c45): confidence 数值化——str enum 是稳定接口, 消费侧数值
    # 比较此前静默失效（65/65 findings confidence 是 str）。生成侧不改;
    # deprecation: c48 大反思评估生成侧迁移进度。
    _CONFIDENCE_VALUE_MAP = {
        Confidence.HIGH: 0.9,
        Confidence.MEDIUM: 0.6,
        Confidence.LOW: 0.3,
    }

    @property
    def confidence_value(self) -> float:
        """confidence 的数值投影: HIGH 0.9 / MEDIUM 0.6 / LOW 0.3。

        未知值（未来新增 enum 成员）fallback 0.5——保守中值。
        """
        return self._CONFIDENCE_VALUE_MAP.get(self.confidence, 0.5)

    @property
    def dedup_key(self) -> str:
        """去重键: CWE + 文件 + 行号(模糊±5行)。"""
        line_bucket = (self.line_number // 5) * 5
        return f"{self.cwe_id}:{self.file_path}:{line_bucket}"


# ============================================================
# Finding提取器
# ============================================================


def _finding_sig(f: Dict[str, Any]) -> str:
    """findings 内容签名 (排除 _source_tool), 用于 de-alias 子集重复收割。

    工具常把同一 finding 同时放进 canonical `findings` 键与 category 子集键 (如 dex_taint 的
    privacy_leaks/injection_risks, 引擎 list-comp 同 dict 引用)。Mode1 收 findings + Mode2 又收
    category → 同 finding 被收 2 次。此签名让 Mode2 跳过内容与显式 findings 相同的项 (根治重复)。"""
    return json.dumps(
        {k: v for k, v in f.items() if k != "_source_tool"}, sort_keys=True, default=str
    )


def extract_findings_from_results(
    results: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """从FullScanReport.results提取所有原始findings。

    处理不同工具的不同输出格式:
    - findings: [{severity, title, ...}]
    - vulnerabilities: [{severity, ...}]
    - risk_level: "high" (单发现)
    """
    raw_findings = []
    for tool_name, result in results.items():
        if not hasattr(result, "status") or result.status != "success":
            continue
        data = result.data
        if not data or not isinstance(data, dict):
            continue

        # 模式1: findings列表
        findings = data.get("findings", data.get("vulnerabilities", []))
        _explicit_sigs: set = set()  # de-alias: 记录显式 findings 内容签名
        if isinstance(findings, list):
            for f in findings:
                if isinstance(f, dict):
                    _explicit_sigs.add(_finding_sig(f))
                    f["_source_tool"] = tool_name
                    # c60 (FP-TITLE-SNAPSHOT): 模式 1 原样收割无 title 键的 dict
                    # → 下游 _merge_group 空 title。补 title: description/pattern
                    # 优先（与模式 2 的 fallback 链一致）。
                    if not f.get("title"):
                        f["title"] = (
                            f.get("description") or f.get("pattern") or f"Finding from {tool_name}"
                        )
                    raw_findings.append(f)

        # 模式2: 自动发现含severity/cwe的list字段
        _SKIP = {
            "tool",
            "apk_path",
            "status",
            "recommendations",
            "remediation",
            "safe_patterns",
            "recommendations_preview",
            "remediation_preview",
            # c57 (FP 抽样第五批): 规则库查询结果非扫描发现——
            # get_nuclei_rules 的 rules 列表（含 severity+description）被
            # 模式 2 收割成 finding, WordPress 插件 CVE 描述变 title。
            "rules",
            "rule_list",
        }
        for key, val in data.items():
            if key in _SKIP or key in ("findings", "vulnerabilities"):
                continue
            if isinstance(val, list):
                for f in val:
                    if isinstance(f, dict) and (f.get("severity") or f.get("cwe")):
                        # de-alias: 跳过与显式 findings 内容相同的项 (category 子集重复收割,
                        # 如 dex_taint privacy_leaks/injection_risks 是 findings 的 CWE 过滤子集)
                        if _finding_sig(f) in _explicit_sigs:
                            continue
                        raw_findings.append(
                            {
                                "title": f.get(
                                    "description",
                                    f.get("pattern", f.get("title", f"Finding from {tool_name}")),
                                ),
                                "severity": f.get("severity", data.get("risk_level", "medium")),
                                "description": f.get("description", ""),
                                "cwe_id": f.get("cwe", f.get("cwe_id", "")),
                                "evidence": f.get("pattern", f.get("chain", "")),
                                "_source_tool": tool_name,
                            }
                        )

        # 模式3: 单个risk_level
        risk = data.get("risk_level", data.get("severity", ""))
        if isinstance(risk, str) and risk.lower() in ("critical", "high", "medium", "low"):
            # c52 空壳修复（FP 抽样第三批产出）: risk_level 单独不构成 finding——
            # 无 title/description/cwe/evidence 任何实质内容时, 生成
            # "Finding from {tool}" 占位符标题的空壳 finding（analyze_cryptoscope
            # 实例）。跳过: 诚实丢弃优于空壳污染 findings。
            _has_substance = any(
                data.get(k) for k in ("title", "description", "cwe_id", "cwe", "evidence", "proof")
            )
            if _has_substance and not any(f.get("_source_tool") == tool_name for f in raw_findings):
                raw_findings.append(
                    {
                        "title": data.get("title", f"Finding from {tool_name}"),
                        "severity": risk,
                        "description": data.get("description", ""),
                        "cwe_id": data.get("cwe_id", data.get("cwe", "")),
                        "file_path": data.get("file_path", data.get("location", "")),
                        "line_number": data.get("line_number", data.get("line", 0)),
                        "evidence": data.get("evidence", data.get("proof", "")),
                        "remediation": data.get("remediation", data.get("fix", "")),
                        "_source_tool": tool_name,
                    }
                )

    return raw_findings


# ============================================================
# Finding去重器
# ============================================================


class FindingDeduplicator:
    """去重+交叉验证+排序。

    算法:
    1. 提取所有raw findings
    2. 按dedup_key分组(CWE+file+line_bucket)
    3. 同组合并: 保留最高severity, 合并source_tools
    4. 交叉验证: ≥2个source_tools → confidence=HIGH
    5. 按severity→confidence排序
    """

    # CWE 等价类: 同一根因的不同 CWE 映射 (仅用于 dedup 键规范化, 不改报告)
    # 依据: mini_test GT 裁决 (Round 2) — #5/#11 (backup), #6/#9 (network config) 同义不合并
    CWE_EQUIVALENCE = {
        "CWE-530": "CWE-921",  # backup exposure (allowBackup 属性缺失)
        "CWE-319": "CWE-295",  # cleartext / network security config 缺失
    }

    def deduplicate(
        self,
        results: Dict[str, Any],
    ) -> List[UnifiedFinding]:
        raw = extract_findings_from_results(results)
        if not raw:
            return []

        # 按dedup_key分组
        groups: Dict[str, List[Dict]] = defaultdict(list)
        for f in raw:
            key = self._make_key(f)
            groups[key].append(f)

        # 合并每组
        unified = []
        for key, group in groups.items():
            merged = self._merge_group(group)
            unified.append(merged)

        # 排序: severity(critical first) → confidence(high first)
        # I-39c (c45): confidence_value 数值排序（enum 定义序恰好同向, 行为不变但语义明确）
        unified.sort(key=lambda f: (f.severity, -f.confidence_value))
        return unified

    def _make_key(self, f: Dict) -> str:
        cwe = str(f.get("cwe_id", f.get("cwe", "unknown")))
        cwe = self.CWE_EQUIVALENCE.get(cwe, cwe)  # 等价类规范化 (仅 dedup 键)
        path = str(f.get("file_path", f.get("location", "")))
        line = int(f.get("line_number", f.get("line", 0)))
        line_bucket = (line // 5) * 5
        return f"{cwe}:{path}:{line_bucket}"

    def _merge_group(self, group: List[Dict]) -> UnifiedFinding:
        # 收集所有source tools
        tools = list({f.get("_source_tool", "?") for f in group})

        # 选最高severity
        best_sev = Severity.INFO
        for f in group:
            s = Severity.from_str(str(f.get("severity", "info")))
            if s < best_sev:  # CRITICAL < HIGH < ... (lower index = higher)
                best_sev = s

        # 选最长description
        best_desc = max((str(f.get("description", "")) for f in group), key=len, default="")
        # c60 (FP-TITLE-SNAPSHOT): 组内全空 title 时 max 返回 ''（default 只在
        # 生成器空时生效）——dedup removed 审计 38/65 条 title='' 的根因。
        # fallback: cwe_id 描述性标题优于空串（空 title finding 在 fp_filtered
        # 审计里不可辨识, FP 复核通道失效）。
        best_title = max(
            (str(f.get("title", "")) for f in group), key=len, default="Untitled Finding"
        )
        if not best_title.strip():
            _cwe = str(group[0].get("cwe_id", group[0].get("cwe", "")) or "").strip()
            best_title = f"{_cwe} finding" if _cwe else "Untitled Finding"

        return UnifiedFinding(
            title=best_title,
            severity=best_sev,
            confidence=Confidence.from_tool_count(len(tools)),
            cwe_id=str(group[0].get("cwe_id", group[0].get("cwe", ""))),
            description=best_desc,
            evidence=str(group[0].get("evidence", group[0].get("proof", ""))),
            remediation=str(group[0].get("remediation", group[0].get("fix", ""))),
            file_path=str(group[0].get("file_path", group[0].get("location", ""))),
            line_number=int(group[0].get("line_number", group[0].get("line", 0))),
            source_tools=tools,
        )


# ============================================================
# Markdown报告生成器
# ============================================================


_CWE_TO_MASVS = {
    "CWE-312": "STORAGE",
    "CWE-313": "STORAGE",
    "CWE-922": "STORAGE",
    "CWE-532": "STORAGE",
    "CWE-200": "STORAGE",
    "CWE-215": "STORAGE",
    "CWE-327": "CRYPTO",
    "CWE-326": "CRYPTO",
    "CWE-328": "CRYPTO",
    "CWE-330": "CRYPTO",
    "CWE-338": "CRYPTO",
    "CWE-347": "CRYPTO",
    "CWE-287": "AUTH",
    "CWE-306": "AUTH",
    "CWE-798": "AUTH",
    "CWE-295": "NETWORK",
    "CWE-297": "NETWORK",
    "CWE-319": "NETWORK",
    "CWE-927": "PLATFORM",
    "CWE-926": "PLATFORM",
    "CWE-925": "PLATFORM",
    "CWE-939": "PLATFORM",
    "CWE-749": "PLATFORM",
    "CWE-923": "PLATFORM",
    "CWE-1021": "PLATFORM",
    "CWE-94": "PLATFORM",
    "CWE-862": "PLATFORM",
    "CWE-269": "PLATFORM",
    "CWE-119": "CODE",
    "CWE-787": "CODE",
    "CWE-416": "CODE",
    "CWE-190": "CODE",
    "CWE-120": "CODE",
    "CWE-676": "CODE",
}


CAPABILITY_MATRIX_PATH = (
    Path(__file__).resolve().parents[3] / "docs/reference/capability_matrix.json"
)


def _scope_section() -> List[str]:
    """Frameworks and out-of-scope items, read from the generated capability matrix.

    Returns [] when the matrix is absent (installed package without docs) — a report is still usable
    without it, but the wording never claims compliance in that case either (see _report_verdict).
    """
    try:
        matrix = json.loads(CAPABILITY_MATRIX_PATH.read_text())
    except (OSError, ValueError):
        return []
    frameworks = matrix.get("frameworks") or {}
    out_of_scope = matrix.get("out_of_scope") or []
    if not frameworks and not out_of_scope:
        return []
    lines = ["## Scope & Applicability\n"]
    if frameworks:
        lines.append("| Framework | Status |")
        lines.append("|-----------|--------|")
        for name, status in frameworks.items():
            lines.append(f"| {name} | **{status}** |")
        lines.append("")
        lines.append(
            "`mapping_only` means findings were mapped to that framework's entries; a mapping is not an "
            "assessment, and the absence of mapped findings is not evidence of compliance. "
            "`not_assessed` means this report makes no statement about that framework at all."
        )
        lines.append("")
    if out_of_scope:
        lines.append("**Out of scope for this tool:**")
        lines.append("")
        lines.extend(f"- {item}" for item in out_of_scope)
        lines.append("")
    return lines


def _report_verdict(findings: List[UnifiedFinding], scan_meta: Dict[str, Any]) -> tuple[str, str]:
    """Never let an incomplete scan read as a clean one.

    A report with zero findings is only reassuring if the checks ran. If analyzers crashed, timed
    out, or the executed fraction is tiny, the honest verdict is INCONCLUSIVE — a failed analyzer and
    an absent vulnerability look identical in a findings list.
    """
    ledger = scan_meta.get("check_ledger") or {}
    counts = ledger.get("counts") or {}
    crashed = int(counts.get("crashed", 0))
    timed_out = int(counts.get("timeout", 0))
    coverage = float(ledger.get("coverage_pct", 100.0) or 0.0)
    unverified_high = len(
        (scan_meta.get("evidence_coverage") or {}).get("unverified_high_severity") or []
    )
    if crashed or timed_out:
        return (
            "INCONCLUSIVE",
            f"{crashed + timed_out} check(s) crashed or timed out, so coverage is incomplete",
        )
    # 动态能力不可用与「动态检查跑过、没发现」在 findings 里长得一模一样。若整块动态后端没答，
    # 结论只能是 INCONCLUSIVE——否则一份「NO FINDINGS」会被读成「动静态都干净」。
    dynamic = scan_meta.get("dynamic_capability") or {}
    if dynamic.get("required") and not dynamic.get("available"):
        reason = str(dynamic.get("reason") or "dynamic backend unavailable")
        return "INCONCLUSIVE", f"dynamic checks never ran: {reason}"
    if ledger and coverage < 50.0:
        return "INCONCLUSIVE", f"only {coverage:.0f}% of checks executed on this host"
    if not findings:
        if unverified_high:
            return "UNCONFIRMED", f"{unverified_high} high-severity item(s) lack execution proof"
        return "NO FINDINGS", "all executed checks completed without findings"
    if unverified_high:
        return (
            "FINDINGS (PARTLY UNVERIFIED)",
            f"{unverified_high} high-severity item(s) lack execution proof",
        )
    return "FINDINGS", f"{len(findings)} finding(s) reported"


def strict_verdict(findings: List[UnifiedFinding], scan_meta: Dict[str, Any]) -> tuple[str, str]:
    """K73 影子判据：把「unavailable/skipped 的检查」也当作覆盖缺口。

    与 `_report_verdict` 的差别只有一处：后者把 skipped 当「没跑但不算缺口」（兼容现状），
    本函数把 skipped 也算进覆盖缺口。返回值只用于对比统计（多少 clean 会在严格口径下翻红），
    不替换现有 verdict——先让差异可见，再决定是否切换（K74）。
    """
    verdict, reason = _report_verdict(findings, scan_meta)
    # 只对「clean 类」结论加严：NO FINDINGS 才可能因 skipped 而翻红；FINDINGS 本身不是
    # clean 的声明，不降级——影子回答的是「clean 是不是真 clean」，不是「要不要更悲观」。
    if verdict == "NO FINDINGS":
        ledger = scan_meta.get("check_ledger") or {}
        counts = ledger.get("counts") or {}
        skipped = int(counts.get("skipped", 0))
        unavailable = int(counts.get("unavailable", 0))
        if skipped or unavailable:
            return (
                "INCONCLUSIVE",
                f"strict shadow: {skipped + unavailable} check(s) skipped or unavailable",
            )
    return verdict, reason


def cwe_to_masvs(cwe_id: str) -> str:
    if not cwe_id:
        return "OTHER"
    cwe_clean = cwe_id.upper().strip()
    if not cwe_clean.startswith("CWE-"):
        cwe_clean = f"CWE-{cwe_clean}"
    return _CWE_TO_MASVS.get(cwe_clean, "OTHER")


class ReportGenerator:
    """生成人类可读的Markdown安全报告。"""

    def to_markdown(
        self,
        findings: List[UnifiedFinding],
        scan_meta: Dict[str, Any],
    ) -> str:
        lines = []
        lines.append("# Innora-Sentinel Security Scan Report\n")

        # 执行摘要
        sev_counts = defaultdict(int)
        for f in findings:
            sev_counts[f.severity.value] += 1

        lines.append("## Executive Summary\n")
        lines.append(f"- **APK**: `{scan_meta.get('apk_path', 'N/A')}`")
        lines.append(f"- **Scan Duration**: {scan_meta.get('duration', 'N/A')}s")
        lines.append(f"- **Tools Executed**: {scan_meta.get('executed', 'N/A')}")
        lines.append(f"- **Total Findings**: {len(findings)}")
        verdict, verdict_reason = _report_verdict(findings, scan_meta)
        lines.append(f"- **Verdict**: **{verdict}** — {verdict_reason}")
        # K74：影子判据与主判据并列输出（兼容开关 SENTINEL_STRICT_VERDICT=1 时替换主行）。
        strict, strict_reason = strict_verdict(findings, scan_meta)
        if strict != verdict:
            lines.append(f"- **Strict verdict (shadow)**: **{strict}** — {strict_reason}")
            lines.append("  - the strict view treats skipped/unavailable checks as a coverage gap")
        lines.append(f"- **Critical**: {sev_counts.get('critical', 0)}")
        lines.append(f"- **High**: {sev_counts.get('high', 0)}")
        lines.append(f"- **Medium**: {sev_counts.get('medium', 0)}")
        lines.append(f"- **Low**: {sev_counts.get('low', 0)}")
        high_conf = sum(1 for f in findings if f.confidence == Confidence.HIGH)
        lines.append(f"- **Cross-Validated (≥2 tools)**: {high_conf}")
        coverage = scan_meta.get("evidence_coverage")
        if coverage:
            lines.append(f"- **Evidence Coverage**: {coverage.get('bundle_coverage', 'unknown')}")
        lines.append("")

        # Evidence coverage: a scan that never executed anything must not read like a clean one.
        if coverage:
            unverified = coverage.get("unverified_high_severity") or []
            lines.append("## Evidence Coverage & Unknowns\n")
            lines.append(f"- **Bundle coverage**: `{coverage.get('bundle_coverage', 'unknown')}`")
            lines.append(f"- **Verified items**: {coverage.get('verified_items', 0)}")
            lines.append(f"- **Pending items**: {coverage.get('pending_items', 0)}")
            if unverified:
                lines.append(
                    f"- **WARNING**: {len(unverified)} HIGH/CRITICAL finding(s) have no execution "
                    "proof — treat them as unconfirmed until verified"
                )
                lines.append("")
                lines.append("| Finding | Severity | Coverage |")
                lines.append("| --- | --- | --- |")
                for item in unverified[:20]:
                    title = str(item.get("title", ""))[:80]
                    lines.append(
                        f"| {title} | {item.get('severity', '')} | {item.get('coverage', '')} |"
                    )
            unknowns = coverage.get("unknowns") or []
            if unknowns:
                lines.append("")
                lines.append("**Unknowns recorded by the analysis:**")
                for item in unknowns[:20]:
                    lines.append(f"- {item}")
            lines.append("")

        # Check coverage: "no findings" only means something if the checks actually ran. A crashed
        # or timed-out analyzer is missing evidence, not missing risk.
        ledger = scan_meta.get("check_ledger")
        if ledger:
            counts = ledger.get("counts") or {}
            crashed = int(counts.get("crashed", 0))
            timed_out = int(counts.get("timeout", 0))
            executed = int(counts.get("executed", 0))
            lines.append("## Check Execution\n")
            lines.append(f"- **Executed**: {executed}")
            lines.append(f"- **Coverage**: {ledger.get('coverage_pct', 0)}%")
            lines.append(f"- **Crashed**: {crashed}")
            lines.append(f"- **Timed out**: {timed_out}")
            lines.append(f"- **Unavailable here**: {counts.get('unavailable', 0)}")
            lines.append(f"- **Skipped**: {counts.get('skipped', 0)}")
            if crashed or timed_out:
                lines.append(
                    f"- **WARNING**: {crashed + timed_out} check(s) failed to complete. Their absence "
                    "is missing evidence — this report cannot conclude the target is clean."
                )
            lines.append("")

        # MASVS 2.1 category summary
        masvs_counts = defaultdict(int)
        for f in findings:
            cat = cwe_to_masvs(f.cwe_id)
            masvs_counts[cat] += 1
        if masvs_counts:
            lines.append("## OWASP MASVS 2.1 Coverage\n")
            lines.append("| Category | Findings |")
            lines.append("|----------|----------|")
            for cat in [
                "STORAGE",
                "CRYPTO",
                "AUTH",
                "NETWORK",
                "PLATFORM",
                "CODE",
                "RESILIENCE",
                "PRIVACY",
                "OTHER",
            ]:
                count = masvs_counts.get(cat, 0)
                if count > 0:
                    lines.append(f"| MASVS-{cat} | {count} |")
            lines.append("")

        # Scope & applicability: the report must say what it is NOT, from the same source the
        # capability matrix uses, so a reader cannot mistake mapping for certification.
        scope = _scope_section()
        if scope:
            lines.extend(scope)

        # Graph summary (if ScanToGraph ran)
        graph_entities = scan_meta.get("graph_entities", 0)
        graph_rels = scan_meta.get("graph_relationships", 0)
        graph_iocs = scan_meta.get("graph_iocs", 0)
        if graph_entities > 0:
            lines.append("## Threat Graph Summary\n")
            lines.append(f"- **Entities**: {graph_entities}")
            lines.append(f"- **Relationships**: {graph_rels}")
            lines.append(f"- **IOCs Extracted**: {graph_iocs}")
            lines.append("- **View**: Use  for D3.js visualization")
            lines.append("")

        # Findings按severity分组
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            sev_findings = [f for f in findings if f.severity == sev]
            if not sev_findings:
                continue
            lines.append(f"## {sev.value.upper()} ({len(sev_findings)})\n")
            for i, f in enumerate(sev_findings, 1):
                lines.append(f"### {i}. {f.title}")
                lines.append(f"- **CWE**: {f.cwe_id or 'N/A'}")
                lines.append(f"- **Confidence**: {f.confidence.value}")
                lines.append(f"- **Tools**: {', '.join(f.source_tools)}")
                if f.verification_status and f.verification_status != "unverified":
                    lines.append(f"- **Verification**: {f.verification_status}")
                if f.cvss_score is not None:
                    lines.append(f"- **CVSS**: {f.cvss_score}")
                if f.quality_score is not None:
                    _sd = f" ({f.submit_decision})" if f.submit_decision else ""
                    lines.append(f"- **Quality Score**: {f.quality_score}/100{_sd}")
                if f.cross_validation_verdict:
                    _cc = (
                        f" (confidence {f.cross_validation_confidence})"
                        if f.cross_validation_confidence is not None
                        else ""
                    )
                    lines.append(f"- **3-LLM Cross-Validation**: {f.cross_validation_verdict}{_cc}")
                if f.file_path:
                    loc = f.file_path
                    if f.line_number:
                        loc += f":{f.line_number}"
                    lines.append(f"- **Location**: `{loc}`")
                if f.description:
                    lines.append(f"\n{f.description}\n")
                if f.evidence:
                    lines.append(f"**Evidence**: {f.evidence}\n")
                if f.remediation:
                    lines.append(f"**Remediation**: {f.remediation}\n")
                lines.append("---\n")

        return "\n".join(lines)

    def to_json(
        self,
        findings: List[UnifiedFinding],
        scan_meta: Dict[str, Any],
    ) -> str:
        data = {
            "scan_meta": scan_meta,
            "total_findings": len(findings),
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "cwe_id": f.cwe_id,
                    "description": f.description,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "source_tools": f.source_tools,
                    "cvss_score": f.cvss_score,
                    "verification_status": f.verification_status,
                    # H1 pipeline 富化字段 (full_scan 全 findings 接入)
                    "quality_score": f.quality_score,
                    "submit_decision": f.submit_decision,
                    "cross_validation_verdict": f.cross_validation_verdict,
                    "cross_validation_confidence": f.cross_validation_confidence,
                }
                for f in findings
            ],
        }
        return json.dumps(data, indent=2, ensure_ascii=False)


# ============================================================
# 误报过滤器
# ============================================================


class FalsePositiveFilter:
    """误报过滤器 — 基于规则降级或移除明显误报。

    规则集:
      Rule 1: 测试代码路径 → 降级到 INFO
      Rule 2: 生成/构建代码路径 → 移除
      Rule 3: LOW confidence + INFO severity → 移除
      Rule 4: 仅debug环境下的发现 → 从CRITICAL/HIGH降级到MEDIUM
      去重: 相同title只保留最高severity
    """

    _SEV_ORDER = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }

    def filter_with_audit(
        self, findings: List[UnifiedFinding]
    ) -> tuple[List[UnifiedFinding], List[Dict[str, Any]]]:
        """过滤误报并去重, 返回 (保留列表, 拦截审计清单)。

        I-39e (c44): FP filter 拦截记录此前不落盘——可观测性缺口。
        审计条目: {title, cwe_id, severity, rule, action}。
        action: removed（规则移除/低severity去重丢弃）或 downgraded（降级）。
        """
        seen_titles: Dict[str, UnifiedFinding] = {}
        audit: List[Dict[str, Any]] = []

        for f in findings:
            original_severity = f.severity
            original_title = f.title
            original_cwe = getattr(f, "cwe_id", "") or ""
            f = self._apply_rules(f)
            if f is None:
                audit.append(
                    {
                        "title": original_title,
                        "cwe_id": original_cwe,
                        "severity": str(original_severity),
                        "rule": "fp_rule_remove",
                        "action": "removed",
                    }
                )
                continue
            if self._SEV_ORDER[f.severity] > self._SEV_ORDER[original_severity]:
                audit.append(
                    {
                        "title": f.title,
                        "cwe_id": getattr(f, "cwe_id", "") or "",
                        "severity": f"{original_severity}→{f.severity}",
                        "rule": "fp_rule_downgrade",
                        "action": "downgraded",
                    }
                )
            # 去重: 完全相同title只保留最高severity
            if f.title in seen_titles:
                if f.severity < seen_titles[f.title].severity:
                    seen_titles[f.title] = f
                else:
                    audit.append(
                        {
                            "title": f.title,
                            "cwe_id": getattr(f, "cwe_id", "") or "",
                            "severity": str(f.severity),
                            "rule": "dedup_title",
                            "action": "removed",
                        }
                    )
                continue
            seen_titles[f.title] = f

        result = list(seen_titles.values())
        result.sort(key=lambda x: x.severity)
        return result, audit

    def filter(self, findings: List[UnifiedFinding]) -> List[UnifiedFinding]:
        """过滤误报并去重。

        Args:
            findings: 待过滤的UnifiedFinding列表

        Returns:
            过滤/去重后的UnifiedFinding列表，按severity排序
        """
        seen_titles: Dict[str, UnifiedFinding] = {}

        for f in findings:
            f = self._apply_rules(f)
            if f is None:
                continue
            # 去重: 完全相同title只保留最高severity
            if f.title in seen_titles:
                if f.severity < seen_titles[f.title].severity:
                    seen_titles[f.title] = f
                continue
            seen_titles[f.title] = f

        result = list(seen_titles.values())
        result.sort(key=lambda x: x.severity)
        return result

    def _apply_rules(self, f: UnifiedFinding) -> Optional[UnifiedFinding]:
        """对单个finding应用所有规则。返回None表示移除。"""
        # Rule 1: test code → INFO
        if f.file_path and any(x in f.file_path.lower() for x in ("/test/", "/tests/", "test_")):
            f.severity = Severity.INFO

        # Rule 2: generated/build code → remove
        if f.file_path and any(
            x in f.file_path.lower() for x in ("/generated/", "/build/", "/gen/")
        ):
            return None

        # Rule 3: low confidence + info → remove
        if f.confidence == Confidence.LOW and f.severity == Severity.INFO:
            return None

        # Rule 4: debug-only → downgrade
        if (
            f.description
            and "debug" in f.description.lower()
            and "only" in f.description.lower()
            and f.severity in (Severity.CRITICAL, Severity.HIGH)
        ):
            f.severity = Severity.MEDIUM

        return f


def generate_executive_summary(findings: list) -> dict:
    """Generate an executive summary from a list of finding dicts.

    Args:
        findings: List of dicts with keys: severity, cwe, title, description

    Returns:
        Dict with total_findings, critical/high/medium/low counts,
        risk_score (0-100), top_3_risks, cwe_distribution.
    """
    severity_weights = {"critical": 40, "high": 25, "medium": 10, "low": 3}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    cwe_dist: dict = {}

    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        if sev in counts:
            counts[sev] += 1
        cwe = f.get("cwe", "")
        if cwe:
            cwe_dist[cwe] = cwe_dist.get(cwe, 0) + 1

    total = len(findings)
    if total > 0:
        weighted = sum(severity_weights.get(s, 0) * c for s, c in counts.items())
        risk_score = min(100, int(weighted / total * 10))
    else:
        risk_score = 0

    # Sort by severity priority then by title
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_findings = sorted(
        findings,
        key=lambda f: (sev_order.get(str(f.get("severity", "low")).lower(), 4), f.get("title", "")),
    )
    top_3 = [f.get("title", f.get("description", "Unknown")) for f in sorted_findings[:3]]

    return {
        "total_findings": total,
        "critical_count": counts["critical"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "risk_score": risk_score,
        "top_3_risks": top_3,
        "cwe_distribution": cwe_dist,
    }
