"""
Finding Quality Score (FQS) — CIC R14 共识实现

4维度评分模型 (各25分, 满分100):
  1. Validity  — 是否为真实漏洞
  2. Impact    — 严重程度与业务影响
  3. Evidence  — 证据完整性
  4. Presentation — 报告质量

用途: H1 Bug Bounty 提交门控, 在APK分析管道末尾执行。

作者: Innora-Sentinel CIC R14
版本: 1.0.0
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# TYPE_CHECKING import to avoid circular dependency at runtime
from typing import TYPE_CHECKING, Any

import structlog


if TYPE_CHECKING:
    from src.domain.types.unified_finding import UnifiedFinding

logger = structlog.get_logger("sentinel.fqs")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_CVSS31_PATTERN = re.compile(
    r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]" r"/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$"
)

# Title format: "[Component] Type — Business Impact"
# Accepts ASCII em-dash (—), Unicode em-dash (—), or "- " separator
_TITLE_FORMAT_PATTERN = re.compile(
    r"^\[.+?\]\s+.+?\s+(?:—|--|-).*\S",
    re.UNICODE,
)

# Known false-positive patterns (component/class name fragments)
_FP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\btest_?stub\b", re.IGNORECASE),
    re.compile(r"\bplaceholder\b", re.IGNORECASE),
    re.compile(r"\bmock(?:ed)?\b", re.IGNORECASE),
    re.compile(r"\bfixture\b", re.IGNORECASE),
    re.compile(r"\bsample_?finding\b", re.IGNORECASE),
    re.compile(r"\bdummy\b", re.IGNORECASE),
]

# Media/artifact reference keywords that indicate video/screenshot evidence
_MEDIA_KEYWORDS = (
    "screenshot",
    "screen_capture",
    "video",
    "recording",
    "capture",
    "gif",
    ".png",
    ".jpg",
    ".jpeg",
    ".mp4",
    ".webm",
    "screen.png",
)

# Raw-JSON indicators that hurt presentation quality
_RAW_JSON_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r'"\w+":\s*(?:true|false|null|\d+)', re.IGNORECASE),
    re.compile(r"\{[^}]{200,}\}", re.DOTALL),
]

# MASVS category pattern: MASVS-STORAGE-1, MASVS-CRYPTO-2, etc.
_MASVS_PATTERN = re.compile(r"MASVS-[A-Z]+-\d+", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

Criterion = tuple[str, int]  # (description, points_awarded)


@dataclass
class FQSResult:
    """Finding Quality Score result for a single finding."""

    total_score: int
    validity_score: int
    impact_score: int
    evidence_score: int
    presentation_score: int
    # dimension -> list of (criterion_label, points_awarded)
    dimension_details: dict[str, list[Criterion]]
    submit_decision: str  # SUBMIT_IMMEDIATELY / SUBMIT_WITH_CAUTION / NEEDS_WORK / NO_SUBMIT
    recommendations: list[str]

    # ---- convenience ----
    @property
    def passed(self) -> bool:
        return self.submit_decision in ("SUBMIT_IMMEDIATELY", "SUBMIT_WITH_CAUTION")


@dataclass
class SubmitDecision:
    """Structured submission decision."""

    decision: str
    score: int
    rationale: str
    recommendations: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _get(d: dict[str, Any], *keys: str, default: Any = None) -> Any:
    """Safe nested dict access for a single top-level key (dot-notation not needed)."""
    for key in keys:
        if isinstance(d, dict) and key in d:
            return d[key]
    return default


def _coerce_int(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _coerce_float(v: Any, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _is_fp_pattern(text: str) -> bool:
    """Return True if text matches a known false-positive pattern."""
    return any(p.search(text) for p in _FP_PATTERNS)


def _has_media_reference(evidence_list: list[str]) -> bool:
    """Return True if any evidence item looks like a media/screenshot reference."""
    joined = " ".join(evidence_list).lower()
    return any(kw in joined for kw in _MEDIA_KEYWORDS)


def _has_code_location(evidence_list: list[str]) -> bool:
    """Return True if any evidence item contains a file+line reference."""
    for item in evidence_list:
        # Matches patterns like: file.java:42, smali/...:L100, 0x1234
        if re.search(r"\.\w{1,6}:\d+|\.smali|L\d+|0x[0-9a-fA-F]{4,}", item):
            return True
        # Generic "file.ext line N" pattern
        if re.search(r"\bline\s+\d+\b", item, re.IGNORECASE):
            return True
    return False


def _has_raw_json(text: str) -> bool:
    """Return True if text looks like a raw JSON dump (hurts presentation)."""
    return any(p.search(text) for p in _RAW_JSON_PATTERNS)


def _thresholds_to_decision(score: int) -> str:
    if score >= 85:
        return "SUBMIT_IMMEDIATELY"
    if score >= 70:
        return "SUBMIT_WITH_CAUTION"
    if score >= 50:
        return "NEEDS_WORK"
    return "NO_SUBMIT"


# ---------------------------------------------------------------------------
# Core scorer
# ---------------------------------------------------------------------------


class FindingQualityScorer:
    """Finding Quality Score (FQS) model — CIC R14

    Scores vulnerability findings on a 0-100 scale across 4 dimensions
    (25 points each) and decides whether to submit to H1 bug bounty.

    Usage::

        scorer = FindingQualityScorer()
        result = scorer.score(finding_dict)
        decision = scorer.should_submit(result)

    All public methods accept either a plain ``dict`` (from tool output) or a
    ``UnifiedFinding`` instance (via ``score_unified``).
    """

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def score(self, finding: dict[str, Any]) -> FQSResult:
        """Score a single finding represented as a plain dict.

        Args:
            finding: Raw finding dict (must have at minimum a ``title`` key).

        Returns:
            FQSResult with per-dimension breakdown and submit decision.
        """
        log = logger.bind(title=str(finding.get("title", ""))[:80])
        log.debug("fqs.score.start")

        validity_score, validity_details = self._score_validity(finding)
        impact_score, impact_details = self._score_impact(finding)
        evidence_score, evidence_details = self._score_evidence(finding)
        presentation_score, presentation_details = self._score_presentation(finding)

        total = validity_score + impact_score + evidence_score + presentation_score

        decision = _thresholds_to_decision(total)
        recommendations = self._build_recommendations(
            validity_details, impact_details, evidence_details, presentation_details
        )

        result = FQSResult(
            total_score=total,
            validity_score=validity_score,
            impact_score=impact_score,
            evidence_score=evidence_score,
            presentation_score=presentation_score,
            dimension_details={
                "validity": validity_details,
                "impact": impact_details,
                "evidence": evidence_details,
                "presentation": presentation_details,
            },
            submit_decision=decision,
            recommendations=recommendations,
        )

        log.info(
            "fqs.score.complete",
            total=total,
            decision=decision,
            validity=validity_score,
            impact=impact_score,
            evidence=evidence_score,
            presentation=presentation_score,
        )
        return result

    def score_unified(self, finding: UnifiedFinding) -> FQSResult:
        """Score a ``UnifiedFinding`` instance by converting to dict first.

        Args:
            finding: A ``UnifiedFinding`` Pydantic model instance.

        Returns:
            FQSResult identical to what ``score()`` would return.
        """
        return self.score(self._unified_to_dict(finding))

    def batch_score(self, findings: list[dict[str, Any] | UnifiedFinding]) -> list[FQSResult]:
        """Score multiple findings.

        Args:
            findings: Mixed list of plain dicts or UnifiedFinding instances.

        Returns:
            List of FQSResult in the same order as input.
        """
        results: list[FQSResult] = []
        for f in findings:
            if isinstance(f, dict):
                results.append(self.score(f))
            else:
                results.append(self.score_unified(f))  # type: ignore[arg-type]
        logger.info("fqs.batch_score.complete", count=len(results))
        return results

    def should_submit(self, result: FQSResult) -> SubmitDecision:
        """Produce a structured submission decision from an FQSResult.

        Args:
            result: Previously computed FQSResult.

        Returns:
            SubmitDecision with decision string, score, rationale, and
            actionable recommendations.
        """
        rationale_map: dict[str, str] = {
            "SUBMIT_IMMEDIATELY": (
                f"Score {result.total_score}/100 exceeds 85-point threshold. "
                "Finding is well-evidenced, correctly formatted, and has clear impact."
            ),
            "SUBMIT_WITH_CAUTION": (
                f"Score {result.total_score}/100 is between 70-84. "
                "Finding is likely valid but has minor gaps — review recommendations first."
            ),
            "NEEDS_WORK": (
                f"Score {result.total_score}/100 is between 50-69. "
                "Finding requires improvement before submission to avoid rejection."
            ),
            "NO_SUBMIT": (
                f"Score {result.total_score}/100 is below 50. "
                "Finding lacks sufficient evidence or validity — do not submit."
            ),
        }
        return SubmitDecision(
            decision=result.submit_decision,
            score=result.total_score,
            rationale=rationale_map[result.submit_decision],
            recommendations=result.recommendations,
        )

    # ------------------------------------------------------------------
    # Dimension scorers
    # ------------------------------------------------------------------

    def _score_validity(self, f: dict[str, Any]) -> tuple[int, list[Criterion]]:
        """Validity dimension (0-25): Is this a real vulnerability?"""
        details: list[Criterion] = []
        total = 0

        # +5 — Has static evidence (code snippet, regex match)
        evidence_list: list[str] = f.get("evidence") or []
        has_static = bool(evidence_list) and any(re.search(r"[A-Za-z]", e) for e in evidence_list)
        pts = 5 if has_static else 0
        details.append(("static_evidence_present", pts))
        total += pts

        # +8 — Has dynamic verification (PoC execution proof)
        ver_status = str(f.get("verification_status") or "unverified").lower()
        meta: dict[str, Any] = f.get("metadata") or {}
        has_exec_proof = (
            ver_status == "confirmed"
            or bool(meta.get("execution_proof"))
            or bool(meta.get("poc_execution_proof"))
        )
        pts = 8 if has_exec_proof else 0
        details.append(("dynamic_verification_proof", pts))
        total += pts

        # +5 — Passed 3-LLM cross-validation
        cross_val = (
            bool(meta.get("cross_validated"))
            or bool(meta.get("llm_cross_validated"))
            or bool(f.get("cross_validated"))
        )
        pts = 5 if cross_val else 0
        details.append(("three_llm_cross_validated", pts))
        total += pts

        # +4 — Not in known FP pattern list
        combined_text = " ".join(
            [
                str(f.get("title") or ""),
                str(f.get("description") or ""),
                " ".join(evidence_list),
            ]
        )
        not_fp = not _is_fp_pattern(combined_text)
        pts = 4 if not_fp else 0
        details.append(("not_in_fp_pattern_list", pts))
        total += pts

        # +3 — CVSS vector present and valid
        cvss_vec = f.get("cvss3_vector") or ""
        valid_cvss = bool(cvss_vec and _CVSS31_PATTERN.match(str(cvss_vec)))
        pts = 3 if valid_cvss else 0
        details.append(("cvss3_vector_valid", pts))
        total += pts

        return min(total, 25), details

    def _score_impact(self, f: dict[str, Any]) -> tuple[int, list[Criterion]]:
        """Impact dimension (0-25): How severe is it?"""
        details: list[Criterion] = []
        total = 0

        # Severity mapping: CRITICAL +10, HIGH +8, MEDIUM +5, LOW +2, INFO +0
        severity_pts = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 2, "INFO": 0}
        severity = str(f.get("severity") or "INFO").upper()
        pts = severity_pts.get(severity, 0)
        details.append((f"severity_{severity.lower()}", pts))
        total += pts

        # +5 — Has clear business impact description (description >50 chars
        #       containing business-oriented words)
        desc = str(f.get("description") or "")
        business_keywords = (
            "user",
            "data",
            "account",
            "password",
            "credential",
            "token",
            "auth",
            "payment",
            "pii",
            "leak",
            "exfil",
            "bypass",
            "access",
            "privilege",
            "remote",
            "attack",
            "exploit",
            "rce",
            "lfi",
            "rfi",
            "injection",
            "business",
            "financial",
            "session",
            "key",
        )
        has_business_impact = len(desc) > 50 and any(kw in desc.lower() for kw in business_keywords)
        pts = 5 if has_business_impact else 0
        details.append(("business_impact_described", pts))
        total += pts

        # +5 — Attack chain with >2 steps documented
        attack_chain = f.get("attack_chain") or []
        has_chain = len(attack_chain) > 2
        pts = 5 if has_chain else 0
        details.append(("attack_chain_gt2_steps", pts))
        total += pts

        # CVSS score thresholds: >=7.0 +5, >=4.0 +3, else 0
        cvss_score = _coerce_float(f.get("cvss3_score"), -1.0)
        if cvss_score < 0:
            # Try to derive from vector if score missing
            vec = f.get("cvss3_vector") or ""
            if vec and _CVSS31_PATTERN.match(str(vec)):
                # Score present in field but may be None; skip derivation here
                cvss_score = 0.0
        if cvss_score >= 7.0:
            pts = 5
        elif cvss_score >= 4.0:
            pts = 3
        else:
            pts = 0
        details.append((f"cvss_score_{cvss_score:.1f}", pts))
        total += pts

        return min(total, 25), details

    def _score_evidence(self, f: dict[str, Any]) -> tuple[int, list[Criterion]]:
        """Evidence dimension (0-25): How well-documented?"""
        details: list[Criterion] = []
        total = 0

        evidence_list: list[str] = list(f.get("evidence") or [])

        # +8 — Has PoC code
        poc = f.get("poc_code") or f.get("poc") or ""
        has_poc = bool(str(poc).strip())
        pts = 8 if has_poc else 0
        details.append(("poc_code_present", pts))
        total += pts

        # +5 — Has reproduction steps (>3 evidence items)
        has_repro = len(evidence_list) > 3
        pts = 5 if has_repro else 0
        details.append(("reproduction_steps_gt3", pts))
        total += pts

        # +4 — Has video/screenshot reference
        has_media = _has_media_reference(evidence_list)
        pts = 4 if has_media else 0
        details.append(("media_reference_present", pts))
        total += pts

        # +4 — Has code location (file+line)
        has_loc = _has_code_location(evidence_list)
        pts = 4 if has_loc else 0
        details.append(("code_location_file_line", pts))
        total += pts

        # +4 — Has MITRE/CWE mapping
        has_mitre = bool(f.get("mitre_technique") or f.get("mitre"))
        has_cwe = bool(f.get("cwe_id") or f.get("cwe"))
        pts = 4 if (has_mitre or has_cwe) else 0
        details.append(("mitre_or_cwe_mapping", pts))
        total += pts

        return min(total, 25), details

    def _score_presentation(self, f: dict[str, Any]) -> tuple[int, list[Criterion]]:
        """Presentation dimension (0-25): Report quality."""
        details: list[Criterion] = []
        total = 0

        title = str(f.get("title") or "")
        description = str(f.get("description") or "")
        remediation = str(f.get("remediation") or f.get("patch_suggestion") or "")
        masvs = str(f.get("masvs_category") or "")
        meta: dict[str, Any] = f.get("metadata") or {}

        # +5 — Title follows "[Component] Type — Business Impact" format
        title_ok = bool(_TITLE_FORMAT_PATTERN.match(title))
        pts = 5 if title_ok else 0
        details.append(("title_format_component_type_impact", pts))
        total += pts

        # +5 — Description >100 chars and <5000 chars
        desc_len = len(description)
        desc_ok = 100 < desc_len < 5000
        pts = 5 if desc_ok else 0
        details.append((f"description_length_{desc_len}_chars", pts))
        total += pts

        # +5 — Has remediation suggestion
        has_remediation = len(remediation.strip()) > 20
        pts = 5 if has_remediation else 0
        details.append(("remediation_suggestion_present", pts))
        total += pts

        # +5 — Has MASVS category mapping
        # Accept field value or reference in metadata
        meta_masvs = str(meta.get("masvs_category") or "")
        has_masvs = bool(_MASVS_PATTERN.search(masvs) or _MASVS_PATTERN.search(meta_masvs))
        pts = 5 if has_masvs else 0
        details.append(("masvs_category_mapped", pts))
        total += pts

        # +5 — Clean formatting (no raw JSON dumps)
        combined = title + " " + description + " " + remediation
        no_raw_json = not _has_raw_json(combined)
        pts = 5 if no_raw_json else 0
        details.append(("no_raw_json_in_report", pts))
        total += pts

        return min(total, 25), details

    # ------------------------------------------------------------------
    # Recommendation builder
    # ------------------------------------------------------------------

    def _build_recommendations(
        self,
        validity: list[Criterion],
        impact: list[Criterion],
        evidence: list[Criterion],
        presentation: list[Criterion],
    ) -> list[str]:
        """Derive actionable recommendations from zero-point criteria."""
        recommendations: list[str] = []

        missed: dict[str, str] = {
            # validity
            "static_evidence_present": (
                "Add static evidence: include code snippets, regex matches, or decompiled "
                "source references in the 'evidence' list."
            ),
            "dynamic_verification_proof": (
                "Add dynamic verification: set verification_status='confirmed' and provide "
                "execution_proof in metadata (process ID, timestamp, command output)."
            ),
            "three_llm_cross_validated": (
                "Run 3-LLM cross-validation (cross_validate_findings) and set "
                "metadata.cross_validated=True."
            ),
            "not_in_fp_pattern_list": (
                "Remove mock/stub/placeholder language from title or description — "
                "this finding resembles a known false-positive pattern."
            ),
            "cvss3_vector_valid": (
                "Provide a valid CVSS 3.1 vector string (cvss3_vector) in the format "
                "CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_."
            ),
            # impact
            "business_impact_described": (
                "Expand the description (>50 chars) to explain the business impact: "
                "what data, accounts, or user actions are affected."
            ),
            "attack_chain_gt2_steps": (
                "Document the full attack chain with at least 3 AttackVector steps "
                "in the 'attack_chain' field."
            ),
            # evidence
            "poc_code_present": (
                "Include a working PoC code snippet in the 'poc_code' field that "
                "demonstrates exploitability."
            ),
            "reproduction_steps_gt3": (
                "Add more than 3 reproduction steps to the 'evidence' list."
            ),
            "media_reference_present": (
                "Attach a screenshot or screen recording and reference it in evidence "
                "(e.g., 'screenshot: screen_capture.png')."
            ),
            "code_location_file_line": (
                "Add the exact source file and line number to evidence "
                "(e.g., 'LoginActivity.java:142')."
            ),
            "mitre_or_cwe_mapping": (
                "Map this finding to a CWE ID (cwe_id) or MITRE ATT&CK technique "
                "(mitre_technique, e.g., T1552.001)."
            ),
            # presentation
            "title_format_component_type_impact": (
                "Rewrite the title in the format: [Component] VulnType — Business Impact "
                "(e.g., '[LoginActivity] Hardcoded Credential — Account Takeover')."
            ),
            "description_length_%d_chars": (
                "Write a description between 100 and 5000 characters. Be concise but include "
                "context, root cause, and impact."
            ),
            "remediation_suggestion_present": (
                "Add a remediation suggestion (>20 chars) in the 'remediation' field."
            ),
            "masvs_category_mapped": (
                "Set masvs_category to the relevant MASVS 2.1 identifier (e.g., 'MASVS-CRYPTO-1')."
            ),
            "no_raw_json_in_report": (
                "Remove raw JSON dumps from title, description, or remediation fields. "
                "Summarise data in plain prose."
            ),
        }

        for dim_name, dim_details in [
            ("Validity", validity),
            ("Impact", impact),
            ("Evidence", evidence),
            ("Presentation", presentation),
        ]:
            for criterion, pts in dim_details:
                if pts == 0:
                    # Attempt exact match first, then prefix match for dynamic keys
                    rec = missed.get(criterion)
                    if rec is None:
                        for key, msg in missed.items():
                            if criterion.startswith(key.split("_")[0]) and criterion.startswith(
                                key.rstrip("_0123456789")
                            ):
                                rec = msg
                                break
                    if rec:
                        recommendations.append(f"[{dim_name}] {rec}")

        return recommendations

    # ------------------------------------------------------------------
    # Conversion helper
    # ------------------------------------------------------------------

    @staticmethod
    def _unified_to_dict(finding: UnifiedFinding) -> dict[str, Any]:
        """Convert a UnifiedFinding Pydantic model to a plain dict for scoring."""
        # Pydantic v2
        try:
            d = finding.model_dump(mode="python")
        except AttributeError:
            # Pydantic v1 fallback
            d = finding.dict()

        # Normalise attack_chain: convert AttackVector objects to dicts if needed
        chain = d.get("attack_chain") or []
        if chain and not isinstance(chain[0], dict):
            try:
                d["attack_chain"] = [
                    av.model_dump() if hasattr(av, "model_dump") else vars(av) for av in chain
                ]
            except Exception:
                d["attack_chain"] = []

        return d


def apply_quality_scores(findings: list, scorer: FindingQualityScorer) -> dict:
    """H1 pipeline 接线: 给 findings 加 quality_score + submit_decision (in-place), 返回统计。

    fp_suppression 过滤误报后, FQS 给保留的 finding 打质量分 (validity/impact/evidence/
    presentation) + submit_decision 帮助提交决策 (H1 三模块协作: fp→FQS→CrossValidator)。
    单个 finding score 失败不中断整批 (接线韧性)。返回 {scored, submit_worthy}。
    """
    scored = 0
    submit_worthy = 0
    for d in findings:
        try:
            r = scorer.score(d)
            d["quality_score"] = r.total_score
            d["submit_decision"] = r.submit_decision
            scored += 1
            if r.passed:
                submit_worthy += 1
        except Exception:
            # 单个 finding 打分失败吞掉, 不中断整批
            continue
    return {"scored": scored, "submit_worthy": submit_worthy}


def _recover_evidence_list(evidence: Any) -> list[str]:
    """把 reporting.UnifiedFinding.evidence(str) 恢复为真 list, 避免 FQS `list(str)` 按字符拆。

    codex 真实运行证实: 裸传 str → list("a.java:42") 按字符拆 → reproduction 假得分 +
    code_location 漏检。恢复策略: list 透传 / stringified-list 解析 / 换行拆 / 单元素包装。
    """
    if isinstance(evidence, list):
        return [str(x) for x in evidence]
    s = str(evidence or "").strip()
    if not s:
        return []
    if s.startswith("[") and s.endswith("]"):
        try:
            import ast

            parsed = ast.literal_eval(s)
            if isinstance(parsed, (list, tuple)):
                return [str(x) for x in parsed]
        except (ValueError, SyntaxError):
            pass
    if "\n" in s:
        return [ln.strip() for ln in s.splitlines() if ln.strip()]
    return [s]


def unified_to_score_dict(finding: Any) -> dict[str, Any]:
    """把 reporting.UnifiedFinding(@dataclass) 转成 FQS.score() 期望的 scoring dict。

    阻抗失配(三路异构交叉验证确认): reporting dataclass(evidence:str, cvss_score) 与
    FQS 期望(dict, evidence:list, cvss3_score)不匹配, score_unified 用 model_dump 仅支持
    Pydantic。本适配器归一化:
    - severity Enum → str 值(FQS 内部 .upper())
    - evidence str → 恢复的 list(避免 char-split bug)
    - cvss_score → cvss3_score(FQS _score_impact 读 cvss3_score)
    - 合并 raw_data(若 full_scan 填充, 通常为 None)以覆盖 poc_code/metadata/attack_chain 维度
    dataclass 字段(verification_status 等)为权威, 覆盖 raw_data 中的陈旧值。
    """
    raw = getattr(finding, "raw_data", None)
    d: dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
    sev = getattr(finding, "severity", "")
    d.update(
        {
            "title": getattr(finding, "title", "") or "",
            "severity": getattr(sev, "value", sev),
            "description": getattr(finding, "description", "") or "",
            "cwe_id": getattr(finding, "cwe_id", "") or "",
            "remediation": getattr(finding, "remediation", "") or "",
            "file_path": getattr(finding, "file_path", "") or "",
            "verification_status": getattr(finding, "verification_status", "") or "unverified",
        }
    )
    # evidence: 优先 raw_data 已有的 list, 否则从 dataclass str 字段恢复
    if not isinstance(d.get("evidence"), list) or not d.get("evidence"):
        d["evidence"] = _recover_evidence_list(getattr(finding, "evidence", ""))
    # cvss_score(dataclass) → cvss3_score(FQS 读的 key), 不覆盖 raw 已有的 cvss3_score
    cvss = getattr(finding, "cvss_score", None)
    if cvss is not None and d.get("cvss3_score") is None:
        d["cvss3_score"] = cvss
    return d


def apply_quality_scores_to_unified(findings: list, scorer: FindingQualityScorer) -> dict:
    """H1 pipeline 全 findings 接线: 给 reporting.UnifiedFinding(dataclass) 打质量分。

    apply_quality_scores(dict 版)只接 secret_scan; 本函数接 full_scan.py 的 unified_findings
    (reporting dataclass 列表)。经 unified_to_score_dict 适配后 FQS 打分, setattr 回写
    quality_score + submit_decision(dataclass 已加字段)。单个失败不中断整批(接线韧性)。
    返回 {scored, submit_worthy}。
    """
    scored = 0
    submit_worthy = 0
    for f in findings:
        try:
            r = scorer.score(unified_to_score_dict(f))
            f.quality_score = r.total_score
            f.submit_decision = r.submit_decision
            scored += 1
            if r.passed:
                submit_worthy += 1
        except Exception:
            continue
    return {"scored": scored, "submit_worthy": submit_worthy}
