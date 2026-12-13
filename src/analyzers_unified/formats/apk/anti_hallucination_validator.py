"""Anti-Hallucination Validator for APK findings.

Implements the 10 Iron Rules from CVE1000_ANTI_HALLUCINATION_SOP.md (2026-05-04),
abstracted from rednote 9.28.2 5-round corrections (v1→v2→v3#1→v3#2→v4#1→v4#2).

Reference: ~/Documents/code/tools/cve1000/.planning/CVE1000_ANTI_HALLUCINATION_SOP.md
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class EvidenceTag(StrEnum):
    MEASURED = "measured"
    INFERRED = "inferred"
    SECONDHAND = "secondhand_llm"


class ConfidenceGrade(StrEnum):
    A = "A"
    B = "B"
    C = "C"


@dataclass
class IRViolation:
    rule_id: str
    severity: str
    message: str
    suggestion: str = ""


@dataclass
class ValidationResult:
    confidence_grade: ConfidenceGrade
    hallucination_risk: str
    violations: list[IRViolation] = field(default_factory=list)
    measured_count: int = 0
    inferred_count: int = 0
    secondhand_count: int = 0
    block_disclosure: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidence_grade": self.confidence_grade.value,
            "hallucination_risk": self.hallucination_risk,
            "violations": [
                {
                    "rule": v.rule_id,
                    "severity": v.severity,
                    "message": v.message,
                    "suggestion": v.suggestion,
                }
                for v in self.violations
            ],
            "measured": self.measured_count,
            "inferred": self.inferred_count,
            "secondhand": self.secondhand_count,
            "block_disclosure": self.block_disclosure,
        }


CHINA_DACHANG_SRC_BLACKLIST = {
    "tencent",
    "alibaba",
    "bytedance",
    "baidu",
    "huawei",
    "xiaomi",
    "xiaohongshu",
    "rednote",
    "meituan",
    "pinduoduo",
    "didi",
    "kuaishou",
}

METADATA_TRAP_PATTERNS = [
    "librednqe",
    "libxy_configcenter",
    "libxy_experiment",
    "libchopper",
    "libreact",
    "libhermes",
]


def _classify_data_point(dp: dict[str, Any] | str) -> EvidenceTag:
    if isinstance(dp, str):
        text = dp.lower()
    else:
        text = str(dp.get("evidence_tag") or dp.get("source") or "").lower()
    if (
        "measured" in text
        or "实测" in text
        or "androguard" in text
        or "frida" in text
        or "asan" in text
    ):
        return EvidenceTag.MEASURED
    if "secondhand" in text or "二手" in text or "llm" in text or "cross-check" in text:
        return EvidenceTag.SECONDHAND
    return EvidenceTag.INFERRED


def _check_ir001_metadata_trap(finding: dict[str, Any], result: ValidationResult) -> None:
    """IR-APK-001 元数据陷阱."""
    target = (finding.get("target_so") or finding.get("file") or "").lower()
    has_jni_evidence = any(
        "nm" in str(dp).lower() or "java_" in str(dp).lower()
        for dp in finding.get("data_points", [])
    )
    for trap in METADATA_TRAP_PATTERNS:
        if trap in target and not has_jni_evidence:
            result.violations.append(
                IRViolation(
                    rule_id="IR-APK-001",
                    severity="HIGH",
                    message=f"Target {target} matches metadata-trap pattern '{trap}' without nm/JNI evidence",
                    suggestion="Run: nm -D <so> | grep ' T Java_' before any conclusion",
                )
            )


def _check_ir002_call_chain_depth(finding: dict[str, Any], result: ValidationResult) -> None:
    """IR-APK-002 多层间接调用 (Receiver→Service→Worker→Task ≥3)."""
    chain = finding.get("call_chain") or []
    if not chain:
        return
    if len(chain) < 3:
        result.violations.append(
            IRViolation(
                rule_id="IR-APK-002",
                severity="MEDIUM",
                message=f"Call chain depth {len(chain)} < 3 layers",
                suggestion="Trace at least 3 layers (Receiver→Service→Task) before drawing P0 conclusion",
            )
        )
    inferred_ratio = sum(
        1 for layer in chain if _classify_data_point(layer) != EvidenceTag.MEASURED
    ) / len(chain)
    if inferred_ratio > 0.30:
        result.violations.append(
            IRViolation(
                rule_id="IR-APK-002",
                severity="HIGH",
                message=f"Inferred/secondhand layers in call chain = {inferred_ratio:.0%} (>30%)",
                suggestion="Re-measure layers tagged [推测]/[二手LLM] with grep/decompile before proceeding",
            )
        )


def _check_ir005_reverse_bridge(finding: dict[str, Any], result: ValidationResult) -> None:
    """IR-APK-005 反向桥单 JNI 鉴别."""
    so_size = finding.get("so_size_bytes")
    jni_count = finding.get("jni_export_count")
    if so_size is None or jni_count is None:
        return
    if (
        so_size < 51200
        and jni_count <= 1
        and finding.get("severity_claimed", "").upper() in {"HIGH", "CRITICAL"}
    ):
        result.violations.append(
            IRViolation(
                rule_id="IR-APK-005",
                severity="HIGH",
                message=f"SO size={so_size}B + JNI={jni_count} = reverse-bridge pattern, but severity claimed {finding.get('severity_claimed')}",
                suggestion="Reverse bridge has no attack surface; downgrade to P3 or skip",
            )
        )


def _check_ir006_secondhand_llm(result: ValidationResult) -> None:
    """IR-APK-006 Cross-LLM 二手事实."""
    if result.secondhand_count >= 2 and result.measured_count < result.secondhand_count:
        result.violations.append(
            IRViolation(
                rule_id="IR-APK-006",
                severity="HIGH",
                message=f"Secondhand LLM evidence ({result.secondhand_count}) exceeds measured ({result.measured_count})",
                suggestion="Replace LLM-asserted facts with first-hand nm/strings/grep output",
            )
        )


def _check_ir008_disclosure_channel(finding: dict[str, Any], result: ValidationResult) -> None:
    """IR-APK-008 披露渠道 — 中国大厂 SRC 跳过名单."""
    vendor = (finding.get("vendor") or "").lower()
    channel = (finding.get("disclosure_channel") or "").lower()
    if any(b in vendor for b in CHINA_DACHANG_SRC_BLACKLIST) and "src" in channel:
        result.violations.append(
            IRViolation(
                rule_id="IR-APK-008",
                severity="HIGH",
                message=f"Vendor '{vendor}' on China dachang SRC blacklist (政治化反噬), channel='{channel}'",
                suggestion="Switch channel: broker (Crowdfense/Zerodium) > MITRE > GHSA — never SRC",
            )
        )


def _check_ir010_inference_cascade(result: ValidationResult) -> None:
    """IR-APK-010 假设级联灾难."""
    total = result.measured_count + result.inferred_count + result.secondhand_count
    if total == 0:
        return
    inferred_ratio = (result.inferred_count + result.secondhand_count) / total
    if inferred_ratio > 0.30:
        result.violations.append(
            IRViolation(
                rule_id="IR-APK-010",
                severity="HIGH",
                message=f"Inferred+secondhand ratio = {inferred_ratio:.0%} (>30% threshold)",
                suggestion="Re-do this phase: tag every step [实测/推测/二手], replace inference with measurement",
            )
        )


def _grade(measured: int, inferred: int, secondhand: int) -> ConfidenceGrade:
    if measured >= 3 and secondhand == 0:
        return ConfidenceGrade.A
    if measured >= 2 and inferred <= 1:
        return ConfidenceGrade.B
    return ConfidenceGrade.C


def validate_finding(finding: dict[str, Any]) -> ValidationResult:
    """Validate a single APK vulnerability finding against IR-APK-001..010.

    Required finding fields (best effort; missing fields skip the related rule):
        target_so, file, vendor, disclosure_channel, severity_claimed,
        call_chain (list), data_points (list), so_size_bytes, jni_export_count
    """
    measured = inferred = secondhand = 0
    for dp in finding.get("data_points", []):
        tag = _classify_data_point(dp)
        if tag == EvidenceTag.MEASURED:
            measured += 1
        elif tag == EvidenceTag.SECONDHAND:
            secondhand += 1
        else:
            inferred += 1

    result = ValidationResult(
        confidence_grade=_grade(measured, inferred, secondhand),
        hallucination_risk="low",
        measured_count=measured,
        inferred_count=inferred,
        secondhand_count=secondhand,
    )

    _check_ir001_metadata_trap(finding, result)
    _check_ir002_call_chain_depth(finding, result)
    _check_ir005_reverse_bridge(finding, result)
    _check_ir006_secondhand_llm(result)
    _check_ir008_disclosure_channel(finding, result)
    _check_ir010_inference_cascade(result)

    high_violations = [v for v in result.violations if v.severity == "HIGH"]
    if high_violations:
        result.hallucination_risk = "high"
        result.block_disclosure = True
    elif result.violations:
        result.hallucination_risk = "medium"

    if result.confidence_grade == ConfidenceGrade.C:
        result.block_disclosure = True

    return result


__all__ = [
    "EvidenceTag",
    "ConfidenceGrade",
    "IRViolation",
    "ValidationResult",
    "validate_finding",
    "CHINA_DACHANG_SRC_BLACKLIST",
    "METADATA_TRAP_PATTERNS",
]
