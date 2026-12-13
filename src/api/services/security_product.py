"""Real-backend adapters for the public security-analysis product path.

The legacy API imported a removed ``plugins.security_analyzer`` module and then
installed successful-looking stubs.  This adapter is deliberately fail-closed:
results are returned only when at least one real analyzer completed, and an
empty finding list is represented as unknown risk rather than proof of safety.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List
from uuid import uuid4

from src.api.services.analysis_service import AnalysisService


class SecurityBackendUnavailableError(RuntimeError):
    """No real security backend completed for the requested target."""


_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_SEVERITY_BASE_SCORE = {
    "critical": 95.0,
    "high": 75.0,
    "medium": 45.0,
    "low": 20.0,
    "info": 0.0,
}
_SECRET_IN_OUTPUT = re.compile(
    r"(?i)\b(authorization\s*:\s*bearer|bearer|api[_-]?key|access_token|"
    r"refresh_token|client_secret)\s*[:=]?\s*[^\s,;]+"
)


def _run_risk_assessment(path: str) -> Dict[str, Any]:
    """Lazy import keeps application startup independent from analyzer extras."""
    try:
        from src.analyzers_unified.ai.agentic_workflow.tools_risk_bypass import _run
    except Exception as exc:  # pragma: no cover - optional analyzer runtime
        raise SecurityBackendUnavailableError(f"risk_assessor_import_failed: {exc}") from exc
    return _run(path)


def _extract_findings(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    candidate: Any = result.get("findings", [])
    if isinstance(candidate, dict):
        candidate = candidate.get("findings", [])
    if not isinstance(candidate, list):
        return []
    return [item for item in candidate if isinstance(item, dict)]


def _public_location(value: Any) -> str:
    """Retain useful filename/line evidence without leaking server paths."""
    text = str(value or "").strip()
    if not text:
        return ""
    path_text, separator, suffix = text.partition(":")
    if os.path.isabs(path_text) or "/" in path_text or "\\" in path_text:
        path_text = Path(path_text).name
    return f"{path_text}:{suffix}" if separator else path_text


def _confidence_label(value: Any) -> str:
    if isinstance(value, (int, float)):
        if value >= 0.8:
            return "high"
        if value >= 0.5:
            return "medium"
        return "low"
    text = str(value or "unknown").lower()
    return text if text in {"high", "medium", "low"} else "unknown"


def _evidence_items(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item) for item in value if item not in (None, "")]
    if value in (None, ""):
        return []
    return [str(value)]


def _normalise_finding(item: Dict[str, Any]) -> Dict[str, Any]:
    severity = str(item.get("severity") or item.get("risk_level") or "info").lower()
    if severity not in _SEVERITIES:
        severity = "info"
    title = str(item.get("title") or item.get("name") or "Security finding")
    description = str(item.get("description") or item.get("evidence") or "No description provided")
    file_path = _public_location(item.get("file_path") or item.get("location"))
    line_number = item.get("line_number")
    if line_number and file_path and ":" not in file_path:
        file_path = f"{file_path}:{line_number}"
    stable_key = "|".join((title, severity, str(item.get("cwe_id") or ""), file_path))
    finding_id = str(item.get("id") or hashlib.sha256(stable_key.encode()).hexdigest()[:16])
    normalised: Dict[str, Any] = {
        "id": finding_id,
        "title": title,
        "name": title,
        "severity": severity,
        "description": description,
        "category": str(item.get("category") or item.get("type") or "security"),
        "type": str(item.get("type") or item.get("category") or "other_security"),
        "cwe_id": str(item.get("cwe_id") or ""),
        "file_path": file_path,
        "location": file_path,
        "evidence": _evidence_items(item.get("evidence")),
        "remediation": str(item.get("remediation") or item.get("mitigation") or ""),
        "confidence": _confidence_label(item.get("confidence") or item.get("detection_confidence")),
        "verification_status": str(item.get("verification_status") or "unverified"),
    }
    cvss = item.get("cvss_score", item.get("cvss"))
    if isinstance(cvss, (int, float)):
        normalised["cvss_score"] = max(0.0, min(float(cvss), 10.0))
    return normalised


def _risk(findings: Iterable[Dict[str, Any]]) -> tuple[float, str]:
    findings = list(findings)
    if not findings:
        return 0.0, "unknown"
    scores: List[float] = []
    levels: List[str] = []
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        levels.append(severity)
        score = _SEVERITY_BASE_SCORE.get(severity, 0.0)
        cvss = finding.get("cvss_score")
        if isinstance(cvss, (int, float)):
            score = max(score, float(cvss) * 10.0)
        scores.append(score)
    ordered = ("critical", "high", "medium", "low", "info")
    level = next((candidate for candidate in ordered if candidate in levels), "unknown")
    return round(min(max(scores, default=0.0), 100.0), 1), level


def _public_backend_summary(
    raw: Dict[str, Any], *, mode: str, finding_count: int
) -> Dict[str, Any]:
    summary: Dict[str, Any] = {
        "backend_status": "real",
        "analysis_mode": mode,
        "finding_count": finding_count,
    }
    for key in ("coverage", "findings_summary", "artifact_warnings"):
        if key in raw:
            summary[key] = raw[key]
    execution_evidence = raw.get("execution_evidence")
    if isinstance(execution_evidence, list):
        public_evidence = _public_execution_evidence(execution_evidence)
        summary["execution_evidence"] = public_evidence
        summary["dynamic_execution_receipts"] = len(public_evidence)
    if finding_count == 0:
        summary["interpretation"] = "no_confirmed_findings_not_proof_of_safety"
    return summary


def _first_proof_value(proof: Dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        value = proof.get(key)
        if value not in (None, ""):
            return value
    return None


def _public_execution_evidence(
    evidence: List[Any],
) -> List[Dict[str, Any]]:
    """Keep countable receipts while redacting secrets and bounding output."""
    public: List[Dict[str, Any]] = []
    for receipt in evidence:
        if not isinstance(receipt, dict):
            continue
        proof = receipt.get("execution_proof")
        if not isinstance(proof, dict):
            continue
        process_id = _first_proof_value(proof, ("process_id", "pid"))
        timestamp = _first_proof_value(proof, ("timestamp", "started_at", "executed_at"))
        raw_output = _first_proof_value(proof, ("command_output", "output", "stdout"))
        if process_id is None or timestamp is None or raw_output is None:
            continue
        output = str(raw_output)
        redacted = _SECRET_IN_OUTPUT.sub(r"\1 [REDACTED]", output)
        public.append(
            {
                "tool_name": str(receipt.get("tool_name") or "unknown"),
                **(
                    {"backend_name": str(receipt["backend_name"])}
                    if receipt.get("backend_name")
                    else {}
                ),
                "execution_proof": {
                    "process_id": process_id,
                    "timestamp": str(timestamp),
                    "command_output": redacted[:4000],
                    "command_output_sha256": hashlib.sha256(
                        output.encode("utf-8", errors="replace")
                    ).hexdigest(),
                    "command_output_truncated": len(redacted) > 4000,
                },
            }
        )
    return public


def _completed_result(*, file_id: Any, raw: Dict[str, Any], mode: str) -> Dict[str, Any]:
    now = datetime.now(UTC)
    findings = [_normalise_finding(item) for item in _extract_findings(raw)]
    risk_score, risk_level = _risk(findings)
    malware_findings = [
        finding
        for finding in findings
        if any(
            marker in f"{finding['title']} {finding['category']}".lower()
            for marker in ("malware", "trojan", "ransomware", "spyware")
        )
    ]
    explicit_malware = raw.get("malware_detected")
    malware_detected = (
        bool(malware_findings)
        if malware_findings
        else explicit_malware
        if isinstance(explicit_malware, bool)
        else None
    )
    return {
        "id": f"security-{uuid4().hex}",
        "file_id": str(file_id),
        "analysis_type": "security",
        "status": "completed",
        "created_at": now,
        "completed_at": now,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "vulnerabilities": findings,
        "threats": malware_findings,
        "permissions": [],
        "certificates": [],
        "malware_detected": malware_detected,
        "malware_families": [],
        "suspicious_behaviors": [],
        "masvs_compliance": raw.get("masvs_compliance"),
        "raw_results": _public_backend_summary(raw, mode=mode, finding_count=len(findings)),
        "execution_time": (
            raw.get("scan_time", {}).get("duration_seconds")
            if isinstance(raw.get("scan_time"), dict)
            else None
        ),
        "error_message": None,
    }


async def analyze_security_target(
    file_path: str, *, file_id: Any, file_type: str
) -> Dict[str, Any]:
    """Analyze a supported target with a completed real backend."""
    source = Path(file_path).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"security_target_not_found: {file_path}")

    normalised_type = str(file_type or "").lower().lstrip(".")
    if normalised_type == "apk":
        with tempfile.TemporaryDirectory(prefix="sentinel-security-") as output_dir:
            try:
                raw = await AnalysisService._run_real_analysis(
                    str(source), output_dir, include_device_tools=True
                )
            except Exception as exc:
                if isinstance(exc, SecurityBackendUnavailableError):
                    raise
                raise SecurityBackendUnavailableError(
                    f"deterministic_full_scan_failed: {exc}"
                ) from exc
        coverage = raw.get("coverage") if isinstance(raw, dict) else None
        succeeded = coverage.get("succeeded", 0) if isinstance(coverage, dict) else 0
        if not isinstance(succeeded, (int, float)) or succeeded <= 0:
            raise SecurityBackendUnavailableError("no_successful_security_tools")
        if not _has_valid_dynamic_execution_proof(raw):
            raise SecurityBackendUnavailableError("dynamic_execution_proof_required")
        return _completed_result(
            file_id=file_id,
            raw=raw,
            mode="hybrid_static_dynamic_full_scan",
        )

    if normalised_type not in {"dex", "so", "jar", "smali", "class"}:
        raise ValueError(f"unsupported_security_file_type: {normalised_type}")
    raise SecurityBackendUnavailableError(f"hybrid_security_backend_required_for_{normalised_type}")


def _has_valid_dynamic_execution_proof(raw: Dict[str, Any]) -> bool:
    evidence = raw.get("execution_evidence")
    if not isinstance(evidence, list):
        return False
    pid_keys = {"pid", "process_id"}
    time_keys = {"timestamp", "started_at", "executed_at"}
    output_keys = {"command_output", "output", "stdout"}
    dynamic_markers = {
        "certus",
        "device",
        "dynamic",
        "emulat",
        "gdb",
        "hook",
        "runtime",
        "stnel",
    }
    for receipt in evidence:
        if not isinstance(receipt, dict):
            continue
        tool_name = str(receipt.get("tool_name") or "").lower()
        if not any(marker in tool_name for marker in dynamic_markers):
            continue
        proof = receipt.get("execution_proof")
        if not isinstance(proof, dict):
            continue
        backend_identity = " ".join(
            (
                str(receipt.get("backend_name") or ""),
                str(proof.get("backend_name") or proof.get("backend") or ""),
            )
        ).lower()
        if "frida" in tool_name and not any(
            allowed in f"{tool_name} {backend_identity}" for allowed in ("certus", "stnel")
        ):
            # Public Frida is explicitly banned by the project anti-detection
            # contract. A legacy tool name must prove that it uses Certus/stnel.
            continue
        has_pid = any(proof.get(key) not in (None, "") for key in pid_keys)
        has_time = any(proof.get(key) not in (None, "") for key in time_keys)
        has_output = any(proof.get(key) not in (None, "") for key in output_keys)
        if has_pid and has_time and has_output:
            return True
    return False


def _mechanism(finding: Dict[str, Any], mechanism_type: str) -> Dict[str, Any]:
    evidence = finding.get("evidence")
    evidence_text = evidence[0] if isinstance(evidence, list) and evidence else ""
    match = {
        "location": finding.get("location", ""),
        "evidence": evidence_text,
    }
    return {
        "name": finding.get("title", "Risk-control detection"),
        "type": mechanism_type,
        "severity": finding.get("severity", "info"),
        "description": str(evidence_text or finding.get("description") or "Detection point"),
        "matches": [match],
        "mitigation": finding.get("remediation", ""),
        "detection_confidence": _confidence_label(finding.get("confidence")),
    }


async def detect_anti_target(file_path: str) -> Dict[str, Any]:
    """Detect anti-analysis/risk-control mechanisms with the real assessor."""
    source = Path(file_path).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"security_target_not_found: {file_path}")
    try:
        raw = await asyncio.to_thread(_run_risk_assessment, str(source))
    except SecurityBackendUnavailableError:
        raise
    except Exception as exc:
        raise SecurityBackendUnavailableError(f"risk_assessment_failed: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("backend_status") != "real" or not raw.get("success"):
        error = (
            raw.get("error", "risk_assessor_unavailable")
            if isinstance(raw, dict)
            else "invalid_backend_result"
        )
        raise SecurityBackendUnavailableError(str(error))

    result: Dict[str, Any] = {
        "backend_status": "real",
        "analysis_mode": raw.get("mode", "string_pattern_static"),
        "anti_root_mechanisms": [],
        "anti_emulator_mechanisms": [],
        "device_fingerprinting_mechanisms": [],
        "other_security_mechanisms": [],
        "security_risk_summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        },
        "poc_suggestions": [],
        "security_recommendations": [],
    }
    for item in _extract_findings(raw):
        finding = _normalise_finding(item)
        detection_type = str(item.get("detection_type") or "").upper()
        if "ROOT" in detection_type:
            bucket, mechanism_type = "anti_root_mechanisms", "anti_root"
        elif "EMULATOR" in detection_type or "VIRTUAL" in detection_type:
            bucket, mechanism_type = "anti_emulator_mechanisms", "anti_emulator"
        elif "DEVICE" in detection_type or "FINGERPRINT" in detection_type:
            bucket, mechanism_type = (
                "device_fingerprinting_mechanisms",
                "device_fingerprinting",
            )
        else:
            bucket, mechanism_type = "other_security_mechanisms", "other_security"
        result[bucket].append(_mechanism(finding, mechanism_type))
        result["security_risk_summary"][finding["severity"]] += 1
    result["finding_count"] = sum(result["security_risk_summary"].values())
    if result["finding_count"] == 0:
        result["interpretation"] = "no_confirmed_findings_not_proof_of_safety"
    return result


def _report_findings(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    direct = payload.get("findings")
    if isinstance(direct, list):
        return [_normalise_finding(item) for item in direct if isinstance(item, dict)]
    items: List[Dict[str, Any]] = []
    for bucket in (
        "anti_root_mechanisms",
        "anti_emulator_mechanisms",
        "device_fingerprinting_mechanisms",
        "other_security_mechanisms",
    ):
        for item in payload.get(bucket, []) or []:
            if isinstance(item, dict):
                items.append(_normalise_finding(item))
    return items


def generate_report_payload(findings: Dict[str, Any], *, target: str) -> Dict[str, Any]:
    """Generate a real Markdown report from persisted, scoped findings."""
    try:
        from src.analyzers_unified.reporting.security_report_generator import (
            generate_security_report,
        )
    except Exception as exc:  # pragma: no cover - optional reporting runtime
        raise SecurityBackendUnavailableError(f"security_reporter_import_failed: {exc}") from exc
    content = generate_security_report(
        _report_findings(findings), target=str(target), format="markdown"
    )
    return {
        "backend_status": "real",
        "format": "markdown",
        "target": str(target),
        "content": content,
    }


__all__ = [
    "SecurityBackendUnavailableError",
    "analyze_security_target",
    "detect_anti_target",
    "generate_report_payload",
]
