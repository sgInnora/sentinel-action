"""ComplianceStage — MASVS 2.1 + 6-framework compliance mapping pipeline stage.

Wires the existing (but previously unwired) MASVS analyzers and ComplianceMapper into
the analysis pipeline so every APK run produces:

  context.masvs_results    — per-category MASVS 2.1 scores / findings
  context.compliance_matrix — 6-framework cross-mapping report (ComplianceReport.to_dict())

Design decisions
----------------
1. **Soft imports**: all MASVS + compliance_mapper imports are wrapped in try/except so
   the stage degrades gracefully when optional deps are absent.
2. **backend_status="static"**: all MASVS findings come from static file analysis;
   no live API is called. Normalised to "real" by context.add_vulnerability (P2-3).
3. **APK-only meaningful**: MASVS is Mobile Application Security — for non-APK targets
   the stage records empty results and returns immediately (should_skip skips
   non-APK targets unless explicitly configured otherwise, but execute() also guards).
4. **MASVS analyzer routing**: analyzers have heterogeneous interfaces:
   - CRYPTO: `analyzer.analyze(source_code, file_path=fpath)` — iterates text files
   - STORAGE: `analyzer.analyze(apk_path)` — direct APK zip
   - AUTH/NETWORK: `result["summary"]["compliance_score"]` (nested score) + need jadx
   - PLATFORM/CODE: returns a dataclass (PlatformAnalysisResult / CodeAnalysisResult)
     with `.failed`/`.warnings` (List[SecurityFinding]) and `.compliance_score` property
   - PRIVACY: async `await analyzer.analyze_apk(apk_path)`, score key = `privacy_score`
   - RESILIENCE: async `await analyzer.analyze_apk(apk_path)`, score key = `overall_score`
5. **No fake 100.0 defaults (anti-deception)**: when the real score key is absent, we
   record `score_unavailable=True` instead of defaulting to 100.0. 100.0 only appears
   when the analyzer genuinely computes it.
6. **Placement in DAG**: Layer 4 (after cross_validation, before report).

HONEST degradation note
-----------------------
AUTH/NETWORK require jadx-decompiled Java source tree; the pipeline UnpackStage does
only APK-as-zip extraction (no jadx). Those two analyzers are skipped whenever the
unpacked_dir contains no .java/.kt files. They will activate automatically once a
JadxStage is added to the pipeline.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

from ..context import PipelineContext, TargetType, VulnerabilityInfo
from .base import BasePipelineStage


logger = logging.getLogger(__name__)

# ── optional MASVS analyzer imports ────────────────────────────────────────────
try:
    from src.analyzers_unified.masvs.masvs_crypto_analyzer import MASVSCryptoAnalyzer

    _HAS_CRYPTO = True
except ImportError:
    MASVSCryptoAnalyzer = None  # type: ignore[assignment,misc]
    _HAS_CRYPTO = False

try:
    from src.analyzers_unified.masvs.masvs_storage_analyzer import MASVSStorageAnalyzer

    _HAS_STORAGE = True
except ImportError:
    MASVSStorageAnalyzer = None  # type: ignore[assignment,misc]
    _HAS_STORAGE = False

try:
    from src.analyzers_unified.masvs.masvs_auth_analyzer import MASVSAuthAnalyzer

    _HAS_AUTH = True
except ImportError:
    MASVSAuthAnalyzer = None  # type: ignore[assignment,misc]
    _HAS_AUTH = False

try:
    from src.analyzers_unified.masvs.masvs_network_analyzer import MASVSNetworkAnalyzer

    _HAS_NETWORK = True
except ImportError:
    MASVSNetworkAnalyzer = None  # type: ignore[assignment,misc]
    _HAS_NETWORK = False

try:
    from src.analyzers_unified.masvs.masvs_platform_analyzer import (
        MASVSPlatformAnalyzer,
        PlatformAnalysisResult,
    )
    from src.analyzers_unified.masvs.masvs_platform_analyzer import (
        SecurityFinding as PlatformSecurityFinding,
    )

    _HAS_PLATFORM = True
except ImportError:
    MASVSPlatformAnalyzer = None  # type: ignore[assignment,misc]
    PlatformAnalysisResult = None  # type: ignore[assignment,misc]
    PlatformSecurityFinding = None  # type: ignore[assignment,misc]
    _HAS_PLATFORM = False

try:
    from src.analyzers_unified.masvs.masvs_code_analyzer import (
        CodeAnalysisResult,
        MASVSCodeAnalyzer,
    )
    from src.analyzers_unified.masvs.masvs_code_analyzer import (
        SecurityFinding as CodeSecurityFinding,
    )

    _HAS_CODE = True
except ImportError:
    MASVSCodeAnalyzer = None  # type: ignore[assignment,misc]
    CodeAnalysisResult = None  # type: ignore[assignment,misc]
    CodeSecurityFinding = None  # type: ignore[assignment,misc]
    _HAS_CODE = False

try:
    from src.analyzers_unified.masvs.masvs_privacy_analyzer import MASVSPrivacyAnalyzer

    _HAS_PRIVACY = True
except ImportError:
    MASVSPrivacyAnalyzer = None  # type: ignore[assignment,misc]
    _HAS_PRIVACY = False

try:
    from src.analyzers_unified.masvs.masvs_resilience_analyzer import MASVSResilienceAnalyzer

    _HAS_RESILIENCE = True
except ImportError:
    MASVSResilienceAnalyzer = None  # type: ignore[assignment,misc]
    _HAS_RESILIENCE = False

# ── optional compliance mapper import ──────────────────────────────────────────
try:
    from src.analyzers_unified.ai.agentic_workflow.compliance_mapper import ComplianceMapper

    _HAS_COMPLIANCE_MAPPER = True
except ImportError:
    ComplianceMapper = None  # type: ignore[assignment,misc]
    _HAS_COMPLIANCE_MAPPER = False

# Text extensions suitable for in-memory crypto / auth / network pattern scan.
_TEXT_EXTS = (".java", ".kt", ".smali", ".js", ".xml", ".properties", ".gradle")
_MAX_CRYPTO_FILES = 500
_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB per file


def _collect_text_files(root: str) -> List[str]:
    """Collect text-source files from unpacked directory for per-file analyzers."""
    out: List[str] = []
    for dirpath, _dirs, fnames in os.walk(root):
        for fname in fnames:
            if fname.lower().endswith(_TEXT_EXTS):
                out.append(os.path.join(dirpath, fname))
                if len(out) >= _MAX_CRYPTO_FILES:
                    return out
    return out


def _security_finding_to_dict(finding: Any) -> Dict[str, Any]:
    """Convert a SecurityFinding dataclass (PLATFORM/CODE) to a plain dict.

    SecurityFinding fields: requirement_id, category (Enum), severity (StrEnum),
    title, description, location, evidence, remediation, cwe_id, owasp_mobile.
    Severity is a StrEnum — str(severity) == severity.value == "high" etc.
    """
    return {
        "requirement_id": getattr(finding, "requirement_id", ""),
        "title": getattr(finding, "title", ""),
        "description": getattr(finding, "description", ""),
        # StrEnum: str(severity) already gives "high"/"critical" etc.
        "risk_level": str(getattr(finding, "severity", "medium")),
        "location": getattr(finding, "location", ""),
        "evidence": getattr(finding, "evidence", ""),
        "cwe_id": getattr(finding, "cwe_id", None),
    }


def _masvs_findings_to_vulns(
    findings: List[Dict[str, Any]],
    category_name: str,
    stage_source: str = "compliance",
) -> List[VulnerabilityInfo]:
    """Convert MASVS finding dicts to VulnerabilityInfo with backend_status=static."""
    vulns: List[VulnerabilityInfo] = []
    for i, f in enumerate(findings):
        risk = str(f.get("risk_level", f.get("severity", "medium"))).upper()
        # Normalize risk names: CRITICAL/HIGH/MEDIUM/LOW/INFO
        sev_map = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "INFO": "INFO",
        }
        severity = sev_map.get(risk, "MEDIUM")
        req_id = str(f.get("requirement_id", f.get("req_id", f"MASVS-{category_name}-{i}")))
        vuln = VulnerabilityInfo(
            vuln_id=f"MASVS-{category_name}-{req_id}",
            title=str(f.get("title", f"MASVS-{category_name} finding")),
            severity=severity,
            description=str(f.get("description", "")),
            location=str(f.get("location", f.get("file_path", ""))),
            evidence=(
                "; ".join(f.get("evidence", []))
                if isinstance(f.get("evidence"), list)
                else str(f.get("evidence", ""))
            ),
            stage_source=stage_source,
            confidence=float(f.get("confidence", 0.7)),
            cwe_id=str(f.get("cwe_id", "")) if f.get("cwe_id") else "",
            verified=False,
            backend_status="static",  # P2-3 tri-state: static → real
        )
        vulns.append(vuln)
    return vulns


class ComplianceStage(BasePipelineStage):
    """MASVS 2.1 (8 categories) + 6-framework compliance mapping stage.

    Runs after CrossValidationStage (layer 4) so all findings from prior stages
    are available for compliance_mapper cross-mapping.
    """

    name = "compliance"
    description = "MASVS 2.1 8-category audit + 6-framework compliance matrix"
    required = False  # Degradation is safe; report stage handles absent data

    def should_skip(self, context: PipelineContext) -> bool:
        """Skip if base conditions met, OR if no APK/unpacked input is available."""
        if super().should_skip(context):
            return True
        # If no APK and no unpacked dir, there's nothing to analyze
        is_apk = context.target_type == TargetType.APK
        has_apk_file = (
            context.target_path
            and os.path.isfile(context.target_path)
            and context.target_path.lower().endswith(".apk")
        )
        has_unpacked = bool(context.unpacked_dir and os.path.isdir(context.unpacked_dir))
        if not is_apk and not has_apk_file and not has_unpacked:
            self.logger.info("ComplianceStage: non-APK target with no unpacked dir — skipping")
            return True
        return False

    async def execute(self, context: PipelineContext) -> PipelineContext:
        apk_path = (
            context.target_path
            if (
                context.target_path
                and context.target_path.lower().endswith(".apk")
                and os.path.isfile(context.target_path)
            )
            else None
        )
        unpacked_dir = (
            context.unpacked_dir
            if (context.unpacked_dir and os.path.isdir(context.unpacked_dir))
            else None
        )

        masvs_results: Dict[str, Any] = {}
        all_findings_for_mapper: List[Dict[str, Any]] = []

        # ── 1. CRYPTO ──────────────────────────────────────────────────────────
        masvs_results["CRYPTO"] = await self._run_crypto(
            context, unpacked_dir, all_findings_for_mapper
        )

        # ── 2. STORAGE ─────────────────────────────────────────────────────────
        masvs_results["STORAGE"] = await self._run_storage(
            context, apk_path, all_findings_for_mapper
        )

        # ── 3. AUTH ────────────────────────────────────────────────────────────
        masvs_results["AUTH"] = await self._run_auth(context, unpacked_dir, all_findings_for_mapper)

        # ── 4. NETWORK ─────────────────────────────────────────────────────────
        masvs_results["NETWORK"] = await self._run_network(
            context, unpacked_dir, all_findings_for_mapper
        )

        # ── 5. PLATFORM ────────────────────────────────────────────────────────
        masvs_results["PLATFORM"] = await self._run_platform(
            context, apk_path, all_findings_for_mapper
        )

        # ── 6. CODE ────────────────────────────────────────────────────────────
        masvs_results["CODE"] = await self._run_code(context, apk_path, all_findings_for_mapper)

        # ── 7. PRIVACY ─────────────────────────────────────────────────────────
        masvs_results["PRIVACY"] = await self._run_privacy(
            context, apk_path, all_findings_for_mapper
        )

        # ── 8. RESILIENCE ──────────────────────────────────────────────────────
        masvs_results["RESILIENCE"] = await self._run_resilience(
            context, apk_path, all_findings_for_mapper
        )

        # ── 9. 6-framework compliance matrix ───────────────────────────────────
        compliance_matrix = self._run_compliance_mapper(context, all_findings_for_mapper)

        context.masvs_results = masvs_results
        context.compliance_matrix = compliance_matrix

        # Runtime summary for StageRecord
        total_findings = sum(
            r.get("total_findings", 0) for r in masvs_results.values() if isinstance(r, dict)
        )
        context.runtime_data["compliance"] = {
            "categories_run": len(
                [v for v in masvs_results.values() if isinstance(v, dict) and not v.get("skipped")]
            ),
            "total_masvs_findings": total_findings,
            "compliance_matrix_gaps": (
                len(compliance_matrix.get("gaps", [])) if isinstance(compliance_matrix, dict) else 0
            ),
            "backend_status": "static",
        }
        self.logger.info(
            f"Compliance stage: {total_findings} MASVS findings, "
            f"{context.runtime_data['compliance']['compliance_matrix_gaps']} compliance gaps"
        )
        return context

    # ── per-category runners ───────────────────────────────────────────────────

    async def _run_crypto(
        self,
        context: PipelineContext,
        unpacked_dir: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_CRYPTO or MASVSCryptoAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSCryptoAnalyzer not available"}
        if not unpacked_dir:
            return {"skipped": True, "skipped_reason": "no unpacked_dir for source scan"}

        analyzer = MASVSCryptoAnalyzer()
        text_files = _collect_text_files(unpacked_dir)
        if not text_files:
            return {"skipped": True, "skipped_reason": "no source files found in unpacked_dir"}

        combined_findings: List[Dict[str, Any]] = []
        # Accumulate compliance score across files; track files where analyzer
        # returned a real score vs. no score.
        score_values: List[float] = []
        files_scanned = 0
        try:
            for fpath in text_files:
                try:
                    sz = os.path.getsize(fpath)
                    if sz > _MAX_FILE_BYTES:
                        continue
                    with open(fpath, encoding="utf-8", errors="ignore") as fh:
                        source = fh.read()
                    result = analyzer.analyze(source, file_path=fpath)
                    combined_findings.extend(result.get("findings", []))
                    # compliance_score is a top-level key for crypto analyzer
                    raw_score = result.get("compliance_score")
                    if raw_score is not None:
                        score_values.append(float(raw_score))
                    files_scanned += 1
                except OSError:
                    continue
        except Exception as e:
            self.logger.warning(f"CRYPTO analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

        for v in _masvs_findings_to_vulns(combined_findings, "CRYPTO"):
            context.add_vulnerability(v)
        all_findings.extend(combined_findings)

        result_data: Dict[str, Any] = {
            "total_findings": len(combined_findings),
            "files_scanned": files_scanned,
            "backend_status": "static",
        }
        if score_values:
            result_data["compliance_score"] = round(sum(score_values) / len(score_values), 2)
        else:
            result_data["score_unavailable"] = True
        return result_data

    async def _run_storage(
        self,
        context: PipelineContext,
        apk_path: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_STORAGE or MASVSStorageAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSStorageAnalyzer not available"}
        if not apk_path:
            return {"skipped": True, "skipped_reason": "no APK file for storage analysis"}
        try:
            analyzer = MASVSStorageAnalyzer()
            result = analyzer.analyze(apk_path)
            if result.get("status") == "error":
                return {"skipped": True, "skipped_reason": result.get("error", "unknown")}
            findings = result.get("findings", [])
            for v in _masvs_findings_to_vulns(findings, "STORAGE"):
                context.add_vulnerability(v)
            all_findings.extend(findings)
            result_data: Dict[str, Any] = {
                "total_findings": len(findings),
                "backend_status": "static",
            }
            # STORAGE: top-level "compliance_score"
            raw_score = result.get("compliance_score")
            if raw_score is not None:
                result_data["compliance_score"] = float(raw_score)
            else:
                result_data["score_unavailable"] = True
            return result_data
        except Exception as e:
            self.logger.warning(f"STORAGE analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    async def _run_auth(
        self,
        context: PipelineContext,
        unpacked_dir: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_AUTH or MASVSAuthAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSAuthAnalyzer not available"}
        if not unpacked_dir:
            return {"skipped": True, "skipped_reason": "no unpacked_dir for auth scan"}
        # MASVSAuthAnalyzer.analyze(decompiled_dir) needs Java/Kotlin source tree.
        # The unpacked_dir from UnpackStage is an APK zip extract (no .java).
        # Skip gracefully and document the reason honestly.
        has_java = any(
            fname.endswith((".java", ".kt"))
            for _, _, fnames in os.walk(unpacked_dir)
            for fname in fnames
        )
        if not has_java:
            return {
                "skipped": True,
                "skipped_reason": (
                    "unpacked_dir contains no .java/.kt files; "
                    "AUTH analyzer requires jadx-decompiled source tree"
                ),
            }
        try:
            analyzer = MASVSAuthAnalyzer()
            result = analyzer.analyze(unpacked_dir)
            findings = result.get("findings", [])
            for v in _masvs_findings_to_vulns(findings, "AUTH"):
                context.add_vulnerability(v)
            all_findings.extend(findings)
            result_data: Dict[str, Any] = {
                "total_findings": len(findings),
                "backend_status": "static",
            }
            # AUTH: score is nested inside "summary" dict
            raw_score = result.get("summary", {}).get("compliance_score")
            if raw_score is not None:
                result_data["compliance_score"] = float(raw_score)
            else:
                result_data["score_unavailable"] = True
            return result_data
        except Exception as e:
            self.logger.warning(f"AUTH analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    async def _run_network(
        self,
        context: PipelineContext,
        unpacked_dir: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_NETWORK or MASVSNetworkAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSNetworkAnalyzer not available"}
        if not unpacked_dir:
            return {"skipped": True, "skipped_reason": "no unpacked_dir for network scan"}
        has_java = any(
            fname.endswith((".java", ".kt"))
            for _, _, fnames in os.walk(unpacked_dir)
            for fname in fnames
        )
        if not has_java:
            return {
                "skipped": True,
                "skipped_reason": (
                    "unpacked_dir contains no .java/.kt files; "
                    "NETWORK analyzer requires jadx-decompiled source tree"
                ),
            }
        try:
            analyzer = MASVSNetworkAnalyzer()
            result = analyzer.analyze(unpacked_dir)
            findings = result.get("findings", [])
            for v in _masvs_findings_to_vulns(findings, "NETWORK"):
                context.add_vulnerability(v)
            all_findings.extend(findings)
            result_data: Dict[str, Any] = {
                "total_findings": len(findings),
                "backend_status": "static",
            }
            # NETWORK: same as AUTH — score nested inside "summary"
            raw_score = result.get("summary", {}).get("compliance_score")
            if raw_score is not None:
                result_data["compliance_score"] = float(raw_score)
            else:
                result_data["score_unavailable"] = True
            return result_data
        except Exception as e:
            self.logger.warning(f"NETWORK analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    async def _run_platform(
        self,
        context: PipelineContext,
        apk_path: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_PLATFORM or MASVSPlatformAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSPlatformAnalyzer not available"}
        if not apk_path:
            return {"skipped": True, "skipped_reason": "no APK file for platform analysis"}
        try:
            analyzer = MASVSPlatformAnalyzer(apk_path=apk_path)
            # Returns PlatformAnalysisResult dataclass (NOT a dict)
            result = analyzer.analyze()
            # Extract findings from failed + warnings (List[SecurityFinding dataclass])
            raw_findings = list(result.failed) + list(result.warnings)
            findings_dicts = [_security_finding_to_dict(f) for f in raw_findings]
            for v in _masvs_findings_to_vulns(findings_dicts, "PLATFORM"):
                context.add_vulnerability(v)
            all_findings.extend(findings_dicts)
            # compliance_score is a @property — access directly (not via __dict__)
            score = result.compliance_score
            return {
                "total_findings": len(findings_dicts),
                "compliance_score": round(score, 2),
                "passed": len(result.passed),
                "failed": len(result.failed),
                "warnings": len(result.warnings),
                "backend_status": "static",
            }
        except Exception as e:
            self.logger.warning(f"PLATFORM analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    async def _run_code(
        self,
        context: PipelineContext,
        apk_path: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_CODE or MASVSCodeAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSCodeAnalyzer not available"}
        if not apk_path:
            return {"skipped": True, "skipped_reason": "no APK file for code analysis"}
        try:
            analyzer = MASVSCodeAnalyzer(apk_path=apk_path)
            # Returns CodeAnalysisResult dataclass (NOT a dict)
            result = analyzer.analyze()
            # Extract findings from failed + warnings (List[SecurityFinding dataclass])
            raw_findings = list(result.failed) + list(result.warnings)
            findings_dicts = [_security_finding_to_dict(f) for f in raw_findings]
            for v in _masvs_findings_to_vulns(findings_dicts, "CODE"):
                context.add_vulnerability(v)
            all_findings.extend(findings_dicts)
            # compliance_score is a @property — access directly (not via __dict__)
            score = result.compliance_score
            return {
                "total_findings": len(findings_dicts),
                "compliance_score": round(score, 2),
                "passed": len(result.passed),
                "failed": len(result.failed),
                "warnings": len(result.warnings),
                "backend_status": "static",
            }
        except Exception as e:
            self.logger.warning(f"CODE analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    async def _run_privacy(
        self,
        context: PipelineContext,
        apk_path: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_PRIVACY or MASVSPrivacyAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSPrivacyAnalyzer not available"}
        if not apk_path:
            return {"skipped": True, "skipped_reason": "no APK file for privacy analysis"}
        try:
            analyzer = MASVSPrivacyAnalyzer()
            result = await analyzer.analyze_apk(apk_path)
            if result.get("status") == "error":
                return {"skipped": True, "skipped_reason": result.get("error", "unknown")}
            findings = result.get("findings", [])
            for v in _masvs_findings_to_vulns(findings, "PRIVACY"):
                context.add_vulnerability(v)
            all_findings.extend(findings)
            result_data: Dict[str, Any] = {
                "total_findings": len(findings),
                "backend_status": "static",
            }
            # PRIVACY: score key is "privacy_score" (not "compliance_score")
            raw_score = result.get("privacy_score")
            if raw_score is not None:
                result_data["compliance_score"] = float(raw_score)
            else:
                result_data["score_unavailable"] = True
            return result_data
        except Exception as e:
            self.logger.warning(f"PRIVACY analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    async def _run_resilience(
        self,
        context: PipelineContext,
        apk_path: Optional[str],
        all_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not _HAS_RESILIENCE or MASVSResilienceAnalyzer is None:
            return {"skipped": True, "skipped_reason": "MASVSResilienceAnalyzer not available"}
        if not apk_path:
            return {"skipped": True, "skipped_reason": "no APK file for resilience analysis"}
        try:
            analyzer = MASVSResilienceAnalyzer()
            result = await analyzer.analyze_apk(apk_path)
            if result.get("status") == "error":
                return {"skipped": True, "skipped_reason": result.get("error", "unknown")}
            findings = result.get("findings", [])
            for v in _masvs_findings_to_vulns(findings, "RESILIENCE"):
                context.add_vulnerability(v)
            all_findings.extend(findings)
            result_data: Dict[str, Any] = {
                "total_findings": len(findings),
                "backend_status": "static",
            }
            # RESILIENCE: score key is "overall_score" (not "compliance_score")
            raw_score = result.get("overall_score")
            if raw_score is not None:
                result_data["compliance_score"] = float(raw_score)
            else:
                result_data["score_unavailable"] = True
            return result_data
        except Exception as e:
            self.logger.warning(f"RESILIENCE analyzer error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    def _run_compliance_mapper(
        self,
        context: PipelineContext,
        masvs_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Map all findings (pipeline vulns + MASVS findings) to 6-framework matrix."""
        if not _HAS_COMPLIANCE_MAPPER or ComplianceMapper is None:
            return {"skipped": True, "skipped_reason": "ComplianceMapper not available"}

        # Build a unified finding list: pipeline real vulnerabilities + MASVS findings.
        # ComplianceMapper.map_findings() expects: [{"cwe_id": int, "severity": str, ...}]
        all_for_mapper: List[Dict[str, Any]] = []

        for vuln in context.vulnerabilities:
            cwe_num = 0
            if vuln.cwe_id:
                try:
                    cwe_num = int(str(vuln.cwe_id).replace("CWE-", ""))
                except ValueError:
                    pass
            all_for_mapper.append(
                {
                    "cwe_id": cwe_num,
                    "severity": vuln.severity.lower(),
                    "description": vuln.description or vuln.title,
                    "vuln_id": vuln.vuln_id,
                }
            )

        # Also include raw MASVS findings that may carry cwe_id
        for f in masvs_findings:
            cwe_raw = f.get("cwe_id", f.get("cwe", 0))
            cwe_num = 0
            if cwe_raw:
                try:
                    cwe_num = int(str(cwe_raw).replace("CWE-", ""))
                except ValueError:
                    pass
            if cwe_num:  # only include if there's a real CWE to map
                all_for_mapper.append(
                    {
                        "cwe_id": cwe_num,
                        "severity": str(f.get("risk_level", f.get("severity", "medium"))).lower(),
                        "description": str(f.get("description", f.get("title", ""))),
                    }
                )

        if not all_for_mapper:
            return {
                "skipped": True,
                "skipped_reason": "no findings with CWE IDs to map",
            }

        try:
            mapper = ComplianceMapper()
            report = mapper.map_findings(all_for_mapper)
            return report.to_dict()
        except Exception as e:
            self.logger.warning(f"ComplianceMapper error: {e}")
            return {"skipped": True, "skipped_reason": f"error: {e}"}

    def _get_result_summary(self, context: PipelineContext) -> str:
        s = context.runtime_data.get("compliance", {})
        return (
            f"MASVS categories: {s.get('categories_run', 0)}/8, "
            f"findings: {s.get('total_masvs_findings', 0)}, "
            f"compliance gaps: {s.get('compliance_matrix_gaps', 0)}"
        )
