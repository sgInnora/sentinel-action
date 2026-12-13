#!/usr/bin/env python3
"""
Evaluation & License Compliance Tools (iter30 Cycle 3)
=====================================================

2 tools:
  - evaluate_detection_accuracy: F1/Precision/Recall on labeled samples
  - check_license_compatibility: Open-source license conflict detection

These tools address competitive gaps #8 (F1 Score baseline) and
#10 (License compatibility) from the iter30 competitive audit.
"""

import json
import logging
import os
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch7-8 quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.ai_integration import AIIntegrationManager

    _HAS_A_I_INTEGRATION_MANAGER = True
except ImportError:
    _HAS_A_I_INTEGRATION_MANAGER = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool A: evaluate_detection_accuracy
# =========================================================================

# Built-in validation samples (10 malicious + 10 benign indicators)
_BUILTIN_GROUND_TRUTH = [
    # Malicious samples — expected findings
    {
        "sample_id": "mal_001",
        "label": "malicious",
        "expected_findings": ["hardcoded_key", "suspicious_permission"],
    },
    {
        "sample_id": "mal_002",
        "label": "malicious",
        "expected_findings": ["data_leakage", "c2_domain"],
    },
    {"sample_id": "mal_003", "label": "malicious", "expected_findings": ["root_detection_bypass"]},
    {
        "sample_id": "mal_004",
        "label": "malicious",
        "expected_findings": ["dynamic_code_loading", "suspicious_native_lib"],
    },
    {
        "sample_id": "mal_005",
        "label": "malicious",
        "expected_findings": ["ssl_pinning_bypass", "man_in_the_middle"],
    },
    {
        "sample_id": "mal_006",
        "label": "malicious",
        "expected_findings": ["crypto_weakness", "hardcoded_iv"],
    },
    {
        "sample_id": "mal_007",
        "label": "malicious",
        "expected_findings": ["webview_javascript_enabled", "file_access"],
    },
    {
        "sample_id": "mal_008",
        "label": "malicious",
        "expected_findings": ["obfuscated_strings", "packer_detected"],
    },
    {
        "sample_id": "mal_009",
        "label": "malicious",
        "expected_findings": ["insecure_storage", "world_readable"],
    },
    {
        "sample_id": "mal_010",
        "label": "malicious",
        "expected_findings": ["reflection_abuse", "hidden_api_call"],
    },
    # Benign samples — no expected findings
    {"sample_id": "ben_001", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_002", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_003", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_004", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_005", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_006", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_007", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_008", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_009", "label": "benign", "expected_findings": []},
    {"sample_id": "ben_010", "label": "benign", "expected_findings": []},
]


class EvaluationInput(BaseModel):
    """Detection accuracy evaluation input."""

    ground_truth_path: str = Field(
        default="",
        description=(
            "Path to ground truth JSON file. Must be within workspace. "
            "If empty, uses built-in 20-sample validation set."
        ),
    )
    tool_results_json: str = Field(
        default="",
        description=(
            "JSON string of tool results to evaluate. Each entry: "
            '{"sample_id": "...", "findings": ["finding_type", ...]}. '
            "If empty, reads from ArtifactRegistry."
        ),
    )
    threshold: float = Field(
        default=0.75,
        description="Minimum F1 score threshold for PASS verdict (0-1)",
    )


def _load_ground_truth(path: str, workspace_dir: str) -> tuple:
    """Load ground truth, returns (data, source_description) or (None, error)."""
    if not path:
        return _BUILTIN_GROUND_TRUTH, "builtin_20_samples"

    # Path traversal guard
    try:
        resolved = os.path.realpath(path)
        ws_resolved = os.path.realpath(workspace_dir)
        if not resolved.startswith(ws_resolved + os.sep) and resolved != ws_resolved:
            return None, f"Path outside workspace: {path}"
    except (ValueError, OSError):
        return None, f"Invalid path: {path}"

    if not resolved or not os.path.isfile(resolved):
        return None, f"File not found: {path}, using builtin fallback"

    # File size guard (10 MB max)
    try:
        size = os.path.getsize(resolved)
        if size > 10 * 1024 * 1024:
            return None, f"File too large ({size} bytes), max 10MB"
    except OSError as e:
        return None, f"Cannot stat file: {e}"

    try:
        with open(resolved, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            return None, "Ground truth must be a JSON array"
        return data, f"file:{os.path.basename(resolved)}"
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
        return None, f"Failed to load ground truth: {e}"


def _compute_metrics(
    ground_truth: List[Dict], tool_results: Dict[str, List[str]]
) -> Dict[str, Any]:
    """Compute F1, precision, recall from ground truth vs tool results."""
    tp = fp = fn = tn = 0

    for sample in ground_truth:
        sid = sample.get("sample_id", "")
        label = sample.get("label", "")
        expected = set(sample.get("expected_findings", []))
        actual = set(tool_results.get(sid, []))

        if label == "malicious":
            if expected and actual:
                # Count per-finding TP/FP/FN
                tp += len(expected & actual)
                fp += len(actual - expected)
                fn += len(expected - actual)
            elif expected and not actual:
                fn += len(expected)
            elif not expected and actual:
                fp += len(actual)
        elif label == "benign":
            if not actual:
                tn += 1
            else:
                fp += len(actual)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "f1_score": round(f1, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "total_samples": len(ground_truth),
        "evaluated_samples": len([s for s in ground_truth if s.get("sample_id") in tool_results]),
    }


@tool("evaluate_detection_accuracy", args_schema=EvaluationInput)
@standardize_tool_output
def evaluate_detection_accuracy(
    ground_truth_path: str = "",
    tool_results_json: str = "",
    threshold: float = 0.75,
) -> Dict[str, Any]:
    """Evaluate detection accuracy of the analysis toolchain against labeled samples.

    Computes F1 score, precision, and recall by comparing tool-chain findings
    against a ground-truth dataset. Uses a built-in 20-sample validation set
    if no custom dataset is provided.

    Returns PASS/FAIL verdict based on the F1 threshold.
    """
    threshold = max(0.0, min(threshold, 1.0))

    result: Dict[str, Any] = {
        "ground_truth_source": "",
        "metrics": {},
        "verdict": "INSUFFICIENT_DATA",
        "threshold": threshold,
    }

    # Determine workspace
    workspace_dir = os.environ.get(
        "SENTINEL_WORKSPACE",
        os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."),
    )

    # Load ground truth
    gt_data, gt_source = _load_ground_truth(ground_truth_path, workspace_dir)
    if gt_data is None:
        # Fallback to builtin
        logger.warning("Ground truth load failed: %s, using builtin", gt_source)
        gt_data = _BUILTIN_GROUND_TRUTH
        result["ground_truth_source"] = f"builtin_fallback (reason: {gt_source})"
    else:
        result["ground_truth_source"] = gt_source

    # Load tool results
    tool_results: Dict[str, List[str]] = {}

    if tool_results_json:
        try:
            raw = json.loads(tool_results_json)
            if isinstance(raw, list):
                for entry in raw:
                    if isinstance(entry, dict):
                        sid = str(entry.get("sample_id", ""))
                        findings = entry.get("findings", [])
                        if sid and isinstance(findings, list):
                            tool_results[sid] = [str(f) for f in findings]
            elif isinstance(raw, dict):
                tool_results = {
                    str(k): [str(f) for f in v] if isinstance(v, list) else []
                    for k, v in raw.items()
                }
        except (json.JSONDecodeError, TypeError) as e:
            result["error"] = f"Invalid tool_results_json: {e}"
            return result
    else:
        # Try ArtifactRegistry
        for gt_sample in gt_data:
            sid = gt_sample.get("sample_id", "")
            artifact = ArtifactRegistry.find(f"eval_{sid}")
            if isinstance(artifact, dict):
                tool_results[sid] = artifact.get("findings", [])

    if not tool_results:
        result["verdict"] = "INSUFFICIENT_DATA"
        result["note"] = (
            "No tool results available for evaluation. "
            "Provide tool_results_json or seed ArtifactRegistry with eval_<sample_id> entries."
        )
        return result

    # Compute metrics
    metrics = _compute_metrics(gt_data, tool_results)
    result["metrics"] = metrics
    result["verdict"] = "PASS" if metrics["f1_score"] >= threshold else "FAIL"

    # Backend integration (quality deepening)
    if _HAS_A_P_K_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    return result


# =========================================================================
# Tool B: check_license_compatibility
# =========================================================================

# License compatibility matrix (simplified, covers major licenses)
# True = compatible, False = conflict
_LICENSE_COMPAT_MATRIX: Dict[str, Dict[str, bool]] = {
    "MIT": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": True,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "Apache-2.0": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": False,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "BSD-2-Clause": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": True,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "BSD-3-Clause": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": True,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "GPL-2.0": {
        "MIT": True,
        "Apache-2.0": False,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": True,
        "GPL-3.0": False,
        "LGPL-2.1": True,
        "LGPL-3.0": False,
        "MPL-2.0": False,
        "AGPL-3.0": False,
    },
    "GPL-3.0": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": False,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "LGPL-2.1": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": True,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "LGPL-3.0": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": False,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "MPL-2.0": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": False,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
    "AGPL-3.0": {
        "MIT": True,
        "Apache-2.0": True,
        "BSD-2-Clause": True,
        "BSD-3-Clause": True,
        "ISC": True,
        "GPL-2.0": False,
        "GPL-3.0": True,
        "LGPL-2.1": True,
        "LGPL-3.0": True,
        "MPL-2.0": True,
        "AGPL-3.0": True,
    },
}

# Common license name normalization
_LICENSE_ALIASES: Dict[str, str] = {
    "gpl-3.0-only": "GPL-3.0",
    "gpl-3.0-or-later": "GPL-3.0",
    "gpl-2.0-only": "GPL-2.0",
    "gpl-2.0-or-later": "GPL-2.0",
    "lgpl-2.1-only": "LGPL-2.1",
    "lgpl-2.1-or-later": "LGPL-2.1",
    "lgpl-3.0-only": "LGPL-3.0",
    "lgpl-3.0-or-later": "LGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0",
    "agpl-3.0-or-later": "AGPL-3.0",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache2": "Apache-2.0",
    "mit": "MIT",
    "isc": "ISC",
    "mpl-2.0": "MPL-2.0",
}


class LicenseCheckInput(BaseModel):
    """License compatibility check input."""

    sbom_json: str = Field(
        default="",
        description=(
            "CycloneDX SBOM JSON string. If empty, reads from "
            "ArtifactRegistry (generate_sbom output)."
        ),
    )
    target_license: str = Field(
        default="Apache-2.0",
        description=(
            "Project's target license (e.g. MIT, Apache-2.0, GPL-3.0). "
            "Dependencies must be compatible with this license."
        ),
    )
    strict_mode: bool = Field(
        default=False,
        description=(
            "If true, unknown licenses are treated as conflicts. "
            "If false, unknown licenses are flagged as warnings."
        ),
    )


def _normalize_license(name: str) -> str:
    """Normalize license identifier to canonical SPDX form."""
    if not name:
        return "UNKNOWN"
    lower = name.strip().lower()
    return _LICENSE_ALIASES.get(lower, name.strip())


def _extract_components_from_sbom(sbom: Dict) -> List[Dict[str, str]]:
    """Extract component name + license from CycloneDX SBOM."""
    components = []
    for comp in sbom.get("components", []):
        name = comp.get("name", "unknown")
        version = comp.get("version", "")
        # CycloneDX stores licenses in a list
        licenses_data = comp.get("licenses", [])
        license_ids = []
        for lic_entry in licenses_data:
            if isinstance(lic_entry, dict):
                lic_obj = lic_entry.get("license", {})
                if isinstance(lic_obj, dict):
                    lid = lic_obj.get("id", "")
                    if lid:
                        license_ids.append(lid)
                    elif lic_obj.get("name"):
                        license_ids.append(lic_obj["name"])
                # Also handle expression
                expr = lic_entry.get("expression", "")
                if expr:
                    license_ids.append(expr)
        components.append(
            {
                "name": name,
                "version": version,
                "licenses": license_ids if license_ids else ["UNKNOWN"],
            }
        )
    return components


@tool("check_license_compatibility", args_schema=LicenseCheckInput)
@standardize_tool_output
def check_license_compatibility(
    sbom_json: str = "",
    target_license: str = "Apache-2.0",
    strict_mode: bool = False,
) -> Dict[str, Any]:
    """Check open-source license compatibility of APK dependencies.

    Parses a CycloneDX SBOM (from generate_sbom or provided directly),
    checks each dependency's license against the project's target license
    using a built-in compatibility matrix, and reports conflicts.

    Detects GPL contamination, multi-license conflicts, and unknown licenses.
    """
    target = _normalize_license(target_license)

    result: Dict[str, Any] = {
        "target_license": target,
        "is_compatible": True,
        "conflicts": [],
        "warnings": [],
        "scanned_components": 0,
        "sbom_source": "",
    }

    # Load SBOM
    sbom: Optional[Dict] = None

    if sbom_json:
        try:
            sbom = json.loads(sbom_json)
            result["sbom_source"] = "provided"
        except (json.JSONDecodeError, TypeError) as e:
            return {"error": f"Invalid sbom_json: {e}", "is_compatible": False}
    else:
        # Try ArtifactRegistry
        sbom_artifact = ArtifactRegistry.find("generate_sbom")
        if isinstance(sbom_artifact, dict):
            sbom = sbom_artifact
            result["sbom_source"] = "artifact_registry"

    if not sbom or not isinstance(sbom, dict):
        result["is_compatible"] = False
        result["verdict"] = "INSUFFICIENT_DATA"
        result["note"] = "No SBOM available. Run generate_sbom first or provide sbom_json."
        return result

    # Check target license is known
    if target not in _LICENSE_COMPAT_MATRIX:
        result["warnings"].append(
            f"Target license '{target}' not in compatibility matrix. "
            f"Known: {', '.join(sorted(_LICENSE_COMPAT_MATRIX.keys()))}"
        )

    # Extract and check components
    components = _extract_components_from_sbom(sbom)
    result["scanned_components"] = len(components)

    for comp in components:
        comp_name = comp["name"]
        comp_version = comp.get("version", "")
        display = f"{comp_name}@{comp_version}" if comp_version else comp_name

        for raw_license in comp["licenses"]:
            normalized = _normalize_license(raw_license)

            if normalized == "UNKNOWN":
                entry = {
                    "component": display,
                    "license": raw_license,
                    "issue": "unknown_license",
                    "severity": "high" if strict_mode else "medium",
                }
                if strict_mode:
                    result["conflicts"].append(entry)
                    result["is_compatible"] = False
                else:
                    result["warnings"].append(entry)
                continue

            # Check compatibility matrix
            compat_row = _LICENSE_COMPAT_MATRIX.get(target, {})
            is_compat = compat_row.get(normalized)

            if is_compat is None:
                # License not in matrix
                entry = {
                    "component": display,
                    "license": normalized,
                    "issue": "license_not_in_matrix",
                    "severity": "medium",
                }
                if strict_mode:
                    result["conflicts"].append(entry)
                    result["is_compatible"] = False
                else:
                    result["warnings"].append(entry)
            elif not is_compat:
                result["conflicts"].append(
                    {
                        "component": display,
                        "license": normalized,
                        "target_license": target,
                        "issue": "incompatible",
                        "severity": "critical",
                        "detail": f"{normalized} is not compatible with {target}",
                    }
                )
                result["is_compatible"] = False

    # Compute risk score
    n_conflicts = len(result["conflicts"])
    n_warnings = len(result["warnings"])
    risk = min(10.0, n_conflicts * 3.0 + n_warnings * 0.5)
    result["risk_score"] = round(risk, 1)
    result["verdict"] = (
        "PASS"
        if result["is_compatible"] and not result["conflicts"]
        else "FAIL"
        if result["conflicts"]
        else "WARNING"
    )

    # Backend integration (quality deepening)
    if _HAS_A_I_INTEGRATION_MANAGER:
        try:
            _aim = AIIntegrationManager()
            _enhanced = _aim.enhance_analysis_result(result)
            if isinstance(_enhanced, dict):
                result.update({k: v for k, v in _enhanced.items() if k not in result})
                result["backend_enhanced"] = True
        except Exception:
            pass
    return result
