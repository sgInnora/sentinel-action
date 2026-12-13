#!/usr/bin/env python3
"""
Reporting & Patch Tools — Backward Compatibility Wrapper
=========================================================

Original 7646-line module split into tools_reporting/ package (3 sub-modules).
This file re-exports all public symbols for backward compatibility.
"""

# Re-export everything from the new package
# Re-export ArtifactRegistry for test mock paths that reference this module
from src.analyzers_unified.ai.agentic_workflow.tool_output import (  # noqa: F401
    ArtifactRegistry as ArtifactRegistry,
)

from .tools_reporting import *  # noqa: F401,F403
from .tools_reporting.tools_findings_narrative import (  # noqa: F401
    _classify_tool_family,
    _compute_fp_likelihood,
    _compute_fused_confidence,
    _evidence_level,
    _finding_signature,
)

# Explicit re-export of private helpers (import * skips _ prefixed names)
from .tools_reporting.tools_patch_gen import (  # noqa: F401
    _build_patch,
    _classify_vulnerability,
    _infer_source_file,
)
from .tools_reporting.tools_report_gen import (  # noqa: F401
    _calculate_risk_score,
    _classify_masvs,
    _cvss_for_finding,
    _fmt_items,
    _generate_remediation,
    _mermaid_attack_surface_mindmap,
    _mermaid_kill_chain_flowchart,
    _mermaid_masvs_xychart,
    _mermaid_remediation_gantt,
    _mermaid_severity_pie,
    _mermaid_stride_flowchart,
    _render_13ch_report,
    _render_deep_analysis_sections,
    _safe_registry_get,
    _sanitize_mermaid,
    _sort_findings_deterministic,
)
from .tools_reporting.tools_report_helpers import _SEVERITY_CVSS_MAP  # noqa: F401
