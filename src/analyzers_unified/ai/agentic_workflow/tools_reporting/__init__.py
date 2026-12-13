"""
tools_reporting — Reporting & Patch Tools Package
==================================================

Split from tools_reporting_patch.py (7646 lines → 3 sub-modules).
Re-exports all symbols for backward compatibility.
"""

# Wildcard re-export (public names)
from .tools_findings_narrative import *  # noqa: F401,F403
from .tools_findings_narrative import (  # noqa: F401
    _classify_tool_family,
    _compute_fp_likelihood,
    _compute_fused_confidence,
    _evidence_level,
    _finding_signature,
)

# Explicit re-export of private helpers accessed by tests
from .tools_patch_gen import *  # noqa: F401,F403
from .tools_patch_gen import _build_patch, _classify_vulnerability, _infer_source_file  # noqa: F401
from .tools_report_gen import *  # noqa: F401,F403
from .tools_report_gen import _render_13ch_report, _render_deep_analysis_sections  # noqa: F401
from .tools_report_helpers import (  # noqa: F401
    _SEVERITY_CVSS_MAP,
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
    _safe_registry_get,
    _sanitize_mermaid,
    _sort_findings_deterministic,
)
