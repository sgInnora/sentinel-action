"""APK Scan Diff — compare two fullscan results.

Compares findings between two scans to identify:
- New findings (regression)
- Fixed findings (improvement)
- Persistent findings (unchanged)
- Severity changes
"""

import json
from pathlib import Path
from typing import Any, Dict, List


def load_findings(report_path: str) -> List[Dict[str, Any]]:
    """Load unified findings from a fullscan output directory."""
    p = Path(report_path)
    if p.is_dir():
        p = p / "findings_unified.json"
    with open(p) as f:
        data = json.load(f)
    return data.get("findings", data) if isinstance(data, dict) else data


def diff_scans(
    old_findings: List[Dict[str, Any]],
    new_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compare two sets of findings.

    Returns dict with:
      - new: findings in new but not old (regressions)
      - fixed: findings in old but not new (improvements)
      - persistent: findings in both
      - severity_changes: findings where severity changed
      - summary: counts
    """
    old_keys = {_finding_key(f): f for f in old_findings}
    new_keys = {_finding_key(f): f for f in new_findings}

    old_set = set(old_keys.keys())
    new_set = set(new_keys.keys())

    new_only = new_set - old_set
    fixed = old_set - new_set
    common = old_set & new_set

    severity_changes = []
    persistent = []
    for key in common:
        old_sev = old_keys[key].get("severity", "unknown")
        new_sev = new_keys[key].get("severity", "unknown")
        if old_sev != new_sev:
            severity_changes.append(
                {
                    "finding": new_keys[key],
                    "old_severity": old_sev,
                    "new_severity": new_sev,
                }
            )
        else:
            persistent.append(new_keys[key])

    return {
        "new": [new_keys[k] for k in sorted(new_only)],
        "fixed": [old_keys[k] for k in sorted(fixed)],
        "persistent": persistent,
        "severity_changes": severity_changes,
        "summary": {
            "new_count": len(new_only),
            "fixed_count": len(fixed),
            "persistent_count": len(persistent),
            "severity_changed_count": len(severity_changes),
            "old_total": len(old_findings),
            "new_total": len(new_findings),
            "delta": len(new_findings) - len(old_findings),
        },
    }


def diff_to_markdown(diff: Dict[str, Any]) -> str:
    """Render scan diff as markdown."""
    s = diff["summary"]
    lines = [
        "# Scan Diff Report\n",
        f"**Old scan**: {s['old_total']} findings",
        f"**New scan**: {s['new_total']} findings",
        f"**Delta**: {'+' if s['delta'] >= 0 else ''}{s['delta']}\n",
        "| Category | Count |",
        "|----------|-------|",
        f"| New (regressions) | {s['new_count']} |",
        f"| Fixed | {s['fixed_count']} |",
        f"| Persistent | {s['persistent_count']} |",
        f"| Severity Changed | {s['severity_changed_count']} |",
        "",
    ]

    if diff["new"]:
        lines.append("## New Findings (Regressions)\n")
        for f in diff["new"]:
            lines.append(
                f"- **[{f.get('severity', '?').upper()}]** {f.get('title', 'Untitled')} ({f.get('cwe_id', 'N/A')})"
            )
        lines.append("")

    if diff["fixed"]:
        lines.append("## Fixed Findings\n")
        for f in diff["fixed"]:
            lines.append(f"- ~~{f.get('title', 'Untitled')}~~ ({f.get('cwe_id', 'N/A')})")
        lines.append("")

    if diff["severity_changes"]:
        lines.append("## Severity Changes\n")
        for sc in diff["severity_changes"]:
            f = sc["finding"]
            lines.append(f"- {f.get('title', '?')}: {sc['old_severity']} → {sc['new_severity']}")
        lines.append("")

    return "\n".join(lines)


def _finding_key(f: Dict[str, Any]) -> str:
    """Generate a stable dedup key for a finding."""
    cwe = f.get("cwe_id", f.get("cwe", ""))
    title = f.get("title", "")[:60]
    path = f.get("file_path", f.get("location", ""))
    return f"{cwe}:{title}:{path}"
