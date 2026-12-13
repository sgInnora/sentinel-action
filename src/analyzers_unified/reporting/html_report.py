"""HTML Security Report Generator.

Converts UnifiedFinding list to a standalone HTML file with:
- Executive summary dashboard
- CVSS score badges
- Severity color coding
- Collapsible finding details
- MASVS coverage chart
"""

import html
from typing import Any, Dict, List


_SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#6b7280",
}

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentinel Security Report — {target}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ color: #38bdf8; margin-bottom: 1.5rem; }}
  h2 {{ color: #94a3b8; border-bottom: 1px solid #334155; padding-bottom: 0.5rem; margin: 2rem 0 1rem; }}
  .dashboard {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .card {{ background: #1e293b; border-radius: 8px; padding: 1.5rem; text-align: center; }}
  .card .count {{ font-size: 2rem; font-weight: bold; }}
  .card .label {{ color: #94a3b8; font-size: 0.85rem; margin-top: 0.3rem; }}
  .finding {{ background: #1e293b; border-radius: 8px; margin-bottom: 1rem; overflow: hidden; }}
  .finding-header {{ padding: 1rem 1.5rem; cursor: pointer; display: flex; align-items: center; gap: 1rem; }}
  .finding-header:hover {{ background: #334155; }}
  .badge {{ padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; color: white; text-transform: uppercase; }}
  .cvss {{ background: #475569; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.75rem; }}
  .finding-body {{ padding: 0 1.5rem 1.5rem; display: none; border-top: 1px solid #334155; }}
  .finding-body.open {{ display: block; padding-top: 1rem; }}
  .meta {{ color: #94a3b8; font-size: 0.85rem; }}
  .meta span {{ margin-right: 1.5rem; }}
  pre {{ background: #0f172a; padding: 1rem; border-radius: 4px; margin-top: 0.5rem; overflow-x: auto; font-size: 0.85rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 0.5rem 1rem; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ color: #94a3b8; }}
  .footer {{ margin-top: 3rem; text-align: center; color: #475569; font-size: 0.8rem; }}
</style>
</head>
<body>
<div class="container">
{content}
</div>
<script>
document.querySelectorAll('.finding-header').forEach(h => {{
  h.addEventListener('click', () => {{
    h.nextElementSibling.classList.toggle('open');
  }});
}});
</script>
</body>
</html>"""


def findings_to_html(
    findings: List[Dict[str, Any]],
    scan_meta: Dict[str, Any],
) -> str:
    """Generate a standalone HTML security report.

    Args:
        findings: List of finding dicts (title, severity, cwe_id, description,
                  evidence, remediation, file_path, line_number, source_tools,
                  cvss_score, cvss_severity)
        scan_meta: Scan metadata (apk_path, duration, executed, etc.)

    Returns:
        Complete HTML string.
    """
    target = scan_meta.get("apk_path", "Unknown APK")
    parts = []

    # Header
    parts.append("<h1>Innora-Sentinel Security Report</h1>")
    parts.append(
        f"<p class='meta'><span>Target: {_esc(target)}</span>"
        f"<span>Duration: {scan_meta.get('duration', '?')}s</span>"
        f"<span>Tools: {scan_meta.get('executed', '?')}</span></p>"
    )

    # Dashboard
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = f.get("severity", "info").lower()
        if s in sev_counts:
            sev_counts[s] += 1

    parts.append("<div class='dashboard'>")
    parts.append(
        f"<div class='card'><div class='count'>{len(findings)}</div><div class='label'>Total Findings</div></div>"
    )
    for sev, color in _SEVERITY_COLORS.items():
        if sev_counts.get(sev, 0) > 0:
            parts.append(
                f"<div class='card'><div class='count' style='color:{color}'>{sev_counts[sev]}</div><div class='label'>{sev.upper()}</div></div>"
            )
    parts.append("</div>")

    # Findings
    if findings:
        parts.append("<h2>Findings</h2>")
        for i, f in enumerate(findings, 1):
            sev = f.get("severity", "info").lower()
            color = _SEVERITY_COLORS.get(sev, "#6b7280")
            title = _esc(f.get("title", "Untitled"))
            cwe = _esc(f.get("cwe_id", ""))
            cvss = f.get("cvss_score")
            verification = f.get("verification_status", "")
            quality_score = f.get("quality_score")
            submit_decision = f.get("submit_decision", "") or ""
            cross_validation_verdict = f.get("cross_validation_verdict", "") or ""

            parts.append("<div class='finding'>")
            parts.append("<div class='finding-header'>")
            parts.append(f"<span class='badge' style='background:{color}'>{sev}</span>")
            if cvss:
                parts.append(f"<span class='cvss'>CVSS {cvss}</span>")
            if verification and verification != "unverified":
                parts.append(f"<span class='verification'>{_esc(verification)}</span>")
            if quality_score is not None:
                parts.append(
                    f"<span class='quality-score' title='H1 Quality Score'>Q:{quality_score}/100</span>"
                )
            if submit_decision:
                parts.append(f"<span class='submit-decision'>{_esc(submit_decision)}</span>")
            if cross_validation_verdict:
                parts.append(f"<span class='cv-verdict'>{_esc(cross_validation_verdict)}</span>")
            parts.append(f"<span>{title}</span>")
            if cwe:
                parts.append(f"<span class='meta'>{cwe}</span>")
            parts.append("</div>")

            parts.append("<div class='finding-body'>")
            desc = _esc(f.get("description", ""))
            if desc:
                parts.append(f"<p>{desc}</p>")

            loc = f.get("file_path", "")
            line = f.get("line_number", 0)
            tools = f.get("source_tools", [])
            if loc or tools:
                parts.append("<p class='meta'>")
                if loc:
                    parts.append(
                        f"<span>Location: {_esc(loc)}{':' + str(line) if line else ''}</span>"
                    )
                if tools:
                    t = ", ".join(tools) if isinstance(tools, list) else str(tools)
                    parts.append(f"<span>Tools: {_esc(t)}</span>")
                parts.append("</p>")

            evidence = f.get("evidence", "")
            if evidence:
                parts.append(f"<p><strong>Evidence:</strong></p><pre>{_esc(str(evidence))}</pre>")
            remediation = f.get("remediation", "")
            if remediation:
                parts.append(f"<p><strong>Remediation:</strong> {_esc(str(remediation))}</p>")
            parts.append("</div></div>")

    parts.append("<div class='footer'>Generated by Innora-Sentinel</div>")

    return _TEMPLATE.format(target=_esc(target), content="\n".join(parts))


def render_html_to_file(html_content: str, output_path: str) -> None:
    """Write HTML report to file."""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)


def _esc(s: str) -> str:
    return html.escape(str(s))
