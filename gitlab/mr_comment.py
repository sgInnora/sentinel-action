#!/usr/bin/env python3
"""Sentinel MR Comment Mode — post findings summary as GitLab MR note.

Token permission minimization (裁决 #4): uses CI_JOB_TOKEN only — scoped to
the current project, no cross-project access, expires with the job.

Report sanitization (裁决 #4): filters sensitive content from the report
before posting (code snippets truncated, secrets redacted, only summary
metadata + rule IDs + file:line references are posted).
"""

import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error


# Sensitive patterns to redact from posted comments
SENSITIVE_PATTERNS = [
    (re.compile(r'((?:api[_-]?key|apikey|token|secret|password|passwd|pwd)\s*[=:]\s*)["\']?([A-Za-z0-9_\-\.]{8,})["\']?', re.I), r'\1<REDACTED>'),
    (re.compile(r'(?:AKIA|ASIA)[A-Z0-9]{16}'), '<REDACTED-AWS-KEY>'),
    (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), '<REDACTED-PRIVATE-KEY>'),
    (re.compile(r'ghp_[A-Za-z0-9]{36}'), '<REDACTED-GH-TOKEN>'),
    (re.compile(r'glpat-[A-Za-z0-9\-_]{20,}'), '<REDACTED-GITLAB-TOKEN>'),
    (re.compile(r'(?:sk-)?proj-[A-Za-z0-9\-_]{20,}'), '<REDACTED-API-KEY>'),
]

MAX_CODE_SNIPPET_CHARS = 120
MAX_RESULTS_IN_COMMENT = 50


def sanitize_text(text: str) -> str:
    """Redact sensitive patterns from text before posting."""
    for pattern, replacement in SENSITIVE_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def truncate(text: str, limit: int = MAX_CODE_SNIPPET_CHARS) -> str:
    """Truncate long text to a safe display length."""
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def sarif_to_mr_comment(sarif_path: str) -> str:
    """Convert SARIF report to a sanitized MR comment (Markdown)."""
    with open(sarif_path) as fh:
        sarif = json.load(fh)

    run = sarif["runs"][0]
    results = run.get("results", [])
    rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}

    total = len(results)
    by_severity = {}
    for r in results:
        sev = r.get("level", "warning")
        by_severity[sev] = by_severity.get(sev, 0) + 1

    lines = []
    lines.append("## 🛡️ Sentinel Security Scan")
    lines.append("")
    lines.append(f"**Findings**: {total}")

    if total > 0:
        sev_summary = " · ".join(f"{k}: {v}" for k, v in sorted(by_severity.items()))
        lines.append(f"**By severity**: {sev_summary}")
        lines.append("")
        lines.append("| Severity | Rule | Location |")
        lines.append("|---|---|---|")
        for r in results[:MAX_RESULTS_IN_COMMENT]:
            sev = r.get("level", "warning")
            rule_id = r.get("ruleId", "unknown")
            loc = r.get("locations", [{}])[0].get("physicalLocation", {})
            artifact = loc.get("artifactLocation", {}).get("uri", "unknown")
            region = loc.get("region", {}).get("startLine", "?")
            # Sanitize file path (no absolute paths, no user info)
            artifact = sanitize_text(artifact).lstrip("/")
            lines.append(f"| {sev} | `{rule_id}` | `{artifact}:{region}` |")
        if total > MAX_RESULTS_IN_COMMENT:
            lines.append(f"| ... | _{total - MAX_RESULTS_IN_COMMENT} more (see full SARIF report artifact)_ | |")
    else:
        lines.append("")
        lines.append("✅ **No security findings detected.**")

    lines.append("")
    lines.append("---")
    lines.append(f"_Scanned by [Innora-Sentinel](https://github.com/sgInnora/sentinel-action) · SARIF report attached as pipeline artifact_")

    return "\n".join(lines)


def post_mr_note(gitlab_url: str, project_id: str, mr_iid: str, token: str, body: str) -> bool:
    """Post a note on a merge request via GitLab API (CI_JOB_TOKEN)."""
    api_url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
    payload = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(
        api_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "PRIVATE-TOKEN": token,
            # CI_JOB_TOKEN auth header (alternative to PRIVATE-TOKEN)
            "Job-Token": token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as e:
        print(f"::error-MR-COMMENT:HTTP {e.code}: {e.reason}", file=sys.stderr)
        return False
    except urllib.error.URLError as e:
        print(f"::error-MR-COMMENT:URL: {e.reason}", file=sys.stderr)
        return False


def main():
    parser = argparse.ArgumentParser(description="Sentinel MR Comment Mode")
    parser.add_argument("--sarif", required=True, help="Path to SARIF report")
    parser.add_argument("--project-id", required=True, help="GitLab project ID")
    parser.add_argument("--mr-iid", required=True, help="Merge request IID")
    parser.add_argument("--gitlab-url", required=True, help="GitLab instance URL")
    parser.add_argument("--token", required=True, help="CI_JOB_TOKEN (minimized scope)")
    args = parser.parse_args()

    # Generate sanitized comment body
    body = sarif_to_mr_comment(args.sarif)

    # Post as MR note
    ok = post_mr_note(args.gitlab_url, args.project_id, args.mr_iid, args.token, body)
    if ok:
        print("[mr-comment] Posted findings summary as MR note")
        return 0
    else:
        print("[mr-comment] WARNING: Failed to post MR note (non-fatal — scan results still in artifacts)")
        return 0  # Non-fatal: don't fail the pipeline on comment posting failure


if __name__ == "__main__":
    sys.exit(main())
