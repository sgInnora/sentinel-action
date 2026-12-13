#!/usr/bin/env python3
"""Sentinel Security Scan — GitLab CI standalone scan script (fast mode).

Self-contained fast-mode scanner for GitLab CI pipelines: walks the target
directory, runs manifest/security regex rules on source files, collects
findings, and emits a SARIF 2.1.0 report.

Usage (inside GitLab CI job):
    python3 sentinel_scan.py --target . --output sentinel-results.sarif

Requires: sentinel-action repo cloned (for rules module import) + minimal
Python deps (pydantic/structlog — imported lazily by the rules module).
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


# SARIF 2.1.0 skeleton
SARIF_TEMPLATE = {
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "Innora-Sentinel",
                    "informationUri": "https://github.com/sgInnora/sentinel-action",
                    "version": "0.8.0",
                    "rules": [],
                }
            },
            "results": [],
        }
    ],
}

SOURCE_EXTENSIONS = (".xml", ".java", ".kt", ".smali", ".py", ".js", ".ts", ".go", ".rb", ".php")
MAX_FINDINGS_PER_FILE = 50
MAX_TOTAL_FINDINGS = 500


def import_rules_module(sentinel_root: str):
    """Import the sentinel rules module from the cloned repo."""
    src_path = os.path.join(sentinel_root, "src")
    if src_path not in sys.path:
        sys.path.insert(0, src_path)
    from src.analyzers_unified.rules_ir.apkdeeplens_asset import scan_manifest_rules
    return scan_manifest_rules


def scan_target(target: str, scan_manifest_rules) -> list:
    """Walk the target and scan all source files."""
    findings = []
    target_path = Path(target).resolve()

    if target_path.is_file():
        files_to_scan = [target_path]
    else:
        files_to_scan = [
            p for p in target_path.rglob("*")
            if p.is_file() and p.suffix.lower() in SOURCE_EXTENSIONS
            and ".git" not in p.parts
        ]

    for fp in files_to_scan:
        try:
            content = fp.read_text(errors="ignore")
        except OSError:
            continue
        file_findings = scan_manifest_rules(content)
        for f in file_findings[:MAX_FINDINGS_PER_FILE]:
            f["_file"] = str(fp.relative_to(target_path)) if target_path.is_dir() else fp.name
            f["_line"] = f.get("line", 1)
        findings.extend(file_findings)
        if len(findings) >= MAX_TOTAL_FINDINGS:
            findings = findings[:MAX_TOTAL_FINDINGS]
            break

    return findings


def findings_to_sarif(findings: list) -> dict:
    """Convert findings list to SARIF 2.1.0 report."""
    sarif = json.loads(json.dumps(SARIF_TEMPLATE))
    run = sarif["runs"][0]

    severity_map = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    rule_ids_seen = {}

    for f in findings:
        rule_id = f.get("rule_id") or f.get("check_id") or "SENTINEL-CUSTOM"
        if rule_id not in rule_ids_seen:
            rule_ids_seen[rule_id] = {
                "id": rule_id,
                "name": f.get("rule_name") or rule_id.replace("-", " ").title(),
                "shortDescription": {
                    "text": f.get("description") or f.get("message") or "Security finding"
                },
            }
            run["tool"]["driver"]["rules"].append(rule_ids_seen[rule_id])

        sev = severity_map.get(str(f.get("severity", "MEDIUM")).upper(), "warning")
        result = {
            "ruleId": rule_id,
            "level": sev,
            "message": {
                "text": f.get("message") or f.get("description") or "Security finding detected"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.get("_file", "unknown"),
                        },
                        "region": {
                            "startLine": int(f.get("_line", 1)),
                        },
                    }
                }
            ],
        }
        run["results"].append(result)

    return sarif


def main():
    parser = argparse.ArgumentParser(description="Sentinel Security Scan (GitLab CI fast mode)")
    parser.add_argument("--target", default=".", help="File or directory to scan")
    parser.add_argument("--output", default="sentinel-results.sarif", help="SARIF output path")
    parser.add_argument("--sentinel-root", default=os.environ.get("SENTINEL_ROOT", "/sentinel"),
                        help="Path to cloned sentinel-action repo")
    parser.add_argument("--max-findings", type=int, default=0, help="Max findings (0=unlimited)")
    args = parser.parse_args()

    print("=== Sentinel Security Scan (GitLab CI) ===")
    print(f"Target: {args.target}")
    print("Mode: fast")
    print("")

    # Import rules module
    try:
        scan_manifest_rules = import_rules_module(args.sentinel_root)
    except ImportError as e:
        print(f"::error-FATAL: Cannot import sentinel rules module: {e}")
        print(f"::error-HINT: Ensure sentinel-action repo is cloned at {args.sentinel_root}")
        sys.exit(2)

    # Scan
    print("[scan] Fast mode: regex rules + manifest analysis")
    findings = scan_target(args.target, scan_manifest_rules)

    if args.max_findings > 0:
        findings = findings[:args.max_findings]

    critical = sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH")
    print(f"findings={len(findings)}")
    print(f"critical={critical}")

    # Generate SARIF
    sarif = findings_to_sarif(findings)
    output_path = Path(args.output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as fh:
        json.dump(sarif, fh, indent=2)
    print(f"SARIF written: {output_path}")

    # Emit GitLab CI variables for downstream steps
    print(f"SENTINEL_FINDINGS_COUNT={len(findings)}")
    print(f"SENTINEL_CRITICAL_COUNT={critical}")

    # Severity gate
    fail_on = os.environ.get("SENTINEL_FAIL_ON", "none").lower()
    if fail_on == "critical" and critical > 0:
        print(f"::error-FATAL:{critical} critical findings (fail-on: critical)")
        sys.exit(1)
    if fail_on == "high" and len(findings) > 0:
        print(f"::error-FATAL:{len(findings)} findings (fail-on: high)")
        sys.exit(1)

    print("")
    print("=== Scan Complete ===")
    print(f"Findings: {len(findings)}")
    print(f"Critical: {critical}")
    print(f"SARIF: {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
