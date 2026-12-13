"""Batch APK Scan — scan multiple APKs and produce a combined report.

Usage:
    batch = BatchScanner(output_dir="/tmp/batch_results")
    results = batch.scan_directory("/path/to/apks/")
    batch.generate_summary(results)
"""

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List


logger = logging.getLogger(__name__)


class BatchScanResult:
    """Result of a single APK scan within a batch."""

    def __init__(self, apk_path: str) -> None:
        self.apk_path = apk_path
        self.apk_name = Path(apk_path).name
        self.status = "pending"  # pending, success, failed, skipped
        self.findings_count = 0
        self.critical_count = 0
        self.high_count = 0
        self.duration = 0.0
        self.output_dir = ""
        self.error = ""
        self.report_path = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "apk_path": self.apk_path,
            "apk_name": self.apk_name,
            "status": self.status,
            "findings_count": self.findings_count,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "duration_seconds": round(self.duration, 1),
            "output_dir": self.output_dir,
            "error": self.error,
        }


class BatchScanner:
    """Scan multiple APKs sequentially with combined reporting."""

    def __init__(self, output_dir: str, tool_timeout: int = 60) -> None:
        self.output_dir = output_dir
        self.tool_timeout = tool_timeout
        os.makedirs(output_dir, exist_ok=True)

    def scan_directory(self, apk_dir: str, extensions: tuple = (".apk",)) -> List[BatchScanResult]:
        """Scan all APK files in a directory.

        Returns list of BatchScanResult.
        """
        apk_dir = Path(apk_dir)
        apk_files = sorted(
            f for f in apk_dir.iterdir() if f.is_file() and f.suffix.lower() in extensions
        )

        if not apk_files:
            logger.warning(f"No APK files found in {apk_dir}")
            return []

        logger.info(f"[BatchScan] Found {len(apk_files)} APKs in {apk_dir}")
        results = []
        for i, apk in enumerate(apk_files, 1):
            logger.info(f"[BatchScan] [{i}/{len(apk_files)}] {apk.name}")
            result = self.scan_single(str(apk))
            results.append(result)

        return results

    def scan_single(self, apk_path: str) -> BatchScanResult:
        """Scan a single APK file."""
        result = BatchScanResult(apk_path)
        apk_name = Path(apk_path).stem
        result.output_dir = os.path.join(self.output_dir, apk_name)
        os.makedirs(result.output_dir, exist_ok=True)

        start = time.time()
        try:
            import asyncio

            from src.analyzers_unified.ai.agentic_workflow.full_scan import sentinel_full_scan

            report = asyncio.run(
                sentinel_full_scan(
                    apk_path,
                    result.output_dir,
                    tool_timeout=self.tool_timeout,
                )
            )
            result.status = "success"
            result.findings_count = report.succeeded
            result.duration = time.time() - start
            result.report_path = os.path.join(result.output_dir, "fullscan_report.json")

            # Read findings for severity counts
            unified_path = os.path.join(result.output_dir, "findings_unified.json")
            if os.path.exists(unified_path):
                with open(unified_path) as f:
                    data = json.load(f)
                findings = data.get("findings", [])
                result.findings_count = len(findings)
                result.critical_count = sum(1 for f in findings if f.get("severity") == "critical")
                result.high_count = sum(1 for f in findings if f.get("severity") == "high")
        except Exception as e:
            result.status = "failed"
            result.error = str(e)[:500]
            result.duration = time.time() - start
            logger.error(f"[BatchScan] Failed {apk_path}: {e}")

        return result

    def scan_list(self, apk_paths: List[str]) -> List[BatchScanResult]:
        """Scan a list of APK file paths."""
        results = []
        for i, apk in enumerate(apk_paths, 1):
            logger.info(f"[BatchScan] [{i}/{len(apk_paths)}] {Path(apk).name}")
            results.append(self.scan_single(apk))
        return results

    def generate_summary(self, results: List[BatchScanResult]) -> Dict[str, Any]:
        """Generate batch scan summary."""
        total = len(results)
        succeeded = sum(1 for r in results if r.status == "success")
        failed = sum(1 for r in results if r.status == "failed")
        total_findings = sum(r.findings_count for r in results)
        total_critical = sum(r.critical_count for r in results)
        total_high = sum(r.high_count for r in results)
        total_duration = sum(r.duration for r in results)

        summary = {
            "batch_summary": {
                "total_apks": total,
                "succeeded": succeeded,
                "failed": failed,
                "total_findings": total_findings,
                "total_critical": total_critical,
                "total_high": total_high,
                "total_duration_seconds": round(total_duration, 1),
                "avg_duration_seconds": round(total_duration / max(total, 1), 1),
            },
            "results": [r.to_dict() for r in results],
        }

        # Save summary
        summary_path = os.path.join(self.output_dir, "batch_summary.json")
        with open(summary_path, "w") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        logger.info(f"[BatchScan] Summary: {summary_path}")

        return summary

    def generate_summary_markdown(self, results: List[BatchScanResult]) -> str:
        """Generate markdown batch report."""
        s = self.generate_summary(results)["batch_summary"]
        lines = [
            "# Batch Scan Report\n",
            f"**APKs scanned**: {s['total_apks']}",
            f"**Succeeded**: {s['succeeded']} | **Failed**: {s['failed']}",
            f"**Total findings**: {s['total_findings']}"
            f" (Critical: {s['total_critical']}, High: {s['total_high']})",
            f"**Total duration**: {s['total_duration_seconds']}s\n",
            "| APK | Status | Findings | Critical | High | Duration |",
            "|-----|--------|----------|----------|------|----------|",
        ]
        for r in results:
            status = "pass" if r.status == "success" else "FAIL"
            lines.append(
                f"| {r.apk_name} | {status} | {r.findings_count}"
                f" | {r.critical_count} | {r.high_count} | {r.duration:.1f}s |"
            )
        lines.append("")
        return "\n".join(lines)
