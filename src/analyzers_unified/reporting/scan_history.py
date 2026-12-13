"""Scan History Store — persist and query historical scan results.

Stores scan summaries as JSON files, provides trend analysis.
"""

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

DEFAULT_HISTORY_DIR = os.path.join(str(Path.home()), ".cache", "sentinel", "history")


class ScanRecord:
    """A single historical scan record."""

    def __init__(
        self,
        apk_name: str,
        apk_hash: str = "",
        findings_count: int = 0,
        critical_count: int = 0,
        high_count: int = 0,
        medium_count: int = 0,
        low_count: int = 0,
        tool_success_rate: float = 0.0,
        duration_seconds: float = 0.0,
        risk_score: int = 0,
        timestamp: str = "",
        report_path: str = "",
    ):
        self.apk_name = apk_name
        self.apk_hash = apk_hash
        self.findings_count = findings_count
        self.critical_count = critical_count
        self.high_count = high_count
        self.medium_count = medium_count
        self.low_count = low_count
        self.tool_success_rate = tool_success_rate
        self.duration_seconds = duration_seconds
        self.risk_score = risk_score
        self.timestamp = timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.report_path = report_path

    def to_dict(self) -> Dict[str, Any]:
        return {
            "apk_name": self.apk_name,
            "apk_hash": self.apk_hash,
            "findings_count": self.findings_count,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "tool_success_rate": round(self.tool_success_rate, 3),
            "duration_seconds": round(self.duration_seconds, 1),
            "risk_score": self.risk_score,
            "timestamp": self.timestamp,
            "report_path": self.report_path,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ScanRecord":
        return cls(**{k: v for k, v in d.items() if k in cls.__init__.__code__.co_varnames})


class ScanHistoryStore:
    """File-based scan history store."""

    def __init__(self, history_dir: str = DEFAULT_HISTORY_DIR) -> None:
        self.history_dir = Path(history_dir)
        self.history_dir.mkdir(parents=True, exist_ok=True)

    def save(self, record: ScanRecord) -> str:
        """Save a scan record. Returns the file path."""
        filename = f"{record.apk_name}_{record.timestamp.replace(':', '-')}.json"
        path = self.history_dir / filename
        with open(path, "w") as f:
            json.dump(record.to_dict(), f, indent=2, ensure_ascii=False)
        return str(path)

    def get_history(self, apk_name: Optional[str] = None, limit: int = 50) -> List[ScanRecord]:
        """Get scan history, optionally filtered by APK name."""
        records = []
        for f in sorted(self.history_dir.glob("*.json"), reverse=True):
            try:
                data = json.loads(f.read_text())
                record = ScanRecord.from_dict(data)
                if apk_name is None or record.apk_name == apk_name:
                    records.append(record)
                if len(records) >= limit:
                    break
            except (json.JSONDecodeError, TypeError):
                continue
        return records

    def get_trend(self, apk_name: str, metric: str = "findings_count") -> List[Dict[str, Any]]:
        """Get trend data for a specific APK and metric."""
        records = self.get_history(apk_name=apk_name, limit=100)
        records.reverse()  # chronological order
        return [{"timestamp": r.timestamp, "value": getattr(r, metric, 0)} for r in records]

    def get_summary(self) -> Dict[str, Any]:
        """Get overall history summary."""
        records = self.get_history(limit=1000)
        if not records:
            return {"total_scans": 0, "unique_apks": 0}

        apk_names = set(r.apk_name for r in records)
        avg_findings = sum(r.findings_count for r in records) / len(records)
        avg_risk = sum(r.risk_score for r in records) / len(records)

        return {
            "total_scans": len(records),
            "unique_apks": len(apk_names),
            "avg_findings_per_scan": round(avg_findings, 1),
            "avg_risk_score": round(avg_risk, 1),
            "latest_scan": records[0].timestamp if records else "",
            "top_risky_apks": sorted(
                [
                    (name, max(r.risk_score for r in records if r.apk_name == name))
                    for name in apk_names
                ],
                key=lambda x: x[1],
                reverse=True,
            )[:5],
        }

    def delete_old(self, days: int = 90) -> int:
        """Delete records older than N days. Returns count deleted."""
        cutoff = time.time() - days * 86400
        deleted = 0
        for f in self.history_dir.glob("*.json"):
            if f.stat().st_mtime < cutoff:
                f.unlink()
                deleted += 1
        return deleted

    def count(self) -> int:
        return len(list(self.history_dir.glob("*.json")))
