"""
Case Library — 案例库
========================

借鉴: reverse-skill 案例库理念
目标: 案例库存储历史分析案例，支持按CWE/格式/工具/结果检索复用
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


class CaseOutcome(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILURE = "failure"
    INCONCLUSIVE = "inconclusive"


@dataclass
class CaseRecord:
    record_id: str
    case_id: str
    title: str
    description: str
    format: str
    sample_hash: str = ""
    cwes_found: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    findings_count: int = 0
    outcome: CaseOutcome = CaseOutcome.INCONCLUSIVE
    duration_sec: float = 0.0
    tenant_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "case_id": self.case_id,
            "title": self.title,
            "description": self.description,
            "format": self.format,
            "sample_hash": self.sample_hash,
            "cwes_found": self.cwes_found,
            "tools_used": self.tools_used,
            "findings_count": self.findings_count,
            "outcome": self.outcome.value,
            "duration_sec": self.duration_sec,
            "tenant_id": self.tenant_id,
            "created_at": self.created_at,
            "tags": self.tags,
            "notes": self.notes,
            "metadata": self.metadata,
        }


class CaseLibrary:
    """案例库"""

    def __init__(self) -> None:
        self.records: dict[str, CaseRecord] = {}

    def add(self, record: CaseRecord) -> bool:
        self.records[record.record_id] = record
        return True

    def get(self, record_id: str) -> CaseRecord | None:
        return self.records.get(record_id)

    def remove(self, record_id: str) -> bool:
        if record_id in self.records:
            del self.records[record_id]
            return True
        return False

    def search(
        self,
        format: str = "",
        cwe_id: str = "",
        tool: str = "",
        outcome: CaseOutcome | None = None,
        tag: str = "",
        tenant_id: str = "",
        query: str = "",
    ) -> list[CaseRecord]:
        """搜索案例"""
        results = list(self.records.values())
        if format:
            results = [r for r in results if r.format.lower() == format.lower()]
        if cwe_id:
            results = [r for r in results if cwe_id in r.cwes_found]
        if tool:
            results = [r for r in results if tool in r.tools_used]
        if outcome:
            results = [r for r in results if r.outcome == outcome]
        if tag:
            results = [r for r in results if tag in r.tags]
        if tenant_id:
            results = [r for r in results if r.tenant_id == tenant_id]
        if query:
            q = query.lower()
            results = [
                r
                for r in results
                if q in r.title.lower() or q in r.description.lower() or q in r.notes.lower()
            ]
        return results

    def find_similar(self, format: str = "", cwe_id: str = "", tool: str = "") -> list[CaseRecord]:
        """查找相似案例"""
        return self.search(format=format, cwe_id=cwe_id, tool=tool, outcome=CaseOutcome.SUCCESS)

    def get_by_hash(self, sample_hash: str) -> CaseRecord | None:
        """通过样本哈希查找"""
        for r in self.records.values():
            if r.sample_hash == sample_hash:
                return r
        return None

    def stats(self) -> dict:
        by_format: dict[str, int] = {}
        by_outcome: dict[str, int] = {}
        all_cwes: dict[str, int] = {}
        all_tools: dict[str, int] = {}
        for r in self.records.values():
            by_format[r.format] = by_format.get(r.format, 0) + 1
            by_outcome[r.outcome.value] = by_outcome.get(r.outcome.value, 0) + 1
            for cwe in r.cwes_found:
                all_cwes[cwe] = all_cwes.get(cwe, 0) + 1
            for tool in r.tools_used:
                all_tools[tool] = all_tools.get(tool, 0) + 1
        return {
            "total_records": len(self.records),
            "by_format": by_format,
            "by_outcome": by_outcome,
            "top_cwes": dict(sorted(all_cwes.items(), key=lambda x: x[1], reverse=True)[:10]),
            "top_tools": dict(sorted(all_tools.items(), key=lambda x: x[1], reverse=True)[:10]),
        }

    def export_json(self) -> str:
        return json.dumps(
            [r.to_dict() for r in self.records.values()], indent=2, ensure_ascii=False
        )

    def save(self, file_path: str) -> None:
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        Path(file_path).write_text(self.export_json())

    def load(self, file_path: str) -> int:
        data = json.loads(Path(file_path).read_text())
        count = 0
        for item in data:
            record = CaseRecord(
                record_id=item["record_id"],
                case_id=item.get("case_id", ""),
                title=item.get("title", ""),
                description=item.get("description", ""),
                format=item.get("format", ""),
                sample_hash=item.get("sample_hash", ""),
                cwes_found=item.get("cwes_found", []),
                tools_used=item.get("tools_used", []),
                findings_count=item.get("findings_count", 0),
                outcome=CaseOutcome(item.get("outcome", "inconclusive")),
                duration_sec=item.get("duration_sec", 0.0),
                tenant_id=item.get("tenant_id", ""),
                tags=item.get("tags", []),
                notes=item.get("notes", ""),
                metadata=item.get("metadata", {}),
            )
            self.records[record.record_id] = record
            count += 1
        return count

    @classmethod
    def load_default(cls) -> CaseLibrary:
        """加载默认案例库"""
        lib = cls()
        defaults = [
            CaseRecord(
                "REC-001",
                "CASE-001",
                "APK XSS Analysis",
                "XSS in WebView",
                "apk",
                cwes_found=["CWE-79"],
                tools_used=["radare2", "jadx"],
                findings_count=3,
                outcome=CaseOutcome.SUCCESS,
                tags=["mobile", "webview"],
            ),
            CaseRecord(
                "REC-002",
                "CASE-002",
                "ELF Buffer Overflow",
                "Stack buffer overflow",
                "elf",
                cwes_found=["CWE-121"],
                tools_used=["radare2", "angr"],
                findings_count=1,
                outcome=CaseOutcome.SUCCESS,
                tags=["binary", "memory"],
            ),
            CaseRecord(
                "REC-003",
                "CASE-003",
                "APK Hardcoded Key",
                "Hardcoded API key",
                "apk",
                cwes_found=["CWE-798"],
                tools_used=["jadx", "strings"],
                findings_count=1,
                outcome=CaseOutcome.SUCCESS,
                tags=["mobile", "secret"],
            ),
            CaseRecord(
                "REC-004",
                "CASE-004",
                "PE Command Injection",
                "Command injection in PE",
                "pe",
                cwes_found=["CWE-78"],
                tools_used=["radare2"],
                findings_count=2,
                outcome=CaseOutcome.PARTIAL,
                tags=["binary", "injection"],
            ),
            CaseRecord(
                "REC-005",
                "CASE-005",
                "Mach-O Crypto",
                "Weak crypto in Mach-O",
                "macho",
                cwes_found=["CWE-327"],
                tools_used=["radare2", "objdump"],
                findings_count=1,
                outcome=CaseOutcome.SUCCESS,
                tags=["binary", "crypto"],
            ),
        ]
        for r in defaults:
            lib.add(r)
        return lib
