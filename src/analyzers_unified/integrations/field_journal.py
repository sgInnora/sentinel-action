"""
Field Journal — 字段日志
==========================

借鉴: reverse-skill 字段日志理念
目标: 结构化字段日志记录分析过程，支持经验回放和知识积累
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


class JournalEntryType(StrEnum):
    TOOL_CALL = "tool_call"
    FINDING = "finding"
    DECISION = "decision"
    ERROR = "error"
    OBSERVATION = "observation"
    HYPOTHESIS = "hypothesis"
    RESULT = "result"
    NOTE = "note"


@dataclass
class JournalEntry:
    entry_id: str
    entry_type: JournalEntryType
    timestamp: str
    case_id: str = ""
    tool: str = ""
    input_data: str = ""
    output_data: str = ""
    finding: str = ""
    cwe_id: str = ""
    severity: str = ""
    reasoning: str = ""
    duration_sec: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "entry_id": self.entry_id,
            "entry_type": self.entry_type.value,
            "timestamp": self.timestamp,
            "case_id": self.case_id,
            "tool": self.tool,
            "input_data": self.input_data[:500],
            "output_data": self.output_data[:500],
            "finding": self.finding,
            "cwe_id": self.cwe_id,
            "severity": self.severity,
            "reasoning": self.reasoning,
            "duration_sec": self.duration_sec,
            "metadata": self.metadata,
        }


class FieldJournal:
    """字段日志"""

    def __init__(self) -> None:
        self.entries: list[JournalEntry] = []
        self._counter = 0

    def _next_id(self) -> str:
        self._counter += 1
        return f"JE-{self._counter:06d}"

    def add_entry(
        self,
        entry_type: JournalEntryType,
        case_id: str = "",
        tool: str = "",
        input_data: str = "",
        output_data: str = "",
        finding: str = "",
        cwe_id: str = "",
        severity: str = "",
        reasoning: str = "",
        duration_sec: float = 0.0,
        metadata: dict | None = None,
    ) -> JournalEntry:
        """添加日志条目"""
        entry = JournalEntry(
            entry_id=self._next_id(),
            entry_type=entry_type,
            timestamp=datetime.now(UTC).isoformat(),
            case_id=case_id,
            tool=tool,
            input_data=input_data,
            output_data=output_data,
            finding=finding,
            cwe_id=cwe_id,
            severity=severity,
            reasoning=reasoning,
            duration_sec=duration_sec,
            metadata=metadata or {},
        )
        self.entries.append(entry)
        return entry

    def record_tool_call(
        self,
        case_id: str,
        tool: str,
        input_data: str,
        output_data: str,
        duration_sec: float = 0.0,
    ) -> JournalEntry:
        return self.add_entry(
            JournalEntryType.TOOL_CALL,
            case_id=case_id,
            tool=tool,
            input_data=input_data,
            output_data=output_data,
            duration_sec=duration_sec,
        )

    def record_finding(
        self,
        case_id: str,
        finding: str,
        cwe_id: str,
        severity: str,
        tool: str = "",
    ) -> JournalEntry:
        return self.add_entry(
            JournalEntryType.FINDING,
            case_id=case_id,
            finding=finding,
            cwe_id=cwe_id,
            severity=severity,
            tool=tool,
        )

    def record_decision(
        self, case_id: str, reasoning: str, metadata: dict | None = None
    ) -> JournalEntry:
        return self.add_entry(
            JournalEntryType.DECISION,
            case_id=case_id,
            reasoning=reasoning,
            metadata=metadata,
        )

    def record_error(self, case_id: str, error: str, tool: str = "") -> JournalEntry:
        return self.add_entry(
            JournalEntryType.ERROR,
            case_id=case_id,
            output_data=error,
            tool=tool,
        )

    def record_observation(self, case_id: str, observation: str) -> JournalEntry:
        return self.add_entry(
            JournalEntryType.OBSERVATION,
            case_id=case_id,
            finding=observation,
        )

    def get_entries(
        self,
        case_id: str = "",
        entry_type: JournalEntryType | None = None,
        tool: str = "",
        cwe_id: str = "",
    ) -> list[JournalEntry]:
        """查询条目"""
        entries = self.entries
        if case_id:
            entries = [e for e in entries if e.case_id == case_id]
        if entry_type:
            entries = [e for e in entries if e.entry_type == entry_type]
        if tool:
            entries = [e for e in entries if e.tool == tool]
        if cwe_id:
            entries = [e for e in entries if e.cwe_id == cwe_id]
        return entries

    def get_case_timeline(self, case_id: str) -> list[dict]:
        """获取案例时间线"""
        entries = self.get_entries(case_id=case_id)
        return [e.to_dict() for e in entries]

    def get_findings(self, case_id: str = "") -> list[JournalEntry]:
        """获取发现"""
        return self.get_entries(case_id=case_id, entry_type=JournalEntryType.FINDING)

    def get_errors(self, case_id: str = "") -> list[JournalEntry]:
        """获取错误"""
        return self.get_entries(case_id=case_id, entry_type=JournalEntryType.ERROR)

    def replay(self, case_id: str) -> list[dict]:
        """回放案例"""
        return self.get_case_timeline(case_id)

    def export_json(self) -> str:
        """导出JSON"""
        return json.dumps([e.to_dict() for e in self.entries], indent=2, ensure_ascii=False)

    def save(self, file_path: str) -> None:
        """保存到文件"""
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        Path(file_path).write_text(self.export_json())

    def load(self, file_path: str) -> int:
        """从文件加载"""
        data = json.loads(Path(file_path).read_text())
        count = 0
        for item in data:
            entry = JournalEntry(
                entry_id=item["entry_id"],
                entry_type=JournalEntryType(item["entry_type"]),
                timestamp=item["timestamp"],
                case_id=item.get("case_id", ""),
                tool=item.get("tool", ""),
                input_data=item.get("input_data", ""),
                output_data=item.get("output_data", ""),
                finding=item.get("finding", ""),
                cwe_id=item.get("cwe_id", ""),
                severity=item.get("severity", ""),
                reasoning=item.get("reasoning", ""),
                duration_sec=item.get("duration_sec", 0.0),
                metadata=item.get("metadata", {}),
            )
            self.entries.append(entry)
            count += 1
        return count

    def summary(self, case_id: str = "") -> dict:
        """摘要"""
        entries = self.get_entries(case_id=case_id)
        by_type = {t.value: 0 for t in JournalEntryType}
        for e in entries:
            by_type[e.entry_type.value] += 1
        return {
            "total_entries": len(entries),
            "by_type": by_type,
            "case_id": case_id or "all",
        }

    def extract_lessons(self, case_id: str = "") -> list[str]:
        """提取经验教训"""
        lessons = []
        errors = self.get_errors(case_id)
        for err in errors:
            if err.output_data:
                lessons.append(f"Avoid: {err.output_data[:200]}")
        decisions = self.get_entries(case_id=case_id, entry_type=JournalEntryType.DECISION)
        for d in decisions:
            if d.reasoning:
                lessons.append(f"Decision: {d.reasoning[:200]}")
        return lessons
