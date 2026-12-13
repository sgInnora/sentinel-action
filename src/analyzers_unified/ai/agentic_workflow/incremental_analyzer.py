"""
IncrementalAnalyzer — Phase 27.2
增量分析器: git diff驱动 + 结果缓存 + 增量SBOM更新

CIC共识(3-LLM 10轮):
- 基于git diff只分析变更文件
- SHA256缓存命中跳过重复分析
- 增量SBOM/Finding更新
- 与SASTEngine/MultiLangParser/SBOMGenerator集成
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ============================================================
# 枚举
# ============================================================


class ChangeType(StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"


class CacheStatus(StrEnum):
    HIT = "hit"
    MISS = "miss"
    STALE = "stale"
    EXPIRED = "expired"


class AnalysisScope(StrEnum):
    FULL = "full"
    INCREMENTAL = "incremental"
    TARGETED = "targeted"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class FileChange:
    path: str = ""
    change_type: ChangeType = ChangeType.MODIFIED
    old_path: str = ""
    additions: int = 0
    deletions: int = 0
    file_hash: str = ""
    language: str = ""

    def __post_init__(self) -> None:
        if self.path and not self.language:
            ext = Path(self.path).suffix.lower()
            lang_map = {
                ".py": "python",
                ".java": "java",
                ".kt": "kotlin",
                ".js": "javascript",
                ".ts": "typescript",
                ".c": "c",
                ".cpp": "cpp",
                ".go": "go",
                ".rs": "rust",
                ".rb": "ruby",
                ".swift": "swift",
                ".smali": "smali",
                ".xml": "xml",
                ".json": "json",
            }
            self.language = lang_map.get(ext, "unknown")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "change_type": self.change_type.value,
            "old_path": self.old_path,
            "additions": self.additions,
            "deletions": self.deletions,
            "file_hash": self.file_hash,
            "language": self.language,
        }


@dataclass
class CacheEntry:
    file_path: str = ""
    file_hash: str = ""
    analysis_result: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    expires_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def is_expired(self) -> bool:
        if not self.expires_at:
            return False
        now = datetime.now(UTC)
        try:
            exp = datetime.fromisoformat(self.expires_at)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            return now > exp
        except ValueError:
            return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "file_hash": self.file_hash,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "has_result": bool(self.analysis_result),
        }


@dataclass
class IncrementalResult:
    result_id: str = ""
    scope: AnalysisScope = AnalysisScope.INCREMENTAL
    total_files: int = 0
    analyzed_files: int = 0
    cached_files: int = 0
    skipped_files: int = 0
    changes: List[FileChange] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    cache_stats: Dict[str, int] = field(default_factory=dict)
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.result_id:
            self.result_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def cache_hit_rate(self) -> float:
        total = self.analyzed_files + self.cached_files
        if total == 0:
            return 0.0
        return self.cached_files / total

    @property
    def summary(self) -> str:
        return (
            f"[{self.result_id}] {self.scope.value}: "
            f"{self.analyzed_files} analyzed, "
            f"{self.cached_files} cached ({self.cache_hit_rate:.0%}), "
            f"{len(self.findings)} findings"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "result_id": self.result_id,
            "scope": self.scope.value,
            "total_files": self.total_files,
            "analyzed_files": self.analyzed_files,
            "cached_files": self.cached_files,
            "skipped_files": self.skipped_files,
            "cache_hit_rate": round(self.cache_hit_rate, 4),
            "finding_count": len(self.findings),
            "changes": [c.to_dict() for c in self.changes],
            "cache_stats": self.cache_stats,
            "created_at": self.created_at,
        }


# ============================================================
# AnalysisCache
# ============================================================


class AnalysisCache:
    """分析结果缓存"""

    def __init__(self) -> None:
        self._cache: Dict[str, CacheEntry] = {}

    def get(self, file_path: str, file_hash: str) -> Optional[CacheEntry]:
        """查询缓存"""
        entry = self._cache.get(file_path)
        if entry is None:
            return None
        if entry.file_hash != file_hash:
            return None
        if entry.is_expired:
            return None
        return entry

    def put(
        self,
        file_path: str,
        file_hash: str,
        result: Dict[str, Any],
        expires_at: str = "",
    ) -> CacheEntry:
        """写入缓存"""
        entry = CacheEntry(
            file_path=file_path,
            file_hash=file_hash,
            analysis_result=result,
            expires_at=expires_at,
        )
        self._cache[file_path] = entry
        return entry

    def invalidate(self, file_path: str) -> bool:
        """使缓存失效"""
        if file_path in self._cache:
            del self._cache[file_path]
            return True
        return False

    def invalidate_all(self) -> int:
        """清空所有缓存"""
        count = len(self._cache)
        self._cache.clear()
        return count

    def get_stats(self) -> Dict[str, int]:
        """获取缓存统计"""
        expired = sum(1 for e in self._cache.values() if e.is_expired)
        return {
            "total_entries": len(self._cache),
            "valid_entries": len(self._cache) - expired,
            "expired_entries": expired,
        }

    @property
    def size(self) -> int:
        return len(self._cache)

    def export_json(self, output_path: str) -> str:
        """导出缓存"""
        data = {
            "entries": {k: v.to_dict() for k, v in self._cache.items()},
            "stats": self.get_stats(),
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return output_path

    def import_json(self, input_path: str) -> int:
        """导入缓存"""
        with open(input_path, encoding="utf-8") as f:
            data = json.load(f)
        count = 0
        for path, entry_data in data.get("entries", {}).items():
            self._cache[path] = CacheEntry(
                file_path=entry_data.get("file_path", path),
                file_hash=entry_data.get("file_hash", ""),
                created_at=entry_data.get("created_at", ""),
                expires_at=entry_data.get("expires_at", ""),
            )
            count += 1
        return count


# ============================================================
# GitDiffParser
# ============================================================


class GitDiffParser:
    """Git diff解析器"""

    def get_changed_files(
        self,
        repo_path: str = ".",
        base_ref: str = "HEAD~1",
        target_ref: str = "HEAD",
    ) -> List[FileChange]:
        """从git diff获取变更文件列表"""
        try:
            result = subprocess.run(
                [
                    "git",
                    "diff",
                    "--name-status",
                    "--diff-filter=ACDMR",
                    base_ref,
                    target_ref,
                ],
                capture_output=True,
                text=True,
                cwd=repo_path,
                timeout=30,
            )
            if result.returncode != 0:
                return []
            return self._parse_name_status(result.stdout)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

    def get_diff_stats(
        self,
        repo_path: str = ".",
        base_ref: str = "HEAD~1",
        target_ref: str = "HEAD",
    ) -> Dict[str, Tuple[int, int]]:
        """获取每个文件的增删行数"""
        try:
            result = subprocess.run(
                [
                    "git",
                    "diff",
                    "--numstat",
                    base_ref,
                    target_ref,
                ],
                capture_output=True,
                text=True,
                cwd=repo_path,
                timeout=30,
            )
            if result.returncode != 0:
                return {}
            return self._parse_numstat(result.stdout)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return {}

    def compute_file_hash(self, file_path: str) -> str:
        """计算文件SHA256"""
        try:
            with open(file_path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except (FileNotFoundError, PermissionError):
            return ""

    @staticmethod
    def _parse_name_status(output: str) -> List[FileChange]:
        """解析git diff --name-status输出"""
        changes: List[FileChange] = []
        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) < 2:
                continue

            status = parts[0][0]
            type_map = {
                "A": ChangeType.ADDED,
                "M": ChangeType.MODIFIED,
                "D": ChangeType.DELETED,
                "R": ChangeType.RENAMED,
                "C": ChangeType.ADDED,
            }
            change_type = type_map.get(status, ChangeType.MODIFIED)

            if change_type == ChangeType.RENAMED and len(parts) >= 3:
                changes.append(
                    FileChange(
                        path=parts[2],
                        change_type=change_type,
                        old_path=parts[1],
                    )
                )
            else:
                changes.append(
                    FileChange(
                        path=parts[1],
                        change_type=change_type,
                    )
                )

        return changes

    @staticmethod
    def _parse_numstat(output: str) -> Dict[str, Tuple[int, int]]:
        """解析git diff --numstat输出"""
        stats: Dict[str, Tuple[int, int]] = {}
        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            try:
                adds = int(parts[0]) if parts[0] != "-" else 0
                dels = int(parts[1]) if parts[1] != "-" else 0
                stats[parts[2]] = (adds, dels)
            except ValueError:
                continue
        return stats


# ============================================================
# IncrementalAnalyzer
# ============================================================


class IncrementalAnalyzer:
    """增量分析器: 只分析变更文件"""

    # 默认跳过的文件模式
    DEFAULT_SKIP_PATTERNS = {
        ".md",
        ".txt",
        ".rst",
        ".csv",
        ".yml",
        ".yaml",
        ".png",
        ".jpg",
        ".gif",
        ".svg",
        ".ico",
        ".pyc",
        ".pyo",
        ".class",
        ".o",
        ".so",
        ".lock",
        ".sum",
    }

    def __init__(
        self,
        cache: Optional[AnalysisCache] = None,
        skip_patterns: Optional[Set[str]] = None,
    ):
        self._cache = cache or AnalysisCache()
        self._diff_parser = GitDiffParser()
        self._skip_patterns = skip_patterns or self.DEFAULT_SKIP_PATTERNS
        self._analyzers: Dict[str, Any] = {}

    @property
    def cache(self) -> AnalysisCache:
        return self._cache

    def analyze_incremental(
        self,
        repo_path: str = ".",
        base_ref: str = "HEAD~1",
        target_ref: str = "HEAD",
    ) -> IncrementalResult:
        """增量分析: 只分析变更文件"""
        result = IncrementalResult(scope=AnalysisScope.INCREMENTAL)

        changes = self._diff_parser.get_changed_files(repo_path, base_ref, target_ref)
        stats = self._diff_parser.get_diff_stats(repo_path, base_ref, target_ref)

        for change in changes:
            if change.path in stats:
                change.additions, change.deletions = stats[change.path]

        result.changes = changes
        result.total_files = len(changes)

        cache_hits = 0
        cache_misses = 0

        for change in changes:
            if self._should_skip(change):
                result.skipped_files += 1
                continue

            if change.change_type == ChangeType.DELETED:
                self._cache.invalidate(change.path)
                result.skipped_files += 1
                continue

            full_path = os.path.join(repo_path, change.path)
            file_hash = self._diff_parser.compute_file_hash(full_path)
            change.file_hash = file_hash

            cached = self._cache.get(change.path, file_hash)
            if cached:
                result.findings.extend(cached.analysis_result.get("findings", []))
                result.cached_files += 1
                cache_hits += 1
            else:
                findings = self._analyze_file(change, repo_path)
                result.findings.extend(findings)
                self._cache.put(
                    change.path,
                    file_hash,
                    {"findings": findings},
                )
                result.analyzed_files += 1
                cache_misses += 1

        result.cache_stats = {
            "hits": cache_hits,
            "misses": cache_misses,
        }
        return result

    def analyze_targeted(
        self,
        file_paths: List[str],
        repo_path: str = ".",
    ) -> IncrementalResult:
        """针对特定文件列表分析"""
        result = IncrementalResult(scope=AnalysisScope.TARGETED)
        result.total_files = len(file_paths)

        for fpath in file_paths:
            full_path = os.path.join(repo_path, fpath)
            file_hash = self._diff_parser.compute_file_hash(full_path)

            change = FileChange(
                path=fpath,
                change_type=ChangeType.MODIFIED,
                file_hash=file_hash,
            )

            if self._should_skip(change):
                result.skipped_files += 1
                continue

            cached = self._cache.get(fpath, file_hash)
            if cached:
                result.findings.extend(cached.analysis_result.get("findings", []))
                result.cached_files += 1
            else:
                findings = self._analyze_file(change, repo_path)
                result.findings.extend(findings)
                self._cache.put(fpath, file_hash, {"findings": findings})
                result.analyzed_files += 1

        return result

    def register_analyzer(self, language: str, analyzer: Any) -> None:
        """注册语言特定分析器"""
        self._analyzers[language] = analyzer

    def _should_skip(self, change: FileChange) -> bool:
        """判断是否跳过文件"""
        ext = Path(change.path).suffix.lower()
        return ext in self._skip_patterns

    def _analyze_file(
        self,
        change: FileChange,
        repo_path: str,
    ) -> List[Dict[str, Any]]:
        """分析单个文件"""
        findings: List[Dict[str, Any]] = []

        if change.language in self._analyzers:
            analyzer = self._analyzers[change.language]
            if hasattr(analyzer, "analyze_file"):
                try:
                    result = analyzer.analyze_file(os.path.join(repo_path, change.path))
                    if isinstance(result, list):
                        findings.extend(result)
                    elif isinstance(result, dict):
                        findings.append(result)
                except Exception as e:
                    findings.append(
                        {
                            "type": "analysis_error",
                            "file": change.path,
                            "error": str(e),
                        }
                    )
            return findings

        # Default: wire Phase-24 SASTEngine for source languages when no custom
        # analyzer is registered. Previously returned a non-security basic_scan
        # placeholder, leaving IncrementalAnalyzer as a capability island.
        sast_langs = {
            "python",
            "java",
            "javascript",
            "typescript",
            "go",
            "kotlin",
        }
        if change.language in sast_langs:
            findings.extend(self._sast_scan_file(change, repo_path))
            if findings:
                return findings

        findings.append(
            {
                "type": "basic_scan",
                "file": change.path,
                "language": change.language,
                "change_type": change.change_type.value,
                "additions": change.additions,
                "deletions": change.deletions,
            }
        )

        return findings

    def _sast_scan_file(
        self,
        change: FileChange,
        repo_path: str,
    ) -> List[Dict[str, Any]]:
        """Run SASTEngine on one changed source file (honest, no fabricated hits)."""
        full_path = os.path.join(repo_path, change.path)
        if not os.path.isfile(full_path):
            return []
        try:
            from src.analyzers_unified.ai.agentic_workflow.sast_engine import (
                Language,
                create_engine,
                detect_language,
            )
        except Exception as e:
            return [
                {
                    "type": "analysis_error",
                    "file": change.path,
                    "error": f"sast_import_failed: {e}",
                    "backend_status": "unavailable",
                }
            ]

        lang_map = {
            "python": Language.PYTHON,
            "java": Language.JAVA,
            "javascript": Language.JAVASCRIPT,
            "typescript": Language.JAVASCRIPT,
            "go": Language.GO,
            "kotlin": Language.JAVA,  # best-effort; engine may regex-fallback
        }
        language = lang_map.get(change.language)
        if language is None:
            language = detect_language(Path(full_path))

        try:
            engine = create_engine()
            result = engine.scan_file(full_path, language=language)
        except Exception as e:
            return [
                {
                    "type": "analysis_error",
                    "file": change.path,
                    "error": str(e),
                    "backend_status": "unavailable",
                }
            ]

        mode = (
            "regex_fallback"
            if any("using_regex_fallback" in str(err) for err in (result.errors or []))
            else "ast"
        )
        out: List[Dict[str, Any]] = []
        for f in result.findings:
            d = (
                f.to_dict()
                if hasattr(f, "to_dict")
                else {
                    "rule_id": getattr(f, "rule_id", ""),
                    "message": getattr(f, "message", ""),
                }
            )
            loc = d.get("location") or {}
            sev = d.get("severity", "medium")
            if hasattr(sev, "value"):
                sev = sev.value
            cwe_list = d.get("cwe") or []
            cwe = cwe_list[0] if isinstance(cwe_list, list) and cwe_list else ""
            out.append(
                {
                    "type": "sast",
                    "engine": "sast_engine",
                    "mode": mode,
                    "backend_status": "real",
                    "title": d.get("rule_name") or d.get("rule_id") or "SAST finding",
                    "rule_id": d.get("rule_id"),
                    "severity": str(sev).lower(),
                    "cwe": cwe,
                    "cwe_id": cwe,
                    "file": change.path,
                    "file_path": loc.get("file") or change.path,
                    "line": loc.get("line") or 0,
                    "message": d.get("message"),
                    "evidence": f"{change.path}:{loc.get('line') or 0}",
                }
            )
        return out


# ============================================================
# 便捷函数
# ============================================================


def analyze_changes(
    repo_path: str = ".",
    base_ref: str = "HEAD~1",
    target_ref: str = "HEAD",
) -> IncrementalResult:
    """快速增量分析"""
    analyzer = IncrementalAnalyzer()
    return analyzer.analyze_incremental(repo_path, base_ref, target_ref)


def analyze_files(
    file_paths: List[str],
    repo_path: str = ".",
) -> IncrementalResult:
    """分析特定文件列表"""
    analyzer = IncrementalAnalyzer()
    return analyzer.analyze_targeted(file_paths, repo_path)


def compute_file_hash(file_path: str) -> str:
    """计算文件哈希"""
    return GitDiffParser().compute_file_hash(file_path)
