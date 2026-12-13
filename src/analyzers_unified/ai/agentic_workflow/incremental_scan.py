"""G3 Week 4: Performance Phase 2 — 增量扫描

增量扫描: APK 版本对比 → 只扫描变更部分
模式: 文件级 diff (新增/修改/删除) → 选择性工具执行
"""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class FileChange:
    """文件变更"""

    path: str  # APK 内部路径
    change_type: str  # added | modified | removed
    old_hash: str = ""  # 旧版本哈希
    new_hash: str = ""  # 新版本哈希


@dataclass
class IncrementalResult:
    """增量扫描结果"""

    changes: List[FileChange] = field(default_factory=list)
    added_files: List[str] = field(default_factory=list)
    modified_files: List[str] = field(default_factory=list)
    removed_files: List[str] = field(default_factory=list)
    unchanged_count: int = 0
    total_files: int = 0
    change_ratio: float = 0.0  # 变更比例 (0-1)
    should_full_scan: bool = False  # 是否需要全量扫描


class IncrementalScanner:
    """增量扫描器 (APK 版本对比).

    模式吸收: Infer 增量分析 + scan_diff 版本对比
    策略:
    1. 文件级哈希对比 (新增/修改/删除)
    2. 变更比例 < 30% → 增量扫描 (只扫变更文件)
    3. 变更比例 ≥ 30% → 全量扫描 (增量收益不足)
    """

    # 增量扫描阈值 (变更比例超过此值 → 全量)
    INCREMENTAL_THRESHOLD = 0.30

    # 可扫描的文件扩展名
    SCANNABLE_EXTENSIONS = {
        ".xml",
        ".java",
        ".kt",
        ".smali",
        ".py",
        ".js",
        ".so",
        ".dex",
        ".json",
        ".yaml",
        ".yml",
        ".properties",
    }

    @staticmethod
    def _hash_content(content: bytes) -> str:
        """计算内容哈希."""
        return hashlib.sha256(content).hexdigest()[:16]

    @staticmethod
    def _list_apk_files(apk_path: str) -> Dict[str, str]:
        """列出 APK 内文件及哈希.

        Returns:
            {file_path: content_hash}
        """
        result: Dict[str, str] = {}
        path = Path(apk_path)

        if not path.exists():
            return result

        if path.is_file() and path.suffix == ".apk":
            # APK (ZIP) 文件
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    for name in zf.namelist():
                        if Path(name).suffix.lower() in IncrementalScanner.SCANNABLE_EXTENSIONS:
                            content = zf.read(name)
                            result[name] = IncrementalScanner._hash_content(content)
            except zipfile.BadZipFile:
                pass
        elif path.is_dir():
            # 目录 (解包后的 APK)
            for f in path.rglob("*"):
                if f.is_file() and f.suffix.lower() in IncrementalScanner.SCANNABLE_EXTENSIONS:
                    rel_path = str(f.relative_to(path))
                    content = f.read_bytes()
                    result[rel_path] = IncrementalScanner._hash_content(content)

        return result

    def compute_diff(self, old_apk: str, new_apk: str) -> IncrementalResult:
        """计算两个版本间的差异.

        Args:
            old_apk: 旧版本 APK 路径
            new_apk: 新版本 APK 路径

        Returns:
            增量结果 (变更列表 + 是否需要全量)
        """
        old_files = self._list_apk_files(old_apk)
        new_files = self._list_apk_files(new_apk)

        result = IncrementalResult()
        result.total_files = len(new_files)

        # 新增文件 (在新版本中存在, 旧版本不存在)
        for path, new_hash in new_files.items():
            if path not in old_files:
                change = FileChange(
                    path=path,
                    change_type="added",
                    new_hash=new_hash,
                )
                result.changes.append(change)
                result.added_files.append(path)
            elif old_files[path] != new_hash:
                # 修改文件 (哈希不同)
                change = FileChange(
                    path=path,
                    change_type="modified",
                    old_hash=old_files[path],
                    new_hash=new_hash,
                )
                result.changes.append(change)
                result.modified_files.append(path)
            else:
                # 未变更
                result.unchanged_count += 1

        # 删除文件 (旧版本存在, 新版本不存在)
        for path in old_files:
            if path not in new_files:
                change = FileChange(
                    path=path,
                    change_type="removed",
                    old_hash=old_files[path],
                )
                result.changes.append(change)
                result.removed_files.append(path)

        # 计算变更比例
        if result.total_files > 0:
            changed = len(result.added_files) + len(result.modified_files)
            result.change_ratio = changed / result.total_files
        elif len(old_files) > 0:
            # 新版本为空 → 全部删除
            result.change_ratio = 1.0

        # 判断是否需要全量扫描
        result.should_full_scan = result.change_ratio >= self.INCREMENTAL_THRESHOLD

        return result

    def get_files_to_scan(self, diff: IncrementalResult) -> List[str]:
        """获取需要扫描的文件列表 (增量模式).

        Returns:
            需要扫描的文件路径列表 (新增 + 修改)
        """
        if diff.should_full_scan:
            return []  # 空列表 = 全量扫描
        return diff.added_files + diff.modified_files

    def estimate_speedup(self, diff: IncrementalResult) -> float:
        """估算加速比.

        Returns:
            预估加速倍数 (1.0 = 无加速)
        """
        if diff.should_full_scan or diff.total_files == 0:
            return 1.0

        # 增量: 只扫描变更文件
        files_to_scan = len(diff.added_files) + len(diff.modified_files)
        if files_to_scan == 0:
            return float("inf")  # 无变更 → 无限加速

        return diff.total_files / files_to_scan


__all__ = ["FileChange", "IncrementalResult", "IncrementalScanner"]
