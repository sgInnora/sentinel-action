"""增量分析（缓存与差分）（TOP30 方案 17，P2，c245）。

重复分析同目标 → 只分析变化部分（缓存 + 差分）。

设计:
- 缓存键: SHA256(target_path + file_hash + intent + tool_set)
- 变化检测: 文件哈希对比（目标文件内容变化 → 缓存失效）
- 增量分析: 目标未变 → 返回缓存结果（跳过重复分析）;
  目标已变 → 重新分析（全量, 因为无法确定变化影响范围）

价值: 提升分析效率（重复分析同目标时跳过全量分析, 直接
返回缓存结果）
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

DEFAULT_CACHE_DIR = (
    Path(__file__).resolve().parent.parent.parent.parent.parent
    / ".planning"
    / "flywheel"
    / "analysis_cache"
)


def compute_file_hash(file_path: str | Path) -> str:
    """计算文件内容 SHA256 哈希。"""
    path = Path(file_path)
    if not path.exists():
        return ""
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def compute_cache_key(
    target: str,
    intent: str,
    tool_set: list[str] | None = None,
) -> str:
    """计算缓存键。

    缓存键 = SHA256(target_path + file_hash + intent + sorted_tool_set)

    Returns:
        str: 缓存键（64 字符 hex）
    """
    file_hash = compute_file_hash(target)
    tool_str = ",".join(sorted(tool_set)) if tool_set else ""
    key_material = f"{target}|{file_hash}|{intent}|{tool_str}"
    return hashlib.sha256(key_material.encode()).hexdigest()


class AnalysisCache:
    """分析结果缓存。

    管理分析结果的缓存与检索:
    - get_cached: 获取缓存结果
    - store: 存储结果到缓存
    - invalidate: 使缓存条目失效
    - get_statistics: 获取缓存统计信息
    """

    def __init__(self, cache_dir: Path | str = DEFAULT_CACHE_DIR) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._hits = 0
        self._misses = 0

    def _cache_path(self, cache_key: str) -> Path:
        return self.cache_dir / f"{cache_key}.json"

    def get_cached(self, cache_key: str) -> dict | None:
        """获取缓存结果。

        Returns:
            dict | None: 缓存结果（None = 缓存未命中）
        """
        cache_path = self._cache_path(cache_key)
        if not cache_path.exists():
            self._misses += 1
            return None
        try:
            result = json.loads(cache_path.read_text(encoding="utf-8"))
            self._hits += 1
            return result
        except Exception as e:
            logger.warning("缓存读取失败: %s", e)
            self._misses += 1
            return None

    def store(
        self,
        cache_key: str,
        result: dict,
    ) -> bool:
        """存储结果到缓存。"""
        cache_path = self._cache_path(cache_key)
        try:
            cache_path.write_text(
                json.dumps(result, ensure_ascii=False, default=str), encoding="utf-8"
            )
            return True
        except Exception as e:
            logger.warning("缓存写入失败: %s", e)
            return False

    def invalidate(self, cache_key: str) -> bool:
        """使缓存条目失效（删除）。"""
        cache_path = self._cache_path(cache_key)
        if cache_path.exists():
            try:
                cache_path.unlink()
                return True
            except Exception as e:
                logger.warning("缓存删除失败: %s", e)
                return False
        return False

    def get_statistics(self) -> dict:
        """获取缓存统计信息。"""
        total = self._hits + self._misses
        hit_rate = self._hits / total if total > 0 else 0.0
        return {
            "total_requests": total,
            "cache_hits": self._hits,
            "cache_misses": self._misses,
            "hit_rate": round(hit_rate, 4),
            "cached_entries": len(list(self.cache_dir.glob("*.json"))),
        }


def detect_changes(
    target: str,
    cached_file_hash: str,
) -> dict:
    """检测目标文件变化。

    Args:
        target: 目标文件路径
        cached_file_hash: 缓存的文件哈希

    Returns:
        dict: 变化检测报告
    """
    current_hash = compute_file_hash(target)
    changed = current_hash != cached_file_hash and current_hash != ""  # 文件不存在不算变化
    return {
        "target": target,
        "current_file_hash": current_hash,
        "cached_file_hash": cached_file_hash,
        "changed": changed,
    }


def incremental_analyze(
    target: str,
    intent: str,
    analyze_fn: Any,
    tool_set: list[str] | None = None,
    cache: AnalysisCache | None = None,
) -> dict:
    """增量分析（缓存 + 差分）。

    Args:
        target: 分析目标
        intent: 分析意图
        analyze_fn: 分析函数（接收 target + intent, 返回 dict）
        tool_set: 工具集（用于缓存键计算）
        cache: 分析缓存（None = 创建新缓存）

    Returns:
        dict: 分析结果（含缓存命中信息）
    """
    if cache is None:
        cache = AnalysisCache()

    cache_key = compute_cache_key(target, intent, tool_set)

    # 尝试获取缓存结果
    cached = cache.get_cached(cache_key)
    if cached is not None:
        # 缓存命中 → 直接返回缓存结果（跳过重复分析）
        return {
            "cache_hit": True,
            "cache_key": cache_key,
            "result": cached.get("result"),
            "analysis_duration_s": 0.0,
        }

    # 缓存未命中 → 执行全量分析
    start = time.monotonic()
    result = analyze_fn(target, intent)
    duration = time.monotonic() - start

    # 存储结果到缓存
    cache.store(
        cache_key,
        {
            "target": target,
            "intent": intent,
            "file_hash": compute_file_hash(target),
            "stored_at": time.time(),
            "result": result,
        },
    )

    return {
        "cache_hit": False,
        "cache_key": cache_key,
        "result": result,
        "analysis_duration_s": duration,
    }


def verify_incremental_pipeline() -> dict:
    """增量分析管道正向触发自检。

    构造必然产生缓存命中的分析场景，过增量分析管道，验证:
    - 首次分析: 缓存未命中 → 全量分析 → 结果存缓存
    - 二次分析: 缓存命中 → 直接返回缓存结果（跳过重复分析）
    - 缓存统计: hit_rate 正确计算

    Returns:
        自检结果 dict: passed / details
    """
    import tempfile

    # 创建临时缓存目录（隔离测试）
    with tempfile.TemporaryDirectory() as tmpdir:
        cache = AnalysisCache(cache_dir=tmpdir)

        # 构造分析函数（记录调用次数）
        call_count = {"n": 0}

        def analyze_fn(target: str, intent: str) -> dict:
            call_count["n"] += 1
            return {"findings_count": 2, "target": target}

        # 1. 首次分析: 缓存未命中
        r1 = incremental_analyze(
            "tests/samples/mini_test.apk", "vulnerability_inventory", analyze_fn, cache=cache
        )
        first_miss = (
            r1["cache_hit"] is False
            and call_count["n"] == 1
            and r1["result"]["findings_count"] == 2
        )

        # 2. 二次分析: 缓存命中（同目标+同意图+同工具集）
        r2 = incremental_analyze(
            "tests/samples/mini_test.apk", "vulnerability_inventory", analyze_fn, cache=cache
        )
        second_hit = (
            r2["cache_hit"] is True
            and call_count["n"] == 1  # 分析函数未被再次调用
            and r2["result"]["findings_count"] == 2
        )

        # 3. 缓存统计验证
        stats = cache.get_statistics()
        stats_correct = (
            stats["total_requests"] == 2
            and stats["cache_hits"] == 1
            and stats["cache_misses"] == 1
            and stats["hit_rate"] == 0.5
        )

        # 4. 变化检测验证（文件哈希对比）
        file_hash = compute_file_hash("tests/samples/mini_test.apk")
        change_report = detect_changes("tests/samples/mini_test.apk", file_hash)
        change_detection_works = change_report["changed"] is False  # 同文件 → 无变化

        # 5. 缓存失效验证
        invalidate_ok = cache.invalidate(r1["cache_key"])
        r3 = incremental_analyze(
            "tests/samples/mini_test.apk", "vulnerability_inventory", analyze_fn, cache=cache
        )
        invalidation_works = (
            invalidate_ok
            and r3["cache_hit"] is False  # 失效后 → 重新分析
            and call_count["n"] == 2  # 分析函数被再次调用
        )

    passed = (
        first_miss
        and second_hit
        and stats_correct
        and change_detection_works
        and invalidation_works
    )
    return {
        "passed": passed,
        "first_miss": first_miss,
        "second_hit": second_hit,
        "stats_correct": stats_correct,
        "change_detection_works": change_detection_works,
        "invalidation_works": invalidation_works,
        "statistics": stats,
    }
