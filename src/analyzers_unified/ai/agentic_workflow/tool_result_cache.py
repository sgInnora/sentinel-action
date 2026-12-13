"""G3 Week 3: Performance Phase 1 — 工具结果缓存 (C2-W4: 磁盘持久化)

瓶颈分析 (benchmark 数据):
- 平均 222s, 中位 187s, 最慢 846s
- APK: 820-832 tools/scan, ELF: 648 tools/scan
- 瓶颈: 工具数量 × 串行执行

优化策略:
1. ToolResultCache: (tool_name, input_hash) → result 跨扫描缓存
2. 相同输入的工具调用直接命中缓存 (跳过执行)
3. LRU 淘汰策略 (内存控制)
4. C2-W4 (2026-10-31, 3LLM P9-P12 裁决):
   - 磁盘持久化: per-tool 分片 JSON 写 ~/.cache/sentinel/tools/<tool>.json (原子替换)
   - 复合版本键: (tool_name, code_sha, ext_tool_version, input_hash)
     — code_sha = 工具函数源 hash (inspect.getsource), 防陈旧缓存漏报
   - TTL 用持久化 created_at 绝对过期 (非进程启动时间)
   - 命中/未命中计数器持久化
   - env var SENTINEL_CACHE_DIR 可配置
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import tempfile
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple


DEFAULT_CACHE_DIR = os.environ.get("SENTINEL_CACHE_DIR", os.path.expanduser("~/.cache/sentinel"))


@dataclass
class CacheEntry:
    """缓存条目"""

    result: Any  # 工具结果
    timestamp: float  # 创建时间
    hit_count: int = 0  # 命中次数
    size_estimate: int = 0  # 大小估算 (bytes)


class ToolResultCache:
    """工具结果缓存 (LRU).

    模式: (tool_name, input_hash) → result
    场景: 相同 APK/文件的重复扫描 (CI/CD 增量、开发迭代)
    """

    def __init__(
        self,
        max_entries: int = 1000,
        max_memory_mb: float = 512,
        ttl_seconds: float = 3600,
        disk_cache_dir: Optional[str] = None,
        disk_enabled: bool = True,
    ):
        self._cache: OrderedDict[Tuple[str, str], CacheEntry] = OrderedDict()
        self._max_entries = max_entries
        self._max_memory = max_memory_mb * 1024 * 1024  # bytes
        self._ttl = ttl_seconds
        self._current_memory = 0

        # C2-W4: 磁盘持久化 (per-tool 分片, 原子替换)
        self._disk_dir = Path(disk_cache_dir or DEFAULT_CACHE_DIR) / "tools"
        self._disk_enabled = disk_enabled

        # 统计
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.disk_hits = 0
        self.disk_writes = 0

    @staticmethod
    def _make_key(tool_name: str, input_data: Any, tool_version: str = "") -> Tuple[str, str]:
        """生成缓存键: (tool_name, versioned_input_hash).

        C2-W4: tool_version (code_sha + ext_tool_version) 折入 hash —
        工具逻辑变化 → 键变 → 旧缓存不命中 (防陈旧缓存漏报)。
        """
        # 序列化输入
        try:
            serialized = json.dumps(input_data, sort_keys=True, default=str)
        except (TypeError, ValueError):
            serialized = str(input_data)

        # c55: 样本内容指纹折入 key — 同路径样本内容变化时旧缓存不命中
        # (FP ground truth 样本迭代场景实测踩坑: dex 注入后旧缓存仍返回
        #  修正前结果, notification miss 假阴性)。mtime+size 快速指纹,
        #  零内容 hash 开销; 路径型参数逐个探测。
        content_fp = ""
        if isinstance(input_data, dict):
            for _v in input_data.values():
                if isinstance(_v, str) and os.path.isfile(_v):
                    try:
                        _st = os.stat(_v)
                        content_fp = f"|fp:{_st.st_mtime_ns}:{_st.st_size}"
                        break
                    except OSError:
                        break

        versioned = (
            f"{tool_version}|{serialized}{content_fp}"
            if (tool_version or content_fp)
            else serialized
        )
        input_hash = hashlib.sha256(versioned.encode()).hexdigest()[:16]
        return (tool_name, input_hash)

    @staticmethod
    def compute_tool_version(tool_fn: Callable, ext_tool_version: str = "") -> str:
        """复合版本: 工具函数源 hash + 外部工具版本 (P10 裁决).

        git sha 单独不够 (外部工具独立变化); 版本号单独不够 (wrapper 逻辑变化)。
        """
        try:
            source = inspect.getsource(tool_fn)
        except (OSError, TypeError):
            source = tool_fn.__qualname__
        code_sha = hashlib.sha256(source.encode()).hexdigest()[:12]
        return f"{code_sha}+{ext_tool_version}" if ext_tool_version else code_sha

    def get(self, tool_name: str, input_data: Any, tool_version: str = "") -> Optional[Any]:
        """获取缓存结果 (内存 → 磁盘 → miss).

        Returns:
            缓存的结果, 或 None (未命中)
        """
        key = self._make_key(tool_name, input_data, tool_version)
        entry = self._cache.get(key)

        if entry is None:
            # C2-W4: 磁盘回填 (跨进程命中)
            entry = self._load_from_disk(tool_name, key)
            if entry is not None:
                self._cache[key] = entry
                self._cache.move_to_end(key)
                entry.hit_count += 1
                self.disk_hits += 1
                self.hits += 1
                return entry.result
            self.misses += 1
            return None

        # TTL 检查
        if time.time() - entry.timestamp > self._ttl:
            self._evict(key)
            self.misses += 1
            return None

        # 命中: 移到末尾 (LRU)
        self._cache.move_to_end(key)
        entry.hit_count += 1
        self.hits += 1
        return entry.result

    def put(self, tool_name: str, input_data: Any, result: Any, tool_version: str = "") -> None:
        """存储结果到缓存 (内存 + 磁盘)."""
        key = self._make_key(tool_name, input_data, tool_version)

        # 大小估算
        try:
            size = len(json.dumps(result, default=str))
        except Exception:
            size = 1024  # 默认 1KB

        # 内存检查: 超限时淘汰最旧
        while self._current_memory + size > self._max_memory and self._cache:
            self._evict_oldest()

        # 条目数检查
        while len(self._cache) >= self._max_entries:
            self._evict_oldest()

        # 存储
        entry = CacheEntry(
            result=result,
            timestamp=time.time(),
            size_estimate=size,
        )
        self._cache[key] = entry
        self._current_memory += size

        # C2-W4: 磁盘写入 (per-tool 分片, 原子替换)
        self._save_to_disk(tool_name, key, entry)

    # ------------------------------------------------------------------
    # C2-W4: 磁盘持久化 (per-tool 分片 JSON, 原子替换)
    # ------------------------------------------------------------------

    def _disk_path(self, tool_name: str) -> Path:
        # 工具名消毒: 只保留安全字符, 防 path traversal
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in tool_name)
        return self._disk_dir / f"{safe[:120]}.json"

    def _save_to_disk(self, tool_name: str, key: Tuple[str, str], entry: CacheEntry) -> None:
        """写入 per-tool 分片 JSON (原子替换: .tmp → rename)."""
        if not self._disk_enabled:
            return
        try:
            shard = self._read_shard(tool_name)
            shard[":".join(key)] = {
                "result": entry.result,
                "timestamp": entry.timestamp,  # 绝对时间 (TTL 跨进程延续)
                "size": entry.size_estimate,
                "hit_count": entry.hit_count,
            }
            self._disk_dir.mkdir(parents=True, exist_ok=True)
            path = self._disk_path(tool_name)
            # 原子替换: 同目录 tmp + os.replace
            fd, tmp = tempfile.mkstemp(dir=self._disk_dir, suffix=".tmp")
            with os.fdopen(fd, "w") as f:
                json.dump(shard, f, default=str)
            os.replace(tmp, path)
            self.disk_writes += 1
        except OSError:
            # 磁盘不可用不阻断扫描 (缓存是优化非依赖)
            pass

    def _read_shard(self, tool_name: str) -> Dict[str, Any]:
        path = self._disk_path(tool_name)
        # T2b fix: sweep stale .tmp leftovers from crash windows
        # (mkstemp → os.replace 之间的崩溃残留). Best-effort, non-fatal.
        try:
            for stale in self._disk_dir.glob("*.tmp"):
                if time.time() - stale.stat().st_mtime > 3600:
                    stale.unlink(missing_ok=True)
        except OSError:
            pass
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return {}

    def _load_from_disk(self, tool_name: str, key: Tuple[str, str]) -> Optional[CacheEntry]:
        """从磁盘分片回填 (TTL 用持久化 created_at 绝对过期)."""
        if not self._disk_enabled:
            return None
        shard = self._read_shard(tool_name)
        raw = shard.get(":".join(key))
        if raw is None:
            return None
        # TTL: 持久化时间戳绝对过期 (非进程启动时间)
        if time.time() - raw.get("timestamp", 0) > self._ttl:
            return None
        try:
            size = int(raw.get("size", 1024))
        except (TypeError, ValueError):
            size = 1024
        return CacheEntry(
            result=raw.get("result"),
            timestamp=float(raw.get("timestamp", time.time())),
            hit_count=int(raw.get("hit_count", 0)),
            size_estimate=size,
        )

    def _evict(self, key: Tuple[str, str]) -> None:
        """淘汰指定条目."""
        entry = self._cache.pop(key, None)
        if entry:
            self._current_memory -= entry.size_estimate
            self.evictions += 1

    def _evict_oldest(self) -> None:
        """淘汰最旧条目 (LRU)."""
        if self._cache:
            oldest_key = next(iter(self._cache))
            self._evict(oldest_key)

    def clear(self) -> None:
        """清空缓存."""
        self._cache.clear()
        self._current_memory = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def stats(self) -> Dict[str, Any]:
        """缓存统计."""
        total = self.hits + self.misses
        hit_rate = self.hits / total if total > 0 else 0.0
        return {
            "entries": len(self._cache),
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(hit_rate, 3),
            "evictions": self.evictions,
            "memory_mb": round(self._current_memory / 1024 / 1024, 2),
        }

    def warm_from_file(self, cache_file: str) -> int:
        """从文件预热缓存 (持久化恢复).

        Returns:
            加载的条目数
        """
        path = Path(cache_file)
        if not path.exists():
            return 0

        try:
            data = json.loads(path.read_text())
            for key_str, entry_data in data.items():
                tool_name, input_hash = key_str.split(":", 1)
                self._cache[(tool_name, input_hash)] = CacheEntry(
                    result=entry_data.get("result"),
                    timestamp=entry_data.get("timestamp", time.time()),
                    size_estimate=entry_data.get("size", 1024),
                )
                self._current_memory += entry_data.get("size", 1024)
            return len(self._cache)
        except (json.JSONDecodeError, KeyError):
            return 0

    def save_to_file(self, cache_file: str) -> int:
        """持久化缓存到文件.

        Returns:
            保存的条目数
        """
        data = {}
        for (tool_name, input_hash), entry in self._cache.items():
            key_str = f"{tool_name}:{input_hash}"
            data[key_str] = {
                "result": entry.result,
                "timestamp": entry.timestamp,
                "size": entry.size_estimate,
            }

        Path(cache_file).parent.mkdir(parents=True, exist_ok=True)
        Path(cache_file).write_text(json.dumps(data, default=str))
        return len(data)


# 全局缓存实例 (单例)
_global_cache: Optional[ToolResultCache] = None


def get_global_cache() -> ToolResultCache:
    """获取全局工具结果缓存."""
    global _global_cache
    if _global_cache is None:
        _global_cache = ToolResultCache()
    return _global_cache


__all__ = ["ToolResultCache", "CacheEntry", "get_global_cache"]
