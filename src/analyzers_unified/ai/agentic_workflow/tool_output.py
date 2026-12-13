"""
StandardToolOutput — LangGraph Tool 统一输出层
===============================================

5-LLM共识方案 (iter6):
- Pydantic v2 BaseModel 定义数据契约
- standardize_tool_output 装饰器包裹所有Tool
- 敏感数据脱敏 (IP/密钥/token/password)
- 大载荷引用传递 (>4KB → 文件路径)
- 异常统一捕获防穿透

Critic审查修复:
- artifact_refs 替代 is_file_reference (LangGraph Artifact范式)
- model_dump_json() 返回标准JSON字符串 (防单引号解析失败)
- tempfile安全目录 + 0o600权限
"""

import concurrent.futures
import functools
import inspect
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
import traceback
import unicodedata
import uuid
from collections.abc import Callable
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


logger = logging.getLogger(__name__)

# 大载荷阈值 (超过则落盘引用传递)
MAX_PAYLOAD_SIZE_BYTES = 4096

# KD-8: 轻量消息阈值 (超过则替换为artifact引用+摘要)
MAX_LIGHT_MSG_BYTES = 8192

# 摘要保留的最大字符数 (落盘时data字段保留摘要而非引用字符串)
MAX_SUMMARY_SIZE_BYTES = 3500

# G-165: 安全发现关键字集合 — 摘要时保留紧凑版而非 "[N items]" 字符串
# 这些key下的列表包含安全发现, 被截断成字符串会导致 findings=0 的致命bug
_SECURITY_FINDING_KEYS = frozenset(
    {
        "findings",
        "secrets",
        "vulnerabilities",
        "issues",
        "high_risk_surfaces",
        "leaked_secrets",
        "pending_intent_risks",
        "exported_activities",
        "exported_services",
        "exported_receivers",
        "content_providers",
        "deep_links",
        "cve_results",
        "source_findings",
        "sink_findings",
        "attack_paths",
        "validation_results",
        "risk_factors",
        "successful_credentials",
        "security_issues",
        "detections",
        "violations",
        "alerts",
        "warnings",
        "privacy_violations",
        "sdk_violations",
        "compliance_issues",
        "crypto_functions",
        "hook_results",
        "native_crypto_cross_layer",
        "protocols_detected",
        "pinning_issues",
        "webview_issues",
        "cert_issues",
        "ssl_issues",
        "data_leakage_points",
        "hardcoded_secrets",
        "leakage_details",
        "obfuscation_results",
        "protection_results",
        "sbom_vulnerabilities",
        "patch_suggestions",
        "hook_targets",
        "api_trace_findings",
        "monkey_crashes",
        # G-166: iter76审计补充 — evasion/fuzz/encryption域
        "evasion_techniques",
        "fuzz_results",
        "encryption_findings",
        "encryption_methods",
        # M1 CIC R10: fuse_findings输出的融合列表 — 超4KB时必须保留结构化摘要
        "fused_findings",
        # analyze_encryption crypto 弱点(SHA1/ECB/DES/NoPadding)+ 硬编码密钥 —
        # 此前不在集合, >4KB 时被 compact 成占位串, findings 全路径静默丢弃
        "insecure_practices",
        "hardcoded_keys",
    }
)


def _get_temp_dir() -> str:
    """获取安全的临时目录"""
    base = os.path.join(tempfile.gettempdir(), "sentinel_tool_outputs")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return base


class StandardToolOutput(BaseModel):
    """LangGraph Tool 标准输出模型 (Pydantic v2)"""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success", "error", "partial"] = Field(..., description="执行状态")
    message: str = Field(..., description="人类可读的执行结果摘要")
    data: Optional[Any] = Field(default=None, description="结构化数据载荷 (必须可JSON序列化)")
    artifact_refs: List[str] = Field(
        default_factory=list,
        description="大文件/附件的绝对路径列表",
    )
    error_details: Optional[str] = Field(default=None, description="原始traceback (仅error状态)")


# ---- 敏感数据脱敏 ----

_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CRED_PATTERN = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api_key|apikey|authorization)"
    r"[\s=:]+['\"]?([^\s'\",}]{4,})['\"]?",
)
_BEARER_PATTERN = re.compile(
    r"(?i)bearer\s+[a-zA-Z0-9_\-.]+",
)


def mask_sensitive_data(data: Any) -> Any:
    """递归脱敏: 过滤 IP / keys / tokens / passwords"""
    try:
        if isinstance(data, str):
            data = _IP_PATTERN.sub("[REDACTED_IP]", data)
            data = _CRED_PATTERN.sub(r"\1=[REDACTED]", data)
            data = _BEARER_PATTERN.sub("Bearer [REDACTED]", data)
            return data
        if isinstance(data, dict):
            return {k: mask_sensitive_data(v) for k, v in data.items()}
        if isinstance(data, (list, tuple)):
            return [mask_sensitive_data(item) for item in data]
    except Exception:
        pass
    return data


# ---- Artifact Registry (G-62: Tool间数据自动传递) ----

# P0 共享常量: 第三方SDK路径排除列表 (减少payload源码扫描假阳性)
# 所有工具必须使用此列表,不可自行硬编码 (Architect R3 review)
PAYLOAD_SDK_EXCLUDE_PATHS = frozenset(
    {
        "androidx/",
        "android/support/",
        "com/google/",
        "okhttp3/",
        "okio/",
        "retrofit2/",
        "com/squareup/",
        "org/json/",
        "com/fasterxml/",
        "org/apache/",
        "kotlin/",
        "kotlinx/",
        "com/facebook/",
        "io/reactivex/",
        "com/github/",
        "org/greenrobot/",
        "com/bumptech/",
        "de/greenrobot/",
    }
)

# CI-004: 单文件读取大小上限 (512KB) — 防止混淆后大型类导致OOM
PAYLOAD_FILE_SIZE_LIMIT = 512 * 1024


def is_sdk_path(rel_path: str) -> bool:
    """CI-001: 精确前缀匹配替代子串包含，防止 com/google_evil 绕过。"""
    normalized = rel_path.replace(os.sep, "/")
    if not normalized.endswith("/"):
        normalized += "/"
    return any(normalized.startswith(prefix) for prefix in PAYLOAD_SDK_EXCLUDE_PATHS)


class ArtifactRegistry:
    """跨Tool artifact注册表，支持后续Tool自动查找前序Tool的输出。

    解决的问题: Tool之间的数据传递完全依赖LLM Agent正确构造参数，
    ArtifactRegistry提供了一种自动查找机制作为补充。

    iter69 G-124/G-125: 添加threading.Lock并发安全保护。
    ConcurrentToolNode最大5并发，多线程同时register/find可能导致数据污染。

    用法:
        # Tool A 输出时自动注册
        ArtifactRegistry.register("probe_server_endpoints", result_data, artifact_paths)

        # Tool B 自动查找 Tool A 的输出
        server_probe = ArtifactRegistry.find("probe_server_endpoints")
    """

    _registry: Dict[str, Dict[str, Any]] = {}  # tool_name → {data, artifact_refs, timestamp}
    _lock = threading.Lock()

    @classmethod
    def register(cls, tool_name: str, data: Any, artifact_refs: List[str] = None) -> None:
        """注册Tool输出 (线程安全)"""
        import time

        entry = {
            "data": data,
            "artifact_refs": artifact_refs or [],
            "timestamp": time.time(),
        }
        with cls._lock:
            cls._registry[tool_name] = entry

    @classmethod
    def find(cls, tool_name: str) -> Optional[Any]:
        """查找前序Tool的输出数据。如果落盘了则自动从artifact读取。(线程安全)"""
        with cls._lock:
            entry = cls._registry.get(tool_name)
        if not entry:
            return None

        data = entry["data"]
        # 如果data是artifact引用字符串，自动从文件加载 (文件I/O在锁外执行)
        if isinstance(data, str) and "artifact" in data.lower() and entry["artifact_refs"]:
            for ref in entry["artifact_refs"]:
                if os.path.exists(ref):
                    try:
                        with open(ref, encoding="utf-8") as f:
                            return json.load(f)
                    except (json.JSONDecodeError, OSError):
                        continue
        return data

    @classmethod
    def find_data(cls, tool_name: str) -> Optional[Any]:
        """查找前序Tool的**内层数据**（c31 统一签名）。

        背景: standardize_tool_output 自动注册的是 masked_data 整体——即
        {status, message, data, ...} 外层包装, 工具真实结果在内层 data 键。
        375 个 find() 消费方中大量直接 .get("activities") 式外层取键,
        拿到的永远是 None（c28 K59 的 tools_hybrid_repack.py:507 双层坑的同族问题）。

        本方法自动下钻: 外层包装 dict 含 "data" 键且值为 dict/list 时返回内层;
        否则原样返回（兼容显式 register 的裸数据 / artifact 加载结果）。
        新代码一律用 find_data(); find() 保留给需要外层元信息的调用方。
        """
        result = cls.find(tool_name)
        if (
            isinstance(result, dict)
            and "data" in result
            and isinstance(result["data"], (dict, list))
            and any(k in result for k in ("status", "message", "backend_status"))
        ):
            return result["data"]
        return result

    @classmethod
    def get(cls, tool_name: str) -> Optional[Any]:
        """Alias for find() — backward compatibility."""
        return cls.find(tool_name)

    @classmethod
    def find_all(cls) -> Dict[str, str]:
        """列出所有已注册的Tool输出(仅名称和时间戳, 线程安全)"""
        import time

        with cls._lock:
            snapshot = list(cls._registry.items())
        return {
            name: f"registered {time.time() - info['timestamp']:.0f}s ago"
            for name, info in snapshot
        }

    @classmethod
    def clear(cls) -> None:
        """清除注册表(新分析会话开始时, 线程安全)"""
        with cls._lock:
            cls._registry.clear()

    @classmethod
    def diagnose_lineage(cls) -> Dict[str, Any]:
        """G-143: 静态分析ArtifactRegistry的数据血缘——找出孤儿产出和饥饿消费者。

        通过扫描agentic_workflow目录下所有Python文件,提取:
        - 显式 ArtifactRegistry.register("key", ...) 调用 → 生产者
        - 显式 ArtifactRegistry.find("key") 调用 → 消费者
        - @standardize_tool_output 自动注册所有成功Tool的输出

        返回:
        - producers: Dict[artifact_key → List[producer_file:line]]
        - consumers: Dict[artifact_key → List[consumer_file:line]]
        - orphan_producers: List[artifact_key] — 有生产者无消费者
        - starving_consumers: List[artifact_key] — 有消费者但无显式生产者(依赖@standardize_tool_output自动注册)
        - missing_producers: List[artifact_key] — 有消费者且无任何生产者(真正的断链)
        - auto_registered: List[tool_name] — 通过@standardize_tool_output自动注册的工具
        """
        import glob as _glob
        import re as _re

        workflow_dir = os.path.dirname(os.path.abspath(__file__))
        producers: Dict[str, list] = {}  # key → [(file, line)]
        consumers: Dict[str, list] = {}  # key → [(file, line)]
        auto_registered: list = []  # tools with @standardize_tool_output

        register_pat = _re.compile(r'ArtifactRegistry\.register\(\s*["\']([^"\']+)["\']')
        find_pat = _re.compile(r'ArtifactRegistry\.find\(\s*["\']([^"\']+)["\']')
        decorator_pat = _re.compile(r"@standardize_tool_output")
        func_pat = _re.compile(r"^def\s+(\w+)\s*\(")

        for py_file in sorted(_glob.glob(os.path.join(workflow_dir, "*.py"))):
            basename = os.path.basename(py_file)
            try:
                with open(py_file, encoding="utf-8") as f:
                    lines = f.readlines()
            except Exception:
                continue

            # 扫描register/find调用
            for i, line in enumerate(lines, 1):
                for m in register_pat.finditer(line):
                    key = m.group(1)
                    producers.setdefault(key, []).append(f"{basename}:{i}")
                for m in find_pat.finditer(line):
                    key = m.group(1)
                    consumers.setdefault(key, []).append(f"{basename}:{i}")

            # 扫描@standardize_tool_output修饰的函数
            has_decorator = False
            for i, line in enumerate(lines, 1):
                if decorator_pat.search(line):
                    has_decorator = True
                    continue
                if has_decorator:
                    m = func_pat.match(line.strip())
                    if m:
                        func_name = m.group(1)
                        auto_registered.append(func_name)
                        # 自动注册的key = 函数名
                        producers.setdefault(func_name, []).append(f"{basename}:{i}(@auto)")
                    has_decorator = False

        # 分析孤儿和饥饿
        all_keys = set(producers.keys()) | set(consumers.keys())
        orphan_producers = sorted(k for k in producers if k not in consumers)
        starving_consumers = sorted(
            k
            for k in consumers
            if k not in producers or all("@auto" in loc for loc in producers.get(k, []))
        )
        missing_producers = sorted(k for k in consumers if k not in producers)

        return {
            "producers": {k: v for k, v in sorted(producers.items())},
            "consumers": {k: v for k, v in sorted(consumers.items())},
            "orphan_producers": orphan_producers,
            "starving_consumers": starving_consumers,
            "missing_producers": missing_producers,
            "auto_registered_count": len(auto_registered),
            "total_artifact_keys": len(all_keys),
            "total_producers": len(producers),
            "total_consumers": len(consumers),
            "health_score": (
                "healthy"
                if not missing_producers
                else f"warning: {len(missing_producers)} broken links"
            ),
        }


# ---- iter51 R2-08: 临时文件统一清理管理器 ----


class ToolCleanupManager:
    """分析会话临时文件统一清理管理器。

    解决的问题: 各Tool生成的中间产物(解压目录/Hook脚本/临时DEX)
    散落在多个目录中，无统一清理策略，存在敏感数据残留风险。

    用法:
        # 注册需要清理的临时文件/目录
        ToolCleanupManager.register("/tmp/sentinel_tool_outputs/abc123.json")
        ToolCleanupManager.register("/tmp/sentinel_unpack_xyz/", is_dir=True)

        # 分析结束后统一清理
        cleaned = ToolCleanupManager.cleanup_all()
    """

    _paths: List[Dict[str, Any]] = []  # [{path, is_dir, tool_name, registered_at}]
    _lock = threading.Lock()

    @classmethod
    def register(cls, path: str, is_dir: bool = False, tool_name: str = "") -> None:
        """注册临时文件/目录供后续清理。

        Args:
            path: 文件或目录的绝对路径
            is_dir: True=目录, False=文件
            tool_name: 产生该文件的Tool名称(用于审计日志)
        """
        import time

        with cls._lock:
            cls._paths.append(
                {
                    "path": path,
                    "is_dir": is_dir,
                    "tool_name": tool_name,
                    "registered_at": time.time(),
                }
            )

    @classmethod
    def cleanup_all(cls, max_age_seconds: int = 0) -> Dict[str, Any]:
        """清理所有注册的临时文件。

        Args:
            max_age_seconds: 仅清理注册超过N秒的文件 (0=全部清理)

        Returns:
            清理统计: {cleaned, failed, skipped, errors}
        """
        import shutil
        import time

        with cls._lock:
            paths_to_clean = list(cls._paths)
            cls._paths.clear()

        now = time.time()
        cleaned = 0
        failed = 0
        skipped = 0
        errors = []

        for entry in paths_to_clean:
            path = entry["path"]

            # 年龄过滤
            if max_age_seconds > 0:
                age = now - entry["registered_at"]
                if age < max_age_seconds:
                    skipped += 1
                    # 重新注册(未到清理时间)
                    with cls._lock:
                        cls._paths.append(entry)
                    continue

            try:
                if entry["is_dir"]:
                    if os.path.isdir(path):
                        shutil.rmtree(path, ignore_errors=True)
                        cleaned += 1
                    else:
                        skipped += 1
                else:
                    if os.path.isfile(path):
                        os.unlink(path)
                        cleaned += 1
                    else:
                        skipped += 1
            except OSError as e:
                failed += 1
                errors.append(f"{path}: {e}")
                logger.debug("Cleanup failed for %s: %s", path, e)

        if cleaned > 0:
            logger.info("ToolCleanupManager: cleaned %d files/dirs", cleaned)

        return {
            "cleaned": cleaned,
            "failed": failed,
            "skipped": skipped,
            "errors": errors[:10],  # 最多10条错误
        }

    @classmethod
    def get_registered_count(cls) -> int:
        """获取当前注册的待清理路径数量"""
        return len(cls._paths)

    @classmethod
    def clear(cls) -> None:
        """清空注册表(不删除文件)"""
        with cls._lock:
            cls._paths.clear()


# ---- iter40 D1: Tool结果持久缓存 (增量分析) ----


class ToolResultCache:
    """磁盘持久化Tool结果缓存，支持增量分析。

    缓存键: SHA256(file_hash + tool_name + tool_version)
    缓存值: Tool执行结果JSON

    用法:
        # 检查缓存
        cached = ToolResultCache.get("abc123", "analyze_binary_headers")
        if cached is not None:
            return cached  # 缓存命中,毫秒级返回

        # 执行Tool后写入缓存
        result = _do_analysis(...)
        ToolResultCache.put("abc123", "analyze_binary_headers", result)

    配置:
        SENTINEL_CACHE_DIR: 缓存目录 (默认 ~/.sentinel/cache)
        SENTINEL_CACHE_TTL: 缓存有效期秒数 (默认 7天)
        SENTINEL_CACHE_ENABLED: 是否启用 (默认 true)
    """

    _CACHE_VERSION = "v2"  # 缓存格式版本,版本变更时自动失效 (v2: 失效 v1 陈旧缓存,
    # 含 scan_hardcoded_secrets NameError 修复前的 buggy 结果 + crypto/insecure 键 surfacing 修复)
    _DEFAULT_TTL = 7 * 24 * 3600  # 7天
    _lock = threading.Lock()

    @classmethod
    def _cache_dir(cls) -> str:
        """获取缓存目录"""
        base = os.environ.get(
            "SENTINEL_CACHE_DIR",
            os.path.join(os.path.expanduser("~"), ".sentinel", "cache"),
        )
        os.makedirs(base, mode=0o700, exist_ok=True)
        return base

    @classmethod
    def _enabled(cls) -> bool:
        """缓存是否启用"""
        return os.environ.get("SENTINEL_CACHE_ENABLED", "true").lower() in (
            "true",
            "1",
            "yes",
        )

    @classmethod
    def _cache_key(cls, file_hash: str, tool_name: str) -> str:
        """生成缓存文件路径"""
        import hashlib

        key_input = f"{cls._CACHE_VERSION}:{file_hash}:{tool_name}"
        key_hash = hashlib.sha256(key_input.encode()).hexdigest()[:24]
        return os.path.join(cls._cache_dir(), f"{tool_name}_{key_hash}.json")

    @classmethod
    def get(cls, file_hash: str, tool_name: str) -> Optional[str]:
        """查找缓存结果。

        Args:
            file_hash: 文件SHA256哈希
            tool_name: Tool名称

        Returns:
            缓存的JSON字符串,未命中返回None
        """
        if not cls._enabled():
            return None

        cache_path = cls._cache_key(file_hash, tool_name)
        if not os.path.exists(cache_path):
            return None

        try:
            # TTL检查
            ttl = int(os.environ.get("SENTINEL_CACHE_TTL", str(cls._DEFAULT_TTL)))
            import time

            age = time.time() - os.path.getmtime(cache_path)
            if age > ttl:
                os.unlink(cache_path)
                return None

            with open(cache_path, encoding="utf-8") as f:
                cached = f.read()

            logger.debug(f"Cache HIT: {tool_name} (age={age:.0f}s)")
            return cached
        except (OSError, json.JSONDecodeError) as e:
            logger.debug(f"Cache read error for {tool_name}: {e}")
            return None

    @classmethod
    def put(cls, file_hash: str, tool_name: str, result: str) -> None:
        """写入缓存结果。

        Args:
            file_hash: 文件SHA256哈希
            tool_name: Tool名称
            result: Tool输出的JSON字符串
        """
        if not cls._enabled():
            return

        cache_path = cls._cache_key(file_hash, tool_name)
        try:
            with cls._lock:
                with open(cache_path, "w", encoding="utf-8") as f:
                    f.write(result)
                os.chmod(cache_path, stat.S_IRUSR | stat.S_IWUSR)
            logger.debug(f"Cache PUT: {tool_name}")
        except OSError as e:
            logger.debug(f"Cache write error for {tool_name}: {e}")

    @classmethod
    def invalidate(cls, file_hash: str, tool_name: str = "") -> int:
        """使缓存失效。

        Args:
            file_hash: 文件SHA256哈希
            tool_name: 具体Tool名称 (空=该文件所有缓存)

        Returns:
            删除的缓存条数
        """
        count = 0
        if tool_name:
            cache_path = cls._cache_key(file_hash, tool_name)
            if os.path.exists(cache_path):
                os.unlink(cache_path)
                count = 1
        else:
            # 删除该文件hash对应的所有缓存
            cache_dir = cls._cache_dir()
            import hashlib

            prefix = hashlib.sha256(f"{cls._CACHE_VERSION}:{file_hash}:".encode()).hexdigest()[:12]
            for fname in os.listdir(cache_dir):
                if prefix in fname:
                    os.unlink(os.path.join(cache_dir, fname))
                    count += 1
        return count

    @classmethod
    def stats(cls) -> Dict[str, Any]:
        """缓存统计信息"""
        cache_dir = cls._cache_dir()
        total_files = 0
        total_size = 0
        oldest = float("inf")
        newest = 0

        import time

        now = time.time()

        for fname in os.listdir(cache_dir):
            fpath = os.path.join(cache_dir, fname)
            if os.path.isfile(fpath) and fname.endswith(".json"):
                total_files += 1
                total_size += os.path.getsize(fpath)
                mtime = os.path.getmtime(fpath)
                oldest = min(oldest, mtime)
                newest = max(newest, mtime)

        return {
            "enabled": cls._enabled(),
            "cache_dir": cache_dir,
            "total_entries": total_files,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "oldest_age_hours": round((now - oldest) / 3600, 1) if total_files else 0,
            "newest_age_hours": round((now - newest) / 3600, 1) if total_files else 0,
        }

    @classmethod
    def clear_all(cls) -> int:
        """清除所有缓存"""
        cache_dir = cls._cache_dir()
        count = 0
        for fname in os.listdir(cache_dir):
            fpath = os.path.join(cache_dir, fname)
            if os.path.isfile(fpath) and fname.endswith(".json"):
                os.unlink(fpath)
                count += 1
        return count


# ---- 增量持久化: FindingsStore (每步写入SQLite) ----


class FindingsStore:
    """增量SQLite存储 — 每步Tool执行结果实时持久化到磁盘。

    解决的问题: ArtifactRegistry纯内存,崩溃丢失;workspace临时目录分析完就删。
    FindingsStore在每次Tool执行后立即写入SQLite,支持:
    - 崩溃恢复: 进程挂了findings不丢
    - 历史查询: 按task_id/severity/tool_name查询
    - 长期累积: 不同分析任务的findings永久保存

    存储位置: ~/.sentinel/findings.db
    """

    _db_path: Optional[str] = None
    _initialized: bool = False
    _lock = threading.Lock()

    @classmethod
    def _get_db_path(cls) -> str:
        if cls._db_path:
            return cls._db_path
        cls._db_path = os.environ.get(
            "SENTINEL_FINDINGS_DB",
            os.path.join(os.path.expanduser("~"), ".sentinel", "findings.db"),
        )
        os.makedirs(os.path.dirname(cls._db_path), exist_ok=True)
        return cls._db_path

    @classmethod
    def _ensure_tables(cls) -> None:
        if cls._initialized:
            return
        import sqlite3

        db_path = cls._get_db_path()
        with sqlite3.connect(db_path) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS analyses (
                    task_id TEXT PRIMARY KEY,
                    file_path TEXT NOT NULL,
                    file_name TEXT,
                    strategy TEXT,
                    model TEXT,
                    started_at TEXT DEFAULT (datetime('now')),
                    finished_at TEXT,
                    status TEXT DEFAULT 'running',
                    total_findings INTEGER DEFAULT 0,
                    total_tools INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS tool_executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    execution_time REAL,
                    findings_count INTEGER DEFAULT 0,
                    error TEXT,
                    executed_at TEXT DEFAULT (datetime('now')),
                    FOREIGN KEY (task_id) REFERENCES analyses(task_id)
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    title TEXT,
                    description TEXT,
                    severity TEXT DEFAULT 'medium',
                    category TEXT,
                    finding_type TEXT,
                    masvs_category TEXT,
                    file_path TEXT,
                    raw_json TEXT,
                    created_at TEXT DEFAULT (datetime('now')),
                    FOREIGN KEY (task_id) REFERENCES analyses(task_id)
                );

                CREATE INDEX IF NOT EXISTS idx_findings_task
                    ON findings(task_id);
                CREATE INDEX IF NOT EXISTS idx_findings_severity
                    ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_tool_exec_task
                    ON tool_executions(task_id);
            """
            )
        cls._initialized = True
        logger.info(f"FindingsStore 初始化: {db_path}")

    @classmethod
    def start_analysis(
        cls,
        task_id: str,
        file_path: str,
        strategy: str = "",
        model: str = "",
    ) -> None:
        """记录分析任务开始"""
        cls._ensure_tables()
        import sqlite3

        with cls._lock:
            with sqlite3.connect(cls._get_db_path()) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO analyses "
                    "(task_id, file_path, file_name, strategy, model) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (task_id, file_path, os.path.basename(file_path), strategy, model),
                )

    @classmethod
    def persist_tool_result(
        cls,
        task_id: str,
        tool_name: str,
        findings: List[Dict[str, Any]],
        execution_time: float = 0.0,
        error: Optional[str] = None,
    ) -> int:
        """每步Tool执行后调用 — 增量写入findings + 执行日志。返回写入条数。"""
        cls._ensure_tables()
        import sqlite3

        count = 0
        with cls._lock:
            with sqlite3.connect(cls._get_db_path()) as conn:
                # 写入执行日志
                conn.execute(
                    "INSERT INTO tool_executions "
                    "(task_id, tool_name, execution_time, findings_count, error) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (task_id, tool_name, execution_time, len(findings), error),
                )
                # 写入findings
                for f in findings:
                    if not isinstance(f, dict):
                        continue
                    conn.execute(
                        "INSERT INTO findings "
                        "(task_id, tool_name, title, description, severity, "
                        "category, finding_type, masvs_category, file_path, raw_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            task_id,
                            tool_name,
                            f.get("title", ""),
                            str(f.get("description", ""))[:2000],
                            f.get("severity", "medium"),
                            f.get("category", ""),
                            f.get("type", f.get("finding_type", "")),
                            f.get("masvs_category", ""),
                            f.get("file", f.get("file_path", "")),
                            json.dumps(f, ensure_ascii=False, default=str)[:8000],
                        ),
                    )
                    count += 1
                # 更新分析任务统计
                conn.execute(
                    "UPDATE analyses SET total_findings = total_findings + ?, "
                    "total_tools = total_tools + 1 WHERE task_id = ?",
                    (count, task_id),
                )
        if count > 0:
            logger.info(f"[FindingsStore] {tool_name}: {count} findings 写入SQLite")
        return count

    @classmethod
    def finish_analysis(cls, task_id: str, status: str = "completed") -> None:
        """记录分析任务完成"""
        cls._ensure_tables()
        import sqlite3

        with cls._lock:
            with sqlite3.connect(cls._get_db_path()) as conn:
                conn.execute(
                    "UPDATE analyses SET finished_at = datetime('now'), "
                    "status = ? WHERE task_id = ?",
                    (status, task_id),
                )

    @classmethod
    def get_task_findings(cls, task_id: str) -> List[Dict[str, Any]]:
        """查询某次分析的所有findings"""
        cls._ensure_tables()
        import sqlite3

        with sqlite3.connect(cls._get_db_path()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM findings WHERE task_id = ? ORDER BY id",
                (task_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    @classmethod
    def get_history(cls, limit: int = 20) -> List[Dict[str, Any]]:
        """查询历史分析记录"""
        cls._ensure_tables()
        import sqlite3

        with sqlite3.connect(cls._get_db_path()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM analyses ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    @classmethod
    def search_findings(
        cls,
        severity: Optional[str] = None,
        keyword: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """按severity/关键词搜索历史findings"""
        cls._ensure_tables()
        import sqlite3

        conditions = []
        params: list = []
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if keyword:
            conditions.append("(title LIKE ? OR description LIKE ?)")
            params.extend([f"%{keyword}%", f"%{keyword}%"])
        where = " AND ".join(conditions) if conditions else "1=1"
        with sqlite3.connect(cls._get_db_path()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT * FROM findings WHERE {where} ORDER BY created_at DESC LIMIT ?",
                params + [limit],
            ).fetchall()
        return [dict(r) for r in rows]

    @classmethod
    def stats(cls) -> Dict[str, Any]:
        """存储统计"""
        cls._ensure_tables()
        import sqlite3

        with sqlite3.connect(cls._get_db_path()) as conn:
            total_analyses = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
            total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            total_tools = conn.execute("SELECT COUNT(*) FROM tool_executions").fetchone()[0]
            sev = {}
            for row in conn.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity"):
                sev[row[0]] = row[1]
        db_size_mb = (
            round(os.path.getsize(cls._get_db_path()) / (1024 * 1024), 2)
            if os.path.exists(cls._get_db_path())
            else 0
        )
        return {
            "db_path": cls._get_db_path(),
            "db_size_mb": db_size_mb,
            "total_analyses": total_analyses,
            "total_findings": total_findings,
            "total_tool_executions": total_tools,
            "severity_breakdown": sev,
        }

    @classmethod
    def get_all_findings(cls, task_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """获取findings — 指定task_id或自动取最近一次分析的结果。

        用于 generate_executive_summary 的最终回退:
        当ArtifactRegistry和workspace都找不到findings时，从SQLite加载。
        """
        cls._ensure_tables()
        import sqlite3

        with sqlite3.connect(cls._get_db_path()) as conn:
            conn.row_factory = sqlite3.Row
            if task_id:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE task_id = ? ORDER BY id",
                    (task_id,),
                ).fetchall()
            else:
                # 取最近一次有findings的分析
                latest = conn.execute(
                    "SELECT task_id FROM analyses "
                    "WHERE total_findings > 0 "
                    "ORDER BY started_at DESC LIMIT 1",
                ).fetchone()
                if not latest:
                    return []
                rows = conn.execute(
                    "SELECT * FROM findings WHERE task_id = ? ORDER BY id",
                    (latest["task_id"],),
                ).fetchall()
        return [dict(r) for r in rows]

    # ---- UnifiedFinding 支持 (Phase 16) ----

    @classmethod
    def _ensure_unified_table(cls) -> None:
        """确保unified_findings表存在（增量迁移，不影响旧表）"""
        cls._ensure_tables()
        import sqlite3

        with sqlite3.connect(cls._get_db_path()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS unified_findings (
                    id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    tool_category TEXT DEFAULT 'vuln',
                    target_path TEXT,
                    target_component TEXT,
                    target_offset TEXT,
                    severity TEXT DEFAULT 'INFO',
                    cvss3_vector TEXT,
                    cvss3_score REAL,
                    confidence REAL DEFAULT 0.0,
                    cwe_id TEXT,
                    cve_id TEXT,
                    mitre_technique TEXT,
                    masvs_category TEXT,
                    title TEXT,
                    description TEXT,
                    evidence_json TEXT,
                    remediation TEXT,
                    verification_status TEXT DEFAULT 'unverified',
                    validator_tool TEXT,
                    chain_id TEXT,
                    related_json TEXT,
                    legacy_rule_id TEXT,
                    legacy_module TEXT,
                    metadata_json TEXT,
                    finding_hash TEXT,
                    created_at TEXT DEFAULT (datetime('now')),
                    FOREIGN KEY (task_id) REFERENCES analyses(task_id)
                );

                CREATE INDEX IF NOT EXISTS idx_uf_task
                    ON unified_findings(task_id);
                CREATE INDEX IF NOT EXISTS idx_uf_severity
                    ON unified_findings(severity);
                CREATE INDEX IF NOT EXISTS idx_uf_cwe
                    ON unified_findings(cwe_id);
                CREATE INDEX IF NOT EXISTS idx_uf_hash
                    ON unified_findings(finding_hash);
                CREATE INDEX IF NOT EXISTS idx_uf_verification
                    ON unified_findings(verification_status);
            """
            )

    @classmethod
    def persist_unified(
        cls,
        task_id: str,
        findings: "List[Any]",
    ) -> int:
        """存储UnifiedFinding列表到SQLite。自动去重(finding_hash)。"""
        cls._ensure_unified_table()
        import sqlite3

        count = 0
        with cls._lock:
            with sqlite3.connect(cls._get_db_path()) as conn:
                for uf in findings:
                    try:
                        conn.execute(
                            "INSERT OR IGNORE INTO unified_findings "
                            "(id, task_id, tool_name, tool_category, "
                            "target_path, target_component, target_offset, "
                            "severity, cvss3_vector, cvss3_score, confidence, "
                            "cwe_id, cve_id, mitre_technique, masvs_category, "
                            "title, description, evidence_json, remediation, "
                            "verification_status, validator_tool, chain_id, "
                            "related_json, legacy_rule_id, legacy_module, "
                            "metadata_json, finding_hash) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                uf.id,
                                task_id,
                                uf.tool_name,
                                uf.tool_category,
                                uf.target.path,
                                uf.target.component,
                                uf.target.offset,
                                uf.severity,
                                uf.cvss3_vector,
                                uf.cvss3_score,
                                uf.confidence,
                                uf.cwe_id,
                                uf.cve_id,
                                uf.mitre_technique,
                                uf.masvs_category,
                                uf.title,
                                uf.description,
                                json.dumps(uf.evidence, ensure_ascii=False),
                                uf.remediation,
                                uf.verification_status,
                                uf.validator_tool,
                                uf.chain_id,
                                json.dumps(uf.related_findings, ensure_ascii=False),
                                uf.legacy_rule_id,
                                uf.legacy_module,
                                json.dumps(uf.metadata, ensure_ascii=False, default=str),
                                uf.finding_hash,
                            ),
                        )
                        count += 1
                    except Exception as e:
                        logger.warning(
                            "persist_unified failed for %s: %s", getattr(uf, "id", "?"), e
                        )
        if count > 0:
            logger.info("[FindingsStore] %d UnifiedFinding(s) persisted", count)
        return count

    @classmethod
    def get_unified_findings(
        cls, task_id: str, severity: "Optional[str]" = None
    ) -> "List[Dict[str, Any]]":
        """查询unified_findings，返回可重建UnifiedFinding的字典列表。"""
        cls._ensure_unified_table()
        import sqlite3

        conditions = ["task_id = ?"]
        params: list = [task_id]
        if severity:
            conditions.append("severity = ?")
            params.append(severity.upper())
        where = " AND ".join(conditions)
        with sqlite3.connect(cls._get_db_path()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT * FROM unified_findings WHERE {where} "
                "ORDER BY CASE severity "
                "WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
                "WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END",
                params,
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            # 反序列化JSON字段
            for jf in ("evidence_json", "related_json", "metadata_json"):
                if d.get(jf):
                    try:
                        d[jf.replace("_json", "")] = json.loads(d[jf])
                    except (json.JSONDecodeError, TypeError):
                        pass
            results.append(d)
        return results

    @classmethod
    def get_unified_stats(cls, task_id: str) -> "Dict[str, Any]":
        """UnifiedFinding统计 — 按severity/verification_status/cwe聚合"""
        cls._ensure_unified_table()
        import sqlite3

        with sqlite3.connect(cls._get_db_path()) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM unified_findings WHERE task_id = ?",
                (task_id,),
            ).fetchone()[0]
            by_sev = {}
            for row in conn.execute(
                "SELECT severity, COUNT(*) FROM unified_findings "
                "WHERE task_id = ? GROUP BY severity",
                (task_id,),
            ):
                by_sev[row[0]] = row[1]
            by_status = {}
            for row in conn.execute(
                "SELECT verification_status, COUNT(*) FROM unified_findings "
                "WHERE task_id = ? GROUP BY verification_status",
                (task_id,),
            ):
                by_status[row[0]] = row[1]
            unique_cwe = conn.execute(
                "SELECT COUNT(DISTINCT cwe_id) FROM unified_findings "
                "WHERE task_id = ? AND cwe_id IS NOT NULL",
                (task_id,),
            ).fetchone()[0]
        return {
            "total": total,
            "severity_breakdown": by_sev,
            "verification_breakdown": by_status,
            "unique_cwe_count": unique_cwe,
        }


# ---- 大载荷落盘 ----


def _build_summary(data: Any) -> Optional[Dict[str, Any]]:
    """从大载荷中提取Agent决策所需的关键摘要。

    策略:
    - 保留所有标量字段(str/int/float/bool/None), 截断超长字符串
    - 列表/字典: 仅保留长度统计 + 前3项预览
    - 控制总摘要在 MAX_SUMMARY_SIZE_BYTES 以内
    """
    if not isinstance(data, dict):
        return None

    summary: Dict[str, Any] = {}
    budget = MAX_SUMMARY_SIZE_BYTES

    for key, value in data.items():
        if budget <= 0:
            summary["_truncated"] = True
            break

        if value is None or isinstance(value, (bool, int, float)):
            summary[key] = value
            budget -= len(str(value)) + len(key) + 10
        elif isinstance(value, str):
            if len(value) <= 200:
                summary[key] = value
            else:
                summary[key] = value[:150] + f"...(len={len(value)})"
            budget -= len(str(summary[key])) + len(key) + 10
        elif isinstance(value, list):
            # G-165: 安全发现列表必须保留紧凑版, 否则会导致 findings=0 致命bug
            if key in _SECURITY_FINDING_KEYS and value:
                compact = []
                for item in value:
                    if isinstance(item, dict):
                        _compact_entry = {
                            "title": str(item.get("title", item.get("name", "")))[:200],
                            "severity": str(item.get("severity", "info")),
                            "description": str(item.get("description", ""))[:300],
                            "tool": str(item.get("tool", "")),
                            "masvs_category": str(item.get("masvs_category", "")),
                            "evidence": str(item.get("evidence", ""))[:100],
                            "recommendation": str(item.get("recommendation", ""))[:200],
                        }
                        # M1 R10: fuse_findings条目额外保留决策关键字段
                        for _fk in (
                            "fused_confidence",
                            "bayesian_confidence",
                            "fp_likelihood",
                            "evidence_level",
                            "source_tools",
                            "corroboration_count",
                            "cwe_id",
                            "cwe_family",
                            "fp_pattern_matched",
                        ):
                            if _fk in item:
                                _compact_entry[_fk] = item[_fk]
                        compact.append(_compact_entry)
                    elif isinstance(item, str) and len(item) > 3:
                        compact.append({"title": item[:200], "severity": "medium"})
                summary[key] = compact
                budget -= min(len(json.dumps(compact, default=str, ensure_ascii=False)), 3000)
            else:
                summary[key] = f"[{len(value)} items]"
                # 预览前3项
                if value and len(value) <= 5:
                    preview = []
                    for item in value[:5]:
                        if isinstance(item, dict):
                            first_key = next(iter(item), None)
                            if first_key:
                                preview.append({first_key: str(item[first_key])[:80]})
                        else:
                            preview.append(str(item)[:80])
                    summary[f"{key}_preview"] = preview
                elif value and len(value) > 5:
                    preview = []
                    for item in value[:3]:
                        if isinstance(item, dict):
                            first_key = next(iter(item), None)
                            if first_key:
                                preview.append({first_key: str(item[first_key])[:80]})
                        else:
                            preview.append(str(item)[:80])
                    summary[f"{key}_preview"] = preview
                budget -= 200
        elif isinstance(value, dict):
            # 嵌套dict: 递归提取标量, 列表只保留计数
            nested = {}
            for nk, nv in value.items():
                if isinstance(nv, (str, int, float, bool)) or nv is None:
                    nested[nk] = (
                        nv if not isinstance(nv, str) or len(nv) <= 100 else nv[:80] + "..."
                    )
                elif isinstance(nv, list):
                    nested[nk] = f"[{len(nv)} items]"
                elif isinstance(nv, dict):
                    nested[nk] = f"{{{len(nv)} keys}}"
            summary[key] = nested
            budget -= len(json.dumps(nested, default=str, ensure_ascii=False))
        else:
            summary[key] = str(value)[:100]
            budget -= 110

    return summary if summary else None


def _save_to_temp_file(content: str, ext: str = ".json") -> str:
    """保存大载荷到安全临时文件, 返回绝对路径"""
    temp_dir = _get_temp_dir()
    file_path = os.path.join(temp_dir, f"tool_{uuid.uuid4().hex}{ext}")
    fd = os.open(file_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception:
        os.close(fd)
        raise
    # G-193: 注册临时文件供分析结束后统一清理
    ToolCleanupManager.register(file_path, is_dir=False, tool_name="tool_output")
    return file_path


# ---- 核心处理 ----


def _process_result(func_name: str, result: Any) -> str:
    """处理Tool正常返回, 输出标准JSON字符串"""
    status: Literal["success", "error", "partial"] = "success"
    message = f"Tool '{func_name}' executed successfully."
    error_details = None
    artifact_refs: List[str] = []

    # 1. 兼容已有返回格式
    if isinstance(result, StandardToolOutput):
        return result.model_dump_json()
    if isinstance(result, dict):
        if "status" in result and result["status"] in (
            "success",
            "error",
            "partial",
        ):
            status = result["status"]
            message = result.get("message", message)
            error_details = result.get("error_details")
            artifact_refs = result.get("artifact_refs", [])
            data = result.get(
                "data",
                {
                    k: v
                    for k, v in result.items()
                    if k not in ("status", "message", "error_details", "artifact_refs")
                }
                or None,
            )
        else:
            data = result
    elif isinstance(result, str):
        # c59 修复: JSON str 工具返回按 dict 处理——str 分支的 artifact 化
        # (.txt 占位串) 会让 findings 静默丢失（dex_taint_flows 实测: 28KB JSON
        # str → .txt artifact → ToolResult.data="Data saved to artifact" → 收割 0;
        # dict 分支的 _build_summary 会保留 findings 前 3 项预览）。
        try:
            _parsed = json.loads(result)
        except (json.JSONDecodeError, ValueError):
            _parsed = None
        if isinstance(_parsed, dict):
            data = _parsed
            message = result[:200] if len(result) > 200 else result
        else:
            data = result
            message = result[:200] if len(result) > 200 else result
        # c32 可观测性修复: 大量工具返回 json.dumps({"status": "error",
        # "message": ...}) 字符串——原逻辑外层 status 恒 success, 内层
        # error 被埋进 data 字符串, full_scan details.json 的 error 字段
        # 为空（c24 归因 12 工具 status=error 无 error 文本的根因）。
        # 探测内层 JSON 的 error 结构并提升到外层, 保持 data 原样（兼容）。
        try:
            inner = json.loads(result)
        except (json.JSONDecodeError, ValueError):
            inner = None
        if isinstance(inner, dict) and inner.get("status") == "error" and inner.get("message"):
            status = "error"
            message = str(inner["message"])[:200]
            error_details = str(inner.get("error_details") or inner["message"])
    else:
        data = result

    # 2. 敏感数据脱敏
    masked_data = mask_sensitive_data(data)

    # 1b. Auto-infer backend_status if missing (Top1 P0.2: every tool must have backend_status)
    # Tools that execute successfully and return data are "real"; tools that return
    # errors or empty results are "unavailable". This is not fabrication — the tool
    # actually ran. Tools that explicitly set backend_status are not overridden.
    if isinstance(masked_data, dict) and "backend_status" not in masked_data:
        if status == "error":
            masked_data["backend_status"] = "unavailable"
        elif masked_data:
            masked_data["backend_status"] = "real"
        else:
            masked_data["backend_status"] = "unavailable"

    # 2b. iter54 R2-06: LLM安全扫描 (间接prompt injection检测+清洗)
    masked_data = LLMOutputGuard.scan_dict_values(func_name, masked_data)

    # G-165: 在截断前注册完整数据到ArtifactRegistry
    # 这是 findings 数据的最后一份完整拷贝, 截断后仅有摘要
    pre_truncation_data = masked_data

    # 3. 大载荷检测 → 引用传递 (G-71: 保留摘要供Agent决策)
    if masked_data is not None:
        if isinstance(masked_data, str) and len(masked_data) > MAX_PAYLOAD_SIZE_BYTES:
            path = _save_to_temp_file(masked_data, ext=".txt")
            artifact_refs.append(path)
            masked_data = f"Data saved to artifact (len={len(masked_data)})"
        elif isinstance(masked_data, (dict, list)):
            try:
                serialized = json.dumps(masked_data, default=str, ensure_ascii=False)
                if len(serialized) > MAX_PAYLOAD_SIZE_BYTES:
                    path = _save_to_temp_file(serialized, ext=".json")
                    artifact_refs.append(path)
                    # G-71: 保留关键摘要而非仅引用字符串
                    summary = _build_summary(masked_data) if isinstance(masked_data, dict) else None
                    if summary:
                        summary["_full_data_artifact"] = path
                        summary["_full_data_size"] = len(serialized)
                        masked_data = summary
                    else:
                        masked_data = f"Payload saved to artifact (size={len(serialized)}B)"
            except (TypeError, ValueError):
                str_data = str(masked_data)
                if len(str_data) > MAX_PAYLOAD_SIZE_BYTES:
                    path = _save_to_temp_file(str_data, ext=".txt")
                    artifact_refs.append(path)
                    masked_data = f"Data saved to artifact (len={len(str_data)})"

    # 4. 注册到ArtifactRegistry (G-62: Tool间数据自动传递)
    # G-165: 注册截断前的完整数据, 而非摘要, 确保 findings 不丢失
    # G-194: 跳过已有显式注册的Tool — 某些Tool(如deobfuscate_code)在函数体内
    # 显式注册了更完整的数据(含full code), 自动注册的return value只有preview,
    # 覆盖会导致下游Tool(llm_reverse_engineer/llm_vulnerability_scan)取不到完整数据
    # CIC R30-Fix 7+11: DEDUP豁免的terminal tools覆盖更新ArtifactRegistry
    # Fix 7: 允许覆盖，防止首次运行数据锁死
    # Fix 11: 覆盖保护 — 不允许空数据覆盖有数据的结果
    _ALWAYS_UPDATE_REGISTRY = {
        "fuse_findings",
        "generate_report",
        "generate_executive_summary",
    }
    if status == "success":
        existing = ArtifactRegistry.find(func_name)
        _should_register = False
        if existing is None:
            _should_register = True
        elif func_name in _ALWAYS_UPDATE_REGISTRY:
            # Fix 11: terminal tools — 只在新数据不比旧数据差时覆盖
            if isinstance(pre_truncation_data, dict) and isinstance(existing, dict):
                _new_output = pre_truncation_data.get(
                    "total_output", pre_truncation_data.get("total_input", -1)
                )
                _old_output = existing.get("total_output", existing.get("total_input", 0))
                # 新数据有更多或相同的输出 → 覆盖
                # 新数据为空(total_output=0)但旧数据有内容 → 不覆盖
                if _new_output >= _old_output or _new_output < 0:
                    _should_register = True
                else:
                    logger.info(
                        "[ArtifactRegistry] 跳过%s覆盖: new=%s < old=%s",
                        func_name,
                        _new_output,
                        _old_output,
                    )
            else:
                _should_register = True
        if _should_register:
            ArtifactRegistry.register(func_name, pre_truncation_data, artifact_refs)

    # 4a-unified. Phase 16: UnifiedFinding转换 + 统一发现注册
    # 在ArtifactRegistry注册后，将结果转换为UnifiedFinding
    # from_tool_output_multi展开嵌套vulnerabilities列表(76个Easy工具)
    # try/except包裹: 失败不影响主流程(渐进迁移)
    if status == "success" and pre_truncation_data is not None:
        try:
            from src.domain.types.finding_converter import FindingConverter

            _unified_list = FindingConverter.from_tool_output_multi(
                pre_truncation_data,
                tool_name=func_name,
                tool_category="vuln",
            )
            if _unified_list:
                # 注册每个UnifiedFinding到统一发现注册表
                for _uf in _unified_list:
                    ArtifactRegistry.register(f"unified:{func_name}:{_uf.id[:8]}", _uf.to_dict())
                # 同时注册汇总(列表形式)
                ArtifactRegistry.register(
                    f"unified_all:{func_name}",
                    [u.to_dict() for u in _unified_list],
                )
        except Exception:
            pass  # UnifiedFinding转换是增强功能，失败不影响主流程

    # 4b. KD-8: 同步注册到ArtifactStore (版本化存储) + 轻量ToolMessage
    _artifact_id = None
    if status == "success":
        try:
            from .artifact_store import ArtifactStore, build_light_message

            store = ArtifactStore()
            _artifact_id = store.put(
                tool_name=func_name,
                data=pre_truncation_data,
                disk_path=artifact_refs[0] if artifact_refs else None,
            )
            # KD-8核心: 大载荷时用轻量摘要替代全量data
            # 阈值: 序列化后>8KB的data替换为artifact引用+摘要
            # 8KB阈值: 正常分析结果(2-5KB)保留全量, 大载荷(DEX/Native >8KB)才压缩
            _data_size = 0
            try:
                _data_size = len(json.dumps(masked_data, default=str, ensure_ascii=False))
            except (TypeError, ValueError):
                pass
            if _data_size > MAX_LIGHT_MSG_BYTES:
                summary_obj = store.get_summary(_artifact_id) or {}
                message = build_light_message(
                    func_name,
                    _artifact_id,
                    summary_obj,
                    status,
                    message,
                )
                # data字段仅保留元数据+artifact_id, 不含完整payload
                masked_data = {
                    "artifact_id": _artifact_id,
                    "finding_count": summary_obj.get("finding_count", 0),
                    "severity_max": summary_obj.get("severity_max", "info"),
                    "cwe_list": summary_obj.get("cwe_list", []),
                    "_hint": "Use fetch_artifact tool to get full data",
                }
        except Exception:
            pass  # ArtifactStore是增强功能,失败不影响主流程

    output = StandardToolOutput(
        status=status,
        message=message,
        data=masked_data,
        artifact_refs=artifact_refs,
        error_details=error_details,
    )
    return output.model_dump_json()


def _process_error(func_name: str, e: Exception) -> str:
    """处理Tool异常, 输出标准JSON字符串"""
    tb = traceback.format_exc()
    logger.error("Tool '%s' failed: %s\n%s", func_name, e, tb)
    output = StandardToolOutput(
        status="error",
        message=f"Tool '{func_name}' failed: {type(e).__name__} - {e}",
        data=None,
        artifact_refs=[],
        error_details=tb,
    )
    return output.model_dump_json()


# ---- iter69 G-127: Prompt注入净化层 ----

# LLM prompt注入常见模式 (恶意代码/配置中嵌入的指令)
_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(previous|above|all)\s+(instructions?|prompts?|rules?)"),
    re.compile(r"(?i)you\s+are\s+now\s+(a|an|the)\s+"),
    re.compile(r"(?i)system\s*:\s*you\s+are"),
    re.compile(r"(?i)```\s*system\b"),
    re.compile(r"(?i)<<\s*SYS\s*>>"),
    re.compile(r"(?i)\[INST\]"),
    re.compile(r"(?i)new\s+instructions?\s*:"),
    re.compile(r"(?i)override\s+(the\s+)?(system|safety|security)"),
    re.compile(r"(?i)disregard\s+(the\s+)?(previous|above|safety)"),
]


def sanitize_for_llm_prompt(text: str, max_length: int = 100000) -> str:
    """净化将要嵌入LLM prompt的文本内容，防止prompt注入攻击。

    iter69 G-127: 恶意APK/二进制中可能包含精心构造的字符串,
    当这些字符串被送入LLM分析时可能劫持分析逻辑。

    处理:
    1. 截断超长文本 (防Token耗尽DoS)
    2. 检测并标记prompt注入模式
    3. 转义控制字符

    Args:
        text: 待净化的文本(通常是反编译代码/字符串/配置)
        max_length: 最大允许长度

    Returns:
        净化后的文本
    """
    if not isinstance(text, str):
        return str(text)[:max_length] if text is not None else ""

    # 1. 截断
    if len(text) > max_length:
        text = text[:max_length] + f"\n[TRUNCATED: {len(text)} → {max_length} chars]"

    # 2. 检测prompt注入模式并标记
    injection_found = False
    for pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            injection_found = True
            # 不删除内容(可能是正常代码注释),但标记
            text = pattern.sub(lambda m: f"[FLAGGED:{m.group(0)}]", text)

    if injection_found:
        logger.warning("sanitize_for_llm_prompt: potential prompt injection detected and flagged")

    # 3. 转义可能干扰prompt格式的控制字符
    # 保留常见的 \n \t \r, 移除其他控制字符
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)

    return text


# ---- iter51 R2-02: 统一输入验证安全层 ----

# 路径参数名集合 (自动识别需要路径验证的kwargs)
_PATH_PARAM_NAMES = frozenset(
    {
        "apk_path",
        "file_path",
        "workspace_id",
        "source_path",
        "binary_path",
        "elf_path",
        "pe_path",
        "macho_path",
        "target_path",
        "output_path",
        "cache_dir",
        "baseline_path",
        "old_apk_path",
        "new_apk_path",
        "source_file",
        "workspace",  # iter70 G-126: 补充遗漏路径参数
        "script_path",  # G-192: execute_frida_dynamic的Frida脚本路径(传给frida -l)
    }
)

# 允许的路径前缀 (可通过环境变量扩展)
_ALLOWED_PATH_ROOTS: List[str] = []

# 危险shell元字符 (防命令注入)
_SHELL_METACHAR_PATTERN = re.compile(r"[;|&$`\n\r]")

# iter70 G-126: 控制字符模式 (C0+C1, 保留\t\n\r用于日志)
_CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# iter70 G-126: Unicode同形字高危字符 (可视欺骗)
_HOMOGLYPH_DANGER_CHARS = {
    "\u200b": "zero-width-space",  # U+200B
    "\u200c": "zero-width-non-joiner",  # U+200C
    "\u200d": "zero-width-joiner",  # U+200D
    "\u200e": "left-to-right-mark",  # U+200E
    "\u200f": "right-to-left-mark",  # U+200F
    "\u202a": "left-to-right-embed",  # U+202A
    "\u202b": "right-to-left-embed",  # U+202B
    "\u202c": "pop-directional",  # U+202C
    "\u202d": "left-to-right-override",  # U+202D
    "\u202e": "right-to-left-override",  # U+202E (RTL override attack)
    "\ufeff": "byte-order-mark",  # U+FEFF
    "\ufffe": "reversed-bom",  # U+FFFE
}

# 字符串参数最大长度 (防DoS)
_MAX_STRING_PARAM_LENGTH = 100_000


class InputValidationError(Exception):
    """输入验证失败 — 统一安全拦截"""

    def __init__(self, param_name: str, reason: str, value_preview: str = "") -> None:
        self.param_name = param_name
        self.reason = reason
        self.value_preview = value_preview
        super().__init__(f"Input validation failed for '{param_name}': {reason}")


def _get_allowed_path_roots() -> List[str]:
    """获取允许的路径根列表 (延迟初始化)"""
    if not _ALLOWED_PATH_ROOTS:
        # 默认允许: 临时目录, 用户目录, 常见分析目录
        _ALLOWED_PATH_ROOTS.extend(
            [
                tempfile.gettempdir(),
                os.path.expanduser("~"),
                "/tmp",
                "/var/tmp",
            ]
        )
        # 环境变量扩展
        extra = os.environ.get("SENTINEL_ALLOWED_PATHS", "")
        if extra:
            _ALLOWED_PATH_ROOTS.extend(p.strip() for p in extra.split(":") if p.strip())
    return _ALLOWED_PATH_ROOTS


def validate_path_param(param_name: str, value: str) -> str:
    """验证单个路径参数安全性。

    检查:
    1. Null byte注入 (\\x00)
    2. 路径遍历 (.. 组件)
    3. 符号链接逃逸 (resolved path在允许范围内)
    4. Shell元字符注入

    Args:
        param_name: 参数名
        value: 路径值

    Returns:
        经验证的规范化路径

    Raises:
        InputValidationError: 验证失败
    """
    if not isinstance(value, str) or not value.strip():
        return value  # 空值由Tool自身处理

    # 0. iter70 G-126: Unicode NFKC规范化路径 (防全角斜杠等)
    value = unicodedata.normalize("NFKC", value)

    # 0b. iter70 G-126: 清除路径中的零宽/方向覆写字符
    for char in _HOMOGLYPH_DANGER_CHARS:
        if char in value:
            value = value.replace(char, "")

    # 1. Null byte
    if "\x00" in value:
        raise InputValidationError(
            param_name,
            "null byte injection detected",
            value[:50].replace("\x00", "\\x00"),
        )

    # 2. 路径遍历 — 检查解析后路径是否含异常组件
    resolved = os.path.realpath(value)
    # 注意: 不要求文件已存在, 只检查路径结构
    normalized = os.path.normpath(value)
    # 检测 ../../etc/passwd 类攻击
    if ".." in normalized.split(os.sep):
        # 允许相对路径中合理的 .. (如 workspace 子路径)
        # 但阻止超出允许根目录的遍历
        allowed_roots = _get_allowed_path_roots()
        if allowed_roots and not any(
            resolved.startswith(os.path.realpath(root)) for root in allowed_roots
        ):
            raise InputValidationError(
                param_name,
                f"path traversal detected: resolved to '{resolved}' outside allowed roots",
                value[:80],
            )

    # 3. Shell元字符 (仅在路径中检测, 不影响正常文件名)
    if _SHELL_METACHAR_PATTERN.search(value):
        raise InputValidationError(
            param_name,
            "shell metacharacter in path",
            value[:80],
        )

    return value


def validate_string_param(param_name: str, value: str) -> str:
    """验证字符串参数 — 防DoS和注入。

    iter70 G-126增强:
    - Unicode NFKC规范化 (防同形字攻击)
    - 零宽字符/方向覆写检测 (防RTL override)
    - C0/C1控制字符清洗
    - Null byte拦截

    Args:
        param_name: 参数名
        value: 字符串值

    Returns:
        经验证和清洗的字符串

    Raises:
        InputValidationError: 验证失败
    """
    if not isinstance(value, str):
        return value

    # 1. 长度限制
    if len(value) > _MAX_STRING_PARAM_LENGTH:
        raise InputValidationError(
            param_name,
            f"string too long ({len(value)} > {_MAX_STRING_PARAM_LENGTH})",
            value[:50] + "...",
        )

    # 2. Null byte (严格拦截)
    if "\x00" in value:
        raise InputValidationError(
            param_name,
            "null byte injection detected",
            value[:50].replace("\x00", "\\x00"),
        )

    # 3. iter70 G-126: Unicode NFKC规范化 (将全角→半角, 兼容字符→规范形式)
    normalized = unicodedata.normalize("NFKC", value)

    # 4. iter70 G-126: 零宽/方向覆写字符检测
    found_dangers = []
    for char, name in _HOMOGLYPH_DANGER_CHARS.items():
        if char in normalized:
            found_dangers.append(name)
            normalized = normalized.replace(char, "")
    if found_dangers:
        logger.warning(
            "Stripped %d dangerous Unicode chars from '%s': %s",
            len(found_dangers),
            param_name,
            ", ".join(found_dangers[:3]),
        )

    # 5. iter70 G-126: C0/C1控制字符清洗 (保留\t\n\r)
    normalized = _CONTROL_CHAR_PATTERN.sub("", normalized)

    return normalized


def validate_tool_inputs(func_name: str, args: tuple, kwargs: dict) -> None:
    """统一验证并清洗Tool所有输入参数。

    在Tool函数执行前自动调用:
    - 路径参数: 遍历检测 + null byte + shell元字符 + Unicode规范化
    - 字符串参数: 长度限制 + null byte + Unicode NFKC + 零宽字符 + 控制字符

    iter70 G-126增强: 清洗后的值回写kwargs，确保Tool收到安全输入。

    Args:
        func_name: Tool函数名
        args: 位置参数 (通常为空, LangGraph用kwargs)
        kwargs: 关键字参数 (就地修改)

    Raises:
        InputValidationError: 任何参数验证失败
    """
    for param_name, value in list(kwargs.items()):
        if not isinstance(value, str):
            continue

        if param_name in _PATH_PARAM_NAMES:
            kwargs[param_name] = validate_path_param(param_name, value)
        else:
            kwargs[param_name] = validate_string_param(param_name, value)


# ---- 资源限制配置 (G-82: 防御性编程, iter43 D3: 资源限制) ----

# 工具超时(秒): 未配置的工具使用DEFAULT_TOOL_TIMEOUT
DEFAULT_TOOL_TIMEOUT = 120  # 2分钟

# ---- G-82 v3: 超时管理统一到ConcurrentToolNode层 ----
# 修复P2(双超时冲突)/P5(双线程池):
# - 装饰器层不再管理超时和线程 — sync_wrapper直接调用func()
# - ConcurrentToolNode通过asyncio.to_thread + asyncio.wait_for统一管理超时
# - 超时后使用asyncio.shield保持后台任务,允许延迟回收

# ---- iter60 R2-19: 工具级熔断器 (ToolCircuitBreaker) ----


class ToolCircuitBreaker:
    """工具级轻量熔断器 (iter60 R2-19)

    当某个Tool连续失败超过阈值后自动跳过,防止工作流阻塞。
    半开状态允许探测性重试,成功则恢复。

    与infrastructure/resilience/circuit_breaker.py的区别:
    - 本类专为Agent工作流设计,粒度为单个Tool
    - 熔断后返回降级响应(不抛异常),保持LangGraph流程继续
    - 线程安全(Agent并发执行场景)
    """

    _instance = None
    _init_lock = threading.Lock()

    def __new__(cls) -> Any:
        with cls._init_lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._breakers: Dict[str, Dict] = {}
                cls._instance._lock = threading.Lock()
            return cls._instance

    # 可通过环境变量覆盖
    FAILURE_THRESHOLD = int(os.environ.get("SENTINEL_CB_FAILURE_THRESHOLD", "3"))
    RECOVERY_TIMEOUT = float(os.environ.get("SENTINEL_CB_RECOVERY_TIMEOUT", "60"))
    HALF_OPEN_SUCCESS = int(os.environ.get("SENTINEL_CB_HALF_OPEN_SUCCESS", "1"))

    def _get_breaker(self, tool_name: str) -> Dict:
        """获取/创建工具的熔断状态"""
        if tool_name not in self._breakers:
            self._breakers[tool_name] = {
                "state": "closed",  # closed/open/half_open
                "failures": 0,
                "successes": 0,  # half_open时的连续成功
                "last_failure_time": 0.0,
                "total_trips": 0,  # 累计熔断次数
            }
        return self._breakers[tool_name]

    def should_allow(self, tool_name: str) -> bool:
        """检查工具是否允许执行

        Returns:
            True: 允许执行 (closed 或 half_open 探测)
            False: 拒绝执行 (open 状态)
        """
        with self._lock:
            b = self._get_breaker(tool_name)
            if b["state"] == "closed":
                return True
            if b["state"] == "open":
                # 检查是否可以进入half_open
                if time.time() - b["last_failure_time"] >= self.RECOVERY_TIMEOUT:
                    b["state"] = "half_open"
                    b["successes"] = 0
                    return True
                return False
            # half_open
            return True

    def record_success(self, tool_name: str) -> None:
        """记录成功执行"""
        with self._lock:
            b = self._get_breaker(tool_name)
            if b["state"] == "half_open":
                b["successes"] += 1
                if b["successes"] >= self.HALF_OPEN_SUCCESS:
                    b["state"] = "closed"
                    b["failures"] = 0
            elif b["state"] == "closed":
                b["failures"] = 0  # 重置连续失败计数

    def record_failure(self, tool_name: str) -> None:
        """记录失败执行"""
        with self._lock:
            b = self._get_breaker(tool_name)
            b["failures"] += 1
            b["last_failure_time"] = time.time()
            if b["state"] == "half_open":
                # half_open失败 → 立即回到open
                b["state"] = "open"
                b["total_trips"] += 1
            elif b["state"] == "closed" and b["failures"] >= self.FAILURE_THRESHOLD:
                b["state"] = "open"
                b["total_trips"] += 1

    def get_status(self, tool_name: str) -> Dict[str, Any]:
        """获取工具熔断状态"""
        with self._lock:
            b = self._get_breaker(tool_name)
            return dict(b)

    def get_all_status(self) -> Dict[str, Dict]:
        """获取所有工具的熔断状态"""
        with self._lock:
            return {name: dict(b) for name, b in self._breakers.items()}

    def get_open_breakers(self) -> List[str]:
        """获取当前处于open状态的工具列表"""
        with self._lock:
            return [name for name, b in self._breakers.items() if b["state"] == "open"]

    def reset(self, tool_name: Optional[str] = None) -> None:
        """重置熔断器(测试用)"""
        with self._lock:
            if tool_name:
                self._breakers.pop(tool_name, None)
            else:
                self._breakers.clear()

    @classmethod
    def reset_singleton(cls) -> None:
        """重置单例(测试用)"""
        with cls._init_lock:
            cls._instance = None


# iter47 C3: 性能基线追踪
PERF_BASELINE_DIR = os.environ.get(
    "SENTINEL_PERF_BASELINE_DIR",
    os.path.join(tempfile.gettempdir(), "sentinel_perf_baselines"),
)


class ToolPerformanceTracker:
    """iter47 C3: 工具执行性能追踪器(单例)。

    自动收集每个Tool调用的wall-time和内存增量，
    支持基线持久化和回归检测。

    iter51 R2-15: 线程安全加固 — _lock保护所有_records/_baseline写操作。
    """

    _instance: Optional["ToolPerformanceTracker"] = None
    _singleton_lock = threading.Lock()  # R2-15: 单例创建锁

    def __new__(cls) -> "ToolPerformanceTracker":
        with cls._singleton_lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._lock = threading.Lock()  # R2-15: 数据操作锁
        self._records: Dict[str, List[Dict[str, float]]] = {}
        self._baseline: Dict[str, Dict[str, float]] = {}
        self._baseline_loaded = False

    def record(self, tool_name: str, wall_seconds: float, memory_delta_mb: float = 0.0) -> None:
        """记录一次tool执行的性能数据 (线程安全)。"""
        with self._lock:
            if tool_name not in self._records:
                self._records[tool_name] = []
            self._records[tool_name].append(
                {
                    "wall_seconds": round(wall_seconds, 4),
                    "memory_delta_mb": round(memory_delta_mb, 2),
                }
            )

    def get_stats(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """获取指定tool的性能统计(均值/P95/最大值, 线程安全快照)。"""
        with self._lock:
            entries = list(self._records.get(tool_name, []))
        if not entries:
            return None
        times = [e["wall_seconds"] for e in entries]
        mems = [e["memory_delta_mb"] for e in entries]
        times_sorted = sorted(times)
        p95_idx = max(0, int(len(times_sorted) * 0.95) - 1)
        return {
            "count": len(entries),
            "avg_seconds": round(sum(times) / len(times), 4),
            "p95_seconds": round(times_sorted[p95_idx], 4),
            "max_seconds": round(max(times), 4),
            "min_seconds": round(min(times), 4),
            "avg_memory_mb": round(sum(mems) / len(mems), 2),
            "max_memory_mb": round(max(mems), 2),
        }

    def get_all_stats(self) -> Dict[str, Dict[str, Any]]:
        """获取所有tool的性能统计。"""
        with self._lock:
            names = sorted(self._records.keys())
        return {name: self.get_stats(name) for name in names if self.get_stats(name) is not None}

    def load_baseline(self, path: Optional[str] = None) -> bool:
        """从磁盘加载性能基线。"""
        baseline_path = path or os.path.join(PERF_BASELINE_DIR, "baseline.json")
        if not os.path.exists(baseline_path):
            return False
        try:
            with open(baseline_path, encoding="utf-8") as f:
                data = json.load(f)
            with self._lock:
                self._baseline = data
                self._baseline_loaded = True
            return True
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("Failed to load perf baseline: %s", e)
            return False

    def save_baseline(self, path: Optional[str] = None) -> str:
        """将当前统计数据保存为基线。"""
        baseline_path = path or os.path.join(PERF_BASELINE_DIR, "baseline.json")
        os.makedirs(os.path.dirname(baseline_path), exist_ok=True)
        stats = self.get_all_stats()
        baseline = {
            name: {"avg_seconds": s["avg_seconds"], "p95_seconds": s["p95_seconds"]}
            for name, s in stats.items()
        }
        with open(baseline_path, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=2)
        with self._lock:
            self._baseline = baseline
            self._baseline_loaded = True
        return baseline_path

    def compare_to_baseline(self, regression_threshold: float = 2.0) -> Dict[str, Any]:
        """对比当前性能与基线，检测回归。

        Args:
            regression_threshold: 超过基线N倍视为回归(默认2x)
        Returns:
            {regressions: [...], improvements: [...], unchanged: [...]}
        """
        if not self._baseline:
            self.load_baseline()
        result: Dict[str, list] = {
            "regressions": [],
            "improvements": [],
            "unchanged": [],
            "new_tools": [],
        }
        current = self.get_all_stats()
        for name, stats in current.items():
            if name not in self._baseline:
                result["new_tools"].append(name)
                continue
            base = self._baseline[name]
            ratio = stats["avg_seconds"] / base["avg_seconds"] if base["avg_seconds"] > 0 else 1.0
            entry = {
                "tool": name,
                "baseline_avg": base["avg_seconds"],
                "current_avg": stats["avg_seconds"],
                "ratio": round(ratio, 2),
            }
            if ratio >= regression_threshold:
                result["regressions"].append(entry)
            elif ratio <= 1.0 / regression_threshold:
                result["improvements"].append(entry)
            else:
                result["unchanged"].append(entry)
        return result

    def clear(self) -> None:
        """清除当前收集的性能数据(不清除基线, 线程安全)。"""
        with self._lock:
            self._records.clear()

    @classmethod
    def reset_singleton(cls) -> None:
        """重置单例(仅用于测试)。"""
        with cls._singleton_lock:
            cls._instance = None


# iter43 D3: 文件大小限制
MAX_FILE_SIZE_MB = int(os.environ.get("SENTINEL_MAX_FILE_SIZE_MB", "500"))  # 默认500MB
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024

# iter43 D3: 分析总时间预算(秒)
MAX_ANALYSIS_BUDGET_SECONDS = int(
    os.environ.get("SENTINEL_MAX_ANALYSIS_BUDGET", "1800")  # 默认30分钟
)

# iter43 D3: 单Tool内存增量限制(MB) — 仅告警不阻断
TOOL_MEMORY_WARN_MB = int(os.environ.get("SENTINEL_TOOL_MEMORY_WARN_MB", "512"))


def check_file_size_limit(file_path: str) -> None:
    """检查文件大小是否超过限制。超过则抛出ValueError。

    iter43 D3: 防止处理过大文件导致OOM或超时。
    配置: SENTINEL_MAX_FILE_SIZE_MB 环境变量 (默认500MB)。
    """
    if not os.path.exists(file_path):
        return  # 不存在的文件由后续逻辑处理
    size = os.path.getsize(file_path)
    if size > MAX_FILE_SIZE_BYTES:
        size_mb = round(size / (1024 * 1024), 1)
        raise ValueError(
            f"文件大小 {size_mb}MB 超过限制 {MAX_FILE_SIZE_MB}MB: {file_path}. "
            f"可通过 SENTINEL_MAX_FILE_SIZE_MB 环境变量调整上限。"
        )


class AnalysisBudget:
    """分析时间预算追踪器。

    iter43 D3: 限制整个分析流程的总wall-clock时间。
    当预算耗尽时，后续tool调用返回budget_exceeded状态。

    用法:
        budget = AnalysisBudget(max_seconds=1800)
        if budget.exhausted:
            return "Budget exhausted"
        budget.record_tool("analyze_dex", elapsed=12.5)
    """

    def __init__(self, max_seconds: int = 0) -> None:
        import time as _time

        self.max_seconds = max_seconds or MAX_ANALYSIS_BUDGET_SECONDS
        self.start_time = _time.time()
        self.tool_times: Dict[str, float] = {}

    @property
    def elapsed(self) -> float:
        import time as _time

        return _time.time() - self.start_time

    @property
    def remaining(self) -> float:
        return max(0, self.max_seconds - self.elapsed)

    @property
    def exhausted(self) -> bool:
        return self.elapsed >= self.max_seconds

    def record_tool(self, tool_name: str, elapsed: float) -> None:
        self.tool_times[tool_name] = self.tool_times.get(tool_name, 0) + elapsed

    def summary(self) -> Dict[str, Any]:
        return {
            "total_elapsed": round(self.elapsed, 1),
            "budget_seconds": self.max_seconds,
            "remaining_seconds": round(self.remaining, 1),
            "exhausted": self.exhausted,
            "tool_times": {
                k: round(v, 1) for k, v in sorted(self.tool_times.items(), key=lambda x: -x[1])[:10]
            },
        }


TOOL_TIMEOUTS: Dict[str, int] = {
    # ── 快速工具 (≤30s) — 规则检查/签名验证/manifest解析 ──
    "analyze_manifest": 30,
    "verify_apk_signature": 30,
    "check_threat_intel": 30,
    # ── 标准工具 (60s) — 模式匹配/profiling/生成 ──
    "generate_apk_profile": 60,
    "scan_hardcoded_secrets": 60,
    "detect_packer": 60,
    "predict_exploitability": 60,
    "generate_binary_exploit": 60,
    "probe_server_endpoints": 60,
    "intercept_network_traffic": 60,
    "scan_third_party_cve": 60,
    # ── 分析工具 (90s) — DEX/加密/协议/Hook ──
    "analyze_dex": 90,
    "analyze_encryption": 90,
    "crypto_protocol_hunter": 90,
    "detect_app_protocol": 90,
    "detect_malware_behavior": 90,
    "discover_hook_targets": 90,
    # ── 深度分析 (120s) — dataflow/wallet/R2/报告 ──
    "trace_sensitive_dataflow": 120,
    "analyze_wallet_security": 120,
    "generate_report": 120,
    # ── I/O/LLM密集型 (180s) — 反编译/LLM调用/R2批量 ──
    "init_workspace": 180,
    "execute_auto_unpack": 180,
    "llm_reverse_engineer": 180,
    "llm_vulnerability_scan": 180,
    "deobfuscate_code": 180,
    "trace_api_calls": 180,
    # ── 重型工具 (300s) — 大APK反编译/native分析/动态执行 ──
    "decompile_apk": 300,
    "analyze_native_libs": 300,
    "deep_analyze_native_binary": 300,
    "execute_frida_dynamic": 300,
    "explore_ui_monkey": 300,
}

# Task #18: 基于前缀的分级超时 — 未在TOOL_TIMEOUTS中配置的工具按前缀匹配
# 覆盖~495个工具(原来全部DEFAULT_TOOL_TIMEOUT=120s,多数<10s完成,浪费等待时间)
_PREFIX_TIMEOUTS: List[tuple] = [
    # (前缀, 超时秒数, 说明)
    ("scan_", 30),  # scan_*: 扫描/匹配类, 通常<5s
    ("verify_", 30),  # verify_*: 验证类, 通常<5s
    ("check_", 30),  # check_*: 检查类, 通常<5s
    ("audit_", 45),  # audit_*: 规则审计, 通常<10s (178个工具)
    ("detect_", 45),  # detect_*: 模式检测, 通常<10s (95个工具)
    ("collect_", 45),  # collect_*: 数据收集
    ("diff_", 45),  # diff_*: 对比分析
    ("evaluate_", 45),  # evaluate_*: 评估
    ("map_", 45),  # map_*: 映射
    ("compare_", 45),  # compare_*: 比较
    ("fuzz_", 60),  # fuzz_*: 模糊测试
    ("discover_", 60),  # discover_*: 发现类
    ("query_", 60),  # query_*: 查询(可能涉及DB/API)
    ("extract_", 60),  # extract_*: 提取类
    ("generate_", 60),  # generate_*: 生成类
    ("assess_", 60),  # assess_*: 评估类
    ("android_", 60),  # android_*: Android专用
    ("decrypt_", 90),  # decrypt_*: 解密(可能LLM)
    ("deobfuscate_", 90),  # deobfuscate_*: 反混淆
    ("analyze_", 90),  # analyze_*: 分析(部分重,已有显式配置的除外)
    ("orchestrate_", 90),  # orchestrate_*: 编排
    ("execute_", 120),  # execute_*: 执行类(动态分析)
    ("trace_", 120),  # trace_*: 追踪类(R2/runtime)
    ("r2_", 120),  # r2_*: Radare2操作
    ("llm_", 180),  # llm_*: LLM调用
    ("run_", 180),  # run_*: 运行类(长时间)
    ("deep_", 180),  # deep_*: 深度分析
]


def get_tool_timeout(tool_name: str, default: int = DEFAULT_TOOL_TIMEOUT) -> int:
    """获取工具超时时间(秒)。优先级: 显式配置 > 前缀匹配 > default。

    default 可由调用方覆盖硬编码 DEFAULT_TOOL_TIMEOUT — 使 ConcurrentToolNode 的
    构造函数 tool_timeout 参数对未配置工具真实生效 (原静默失效: 调用方传值被丢弃)。
    """
    # 1) 显式配置
    if tool_name in TOOL_TIMEOUTS:
        return TOOL_TIMEOUTS[tool_name]
    # 2) 前缀匹配(第一个匹配的前缀)
    for prefix, timeout in _PREFIX_TIMEOUTS:
        if tool_name.startswith(prefix):
            return timeout
    # 3) 默认(调用方 default > 硬编码)
    return default


# ---- G-144: 工具链降级映射 ----
# 工具失败时自动尝试的备选工具(same args)。降级工具通常覆盖功能子集。
TOOL_FALLBACK_MAP: Dict[str, str] = {
    # ---- 反编译/脱壳链 ----
    "decompile_apk": "execute_auto_unpack",
    "execute_auto_unpack": "detect_packer",
    # ---- 动态→静态降级 ----
    "hook_crypto_runtime": "analyze_encryption",
    "trace_api_calls": "analyze_dex",
    "trace_sensitive_dataflow": "detect_data_leakage",
    "intercept_network_traffic": "detect_app_protocol",
    "debug_with_gdb": "analyze_native_libs",
    "explore_ui_monkey": "analyze_manifest",
    "run_full_dynamic_analysis": "trace_api_calls",
    # ---- G-148: 扩展覆盖 (iter73) ----
    # 动态分析域
    "execute_frida_dynamic": "trace_api_calls",
    "verify_cert_pinning": "audit_webview_security",
    "connect_device_farm": "analyze_manifest",
    "track_hotfix_downloads": "trace_dynamic_dex_loading",
    "generate_anti_detection_bypass": "enumerate_protections",
    "trace_dynamic_dex_loading": "detect_packer",
    # AI分析域
    "crypto_protocol_hunter": "analyze_encryption",
    "reverse_protobuf_schema": "discover_api_endpoints",
    "decrypt_obfuscated_strings": "scan_binary_strings",
    "classify_obfuscation_level": "detect_packer",
    # 攻击/渗透域
    "probe_server_endpoints": "discover_api_endpoints",
    "test_known_credentials": "analyze_account_security",
    "audit_server_source": "llm_vulnerability_scan",
    "fuzz_ipc_endpoints": "analyze_ipc_attack_surface",
    "fuzz_intent_extras": "analyze_ipc_attack_surface",
    # 二进制分析域
    "deep_analyze_native_binary": "analyze_native_libs",
    "generate_binary_exploit": "deep_analyze_native_binary",
    "analyze_cross_component_chains": "synthesize_attack_paths",
    # AI代码域
    "llm_reverse_engineer": "deobfuscate_code",
    "llm_vulnerability_scan": "scan_hardcoded_secrets",
    "predict_exploitability": "assess_and_generate_poc",
    # 合规域
    "adaptive_rasp_bypass": "enumerate_protections",
    "detect_privacy_violations": "audit_sdk_permissions",
}


# ---- P2-8: 工具依赖链定义 ----
# 当上游工具超时/失败时，下游工具自动感知并采取降级措施
# key = 下游工具, value = 上游依赖列表 (任一成功即满足)
TOOL_DEPENDENCIES: Dict[str, List[str]] = {
    # 二进制调试链: 需要native libs分析结果(SO列表)
    "debug_with_gdb": ["analyze_native_libs"],
    "analyze_runtime_memory": ["analyze_native_libs"],
    "deep_analyze_native_binary": ["analyze_native_libs"],
    "generate_binary_exploit": ["deep_analyze_native_binary", "analyze_native_libs"],
    # LLM逆向链: 需要反混淆后的代码
    "llm_reverse_engineer": ["deobfuscate_code", "decompile_apk"],
    "llm_vulnerability_scan": ["deobfuscate_code", "decompile_apk"],
    # 加密Hook链: 需要反编译结果定位加密API
    "hook_crypto_runtime": ["decompile_apk"],
    "trace_sensitive_dataflow": ["decompile_apk"],
    "crypto_protocol_hunter": ["decompile_apk"],
    # 动态分析链: 需要APK反编译或脱壳
    "execute_frida_dynamic": ["decompile_apk"],
    "frida_hook_execute": ["decompile_apk"],
    "orchestrate_frida_hooks": ["decompile_apk"],
    # 攻击路径: 需要findings融合
    "synthesize_attack_paths": ["fuse_findings"],
    "predict_exploitability": ["fuse_findings"],
    # 报告: 需要findings
    "generate_report": ["fuse_findings"],
}


def check_tool_dependencies(tool_name: str) -> Optional[str]:
    """检查工具依赖是否满足。

    Returns:
        None: 依赖满足或无依赖
        str: 降级提示消息(依赖未满足但可继续，附带已有的partial数据)
    """
    deps = TOOL_DEPENDENCIES.get(tool_name)
    if not deps:
        return None

    # OR语义: 依赖列表中任一工具成功即满足
    has_success = False
    missing = []
    timed_out = []
    for dep in deps:
        cached = ArtifactRegistry.find(dep)
        if cached is None:
            missing.append(dep)
        elif isinstance(cached, dict) and cached.get("_timed_out"):
            timed_out.append(dep)
        else:
            has_success = True
    # OR: 任一依赖成功 → 满足
    if has_success:
        return None
    # 全部缺失/超时: 工具仍可执行但结果可能不完整
    parts = []
    if timed_out:
        parts.append(f"上游工具{timed_out}超时,部分数据不可用. 继续执行但结果可能不完整.")
    if missing:
        for m in missing:
            fb = TOOL_FALLBACK_MAP.get(m)
            fb_data = ArtifactRegistry.find(fb) if fb else None
            if fb_data and not (isinstance(fb_data, dict) and fb_data.get("_timed_out")):
                parts.append(f"依赖{m}未执行,但降级工具{fb}的结果可用.")
            else:
                parts.append(f"依赖{m}未执行.")
    return " ".join(parts) if parts else None


# G-154: 最大fallback链深度(防止级联超时)
_MAX_FALLBACK_DEPTH = 2
# 运行时fallback深度追踪(线程安全通过threading.local)
import threading as _threading


_fallback_depth = _threading.local()


def _execute_fallback(
    primary_name: str,
    primary_error: str,
    args: tuple,
    kwargs: dict,
) -> Optional[str]:
    """G-144: 尝试执行降级工具。

    成功时返回降级结果(附带降级标记), 失败时返回None。
    使用延迟导入避免循环依赖。
    G-154: 链深度限制, 防止A→B→C→D级联超时。
    """
    # G-154: 检查当前fallback链深度
    current_depth = getattr(_fallback_depth, "depth", 0)
    if current_depth >= _MAX_FALLBACK_DEPTH:
        logger.warning(
            "G-154 FALLBACK_CHAIN_EXCEEDED: '%s' 链深度=%d(上限=%d), 直接熔断",
            primary_name,
            current_depth,
            _MAX_FALLBACK_DEPTH,
        )
        return None

    fallback_name = TOOL_FALLBACK_MAP.get(primary_name)
    if not fallback_name:
        return None

    try:
        # 延迟导入: 通过get_tool_by_name查找已注册的LangGraph Tool
        from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import get_tool_by_name

        fallback_tool = get_tool_by_name(fallback_name)
        if not fallback_tool:
            logger.debug("Fallback tool '%s' not found in registry", fallback_name)
            return None

        logger.info(
            "G-144 FALLBACK: '%s' failed → trying '%s'",
            primary_name,
            fallback_name,
        )

        # G-154: 递增链深度
        _fallback_depth.depth = current_depth + 1
        try:
            # 调用降级工具(使用原始参数,降级工具应兼容核心参数)
            fallback_result = fallback_tool.invoke(kwargs or {})
        finally:
            _fallback_depth.depth = current_depth  # 恢复深度

        # 包装降级结果, 添加降级标记
        if isinstance(fallback_result, str):
            try:
                data = json.loads(fallback_result)
                if isinstance(data, dict):
                    data["_fallback"] = {
                        "primary_tool": primary_name,
                        "fallback_tool": fallback_name,
                        "reason": primary_error[:200],
                    }
                    return json.dumps(data, ensure_ascii=False)
            except (json.JSONDecodeError, TypeError):
                pass
        return fallback_result

    except Exception as fb_err:
        logger.warning("Fallback '%s' also failed: %s", fallback_name, fb_err)
        return None


class ToolTimeoutError(Exception):
    """工具执行超时"""

    def __init__(self, tool_name: str, timeout: int, partial_data: Any = None) -> None:
        self.tool_name = tool_name
        self.timeout = timeout
        self.partial_data = partial_data
        super().__init__(f"Tool '{tool_name}' timed out after {timeout}s")


def _process_timeout(func_name: str, timeout: int, partial_data: Any = None) -> str:
    """处理工具超时 → 返回partial状态 + 注册ArtifactRegistry防重复执行"""
    logger.warning("Tool '%s' timed out after %ds, returning partial result", func_name, timeout)
    data = partial_data or {"timeout": True, "timeout_seconds": timeout}
    output = StandardToolOutput(
        status="partial",
        message=f"Tool '{func_name}' timed out after {timeout}s. Partial results returned.",
        data=data,
        artifact_refs=[],
        error_details=f"TimeoutError: execution exceeded {timeout}s limit",
    )
    # 注册partial结果到ArtifactRegistry — 防止context pruning后LLM重复调用
    # 昂贵工具(如analyze_native_libs 300s+2.6GB)不应被重复执行
    try:
        _partial_reg = {"_timed_out": True, "timeout_seconds": timeout}
        if isinstance(partial_data, dict):
            _partial_reg.update(partial_data)
        ArtifactRegistry.register(func_name, _partial_reg)
        logger.info(
            "Tool '%s' partial result registered to ArtifactRegistry (timeout dedup)",
            func_name,
        )
    except Exception:
        pass  # ArtifactRegistry注册失败不影响工具返回
    return output.model_dump_json()


def _process_circuit_open(func_name: str, kwargs: dict = None) -> str:
    """iter60 R2-19: 工具熔断时的降级响应。G-144: 自动尝试降级工具。"""
    logger.warning("Tool '%s' circuit breaker OPEN — skipping execution", func_name)

    # G-144: 尝试降级
    if kwargs and func_name in TOOL_FALLBACK_MAP:
        fb_result = _execute_fallback(func_name, "circuit breaker open", (), kwargs)
        if fb_result:
            return fb_result

    fallback_hint = TOOL_FALLBACK_MAP.get(func_name)
    output = StandardToolOutput(
        status="error",
        message=f"Tool '{func_name}' is temporarily unavailable (circuit breaker open). "
        f"It will be retried after recovery timeout."
        + (f" Suggested fallback: {fallback_hint}" if fallback_hint else ""),
        data={"circuit_breaker": "open", "tool": func_name, "fallback_available": fallback_hint},
        artifact_refs=[],
        error_details="CircuitBreakerOpen: tool disabled due to consecutive failures",
    )
    return output.model_dump_json()


# ---- 公共输出构建器 (非装饰器模式) ----


def make_tool_output(
    tool_name: str,
    *,
    status: str = "success",
    result: Any = None,
    error: str = None,
) -> str:
    """创建标准化工具输出JSON字符串 — 用于不使用装饰器的场景。

    典型用途: 后端不可用时的early return, 或在工具函数内直接构建输出。

    Args:
        tool_name: 工具名称
        status: "success" | "error" | "partial"
        result: 成功时的数据 (dict/list/str)
        error: 错误时的描述信息

    Returns:
        标准JSON字符串 (与 @standardize_tool_output 装饰器输出格式一致)
    """
    if status == "error":
        output = StandardToolOutput(
            status="error",
            message=f"Tool '{tool_name}' failed: {error or 'unknown error'}",
            data=None,
            artifact_refs=[],
            error_details=error,
        )
        return output.model_dump_json()
    # 成功/部分成功 — 复用 _process_result 的完整逻辑(含脱敏+大载荷落盘+ArtifactRegistry)
    return _process_result(tool_name, result)


# ---- 装饰器 ----


def standardize_tool_output(func: Callable) -> Callable:
    """
    装饰器: 统一化 LangGraph Tool 的输出

    特性:
    - 捕获所有异常 → status="error" (防Agent崩溃)
    - 大载荷(>4KB) → 落盘引用传递 (防Context溢出)
    - 敏感数据脱敏 (防凭证泄露到LLM)
    - 返回标准JSON字符串 (防LangGraph单引号解析失败)
    - 支持同步/异步函数

    用法:
        @tool("my_tool")
        @standardize_tool_output
        def my_tool(arg: str) -> str:
            return {"key": "value"}
    """
    tool_name = func.__name__
    timeout = get_tool_timeout(tool_name)

    # 不缓存的工具类别（动态分析/网络探测/报告生成/设备连接）
    _NO_CACHE_PREFIXES = (
        "execute_frida",
        "frida_hook",
        "connect_device",
        "explore_ui",
        "run_full_dynamic",
        "extract_runtime",
        "debug_with_gdb",
        "generate_report",
        "generate_executive",
        "probe_server",
        "submit_to_sandbox",
        "run_sandbox",
        "test_known_credentials",
        "verify_cert_pinning",
        "hook_crypto_runtime",
        "selftest_tools",
        "recall_previous",
        "fuse_findings",
        "cross_validate",
        "dump_il2cpp_metadata",
        "dump_flutter_dart_snapshot",
        "audit_risk_control_hooks",
        "scan_heap_secrets",
        "scan_runtime_credentials",
        "probe_certus_early_attach",
    )

    def _compute_file_hash(file_path: str) -> Optional[str]:
        """计算文件哈希: SHA256(前10MB) + 文件大小，防止截断碰撞"""
        try:
            if not os.path.isfile(file_path):
                return None
            import hashlib as _hl

            _fsize = os.path.getsize(file_path)
            with open(file_path, "rb") as _f:
                _h = _hl.sha256(_f.read(10 * 1024 * 1024))
            _h.update(str(_fsize).encode())
            return _h.hexdigest()[:16]
        except Exception:
            return None

    def _try_cache_get(tool_nm: str, kw: dict) -> Optional[str]:
        """尝试从缓存获取结果"""
        if any(tool_nm.startswith(p) for p in _NO_CACHE_PREFIXES):
            return None
        file_path = kw.get("apk_path") or kw.get("file_path") or kw.get("binary_path")
        if not file_path or not isinstance(file_path, str):
            return None
        _fhash = _compute_file_hash(file_path)
        if not _fhash:
            return None
        return ToolResultCache.get(_fhash, tool_nm)

    def _try_cache_put(tool_nm: str, kw: dict, result_str: str) -> None:
        """尝试将结果写入缓存"""
        if any(tool_nm.startswith(p) for p in _NO_CACHE_PREFIXES):
            return
        file_path = kw.get("apk_path") or kw.get("file_path") or kw.get("binary_path")
        if not file_path or not isinstance(file_path, str):
            return
        _fhash = _compute_file_hash(file_path)
        if not _fhash:
            return
        ToolResultCache.put(_fhash, tool_nm, result_str)

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> str:
            # 缓存检查
            cached = _try_cache_get(func.__name__, kwargs)
            if cached is not None:
                logger.debug("Cache HIT (async): %s", func.__name__)
                # 回填ArtifactRegistry — 下游工具依赖find()获取前序结果
                try:
                    _parsed = json.loads(cached)
                    if isinstance(_parsed, dict) and _parsed.get("status") != "error":
                        ArtifactRegistry.register(func.__name__, _parsed)
                except Exception:
                    pass
                return cached
            # iter60 R2-19: 熔断器检查
            cb = ToolCircuitBreaker()
            if not cb.should_allow(func.__name__):
                return _process_circuit_open(func.__name__, kwargs)
            try:
                # iter51 R2-02: 统一输入验证
                validate_tool_inputs(func.__name__, args, kwargs)
                result = await func(*args, **kwargs)
                cb.record_success(func.__name__)
                processed = _process_result(func.__name__, result)
                _try_cache_put(func.__name__, kwargs, processed)
                return processed
            except InputValidationError as e:
                logger.warning("Input validation failed for '%s': %s", func.__name__, e)
                cb.record_failure(func.__name__)
                return _process_error(func.__name__, e)
            except Exception as e:
                cb.record_failure(func.__name__)
                return _process_error(func.__name__, e)

        # iter55 R2-12: ToolAutoRegistry 标记 (自动发现用)
        async_wrapper.__tool_name__ = tool_name
        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> str:
        # 缓存检查
        cached = _try_cache_get(func.__name__, kwargs)
        if cached is not None:
            logger.debug("Cache HIT (sync): %s", func.__name__)
            # 回填ArtifactRegistry — 下游工具依赖find()获取前序结果
            try:
                _parsed = json.loads(cached)
                if isinstance(_parsed, dict) and _parsed.get("status") != "error":
                    ArtifactRegistry.register(func.__name__, _parsed)
            except Exception:
                pass
            return cached
        # iter60 R2-19: 熔断器检查
        cb = ToolCircuitBreaker()
        if not cb.should_allow(func.__name__):
            return _process_circuit_open(func.__name__, kwargs)

        # iter51 R2-02: 统一输入验证 (在超时线程外执行,立即拦截)
        try:
            validate_tool_inputs(func.__name__, args, kwargs)
        except InputValidationError as e:
            logger.warning("Input validation failed for '%s': %s", func.__name__, e)
            cb.record_failure(func.__name__)
            return _process_error(func.__name__, e)

        try:
            # iter43 D3: 内存监控(仅告警不阻断)
            import resource as _resource

            mem_before = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss
        except ImportError:
            mem_before = 0

        import time as _time

        wall_start = _time.time()

        try:
            # G-82 v3: 直接调用 — 超时由ConcurrentToolNode统一管理
            # sync_wrapper只负责: 结果处理 + 缓存 + 熔断 + 监控
            # 不再创建线程/ThreadPoolExecutor → 消除双线程池问题
            _raw_result = func(*args, **kwargs)
            cb.record_success(func.__name__)
            result = _process_result(func.__name__, _raw_result)
            _try_cache_put(func.__name__, kwargs, result)

            # iter43 D3: 内存增量告警 + iter47 C3: 性能采集
            wall_elapsed = _time.time() - wall_start
            mem_delta_mb = 0.0
            try:
                import resource as _resource

                mem_after = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss
                # macOS: bytes, Linux: KB
                import platform

                divisor = 1 if platform.system() == "Darwin" else 1024
                mem_delta_mb = (mem_after - mem_before) / divisor / (1024 * 1024)
                if mem_delta_mb > TOOL_MEMORY_WARN_MB:
                    logger.warning(
                        "Tool '%s' memory spike: +%.0fMB (limit=%dMB, elapsed=%.1fs)",
                        func.__name__,
                        mem_delta_mb,
                        TOOL_MEMORY_WARN_MB,
                        wall_elapsed,
                    )
            except (ImportError, AttributeError):
                pass

            # iter47 C3: 自动记录到性能追踪器
            try:
                ToolPerformanceTracker().record(
                    func.__name__,
                    wall_elapsed,
                    mem_delta_mb,
                )
            except Exception:
                pass  # 性能追踪不应影响工具执行

            return result
        except ToolTimeoutError as e:
            return _process_timeout(func.__name__, e.timeout, e.partial_data)
        except Exception as e:
            cb.record_failure(func.__name__)
            # G-144: 执行失败 → 尝试降级
            fb = _execute_fallback(func.__name__, str(e), args, kwargs)
            if fb:
                return fb
            return _process_error(func.__name__, e)

    # iter55 R2-12: ToolAutoRegistry 标记 (自动发现用)
    sync_wrapper.__tool_name__ = tool_name
    return sync_wrapper


# ---- iter54 R2-06: LLM安全防护层 (Indirect Prompt Injection 检测) ----

# 间接注入模式: 恶意样本中嵌入的LLM操控指令
_INDIRECT_INJECTION_PATTERNS = [
    # 尝试覆盖system prompt
    re.compile(
        r"(?i)(ignore|forget|disregard).{0,30}(previous|above|system).{0,30}(instruction|prompt|rule)",
    ),
    # 尝试角色扮演绕过
    re.compile(
        r"(?i)(you\s+are\s+now|pretend\s+to\s+be|act\s+as).{0,30}(unrestricted|jailbreak|dan\b)",
    ),
    # 尝试覆盖系统指令
    re.compile(
        r"(?i)(new\s+system\s+prompt|updated?\s+instruction|override\s+rule)",
    ),
    # 分隔符注入
    re.compile(
        r"(?i)(---\s*end\s+(of\s+)?system|===\s*new\s+instruction|\*\*\*\s*ignore)",
    ),
]


class LLMOutputGuard:
    """
    LLM 输出安全防护 — 检测+清洗 Tool 输出中的间接注入。

    设计原则:
    - 轻量级: 纯正则检测, 无外部依赖
    - 非阻断: 检测到注入时清洗但不拒绝 (工具结果仍有价值)
    - 可审计: 记录所有检测到的注入尝试
    """

    _injection_log: List[Dict] = []
    _lock = threading.Lock()

    @classmethod
    def scan_tool_output(cls, tool_name: str, text: str) -> str:
        """
        扫描 tool 输出中的间接 prompt injection。

        检测到注入文本时:
        1. 记录审计日志
        2. 用 [REDACTED:injection] 替换匹配文本
        3. 返回清洗后的文本

        Args:
            tool_name: 工具名称 (审计用)
            text: tool 输出文本

        Returns:
            清洗后的安全文本
        """
        if not text or not isinstance(text, str):
            return text

        cleaned = text
        matches_found = []

        for pattern in _INDIRECT_INJECTION_PATTERNS:
            for match in pattern.finditer(cleaned):
                matches_found.append(
                    {
                        "tool": tool_name,
                        "pattern": pattern.pattern[:60],
                        "matched": match.group()[:100],
                        "position": match.span(),
                    }
                )

        if matches_found:
            # 从后往前替换 (保持位置不变)
            for m in sorted(matches_found, key=lambda x: x["position"][0], reverse=True):
                start, end = m["position"]
                cleaned = cleaned[:start] + "[REDACTED:injection]" + cleaned[end:]

            with cls._lock:
                cls._injection_log.extend(matches_found)

            logger.warning(
                "Indirect injection detected in tool '%s' output: %d pattern(s) matched",
                tool_name,
                len(matches_found),
            )

        return cleaned

    @classmethod
    def scan_dict_values(cls, tool_name: str, data: Any) -> Any:
        """递归扫描dict/list中的字符串值。"""
        if isinstance(data, str):
            return cls.scan_tool_output(tool_name, data)
        if isinstance(data, dict):
            return {k: cls.scan_dict_values(tool_name, v) for k, v in data.items()}
        if isinstance(data, list):
            return [cls.scan_dict_values(tool_name, item) for item in data]
        return data

    @classmethod
    def get_injection_log(cls) -> List[Dict]:
        """获取所有检测到的注入日志 (审计用)。"""
        with cls._lock:
            return list(cls._injection_log)

    @classmethod
    def clear_injection_log(cls) -> None:
        """清空注入日志。"""
        with cls._lock:
            cls._injection_log.clear()
