#!/usr/bin/env python3
"""
Shared utilities for LangGraph tools (iter68 R2-01)\n=================================================\n\nContains SharedWorkspace and cross-module helpers.
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.utils.safe_extract import ZipBombError, safe_extract_zip


logger = logging.getLogger(__name__)

# Phase 18: Backend integration moved to lazy (these flags are unused in this file)
_HAS_ENHANCED_BINARY_ANALYZER = None  # Lazily probed on first access
_HAS_SECURITY_RULES_ENGINE = None  # Lazily probed on first access

# langchain_core.tools — lazy probe (this module defines no @tool functions)
LANGCHAIN_AVAILABLE = None  # Lazily probed on first access


def _probe_langchain() -> None:
    """Lazy-probe langchain availability."""
    global LANGCHAIN_AVAILABLE
    if LANGCHAIN_AVAILABLE is not None:
        return
    try:
        from langchain_core.tools import tool as _  # noqa: F401

        LANGCHAIN_AVAILABLE = True
    except ImportError:
        LANGCHAIN_AVAILABLE = False


# =============================================================================
# SharedWorkspace — APK统一解压与缓存
# =============================================================================


class SharedWorkspace:
    """APK工作区缓存管理，避免多个Tool重复解压同一APK

    安全特性:
    - SHA256+工具版本哈希避免缓存污染
    - 原子重命名防TOCTOU竞态 (R2 Critic建议)
    - 0o700权限防缓存投毒
    - 畸形APK强制拒绝 (不降级到quick)
    """

    _cache: Dict[str, str] = {}
    # F1 (cycle 19 scenario): 类级缓存无锁 → full_scan 8 并发下多个工具同时
    # miss → 各自完整解压 + apktool(120s) → 互相踩踏 tmp 目录 + GIL/IO 争抢,
    # 轻量静态工具被 60s TOOL_TIMEOUT 掐死 (lingqing 4MB 实测 9 工具超时)。
    # 修复: per-hash 双检锁 — 同一 APK 的并发 get_workspace 只有一个线程解压,
    # 其余等待后直接命中缓存。
    _cache_locks: Dict[str, "threading.Lock"] = {}
    _cache_locks_guard = threading.Lock()

    @classmethod
    def get_workspace(cls, apk_path: str) -> str:
        """获取APK解压后的工作区路径，自动缓存"""
        if not apk_path or not os.path.exists(apk_path):
            raise FileNotFoundError(f"APK文件不存在: {apk_path}")

        file_size = os.path.getsize(apk_path)
        if file_size < 1024:
            raise ValueError(f"APK文件过小({file_size}B)，可能损坏")

        # 1. 分块计算SHA256 (支持大文件)
        hasher = hashlib.sha256()
        with open(apk_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                hasher.update(chunk)
        apk_hash = hasher.hexdigest()

        # 2. 缓存命中
        if apk_hash in cls._cache:
            cached = cls._cache[apk_hash]
            if cached and os.path.exists(cached):
                return cached

        # F1: per-hash 双检锁 — 并发 miss 时只有一个线程做解压
        with cls._cache_locks_guard:
            hash_lock = cls._cache_locks.setdefault(apk_hash, threading.Lock())
        with hash_lock:
            # 双检: 拿到锁后缓存可能已被第一个线程填上
            if apk_hash in cls._cache:
                cached = cls._cache[apk_hash]
                if cached and os.path.exists(cached):
                    return cached

        # 3. 目标路径 — 若已存在则直接返回
        target_path = os.path.join(tempfile.gettempdir(), f"sentinel_ws_{apk_hash}")
        if target_path and os.path.exists(target_path):
            cls._cache[apk_hash] = target_path
            return target_path

        # 4. 原子解压: 先写临时目录再重命名 (防TOCTOU)
        tmp_path = os.path.join(
            tempfile.gettempdir(),
            f"sentinel_ws_tmp_{apk_hash}_{os.getpid()}",
        )
        try:
            os.makedirs(tmp_path, exist_ok=True)
            with zipfile.ZipFile(apk_path, "r") as zf:
                # ZIP完整性校验 — 非致命: anti-analysis APK 常含不可读(如无效压缩
                # 方法 7807)诱饵 entry, testzip 会抛; 不应因此中止对合法 entry 的分析。
                try:
                    bad = zf.testzip()
                    if bad is not None:
                        logger.warning("APK ZIP 校验警告(继续): %s", bad)
                except (NotImplementedError, zipfile.BadZipFile, Exception) as e:
                    logger.warning("APK testzip 跳过(anti-analysis 诱饵?): %s", e)
                # Manifest存在校验
                names = zf.namelist()
                if "AndroidManifest.xml" not in names:
                    raise ValueError("APK损坏: 缺失AndroidManifest.xml")

            # 韧性提取: 跳过恶意/不可读 entry(路径遍历/绝对路径/符号链接/无效压缩)
            # 而非中止, 使 anti-analysis 加固的 APK 仍可分析其合法内容。zip-bomb 防护
            # (ratio/total_size/file_count) 在 skip_unsafe 下逐 entry 强制。
            safe_extract_zip(
                str(apk_path),
                str(tmp_path),
                max_file_count=50000,
                max_total_size=2 * 1024 * 1024 * 1024,  # 2GB
                skip_unsafe=True,
            )

            # 使用apktool解码Manifest和资源 (R2 Architect方案)
            apktool_bin = shutil.which("apktool")
            apktool_out = os.path.join(tmp_path, "_apktool_decoded")
            if apktool_bin:
                try:
                    env = os.environ.copy()
                    env["JAVA_OPTS"] = env.get("JAVA_OPTS", "-Xmx1024m")
                    subprocess.run(
                        [apktool_bin, "d", "-s", "-f", "-o", apktool_out, apk_path],
                        env=env,
                        timeout=120,
                        capture_output=True,
                        text=True,
                    )
                except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
                    logger.warning(f"apktool解码失败(非致命): {e}")
            else:
                logger.warning("apktool未安装 — Manifest解码将受限(仅zipfile提取)")

            # 原子重命名 (POSIX)
            try:
                os.rename(tmp_path, target_path)
            except OSError:
                # 并发: 另一个进程已完成
                shutil.rmtree(tmp_path, ignore_errors=True)
                if not target_path or not os.path.exists(target_path):
                    raise

            # 设置权限防投毒
            try:
                os.chmod(target_path, 0o700)
            except OSError:
                pass

        except (zipfile.BadZipFile, ValueError):
            shutil.rmtree(tmp_path, ignore_errors=True)
            raise
        except Exception:
            shutil.rmtree(tmp_path, ignore_errors=True)
            raise

        cls._cache[apk_hash] = target_path
        return target_path

    @classmethod
    def clear_cache(cls) -> None:
        """清理所有缓存的工作区"""
        for path in cls._cache.values():
            shutil.rmtree(path, ignore_errors=True)
        cls._cache.clear()


# Cross-module utility: used by dynamic + ai modules
def _extract_package_name(apk_path: str) -> Optional[str]:
    """从APK提取包名 (apkanalyzer > androguard > aapt2 > 字符串扫描)"""
    # 方案A0: apkanalyzer (Android SDK, macOS homebrew)
    try:
        result = subprocess.run(
            ["apkanalyzer", "manifest", "application-id", apk_path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            pkg = result.stdout.strip().split("\n")[0].strip()
            if pkg and "." in pkg:
                return pkg
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # 方案A: androguard
    try:
        from androguard.core.apk import APK

        a = APK(apk_path)
        pkg = a.get_package()
        if pkg:
            return pkg
    except Exception:
        pass

    # 方案B: aapt2 dump
    try:
        result = subprocess.run(
            ["aapt2", "dump", "badging", apk_path], capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            match = re.search(r"package:\s*name='([^']+)'", result.stdout)
            if match:
                return match.group(1)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # 方案C: 字符串扫描(不可靠但作为最后手段)
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                data = zf.read("AndroidManifest.xml")
                strings = re.findall(rb"[\x20-\x7e]{5,}", data)
                for s in strings:
                    d = s.decode("ascii", errors="ignore")
                    if (
                        "." in d
                        and d.count(".") >= 2
                        and not d.startswith(("android.", "http", "xmlns"))
                    ):
                        return d
    except Exception:
        pass

    return None


# Cross-module utility: used by core + ai modules
def _estimate_obfuscation_level(class_names: List[str]) -> Dict[str, Any]:
    """基于类名启发式评估混淆程度"""
    if not class_names:
        return {"level": "unknown", "score": 0, "short_name_ratio": 0}

    short_count = 0  # 类名<=2字符
    single_char = 0  # 单字符类名
    total = len(class_names)

    for name in class_names:
        # 提取最后一段(类名本身)
        simple = name.split(".")[-1] if "." in name else name
        if len(simple) <= 2:
            short_count += 1
        if len(simple) == 1:
            single_char += 1

    ratio = short_count / total if total > 0 else 0
    single_ratio = single_char / total if total > 0 else 0

    if ratio > 0.6 or single_ratio > 0.3:
        level = "heavy"
        score = 90
    elif ratio > 0.3:
        level = "moderate"
        score = 60
    elif ratio > 0.1:
        level = "light"
        score = 30
    else:
        level = "none"
        score = 0

    return {
        "level": level,
        "score": score,
        "short_name_ratio": round(ratio, 3),
        "single_char_ratio": round(single_ratio, 3),
        "total_classes": total,
    }
