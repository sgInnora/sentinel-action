"""Demo mode API — 公开在线演示（C4，top1 产品层强化 P0-2）。

匿名可用的轻量扫描入口（demo.innora.ai 部署目标）：
- POST /demo/scan — 匿名上传 + 快速扫描（限流 + 大小上限 + 格式白名单）
- GET  /demo/scan/{id} — 获取扫描结果
- GET  /demo/scan/{id}/html — 交互式 HTML 报告
- GET  /demo/health — 健康检查（含 demo 模式状态）

安全护栏（demo 模式专用）：
- 模式开关：SENTINEL_DEMO_MODE（默认 0=off——生产部署不暴露匿名入口）
- 限流：SENTINEL_DEMO_RATE_LIMIT（默认 "10/minute"，per-IP token bucket）
- 大小上限：SENTINEL_DEMO_MAX_FILE_SIZE（默认 20MB，字节）
- 样本隔离：每 scan 独立目录（SENTINEL_DEMO_STORAGE_DIR，默认系统临时目录）
- 格式白名单：与 dashboard router 同口径（APK/IPA/ELF/SO/BIN/IMG/EXE/DLL/RSC/CFG/ZIP/XML/JAVA/KT/SMALI/PY/JS）
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse

from src.analyzers_unified.reporting.executive_report import (
    generate_executive_summary,
    generate_interactive_html,
)


_DEMO_PAGE_PATH = Path(__file__).parent / "demo_page.html"

router = APIRouter(prefix="/demo", tags=["demo"])

# ---------------------------------------------------------------------------
# 配置（env 驱动，默认安全）
# ---------------------------------------------------------------------------


def _demo_enabled() -> bool:
    return os.environ.get("SENTINEL_DEMO_MODE", "0").strip().lower() in ("1", "true", "yes", "on")


def _get_storage_dir() -> Path:
    base = os.environ.get(
        "SENTINEL_DEMO_STORAGE_DIR",
        os.path.join(os.environ.get("TMPDIR", "/tmp"), "sentinel_demo_storage"),
    )
    p = Path(base)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _max_file_size() -> int:
    return int(os.environ.get("SENTINEL_DEMO_MAX_FILE_SIZE", str(20 * 1024 * 1024)))


def _parse_rate_limit(spec: str) -> tuple[int, int]:
    """解析 'N/minute' 或 'N/second' 限流规格 → (max_requests, window_seconds)。"""
    m = re.match(r"^(\d+)\s*/\s*(second|minute|hour)$", spec.strip().lower())
    if not m:
        return 10, 60  # 默认 10/minute
    n = int(m.group(1))
    unit = m.group(2)
    window = {"second": 1, "minute": 60, "hour": 3600}[unit]
    return n, window


# ---------------------------------------------------------------------------
# 限流（per-IP 滑动窗口）
# ---------------------------------------------------------------------------

_RATE_BUCKETS: Dict[str, list[float]] = defaultdict(list)


def _client_ip(request: Request) -> str:
    """取客户端真实 IP（优先 X-Forwarded-For——经反向代理时）。"""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _check_rate_limit(request: Request) -> None:
    spec = os.environ.get("SENTINEL_DEMO_RATE_LIMIT", "10/minute")
    max_n, window = _parse_rate_limit(spec)
    now = time.time()
    ip = _client_ip(request)
    bucket = _RATE_BUCKETS[ip]
    # 清理过期时间戳
    bucket[:] = [t for t in bucket if now - t < window]
    if len(bucket) >= max_n:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded: {spec}. Try again later.",
        )
    bucket.append(now)


# ---------------------------------------------------------------------------
# 格式白名单（与 dashboard router 同口径）
# ---------------------------------------------------------------------------

SUPPORTED_EXTENSIONS = {
    ".apk",
    ".ipa",
    ".elf",
    ".so",
    ".bin",
    ".img",
    ".exe",
    ".dll",
    ".rsc",
    ".cfg",
    ".zip",
    ".xml",
    ".java",
    ".kt",
    ".smali",
    ".py",
    ".js",
}

# ---------------------------------------------------------------------------
# 扫描存储（内存索引 + 磁盘样本隔离）
# ---------------------------------------------------------------------------

_SCAN_STORE: Dict[str, Dict[str, Any]] = {}


def _require_demo_mode() -> None:
    if not _demo_enabled():
        raise HTTPException(
            status_code=503,
            detail="Demo mode is disabled on this deployment.",
        )


# ---------------------------------------------------------------------------
# 端点
# ---------------------------------------------------------------------------


@router.post("/scan")
async def demo_scan(file: UploadFile = File(...), request: Request = None) -> Dict[str, Any]:
    """匿名上传 + 快速扫描（demo 模式）。"""
    _require_demo_mode()
    _check_rate_limit(request)

    # 格式白名单
    ext = Path(file.filename or "").suffix.lower()
    if ext and ext not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format: {ext}. Supported: {sorted(SUPPORTED_EXTENSIONS)}",
        )

    # 读取 + 大小上限
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file")
    max_size = _max_file_size()
    if len(content) > max_size:
        raise HTTPException(
            status_code=413,
            detail=f"File too large: {len(content)} bytes > limit {max_size} bytes.",
        )

    # 扫描 ID + 样本隔离存储
    scan_id = uuid.uuid4().hex[:12]
    file_hash = hashlib.sha256(content).hexdigest()[:16]
    storage = _get_storage_dir()
    scan_dir = storage / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)
    sample_path = scan_dir / f"sample{ext or '.bin'}"
    sample_path.write_bytes(content)

    # 快速扫描（rules_ir 快速路径——与 dashboard router 同引擎）
    start_time = time.time()
    try:
        from src.analyzers_unified.rules_ir.apkdeeplens_asset import scan_manifest_rules

        text_content = content.decode("utf-8", errors="ignore")
        findings = scan_manifest_rules(text_content)

        # ZIP/APK/IPA：扫描内部文件（最多 50 个）
        if ext in (".apk", ".zip", ".ipa"):
            import io
            import zipfile

            try:
                with zipfile.ZipFile(io.BytesIO(content)) as zf:
                    for name in zf.namelist()[:50]:
                        if name.endswith((".xml", ".java", ".kt", ".smali")):
                            try:
                                inner = zf.read(name).decode("utf-8", errors="ignore")
                                inner_findings = scan_manifest_rules(inner)
                                for f in inner_findings:
                                    f["file"] = name
                                findings.extend(inner_findings)
                            except Exception:
                                continue
            except zipfile.BadZipFile:
                pass
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)[:200]}")

    duration = time.time() - start_time
    summary = generate_executive_summary(findings, scan_duration=duration)

    _SCAN_STORE[scan_id] = {
        "scan_id": scan_id,
        "filename": file.filename,
        "file_hash": file_hash,
        "file_size": len(content),
        "format": ext.lstrip("."),
        "findings": findings,
        "summary": summary.to_dict(),
        "duration_s": round(duration, 2),
        "timestamp": time.time(),
        "sample_path": str(sample_path),
    }

    return {
        "scan_id": scan_id,
        "filename": file.filename,
        "format": ext.lstrip("."),
        "status": "completed",
        "summary": summary.to_dict(),
    }


@router.get("/scan/{scan_id}")
async def demo_get_scan(scan_id: str) -> Dict[str, Any]:
    """获取扫描结果。"""
    _require_demo_mode()
    if scan_id not in _SCAN_STORE:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    return _SCAN_STORE[scan_id]


@router.get("/scan/{scan_id}/html")
async def demo_get_scan_html(scan_id: str) -> HTMLResponse:
    """获取交互式 HTML 报告。"""
    _require_demo_mode()
    if scan_id not in _SCAN_STORE:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    scan = _SCAN_STORE[scan_id]
    summary = generate_executive_summary(scan["findings"], scan["duration_s"])
    html = generate_interactive_html(
        summary,
        scan["findings"],
        title=f"Sentinel Demo Report — {scan['filename']}",
    )
    return HTMLResponse(content=html)


@router.get("/health")
async def demo_health() -> Dict[str, Any]:
    """demo 健康检查（含 demo 模式状态 + 扫描统计）。"""
    return {
        "status": "healthy",
        "demo_mode": _demo_enabled(),
        "scans_completed": len(_SCAN_STORE),
        "rate_limit": os.environ.get("SENTINEL_DEMO_RATE_LIMIT", "10/minute"),
        "max_file_size_bytes": _max_file_size(),
    }


@router.get("/", response_class=HTMLResponse)
async def demo_page() -> HTMLResponse:
    """demo 前端页面（自包含 HTML——上传→进度→结果→报告）。"""
    _require_demo_mode()
    return HTMLResponse(content=_DEMO_PAGE_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 清理（TTL 过期样本——demo 部署的定时清理任务调用）
# ---------------------------------------------------------------------------


def cleanup_expired_samples(ttl_seconds: int = 3600) -> int:
    """清理过期扫描样本（默认 1 小时 TTL）。返回清理的目录数。"""
    storage = _get_storage_dir()
    now = time.time()
    cleaned = 0
    for scan_dir in storage.iterdir():
        if not scan_dir.is_dir():
            continue
        try:
            mtime = scan_dir.stat().st_mtime
        except OSError:
            continue
        if now - mtime > ttl_seconds:
            shutil.rmtree(scan_dir, ignore_errors=True)
            cleaned += 1
            # 同步清理内存索引
            sid = scan_dir.name
            _SCAN_STORE.pop(sid, None)
    return cleaned
