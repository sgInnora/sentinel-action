"""G3 Week 2: Web UI Dashboard — MobSF 模式 (上传 → 扫描 → 可视化)

FastAPI 端点:
- POST /api/v1/scan — 上传文件并扫描
- GET /api/v1/scan/{id} — 获取扫描结果
- GET /dashboard — Web UI (交互式 HTML)
- GET /api/v1/health — 健康检查
"""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse

from src.analyzers_unified.reporting.executive_report import (
    generate_executive_summary,
    generate_interactive_html,
)
from src.api.services.auth import require_principal


# No self-prefix: this router is included into the API aggregator, which main.py mounts at
# "/api/v1". Adding "/api/v1" here again produced /api/v1/api/v1/scan in the real app.
# Paths are namespaced under /dashboard because the SaaS router already owns /api/v1/scans;
# both used to register GET /api/v1/scans, which is a duplicate route in one app.
router = APIRouter(tags=["scan"])

# Uploading and scanning is a write with real cost (a full scan of an arbitrary file). It was
# reachable anonymously until 2026-11-24; the read views stay open because the HTML page is opened by
# a browser that sends no Authorization header, and browser sessions are not implemented yet.
WRITE_GUARD = [Depends(require_principal)]

# 内存存储 (MVP — 生产用 PostgreSQL)
_SCAN_STORE: Dict[str, Dict[str, Any]] = {}

# 支持的文件格式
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


@router.post("/dashboard/scan", dependencies=WRITE_GUARD)
async def scan_file(file: UploadFile = File(...)) -> Dict[str, Any]:
    """上传文件并执行安全扫描."""
    # 验证文件扩展名
    ext = Path(file.filename or "").suffix.lower()
    if ext and ext not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format: {ext}. Supported: {sorted(SUPPORTED_EXTENSIONS)}",
        )

    # 读取文件
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file")

    # 生成扫描 ID
    scan_id = str(uuid.uuid4())[:8]
    file_hash = hashlib.sha256(content).hexdigest()[:16]

    # 执行扫描 (使用 rules_ir 快速扫描)
    start_time = time.time()
    try:
        from src.analyzers_unified.rules_ir.apkdeeplens_asset import scan_manifest_rules

        # 解码并扫描
        text_content = content.decode("utf-8", errors="ignore")
        findings = scan_manifest_rules(text_content)

        # 如果是 ZIP/APK, 尝试扫描内部文件
        if ext in (".apk", ".zip", ".ipa"):
            import io
            import zipfile

            try:
                with zipfile.ZipFile(io.BytesIO(content)) as zf:
                    for name in zf.namelist()[:50]:  # 最多 50 个文件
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

    # 生成执行摘要
    summary = generate_executive_summary(findings, scan_duration=duration)

    # 存储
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
    }

    return {
        "scan_id": scan_id,
        "filename": file.filename,
        "format": ext.lstrip("."),
        "status": "completed",
        "summary": summary.to_dict(),
    }


@router.get("/dashboard/scan/{scan_id}")
async def get_scan_result(scan_id: str) -> Dict[str, Any]:
    """获取扫描结果."""
    if scan_id not in _SCAN_STORE:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    return _SCAN_STORE[scan_id]


@router.get("/dashboard/scans")
async def list_scans() -> Dict[str, Any]:
    """列出所有扫描."""
    scans = [
        {
            "scan_id": s["scan_id"],
            "filename": s["filename"],
            "format": s["format"],
            "risk_level": s["summary"]["risk_level"],
            "findings": s["summary"]["total_findings"],
            "timestamp": s["timestamp"],
        }
        for s in _SCAN_STORE.values()
    ]
    return {"scans": sorted(scans, key=lambda x: x["timestamp"], reverse=True)}


@router.get("/dashboard/scan/{scan_id}/html")
async def get_scan_html(scan_id: str) -> HTMLResponse:
    """获取扫描结果的交互式 HTML 报告."""
    if scan_id not in _SCAN_STORE:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    scan = _SCAN_STORE[scan_id]
    summary = generate_executive_summary(scan["findings"], scan["duration_s"])
    html = generate_interactive_html(
        summary,
        scan["findings"],
        title=f"Sentinel Report — {scan['filename']}",
    )
    return HTMLResponse(content=html)


@router.get("/dashboard/health")
async def dashboard_health() -> Dict[str, Any]:
    """Dashboard 健康检查（含扫描统计）。

    路径从 /health 改为 /dashboard/health：原路径与 src/api/routers/health.py 的
    /api/v1/health 解析到同一个 URL，导致同一路由被注册两次、OpenAPI 报
    duplicate operation id。
    """
    return {
        "status": "healthy",
        "version": "0.8.0",
        "scans_completed": len(_SCAN_STORE),
        "tools_available": 1001,
    }
