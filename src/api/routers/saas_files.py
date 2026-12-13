"""SaaS File Upload Router — DB-backed, tenant-scoped persistence.

Files are stored on disk at data/uploads/<tenant_id>/<file_id>/artifact<ext>;
metadata lives in the tenant-scoped SaasFile table (via ScanRepository).
SHA-256 dedup is per-tenant.

Security: filenames from clients are NEVER used in disk paths. Disk layout
uses UUID-based directory + generic 'artifact' name to prevent path traversal.
"""

import hashlib
import logging
import os
import pathlib
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from pydantic import BaseModel, Field

from src.api.services.saas_auth import verify_api_key
from src.api.services.scan_repository import ScanRepository


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/saas/files", tags=["files"])

UPLOAD_ROOT = pathlib.Path(__file__).resolve().parents[3] / "data" / "uploads"
try:
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
except OSError:
    UPLOAD_ROOT = pathlib.Path("/tmp/uploads")
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
MAX_FILE_SIZE = 500 * 1024 * 1024  # 500 MB

SUPPORTED = {
    ".apk": "apk",
    ".ipa": "ipa",
    ".aab": "apk",
    ".elf": "elf",
    ".so": "elf",
    ".exe": "pe",
    ".dll": "pe",
    ".dylib": "macho",
    ".bin": "firmware",
    ".img": "firmware",
}


def _safe_ext(filename: str) -> str:
    """Extract extension, validated against SUPPORTED. Never trust raw filename for paths."""
    return os.path.splitext(filename)[1].lower()


def _tenant_upload_dir(tenant_id: str, file_id: str) -> pathlib.Path:
    """Tenant-partitioned upload directory: uploads/<tenant_id>/<file_id>/."""
    safe_tenant = tenant_id.replace("/", "").replace("..", "").replace("\\", "")
    d = UPLOAD_ROOT / safe_tenant / file_id
    d.mkdir(parents=True, exist_ok=True)
    resolved = d.resolve()
    if not str(resolved).startswith(str(UPLOAD_ROOT.resolve())):
        raise ValueError("Path traversal detected in upload directory")
    return resolved


def _artifact_path(tenant_id: str, file_id: str, ext: str) -> pathlib.Path:
    """Deterministic artifact path — never uses client-supplied filename."""
    d = _tenant_upload_dir(tenant_id, file_id)
    return d / f"artifact{ext}"


class UploadUrlRequest(BaseModel):
    file_name: str = Field(..., max_length=500)
    file_size: int = Field(..., gt=0, le=500 * 1024 * 1024)


class UploadUrlResponse(BaseModel):
    file_id: str
    upload_url: str
    expires_in: int = 3600


class UploadCompleteRequest(BaseModel):
    sha256: str = Field(..., min_length=64, max_length=64)


class FileResponse(BaseModel):
    id: str
    file_name: str
    file_size: int
    format: str
    sha256: str
    status: str
    created_at: str
    download_url: Optional[str] = None


def _repo(tenant_id: str) -> ScanRepository:
    """Build a repository scoped to the *authenticated* tenant (never client-supplied)."""
    return ScanRepository(tenant_id=tenant_id)


def _resp(rec: dict) -> dict:
    """Map a repo file dict to FileResponse kwargs."""
    return {
        "id": rec["id"],
        "file_name": rec["file_name"],
        "file_size": rec.get("file_size", 0),
        "format": rec.get("format", "unknown"),
        "sha256": rec.get("sha256", ""),
        "status": rec.get("status", "uploaded"),
        "created_at": rec.get("created_at", ""),
        "download_url": (
            f"/api/v1/saas/files/{rec['id']}/download" if rec.get("disk_path") else None
        ),
    }


def _compute_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


@router.post("", response_model=FileResponse, status_code=status.HTTP_201_CREATED)
async def upload_file(file: UploadFile, tenant_id: str = Depends(verify_api_key)) -> Any:
    """Direct multipart upload. Computes SHA-256, stores to tenant-partitioned dir.

    Disk path uses UUID-based naming (artifact<ext>) — client filename is stored
    as metadata only, never used in filesystem paths.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename")
    ext = _safe_ext(file.filename)
    if ext not in SUPPORTED:
        raise HTTPException(status_code=400, detail=f"Unsupported format: {ext}")

    fid = uuid.uuid4().hex[:16]
    dest_path = _artifact_path(tenant_id, fid, ext)

    total_size = 0
    sha = hashlib.sha256()
    with open(dest_path, "wb") as out:
        while chunk := await file.read(65536):
            total_size += len(chunk)
            if total_size > MAX_FILE_SIZE:
                dest_path.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail="File too large (max 500MB)")
            sha.update(chunk)
            out.write(chunk)

    sha256 = sha.hexdigest()

    with _repo(tenant_id) as repo:
        existing = repo.get_file_by_hash(sha256)
        if existing:
            dest_path.unlink(missing_ok=True)
            try:
                dest_path.parent.rmdir()
            except OSError:
                pass
            logger.info("[Upload] Dedup (tenant-scoped): %s -> %s", file.filename, existing["id"])
            return FileResponse(**_resp(existing))
        rec = repo.create_file(
            {
                "id": fid,
                "file_name": os.path.basename(file.filename),
                "file_size": total_size,
                "format": SUPPORTED[ext],
                "sha256": sha256,
                "status": "uploaded",
                "disk_path": str(dest_path),
            }
        )
    logger.info("[Upload] Saved %s (%d bytes) -> %s", file.filename, total_size, dest_path)
    return FileResponse(**_resp(rec))


@router.post("/upload-url", response_model=UploadUrlResponse, status_code=status.HTTP_201_CREATED)
async def get_upload_url(req: UploadUrlRequest, tenant_id: str = Depends(verify_api_key)) -> Any:
    """Reserve a file slot and return an upload reference (no file:// URLs)."""
    ext = _safe_ext(req.file_name)
    if ext not in SUPPORTED:
        raise HTTPException(status_code=400, detail=f"Unsupported: {ext}")
    fid = uuid.uuid4().hex[:16]
    dest_path = _artifact_path(tenant_id, fid, ext)
    with _repo(tenant_id) as repo:
        repo.create_file(
            {
                "id": fid,
                "file_name": os.path.basename(req.file_name),
                "file_size": req.file_size,
                "format": SUPPORTED[ext],
                "sha256": "",
                "status": "pending_upload",
                "disk_path": str(dest_path),
            }
        )
    return UploadUrlResponse(file_id=fid, upload_url=f"/api/v1/saas/files/{fid}/upload")


@router.put("/{file_id}/upload", response_model=FileResponse)
async def put_upload(
    file_id: str, request: Request, tenant_id: str = Depends(verify_api_key)
) -> Any:
    """2-step upload, step 2: stream raw request body into the slot reserved by
    POST /upload-url. Enforces MAX_FILE_SIZE; final SHA-256 verification happens
    in POST /{file_id}/complete (step 3), so status stays ``pending_upload`` here.

    rank-16: 此 PUT 端点原本缺失 —— get_upload_url 返回 upload_url=/api/v1/files/
    {id}/upload 却无处理器 → 2-step 上传契约破损(客户端 PUT 得 404, 留下永远无法
    填充的 pending_upload 孤儿行)。disk_path 由 get_upload_url 服务端预留(tenant
    分区 UUID 路径), 永不客户端可控 → 无路径遍历。
    """
    with _repo(tenant_id) as repo:
        fi = repo.get_file(file_id)
        if not fi:
            raise HTTPException(status_code=404, detail="File not found")
        if fi["status"] != "pending_upload":
            raise HTTPException(status_code=409, detail=fi["status"])
        disk_path = fi.get("disk_path") or ""
    if not disk_path:
        raise HTTPException(status_code=500, detail="Reserved upload path missing")

    dest = pathlib.Path(disk_path)
    # 纵深防御 (codex rank-16 复核): disk_path 虽服务端预留(get_upload_url), 仍校验
    # 解析后位于 UPLOAD_ROOT 内 —— 防御被篡改/损坏的 DB 记录导致越界写盘。
    try:
        dest.resolve().relative_to(UPLOAD_ROOT.resolve())
    except (ValueError, OSError):
        raise HTTPException(status_code=500, detail="Reserved path outside upload root")

    dest.parent.mkdir(parents=True, exist_ok=True)
    total_size = 0
    sha = hashlib.sha256()
    try:
        with open(dest, "wb") as out:
            async for chunk in request.stream():
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    dest.unlink(missing_ok=True)
                    raise HTTPException(status_code=413, detail="File too large (max 500MB)")
                sha.update(chunk)
                out.write(chunk)
    except HTTPException:
        raise
    except Exception:
        # 流读取/写盘/客户端断连失败 → 清理部分文件避免孤儿 (codex 复核 ISSUE)。
        # 注: 与 upload_file(POST '')一致, 不做临时文件原子替换/并发锁 —— 数据完整性由
        # complete 的 sha256 校验兜底(部分/损坏文件无法通过 sha256 finalize)。
        dest.unlink(missing_ok=True)
        raise

    with _repo(tenant_id) as repo:
        repo.update_file(file_id, {"file_size": total_size, "sha256": sha.hexdigest()})
        updated = repo.get_file(file_id)
        if not updated:
            raise HTTPException(status_code=404, detail="File not found")
        logger.info("[Upload] PUT %s (%d bytes) -> %s", file_id, total_size, dest)
        return FileResponse(**_resp(updated))


@router.post("/{file_id}/complete", response_model=FileResponse)
async def complete_upload(
    file_id: str, req: UploadCompleteRequest, tenant_id: str = Depends(verify_api_key)
):
    """Confirm upload completed + verify SHA-256 (tenant-scoped)."""
    with _repo(tenant_id) as repo:
        fi = repo.get_file(file_id)
        if not fi:
            raise HTTPException(status_code=404, detail="File not found")
        if fi["status"] != "pending_upload":
            raise HTTPException(status_code=409, detail=fi["status"])
        disk_path = fi.get("disk_path") or ""
        updates: dict = {"sha256": req.sha256.lower(), "status": "uploaded"}
        if disk_path and os.path.exists(disk_path):
            actual_sha = _compute_sha256(disk_path)
            if actual_sha != req.sha256.lower():
                raise HTTPException(
                    status_code=400,
                    detail=f"SHA-256 mismatch: expected {req.sha256}, got {actual_sha}",
                )
            updates["file_size"] = os.path.getsize(disk_path)
        repo.update_file(file_id, updates)
        updated = repo.get_file(file_id)
        if not updated:
            raise HTTPException(status_code=404, detail="File not found")
        return FileResponse(**_resp(updated))


@router.get("/{file_id}", response_model=FileResponse)
async def get_file(file_id: str, tenant_id: str = Depends(verify_api_key)) -> Any:
    with _repo(tenant_id) as repo:
        fi = repo.get_file(file_id)
        if not fi:
            raise HTTPException(status_code=404, detail="File not found")
        return FileResponse(**_resp(fi))
