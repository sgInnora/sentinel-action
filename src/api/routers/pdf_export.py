"""Authenticated, tenant-scoped PDF export API using real PDF renderers."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from src.analyzers_unified.reporting.pdf_exporter import (
    EnhancedPdfExporter,
    PdfEngineUnavailableError,
    PdfExportError,
    export_html_to_pdf,
    export_json_to_pdf,
)
from src.api.dependencies.rbac import require_permission
from src.api.handlers.models import Permission
from src.api.handlers.models import User as DBUser
from src.api.services.auth import get_current_user


logger = logging.getLogger("pdf_export_api")
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9._-]+$")
_UPLOAD_CHUNK_BYTES = 1024 * 1024

router = APIRouter(
    prefix="/pdf",
    tags=["PDF导出"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
)


class PdfExportConfig(BaseModel):
    """PDF conversion configuration."""

    engine: Optional[str] = Field(None, description="PDF转换引擎 (weasyprint)")
    dpi: Optional[int] = Field(300, ge=72, le=600, description="DPI")
    margin: Optional[str] = Field("1cm", max_length=20, description="页边距")
    toc: Optional[bool] = Field(False, description="添加目录")
    header_html: Optional[str] = Field(None, max_length=100_000)
    footer_html: Optional[str] = Field(None, max_length=100_000)
    language: Optional[str] = Field("zh-CN", max_length=20)
    title: Optional[str] = Field(None, max_length=300)


class HtmlToPdfRequest(BaseModel):
    html_content: str = Field(..., min_length=1, description="HTML内容")
    filename: Optional[str] = Field("report.pdf", max_length=160)
    config: Optional[PdfExportConfig] = None


class JsonToPdfRequest(BaseModel):
    json_data: Dict[str, Any]
    template_name: Optional[str] = Field("default_report.html", max_length=160)
    filename: Optional[str] = Field("report.pdf", max_length=160)
    config: Optional[PdfExportConfig] = None


class PdfExportResult(BaseModel):
    success: bool
    message: str
    filename: Optional[str] = None
    download_url: Optional[str] = None


class AvailableEnginesResponse(BaseModel):
    engines: List[str]


def _positive_env_limit(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise PdfExportError(f"invalid_{name.lower()}") from exc
    if value <= 0:
        raise PdfExportError(f"invalid_{name.lower()}")
    return value


def _pdf_root() -> Path:
    configured = os.getenv("SENTINEL_PDF_REPORT_DIR", "reports/pdf")
    return Path(configured).expanduser().resolve()


def _scope_component(current_user: DBUser) -> str:
    tenant_id = getattr(current_user, "tenant_id", None)
    user_id = getattr(current_user, "id", None)
    if tenant_id is not None:
        component = f"tenant-{tenant_id}"
    elif user_id is not None:
        component = f"user-{user_id}"
    else:
        raise HTTPException(status_code=403, detail="认证作用域缺失")
    if not _SAFE_COMPONENT.fullmatch(component):
        raise HTTPException(status_code=400, detail="非法认证作用域")
    return component


def _scope_dir(current_user: DBUser) -> Path:
    root = _pdf_root()
    scoped = (root / _scope_component(current_user)).resolve()
    if scoped.parent != root:
        raise HTTPException(status_code=400, detail="非法输出路径")
    return scoped


def _safe_pdf_filename(filename: Optional[str]) -> str:
    value = str(filename or "").strip()
    if not value:
        value = f"report_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S_%f')}.pdf"
    if not value.lower().endswith(".pdf"):
        value += ".pdf"
    if (
        Path(value).name != value
        or value.startswith(".")
        or len(value) > 160
        or not _SAFE_COMPONENT.fullmatch(value)
    ):
        raise HTTPException(status_code=400, detail="非法PDF文件名")
    return value


def _output_path(filename: Optional[str], current_user: DBUser) -> Path:
    scoped = _scope_dir(current_user)
    destination = (scoped / _safe_pdf_filename(filename)).resolve()
    if destination.parent != scoped:
        raise HTTPException(status_code=400, detail="非法输出路径")
    if destination.exists():
        raise HTTPException(status_code=409, detail="同名PDF已存在")
    return destination


def _exporter_config(config: Optional[PdfExportConfig]) -> Dict[str, Dict[str, Any]]:
    if config is None:
        return {}
    values = config.model_dump(exclude_none=True)
    engine = str(values.pop("engine", None) or "weasyprint")
    unsupported: List[str] = []
    if values.pop("toc", False):
        unsupported.append("toc")
    if values.pop("header_html", None):
        unsupported.append("header_html")
    if values.pop("footer_html", None):
        unsupported.append("footer_html")
    if values.pop("title", None):
        unsupported.append("title")
    dpi = values.pop("dpi", 300)
    if dpi != 300:
        unsupported.append("dpi")
    language = values.pop("language", "zh-CN")
    if language != "zh-CN":
        unsupported.append("language")
    if unsupported:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "unsupported_pdf_options",
                "options": sorted(unsupported),
            },
        )
    return {engine: values}


def _download_url(filename: str) -> str:
    return f"/api/v1/pdf/download/{quote(filename, safe='')}"


def _template_path(template_name: Optional[str]) -> Optional[str]:
    name = str(template_name or "default_report.html").strip()
    if name == "default_report.html":
        return None
    if Path(name).name != name or not _SAFE_COMPONENT.fullmatch(name):
        raise HTTPException(status_code=400, detail="非法模板名")
    root = (Path(__file__).resolve().parent.parent / "export" / "templates").resolve()
    candidate = (root / name).resolve()
    if candidate.parent != root or not candidate.is_file():
        raise HTTPException(status_code=404, detail="模板不存在")
    return str(candidate)


def _result(path: str) -> PdfExportResult:
    filename = Path(path).name
    return PdfExportResult(
        success=True,
        message="PDF生成成功",
        filename=filename,
        download_url=_download_url(filename),
    )


def _raise_export_http(exc: Exception) -> None:
    if isinstance(exc, PdfEngineUnavailableError):
        logger.warning("PDF engine unavailable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail={"code": "pdf_engine_unavailable", "message": str(exc)},
        ) from exc
    if isinstance(exc, PdfExportError):
        logger.warning("PDF export rejected: %s", exc)
        raise HTTPException(
            status_code=422,
            detail={"code": "pdf_export_failed", "message": str(exc)},
        ) from exc
    raise exc


@router.get("/engines", response_model=AvailableEnginesResponse)
async def get_available_engines() -> Any:
    """List only engines that are importable in the running API process."""
    return AvailableEnginesResponse(engines=EnhancedPdfExporter.get_available_engines())


@router.post("/convert/html", response_model=PdfExportResult)
async def convert_html_to_pdf(
    request: HtmlToPdfRequest,
    current_user: DBUser = Depends(get_current_user),
):
    """Convert bounded HTML content to a real, scoped PDF."""
    body_size = len(request.html_content.encode("utf-8"))
    limit = _positive_env_limit("SENTINEL_MAX_PDF_BODY_BYTES", 5 * 1024 * 1024)
    if body_size > limit:
        raise HTTPException(status_code=413, detail="HTML内容超过大小限制")
    destination = _output_path(request.filename, current_user)
    exporter = EnhancedPdfExporter(_exporter_config(request.config))
    try:
        path = await asyncio.to_thread(
            exporter.export_html_content_to_pdf,
            request.html_content,
            str(destination),
            base_url=str(destination.parent),
        )
        return _result(path)
    except HTTPException:
        raise
    except Exception as exc:
        _raise_export_http(exc)
        raise AssertionError("unreachable")


@router.post("/convert/json", response_model=PdfExportResult)
async def convert_json_to_pdf(
    request: JsonToPdfRequest,
    current_user: DBUser = Depends(get_current_user),
):
    """Convert bounded JSON to a real, scoped PDF."""
    encoded = json.dumps(request.json_data, ensure_ascii=False, default=str).encode("utf-8")
    limit = _positive_env_limit("SENTINEL_MAX_PDF_BODY_BYTES", 5 * 1024 * 1024)
    if len(encoded) > limit:
        raise HTTPException(status_code=413, detail="JSON内容超过大小限制")
    destination = _output_path(request.filename, current_user)
    template_path = _template_path(request.template_name)
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
        source_path = handle.name
        handle.write(encoded)
    try:
        path = await asyncio.to_thread(
            export_json_to_pdf,
            source_path,
            template_path,
            str(destination),
            _exporter_config(request.config),
        )
        return _result(path)
    except HTTPException:
        raise
    except Exception as exc:
        _raise_export_http(exc)
        raise AssertionError("unreachable")
    finally:
        Path(source_path).unlink(missing_ok=True)


@router.post("/convert/file", response_model=PdfExportResult)
async def convert_file_to_pdf(
    file: UploadFile = File(...),
    engine: Optional[str] = Form(None),
    dpi: int = Form(300),
    margin: str = Form("1cm"),
    toc: bool = Form(False),
    language: str = Form("zh-CN"),
    filename: Optional[str] = Form(None),
    current_user: DBUser = Depends(get_current_user),
):
    """Stream an HTML/JSON upload into the scoped PDF renderer."""
    original_name = str(file.filename or "")
    extension = Path(original_name).suffix.lower()
    if extension not in {".html", ".htm", ".json"}:
        raise HTTPException(status_code=400, detail=f"不支持的文件类型: {extension}")
    limit = _positive_env_limit("SENTINEL_MAX_PDF_UPLOAD_BYTES", 10 * 1024 * 1024)
    source_path: Optional[str] = None
    try:
        total = 0
        with tempfile.NamedTemporaryFile(suffix=extension, delete=False) as handle:
            source_path = handle.name
            while chunk := await file.read(_UPLOAD_CHUNK_BYTES):
                total += len(chunk)
                if total > limit:
                    raise HTTPException(status_code=413, detail="上传文件超过大小限制")
                handle.write(chunk)
        config = PdfExportConfig(
            engine=engine,
            dpi=dpi,
            margin=margin,
            toc=toc,
            language=language,
        )
        destination = _output_path(filename, current_user)
        if extension in {".html", ".htm"}:
            path = await asyncio.to_thread(
                export_html_to_pdf,
                source_path,
                str(destination),
                _exporter_config(config),
            )
        else:
            path = await asyncio.to_thread(
                export_json_to_pdf,
                source_path,
                None,
                str(destination),
                _exporter_config(config),
            )
        return _result(path)
    except HTTPException:
        raise
    except Exception as exc:
        _raise_export_http(exc)
        raise AssertionError("unreachable")
    finally:
        if source_path:
            Path(source_path).unlink(missing_ok=True)


@router.get("/download/{filename}")
async def download_pdf(
    filename: str,
    current_user: DBUser = Depends(get_current_user),
):
    """Download only a genuine PDF from the caller's tenant/user partition."""
    safe_name = _safe_pdf_filename(filename)
    scoped = _scope_dir(current_user)
    path = (scoped / safe_name).resolve()
    if path.parent != scoped or not path.is_file():
        raise HTTPException(status_code=404, detail="文件不存在")
    with path.open("rb") as handle:
        if handle.read(5) != b"%PDF-":
            logger.error("拒绝下载非PDF内容: %s", path)
            raise HTTPException(status_code=422, detail="文件不是有效PDF")
    return FileResponse(path, media_type="application/pdf", filename=safe_name)
