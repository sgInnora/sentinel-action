import os
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse

from src.api.dependencies.rbac import require_permission
from src.api.handlers.models import Permission
from src.api.handlers.models import User as DBUser
from src.api.services.analysis_service import (
    AnalysisBackendUnavailableError,
    AnalysisService,
    _scope_key,
)
from src.api.services.auth import get_current_user


router = APIRouter(
    tags=["apk-analysis"],
    dependencies=[Depends(require_permission(Permission.RUN_ANALYSIS))],
)


@router.post("/analyze", summary="APK安全分析", response_description="APK分析任务ID和初始状态")
async def analyze_apk(
    file: UploadFile = File(...),
    background_tasks: BackgroundTasks = None,
    current_user: DBUser = Depends(get_current_user),
):
    """Analyze an APK file"""
    # Verify file extension
    original_name = Path(file.filename or "").name
    if not original_name.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="File must be an .apk file")

    # Opaque ID: avoids filename traversal/unicode issues and cross-upload collisions.
    apk_id = f"{uuid.uuid4().hex}.apk"
    user_id = getattr(current_user, "id", None)
    tenant_id = getattr(current_user, "tenant_id", None)
    scope = _scope_key(user_id=user_id, tenant_id=tenant_id)

    # Tenant/user-partitioned uploads; stream with an explicit upper bound.
    uploads_root = (
        Path(
            os.getenv(
                "SENTINEL_APK_UPLOAD_DIR",
                str(Path(__file__).resolve().parent / "../../data/uploads"),
            )
        )
        .expanduser()
        .resolve()
    )
    uploads_dir = (uploads_root / scope).resolve()
    if uploads_dir.parent != uploads_root:
        raise HTTPException(status_code=400, detail="Invalid upload scope")
    uploads_dir.mkdir(parents=True, exist_ok=True)

    file_path = uploads_dir / apk_id
    max_bytes = int(os.getenv("SENTINEL_MAX_APK_UPLOAD_BYTES", str(1024**3)))
    written = 0
    try:
        with file_path.open("wb") as target:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise HTTPException(status_code=413, detail="APK exceeds upload size limit")
                target.write(chunk)
        if written == 0 or not zipfile.is_zipfile(file_path):
            raise HTTPException(status_code=400, detail="Invalid APK/ZIP payload")
    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    # If background_tasks is provided, analyze in the background
    if background_tasks:
        background_tasks.add_task(
            AnalysisService.perform_apk_analysis,
            str(file_path),
            apk_id=apk_id,
            user_id=user_id,
            tenant_id=tenant_id,
        )
        return {
            "status": "processing",
            "backend_status": "real",
            "message": "APK analysis started",
            "apk_id": apk_id,
            "original_filename": original_name,
        }

    # Otherwise, analyze synchronously
    try:
        result = await AnalysisService.perform_apk_analysis(
            str(file_path),
            apk_id=apk_id,
            user_id=user_id,
            tenant_id=tenant_id,
        )
        return result
    except AnalysisBackendUnavailableError as e:
        raise HTTPException(status_code=503, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {e!s}") from e


@router.get("/results/{apk_id}", summary="APK分析结果", response_description="APK安全分析完整结果")
async def get_analysis_results(
    apk_id: str,
    current_user: DBUser = Depends(get_current_user),
):
    """Get analysis results for a specific APK"""
    result = await AnalysisService.get_analysis_result(
        apk_id,
        user_id=getattr(current_user, "id", None),
        tenant_id=getattr(current_user, "tenant_id", None),
    )
    if not result:
        raise HTTPException(status_code=404, detail="Analysis result not found")
    return result


@router.get("/results", summary="所有APK分析结果", response_description="APK分析结果列表")
async def get_all_analysis_results(
    current_user: DBUser = Depends(get_current_user),
):
    """Get all analysis results"""
    results = await AnalysisService.get_all_analysis_results(
        user_id=getattr(current_user, "id", None),
        tenant_id=getattr(current_user, "tenant_id", None),
    )
    return {"results": results}
