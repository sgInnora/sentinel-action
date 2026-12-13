import os
import sys

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../")))
import json
import logging
import os
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from src.api import schemas, services
from src.api.dependencies.rbac import require_permission
from src.api.handlers import (
    models,  # ORM 模型 (原 `from src.api import models` 指向 Pydantic 包, 缺 File/Analysis/TrackedApp 等 ORM 类致端点 AttributeError)
)
from src.api.handlers.database import get_db
from src.api.handlers.models import Permission
from src.api.services.config import analysis_config
from src.api.services.websocket import manager


router = APIRouter(
    prefix="/apk-tracker",
    tags=["apk-tracker"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.RUN_ANALYSIS))],
)

logger = logging.getLogger(__name__)

# APK下载目录
APK_DIR = os.getenv("APK_DIR", "apks")
try:
    os.makedirs(APK_DIR, exist_ok=True)
except OSError:
    APK_DIR = "/tmp/apks"
    os.makedirs(APK_DIR, exist_ok=True)

# 下载源配置
DOWNLOAD_SOURCES = ["apkpure", "apkmirror", "aptoide", "emulator"]

# 后端服务配置
BACKEND_API_URL = os.getenv("BACKEND_API_URL", "http://localhost:8080")


@router.get("/sources")
async def list_sources() -> Any:
    """获取可用的APK下载源列表"""
    return {
        "sources": [
            {
                "id": "apkpure",
                "name": "APKPure",
                "description": "从APKPure网站下载APK",
                "enabled": True,
            },
            {
                "id": "apkmirror",
                "name": "APKMirror",
                "description": "从APKMirror网站下载APK",
                "enabled": False,
            },
            {
                "id": "aptoide",
                "name": "Aptoide",
                "description": "从Aptoide应用商店下载APK",
                "enabled": False,
            },
            {
                "id": "emulator",
                "name": "Android模拟器",
                "description": "使用Android模拟器下载APK",
                "enabled": True,
            },
        ]
    }


@router.get("/search")
async def search_apk(
    query: str = Query(..., description="搜索关键词，可以是应用名称或包名"),
    source: str = Query("apkpure", description="搜索的APK来源"),
    limit: int = Query(10, description="返回结果数量限制"),
):
    """
    搜索指定关键词的APK

    - query: 搜索关键词，例如"WhatsApp"或"com.whatsapp"
    - source: 搜索的来源，例如"apkpure"
    - limit: 限制返回结果数量
    """
    if source not in DOWNLOAD_SOURCES:
        raise HTTPException(status_code=400, detail=f"不支持的下载源: {source}")

    try:
        # 调用后端服务的搜索API
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{BACKEND_API_URL}/api/apk/search",
                params={"query": query, "source": source, "limit": limit},
                timeout=30.0,
            )

            if response.status_code == 200:
                return response.json()
            raise HTTPException(
                status_code=response.status_code, detail=f"搜索失败: {response.text}"
            )

    except httpx.RequestError as e:
        logger.error(f"搜索APK时发生错误: {e!s}")
        raise HTTPException(status_code=500, detail=f"搜索请求失败: {e!s}")


@router.post("/download")
async def download_apk(
    background_tasks: BackgroundTasks,
    package_name: str = Body(..., description="APK包名"),
    source: str = Body("apkpure", description="下载源"),
    version: Optional[str] = Body(None, description="特定版本，如不指定则下载最新版本"),
    db: Session = Depends(get_db),
):
    """
    请求下载指定的APK

    - package_name: APK包名，例如"com.whatsapp"
    - source: 下载源，目前支持"apkpure"
    - version: 可选，指定版本号，如不指定则下载最新版本
    """
    if source not in DOWNLOAD_SOURCES:
        raise HTTPException(status_code=400, detail=f"不支持的下载源: {source}")

    if source == "emulator":
        raise HTTPException(status_code=400, detail="请使用/emulator-download接口从模拟器下载")

    try:
        # 创建下载任务记录
        task_id = str(uuid.uuid4())
        download_task = models.DownloadTask(
            task_id=task_id,
            package_name=package_name,
            source=source,
            version=version,
            status="pending",
            created_at=datetime.now(),
        )
        db.add(download_task)
        db.commit()

        # 启动后台下载任务
        background_tasks.add_task(
            process_download_task,
            task_id=task_id,
            package_name=package_name,
            source=source,
            version=version,
            db=db,
        )

        return {
            "task_id": task_id,
            "package_name": package_name,
            "source": source,
            "version": version,
            "status": "pending",
            "message": "下载任务已创建，请使用任务ID查询状态",
        }

    except Exception as e:
        logger.error(f"创建下载任务失败: {e!s}")
        db.rollback()
        raise HTTPException(status_code=500, detail=f"创建下载任务失败: {e!s}")


@router.get("/download/{task_id}")
async def get_download_status(task_id: str, db: Session = Depends(get_db)) -> Any:
    """
    获取APK下载任务状态

    - task_id: 下载任务ID
    """
    task = db.query(models.DownloadTask).filter(models.DownloadTask.task_id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail=f"找不到下载任务: {task_id}")

    result = {
        "task_id": task.task_id,
        "package_name": task.package_name,
        "source": task.source,
        "version": task.version,
        "status": task.status,
        "created_at": task.created_at,
        "completed_at": task.completed_at,
    }

    # 如果任务完成，添加文件信息
    if task.status == "completed" and task.file_id:
        file = db.query(models.File).filter(models.File.id == task.file_id).first()
        if file:
            result["file"] = {
                "id": file.id,
                "filename": file.filename,
                "file_type": file.file_type,
                "file_size": file.file_size,
                "upload_time": file.upload_time,
            }

    # 如果任务失败，添加错误信息
    if task.status == "failed" and task.error_message:
        result["error"] = task.error_message

    return result


@router.post("/emulator-download")
async def emulator_download(
    background_tasks: BackgroundTasks,
    package_name: str = Body(..., description="要从模拟器下载的APK包名"),
    emulator_id: Optional[str] = Body(None, description="指定模拟器ID，如不指定则使用默认模拟器"),
    db: Session = Depends(get_db),
):
    """
    从Android模拟器下载APK

    - package_name: 要下载的APK包名，例如"com.whatsapp"
    - emulator_id: 可选，指定模拟器ID，如不指定则使用默认模拟器
    """
    try:
        # 创建模拟器下载任务
        task_id = str(uuid.uuid4())
        download_task = models.DownloadTask(
            task_id=task_id,
            package_name=package_name,
            source="emulator",
            emulator_id=emulator_id,
            status="pending",
            created_at=datetime.now(),
        )
        db.add(download_task)
        db.commit()

        # 启动后台模拟器下载任务
        background_tasks.add_task(
            process_emulator_download,
            task_id=task_id,
            package_name=package_name,
            emulator_id=emulator_id,
            db=db,
        )

        return {
            "task_id": task_id,
            "package_name": package_name,
            "source": "emulator",
            "emulator_id": emulator_id or "default",
            "status": "pending",
            "message": "模拟器下载任务已创建，请使用任务ID查询状态",
        }

    except Exception as e:
        logger.error(f"创建模拟器下载任务失败: {e!s}")
        db.rollback()
        raise HTTPException(status_code=500, detail=f"创建模拟器下载任务失败: {e!s}")


@router.get("/track")
async def list_tracked_apps(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)) -> Any:
    """
    获取当前正在追踪的APK列表

    返回所有被追踪的应用及其版本历史
    """
    tracked_apps = db.query(models.TrackedApp).offset(skip).limit(limit).all()
    result = []

    for app in tracked_apps:
        # 获取最新版本
        latest_version = (
            db.query(models.AppVersion)
            .filter(models.AppVersion.app_id == app.id)
            .order_by(models.AppVersion.version_code.desc())
            .first()
        )

        # 获取版本数量
        version_count = (
            db.query(models.AppVersion).filter(models.AppVersion.app_id == app.id).count()
        )

        app_info = {
            "id": app.id,
            "package_name": app.package_name,
            "app_name": app.app_name,
            "tracking_enabled": app.tracking_enabled,
            "tracking_frequency": app.tracking_frequency,
            "last_check": app.last_check,
            "latest_version": (
                {
                    "version_name": latest_version.version_name if latest_version else None,
                    "version_code": latest_version.version_code if latest_version else None,
                    "release_date": latest_version.release_date if latest_version else None,
                }
                if latest_version
                else None
            ),
            "version_count": version_count,
            "created_at": app.created_at,
        }

        result.append(app_info)

    return result


@router.post("/track")
async def track_app(
    package_name: str = Body(..., description="要追踪的APK包名"),
    app_name: Optional[str] = Body(None, description="应用名称，不提供将自动获取"),
    tracking_frequency: str = Body("daily", description="追踪频率: hourly, daily, weekly"),
    db: Session = Depends(get_db),
):
    """
    开始追踪指定的APK

    - package_name: 要追踪的APK包名，例如"com.whatsapp"
    - app_name: 可选，应用名称，如不提供将自动获取
    - tracking_frequency: 追踪频率，可选值: hourly, daily, weekly，默认为daily
    """
    # 检查是否已经在追踪
    existing = (
        db.query(models.TrackedApp).filter(models.TrackedApp.package_name == package_name).first()
    )
    if existing:
        if existing.tracking_enabled:
            return {
                "id": existing.id,
                "package_name": existing.package_name,
                "message": "该应用已在追踪中",
            }
        # 重新启用追踪
        existing.tracking_enabled = True
        existing.tracking_frequency = tracking_frequency
        existing.last_check = None
        db.commit()

        return {
            "id": existing.id,
            "package_name": existing.package_name,
            "message": "已重新启用追踪",
        }

    # 如果没有提供应用名称，尝试获取
    if not app_name:
        try:
            # 通过API获取应用信息
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{BACKEND_API_URL}/api/apk/info",
                    params={"package_name": package_name},
                    timeout=10.0,
                )

                if response.status_code == 200:
                    app_data = response.json()
                    app_name = app_data.get("app_name", package_name)
                else:
                    app_name = package_name
        except Exception:
            # 如果获取失败，使用包名作为应用名
            app_name = package_name

    # 创建新的追踪记录
    new_app = models.TrackedApp(
        package_name=package_name,
        app_name=app_name,
        tracking_enabled=True,
        tracking_frequency=tracking_frequency,
        created_at=datetime.now(),
    )

    db.add(new_app)
    db.commit()
    db.refresh(new_app)

    return {
        "id": new_app.id,
        "package_name": new_app.package_name,
        "app_name": new_app.app_name,
        "tracking_frequency": new_app.tracking_frequency,
        "message": "已开始追踪该应用",
    }


@router.delete("/track/{app_id}")
async def stop_tracking(app_id: int, db: Session = Depends(get_db)) -> Any:
    """
    停止追踪指定的APK

    - app_id: 追踪记录ID
    """
    app = db.query(models.TrackedApp).filter(models.TrackedApp.id == app_id).first()
    if not app:
        raise HTTPException(status_code=404, detail=f"找不到追踪记录: {app_id}")

    app.tracking_enabled = False
    db.commit()

    return {"id": app.id, "package_name": app.package_name, "message": "已停止追踪该应用"}


@router.get("/versions/{package_name}")
async def get_app_versions(
    package_name: str,
    limit: int = Query(10, description="返回版本数量"),
    db: Session = Depends(get_db),
):
    """
    获取指定应用的版本历史

    - package_name: 应用包名
    - limit: 限制返回的版本数量
    """
    app = db.query(models.TrackedApp).filter(models.TrackedApp.package_name == package_name).first()
    if not app:
        raise HTTPException(status_code=404, detail=f"找不到追踪记录: {package_name}")

    versions = (
        db.query(models.AppVersion)
        .filter(models.AppVersion.app_id == app.id)
        .order_by(models.AppVersion.version_code.desc())
        .limit(limit)
        .all()
    )

    result = []
    for v in versions:
        version_info = {
            "id": v.id,
            "version_name": v.version_name,
            "version_code": v.version_code,
            "release_date": v.release_date,
            "download_url": v.download_url,
            "file_size": v.file_size,
            "has_local_file": v.file_id is not None,
        }

        # 如果有本地文件，添加文件信息
        if v.file_id:
            file = db.query(models.File).filter(models.File.id == v.file_id).first()
            if file:
                version_info["file"] = {
                    "id": file.id,
                    "filename": file.filename,
                    "file_type": file.file_type,
                    "file_size": file.file_size,
                }

        result.append(version_info)

    return {
        "package_name": package_name,
        "app_name": app.app_name,
        "versions": result,
        "total_versions": db.query(models.AppVersion)
        .filter(models.AppVersion.app_id == app.id)
        .count(),
    }


@router.post("/check-updates")
async def check_app_updates(
    background_tasks: BackgroundTasks,
    package_names: List[str] = Body(..., description="要检查更新的应用包名列表"),
    db: Session = Depends(get_db),
):
    """
    手动触发对指定应用的版本更新检查

    - package_names: 要检查的应用包名列表
    """
    task_ids = []

    for package_name in package_names:
        app = (
            db.query(models.TrackedApp)
            .filter(models.TrackedApp.package_name == package_name)
            .first()
        )
        if not app:
            continue

        # 创建更新检查任务
        task_id = str(uuid.uuid4())
        update_task = models.UpdateCheckTask(
            task_id=task_id, app_id=app.id, status="pending", created_at=datetime.now()
        )
        db.add(update_task)

        # 启动后台更新检查任务
        background_tasks.add_task(check_app_version_updates, task_id=task_id, app_id=app.id, db=db)

        task_ids.append(task_id)

    db.commit()

    return {"message": f"已开始检查 {len(task_ids)} 个应用的版本更新", "task_ids": task_ids}


def _analyze_version_bg(file_id: int, analysis_id: int) -> None:
    """H10-Bug2: apk_tracker analyze background — Analysis 已由端点创建, 直接 dispatch
    process_analysis_task (bypass start_analysis_task 避免重复 Analysis + signature error)。"""
    from src.api.services.analysis_management import _dispatch_analysis

    try:
        _dispatch_analysis(file_id=file_id, analysis_id=analysis_id)
    except Exception:
        logger.exception(
            "apk_tracker bg analysis failed: file_id=%s analysis_id=%s", file_id, analysis_id
        )


@router.post("/analyze/{version_id}")
async def analyze_app_version(
    version_id: int,
    background_tasks: BackgroundTasks,
    config: Optional[schemas.AnalysisConfig] = None,
    db: Session = Depends(get_db),
):
    """
    对指定的应用版本进行分析

    - version_id: 版本ID
    - config: 可选，分析配置参数
    """
    version = db.query(models.AppVersion).filter(models.AppVersion.id == version_id).first()
    if not version:
        raise HTTPException(status_code=404, detail=f"找不到版本记录: {version_id}")

    if not version.file_id:
        raise HTTPException(status_code=400, detail="该版本没有关联的本地文件，请先下载")

    # 获取文件信息
    file = db.query(models.File).filter(models.File.id == version.file_id).first()
    if not file:
        raise HTTPException(status_code=404, detail="找不到关联的文件")

    # 创建分析任务
    analysis = models.Analysis(
        file_id=file.id,
        status=schemas.AnalysisStatus.PENDING,
        start_time=datetime.now(),
        progress=0,
        config_json=(
            json.dumps(config.model_dump()) if config else "{}"
        ),  # 修: Analysis ORM 列名是 config_json 非 config
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # 触发后台分析任务 (H10-Bug2: Analysis 已创建, 独立 dispatch 避免重复 Analysis + signature error)
    background_tasks.add_task(_analyze_version_bg, file_id=file.id, analysis_id=analysis.id)

    return {
        "analysis_id": analysis.id,
        "file_id": file.id,
        "version_id": version.id,
        "status": analysis.status,
        "message": "分析任务已创建",
    }


@router.post("/track-version-changes")
async def compare_app_versions(
    background_tasks: BackgroundTasks,
    package_name: str = Body(..., description="应用包名"),
    version1: str = Body(..., description="比较的第一个版本号"),
    version2: str = Body(..., description="比较的第二个版本号"),
    comparison_type: str = Body(
        "all", description="比较类型: all, binary, functions, strings, vulnerabilities"
    ),
    db: Session = Depends(get_db),
):
    """
    比较应用的两个版本之间的变化

    - package_name: 应用包名
    - version1: 比较的第一个版本号(通常是旧版本)
    - version2: 比较的第二个版本号(通常是新版本)
    - comparison_type: 比较类型
    """
    # 获取应用信息
    app = db.query(models.TrackedApp).filter(models.TrackedApp.package_name == package_name).first()
    if not app:
        raise HTTPException(status_code=404, detail=f"找不到追踪记录: {package_name}")

    # 获取版本信息
    v1 = (
        db.query(models.AppVersion)
        .filter(models.AppVersion.app_id == app.id, models.AppVersion.version_name == version1)
        .first()
    )

    v2 = (
        db.query(models.AppVersion)
        .filter(models.AppVersion.app_id == app.id, models.AppVersion.version_name == version2)
        .first()
    )

    if not v1:
        raise HTTPException(status_code=404, detail=f"找不到版本: {version1}")

    if not v2:
        raise HTTPException(status_code=404, detail=f"找不到版本: {version2}")

    # 检查两个版本是否都有关联的文件
    if not v1.file_id:
        raise HTTPException(status_code=400, detail=f"版本 {version1} 没有关联的本地文件，请先下载")

    if not v2.file_id:
        raise HTTPException(status_code=400, detail=f"版本 {version2} 没有关联的本地文件，请先下载")

    # 获取文件信息
    file1 = db.query(models.File).filter(models.File.id == v1.file_id).first()
    file2 = db.query(models.File).filter(models.File.id == v2.file_id).first()

    if not file1 or not file2:
        raise HTTPException(status_code=404, detail="找不到关联的文件")

    # 检查两个文件是否都有完成的分析
    analysis1 = (
        db.query(models.Analysis)
        .filter(models.Analysis.file_id == file1.id, models.Analysis.status == "completed")
        .first()
    )

    analysis2 = (
        db.query(models.Analysis)
        .filter(models.Analysis.file_id == file2.id, models.Analysis.status == "completed")
        .first()
    )

    if not analysis1:
        raise HTTPException(status_code=400, detail=f"版本 {version1} 没有完成的分析，请先分析")

    if not analysis2:
        raise HTTPException(status_code=400, detail=f"版本 {version2} 没有完成的分析，请先分析")

    # 创建比较任务
    task_id = str(uuid.uuid4())
    comparison_task = models.VersionComparisonTask(
        task_id=task_id,
        app_id=app.id,
        version1_id=v1.id,
        version2_id=v2.id,
        file1_id=file1.id,
        file2_id=file2.id,
        analysis1_id=analysis1.id,
        analysis2_id=analysis2.id,
        comparison_type=comparison_type,
        status="pending",
        created_at=datetime.now(),
    )

    db.add(comparison_task)
    db.commit()

    # 调用比较接口
    background_tasks.add_task(
        perform_version_comparison,
        task_id=task_id,
        file1_id=file1.id,
        file2_id=file2.id,
        comparison_type=comparison_type,
        db=db,
    )

    return {
        "task_id": task_id,
        "package_name": package_name,
        "version1": version1,
        "version2": version2,
        "comparison_type": comparison_type,
        "status": "pending",
        "message": "版本比较任务已创建，请使用任务ID查询状态",
    }


@router.get("/comparison/{task_id}")
async def get_comparison_status(task_id: str, db: Session = Depends(get_db)) -> Any:
    """
    获取版本比较任务的状态

    - task_id: 比较任务ID
    """
    task = (
        db.query(models.VersionComparisonTask)
        .filter(models.VersionComparisonTask.task_id == task_id)
        .first()
    )
    if not task:
        raise HTTPException(status_code=404, detail=f"找不到比较任务: {task_id}")

    result = {
        "task_id": task.task_id,
        "app_id": task.app_id,
        "version1_id": task.version1_id,
        "version2_id": task.version2_id,
        "comparison_type": task.comparison_type,
        "status": task.status,
        "created_at": task.created_at,
        "completed_at": task.completed_at,
    }

    # 如果任务完成，添加结果信息
    if task.status == "completed" and task.result_path:
        try:
            with open(task.result_path, encoding="utf-8") as f:
                comparison_data = json.load(f)
                result["summary"] = comparison_data.get("summary", {})
        except Exception:
            logger.error(f"读取比较结果失败: {task.result_path}")

    # 如果任务失败，添加错误信息
    if task.status == "failed" and task.error_message:
        result["error"] = task.error_message

    return result


# 辅助函数


async def process_download_task(
    task_id: Any, package_name: Any, source: Any, version: Any, db: Any
) -> None:
    """处理APK下载任务"""
    # 获取任务实例
    db_task = db.query(models.DownloadTask).filter(models.DownloadTask.task_id == task_id).first()
    if not db_task:
        logger.error(f"找不到下载任务: {task_id}")
        return

    try:
        # 标记任务为处理中
        db_task.status = "processing"
        db.commit()

        # 调用后端API下载APK
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{BACKEND_API_URL}/api/apk/download",
                json={"package_name": package_name, "source": source, "version": version},
                timeout=60.0 * 30,  # 30分钟超时
            )

            if response.status_code != 200:
                raise Exception(f"下载失败: {response.text}")

            apk_data = response.json()

            # 检查APK是否已下载
            if not apk_data.get("local_path"):
                raise Exception("下载失败: 未返回本地文件路径")

            # 将APK文件导入系统
            local_path = apk_data["local_path"]
            filename = os.path.basename(local_path)

            # 计算文件大小
            file_size = os.path.getsize(local_path)

            # 创建文件记录
            db_file = services.create_file(
                db=db,
                filename=filename,
                saved_path=local_path,
                file_type="apk",
                file_size=file_size,
            )

            # 检查这个应用是否在追踪中
            app = (
                db.query(models.TrackedApp)
                .filter(models.TrackedApp.package_name == package_name)
                .first()
            )

            # 如果应用正在被追踪，记录版本信息
            if app:
                # 检查版本是否已存在
                existing_version = (
                    db.query(models.AppVersion)
                    .filter(
                        models.AppVersion.app_id == app.id,
                        models.AppVersion.version_name == apk_data.get("version_name"),
                    )
                    .first()
                )

                if not existing_version:
                    # 创建新版本记录
                    app_version = models.AppVersion(
                        app_id=app.id,
                        version_name=apk_data.get("version_name"),
                        version_code=apk_data.get("version_code"),
                        release_date=datetime.now(),
                        download_url=apk_data.get("download_url"),
                        file_size=file_size,
                        file_id=db_file.id,
                    )
                    db.add(app_version)
                else:
                    # 更新现有版本记录
                    existing_version.file_id = db_file.id
                    existing_version.file_size = file_size

            # 更新任务状态
            db_task.status = "completed"
            db_task.file_id = db_file.id
            db_task.completed_at = datetime.now()
            db.commit()

            # 可选：触发后台分析任务
            # background_tasks.add_task(
            #     services.start_analysis_task,
            #     db=db,
            #     file_id=db_file.id
            # )

    except Exception as e:
        logger.error(f"处理下载任务失败: {e!s}")

        # 标记任务为失败
        db_task.status = "failed"
        db_task.error_message = str(e)
        db_task.completed_at = datetime.now()
        db.commit()


async def process_emulator_download(
    task_id: Any, package_name: Any, emulator_id: Any, db: Any
) -> None:
    """处理从模拟器下载APK的任务"""
    # 获取任务实例
    db_task = db.query(models.DownloadTask).filter(models.DownloadTask.task_id == task_id).first()
    if not db_task:
        logger.error(f"找不到下载任务: {task_id}")
        return

    try:
        # 标记任务为处理中
        db_task.status = "processing"
        db.commit()

        # 调用后端API从模拟器下载APK
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{BACKEND_API_URL}/api/apk/emulator-download",
                json={"package_name": package_name, "emulator_id": emulator_id},
                timeout=60.0 * 10,  # 10分钟超时
            )

            if response.status_code != 200:
                raise Exception(f"从模拟器下载失败: {response.text}")

            apk_data = response.json()

            # 检查APK是否已下载
            if not apk_data.get("local_path"):
                raise Exception("下载失败: 未返回本地文件路径")

            # 将APK文件导入系统
            local_path = apk_data["local_path"]
            filename = os.path.basename(local_path)

            # 计算文件大小
            file_size = os.path.getsize(local_path)

            # 创建文件记录
            db_file = services.create_file(
                db=db,
                filename=filename,
                saved_path=local_path,
                file_type="apk",
                file_size=file_size,
            )

            # 检查这个应用是否在追踪中
            app = (
                db.query(models.TrackedApp)
                .filter(models.TrackedApp.package_name == package_name)
                .first()
            )

            # 如果应用正在被追踪，记录版本信息
            if app:
                # 检查版本是否已存在
                existing_version = (
                    db.query(models.AppVersion)
                    .filter(
                        models.AppVersion.app_id == app.id,
                        models.AppVersion.version_name == apk_data.get("version_name"),
                    )
                    .first()
                )

                if not existing_version:
                    # 创建新版本记录
                    app_version = models.AppVersion(
                        app_id=app.id,
                        version_name=apk_data.get("version_name"),
                        version_code=apk_data.get("version_code"),
                        release_date=datetime.now(),
                        download_url="emulator",
                        file_size=file_size,
                        file_id=db_file.id,
                    )
                    db.add(app_version)
                else:
                    # 更新现有版本记录
                    existing_version.file_id = db_file.id
                    existing_version.file_size = file_size

            # 更新任务状态
            db_task.status = "completed"
            db_task.file_id = db_file.id
            db_task.completed_at = datetime.now()
            db.commit()

    except Exception as e:
        logger.error(f"处理模拟器下载任务失败: {e!s}")

        # 标记任务为失败
        db_task.status = "failed"
        db_task.error_message = str(e)
        db_task.completed_at = datetime.now()
        db.commit()


async def check_app_version_updates(task_id: Any, app_id: Any, db: Any) -> None:
    """检查应用的版本更新"""
    # 获取任务实例
    db_task = (
        db.query(models.UpdateCheckTask).filter(models.UpdateCheckTask.task_id == task_id).first()
    )
    if not db_task:
        logger.error(f"找不到更新检查任务: {task_id}")
        return

    try:
        # 标记任务为处理中
        db_task.status = "processing"
        db.commit()

        # 获取应用信息
        app = db.query(models.TrackedApp).filter(models.TrackedApp.id == app_id).first()
        if not app:
            raise Exception(f"找不到应用: {app_id}")

        # 调用后端API检查最新版本
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{BACKEND_API_URL}/api/apk/check-latest",
                params={"package_name": app.package_name},
                timeout=30.0,
            )

            if response.status_code != 200:
                raise Exception(f"检查版本失败: {response.text}")

            version_data = response.json()

            # 提取版本信息
            version_name = version_data.get("version_name")
            version_code = version_data.get("version_code")

            # 检查是否有新版本
            has_new_version = False

            # 获取当前记录的最新版本
            latest_version = (
                db.query(models.AppVersion)
                .filter(models.AppVersion.app_id == app.id)
                .order_by(models.AppVersion.version_code.desc())
                .first()
            )

            if not latest_version or latest_version.version_code < version_code:
                has_new_version = True

                # 创建新版本记录
                new_version = models.AppVersion(
                    app_id=app.id,
                    version_name=version_name,
                    version_code=version_code,
                    release_date=datetime.now(),
                    download_url=version_data.get("download_url"),
                    file_size=version_data.get("size", 0),
                )
                db.add(new_version)

            # 更新应用的最后检查时间
            app.last_check = datetime.now()

            # 更新任务状态
            db_task.status = "completed"
            db_task.has_updates = has_new_version
            db_task.completed_at = datetime.now()
            db.commit()

            # 如果有新版本且应用设置为自动下载，启动下载任务
            if has_new_version and app.auto_download:
                # 这里可以添加自动下载的逻辑
                pass

    except Exception as e:
        logger.error(f"检查版本更新失败: {e!s}")

        # 标记任务为失败
        db_task.status = "failed"
        db_task.error_message = str(e)
        db_task.completed_at = datetime.now()
        db.commit()


async def perform_version_comparison(
    task_id: Any, file1_id: Any, file2_id: Any, comparison_type: Any, db: Any
) -> None:
    """执行版本比较任务"""
    # 获取任务实例
    db_task = (
        db.query(models.VersionComparisonTask)
        .filter(models.VersionComparisonTask.task_id == task_id)
        .first()
    )
    if not db_task:
        logger.error(f"找不到比较任务: {task_id}")
        return

    try:
        # 标记任务为处理中
        db_task.status = "processing"
        db.commit()

        # 创建比较结果目录
        result_dir = os.path.join(analysis_config.results_dir, "comparisons")
        os.makedirs(result_dir, exist_ok=True)

        # 调用比较接口
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{os.getenv('API_URL', 'http://localhost:8000')}/comparison/",
                params={"file1": file1_id, "file2": file2_id, "comparison_type": comparison_type},
                timeout=60.0 * 10,  # 10分钟超时
            )

            if response.status_code != 200:
                raise Exception(f"比较失败: {response.text}")

            comparison_data = response.json()

            # 保存比较结果
            result_path = os.path.join(result_dir, f"comparison_{task_id}.json")
            with open(result_path, "w", encoding="utf-8") as f:
                json.dump(comparison_data, f, indent=2)

            # 更新任务状态
            db_task.status = "completed"
            db_task.result_path = result_path
            db_task.completed_at = datetime.now()
            db.commit()

    except Exception as e:
        logger.error(f"执行版本比较失败: {e!s}")

        # 标记任务为失败
        db_task.status = "failed"
        db_task.error_message = str(e)
        db_task.completed_at = datetime.now()
        db.commit()
