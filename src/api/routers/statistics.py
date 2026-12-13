import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
from datetime import datetime, timedelta
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from .. import services
from ..dependencies.rbac import require_permission
from ..handlers import (
    models,  # ORM 模型 (原 `from .. import models` 指 Pydantic 包, 缺 Analysis 等 ORM 类致 AttributeError)
)
from ..handlers.database import get_db
from ..handlers.models import Permission
from ..handlers.models import User as DBUser
from ..services.auth import get_current_user


def _scope_file_query(query: Any, current_user: Any) -> Any:
    from sqlalchemy import or_

    tid = getattr(current_user, "tenant_id", None)
    uid = getattr(current_user, "id", None)
    if tid is not None:
        if uid is None:
            return query.filter(models.File.tenant_id == tid)
        return query.filter(
            or_(
                models.File.tenant_id == tid,
                (models.File.tenant_id.is_(None) & (models.File.owner_id == uid)),
            )
        )
    if uid is None:
        return query.filter(False)
    return query.filter(models.File.owner_id == uid)


def _scope_analysis_query(query: Any, current_user: Any) -> Any:
    from sqlalchemy import or_

    tid = getattr(current_user, "tenant_id", None)
    uid = getattr(current_user, "id", None)
    if tid is not None:
        if uid is None:
            return query.filter(models.Analysis.tenant_id == tid)
        return query.filter(
            or_(
                models.Analysis.tenant_id == tid,
                (models.Analysis.tenant_id.is_(None) & (models.Analysis.user_id == uid)),
            )
        )
    if uid is None:
        return query.filter(False)
    return query.filter(models.Analysis.user_id == uid)


router = APIRouter(
    prefix="/statistics",
    tags=["statistics"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
)


@router.get(
    "/analysis/{analysis_id}", summary="分析统计详情", response_description="单次分析的统计数据"
)
async def get_analysis_statistics(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取单个分析任务的统计信息。

    rank-7 修复: 原调用 `get_analysis_statistics(db, analysis_id)` 误将 analysis_id
    当 service 的 user_id 参数 → 按 user 聚合返回错数据, 且 `if "error" in stats`
    是死分支(service 从不返回 error)。改用 per-analysis 的
    get_single_analysis_statistics, None → 真 404。
    Access: analysis.user_id must match current user (or 404 to avoid existence leak).
    """
    analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if analysis is None:
        raise HTTPException(status_code=404, detail=f"分析 {analysis_id} 不存在")
    # progressive isolation: owner match; if tenant activated and analysis has tenant, match tenant
    uid = getattr(current_user, "id", None)
    tid = getattr(current_user, "tenant_id", None)
    a_uid = getattr(analysis, "user_id", None)
    a_tid = getattr(analysis, "tenant_id", None)
    allowed = False
    if tid is not None and a_tid is not None:
        allowed = a_tid == tid
    elif uid is not None and a_uid is not None:
        allowed = a_uid == uid
    elif uid is not None and a_uid is None:
        # legacy analysis without user_id: deny (fail-closed)
        allowed = False
    if not allowed:
        raise HTTPException(status_code=404, detail=f"分析 {analysis_id} 不存在")
    stats = services.get_single_analysis_statistics(db, analysis_id)
    if stats is None:
        raise HTTPException(status_code=404, detail=f"分析 {analysis_id} 不存在")
    return stats


@router.get("/dashboard", summary="统计面板", response_description="分析统计概览数据")
async def get_dashboard_statistics(
    days: int = 7,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取仪表盘的统计信息 (scoped to current user/tenant; no global cross-user leak)."""
    # 计算时间范围
    end_date = datetime.now()
    start_date = end_date - timedelta(days=days)

    q = db.query(
        func.date_trunc("day", models.Analysis.start_time).label("date"),
        func.count(models.Analysis.id).label("count"),
        models.Analysis.status,
    ).filter(models.Analysis.start_time >= start_date, models.Analysis.start_time <= end_date)
    # progressive scope
    tid = getattr(current_user, "tenant_id", None)
    uid = getattr(current_user, "id", None)
    if tid is not None:
        from sqlalchemy import or_

        q = q.filter(
            or_(
                models.Analysis.tenant_id == tid,
                (models.Analysis.tenant_id.is_(None) & (models.Analysis.user_id == uid)),
            )
        )
    elif uid is not None:
        q = q.filter(models.Analysis.user_id == uid)
    else:
        q = q.filter(False)

    # 获取分析任务统计
    analysis_stats = q.group_by(
        func.date_trunc("day", models.Analysis.start_time), models.Analysis.status
    ).all()

    # 统计日期内的分析任务
    analysis_by_date = {}
    for stat in analysis_stats:
        date_str = stat.date.strftime("%Y-%m-%d")
        if date_str not in analysis_by_date:
            analysis_by_date[date_str] = {
                "completed": 0,
                "failed": 0,
                "processing": 0,
                "pending": 0,
            }
        analysis_by_date[date_str][stat.status] = stat.count

    # 获取文件类型统计
    ft_q = db.query(models.File.file_type, func.count(models.File.id).label("count"))
    ft_q = _scope_file_query(ft_q, current_user)
    file_type_stats = ft_q.group_by(models.File.file_type).order_by(desc("count")).limit(10).all()

    # 获取总分析时间 (scoped)
    at_q = db.query(
        func.avg(
            func.extract("epoch", models.Analysis.end_time - models.Analysis.start_time)
        ).label("avg_seconds")
    ).filter(models.Analysis.status == "completed", models.Analysis.end_time.isnot(None))
    at_q = _scope_analysis_query(at_q, current_user)
    analysis_time = at_q.first()
    avg_analysis_time = (
        round(analysis_time.avg_seconds) if analysis_time and analysis_time.avg_seconds else 0
    )

    # 获取最近分析的文件 (scoped)
    rf_q = (
        db.query(models.File)
        .join(models.Analysis)
        .filter(models.Analysis.start_time >= start_date, models.Analysis.start_time <= end_date)
    )
    rf_q = _scope_file_query(rf_q, current_user)
    recent_files = rf_q.order_by(desc(models.Analysis.start_time)).limit(5).all()

    return {
        "analysis_by_date": analysis_by_date,
        "file_types": [{"type": stat.file_type, "count": stat.count} for stat in file_type_stats],
        "avg_analysis_time": avg_analysis_time,
        "recent_files": [
            {
                "id": file.id,
                "filename": file.filename,
                "file_type": file.file_type,
                "status": file.analysis.status if file.analysis else "unknown",
                "upload_time": file.upload_time,
            }
            for file in recent_files
        ],
        "total_files": db.query(func.count(models.File.id)).scalar(),
        "total_analyses": db.query(func.count(models.Analysis.id)).scalar(),
        "completed_analyses": db.query(func.count(models.Analysis.id))
        .filter(models.Analysis.status == "completed")
        .scalar(),
        "failed_analyses": db.query(func.count(models.Analysis.id))
        .filter(models.Analysis.status == "failed")
        .scalar(),
    }


@router.get("/function-complexity/{file_id}")
async def get_function_complexity(file_id: int, db: Session = Depends(get_db)) -> Any:
    """获取文件函数复杂度分布"""
    # 获取分析记录
    analysis = db.query(models.Analysis).filter(models.Analysis.file_id == file_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="分析记录不存在")

    # 获取函数复杂度
    functions = db.query(models.Function).filter(models.Function.analysis_id == analysis.id).all()

    # 按复杂度分组
    complexity_ranges = {"very_low": 0, "low": 0, "medium": 0, "high": 0, "very_high": 0}

    for func in functions:
        if func.complexity < 5:
            complexity_ranges["very_low"] += 1
        elif func.complexity < 10:
            complexity_ranges["low"] += 1
        elif func.complexity < 20:
            complexity_ranges["medium"] += 1
        elif func.complexity < 30:
            complexity_ranges["high"] += 1
        else:
            complexity_ranges["very_high"] += 1

    # 获取最复杂的函数列表
    complex_functions = (
        db.query(models.Function)
        .filter(models.Function.analysis_id == analysis.id)
        .order_by(desc(models.Function.complexity))
        .limit(10)
        .all()
    )

    return {
        "file_id": file_id,
        "complexity_distribution": complexity_ranges,
        "most_complex_functions": [
            {
                "id": func.id,
                "name": func.name,
                "complexity": func.complexity,
                "size": func.size,
                "is_library": func.is_library,
            }
            for func in complex_functions
        ],
    }
