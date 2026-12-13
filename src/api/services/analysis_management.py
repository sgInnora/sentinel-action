"""
分析任务管理服务模块

提供分析任务的创建、查询、更新等操作
"""

import asyncio
import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from src.utils.logger import get_logger

from ..handlers import models
from .analysis import process_analysis_task


logger = get_logger(__name__)


def can_access_analysis(analysis: Any, current_user: Any) -> bool:
    """Progressive analysis access (fail-closed, non-brick).

    - Same tenant when both sides have tenant_id
    - Else owner match via analysis.user_id
    - Legacy NULL user_id denied (avoid cross-user scrape)
    """
    if analysis is None or current_user is None:
        return False
    uid = getattr(current_user, "id", None)
    tid = getattr(current_user, "tenant_id", None)
    a_uid = getattr(analysis, "user_id", None)
    a_tid = getattr(analysis, "tenant_id", None)
    if tid is not None and a_tid is not None:
        return a_tid == tid
    if uid is not None and a_uid is not None:
        return a_uid == uid
    return False


def scope_analysis_query(query: Any, current_user: Any) -> Any:
    """Apply progressive list-scope filter for Analysis rows."""
    from sqlalchemy import or_

    if current_user is None:
        return query.filter(False)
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


# fire-and-forget task 引用集 (防 async 上下文下 create_task 被 GC 提前取消)
_pending_analysis_tasks: set = set()


def _dispatch_analysis(file_id: int, analysis_id: int) -> None:
    """上下文自适应启动 process_analysis_task (它自建独立 session, 不收 db)。

    原 `asyncio.create_task(process_analysis_task(db, analysis.id))` 双错:
    (1) 传 db 作 file_id — process_analysis_task 签名是 (file_id, analysis_id)
    (2) 三个 BackgroundTasks 路径在 anyio threadpool 无 running loop → create_task 抛 RuntimeError
    自适应: async 端点(loop running)→create_task fire-and-forget; threadpool(无 loop)→asyncio.run 阻塞至完成。
    """
    coro = process_analysis_task(file_id=file_id, analysis_id=analysis_id)
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(coro)  # threadpool/sync context: 无 running loop, 阻塞跑完
    else:
        task = asyncio.create_task(coro)  # async context: fire-and-forget
        _pending_analysis_tasks.add(task)
        task.add_done_callback(_pending_analysis_tasks.discard)


def start_analysis_task(
    db: Session,
    file_id: int,
    analysis_type: str = "static",
    options: Optional[Dict[str, Any]] = None,
) -> models.Analysis:
    """创建并启动分析任务"""

    # 检查文件是否存在
    file = db.query(models.File).filter(models.File.id == file_id).first()
    if not file:
        raise ValueError(f"File with id {file_id} not found")

    # 创建分析记录 (propagate owner/tenant for progressive isolation)
    analysis = models.Analysis(
        file_id=file_id,
        status="pending",
        analysis_type=analysis_type,
        config_json=json.dumps(options or {}),
        progress=0,
        user_id=getattr(file, "owner_id", None),
        tenant_id=getattr(file, "tenant_id", None),
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # 异步启动分析任务 (自适应 dispatch: async→create_task, threadpool→asyncio.run; 修 wrong args)
    _dispatch_analysis(file_id=file_id, analysis_id=analysis.id)

    logger.info(f"Started analysis task {analysis.id} for file {file_id}")
    return analysis


def get_analysis(db: Session, analysis_id: int) -> Optional[models.Analysis]:
    """获取单个分析任务信息"""
    return db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()


def get_analysis_status(db: Session, analysis_id: int) -> Dict[str, Any]:
    """获取分析任务状态"""
    analysis = get_analysis(db, analysis_id)
    if not analysis:
        return {"error": "Analysis not found"}

    return {
        "id": analysis.id,
        "status": analysis.status,
        "progress": analysis.progress,
        "analysis_type": analysis.analysis_type,
        "start_time": analysis.start_time.isoformat() if analysis.start_time else None,
        "end_time": analysis.end_time.isoformat() if analysis.end_time else None,
        "error_message": analysis.error_message,
    }


def get_analysis_result(db: Session, analysis_id: int) -> Dict[str, Any]:
    """获取分析结果"""
    analysis = get_analysis(db, analysis_id)
    if not analysis:
        return {"error": "Analysis not found"}

    if analysis.status != "completed":
        return {
            "status": analysis.status,
            "progress": analysis.progress,
            "message": "Analysis is not completed yet",
        }

    # 读取结果文件
    if analysis.result_path and os.path.exists(analysis.result_path):
        with open(analysis.result_path, encoding="utf-8") as f:
            result_data = json.load(f)
            return {
                "status": "completed",
                "result": result_data,
                "analysis_id": analysis.id,
                "file_id": analysis.file_id,
            }

    # 如果没有结果文件，构建基本结果
    return {
        "status": "completed",
        "analysis_id": analysis.id,
        "file_id": analysis.file_id,
        "functions_count": db.query(func.count(models.Function.id))
        .filter(models.Function.analysis_id == analysis_id)
        .scalar(),
        "strings_count": db.query(func.count(models.StringData.id))
        .filter(models.StringData.analysis_id == analysis_id)
        .scalar(),
        "vulnerabilities_count": db.query(func.count(models.Vulnerability.id))
        .filter(models.Vulnerability.analysis_id == analysis_id)
        .scalar(),
    }


def build_analysis_result_response(analysis_row: Any, service_result: dict) -> dict:
    """构造符合 schemas.AnalysisResult 契约的响应 dict (D2-A 核心链 500 修复)。

    get_analysis_result 返回的 service dict 用 'analysis_id' key 且缺 schemas.AnalysisResult
    必填字段 (id/analysis_type/created_at/updated_at) → FastAPI response_model 校验 500
    (getAnalysisResult 端点在任何状态都 500, 前端轮询/onComplete fallback 全坏)。
    Analysis ORM (handlers/models.py) 用 start_time/end_time (无 created_at/updated_at), 此处映射。
    """
    results = service_result.get("result")
    if not isinstance(results, dict):
        # 无 result_path 分支: counts/progress 归入 results
        results = {
            k: v
            for k, v in service_result.items()
            if k in ("functions_count", "strings_count", "vulnerabilities_count", "progress")
        }
    # Surface ASPM lifecycle if present in result JSON (Top1 product path)
    vuln_lifecycle = {}
    if isinstance(results, dict):
        vuln_lifecycle = results.get("vuln_lifecycle") or {}
    return {
        "id": str(analysis_row.id),
        "file_id": str(analysis_row.file_id),
        "analysis_type": analysis_row.analysis_type or "static",
        "status": analysis_row.status,
        "created_at": analysis_row.start_time,
        "updated_at": analysis_row.end_time or analysis_row.start_time,
        "completed_at": analysis_row.end_time,
        "results": results,
        "findings": [],
        "summary": {},
        "metadata": {},
        "vuln_lifecycle": vuln_lifecycle,
    }


def reset_stale_processing_analyses(db: Session) -> int:
    """启动时 reset 孤儿 PROCESSING 分析 → FAILED, 返回 reset 数量。

    Web UI 路径 (files.py:147 _start_analysis_bg) 是 in-process FastAPI BackgroundTasks, app
    重启即杀死所有 in-flight → 重启后 status='processing' 全是孤儿 (in-process 无法跨重启存活)。
    原无 reset → 永久死锁 (WebUI 看不到 COMPLETED / 无重试)。reset 安全: 不误杀'运行中' (in-process
    无跨重启存活)。用户可对 FAILED 重新分析。SaaS 路径用独立 SaasScan 表 + scan_worker(Redis), 不受影响。
    """
    stale = db.query(models.Analysis).filter(models.Analysis.status == "processing").all()
    now = datetime.now()
    count = 0
    for a in stale:
        a.status = "failed"
        a.error_message = "分析进程随服务重启中断, 请重新分析"
        a.end_time = now
        count += 1
    if count:
        db.commit()
    return count


def get_analysis_history(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    status: Optional[str] = None,
    user_id: Optional[int] = None,
    current_user: Any = None,
) -> List[models.Analysis]:
    """获取分析历史记录（优先 progressive current_user 隔离）。

    - current_user 提供时: tenant/owner progressive scope（忽略裸 user_id 防绕过）
    - 仅 user_id: 兼容旧调用
    - 两者皆无: fail-closed 返回空（禁止全局历史泄漏）
    """
    if current_user is None and user_id is None:
        return []

    query = db.query(models.Analysis)

    if status:
        query = query.filter(models.Analysis.status == status)

    if current_user is not None:
        query = scope_analysis_query(query, current_user)
    else:
        query = query.filter(models.Analysis.user_id == user_id)

    return query.order_by(desc(models.Analysis.start_time)).offset(skip).limit(limit).all()


def get_analysis_statistics(
    db: Session,
    user_id: Optional[int] = None,
    current_user: Any = None,
) -> Dict[str, Any]:
    """获取分析统计信息（优先 progressive current_user 隔离）。

    无 current_user/user_id 时 fail-closed 返回空统计，禁止全局跨用户聚合。
    """
    if current_user is None and user_id is None:
        return {
            "total_analyses": 0,
            "status_distribution": {},
            "type_distribution": {},
            "recent_analyses": 0,
            "average_processing_time": None,
            "scope": "empty_fail_closed",
        }

    query = db.query(models.Analysis)

    if current_user is not None:
        query = scope_analysis_query(query, current_user)
    else:
        query = query.filter(models.Analysis.user_id == user_id)

    # 统计各状态的分析数量
    status_counts = {}
    for status, count in (
        query.with_entities(models.Analysis.status, func.count(models.Analysis.id))
        .group_by(models.Analysis.status)
        .all()
    ):
        status_counts[status] = count

    # 统计总数
    total_analyses = query.count()

    # 统计最近7天的分析数量
    from datetime import timedelta

    seven_days_ago = datetime.now() - timedelta(days=7)
    recent_count = query.filter(models.Analysis.start_time >= seven_days_ago).count()

    # 统计各类型分析数量
    type_counts = {}
    for analysis_type, count in (
        query.with_entities(models.Analysis.analysis_type, func.count(models.Analysis.id))
        .group_by(models.Analysis.analysis_type)
        .all()
    ):
        type_counts[analysis_type] = count

    return {
        "total_analyses": total_analyses,
        "status_distribution": status_counts,
        "type_distribution": type_counts,
        "recent_analyses": recent_count,
        "average_processing_time": None,  # 需要analysis表增加duration字段后实现
    }


def get_single_analysis_statistics(db: Session, analysis_id: int) -> Optional[Dict[str, Any]]:
    """获取**单个分析任务**的统计信息 (per-analysis, scope by analysis_id)。

    与 get_analysis_statistics(db, user_id)(按 user 聚合多个分析)不同 —— 此函数返回
    指定 analysis_id 单个分析的漏洞/函数统计。修复 statistics.py 端点误将 analysis_id
    当 user_id 位置参数传入的 wrong-param bug(rank-7)。

    返回 None 当 analysis 不存在(端点转 404, 修复原 dead `if "error" in stats` 分支)。
    """
    analysis = get_analysis(db, analysis_id)
    if analysis is None:
        return None

    vuln_query = db.query(models.Vulnerability).filter(
        models.Vulnerability.analysis_id == analysis_id
    )
    severity_distribution: Dict[str, int] = {}
    for severity, count in (
        vuln_query.with_entities(models.Vulnerability.severity, func.count(models.Vulnerability.id))
        .group_by(models.Vulnerability.severity)
        .all()
    ):
        # severity 可为 NULL → 归一化 "unknown" (避免 None 键破坏 Dict[str,int]
        # 契约 + JSON 序列化出现 "null" 分组; codex rank-7 复核 ISSUE 采纳)。
        severity_distribution[severity or "unknown"] = count
    total_vulnerabilities = vuln_query.count()

    total_functions = (
        db.query(func.count(models.Function.id))
        .filter(models.Function.analysis_id == analysis_id)
        .scalar()
    ) or 0

    duration_seconds = None
    if analysis.start_time and analysis.end_time:
        duration_seconds = (analysis.end_time - analysis.start_time).total_seconds()

    return {
        "analysis_id": analysis.id,
        "file_id": analysis.file_id,
        "status": analysis.status,
        "analysis_type": analysis.analysis_type,
        "progress": analysis.progress,
        "start_time": analysis.start_time,
        "end_time": analysis.end_time,
        "duration_seconds": duration_seconds,
        "total_vulnerabilities": total_vulnerabilities,
        "vulnerability_severity_distribution": severity_distribution,
        "total_functions": total_functions,
    }


def cancel_analysis(db: Session, analysis_id: int) -> bool:
    """取消分析任务"""
    analysis = get_analysis(db, analysis_id)
    if not analysis:
        return False

    # canonical 终态值 "canceled"(单L)—— 全代码库终态判定 (analysis.py:249/361/480/
    # 544, analyzers_unified/api/v1/analysis.py:835) 及 AnalysisStatus.CANCELED 均用
    # 单L。原写入 "cancelled"(双L)导致取消的分析被这些检查视为非终态而卡住 (rank-15)。
    if analysis.status in ["completed", "failed", "canceled"]:
        return False

    analysis.status = "canceled"
    analysis.end_time = datetime.now()
    analysis.error_message = "Analysis cancelled by user"

    db.commit()
    logger.info(f"Cancelled analysis {analysis_id}")
    return True


def retry_analysis(db: Session, analysis_id: int) -> Optional[models.Analysis]:
    """重试失败的分析任务"""
    analysis = get_analysis(db, analysis_id)
    if not analysis or analysis.status != "failed":
        return None

    # 重置状态
    analysis.status = "pending"
    analysis.progress = 0
    analysis.error_message = None
    analysis.start_time = datetime.now()
    analysis.end_time = None

    db.commit()

    # 重新启动分析 (自适应 dispatch; 修 wrong args: 传 analysis.file_id 非 db)
    _dispatch_analysis(file_id=analysis.file_id, analysis_id=analysis.id)

    logger.info(f"Retrying analysis {analysis_id}")
    return analysis
