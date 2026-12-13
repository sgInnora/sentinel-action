import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..dependencies.rbac import require_permission
from ..handlers.database import get_db
from ..handlers.models import Permission
from ..handlers.models import Report as ReportModel
from ..handlers.models import User as DBUser
from ..services.auth import get_current_user


# 注: services.reports 在 POST /generate 内 lazy import — 它拖 credits→email→aiosmtplib
# 重依赖链, 顶层 import 会把 aiosmtplib(未声明) 引入 app 启动路径。GET 端点无需它。


router = APIRouter(
    prefix="/reports",
    tags=["reports"],
    dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
)


import hashlib
import hmac


def _share_secret() -> str:
    """Secret material for public report share tokens.

    W1-B3②: 复用 core.config.resolve_jwt_secret 统一链 (SENTINEL_JWT_SECRET_KEY ->
    SECRET_KEY -> JWT_SECRET_KEY), 生产 fail-closed, 开发环境回退临时随机钥。
    原实现硬编码兑底 "sentinel-dev-only-share-secret" → 分享令牌可伪造 (IDOR)。
    """
    from src.core.config import resolve_jwt_secret

    return resolve_jwt_secret()


def _public_share_token(report_id: int) -> str:
    msg = f"report-share:{int(report_id)}".encode()
    return hmac.new(_share_secret().encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def _can_access_report(
    report: ReportModel, current_user: DBUser, share_token: Optional[str] = None
) -> bool:
    """Progressive report access (fail-closed, non-brick).

    - Owner always.
    - Same tenant when multi-tenant activated (matches files policy).
    - Legacy: report.tenant_id is NULL and report.user_id == current user.
    - Public non-owner/non-tenant only with valid share_token.
    """
    uid = getattr(current_user, "id", None)
    tid = getattr(current_user, "tenant_id", None)
    r_uid = getattr(report, "user_id", None)
    r_tid = getattr(report, "tenant_id", None)

    if uid is not None and r_uid == uid:
        return True
    if tid is not None and r_tid is not None and r_tid == tid:
        return True
    # legacy compatibility during progressive activation
    if tid is not None and r_tid is None and uid is not None and r_uid == uid:
        return True

    if not getattr(report, "is_public", False):
        return False
    expected = _public_share_token(report.id)
    provided = (share_token or "").strip()
    if not provided:
        return False
    return hmac.compare_digest(provided, expected)


def _apply_report_scope(query: Any, current_user: Any) -> Any:
    """List-scope filter matching progressive report access (private rows only).

    Public rows are still reachable via get/download with share_token, not bulk listed
    for other users (anti scrape).
    """
    from sqlalchemy import or_

    tid = getattr(current_user, "tenant_id", None)
    uid = getattr(current_user, "id", None)
    if tid is not None:
        if uid is None:
            return query.filter(ReportModel.tenant_id == tid)
        return query.filter(
            or_(
                ReportModel.tenant_id == tid,
                (ReportModel.tenant_id.is_(None) & (ReportModel.user_id == uid)),
            )
        )
    if uid is None:
        return query.filter(False)
    return query.filter(ReportModel.user_id == uid)


def _report_to_dict(r: ReportModel) -> Dict[str, Any]:
    """序列化 Report ORM → 响应 dict (不泄漏内部 report_data JSON blob)。"""
    tid = getattr(r, "tenant_id", None)
    return {
        "id": r.id,
        "name": r.name,
        "user_id": r.user_id,
        "tenant_id": str(tid) if tid is not None else None,
        "template_id": r.template_id,
        "entity_type": r.entity_type,
        "entity_id": r.entity_id,
        "output_format": r.output_format,
        "file_path": r.file_path,
        "credits_used": r.credits_used,
        "is_public": r.is_public,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        # only meaningful when is_public; owner can distribute this token
        "share_token": (_public_share_token(r.id) if r.is_public else None),
    }


class GenerateReportRequest(BaseModel):
    # D1: template_id 可选 — 前端 ReportGenerator 无模板选择 UI, None → 后端 fallback is_system 默认模板
    template_id: Optional[int] = None
    entity_type: str = "analysis"  # analysis, comparison, batch
    entity_id: int
    name: str = "分析报告"
    # 【c671 扩展】output_format 支持 sarif（SARIF 2.1.0——OASIS 标准）
    output_format: str = "pdf"  # pdf, html, docx, sarif
    is_public: bool = False


@router.get(
    "/",
    summary="报告列表",
    response_description="当前用户的已生成报告",
    response_model=List[Dict[str, Any]],
)
async def get_all_reports(
    current_user: DBUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """列出当前用户/租户可见的报告 (渐进 RLS: owner + same-tenant + legacy null-tenant owner)。

    待办 C: 接入真实 PostgreSQL Report 存储 (替代原反欺骗空列表)。
    数据来源 = reports 表 (services.reports.generate_report 写入)。
    """
    q = db.query(ReportModel)
    q = _apply_report_scope(q, current_user)
    reports = q.order_by(ReportModel.created_at.desc()).all()
    return [_report_to_dict(r) for r in reports]


@router.get("/{report_id}", response_model=Dict[str, Any])
async def get_report(
    report_id: int,
    share_token: Optional[str] = None,
    current_user: DBUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """获取单个报告 (RLS: 本人; public 需 share_token, 防跨用户枚举刮取)。"""
    report = db.query(ReportModel).filter(ReportModel.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="报告不存在")
    if not _can_access_report(report, current_user, share_token):
        raise HTTPException(status_code=403, detail="无权访问此报告")
    return _report_to_dict(report)


# D1: output_format → HTTP content-type (render_report 产出 pdf/html/docx/sarif)
_DOWNLOAD_MEDIA_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    # 【c671 新增】SARIF 2.1.0 格式（OASIS 标准——静态分析互操作格式）
    "sarif": "application/sarif+json",
}


def _within_reports_dir(file_path: str) -> bool:
    """路径遏制: file_path realpath 是否在 REPORTS_DIR 内。

    防御 render_report output_name=f"{name}_{ts}" 中 name 用户可控 → os.path.join(REPORTS_DIR, name)
    可路径遍历(如 name="../../etc/x") → file_path 落在 REPORTS_DIR 外。download 只服务 REPORTS_DIR
    内文件, 避免此端点沦为任意文件读原语。REPORTS_DIR 与 services.reports 一致(env 默认 "reports")。
    """
    reports_root = os.path.realpath(os.getenv("REPORTS_DIR", "reports"))
    try:
        real_fp = os.path.realpath(file_path)
        return os.path.commonpath([real_fp, reports_root]) == reports_root
    except (ValueError, OSError):
        # commonpath 跨盘/混合相对绝对 或 realpath 失败 → 视为越界
        return False


@router.get("/{report_id}/download", summary="下载报告文件")
async def download_report(
    report_id: int,
    share_token: Optional[str] = None,
    current_user: DBUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """下载已渲染的报告文件 (RLS: 本人; public 需 share_token)。

    D1: 服务 services.reports.render_report 已渲染并存于 report.file_path 的文件, 不在请求路径
    触发 weasyprint(渲染在 POST /generate 时完成)。文件缺失(渲染失败/未完成/已清理) → 404。
    权限检查先于文件检查, 避免向无权用户泄漏文件存在性。
    路径遏制: 只服务 REPORTS_DIR 内文件(防 name 经 render_report output_name 路径遍历读任意文件)。
    """
    report = db.query(ReportModel).filter(ReportModel.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="报告不存在")
    if not _can_access_report(report, current_user, share_token):
        raise HTTPException(status_code=403, detail="无权访问此报告")
    if (
        not report.file_path
        or not _within_reports_dir(report.file_path)
        or not os.path.isfile(report.file_path)
    ):
        raise HTTPException(
            status_code=404, detail="报告文件不存在(可能生成未完成/渲染失败/已清理)"
        )

    fmt = (report.output_format or "").strip().lower()  # strip: 防 output_format 前后空白致误判
    media_type = _DOWNLOAD_MEDIA_TYPES.get(fmt, "application/octet-stream")
    ext = fmt or "bin"
    # report.name 用户可控 → 净化下载文件名 (去路径分隔符/控制符, 防 Content-Disposition 异常; 服务端读取路径不受影响)
    safe_name = (
        (report.name or "report")
        .replace("/", "_")
        .replace("\\", "_")
        .replace("\r", "")
        .replace("\n", "")
    )
    filename = f"{safe_name}.{ext}"
    return FileResponse(report.file_path, media_type=media_type, filename=filename)


@router.post(
    "/generate",
    summary="生成报告",
    response_description="新生成的报告",
    response_model=Dict[str, Any],
)
async def generate_report(
    req: GenerateReportRequest,
    current_user: DBUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """生成分析报告 (接入真实 reports service: 模板校验 + 积分扣减 + 文件渲染)。

    待办 C: 替代原反欺骗 501, 接入 services.reports.generate_report。
    失败 (积分不足/模板无权限/实体不存在) → 400 携带 service 错误消息。
    """
    # lazy import: 隔离 credits→email→aiosmtplib 重依赖链, 不污染 app 启动
    from ..services import reports as reports_service

    success, report, error = await reports_service.generate_report(
        db=db,
        user_id=current_user.id,
        template_id=req.template_id,
        entity_type=req.entity_type,
        entity_id=req.entity_id,
        name=req.name,
        output_format=req.output_format,
        is_public=req.is_public,
        skip_credits=True,  # D1: MVP 阶段不扣积分 (用户决策)
    )
    if not success or report is None:
        raise HTTPException(status_code=400, detail=error or "报告生成失败")
    return _report_to_dict(report)
