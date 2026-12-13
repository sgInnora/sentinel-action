import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
import os
import shutil
import uuid
from datetime import datetime
from typing import Any, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session, selectinload

from src.utils.logger import get_logger

from .. import schemas, services
from ..dependencies.rbac import require_permission
from ..handlers import (
    models,  # ORM 模型 (原 `from .. import models` 指向 Pydantic 包, 缺 File/Analysis/Function 等 ORM 类致 list/detail/delete 端点 AttributeError 500)
)
from ..handlers.database import get_db
from ..handlers.models import Permission
from ..services.access_scope import apply_file_scope as _apply_file_scope
from ..services.access_scope import can_access_file as _can_access_file


logger = get_logger(__name__)


def _start_analysis_bg(file_id: int) -> None:
    """Background task 入口 (H10-Bug2): 用独立 SessionLocal。

    原 `background_tasks.add_task(start_analysis_task, db=db, ...)` 传的是
    request-scoped db(Depends(get_db)), 响应返回后 dependency 已 close 该 session,
    background task 运行时访问已关闭 session → 崩溃。此处用独立 session 并保证 close。
    """
    from ..handlers.database import SessionLocal

    bg_db = SessionLocal()
    try:
        services.start_analysis_task(db=bg_db, file_id=file_id)
    except Exception:
        logger.exception("H10-Bug2 background analysis failed: file_id=%s", file_id)
    finally:
        bg_db.close()


router = APIRouter(
    prefix="/files",
    tags=["files"],
    responses={404: {"description": "Not found"}},
)

# 上传目录
UPLOAD_DIR = os.getenv("UPLOAD_DIR", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# 安全上传配置
MAX_UPLOAD_SIZE = 500 * 1024 * 1024  # 500MB
ALLOWED_EXTENSIONS = frozenset(
    {".apk", ".elf", ".so", ".exe", ".dll", ".ipa", ".dex", ".zip", ".bin", ".macho", ".dylib"}
)

# Magic bytes → 允许的扩展名映射
_MAGIC_SIGNATURES: dict[bytes, set[str]] = {
    b"PK\x03\x04": {".apk", ".ipa", ".zip"},  # ZIP-based
    b"\x7fELF": {".elf", ".so", ".bin"},  # ELF
    b"MZ": {".exe", ".dll"},  # PE
    b"\xfe\xed\xfa": {".macho", ".dylib", ".bin"},  # Mach-O (32/64/universal)
    b"\xcf\xfa\xed\xfe": {".macho", ".dylib", ".bin"},
    b"\xca\xfe\xba\xbe": {".macho", ".dylib", ".bin", ".dex"},  # FAT/universal or DEX
    b"dex\n": {".dex"},  # DEX
}


def _validate_magic(content: bytes, ext: str) -> bool:
    """验证文件magic bytes与扩展名一致"""
    header = content[:8]
    for signature, valid_exts in _MAGIC_SIGNATURES.items():
        if header.startswith(signature) and ext in valid_exts:
            return True
    # 未知格式但在允许列表中，放行(部分二进制无标准magic)
    return ext in {".bin"}


@router.post("/upload", summary="上传文件", response_description="上传文件的ID和元数据")
async def upload_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_permission(Permission.UPLOAD_FILE)),
):
    """上传二进制文件进行分析"""
    # --- 安全: 验证扩展名白名单 ---
    original_name = file.filename or "unknown"
    file_extension = os.path.splitext(original_name)[1].lower()
    if file_extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=f"不支持的文件类型: {file_extension}。允许: {sorted(ALLOWED_EXTENSIONS)}",
        )

    # --- 安全: 读取并限制大小 ---
    content = await file.read()
    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(status_code=413, detail="文件超过500MB限制")
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="空文件")

    # --- 安全: Magic bytes校验 ---
    if not _validate_magic(content, file_extension):
        raise HTTPException(status_code=415, detail=f"文件内容与扩展名 '{file_extension}' 不匹配")

    # --- 安全: UUID命名，丢弃原始文件名(防路径遍历) ---
    file_id = str(uuid.uuid4())
    saved_filename = f"{file_id}.bin"
    file_path = os.path.join(UPLOAD_DIR, saved_filename)

    # --- 安全: resolve后确认仍在UPLOAD_DIR下 ---
    resolved = os.path.realpath(file_path)
    if not resolved.startswith(os.path.realpath(UPLOAD_DIR)):
        raise HTTPException(status_code=400, detail="路径遍历检测")

    # 写入文件
    with open(resolved, "wb") as buffer:
        buffer.write(content)
    # 设置只读权限(禁止执行)
    os.chmod(resolved, 0o440)

    # 创建文件记录
    db_file = services.create_file(
        db=db,
        filename=original_name,
        saved_path=resolved,
        file_type=file_extension.lstrip("."),
        file_size=len(content),
        owner_id=getattr(current_user, "id", None),
        tenant_id=getattr(current_user, "tenant_id", None),  # H10-Bug3: 写入 tenant 供隔离过滤
    )

    # 触发后台分析任务 (H10-Bug2: 独立 session, 不复用 request-scoped db)
    background_tasks.add_task(_start_analysis_bg, file_id=db_file.id)

    # 返回符合前端期望的格式
    return {
        "id": str(db_file.id),
        "filename": db_file.filename,
        "size": db_file.file_size,
        "content_type": (
            f"application/{db_file.file_type}" if db_file.file_type else "application/octet-stream"
        ),
        "upload_time": db_file.upload_time,
        "status": "uploaded",
        "hash_md5": db_file.hash_md5,
        "hash_sha256": db_file.hash_sha256,
    }


@router.get("/", summary="文件列表", response_description="已上传文件的分页列表")
def list_files(
    skip: int = 0,
    limit: int = 100,
    file_type: Optional[str] = None,
    search: Optional[str] = None,
    status: Optional[str] = None,
    sort_by: Optional[str] = "upload_time",
    sort_order: Optional[str] = "desc",
    min_size: Optional[int] = None,
    max_size: Optional[int] = None,
    uploaded_after: Optional[datetime] = None,
    uploaded_before: Optional[datetime] = None,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_permission(Permission.VIEW_FILE)),
):
    """
    获取上传的文件列表，支持多种过滤和搜索条件:
    - search: 搜索文件名
    - file_type: 按文件类型过滤 (如 apk, elf, so 等)
    - status: 按分析状态过滤 (pending, running, completed, failed)
    - sort_by: 排序字段 (upload_time, filename, file_size, file_type)
    - sort_order: 排序方向 (asc, desc)
    - min_size/max_size: 按文件大小范围过滤 (单位: 字节)
    - uploaded_after/uploaded_before: 按上传时间范围过滤
    """
    # selectinload(非 joinedload): analyses.file_id UNIQUE 约束已在 migration 43b034b8ca8c drop,
    # joinedload LEFT JOIN + offset/limit 有 SQLAlchemy 2.0 分页 bug; selectinload 独立 SELECT IN 保主查询行数正确
    query = db.query(models.File).options(selectinload(models.File.analysis))

    # Scope isolation: tenant when activated; else owner_id (single-tenant safe)
    query = _apply_file_scope(query, current_user, models)

    # 应用过滤条件
    if file_type:
        query = query.filter(models.File.file_type == file_type)

    if search:
        query = query.filter(models.File.filename.ilike(f"%{search}%"))

    if status:
        # subquery IN (非 JOIN): 避免与 selectinload 的 JOIN 冲突 + 保主查询行数正确
        _status_fids = (
            db.query(models.Analysis.file_id).filter(models.Analysis.status == status).subquery()
        )
        query = query.filter(models.File.id.in_(_status_fids))

    if min_size is not None:
        query = query.filter(models.File.file_size >= min_size)

    if max_size is not None:
        query = query.filter(models.File.file_size <= max_size)

    if uploaded_after:
        query = query.filter(models.File.upload_time >= uploaded_after)

    if uploaded_before:
        query = query.filter(models.File.upload_time <= uploaded_before)

    # 应用排序
    valid_sort_fields = {
        "upload_time": models.File.upload_time,
        "filename": models.File.filename,
        "file_size": models.File.file_size,
        "file_type": models.File.file_type,
    }

    sort_field = valid_sort_fields.get(sort_by, models.File.upload_time)

    if sort_order.lower() == "asc":
        query = query.order_by(sort_field.asc())
    else:
        query = query.order_by(sort_field.desc())

    # 分页
    files = query.offset(skip).limit(limit).all()

    # 显式序列化 (待办: schemas.File 契约与 File ORM 不匹配 — id:str/size/content_type/status
    # vs ORM id:int/file_size/file_type/无status). status 来自关联 Analysis(uselist=False),
    # NULL guard: Analysis.status 无 NOT NULL 约束
    return [
        {
            "id": str(f.id),
            "filename": f.filename,
            "size": f.file_size,
            "content_type": (
                f"application/{f.file_type}" if f.file_type else "application/octet-stream"
            ),
            "upload_time": f.upload_time,
            "status": (f.analysis.status or "uploaded") if f.analysis else "uploaded",
        }
        for f in files
    ]


@router.get("/{file_id}", response_model=schemas.FileDetail)
def get_file_detail(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_permission(Permission.VIEW_FILE)),
):
    """获取文件详情和分析状态"""
    file = services.get_file(db, file_id=file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="文件未找到")
    if not _can_access_file(file, current_user):
        raise HTTPException(status_code=404, detail="文件未找到")
    return file


@router.get("/{file_id}/analysis", response_model=schemas.AnalysisResult)
def get_analysis_result(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_permission(Permission.VIEW_ANALYSIS)),
):
    """获取文件分析结果"""
    file = services.get_file(db, file_id=file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="分析结果未找到")
    if not _can_access_file(file, current_user):
        raise HTTPException(status_code=404, detail="分析结果未找到")
    # get_analysis_result 签名要 analysis_id 非 file_id (原传 file_id= 致 TypeError 500);
    # 先按 file_id 取最新 analysis, 再取结果 (service 返回 dict, error key 表示未找到, 从不 None)
    analysis_row = (
        db.query(models.Analysis)
        .filter(models.Analysis.file_id == file_id)
        .order_by(models.Analysis.id.desc())
        .first()
    )
    if analysis_row is None:
        raise HTTPException(status_code=404, detail="分析结果未找到")
    result = services.get_analysis_result(db, analysis_id=analysis_row.id)
    if result.get("error"):
        raise HTTPException(status_code=404, detail="分析结果未找到")
    # D2-A: service dict 用 'analysis_id' key 且缺 schemas.AnalysisResult 必填字段
    # (id/analysis_type/created_at/updated_at) → response_model 校验 500; 构造契约兼容响应
    return services.build_analysis_result_response(analysis_row, result)


@router.delete("/{file_id}")
def delete_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_permission(Permission.DELETE_FILE)),
):
    """删除文件及其分析结果"""
    file = services.get_file(db, file_id=file_id)
    if file is None:
        raise HTTPException(status_code=404, detail="文件未找到")
    if not _can_access_file(file, current_user):
        raise HTTPException(status_code=404, detail="文件未找到")

    # 删除物理文件
    if os.path.exists(file.saved_path):
        os.remove(file.saved_path)

    # 删除分析结果文件
    if file.analysis and file.analysis.result_path and os.path.exists(file.analysis.result_path):
        os.remove(file.analysis.result_path)

    # 删除数据库记录
    analysis = db.query(models.Analysis).filter(models.Analysis.file_id == file_id).first()
    if analysis:
        # 先删除关联的函数调用记录
        db.query(models.FunctionCall).filter(
            models.FunctionCall.caller_id.in_(
                db.query(models.Function.id).filter(models.Function.analysis_id == analysis.id)
            )
        ).delete(synchronize_session=False)

        # 删除函数记录
        db.query(models.Function).filter(models.Function.analysis_id == analysis.id).delete()

        # 删除字符串记录
        db.query(models.StringData).filter(models.StringData.analysis_id == analysis.id).delete()

        # 删除分析记录
        db.delete(analysis)

    # 删除文件记录
    db.delete(file)
    db.commit()

    return {"message": "文件及其分析结果已删除"}


@router.get(
    "/search",
    summary="搜索文件",
    response_description="匹配的文件列表",
    response_model=List[schemas.FileSearchResult],
)
def search_file_content(
    query: str = Query(..., description="搜索关键词，可以是字符串内容、函数名称等"),
    scope: str = Query("all", description="搜索范围: all, strings, functions, vulnerabilities"),
    limit: int = Query(20, description="返回结果数量限制"),
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_permission(Permission.VIEW_FILE)),
):
    """
    搜索文件内容，包括字符串、函数名称和漏洞信息。

    搜索范围可以指定为:
    - all: 搜索所有内容
    - strings: 只搜索字符串
    - functions: 只搜索函数
    - vulnerabilities: 只搜索漏洞
    """
    results = []

    if scope in ["all", "strings"]:
        # 搜索字符串内容
        q = (
            db.query(models.StringData, models.Analysis, models.File)
            .join(models.Analysis, models.StringData.analysis_id == models.Analysis.id)
            .join(models.File, models.Analysis.file_id == models.File.id)
            .filter(models.StringData.value.ilike(f"%{query}%"))
        )
        q = _apply_file_scope(q, current_user, models)
        string_matches = q.limit(limit).all()

        for string, analysis, file in string_matches:
            results.append(
                {
                    "file_id": file.id,
                    "filename": file.filename,
                    "file_type": file.file_type,
                    "match_type": "string",
                    "match_content": string.value,
                    "match_location": string.address,
                    "score": 1.0 if query.lower() == string.value.lower() else 0.8,
                }
            )

    if scope in ["all", "functions"]:
        # 搜索函数名称
        q = (
            db.query(models.Function, models.Analysis, models.File)
            .join(models.Analysis, models.Function.analysis_id == models.Analysis.id)
            .join(models.File, models.Analysis.file_id == models.File.id)
            .filter(models.Function.name.ilike(f"%{query}%"))
        )
        q = _apply_file_scope(q, current_user, models)
        function_matches = q.limit(limit).all()

        for function, analysis, file in function_matches:
            results.append(
                {
                    "file_id": file.id,
                    "filename": file.filename,
                    "file_type": file.file_type,
                    "match_type": "function",
                    "match_content": function.name,
                    "match_location": function.address,
                    "score": 1.0 if query.lower() == function.name.lower() else 0.7,
                    "metadata": {"complexity": function.complexity, "size": function.size},
                }
            )

    # 如果需要实现漏洞搜索，可以在这里添加类似的代码

    # 按匹配得分排序
    results.sort(key=lambda x: x["score"], reverse=True)

    # 限制结果数量
    return results[:limit]
