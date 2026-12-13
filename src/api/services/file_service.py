"""
文件管理服务模块

提供文件上传、列表、删除等操作的服务层实现
"""

import hashlib
import os
from typing import Any, List, Optional

from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from src.utils.logger import get_logger

from ..handlers import models
from ..schemas import FileCreate


logger = get_logger(__name__)


def create_file(
    db: Session,
    filename: str,
    saved_path: str,
    file_type: str,
    file_size: int,
    owner_id: Optional[int] = None,
    tenant_id: Optional[Any] = None,
) -> models.File:
    """创建文件记录。

    tenant_id (H10-Bug3): 写入租户 ID 以支持 list/detail 的 tenant 隔离过滤;
    缺失会导致租户用户上传后按 tenant_id 过滤查不到自己的文件。
    """

    # 计算文件哈希值
    hash_md5 = hashlib.md5(usedforsecurity=False)
    hash_sha1 = hashlib.sha1(usedforsecurity=False)
    hash_sha256 = hashlib.sha256()

    with open(saved_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_md5.update(chunk)
            hash_sha1.update(chunk)
            hash_sha256.update(chunk)

    db_file = models.File(
        filename=filename,
        saved_path=saved_path,
        file_type=file_type,
        file_size=file_size,
        hash_md5=hash_md5.hexdigest(),
        hash_sha1=hash_sha1.hexdigest(),
        hash_sha256=hash_sha256.hexdigest(),
        owner_id=owner_id,
        tenant_id=tenant_id,
    )

    db.add(db_file)
    db.commit()
    db.refresh(db_file)

    logger.info(f"Created file record: {filename} (ID: {db_file.id})")
    return db_file


def get_file(db: Session, file_id: int) -> Optional[models.File]:
    """获取单个文件信息"""
    return db.query(models.File).filter(models.File.id == file_id).first()


def get_files(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    file_type: Optional[str] = None,
    search: Optional[str] = None,
    owner_id: Optional[int] = None,
) -> List[models.File]:
    """获取文件列表"""
    query = db.query(models.File)

    if file_type:
        query = query.filter(models.File.file_type == file_type)

    if search:
        query = query.filter(models.File.filename.ilike(f"%{search}%"))

    if owner_id:
        query = query.filter(models.File.owner_id == owner_id)

    return query.order_by(desc(models.File.upload_time)).offset(skip).limit(limit).all()


def delete_file(db: Session, file_id: int) -> bool:
    """删除文件记录和物理文件"""
    db_file = get_file(db, file_id)
    if not db_file:
        return False

    # 删除物理文件
    if os.path.exists(db_file.saved_path):
        try:
            os.remove(db_file.saved_path)
        except Exception as e:
            logger.error(f"Failed to delete physical file: {e}")

    # 删除数据库记录
    db.delete(db_file)
    db.commit()

    logger.info(f"Deleted file: {db_file.filename} (ID: {file_id})")
    return True


def update_file_owner(db: Session, file_id: int, owner_id: int) -> Optional[models.File]:
    """更新文件所有者"""
    db_file = get_file(db, file_id)
    if db_file:
        db_file.owner_id = owner_id
        db.commit()
        db.refresh(db_file)
    return db_file
