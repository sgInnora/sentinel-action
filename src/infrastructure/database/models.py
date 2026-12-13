"""
数据库模型定义

提供系统所有数据表的模型定义，包括索引和优化。
"""

import json
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
    func,
    text,
)


try:
    from sqlalchemy.orm import declarative_base
except ImportError:
    from sqlalchemy.ext.declarative import declarative_base

from sqlalchemy.orm import relationship, validates


# 基类，所有模型都从这个类继承（全局唯一，其他模块应从此处导入）
Base = declarative_base()


class TimestampMixin:
    """提供创建和更新时间戳的Mixin"""

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class SystemMetrics(Base, TimestampMixin):
    """系统性能指标表"""

    __tablename__ = "system_metrics"

    id = Column(Integer, primary_key=True)
    host_name = Column(String(255), nullable=False, index=True)
    metric_name = Column(String(255), nullable=False, index=True)
    metric_value = Column(Float, nullable=False)
    metric_timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    # 添加复合索引，提高查询效率
    __table_args__ = (
        Index("idx_metrics_host_metric_timestamp", "host_name", "metric_name", "metric_timestamp"),
    )


class AnalysisResult(Base, TimestampMixin):
    """分析结果表，存储所有分析任务的结果"""

    __tablename__ = "analysis_results"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id = Column(String(255), unique=True, index=True)
    target_id = Column(String(255), nullable=False, index=True)
    target_name = Column(String(255), nullable=False, index=True)
    target_version = Column(String(255))
    target_type = Column(String(50), index=True)
    analysis_type = Column(String(50), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="pending", index=True)
    result_summary = Column(Text)
    result_details = Column(JSON)
    result_file_path = Column(String(512))
    error_message = Column(Text)
    duration_seconds = Column(Float)
    vulnerability_count = Column(Integer, default=0, index=True)
    score = Column(Float)
    security_rating = Column(
        Enum(
            "critical",
            "high",
            "medium",
            "low",
            "info",
            "secure",
            "unknown",
            name="security_rating_enum",
        ),
        default="unknown",
        index=True,
    )
    analyzer_version = Column(String(50))
    meta_info = Column(JSON)  # 存储任何其他元数据

    # 关系
    vulnerabilities = relationship(
        "VulnerabilityRecord", back_populates="analysis_result", cascade="all, delete-orphan"
    )

    # 优化索引
    __table_args__ = (
        Index("idx_analysis_target_type_status", "target_id", "analysis_type", "status"),
        Index("idx_analysis_security_created", "security_rating", "created_at"),
        Index("idx_analysis_type_vuln_count", "analysis_type", "vulnerability_count"),
        Index("idx_analysis_created_at_status", "created_at", "status"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "mysql_collate": "utf8mb4_unicode_ci",
        },
    )

    @validates("result_details")
    def validate_result_details(self, key: Any, details: Any) -> Any:
        """验证结果详情的大小，过大时自动压缩存储"""
        if details and isinstance(details, dict):
            details_str = json.dumps(details)
            # 超过1MB时，自动精简并移至文件存储
            if len(details_str) > 1024 * 1024:
                import os
                import zlib
                from hashlib import sha256

                from .config import ARCHIVE_STORAGE_PATH

                # 确保存储目录存在
                os.makedirs(ARCHIVE_STORAGE_PATH, exist_ok=True)

                # 生成文件名
                file_hash = sha256(details_str.encode()).hexdigest()
                file_path = os.path.join(ARCHIVE_STORAGE_PATH, f"{file_hash}.json.gz")

                # 压缩并存储
                with open(file_path, "wb") as f:
                    compressed = zlib.compress(details_str.encode())
                    f.write(compressed)

                # 返回精简版和文件引用
                return {
                    "summary": "结果详情已归档，详见附带文件",
                    "file_path": file_path,
                    "size_bytes": len(details_str),
                    "compressed_size_bytes": len(compressed),
                    "hash": file_hash,
                }
        return details


class VulnerabilityRecord(Base, TimestampMixin):
    """漏洞记录表，存储发现的所有漏洞"""

    __tablename__ = "vulnerability_records"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    analysis_id = Column(
        String(36), ForeignKey("analysis_results.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_type = Column(String(255), nullable=False, index=True)
    severity = Column(
        Enum("critical", "high", "medium", "low", "info", name="severity_enum"),
        nullable=False,
        index=True,
    )
    title = Column(String(255), nullable=False)
    description = Column(Text)
    location = Column(String(512), index=True)
    component = Column(String(255), index=True)
    cve_id = Column(String(50), index=True)
    cvss_score = Column(Float)
    cwe_id = Column(String(50), index=True)
    impact = Column(Text)
    remediation = Column(Text)
    evidence = Column(Text)
    is_false_positive = Column(Boolean, default=False, index=True)
    is_verified = Column(Boolean, default=False, index=True)
    meta_info = Column(JSON)

    # 关系
    analysis_result = relationship("AnalysisResult", back_populates="vulnerabilities")

    # 优化索引
    __table_args__ = (
        Index("idx_vuln_analysis_type_severity", "analysis_id", "vulnerability_type", "severity"),
        Index("idx_vuln_component_severity", "component", "severity"),
        Index("idx_vuln_cve_cwe", "cve_id", "cwe_id"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "mysql_collate": "utf8mb4_unicode_ci",
        },
    )


class AnalysisCache(Base, TimestampMixin):
    """分析缓存表，用于存储分析结果缓存"""

    __tablename__ = "analysis_cache"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    cache_key = Column(String(255), nullable=False, unique=True, index=True)
    target_hash = Column(String(64), nullable=False, index=True)
    analysis_type = Column(String(50), nullable=False, index=True)
    analyzer_version = Column(String(50), nullable=False)
    result_id = Column(String(36), ForeignKey("analysis_results.id", ondelete="SET NULL"))
    is_valid = Column(Boolean, default=True, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    hits_count = Column(Integer, default=0)
    meta_info = Column(JSON)

    # 优化索引
    __table_args__ = (
        Index("idx_cache_target_type_valid", "target_hash", "analysis_type", "is_valid"),
        Index("idx_cache_expiration", "expires_at", "is_valid"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "mysql_collate": "utf8mb4_unicode_ci",
        },
    )


class SensitiveData(Base, TimestampMixin):
    """敏感数据表，用于存储加密的敏感信息"""

    __tablename__ = "sensitive_data"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    data_type = Column(String(50), nullable=False, index=True)
    reference_id = Column(String(255), nullable=False, index=True)
    encrypted_data = Column(LargeBinary, nullable=False)
    encryption_method = Column(String(50), nullable=False)
    iv = Column(String(255))  # 初始化向量
    access_level = Column(String(20), nullable=False, default="standard", index=True)
    last_accessed = Column(DateTime, index=True)
    access_count = Column(Integer, default=0)

    # 复合唯一约束，确保数据类型和引用ID的组合唯一
    __table_args__ = (
        UniqueConstraint("data_type", "reference_id", name="uq_sensitive_data_type_ref"),
        Index("idx_sensitive_data_type_access", "data_type", "access_level"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "mysql_collate": "utf8mb4_unicode_ci",
        },
    )


class DataPartition(Base):
    """数据分区元数据表，用于跟踪和管理表分区"""

    __tablename__ = "data_partitions"

    id = Column(Integer, primary_key=True)
    table_name = Column(String(255), nullable=False, index=True)
    partition_name = Column(String(255), nullable=False)
    start_date = Column(DateTime, nullable=False)
    end_date = Column(DateTime, nullable=False)
    is_active = Column(Boolean, default=True, index=True)
    is_archived = Column(Boolean, default=False, index=True)
    archive_path = Column(String(512))
    row_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # 复合唯一约束，确保表名和分区名的组合唯一
    __table_args__ = (
        UniqueConstraint("table_name", "partition_name", name="uq_partition_table_name"),
        Index("idx_partition_date_range", "table_name", "start_date", "end_date"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "mysql_collate": "utf8mb4_unicode_ci",
        },
    )


class BackupRecord(Base, TimestampMixin):
    """备份记录表，用于跟踪数据库备份历史"""

    __tablename__ = "backup_records"

    id = Column(Integer, primary_key=True)
    backup_type = Column(String(50), nullable=False, index=True)  # full, incremental, log
    backup_path = Column(String(512), nullable=False)
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    size_bytes = Column(Integer, nullable=False)
    status = Column(String(20), nullable=False, index=True)  # success, failed, in_progress
    error_message = Column(Text)
    checksum = Column(String(64))  # 备份文件校验和
    is_verified = Column(Boolean, default=False, index=True)
    retention_days = Column(Integer, default=30)

    # 索引
    __table_args__ = (
        Index("idx_backup_type_status", "backup_type", "status"),
        Index("idx_backup_retention", "created_at", "retention_days"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "mysql_collate": "utf8mb4_unicode_ci",
        },
    )


# 定义表关联对象，用于批量操作或复杂关系
analysis_tags = Table(
    "analysis_tags",
    Base.metadata,
    Column(
        "analysis_id",
        String(36),
        ForeignKey("analysis_results.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column("tag_name", String(255), primary_key=True),
    Column("created_at", DateTime, default=datetime.utcnow, nullable=False),
    Column("created_by", String(255)),
    Index("idx_tag_name", "tag_name"),
)
