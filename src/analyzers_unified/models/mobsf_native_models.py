#!/usr/bin/env python3

"""
MobSF原生数据模型
将Django模型转换为SQLAlchemy模型，支持原生集成
"""

import json
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.sql import func


# 创建基类
Base = declarative_base()


class Permission(Enum):
    """权限枚举"""

    SCAN = "can_scan"
    SUPPRESS = "can_suppress"
    DELETE = "can_delete"


class RecentScans(Base):
    """最近扫描记录模型"""

    __tablename__ = "recent_scans"

    # 主键使用MD5
    md5 = Column("md5", String(32), primary_key=True)

    # 基本信息
    analyzer = Column("analyzer", String(50), default="")
    scan_type = Column("scan_type", String(10), default="")
    file_name = Column("file_name", String(260), default="")
    app_name = Column("app_name", String(260), default="")
    package_name = Column("package_name", String(260), default="")
    version_name = Column("version_name", String(50), default="")

    # 时间戳
    timestamp = Column("timestamp", DateTime, default=datetime.now)

    # 扫描日志 - 使用JSON类型
    scan_logs = Column("scan_logs", JSON, default=list)

    # 索引
    __table_args__ = (
        Index("idx_recent_scans_timestamp", "timestamp"),
        Index("idx_recent_scans_package_name", "package_name"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "md5": self.md5,
            "analyzer": self.analyzer,
            "scan_type": self.scan_type,
            "file_name": self.file_name,
            "app_name": self.app_name,
            "package_name": self.package_name,
            "version_name": self.version_name,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "scan_logs": self.scan_logs or [],
        }


class StaticAnalyzerAndroid(Base):
    """Android静态分析结果模型"""

    __tablename__ = "static_analyzer_android"

    # 主键
    md5 = Column("md5", String(32), primary_key=True)

    # 文件信息
    file_name = Column("file_name", String(260), default="")
    app_name = Column("app_name", String(255), default="")
    app_type = Column("app_type", String(20), default="")
    size = Column("size", String(50), default="")
    sha1 = Column("sha1", String(40), default="")
    sha256 = Column("sha256", String(64), default="")

    # 应用信息
    package_name = Column("package_name", Text, default="")
    main_activity = Column("main_activity", Text, default="")
    exported_activities = Column("exported_activities", JSON, default=list)
    browsable_activities = Column("browsable_activities", JSON, default=dict)
    activities = Column("activities", JSON, default=list)
    receivers = Column("receivers", JSON, default=list)
    providers = Column("providers", JSON, default=list)
    services = Column("services", JSON, default=list)
    libraries = Column("libraries", JSON, default=list)

    # SDK版本
    target_sdk = Column("target_sdk", String(50), default="")
    max_sdk = Column("max_sdk", String(50), default="")
    min_sdk = Column("min_sdk", String(50), default="")
    version_name = Column("version_name", String(100), default="")
    version_code = Column("version_code", String(50), default="")

    # 图标路径
    icon_path = Column("icon_path", Text, default="")

    # 分析结果 - 使用JSON存储复杂数据
    permissions = Column("permissions", JSON, default=dict)
    malware_permissions = Column("malware_permissions", JSON, default=dict)
    certificate_analysis = Column("certificate_analysis", JSON, default=dict)
    manifest_analysis = Column("manifest_analysis", JSON, default=list)
    binary_analysis = Column("binary_analysis", JSON, default=list)
    file_analysis = Column("file_analysis", JSON, default=list)
    android_api = Column("android_api", JSON, default=dict)
    code_analysis = Column("code_analysis", JSON, default=dict)
    niap_analysis = Column("niap_analysis", JSON, default=dict)
    permission_mapping = Column("permission_mapping", JSON, default=dict)

    # 提取的数据
    urls = Column("urls", JSON, default=list)
    domains = Column("domains", JSON, default=dict)
    emails = Column("emails", JSON, default=list)
    strings = Column("strings", JSON, default=dict)
    firebase_urls = Column("firebase_urls", JSON, default=list)
    files = Column("files", JSON, default=list)

    # 其他分析
    exported_count = Column("exported_count", JSON, default=dict)
    apkid = Column("apkid", JSON, default=dict)
    quark = Column("quark", JSON, default=list)
    trackers = Column("trackers", JSON, default=dict)
    playstore_details = Column("playstore_details", JSON, default=dict)
    network_security = Column("network_security", JSON, default=list)
    secrets = Column("secrets", JSON, default=list)
    sbom = Column("sbom", JSON, default=dict)

    # 创建时间
    created_at = Column("created_at", DateTime, server_default=func.now())
    updated_at = Column("updated_at", DateTime, onupdate=func.now())

    # 索引
    __table_args__ = (
        Index("idx_android_package_name", "package_name"),
        Index("idx_android_created_at", "created_at"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "md5": self.md5,
            "file_name": self.file_name,
            "app_name": self.app_name,
            "app_type": self.app_type,
            "size": self.size,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "package_name": self.package_name,
            "main_activity": self.main_activity,
            "exported_activities": self.exported_activities or [],
            "browsable_activities": self.browsable_activities or {},
            "activities": self.activities or [],
            "receivers": self.receivers or [],
            "providers": self.providers or [],
            "services": self.services or [],
            "libraries": self.libraries or [],
            "target_sdk": self.target_sdk,
            "max_sdk": self.max_sdk,
            "min_sdk": self.min_sdk,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "icon_path": self.icon_path,
            "permissions": self.permissions or {},
            "malware_permissions": self.malware_permissions or {},
            "certificate_analysis": self.certificate_analysis or {},
            "manifest_analysis": self.manifest_analysis or [],
            "binary_analysis": self.binary_analysis or [],
            "file_analysis": self.file_analysis or [],
            "android_api": self.android_api or {},
            "code_analysis": self.code_analysis or {},
            "niap_analysis": self.niap_analysis or {},
            "permission_mapping": self.permission_mapping or {},
            "urls": self.urls or [],
            "domains": self.domains or {},
            "emails": self.emails or [],
            "strings": self.strings or {},
            "firebase_urls": self.firebase_urls or [],
            "files": self.files or [],
            "exported_count": self.exported_count or {},
            "apkid": self.apkid or {},
            "quark": self.quark or [],
            "trackers": self.trackers or {},
            "playstore_details": self.playstore_details or {},
            "network_security": self.network_security or [],
            "secrets": self.secrets or [],
            "sbom": self.sbom or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class StaticAnalyzerIOS(Base):
    """iOS静态分析结果模型"""

    __tablename__ = "static_analyzer_ios"

    # 主键
    md5 = Column("md5", String(32), primary_key=True)

    # 文件信息
    file_name = Column("file_name", String(255), default="")
    app_name = Column("app_name", String(255), default="")
    app_type = Column("app_type", String(20), default="")
    size = Column("size", String(50), default="")
    sha1 = Column("sha1", String(40), default="")
    sha256 = Column("sha256", String(64), default="")

    # iOS特定信息
    build = Column("build", Text, default="")
    app_version = Column("app_version", String(100), default="")
    sdk_name = Column("sdk_name", String(50), default="")
    platform = Column("platform", String(50), default="")
    min_os_version = Column("min_os_version", String(50), default="")
    bundle_id = Column("bundle_id", Text, default="")
    bundle_url_types = Column("bundle_url_types", JSON, default=list)
    bundle_supported_platforms = Column("bundle_supported_platforms", JSON, default=list)
    icon_path = Column("icon_path", Text, default="")

    # 分析结果
    info_plist = Column("info_plist", JSON, default=dict)
    binary_info = Column("binary_info", JSON, default=dict)
    permissions = Column("permissions", JSON, default=dict)
    ats_analysis = Column("ats_analysis", JSON, default=list)
    binary_analysis = Column("binary_analysis", JSON, default=list)
    macho_analysis = Column("macho_analysis", JSON, default=dict)
    dylib_analysis = Column("dylib_analysis", JSON, default=list)
    framework_analysis = Column("framework_analysis", JSON, default=list)
    ios_api = Column("ios_api", JSON, default=dict)
    code_analysis = Column("code_analysis", JSON, default=dict)
    file_analysis = Column("file_analysis", JSON, default=list)
    libraries = Column("libraries", JSON, default=list)
    files = Column("files", JSON, default=list)

    # 提取的数据
    urls = Column("urls", JSON, default=list)
    domains = Column("domains", JSON, default=dict)
    emails = Column("emails", JSON, default=list)
    strings = Column("strings", JSON, default=list)
    firebase_urls = Column("firebase_urls", JSON, default=list)

    # 商店信息
    appstore_details = Column("appstore_details", JSON, default=dict)
    secrets = Column("secrets", JSON, default=list)
    trackers = Column("trackers", JSON, default=dict)

    # 时间戳
    created_at = Column("created_at", DateTime, server_default=func.now())
    updated_at = Column("updated_at", DateTime, onupdate=func.now())

    # 索引
    __table_args__ = (
        Index("idx_ios_bundle_id", "bundle_id"),
        Index("idx_ios_created_at", "created_at"),
    )


class SuppressFindings(Base):
    """发现抑制模型"""

    __tablename__ = "suppress_findings"

    id = Column("id", Integer, primary_key=True, autoincrement=True)
    package_name = Column("package_name", String(260), default="")
    suppress_rule_id = Column("suppress_rule_id", JSON, default=list)
    suppress_files = Column("suppress_files", JSON, default=dict)
    suppress_type = Column("suppress_type", Text, default="")

    # 时间戳
    created_at = Column("created_at", DateTime, server_default=func.now())

    # 索引
    __table_args__ = (Index("idx_suppress_package", "package_name"),)


class EnqueuedTask(Base):
    """队列任务模型"""

    __tablename__ = "enqueued_tasks"

    id = Column("id", Integer, primary_key=True, autoincrement=True)
    task_id = Column("task_id", String(255))
    checksum = Column("checksum", String(255))
    file_name = Column("file_name", String(255))
    created_at = Column("created_at", DateTime, server_default=func.now())
    status = Column("status", String(255), default="Enqueued")
    started_at = Column("started_at", DateTime, nullable=True)
    completed_at = Column("completed_at", DateTime, nullable=True)
    app_name = Column("app_name", String(255), default="")

    # 索引
    __table_args__ = (
        Index("idx_task_id", "task_id"),
        Index("idx_task_checksum", "checksum"),
        Index("idx_task_status", "status"),
    )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "task_id": self.task_id,
            "checksum": self.checksum,
            "file_name": self.file_name,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "status": self.status,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "app_name": self.app_name,
        }


# 数据库管理类
class DatabaseManager:
    """数据库管理器"""

    def __init__(self, database_url: str = None) -> None:
        """初始化数据库管理器"""
        if not database_url:
            # 默认使用SQLite
            database_url = "sqlite:///mobsf_native.db"

        self.engine = create_engine(database_url, echo=False)
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)

        # 创建所有表
        Base.metadata.create_all(bind=self.engine)

    def get_session(self) -> Session:
        """获取数据库会话"""
        return self.SessionLocal()

    def close_session(self, session: Session) -> None:
        """关闭数据库会话"""
        session.close()

    def save_recent_scan(self, scan_data: Dict[str, Any]) -> RecentScans:
        """保存最近扫描记录"""
        session = self.get_session()
        try:
            scan = RecentScans(**scan_data)
            scan = session.merge(scan)  # 使用merge处理主键冲突
            session.commit()
            return scan
        finally:
            self.close_session(session)

    def get_recent_scan(self, md5: str) -> Optional[RecentScans]:
        """获取最近扫描记录"""
        session = self.get_session()
        try:
            return session.query(RecentScans).filter_by(md5=md5).first()
        finally:
            self.close_session(session)

    def save_android_analysis(self, analysis_data: Dict[str, Any]) -> StaticAnalyzerAndroid:
        """保存Android分析结果"""
        session = self.get_session()
        try:
            # 处理JSON字段
            for field in [
                "exported_activities",
                "browsable_activities",
                "activities",
                "receivers",
                "providers",
                "services",
                "libraries",
                "permissions",
                "malware_permissions",
                "certificate_analysis",
                "manifest_analysis",
                "binary_analysis",
                "file_analysis",
                "android_api",
                "code_analysis",
                "niap_analysis",
                "permission_mapping",
                "urls",
                "domains",
                "emails",
                "strings",
                "firebase_urls",
                "files",
                "exported_count",
                "apkid",
                "quark",
                "trackers",
                "playstore_details",
                "network_security",
                "secrets",
                "sbom",
            ]:
                if field in analysis_data and isinstance(analysis_data[field], str):
                    try:
                        analysis_data[field] = json.loads(analysis_data[field])
                    except json.JSONDecodeError:
                        pass

            analysis = StaticAnalyzerAndroid(**analysis_data)
            analysis = session.merge(analysis)
            session.commit()
            return analysis
        finally:
            self.close_session(session)

    def get_android_analysis(self, md5: str) -> Optional[StaticAnalyzerAndroid]:
        """获取Android分析结果"""
        session = self.get_session()
        try:
            return session.query(StaticAnalyzerAndroid).filter_by(md5=md5).first()
        finally:
            self.close_session(session)

    def list_recent_scans(self, limit: int = 10) -> List[RecentScans]:
        """列出最近的扫描"""
        session = self.get_session()
        try:
            return (
                session.query(RecentScans).order_by(RecentScans.timestamp.desc()).limit(limit).all()
            )
        finally:
            self.close_session(session)

    def delete_scan(self, md5: str) -> bool:
        """删除扫描记录"""
        session = self.get_session()
        try:
            # 删除相关记录
            session.query(RecentScans).filter_by(md5=md5).delete()
            session.query(StaticAnalyzerAndroid).filter_by(md5=md5).delete()
            session.query(StaticAnalyzerIOS).filter_by(md5=md5).delete()
            session.commit()
            return True
        except Exception:
            session.rollback()
            return False
        finally:
            self.close_session(session)


# 全局数据库管理器实例
db_manager = DatabaseManager()
