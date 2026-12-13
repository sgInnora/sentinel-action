#!/usr/bin/env python3

"""
数据访问层
提供统一的数据存储和访问接口，替代MobSF的Django ORM
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from ..models.mobsf_native_models import (
    DatabaseManager,
    EnqueuedTask,
    RecentScans,
    StaticAnalyzerAndroid,
    StaticAnalyzerIOS,
)


class DataAccessLayer:
    """数据访问层 - 提供与MobSF兼容的接口"""

    def __init__(self, database_url: str = None) -> None:
        """初始化数据访问层"""
        self.logger = logging.getLogger(__name__)
        self.db_manager = DatabaseManager(database_url)

    # ========== 最近扫描记录 ==========

    def add_recent_scan(self, scan_info: Dict[str, Any]) -> bool:
        """添加最近扫描记录"""
        try:
            # 确保必要字段
            required_fields = ["md5", "file_name", "scan_type"]
            for field in required_fields:
                if field not in scan_info:
                    self.logger.error(f"Missing required field: {field}")
                    return False

            # 添加默认值
            scan_data = {
                "md5": scan_info["md5"],
                "analyzer": scan_info.get("analyzer", "native"),
                "scan_type": scan_info["scan_type"],
                "file_name": scan_info["file_name"],
                "app_name": scan_info.get("app_name", ""),
                "package_name": scan_info.get("package_name", ""),
                "version_name": scan_info.get("version_name", ""),
                "timestamp": datetime.now(),
                "scan_logs": scan_info.get("scan_logs", []),
            }

            self.db_manager.save_recent_scan(scan_data)
            self.logger.info(f"Added recent scan: {scan_info['md5']}")
            return True

        except Exception as e:
            self.logger.error(f"Failed to add recent scan: {e}")
            return False

    def get_recent_scan(self, md5: str) -> Optional[Dict[str, Any]]:
        """获取最近扫描记录"""
        try:
            scan = self.db_manager.get_recent_scan(md5)
            if scan:
                return scan.to_dict()
            return None
        except Exception as e:
            self.logger.error(f"Failed to get recent scan: {e}")
            return None

    def list_recent_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
        """列出最近扫描记录"""
        try:
            scans = self.db_manager.list_recent_scans(limit)
            return [scan.to_dict() for scan in scans]
        except Exception as e:
            self.logger.error(f"Failed to list recent scans: {e}")
            return []

    # ========== Android分析结果 ==========

    def save_android_analysis(self, analysis_data: Dict[str, Any]) -> bool:
        """保存Android分析结果"""
        try:
            # 确保MD5存在
            if "md5" not in analysis_data:
                self.logger.error("Missing MD5 hash")
                return False

            # 处理复杂数据类型，确保可序列化
            for key, value in analysis_data.items():
                if isinstance(value, (list, dict)) and not isinstance(value, str):
                    # 已经是正确的类型，不需要转换
                    pass
                elif isinstance(value, str) and key in [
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
                    # 尝试解析JSON字符串
                    try:
                        analysis_data[key] = json.loads(value)
                    except json.JSONDecodeError:
                        # 如果不是JSON，保持原样
                        pass

            self.db_manager.save_android_analysis(analysis_data)
            self.logger.info(f"Saved Android analysis: {analysis_data['md5']}")
            return True

        except Exception as e:
            self.logger.error(f"Failed to save Android analysis: {e}")
            return False

    def get_android_analysis(self, md5: str) -> Optional[Dict[str, Any]]:
        """获取Android分析结果"""
        try:
            analysis = self.db_manager.get_android_analysis(md5)
            if analysis:
                return analysis.to_dict()
            return None
        except Exception as e:
            self.logger.error(f"Failed to get Android analysis: {e}")
            return None

    # ========== 任务管理 ==========

    def create_task(self, task_info: Dict[str, Any]) -> Optional[str]:
        """创建任务"""
        try:
            session = self.db_manager.get_session()
            try:
                task = EnqueuedTask(
                    task_id=task_info.get("task_id", ""),
                    checksum=task_info.get("checksum", ""),
                    file_name=task_info.get("file_name", ""),
                    app_name=task_info.get("app_name", ""),
                    status="Enqueued",
                )
                session.add(task)
                session.commit()
                return task.task_id
            finally:
                self.db_manager.close_session(session)

        except Exception as e:
            self.logger.error(f"Failed to create task: {e}")
            return None

    def update_task_status(self, task_id: str, status: str, **kwargs: Any) -> bool:
        """更新任务状态"""
        try:
            session = self.db_manager.get_session()
            try:
                task = session.query(EnqueuedTask).filter_by(task_id=task_id).first()
                if task:
                    task.status = status
                    if status == "Started" and "started_at" not in kwargs:
                        task.started_at = datetime.now()
                    elif status == "Completed" and "completed_at" not in kwargs:
                        task.completed_at = datetime.now()

                    # 更新其他字段
                    for key, value in kwargs.items():
                        if hasattr(task, key):
                            setattr(task, key, value)

                    session.commit()
                    return True
                return False
            finally:
                self.db_manager.close_session(session)

        except Exception as e:
            self.logger.error(f"Failed to update task status: {e}")
            return False

    # ========== 数据转换辅助方法 ==========

    def convert_mobsf_to_native(
        self, mobsf_data: Dict[str, Any], model_type: str
    ) -> Dict[str, Any]:
        """将MobSF格式数据转换为原生格式"""
        if model_type == "android":
            # 映射字段名（MobSF使用大写，我们使用小写）
            field_mapping = {
                "FILE_NAME": "file_name",
                "APP_NAME": "app_name",
                "APP_TYPE": "app_type",
                "SIZE": "size",
                "MD5": "md5",
                "SHA1": "sha1",
                "SHA256": "sha256",
                "PACKAGE_NAME": "package_name",
                "MAIN_ACTIVITY": "main_activity",
                "EXPORTED_ACTIVITIES": "exported_activities",
                "BROWSABLE_ACTIVITIES": "browsable_activities",
                "ACTIVITIES": "activities",
                "RECEIVERS": "receivers",
                "PROVIDERS": "providers",
                "SERVICES": "services",
                "LIBRARIES": "libraries",
                "TARGET_SDK": "target_sdk",
                "MAX_SDK": "max_sdk",
                "MIN_SDK": "min_sdk",
                "VERSION_NAME": "version_name",
                "VERSION_CODE": "version_code",
                "ICON_PATH": "icon_path",
                "PERMISSIONS": "permissions",
                "MALWARE_PERMISSIONS": "malware_permissions",
                "CERTIFICATE_ANALYSIS": "certificate_analysis",
                "MANIFEST_ANALYSIS": "manifest_analysis",
                "BINARY_ANALYSIS": "binary_analysis",
                "FILE_ANALYSIS": "file_analysis",
                "ANDROID_API": "android_api",
                "CODE_ANALYSIS": "code_analysis",
                "NIAP_ANALYSIS": "niap_analysis",
                "PERMISSION_MAPPING": "permission_mapping",
                "URLS": "urls",
                "DOMAINS": "domains",
                "EMAILS": "emails",
                "STRINGS": "strings",
                "FIREBASE_URLS": "firebase_urls",
                "FILES": "files",
                "EXPORTED_COUNT": "exported_count",
                "APKID": "apkid",
                "QUARK": "quark",
                "TRACKERS": "trackers",
                "PLAYSTORE_DETAILS": "playstore_details",
                "NETWORK_SECURITY": "network_security",
                "SECRETS": "secrets",
                "SBOM": "sbom",
            }

            native_data = {}
            for mobsf_field, native_field in field_mapping.items():
                if mobsf_field in mobsf_data:
                    native_data[native_field] = mobsf_data[mobsf_field]

            return native_data

        return mobsf_data

    def convert_native_to_mobsf(
        self, native_data: Dict[str, Any], model_type: str
    ) -> Dict[str, Any]:
        """将原生格式数据转换为MobSF格式"""
        if model_type == "android":
            # 反向映射
            mobsf_data = {}
            for key, value in native_data.items():
                mobsf_key = key.upper()
                mobsf_data[mobsf_key] = value

            return mobsf_data

        return native_data

    # ========== 批量操作 ==========

    def bulk_save_android_analyses(self, analyses: List[Dict[str, Any]]) -> int:
        """批量保存Android分析结果"""
        success_count = 0
        for analysis in analyses:
            if self.save_android_analysis(analysis):
                success_count += 1

        self.logger.info(f"Bulk saved {success_count}/{len(analyses)} Android analyses")
        return success_count

    def delete_scan(self, md5: str) -> bool:
        """删除扫描记录（包括所有相关数据）"""
        try:
            return self.db_manager.delete_scan(md5)
        except Exception as e:
            self.logger.error(f"Failed to delete scan: {e}")
            return False

    def search_scans(self, query: str, limit: int = 50) -> List[Dict[str, Any]]:
        """搜索扫描记录"""
        try:
            session = self.db_manager.get_session()
            try:
                # 搜索包名或应用名包含查询字符串的记录
                scans = (
                    session.query(RecentScans)
                    .filter(
                        (RecentScans.package_name.contains(query))
                        | (RecentScans.app_name.contains(query))
                        | (RecentScans.file_name.contains(query))
                    )
                    .order_by(RecentScans.timestamp.desc())
                    .limit(limit)
                    .all()
                )

                return [scan.to_dict() for scan in scans]
            finally:
                self.db_manager.close_session(session)

        except Exception as e:
            self.logger.error(f"Failed to search scans: {e}")
            return []

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        try:
            session = self.db_manager.get_session()
            try:
                total_scans = session.query(RecentScans).count()
                android_scans = session.query(StaticAnalyzerAndroid).count()
                ios_scans = session.query(StaticAnalyzerIOS).count()

                # 获取最近7天的扫描数
                from datetime import timedelta

                seven_days_ago = datetime.now() - timedelta(days=7)
                recent_scans = (
                    session.query(RecentScans)
                    .filter(RecentScans.timestamp >= seven_days_ago)
                    .count()
                )

                return {
                    "total_scans": total_scans,
                    "android_scans": android_scans,
                    "ios_scans": ios_scans,
                    "recent_scans_7d": recent_scans,
                    "database_type": "SQLAlchemy (Native)",
                }
            finally:
                self.db_manager.close_session(session)

        except Exception as e:
            self.logger.error(f"Failed to get statistics: {e}")
            return {}


# 全局数据访问层实例
data_access = DataAccessLayer()
