"""
知识收集器模块

提供从各种来源收集和组织知识的功能。
包括APK下载、代码仓库、安全公告和文档等内容的收集。
"""

from .apk_download_collector import APKDownloadCollector


__all__ = ["APKDownloadCollector"]
