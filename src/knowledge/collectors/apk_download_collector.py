#!/usr/bin/env python3
"""
APK 下载收集器
------------

自动从各大应用商店和下载站收集APK文件。
支持基于应用名称、类别、行业和流行度的定向抓取。
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.parse
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Union

import requests
from bs4 import BeautifulSoup

from ...utils.duckduckgo_api import DuckDuckGoAPI
from ...utils.file_utils import download_file, get_apk_info, verify_apk
from .base import CollectionTask, DataCollector, TaskStatus


# 配置日志记录
logger = logging.getLogger(__name__)


class APKDownloadCollector(DataCollector):
    """自动从各种来源下载APK文件的收集器"""

    def __init__(self, base_dir: str, config: Dict[str, Any] = None) -> None:
        """
        初始化APK下载收集器

        Args:
            base_dir: 基础目录
            config: 配置
        """
        super().__init__("apk_download_collector", base_dir, config)

        # 设置APK下载目录
        self.apk_download_dir = os.path.join(self.data_dir, "apk_downloads")
        os.makedirs(self.apk_download_dir, exist_ok=True)

        # 初始化DuckDuckGo API
        cache_dir = os.path.join(self.base_dir, "cache")
        self.api = DuckDuckGoAPI(
            cache_dir=cache_dir,
            rate_limit=self.config.get("rate_limit", 0.5),
            timeout=self.config.get("timeout", 60),
            max_retries=self.config.get("max_retries", 3),
        )

        # 加载下载记录
        self.download_record_path = os.path.join(self.data_dir, "apk_download_record.json")
        self.download_record = self._load_download_record()

        # 初始化APK下载站点列表
        self.apk_sites = [
            "apkpure.com",
            "apkmirror.com",
            "apkmonk.com",
            "apkcombo.com",
            "androidapksfree.com",
            "m.apkpure.com",
            "apk.support",
            "en.uptodown.com/android",
            "apkfollow.com",
        ]

        # 行业分类映射
        self.industry_categories = {
            "banking": ["banking", "finance", "payment", "wallet", "money", "investment"],
            "social": ["social", "messenger", "chat", "dating", "community"],
            "shopping": ["shopping", "ecommerce", "store", "retail", "marketplace"],
            "travel": ["travel", "booking", "hotel", "flight", "transportation"],
            "healthcare": ["healthcare", "medical", "health", "fitness", "doctor"],
            "news": ["news", "media", "magazine", "newspaper"],
            "education": ["education", "learning", "school", "study", "course"],
            "entertainment": ["entertainment", "music", "video", "movie", "game"],
            "productivity": ["productivity", "office", "document", "calendar", "note"],
            "security": ["security", "vpn", "antivirus", "password", "authentication"],
        }

        logger.info(f"APK下载收集器初始化完成，基础目录: {base_dir}")

    def get_supported_task_types(self) -> List[str]:
        """获取支持的任务类型"""
        return [
            "download_apk_by_name",
            "download_apk_by_industry",
            "download_top_apks",
            "download_apk_by_url",
            "download_similar_apks",
        ]

    def collect(self, task: CollectionTask) -> Dict[str, Any]:
        """
        执行APK下载收集任务

        Args:
            task: 收集任务

        Returns:
            收集结果
        """
        # 更新任务状态
        task.update_status(TaskStatus.RUNNING)
        task.update_progress(0.1)
        self.log_task_progress(task, f"开始执行APK下载任务: {task.task_type}")

        try:
            # 根据任务类型执行不同的下载方法
            if task.task_type == "download_apk_by_name":
                result = self._download_apk_by_name(task)
            elif task.task_type == "download_apk_by_industry":
                result = self._download_apk_by_industry(task)
            elif task.task_type == "download_top_apks":
                result = self._download_top_apks(task)
            elif task.task_type == "download_apk_by_url":
                result = self._download_apk_by_url(task)
            elif task.task_type == "download_similar_apks":
                result = self._download_similar_apks(task)
            else:
                raise ValueError(f"不支持的任务类型: {task.task_type}")

            # 更新任务状态
            task.update_status(TaskStatus.COMPLETED, result=result)
            task.update_progress(1.0)
            self.log_task_progress(task, f"APK下载任务完成: {task.task_type}")

            # 保存任务结果
            self.save_task_result(task)

            return result

        except Exception as e:
            logger.error(f"APK下载任务失败: {e!s}", exc_info=True)
            task.update_status(TaskStatus.FAILED, error=str(e))
            self.log_task_progress(task, f"任务失败: {e!s}")
            return {"error": str(e)}

    def _download_apk_by_name(self, task: CollectionTask) -> Dict[str, Any]:
        """
        根据应用名称下载APK

        Args:
            task: 收集任务

        Returns:
            下载结果
        """
        # 获取任务参数
        app_name = task.parameters.get("app_name", "")
        version = task.parameters.get("version", "latest")
        max_results = task.parameters.get("max_results", 1)
        force_download = task.parameters.get("force_download", False)

        if not app_name:
            raise ValueError("应用名称不能为空")

        self.log_task_progress(task, f"根据名称搜索APK: {app_name}")
        task.update_progress(0.2)

        # 构建搜索查询
        search_query = f"{app_name} APK download"

        # 特定版本搜索
        if version.lower() != "latest":
            search_query += f" version {version}"

        # 执行搜索
        search_results = []
        for site in self.apk_sites:
            self.log_task_progress(task, f"在 {site} 搜索 {app_name}")

            site_results = self.api.search_by_site(
                query=search_query,
                site=site,
                max_results=max_results * 3,  # 多搜索一些候选结果
            )

            # 过滤结果
            for result in site_results:
                url = result.get("url", "")
                title = result.get("title", "")

                # 检查URL和标题是否与APK相关
                if self._is_valid_apk_page(url, title, app_name):
                    search_results.append(result)

            # 如果已经找到足够的结果，跳出循环
            if len(search_results) >= max_results:
                break

        task.update_progress(0.4)

        # 如果没有找到结果，尝试一般搜索
        if not search_results:
            self.log_task_progress(task, "在特定站点未找到结果，尝试一般搜索")

            general_results = self.api.search(query=search_query, max_results=max_results * 5)

            # 过滤结果
            for result in general_results:
                url = result.get("url", "")
                title = result.get("title", "")

                # 检查URL和标题是否与APK相关
                if self._is_valid_apk_page(url, title, app_name):
                    search_results.append(result)

                # 如果已经找到足够的结果，跳出循环
                if len(search_results) >= max_results:
                    break

        # 如果仍未找到结果
        if not search_results:
            self.log_task_progress(task, f"未找到任何APK下载页面: {app_name}")
            return {
                "app_name": app_name,
                "success": False,
                "error": "未找到任何APK下载页面",
                "downloaded_apks": [],
            }

        task.update_progress(0.6)

        # 开始下载找到的APK
        downloaded_apks = []

        for i, result in enumerate(search_results[:max_results]):
            url = result.get("url", "")
            title = result.get("title", "")

            # 计算进度
            download_progress = 0.6 + (0.4 * ((i + 1) / max_results))
            task.update_progress(download_progress)

            self.log_task_progress(task, f"尝试从 {url} 下载 APK ({i + 1}/{max_results})")

            try:
                # 从下载页面获取直接下载链接
                download_url = self._extract_download_url(url)

                if not download_url:
                    self.log_task_progress(task, f"无法从页面提取下载链接: {url}")
                    continue

                # 生成保存路径
                sanitized_name = re.sub(r"[^\w\-_.]", "_", app_name)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"{sanitized_name}_{timestamp}.apk"
                save_path = os.path.join(self.apk_download_dir, filename)

                # 检查是否已下载过
                if not force_download and self._is_already_downloaded(app_name, download_url):
                    self.log_task_progress(task, f"APK已经下载过: {app_name}")

                    # 获取之前下载的路径
                    previous_path = self._get_previous_download_path(app_name, download_url)

                    if previous_path and os.path.exists(previous_path):
                        # 添加到结果中
                        downloaded_apks.append(
                            {
                                "app_name": app_name,
                                "version": self._extract_version_from_title(title) or "unknown",
                                "url": url,
                                "download_url": download_url,
                                "save_path": previous_path,
                                "download_time": self._get_previous_download_time(
                                    app_name, download_url
                                ),
                                "already_existed": True,
                            }
                        )
                        continue

                # 下载APK
                success, message = download_file(download_url, save_path)

                if not success:
                    self.log_task_progress(task, f"下载失败: {message}")
                    continue

                # 验证APK
                is_valid, apk_info = verify_apk(save_path)

                if not is_valid:
                    self.log_task_progress(task, "下载的文件不是有效的APK")
                    # 删除无效文件
                    if os.path.exists(save_path):
                        os.remove(save_path)
                    continue

                # 记录下载
                self._record_download(app_name, download_url, save_path, apk_info)

                # 添加到结果
                downloaded_apks.append(
                    {
                        "app_name": app_name,
                        "version": apk_info.get("version", "unknown"),
                        "package": apk_info.get("package", "unknown"),
                        "url": url,
                        "download_url": download_url,
                        "save_path": save_path,
                        "size": os.path.getsize(save_path),
                        "download_time": datetime.now().isoformat(),
                        "already_existed": False,
                    }
                )

                self.log_task_progress(task, f"成功下载APK: {os.path.basename(save_path)}")

            except Exception as e:
                logger.error(f"APK下载出错 {url}: {e!s}")
                self.log_task_progress(task, f"下载出错: {e!s}")

        # 返回结果
        return {
            "app_name": app_name,
            "version_requested": version,
            "success": len(downloaded_apks) > 0,
            "total_found": len(search_results),
            "total_downloaded": len(downloaded_apks),
            "downloaded_apks": downloaded_apks,
        }

    def _download_apk_by_industry(self, task: CollectionTask) -> Dict[str, Any]:
        """
        根据行业分类下载APK

        Args:
            task: 收集任务

        Returns:
            下载结果
        """
        # 获取任务参数
        industry = task.parameters.get("industry", "")
        max_apps = task.parameters.get("max_apps", 5)
        max_per_app = task.parameters.get("max_per_app", 1)
        force_download = task.parameters.get("force_download", False)

        if not industry:
            raise ValueError("行业分类不能为空")

        # 检查行业是否在预定义分类中
        if industry not in self.industry_categories:
            industry_list = list(self.industry_categories.keys())
            raise ValueError(
                f"不支持的行业分类: {industry}。支持的分类: {', '.join(industry_list)}"
            )

        self.log_task_progress(task, f"根据行业分类搜索APK: {industry}")
        task.update_progress(0.1)

        # 获取行业关键词
        industry_keywords = self.industry_categories[industry]

        # 构建搜索查询
        search_queries = [
            f"top {keyword} apps android download APK" for keyword in industry_keywords
        ]

        # 执行搜索
        app_candidates = set()

        for i, query in enumerate(search_queries):
            # 更新进度
            search_progress = 0.1 + (0.2 * ((i + 1) / len(search_queries)))
            task.update_progress(search_progress)
            self.log_task_progress(task, f"搜索: {query}")

            # 普通搜索
            search_results = self.api.search(query=query, max_results=10)

            # 从搜索结果中提取应用名称
            for result in search_results:
                title = result.get("title", "")
                app_name = self._extract_app_name_from_title(title)

                if app_name:
                    app_candidates.add(app_name)

        task.update_progress(0.3)

        # 筛选最终的应用列表
        app_list = list(app_candidates)[:max_apps]

        self.log_task_progress(task, f"找到 {len(app_list)} 个相关应用")

        # 下载每个应用
        downloaded_results = []

        for i, app_name in enumerate(app_list):
            # 更新进度
            download_progress = 0.3 + (0.7 * ((i + 1) / len(app_list)))
            task.update_progress(download_progress)

            try:
                # 创建下载子任务
                subtask = CollectionTask(
                    task_type="download_apk_by_name",
                    parameters={
                        "app_name": app_name,
                        "max_results": max_per_app,
                        "force_download": force_download,
                    },
                    description=f"下载 {industry} 行业应用: {app_name}",
                )

                # 执行下载
                self.log_task_progress(task, f"下载应用 ({i + 1}/{len(app_list)}): {app_name}")
                download_result = self._download_apk_by_name(subtask)

                # 添加到结果
                downloaded_results.append(
                    {
                        "app_name": app_name,
                        "success": download_result.get("success", False),
                        "downloaded_count": download_result.get("total_downloaded", 0),
                        "details": download_result,
                    }
                )

            except Exception as e:
                logger.error(f"下载应用 {app_name} 失败: {e!s}")
                self.log_task_progress(task, f"下载应用 {app_name} 失败: {e!s}")

                downloaded_results.append({"app_name": app_name, "success": False, "error": str(e)})

        # 统计结果
        successful_apps = sum(1 for r in downloaded_results if r.get("success", False))
        total_downloaded = sum(r.get("downloaded_count", 0) for r in downloaded_results)

        # 返回结果
        return {
            "industry": industry,
            "keywords": industry_keywords,
            "total_apps_found": len(app_list),
            "successful_apps": successful_apps,
            "total_downloaded": total_downloaded,
            "results": downloaded_results,
        }

    def _download_top_apks(self, task: CollectionTask) -> Dict[str, Any]:
        """
        下载热门APK

        Args:
            task: 收集任务

        Returns:
            下载结果
        """
        # 获取任务参数
        category = task.parameters.get("category", "all")
        max_apps = task.parameters.get("max_apps", 10)
        max_per_app = task.parameters.get("max_per_app", 1)
        force_download = task.parameters.get("force_download", False)

        self.log_task_progress(task, f"搜索热门APK，类别: {category}")
        task.update_progress(0.1)

        # 构建搜索查询
        if category.lower() == "all":
            search_query = "top popular android apps download APK"
        else:
            search_query = f"top popular {category} android apps download APK"

        # 执行搜索
        search_results = []

        # 在APK下载站点搜索
        for site in self.apk_sites:
            self.log_task_progress(task, f"在 {site} 搜索热门应用")

            site_results = self.api.search_by_site(
                query=search_query,
                site=site,
                max_results=max_apps * 2,  # 多搜索一些候选结果
            )

            search_results.extend(site_results)

            # 如果已经有足够多的结果，停止搜索
            if len(search_results) >= max_apps * 3:
                break

        task.update_progress(0.3)

        # 从搜索结果中提取应用名称
        app_candidates = set()

        for result in search_results:
            title = result.get("title", "")
            app_name = self._extract_app_name_from_title(title)

            if app_name:
                app_candidates.add(app_name)

        # 筛选最终的应用列表
        app_list = list(app_candidates)[:max_apps]

        self.log_task_progress(task, f"找到 {len(app_list)} 个热门应用")

        # 下载每个应用
        downloaded_results = []

        for i, app_name in enumerate(app_list):
            # 更新进度
            download_progress = 0.3 + (0.7 * ((i + 1) / len(app_list)))
            task.update_progress(download_progress)

            try:
                # 创建下载子任务
                subtask = CollectionTask(
                    task_type="download_apk_by_name",
                    parameters={
                        "app_name": app_name,
                        "max_results": max_per_app,
                        "force_download": force_download,
                    },
                    description=f"下载热门应用: {app_name}",
                )

                # 执行下载
                self.log_task_progress(task, f"下载应用 ({i + 1}/{len(app_list)}): {app_name}")
                download_result = self._download_apk_by_name(subtask)

                # 添加到结果
                downloaded_results.append(
                    {
                        "app_name": app_name,
                        "success": download_result.get("success", False),
                        "downloaded_count": download_result.get("total_downloaded", 0),
                        "details": download_result,
                    }
                )

            except Exception as e:
                logger.error(f"下载应用 {app_name} 失败: {e!s}")
                self.log_task_progress(task, f"下载应用 {app_name} 失败: {e!s}")

                downloaded_results.append({"app_name": app_name, "success": False, "error": str(e)})

        # 统计结果
        successful_apps = sum(1 for r in downloaded_results if r.get("success", False))
        total_downloaded = sum(r.get("downloaded_count", 0) for r in downloaded_results)

        # 返回结果
        return {
            "category": category,
            "total_apps_found": len(app_list),
            "successful_apps": successful_apps,
            "total_downloaded": total_downloaded,
            "results": downloaded_results,
        }

    def _download_apk_by_url(self, task: CollectionTask) -> Dict[str, Any]:
        """
        通过URL下载APK

        Args:
            task: 收集任务

        Returns:
            下载结果
        """
        # 获取任务参数
        url = task.parameters.get("url", "")
        app_name = task.parameters.get("app_name", "")
        force_download = task.parameters.get("force_download", False)

        if not url:
            raise ValueError("下载URL不能为空")

        self.log_task_progress(task, f"通过URL下载APK: {url}")
        task.update_progress(0.2)

        # 如果是下载页面，获取直接下载链接
        if not url.lower().endswith(".apk"):
            self.log_task_progress(task, "获取直接下载链接")
            download_url = self._extract_download_url(url)

            if not download_url:
                self.log_task_progress(task, "无法从页面提取下载链接")
                return {"url": url, "success": False, "error": "无法从页面提取下载链接"}
        else:
            download_url = url

        task.update_progress(0.4)

        # 确定应用名称
        if not app_name:
            # 从URL尝试提取
            app_name = self._extract_app_name_from_url(url)

            if not app_name:
                # 使用URL的一部分作为名称
                parsed_url = urllib.parse.urlparse(url)
                path_parts = parsed_url.path.split("/")

                for part in path_parts:
                    if part and part.lower() not in ["apk", "download", "app", "file", "get"]:
                        app_name = part
                        break

                if not app_name:
                    app_name = "unknown_app"

        # 生成保存路径
        sanitized_name = re.sub(r"[^\w\-_.]", "_", app_name)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{sanitized_name}_{timestamp}.apk"
        save_path = os.path.join(self.apk_download_dir, filename)

        # 检查是否已下载过
        if not force_download and self._is_already_downloaded(app_name, download_url):
            self.log_task_progress(task, f"APK已经下载过: {app_name}")

            # 获取之前下载的路径
            previous_path = self._get_previous_download_path(app_name, download_url)

            if previous_path and os.path.exists(previous_path):
                # 获取APK信息
                _, apk_info = verify_apk(previous_path)

                # 返回结果
                return {
                    "app_name": app_name,
                    "url": url,
                    "download_url": download_url,
                    "success": True,
                    "save_path": previous_path,
                    "size": os.path.getsize(previous_path),
                    "package": apk_info.get("package", "unknown"),
                    "version": apk_info.get("version", "unknown"),
                    "download_time": self._get_previous_download_time(app_name, download_url),
                    "already_existed": True,
                }

        self.log_task_progress(task, f"下载APK: {download_url}")
        task.update_progress(0.6)

        # 下载APK
        success, message = download_file(download_url, save_path)

        if not success:
            self.log_task_progress(task, f"下载失败: {message}")
            return {
                "app_name": app_name,
                "url": url,
                "download_url": download_url,
                "success": False,
                "error": message,
            }

        task.update_progress(0.8)

        # 验证APK
        is_valid, apk_info = verify_apk(save_path)

        if not is_valid:
            self.log_task_progress(task, "下载的文件不是有效的APK")
            # 删除无效文件
            if os.path.exists(save_path):
                os.remove(save_path)

            return {
                "app_name": app_name,
                "url": url,
                "download_url": download_url,
                "success": False,
                "error": "下载的文件不是有效的APK",
            }

        # 记录下载
        self._record_download(app_name, download_url, save_path, apk_info)

        self.log_task_progress(task, f"成功下载APK: {os.path.basename(save_path)}")

        # 返回结果
        return {
            "app_name": app_name,
            "url": url,
            "download_url": download_url,
            "success": True,
            "save_path": save_path,
            "size": os.path.getsize(save_path),
            "package": apk_info.get("package", "unknown"),
            "version": apk_info.get("version", "unknown"),
            "download_time": datetime.now().isoformat(),
            "already_existed": False,
        }

    def _download_similar_apks(self, task: CollectionTask) -> Dict[str, Any]:
        """
        下载与指定应用类似的APK

        Args:
            task: 收集任务

        Returns:
            下载结果
        """
        # 获取任务参数
        app_name = task.parameters.get("app_name", "")
        package_name = task.parameters.get("package_name", "")
        max_similar_apps = task.parameters.get("max_similar_apps", 5)
        max_per_app = task.parameters.get("max_per_app", 1)
        force_download = task.parameters.get("force_download", False)

        if not app_name and not package_name:
            raise ValueError("应用名称或包名必须提供一个")

        # 如果只提供了包名，尝试找出应用名称
        if package_name and not app_name:
            # 根据包名查找应用名称
            for record in self.download_record.values():
                if record.get("package") == package_name:
                    app_name = record.get("app_name", "")
                    break

            if not app_name:
                # 使用包名的一部分作为应用名称
                parts = package_name.split(".")
                if len(parts) > 2:
                    app_name = parts[-1]
                else:
                    app_name = package_name

        self.log_task_progress(task, f"搜索与 {app_name} 类似的应用")
        task.update_progress(0.1)

        # 构建搜索查询
        search_queries = [
            f"apps similar to {app_name} alternative",
            f"apps like {app_name} download",
            f"{app_name} competitors apps",
        ]

        # 执行搜索
        similar_app_candidates = set()

        for i, query in enumerate(search_queries):
            # 更新进度
            search_progress = 0.1 + (0.2 * ((i + 1) / len(search_queries)))
            task.update_progress(search_progress)
            self.log_task_progress(task, f"搜索: {query}")

            # 执行搜索
            search_results = self.api.search(query=query, max_results=20)

            # 从搜索结果中提取应用名称
            for result in search_results:
                title = result.get("title", "")
                result_app_name = self._extract_app_name_from_title(title)

                # 确保提取的应用名称不是原始应用名称
                if result_app_name and result_app_name.lower() != app_name.lower():
                    similar_app_candidates.add(result_app_name)

        task.update_progress(0.3)

        # 筛选最终的应用列表
        similar_apps = list(similar_app_candidates)[:max_similar_apps]

        self.log_task_progress(task, f"找到 {len(similar_apps)} 个类似应用")

        # 下载每个应用
        downloaded_results = []

        for i, similar_app in enumerate(similar_apps):
            # 更新进度
            download_progress = 0.3 + (0.7 * ((i + 1) / len(similar_apps)))
            task.update_progress(download_progress)

            try:
                # 创建下载子任务
                subtask = CollectionTask(
                    task_type="download_apk_by_name",
                    parameters={
                        "app_name": similar_app,
                        "max_results": max_per_app,
                        "force_download": force_download,
                    },
                    description=f"下载类似应用: {similar_app}",
                )

                # 执行下载
                self.log_task_progress(
                    task, f"下载应用 ({i + 1}/{len(similar_apps)}): {similar_app}"
                )
                download_result = self._download_apk_by_name(subtask)

                # 添加到结果
                downloaded_results.append(
                    {
                        "app_name": similar_app,
                        "success": download_result.get("success", False),
                        "downloaded_count": download_result.get("total_downloaded", 0),
                        "details": download_result,
                    }
                )

            except Exception as e:
                logger.error(f"下载应用 {similar_app} 失败: {e!s}")
                self.log_task_progress(task, f"下载应用 {similar_app} 失败: {e!s}")

                downloaded_results.append(
                    {"app_name": similar_app, "success": False, "error": str(e)}
                )

        # 统计结果
        successful_apps = sum(1 for r in downloaded_results if r.get("success", False))
        total_downloaded = sum(r.get("downloaded_count", 0) for r in downloaded_results)

        # 返回结果
        return {
            "original_app": app_name,
            "package_name": package_name,
            "similar_apps_found": len(similar_apps),
            "successful_apps": successful_apps,
            "total_downloaded": total_downloaded,
            "results": downloaded_results,
        }

    def _is_valid_apk_page(self, url: str, title: str, app_name: str) -> bool:
        """
        检查URL和标题是否与APK下载相关

        Args:
            url: 页面URL
            title: 页面标题
            app_name: 应用名称

        Returns:
            是否为有效的APK页面
        """
        # 检查URL是否属于已知APK站点
        is_apk_site = any(site in url.lower() for site in self.apk_sites)

        # 检查URL或标题是否包含关键词
        apk_keywords = ["apk", "download", "android", "app"]
        has_keywords = any(
            keyword in url.lower() or keyword in title.lower() for keyword in apk_keywords
        )

        # 检查标题是否包含应用名称
        contains_app_name = app_name.lower() in title.lower()

        return (is_apk_site or has_keywords) and contains_app_name

    def _extract_download_url(self, page_url: str) -> Optional[str]:
        """
        从下载页面提取直接下载链接

        Args:
            page_url: 下载页面URL

        Returns:
            直接下载链接或None
        """
        try:
            # 如果已经是直接下载链接，直接返回
            if page_url.lower().endswith(".apk"):
                return page_url

            # 下载页面
            response = requests.get(page_url, timeout=self.config.get("timeout", 60))
            response.raise_for_status()

            # 解析页面
            soup = BeautifulSoup(response.text, "html.parser")

            # 查找下载链接
            download_links = []

            # 方法1: 查找包含'download'或'apk'的<a>标签
            for a_tag in soup.find_all("a", href=True):
                href = a_tag.get("href", "")
                link_text = a_tag.get_text().lower()

                # 检查href和链接文本
                if (
                    href.lower().endswith(".apk")
                    or "download" in href.lower()
                    or "download" in link_text
                    or "apk" in link_text
                ):
                    download_links.append(href)

            # 方法2: 查找常见下载按钮类
            download_buttons = soup.find_all(
                ["a", "button"],
                class_=lambda x: (
                    x
                    and any(
                        c in x.lower()
                        for c in ["download", "btn-download", "apk-download", "dl-button"]
                    )
                ),
            )
            for button in download_buttons:
                if isinstance(button, soup.name) and button.has_attr("href"):
                    download_links.append(button["href"])

            # 方法3: 查找meta标签的下载链接
            for meta in soup.find_all("meta"):
                content = meta.get("content", "")
                if content.lower().endswith(".apk"):
                    download_links.append(content)

            # 筛选并处理链接
            for link in download_links:
                # 确保链接是完整的URL
                if not link.startswith(("http://", "https://")):
                    # 处理相对路径
                    base_url = "/".join(page_url.split("/")[:3])  # http://example.com
                    if link.startswith("/"):
                        link = base_url + link
                    else:
                        link = "/".join(page_url.split("/")[:-1]) + "/" + link

                # 过滤掉明显不是APK下载的链接
                if link.lower().endswith(".apk") or "download" in link.lower():
                    return link

            # 如果没有找到明确的下载链接，尝试提取包含'apk'和'download'的任何URL
            for link in download_links:
                if "apk" in link.lower() and "download" in link.lower():
                    return link

            # 如果仍然没有找到，返回None
            return None

        except Exception as e:
            logger.warning(f"提取下载链接失败: {page_url}, 错误: {e!s}")
            return None

    def _extract_app_name_from_title(self, title: str) -> Optional[str]:
        """
        从标题中提取应用名称

        Args:
            title: 页面标题

        Returns:
            应用名称或None
        """
        # 删除常见的后缀
        suffixes = [
            "APK",
            "apk",
            "Download",
            "download",
            "for Android",
            "Android App",
            "latest version",
            "free download",
            "official",
            "app",
            "App",
        ]

        clean_title = title
        for suffix in suffixes:
            clean_title = re.sub(r"[-_\s]*" + re.escape(suffix) + r"[-_\s]*", " ", clean_title)

        # 删除括号内容
        clean_title = re.sub(r"\([^)]*\)", " ", clean_title)
        clean_title = re.sub(r"\[[^]]*\]", " ", clean_title)

        # 清理多余空格
        clean_title = re.sub(r"\s+", " ", clean_title).strip()

        # 如果处理后仍然太长，只保留前几个词（可能是应用名称）
        if len(clean_title.split()) > 5:
            words = clean_title.split()
            clean_title = " ".join(words[:3])

        # 如果处理后标题为空，返回None
        if not clean_title:
            return None

        return clean_title

    def _extract_app_name_from_url(self, url: str) -> Optional[str]:
        """
        从URL中提取应用名称

        Args:
            url: 下载URL

        Returns:
            应用名称或None
        """
        # 解析URL
        parsed_url = urllib.parse.urlparse(url)
        path = parsed_url.path

        # 从路径中提取可能的应用名称
        path_parts = path.split("/")
        apk_name = None

        # 尝试找到看起来像应用名称的部分
        for part in path_parts:
            # 排除空部分和常见目录名
            if not part or part.lower() in ["apk", "download", "apps", "android", "files"]:
                continue

            # 如果部分以.apk结尾，去掉扩展名
            if part.lower().endswith(".apk"):
                part = part[:-4]

            # 使用看起来可能是应用名称的部分
            apk_name = part
            break

        if not apk_name:
            return None

        # 清理名称
        apk_name = apk_name.replace("-", " ").replace("_", " ")
        apk_name = re.sub(r"\s+", " ", apk_name).strip()

        return apk_name

    def _extract_version_from_title(self, title: str) -> Optional[str]:
        """
        从标题中提取版本号

        Args:
            title: 页面标题

        Returns:
            版本号或None
        """
        # 常见版本号模式，如 v1.2.3, version 1.2.3, 等
        version_patterns = [
            r"v(\d+[\.\d]*\d+)",
            r"version\s+(\d+[\.\d]*\d+)",
            r"(\d+\.\d+\.\d+)",
            r"(\d+\.\d+)",
        ]

        for pattern in version_patterns:
            match = re.search(pattern, title, re.IGNORECASE)
            if match:
                return match.group(1)

        return None

    def _is_already_downloaded(self, app_name: str, download_url: str) -> bool:
        """
        检查APK是否已经下载过

        Args:
            app_name: 应用名称
            download_url: 下载URL

        Returns:
            是否已下载
        """
        url_hash = hashlib.md5(download_url.encode()).hexdigest()  # nosec B324

        for record_id, record in self.download_record.items():
            if record.get("url_hash") == url_hash:
                return True

            # 如果应用名称和包名匹配
            if (
                record.get("app_name", "").lower() == app_name.lower()
                and record.get("package")
                and record.get("save_path")
                and os.path.exists(record.get("save_path"))
            ):
                # 检查是否较新版本
                existing_version = record.get("version", "0.0.0")
                new_version = self._extract_version_from_title(download_url) or "0.0.0"

                # 如果无法确定版本或现有版本更新，认为已下载
                if self._compare_versions(existing_version, new_version) >= 0:
                    return True

        return False

    def _get_previous_download_path(self, app_name: str, download_url: str) -> Optional[str]:
        """
        获取之前下载的文件路径

        Args:
            app_name: 应用名称
            download_url: 下载URL

        Returns:
            文件路径或None
        """
        url_hash = hashlib.md5(download_url.encode()).hexdigest()  # nosec B324

        for record_id, record in self.download_record.items():
            if record.get("url_hash") == url_hash:
                return record.get("save_path")

            # 如果应用名称匹配
            if (
                record.get("app_name", "").lower() == app_name.lower()
                and record.get("save_path")
                and os.path.exists(record.get("save_path"))
            ):
                return record.get("save_path")

        return None

    def _get_previous_download_time(self, app_name: str, download_url: str) -> Optional[str]:
        """
        获取之前下载的时间

        Args:
            app_name: 应用名称
            download_url: 下载URL

        Returns:
            下载时间或None
        """
        url_hash = hashlib.md5(download_url.encode()).hexdigest()  # nosec B324

        for record_id, record in self.download_record.items():
            if record.get("url_hash") == url_hash:
                return record.get("timestamp")

            # 如果应用名称匹配
            if (
                record.get("app_name", "").lower() == app_name.lower()
                and record.get("save_path")
                and os.path.exists(record.get("save_path"))
            ):
                return record.get("timestamp")

        return None

    def _record_download(
        self, app_name: str, download_url: str, save_path: str, apk_info: Dict[str, Any]
    ) -> None:
        """
        记录下载信息

        Args:
            app_name: 应用名称
            download_url: 下载URL
            save_path: 保存路径
            apk_info: APK信息
        """
        url_hash = hashlib.md5(download_url.encode()).hexdigest()  # nosec B324
        record_id = f"{app_name}_{datetime.now().strftime('%Y%m%d%H%M%S')}"

        # 创建记录
        record = {
            "app_name": app_name,
            "url": download_url,
            "url_hash": url_hash,
            "save_path": save_path,
            "package": apk_info.get("package", "unknown"),
            "version": apk_info.get("version", "unknown"),
            "sdk_version": apk_info.get("sdk_version"),
            "target_sdk": apk_info.get("target_sdk"),
            "permissions": apk_info.get("permissions", []),
            "timestamp": datetime.now().isoformat(),
            "file_size": os.path.getsize(save_path) if os.path.exists(save_path) else 0,
        }

        # 保存记录
        self.download_record[record_id] = record
        self._save_download_record()

    def _load_download_record(self) -> Dict[str, Dict[str, Any]]:
        """
        加载下载记录

        Returns:
            下载记录
        """
        if os.path.exists(self.download_record_path):
            try:
                with open(self.download_record_path, encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"加载下载记录失败: {e!s}")

        return {}

    def _save_download_record(self) -> None:
        """保存下载记录"""
        try:
            with open(self.download_record_path, "w", encoding="utf-8") as f:
                json.dump(self.download_record, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"保存下载记录失败: {e!s}")

    def _compare_versions(self, version1: str, version2: str) -> int:
        """
        比较两个版本号

        Args:
            version1: 版本号1
            version2: 版本号2

        Returns:
            -1 如果版本1小于版本2, 0 如果相等, 1 如果版本1大于版本2
        """

        def normalize(v: Any) -> Any:
            return [int(x) for x in re.sub(r"[^0-9.]", "", v).split(".")]

        v1 = normalize(version1)
        v2 = normalize(version2)

        # 补齐位数
        while len(v1) < len(v2):
            v1.append(0)
        while len(v2) < len(v1):
            v2.append(0)

        # 比较
        for a, b in zip(v1, v2):
            if a > b:
                return 1
            if a < b:
                return -1

        return 0
