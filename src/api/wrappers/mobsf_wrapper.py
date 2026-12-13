#!/usr/bin/env python3

"""
MobSF API包装器

提供对MobSF API的简化调用接口，封装复杂性并提供更易用的功能。
支持异步操作模式和批处理，自动处理错误和重试。
"""

import asyncio
import json
import logging
import os
import time
from typing import Any, BinaryIO, Dict, List, Optional, Tuple, Union

from src.utils.file_utils import ensure_directory, save_json_file

from ..mobsf_client import MobSFClient


# 配置日志
logger = logging.getLogger(__name__)


class MobSFWrapper:
    """MobSF API包装器，提供简化的调用接口"""

    def __init__(
        self,
        mobsf_url: Optional[str] = None,
        mobsf_api_key: Optional[str] = None,
        output_dir: Optional[str] = None,
        max_retries: int = 3,
        retry_delay: float = 2.0,
    ):
        """
        初始化MobSF包装器

        Args:
            mobsf_url: MobSF服务URL
            mobsf_api_key: MobSF API密钥
            output_dir: 输出目录
            max_retries: 最大重试次数
            retry_delay: 重试延迟(秒)
        """
        self.client = MobSFClient(base_url=mobsf_url, api_key=mobsf_api_key)
        self.output_dir = output_dir or os.path.join(os.getcwd(), "mobsf_results")
        self.max_retries = max_retries
        self.retry_delay = retry_delay

        # 确保输出目录存在
        ensure_directory(self.output_dir)

        logger.info(f"MobSF包装器已初始化，输出目录: {self.output_dir}")

    async def analyze_apk(
        self,
        apk_path: str,
        output_dir: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        分析APK文件的简化接口

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录
            options: 分析选项

        Returns:
            分析结果
        """
        if not os.path.exists(apk_path):
            error_msg = f"APK文件不存在: {apk_path}"
            logger.error(error_msg)
            return {"error": error_msg}

        output_dir = output_dir or self.output_dir
        options = options or {}

        # 提取选项
        save_json = options.get("save_json", True)
        save_pdf = options.get("save_pdf", True)
        include_details = options.get("include_details", True)

        try:
            # 使用重试逻辑调用客户端
            result = await self._with_retry(lambda: self.client.analyze_apk(apk_path, output_dir))

            if "error" in result:
                return result

            # 后处理结果
            processed_result = self._process_result(result, include_details)

            # 为保持输出一致性，修改结果的结构
            final_result = {
                "success": True,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "apk_path": apk_path,
                "output_dir": output_dir,
                "mobsf_url": self.client.base_url,
                "results": processed_result,
            }

            return final_result

        except Exception as e:
            error_msg = f"分析APK时出错: {e!s}"
            logger.error(error_msg)
            return {"error": error_msg}

    async def batch_analyze(
        self,
        apk_paths: List[str],
        output_dir: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """
        批量分析多个APK文件

        Args:
            apk_paths: APK文件路径列表
            output_dir: 输出目录
            options: 分析选项

        Returns:
            分析结果字典，键为APK路径
        """
        options = options or {}

        # 限制并发分析数量
        concurrency = options.get("concurrency", 3)

        results = {}

        # 创建分析任务
        tasks = []
        for apk_path in apk_paths:
            task = self.analyze_apk(apk_path, output_dir, options)
            tasks.append((apk_path, task))

        # 批处理任务
        for i in range(0, len(tasks), concurrency):
            batch = tasks[i : i + concurrency]

            # 并发执行批次
            batch_results = await asyncio.gather(
                *[task for _, task in batch], return_exceptions=True
            )

            # 保存结果
            for j, result in enumerate(batch_results):
                apk_path = batch[j][0]

                if isinstance(result, Exception):
                    logger.error(f"分析 {apk_path} 时发生异常: {result!s}")
                    results[apk_path] = {"error": str(result)}
                else:
                    results[apk_path] = result

        # 保存批处理摘要
        if options.get("save_summary", True):
            summary_path = os.path.join(
                output_dir or self.output_dir, f"batch_summary_{int(time.time())}.json"
            )
            summary = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total": len(apk_paths),
                "success": sum(1 for r in results.values() if r.get("success", False)),
                "failed": sum(1 for r in results.values() if "error" in r),
                "results": {
                    apk_path: {"success": r.get("success", False), "error": r.get("error", None)}
                    for apk_path, r in results.items()
                },
            }
            save_json_file(summary_path, summary)
            logger.info(f"批处理摘要已保存到: {summary_path}")

        return results

    async def get_app_info(self, apk_path: str) -> Dict[str, Any]:
        """
        获取应用基本信息的简化接口

        Args:
            apk_path: APK文件路径

        Returns:
            应用信息
        """
        try:
            result = await self.analyze_apk(apk_path, options={"include_details": False})

            if "error" in result:
                return result

            # 提取应用信息
            app_info = result.get("results", {}).get("app_info", {})
            return {
                "success": True,
                "app_info": app_info,
                "apk_path": apk_path,
            }

        except Exception as e:
            error_msg = f"获取应用信息时出错: {e!s}"
            logger.error(error_msg)
            return {"error": error_msg}

    async def get_security_issues(
        self, apk_path: str, severity: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        获取应用安全问题的简化接口

        Args:
            apk_path: APK文件路径
            severity: 严重性级别过滤器 ['critical', 'high', 'medium', 'low']

        Returns:
            安全问题
        """
        severity = severity or ["critical", "high"]

        try:
            result = await self.analyze_apk(apk_path)

            if "error" in result:
                return result

            # 提取安全问题
            all_findings = []

            # 从漏洞中提取
            vulnerabilities = result.get("results", {}).get("vulnerabilities", [])
            for vuln in vulnerabilities:
                if vuln.get("severity") in severity:
                    all_findings.append(vuln)

            # 从代码分析中提取
            code_issues = result.get("results", {}).get("code_analysis", {})
            for category, issues in code_issues.items():
                for issue in issues:
                    if issue.get("severity") in severity:
                        all_findings.append(issue)

            return {
                "success": True,
                "apk_path": apk_path,
                "findings_count": len(all_findings),
                "findings": all_findings,
            }

        except Exception as e:
            error_msg = f"获取安全问题时出错: {e!s}"
            logger.error(error_msg)
            return {"error": error_msg}

    async def get_permissions(self, apk_path: str, dangerous_only: bool = False) -> Dict[str, Any]:
        """
        获取应用权限的简化接口

        Args:
            apk_path: APK文件路径
            dangerous_only: 是否只返回危险权限

        Returns:
            应用权限
        """
        try:
            result = await self.analyze_apk(apk_path, options={"include_details": False})

            if "error" in result:
                return result

            # 提取权限
            all_permissions = result.get("results", {}).get("permissions", [])

            if dangerous_only:
                permissions = [p for p in all_permissions if p.get("severity") == "high"]
            else:
                permissions = all_permissions

            return {
                "success": True,
                "apk_path": apk_path,
                "permissions_count": len(permissions),
                "permissions": permissions,
            }

        except Exception as e:
            error_msg = f"获取应用权限时出错: {e!s}"
            logger.error(error_msg)
            return {"error": error_msg}

    async def check_security_score(self, apk_path: str) -> Dict[str, Any]:
        """
        检查应用安全评分的简化接口

        Args:
            apk_path: APK文件路径

        Returns:
            安全评分信息
        """
        try:
            result = await self.analyze_apk(apk_path, options={"include_details": False})

            if "error" in result:
                return result

            # 提取安全评分
            security_score = result.get("results", {}).get("security_score", 0)
            app_info = result.get("results", {}).get("app_info", {})

            # 评分等级
            score_rating = "良好"
            if security_score < 4:
                score_rating = "极差"
            elif security_score < 6:
                score_rating = "较差"
            elif security_score < 8:
                score_rating = "一般"

            return {
                "success": True,
                "apk_path": apk_path,
                "app_name": app_info.get("name", "未知"),
                "package_name": app_info.get("package_name", "未知"),
                "security_score": security_score,
                "rating": score_rating,
            }

        except Exception as e:
            error_msg = f"检查安全评分时出错: {e!s}"
            logger.error(error_msg)
            return {"error": error_msg}

    async def check_server_status(self) -> Dict[str, Any]:
        """
        检查MobSF服务器状态

        Returns:
            服务器状态信息
        """
        try:
            response = await self.client.check_health()

            if "error" in response:
                return {
                    "available": False,
                    "error": response["error"],
                    "url": self.client.base_url,
                }

            return {
                "available": True,
                "url": self.client.base_url,
                "api_status": "正常",
                "scans": response.get("scans", []),
            }

        except Exception as e:
            error_msg = f"检查服务器状态时出错: {e!s}"
            logger.error(error_msg)
            return {
                "available": False,
                "error": error_msg,
                "url": self.client.base_url,
            }

    async def _with_retry(self, func: Any, max_retries: Optional[int] = None) -> Any:
        """
        使用重试逻辑执行函数

        Args:
            func: 要执行的函数
            max_retries: 最大重试次数，None表示使用默认值

        Returns:
            函数执行结果
        """
        max_retries = max_retries or self.max_retries
        attempt = 0
        last_error = None

        while attempt < max_retries:
            try:
                return await func()
            except Exception as e:
                attempt += 1
                last_error = e

                if attempt < max_retries:
                    retry_delay = self.retry_delay * (2 ** (attempt - 1))  # 指数退避
                    logger.warning(
                        f"操作失败，将在 {retry_delay:.1f} 秒后重试 ({attempt}/{max_retries}): {e!s}"
                    )
                    await asyncio.sleep(retry_delay)

        error_msg = f"操作失败，已达到最大重试次数 ({max_retries}): {last_error!s}"
        logger.error(error_msg)
        return {"error": error_msg}

    def _process_result(self, result: Dict[str, Any], include_details: bool) -> Dict[str, Any]:
        """
        处理分析结果

        Args:
            result: 原始分析结果
            include_details: 是否包含详细信息

        Returns:
            处理后的结果
        """
        # 如果结果包含错误，直接返回
        if "error" in result:
            return result

        # 创建基本结果结构
        processed = {
            "app_info": {},
            "security_score": 0,
            "permissions": [],
            "vulnerabilities": [],
        }

        # 提取应用信息
        if "app_name" in result:
            processed["app_info"] = {
                "name": result.get("app_name", "未知"),
                "package_name": result.get("package_name", "未知"),
                "version": result.get("version_name", "未知"),
                "min_sdk": result.get("min_sdk", "未知"),
                "target_sdk": result.get("target_sdk", "未知"),
                "main_activity": result.get("main_activity", "未知"),
            }

        # 提取安全评分
        if "average_cvss" in result:
            processed["security_score"] = result.get("average_cvss", 0)

        # 提取权限
        if "permissions" in result:
            perms = result.get("permissions", {})
            for perm_name, perm_details in perms.items():
                if isinstance(perm_details, dict):
                    status = perm_details.get("status", "")
                    description = perm_details.get("description", "")
                    processed["permissions"].append(
                        {
                            "name": perm_name,
                            "status": status,
                            "description": description,
                            "severity": (
                                "high"
                                if "dangerous" in status.lower()
                                else "medium"
                                if "normal" in status.lower()
                                else "low"
                            ),
                        }
                    )

        # 提取漏洞
        if "android_api" in result:
            api_issues = result.get("android_api", {})
            for category, issues in api_issues.items():
                for issue in issues:
                    if isinstance(issue, dict):
                        processed["vulnerabilities"].append(
                            {
                                "type": "api_issue",
                                "category": category,
                                "name": issue.get("name", "未知"),
                                "description": issue.get("description", ""),
                                "severity": issue.get("severity", "medium"),
                            }
                        )

        # 如果需要详细信息
        if include_details:
            # 提取代码分析结果
            if "code_analysis" in result:
                code_issues = {}
                raw_code_issues = result.get("code_analysis", {})

                for category, issues in raw_code_issues.items():
                    code_issues[category] = []
                    for issue in issues:
                        if isinstance(issue, dict):
                            finding = {
                                "name": issue.get("title", "未知"),
                                "description": issue.get("description", ""),
                                "severity": issue.get("severity", "medium"),
                                "file": issue.get("file", "未知"),
                            }
                            if "CWE" in issue:
                                finding["cwe"] = issue.get("CWE", "")
                            code_issues[category].append(finding)

                processed["code_analysis"] = code_issues

            # 提取网络安全信息
            if "network_security" in result:
                processed["network_security"] = result.get("network_security", {})

            # 提取证书信息
            if "certificate_analysis" in result:
                processed["certificate"] = result.get("certificate_analysis", {})

            # 提取组件信息
            if "components" in result:
                processed["components"] = result.get("components", {})

        return processed
