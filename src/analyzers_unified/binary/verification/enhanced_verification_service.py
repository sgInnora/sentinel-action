#!/usr/bin/env python3
"""
增强的漏洞验证服务
----------------

集成AI能力的漏洞验证服务，能够自动生成验证脚本并执行验证流程
"""

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from src.ai_enhanced_apk_analyzer import AIEnhancedAPKAnalyzer
from src.analyzers_unified.binary.verification.verification_service import VerificationService


# 配置日志
logger = logging.getLogger(__name__)


class EnhancedVerificationService(VerificationService):
    """
    增强的漏洞验证服务

    在传统验证服务的基础上，集成AI能力自动生成验证脚本并执行验证
    """

    def __init__(self, use_ai: bool = True) -> None:
        """
        初始化增强的验证服务

        Args:
            use_ai: 是否使用AI增强验证功能，默认为True
        """
        super().__init__()
        self.use_ai = use_ai
        self.ai_analyzer = AIEnhancedAPKAnalyzer() if use_ai else None
        logger.info(f"增强验证服务已初始化，AI增强状态: {use_ai}")

    async def verify_vulnerability(
        self, binary_path: str, vulnerability_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        验证二进制文件中的漏洞

        Args:
            binary_path: 二进制文件路径
            vulnerability_info: 漏洞信息

        Returns:
            Dict[str, Any]: 验证结果
        """
        if not os.path.exists(binary_path):
            error_msg = f"文件不存在: {binary_path}"
            logger.error(error_msg)
            return {"status": "error", "message": error_msg}

        # 获取文件扩展名
        file_ext = Path(binary_path).suffix.lower()

        # 检查是否是APK文件且启用了AI功能
        if file_ext == ".apk" and self.use_ai and self.ai_analyzer:
            logger.info("使用AI验证服务验证APK中的漏洞")
            try:
                # 包装漏洞信息为列表格式
                issue = vulnerability_info.copy()
                # 确保issue_id存在
                if "issue_id" not in issue:
                    issue["issue_id"] = issue.get("id", "unknown_vulnerability")

                # 生成验证代码
                verification_results = await self.ai_analyzer._generate_verification_code(
                    [issue], binary_path
                )

                # 获取此漏洞的验证结果
                issue_id = issue["issue_id"]
                result = verification_results.get(issue_id, {})

                # 判断是否成功验证
                if result.get("result", {}).get("status") == "completed":
                    logger.info(f"AI验证成功 - {issue_id}")
                    return result
                logger.warning(f"AI验证未成功完成 - {issue_id}，回退到传统验证")
            except Exception as e:
                logger.error(f"AI验证过程中出错: {e!s}", exc_info=True)

        # 如果不是APK文件，或AI验证失败，使用传统验证方法
        logger.info("使用传统验证服务")
        return await super().verify_vulnerability(binary_path, vulnerability_info)

    async def batch_verify(
        self, binary_path: str, vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, Dict[str, Any]]:
        """
        批量验证多个漏洞

        Args:
            binary_path: 二进制文件路径
            vulnerabilities: 漏洞信息列表

        Returns:
            Dict[str, Dict[str, Any]]: 以漏洞ID为键的验证结果字典
        """
        results = {}

        # 获取文件扩展名
        file_ext = Path(binary_path).suffix.lower()

        # 如果是APK文件且启用了AI功能，尝试批量验证
        if file_ext == ".apk" and self.use_ai and self.ai_analyzer:
            try:
                # 确保所有漏洞都有issue_id
                processed_vulnerabilities = []
                for vuln in vulnerabilities:
                    vuln_copy = vuln.copy()
                    if "issue_id" not in vuln_copy:
                        vuln_copy["issue_id"] = vuln_copy.get(
                            "id", f"vuln_{len(processed_vulnerabilities)}"
                        )
                    processed_vulnerabilities.append(vuln_copy)

                # 批量生成验证代码
                verification_results = await self.ai_analyzer._generate_verification_code(
                    processed_vulnerabilities, binary_path
                )

                # 检查是否所有验证都成功
                all_verified = True
                for vuln in processed_vulnerabilities:
                    issue_id = vuln["issue_id"]
                    result = verification_results.get(issue_id, {})

                    if result.get("result", {}).get("status") == "completed":
                        results[issue_id] = result
                    else:
                        all_verified = False
                        break

                # 如果所有验证都成功，直接返回结果
                if all_verified:
                    return results

                # 如果有验证失败，清空结果，使用传统方法逐个验证
                logger.warning("部分AI验证未成功，回退到传统验证")
                results = {}
            except Exception as e:
                logger.error(f"批量AI验证过程中出错: {e!s}", exc_info=True)

        # 使用传统方法逐个验证
        for vuln in vulnerabilities:
            vuln_id = vuln.get("issue_id", vuln.get("id", "unknown"))
            try:
                result = await self.verify_vulnerability(binary_path, vuln)
                results[vuln_id] = result
            except Exception as e:
                logger.error(f"验证漏洞 {vuln_id} 时出错: {e!s}")
                results[vuln_id] = {"status": "error", "message": f"验证失败: {e!s}"}

        return results

    def toggle_ai_enhancement(self, enabled: bool = True) -> None:
        """
        启用或禁用AI增强功能

        Args:
            enabled: 是否启用AI增强，默认为True
        """
        if enabled and not self.use_ai:
            self.use_ai = True
            self.ai_analyzer = AIEnhancedAPKAnalyzer()
            logger.info("AI增强功能已启用")
        elif not enabled and self.use_ai:
            self.use_ai = False
            self.ai_analyzer = None
            logger.info("AI增强功能已禁用")

    def save_verification_script(
        self,
        script_content: str,
        output_dir: Optional[str] = None,
        script_name: str = "verification_script.py",
    ) -> str:
        """
        保存验证脚本到指定目录

        Args:
            script_content: 脚本内容
            output_dir: 输出目录，默认为verification_scripts目录
            script_name: 脚本文件名

        Returns:
            str: 保存的脚本文件路径
        """
        if output_dir is None:
            output_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
                "verification_scripts",
            )

        os.makedirs(output_dir, exist_ok=True)
        script_path = os.path.join(output_dir, script_name)

        with open(script_path, "w", encoding="utf-8") as f:
            f.write(script_content)

        logger.info(f"验证脚本已保存: {script_path}")
        return script_path
