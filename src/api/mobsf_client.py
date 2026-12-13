#!/usr/bin/env python3

"""
MobSF客户端模块

提供与MobSF API交互的功能，支持上传APK文件、获取静态分析结果和生成报告。
"""

import asyncio
import json
import logging
import os
import time
from typing import Any, BinaryIO, Dict, List, Optional, Union

import aiohttp


logger = logging.getLogger(__name__)


class MobSFClient:
    """MobSF API客户端，提供与MobSF交互的高级接口"""

    def __init__(self, base_url: str = None, api_key: str = None) -> None:
        """初始化MobSF客户端

        Args:
            base_url: MobSF API基础URL，默认为http://localhost:8000
            api_key: MobSF API密钥
        """
        self.base_url = base_url or os.environ.get("MOBSF_API_URL") or "http://localhost:8000"
        self.api_key = api_key or os.environ.get("MOBSF_API_KEY")

        if not self.api_key:
            logger.warning("未设置MobSF API密钥，API调用可能会失败")

        logger.info(f"初始化MobSF客户端，基础URL: {self.base_url}")

    async def _make_request(
        self,
        method: str,
        endpoint: str,
        data: Dict[str, Any] = None,
        files: Dict[str, BinaryIO] = None,
        timeout: float = 60,
    ) -> Dict[str, Any]:
        """发送请求到MobSF API

        Args:
            method: HTTP方法 (GET, POST等)
            endpoint: API端点路径
            data: 请求数据
            files: 上传文件
            timeout: 请求超时时间(秒)

        Returns:
            API响应数据
        """
        url = f"{self.base_url}{endpoint}"

        try:
            async with aiohttp.ClientSession() as session:
                headers = {"X-Mobsf-Api-Key": self.api_key} if self.api_key else {}
                if method.upper() == "GET":
                    async with session.get(
                        url, headers=headers, params=data, timeout=timeout
                    ) as response:
                        if response.status == 200:
                            return await response.json()
                        error_text = await response.text()
                        logger.error(f"MobSF API请求失败: {response.status} {error_text}")
                        return {"error": f"请求失败: {response.status} {error_text}"}
                elif method.upper() == "POST":
                    if files:
                        form_data = aiohttp.FormData()

                        # 添加文件
                        for file_name, file_obj in files.items():
                            form_data.add_field(file_name, file_obj)

                        # 添加其他数据
                        if data:
                            for key, value in data.items():
                                form_data.add_field(key, str(value))

                        async with session.post(
                            url, headers=headers, data=form_data, timeout=timeout
                        ) as response:
                            if response.status == 200:
                                return await response.json()
                            error_text = await response.text()
                            logger.error(f"MobSF API请求失败: {response.status} {error_text}")
                            return {"error": f"请求失败: {response.status} {error_text}"}
                    else:
                        async with session.post(
                            url, headers=headers, json=data, timeout=timeout
                        ) as response:
                            if response.status == 200:
                                return await response.json()
                            error_text = await response.text()
                            logger.error(f"MobSF API请求失败: {response.status} {error_text}")
                            return {"error": f"请求失败: {response.status} {error_text}"}
        except TimeoutError:
            logger.error(f"MobSF API请求超时: {url}")
            return {"error": "请求超时"}
        except Exception as e:
            logger.error(f"MobSF API请求出错: {e}")
            return {"error": str(e)}

    async def check_health(self) -> Dict[str, Any]:
        """检查MobSF服务健康状态

        Returns:
            健康状态信息
        """
        try:
            response = await self._make_request("GET", "/api/v1/scans", timeout=10)
            return response
        except Exception as e:
            logger.error(f"健康检查失败: {e}")
            return {"error": str(e)}

    async def upload_file(self, file_path: str) -> Dict[str, Any]:
        """上传文件到MobSF

        Args:
            file_path: 要上传的文件路径

        Returns:
            上传结果信息，包含hash和scan_type等
        """
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": "文件不存在"}

        try:
            with open(file_path, "rb") as file_obj:
                files = {"file": file_obj}
                response = await self._make_request(
                    "POST", "/api/v1/upload", files=files, timeout=300
                )

                if "error" in response:
                    logger.error(f"上传文件失败: {response['error']}")
                    return response

                logger.info(f"文件上传成功: {os.path.basename(file_path)}")
                return response
        except Exception as e:
            logger.error(f"上传文件时出错: {e}")
            return {"error": str(e)}

    async def scan_file(self, file_data: Dict[str, Any]) -> Dict[str, Any]:
        """扫描文件

        Args:
            file_data: 文件数据，包含hash、file_name和scan_type

        Returns:
            扫描结果
        """
        if not file_data or "hash" not in file_data or "scan_type" not in file_data:
            logger.error("文件数据不完整")
            return {"error": "文件数据不完整"}

        try:
            data = {"hash": file_data["hash"], "scan_type": file_data["scan_type"]}

            response = await self._make_request("POST", "/api/v1/scan", data=data, timeout=600)

            if "error" in response:
                logger.error(f"扫描文件失败: {response['error']}")
                return response

            logger.info(f"文件扫描成功: {file_data.get('file_name', file_data['hash'])}")
            return response
        except Exception as e:
            logger.error(f"扫描文件时出错: {e}")
            return {"error": str(e)}

    async def get_report(self, report_data: Dict[str, Any]) -> Dict[str, Any]:
        """获取扫描报告

        Args:
            report_data: 报告数据，包含hash和scan_type

        Returns:
            扫描报告
        """
        if not report_data or "hash" not in report_data or "scan_type" not in report_data:
            logger.error("报告数据不完整")
            return {"error": "报告数据不完整"}

        try:
            data = {"hash": report_data["hash"], "scan_type": report_data["scan_type"]}

            response = await self._make_request("POST", "/api/v1/report_json", data=data)

            if "error" in response:
                logger.error(f"获取报告失败: {response['error']}")
                return response

            logger.info(f"获取报告成功: {report_data.get('file_name', report_data['hash'])}")
            return response
        except Exception as e:
            logger.error(f"获取报告时出错: {e}")
            return {"error": str(e)}

    async def get_pdf_report(self, report_data: Dict[str, Any], output_file: str) -> bool:
        """获取PDF格式的扫描报告

        Args:
            report_data: 报告数据，包含hash和scan_type
            output_file: 输出文件路径

        Returns:
            是否成功
        """
        if not report_data or "hash" not in report_data or "scan_type" not in report_data:
            logger.error("报告数据不完整")
            return False

        try:
            data = {"hash": report_data["hash"], "scan_type": report_data["scan_type"]}

            url = f"{self.base_url}/api/v1/download_pdf"
            headers = {"X-Mobsf-Api-Key": self.api_key} if self.api_key else {}

            async with aiohttp.ClientSession() as session:
                async with session.post(url, headers=headers, json=data) as response:
                    if response.status == 200:
                        with open(output_file, "wb") as f:
                            f.write(await response.read())

                        logger.info(f"PDF报告已保存到: {output_file}")
                        return True
                    error_text = await response.text()
                    logger.error(f"获取PDF报告失败: {response.status} {error_text}")
                    return False
        except Exception as e:
            logger.error(f"获取PDF报告时出错: {e}")
            return False

    async def analyze_apk(self, apk_path: str, output_dir: str = None) -> Dict[str, Any]:
        """分析APK文件的完整流程

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录，如果为None则使用当前目录

        Returns:
            分析结果
        """
        if not os.path.exists(apk_path):
            logger.error(f"APK文件不存在: {apk_path}")
            return {"error": "APK文件不存在"}

        # 创建输出目录
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        else:
            output_dir = os.path.dirname(apk_path) or "."

        try:
            # 检查服务健康状态
            health = await self.check_health()
            if "error" in health:
                logger.error(f"MobSF服务不可用: {health['error']}")
                return health

            logger.info("MobSF服务正常")

            # 上传APK文件
            start_time = time.time()
            upload_result = await self.upload_file(apk_path)

            if "error" in upload_result:
                return upload_result

            logger.info(f"APK上传成功，hash: {upload_result.get('hash')}")

            # 扫描APK文件
            scan_result = await self.scan_file(upload_result)

            if "error" in scan_result:
                return scan_result

            logger.info("APK扫描完成")

            # 获取报告
            report = await self.get_report(upload_result)

            if "error" in report:
                return report

            # 保存JSON报告
            apk_name = os.path.basename(apk_path).replace(".apk", "")
            json_output = os.path.join(output_dir, f"{apk_name}_mobsf_report.json")

            with open(json_output, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)

            logger.info(f"JSON报告已保存到: {json_output}")

            # 获取PDF报告
            pdf_output = os.path.join(output_dir, f"{apk_name}_mobsf_report.pdf")
            await self.get_pdf_report(upload_result, pdf_output)

            # 添加元数据
            report["_metadata"] = {
                "analysis_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "apk_path": apk_path,
                "apk_name": apk_name,
                "total_time_ms": int((time.time() - start_time) * 1000),
                "reports": {
                    "json": json_output,
                    "pdf": pdf_output if os.path.exists(pdf_output) else None,
                },
            }

            logger.info(f"APK分析完成，用时: {report['_metadata']['total_time_ms']}ms")
            return report
        except Exception as e:
            logger.error(f"分析APK时出错: {e}")
            return {"error": str(e)}

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出"""
        pass
