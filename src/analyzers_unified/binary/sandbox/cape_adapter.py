"""
CAPE Adapter - 将 CAPE 集成到 SandboxIntegration 框架
=====================================================

此模块提供 SandboxIntegration 与 CAPE Sandbox 的深度集成。
使用 cape_api_client 和 cape_report_parser 实现完整的工作流。

功能：
1. 自动检测并使用 CAPE（当配置时）
2. 统一的 submit/analyze 接口
3. 报告转换（CAPEReport → SandboxResult）
4. 异步任务管理
"""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto
from typing import Any, Dict, List, Optional

from .cape_api_client import (
    CapeApiClient,
    CapeApiError,
    CapeConfig,
    CapeTimeoutError,
    SubmitOptions,
    TaskStatus,
)
from .cape_report_parser import CapeReport, CapeReportParser
from .cape_report_parser import Verdict as CapeVerdict


logger = logging.getLogger(__name__)


class AnalysisMode(Enum):
    """分析模式"""

    SYNC = auto()  # 同步等待
    ASYNC = auto()  # 异步提交
    STREAM = auto()  # 流式回调


@dataclass
class CapeAdapterConfig:
    """CAPE 适配器配置"""

    # CAPE 连接
    base_url: str = "http://localhost:8090"
    api_key: str = ""
    verify_ssl: bool = True

    # 分析选项
    default_timeout: int = 120
    default_platform: str = "windows"
    poll_interval: int = 5

    # 高级选项
    auto_escape_detection: bool = True
    auto_mitre_mapping: bool = True
    extract_pcap: bool = True
    extract_screenshots: bool = False


class CapeAdapter:
    """
    CAPE 适配器

    将 CAPE Sandbox 集成到 Innora-Sentinel 的沙箱框架中。
    提供统一的接口，兼容 SandboxIntegration。
    """

    def __init__(self, config: Optional[CapeAdapterConfig] = None) -> None:
        """初始化 CAPE 适配器

        Args:
            config: 适配器配置
        """
        self.config = config or CapeAdapterConfig()

        # 创建 CAPE 客户端
        cape_config = CapeConfig(
            base_url=self.config.base_url,
            api_key=self.config.api_key,
            verify_ssl=self.config.verify_ssl,
            default_timeout=self.config.default_timeout,
            poll_interval=self.config.poll_interval,
        )
        self.client = CapeApiClient(cape_config)

        # 创建报告解析器
        self.parser = CapeReportParser()

        # 任务跟踪
        self.pending_tasks: Dict[str, asyncio.Task] = {}
        self.task_configs: Dict[str, Dict[str, Any]] = {}

    def is_available(self) -> bool:
        """检查 CAPE 服务是否可用"""
        try:
            machines = self.client.list_machines()
            return len(machines) > 0
        except CapeApiError as e:
            logger.warning(f"CAPE service unavailable: {e}")
            return False

    def get_available_machines(self) -> List[Dict[str, Any]]:
        """获取可用机器列表"""
        try:
            return self.client.list_machines()
        except CapeApiError as e:
            logger.error(f"Failed to get machines: {e}")
            return []

    def submit_sample(
        self,
        file_path: str,
        options: Optional[Dict[str, Any]] = None,
        mode: AnalysisMode = AnalysisMode.SYNC,
        progress_callback: Optional[Callable] = None,
    ) -> str:
        """
        提交样本进行分析

        Args:
            file_path: 样本文件路径
            options: 提交选项
            mode: 分析模式
            progress_callback: 进度回调

        Returns:
            task_id: 任务ID
        """
        # 构建提交选项
        submit_opts = self._build_submit_options(options)

        if mode == AnalysisMode.SYNC:
            # 同步模式：提交并等待
            return self._submit_sync(file_path, submit_opts, progress_callback)
        if mode == AnalysisMode.ASYNC:
            # 异步模式：只提交
            return self._submit_async(file_path, submit_opts)
        # 流式模式：带回调
        return self._submit_stream(file_path, submit_opts, progress_callback)

    def _build_submit_options(self, options: Optional[Dict[str, Any]]) -> SubmitOptions:
        """构建提交选项"""
        opts = SubmitOptions()

        if options:
            opts.timeout = options.get("timeout", self.config.default_timeout)
            opts.priority = options.get("priority", 1)
            opts.platform = options.get("platform", self.config.default_platform)
            opts.tags = options.get("tags", "")
            opts.machine = options.get("machine", "")
            opts.package = options.get("package", "")
            opts.memory = options.get("memory", False)
            opts.enforce_timeout = options.get("enforce_timeout", False)
            opts.options = options.get("options", [])

        return opts

    def _submit_sync(
        self,
        file_path: str,
        options: SubmitOptions,
        callback: Optional[Callable] = None,
    ) -> str:
        """同步提交：提交并等待完成"""
        try:
            # 提交样本
            task_id = self.client.submit_file(file_path, options)
            logger.info(f"Submitted {file_path} to CAPE, task_id={task_id}")

            # 等待报告
            def progress(attempt: int, status: str, info: Dict) -> None:
                if callback:
                    callback(attempt, status, info)

            report = self.client.wait_for_report(
                task_id,
                poll_interval=self.config.poll_interval,
                progress_callback=progress,
            )

            # 解析报告
            parsed = self.parser.parse(report)

            # 存储结果
            self.task_configs[task_id] = {
                "report": parsed,
                "raw_report": report,
                "file_path": file_path,
            }

            return task_id

        except CapeTimeoutError as e:
            logger.error(f"Task timeout: {e}")
            raise
        except CapeApiError as e:
            logger.error(f"CAPE API error: {e}")
            raise

    def _submit_async(self, file_path: str, options: SubmitOptions) -> str:
        """异步提交：只提交不等待"""
        task_id = self.client.submit_file(file_path, options)
        self.task_configs[task_id] = {
            "file_path": file_path,
            "options": options,
            "status": "pending",
        }
        logger.info(f"Async submitted {file_path}, task_id={task_id}")
        return task_id

    def _submit_stream(
        self,
        file_path: str,
        options: SubmitOptions,
        callback: Callable,
    ) -> str:
        """流式提交：带进度回调"""
        task_id = self.client.submit_file(file_path, options)

        def progress(attempt: int, status: str, info: Dict) -> None:
            callback(attempt, status, info)

        # 启动后台等待
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def wait_and_callback() -> None:
            try:
                report = await asyncio.to_thread(
                    self.client.wait_for_report,
                    task_id,
                    poll_interval=self.config.poll_interval,
                    progress_callback=progress,
                )
                parsed = self.parser.parse(report)
                self.task_configs[task_id] = {
                    "report": parsed,
                    "raw_report": report,
                }
                callback(-1, "completed", {"report": parsed})
            except Exception as e:
                callback(-1, "error", {"error": str(e)})

        task = loop.create_task(wait_and_callback())
        self.pending_tasks[task_id] = task

        return task_id

    def get_result(self, task_id: str) -> Optional[CapeReport]:
        """获取分析结果

        Args:
            task_id: 任务ID

        Returns:
            CapeReport 或 None
        """
        if task_id in self.task_configs:
            return self.task_configs[task_id].get("report")

        # 尝试获取
        try:
            report_json = self.client.get_report_json(task_id)
            parsed = self.parser.parse(report_json)
            self.task_configs[task_id] = {
                "report": parsed,
                "raw_report": report_json,
            }
            return parsed
        except CapeApiError as e:
            logger.error(f"Failed to get result for {task_id}: {e}")
            return None

    def get_status(self, task_id: str) -> Optional[str]:
        """获取任务状态"""
        try:
            status_info = self.client.get_task_status(task_id)
            task = status_info.get("task", {})
            return task.get("status", "unknown")
        except CapeApiError:
            return None

    def wait_for_completion(self, task_id: str, timeout: int = 300) -> Optional[CapeReport]:
        """等待任务完成"""
        try:
            report = self.client.wait_for_report(
                task_id,
                max_attempts=timeout // self.config.poll_interval,
            )
            parsed = self.parser.parse(report)
            self.task_configs[task_id] = {
                "report": parsed,
                "raw_report": report,
            }
            return parsed
        except (CapeTimeoutError, CapeApiError) as e:
            logger.error(f"Failed to wait for {task_id}: {e}")
            return None

    def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        try:
            return self.client.delete_task(task_id)
        except CapeApiError:
            return False

    def convert_to_sandbox_result(self, report: CapeReport) -> Dict[str, Any]:
        """将 CAPE 报告转换为 SandboxResult 格式

        Args:
            report: CAPE 报告

        Returns:
            兼容 SandboxResult 的字典
        """
        # 转换判定
        verdict_map = {
            CapeVerdict.MALICIOUS: "malicious",
            CapeVerdict.SUSPICIOUS: "suspicious",
            CapeVerdict.BENIGN: "benign",
            CapeVerdict.UNKNOWN: "unknown",
        }

        return {
            "sample_hash": report.sha256,
            "verdict": verdict_map.get(report.verdict, "unknown"),
            "score": report.score * 100,  # 转换为 0-100
            "malware_family": report.malware_family,
            "duration": report.duration,
            "signatures": [
                {"name": s.name, "severity": s.severity.value} for s in report.signatures
            ],
            "evasion_indicators": [
                {"category": e.category, "technique": e.technique}
                for e in report.evasion_indicators
            ],
            "mitre_techniques": list(report.mitre_techniques),
            "mitre_tactics": list(report.mitre_tactics),
            "iocs": [{"type": ioc.type, "value": ioc.value} for ioc in report.iocs],
        }

    def generate_summary(self, task_id: str) -> Optional[Dict[str, Any]]:
        """生成分析摘要"""
        report = self.get_result(task_id)
        if not report:
            return None

        return self.parser.generate_summary(report)


# ============================================================================
# 便捷函数
# ============================================================================


def create_cape_adapter(
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
) -> CapeAdapter:
    """创建 CAPE 适配器的便捷函数"""
    config = CapeAdapterConfig()
    if base_url:
        config.base_url = base_url
    if api_key:
        config.api_key = api_key
    return CapeAdapter(config)
