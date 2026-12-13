"""
CAPE Sandbox API Client
========================

CAPE (Cuckoo Anti-Evasion) Sandbox REST API 客户端。
用于与 CAPE Sandbox 服务器通信，提交样本、轮询状态、获取报告。

功能特性：
1. 样本提交与任务管理
2. 状态轮询与等待完成
3. 报告解析 (JSON/HTML/MAEC)
4. 逃逸检测增强
5. MITRE ATT&CK 映射
6. 断路器与重试机制

依赖:
- requests>=2.28.0
- pydantic>=2.0
"""

import hashlib
import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from src.infrastructure.resilience.circuit_breaker import CircuitBreaker


logger = logging.getLogger(__name__)


# ============================================================================
# 异常定义
# ============================================================================


class CapeException(Exception):
    """CAPE 基础异常"""

    pass


class CapeApiError(CapeException):
    """API 调用错误"""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class CapeAuthenticationError(CapeApiError):
    """认证失败"""

    pass


class CapeRateLimitError(CapeApiError):
    """速率限制"""

    pass


class CapeConnectionError(CapeApiError):
    """连接失败"""

    pass


class CapeTimeoutError(CapeApiError):
    """超时错误"""

    pass


class CapeTaskError(CapeException):
    """任务相关错误"""

    pass


class CapeTaskNotFoundError(CapeTaskError):
    """任务不存在"""

    pass


class CapeTaskFailedError(CapeTaskError):
    """任务失败"""

    pass


class CapeReportError(CapeException):
    """报告相关错误"""

    pass


class CapeReportNotReadyError(CapeReportError):
    """报告未就绪"""

    pass


class CapeReportParseError(CapeReportError):
    """报告解析失败"""

    pass


# ============================================================================
# 配置类
# ============================================================================


class TaskStatus(Enum):
    """CAPE 任务状态"""

    PENDING = "pending"
    RUNNING = "running"
    REPORTED = "reported"
    COLLECTED = "collected"
    COMPLETED = "completed"
    FAILED = "failed"
    ERROR = "error"
    STOPPED = "stopped"


@dataclass
class CapeConfig:
    """CAPE Sandbox 配置"""

    # 连接配置
    base_url: str = "http://localhost:8090"
    api_key: str = ""
    verify_ssl: bool = True
    timeout: int = 30

    # 提交选项默认值
    default_timeout: int = 120
    default_priority: int = 1
    default_options: List[str] = field(default_factory=list)
    default_platform: str = "windows"

    # 轮询配置
    poll_interval: int = 5
    max_poll_attempts: int = 120  # 最多等待10分钟

    # 重试配置
    max_retries: int = 3
    retry_delay: int = 2

    # 断路器配置
    circuit_failure_threshold: int = 5
    circuit_timeout: int = 60

    @classmethod
    def from_yaml(cls, path: str) -> "CapeConfig":
        """从 YAML 文件加载配置"""
        import yaml

        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return cls(**data.get("cape", {}))

    @classmethod
    def from_env(cls) -> "CapeConfig":
        """从环境变量加载配置"""
        import os

        return cls(
            base_url=os.getenv("CAPE_BASE_URL", "http://localhost:8090"),
            api_key=os.getenv("CAPE_API_KEY", ""),
            verify_ssl=os.getenv("CAPE_VERIFY_SSL", "true").lower() == "true",
            timeout=int(os.getenv("CAPE_TIMEOUT", "30")),
        )


# ============================================================================
# 提交选项
# ============================================================================


@dataclass
class SubmitOptions:
    """样本提交选项"""

    timeout: int = 120
    priority: int = 1
    options: List[str] = field(default_factory=list)
    tags: str = ""
    platform: str = "windows"
    machine: str = ""
    package: str = ""
    memory: bool = False
    enforce_timeout: bool = False
    custom: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# 断路器
# ============================================================================


# CircuitBreaker: 使用统一实现 from src.infrastructure.resilience.circuit_breaker


# ============================================================================
# 重试装饰器
# ============================================================================


def retry_on_exception(max_retries: int = 3, delay: int = 2) -> Any:
    """重试装饰器"""

    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            last_exception = None
            for attempt in range(max_retries):
                try:
                    return func(*args, **kwargs)
                except CapeRateLimitError as e:
                    # 速率限制：指数退避
                    wait_time = delay * (2**attempt)
                    logger.warning(
                        f"Rate limited, waiting {wait_time}s (attempt {attempt + 1}/{max_retries})"
                    )
                    time.sleep(wait_time)
                    last_exception = e
                except CapeConnectionError as e:
                    # 连接错误：线性退避
                    wait_time = delay * (attempt + 1)
                    logger.warning(
                        f"Connection error, retrying in {wait_time}s (attempt {attempt + 1}/{max_retries})"
                    )
                    time.sleep(wait_time)
                    last_exception = e
                except CapeApiError as e:
                    # 其他API错误：不重试
                    raise
            raise last_exception

        return wrapper

    return decorator


# ============================================================================
# API 客户端
# ============================================================================


class CapeApiClient:
    """CAPE Sandbox API 客户端"""

    def __init__(self, config: Optional[CapeConfig] = None) -> None:
        self.config = config or CapeConfig()
        self.session = requests.Session()
        self._setup_session()
        self.circuit_breaker = CircuitBreaker(
            name="cape_api",
            failure_threshold=self.config.circuit_failure_threshold,
            recovery_timeout=self.config.circuit_timeout,
        )

    def _setup_session(self) -> None:
        """配置会话"""
        # 设置默认头
        self.session.headers.update(
            {
                "User-Agent": "Innora-Sentinel/0.3.7",
                "Accept": "application/json",
            }
        )

        # 设置认证
        if self.config.api_key:
            self.session.headers["Authorization"] = f"Bearer {self.config.api_key}"

        # 设置 SSL 验证
        self.session.verify = self.config.verify_ssl

        # 设置超时
        self.timeout = self.config.timeout

    def _make_request(self, method: str, endpoint: str, **kwargs: Any) -> requests.Response:
        """统一请求处理"""
        url = f"{self.config.base_url}{endpoint}"
        timeout = kwargs.pop("timeout", self.config.timeout)

        try:
            response = self.session.request(method, url, timeout=timeout, **kwargs)
            return self._handle_response(response)
        except requests.exceptions.Timeout as e:
            raise CapeTimeoutError(f"Request timeout: {endpoint}") from e
        except requests.exceptions.ConnectionError as e:
            raise CapeConnectionError(f"Connection failed: {endpoint}") from e
        except requests.exceptions.RequestException as e:
            raise CapeApiError(f"Request error: {e}") from e

    def _handle_response(self, response: requests.Response) -> requests.Response:
        """处理响应"""
        # 认证失败
        if response.status_code == 401:
            raise CapeAuthenticationError("Invalid API key", 401)

        # 速率限制
        if response.status_code == 429:
            raise CapeRateLimitError("Rate limit exceeded", 429)

        # 其他错误
        if response.status_code >= 400:
            try:
                error_data = response.json()
                error_msg = error_data.get("error", response.text)
            except json.JSONDecodeError:
                error_msg = response.text
            raise CapeApiError(f"API error: {error_msg}", response.status_code)

        return response

    # -------------------------------------------------------------------------
    # 样本提交
    # -------------------------------------------------------------------------

    @retry_on_exception(max_retries=3, delay=2)
    def submit_file(self, file_path: str, options: Optional[SubmitOptions] = None) -> str:
        """
        提交文件到 CAPE Sandbox

        Args:
            file_path: 样本文件路径
            options: 提交选项

        Returns:
            task_id: 任务ID

        Raises:
            FileNotFoundError: 文件不存在
            CapeApiError: API 调用失败
        """
        # 验证文件
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Sample file not found: {file_path}")

        # 合并选项
        opts = options or SubmitOptions()

        # 准备表单数据
        files = {"file": (path.name, open(path, "rb"), "application/octet-stream")}
        data = {
            "timeout": opts.timeout,
            "priority": opts.priority,
            "platform": opts.platform,
        }

        if opts.tags:
            data["tags"] = opts.tags
        if opts.machine:
            data["machine"] = opts.machine
        if opts.package:
            data["package"] = opts.package
        if opts.memory:
            data["memory"] = True
        if opts.enforce_timeout:
            data["enforce_timeout"] = True
        if opts.options:
            data["options"] = ",".join(opts.options)
        if opts.custom:
            for key, value in opts.custom.items():
                data[f"custom_{key}"] = value

        # 发送请求
        response = self._make_request("POST", "/tasks/create/file", files=files, data=data)

        # 解析响应
        result = response.json()
        task_ids = result.get("task_ids", [])
        if task_ids:
            task_id = str(task_ids[0])
        else:
            task_id = str(result.get("task_id", result.get("tasks", [{}])[0].get("id")))

        logger.info(f"Submitted file {path.name} to CAPE, task_id={task_id}")
        return task_id

    @retry_on_exception(max_retries=3, delay=2)
    def submit_url(self, url: str, options: Optional[SubmitOptions] = None) -> str:
        """
        提交 URL 到 CAPE Sandbox

        Args:
            url: 要分析的 URL
            options: 提交选项

        Returns:
            task_id: 任务ID
        """
        opts = options or SubmitOptions()

        data = {
            "url": url,
            "timeout": opts.timeout,
            "priority": opts.priority,
            "platform": opts.platform,
        }

        if opts.tags:
            data["tags"] = opts.tags

        response = self._make_request("POST", "/tasks/create/url", data=data)
        result = response.json()

        task_id = str(result.get("task_ids", [result.get("task_id")])[0])
        logger.info(f"Submitted URL {url} to CAPE, task_id={task_id}")
        return task_id

    # -------------------------------------------------------------------------
    # 任务状态
    # -------------------------------------------------------------------------

    def get_task_status(self, task_id: str) -> Dict[str, Any]:
        """
        获取任务状态

        Args:
            task_id: 任务ID

        Returns:
            状态字典
        """
        response = self._make_request("GET", f"/tasks/view/{task_id}")
        return response.json()

    def get_task_report(self, task_id: str) -> Dict[str, Any]:
        """
        获取任务报告（简化版）

        Args:
            task_id: 任务ID

        Returns:
            报告字典
        """
        response = self._make_request("GET", f"/tasks/report/{task_id}")
        return response.json()

    # -------------------------------------------------------------------------
    # 报告获取
    # -------------------------------------------------------------------------

    def get_report_json(self, task_id: str) -> Dict[str, Any]:
        """获取 JSON 格式报告"""
        response = self._make_request("GET", f"/tasks/report/{task_id}/json")
        try:
            return response.json()
        except json.JSONDecodeError as e:
            raise CapeReportParseError(f"Failed to parse JSON report: {e}") from e

    def get_report_html(self, task_id: str) -> str:
        """获取 HTML 格式报告"""
        response = self._make_request("GET", f"/tasks/report/{task_id}/html")
        return response.text

    def get_report_maec(self, task_id: str) -> Dict[str, Any]:
        """获取 MAEC 格式报告"""
        response = self._make_request("GET", f"/tasks/report/{task_id}/maec")
        try:
            return response.json()
        except json.JSONDecodeError as e:
            raise CapeReportParseError(f"Failed to parse MAEC report: {e}") from e

    def get_pcap(self, task_id: str) -> bytes:
        """获取 PCAP 文件"""
        response = self._make_request("GET", f"/tasks/pcap/{task_id}")
        return response.content

    def get_mitre_attack(self, task_id: str) -> Dict[str, Any]:
        """获取 MITRE ATT&CK 映射"""
        response = self._make_request("GET", f"/tasks/mitre/{task_id}")
        return response.json()

    def get_screenshots(self, task_id: str) -> List[Dict[str, Any]]:
        """获取截图列表"""
        response = self._make_request("GET", f"/tasks/screenshots/{task_id}")
        return response.json()

    def get_dropped_files(self, task_id: str) -> List[Dict[str, Any]]:
        """获取丢弃的文件列表"""
        response = self._make_request("GET", f"/tasks/dropped/{task_id}")
        return response.json()

    # -------------------------------------------------------------------------
    # 任务列表
    # -------------------------------------------------------------------------

    def list_tasks(
        self, status: Optional[TaskStatus] = None, limit: int = 100, offset: int = 0
    ) -> List[Dict[str, Any]]:
        """获取任务列表"""
        params = {"limit": limit, "offset": offset}
        if status:
            params["status"] = status.value

        response = self._make_request("GET", "/tasks/list", params=params)
        return response.json().get("tasks", [])

    def delete_task(self, task_id: str) -> bool:
        """删除任务"""
        response = self._make_request("DELETE", f"/tasks/delete/{task_id}")
        return response.status_code == 200

    # -------------------------------------------------------------------------
    # 机器管理
    # -------------------------------------------------------------------------

    def list_machines(self) -> List[Dict[str, Any]]:
        """获取可用机器列表"""
        response = self._make_request("GET", "/machines/list")
        return response.json().get("machines", [])

    def get_machine(self, machine_id: str) -> Dict[str, Any]:
        """获取机器详情"""
        response = self._make_request("GET", f"/machines/view/{machine_id}")
        return response.json()

    # -------------------------------------------------------------------------
    # 签名
    # -------------------------------------------------------------------------

    def list_signatures(self) -> List[Dict[str, Any]]:
        """获取签名列表"""
        response = self._make_request("GET", "/signatures/list")
        return response.json().get("signatures", [])

    # -------------------------------------------------------------------------
    # 实用方法
    # -------------------------------------------------------------------------

    def wait_for_report(
        self,
        task_id: str,
        poll_interval: Optional[int] = None,
        max_attempts: Optional[int] = None,
        progress_callback: Optional[Callable[[int, str, Dict], None]] = None,
    ) -> Dict[str, Any]:
        """
        等待报告就绪

        Args:
            task_id: 任务ID
            poll_interval: 轮询间隔（秒）
            max_attempts: 最大轮询次数
            progress_callback: 进度回调 (attempt, status, info)

        Returns:
            报告字典

        Raises:
            CapeTimeoutError: 超时
            CapeTaskError: 任务失败
        """
        poll_interval = poll_interval or self.config.poll_interval
        max_attempts = max_attempts or self.config.max_poll_attempts

        for attempt in range(max_attempts):
            try:
                status_info = self.get_task_status(task_id)
                task = status_info.get("task", {})
                status = task.get("status", "pending")

                if progress_callback:
                    progress_callback(attempt, status, task)

                # 完成状态
                if status in ("reported", "collected", "completed"):
                    return self.get_report_json(task_id)

                # 失败状态
                if status in ("failed", "error", "stopped"):
                    errors = task.get("errors", [])
                    raise CapeTaskFailedError(f"Task failed: {errors}")

                # 等待下次轮询
                logger.debug(f"Task {task_id} status: {status}, waiting...")
                time.sleep(poll_interval)

            except CapeTaskFailedError:
                raise
            except Exception as e:
                logger.warning(f"Error polling task {task_id}: {e}")
                time.sleep(poll_interval)

        raise CapeTimeoutError(f"Task {task_id} polling timeout after {max_attempts} attempts")

    def analyze_file(
        self,
        file_path: str,
        options: Optional[SubmitOptions] = None,
        wait: bool = True,
        poll_interval: Optional[int] = None,
        progress_callback: Optional[Callable[[int, str, Dict], None]] = None,
    ) -> Dict[str, Any]:
        """
        提交并等待分析完成（便捷方法）

        Args:
            file_path: 样本文件路径
            options: 提交选项
            wait: 是否等待完成
            poll_interval: 轮询间隔
            progress_callback: 进度回调

        Returns:
            分析报告
        """
        # 提交样本
        task_id = self.submit_file(file_path, options)

        if not wait:
            return {"task_id": task_id, "status": "submitted"}

        # 等待报告
        report = self.wait_for_report(task_id, poll_interval, progress_callback=progress_callback)
        return report


# ============================================================================
# 便捷函数
# ============================================================================


def create_cape_client(
    base_url: Optional[str] = None, api_key: Optional[str] = None
) -> CapeApiClient:
    """创建 CAPE 客户端的便捷函数"""
    config = CapeConfig()
    if base_url:
        config.base_url = base_url
    if api_key:
        config.api_key = api_key
    return CapeApiClient(config)
