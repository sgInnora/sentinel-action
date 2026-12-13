"""
Cuckoo Sandbox Adapter - Cuckoo 沙箱适配器
==========================================

此模块提供与 Cuckoo Sandbox 的兼容性集成。
支持 Cuckoo API v2 以及报告格式解析。

功能：
1. Cuckoo API 客户端
2. 报告解析（CuckooJSON、MAEC）
3. 与现有框架的兼容性
"""

import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional

import requests


logger = logging.getLogger(__name__)


# ============================================================================
# 配置
# ============================================================================


@dataclass
class CuckooConfig:
    """Cuckoo 配置"""

    base_url: str = "http://localhost:8090"
    api_key: str = ""
    timeout: int = 30
    verify_ssl: bool = True


class CuckooStatus(Enum):
    """Cuckoo 任务状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    REPORTED = "reported"
    FAILED = "failed"


# ============================================================================
# API 客户端
# ============================================================================


class CuckooApiClient:
    """Cuckoo API 客户端"""

    def __init__(self, config: Optional[CuckooConfig] = None) -> None:
        self.config = config or CuckooConfig()
        self.session = requests.Session()
        self._setup_session()

    def _setup_session(self) -> None:
        """配置会话"""
        self.session.headers.update(
            {
                "User-Agent": "Innora-Sentinel/0.3.7",
            }
        )
        if self.config.api_key:
            self.session.headers["Authorization"] = f"Bearer {self.config.api_key}"
        self.session.verify = self.config.verify_ssl

    def _make_request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
        """发送请求"""
        url = f"{self.config.base_url}{endpoint}"
        response = self.session.request(method, url, timeout=self.config.timeout, **kwargs)
        response.raise_for_status()
        return response.json()

    def submit_file(self, file_path: str) -> str:
        """提交文件"""
        with open(file_path, "rb") as f:
            files = {"file": f}
            response = self._make_request("POST", "/tasks/create/file", files=files)
        task_id = response.get("task_ids", [response.get("task_id")])[0]
        return str(task_id)

    def submit_url(self, url: str) -> str:
        """提交 URL"""
        response = self._make_request("POST", "/tasks/create/url", data={"url": url})
        return str(response.get("task_id"))

    def get_status(self, task_id: str) -> Dict:
        """获取状态"""
        return self._make_request("GET", f"/tasks/view/{task_id}")

    def get_report(self, task_id: str) -> Dict:
        """获取报告"""
        return self._make_request("GET", f"/tasks/report/{task_id}")

    def get_report_json(self, task_id: str) -> Dict:
        """获取 JSON 报告"""
        return self._make_request("GET", f"/tasks/report/{task_id}/json")

    def list_machines(self) -> List[Dict]:
        """获取机器列表"""
        return self._make_request("GET", "/machines/list").get("machines", [])


# ============================================================================
# 报告转换器
# ============================================================================


class CuckooReportConverter:
    """Cuckoo 报告转换为通用格式"""

    def convert(self, cuckoo_report: Dict) -> Dict:
        """转换为通用格式"""
        info = cuckoo_report.get("info", {})
        target = cuckoo_report.get("target", {})

        # 提取基础信息
        result = {
            "task_id": info.get("id"),
            "sha256": target.get("sha256", ""),
            "verdict": self._determine_verdict(cuckoo_report),
            "score": info.get("score", 0) / 10.0,
            "malware_family": "",
            "duration": info.get("duration", 0),
        }

        # 提取签名
        signatures = cuckoo_report.get("signatures", [])
        result["signatures"] = [
            {"name": s.get("name"), "severity": s.get("severity")} for s in signatures
        ]

        # 提取网络
        network = cuckoo_report.get("network", {})
        result["network"] = {
            "domains": [d["domain"] for d in network.get("domains", [])],
            "ips": [i["ip"] for i in network.get("hosts", [])],
            "urls": [u["url"] for u in network.get("http", [])],
        }

        # 提取文件操作
        behavior = cuckoo_report.get("behavior", {})
        summary = behavior.get("summary", {})
        result["file_ops"] = {
            "created": summary.get("file_created", []),
            "written": summary.get("file_written", []),
            "deleted": summary.get("file_deleted", []),
        }

        # 提取注册表
        result["registry"] = {
            "set": summary.get("regkey_written", []),
            "deleted": summary.get("regkey_deleted", []),
        }

        return result

    def _determine_verdict(self, report: Dict) -> str:
        """判定恶意软件"""
        info = report.get("info", {})
        verdict = info.get("verdict", "").lower()

        if verdict in ("malicious", "suspicious", "benign"):
            return verdict

        score = info.get("score", 0)
        signatures = report.get("signatures", [])

        if score >= 8 or len(signatures) >= 3:
            return "malicious"
        if score >= 4 or len(signatures) >= 1:
            return "suspicious"
        return "unknown"


# ============================================================================
# 统一适配器
# ============================================================================


class MultiSandboxAdapter:
    """
    多沙箱统一适配器

    支持 CAPE、Cuckoo 的统一接口。
    """

    def __init__(self) -> None:
        self.cape_adapter = None
        self.cuckoo_adapter = None

    def configure_cape(self, config: Dict) -> None:
        """配置 CAPE"""
        from .cape_adapter import CapeAdapter, CapeAdapterConfig

        cape_config = CapeAdapterConfig(**config)
        self.cape_adapter = CapeAdapter(cape_config)

    def configure_cuckoo(self, config: Dict) -> None:
        """配置 Cuckoo"""
        cuckoo_config = CuckooConfig(**config)
        self.cuckoo_adapter = CuckooApiClient(cuckoo_config)

    def is_cape_available(self) -> bool:
        """检查 CAPE 是否可用"""
        if self.cape_adapter:
            return self.cape_adapter.is_available()
        return False

    def is_cuckoo_available(self) -> bool:
        """检查 Cuckoo 是否可用"""
        if self.cuckoo_adapter:
            try:
                return len(self.cuckoo_adapter.list_machines()) > 0
            except Exception:
                return False
        return False

    def get_available_sandbox(self) -> Optional[str]:
        """获取可用的沙箱"""
        if self.is_cape_available():
            return "cape"
        if self.is_cuckoo_available():
            return "cuckoo"
        return None


def create_multi_adapter() -> MultiSandboxAdapter:
    """创建多沙箱适配器"""
    return MultiSandboxAdapter()
