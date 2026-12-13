"""
ArtifactStore — 版本化Artifact存储 (KD-8)
============================================
替代 ArtifactRegistry 的增强版本, 支持:
- 版本化存储 (每个tool保留最近N个版本)
- 轻量摘要生成 (≤300字, 含finding_count/severity/cwe)
- fetch_artifact 精确检索 (by ID or tool_name)
- 线程安全 (threading.Lock — ConcurrentToolNode是线程池不是事件循环)

设计约束:
- threading.Lock(非asyncio) — ConcurrentToolNode是线程池
- 内存优先, 大载荷已由_process_result落盘, 此处存引用+摘要
- 每个tool_name保留最近MAX_VERSIONS_PER_TOOL个版本(防内存泄漏)
"""

import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


@dataclass
class ArtifactVersion:
    """单个Artifact版本"""

    version_id: str  # uuid4[:16]
    tool_name: str
    timestamp: float
    data: Any  # 完整原始数据(内存) 或 None(已落盘)
    disk_path: Optional[str]  # 大载荷落盘路径
    summary: Dict[str, Any]  # 轻量摘要(300字以内)
    finding_count: int
    severity_max: str  # critical/high/medium/low/info
    cwe_list: List[str]  # 前5个CWE


class ArtifactStore:
    """版本化Artifact存储 — 增强版ArtifactRegistry

    线程安全, 支持版本化, 摘要生成, 精确检索。
    与 ArtifactRegistry 共存(渐进迁移)。
    """

    MAX_VERSIONS_PER_TOOL = 5  # 每个工具最多保留5个历史版本

    _instance: Optional["ArtifactStore"] = None
    _singleton_lock = threading.Lock()

    def __new__(cls) -> "ArtifactStore":
        with cls._singleton_lock:
            if cls._instance is None:
                inst = super().__new__(cls)
                # tool_name → List[ArtifactVersion] (按时间升序)
                inst._store: Dict[str, List[ArtifactVersion]] = {}
                # version_id → (tool_name, version_index) 快速反查
                inst._id_index: Dict[str, Tuple[str, int]] = {}
                inst._lock = threading.Lock()
                cls._instance = inst
            return cls._instance

    def put(
        self,
        tool_name: str,
        data: Any,
        disk_path: Optional[str] = None,
    ) -> str:
        """存入新版本, 返回artifact_id"""
        summary = _extract_summary(tool_name, data)
        version = ArtifactVersion(
            version_id=uuid.uuid4().hex[:16],
            tool_name=tool_name,
            timestamp=time.time(),
            data=data,
            disk_path=disk_path,
            summary=summary,
            finding_count=summary.get("finding_count", 0),
            severity_max=summary.get("severity_max", "info"),
            cwe_list=summary.get("cwe_list", []),
        )
        with self._lock:
            versions = self._store.setdefault(tool_name, [])
            versions.append(version)
            # 淘汰超出MAX_VERSIONS的旧版本
            while len(versions) > self.MAX_VERSIONS_PER_TOOL:
                evicted = versions.pop(0)
                self._id_index.pop(evicted.version_id, None)
            # 重建index
            for idx, v in enumerate(versions):
                self._id_index[v.version_id] = (tool_name, idx)
        return version.version_id

    def get_by_id(self, artifact_id: str) -> Optional[ArtifactVersion]:
        """按ID精确查找"""
        with self._lock:
            loc = self._id_index.get(artifact_id)
            if not loc:
                return None
            tool_name, idx = loc
            versions = self._store.get(tool_name, [])
            return versions[idx] if idx < len(versions) else None

    def get_latest(self, tool_name: str) -> Optional[ArtifactVersion]:
        """获取某工具的最新版本"""
        with self._lock:
            versions = self._store.get(tool_name, [])
            return versions[-1] if versions else None

    def get_history(self, tool_name: str) -> List[ArtifactVersion]:
        """获取某工具的所有版本"""
        with self._lock:
            return list(self._store.get(tool_name, []))

    def get_summary(self, artifact_id: str) -> Optional[Dict[str, Any]]:
        """仅返回摘要, 不加载完整data"""
        v = self.get_by_id(artifact_id)
        if not v:
            return None
        return {
            "artifact_id": v.version_id,
            "tool_name": v.tool_name,
            "finding_count": v.finding_count,
            "severity_max": v.severity_max,
            "cwe_list": v.cwe_list,
            "timestamp": v.timestamp,
            **v.summary,
        }

    def list_all(self) -> Dict[str, Dict[str, Any]]:
        """列出所有工具的最新版本摘要"""
        result = {}
        with self._lock:
            for tool_name, versions in self._store.items():
                if versions:
                    v = versions[-1]
                    result[tool_name] = {
                        "artifact_id": v.version_id,
                        "finding_count": v.finding_count,
                        "severity_max": v.severity_max,
                        "versions": len(versions),
                    }
        return result

    def clear(self) -> None:
        """清空所有数据"""
        with self._lock:
            self._store.clear()
            self._id_index.clear()

    @classmethod
    def reset_singleton(cls) -> None:
        """测试用 — 重置单例"""
        with cls._singleton_lock:
            cls._instance = None


# ---- 摘要提取 ----

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _extract_summary(tool_name: str, data: Any) -> Dict[str, Any]:
    """从Tool结果中提取轻量摘要(≤300字JSON)"""
    if not isinstance(data, dict):
        text = str(data)[:200] if data is not None else ""
        return {
            "text": text,
            "finding_count": 0,
            "severity_max": "info",
            "cwe_list": [],
        }

    # 延迟导入避免循环
    from .tool_output import _SECURITY_FINDING_KEYS

    finding_count = 0
    severity_max = "info"
    cwe_list: List[str] = []

    for key in _SECURITY_FINDING_KEYS:
        items = data.get(key, [])
        if isinstance(items, list):
            finding_count += len(items)
            for item in items[:20]:  # 只扫前20个
                if isinstance(item, dict):
                    sev = str(item.get("severity", "info")).lower()
                    if _SEV_ORDER.get(sev, 0) > _SEV_ORDER.get(severity_max, 0):
                        severity_max = sev
                    cwe = item.get("cwe", item.get("cwe_id", ""))
                    if cwe and str(cwe) not in cwe_list:
                        cwe_list.append(str(cwe))

    # 标量字段摘要(排除大载荷)
    scalar_summary: Dict[str, Any] = {}
    for k, v in data.items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            if isinstance(v, str) and len(v) > 100:
                scalar_summary[k] = v[:80] + "..."
            else:
                scalar_summary[k] = v
        if len(scalar_summary) >= 10:
            break

    return {
        "finding_count": finding_count,
        "severity_max": severity_max,
        "cwe_list": cwe_list[:5],
        **scalar_summary,
    }


def build_light_message(
    func_name: str,
    artifact_id: str,
    summary: Dict[str, Any],
    status: str,
    original_message: str,
) -> str:
    """构建≤300字的轻量ToolMessage摘要"""
    fc = summary.get("finding_count", 0)
    sev = summary.get("severity_max", "info")
    cwe = summary.get("cwe_list", [])

    parts = [
        f"[{status.upper()}] {func_name}",
        f"findings={fc} severity_max={sev}",
    ]
    if cwe:
        parts.append(f"cwe={','.join(str(c) for c in cwe[:3])}")
    parts.append(f"artifact_id={artifact_id}")
    # 追加原始message前80字
    if original_message:
        parts.append(original_message[:80])

    result = " | ".join(parts)
    return result[:300]
