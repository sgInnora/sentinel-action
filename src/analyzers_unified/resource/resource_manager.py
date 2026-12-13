"""
资源管理器
----------

跟踪分析过程中使用的资源（文件、临时目录、进程等），
并在分析结束后自动清理。
"""

import logging
import os
import shutil
from contextlib import asynccontextmanager, contextmanager
from typing import Any, Dict, List, Optional

from .resource_types import ResourceType


logger = logging.getLogger(__name__)


class ResourceManager:
    """同步资源管理器"""

    def __init__(self, analysis_id: str) -> None:
        self.analysis_id = analysis_id
        self._resources: List[Dict[str, Any]] = []

    @contextmanager
    def register_resource(
        self, path: str, resource_type: ResourceType, cleanup_required: bool = True
    ):
        """
        注册并跟踪资源

        Args:
            path: 资源路径
            resource_type: 资源类型
            cleanup_required: 是否需要清理
        """
        resource = {
            "path": path,
            "type": resource_type,
            "cleanup_required": cleanup_required,
        }
        self._resources.append(resource)
        try:
            yield resource
        finally:
            if cleanup_required:
                self._cleanup_resource(resource)

    def cleanup_all(self) -> None:
        """清理所有需要清理的资源"""
        for resource in self._resources:
            if resource.get("cleanup_required", False):
                self._cleanup_resource(resource)
        self._resources.clear()

    def _cleanup_resource(self, resource: Dict[str, Any]) -> None:
        """清理单个资源"""
        path = resource.get("path", "")
        resource_type = resource.get("type")
        try:
            if resource_type == ResourceType.TEMP_FILE and os.path.isfile(path):
                os.unlink(path)
            elif resource_type == ResourceType.TEMP_DIR and os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass


class AsyncResourceManager:
    """异步资源管理器"""

    def __init__(self, analysis_id: str) -> None:
        self.analysis_id = analysis_id
        self._resources: List[Dict[str, Any]] = []

    @asynccontextmanager
    async def register_resource(
        self, path: str, resource_type: ResourceType, cleanup_required: bool = True
    ):
        """
        异步注册并跟踪资源

        Args:
            path: 资源路径
            resource_type: 资源类型
            cleanup_required: 是否需要清理
        """
        resource = {
            "path": path,
            "type": resource_type,
            "cleanup_required": cleanup_required,
        }
        self._resources.append(resource)
        try:
            yield resource
        finally:
            if cleanup_required:
                self._cleanup_resource(resource)

    def cleanup_all(self) -> None:
        """清理所有需要清理的资源"""
        for resource in self._resources:
            if resource.get("cleanup_required", False):
                self._cleanup_resource(resource)
        self._resources.clear()

    def _cleanup_resource(self, resource: Dict[str, Any]) -> None:
        """清理单个资源"""
        path = resource.get("path", "")
        resource_type = resource.get("type")
        try:
            if resource_type == ResourceType.TEMP_FILE and os.path.isfile(path):
                os.unlink(path)
            elif resource_type == ResourceType.TEMP_DIR and os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass
