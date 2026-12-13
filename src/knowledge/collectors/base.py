import os
from abc import ABC, abstractmethod
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class TaskStatus(StrEnum):
    """任务状态枚举"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class CollectionTask(BaseModel):
    """采集任务定义"""

    task_type: str
    task_id: str = Field(default_factory=lambda: str(datetime.now().timestamp()))
    source: str = ""
    target: str = ""
    parameters: Dict[str, Any] = Field(default_factory=dict)
    params: Dict[str, Any] = Field(default_factory=dict)  # Alias for compatibility
    status: TaskStatus = TaskStatus.PENDING
    created_at: datetime = Field(default_factory=datetime.utcnow)
    description: str = ""

    def update_status(self, status: TaskStatus, result: Any = None, error: str = None) -> None:
        self.status = status
        # In a real system, this might emit an event or update DB

    def update_progress(self, progress: float) -> None:
        pass


class DataCollector(ABC):
    """数据采集器基类"""

    def __init__(self, name: str, base_dir: str, config: Optional[Dict[str, Any]] = None) -> None:
        self.name = name
        self.base_dir = base_dir
        self.config = config or {}
        # Ensure data directory exists
        self.data_dir = os.path.join(base_dir, "data", name)
        os.makedirs(self.data_dir, exist_ok=True)

    @abstractmethod
    def collect(self, task: CollectionTask) -> Dict[str, Any]:
        """执行采集任务"""
        pass

    def get_supported_task_types(self) -> list[str]:
        return []

    def log_task_progress(self, task: CollectionTask, message: str) -> None:
        # Placeholder for logging
        pass

    def save_task_result(self, task: CollectionTask) -> None:
        # Placeholder for saving
        pass
