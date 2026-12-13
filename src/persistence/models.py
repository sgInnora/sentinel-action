import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    task_id: str
    tool_name: str
    title: str
    description: str
    severity: str
    type: str
    file_path: Optional[str] = None
    masvs_category: Optional[str] = None
    raw_data: Dict[str, Any]  # 原始工具输出的数据
    created_at: datetime = Field(default_factory=datetime.utcnow)


class AnalysisRecord(BaseModel):
    task_id: str
    apk_path: str
    file_format: str
    strategy: str
    start_time: datetime
    end_time: Optional[datetime] = None
    status: str
    terminate_reason: Optional[str] = None
    errors: Optional[List[str]] = None
    final_report: Optional[Dict[str, Any]] = None
