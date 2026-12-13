#!/usr/bin/env python3

"""
分析模型
------

定义与分析任务相关的数据模型。
"""

from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class AnalysisStatus(StrEnum):
    """分析状态枚举"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"


class BinaryType(StrEnum):
    """二进制文件类型枚举"""

    APK = "apk"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    UNKNOWN = "unknown"


class AnalysisOptions(BaseModel):
    """分析选项"""

    analysis_level: str = Field(default="basic", description="分析级别：basic, advanced, full")
    enable_ai: bool = Field(default=False, description="是否启用AI分析")
    enable_dynamic: bool = Field(default=False, description="是否启用动态分析")
    custom_rules: Optional[List[str]] = Field(default=None, description="自定义规则列表")
    timeout: int = Field(default=1800, description="分析超时时间(秒)")
    engines: Optional[List[str]] = Field(default=None, description="要使用的引擎列表")

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "analysis_level": "advanced",
                    "enable_ai": True,
                    "enable_dynamic": False,
                    "custom_rules": ["rule1", "rule2"],
                    "timeout": 3600,
                    "engines": ["ghidra", "radare2"],
                }
            ]
        }
    )


class AnalysisRequest(BaseModel):
    """分析请求"""

    binary_path: str = Field(..., description="二进制文件路径")
    binary_type: Optional[BinaryType] = Field(default=None, description="二进制文件类型")
    options: Optional[AnalysisOptions] = Field(default=None, description="分析选项")

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "binary_path": "/path/to/file.apk",
                    "binary_type": "apk",
                    "options": {"analysis_level": "advanced", "enable_ai": True},
                }
            ]
        }
    )


class AnalysisTask(BaseModel):
    """分析任务"""

    task_id: str = Field(..., description="任务ID")
    binary_path: str = Field(..., description="二进制文件路径")
    binary_type: BinaryType = Field(..., description="二进制文件类型")
    status: AnalysisStatus = Field(default=AnalysisStatus.PENDING, description="任务状态")
    options: AnalysisOptions = Field(default_factory=AnalysisOptions, description="分析选项")
    created_at: datetime = Field(default_factory=datetime.now, description="创建时间")
    updated_at: Optional[datetime] = Field(default=None, description="更新时间")
    completed_at: Optional[datetime] = Field(default=None, description="完成时间")
    progress: int = Field(default=0, description="进度(0-100)")
    current_stage: Optional[str] = Field(default=None, description="当前阶段")
    error_message: Optional[str] = Field(default=None, description="错误信息")
    result_path: Optional[str] = Field(default=None, description="结果路径")


class AnalysisResult(BaseModel):
    """分析结果"""

    task_id: str = Field(..., description="任务ID")
    binary_path: str = Field(..., description="二进制文件路径")
    binary_type: BinaryType = Field(..., description="二进制文件类型")
    success: bool = Field(..., description="是否成功")
    execution_time: float = Field(..., description="执行时间(秒)")
    engines_used: List[str] = Field(..., description="使用的引擎")
    summary: Dict[str, Any] = Field(..., description="摘要信息")
    results: Dict[str, Any] = Field(..., description="详细结果")
    created_at: datetime = Field(default_factory=datetime.now, description="创建时间")


class AnalysisTaskResponse(BaseModel):
    """分析任务响应"""

    task_id: str = Field(..., description="任务ID")
    status: AnalysisStatus = Field(..., description="任务状态")
    progress: int = Field(..., description="进度(0-100)")
    current_stage: Optional[str] = Field(default=None, description="当前阶段")
    created_at: datetime = Field(..., description="创建时间")
    estimated_time: Optional[int] = Field(default=None, description="估计剩余时间(秒)")
    results: Optional[Dict[str, Any]] = Field(default=None, description="初步结果(如果有)")

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "task_id": "550e8400-e29b-41d4-a716-446655440000",
                    "status": "running",
                    "progress": 45,
                    "current_stage": "static_analysis",
                    "created_at": "2024-03-01T12:00:00Z",
                    "estimated_time": 300,
                }
            ]
        }
    )
