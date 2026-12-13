"""
Pipeline API Schemas
====================

Pydantic models for the Unified Pipeline API.
"""

from enum import Enum, StrEnum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class TaskType(StrEnum):
    COMPREHENSIVE = "comprehensive"
    FAST_SCAN = "fast_scan"
    DEEP_DIVE = "deep_dive"
    DEOBFUSCATE = "deobfuscate"


class PipelineRequest(BaseModel):
    """Request model for triggering a pipeline analysis."""

    target_path: str = Field(..., description="Absolute path to the binary file")
    task_type: TaskType = Field(TaskType.COMPREHENSIVE, description="Type of analysis to perform")
    options: Dict[str, Any] = Field(
        default_factory=dict, description="Additional configuration options"
    )
    callback_url: Optional[str] = Field(None, description="Webhook URL for completion notification")


class PipelineResponse(BaseModel):
    """Response model for a pipeline trigger."""

    job_id: str = Field(..., description="Unique ID for the analysis job")
    status: str = Field(..., description="Current status (queued, running, etc.)")
    estimated_time: str = Field("unknown", description="Estimated completion time")
    message: Optional[str] = Field(None, description="Additional information")
