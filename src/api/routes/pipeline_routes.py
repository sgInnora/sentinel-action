"""
Pipeline API Routes
===================

Endpoints for the Unified Analysis Pipeline.
"""

import asyncio
import logging
import uuid
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException

from src.analyzers_unified.core.models_extended import Address, BinaryType, ExtendedBinary
from src.analyzers_unified.workflow.engine import UnifiedWorkflowEngine
from src.analyzers_unified.workflow.uir import UIR
from src.api.schemas.pipeline import PipelineRequest, PipelineResponse
from src.utils.job_manager import job_manager  # Assuming we have or will create this


router = APIRouter(prefix="/v2/pipeline", tags=["pipeline"])
logger = logging.getLogger(__name__)


async def _run_pipeline_task(job_id: str, request: PipelineRequest) -> None:
    """Background task wrapper for the pipeline."""
    logger.info(f"Job {job_id}: Starting pipeline for {request.target_path}")
    try:
        # 1. Init Binary & UIR (Mocking loading for now, should use Adapter)
        binary = ExtendedBinary(
            path=request.target_path,
            binary_type=BinaryType.UNKNOWN,  # Auto-detect later
            arch="unknown",
            bits=64,
            entry_point=Address(0),
        )
        uir = UIR(binary=binary)

        # 2. Run Engine
        engine = UnifiedWorkflowEngine(uir)
        result_uir = await engine.execute_pipeline()

        # 3. Save Results (Mock)
        logger.info(f"Job {job_id}: Pipeline completed successfully.")
        # job_manager.update_status(job_id, "completed", result=result_uir)

    except Exception as e:
        logger.error(f"Job {job_id}: Pipeline failed - {e}")
        # job_manager.update_status(job_id, "failed", error=str(e))


@router.post("/run", response_model=PipelineResponse)
async def run_pipeline(request: PipelineRequest, background_tasks: BackgroundTasks) -> Any:
    """
    Trigger a unified analysis pipeline.
    """
    job_id = str(uuid.uuid4())

    # In a real system, we'd persist the job status immediately
    # job_manager.create_job(job_id)

    background_tasks.add_task(_run_pipeline_task, job_id, request)

    return PipelineResponse(
        job_id=job_id,
        status="queued",
        estimated_time="5m",
        message="Analysis started in background",
    )
