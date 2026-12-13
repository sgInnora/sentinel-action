"""AI Analysis Router for APK code analysis"""

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from src.api.dependencies.rbac import require_permission
from src.api.handlers.models import Permission
from src.api.services.ai_service import AIService


router = APIRouter(
    tags=["ai-analysis"],
    dependencies=[Depends(require_permission(Permission.RUN_ANALYSIS))],
)

logger = logging.getLogger(__name__)


class CodeAnalysisRequest(BaseModel):
    """Code analysis request model"""

    code: str
    context: Optional[str] = None
    provider: Optional[str] = None


class PromptRequest(BaseModel):
    """General prompt request model"""

    prompt: str
    provider: Optional[str] = None


def get_ai_service(provider: Optional[str] = None) -> Any:
    """Dependency for getting AI service"""
    return AIService(provider_name=provider)


@router.post("/analyze-code", summary="AI代码分析", response_description="AI生成的代码安全分析报告")
async def analyze_code(
    request: CodeAnalysisRequest, ai_service: AIService = Depends(get_ai_service)
):
    """Analyze code using AI"""
    try:
        # Override provider if specified in request
        if request.provider and request.provider != ai_service.provider_name:
            ai_service = AIService(provider_name=request.provider)

        result = ai_service.analyze_code(code=request.code, context=request.context)

        return result
    except Exception as e:
        logger.error(f"Code analysis failed: {e!s}")
        raise HTTPException(status_code=500, detail=f"Code analysis failed: {e!s}")


@router.post("/generate")
async def generate_response(
    request: PromptRequest, ai_service: AIService = Depends(get_ai_service)
):
    """Generate response for any prompt"""
    try:
        # Override provider if specified in request
        if request.provider and request.provider != ai_service.provider_name:
            ai_service = AIService(provider_name=request.provider)

        response = ai_service.generate_response(request.prompt)

        return {"response": response, "provider": ai_service.provider_name}
    except Exception as e:
        logger.error(f"Response generation failed: {e!s}")
        raise HTTPException(status_code=500, detail=f"Response generation failed: {e!s}")


@router.get("/providers", summary="可用AI提供商", response_description="已配置的AI服务及其状态")
async def get_providers() -> Any:
    """Get available AI providers"""
    try:
        ai_service = AIService()
        available_providers = ai_service.get_available_providers()
        current_provider = ai_service.provider_name

        return {"current": current_provider, "available": available_providers}
    except Exception as e:
        logger.error(f"Failed to get AI providers: {e!s}")
        raise HTTPException(status_code=500, detail=f"Failed to get AI providers: {e!s}")
