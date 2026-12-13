#!/usr/bin/env python3
"""
AI Enhancement Module
-------------------

This module provides AI-powered analysis capabilities to enhance binary and
code analysis with intelligent insights and recommendations.
"""

from src.infrastructure.ai_clients.core.base import AIService, AIServiceFactory
from src.infrastructure.ai_clients.models.security import (
    AnalysisResult,
    SecurityIssue,
    SecurityReport,
    VerificationResult,
)


# 向后兼容：从analyzers_unified导入AIIntegrationManager
try:
    from src.analyzers_unified.core.ai_integration import AIIntegrationManager
except ImportError:
    AIIntegrationManager = None

# Create default instance for easy import ai = AIServiceFactory.create_service()

__all__ = [
    "AIService",
    "AIServiceFactory",
    "SecurityIssue",
    "AnalysisResult",
    "VerificationResult",
    "SecurityReport",
    "ai_service",
    "AIIntegrationManager",  # 添加到导出列表
]
