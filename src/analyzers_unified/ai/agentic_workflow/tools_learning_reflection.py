"""
LangGraph Agent Tools: Learning & Reflection — 学习记忆与自反思工具集
====================================================================
Auto-discovered by tool_registry.py

5 tools:
- reflect_on_analysis: 分析自反思
- learn_from_feedback: 反馈学习
- collect_apk_samples: APK样本收集
- manage_learning_state: 学习状态管理
- integrate_knowledge_system: 知识系统集成
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports
# ============================================================================

try:
    from src.knowledge.learning_memory.reflection import SelfReflection

    _HAS_REFLECTION = True
except ImportError:
    _HAS_REFLECTION = False

try:
    from src.infrastructure.ai_clients.learning.learning_manager import LearningManager

    _HAS_LEARNING = True
except ImportError:
    _HAS_LEARNING = False

try:
    from src.knowledge.collectors.apk_download_collector import APKDownloadCollector

    _HAS_APK_COLLECTOR = True
except ImportError:
    _HAS_APK_COLLECTOR = False

try:
    from src.knowledge.knowledge_graph_system import KnowledgeGraphSystem

    _HAS_KG_SYSTEM = True
except ImportError:
    _HAS_KG_SYSTEM = False

try:
    from src.infrastructure.ai_clients.distributed.distributed_inference import (
        DistributedInferenceConfig,
    )

    _HAS_DISTRIBUTED = True
except ImportError:
    _HAS_DISTRIBUTED = False


# ============================================================================
# Input Schemas
# ============================================================================


class ReflectionInput(BaseModel):
    analysis_results: Dict[str, Any] = Field(description="分析结果")
    reflection_depth: str = Field(default="standard", description="反思深度 (quick/standard/deep)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class FeedbackInput(BaseModel):
    tool_name: str = Field(description="工具名称")
    feedback: Dict[str, Any] = Field(description="反馈数据")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class APKCollectorInput(BaseModel):
    source: str = Field(default="local", description="样本来源 (local/repository)")
    category: str = Field(default="malware", description="样本类别 (malware/benign/mixed)")
    max_samples: int = Field(default=10, description="最大样本数")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class LearningStateInput(BaseModel):
    action: str = Field(description="操作 (status/save/reset)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class KGIntegrationInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="发现列表")
    integration_mode: str = Field(default="merge", description="集成模式 (merge/replace/append)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("reflect_on_analysis", args_schema=ReflectionInput)
@standardize_tool_output
def reflect_on_analysis(
    analysis_results: Dict[str, Any],
    reflection_depth: str = "standard",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """分析自反思 — 评估分析质量、识别盲区、生成改进建议。"""
    if not _HAS_REFLECTION:
        return {"success": False, "error": "SelfReflection not available", "status": "error"}
    try:
        reflection = SelfReflection()
        result = reflection.reflect(analysis_results, depth=reflection_depth)
        insights = (
            result.get("insights", [])
            if isinstance(result, dict)
            else getattr(result, "insights", [])
        )
        blind_spots = (
            result.get("blind_spots", [])
            if isinstance(result, dict)
            else getattr(result, "blind_spots", [])
        )
        output = {
            "insights_count": len(insights),
            "blind_spots_count": len(blind_spots),
            "insights": insights[:20],
            "blind_spots": blind_spots[:10],
            "reflection_depth": reflection_depth,
        }
        ArtifactRegistry.register("reflect_on_analysis", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Analysis reflection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("learn_from_feedback", args_schema=FeedbackInput)
@standardize_tool_output
def learn_from_feedback(
    tool_name: str,
    feedback: Dict[str, Any],
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """从反馈中学习 — 记录工具执行反馈，优化后续分析策略。"""
    if not _HAS_LEARNING:
        return {"success": False, "error": "LearningManager not available", "status": "error"}
    try:
        manager = LearningManager()
        result = manager.learn(tool_name, feedback) if hasattr(manager, "learn") else {}
        updated = (
            result.get("updated", False)
            if isinstance(result, dict)
            else getattr(result, "updated", False)
        )
        output = {
            "tool_name": tool_name,
            "feedback_recorded": True,
            "model_updated": updated,
            "feedback_type": feedback.get("type", "general"),
        }
        ArtifactRegistry.register("learn_from_feedback", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Feedback learning failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("collect_apk_samples", args_schema=APKCollectorInput)
@standardize_tool_output
def collect_apk_samples(
    source: str = "local",
    category: str = "malware",
    max_samples: int = 10,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """收集APK样本 — 从本地/仓库获取分析样本用于训练和基准测试。"""
    if not _HAS_APK_COLLECTOR:
        return {"success": False, "error": "APKDownloadCollector not available", "status": "error"}
    try:
        collector = APKDownloadCollector()
        result = (
            collector.collect(source=source, category=category, max_samples=max_samples)
            if hasattr(collector, "collect")
            else {}
        )
        samples = (
            result.get("samples", [])
            if isinstance(result, dict)
            else getattr(result, "samples", [])
        )
        output = {
            "samples_collected": len(samples),
            "source": source,
            "category": category,
            "max_samples": max_samples,
            "samples": (
                [{"path": s.get("path", ""), "size": s.get("size", 0)} for s in samples[:20]]
                if samples
                else []
            ),
        }
        ArtifactRegistry.register("collect_apk_samples", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("APK sample collection failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("manage_learning_state", args_schema=LearningStateInput)
@standardize_tool_output
def manage_learning_state(
    action: str,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """管理学习状态 — 保存/恢复/重置分析学习模型状态。"""
    if not _HAS_LEARNING:
        return {"success": False, "error": "LearningManager not available", "status": "error"}
    try:
        manager = LearningManager()
        if action == "status":
            state = manager.get_status() if hasattr(manager, "get_status") else {}
            output = {"action": "status", "state": state}
        elif action == "save":
            saved = manager.save_state() if hasattr(manager, "save_state") else False
            output = {"action": "save", "saved": bool(saved)}
        elif action == "reset":
            reset = manager.reset() if hasattr(manager, "reset") else False
            output = {"action": "reset", "reset": bool(reset)}
        else:
            output = {"action": action, "error": f"Unknown action: {action}"}
        ArtifactRegistry.register("manage_learning_state", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Learning state management failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("integrate_knowledge_system", args_schema=KGIntegrationInput)
@standardize_tool_output
def integrate_knowledge_system(
    findings: List[Dict[str, Any]],
    integration_mode: str = "merge",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """知识系统集成 — 将分析发现合并入知识图谱+向量库。"""
    if not _HAS_KG_SYSTEM:
        return {"success": False, "error": "KnowledgeGraphSystem not available", "status": "error"}
    try:
        system = KnowledgeGraphSystem()
        result = (
            system.integrate(findings, mode=integration_mode)
            if hasattr(system, "integrate")
            else {}
        )
        nodes_added = (
            result.get("nodes_added", 0)
            if isinstance(result, dict)
            else getattr(result, "nodes_added", 0)
        )
        edges_added = (
            result.get("edges_added", 0)
            if isinstance(result, dict)
            else getattr(result, "edges_added", 0)
        )
        output = {
            "findings_processed": len(findings),
            "nodes_added": nodes_added,
            "edges_added": edges_added,
            "integration_mode": integration_mode,
        }
        ArtifactRegistry.register("integrate_knowledge_system", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Knowledge system integration failed")
        return {"success": False, "error": str(e), "status": "error"}
