"""
LangGraph Agent Tools: AI Tuning & Evaluation — AI模型调优与评估工具集
====================================================================
Auto-discovered by tool_registry.py

5 tools:
- evaluate_binary_analysis_model: 二进制分析模型评估
- schedule_batch_analysis: 批量分析调度
- monitor_gpu_resources: GPU资源监控
- manage_prompt_templates: 提示词模板管理
- tune_analysis_model: 分析模型微调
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
    from src.infrastructure.ai_clients.evaluation.binary_analysis_evaluator import (
        BinaryAnalysisEvaluator,
    )

    _HAS_BINARY_EVAL = True
except ImportError:
    _HAS_BINARY_EVAL = False

try:
    from src.infrastructure.ai_clients.core.batch_scheduler import SchedulingStrategy

    _HAS_BATCH_SCHEDULER = True
except ImportError:
    _HAS_BATCH_SCHEDULER = False

try:
    from src.infrastructure.ai_clients.optimization.gpu_monitor import GPUStatus

    _HAS_GPU_MONITOR = True
except ImportError:
    _HAS_GPU_MONITOR = False

try:
    from src.infrastructure.ai_clients.prompts.template_manager import TemplateManager

    _HAS_TEMPLATE_MANAGER = True
except ImportError:
    _HAS_TEMPLATE_MANAGER = False

try:
    from src.infrastructure.ai_clients.tuning.tuning_manager import TuningManager

    _HAS_TUNING = True
except (ImportError, SyntaxError, Exception):
    _HAS_TUNING = False


# ============================================================================
# Input Schemas
# ============================================================================


class BinaryEvalInput(BaseModel):
    model_id: str = Field(description="模型标识符")
    test_samples: List[Dict[str, Any]] = Field(default=[], description="测试样本列表")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class BatchScheduleInput(BaseModel):
    tasks: List[Dict[str, Any]] = Field(description="任务列表")
    strategy: str = Field(default="priority", description="调度策略 (fifo/priority/round_robin)")
    max_concurrent: int = Field(default=5, description="最大并发数")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class GPUMonitorInput(BaseModel):
    check_type: str = Field(default="status", description="检查类型 (status/utilization/memory)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class TemplateManageInput(BaseModel):
    action: str = Field(description="操作 (list/get/validate)")
    template_name: str = Field(default="", description="模板名称")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class TuneModelInput(BaseModel):
    model_id: str = Field(description="模型标识符")
    training_data: List[Dict[str, Any]] = Field(default=[], description="训练数据")
    learning_rate: float = Field(default=1e-5, description="学习率")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("evaluate_binary_analysis_model", args_schema=BinaryEvalInput)
@standardize_tool_output
def evaluate_binary_analysis_model(
    model_id: str,
    test_samples: Optional[List[Dict[str, Any]]] = None,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """评估二进制分析AI模型性能 — 准确率/召回率/F1/延迟指标。"""
    if not _HAS_BINARY_EVAL:
        return {
            "success": False,
            "error": "BinaryAnalysisEvaluator not available",
            "status": "error",
        }
    try:
        evaluator = BinaryAnalysisEvaluator()
        result = evaluator.evaluate(model_id, samples=test_samples or [])
        metrics = (
            result.get("metrics", {})
            if isinstance(result, dict)
            else getattr(result, "metrics", {})
        )
        output = {
            "model_id": model_id,
            "accuracy": metrics.get("accuracy", 0.0),
            "precision": metrics.get("precision", 0.0),
            "recall": metrics.get("recall", 0.0),
            "f1_score": metrics.get("f1_score", 0.0),
            "latency_ms": metrics.get("latency_ms", 0),
            "samples_tested": len(test_samples or []),
        }
        ArtifactRegistry.register("evaluate_binary_analysis_model", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Binary analysis model evaluation failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("schedule_batch_analysis", args_schema=BatchScheduleInput)
@standardize_tool_output
def schedule_batch_analysis(
    tasks: List[Dict[str, Any]],
    strategy: str = "priority",
    max_concurrent: int = 5,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """批量分析任务调度 — FIFO/优先级/轮询策略的分析任务编排。"""
    if not _HAS_BATCH_SCHEDULER:
        return {"success": False, "error": "BatchScheduler not available", "status": "error"}
    try:
        # Sort by priority if strategy is priority
        sorted_tasks = list(tasks)
        if strategy == "priority":
            sorted_tasks.sort(key=lambda t: t.get("priority", 0), reverse=True)
        batches = []
        for i in range(0, len(sorted_tasks), max_concurrent):
            batch = sorted_tasks[i : i + max_concurrent]
            batches.append(
                {
                    "batch_id": i // max_concurrent,
                    "tasks": len(batch),
                    "task_ids": [t.get("id", f"task_{j}") for j, t in enumerate(batch)],
                }
            )
        output = {
            "total_tasks": len(tasks),
            "batches_created": len(batches),
            "strategy": strategy,
            "max_concurrent": max_concurrent,
            "batches": batches[:20],
        }
        ArtifactRegistry.register("schedule_batch_analysis", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Batch scheduling failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("monitor_gpu_resources", args_schema=GPUMonitorInput)
@standardize_tool_output
def monitor_gpu_resources(
    check_type: str = "status",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """监控GPU资源使用情况 — Metal/MPS/CUDA内存和利用率。"""
    if not _HAS_GPU_MONITOR:
        return {"success": False, "error": "GPUMonitor not available", "status": "error"}
    try:
        import platform

        gpu_info = {"platform": platform.machine(), "backend": "unknown"}
        # Detect available GPU backends
        try:
            import mlx.core as mx

            gpu_info["backend"] = "mlx"
            gpu_info["mlx_available"] = True
        except ImportError:
            gpu_info["mlx_available"] = False
        try:
            import torch

            gpu_info["mps_available"] = (
                torch.backends.mps.is_available() if hasattr(torch.backends, "mps") else False
            )
            gpu_info["cuda_available"] = torch.cuda.is_available()
        except ImportError:
            gpu_info["mps_available"] = False
            gpu_info["cuda_available"] = False
        output = {
            "gpu_info": gpu_info,
            "check_type": check_type,
        }
        ArtifactRegistry.register("monitor_gpu_resources", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("GPU monitoring failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("manage_prompt_templates", args_schema=TemplateManageInput)
@standardize_tool_output
def manage_prompt_templates(
    action: str,
    template_name: str = "",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """管理分析提示词模板 — 列表/获取/验证安全分析提示词。"""
    if not _HAS_TEMPLATE_MANAGER:
        return {"success": False, "error": "TemplateManager not available", "status": "error"}
    try:
        manager = TemplateManager()
        if action == "list":
            templates = manager.list_templates() if hasattr(manager, "list_templates") else []
            output = {
                "templates_count": len(templates),
                "templates": templates[:30],
                "action": "list",
            }
        elif action == "get" and template_name:
            template = (
                manager.get_template(template_name) if hasattr(manager, "get_template") else None
            )
            content = (
                template.get("content", "")
                if isinstance(template, dict)
                else getattr(template, "content", "")
            )
            output = {
                "template_name": template_name,
                "content_preview": str(content)[:500],
                "action": "get",
            }
        elif action == "validate" and template_name:
            is_valid = (
                manager.validate_template(template_name)
                if hasattr(manager, "validate_template")
                else False
            )
            output = {"template_name": template_name, "is_valid": is_valid, "action": "validate"}
        else:
            output = {"error": f"Unknown action: {action}", "action": action}
        ArtifactRegistry.register("manage_prompt_templates", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Prompt template management failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("tune_analysis_model", args_schema=TuneModelInput)
@standardize_tool_output
def tune_analysis_model(
    model_id: str,
    training_data: Optional[List[Dict[str, Any]]] = None,
    learning_rate: float = 1e-5,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """微调安全分析AI模型 — LoRA/QLoRA适配器训练。"""
    if not _HAS_TUNING:
        return {"success": False, "error": "TuningManager not available", "status": "error"}
    try:
        manager = TuningManager()
        result = manager.tune(model_id, data=training_data or [], lr=learning_rate)
        metrics = (
            result.get("metrics", {})
            if isinstance(result, dict)
            else getattr(result, "metrics", {})
        )
        output = {
            "model_id": model_id,
            "training_samples": len(training_data or []),
            "learning_rate": learning_rate,
            "loss": metrics.get("loss", 0.0),
            "epochs_completed": metrics.get("epochs", 0),
        }
        ArtifactRegistry.register("tune_analysis_model", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Model tuning failed")
        return {"success": False, "error": str(e), "status": "error"}
