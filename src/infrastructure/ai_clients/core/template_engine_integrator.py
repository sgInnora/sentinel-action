"""
提示模板引擎集成器
--------------

将提示模板系统与分析引擎集成，确保模板系统能够正确地被各个分析组件使用。
提供模板选择、渲染和分析流程的统一接口。
"""

import json
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from src.infrastructure.ai_clients.core.analysis_pipeline import AnalysisPipeline
from src.infrastructure.ai_clients.prompts.template_manager import TemplateManager
from src.infrastructure.ai_clients.prompts.template_processor import TemplateProcessor


# 配置日志
logger = logging.getLogger(__name__)


class TemplateEngineIntegrator:
    """
    提示模板引擎集成器，将提示模板系统与分析引擎紧密集成
    """

    def __init__(
        self,
        analysis_pipeline: Optional[AnalysisPipeline] = None,
        template_processor: Optional[TemplateProcessor] = None,
        templates_dir: Optional[str] = None,
        custom_templates_dir: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化模板引擎集成器

        Args:
            analysis_pipeline: 分析流水线实例
            template_processor: 模板处理器实例
            templates_dir: 内置模板目录
            custom_templates_dir: 自定义模板目录
            config: 配置参数
        """
        self.config = config or {}

        # 初始化或使用提供的模板处理器
        if template_processor:
            self.template_processor = template_processor
        else:
            self.template_processor = TemplateProcessor(
                templates_dir=templates_dir,
                custom_templates_dir=custom_templates_dir,
                cache_templates=self.config.get("cache_templates", True),
                default_model=self.config.get("default_model", "claude-3-opus-20240229"),
            )

        # 初始化或使用提供的分析流水线
        self.analysis_pipeline = analysis_pipeline

        # 模板使用统计
        self.template_stats = {
            "total_uses": 0,
            "template_uses": {},
            "model_uses": {},
            "task_uses": {},
            "last_reset": time.time(),
        }

        # 模板性能指标
        self.template_metrics = {}

        # 注册用于性能监控的事件处理器
        if analysis_pipeline:
            self._register_pipeline_callbacks()

        logger.info("模板引擎集成器初始化完成")

    def _register_pipeline_callbacks(self) -> None:
        """注册分析流水线的回调函数，用于收集模板性能数据"""
        # 此处应实现回调注册逻辑，但由于分析流水线可能没有提供直接的回调机制，
        # 我们将在每次分析后手动更新指标
        pass

    def analyze_with_template(
        self,
        template_id: str,
        params: Dict[str, Any],
        model: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
        cache_tags: Optional[List[str]] = None,
        force_refresh: bool = False,
    ) -> Dict[str, Any]:
        """
        使用指定模板进行分析

        Args:
            template_id: 模板ID
            params: 模板参数
            model: 模型名称
            context: 分析上下文
            cache_tags: 缓存标签
            force_refresh: 是否强制刷新缓存

        Returns:
            分析结果
        """
        if not self.analysis_pipeline:
            raise ValueError("分析流水线未初始化")

        # 选择适合指定模型的模板
        model_name = model or self.template_processor.default_model
        actual_template_id = self.template_processor.manager.get_template_for_model(
            template_id, model_name
        )

        start_time = time.time()

        # 渲染模板
        prompt = self.template_processor.manager.render_template(
            actual_template_id, params, model_name
        )
        if not prompt:
            logger.error(f"模板渲染失败: {actual_template_id}")
            return {"error": f"模板渲染失败: {actual_template_id}", "success": False}

        # 应用模型特定的后处理
        prompt = self.template_processor._post_process_prompt(prompt, model_name)

        render_time = time.time() - start_time

        # 使用分析流水线进行分析
        result = self.analysis_pipeline.analyze(
            content=prompt,
            context=context,
            model_preference=model or "auto",
            cache_tags=cache_tags or [template_id],
            force_refresh=force_refresh,
        )

        total_time = time.time() - start_time

        # 更新统计信息
        self._update_stats(
            template_id, actual_template_id, model_name, render_time, total_time, result
        )

        # 添加模板信息到结果元数据
        if "metadata" not in result:
            result["metadata"] = {}

        result["metadata"]["template"] = {
            "id": template_id,
            "actual_id": actual_template_id,
            "render_time": render_time,
            "total_time": total_time,
        }

        return result

    def analyze_task(
        self,
        task_type: str,
        content: Any,
        metadata: Optional[Dict[str, Any]] = None,
        model: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        基于任务类型进行分析

        Args:
            task_type: 任务类型
            content: 分析内容
            metadata: 内容元数据
            model: 模型名称
            options: 分析选项

        Returns:
            分析结果
        """
        if not self.analysis_pipeline:
            raise ValueError("分析流水线未初始化")

        options = options or {}
        metadata = metadata or {}

        # 获取任务对应的模板ID
        template_id = self.template_processor.get_template_for_task(task_type, model)
        if not template_id:
            logger.warning(f"找不到任务类型的模板: {task_type}")
            template_id = "general_analysis"  # 默认模板

        # 准备模板参数
        params = {
            "content": content,
            "analysis_type": task_type,
            "additional_context": metadata.get("description", ""),
        }

        # 添加元数据到参数
        for key, value in metadata.items():
            if key not in params:
                params[key] = value

        # 添加选项到参数
        for key, value in options.items():
            if key.startswith("param_") and key[6:] not in params:
                params[key[6:]] = value

        # 构建缓存标签
        cache_tags = [task_type]
        if "file_type" in metadata:
            cache_tags.append(metadata["file_type"])
        if "language" in metadata:
            cache_tags.append(metadata["language"])

        # 执行分析
        return self.analyze_with_template(
            template_id=template_id,
            params=params,
            model=model or options.get("model_preference"),
            context={"task_info": metadata},
            cache_tags=cache_tags,
            force_refresh=options.get("force_refresh", False),
        )

    def _update_stats(
        self,
        template_id: str,
        actual_template_id: str,
        model: str,
        render_time: float,
        total_time: float,
        result: Dict[str, Any],
    ):
        """
        更新模板使用统计信息

        Args:
            template_id: 请求的模板ID
            actual_template_id: 实际使用的模板ID
            model: 模型名称
            render_time: 渲染时间
            total_time: 总处理时间
            result: 分析结果
        """
        # 更新总使用次数
        self.template_stats["total_uses"] += 1

        # 更新模板使用次数
        if template_id not in self.template_stats["template_uses"]:
            self.template_stats["template_uses"][template_id] = 0
        self.template_stats["template_uses"][template_id] += 1

        # 如果实际模板与请求模板不同，也更新实际模板的使用次数
        if actual_template_id != template_id:
            if actual_template_id not in self.template_stats["template_uses"]:
                self.template_stats["template_uses"][actual_template_id] = 0
            self.template_stats["template_uses"][actual_template_id] += 1

        # 更新模型使用次数
        if model not in self.template_stats["model_uses"]:
            self.template_stats["model_uses"][model] = 0
        self.template_stats["model_uses"][model] += 1

        # 提取任务类型（如果存在）
        task_type = None
        if "metadata" in result and "task_info" in result["metadata"]:
            task_type = result["metadata"]["task_info"].get("analysis_type")

        if task_type:
            if task_type not in self.template_stats["task_uses"]:
                self.template_stats["task_uses"][task_type] = 0
            self.template_stats["task_uses"][task_type] += 1

        # 更新性能指标
        if template_id not in self.template_metrics:
            self.template_metrics[template_id] = {
                "avg_render_time": render_time,
                "avg_total_time": total_time,
                "uses": 1,
                "success_rate": 1.0 if result.get("success", False) else 0.0,
                "models": {model: 1},
            }
        else:
            metrics = self.template_metrics[template_id]
            metrics["avg_render_time"] = (
                metrics["avg_render_time"] * metrics["uses"] + render_time
            ) / (metrics["uses"] + 1)
            metrics["avg_total_time"] = (
                metrics["avg_total_time"] * metrics["uses"] + total_time
            ) / (metrics["uses"] + 1)
            metrics["uses"] += 1

            # 更新成功率
            success = 1.0 if result.get("success", False) else 0.0
            metrics["success_rate"] = (
                metrics["success_rate"] * (metrics["uses"] - 1) + success
            ) / metrics["uses"]

            # 更新模型使用情况
            if model not in metrics["models"]:
                metrics["models"][model] = 0
            metrics["models"][model] += 1

    def get_template_performance(self, template_id: Optional[str] = None) -> Dict[str, Any]:
        """
        获取模板性能指标

        Args:
            template_id: 模板ID（如果为None，则返回所有模板的指标）

        Returns:
            性能指标数据
        """
        if template_id:
            return self.template_metrics.get(
                template_id, {"error": f"未找到模板性能数据: {template_id}"}
            )

        # 返回所有模板的性能摘要
        summary = {
            "total_templates": len(self.template_metrics),
            "total_uses": self.template_stats["total_uses"],
            "avg_render_time": 0.0,
            "avg_total_time": 0.0,
            "overall_success_rate": 0.0,
            "templates": {
                k: {"uses": v["uses"], "success_rate": v["success_rate"]}
                for k, v in self.template_metrics.items()
            },
        }

        # 计算平均值
        if self.template_metrics:
            total_uses = sum(metrics["uses"] for metrics in self.template_metrics.values())
            if total_uses > 0:
                summary["avg_render_time"] = (
                    sum(
                        metrics["avg_render_time"] * metrics["uses"]
                        for metrics in self.template_metrics.values()
                    )
                    / total_uses
                )
                summary["avg_total_time"] = (
                    sum(
                        metrics["avg_total_time"] * metrics["uses"]
                        for metrics in self.template_metrics.values()
                    )
                    / total_uses
                )
                summary["overall_success_rate"] = (
                    sum(
                        metrics["success_rate"] * metrics["uses"]
                        for metrics in self.template_metrics.values()
                    )
                    / total_uses
                )

        return summary

    def optimize_templates(self) -> Dict[str, Any]:
        """
        优化模板性能

        Returns:
            优化结果
        """
        results = {"optimized": False, "actions": []}

        # 刷新模板缓存
        self.template_processor.refresh_templates()
        results["actions"].append("刷新了模板缓存")

        # 基于性能指标识别问题模板
        problem_templates = []
        for template_id, metrics in self.template_metrics.items():
            if metrics["uses"] >= 5 and metrics["success_rate"] < 0.7:
                problem_templates.append(
                    {
                        "id": template_id,
                        "success_rate": metrics["success_rate"],
                        "uses": metrics["uses"],
                    }
                )

        if problem_templates:
            results["actions"].append(f"识别出 {len(problem_templates)} 个潜在问题模板")
            results["problem_templates"] = problem_templates

        # 检查模板使用情况，识别未使用的模板
        all_templates = self.template_processor.list_available_templates()
        unused_templates = []

        for template in all_templates:
            template_id = template.get("id")
            if template_id not in self.template_stats["template_uses"]:
                unused_templates.append(template_id)

        if unused_templates:
            results["actions"].append(f"发现 {len(unused_templates)} 个未使用的模板")
            results["unused_templates"] = unused_templates[:10]  # 只显示前10个

        if results["actions"]:
            results["optimized"] = True

        return results

    def get_template_recommendations(
        self, task_type: str, model: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        获取任务的模板推荐

        Args:
            task_type: 任务类型
            model: 模型名称

        Returns:
            模板推荐
        """
        model_name = model or self.template_processor.default_model

        # 获取当前任务使用的模板
        current_template_id = self.template_processor.get_template_for_task(task_type, model_name)

        # 查找所有可用的相关模板
        related_templates = []

        # 搜索与任务类型相关的模板
        search_results = self.template_processor.search_templates(task_type)
        for template in search_results:
            if template.get("id") != current_template_id:
                related_templates.append(template)

        # 获取性能数据
        performance = {}
        if current_template_id in self.template_metrics:
            performance = {
                "uses": self.template_metrics[current_template_id]["uses"],
                "success_rate": self.template_metrics[current_template_id]["success_rate"],
                "avg_render_time": self.template_metrics[current_template_id]["avg_render_time"],
                "avg_total_time": self.template_metrics[current_template_id]["avg_total_time"],
            }

        # 组装推荐结果
        recommendations = {
            "current_template": current_template_id,
            "performance": performance,
            "related_templates": related_templates,
            "optimal_templates": {
                # 按模型分组的最优模板
                "claude-3-opus": self.template_processor.manager.get_template_for_model(
                    current_template_id, "claude-3-opus-20240229"
                ),
                "claude-3-sonnet": self.template_processor.manager.get_template_for_model(
                    current_template_id, "claude-3-sonnet-20240229"
                ),
                "qwen2-72b": self.template_processor.manager.get_template_for_model(
                    current_template_id, "qwen2-72b-instruct"
                ),
                "llama3-70b": self.template_processor.manager.get_template_for_model(
                    current_template_id, "llama3-70b-instruct"
                ),
            },
        }

        return recommendations

    def reset_stats(self) -> None:
        """重置统计信息"""
        self.template_stats = {
            "total_uses": 0,
            "template_uses": {},
            "model_uses": {},
            "task_uses": {},
            "last_reset": time.time(),
        }

        logger.info("已重置模板使用统计信息")
