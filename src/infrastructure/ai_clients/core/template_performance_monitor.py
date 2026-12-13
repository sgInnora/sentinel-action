"""
模板性能监控器
-----------

监控和分析提示模板的性能，提供数据驱动的优化建议。
"""

import datetime
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np

from src.infrastructure.ai_clients.prompts.template_manager import TemplateManager
from src.infrastructure.ai_clients.prompts.template_processor import TemplateProcessor


# 配置日志
logger = logging.getLogger(__name__)


class TemplateMetric:
    """模板性能指标"""

    def __init__(self, template_id: str) -> None:
        """
        初始化模板指标

        Args:
            template_id: 模板ID
        """
        self.template_id = template_id
        self.uses = 0
        self.success_count = 0
        self.render_times = []
        self.total_times = []
        self.model_uses = {}
        self.model_success = {}
        self.token_counts = []
        self.last_used = time.time()
        self.first_used = time.time()

    def update(
        self,
        success: bool,
        render_time: float,
        total_time: float,
        model: str,
        token_count: Optional[int] = None,
    ):
        """
        更新指标

        Args:
            success: 是否成功
            render_time: 渲染时间
            total_time: 总时间
            model: 模型名称
            token_count: 令牌数量
        """
        self.uses += 1
        if success:
            self.success_count += 1

        self.render_times.append(render_time)
        self.total_times.append(total_time)

        if token_count is not None:
            self.token_counts.append(token_count)

        if model not in self.model_uses:
            self.model_uses[model] = 0
            self.model_success[model] = 0

        self.model_uses[model] += 1
        if success:
            self.model_success[model] += 1

        self.last_used = time.time()

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息字典
        """
        stats = {
            "template_id": self.template_id,
            "uses": self.uses,
            "success_rate": self.success_count / max(1, self.uses),
            "avg_render_time": np.mean(self.render_times) if self.render_times else 0,
            "avg_total_time": np.mean(self.total_times) if self.total_times else 0,
            "min_total_time": min(self.total_times) if self.total_times else 0,
            "max_total_time": max(self.total_times) if self.total_times else 0,
            "last_used": self.last_used,
            "first_used": self.first_used,
            "days_active": (time.time() - self.first_used) / 86400,
            "models": {},
        }

        # 添加模型特定统计
        for model, uses in self.model_uses.items():
            stats["models"][model] = {
                "uses": uses,
                "success_rate": self.model_success[model] / max(1, uses),
            }

        # 添加令牌统计
        if self.token_counts:
            stats["avg_tokens"] = np.mean(self.token_counts)
            stats["max_tokens"] = max(self.token_counts)

        return stats


class TemplatePerfSnapshot:
    """模板性能快照"""

    def __init__(self, timestamp: float, metrics: Dict[str, Dict[str, Any]]) -> None:
        """
        初始化性能快照

        Args:
            timestamp: 时间戳
            metrics: 指标数据
        """
        self.timestamp = timestamp
        self.metrics = metrics
        self.date = datetime.datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {"timestamp": self.timestamp, "date": self.date, "metrics": self.metrics}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TemplatePerfSnapshot":
        """
        从字典创建快照

        Args:
            data: 字典数据

        Returns:
            快照对象
        """
        return cls(timestamp=data["timestamp"], metrics=data["metrics"])


class TemplatePerformanceMonitor:
    """
    提示模板性能监控器

    监控提示模板的性能指标，提供优化建议，自动检测性能问题。
    """

    def __init__(
        self,
        template_manager: Optional[TemplateManager] = None,
        data_dir: Optional[str] = None,
        auto_save: bool = True,
        snapshot_interval: int = 86400,  # 默认每天创建一次快照
        max_snapshots: int = 30,  # 保留最近30天的快照
        optimization_threshold: float = 0.7,  # 优化建议阈值
    ):
        """
        初始化模板性能监控器

        Args:
            template_manager: 模板管理器
            data_dir: 数据目录
            auto_save: 是否自动保存
            snapshot_interval: 快照间隔（秒）
            max_snapshots: 最大快照数量
            optimization_threshold: 优化建议阈值
        """
        self.template_manager = template_manager
        self.data_dir = data_dir or os.path.join(
            os.path.dirname(__file__), "../../../data/template_metrics"
        )
        self.auto_save = auto_save
        self.snapshot_interval = snapshot_interval
        self.max_snapshots = max_snapshots
        self.optimization_threshold = optimization_threshold

        # 创建数据目录
        os.makedirs(self.data_dir, exist_ok=True)

        # 模板性能指标
        self.metrics: Dict[str, TemplateMetric] = {}

        # 性能快照
        self.snapshots: List[TemplatePerfSnapshot] = []

        # 上次快照时间
        self.last_snapshot_time = 0

        # 加载历史数据
        self._load_metrics()
        self._load_snapshots()

        # 设置自动保存和快照定时器
        if auto_save:
            self._setup_auto_save()

        logger.info(f"模板性能监控器初始化完成，监控 {len(self.metrics)} 个模板")

    def _setup_auto_save(self) -> None:
        """设置自动保存定时器"""

        def auto_save_job() -> None:
            while True:
                time.sleep(3600)  # 每小时检查一次
                try:
                    # 保存指标
                    self.save_metrics()

                    # 检查是否需要创建快照
                    current_time = time.time()
                    if current_time - self.last_snapshot_time >= self.snapshot_interval:
                        self.create_snapshot()

                except Exception as e:
                    logger.error(f"自动保存出错: {e}")

        # 创建后台线程
        thread = threading.Thread(target=auto_save_job, daemon=True)
        thread.start()

    def _load_metrics(self) -> None:
        """加载历史指标数据"""
        metrics_file = os.path.join(self.data_dir, "template_metrics.json")

        if os.path.exists(metrics_file):
            try:
                with open(metrics_file, encoding="utf-8") as f:
                    metrics_data = json.load(f)

                # 创建指标对象
                for template_id, data in metrics_data.items():
                    metric = TemplateMetric(template_id)
                    metric.uses = data.get("uses", 0)
                    metric.success_count = data.get("success_count", 0)
                    metric.render_times = data.get("render_times", [])
                    metric.total_times = data.get("total_times", [])
                    metric.model_uses = data.get("model_uses", {})
                    metric.model_success = data.get("model_success", {})
                    metric.token_counts = data.get("token_counts", [])
                    metric.last_used = data.get("last_used", time.time())
                    metric.first_used = data.get("first_used", time.time())

                    self.metrics[template_id] = metric

                logger.info(f"已加载 {len(self.metrics)} 个模板的历史性能数据")

            except Exception as e:
                logger.error(f"加载历史指标数据失败: {e}")

    def _load_snapshots(self) -> None:
        """加载历史快照数据"""
        snapshots_dir = os.path.join(self.data_dir, "snapshots")

        if not os.path.exists(snapshots_dir):
            os.makedirs(snapshots_dir, exist_ok=True)
            return

        try:
            # 查找所有快照文件
            snapshot_files = [f for f in os.listdir(snapshots_dir) if f.endswith(".json")]

            # 按时间戳排序
            snapshot_files.sort(key=lambda f: int(f.split("_")[1].split(".")[0]))

            # 加载快照（最多加载max_snapshots个）
            for filename in snapshot_files[-self.max_snapshots :]:
                try:
                    with open(os.path.join(snapshots_dir, filename), encoding="utf-8") as f:
                        snapshot_data = json.load(f)

                    snapshot = TemplatePerfSnapshot.from_dict(snapshot_data)
                    self.snapshots.append(snapshot)

                    # 更新最后快照时间
                    if snapshot.timestamp > self.last_snapshot_time:
                        self.last_snapshot_time = snapshot.timestamp

                except Exception as e:
                    logger.error(f"加载快照文件 {filename} 失败: {e}")

            logger.info(f"已加载 {len(self.snapshots)} 个性能快照")

        except Exception as e:
            logger.error(f"加载历史快照数据失败: {e}")

    def record_template_usage(
        self,
        template_id: str,
        actual_template_id: str,
        success: bool,
        render_time: float,
        total_time: float,
        model: str,
        token_count: Optional[int] = None,
    ):
        """
        记录模板使用情况

        Args:
            template_id: 请求的模板ID
            actual_template_id: 实际使用的模板ID
            success: 是否成功
            render_time: 渲染时间
            total_time: 总时间
            model: 模型名称
            token_count: 令牌数量
        """
        # 更新请求模板的指标
        if template_id not in self.metrics:
            self.metrics[template_id] = TemplateMetric(template_id)

        self.metrics[template_id].update(
            success=success,
            render_time=render_time,
            total_time=total_time,
            model=model,
            token_count=token_count,
        )

        # 如果实际模板与请求模板不同，也更新实际模板的指标
        if actual_template_id != template_id:
            if actual_template_id not in self.metrics:
                self.metrics[actual_template_id] = TemplateMetric(actual_template_id)

            self.metrics[actual_template_id].update(
                success=success,
                render_time=render_time,
                total_time=total_time,
                model=model,
                token_count=token_count,
            )

    def save_metrics(self) -> bool:
        """保存指标数据到文件"""
        metrics_file = os.path.join(self.data_dir, "template_metrics.json")

        try:
            # 转换指标对象为可序列化的字典
            metrics_data = {}
            for template_id, metric in self.metrics.items():
                metrics_data[template_id] = {
                    "uses": metric.uses,
                    "success_count": metric.success_count,
                    "render_times": metric.render_times,
                    "total_times": metric.total_times,
                    "model_uses": metric.model_uses,
                    "model_success": metric.model_success,
                    "token_counts": metric.token_counts,
                    "last_used": metric.last_used,
                    "first_used": metric.first_used,
                }

            # 保存数据
            with open(metrics_file, "w", encoding="utf-8") as f:
                json.dump(metrics_data, f, ensure_ascii=False, indent=2)

            logger.debug(f"已保存 {len(self.metrics)} 个模板的性能数据")

            return True

        except Exception as e:
            logger.error(f"保存指标数据失败: {e}")
            return False

    def create_snapshot(self) -> bool:
        """
        创建性能快照

        Returns:
            是否成功
        """
        current_time = time.time()
        snapshots_dir = os.path.join(self.data_dir, "snapshots")

        # 确保目录存在
        os.makedirs(snapshots_dir, exist_ok=True)

        try:
            # 生成快照数据
            metrics_data = {}
            for template_id, metric in self.metrics.items():
                metrics_data[template_id] = metric.get_stats()

            # 创建快照对象
            snapshot = TemplatePerfSnapshot(timestamp=current_time, metrics=metrics_data)

            # 保存快照
            filename = f"snapshot_{int(current_time)}.json"
            filepath = os.path.join(snapshots_dir, filename)

            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(snapshot.to_dict(), f, ensure_ascii=False, indent=2)

            # 添加到快照列表
            self.snapshots.append(snapshot)

            # 删除超出数量限制的旧快照
            if len(self.snapshots) > self.max_snapshots:
                oldest_snapshot = self.snapshots.pop(0)

                # 删除对应的文件
                oldest_filename = f"snapshot_{int(oldest_snapshot.timestamp)}.json"
                oldest_filepath = os.path.join(snapshots_dir, oldest_filename)

                if os.path.exists(oldest_filepath):
                    os.remove(oldest_filepath)

            # 更新最后快照时间
            self.last_snapshot_time = current_time

            logger.info(f"已创建性能快照: {filename}")

            return True

        except Exception as e:
            logger.error(f"创建性能快照失败: {e}")
            return False

    def get_template_metrics(self, template_id: Optional[str] = None) -> Dict[str, Any]:
        """
        获取模板指标

        Args:
            template_id: 模板ID（如果为None，则返回所有模板的指标）

        Returns:
            指标数据
        """
        if template_id:
            if template_id in self.metrics:
                return self.metrics[template_id].get_stats()
            return {"error": f"未找到模板指标: {template_id}"}

        # 返回所有模板的指标
        return {template_id: metric.get_stats() for template_id, metric in self.metrics.items()}

    def get_optimization_suggestions(self) -> Dict[str, Any]:
        """
        获取优化建议

        Returns:
            优化建议
        """
        suggestions = {
            "timestamp": time.time(),
            "template_count": len(self.metrics),
            "low_performance_templates": [],
            "unused_templates": [],
            "model_specific_suggestions": {},
            "general_suggestions": [],
        }

        # 查找性能较低的模板
        for template_id, metric in self.metrics.items():
            stats = metric.get_stats()

            # 检查使用量足够的模板
            if stats["uses"] >= 5:
                # 检查成功率低的模板
                if stats["success_rate"] < self.optimization_threshold:
                    suggestions["low_performance_templates"].append(
                        {
                            "template_id": template_id,
                            "success_rate": stats["success_rate"],
                            "uses": stats["uses"],
                            "suggestion": "考虑优化模板内容或结构，提高成功率",
                        }
                    )

                # 按模型检查性能差异
                if len(stats["models"]) > 1:
                    model_perf = []
                    for model, model_stats in stats["models"].items():
                        if model_stats["uses"] >= 3:
                            model_perf.append((model, model_stats["success_rate"]))

                    # 排序找出最佳和最差模型
                    if len(model_perf) > 1:
                        model_perf.sort(key=lambda x: x[1], reverse=True)
                        best_model, best_rate = model_perf[0]
                        worst_model, worst_rate = model_perf[-1]

                        # 如果差异显著
                        if best_rate - worst_rate >= 0.2:
                            if template_id not in suggestions["model_specific_suggestions"]:
                                suggestions["model_specific_suggestions"][template_id] = []

                            suggestions["model_specific_suggestions"][template_id].append(
                                {
                                    "recommendation": f"模板在{best_model}上表现更好，成功率为{best_rate:.2f}，而在{worst_model}上仅为{worst_rate:.2f}",
                                    "best_model": best_model,
                                    "worst_model": worst_model,
                                    "best_rate": best_rate,
                                    "worst_rate": worst_rate,
                                }
                            )

        # 查找长期未使用的模板
        current_time = time.time()
        thirty_days_ago = current_time - 30 * 86400

        # 如果有模板管理器，可以获取所有可用模板
        available_templates = []
        if self.template_manager:
            available_templates = [t.get("id") for t in self.template_manager.list_templates()]

        for template_id, metric in self.metrics.items():
            # 检查是否长期未使用
            if metric.last_used < thirty_days_ago and metric.uses > 0:
                suggestions["unused_templates"].append(
                    {
                        "template_id": template_id,
                        "last_used": datetime.datetime.fromtimestamp(metric.last_used).strftime(
                            "%Y-%m-%d"
                        ),
                        "days_since_use": (current_time - metric.last_used) / 86400,
                        "total_uses": metric.uses,
                        "suggestion": "考虑归档或更新此长期未使用的模板",
                    }
                )

        # 添加未使用但可用的模板
        for template_id in available_templates:
            if template_id not in self.metrics:
                suggestions["unused_templates"].append(
                    {
                        "template_id": template_id,
                        "last_used": "从未使用",
                        "days_since_use": "N/A",
                        "total_uses": 0,
                        "suggestion": "考虑推广或删除此未使用的模板",
                    }
                )

        # 生成一般性建议
        if len(suggestions["low_performance_templates"]) > 0:
            percent = (
                len(suggestions["low_performance_templates"]) / max(1, len(self.metrics)) * 100
            )
            suggestions["general_suggestions"].append(
                f"有{len(suggestions['low_performance_templates'])}个模板({percent:.1f}%)性能低于阈值，应优先优化这些模板"
            )

        if len(suggestions["unused_templates"]) > 0:
            suggestions["general_suggestions"].append(
                f"有{len(suggestions['unused_templates'])}个模板长期未使用，考虑整理或归档这些模板"
            )

        if len(suggestions["model_specific_suggestions"]) > 0:
            suggestions["general_suggestions"].append(
                f"有{len(suggestions['model_specific_suggestions'])}个模板在不同模型上表现差异显著，考虑为特定模型优化这些模板"
            )

        # 分析性能趋势
        if len(self.snapshots) >= 2:
            oldest = self.snapshots[0]
            newest = self.snapshots[-1]

            # 对比总体成功率变化
            old_success_rates = [
                m.get("success_rate", 0) for m in oldest.metrics.values() if m.get("uses", 0) > 0
            ]
            new_success_rates = [
                m.get("success_rate", 0) for m in newest.metrics.values() if m.get("uses", 0) > 0
            ]

            if old_success_rates and new_success_rates:
                old_avg = sum(old_success_rates) / len(old_success_rates)
                new_avg = sum(new_success_rates) / len(new_success_rates)

                if new_avg < old_avg * 0.9:  # 下降超过10%
                    suggestions["general_suggestions"].append(
                        f"模板整体成功率呈下降趋势：从{old_avg:.2f}降至{new_avg:.2f}，建议全面审查模板质量"
                    )
                elif new_avg > old_avg * 1.1:  # 提升超过10%
                    suggestions["general_suggestions"].append(
                        f"模板整体成功率呈上升趋势：从{old_avg:.2f}升至{new_avg:.2f}，近期优化措施有效"
                    )

        return suggestions

    def get_template_trend(self, template_id: str) -> Dict[str, Any]:
        """
        获取模板性能趋势

        Args:
            template_id: 模板ID

        Returns:
            趋势数据
        """
        if not self.snapshots:
            return {"error": "没有可用的历史快照数据"}

        if template_id not in self.metrics:
            return {"error": f"未找到模板: {template_id}"}

        # 收集趋势数据
        trend_data = {
            "template_id": template_id,
            "timestamps": [],
            "success_rates": [],
            "render_times": [],
            "total_times": [],
            "uses_cumulative": [],
        }

        # 从所有快照中提取数据
        cumulative_uses = 0
        for snapshot in self.snapshots:
            if template_id in snapshot.metrics:
                metric = snapshot.metrics[template_id]

                trend_data["timestamps"].append(snapshot.timestamp)
                trend_data["success_rates"].append(metric.get("success_rate", 0))
                trend_data["render_times"].append(metric.get("avg_render_time", 0))
                trend_data["total_times"].append(metric.get("avg_total_time", 0))

                uses = metric.get("uses", 0)
                cumulative_uses += uses
                trend_data["uses_cumulative"].append(cumulative_uses)

        # 添加当前最新数据
        current_stats = self.metrics[template_id].get_stats()

        trend_data["current"] = {
            "success_rate": current_stats["success_rate"],
            "avg_render_time": current_stats["avg_render_time"],
            "avg_total_time": current_stats["avg_total_time"],
            "uses": current_stats["uses"],
            "last_updated": datetime.datetime.fromtimestamp(current_stats["last_used"]).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
        }

        # 计算变化率
        if trend_data["success_rates"] and len(trend_data["success_rates"]) > 1:
            first_rate = trend_data["success_rates"][0]
            last_rate = trend_data["success_rates"][-1]
            if first_rate > 0:
                trend_data["success_rate_change"] = (last_rate - first_rate) / first_rate
            else:
                trend_data["success_rate_change"] = 0
        else:
            trend_data["success_rate_change"] = 0

        return trend_data

    def get_performance_report(self) -> Dict[str, Any]:
        """
        生成性能报告

        Returns:
            性能报告
        """
        # 基本指标统计
        active_templates = [m for m in self.metrics.values() if m.uses > 0]

        if not active_templates:
            return {
                "timestamp": time.time(),
                "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "message": "没有足够的数据生成性能报告",
            }

        # 计算总体统计
        total_uses = sum(m.uses for m in active_templates)
        total_successes = sum(m.success_count for m in active_templates)
        success_rate = total_successes / max(1, total_uses)

        render_times = [time for m in active_templates for time in m.render_times]
        total_times = [time for m in active_templates for time in m.total_times]

        # 合并所有模型使用情况
        model_uses = {}
        model_success = {}

        for m in active_templates:
            for model, uses in m.model_uses.items():
                if model not in model_uses:
                    model_uses[model] = 0
                    model_success[model] = 0

                model_uses[model] += uses
                model_success[model] += m.model_success.get(model, 0)

        # 计算模型成功率
        model_success_rates = {}
        for model, uses in model_uses.items():
            model_success_rates[model] = model_success[model] / max(1, uses)

        # 生成报告
        report = {
            "timestamp": time.time(),
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "overall": {
                "total_templates": len(self.metrics),
                "active_templates": len(active_templates),
                "total_uses": total_uses,
                "overall_success_rate": success_rate,
                "avg_render_time": np.mean(render_times) if render_times else 0,
                "avg_total_time": np.mean(total_times) if total_times else 0,
                "models": {
                    model: {"uses": uses, "success_rate": model_success_rates[model]}
                    for model, uses in model_uses.items()
                },
            },
            "top_templates": [],
            "model_performance": {},
            "optimization_suggestions": self.get_optimization_suggestions(),
        }

        # 添加使用最多的模板
        sorted_templates = sorted(active_templates, key=lambda m: m.uses, reverse=True)
        for metric in sorted_templates[:10]:  # 取前10个
            stats = metric.get_stats()
            report["top_templates"].append(
                {
                    "template_id": metric.template_id,
                    "uses": metric.uses,
                    "success_rate": stats["success_rate"],
                    "avg_total_time": stats["avg_total_time"],
                }
            )

        # 添加每个模型的前3个最佳模板
        for model in model_uses.keys():
            model_metrics = []
            for m in active_templates:
                if model in m.model_uses and m.model_uses[model] >= 3:
                    success_rate = m.model_success.get(model, 0) / m.model_uses[model]
                    model_metrics.append((m.template_id, success_rate, m.model_uses[model]))

            # 按成功率排序
            model_metrics.sort(key=lambda x: x[1], reverse=True)

            report["model_performance"][model] = {
                "top_templates": [
                    {"template_id": template_id, "success_rate": success_rate, "uses": uses}
                    for template_id, success_rate, uses in model_metrics[:3]
                ]
            }

        # 添加趋势分析
        if len(self.snapshots) >= 2:
            # 计算整体趋势
            report["trend"] = self._calculate_overall_trend()

        return report

    def _calculate_overall_trend(self) -> Dict[str, Any]:
        """
        计算整体趋势

        Returns:
            趋势数据
        """
        trend = {"timestamps": [], "success_rates": [], "avg_times": [], "total_templates": []}

        for snapshot in self.snapshots:
            trend["timestamps"].append(snapshot.timestamp)

            # 计算成功率
            active_metrics = [m for m in snapshot.metrics.values() if m.get("uses", 0) > 0]
            if active_metrics:
                avg_success = sum(m.get("success_rate", 0) for m in active_metrics) / len(
                    active_metrics
                )
                trend["success_rates"].append(avg_success)

                avg_time = sum(m.get("avg_total_time", 0) for m in active_metrics) / len(
                    active_metrics
                )
                trend["avg_times"].append(avg_time)
            else:
                trend["success_rates"].append(0)
                trend["avg_times"].append(0)

            trend["total_templates"].append(len(snapshot.metrics))

        return trend

    def auto_optimize_templates(self) -> Dict[str, Any]:
        """
        自动优化模板

        Returns:
            优化结果
        """
        # 获取优化建议
        suggestions = self.get_optimization_suggestions()

        # 优化结果
        results = {"timestamp": time.time(), "optimized_templates": [], "actions_taken": []}

        # 检查是否有模板管理器
        if not self.template_manager:
            results["error"] = "无法自动优化模板：未提供模板管理器"
            return results

        # 处理模型特定的建议
        for template_id, model_suggestions in suggestions["model_specific_suggestions"].items():
            for suggestion in model_suggestions:
                best_model = suggestion["best_model"]
                worst_model = suggestion["worst_model"]

                # 检查模板是否存在
                template = self.template_manager.get_template(template_id)
                if not template:
                    continue

                # 检查是否已有针对worst_model的特定模板
                # 如果不存在，则创建新版本
                try:
                    # 仅在性能差异很大时创建模型特定模板
                    if suggestion["best_rate"] - suggestion["worst_rate"] > 0.3:
                        # 加载模板
                        original_template = template.copy()

                        # 创建适合worst_model的优化版本
                        new_template = original_template.copy()

                        # 更新模板元数据
                        base_id = new_template.get("base_id", template_id)
                        new_template["base_id"] = base_id

                        # 生成新ID
                        model_suffix = worst_model.replace("-", "_").replace(".", "_")
                        new_id = f"{base_id}_{model_suffix}"
                        new_template["id"] = new_id

                        # 添加模型特定信息
                        if "models" not in new_template:
                            new_template["models"] = []

                        if worst_model not in new_template["models"]:
                            new_template["models"].append(worst_model)

                        # 添加优化说明
                        new_template["description"] = (
                            f"{original_template.get('description', '')} (针对{worst_model}优化)"
                        )

                        # 创建新模板
                        if self.template_manager.create_template(new_template):
                            results["optimized_templates"].append(
                                {
                                    "original_id": template_id,
                                    "new_id": new_id,
                                    "for_model": worst_model,
                                    "action": "created_model_specific_template",
                                }
                            )

                            results["actions_taken"].append(
                                f"为模板'{template_id}'创建了针对'{worst_model}'的优化版本: '{new_id}'"
                            )

                except Exception as e:
                    logger.error(f"自动优化模板失败 {template_id}: {e}")

        # 返回结果
        return results
