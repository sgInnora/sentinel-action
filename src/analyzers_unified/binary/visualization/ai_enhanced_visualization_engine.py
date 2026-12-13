#!/usr/bin/env python3
"""
AI增强的可视化引擎
------------------

提供安全分析结果的可视化功能
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import matplotlib
import matplotlib.pyplot as plt


matplotlib.use("Agg")  # 使用非交互式后端

logger = logging.getLogger(__name__)


class AIEnhancedVisualizationEngine:
    """
    AI增强的可视化引擎

    生成安全分析结果的各种图表
    """

    def __init__(self, use_ai: bool = True, ai_engine: Optional[str] = None) -> None:
        """
        初始化AI增强的可视化引擎

        Args:
            use_ai: 是否使用AI增强功能
            ai_engine: AI引擎名称
        """
        self.use_ai = use_ai
        self.ai_engine = ai_engine
        logger.info(f"AI增强可视化引擎已初始化，AI状态: {use_ai}, 引擎: {ai_engine}")

    def generate_graphs(self, analysis_result: Dict[str, Any], output_dir: str) -> Dict[str, str]:
        """
        生成可视化图表

        Args:
            analysis_result: 分析结果
            output_dir: 输出目录

        Returns:
            Dict[str, str]: 生成的图表文件路径
        """
        graphs = {}

        try:
            # 确保输出目录存在
            os.makedirs(output_dir, exist_ok=True)

            # 生成安全评分雷达图
            radar_path = self._generate_security_radar_chart(analysis_result, output_dir)
            if radar_path:
                graphs["security_radar"] = radar_path

            # 生成风险分布饼图
            risk_pie_path = self._generate_risk_distribution_pie(analysis_result, output_dir)
            if risk_pie_path:
                graphs["risk_distribution"] = risk_pie_path

            # 生成权限分析图
            perm_bar_path = self._generate_permissions_bar_chart(analysis_result, output_dir)
            if perm_bar_path:
                graphs["permissions_analysis"] = perm_bar_path

            # 生成安全趋势图
            trend_path = self._generate_security_trend_chart(analysis_result, output_dir)
            if trend_path:
                graphs["security_trend"] = trend_path

            logger.info(f"成功生成 {len(graphs)} 个可视化图表")
            return graphs

        except Exception as e:
            logger.error(f"生成可视化图表时出错: {e!s}", exc_info=True)
            return {"error": str(e)}

    def _generate_security_radar_chart(
        self, analysis_result: Dict[str, Any], output_dir: str
    ) -> Optional[str]:
        """生成安全评分雷达图"""
        try:
            # 提取安全评分数据
            security_data = analysis_result.get("security_analysis", {}).get("categories", {})

            categories = []
            scores = []

            # 默认分类和评分
            default_categories = {
                "code_protection": "代码保护",
                "data_security": "数据安全",
                "network_security": "网络安全",
                "authentication": "身份认证",
                "permissions": "权限管理",
                "privacy": "隐私保护",
            }

            for key, label in default_categories.items():
                cat_data = security_data.get(key, {})
                score = cat_data.get("score", 5)  # 默认评分5
                categories.append(label)
                scores.append(score)

            # 创建雷达图
            fig = plt.figure(figsize=(8, 8))
            ax = fig.add_subplot(111, projection="polar")

            # 设置角度
            angles = [n / float(len(categories)) * 2 * 3.14159 for n in range(len(categories))]
            scores += scores[:1]  # 闭合图形
            angles += angles[:1]

            # 绘制雷达图
            ax.plot(angles, scores, "o-", linewidth=2, color="blue")
            ax.fill(angles, scores, alpha=0.25, color="blue")

            # 设置标签
            ax.set_xticks(angles[:-1])
            ax.set_xticklabels(categories, fontproperties="SimHei")
            ax.set_ylim(0, 10)

            # 添加标题
            plt.title("安全评分雷达图", fontproperties="SimHei", size=16, pad=20)

            # 保存图表
            output_path = os.path.join(output_dir, "security_radar_chart.png")
            plt.savefig(output_path, dpi=300, bbox_inches="tight")
            plt.close()

            return output_path

        except Exception as e:
            logger.error(f"生成安全雷达图时出错: {e!s}")
            return None

    def _generate_risk_distribution_pie(
        self, analysis_result: Dict[str, Any], output_dir: str
    ) -> Optional[str]:
        """生成风险分布饼图"""
        try:
            # 提取安全发现
            findings = analysis_result.get("security_analysis", {}).get("findings", [])

            # 统计各级别风险数量
            risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

            for finding in findings:
                severity = finding.get("severity", "info").lower()
                if severity in risk_counts:
                    risk_counts[severity] += 1

            # 准备数据
            labels = []
            sizes = []
            colors = []
            color_map = {
                "critical": "#8B0000",  # 深红
                "high": "#FF0000",  # 红色
                "medium": "#FFA500",  # 橙色
                "low": "#FFFF00",  # 黄色
                "info": "#90EE90",  # 浅绿
            }

            risk_labels = {
                "critical": "严重",
                "high": "高危",
                "medium": "中危",
                "low": "低危",
                "info": "提示",
            }

            for risk, count in risk_counts.items():
                if count > 0:
                    labels.append(f"{risk_labels[risk]} ({count})")
                    sizes.append(count)
                    colors.append(color_map[risk])

            if not sizes:
                # 如果没有发现，显示默认
                labels = ["无安全问题"]
                sizes = [1]
                colors = ["#90EE90"]

            # 创建饼图
            fig, ax = plt.subplots(figsize=(8, 6))
            ax.pie(sizes, labels=labels, colors=colors, autopct="%1.1f%%", startangle=90)
            ax.axis("equal")

            plt.title("安全风险分布", fontproperties="SimHei", size=16)

            # 保存图表
            output_path = os.path.join(output_dir, "risk_distribution_pie.png")
            plt.savefig(output_path, dpi=300, bbox_inches="tight")
            plt.close()

            return output_path

        except Exception as e:
            logger.error(f"生成风险分布饼图时出错: {e!s}")
            return None

    def _generate_permissions_bar_chart(
        self, analysis_result: Dict[str, Any], output_dir: str
    ) -> Optional[str]:
        """生成权限分析条形图"""
        try:
            # 提取权限数据
            permissions = analysis_result.get("permissions", [])
            if isinstance(permissions, dict):
                permissions = permissions.get("permissions", [])

            # 统计权限类型
            perm_types = {"dangerous": 0, "normal": 0, "signature": 0, "signatureOrSystem": 0}

            for perm in permissions:
                perm_type = perm.get("type", "normal")
                if perm_type in perm_types:
                    perm_types[perm_type] += 1

            # 准备数据
            types = ["危险权限", "普通权限", "签名权限", "系统权限"]
            counts = [
                perm_types["dangerous"],
                perm_types["normal"],
                perm_types["signature"],
                perm_types["signatureOrSystem"],
            ]

            # 创建条形图
            fig, ax = plt.subplots(figsize=(8, 6))
            bars = ax.bar(types, counts, color=["red", "green", "blue", "orange"])

            # 添加数值标签
            for bar in bars:
                height = bar.get_height()
                ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    height,
                    f"{int(height)}",
                    ha="center",
                    va="bottom",
                )

            ax.set_xlabel("权限类型", fontproperties="SimHei")
            ax.set_ylabel("数量", fontproperties="SimHei")
            ax.set_title("应用权限分析", fontproperties="SimHei", size=16)

            # 保存图表
            output_path = os.path.join(output_dir, "permissions_bar_chart.png")
            plt.savefig(output_path, dpi=300, bbox_inches="tight")
            plt.close()

            return output_path

        except Exception as e:
            logger.error(f"生成权限分析图时出错: {e!s}")
            return None

    def _generate_security_trend_chart(
        self, analysis_result: Dict[str, Any], output_dir: str
    ) -> Optional[str]:
        """生成安全趋势图（示例）"""
        try:
            # 这是一个示例，实际应该从历史数据中获取
            # 模拟历史数据
            versions = ["v1.0", "v1.1", "v1.2", "v1.3", "Current"]
            security_scores = [
                4.5,
                5.2,
                6.1,
                7.3,
                analysis_result.get("security_analysis", {}).get("security_score", 7.5),
            ]

            # 创建趋势图
            fig, ax = plt.subplots(figsize=(10, 6))
            ax.plot(versions, security_scores, "b-o", linewidth=2, markersize=8)

            # 添加数值标签
            for i, score in enumerate(security_scores):
                ax.text(i, score + 0.1, f"{score:.1f}", ha="center")

            ax.set_xlabel("版本", fontproperties="SimHei")
            ax.set_ylabel("安全评分", fontproperties="SimHei")
            ax.set_title("安全评分趋势", fontproperties="SimHei", size=16)
            ax.set_ylim(0, 10)
            ax.grid(True, alpha=0.3)

            # 添加参考线
            ax.axhline(y=8, color="g", linestyle="--", alpha=0.5, label="优秀 (8+)")
            ax.axhline(y=6, color="y", linestyle="--", alpha=0.5, label="良好 (6+)")
            ax.axhline(y=4, color="r", linestyle="--", alpha=0.5, label="及格 (4+)")

            ax.legend(loc="lower right", prop={"family": "SimHei"})

            # 保存图表
            output_path = os.path.join(output_dir, "security_trend_chart.png")
            plt.savefig(output_path, dpi=300, bbox_inches="tight")
            plt.close()

            return output_path

        except Exception as e:
            logger.error(f"生成安全趋势图时出错: {e!s}")
            return None
