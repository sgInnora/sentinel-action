"""
评估结果可视化
------------

将AI评估结果转换为可视化图表和报告。
"""

import json
import logging
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

import matplotlib.pyplot as plt
import numpy as np


# 配置日志
logger = logging.getLogger(__name__)


class EvaluationVisualizer:
    """
    评估结果可视化工具，将评估结果转换为图表和报告
    """

    def __init__(
        self,
        output_dir: Optional[str] = None,
        plot_style: str = "seaborn-v0_8-darkgrid",
        file_format: str = "png",
        dpi: int = 120,
    ):
        """
        初始化评估结果可视化工具

        Args:
            output_dir: 输出目录
            plot_style: Matplotlib绘图风格
            file_format: 输出文件格式
            dpi: 图像DPI
        """
        self.output_dir = output_dir
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)

        self.plot_style = plot_style
        self.file_format = file_format
        self.dpi = dpi

        # 设置绘图风格
        try:
            plt.style.use(plot_style)
        except Exception as e:
            logger.warning(f"设置绘图风格失败: {e}，使用默认风格")

    def create_score_chart(self, result: Dict[str, Any], title: str = "评估分数") -> str:
        """
        创建评估分数图表

        Args:
            result: 评估结果字典
            title: 图表标题

        Returns:
            图表文件路径
        """
        if not self.output_dir:
            logger.warning("未设置输出目录，无法保存图表")
            return ""

        # 获取分数数据
        score = result.get("score", 0)

        # 提取详细分数
        details = result.get("details", {})
        component_scores = {}

        # 内容评估
        comprehensiveness = details.get("comprehensiveness", {}).get("score", 0)
        structure = details.get("structure", {}).get("score", 0)
        relevance = details.get("relevance", {}).get("score", 0)
        actionability = details.get("actionability", {}).get("score", 0)

        if all(s > 0 for s in [comprehensiveness, structure, relevance, actionability]):
            component_scores = {
                "全面性": comprehensiveness,
                "结构": structure,
                "相关性": relevance,
                "可操作性": actionability,
            }

        # 安全评估
        vulnerabilities = details.get("vulnerabilities", {})
        vulnerability_detail = details.get("vulnerability_detail_score", {}).get("average", 0)
        mitigation_quality = details.get("mitigation_quality_score", {}).get("average", 0)

        if vulnerability_detail > 0 or mitigation_quality > 0:
            component_scores = {"漏洞描述": vulnerability_detail, "修复建议": mitigation_quality}

            # 漏洞覆盖率
            category_coverage = details.get("category_coverage", {}).get("coverage_rate")
            if category_coverage is not None:
                component_scores["类别覆盖"] = category_coverage

        try:
            plt.figure(figsize=(10, 6))

            # 创建径向图
            if component_scores:
                # 径向图
                categories = list(component_scores.keys())
                values = [component_scores[c] for c in categories]

                # 闭合多边形
                categories = categories + [categories[0]]
                values = values + [values[0]]

                # 计算角度
                angles = np.linspace(0, 2 * np.pi, len(categories), endpoint=False).tolist()
                angles += angles[:1]  # 闭合

                # 极坐标图
                ax = plt.subplot(111, polar=True)

                # 绘制线条
                ax.plot(angles, values, "o-", linewidth=2)

                # 填充区域
                ax.fill(angles, values, alpha=0.25)

                # 设置标签
                ax.set_thetagrids(np.degrees(angles[:-1]), categories[:-1])

                # 设置刻度
                ax.set_ylim(0, 1)
                ax.set_yticks([0.2, 0.4, 0.6, 0.8, 1.0])
                ax.set_yticklabels(["0.2", "0.4", "0.6", "0.8", "1.0"])

                # 设置网格样式
                ax.grid(True, linestyle="-", alpha=0.7)

                # 添加总分显示
                plt.figtext(
                    0.5,
                    0.02,
                    f"总评分: {score:.2f}",
                    ha="center",
                    fontsize=14,
                    bbox={"facecolor": "0.9", "alpha": 0.5, "pad": 5},
                )

            else:
                # 只有一个总分，使用仪表盘形式显示
                ax = plt.subplot(111)

                # 创建仪表盘
                gauge_colors = ["#FF4444", "#FFBB33", "#00C851", "#33B5E5"]
                thresholds = [0.0, 0.4, 0.7, 0.9, 1.0]

                # 绘制弧形
                for i in range(len(thresholds) - 1):
                    ax.add_patch(
                        plt.matplotlib.patches.Arc(
                            (0.5, 0),
                            0.8,
                            0.8,
                            theta1=180 * thresholds[i],
                            theta2=180 * thresholds[i + 1],
                            color=gauge_colors[i],
                            linewidth=20,
                        )
                    )

                # 绘制指针
                pointer_angle = 180 * score
                pointer_length = 0.7
                pointer_x = 0.5 - pointer_length * np.cos(np.radians(pointer_angle))
                pointer_y = 0 - pointer_length * np.sin(np.radians(pointer_angle))

                ax.plot([0.5, pointer_x], [0, pointer_y], "k-", linewidth=3)
                ax.add_patch(plt.Circle((0.5, 0), 0.05, color="black"))

                # 添加刻度标签
                for i, threshold in enumerate(thresholds[:-1]):
                    label_angle = 180 * (threshold + (thresholds[i + 1] - threshold) / 2)
                    label_x = 0.5 - 0.9 * np.cos(np.radians(label_angle))
                    label_y = 0 - 0.9 * np.sin(np.radians(label_angle))

                    labels = ["差", "中", "良", "优"]
                    ax.text(label_x, label_y, labels[i], ha="center", va="center", fontsize=12)

                # 显示分数
                ax.text(
                    0.5,
                    -0.2,
                    f"总评分: {score:.2f}",
                    ha="center",
                    va="center",
                    fontsize=16,
                    bbox={"facecolor": "0.9", "alpha": 0.5, "pad": 5},
                )

                # 设置坐标轴
                ax.set_xlim(0, 1)
                ax.set_ylim(-1, 0.2)
                ax.axis("off")

            # 设置标题
            plt.suptitle(title, fontsize=16, y=0.95)

            # 保存图表
            timestamp = int(time.time())
            safe_title = "".join(c if c.isalnum() else "_" for c in title)
            filename = f"{safe_title}_{timestamp}.{self.file_format}"
            filepath = os.path.join(self.output_dir, filename)

            plt.savefig(filepath, dpi=self.dpi)
            plt.close()

            logger.info(f"已保存评分图表: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"创建评分图表失败: {e}")
            return ""

    def create_issues_chart(self, result: Dict[str, Any], title: str = "评估问题") -> str:
        """
        创建评估问题图表

        Args:
            result: 评估结果字典
            title: 图表标题

        Returns:
            图表文件路径
        """
        if not self.output_dir:
            logger.warning("未设置输出目录，无法保存图表")
            return ""

        # 获取问题数据
        issues = result.get("issues", [])

        if not issues:
            logger.info("没有评估问题，跳过图表生成")
            return ""

        try:
            plt.figure(figsize=(12, max(6, len(issues) * 0.5)))

            # 创建水平条形图
            y_pos = np.arange(len(issues))

            # 使用虚拟分数，用于图表展示
            severities = []
            for issue in issues:
                if "严重" in issue or "missing" in issue:
                    severities.append(0.9)
                elif "不足" in issue or "缺少" in issue:
                    severities.append(0.7)
                else:
                    severities.append(0.5)

            # 设置颜色
            colors = [
                "#FF4444" if s > 0.8 else "#FFBB33" if s > 0.6 else "#33B5E5" for s in severities
            ]

            # 绘制条形图
            bars = plt.barh(y_pos, severities, align="center", alpha=0.8, color=colors)

            # 添加问题文本
            for i, (bar, issue) in enumerate(zip(bars, issues)):
                plt.text(0.01, i, f" {issue}", va="center", fontsize=10, color="black")

            # 设置坐标轴
            plt.yticks(y_pos, [""] * len(issues))
            plt.xticks([])
            plt.xlim(0, 1)

            # 移除边框
            for spine in plt.gca().spines.values():
                spine.set_visible(False)

            # 设置标题
            plt.title(title, fontsize=14)

            # 添加图例
            plt.figtext(0.5, 0.01, f"共 {len(issues)} 个问题", ha="center", fontsize=12)

            # 保存图表
            timestamp = int(time.time())
            safe_title = "".join(c if c.isalnum() else "_" for c in title)
            filename = f"{safe_title}_{timestamp}.{self.file_format}"
            filepath = os.path.join(self.output_dir, filename)

            plt.savefig(filepath, dpi=self.dpi)
            plt.close()

            logger.info(f"已保存问题图表: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"创建问题图表失败: {e}")
            return ""

    def create_summary_report(
        self, results: List[Dict[str, Any]], title: str = "评估结果摘要"
    ) -> str:
        """
        创建评估结果摘要报告

        Args:
            results: 评估结果列表
            title: 报告标题

        Returns:
            报告文件路径
        """
        if not self.output_dir:
            logger.warning("未设置输出目录，无法保存报告")
            return ""

        if not results:
            logger.warning("没有评估结果，无法生成报告")
            return ""

        try:
            # 准备数据
            scores = [r.get("score", 0) for r in results]
            evaluator_names = []
            for i, r in enumerate(results):
                name = r.get("evaluator_name", "")
                if not name:
                    name = r.get("name", f"Evaluator-{i + 1}")
                evaluator_names.append(name)

            pass_rates = []
            for r in results:
                passed = 1 if r.get("passed", False) else 0
                pass_rates.append(passed)

            # 创建摘要图表
            plt.figure(figsize=(12, 8))

            # 1. 创建总体评分图
            plt.subplot(221)
            bar_colors = [
                "#00C851" if score >= 0.7 else "#FFBB33" if score >= 0.4 else "#FF4444"
                for score in scores
            ]

            bars = plt.bar(evaluator_names, scores, color=bar_colors)

            # 添加数据标签
            for bar, score in zip(bars, scores):
                plt.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + 0.05,
                    f"{score:.2f}",
                    ha="center",
                    fontsize=10,
                )

            plt.ylim(0, 1.2)
            plt.axhline(y=0.7, linestyle="--", color="red", alpha=0.7)  # 及格线
            plt.xlabel("评估器")
            plt.ylabel("评分")
            plt.title("总体评分")

            # 2. 创建通过率图
            plt.subplot(222)
            pass_count = sum(pass_rates)
            fail_count = len(pass_rates) - pass_count

            plt.pie(
                [pass_count, fail_count],
                labels=["通过", "未通过"],
                colors=["#00C851", "#FF4444"],
                autopct="%1.1f%%",
                startangle=90,
                explode=(0.1, 0),
            )

            plt.title("评估通过率")

            # 3. 创建问题统计图
            plt.subplot(223)

            # 统计问题类型
            issue_counts = {}
            for r in results:
                for issue in r.get("issues", []):
                    # 简化问题描述，提取关键词
                    key_terms = [
                        "缺少",
                        "不足",
                        "不够",
                        "不完整",
                        "缺乏",
                        "丢失",
                        "未覆盖",
                        "未包含",
                    ]
                    issue_type = "其他"

                    for term in key_terms:
                        if term in issue:
                            words = issue.split(term)[1].split()
                            if words:
                                issue_type = words[0]
                                break

                    issue_counts[issue_type] = issue_counts.get(issue_type, 0) + 1

            # 只显示top 5的问题
            if issue_counts:
                top_issues = sorted(issue_counts.items(), key=lambda x: x[1], reverse=True)[:5]
                issue_types = [t[0] for t in top_issues]
                issue_nums = [t[1] for t in top_issues]

                plt.bar(issue_types, issue_nums, color="#FF8800")
                plt.xlabel("问题类型")
                plt.ylabel("出现次数")
                plt.title("常见问题统计")
                plt.xticks(rotation=45, ha="right")
            else:
                plt.text(0.5, 0.5, "没有发现问题", ha="center", va="center", fontsize=14)
                plt.axis("off")

            # 4. 创建建议统计图或其他相关数据
            plt.subplot(224)

            # 统计各评估器的详细分数
            detail_scores = {}
            for r in results:
                details = r.get("details", {})
                for key, value in details.items():
                    if isinstance(value, dict) and "score" in value:
                        if key not in detail_scores:
                            detail_scores[key] = []
                        detail_scores[key].append(value["score"])

            # 只显示至少有2个评估器都有的详细分数
            common_details = [k for k, v in detail_scores.items() if len(v) >= 2]

            if common_details:
                # 选择第一个公共详细分数进行显示
                detail_key = common_details[0]
                detail_values = detail_scores[detail_key]

                plt.bar(evaluator_names[: len(detail_values)], detail_values, color="#33B5E5")
                plt.xlabel("评估器")
                plt.ylabel("得分")
                plt.title(f"{detail_key}评分")
                plt.ylim(0, 1.2)
            else:
                # 如果没有公共的详细分数，显示总评估数量
                plt.text(
                    0.5, 0.5, f"总评估数量: {len(results)}", ha="center", va="center", fontsize=14
                )
                plt.axis("off")

            # 设置整体标题和布局
            plt.suptitle(title, fontsize=16, y=0.98)
            plt.tight_layout(rect=[0, 0, 1, 0.96])

            # 添加生成时间
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            plt.figtext(0.5, 0.01, f"生成时间: {timestamp}", ha="center", fontsize=10)

            # 保存报告
            timestamp = int(time.time())
            safe_title = "".join(c if c.isalnum() else "_" for c in title)
            filename = f"{safe_title}_{timestamp}.{self.file_format}"
            filepath = os.path.join(self.output_dir, filename)

            plt.savefig(filepath, dpi=self.dpi)
            plt.close()

            logger.info(f"已保存评估摘要报告: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"创建评估摘要报告失败: {e}")
            return ""

    def generate_html_report(self, result: Dict[str, Any], title: str = "评估报告") -> str:
        """
        生成HTML格式的评估报告

        Args:
            result: 评估结果字典
            title: 报告标题

        Returns:
            HTML报告文件路径
        """
        if not self.output_dir:
            logger.warning("未设置输出目录，无法保存HTML报告")
            return ""

        try:
            # 创建评分和问题图表
            score_chart = self.create_score_chart(result, f"{title} - 评分")
            issues_chart = self.create_issues_chart(result, f"{title} - 问题")

            # 基本信息
            score = result.get("score", 0)
            passed = result.get("passed", False)
            issues = result.get("issues", [])
            suggestions = result.get("suggestions", [])

            # 详细信息
            details = result.get("details", {})

            # 准备HTML内容
            html_content = f"""
            <!DOCTYPE html>
            <html lang="zh-CN">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>{title}</title>
                <style>
                    body {{
                        font-family: Arial, sans-serif;
                        line-height: 1.6;
                        color: #333;
                        max-width: 1200px;
                        margin: 0 auto;
                        padding: 20px;
                    }}
                    h1, h2, h3 {{
                        color: #2c3e50;
                    }}
                    .header {{
                        text-align: center;
                        margin-bottom: 30px;
                        padding-bottom: 20px;
                        border-bottom: 1px solid #eee;
                    }}
                    .score-container {{
                        text-align: center;
                        margin: 20px 0;
                    }}
                    .score {{
                        font-size: 48px;
                        font-weight: bold;
                        color: {("#00C851" if passed else "#FF4444")};
                    }}
                    .score-label {{
                        font-size: 18px;
                        color: #7f8c8d;
                    }}
                    .passed-badge {{
                        display: inline-block;
                        padding: 5px 15px;
                        border-radius: 20px;
                        font-weight: bold;
                        color: white;
                        background-color: {("#00C851" if passed else "#FF4444")};
                    }}
                    .section {{
                        margin: 30px 0;
                        padding: 20px;
                        background-color: #f9f9f9;
                        border-radius: 5px;
                    }}
                    .chart {{
                        text-align: center;
                        margin: 20px 0;
                    }}
                    .chart img {{
                        max-width: 100%;
                        height: auto;
                    }}
                    ul {{
                        padding-left: 20px;
                    }}
                    li {{
                        margin-bottom: 10px;
                    }}
                    .issue {{
                        color: #E74C3C;
                    }}
                    .suggestion {{
                        color: #3498DB;
                    }}
                    table {{
                        width: 100%;
                        border-collapse: collapse;
                        margin: 20px 0;
                    }}
                    th, td {{
                        padding: 12px 15px;
                        text-align: left;
                        border-bottom: 1px solid #ddd;
                    }}
                    th {{
                        background-color: #f2f2f2;
                    }}
                    tr:hover {{
                        background-color: #f5f5f5;
                    }}
                    .footer {{
                        text-align: center;
                        margin-top: 50px;
                        padding-top: 20px;
                        color: #7f8c8d;
                        font-size: 14px;
                        border-top: 1px solid #eee;
                    }}
                </style>
            </head>
            <body>
                <div class="header">
                    <h1>{title}</h1>
                    <p>生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
                </div>

                <div class="score-container">
                    <div class="score">{score:.2f}</div>
                    <div class="score-label">总评分</div>
                    <p><span class="passed-badge">{"通过" if passed else "未通过"}</span></p>
                </div>

                <div class="section">
                    <h2>评分详情</h2>
            """

            # 添加评分图表
            if score_chart:
                chart_filename = os.path.basename(score_chart)
                html_content += f"""
                    <div class="chart">
                        <img src="{chart_filename}" alt="评分图表">
                    </div>
                """

            # 添加详细分数
            html_content += """
                    <table>
                        <tr>
                            <th>评估项</th>
                            <th>得分</th>
                        </tr>
            """

            # 添加主要维度得分
            for key, value in details.items():
                if isinstance(value, dict) and "score" in value:
                    component_score = value["score"]
                    html_content += f"""
                        <tr>
                            <td>{key}</td>
                            <td>{component_score:.2f}</td>
                        </tr>
                    """

            html_content += """
                    </table>
                </div>
            """

            # 添加问题和建议
            if issues or suggestions:
                html_content += """
                <div class="section">
                    <h2>问题与建议</h2>
                """

                # 添加问题图表
                if issues_chart:
                    chart_filename = os.path.basename(issues_chart)
                    html_content += f"""
                    <div class="chart">
                        <img src="{chart_filename}" alt="问题图表">
                    </div>
                    """

                # 添加问题列表
                if issues:
                    html_content += """
                    <h3>发现的问题</h3>
                    <ul>
                    """

                    for issue in issues:
                        html_content += f'<li class="issue">{issue}</li>\n'

                    html_content += "</ul>\n"

                # 添加建议列表
                if suggestions:
                    html_content += """
                    <h3>改进建议</h3>
                    <ul>
                    """

                    for suggestion in suggestions:
                        html_content += f'<li class="suggestion">{suggestion}</li>\n'

                    html_content += "</ul>\n"

                html_content += "</div>\n"

            # 添加详细评估数据
            html_content += """
                <div class="section">
                    <h2>详细评估数据</h2>
                    <p>以下是评估过程中收集的详细数据：</p>
            """

            # 循环添加详细数据
            for key, value in details.items():
                if isinstance(value, dict):
                    # 跳过已经显示过的分数
                    if "score" in value and len(value) <= 2:
                        continue

                    html_content += f"<h3>{key}</h3>\n"

                    # 尝试创建表格
                    if all(isinstance(v, (int, float, str, bool)) for v in value.values()):
                        html_content += """
                        <table>
                            <tr>
                                <th>属性</th>
                                <th>值</th>
                            </tr>
                        """

                        for k, v in value.items():
                            # 格式化值
                            if isinstance(v, float):
                                v = f"{v:.2f}"

                            html_content += f"""
                            <tr>
                                <td>{k}</td>
                                <td>{v}</td>
                            </tr>
                            """

                        html_content += "</table>\n"
                    else:
                        # 复杂结构，简单显示
                        html_content += (
                            f"<pre>{json.dumps(value, indent=2, ensure_ascii=False)}</pre>\n"
                        )

            html_content += """
                </div>

                <div class="footer">
                    <p>由AI评估系统自动生成</p>
                </div>
            </body>
            </html>
            """

            # 保存HTML报告
            timestamp = int(time.time())
            safe_title = "".join(c if c.isalnum() else "_" for c in title)
            filename = f"{safe_title}_{timestamp}.html"
            filepath = os.path.join(self.output_dir, filename)

            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html_content)

            logger.info(f"已生成HTML评估报告: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"生成HTML评估报告失败: {e}")
            return ""
