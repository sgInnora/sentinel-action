#!/usr/bin/env python3
"""
AI模型API指标可视化系统
------------------

为AI模型API访问提供全面的指标可视化支持，通过交互式仪表板和图表展示
API使用情况、性能指标和异常检测。

设计原则:
1. 实时数据: 提供尽可能实时的API使用指标
2. 多维度分析: 支持按模型、时间段、请求类型等多维度分析
3. 异常检测: 自动检测并突出显示异常情况
4. 交互式: 提供交互式图表，支持钻取和筛选

作者: Claude
日期: 2025-05-21
"""

import datetime
import json
import logging
import os
import re
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 可选引入可视化库
try:
    import plotly.express as px
    import plotly.graph_objects as go
    import plotly.io as pio
    import plotly.subplots as sp
    from plotly.offline import plot

    HAS_PLOTLY = True
except ImportError:
    HAS_PLOTLY = False

try:
    import dash
    import dash_bootstrap_components as dbc
    from dash import dcc, html

    HAS_DASH = True
except ImportError:
    HAS_DASH = False

# 尝试导入指标收集器
try:
    from src.infrastructure.ai_clients.monitoring.metrics_collector import MetricsCollectorV2
except ImportError:
    try:
        from ai.monitoring.metrics_collector import MetricsCollectorV2
    except ImportError:
        # 创建虚拟类用于类型注解
        class MetricsCollectorV2:
            def get_metrics(self) -> Any:
                return {}


# 配置日志
logger = logging.getLogger(__name__)


class MetricsVisualization:
    """AI模型API指标可视化系统"""

    def __init__(
        self,
        metrics_collector: Optional[MetricsCollectorV2] = None,
        output_dir: Optional[str] = None,
        enable_dash: bool = False,
    ):
        """
        初始化指标可视化系统

        Args:
            metrics_collector: 指标收集器
            output_dir: 输出目录，用于保存生成的图表和报告
            enable_dash: 是否启用Dash交互式仪表板
        """
        # 验证依赖
        if not HAS_PLOTLY:
            logger.warning(
                "plotly库未安装，一些可视化功能将不可用。请使用 pip install plotly 安装。"
            )

        if enable_dash and not HAS_DASH:
            logger.warning(
                "dash库未安装，交互式仪表板功能将不可用。请使用 pip install dash dash-bootstrap-components 安装。"
            )
            enable_dash = False

        self.metrics_collector = metrics_collector

        # 设置输出目录
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        self.output_dir = output_dir or os.path.join(os.getcwd(), "metrics_visualization")

        # 创建输出目录
        os.makedirs(self.output_dir, exist_ok=True)

        # Dash应用
        self.app = None
        if enable_dash and HAS_DASH:
            self._setup_dash_app()

    def _setup_dash_app(self) -> Any:
        """设置Dash应用"""
        self.app = dash.Dash(
            __name__, external_stylesheets=[dbc.themes.BOOTSTRAP], suppress_callback_exceptions=True
        )

        self.app.layout = html.Div(
            [
                dbc.NavbarSimple(
                    brand="AI模型API监控仪表板", dark=True, color="primary", className="mb-2"
                ),
                dbc.Container(
                    [
                        dbc.Row(
                            [
                                dbc.Col(
                                    [
                                        html.H3("性能指标", className="text-center"),
                                        dcc.Graph(id="performance-metrics"),
                                        dcc.Interval(
                                            id="interval-component",
                                            interval=5 * 1000,  # 5秒更新一次
                                            n_intervals=0,
                                        ),
                                    ],
                                    width=12,
                                )
                            ]
                        ),
                        html.Hr(),
                        dbc.Row(
                            [
                                dbc.Col(
                                    [
                                        html.H3("模型使用分布", className="text-center"),
                                        dcc.Graph(id="model-usage"),
                                    ],
                                    width=6,
                                ),
                                dbc.Col(
                                    [
                                        html.H3("错误率", className="text-center"),
                                        dcc.Graph(id="error-rates"),
                                    ],
                                    width=6,
                                ),
                            ]
                        ),
                        html.Hr(),
                        dbc.Row(
                            [
                                dbc.Col(
                                    [
                                        html.H3("响应时间分布", className="text-center"),
                                        dcc.Graph(id="response-time-histogram"),
                                    ],
                                    width=12,
                                )
                            ]
                        ),
                        html.Hr(),
                        dbc.Row(
                            [
                                dbc.Col(
                                    [
                                        html.H3("详细指标", className="text-center"),
                                        dbc.Table(id="metrics-table"),
                                    ],
                                    width=12,
                                )
                            ]
                        ),
                    ]
                ),
            ]
        )

        @self.app.callback(
            [
                dash.Output("performance-metrics", "figure"),
                dash.Output("model-usage", "figure"),
                dash.Output("error-rates", "figure"),
                dash.Output("response-time-histogram", "figure"),
                dash.Output("metrics-table", "children"),
            ],
            [dash.Input("interval-component", "n_intervals")],
        )
        def update_dashboard(n: Any) -> Any:
            # 获取最新指标
            if self.metrics_collector:
                metrics = self.metrics_collector.get_metrics()
            else:
                # 使用示例数据
                metrics = self._get_example_metrics()

            # 生成所有图表
            perf_fig = self._create_performance_timeline(metrics)
            usage_fig = self._create_model_usage_chart(metrics)
            error_fig = self._create_error_rate_chart(metrics)
            hist_fig = self._create_response_time_histogram(metrics)
            table = self._create_metrics_table(metrics)

            return perf_fig, usage_fig, error_fig, hist_fig, table

    def run_dashboard(self, host: str = "0.0.0.0", port: int = 8050, debug: bool = False) -> None:
        """
        启动交互式仪表板

        Args:
            host: 主机地址
            port: 端口
            debug: 是否启用调试模式
        """
        if not self.app:
            logger.error("Dash应用未初始化，无法启动仪表板")
            return

        logger.info(f"启动AI模型API监控仪表板，地址: http://{host}:{port}/")
        self.app.run_server(host=host, port=port, debug=debug)

    def _get_example_metrics(self) -> Dict[str, Any]:
        """
        获取示例指标数据（用于演示）

        Returns:
            示例指标数据
        """
        # 生成一些示例数据
        now = time.time()
        models = ["claude-3-opus", "claude-3-sonnet", "gpt-4", "gpt-3.5-turbo", "qwen-7b-chat"]

        example_metrics = {
            "global": {
                "total_requests": 1250,
                "successful_requests": 1200,
                "failed_requests": 50,
                "total_tokens": 250000,
                "avg_response_time": 0.85,
                "requests_per_minute": 42.3,
                "error_rate": 0.04,
                "start_time": now - 3600,
                "current_time": now,
            },
            "models": {},
            "time_series": {
                "timestamps": [],
                "requests_per_minute": [],
                "avg_response_time": [],
                "error_rate": [],
            },
        }

        # 生成模型特定指标
        for model in models:
            example_metrics["models"][model] = {
                "total_requests": int(1250 * (0.1 + 0.9 * (models.index(model) / len(models)))),
                "successful_requests": int(
                    1200 * (0.1 + 0.9 * (models.index(model) / len(models)))
                ),
                "failed_requests": int(50 * (0.1 + 0.9 * (models.index(model) / len(models)))),
                "avg_response_time": 0.5 + models.index(model) * 0.2,
                "error_rate": 0.02 + models.index(model) * 0.01,
                "avg_tokens_per_request": 100 + models.index(model) * 50,
            }

        # 生成时间序列数据
        for i in range(60):
            timestamp = now - (60 - i) * 60  # 过去60分钟的数据点
            example_metrics["time_series"]["timestamps"].append(timestamp)

            # 添加一些波动来模拟真实数据
            import math

            wave = math.sin(i / 10.0) * 10

            example_metrics["time_series"]["requests_per_minute"].append(
                max(5, 42 + wave + i * 0.5)
            )

            example_metrics["time_series"]["avg_response_time"].append(max(0.1, 0.85 + wave * 0.01))

            example_metrics["time_series"]["error_rate"].append(max(0.01, 0.04 + wave * 0.001))

        return example_metrics

    def _create_performance_timeline(self, metrics: Dict[str, Any]) -> go.Figure:
        """
        创建性能时间线图表

        Args:
            metrics: 指标数据

        Returns:
            Plotly图表对象
        """
        if not HAS_PLOTLY:
            return None

        # 创建子图
        fig = sp.make_subplots(
            rows=3,
            cols=1,
            shared_xaxes=True,
            vertical_spacing=0.08,
            subplot_titles=("请求频率 (每分钟)", "平均响应时间 (秒)", "错误率 (%)"),
        )

        # 从指标中提取时间序列数据
        time_series = metrics.get("time_series", {})
        timestamps = time_series.get("timestamps", [])

        # 转换时间戳为日期时间
        if timestamps:
            x_dates = [datetime.datetime.fromtimestamp(ts) for ts in timestamps]

            # 添加请求频率曲线
            fig.add_trace(
                go.Scatter(
                    x=x_dates,
                    y=time_series.get("requests_per_minute", []),
                    mode="lines",
                    name="请求频率",
                    line=dict(color="blue", width=2),
                ),
                row=1,
                col=1,
            )

            # 添加响应时间曲线
            fig.add_trace(
                go.Scatter(
                    x=x_dates,
                    y=time_series.get("avg_response_time", []),
                    mode="lines",
                    name="响应时间",
                    line=dict(color="green", width=2),
                ),
                row=2,
                col=1,
            )

            # 添加错误率曲线
            fig.add_trace(
                go.Scatter(
                    x=x_dates,
                    y=[rate * 100 for rate in time_series.get("error_rate", [])],
                    mode="lines",
                    name="错误率",
                    line=dict(color="red", width=2),
                ),
                row=3,
                col=1,
            )

        # 更新布局
        fig.update_layout(
            height=600,
            margin=dict(l=20, r=20, t=40, b=20),
            paper_bgcolor="white",
            plot_bgcolor="white",
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        )

        # 更新Y轴范围，确保更好的可读性
        fig.update_yaxes(rangemode="tozero")

        return fig

    def _create_model_usage_chart(self, metrics: Dict[str, Any]) -> go.Figure:
        """
        创建模型使用分布图表

        Args:
            metrics: 指标数据

        Returns:
            Plotly图表对象
        """
        if not HAS_PLOTLY:
            return None

        # 提取模型使用数据
        models_data = metrics.get("models", {})
        models = list(models_data.keys())
        requests = [models_data[model].get("total_requests", 0) for model in models]

        # 创建饼图
        fig = go.Figure(
            data=[
                go.Pie(
                    labels=models,
                    values=requests,
                    hole=0.3,
                    marker_colors=px.colors.qualitative.Bold,
                )
            ]
        )

        # 更新布局
        fig.update_layout(
            margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="white", legend=dict(orientation="h")
        )

        return fig

    def _create_error_rate_chart(self, metrics: Dict[str, Any]) -> go.Figure:
        """
        创建错误率图表

        Args:
            metrics: 指标数据

        Returns:
            Plotly图表对象
        """
        if not HAS_PLOTLY:
            return None

        # 提取模型错误率数据
        models_data = metrics.get("models", {})
        models = list(models_data.keys())
        error_rates = [models_data[model].get("error_rate", 0) * 100 for model in models]

        # 创建条形图
        fig = go.Figure(
            data=[
                go.Bar(
                    x=models,
                    y=error_rates,
                    marker_color="red",
                    text=[f"{rate:.2f}%" for rate in error_rates],
                    textposition="auto",
                )
            ]
        )

        # 更新布局
        fig.update_layout(
            xaxis_title="模型",
            yaxis_title="错误率 (%)",
            yaxis=dict(range=[0, max(error_rates) * 1.2]),
            margin=dict(l=20, r=20, t=20, b=20),
            paper_bgcolor="white",
            plot_bgcolor="white",
        )

        return fig

    def _create_response_time_histogram(self, metrics: Dict[str, Any]) -> go.Figure:
        """
        创建响应时间分布直方图

        Args:
            metrics: 指标数据

        Returns:
            Plotly图表对象
        """
        if not HAS_PLOTLY:
            return None

        # 提取模型响应时间数据
        models_data = metrics.get("models", {})
        models = list(models_data.keys())

        # 创建图表
        fig = go.Figure()

        # 为每个模型添加一个跟踪
        for model in models:
            # 在实际实现中，这里应该使用详细的响应时间分布数据
            # 但示例中我们使用随机数据来模拟
            import numpy as np

            # 使用模型的平均响应时间作为分布的中心
            avg_response_time = models_data[model].get("avg_response_time", 1.0)

            # 生成模拟的响应时间分布
            response_times = np.random.normal(avg_response_time, avg_response_time * 0.3, 100)
            response_times = response_times[response_times > 0]  # 移除负值

            fig.add_trace(go.Histogram(x=response_times, name=model, opacity=0.7, nbinsx=20))

        # 更新布局
        fig.update_layout(
            xaxis_title="响应时间 (秒)",
            yaxis_title="频率",
            barmode="overlay",
            margin=dict(l=20, r=20, t=20, b=20),
            paper_bgcolor="white",
            plot_bgcolor="white",
            legend=dict(orientation="h"),
        )

        return fig

    def _create_metrics_table(self, metrics: Dict[str, Any]) -> List[html.Tr]:
        """
        创建指标表格

        Args:
            metrics: 指标数据

        Returns:
            表格行列表
        """
        if not HAS_DASH:
            return None

        # 提取全局指标
        global_metrics = metrics.get("global", {})

        # 创建表头
        header = html.Thead(html.Tr([html.Th("指标"), html.Th("值")]))

        # 创建表行
        rows = []

        # 添加全局指标
        rows.append(
            html.Tr([html.Td("总请求数"), html.Td(global_metrics.get("total_requests", 0))])
        )
        rows.append(
            html.Tr([html.Td("成功请求数"), html.Td(global_metrics.get("successful_requests", 0))])
        )
        rows.append(
            html.Tr([html.Td("失败请求数"), html.Td(global_metrics.get("failed_requests", 0))])
        )
        rows.append(html.Tr([html.Td("总Token数"), html.Td(global_metrics.get("total_tokens", 0))]))
        rows.append(
            html.Tr(
                [
                    html.Td("平均响应时间"),
                    html.Td(f"{global_metrics.get('avg_response_time', 0):.3f}秒"),
                ]
            )
        )
        rows.append(
            html.Tr(
                [
                    html.Td("每分钟请求数"),
                    html.Td(f"{global_metrics.get('requests_per_minute', 0):.2f}"),
                ]
            )
        )
        rows.append(
            html.Tr(
                [html.Td("错误率"), html.Td(f"{global_metrics.get('error_rate', 0) * 100:.2f}%")]
            )
        )

        # 添加运行时间
        if "start_time" in global_metrics and "current_time" in global_metrics:
            uptime_seconds = global_metrics["current_time"] - global_metrics["start_time"]
            hours, remainder = divmod(uptime_seconds, 3600)
            minutes, seconds = divmod(remainder, 60)
            rows.append(
                html.Tr(
                    [
                        html.Td("运行时间"),
                        html.Td(f"{int(hours)}小时 {int(minutes)}分钟 {int(seconds)}秒"),
                    ]
                )
            )

        # 创建表体
        body = html.Tbody(rows)

        return [header, body]

    def generate_html_report(self, output_path: Optional[str] = None) -> str:
        """
        生成HTML格式的指标报告

        Args:
            output_path: 输出文件路径，如果未指定则使用默认路径

        Returns:
            生成的HTML报告的文件路径
        """
        if not HAS_PLOTLY:
            logger.error("无法生成HTML报告: plotly库未安装")
            return None

        # 获取指标数据
        if self.metrics_collector:
            metrics = self.metrics_collector.get_metrics()
        else:
            metrics = self._get_example_metrics()

        # 创建所有图表
        perf_fig = self._create_performance_timeline(metrics)
        usage_fig = self._create_model_usage_chart(metrics)
        error_fig = self._create_error_rate_chart(metrics)
        hist_fig = self._create_response_time_histogram(metrics)

        # 提取全局指标
        global_metrics = metrics.get("global", {})

        # 生成HTML内容
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>AI模型API指标报告</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .container {{ max-width: 1200px; margin: 0 auto; }}
                .header {{ text-align: center; margin-bottom: 30px; }}
                .summary {{ margin-bottom: 30px; }}
                .summary table {{ width: 100%; border-collapse: collapse; }}
                .summary table th, .summary table td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                .summary table th {{ background-color: #f2f2f2; }}
                .chart {{ margin-bottom: 30px; }}
                .chart h2 {{ color: #333; }}
                .footer {{ text-align: center; margin-top: 30px; color: #666; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>AI模型API指标报告</h1>
                    <p>生成时间: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
                </div>

                <div class="summary">
                    <h2>指标摘要</h2>
                    <table>
                        <tr><th>指标</th><th>值</th></tr>
                        <tr><td>总请求数</td><td>{global_metrics.get("total_requests", 0)}</td></tr>
                        <tr><td>成功请求数</td><td>{global_metrics.get("successful_requests", 0)}</td></tr>
                        <tr><td>失败请求数</td><td>{global_metrics.get("failed_requests", 0)}</td></tr>
                        <tr><td>总Token数</td><td>{global_metrics.get("total_tokens", 0)}</td></tr>
                        <tr><td>平均响应时间</td><td>{global_metrics.get("avg_response_time", 0):.3f}秒</td></tr>
                        <tr><td>每分钟请求数</td><td>{global_metrics.get("requests_per_minute", 0):.2f}</td></tr>
                        <tr><td>错误率</td><td>{global_metrics.get("error_rate", 0) * 100:.2f}%</td></tr>
                    </table>
                </div>

                <div class="chart">
                    <h2>性能时间线</h2>
                    {plot(perf_fig, include_plotlyjs=True, output_type="div")}
                </div>

                <div class="chart">
                    <h2>模型使用分布</h2>
                    {plot(usage_fig, include_plotlyjs=False, output_type="div")}
                </div>

                <div class="chart">
                    <h2>错误率</h2>
                    {plot(error_fig, include_plotlyjs=False, output_type="div")}
                </div>

                <div class="chart">
                    <h2>响应时间分布</h2>
                    {plot(hist_fig, include_plotlyjs=False, output_type="div")}
                </div>

                <div class="footer">
                    <p>由Innora-Sentinel AI模型API指标可视化系统生成</p>
                </div>
            </div>
        </body>
        </html>
        """

        # 确定输出路径
        if output_path is None:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"ai_model_api_metrics_{timestamp}.html")

        # 写入文件
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"HTML指标报告已生成: {output_path}")
        return output_path

    def generate_json_report(self, output_path: Optional[str] = None) -> str:
        """
        生成JSON格式的指标报告

        Args:
            output_path: 输出文件路径，如果未指定则使用默认路径

        Returns:
            生成的JSON报告的文件路径
        """
        # 获取指标数据
        if self.metrics_collector:
            metrics = self.metrics_collector.get_metrics()
        else:
            metrics = self._get_example_metrics()

        # 添加报告元数据
        report = {
            "metadata": {
                "generated_at": datetime.datetime.now().isoformat(),
                "version": "1.0",
                "generator": "Innora-Sentinel AI模型API指标可视化系统",
            },
            "metrics": metrics,
        }

        # 确定输出路径
        if output_path is None:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"ai_model_api_metrics_{timestamp}.json")

        # 写入文件
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        logger.info(f"JSON指标报告已生成: {output_path}")
        return output_path

    def generate_markdown_report(self, output_path: Optional[str] = None) -> str:
        """
        生成Markdown格式的指标报告

        Args:
            output_path: 输出文件路径，如果未指定则使用默认路径

        Returns:
            生成的Markdown报告的文件路径
        """
        # 获取指标数据
        if self.metrics_collector:
            metrics = self.metrics_collector.get_metrics()
        else:
            metrics = self._get_example_metrics()

        # 提取全局指标
        global_metrics = metrics.get("global", {})

        # 提取模型指标
        models_data = metrics.get("models", {})

        # 生成Markdown内容
        md_content = f"""# AI模型API指标报告

生成时间: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

## 指标摘要

| 指标 | 值 |
|------|-----|
| 总请求数 | {global_metrics.get("total_requests", 0)} |
| 成功请求数 | {global_metrics.get("successful_requests", 0)} |
| 失败请求数 | {global_metrics.get("failed_requests", 0)} |
| 总Token数 | {global_metrics.get("total_tokens", 0)} |
| 平均响应时间 | {global_metrics.get("avg_response_time", 0):.3f}秒 |
| 每分钟请求数 | {global_metrics.get("requests_per_minute", 0):.2f} |
| 错误率 | {global_metrics.get("error_rate", 0) * 100:.2f}% |

## 模型性能指标

| 模型 | 请求数 | 平均响应时间 | 错误率 | 平均Token数/请求 |
|------|-------|------------|-------|----------------|
"""

        # 添加每个模型的指标
        for model, model_data in models_data.items():
            md_content += f"| {model} | {model_data.get('total_requests', 0)} | {model_data.get('avg_response_time', 0):.3f}秒 | {model_data.get('error_rate', 0) * 100:.2f}% | {model_data.get('avg_tokens_per_request', 0)} |\n"

        # 添加性能趋势说明
        md_content += """
## 性能趋势分析

过去一小时的性能指标显示:

"""

        # 计算趋势
        time_series = metrics.get("time_series", {})
        if time_series and "timestamps" in time_series and len(time_series["timestamps"]) >= 2:
            # 计算请求量趋势
            req_data = time_series.get("requests_per_minute", [])
            if len(req_data) >= 2:
                first_half = req_data[: len(req_data) // 2]
                second_half = req_data[len(req_data) // 2 :]
                avg_first = sum(first_half) / len(first_half) if first_half else 0
                avg_second = sum(second_half) / len(second_half) if second_half else 0

                if avg_second > avg_first * 1.1:
                    md_content += "- 请求量呈**显著上升**趋势\n"
                elif avg_second > avg_first * 1.02:
                    md_content += "- 请求量呈**轻微上升**趋势\n"
                elif avg_second < avg_first * 0.9:
                    md_content += "- 请求量呈**显著下降**趋势\n"
                elif avg_second < avg_first * 0.98:
                    md_content += "- 请求量呈**轻微下降**趋势\n"
                else:
                    md_content += "- 请求量**保持稳定**\n"

            # 计算响应时间趋势
            resp_data = time_series.get("avg_response_time", [])
            if len(resp_data) >= 2:
                first_half = resp_data[: len(resp_data) // 2]
                second_half = resp_data[len(resp_data) // 2 :]
                avg_first = sum(first_half) / len(first_half) if first_half else 0
                avg_second = sum(second_half) / len(second_half) if second_half else 0

                if avg_second > avg_first * 1.1:
                    md_content += "- 响应时间呈**显著增加**趋势 (需要关注性能问题)\n"
                elif avg_second > avg_first * 1.02:
                    md_content += "- 响应时间呈**轻微增加**趋势\n"
                elif avg_second < avg_first * 0.9:
                    md_content += "- 响应时间呈**显著减少**趋势 (性能有所改善)\n"
                elif avg_second < avg_first * 0.98:
                    md_content += "- 响应时间呈**轻微减少**趋势\n"
                else:
                    md_content += "- 响应时间**保持稳定**\n"

            # 计算错误率趋势
            err_data = time_series.get("error_rate", [])
            if len(err_data) >= 2:
                first_half = err_data[: len(err_data) // 2]
                second_half = err_data[len(err_data) // 2 :]
                avg_first = sum(first_half) / len(first_half) if first_half else 0
                avg_second = sum(second_half) / len(second_half) if second_half else 0

                if avg_second > avg_first * 1.5:
                    md_content += "- 错误率呈**显著上升**趋势 (需要关注稳定性问题)\n"
                elif avg_second > avg_first * 1.1:
                    md_content += "- 错误率呈**轻微上升**趋势\n"
                elif avg_second < avg_first * 0.5 and avg_first > 0:
                    md_content += "- 错误率呈**显著下降**趋势 (稳定性有所改善)\n"
                elif avg_second < avg_first * 0.9 and avg_first > 0:
                    md_content += "- 错误率呈**轻微下降**趋势\n"
                else:
                    md_content += "- 错误率**保持稳定**\n"
        else:
            md_content += "- 暂无足够数据分析趋势\n"

        # 添加注意事项
        if global_metrics.get("error_rate", 0) > 0.05:
            md_content += "\n## 注意事项\n\n"
            md_content += f"- **错误率较高 ({global_metrics.get('error_rate', 0) * 100:.2f}%)**，建议检查API配置和连接情况\n"

        # 确定输出路径
        if output_path is None:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(self.output_dir, f"ai_model_api_metrics_{timestamp}.md")

        # 写入文件
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        logger.info(f"Markdown指标报告已生成: {output_path}")
        return output_path


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建可视化实例
    viz = MetricsVisualization(enable_dash=True)

    # 生成报告
    html_path = viz.generate_html_report()
    json_path = viz.generate_json_report()
    md_path = viz.generate_markdown_report()

    print(f"HTML报告: {html_path}")
    print(f"JSON报告: {json_path}")
    print(f"Markdown报告: {md_path}")

    # 启动交互式仪表板
    print("启动交互式仪表板...")
    viz.run_dashboard(debug=True)
