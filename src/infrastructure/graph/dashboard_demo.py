#!/usr/bin/env python3
"""
向量存储监控仪表盘演示脚本

生成一个演示仪表盘，展示向量存储的监控和统计功能。
"""

import argparse
import datetime
import json
import logging
import os
import random
import sys
import time
from typing import Any, Dict, List, Optional


# 设置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger("dashboard_demo")


# 生成演示数据
def generate_demo_data() -> Dict[str, Any]:
    """
    生成演示数据

    Returns:
        演示数据
    """
    # 当前时间
    now = time.time()

    # 生成操作类型
    operations = ["add", "add_batch", "get", "delete", "search", "search_vector", "nearest"]

    # 生成延迟数据
    latency_stats = {}
    latency_data = {}

    for op in operations:
        # 基础延迟（秒）
        base_latency = random.uniform(0.01, 0.5)
        if op in ["search", "search_vector", "nearest"]:
            base_latency *= 2  # 搜索操作延迟更高

        # 生成延迟统计
        count = random.randint(20, 1000)
        min_latency = base_latency * 0.5
        max_latency = base_latency * 5
        p50_latency = base_latency
        p95_latency = base_latency * 2
        p99_latency = base_latency * 3

        latency_stats[op] = {
            "avg": base_latency,
            "min": min_latency,
            "max": max_latency,
            "count": count,
            "p50": p50_latency,
            "p95": p95_latency,
            "p99": p99_latency,
        }

        # 生成延迟历史数据
        data_points = []
        for i in range(100):
            # 生成时间戳（过去1小时内）
            timestamp = now - (100 - i) * 36

            # 生成延迟值（有一些波动）
            latency = base_latency * (1 + 0.5 * random.uniform(-1, 1))

            # 添加数据点
            data_points.append({"timestamp": timestamp, "value": latency})

        latency_data[op] = data_points

    # 生成错误统计
    error_stats = {}
    error_data = {}

    for op in operations:
        # 基础错误率
        base_error_rate = random.uniform(0.01, 0.05)
        if op in ["add", "delete"]:
            base_error_rate *= 2  # 写操作错误率更高

        # 总操作次数
        total = latency_stats[op]["count"]

        # 错误次数
        errors = int(total * base_error_rate)

        error_stats[op] = {"count": errors, "total": total, "rate": base_error_rate}

        # 生成错误率历史数据
        data_points = []
        for i in range(100):
            # 生成时间戳（过去1小时内）
            timestamp = now - (100 - i) * 36

            # 生成错误率（有一些波动）
            error_rate = base_error_rate * (1 + 0.3 * random.uniform(-1, 1))

            # 添加数据点
            data_points.append({"timestamp": timestamp, "value": error_rate})

        error_data[op] = data_points

    # 生成缓存统计
    cache_stats = {}
    hit_rate_data = {}

    for op in operations:
        # 只有get和search操作有缓存
        if op in ["get", "search", "search_vector", "nearest"]:
            # 基础命中率
            base_hit_rate = random.uniform(0.7, 0.95)

            # 总请求次数
            total = latency_stats[op]["count"]

            # 命中次数
            hits = int(total * base_hit_rate)

            # 未命中次数
            misses = total - hits

            cache_stats[op] = {
                "hits": hits,
                "misses": misses,
                "total": total,
                "hit_rate": base_hit_rate,
            }

            # 生成命中率历史数据
            data_points = []
            for i in range(100):
                # 生成时间戳（过去1小时内）
                timestamp = now - (100 - i) * 36

                # 生成命中率（有一些波动）
                hit_rate = base_hit_rate * (1 + 0.2 * random.uniform(-1, 1))
                hit_rate = min(1.0, max(0.0, hit_rate))  # 确保在0-1范围内

                # 添加数据点
                data_points.append({"timestamp": timestamp, "value": hit_rate})

            hit_rate_data[op] = data_points
        else:
            # 其他操作没有缓存
            cache_stats[op] = {"hits": 0, "misses": 0, "total": 0, "hit_rate": 0}
            hit_rate_data[op] = []

    # 生成概要统计
    total_ops = sum(stats["count"] for stats in latency_stats.values())
    total_errors = sum(stats["count"] for stats in error_stats.values())
    error_rate = total_errors / total_ops if total_ops > 0 else 0

    total_hits = sum(stats["hits"] for stats in cache_stats.values())
    total_misses = sum(stats["misses"] for stats in cache_stats.values())
    total_cache = total_hits + total_misses
    hit_rate = total_hits / total_cache if total_cache > 0 else 0

    uptime = 86400 * 3 + 3600 * 5 + 60 * 23 + 45  # 3天5小时23分45秒
    ops_per_second = total_ops / uptime

    # 平均延迟
    avg_latency = {op: stats["avg"] for op, stats in latency_stats.items()}

    summary = {
        "uptime": uptime,
        "total_operations": total_ops,
        "operations_per_second": ops_per_second,
        "total_errors": total_errors,
        "error_rate": error_rate,
        "cache_hit_rate": hit_rate,
        "average_latency": avg_latency,
        "operations": {op: latency_stats[op]["count"] for op in operations},
    }

    # 生成向量存储统计
    vector_stats = {
        "name": "knowledge_graph",
        "count": random.randint(5000, 100000),
        "embedding_model": "all-MiniLM-L6-v2",
        "dimension": 384,
        "persist_directory": "./vector_db",
    }

    # 整合数据
    data = {
        "summary": summary,
        "latency_stats": latency_stats,
        "error_stats": error_stats,
        "cache_stats": cache_stats,
        "latency_data": latency_data,
        "error_data": error_data,
        "hit_rate_data": hit_rate_data,
        "vector_stats": vector_stats,
        "timestamp": now,
    }

    return data


# 生成HTML仪表盘
def generate_dashboard_html(data: Dict[str, Any], theme: str = "light") -> str:
    """
    生成仪表盘HTML

    Args:
        data: 仪表盘数据
        theme: 主题（light, dark）

    Returns:
        HTML字符串
    """
    # 根据主题选择样式
    if theme == "dark":
        background_color = "#1e1e1e"
        text_color = "#ffffff"
        card_bg = "#2d2d2d"
        border_color = "#444444"
        chart_grid_color = "rgba(255, 255, 255, 0.1)"
    else:
        background_color = "#f5f5f5"
        text_color = "#333333"
        card_bg = "#ffffff"
        border_color = "#dddddd"
        chart_grid_color = "rgba(0, 0, 0, 0.1)"

    # 格式化日期时间
    timestamp = datetime.datetime.fromtimestamp(data["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")

    # 格式化运行时间
    uptime_seconds = data["summary"]["uptime"]
    days = int(uptime_seconds // 86400)
    hours = int((uptime_seconds % 86400) // 3600)
    minutes = int((uptime_seconds % 3600) // 60)
    seconds = int(uptime_seconds % 60)
    uptime_str = f"{days}天 {hours}小时 {minutes}分钟 {seconds}秒"

    # 生成HTML
    html = f"""
    <!DOCTYPE html>
    <html lang="zh-CN">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>向量存储监控仪表盘演示</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns"></script>
        <style>
            body {{
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                margin: 0;
                padding: 20px;
                background-color: {background_color};
                color: {text_color};
            }}
            .dashboard {{
                max-width: 1200px;
                margin: 0 auto;
            }}
            .header {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 20px;
                padding-bottom: 10px;
                border-bottom: 1px solid {border_color};
            }}
            .title {{
                font-size: 24px;
                font-weight: bold;
            }}
            .timestamp {{
                font-size: 14px;
                color: {text_color}99;
            }}
            .card {{
                background-color: {card_bg};
                border-radius: 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
                padding: 20px;
                margin-bottom: 20px;
            }}
            .card-title {{
                font-size: 18px;
                font-weight: bold;
                margin-bottom: 15px;
                color: {text_color};
            }}
            .stats-grid {{
                display: grid;
                grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
                gap: 20px;
            }}
            .stat-card {{
                background-color: {card_bg}cc;
                border-radius: 6px;
                border: 1px solid {border_color};
                padding: 15px;
            }}
            .stat-title {{
                font-size: 14px;
                color: {text_color}99;
                margin-bottom: 5px;
            }}
            .stat-value {{
                font-size: 20px;
                font-weight: bold;
                color: {text_color};
            }}
            .chart-container {{
                position: relative;
                height: 300px;
                margin-bottom: 20px;
            }}
            .table {{
                width: 100%;
                border-collapse: collapse;
            }}
            .table th, .table td {{
                padding: 10px;
                text-align: left;
                border-bottom: 1px solid {border_color};
            }}
            .table th {{
                background-color: {card_bg}ee;
            }}
            .table tr:hover {{
                background-color: {card_bg}88;
            }}
            .demo-note {{
                background-color: #4CAF5033;
                border-left: 4px solid #4CAF50;
                padding: 10px 15px;
                margin-bottom: 20px;
                color: {text_color};
            }}
        </style>
    </head>
    <body>
        <div class="dashboard">
            <div class="header">
                <div class="title">向量存储监控仪表盘演示</div>
                <div class="timestamp">生成时间: {timestamp}</div>
            </div>

            <div class="demo-note">
                <strong>注意：</strong> 这是一个生成的演示仪表盘，数据为随机生成，用于展示向量存储监控功能。
            </div>

            <div class="card">
                <div class="card-title">系统概览</div>
                <div class="stats-grid">
                    <div class="stat-card">
                        <div class="stat-title">运行时间</div>
                        <div class="stat-value">{uptime_str}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">总操作数</div>
                        <div class="stat-value">{data["summary"]["total_operations"]}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">每秒操作数</div>
                        <div class="stat-value">{data["summary"]["operations_per_second"]:.2f}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">错误率</div>
                        <div class="stat-value">{data["summary"]["error_rate"] * 100:.2f}%</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">缓存命中率</div>
                        <div class="stat-value">{data["summary"]["cache_hit_rate"] * 100:.2f}%</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-title">向量存储条目数</div>
                        <div class="stat-value">{data["vector_stats"].get("count", 0)}</div>
                    </div>
                </div>
            </div>

            <div class="card">
                <div class="card-title">操作延迟</div>
                <div class="chart-container">
                    <canvas id="latencyChart"></canvas>
                </div>
                <table class="table">
                    <thead>
                        <tr>
                            <th>操作</th>
                            <th>平均延迟 (毫秒)</th>
                            <th>最小值 (毫秒)</th>
                            <th>最大值 (毫秒)</th>
                            <th>p50 (毫秒)</th>
                            <th>p95 (毫秒)</th>
                            <th>p99 (毫秒)</th>
                            <th>调用次数</th>
                        </tr>
                    </thead>
                    <tbody>
    """

    # 添加延迟统计表格行
    for op, stats in data["latency_stats"].items():
        html += f"""
                        <tr>
                            <td>{operation_name(op)}</td>
                            <td>{stats["avg"] * 1000:.2f}</td>
                            <td>{stats["min"] * 1000:.2f}</td>
                            <td>{stats["max"] * 1000:.2f}</td>
                            <td>{stats["p50"] * 1000:.2f}</td>
                            <td>{stats["p95"] * 1000:.2f}</td>
                            <td>{stats["p99"] * 1000:.2f}</td>
                            <td>{stats["count"]}</td>
                        </tr>
        """

    html += """
                    </tbody>
                </table>
            </div>

            <div class="card">
                <div class="card-title">错误统计</div>
                <div class="chart-container">
                    <canvas id="errorRateChart"></canvas>
                </div>
                <table class="table">
                    <thead>
                        <tr>
                            <th>操作</th>
                            <th>错误数</th>
                            <th>总调用次数</th>
                            <th>错误率</th>
                        </tr>
                    </thead>
                    <tbody>
    """

    # 添加错误统计表格行
    for op, stats in data["error_stats"].items():
        html += f"""
                        <tr>
                            <td>{operation_name(op)}</td>
                            <td>{stats["count"]}</td>
                            <td>{stats["total"]}</td>
                            <td>{stats["rate"] * 100:.2f}%</td>
                        </tr>
        """

    html += """
                    </tbody>
                </table>
            </div>

            <div class="card">
                <div class="card-title">缓存统计</div>
                <div class="chart-container">
                    <canvas id="cacheHitRateChart"></canvas>
                </div>
                <table class="table">
                    <thead>
                        <tr>
                            <th>操作</th>
                            <th>命中次数</th>
                            <th>未命中次数</th>
                            <th>总请求次数</th>
                            <th>命中率</th>
                        </tr>
                    </thead>
                    <tbody>
    """

    # 添加缓存统计表格行
    for op, stats in data["cache_stats"].items():
        html += f"""
                        <tr>
                            <td>{operation_name(op)}</td>
                            <td>{stats["hits"]}</td>
                            <td>{stats["misses"]}</td>
                            <td>{stats["total"]}</td>
                            <td>{stats["hit_rate"] * 100:.2f}%</td>
                        </tr>
        """

    html += """
                    </tbody>
                </table>
            </div>

            <div class="card">
                <div class="card-title">向量存储信息</div>
                <table class="table">
                    <tbody>
    """

    # 添加向量存储信息表格行
    for key, value in data["vector_stats"].items():
        html += f"""
                        <tr>
                            <td>{key}</td>
                            <td>{value}</td>
                        </tr>
        """

    html += """
                    </tbody>
                </table>
            </div>

            <div class="demo-note">
                <strong>关于演示：</strong> 此仪表盘展示了向量存储监控系统的主要功能。实际系统还包括趋势分析、异常检测、告警通知和自动扩展等高级功能。
            </div>
        </div>

        <script>
    """

    # 添加图表JavaScript
    html += generate_chart_js(data, chart_grid_color)

    html += """
        </script>
    </body>
    </html>
    """

    return html


# 生成图表JavaScript
def generate_chart_js(data: Dict[str, Any], chart_grid_color: str) -> str:
    """
    生成图表JavaScript

    Args:
        data: 仪表盘数据
        chart_grid_color: 图表网格颜色

    Returns:
        JavaScript代码
    """
    js = f"""
        // 图表配置
        const chartOptions = {{
            responsive: true,
            maintainAspectRatio: false,
            interaction: {{
                mode: 'index',
                intersect: false,
            }},
            scales: {{
                x: {{
                    type: 'time',
                    time: {{
                        unit: 'minute',
                        displayFormats: {{
                            minute: 'HH:mm:ss'
                        }}
                    }},
                    title: {{
                        display: true,
                        text: '时间'
                    }},
                    grid: {{
                        color: '{chart_grid_color}'
                    }}
                }},
                y: {{
                    beginAtZero: true,
                    grid: {{
                        color: '{chart_grid_color}'
                    }}
                }}
            }},
            plugins: {{
                tooltip: {{
                    callbacks: {{
                        title: function(tooltipItems) {{
                            return new Date(tooltipItems[0].parsed.x).toLocaleString();
                        }}
                    }}
                }}
            }}
        }};

        // 延迟图表
        const latencyCtx = document.getElementById('latencyChart').getContext('2d');
        new Chart(latencyCtx, {{
            type: 'line',
            data: {{
                datasets: [
    """

    # 添加延迟数据集
    datasets = []
    for op, latency_data in data["latency_data"].items():
        if not latency_data:
            continue

        color = get_color_for_operation(op)
        datasets.append(
            f"""
                    {{
                        label: '{operation_name(op)}',
                        data: {
                json.dumps(
                    [
                        {"x": item["timestamp"] * 1000, "y": item["value"] * 1000}
                        for item in latency_data
                    ]
                )
            },
                        borderColor: '{color}',
                        backgroundColor: '{color}33',
                        borderWidth: 2,
                        tension: 0.4,
                        pointRadius: 0,
                        pointHoverRadius: 4
                    }}
        """
        )

    js += ",".join(datasets)

    js += """
                ]
            },
            options: {
                ...chartOptions,
                scales: {
                    ...chartOptions.scales,
                    y: {
                        ...chartOptions.scales.y,
                        title: {
                            display: true,
                            text: '延迟 (毫秒)'
                        }
                    }
                }
            }
        });

        // 错误率图表
        const errorRateCtx = document.getElementById('errorRateChart').getContext('2d');
        new Chart(errorRateCtx, {
            type: 'line',
            data: {
                datasets: [
    """

    # 添加错误率数据集
    datasets = []
    for op, error_data in data["error_data"].items():
        if not error_data:
            continue

        color = get_color_for_operation(op)
        datasets.append(
            f"""
                    {{
                        label: '{operation_name(op)}',
                        data: {
                json.dumps(
                    [
                        {"x": item["timestamp"] * 1000, "y": item["value"] * 100}
                        for item in error_data
                    ]
                )
            },
                        borderColor: '{color}',
                        backgroundColor: '{color}33',
                        borderWidth: 2,
                        tension: 0.4,
                        pointRadius: 0,
                        pointHoverRadius: 4
                    }}
        """
        )

    js += ",".join(datasets)

    js += """
                ]
            },
            options: {
                ...chartOptions,
                scales: {
                    ...chartOptions.scales,
                    y: {
                        ...chartOptions.scales.y,
                        title: {
                            display: true,
                            text: '错误率 (%)'
                        },
                        max: 100,
                        ticks: {
                            callback: function(value) {
                                return value + '%';
                            }
                        }
                    }
                }
            }
        });

        // 缓存命中率图表
        const cacheHitRateCtx = document.getElementById('cacheHitRateChart').getContext('2d');
        new Chart(cacheHitRateCtx, {
            type: 'line',
            data: {
                datasets: [
    """

    # 添加缓存命中率数据集
    datasets = []
    for op, hit_rate_data in data["hit_rate_data"].items():
        if not hit_rate_data:
            continue

        color = get_color_for_operation(op)
        datasets.append(
            f"""
                    {{
                        label: '{operation_name(op)}',
                        data: {
                json.dumps(
                    [
                        {"x": item["timestamp"] * 1000, "y": item["value"] * 100}
                        for item in hit_rate_data
                    ]
                )
            },
                        borderColor: '{color}',
                        backgroundColor: '{color}33',
                        borderWidth: 2,
                        tension: 0.4,
                        pointRadius: 0,
                        pointHoverRadius: 4
                    }}
        """
        )

    js += ",".join(datasets)

    js += """
                ]
            },
            options: {
                ...chartOptions,
                scales: {
                    ...chartOptions.scales,
                    y: {
                        ...chartOptions.scales.y,
                        title: {
                            display: true,
                            text: '命中率 (%)'
                        },
                        max: 100,
                        ticks: {
                            callback: function(value) {
                                return value + '%';
                            }
                        }
                    }
                }
            }
        });
    """

    return js


# 获取操作名称
def operation_name(op: str) -> str:
    """
    获取操作名称

    Args:
        op: 操作类型

    Returns:
        操作名称
    """
    name_map = {
        "add": "添加实体",
        "add_batch": "批量添加",
        "get": "获取实体",
        "delete": "删除实体",
        "search": "文本搜索",
        "search_vector": "向量搜索",
        "nearest": "最近邻搜索",
    }
    return name_map.get(op, op)


# 获取操作对应的颜色
def get_color_for_operation(op: str) -> str:
    """
    获取操作对应的颜色

    Args:
        op: 操作类型

    Returns:
        颜色代码
    """
    color_map = {
        "add": "#4CAF50",
        "add_batch": "#8BC34A",
        "get": "#2196F3",
        "delete": "#F44336",
        "search": "#9C27B0",
        "search_vector": "#673AB7",
        "nearest": "#FF9800",
    }
    return color_map.get(op, "#607D8B")


# 主函数
def main() -> None:
    """主函数"""
    # 解析命令行参数
    parser = argparse.ArgumentParser(description="向量存储监控仪表盘演示")
    parser.add_argument("--output", default="vector_dashboard_demo.html", help="输出HTML文件路径")
    parser.add_argument("--theme", choices=["light", "dark"], default="light", help="仪表盘主题")
    parser.add_argument("--server", action="store_true", help="启动HTTP服务器")
    parser.add_argument("--port", type=int, default=8000, help="HTTP服务器端口")

    args = parser.parse_args()

    # 生成演示数据
    logger.info("正在生成演示数据...")
    data = generate_demo_data()

    # 生成HTML仪表盘
    logger.info("正在生成HTML仪表盘...")
    html = generate_dashboard_html(data, args.theme)

    # 保存HTML
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(html)

    logger.info(f"HTML仪表盘已保存到 {args.output}")

    # 如果需要启动HTTP服务器
    if args.server:
        try:
            import http.server
            import socketserver
            import threading
            import webbrowser

            # 获取HTML文件的目录
            directory = os.path.dirname(os.path.abspath(args.output))
            if not directory:
                directory = "."

            # 定义处理器
            class Handler(http.server.SimpleHTTPRequestHandler):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    super().__init__(*args, directory=directory, **kwargs)

            # 创建服务器
            with socketserver.TCPServer(("", args.port), Handler) as httpd:
                logger.info(f"启动HTTP服务器，访问地址: http://localhost:{args.port}/")

                # 在浏览器中打开仪表盘
                url = f"http://localhost:{args.port}/{os.path.basename(args.output)}"
                threading.Timer(1, lambda: webbrowser.open(url)).start()

                # 运行服务器
                httpd.serve_forever()

        except ImportError:
            logger.warning("无法启动HTTP服务器，请直接在浏览器中打开HTML文件。")

        except Exception as e:
            logger.error(f"启动HTTP服务器时发生错误: {e}")


if __name__ == "__main__":
    main()
