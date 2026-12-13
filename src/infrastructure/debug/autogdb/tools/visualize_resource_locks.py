#!/usr/bin/env python3
"""
资源锁可视化工具

此工具提供一个简单的Web界面，用于实时可视化AsyncResourceManager的资源锁状态。
它能帮助开发人员了解系统中资源锁的分配、争用和释放情况，便于调试和性能优化。
新增：支持AutoGDB引擎资源监控和分析会话跟踪，提供丰富的资源使用分析。

使用方法:
    python visualize_resource_locks.py [--port PORT] [--host HOST] [--track-autogdb]

选项:
    --port PORT           监听端口号，默认为8050
    --host HOST           监听地址，默认为localhost
    --track-autogdb       启用AutoGDB引擎资源监控
    --history-limit LIMIT 历史记录保存条数，默认为1000
"""

import argparse
import asyncio
import json
import os
import sys
import threading
import time
import webbrowser
from collections import deque
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 添加项目根目录到路径
script_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.abspath(os.path.join(script_dir, "../../../.."))
sys.path.insert(0, root_dir)

try:
    # 导入Dash相关库
    import dash
    import dash_bootstrap_components as dbc
    import networkx as nx
    import pandas as pd
    import plotly.express as px
    import plotly.graph_objects as go
    from dash import dcc, html
    from dash.dependencies import Input, Output, State

    # 导入AsyncResourceManager
    try:
        from src.core.binary_analysis.async_resource_manager import (
            AcquisitionPriority,
            LockMode,
            LockStatus,
            ResourceType,
            async_resource_manager,
        )

        HAS_ASYNC_RESOURCE_MANAGER = True
    except ImportError:
        print("警告: AsyncResourceManager不可用，将使用模拟数据")
        HAS_ASYNC_RESOURCE_MANAGER = False

    # 导入AutoGDB引擎
    try:
        from src.infrastructure.debug.autogdb.autogdb_engine import AutoGDBEngine, ResourceManager

        HAS_AUTOGDB_ENGINE = True
    except ImportError:
        print("警告: AutoGDBEngine不可用，将不提供AutoGDB资源监控")
        HAS_AUTOGDB_ENGINE = False

except ImportError as e:
    print(f"错误: 缺少所需库。请安装所需依赖: {e}")
    print("\n安装命令: pip install dash dash-bootstrap-components plotly pandas networkx\n")
    sys.exit(1)

# 模拟数据，当AsyncResourceManager不可用时使用
MOCK_DATA_MODE = not HAS_ASYNC_RESOURCE_MANAGER
MOCK_RESOURCES = [
    {"id": "file:/path/to/binary1.elf", "type": "FILE", "locks": []},
    {"id": "file:/path/to/binary2.elf", "type": "FILE", "locks": []},
    {"id": "port:8888", "type": "NETWORK", "locks": []},
    {"id": "port:8889", "type": "NETWORK", "locks": []},
    {"id": "process:1234", "type": "PROCESS", "locks": []},
    {"id": "memory:analysis_session_1", "type": "MEMORY", "locks": []},
]

MOCK_LOCK_HISTORY = []
MOCK_AUTOGDB_SESSIONS = [
    {
        "engine_id": "mock123",
        "status": "active",
        "file_path": "/path/to/binary1.elf",
        "file_type": "elf",
        "start_time": time.time() - 120,
        "resource_locks": ["lock_123456_0", "lock_123456_1"],
        "perf_data": {
            "environment_setup_time": 0.5,
            "server_start_time": 2.1,
            "connection_time": 0.3,
            "data_collection_time": 5.2,
        },
    }
]

# 全局配置
MAX_HISTORY_LIMIT = 1000
TRACK_AUTOGDB = False
ACTIVE_ENGINES = {}  # 存放活动的AutoGDBEngine实例
ENGINE_RESOURCE_LOCKS = {}  # 存放引擎ID -> 锁ID的映射
ANALYSIS_HISTORY = deque(maxlen=MAX_HISTORY_LIMIT)  # 分析历史记录


# 用于生成模拟数据的辅助函数
def generate_mock_lock(
    resource_index: Any, mode: str = "SHARED", owner: Optional[Any] = None
) -> Any:
    """生成模拟锁数据"""
    from enum import Enum

    # 模拟枚举类
    class MockLockMode(Enum):
        SHARED = "shared"
        EXCLUSIVE = "exclusive"

    class MockLockStatus(Enum):
        ACQUIRING = "acquiring"
        ACQUIRED = "acquired"
        RELEASING = "releasing"
        RELEASED = "released"

    class MockResourceType(Enum):
        FILE = "file"
        PROCESS = "process"
        MEMORY = "memory"
        NETWORK = "network"

    if resource_index >= len(MOCK_RESOURCES):
        resource_index = 0

    resource = MOCK_RESOURCES[resource_index]
    resource_id = resource["id"]
    resource_type = getattr(MockResourceType, resource["type"])

    # 生成锁ID
    lock_id = f"lock_{int(time.time() * 1000)}_{resource_index}"

    # 获取锁模式
    lock_mode = getattr(MockLockMode, mode)

    # 生成所有者
    if owner is None:
        owner = f"engine_{resource_index % 3}"

    # 创建锁对象
    lock = {
        "id": lock_id,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "mode": lock_mode,
        "status": MockLockStatus.ACQUIRED,
        "owner": owner,
        "requested_at": time.time() - 1.0,
        "acquired_at": time.time(),
        "released_at": None,
        "operation": "mock_operation",
        "description": "Mock lock for visualization",
    }

    # 添加到资源的锁列表
    resource["locks"].append(lock)

    # 添加到历史记录
    MOCK_LOCK_HISTORY.append(
        {
            "id": lock_id,
            "resource_id": resource_id,
            "resource_type": resource_type.name,
            "mode": lock_mode.name,
            "action": "ACQUIRED",
            "timestamp": time.time(),
            "owner": owner,
        }
    )

    return lock


def release_mock_lock(resource_index: Any, lock_index: int = 0) -> None:
    """释放模拟锁"""
    if resource_index >= len(MOCK_RESOURCES):
        return

    resource = MOCK_RESOURCES[resource_index]

    if not resource["locks"] or lock_index >= len(resource["locks"]):
        return

    lock = resource["locks"][lock_index]
    lock_id = lock["id"]

    # 标记为已释放
    lock["status"] = "RELEASED"
    lock["released_at"] = time.time()

    # 从资源的锁列表中移除
    resource["locks"].pop(lock_index)

    # 添加到历史记录
    MOCK_LOCK_HISTORY.append(
        {
            "id": lock_id,
            "resource_id": resource["id"],
            "resource_type": resource["type"],
            "mode": lock["mode"].name,
            "action": "RELEASED",
            "timestamp": time.time(),
            "owner": lock["owner"],
        }
    )


# 生成一些初始模拟数据
if MOCK_DATA_MODE:
    # 为一些资源添加锁
    generate_mock_lock(0, "SHARED", "engine_1")
    generate_mock_lock(0, "SHARED", "engine_2")
    generate_mock_lock(2, "EXCLUSIVE", "engine_3")
    generate_mock_lock(5, "EXCLUSIVE", "engine_1")

# 创建Dash应用
app = dash.Dash(
    __name__,
    external_stylesheets=[dbc.themes.BOOTSTRAP],
    title="资源锁可视化工具",
    update_title=None,
)

# 定义应用布局
app.layout = dbc.Container(
    [
        dbc.Row(
            dbc.Col(
                html.H1("AsyncResourceManager 资源锁可视化", className="text-center my-4"), width=12
            )
        ),
        dbc.Row(
            [
                dbc.Col(
                    [
                        dbc.Card(
                            [
                                dbc.CardHeader("控制面板"),
                                dbc.CardBody(
                                    [
                                        dbc.Button(
                                            "刷新数据",
                                            id="refresh-button",
                                            color="primary",
                                            className="me-2",
                                        ),
                                        dbc.Button(
                                            "模拟锁定资源",
                                            id="lock-resource-button",
                                            color="success",
                                            className="me-2",
                                            disabled=not MOCK_DATA_MODE,
                                        ),
                                        dbc.Button(
                                            "模拟释放资源",
                                            id="release-resource-button",
                                            color="danger",
                                            className="me-2",
                                            disabled=not MOCK_DATA_MODE,
                                        ),
                                        dbc.Button(
                                            "模拟引擎分析",
                                            id="simulate-analysis-button",
                                            color="info",
                                            className="me-2",
                                            disabled=not (MOCK_DATA_MODE and TRACK_AUTOGDB),
                                        ),
                                        html.Div(id="status-message", className="mt-3"),
                                        dcc.Interval(
                                            id="interval-component",
                                            interval=2 * 1000,  # 2秒更新一次
                                            n_intervals=0,
                                        ),
                                        # 存储资源数据
                                        dcc.Store(id="resource-data-store"),
                                        # 存储锁历史数据
                                        dcc.Store(id="lock-history-store"),
                                        # 存储AutoGDB会话数据
                                        dcc.Store(id="autogdb-sessions-store"),
                                    ]
                                ),
                            ],
                            className="mb-4",
                        ),
                        dbc.Card(
                            [
                                dbc.CardHeader("资源锁状态"),
                                dbc.CardBody(
                                    [
                                        dcc.Graph(
                                            id="resource-lock-graph",
                                            figure={},
                                            style={"height": "500px"},
                                        )
                                    ]
                                ),
                            ],
                            className="mb-4",
                        ),
                    ],
                    width=8,
                ),
                dbc.Col(
                    [
                        dbc.Card(
                            [
                                dbc.CardHeader("资源锁明细"),
                                dbc.CardBody([html.Div(id="resource-lock-details")]),
                            ],
                            className="mb-4",
                        ),
                        dbc.Card(
                            [
                                dbc.CardHeader("锁定/释放历史"),
                                dbc.CardBody(
                                    [
                                        dcc.Graph(
                                            id="lock-history-graph",
                                            figure={},
                                            style={"height": "300px"},
                                        )
                                    ]
                                ),
                            ],
                            className="mb-4",
                        ),
                        dbc.Card(
                            [
                                dbc.CardHeader(
                                    "AutoGDB分析会话",
                                    style={"display": "block" if TRACK_AUTOGDB else "none"},
                                ),
                                dbc.CardBody(
                                    [
                                        html.Div(
                                            id="autogdb-sessions-details",
                                            style={"display": "block" if TRACK_AUTOGDB else "none"},
                                        )
                                    ]
                                ),
                            ],
                            className="mb-4",
                            style={"display": "block" if TRACK_AUTOGDB else "none"},
                        ),
                    ],
                    width=4,
                ),
            ]
        ),
        # AutoGDB引擎性能统计面板（仅在启用AutoGDB监控时显示）
        dbc.Row(
            [
                dbc.Col(
                    [
                        dbc.Card(
                            [
                                dbc.CardHeader("AutoGDB引擎性能统计"),
                                dbc.CardBody(
                                    [
                                        dcc.Graph(
                                            id="autogdb-performance-graph",
                                            figure={},
                                            style={"height": "400px"},
                                        )
                                    ]
                                ),
                            ],
                            className="mb-4",
                        )
                    ],
                    width=12,
                    style={"display": "block" if TRACK_AUTOGDB else "none"},
                )
            ]
        ),
    ],
    fluid=True,
)


# 定义回调函数
@app.callback(
    [
        Output("resource-data-store", "data"),
        Output("lock-history-store", "data"),
        Output("autogdb-sessions-store", "data"),
    ],
    [
        Input("interval-component", "n_intervals"),
        Input("refresh-button", "n_clicks"),
        Input("lock-resource-button", "n_clicks"),
        Input("release-resource-button", "n_clicks"),
        Input("simulate-analysis-button", "n_clicks"),
    ],
    prevent_initial_call=False,
)
def update_data(
    n_intervals: Any,
    refresh_clicks: Any,
    lock_clicks: Any,
    release_clicks: Any,
    analysis_clicks: Any,
) -> Any:
    """更新资源数据、锁历史和AutoGDB会话"""
    ctx = dash.callback_context

    # 如果是锁定或释放按钮触发的更新
    if (
        ctx.triggered
        and ctx.triggered[0]["prop_id"] == "lock-resource-button.n_clicks"
        and lock_clicks
    ):
        if MOCK_DATA_MODE:
            # 模拟锁定随机资源
            import random

            resource_index = random.randint(0, len(MOCK_RESOURCES) - 1)
            mode = "EXCLUSIVE" if random.random() > 0.5 else "SHARED"
            generate_mock_lock(resource_index, mode)

    if (
        ctx.triggered
        and ctx.triggered[0]["prop_id"] == "release-resource-button.n_clicks"
        and release_clicks
    ):
        if MOCK_DATA_MODE:
            # 模拟释放随机资源的锁
            import random

            # 找到有锁的资源
            resources_with_locks = [(i, r) for i, r in enumerate(MOCK_RESOURCES) if r["locks"]]
            if resources_with_locks:
                resource_index, resource = random.choice(resources_with_locks)
                release_mock_lock(resource_index)

    # 模拟AutoGDB分析
    if (
        ctx.triggered
        and ctx.triggered[0]["prop_id"] == "simulate-analysis-button.n_clicks"
        and analysis_clicks
    ):
        if MOCK_DATA_MODE and TRACK_AUTOGDB:
            import random
            import uuid

            # 创建一个随机引擎ID
            engine_id = f"mock_{uuid.uuid4().hex[:6]}"

            # 注册引擎
            register_autogdb_engine(
                engine_id=engine_id,
                file_path=f"/path/to/sample_{random.randint(1, 10)}.elf",
                file_type="elf",
            )

            # 模拟生成一些资源锁
            file_lock = generate_mock_lock(0, "SHARED", f"autogdb_{engine_id}")
            process_lock = generate_mock_lock(4, "EXCLUSIVE", f"autogdb_{engine_id}")
            memory_lock = generate_mock_lock(5, "EXCLUSIVE", f"autogdb_{engine_id}")

            # 模拟性能数据
            perf_data = {
                "environment_setup_time": random.uniform(0.3, 1.2),
                "server_start_time": random.uniform(1.5, 3.0),
                "connection_time": random.uniform(0.2, 0.8),
                "data_collection_time": random.uniform(3.0, 8.0),
                "data_analysis_time": random.uniform(1.0, 5.0),
            }

            # 更新引擎性能数据
            update_engine_perf_data(engine_id, perf_data)

            # 为了模拟完整生命周期，有一定概率注销引擎
            if random.random() < 0.3:
                # 释放资源锁
                release_mock_lock(0)
                release_mock_lock(4)
                release_mock_lock(5)

                # 注销引擎
                unregister_autogdb_engine(engine_id)

    # 获取资源数据
    if MOCK_DATA_MODE:
        # 使用模拟数据
        resource_data = MOCK_RESOURCES
        lock_history = MOCK_LOCK_HISTORY
    else:
        # 从AsyncResourceManager获取真实数据
        resource_data = get_resource_data()
        lock_history = get_lock_history()

    # 获取AutoGDB会话数据
    autogdb_sessions = get_autogdb_sessions()

    return resource_data, lock_history, autogdb_sessions


@app.callback(
    Output("resource-lock-graph", "figure"),
    [Input("resource-data-store", "data")],
    prevent_initial_call=False,
)
def update_resource_graph(resource_data: Any) -> Any:
    """更新资源锁图表"""
    if not resource_data:
        return {}

    # 创建一个有向图
    G = nx.DiGraph()

    # 添加资源节点
    for resource in resource_data:
        resource_id = resource["id"]
        resource_type = resource["type"]
        lock_count = len(resource["locks"])

        # 资源节点
        G.add_node(
            resource_id,
            node_type="resource",
            resource_type=resource_type,
            lock_count=lock_count,
            label=resource_id.split(":")[-1],
        )

        # 添加锁节点和边
        for lock in resource["locks"]:
            lock_id = lock["id"]
            owner = lock["owner"]
            mode = getattr(lock["mode"], "name", lock["mode"])

            # 添加所有者节点
            if owner not in G:
                G.add_node(owner, node_type="owner", label=owner)

            # 添加锁节点
            G.add_node(lock_id, node_type="lock", mode=mode, label=f"{mode}")

            # 添加边：所有者 -> 锁 -> 资源
            G.add_edge(owner, lock_id)
            G.add_edge(lock_id, resource_id)

    # 使用networkx布局
    pos = nx.spring_layout(G)

    # 创建节点跟踪信息
    node_x = []
    node_y = []
    node_text = []
    node_color = []
    node_size = []

    # 为不同类型的节点设置不同颜色
    color_map = {
        "resource": "rgba(31, 119, 180, 0.8)",  # 蓝色
        "lock": "rgba(255, 127, 14, 0.8)",  # 橙色
        "owner": "rgba(44, 160, 44, 0.8)",  # 绿色
    }

    # 为不同类型的锁模式设置不同颜色
    lock_color_map = {
        "SHARED": "rgba(255, 187, 120, 0.8)",  # 浅橙色
        "EXCLUSIVE": "rgba(255, 127, 14, 0.8)",  # 深橙色
    }

    # 设置节点大小
    size_map = {"resource": 25, "lock": 20, "owner": 30}

    for node in G.nodes():
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)

        # 获取节点属性
        attrs = G.nodes[node]
        node_type = attrs.get("node_type", "unknown")

        # 设置节点文本
        if node_type == "resource":
            text = f"资源: {attrs.get('label', node)}<br>类型: {attrs.get('resource_type', 'unknown')}<br>锁数量: {attrs.get('lock_count', 0)}"
        elif node_type == "lock":
            text = f"锁: {attrs.get('label', node)}<br>模式: {attrs.get('mode', 'unknown')}"
        elif node_type == "owner":
            text = f"所有者: {attrs.get('label', node)}"
        else:
            text = f"节点: {node}"

        node_text.append(text)

        # 设置节点颜色
        if node_type == "lock":
            mode = attrs.get("mode", "SHARED")
            color = lock_color_map.get(mode, color_map.get(node_type, "rgba(128, 128, 128, 0.8)"))
        else:
            color = color_map.get(node_type, "rgba(128, 128, 128, 0.8)")

        node_color.append(color)

        # 设置节点大小
        size = size_map.get(node_type, 15)
        node_size.append(size)

    # 创建节点跟踪
    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers",
        hoverinfo="text",
        marker=dict(
            color=node_color, size=node_size, line=dict(width=2, color="rgba(40, 40, 40, 0.5)")
        ),
        text=node_text,
    )

    # 创建边跟踪信息
    edge_x = []
    edge_y = []

    for edge in G.edges():
        x0, y0 = pos[edge[0]]
        x1, y1 = pos[edge[1]]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    # 创建边跟踪
    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=1, color="rgba(150, 150, 150, 0.5)"),
        hoverinfo="none",
        mode="lines",
    )

    # 创建图表
    fig = go.Figure(
        data=[edge_trace, node_trace],
        layout=go.Layout(
            showlegend=False,
            hovermode="closest",
            margin=dict(b=0, l=0, r=0, t=0),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            plot_bgcolor="rgba(248, 249, 250, 1)",
            paper_bgcolor="rgba(248, 249, 250, 1)",
            annotations=[
                dict(
                    text="<b>资源锁关系图</b><br><span style='font-size:10px'>绿色=所有者, 橙色=锁, 蓝色=资源</span>",
                    showarrow=False,
                    xref="paper",
                    yref="paper",
                    x=0.01,
                    y=0.99,
                )
            ],
        ),
    )

    return fig


@app.callback(
    Output("resource-lock-details", "children"),
    [Input("resource-data-store", "data")],
    prevent_initial_call=False,
)
def update_resource_details(resource_data: Any) -> Any:
    """更新资源锁详情"""
    if not resource_data:
        return html.P("无可用数据")

    details = []

    # 统计各类型资源的锁数量
    resource_counts = {}
    for resource in resource_data:
        resource_type = resource["type"]
        if resource_type not in resource_counts:
            resource_counts[resource_type] = {"total": 0, "locked": 0, "shared": 0, "exclusive": 0}

        resource_counts[resource_type]["total"] += 1

        # 计算锁
        lock_count = len(resource["locks"])
        if lock_count > 0:
            resource_counts[resource_type]["locked"] += 1

            # 计算共享和排他锁
            for lock in resource["locks"]:
                mode = getattr(lock["mode"], "name", lock["mode"])
                if mode == "SHARED":
                    resource_counts[resource_type]["shared"] += 1
                elif mode == "EXCLUSIVE":
                    resource_counts[resource_type]["exclusive"] += 1

    # 创建类型统计卡片
    details.append(html.H5("资源类型统计"))

    for resource_type, counts in resource_counts.items():
        details.append(
            dbc.Card(
                dbc.CardBody(
                    [
                        html.H6(f"{resource_type} 资源", className="card-title"),
                        html.P(
                            [
                                f"总数: {counts['total']}",
                                html.Br(),
                                f"已锁定: {counts['locked']}",
                                html.Br(),
                                f"共享锁: {counts['shared']}",
                                html.Br(),
                                f"排他锁: {counts['exclusive']}",
                            ],
                            className="card-text",
                        ),
                    ]
                ),
                className="mb-2",
            )
        )

    # 创建活动锁列表
    active_locks = []
    for resource in resource_data:
        for lock in resource["locks"]:
            lock_id = lock["id"]
            resource_id = resource["id"]
            owner = lock["owner"]
            mode = getattr(lock["mode"], "name", lock["mode"])
            acquired_at = lock.get("acquired_at", 0)

            # 计算持有时间
            if acquired_at:
                hold_time = time.time() - acquired_at
                hold_time_str = f"{hold_time:.1f}秒"
            else:
                hold_time_str = "未知"

            active_locks.append(
                {
                    "lock_id": lock_id,
                    "resource_id": resource_id,
                    "owner": owner,
                    "mode": mode,
                    "hold_time": hold_time_str,
                }
            )

    if active_locks:
        details.append(html.H5("活动锁列表", className="mt-4"))

        for lock in active_locks:
            details.append(
                dbc.Card(
                    dbc.CardBody(
                        [
                            html.H6(f"锁 {lock['lock_id'][:8]}...", className="card-title"),
                            html.P(
                                [
                                    f"资源: {lock['resource_id']}",
                                    html.Br(),
                                    f"所有者: {lock['owner']}",
                                    html.Br(),
                                    f"模式: {lock['mode']}",
                                    html.Br(),
                                    f"持有时间: {lock['hold_time']}",
                                ],
                                className="card-text",
                            ),
                        ]
                    ),
                    className="mb-2",
                )
            )
    else:
        details.append(html.P("当前没有活动的锁", className="mt-4"))

    return details


@app.callback(
    Output("lock-history-graph", "figure"),
    [Input("lock-history-store", "data")],
    prevent_initial_call=False,
)
def update_history_graph(history_data: Any) -> Any:
    """更新锁历史图表"""
    if not history_data:
        return {}

    # 将历史数据转换为DataFrame
    df = pd.DataFrame(history_data)

    if df.empty:
        return {}

    # 确保时间戳列是数值
    df["timestamp"] = pd.to_numeric(df["timestamp"])

    # 转换时间戳为人类可读格式
    df["time"] = pd.to_datetime(df["timestamp"], unit="s")

    # 只显示最近50个事件
    if len(df) > 50:
        df = df.tail(50)

    # 创建颜色映射
    color_map = {
        "ACQUIRED": "rgba(44, 160, 44, 0.8)",  # 绿色
        "RELEASED": "rgba(214, 39, 40, 0.8)",  # 红色
    }

    # 根据动作设置颜色
    df["color"] = df["action"].map(color_map)

    # 创建事件标签
    df["label"] = df.apply(
        lambda row: (
            f"{row['action']} {row['mode']} 锁<br>资源: {row['resource_id']}<br>所有者: {row['owner']}"
        ),
        axis=1,
    )

    # 创建图表
    fig = px.scatter(
        df,
        x="time",
        y="owner",
        color="action",
        hover_data=["resource_id", "mode"],
        color_discrete_map={"ACQUIRED": "green", "RELEASED": "red"},
        title="锁定/释放事件历史",
    )

    # 更新布局
    fig.update_layout(
        xaxis_title="时间",
        yaxis_title="所有者",
        plot_bgcolor="rgba(248, 249, 250, 1)",
        paper_bgcolor="rgba(248, 249, 250, 1)",
    )

    return fig


@app.callback(
    Output("autogdb-sessions-details", "children"),
    [Input("autogdb-sessions-store", "data")],
    prevent_initial_call=False,
)
def update_autogdb_sessions_details(sessions_data: Any) -> Any:
    """更新AutoGDB会话详情"""
    if not TRACK_AUTOGDB or not sessions_data:
        return html.P("无可用的AutoGDB会话数据")

    details = []

    # 活动会话
    active_sessions = [s for s in sessions_data if s.get("status") == "active"]
    if active_sessions:
        details.append(html.H5("活动分析会话", className="mt-2"))

        for session in active_sessions:
            # 计算运行时间
            start_time = session.get("start_time", 0)
            duration = time.time() - start_time
            duration_str = f"{duration:.1f}秒"

            # 格式化资源锁
            resource_locks = session.get("resource_locks", [])

            details.append(
                dbc.Card(
                    dbc.CardBody(
                        [
                            html.H6(
                                f"引擎: {session.get('engine_id', 'unknown')}",
                                className="card-title",
                            ),
                            html.P(
                                [
                                    f"文件: {session.get('file_path', 'unknown')}",
                                    html.Br(),
                                    f"类型: {session.get('file_type', 'unknown')}",
                                    html.Br(),
                                    f"运行时间: {duration_str}",
                                    html.Br(),
                                    f"锁数量: {len(resource_locks)}",
                                ],
                                className="card-text",
                            ),
                        ]
                    ),
                    className="mb-2",
                )
            )

    # 历史会话
    completed_sessions = [s for s in sessions_data if s.get("status") != "active"]
    if completed_sessions:
        details.append(html.H5("历史分析会话", className="mt-3"))

        for session in completed_sessions:
            # 格式化持续时间
            duration = session.get("duration", 0)
            duration_str = f"{duration:.1f}秒" if duration else "未知"

            details.append(
                dbc.Card(
                    dbc.CardBody(
                        [
                            html.H6(
                                f"分析: {session.get('analysis_id', 'unknown')[:8]}...",
                                className="card-title",
                            ),
                            html.P(
                                [
                                    f"引擎: {session.get('engine_id', 'unknown')}",
                                    html.Br(),
                                    f"状态: {session.get('status', 'unknown')}",
                                    html.Br(),
                                    f"持续时间: {duration_str}",
                                ],
                                className="card-text",
                            ),
                        ]
                    ),
                    className="mb-2",
                )
            )

    if not details:
        details.append(html.P("当前没有活动的AutoGDB会话"))

    return details


@app.callback(
    Output("autogdb-performance-graph", "figure"),
    [Input("autogdb-sessions-store", "data")],
    prevent_initial_call=False,
)
def update_autogdb_performance_graph(sessions_data: Any) -> Any:
    """更新AutoGDB性能图表"""
    if not TRACK_AUTOGDB or not sessions_data:
        return {}

    # 提取性能数据
    engines = []
    env_setup_times = []
    server_start_times = []
    connection_times = []
    data_collection_times = []
    data_analysis_times = []

    for session in sessions_data:
        if "perf_data" in session:
            perf_data = session["perf_data"]
            engine_id = session.get("engine_id", "unknown")

            engines.append(engine_id)
            env_setup_times.append(perf_data.get("environment_setup_time", 0) * 1000)  # 转为毫秒
            server_start_times.append(perf_data.get("server_start_time", 0) * 1000)
            connection_times.append(perf_data.get("connection_time", 0) * 1000)
            data_collection_times.append(perf_data.get("data_collection_time", 0) * 1000)
            data_analysis_times.append(perf_data.get("data_analysis_time", 0) * 1000)

    if not engines:
        return {}

    # 创建堆叠柱状图
    fig = go.Figure()

    fig.add_trace(
        go.Bar(x=engines, y=env_setup_times, name="环境准备时间", marker_color="rgb(55, 83, 109)")
    )

    fig.add_trace(
        go.Bar(
            x=engines, y=server_start_times, name="服务器启动时间", marker_color="rgb(26, 118, 255)"
        )
    )

    fig.add_trace(
        go.Bar(x=engines, y=connection_times, name="连接时间", marker_color="rgb(56, 166, 165)")
    )

    fig.add_trace(
        go.Bar(
            x=engines, y=data_collection_times, name="数据收集时间", marker_color="rgb(15, 133, 84)"
        )
    )

    fig.add_trace(
        go.Bar(
            x=engines, y=data_analysis_times, name="数据分析时间", marker_color="rgb(204, 102, 119)"
        )
    )

    fig.update_layout(
        title="AutoGDB引擎性能分析",
        xaxis_title="引擎ID",
        yaxis_title="时间 (毫秒)",
        barmode="stack",
        plot_bgcolor="rgba(248, 249, 250, 1)",
        paper_bgcolor="rgba(248, 249, 250, 1)",
    )

    return fig


@app.callback(
    Output("status-message", "children"),
    [
        Input("resource-data-store", "data"),
        Input("lock-resource-button", "n_clicks"),
        Input("release-resource-button", "n_clicks"),
        Input("simulate-analysis-button", "n_clicks"),
    ],
    prevent_initial_call=True,
)
def update_status_message(
    data: Any, lock_clicks: Any, release_clicks: Any, analysis_clicks: Any
) -> str:
    """更新状态消息"""
    ctx = dash.callback_context

    if not ctx.triggered:
        return ""

    trigger_id = ctx.triggered[0]["prop_id"].split(".")[0]

    if trigger_id == "resource-data-store":
        timestamp = datetime.now().strftime("%H:%M:%S")
        return f"数据更新于 {timestamp}"
    if trigger_id == "lock-resource-button":
        return "已模拟锁定资源"
    if trigger_id == "release-resource-button":
        return "已模拟释放资源"
    if trigger_id == "simulate-analysis-button":
        return "已模拟启动新的AutoGDB分析会话"

    return ""


# 从AsyncResourceManager获取真实资源数据的函数
def get_resource_data() -> Any:
    """获取当前资源和锁的状态"""
    if not HAS_ASYNC_RESOURCE_MANAGER:
        return []

    try:
        # 获取所有活动锁
        active_locks = async_resource_manager.get_active_locks()

        # 按资源ID分组
        resources = {}

        for lock_id, lock in active_locks.items():
            resource_id = lock.resource_id

            if resource_id not in resources:
                resources[resource_id] = {
                    "id": resource_id,
                    "type": lock.resource_type.name,
                    "locks": [],
                }

            # 添加锁信息
            resources[resource_id]["locks"].append(lock)

            # 跟踪AutoGDB相关的锁
            if TRACK_AUTOGDB and isinstance(lock.owner, str) and lock.owner.startswith("autogdb_"):
                engine_id = (
                    lock.owner.split("_")[1] if len(lock.owner.split("_")) > 1 else "unknown"
                )
                if engine_id not in ENGINE_RESOURCE_LOCKS:
                    ENGINE_RESOURCE_LOCKS[engine_id] = set()
                ENGINE_RESOURCE_LOCKS[engine_id].add(lock_id)

        # 转换为列表
        return list(resources.values())
    except Exception as e:
        print(f"获取资源数据时出错: {e}")
        return []


# 获取锁历史的函数
def get_lock_history() -> Any:
    """获取锁定和释放的历史记录"""
    if not HAS_ASYNC_RESOURCE_MANAGER:
        return []

    try:
        # 获取锁历史记录
        history = async_resource_manager.get_lock_history()

        # 格式化历史记录
        formatted_history = []

        for event in history:
            event_data = {
                "id": event.get("lock_id", "unknown"),
                "resource_id": event.get("resource_id", "unknown"),
                "resource_type": event.get("resource_type", "unknown"),
                "mode": event.get("mode", "unknown"),
                "action": event.get("action", "unknown"),
                "timestamp": event.get("timestamp", 0),
                "owner": event.get("owner", "unknown"),
            }

            formatted_history.append(event_data)

            # 跟踪AutoGDB分析会话
            if (
                TRACK_AUTOGDB
                and event_data["action"] == "ACQUIRED"
                and isinstance(event_data["owner"], str)
                and event_data["owner"].startswith("autogdb_")
            ):
                engine_id = (
                    event_data["owner"].split("_")[1]
                    if len(event_data["owner"].split("_")) > 1
                    else "unknown"
                )
                if event_data["resource_id"].startswith("analysis:"):
                    # 这是一个分析会话锁
                    analysis_id = (
                        event_data["resource_id"].split(":")[1]
                        if len(event_data["resource_id"].split(":")) > 1
                        else "unknown"
                    )
                    ANALYSIS_HISTORY.append(
                        {
                            "analysis_id": analysis_id,
                            "engine_id": engine_id,
                            "lock_id": event_data["id"],
                            "start_time": event_data["timestamp"],
                            "status": "active",
                        }
                    )

            # 分析会话状态更新
            if (
                TRACK_AUTOGDB
                and event_data["action"] == "RELEASED"
                and event_data["resource_id"].startswith("analysis:")
            ):
                # 查找对应的分析会话
                for analysis in ANALYSIS_HISTORY:
                    if analysis["lock_id"] == event_data["id"]:
                        analysis["status"] = "completed"
                        analysis["end_time"] = event_data["timestamp"]
                        analysis["duration"] = event_data["timestamp"] - analysis.get(
                            "start_time", event_data["timestamp"]
                        )

        return formatted_history
    except Exception as e:
        print(f"获取锁历史时出错: {e}")
        return []


# 获取AutoGDB引擎会话信息
def get_autogdb_sessions() -> Any:
    """获取AutoGDB引擎会话信息"""
    if not TRACK_AUTOGDB or not HAS_AUTOGDB_ENGINE:
        return MOCK_AUTOGDB_SESSIONS if MOCK_DATA_MODE else []

    try:
        # 收集活动引擎信息
        sessions = []
        for engine_id, engine_info in ACTIVE_ENGINES.items():
            session = {
                "engine_id": engine_id,
                "status": "active",
                "start_time": engine_info.get("start_time", time.time()),
                "resource_locks": list(ENGINE_RESOURCE_LOCKS.get(engine_id, set())),
                "perf_data": engine_info.get("perf_data", {}),
            }

            if "file_path" in engine_info:
                session["file_path"] = engine_info["file_path"]

            if "file_type" in engine_info:
                session["file_type"] = engine_info["file_type"]

            sessions.append(session)

        # 添加历史分析会话
        for analysis in ANALYSIS_HISTORY:
            if analysis["engine_id"] not in [s["engine_id"] for s in sessions]:
                session = {
                    "engine_id": analysis["engine_id"],
                    "analysis_id": analysis["analysis_id"],
                    "status": analysis["status"],
                    "start_time": analysis.get("start_time", 0),
                }

                if "end_time" in analysis:
                    session["end_time"] = analysis["end_time"]

                if "duration" in analysis:
                    session["duration"] = analysis["duration"]

                sessions.append(session)

        return sessions
    except Exception as e:
        print(f"获取AutoGDB会话信息时出错: {e}")
        return []


# 更新AutoGDB引擎状态
def register_autogdb_engine(
    engine_id: Any, file_path: Optional[Any] = None, file_type: Optional[Any] = None
) -> None:
    """注册AutoGDB引擎实例

    Args:
        engine_id: 引擎ID
        file_path: 分析文件路径
        file_type: 文件类型
    """
    if not TRACK_AUTOGDB:
        return

    ACTIVE_ENGINES[engine_id] = {"start_time": time.time(), "perf_data": {}}

    if file_path:
        ACTIVE_ENGINES[engine_id]["file_path"] = file_path

    if file_type:
        ACTIVE_ENGINES[engine_id]["file_type"] = file_type

    # 初始化锁集合
    if engine_id not in ENGINE_RESOURCE_LOCKS:
        ENGINE_RESOURCE_LOCKS[engine_id] = set()

    print(f"注册AutoGDB引擎: {engine_id}")


# 更新引擎性能数据
def update_engine_perf_data(engine_id: Any, perf_data: Any) -> None:
    """更新引擎性能数据

    Args:
        engine_id: 引擎ID
        perf_data: 性能数据字典
    """
    if not TRACK_AUTOGDB or engine_id not in ACTIVE_ENGINES:
        return

    ACTIVE_ENGINES[engine_id]["perf_data"].update(perf_data)


# 注销引擎
def unregister_autogdb_engine(engine_id: Any) -> None:
    """注销AutoGDB引擎实例

    Args:
        engine_id: 引擎ID
    """
    if not TRACK_AUTOGDB:
        return

    if engine_id in ACTIVE_ENGINES:
        del ACTIVE_ENGINES[engine_id]

    if engine_id in ENGINE_RESOURCE_LOCKS:
        del ENGINE_RESOURCE_LOCKS[engine_id]

    print(f"注销AutoGDB引擎: {engine_id}")


# 创建requirements.txt文件
def create_requirements_file() -> None:
    """创建本工具的requirements.txt文件"""
    requirements = [
        "dash>=2.0.0",
        "dash-bootstrap-components>=1.0.0",
        "plotly>=5.0.0",
        "pandas>=1.3.0",
        "networkx>=2.6.0",
    ]

    # 写入到文件
    req_path = os.path.join(os.path.dirname(__file__), "requirements_visualizer.txt")
    with open(req_path, "w", encoding="utf-8") as f:
        for req in requirements:
            f.write(f"{req}\n")

    print(f"已创建依赖文件: {req_path}")


def main() -> None:
    """主函数"""
    global TRACK_AUTOGDB, MAX_HISTORY_LIMIT

    parser = argparse.ArgumentParser(description="AsyncResourceManager 资源锁可视化工具")
    parser.add_argument("--port", type=int, default=8050, help="服务器监听端口")
    parser.add_argument("--host", type=str, default="localhost", help="服务器监听地址")
    parser.add_argument("--track-autogdb", action="store_true", help="启用AutoGDB引擎资源监控")
    parser.add_argument("--history-limit", type=int, default=1000, help="历史记录保存条数")
    parser.add_argument(
        "--create-requirements", action="store_true", help="创建requirements.txt文件并退出"
    )

    args = parser.parse_args()

    if args.create_requirements:
        create_requirements_file()
        return

    # 更新全局配置
    TRACK_AUTOGDB = args.track_autogdb
    MAX_HISTORY_LIMIT = args.history_limit

    # 更新历史记录队列的最大长度
    global ANALYSIS_HISTORY
    ANALYSIS_HISTORY = deque(maxlen=MAX_HISTORY_LIMIT)

    print("AsyncResourceManager 资源锁可视化工具")
    print("====================================")
    print(f"AsyncResourceManager 可用: {HAS_ASYNC_RESOURCE_MANAGER}")
    print(f"AutoGDB 引擎监控: {'启用' if TRACK_AUTOGDB else '禁用'}")
    print(f"AutoGDB 引擎可用: {HAS_AUTOGDB_ENGINE}")
    print(f"数据模式: {'模拟数据' if MOCK_DATA_MODE else '真实数据'}")
    print(f"历史记录限制: {MAX_HISTORY_LIMIT}条")
    print(f"启动服务器: http://{args.host}:{args.port}")
    print("按 Ctrl+C 停止服务器")

    # 在新线程中打开浏览器
    def open_browser() -> None:
        webbrowser.open_new(f"http://{args.host}:{args.port}")

    threading.Timer(1.5, open_browser).start()

    # 启动Dash应用
    app.run_server(debug=False, host=args.host, port=args.port)


# AutoGDB引擎集成API
def integrate_with_autogdb_engine(engine: Any) -> Any:
    """
    将AutoGDB引擎与资源锁可视化工具集成

    此函数可以在AutoGDB引擎初始化时调用，以自动将引擎信息注册到可视化工具中。
    例如，在AutoGDBEngine的__init__方法中调用此函数将实现自动注册。

    Args:
        engine: AutoGDBEngine实例，必须有engine_id属性

    Returns:
        集成处理函数，可用于引擎的生命周期事件
    """
    try:
        # 获取引擎ID
        engine_id = getattr(engine, "engine_id", None)
        if not engine_id:
            print("警告: 引擎没有engine_id属性，无法完成集成")
            return lambda *args, **kwargs: None

        # 注册引擎
        register_autogdb_engine(engine_id)

        # 定义生命周期回调函数
        def handle_engine_event(event: Any, **kwargs: Any) -> None:
            """处理引擎生命周期事件"""
            if event == "start_analysis":
                # 分析开始
                file_path = kwargs.get("file_path")
                file_type = kwargs.get("file_type")
                if file_path and file_type:
                    register_autogdb_engine(engine_id, file_path, file_type)
            elif event == "update_performance":
                # 更新性能数据
                perf_data = kwargs.get("perf_data", {})
                if perf_data:
                    update_engine_perf_data(engine_id, perf_data)
            elif event == "complete_analysis":
                # 分析完成，但不注销引擎
                pass
            elif event == "shutdown":
                # 引擎关闭，注销引擎
                unregister_autogdb_engine(engine_id)

        return handle_engine_event
    except Exception as e:
        print(f"与可视化工具集成时出错: {e}")
        return lambda *args, **kwargs: None


if __name__ == "__main__":
    main()
