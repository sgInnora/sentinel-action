"""
WebSocket监控API端点
提供WebSocket连接状态监控和管理功能

【c668 新增】WebSocket 用户端点（/api/websocket/ws）——通知系统实时推送（P0）。
用户端点（API key 认证——非 ADMIN 权限）——建立 WebSocket 连接 → 注册到
ConnectionManager → 消息循环（接收心跳/订阅指令）→ 断开清理。
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

from ..dependencies.rbac import require_permission
from ..handlers.models import Permission
from ..services.saas_auth import verify_api_key
from ..services.websocket import manager


# 创建路由器 — 所有 REST 端点需要 ADMIN_SYSTEM 权限 (DB-backed RBAC)
# 注意: WebSocket 端点（/ws）不在此依赖列表内——WebSocket 端点使用独立的
# API key 认证（query 参数 token）——因为 WebSocket 握手不支持自定义 Header
router = APIRouter(
    prefix="/api/websocket",
    tags=["websocket"],
    responses={404: {"description": "Not found"}},
)


# 【c668 新增】WebSocket 用户端点——通知系统实时推送（P0）
@router.websocket("/ws")
async def websocket_user_endpoint(
    websocket: WebSocket,
    token: Optional[str] = None,
):
    """WebSocket 用户端点——通知系统实时推送。

    认证: API key（query 参数 token）——WebSocket 握手不支持自定义 Header。
    流程: 认证 → 建立连接 → 注册到 ConnectionManager → 消息循环 → 断开清理。
    """
    # === 认证（API key——query 参数 token）===
    if not token or not token.startswith("sk_live_"):
        await websocket.close(code=4401, reason="Missing or invalid API key")
        return

    from src.api.services.db_models import SaasApiKey
    from src.api.services.saas_auth import hash_key
    from src.api.services.saas_db import SessionLocal

    kh = hash_key(token)
    db = SessionLocal()
    try:
        row = db.query(SaasApiKey).filter(SaasApiKey.key_hash == kh).first()
        if not row:
            await websocket.close(code=4401, reason="Invalid API key")
            return
        if not row.is_active:
            await websocket.close(code=4403, reason="API key revoked")
            return
        tenant_id = str(row.tenant_id)
        # 【c697 修复】字段名修正: created_by → user_id
        # 【根因】SaasApiKey 模型的实际字段名是 user_id（不是 created_by）
        # ——c668 落地时引用了错误字段名——导致所有有效 API key 的
        # WebSocket 连接都因 AttributeError 而失败——WebSocket 用户端点
        # 从未实际工作过——本 bug 由 c697 E2E 测试覆盖度补齐发现
        user_id = str(row.user_id) if row.user_id else "anonymous"
    finally:
        db.close()

    # === 建立连接 + 注册 ===
    await manager.connect(websocket, user_id)
    # 记录 tenant_id 到连接元数据（用于 broadcast_to_tenant 过滤）
    async with manager.lock:
        if not hasattr(manager, "connection_to_tenant"):
            manager.connection_to_tenant = {}
        manager.connection_to_tenant[websocket] = tenant_id

    # 发送欢迎消息（确认连接成功）
    await manager.send_personal_message(
        {
            "type": "connection_established",
            "user_id": user_id,
            "tenant_id": tenant_id,
            "message": "WebSocket 连接已建立——通知实时推送已启用",
        },
        user_id,
    )

    # === 消息循环 ===
    try:
        while True:
            data = await websocket.receive_json()
            msg_type = data.get("type", "")
            if msg_type == "ping":
                await manager.send_personal_message(
                    {
                        "type": "pong",
                        "timestamp": data.get("timestamp"),
                    },
                    user_id,
                )
            elif msg_type == "subscribe_analysis":
                analysis_id = data.get("analysis_id")
                if analysis_id is not None:
                    await manager.subscribe_to_analysis(websocket, analysis_id)
            elif msg_type == "unsubscribe_analysis":
                analysis_id = data.get("analysis_id")
                if analysis_id is not None:
                    await manager.unsubscribe_from_analysis(websocket, analysis_id)
    except WebSocketDisconnect:
        pass
    finally:
        # === 断开清理 ===
        await manager.disconnect(websocket, user_id)
        async with manager.lock:
            if hasattr(manager, "connection_to_tenant"):
                manager.connection_to_tenant.pop(websocket, None)


@router.get("/status", dependencies=[Depends(require_permission(Permission.ADMIN_SYSTEM))])
async def get_websocket_status() -> Any:
    """获取WebSocket连接状态（需要 ADMIN_SYSTEM 权限）"""
    return manager.get_connection_status()


@router.get("/inactive-users", dependencies=[Depends(require_permission(Permission.ADMIN_SYSTEM))])
async def get_inactive_users(timeout: int = 120) -> Any:
    """获取不活跃的用户列表（需要 ADMIN_SYSTEM 权限）

    Args:
        timeout: 不活跃的时间阈值(秒)
    """
    return {"inactive_users": manager.get_inactive_users(timeout)}


@router.get(
    "/monitor",
    response_class=HTMLResponse,
    dependencies=[Depends(require_permission(Permission.ADMIN_SYSTEM))],
)
async def websocket_monitor_page(request: Request) -> Any:
    """WebSocket监控页面（需要 ADMIN_SYSTEM 权限）"""

    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>WebSocket连接监控</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            body {
                font-family: Arial, sans-serif;
                margin: 0;
                padding: 20px;
                background-color: #f5f5f5;
            }
            .container {
                max-width: 1200px;
                margin: 0 auto;
                background-color: white;
                padding: 20px;
                border-radius: 5px;
                box-shadow: 0 2px 5px rgba(0,0,0,0.1);
            }
            h1 {
                color: #333;
                margin-top: 0;
            }
            .card {
                background-color: white;
                border-radius: 5px;
                padding: 15px;
                margin-bottom: 20px;
                box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            }
            .stats {
                display: flex;
                flex-wrap: wrap;
                margin: 0 -10px;
            }
            .stat-card {
                flex: 1;
                min-width: 200px;
                margin: 10px;
                padding: 15px;
                background-color: #f9f9f9;
                border-radius: 5px;
                box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            }
            .stat-value {
                font-size: 24px;
                font-weight: bold;
                margin: 10px 0;
                color: #2c3e50;
            }
            .stat-label {
                color: #7f8c8d;
                font-size: 14px;
                text-transform: uppercase;
            }
            table {
                width: 100%;
                border-collapse: collapse;
            }
            th, td {
                padding: 12px 15px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }
            th {
                background-color: #f2f2f2;
                font-weight: bold;
            }
            tr:hover {
                background-color: #f5f5f5;
            }
            .chart-container {
                height: 300px;
                margin: 20px 0;
            }
            .loading {
                text-align: center;
                padding: 50px;
                color: #7f8c8d;
            }
            .button {
                background-color: #3498db;
                color: white;
                border: none;
                padding: 8px 12px;
                border-radius: 4px;
                cursor: pointer;
                font-size: 14px;
            }
            .button:hover {
                background-color: #2980b9;
            }
            #refresh-rate {
                margin-left: 10px;
                padding: 6px;
                border-radius: 4px;
                border: 1px solid #ddd;
            }
        </style>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    </head>
    <body>
        <div class="container">
            <h1>WebSocket连接监控</h1>

            <div class="card">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                    <div>
                        <button class="button" id="refresh-button">刷新数据</button>
                        <select id="refresh-rate">
                            <option value="0">手动刷新</option>
                            <option value="5" selected>5秒</option>
                            <option value="10">10秒</option>
                            <option value="30">30秒</option>
                            <option value="60">1分钟</option>
                        </select>
                    </div>
                    <div id="last-update"></div>
                </div>

                <div class="stats">
                    <div class="stat-card">
                        <div class="stat-label">活跃连接</div>
                        <div class="stat-value" id="active-connections">-</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">总连接</div>
                        <div class="stat-value" id="total-connections">-</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">断开连接</div>
                        <div class="stat-value" id="dropped-connections">-</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">重连次数</div>
                        <div class="stat-value" id="reconnections">-</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">平均延迟</div>
                        <div class="stat-value" id="avg-latency">-</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">消息总数</div>
                        <div class="stat-value" id="total-messages">-</div>
                    </div>
                </div>
            </div>

            <div class="card">
                <h2>延迟监控</h2>
                <div class="chart-container">
                    <canvas id="latency-chart"></canvas>
                </div>
            </div>

            <div class="card">
                <h2>连接数监控</h2>
                <div class="chart-container">
                    <canvas id="connections-chart"></canvas>
                </div>
            </div>

            <div class="card">
                <h2>用户连接</h2>
                <div id="user-connections">
                    <div class="loading">加载中...</div>
                </div>
            </div>

            <div class="card">
                <h2>不活跃的用户</h2>
                <div id="inactive-users">
                    <div class="loading">加载中...</div>
                </div>
            </div>
        </div>

        <script>
            // 图表对象
            let latencyChart = null;
            let connectionsChart = null;

            // 历史数据
            const historyData = {
                timestamps: [],
                activeConnections: [],
                avgLatency: []
            };

            // 刷新间隔
            let refreshInterval = null;

            // 初始化
            document.addEventListener('DOMContentLoaded', function() {
                // 初始化图表
                initCharts();

                // 加载数据
                loadData();

                // 设置刷新按钮
                document.getElementById('refresh-button').addEventListener('click', loadData);

                // 设置刷新间隔
                document.getElementById('refresh-rate').addEventListener('change', function() {
                    const rate = parseInt(this.value);
                    if (refreshInterval) {
                        clearInterval(refreshInterval);
                        refreshInterval = null;
                    }

                    if (rate > 0) {
                        refreshInterval = setInterval(loadData, rate * 1000);
                    }
                });

                // 初始设置刷新间隔
                const initialRate = parseInt(document.getElementById('refresh-rate').value);
                if (initialRate > 0) {
                    refreshInterval = setInterval(loadData, initialRate * 1000);
                }
            });

            // 初始化图表
            function initCharts() {
                // 延迟图表
                latencyChart = new Chart(
                    document.getElementById('latency-chart'),
                    {
                        type: 'line',
                        data: {
                            labels: [],
                            datasets: [{
                                label: '平均延迟 (ms)',
                                data: [],
                                borderColor: 'rgb(75, 192, 192)',
                                tension: 0.1,
                                fill: false
                            }]
                        },
                        options: {
                            responsive: true,
                            maintainAspectRatio: false,
                            scales: {
                                y: {
                                    beginAtZero: true,
                                    title: {
                                        display: true,
                                        text: '毫秒 (ms)'
                                    }
                                },
                                x: {
                                    title: {
                                        display: true,
                                        text: '时间'
                                    }
                                }
                            }
                        }
                    }
                );

                // 连接图表
                connectionsChart = new Chart(
                    document.getElementById('connections-chart'),
                    {
                        type: 'line',
                        data: {
                            labels: [],
                            datasets: [{
                                label: '活跃连接数',
                                data: [],
                                borderColor: 'rgb(54, 162, 235)',
                                tension: 0.1,
                                fill: false
                            }]
                        },
                        options: {
                            responsive: true,
                            maintainAspectRatio: false,
                            scales: {
                                y: {
                                    beginAtZero: true,
                                    title: {
                                        display: true,
                                        text: '连接数'
                                    }
                                },
                                x: {
                                    title: {
                                        display: true,
                                        text: '时间'
                                    }
                                }
                            }
                        }
                    }
                );
            }

            // 加载数据
            async function loadData() {
                try {
                    // 获取连接状态
                    const statusResponse = await fetch('/api/websocket/status');
                    const statusData = await statusResponse.json();

                    // 获取不活跃用户
                    const inactiveResponse = await fetch('/api/websocket/inactive-users?timeout=120');
                    const inactiveData = await inactiveResponse.json();

                    // 更新时间戳
                    document.getElementById('last-update').textContent = `上次更新: ${new Date().toLocaleTimeString()}`;

                    // 更新统计信息
                    updateStats(statusData);

                    // 更新用户连接表
                    updateUserConnections(statusData);

                    // 更新不活跃用户
                    updateInactiveUsers(inactiveData);

                    // 更新图表
                    updateCharts(statusData);
                } catch (error) {
                    console.error('获取数据错误:', error);
                }
            }

            // 更新统计信息
            function updateStats(data) {
                document.getElementById('active-connections').textContent = data.active_connections;
                document.getElementById('total-connections').textContent = data.global_stats.total_connections;
                document.getElementById('dropped-connections').textContent = data.global_stats.dropped_connections;
                document.getElementById('reconnections').textContent = data.global_stats.reconnections;
                document.getElementById('avg-latency').textContent = `${data.global_stats.avg_latency_ms.toFixed(2)} ms`;
                document.getElementById('total-messages').textContent = data.global_stats.total_messages;
            }

            // 更新用户连接表
            function updateUserConnections(data) {
                const userConnectionsContainer = document.getElementById('user-connections');

                // 构建用户连接表
                const userConnections = data.user_connections;

                if (Object.keys(userConnections).length === 0) {
                    userConnectionsContainer.innerHTML = '<p>当前没有活跃连接</p>';
                    return;
                }

                let tableHtml = `
                    <table>
                        <thead>
                            <tr>
                                <th>用户ID</th>
                                <th>连接数</th>
                            </tr>
                        </thead>
                        <tbody>
                `;

                for (const [userId, count] of Object.entries(userConnections)) {
                    tableHtml += `
                        <tr>
                            <td>${userId}</td>
                            <td>${count}</td>
                        </tr>
                    `;
                }

                tableHtml += `
                        </tbody>
                    </table>
                `;

                userConnectionsContainer.innerHTML = tableHtml;
            }

            // 更新不活跃用户
            function updateInactiveUsers(data) {
                const inactiveUsersContainer = document.getElementById('inactive-users');

                // 构建不活跃用户表
                const inactiveUsers = data.inactive_users;

                if (inactiveUsers.length === 0) {
                    inactiveUsersContainer.innerHTML = '<p>当前没有不活跃的用户</p>';
                    return;
                }

                let tableHtml = `
                    <table>
                        <thead>
                            <tr>
                                <th>用户ID</th>
                            </tr>
                        </thead>
                        <tbody>
                `;

                for (const userId of inactiveUsers) {
                    tableHtml += `
                        <tr>
                            <td>${userId}</td>
                        </tr>
                    `;
                }

                tableHtml += `
                        </tbody>
                    </table>
                `;

                inactiveUsersContainer.innerHTML = tableHtml;
            }

            // 更新图表
            function updateCharts(data) {
                // 添加新数据点
                const now = new Date().toLocaleTimeString();

                // 限制历史数据点数量
                const maxPoints = 20;
                if (historyData.timestamps.length >= maxPoints) {
                    historyData.timestamps.shift();
                    historyData.activeConnections.shift();
                    historyData.avgLatency.shift();
                }

                // 添加新数据
                historyData.timestamps.push(now);
                historyData.activeConnections.push(data.active_connections);
                historyData.avgLatency.push(data.global_stats.avg_latency_ms);

                // 更新延迟图表
                latencyChart.data.labels = historyData.timestamps;
                latencyChart.data.datasets[0].data = historyData.avgLatency;
                latencyChart.update();

                // 更新连接图表
                connectionsChart.data.labels = historyData.timestamps;
                connectionsChart.data.datasets[0].data = historyData.activeConnections;
                connectionsChart.update();
            }
        </script>
    </body>
    </html>
    """

    return html_content
