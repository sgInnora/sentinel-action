#!/usr/bin/env python3
"""
Web界面集成模块

为iOS沙盒分析器提供Web界面集成能力
包括RESTful API、WebSocket实时推送和前端接口

作者: Claude
日期: 2025-07-16
版本: 1.0.0
"""

import asyncio
import json
import logging
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from src.core.config import get_cors_origins

from .auto_repair_advisor import AutoRepairAdvisor, RepairSuggestion
from .custom_rule_engine import CustomRuleEngine, RuleDefinition

# 导入其他模块
from .enhanced_sandbox_analyzer import EnhancedSandboxAnalyzer
from .ml_anomaly_detector import BehaviorPattern, FileFeatures, MLAnomalyDetector
from .realtime_monitor import MonitorEvent, RealtimeMonitor


# 配置日志
logger = logging.getLogger(__name__)


# API模型定义
class AnalysisRequest(BaseModel):
    """分析请求模型"""

    sandbox_path: str
    analysis_type: str = "full"  # basic, standard, full, advanced
    options: Dict[str, Any] = {}


class RuleRequest(BaseModel):
    """规则请求模型"""

    rule_type: str
    name: str
    description: str
    condition: Dict[str, Any]
    severity: str = "medium"
    action: str = "alert"


class MonitorRequest(BaseModel):
    """监控请求模型"""

    paths: List[str]
    options: Dict[str, Any] = {}


class RepairRequest(BaseModel):
    """修复请求模型"""

    suggestion_ids: List[str]
    dry_run: bool = True
    auto_approve: bool = False


class SandboxAnalysisAPI:
    """沙盒分析Web API"""

    def __init__(self) -> None:
        """初始化API"""
        self.app = FastAPI(title="iOS Sandbox Analyzer API", version="1.0.0")

        # 添加CORS支持
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=get_cors_origins(),
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # 初始化组件
        self.analyzer = EnhancedSandboxAnalyzer()
        self.ml_detector = MLAnomalyDetector()
        self.rule_engine = CustomRuleEngine()
        self.monitor = RealtimeMonitor()
        self.repair_advisor = AutoRepairAdvisor()

        # 存储分析任务
        self.analysis_tasks: Dict[str, Dict[str, Any]] = {}

        # WebSocket连接管理
        self.websocket_connections: List[WebSocket] = []

        # 设置路由
        self._setup_routes()

    def _setup_routes(self) -> Any:
        """设置API路由"""

        @self.app.get("/")
        async def root() -> Any:
            """API根路径"""
            return {
                "message": "iOS Sandbox Analyzer API",
                "version": "1.0.0",
                "endpoints": {
                    "analysis": "/api/analysis",
                    "rules": "/api/rules",
                    "monitoring": "/api/monitoring",
                    "repair": "/api/repair",
                    "websocket": "/ws",
                },
            }

        # 分析相关路由
        @self.app.post("/api/analysis/start")
        async def start_analysis(request: AnalysisRequest) -> Any:
            """启动分析任务"""
            try:
                # 创建任务ID
                task_id = str(uuid.uuid4())

                # 异步执行分析
                asyncio.create_task(self._run_analysis(task_id, request))

                # 存储任务信息
                self.analysis_tasks[task_id] = {
                    "id": task_id,
                    "status": "running",
                    "request": request.dict(),
                    "start_time": datetime.now().isoformat(),
                    "result": None,
                    "error": None,
                }

                return {"task_id": task_id, "status": "started", "message": "分析任务已启动"}

            except Exception as e:
                logger.error(f"启动分析失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.get("/api/analysis/status/{task_id}")
        async def get_analysis_status(task_id: str) -> Any:
            """获取分析任务状态"""
            if task_id not in self.analysis_tasks:
                raise HTTPException(status_code=404, detail="任务不存在")

            return self.analysis_tasks[task_id]

        @self.app.get("/api/analysis/result/{task_id}")
        async def get_analysis_result(task_id: str) -> Any:
            """获取分析结果"""
            if task_id not in self.analysis_tasks:
                raise HTTPException(status_code=404, detail="任务不存在")

            task = self.analysis_tasks[task_id]
            if task["status"] != "completed":
                raise HTTPException(status_code=400, detail="分析未完成")

            return task["result"]

        @self.app.get("/api/analysis/list")
        async def list_analysis_tasks() -> Any:
            """列出所有分析任务"""
            return {"tasks": list(self.analysis_tasks.values()), "total": len(self.analysis_tasks)}

        # 规则相关路由
        @self.app.post("/api/rules/add")
        async def add_rule(request: RuleRequest) -> Any:
            """添加自定义规则"""
            try:
                # 创建规则定义
                rule = RuleDefinition(
                    rule_id=f"custom_{uuid.uuid4().hex[:8]}",
                    name=request.name,
                    description=request.description,
                    type=request.rule_type,
                    severity=request.severity,
                    condition=request.condition,
                    action=request.action,
                )

                # 添加到规则引擎
                self.rule_engine.add_rule(rule)

                return {"rule_id": rule.rule_id, "message": "规则添加成功"}

            except Exception as e:
                logger.error(f"添加规则失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.get("/api/rules/list")
        async def list_rules() -> Any:
            """列出所有规则"""
            rules = [rule.to_dict() for rule in self.rule_engine.rules.values()]
            return {"rules": rules, "total": len(rules)}

        @self.app.delete("/api/rules/{rule_id}")
        async def delete_rule(rule_id: str) -> Any:
            """删除规则"""
            if self.rule_engine.remove_rule(rule_id):
                return {"message": "规则删除成功"}
            raise HTTPException(status_code=404, detail="规则不存在")

        @self.app.get("/api/rules/statistics")
        async def get_rule_statistics() -> Any:
            """获取规则统计信息"""
            return self.rule_engine.get_rule_statistics()

        # 监控相关路由
        @self.app.post("/api/monitoring/start")
        async def start_monitoring(request: MonitorRequest) -> Any:
            """启动实时监控"""
            try:
                # 添加监控路径
                for path in request.paths:
                    self.monitor.add_monitor_path(path)

                # 启动监控
                self.monitor.start()

                return {"status": "started", "paths": request.paths, "message": "监控已启动"}

            except Exception as e:
                logger.error(f"启动监控失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.post("/api/monitoring/stop")
        async def stop_monitoring() -> Any:
            """停止实时监控"""
            self.monitor.stop()
            return {"status": "stopped", "message": "监控已停止"}

        @self.app.get("/api/monitoring/statistics")
        async def get_monitoring_statistics() -> Any:
            """获取监控统计信息"""
            return self.monitor.get_statistics()

        # 修复相关路由
        @self.app.post("/api/repair/suggest")
        async def get_repair_suggestions(analysis_result: Dict[str, Any]) -> Any:
            """获取修复建议"""
            try:
                suggestions = self.repair_advisor.analyze_and_suggest(analysis_result)
                return {
                    "suggestions": [s.to_dict() for s in suggestions],
                    "total": len(suggestions),
                }

            except Exception as e:
                logger.error(f"生成修复建议失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.post("/api/repair/execute")
        async def execute_repair(request: RepairRequest) -> Any:
            """执行修复"""
            try:
                # 执行修复任务
                task_id = str(uuid.uuid4())
                asyncio.create_task(self._run_repair(task_id, request))

                return {"task_id": task_id, "status": "started", "message": "修复任务已启动"}

            except Exception as e:
                logger.error(f"执行修复失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.get("/api/repair/report")
        async def get_repair_report() -> Any:
            """获取修复报告"""
            return self.repair_advisor.get_repair_report()

        # WebSocket路由
        @self.app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket) -> None:
            """WebSocket端点"""
            await websocket.accept()
            self.websocket_connections.append(websocket)

            try:
                # 发送欢迎消息
                await websocket.send_json(
                    {
                        "type": "connected",
                        "message": "已连接到iOS沙盒分析器",
                        "timestamp": datetime.now().isoformat(),
                    }
                )

                # 保持连接
                while True:
                    data = await websocket.receive_text()
                    # 处理客户端消息
                    await self._handle_websocket_message(websocket, data)

            except WebSocketDisconnect:
                self.websocket_connections.remove(websocket)
            except Exception as e:
                logger.error(f"WebSocket错误: {e}")
                if websocket in self.websocket_connections:
                    self.websocket_connections.remove(websocket)

        # 文件上传路由
        @self.app.post("/api/upload/sandbox")
        async def upload_sandbox(file: UploadFile = File(...)) -> Any:
            """上传沙盒文件"""
            try:
                # 保存上传的文件
                upload_dir = Path("uploads")
                upload_dir.mkdir(exist_ok=True)

                file_path = upload_dir / file.filename

                with open(file_path, "wb") as f:
                    content = await file.read()
                    f.write(content)

                return {
                    "filename": file.filename,
                    "path": str(file_path),
                    "size": len(content),
                    "message": "文件上传成功",
                }

            except Exception as e:
                logger.error(f"文件上传失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        # 下载结果路由
        @self.app.get("/api/download/result/{task_id}")
        async def download_result(task_id: str) -> Any:
            """下载分析结果"""
            if task_id not in self.analysis_tasks:
                raise HTTPException(status_code=404, detail="任务不存在")

            task = self.analysis_tasks[task_id]
            if task["status"] != "completed":
                raise HTTPException(status_code=400, detail="分析未完成")

            # 生成下载文件
            result_json = json.dumps(task["result"], indent=2, ensure_ascii=False)

            return StreamingResponse(
                iter([result_json.encode()]),
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=analysis_result_{task_id}.json"
                },
            )

    async def _run_analysis(self, task_id: str, request: AnalysisRequest) -> None:
        """执行分析任务"""
        try:
            # 更新任务状态
            self.analysis_tasks[task_id]["status"] = "analyzing"

            # 执行分析
            if request.analysis_type == "advanced":
                result = self.analyzer.analyze_sandbox_advanced(request.sandbox_path)
            else:
                result = self.analyzer.analyze_sandbox(request.sandbox_path)

            # 更新任务结果
            self.analysis_tasks[task_id]["status"] = "completed"
            self.analysis_tasks[task_id]["result"] = result
            self.analysis_tasks[task_id]["end_time"] = datetime.now().isoformat()

            # 通过WebSocket通知
            await self._broadcast_event(
                {
                    "type": "analysis_completed",
                    "task_id": task_id,
                    "timestamp": datetime.now().isoformat(),
                }
            )

        except Exception as e:
            logger.error(f"分析任务失败: {e}")
            self.analysis_tasks[task_id]["status"] = "failed"
            self.analysis_tasks[task_id]["error"] = str(e)

            # 通知错误
            await self._broadcast_event(
                {
                    "type": "analysis_failed",
                    "task_id": task_id,
                    "error": str(e),
                    "timestamp": datetime.now().isoformat(),
                }
            )

    async def _run_repair(self, task_id: str, request: RepairRequest) -> None:
        """执行修复任务"""
        try:
            # 获取修复建议
            suggestions = []
            for suggestion_id in request.suggestion_ids:
                # 这里应该从存储中获取建议
                pass

            # 执行修复
            results = self.repair_advisor.batch_execute(suggestions, dry_run=request.dry_run)

            # 通知完成
            await self._broadcast_event(
                {
                    "type": "repair_completed",
                    "task_id": task_id,
                    "results": [r.__dict__ for r in results],
                    "timestamp": datetime.now().isoformat(),
                }
            )

        except Exception as e:
            logger.error(f"修复任务失败: {e}")
            await self._broadcast_event(
                {
                    "type": "repair_failed",
                    "task_id": task_id,
                    "error": str(e),
                    "timestamp": datetime.now().isoformat(),
                }
            )

    async def _handle_websocket_message(self, websocket: WebSocket, message: str) -> None:
        """处理WebSocket消息"""
        try:
            data = json.loads(message)
            msg_type = data.get("type")

            if msg_type == "ping":
                await websocket.send_json({"type": "pong"})

            elif msg_type == "subscribe":
                # 订阅特定事件
                event_types = data.get("events", [])
                await websocket.send_json({"type": "subscribed", "events": event_types})

            elif msg_type == "monitor_event":
                # 接收监控事件
                event_data = data.get("event")
                if event_data:
                    event = MonitorEvent(**event_data)
                    # 处理事件
                    self.monitor.event_queue.put(event)

        except Exception as e:
            logger.error(f"处理WebSocket消息失败: {e}")
            await websocket.send_json({"type": "error", "message": str(e)})

    async def _broadcast_event(self, event: Dict[str, Any]) -> None:
        """广播事件到所有WebSocket连接"""
        disconnected = []

        for connection in self.websocket_connections:
            try:
                await connection.send_json(event)
            except Exception:
                disconnected.append(connection)

        # 移除断开的连接
        for conn in disconnected:
            self.websocket_connections.remove(conn)

    def run(self, host: str = "0.0.0.0", port: int = 8000) -> None:
        """运行API服务器"""
        uvicorn.run(self.app, host=host, port=port)


# 前端接口包装类
class WebInterface:
    """Web界面接口"""

    def __init__(self, api_url: str = "http://localhost:8000") -> None:
        """
        初始化Web接口

        参数:
            api_url: API服务器地址
        """
        self.api_url = api_url
        self.session = None

    async def start_analysis(self, sandbox_path: str, analysis_type: str = "full") -> str:
        """启动分析任务"""
        import aiohttp

        async with aiohttp.ClientSession() as session:
            async with session.post(
                f"{self.api_url}/api/analysis/start",
                json={"sandbox_path": sandbox_path, "analysis_type": analysis_type},
            ) as response:
                result = await response.json()
                return result["task_id"]

    async def get_analysis_result(self, task_id: str) -> Dict[str, Any]:
        """获取分析结果"""
        import aiohttp

        async with aiohttp.ClientSession() as session:
            # 等待分析完成
            while True:
                async with session.get(f"{self.api_url}/api/analysis/status/{task_id}") as response:
                    status = await response.json()

                    if status["status"] == "completed":
                        break
                    elif status["status"] == "failed":
                        raise Exception(status.get("error", "分析失败"))

                    await asyncio.sleep(1)

            # 获取结果
            async with session.get(f"{self.api_url}/api/analysis/result/{task_id}") as response:
                return await response.json()

    async def connect_websocket(self) -> None:
        """连接WebSocket"""
        import websockets

        uri = "ws://localhost:8000/ws"

        async with websockets.connect(uri) as websocket:
            # 接收消息
            async for message in websocket:
                data = json.loads(message)
                print(f"WebSocket消息: {data}")

    async def add_custom_rule(self, rule_config: Dict[str, Any]) -> str:
        """添加自定义规则"""
        import aiohttp

        async with aiohttp.ClientSession() as session:
            async with session.post(f"{self.api_url}/api/rules/add", json=rule_config) as response:
                result = await response.json()
                return result["rule_id"]


# 静态前端页面生成器
class FrontendGenerator:
    """前端页面生成器"""

    @staticmethod
    def generate_dashboard_html() -> str:
        """生成仪表板HTML"""
        return """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>iOS沙盒分析器 - 仪表板</title>
    <script src="https://unpkg.com/vue@3/dist/vue.global.js"></script>
    <script src="https://unpkg.com/axios/dist/axios.min.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; }
        .header { background-color: #007aff; color: white; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
        .card { background-color: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
        .button { background-color: #007aff; color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; }
        .button:hover { background-color: #0056b3; }
        .status { padding: 5px 10px; border-radius: 4px; display: inline-block; }
        .status.running { background-color: #ff9500; color: white; }
        .status.completed { background-color: #34c759; color: white; }
        .status.failed { background-color: #ff3b30; color: white; }
        .table { width: 100%; border-collapse: collapse; }
        .table th, .table td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        .table th { background-color: #f8f9fa; }
    </style>
</head>
<body>
    <div id="app" class="container">
        <div class="header">
            <h1>iOS沙盒分析器</h1>
            <p>实时监控、安全分析、智能修复</p>
        </div>

        <div class="card">
            <h2>分析任务</h2>
            <button class="button" @click="showAnalysisModal = true">新建分析</button>

            <table class="table" v-if="analysisTasks.length > 0">
                <thead>
                    <tr>
                        <th>任务ID</th>
                        <th>状态</th>
                        <th>开始时间</th>
                        <th>路径</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody>
                    <tr v-for="task in analysisTasks" :key="task.id">
                        <td>{{ task.id.substring(0, 8) }}</td>
                        <td><span class="status" :class="task.status">{{ task.status }}</span></td>
                        <td>{{ formatTime(task.start_time) }}</td>
                        <td>{{ task.request.sandbox_path }}</td>
                        <td>
                            <button class="button" @click="viewResult(task.id)" v-if="task.status === 'completed'">查看结果</button>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>

        <div class="card">
            <h2>实时监控</h2>
            <button class="button" @click="toggleMonitoring">{{ isMonitoring ? '停止监控' : '启动监控' }}</button>

            <div v-if="monitoringStats">
                <p>已处理事件: {{ monitoringStats.events_processed }}</p>
                <p>生成警报: {{ monitoringStats.alerts_generated }}</p>
                <p>检测异常: {{ monitoringStats.anomalies_detected }}</p>
            </div>
        </div>

        <div class="card">
            <h2>规则管理</h2>
            <button class="button" @click="showRuleModal = true">添加规则</button>

            <div v-if="ruleStats">
                <p>总规则数: {{ ruleStats.total_rules }}</p>
                <p>启用规则: {{ ruleStats.enabled_rules }}</p>
                <p>执行次数: {{ ruleStats.total_executions }}</p>
                <p>匹配率: {{ (ruleStats.match_rate * 100).toFixed(1) }}%</p>
            </div>
        </div>

        <!-- 分析模态框 -->
        <div v-if="showAnalysisModal" class="modal">
            <div class="modal-content">
                <h3>新建分析任务</h3>
                <input v-model="newAnalysis.path" placeholder="沙盒路径" />
                <select v-model="newAnalysis.type">
                    <option value="basic">基础分析</option>
                    <option value="standard">标准分析</option>
                    <option value="full">完整分析</option>
                    <option value="advanced">高级分析</option>
                </select>
                <button class="button" @click="startAnalysis">开始分析</button>
                <button class="button" @click="showAnalysisModal = false">取消</button>
            </div>
        </div>
    </div>

    <script>
        const { createApp } = Vue;

        createApp({
            data() {
                return {
                    apiUrl: 'http://localhost:8000',
                    analysisTasks: [],
                    monitoringStats: null,
                    ruleStats: null,
                    isMonitoring: false,
                    showAnalysisModal: false,
                    showRuleModal: false,
                    newAnalysis: { path: '', type: 'full' },
                    ws: null
                };
            },

            mounted() {
                this.loadAnalysisTasks();
                this.loadRuleStats();
                this.connectWebSocket();

                // 定期更新数据
                setInterval(() => {
                    this.loadAnalysisTasks();
                    if (this.isMonitoring) {
                        this.loadMonitoringStats();
                    }
                }, 5000);
            },

            methods: {
                async loadAnalysisTasks() {
                    try {
                        const response = await axios.get(`${this.apiUrl}/api/analysis/list`);
                        this.analysisTasks = response.data.tasks;
                    } catch (error) {
                        console.error('加载分析任务失败:', error);
                    }
                },

                async loadMonitoringStats() {
                    try {
                        const response = await axios.get(`${this.apiUrl}/api/monitoring/statistics`);
                        this.monitoringStats = response.data;
                    } catch (error) {
                        console.error('加载监控统计失败:', error);
                    }
                },

                async loadRuleStats() {
                    try {
                        const response = await axios.get(`${this.apiUrl}/api/rules/statistics`);
                        this.ruleStats = response.data;
                    } catch (error) {
                        console.error('加载规则统计失败:', error);
                    }
                },

                async startAnalysis() {
                    try {
                        const response = await axios.post(`${this.apiUrl}/api/analysis/start`, {
                            sandbox_path: this.newAnalysis.path,
                            analysis_type: this.newAnalysis.type
                        });

                        alert('分析任务已启动: ' + response.data.task_id);
                        this.showAnalysisModal = false;
                        this.loadAnalysisTasks();
                    } catch (error) {
                        alert('启动分析失败: ' + error.message);
                    }
                },

                async toggleMonitoring() {
                    try {
                        if (this.isMonitoring) {
                            await axios.post(`${this.apiUrl}/api/monitoring/stop`);
                            this.isMonitoring = false;
                        } else {
                            await axios.post(`${this.apiUrl}/api/monitoring/start`, {
                                paths: ['/var/mobile/Containers/Data/Application']
                            });
                            this.isMonitoring = true;
                        }
                    } catch (error) {
                        alert('监控操作失败: ' + error.message);
                    }
                },

                async viewResult(taskId) {
                    try {
                        const response = await axios.get(`${this.apiUrl}/api/analysis/result/${taskId}`);
                        // 显示结果（这里简化处理）
                        console.log('分析结果:', response.data);
                        alert('请查看控制台查看详细结果');
                    } catch (error) {
                        alert('获取结果失败: ' + error.message);
                    }
                },

                connectWebSocket() {
                    this.ws = new WebSocket('ws://localhost:8000/ws');

                    this.ws.onmessage = (event) => {
                        const data = JSON.parse(event.data);
                        console.log('WebSocket消息:', data);

                        // 处理不同类型的消息
                        if (data.type === 'analysis_completed') {
                            this.loadAnalysisTasks();
                        }
                    };

                    this.ws.onerror = (error) => {
                        console.error('WebSocket错误:', error);
                    };
                },

                formatTime(timestamp) {
                    return new Date(timestamp).toLocaleString('zh-CN');
                }
            }
        }).mount('#app');
    </script>
</body>
</html>
"""


# 使用示例
if __name__ == "__main__":
    # 创建并运行API服务器
    api = SandboxAnalysisAPI()
    api.run(host="0.0.0.0", port=8000)
