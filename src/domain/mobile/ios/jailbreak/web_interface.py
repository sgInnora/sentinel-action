#!/usr/bin/env python3
"""
越狱检测Web界面集成

提供越狱检测功能的Web API和用户界面：
- RESTful API接口
- WebSocket实时通信
- 交互式仪表板
- 实时监控视图
- 历史数据分析
- 报告生成和导出
- 配置管理界面

作者: Claude
日期: 2025-07-17
版本: 1.0.0
"""

import asyncio
import json
import logging
import os
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import uvicorn
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .advanced_bypass_detector import AdvancedBypassDetector
from .custom_detection_rules import CustomDetectionRuleEngine
from .deep_learning_detector import DeepLearningJailbreakDetector

# 导入其他模块
from .enhanced_jailbreak_detector import EnhancedJailbreakDetector
from .realtime_feedback_system import RealtimeFeedbackSystem


# 配置日志
logger = logging.getLogger(__name__)


# API数据模型
class JailbreakDetectionRequest(BaseModel):
    """越狱检测请求"""

    app_path: str
    device_id: Optional[str] = None
    deep_scan: bool = True
    include_ml: bool = True
    include_bypass: bool = True


class RuleCreationRequest(BaseModel):
    """规则创建请求"""

    name: str
    description: str
    rule_type: str
    conditions: List[Dict[str, Any]]
    actions: List[Dict[str, Any]]
    severity: str = "medium"
    confidence: float = 0.8
    tags: List[str] = []


class FeedbackSubmission(BaseModel):
    """反馈提交"""

    event_id: str
    feedback_type: str
    accuracy: Optional[float] = None
    user_satisfaction: Optional[int] = None
    comments: Optional[str] = None


class JailbreakDetectionAPI:
    """越狱检测Web API"""

    def __init__(self) -> None:
        """初始化API"""
        self.app = FastAPI(
            title="iOS越狱检测API", version="1.0.0", description="提供全面的iOS越狱检测功能"
        )

        # 初始化检测器
        self.jailbreak_detector = EnhancedJailbreakDetector()
        self.dl_detector = DeepLearningJailbreakDetector()
        self.bypass_detector = AdvancedBypassDetector()
        self.rule_engine = CustomDetectionRuleEngine()
        self.feedback_system = RealtimeFeedbackSystem()

        # WebSocket连接管理
        self.websocket_clients: List[WebSocket] = []

        # 缓存最近的检测结果
        self.recent_detections = []
        self.max_recent = 100

        # 设置路由
        self._setup_routes()

        # 启动后台任务
        asyncio.create_task(self._start_background_tasks())

    def _setup_routes(self) -> Any:
        """设置API路由"""

        @self.app.get("/")
        async def root() -> Any:
            """API根路径"""
            return {
                "message": "iOS越狱检测API",
                "version": "1.0.0",
                "endpoints": {
                    "detection": "/api/v1/detect",
                    "rules": "/api/v1/rules",
                    "feedback": "/api/v1/feedback",
                    "statistics": "/api/v1/stats",
                    "websocket": "/ws",
                    "dashboard": "/dashboard",
                },
            }

        @self.app.post("/api/v1/detect")
        async def detect_jailbreak(
            request: JailbreakDetectionRequest, background_tasks: BackgroundTasks
        ):
            """执行越狱检测"""
            try:
                # 基础检测
                result = self.jailbreak_detector.detect_jailbreak(
                    app_path=request.app_path,
                    device_id=request.device_id,
                    deep_scan=request.deep_scan,
                )

                # 深度学习检测
                if request.include_ml:
                    ml_result = await self._perform_ml_detection(request.app_path)
                    result["ml_analysis"] = ml_result

                # 高级绕过检测
                if request.include_bypass:
                    bypass_result = self.bypass_detector.detect_advanced_bypass(
                        app_path=request.app_path, deep_analysis=request.deep_scan
                    )
                    result["bypass_analysis"] = bypass_result

                # 应用自定义规则
                context = self._create_rule_context(result)
                rule_results = self.rule_engine.evaluate_rules(context)
                result["rule_matches"] = rule_results

                # 创建事件ID
                event_id = str(uuid.uuid4())
                result["event_id"] = event_id

                # 发送到反馈系统
                background_tasks.add_task(self._process_detection_event, event_id, result)

                # 缓存结果
                self._cache_detection_result(result)

                # 广播到WebSocket客户端
                background_tasks.add_task(self._broadcast_detection_result, result)

                return result

            except Exception as e:
                logger.error(f"检测失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.get("/api/v1/rules")
        async def get_rules() -> Any:
            """获取所有规则"""
            rules = []
            for rule_id, rule in self.rule_engine.rules.items():
                rules.append(
                    {
                        "id": rule.rule_id,
                        "name": rule.name,
                        "type": rule.rule_type.value,
                        "severity": rule.severity,
                        "enabled": rule.enabled,
                        "tags": rule.tags,
                    }
                )
            return {"rules": rules}

        @self.app.post("/api/v1/rules")
        async def create_rule(request: RuleCreationRequest) -> Any:
            """创建新规则"""
            try:
                from .custom_detection_rules import CustomRule, RuleAction, RuleCondition, RuleType

                # 创建规则对象
                rule = CustomRule(
                    rule_id=str(uuid.uuid4()),
                    name=request.name,
                    description=request.description,
                    rule_type=RuleType(request.rule_type),
                    conditions=self._parse_conditions(request.conditions),
                    actions=self._parse_actions(request.actions),
                    severity=request.severity,
                    confidence=request.confidence,
                    tags=request.tags,
                )

                # 验证规则
                errors = self.rule_engine.validate_rule(rule)
                if errors:
                    raise HTTPException(status_code=400, detail={"errors": errors})

                # 添加规则
                self.rule_engine.add_rule(rule)

                return {"rule_id": rule.rule_id, "message": "规则创建成功"}

            except Exception as e:
                logger.error(f"规则创建失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.delete("/api/v1/rules/{rule_id}")
        async def delete_rule(rule_id: str) -> Any:
            """删除规则"""
            self.rule_engine.remove_rule(rule_id)
            return {"message": "规则删除成功"}

        @self.app.put("/api/v1/rules/{rule_id}/enable")
        async def enable_rule(rule_id: str) -> Any:
            """启用规则"""
            self.rule_engine.enable_rule(rule_id)
            return {"message": "规则已启用"}

        @self.app.put("/api/v1/rules/{rule_id}/disable")
        async def disable_rule(rule_id: str) -> Any:
            """禁用规则"""
            self.rule_engine.disable_rule(rule_id)
            return {"message": "规则已禁用"}

        @self.app.post("/api/v1/feedback")
        async def submit_feedback(feedback: FeedbackSubmission) -> Any:
            """提交反馈"""
            try:
                await self.feedback_system.submit_feedback(asdict(feedback))
                return {"message": "反馈提交成功"}
            except Exception as e:
                logger.error(f"反馈提交失败: {e}")
                raise HTTPException(status_code=500, detail=str(e))

        @self.app.get("/api/v1/stats")
        async def get_statistics() -> Any:
            """获取统计信息"""
            stats = {
                "jailbreak_detector": self.jailbreak_detector.detection_stats,
                "rule_engine": self.rule_engine.get_statistics(),
                "feedback_system": self.feedback_system.get_statistics(),
                "recent_detections": len(self.recent_detections),
            }
            return stats

        @self.app.get("/api/v1/recent")
        async def get_recent_detections(limit: int = 10) -> Any:
            """获取最近的检测结果"""
            return self.recent_detections[:limit]

        @self.app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket) -> None:
            """WebSocket连接端点"""
            await websocket.accept()
            self.websocket_clients.append(websocket)

            try:
                # 保持连接
                while True:
                    # 接收消息
                    data = await websocket.receive_text()
                    message = json.loads(data)

                    # 处理消息
                    if message["type"] == "ping":
                        await websocket.send_json({"type": "pong"})
                    elif message["type"] == "subscribe":
                        # 订阅特定事件类型
                        pass

            except WebSocketDisconnect:
                self.websocket_clients.remove(websocket)
            except Exception as e:
                logger.error(f"WebSocket错误: {e}")
                if websocket in self.websocket_clients:
                    self.websocket_clients.remove(websocket)

        @self.app.get("/dashboard", response_class=HTMLResponse)
        async def dashboard() -> Any:
            """获取仪表板HTML"""
            return self._generate_dashboard_html()

        @self.app.get("/api/v1/export/{format}")
        async def export_data(format: str) -> Any:
            """导出数据"""
            if format == "json":
                data = {
                    "detections": self.recent_detections,
                    "rules": self.rule_engine.export_rules(format="json"),
                    "statistics": await get_statistics(),
                }
                return data
            if format == "csv":
                # 生成CSV文件
                csv_content = self._generate_csv_report()
                return FileResponse(
                    content=csv_content,
                    media_type="text/csv",
                    filename=f"jailbreak_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                )
            raise HTTPException(status_code=400, detail="不支持的导出格式")

        # 静态文件服务（如果需要）
        # self.app.mount("/static", StaticFiles(directory="static"), name="static")

    async def _perform_ml_detection(self, app_path: str) -> Dict[str, Any]:
        """执行机器学习检测"""
        try:
            # 这里应该准备实际的数据
            result = self.dl_detector.detect_with_deep_learning(
                app_path=app_path,
                # 这里需要准备实际的序列数据、代码模式等
            )
            return result
        except Exception as e:
            logger.error(f"ML检测失败: {e}")
            return {"error": str(e)}

    def _create_rule_context(self, detection_result: Dict[str, Any]) -> Dict[str, Any]:
        """创建规则评估上下文"""
        context = {
            "is_jailbroken": detection_result.get("is_jailbroken", False),
            "confidence": detection_result.get("confidence", 0.0),
            "jailbreak_type": detection_result.get("jailbreak_type", "unknown"),
            "indicators": detection_result.get("indicators", []),
            "timestamp": time.time(),
        }

        # 添加绕过分析结果
        if "bypass_analysis" in detection_result:
            bypass = detection_result["bypass_analysis"]
            context["bypass_detected"] = len(bypass.get("bypass_techniques_detected", [])) > 0
            context["bypass_risk_score"] = bypass.get("risk_score", 0.0)
            context["bypass_complexity"] = bypass.get("complexity_level", "low")

        # 添加ML分析结果
        if "ml_analysis" in detection_result:
            ml = detection_result["ml_analysis"]
            context["ml_confidence"] = ml.get("confidence", 0.0)
            context["ml_detected"] = ml.get("is_jailbroken", False)

        return context

    async def _process_detection_event(self, event_id: str, result: Dict[str, Any]) -> None:
        """处理检测事件"""
        try:
            # 构建事件数据
            event_data = {
                "event_id": event_id,
                "event_type": "jailbreak_detected" if result["is_jailbroken"] else "normal_scan",
                "severity": self._determine_severity(result),
                "source": result.get("source", "api"),
                "details": result,
                "timestamp": time.time(),
            }

            # 发送到反馈系统
            await self.feedback_system.process_event(event_data)

        except Exception as e:
            logger.error(f"事件处理失败: {e}")

    def _determine_severity(self, result: Dict[str, Any]) -> str:
        """确定事件严重性"""
        if not result.get("is_jailbroken"):
            return "low"

        confidence = result.get("confidence", 0.0)
        if confidence > 0.9:
            return "critical"
        if confidence > 0.7:
            return "high"
        if confidence > 0.5:
            return "medium"
        return "low"

    def _cache_detection_result(self, result: Dict[str, Any]) -> None:
        """缓存检测结果"""
        self.recent_detections.insert(
            0,
            {
                "timestamp": time.time(),
                "event_id": result.get("event_id"),
                "is_jailbroken": result.get("is_jailbroken"),
                "confidence": result.get("confidence"),
                "risk_level": result.get("risk_level"),
                "summary": self._generate_summary(result),
            },
        )

        # 限制缓存大小
        if len(self.recent_detections) > self.max_recent:
            self.recent_detections = self.recent_detections[: self.max_recent]

    def _generate_summary(self, result: Dict[str, Any]) -> str:
        """生成结果摘要"""
        if result.get("is_jailbroken"):
            return f"检测到越狱 - {result.get('jailbreak_type', 'unknown')} (置信度: {result.get('confidence', 0):.1%})"
        return "未检测到越狱"

    async def _broadcast_detection_result(self, result: Dict[str, Any]) -> None:
        """广播检测结果到WebSocket客户端"""
        message = {
            "type": "detection_result",
            "data": {
                "event_id": result.get("event_id"),
                "is_jailbroken": result.get("is_jailbroken"),
                "confidence": result.get("confidence"),
                "risk_level": result.get("risk_level"),
                "timestamp": time.time(),
            },
        }

        # 并发发送到所有客户端
        tasks = []
        for client in self.websocket_clients:
            tasks.append(client.send_json(message))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _parse_conditions(self, conditions_data: List[Dict[str, Any]]) -> List[Any]:
        """解析条件数据"""
        # 这里需要实现条件解析逻辑
        return conditions_data

    def _parse_actions(self, actions_data: List[Dict[str, Any]]) -> List[Any]:
        """解析动作数据"""
        # 这里需要实现动作解析逻辑
        return actions_data

    def _generate_dashboard_html(self) -> str:
        """生成仪表板HTML"""
        html = """
<!DOCTYPE html>
<html>
<head>
    <title>iOS越狱检测仪表板</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background-color: #f5f5f7;
            color: #1d1d1f;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }

        header {
            background-color: #fff;
            padding: 20px 0;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            margin-bottom: 30px;
        }

        h1 {
            font-size: 28px;
            font-weight: 600;
            text-align: center;
        }

        .status-indicator {
            display: inline-block;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            margin-right: 8px;
        }

        .status-active {
            background-color: #34c759;
        }

        .status-warning {
            background-color: #ff9500;
        }

        .status-danger {
            background-color: #ff3b30;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background-color: #fff;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }

        .stat-card h3 {
            font-size: 14px;
            color: #86868b;
            text-transform: uppercase;
            margin-bottom: 10px;
        }

        .stat-card .value {
            font-size: 32px;
            font-weight: 600;
            color: #1d1d1f;
        }

        .detection-list {
            background-color: #fff;
            border-radius: 10px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            overflow: hidden;
        }

        .detection-item {
            padding: 15px 20px;
            border-bottom: 1px solid #e5e5e7;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .detection-item:last-child {
            border-bottom: none;
        }

        .detection-info {
            flex: 1;
        }

        .detection-time {
            font-size: 14px;
            color: #86868b;
        }

        .detection-result {
            margin-top: 5px;
            font-weight: 500;
        }

        .btn {
            padding: 10px 20px;
            border: none;
            border-radius: 20px;
            font-size: 16px;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.3s ease;
        }

        .btn-primary {
            background-color: #007aff;
            color: #fff;
        }

        .btn-primary:hover {
            background-color: #0051d5;
        }

        .controls {
            display: flex;
            gap: 15px;
            margin-bottom: 30px;
            flex-wrap: wrap;
        }

        #ws-status {
            margin-left: auto;
            display: flex;
            align-items: center;
        }
    </style>
</head>
<body>
    <header>
        <div class="container">
            <h1>iOS越狱检测仪表板</h1>
        </div>
    </header>

    <div class="container">
        <div class="controls">
            <button class="btn btn-primary" onclick="runDetection()">执行检测</button>
            <button class="btn btn-primary" onclick="viewRules()">查看规则</button>
            <button class="btn btn-primary" onclick="exportData()">导出数据</button>
            <div id="ws-status">
                <span class="status-indicator status-active"></span>
                <span>已连接</span>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <h3>检测总数</h3>
                <div class="value" id="total-detections">0</div>
            </div>
            <div class="stat-card">
                <h3>越狱检出率</h3>
                <div class="value" id="detection-rate">0%</div>
            </div>
            <div class="stat-card">
                <h3>平均置信度</h3>
                <div class="value" id="avg-confidence">0%</div>
            </div>
            <div class="stat-card">
                <h3>活动规则</h3>
                <div class="value" id="active-rules">0</div>
            </div>
        </div>

        <h2 style="margin-bottom: 20px;">最近检测</h2>
        <div class="detection-list" id="recent-detections">
            <div class="detection-item">
                <div class="detection-info">
                    <div class="detection-time">等待检测...</div>
                    <div class="detection-result">暂无检测结果</div>
                </div>
            </div>
        </div>
    </div>

    <script>
        // WebSocket连接
        let ws = null;

        // 初始化WebSocket
        function initWebSocket() {
            const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            const wsUrl = `${protocol}//${window.location.host}/ws`;

            ws = new WebSocket(wsUrl);

            ws.onopen = function() {
                console.log('WebSocket已连接');
                updateConnectionStatus(true);
            };

            ws.onclose = function() {
                console.log('WebSocket已断开');
                updateConnectionStatus(false);
                // 5秒后重连
                setTimeout(initWebSocket, 5000);
            };

            ws.onmessage = function(event) {
                const message = JSON.parse(event.data);
                handleWebSocketMessage(message);
            };
        }

        // 更新连接状态
        function updateConnectionStatus(connected) {
            const statusEl = document.getElementById('ws-status');
            const indicator = statusEl.querySelector('.status-indicator');
            const text = statusEl.querySelector('span:last-child');

            if (connected) {
                indicator.className = 'status-indicator status-active';
                text.textContent = '已连接';
            } else {
                indicator.className = 'status-indicator status-danger';
                text.textContent = '未连接';
            }
        }

        // 处理WebSocket消息
        function handleWebSocketMessage(message) {
            if (message.type === 'detection_result') {
                addDetectionResult(message.data);
                updateStatistics();
            }
        }

        // 添加检测结果
        function addDetectionResult(result) {
            const listEl = document.getElementById('recent-detections');
            const itemEl = document.createElement('div');
            itemEl.className = 'detection-item';

            const time = new Date(result.timestamp * 1000).toLocaleString();
            const status = result.is_jailbroken ? '检测到越狱' : '未检测到越狱';
            const confidence = (result.confidence * 100).toFixed(1) + '%';
            const statusClass = result.is_jailbroken ? 'status-danger' : 'status-active';

            itemEl.innerHTML = `
                <div class="detection-info">
                    <div class="detection-time">${time}</div>
                    <div class="detection-result">
                        <span class="status-indicator ${statusClass}"></span>
                        ${status} (置信度: ${confidence})
                    </div>
                </div>
            `;

            listEl.insertBefore(itemEl, listEl.firstChild);

            // 限制显示数量
            while (listEl.children.length > 10) {
                listEl.removeChild(listEl.lastChild);
            }
        }

        // 运行检测
        async function runDetection() {
            try {
                const response = await fetch('/api/v1/detect', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        app_path: '/path/to/app',
                        deep_scan: true,
                        include_ml: true,
                        include_bypass: true
                    })
                });

                const result = await response.json();
                console.log('检测结果:', result);

                // 结果会通过WebSocket广播
            } catch (error) {
                console.error('检测失败:', error);
                alert('检测失败: ' + error.message);
            }
        }

        // 查看规则
        async function viewRules() {
            try {
                const response = await fetch('/api/v1/rules');
                const data = await response.json();
                console.log('规则列表:', data);

                // 显示规则列表（可以实现一个模态框）
                alert(`当前有 ${data.rules.length} 条规则`);
            } catch (error) {
                console.error('获取规则失败:', error);
            }
        }

        // 导出数据
        async function exportData() {
            try {
                const format = prompt('请选择导出格式 (json/csv):', 'json');
                if (!format) return;

                window.location.href = `/api/v1/export/${format}`;
            } catch (error) {
                console.error('导出失败:', error);
            }
        }

        // 更新统计信息
        async function updateStatistics() {
            try {
                const response = await fetch('/api/v1/stats');
                const stats = await response.json();

                // 更新显示
                document.getElementById('active-rules').textContent =
                    stats.rule_engine.enabled_rules || 0;

                // 获取最近检测
                const recentResponse = await fetch('/api/v1/recent?limit=100');
                const recentData = await recentResponse.json();

                // 计算统计
                const total = recentData.length;
                const jailbroken = recentData.filter(d => d.is_jailbroken).length;
                const detectionRate = total > 0 ? (jailbroken / total * 100) : 0;
                const avgConfidence = total > 0
                    ? recentData.reduce((sum, d) => sum + (d.confidence || 0), 0) / total * 100
                    : 0;

                document.getElementById('total-detections').textContent = total;
                document.getElementById('detection-rate').textContent = detectionRate.toFixed(1) + '%';
                document.getElementById('avg-confidence').textContent = avgConfidence.toFixed(1) + '%';

            } catch (error) {
                console.error('更新统计失败:', error);
            }
        }

        // 初始化
        document.addEventListener('DOMContentLoaded', function() {
            initWebSocket();
            updateStatistics();

            // 定期更新统计
            setInterval(updateStatistics, 30000);
        });
    </script>
</body>
</html>
"""
        return html

    def _generate_csv_report(self) -> str:
        """生成CSV报告"""
        csv_lines = ["时间戳,事件ID,是否越狱,置信度,风险级别,摘要"]

        for detection in self.recent_detections:
            timestamp = datetime.fromtimestamp(detection["timestamp"]).isoformat()
            csv_lines.append(
                f"{timestamp},"
                f"{detection.get('event_id', '')},"
                f"{detection.get('is_jailbroken', False)},"
                f"{detection.get('confidence', 0):.3f},"
                f"{detection.get('risk_level', '')},"
                f'"{detection.get("summary", "")}"'
            )

        return "\n".join(csv_lines)

    async def _start_background_tasks(self) -> None:
        """启动后台任务"""
        # 启动反馈系统
        await self.feedback_system.start()

        # 启动实时监控
        self.jailbreak_detector.start_real_time_monitoring()

    def run(self, host: str = "0.0.0.0", port: int = 8000) -> None:
        """运行Web服务器"""
        uvicorn.run(self.app, host=host, port=port)


# 使用示例
if __name__ == "__main__":
    # 创建API实例
    api = JailbreakDetectionAPI()

    # 运行服务器
    api.run(host="0.0.0.0", port=8000)
