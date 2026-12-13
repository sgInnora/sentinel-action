"""
向量存储监控API模块

提供RESTful API接口用于访问向量存储的性能监控指标，
用于实时监控、数据分析和性能优化。
"""

import datetime
import json
import logging
import time
import traceback
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Path, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .vector_storage import VectorStorageManager
from .vector_storage_monitor import MetricType, OperationType, VectorStorageMonitor
from .vector_storage_scaler import VectorStorageScaler


# 配置日志
logger = logging.getLogger(__name__)

# 创建API路由器
router = APIRouter(
    prefix="/api/vector-storage",
    tags=["vector-storage-monitoring"],
    responses={404: {"description": "Not found"}},
)


# 模型定义
class MetricResponse(BaseModel):
    """指标响应模型"""

    timestamp: float
    value: float


class LatencyStatistics(BaseModel):
    """延迟统计模型"""

    avg: float
    min: float
    max: float
    count: int
    p50: float
    p95: float
    p99: float


class ErrorStatistics(BaseModel):
    """错误统计模型"""

    count: int
    total: int
    rate: float


class CacheStatistics(BaseModel):
    """缓存统计模型"""

    hits: int
    misses: int
    total: int
    hit_rate: float


class SummaryStatistics(BaseModel):
    """概要统计模型"""

    uptime: float
    total_operations: int
    operations_per_second: float
    total_errors: int
    error_rate: float
    cache_hit_rate: float
    average_latency: Dict[str, float]
    operations: Dict[str, int]


class VectorStats(BaseModel):
    """向量存储统计模型"""

    name: str
    count: int
    embedding_model: str
    dimension: int
    persist_directory: str


class HealthStatus(BaseModel):
    """健康状态模型"""

    status: str
    uptime: float
    vector_db_status: str
    current_load: float
    replica_count: int
    timestamp: float


class AnomalyInfo(BaseModel):
    """异常信息模型"""

    type: str
    operation: str
    threshold: float
    current_value: float
    timestamp: float
    severity: str
    message: str


class DashboardData(BaseModel):
    """仪表盘数据模型"""

    summary: SummaryStatistics
    latency_stats: Dict[str, LatencyStatistics]
    error_stats: Dict[str, ErrorStatistics]
    cache_stats: Dict[str, CacheStatistics]
    latency_data: Dict[str, List[MetricResponse]]
    error_data: Dict[str, List[MetricResponse]]
    hit_rate_data: Dict[str, List[MetricResponse]]
    vector_stats: VectorStats
    health: HealthStatus
    anomalies: List[AnomalyInfo] = []
    timestamp: float


# 依赖项：获取向量存储监控器实例
def get_vector_storage_monitor() -> Any:
    """获取向量存储监控器实例"""
    # 在实际应用中，这里应该使用依赖注入框架获取单例
    # 这里简化为直接创建实例
    vector_storage = VectorStorageManager()
    monitor = VectorStorageMonitor(vector_storage, enable_monitoring=True)
    return monitor


# 依赖项：获取向量存储扩展器实例
def get_vector_storage_scaler() -> Any:
    """获取向量存储扩展器实例"""
    # 在实际应用中，这里应该使用依赖注入框架获取单例
    scaler = VectorStorageScaler()
    return scaler


# 路由定义
@router.get("/metrics", response_model=DashboardData)
async def get_metrics(
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
    scaler: VectorStorageScaler = Depends(get_vector_storage_scaler),
):
    """
    获取向量存储性能指标数据
    """
    try:
        # 获取监控数据
        data = monitor.get_dashboard_data()

        # 获取扩展数据
        scaling_status = scaler.get_scaling_status()

        # 检测异常
        anomalies = detect_anomalies(data)

        # 构造健康状态
        health = HealthStatus(
            status="healthy" if not anomalies else "warning",
            uptime=data["summary"]["uptime"],
            vector_db_status=(
                "connected" if data["vector_stats"].get("count", 0) > 0 else "disconnected"
            ),
            current_load=data["summary"]["operations_per_second"],
            replica_count=scaling_status.get("current_replicas", 1),
            timestamp=time.time(),
        )

        # 构造响应
        response = dict(data)
        response["health"] = health
        response["anomalies"] = anomalies

        return response
    except Exception as e:
        logger.error(f"获取指标数据失败: {e}")
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"获取指标数据失败: {e!s}")


@router.get("/latency/{operation}", response_model=List[MetricResponse])
async def get_latency_metrics(
    operation: str,
    limit: int = Query(100, ge=10, le=1000),
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
):
    """
    获取指定操作的延迟指标
    """
    try:
        # 验证操作类型
        try:
            op_type = OperationType[operation.upper()]
        except KeyError:
            raise HTTPException(status_code=400, detail=f"无效的操作类型: {operation}")

        # 获取延迟数据
        metrics = monitor.metrics.get_recent_metrics(MetricType.LATENCY, op_type, limit)

        return metrics
    except Exception as e:
        logger.error(f"获取延迟指标失败: {e}")
        raise HTTPException(status_code=500, detail=f"获取延迟指标失败: {e!s}")


@router.get("/error-rate/{operation}", response_model=List[MetricResponse])
async def get_error_rate_metrics(
    operation: str,
    limit: int = Query(100, ge=10, le=1000),
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
):
    """
    获取指定操作的错误率指标
    """
    try:
        # 验证操作类型
        try:
            op_type = OperationType[operation.upper()]
        except KeyError:
            raise HTTPException(status_code=400, detail=f"无效的操作类型: {operation}")

        # 获取错误率数据
        metrics = monitor.metrics.get_recent_metrics(MetricType.ERROR_RATE, op_type, limit)

        return metrics
    except Exception as e:
        logger.error(f"获取错误率指标失败: {e}")
        raise HTTPException(status_code=500, detail=f"获取错误率指标失败: {e!s}")


@router.get("/hit-rate/{operation}", response_model=List[MetricResponse])
async def get_hit_rate_metrics(
    operation: str,
    limit: int = Query(100, ge=10, le=1000),
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
):
    """
    获取指定操作的缓存命中率指标
    """
    try:
        # 验证操作类型
        try:
            op_type = OperationType[operation.upper()]
        except KeyError:
            raise HTTPException(status_code=400, detail=f"无效的操作类型: {operation}")

        # 获取命中率数据
        metrics = monitor.metrics.get_recent_metrics(MetricType.HIT_RATE, op_type, limit)

        return metrics
    except Exception as e:
        logger.error(f"获取命中率指标失败: {e}")
        raise HTTPException(status_code=500, detail=f"获取命中率指标失败: {e!s}")


@router.get("/summary", response_model=SummaryStatistics)
async def get_summary(monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor)) -> Any:
    """
    获取概要统计信息
    """
    try:
        summary = monitor.metrics.get_summary()
        return summary
    except Exception as e:
        logger.error(f"获取概要统计信息失败: {e}")
        raise HTTPException(status_code=500, detail=f"获取概要统计信息失败: {e!s}")


@router.get("/health", response_model=HealthStatus)
async def get_health_status(
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
    scaler: VectorStorageScaler = Depends(get_vector_storage_scaler),
):
    """
    获取向量存储健康状态
    """
    try:
        # 获取监控数据
        data = monitor.get_dashboard_data()

        # 获取扩展数据
        scaling_status = scaler.get_scaling_status()

        # 检测异常
        anomalies = detect_anomalies(data)

        # 确定健康状态
        status = "healthy"
        if anomalies:
            # 检查是否有严重异常
            if any(a["severity"] == "critical" for a in anomalies):
                status = "critical"
            else:
                status = "warning"

        # 构造健康状态
        health = HealthStatus(
            status=status,
            uptime=data["summary"]["uptime"],
            vector_db_status=(
                "connected" if data["vector_stats"].get("count", 0) > 0 else "disconnected"
            ),
            current_load=data["summary"]["operations_per_second"],
            replica_count=scaling_status.get("current_replicas", 1),
            timestamp=time.time(),
        )

        return health
    except Exception as e:
        logger.error(f"获取健康状态失败: {e}")
        raise HTTPException(status_code=500, detail=f"获取健康状态失败: {e!s}")


@router.get("/scaling", response_model=Dict[str, Any])
async def get_scaling_info(scaler: VectorStorageScaler = Depends(get_vector_storage_scaler)) -> Any:
    """
    获取扩展信息
    """
    try:
        return scaler.get_scaling_status()
    except Exception as e:
        logger.error(f"获取扩展信息失败: {e}")
        raise HTTPException(status_code=500, detail=f"获取扩展信息失败: {e!s}")


@router.post("/scaling/config", response_model=Dict[str, Any])
async def update_scaling_config(
    config: Dict[str, Any], scaler: VectorStorageScaler = Depends(get_vector_storage_scaler)
):
    """
    更新扩展配置
    """
    try:
        # 从字典创建配置
        new_config = scaler.config.__class__.from_dict(config)

        # 更新配置
        scaler.update_config(new_config)

        return {"status": "success", "message": "配置已更新", "config": new_config.to_dict()}
    except Exception as e:
        logger.error(f"更新扩展配置失败: {e}")
        raise HTTPException(status_code=500, detail=f"更新扩展配置失败: {e!s}")


@router.get("/dashboard", response_model=Dict[str, Any])
async def get_dashboard_data(
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
    scaler: VectorStorageScaler = Depends(get_vector_storage_scaler),
):
    """
    获取仪表盘数据
    """
    try:
        # 获取监控数据
        data = monitor.get_dashboard_data()

        # 获取扩展数据
        scaling_status = scaler.get_scaling_status()

        # 获取资源使用历史
        cpu_history = scaler.get_resource_usage_history("cpu", 100)
        memory_history = scaler.get_resource_usage_history("memory", 100)
        replicas_history = scaler.get_resource_usage_history("replicas", 100)

        # 获取扩展事件
        scaling_events = scaler.get_scaling_events(10)

        # 检测异常
        anomalies = detect_anomalies(data)

        # 构造健康状态
        health = {
            "status": "healthy" if not anomalies else "warning",
            "uptime": data["summary"]["uptime"],
            "vector_db_status": (
                "connected" if data["vector_stats"].get("count", 0) > 0 else "disconnected"
            ),
            "current_load": data["summary"]["operations_per_second"],
            "replica_count": scaling_status.get("current_replicas", 1),
            "timestamp": time.time(),
        }

        # 构造响应
        response = {
            "monitoring": data,
            "scaling": {
                "status": scaling_status,
                "cpu_history": cpu_history,
                "memory_history": memory_history,
                "replicas_history": replicas_history,
                "events": scaling_events,
            },
            "health": health,
            "anomalies": anomalies,
        }

        return response
    except Exception as e:
        logger.error(f"获取仪表盘数据失败: {e}")
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"获取仪表盘数据失败: {e!s}")


@router.post("/generate-html", response_model=Dict[str, Any])
async def generate_html_dashboard(
    background_tasks: BackgroundTasks,
    output_path: str = "vector_dashboard.html",
    monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor),
):
    """
    生成HTML仪表盘
    """
    try:
        # 在后台生成HTML仪表盘
        background_tasks.add_task(monitor.generate_html_dashboard, None, output_path)

        return {
            "status": "success",
            "message": f"HTML仪表盘生成任务已启动，输出路径: {output_path}",
            "output_path": output_path,
        }
    except Exception as e:
        logger.error(f"生成HTML仪表盘失败: {e}")
        raise HTTPException(status_code=500, detail=f"生成HTML仪表盘失败: {e!s}")


@router.post("/reset-metrics", response_model=Dict[str, Any])
async def reset_metrics(monitor: VectorStorageMonitor = Depends(get_vector_storage_monitor)) -> Any:
    """
    重置所有指标
    """
    try:
        # 重置指标
        monitor.metrics.reset()

        return {"status": "success", "message": "指标已重置"}
    except Exception as e:
        logger.error(f"重置指标失败: {e}")
        raise HTTPException(status_code=500, detail=f"重置指标失败: {e!s}")


# 辅助函数
def detect_anomalies(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    检测数据中的异常

    Args:
        data: 仪表盘数据

    Returns:
        异常信息列表
    """
    anomalies = []
    current_time = time.time()

    # 检查错误率
    for op, stats in data["error_stats"].items():
        if stats["rate"] > 0.05:  # 错误率超过5%
            severity = "warning" if stats["rate"] < 0.2 else "critical"
            anomalies.append(
                {
                    "type": "error_rate",
                    "operation": op,
                    "threshold": 0.05,
                    "current_value": stats["rate"],
                    "timestamp": current_time,
                    "severity": severity,
                    "message": f"操作 {op} 的错误率 ({stats['rate']:.2%}) 超过阈值 (5%)",
                }
            )

    # 检查延迟
    for op, stats in data["latency_stats"].items():
        if stats["avg"] > 1.0:  # 平均延迟超过1秒
            severity = "warning" if stats["avg"] < 3.0 else "critical"
            anomalies.append(
                {
                    "type": "latency",
                    "operation": op,
                    "threshold": 1.0,
                    "current_value": stats["avg"],
                    "timestamp": current_time,
                    "severity": severity,
                    "message": f"操作 {op} 的平均延迟 ({stats['avg']:.2f}秒) 超过阈值 (1秒)",
                }
            )

    # 检查P95延迟
    for op, stats in data["latency_stats"].items():
        if stats["p95"] > 2.0:  # P95延迟超过2秒
            severity = "warning" if stats["p95"] < 5.0 else "critical"
            anomalies.append(
                {
                    "type": "p95_latency",
                    "operation": op,
                    "threshold": 2.0,
                    "current_value": stats["p95"],
                    "timestamp": current_time,
                    "severity": severity,
                    "message": f"操作 {op} 的P95延迟 ({stats['p95']:.2f}秒) 超过阈值 (2秒)",
                }
            )

    # 检查缓存命中率
    for op, stats in data["cache_stats"].items():
        if stats["total"] > 100 and stats["hit_rate"] < 0.5:  # 命中率低于50%
            severity = "warning" if stats["hit_rate"] > 0.3 else "critical"
            anomalies.append(
                {
                    "type": "cache_hit_rate",
                    "operation": op,
                    "threshold": 0.5,
                    "current_value": stats["hit_rate"],
                    "timestamp": current_time,
                    "severity": severity,
                    "message": f"操作 {op} 的缓存命中率 ({stats['hit_rate']:.2%}) 低于阈值 (50%)",
                }
            )

    return anomalies
