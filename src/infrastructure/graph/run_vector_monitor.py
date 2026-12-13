#!/usr/bin/env python3
"""
向量存储监控系统启动脚本

运行向量存储的全功能监控系统，包括实时监控、趋势分析、异常检测和告警功能。
"""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from typing import Any, Dict, List, Optional

# 导入向量存储组件
from src.infrastructure.graph.core.vector_storage import VectorStorageManager
from src.infrastructure.graph.core.vector_storage_alerting import (
    AlertChannel,
    AlertConfig,
    AlertRecipient,
    ConsoleConfig,
    EmailConfig,
    LogConfig,
    VectorStorageAlertManager,
)
from src.infrastructure.graph.core.vector_storage_dashboard import (
    DashboardConfig,
    VectorStorageDashboardGenerator,
)
from src.infrastructure.graph.core.vector_storage_monitor import VectorStorageMonitor
from src.infrastructure.graph.core.vector_storage_monitor_api import (
    router as vector_monitor_api_router,
)
from src.infrastructure.graph.core.vector_storage_scaler import (
    ScalingConfig,
    ScalingPolicy,
    VectorStorageScaler,
)
from src.infrastructure.graph.core.vector_storage_trend_analyzer import (
    AnomalyConfig,
    TrendConfig,
    VectorStorageTrendAnalyzer,
)


# Import FastAPI for creating the API server
try:
    from fastapi import FastAPI
    from uvicorn import Config, Server

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False
    print(
        "警告: FastAPI或uvicorn未安装，API服务将不可用。请使用pip安装: pip install fastapi uvicorn"
    )

# 设置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(), logging.FileHandler("vector_monitor.log")],
)

logger = logging.getLogger("vector_monitor")

# 全局变量
components = {}
stop_event = threading.Event()


def parse_args() -> Any:
    """解析命令行参数"""
    parser = argparse.ArgumentParser(description="向量存储监控系统")
    parser.add_argument("--persist-dir", default="./vector_db", help="向量存储持久化目录")
    parser.add_argument("--metrics-dir", default="./metrics", help="指标导出目录")
    parser.add_argument("--dashboard-dir", default="./dashboard", help="仪表盘输出目录")
    parser.add_argument("--api-port", type=int, default=5050, help="API服务端口")
    parser.add_argument("--dashboard-port", type=int, default=8000, help="仪表盘服务端口")
    parser.add_argument("--no-api", action="store_true", help="不启动API服务")
    parser.add_argument("--no-dashboard", action="store_true", help="不生成仪表盘")
    parser.add_argument("--no-trend", action="store_true", help="不启动趋势分析")
    parser.add_argument("--no-alerting", action="store_true", help="不启动告警")
    parser.add_argument("--no-scaling", action="store_true", help="不启动自动扩展")
    parser.add_argument("--theme", choices=["light", "dark"], default="light", help="仪表盘主题")
    parser.add_argument("--refresh-interval", type=int, default=60, help="仪表盘刷新间隔（秒）")
    parser.add_argument("--time-range", default="24h", help="默认时间范围")

    return parser.parse_args()


def initialize_components(args: Any) -> None:
    """初始化组件"""
    global components

    try:
        # 确保目录存在
        os.makedirs(args.persist_dir, exist_ok=True)
        os.makedirs(args.metrics_dir, exist_ok=True)
        os.makedirs(args.dashboard_dir, exist_ok=True)

        logger.info("正在初始化向量存储...")
        # 初始化向量存储管理器
        vector_storage = VectorStorageManager(persist_directory=args.persist_dir)
        components["vector_storage"] = vector_storage

        logger.info("正在初始化监控系统...")
        # 初始化向量存储监控器
        vector_monitor = VectorStorageMonitor(
            vector_storage=vector_storage,
            enable_monitoring=True,
            metrics_export_interval=300,
            metrics_export_path=args.metrics_dir,
        )
        components["vector_monitor"] = vector_monitor

        # 初始化API服务（如果启用）
        if not args.no_api and FASTAPI_AVAILABLE:
            logger.info("正在初始化API服务...")
            # 创建FastAPI应用
            app = FastAPI(
                title="向量存储监控API", description="向量存储监控系统API接口", version="1.0.0"
            )

            # 添加API路由
            app.include_router(vector_monitor_api_router)

            # 创建服务器配置
            config = Config(app=app, host="localhost", port=args.api_port)
            server = Server(config=config)

            components["api_app"] = app
            components["api_server"] = server
        elif not args.no_api:
            logger.warning("由于缺少依赖，API服务无法启动。请安装FastAPI和uvicorn。")

        # 初始化趋势分析器（如果启用）
        if not args.no_trend:
            logger.info("正在初始化趋势分析...")
            trend_config = TrendConfig()
            anomaly_config = AnomalyConfig()
            trend_analyzer = VectorStorageTrendAnalyzer(
                vector_monitor=vector_monitor,
                trend_config=trend_config,
                anomaly_config=anomaly_config,
                enable_anomaly_detection=True,
                save_path=os.path.join(args.metrics_dir, "trend_analysis"),
            )
            components["trend_analyzer"] = trend_analyzer

        # 初始化告警管理器（如果启用）
        if not args.no_alerting and "trend_analyzer" in components:
            logger.info("正在初始化告警系统...")
            # 创建日志配置
            log_config = LogConfig(
                log_file=os.path.join(args.metrics_dir, "alerts.log"), log_level="WARNING"
            )

            # 创建控制台配置
            console_config = ConsoleConfig(color_output=True)

            # 创建接收者
            recipients = [
                AlertRecipient(
                    name="log",
                    channels={AlertChannel.LOG: log_config, AlertChannel.CONSOLE: console_config},
                    severity_threshold="low",
                    active=True,
                )
            ]

            # 创建告警配置
            alert_config = AlertConfig(
                min_interval=300,
                max_daily=100,
                enabled=True,
                log=log_config,
                console=console_config,
                recipients=recipients,
            )

            # 创建告警管理器
            alert_manager = VectorStorageAlertManager(
                trend_analyzer=components["trend_analyzer"],
                config=alert_config,
                enable_alerts=True,
                alert_log_path=os.path.join(args.metrics_dir, "alerts"),
            )
            components["alert_manager"] = alert_manager

        # 初始化自动扩展器（如果启用）
        if not args.no_scaling:
            logger.info("正在初始化自动扩展...")
            scaling_config = ScalingConfig(
                policy=ScalingPolicy.REACTIVE,
                check_interval=60,
                min_replicas=1,
                max_replicas=3,
                cpu_threshold_up=70.0,
                cpu_threshold_down=30.0,
                memory_threshold_up=80.0,
                memory_threshold_down=40.0,
                scale_up_cooldown=300,
                scale_down_cooldown=600,
                enable_predictive=False,
            )

            scaler = VectorStorageScaler(
                vector_storage=vector_storage,
                vector_monitor=vector_monitor,
                config=scaling_config,
                enable_scaling=True,
                scaling_log_path=os.path.join(args.metrics_dir, "scaling"),
            )
            components["scaler"] = scaler

        # 初始化仪表盘生成器（如果启用）
        if not args.no_dashboard:
            logger.info("正在初始化仪表盘...")
            # 创建仪表盘配置
            dashboard_config = DashboardConfig(
                title="向量存储监控仪表盘",
                refresh_interval=args.refresh_interval,
                default_time_range=args.time_range,
                theme=args.theme,
                layout_columns=2,
            )

            # 创建仪表盘生成器
            dashboard = VectorStorageDashboardGenerator(
                vector_monitor=vector_monitor,
                trend_analyzer=components.get("trend_analyzer"),
                alert_manager=components.get("alert_manager"),
                scaler=components.get("scaler"),
                config=dashboard_config,
                output_dir=args.dashboard_dir,
            )
            components["dashboard"] = dashboard

        logger.info("所有组件初始化完成!")

    except Exception as e:
        logger.error(f"初始化组件时发生错误: {e}")
        raise


def start_components() -> None:
    """启动组件"""
    try:
        # 启动API服务
        if "api_server" in components and FASTAPI_AVAILABLE:
            logger.info("启动API服务...")

            # 创建一个线程来运行API服务器
            def run_api_server() -> None:
                server = components["api_server"]
                server.run()

            api_thread = threading.Thread(target=run_api_server, daemon=True)
            api_thread.start()
            components["api_thread"] = api_thread
            logger.info(f"API服务已启动: http://localhost:{args.api_port}/docs")

        # 生成仪表盘
        if "dashboard" in components:
            logger.info("启动仪表盘...")
            components["dashboard"].generate_interactive_dashboard(port=args.dashboard_port)
            logger.info(f"仪表盘已准备就绪: http://localhost:{args.dashboard_port}/")

        logger.info("所有服务已启动!")

    except Exception as e:
        logger.error(f"启动组件时发生错误: {e}")
        raise


def stop_components() -> None:
    """停止组件"""
    logger.info("正在停止组件...")

    # 停止告警管理器
    if "alert_manager" in components:
        logger.info("停止告警管理器...")
        components["alert_manager"].stop()

    # 停止趋势分析器
    if "trend_analyzer" in components:
        logger.info("停止趋势分析器...")
        components["trend_analyzer"].stop()

    # 停止扩展器
    if "scaler" in components:
        logger.info("停止扩展器...")
        components["scaler"].stop()

    # 停止API服务
    if "api_server" in components and FASTAPI_AVAILABLE:
        logger.info("停止API服务...")
        # API服务器通过daemon线程运行，会在主线程退出时自动关闭

    # 停止监控器
    if "vector_monitor" in components:
        logger.info("停止监控器...")
        components["vector_monitor"].stop()

    logger.info("所有组件已停止!")


def handle_signal(signum: Any, frame: Any) -> None:
    """处理信号"""
    logger.info(f"接收到信号 {signum}, 正在停止...")
    stop_event.set()


def main() -> None:
    """主函数"""
    global args

    # 解析命令行参数
    args = parse_args()

    # 注册信号处理器
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        # 初始化组件
        initialize_components(args)

        # 启动组件
        start_components()

        # 等待停止信号
        logger.info("监控系统已启动，按 Ctrl+C 停止...")
        while not stop_event.is_set():
            time.sleep(1)

    except Exception as e:
        logger.error(f"运行时发生错误: {e}")

    finally:
        # 停止组件
        stop_components()


if __name__ == "__main__":
    main()
