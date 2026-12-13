#!/usr/bin/env python3
"""
AsyncResourceManager 与 AutoGDBEngine 可视化集成示例

此示例展示了如何将 AutoGDBEngine 与 AsyncResourceManager 可视化工具集成，
以便在分析过程中实时监控资源使用情况和性能指标。
"""

import argparse
import asyncio
import logging
import os
import random
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple


# 添加项目根目录到路径
script_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.abspath(os.path.join(script_dir, "../../../../"))
sys.path.insert(0, root_dir)

# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# 导入 AutoGDBEngine
try:
    from src.infrastructure.debug.autogdb.autogdb_engine import AutoGDBEngine, ResourceManager
except ImportError as e:
    logger.error(f"无法导入 AutoGDBEngine: {e}")
    logger.error("请确保项目根目录已正确添加到 Python 路径")
    sys.exit(1)


async def start_visualization_server(
    port: int = 8050, host: str = "localhost", track_autogdb: bool = True
) -> Any:
    """
    启动资源可视化服务器

    Args:
        port: 服务器端口
        host: 服务器主机
        track_autogdb: 是否启用 AutoGDB 引擎监控

    Returns:
        服务器进程
    """
    # 构建命令
    cmd = [
        sys.executable,
        os.path.join(root_dir, "src/modules/autogdb/tools/visualize_resource_locks.py"),
        f"--port={port}",
        f"--host={host}",
    ]

    if track_autogdb:
        cmd.append("--track-autogdb")

    logger.info(f"启动可视化服务器: {' '.join(cmd)}")

    # 启动服务器进程
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    # 等待服务器启动
    time.sleep(3)

    if process.poll() is not None:
        # 如果进程已退出，输出错误信息
        out, err = process.communicate()
        logger.error(f"服务器启动失败: {err}")
        raise RuntimeError(f"可视化服务器启动失败: {err}")

    logger.info(f"可视化服务器已启动，访问 http://{host}:{port}")
    return process


async def run_analysis_with_visualization(
    binary_path: str,
    analysis_options: Optional[Dict[str, Any]] = None,
    server_port: int = 8050,
    server_host: str = "localhost",
):
    """
    使用可视化工具运行分析

    Args:
        binary_path: 要分析的二进制文件路径
        analysis_options: 分析选项
        server_port: 可视化服务器端口
        server_host: 可视化服务器主机
    """
    # 确保二进制文件存在
    if not os.path.exists(binary_path):
        raise FileNotFoundError(f"找不到文件: {binary_path}")

    # 默认分析选项
    options = analysis_options or {
        "enable_tracing": True,
        "max_trace_depth": 10,
        "trace_timeout": 30,
    }

    # 启动可视化服务器
    server_process = await start_visualization_server(port=server_port, host=server_host)

    try:
        # 创建启用可视化的 AutoGDBEngine
        config = {
            "enable_visualization": True,  # 启用可视化
            "server_port": 8888,  # GDB 服务器端口
            "timeout": 120,  # 分析超时时间
        }

        logger.info("创建启用可视化的 AutoGDBEngine 实例")

        # 使用异步上下文管理器创建并管理引擎
        async with AutoGDBEngine(config) as engine:
            logger.info(f"开始分析 {binary_path}")

            # 确定文件类型
            file_type = "elf"
            if binary_path.endswith(".apk"):
                file_type = "apk"
            elif binary_path.endswith(".so"):
                file_type = "so"
            elif binary_path.endswith(".exe") or binary_path.endswith(".dll"):
                file_type = "pe"

            # 执行分析并获取结果
            result = await engine.analyze(
                file_path=binary_path, file_type=file_type, options=options
            )

            logger.info(f"分析完成，获取到 {len(result)} 个结果字段")

            # 显示性能数据
            perf_data = result.get("metadata", {}).get("performance", {})
            if perf_data:
                logger.info("性能数据:")
                for key, value in perf_data.items():
                    if isinstance(value, (int, float)):
                        logger.info(f"  - {key}: {value:.3f} 秒")

            return result

    except Exception as e:
        logger.error(f"分析过程中出错: {e!s}")
        raise
    finally:
        # 终止可视化服务器
        if server_process:
            logger.info("终止可视化服务器...")
            server_process.terminate()
            try:
                server_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_process.kill()
                logger.warning("强制终止服务器进程")


async def run_mock_analysis(count: int = 3, delay: int = 5) -> None:
    """
    运行模拟分析，适用于测试和演示

    Args:
        count: 模拟分析次数
        delay: 分析之间的延迟(秒)
    """
    # 模拟二进制文件
    sample_binaries = [
        "/tmp/sample1.elf",
        "/tmp/sample2.elf",
        "/tmp/sample3.so",
        "/tmp/sample4.apk",
        "/tmp/sample5.exe",
    ]

    # 创建启用可视化的 AutoGDBEngine
    config = {"enable_visualization": True, "mock_mode": True}  # 启用可视化  # 启用模拟模式

    logger.info(f"模拟运行 {count} 次分析...")

    for i in range(count):
        # 随机选择一个二进制文件
        binary_path = random.choice(sample_binaries)
        file_type = os.path.splitext(binary_path)[1][1:]
        if file_type == "":
            file_type = "elf"

        logger.info(f"模拟分析 {i + 1}/{count}: {binary_path} ({file_type})")

        # 创建引擎实例
        async with AutoGDBEngine(config) as engine:
            # 模拟分析过程
            options = {
                "enable_tracing": True,
                "max_trace_depth": random.randint(5, 15),
                "trace_timeout": random.randint(10, 40),
                "mock_run": True,
            }

            # 执行分析
            await engine.analyze(file_path=binary_path, file_type=file_type, options=options)

        # 等待指定时间
        if i < count - 1:
            logger.info(f"等待 {delay} 秒后运行下一次分析...")
            await asyncio.sleep(delay)

    logger.info("所有模拟分析已完成")


async def main() -> None:
    """主函数"""
    parser = argparse.ArgumentParser(
        description="AsyncResourceManager 与 AutoGDBEngine 可视化集成示例"
    )
    parser.add_argument("--binary", type=str, help="要分析的二进制文件路径")
    parser.add_argument("--port", type=int, default=8050, help="可视化服务器端口")
    parser.add_argument("--host", type=str, default="localhost", help="可视化服务器主机")
    parser.add_argument("--mock", action="store_true", help="使用模拟模式")
    parser.add_argument("--mock-count", type=int, default=3, help="模拟模式下的分析次数")
    parser.add_argument("--mock-delay", type=int, default=5, help="模拟模式下分析间的延迟(秒)")

    args = parser.parse_args()

    if args.mock:
        # 只启动可视化服务器
        server_process = await start_visualization_server(port=args.port, host=args.host)

        try:
            # 运行模拟分析
            await run_mock_analysis(count=args.mock_count, delay=args.mock_delay)

            # 保持服务器运行一段时间
            logger.info("模拟分析完成，服务器将继续运行 30 秒...")
            await asyncio.sleep(30)

        finally:
            # 终止服务器
            server_process.terminate()
            try:
                server_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_process.kill()

    elif args.binary:
        # 使用文件路径运行分析
        result = await run_analysis_with_visualization(
            binary_path=args.binary, server_port=args.port, server_host=args.host
        )

        # 打印分析结果摘要
        print("\n分析结果摘要:")
        if "functions" in result:
            print(f"- 函数数量: {len(result['functions'])}")
        if "strings" in result:
            print(f"- 字符串数量: {len(result['strings'])}")
        if "memory_map" in result:
            print(f"- 内存映射区域: {len(result['memory_map'])}")
        if "execution_trace" in result:
            print(f"- 执行轨迹长度: {len(result['execution_trace'])}")

    else:
        parser.print_help()


if __name__ == "__main__":
    # 运行主异步函数
    asyncio.run(main())
