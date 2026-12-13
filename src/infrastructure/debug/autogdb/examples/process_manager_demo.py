#!/usr/bin/env python3
"""
AutoGDB进程管理器使用示例

本脚本演示如何使用AutoGDB进程管理器创建、监控和管理GDB进程。
包括基本流程、输出处理、资源锁定和异常处理的完整示例。
"""

import asyncio
import logging
import os
import sys
import tempfile
import time
from pathlib import Path


# 添加项目根目录到Python路径
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../")))

from typing import Any

# 导入AutoGDB进程管理器
# 导入异常类型
from src.infrastructure.debug.autogdb.exceptions import (
    EnvironmentException,
    ProcessException,
    ResourceException,
    TimeoutException,
)
from src.infrastructure.debug.autogdb.process_manager import (
    AutoGDBProcessType,
    GDBProcessConfig,
    ProcessPriority,
    autogdb_process_manager,
)


# 配置日志
logging.basicConfig(
    level=logging.DEBUG, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("ProcessManagerDemo")


# 创建一个示例二进制文件用于测试
def create_sample_binary(output_dir: Any) -> Any:
    """创建一个简单的ELF格式二进制文件用于测试"""
    binary_path = os.path.join(output_dir, "sample_binary")
    with open(binary_path, "wb") as f:
        # 写入简单的ELF头部
        f.write(b"\x7fELF\x01\x01\x01\x00")
        # 添加一些随机数据
        f.write(os.urandom(100))

    logger.info(f"创建示例二进制文件: {binary_path}")
    return binary_path


# 定义GDB输出回调函数
def gdb_output_callback(line: Any, is_stderr: bool = False) -> None:
    """处理GDB输出的回调函数"""
    prefix = "[GDB]" if not is_stderr else "[GDB-ERROR]"
    logger.info(f"{prefix} {line}")


# 基本GDB进程创建和管理演示
async def basic_process_demo(binary_path: Any, output_dir: Any) -> None:
    """演示基本的GDB进程创建和管理流程"""
    logger.info("==== 基本GDB进程管理演示 ====")

    try:
        # 创建GDB进程配置
        config = GDBProcessConfig(
            binary_path=binary_path,
            output_dir=output_dir,
            gdb_path="gdb",
            commands=["info target", "bt", "quit"],
            timeout=30.0,
            output_callback=gdb_output_callback,
        )

        # 创建GDB进程
        logger.info("创建GDB进程...")
        process_id = await autogdb_process_manager.create_gdb_process(
            config=config, process_type=AutoGDBProcessType.GDB_CLIENT, external_id="demo_gdb_1"
        )

        logger.info(f"GDB进程已创建: {process_id}")

        # 监控进程状态
        while True:
            status = autogdb_process_manager.get_process_status(process_id)
            logger.info(f"进程状态: {status}")

            if status != "RUNNING":
                break

            await asyncio.sleep(1)

        # 获取进程输出
        stdout, stderr = autogdb_process_manager.get_process_output(process_id)
        logger.info(f"进程输出行数: {len(stdout)} (stdout), {len(stderr)} (stderr)")

        # 查看进程管理器统计信息
        stats = autogdb_process_manager.get_stats()
        logger.info(f"进程管理器统计: {stats}")

    except ProcessException as e:
        logger.error(f"进程异常: {e}")
    except EnvironmentException as e:
        logger.error(f"环境异常: {e}")
    except Exception as e:
        logger.error(f"未预期的异常: {e}")


# 并行进程管理演示
async def parallel_process_demo(binary_path: Any, output_dir: Any) -> None:
    """演示并行GDB进程管理"""
    logger.info("==== 并行GDB进程管理演示 ====")

    process_ids = []

    try:
        # 创建多个GDB进程
        for i in range(3):
            # 为每个进程创建一个配置
            config = GDBProcessConfig(
                binary_path=binary_path,
                output_dir=output_dir,
                gdb_path="gdb",
                commands=["info target", f"echo Process {i}\\n", "quit"],
                priority=ProcessPriority.NORMAL,
                output_callback=lambda line, is_stderr=False, idx=i: logger.info(
                    f"[GDB-{idx}] {line}" + (" (stderr)" if is_stderr else "")
                ),
            )

            # 创建进程
            process_id = await autogdb_process_manager.create_gdb_process(
                config=config, external_id=f"demo_gdb_{i}"
            )

            process_ids.append(process_id)
            logger.info(f"已创建进程 {i}: {process_id}")

        # 等待所有进程完成
        while any(
            autogdb_process_manager.get_process_status(pid) == "RUNNING" for pid in process_ids
        ):
            await asyncio.sleep(1)

        # 获取所有进程的输出
        for i, pid in enumerate(process_ids):
            stdout, stderr = autogdb_process_manager.get_process_output(pid)
            logger.info(f"进程 {i} 输出: {len(stdout)} stdout 行, {len(stderr)} stderr 行")

    except Exception as e:
        logger.error(f"并行处理异常: {e}")
    finally:
        # 确保所有进程都被终止
        for pid in process_ids:
            try:
                await autogdb_process_manager.terminate_process(pid)
            except Exception as e:
                logger.warning(f"终止进程 {pid} 时出错: {e}")


# 异常处理演示
async def error_handling_demo(output_dir: Any) -> None:
    """演示各种错误情况和异常处理"""
    logger.info("==== 异常处理演示 ====")

    try:
        # 测试1: 使用不存在的二进制文件
        logger.info("测试1: 使用不存在的二进制文件")
        config1 = GDBProcessConfig(
            binary_path="/nonexistent/binary", output_dir=output_dir, gdb_path="gdb"
        )

        try:
            await autogdb_process_manager.create_gdb_process(config1)
        except EnvironmentException as e:
            logger.info(f"成功捕获环境异常: {e}")

        # 测试2: 使用不存在的GDB
        logger.info("测试2: 使用不存在的GDB路径")
        config2 = GDBProcessConfig(
            binary_path=os.path.join(output_dir, "sample_binary"),
            output_dir=output_dir,
            gdb_path="/nonexistent/gdb",
        )

        try:
            await autogdb_process_manager.create_gdb_process(config2)
        except ProcessException as e:
            logger.info(f"成功捕获进程异常: {e}")

        # 测试3: 终止不存在的进程
        logger.info("测试3: 终止不存在的进程")
        result = await autogdb_process_manager.terminate_process("nonexistent_process")
        logger.info(f"终止不存在的进程结果: {result}")

    except Exception as e:
        logger.error(f"未预期的异常: {e}")


# 资源锁定演示
async def resource_locking_demo(binary_path: Any, output_dir: Any) -> None:
    """演示资源锁定功能"""
    logger.info("==== 资源锁定演示 ====")

    # 创建资源ID
    resource_id = f"file:{binary_path}"

    try:
        # 获取资源锁
        logger.info(f"尝试获取资源锁: {resource_id}")
        lock_id = await autogdb_process_manager.acquire_resource_lock(
            resource_id=resource_id, mode="exclusive", resource_type="file", timeout=5.0
        )

        logger.info(f"成功获取资源锁: {lock_id}")

        try:
            # 使用锁定的资源
            config = GDBProcessConfig(
                binary_path=binary_path,
                output_dir=output_dir,
                gdb_path="gdb",
                commands=["info target", "quit"],
            )

            process_id = await autogdb_process_manager.create_gdb_process(
                config=config, external_id="locked_resource_process"
            )

            logger.info(f"使用锁定资源的进程: {process_id}")

            # 等待进程完成
            while autogdb_process_manager.get_process_status(process_id) == "RUNNING":
                await asyncio.sleep(0.5)

            # 获取输出
            stdout, _ = autogdb_process_manager.get_process_output(process_id)
            logger.info(f"使用锁定资源的进程输出: {len(stdout)} 行")

        finally:
            # 释放资源锁
            logger.info(f"释放资源锁: {lock_id}")
            await autogdb_process_manager.release_resource_lock(lock_id)

    except ResourceException as e:
        logger.error(f"资源异常: {e}")
    except TimeoutException as e:
        logger.error(f"超时异常: {e}")
    except Exception as e:
        logger.error(f"未预期的异常: {e}")


# 清理演示
async def cleanup_demo() -> None:
    """演示资源清理"""
    logger.info("==== 清理演示 ====")

    # 获取清理前的统计信息
    before_stats = autogdb_process_manager.get_stats()
    logger.info(f"清理前统计: {before_stats}")

    # 执行清理
    cleanup_result = await autogdb_process_manager.cleanup()
    logger.info(f"清理结果: {cleanup_result}")

    # 获取清理后的统计信息
    after_stats = autogdb_process_manager.get_stats()
    logger.info(f"清理后统计: {after_stats}")


# 主函数
async def main() -> None:
    """主函数，运行所有演示"""
    logger.info("===== AutoGDB进程管理器使用示例 =====")

    # 创建临时目录
    with tempfile.TemporaryDirectory() as temp_dir:
        logger.info(f"创建临时目录: {temp_dir}")

        # 创建示例二进制文件
        binary_path = create_sample_binary(temp_dir)

        # 运行演示
        await basic_process_demo(binary_path, temp_dir)
        await parallel_process_demo(binary_path, temp_dir)
        await error_handling_demo(temp_dir)
        await resource_locking_demo(binary_path, temp_dir)
        await cleanup_demo()

    logger.info("演示完成！")


# 运行主函数
if __name__ == "__main__":
    try:
        # 运行主函数（Python 3.13兼容）
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("用户中断演示")
    except Exception as e:
        logger.error(f"演示过程中出错: {e}")
    finally:
        # 清理所有资源
        try:
            loop.run_until_complete(autogdb_process_manager.cleanup())
        except Exception as e:
            logger.error(f"清理资源时出错: {e}")
