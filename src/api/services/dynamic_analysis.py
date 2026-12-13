import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
import asyncio
import json
import logging
import os
import time
from datetime import UTC, datetime
from typing import Any, Dict, List, Optional

import aiohttp
from sqlalchemy.orm import Session

from .. import schemas
from ..handlers import models
from .config import analysis_config


# 配置日志
logger = logging.getLogger(__name__)


async def start_dynamic_analysis_task(
    db: Session,
    file_id: int,
    analysis_id: int,
    file_path: str,
    file_type: str,
    config: Dict[str, Any],
) -> None:
    """启动动态分析后台任务

    Args:
        db: 数据库会话
        file_id: 文件ID
        analysis_id: 分析ID
        file_path: 文件路径
        file_type: 文件类型
        config: 动态分析配置选项
    """
    logger.info(f"启动动态分析任务: file_id={file_id}, analysis_id={analysis_id}")

    # 更新分析状态为处理中
    analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if analysis:
        analysis.status = "processing"
        analysis.progress = 5
        db.commit()

    try:
        # 创建请求数据
        request_data = {
            "file_id": file_id,
            "analysis_id": analysis_id,
            "file_path": file_path,
            "file_type": file_type,
            "engine": "frida_dynamic",
            "analysis_type": "dynamic",
            "options": config,
            "callback_url": f"{os.getenv('API_URL', 'http://localhost:8000')}/analysis/callback/{analysis_id}",
        }

        # 获取分析引擎URL
        engine_url = f"{analysis_config.analysis_engine_url}/dynamic/analyze"

        # 发送请求到分析引擎
        async with aiohttp.ClientSession() as session:
            async with session.post(engine_url, json=request_data) as response:
                if response.status != 200:
                    error_text = await response.text()
                    raise Exception(f"动态分析引擎返回错误: {response.status} - {error_text}")

                result = await response.json()
                logger.info(f"动态分析任务已提交: {result}")

                # 更新任务ID和状态
                if analysis:
                    analysis.task_id = result.get("task_id")
                    analysis.progress = 10
                    db.commit()

                # 开始轮询分析状态
                await poll_dynamic_analysis_status(db, analysis_id, result.get("task_id"))

    except Exception as e:
        logger.error(f"启动动态分析任务失败: {e!s}", exc_info=True)
        if analysis:
            analysis.status = "failed"
            analysis.error_message = str(e)
            analysis.end_time = datetime.now(UTC)
            db.commit()


async def poll_dynamic_analysis_status(db: Session, analysis_id: int, task_id: str) -> None:
    """轮询动态分析状态

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        task_id: 任务ID
    """
    status_url = f"{analysis_config.analysis_engine_url}/dynamic/status/{task_id}"
    max_attempts = 30  # 最大尝试次数
    retry_interval = 10  # 重试间隔(秒)

    for attempt in range(max_attempts):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(status_url) as response:
                    if response.status != 200:
                        logger.warning(f"获取动态分析状态失败: {response.status}")
                        await asyncio.sleep(retry_interval)
                        continue

                    status_data = await response.json()

                    # 获取分析记录
                    analysis = (
                        db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
                    )
                    if not analysis:
                        logger.error(f"分析记录不存在: analysis_id={analysis_id}")
                        return

                    # 更新进度
                    analysis.progress = status_data.get("progress", analysis.progress)

                    # 处理状态
                    status = status_data.get("status")
                    if status == "completed":
                        # 获取结果并保存
                        await fetch_and_save_dynamic_results(db, analysis_id, task_id)
                        return
                    if status == "failed":
                        analysis.status = "failed"
                        analysis.error_message = status_data.get("error", "动态分析失败")
                        analysis.end_time = datetime.now(UTC)
                        db.commit()
                        return

                    # 继续等待
                    db.commit()
                    await asyncio.sleep(retry_interval)

        except Exception as e:
            logger.error(f"轮询动态分析状态失败: {e!s}", exc_info=True)
            await asyncio.sleep(retry_interval)

    # 超过最大尝试次数，将状态更新为失败
    analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if analysis:
        analysis.status = "failed"
        analysis.error_message = "动态分析超时"
        analysis.end_time = datetime.now(UTC)
        db.commit()


async def fetch_and_save_dynamic_results(db: Session, analysis_id: int, task_id: str) -> None:
    """获取并保存动态分析结果

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        task_id: 任务ID
    """
    results_url = f"{analysis_config.analysis_engine_url}/dynamic/results/{task_id}"

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(results_url) as response:
                if response.status != 200:
                    raise Exception(f"获取动态分析结果失败: {response.status}")

                results_data = await response.json()

                # 获取分析记录
                analysis = (
                    db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
                )
                if not analysis:
                    logger.error(f"分析记录不存在: analysis_id={analysis_id}")
                    return

                # 保存结果文件
                result_dir = os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results")
                os.makedirs(result_dir, exist_ok=True)
                result_path = os.path.join(result_dir, f"dynamic_analysis_{analysis_id}.json")

                with open(result_path, "w", encoding="utf-8") as f:
                    json.dump(results_data, f, ensure_ascii=False, indent=2)

                # 更新分析记录
                analysis.status = "completed"
                analysis.result_path = result_path
                analysis.progress = 100
                analysis.end_time = datetime.now(UTC)
                db.commit()

                logger.info(f"动态分析完成并保存结果: analysis_id={analysis_id}")

                # 保存重要发现到数据库（API调用、行为特征等）
                save_dynamic_analysis_findings(db, analysis_id, results_data)

    except Exception as e:
        logger.error(f"获取并保存动态分析结果失败: {e!s}", exc_info=True)

        # 更新分析状态为失败
        analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
        if analysis:
            analysis.status = "failed"
            analysis.error_message = f"获取分析结果失败: {e!s}"
            analysis.end_time = datetime.now(UTC)
            db.commit()


def save_dynamic_analysis_findings(
    db: Session, analysis_id: int, results_data: Dict[str, Any]
) -> None:
    """保存动态分析的重要发现到数据库

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        results_data: 分析结果数据
    """
    try:
        # 保存行为特征（转换为漏洞记录）
        if "dynamic_analysis" in results_data and "behaviors" in results_data["dynamic_analysis"]:
            behaviors = results_data["dynamic_analysis"]["behaviors"]

            for behavior in behaviors:
                # 将行为转换为漏洞记录
                vuln = models.Vulnerability(
                    analysis_id=analysis_id,
                    type=behavior.get("type", "unknown"),
                    severity=behavior.get("severity", "Info"),
                    description=behavior.get("description", ""),
                    address=None,  # 动态分析通常没有静态地址
                    confidence="Medium",
                    metadata_json=json.dumps(behavior.get("details", {})),
                )
                db.add(vuln)

            # 提交变更
            db.commit()
            logger.info(f"已保存 {len(behaviors)} 个动态行为特征: analysis_id={analysis_id}")

    except Exception as e:
        logger.error(f"保存动态分析发现时出错: {e!s}", exc_info=True)
