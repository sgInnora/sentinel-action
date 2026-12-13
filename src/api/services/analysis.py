import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
Analysis service functions for processing analysis tasks
"""
import asyncio
import json
import logging
import os
from datetime import UTC, datetime
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from ..handlers.models import Analysis, File, Function, StringData, Vulnerability
from ..schemas import AnalysisStatus, AnalysisType
from .websocket import manager


# 配置日志
logger = logging.getLogger(__name__)

# 分析引擎API URL
ANALYSIS_ENGINE_URL = os.getenv("ANALYSIS_ENGINE_URL", "http://localhost:8001")


async def process_analysis_task(
    file_id: int,
    analysis_id: int,
    batch_id: Optional[str] = None,
    config: Optional[Dict[str, Any]] = None,
) -> None:
    """
    处理分析任务

    Args:
        file_id: 文件ID
        analysis_id: 分析ID
        batch_id: 批处理ID (如果是批处理的一部分)
        config: 分析配置
    """
    # 导入Session类 (修: 原 `from ..database` = src.api.database 不存在 ModuleNotFoundError)
    from ..handlers.database import SessionLocal

    # 创建数据库会话 (独立 session, 不依赖调用方 request-scoped db)
    db = SessionLocal()

    try:
        # 获取分析记录
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            logger.error(f"分析记录不存在: analysis_id={analysis_id}")
            return

        # 获取文件记录
        file = db.query(File).filter(File.id == file_id).first()
        if not file:
            logger.error(f"文件记录不存在: file_id={file_id}")
            # 更新分析状态为失败
            update_analysis_status(
                db, analysis_id, AnalysisStatus.FAILED, error_message="文件不存在"
            )
            return

        # 获取文件路径 (修: File ORM 无 filepath 列; saved_path 已存 upload 写入的完整 resolved 路径)
        file_path = file.saved_path
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            # 更新分析状态为失败
            update_analysis_status(
                db, analysis_id, AnalysisStatus.FAILED, error_message="文件不存在于存储中"
            )
            return

        # 更新分析状态为处理中
        update_analysis_status(db, analysis_id, AnalysisStatus.PROCESSING, progress=5)
        await manager.send_analysis_update(analysis_id, 5, "processing", "分析任务已开始")

        # in-process full_scan — 替换死路径 HTTP localhost:8001 (分析引擎微服务从未实现,
        # curl HTTP 000; 真实分析架构 = full_scan in-process, 复用 SaaS L3 的 execute_l3_scan)。
        # 注: config(engines/enable_ai/depth) 在此路径被忽略 — full_scan 确定性跑 675 工具。
        from .l3_executor import execute_l3_scan

        # file_type(扩展名) → full_scan file_format
        _FMT_MAP = {
            "so": "elf",
            "elf": "elf",
            "exe": "pe",
            "dll": "pe",
            "pe": "pe",
            "macho": "macho",
            "dylib": "macho",  # dylib 是 Mach-O, 不可 fallback 到 apk
            "bin": "elf",
        }
        # _convert_findings 已把 confidence str→float(_CONF_MAP), 反向映射回 Vulnerability.confidence(Column(String))
        _CONF_BACK = {0.9: "High", 0.6: "Medium", 0.3: "Low", 0.2: "Info"}
        fmt = _FMT_MAP.get((file.file_type or "").lower(), "apk")

        # 进度心跳 (full_scan 10-60min 无逐工具回调, 心跳保持连接)
        progress_task = asyncio.create_task(send_progress_updates(analysis_id, batch_id))
        try:
            update_analysis_status(db, analysis_id, AnalysisStatus.PROCESSING, progress=10)
            await manager.send_analysis_update(
                analysis_id, 10, "processing", "正在执行深度扫描(675工具)..."
            )

            logger.info("in-process full_scan 开始: analysis_id=%s fmt=%s", analysis_id, fmt)
            # to_thread: execute_l3_scan 内部 asyncio.run(sentinel_full_scan) 需独立线程(避免嵌套 loop)
            result = await asyncio.to_thread(execute_l3_scan, file_path, fmt)

            update_analysis_status(db, analysis_id, AnalysisStatus.PROCESSING, progress=80)

            # 字段映射: full_scan findings_unified.json → Vulnerability ORM (Column(String) 约定)
            adapted = []
            for fnd in result.get("findings", []):
                adapted.append(
                    {
                        "type": fnd.get("title")
                        or fnd.get("type")
                        or "unknown",  # findings 无 type, 用 title
                        "severity": (
                            fnd.get("severity") or "Info"
                        ).capitalize(),  # lowercase → TitleCase
                        "description": fnd.get("description", ""),
                        "address": fnd.get("address") or fnd.get("file_path"),
                        "confidence": _CONF_BACK.get(
                            fnd.get("confidence", 0.5), "Medium"
                        ),  # float → String
                        "details": {
                            k: v
                            for k, v in fnd.items()
                            if k
                            not in (
                                "title",
                                "type",
                                "severity",
                                "description",
                                "address",
                                "confidence",
                                "file_path",
                            )
                        },  # save_vulnerabilities 将 details → json.dumps → metadata_json 列
                    }
                )
            if adapted:
                save_vulnerabilities(db, analysis_id, adapted)

            # result_path 必须写 JSON (analysis_management.py:114 做 json.load; 写 markdown → JSONDecodeError 500)
            result_dir = os.path.join(
                os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), str(analysis_id)
            )
            os.makedirs(result_dir, exist_ok=True)
            result_file = os.path.join(result_dir, "analysis_result.json")
            with open(result_file, "w", encoding="utf-8") as _rf:
                json.dump(
                    {
                        "findings": adapted,
                        "succeeded": result.get("succeeded", 0),
                        "total_tools": result.get("total_tools", 0),
                        "duration_seconds": result.get("duration_seconds", 0),
                        # Top1 ASPM: keep lifecycle snapshot with analysis result JSON
                        "vuln_lifecycle": result.get("vuln_lifecycle") or {},
                    },
                    _rf,
                    indent=2,
                )
            # also drop a sibling lifecycle file for CLI/UI consumers
            try:
                _lc = result.get("vuln_lifecycle") or {}
                if _lc:
                    with open(
                        os.path.join(result_dir, "vuln_lifecycle.json"),
                        "w",
                        encoding="utf-8",
                    ) as _lf:
                        json.dump(_lc, _lf, indent=2, ensure_ascii=False, default=str)
            except OSError as _e:
                logger.warning("write vuln_lifecycle.json failed: %s", _e)
            _ana = db.query(Analysis).filter(Analysis.id == analysis_id).first()
            if _ana:
                _ana.result_path = result_file
                db.commit()

            # security_report.md 另写, 不赋给 result_path (须保持 JSON)
            if result.get("final_report"):
                with open(
                    os.path.join(result_dir, "security_report.md"), "w", encoding="utf-8"
                ) as _mf:
                    _mf.write(result["final_report"])

            _final = (
                AnalysisStatus.COMPLETED
                if result.get("succeeded", 0) > 0
                else AnalysisStatus.FAILED
            )
            update_analysis_status(db, analysis_id, _final, progress=100)
            await manager.send_analysis_update(analysis_id, 100, str(_final), "分析完成")
            if batch_id:
                await send_batch_update(db, batch_id)

        except Exception as e:
            logger.error("in-process full_scan 失败: %s", e)
            update_analysis_status(
                db,
                analysis_id,
                AnalysisStatus.FAILED,
                error_message=f"full_scan 失败: {e!s}",
            )
            await manager.send_analysis_update(analysis_id, 0, "failed", f"分析失败: {e!s}")
        finally:
            # cancel 移入 finally: 原代码在 except 后取消, inner except 内 send 抛出会跳过 cancel → task 泄漏
            progress_task.cancel()
            try:
                await progress_task
            except asyncio.CancelledError:
                pass

    except Exception as e:
        logger.error(f"处理分析任务失败: {e!s}")
        # 更新分析状态为失败
        try:
            update_analysis_status(
                db, analysis_id, AnalysisStatus.FAILED, error_message=f"处理分析任务失败: {e!s}"
            )
            await manager.send_analysis_update(analysis_id, 0, "failed", f"分析失败: {e!s}")
        except Exception:
            pass
    finally:
        db.close()


async def poll_analysis_status(
    db: Session, analysis_id: int, task_id: Optional[str], batch_id: Optional[str]
) -> None:
    """
    轮询分析状态

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        task_id: 任务ID
        batch_id: 批处理ID
    """
    max_retries = 120  # 最大重试次数（2小时，每分钟一次）
    retry_interval = 60  # 重试间隔（秒）

    for i in range(max_retries):
        try:
            # 如果有任务ID，使用任务ID查询状态
            if task_id:
                async with httpx.AsyncClient() as client:
                    response = await client.get(
                        f"{ANALYSIS_ENGINE_URL}/status/{task_id}", timeout=10.0
                    )

                    if response.status_code == 200:
                        status_data = response.json()
                        status = status_data.get("status")
                        progress = status_data.get("progress", 0.0) * 100
                        message = status_data.get("message", "")

                        logger.info(
                            f"分析状态: analysis_id={analysis_id}, status={status}, progress={progress}"
                        )

                        # 更新分析状态
                        update_analysis_status(db, analysis_id, status, progress=int(progress))
                        await manager.send_analysis_update(
                            analysis_id, int(progress), status, message
                        )

                        # 如果分析完成或失败，退出轮询
                        if status in ["completed", "failed"]:
                            if status == "completed":
                                # 获取分析结果
                                await fetch_analysis_results(db, analysis_id, task_id)

                            # 发送批处理更新
                            if batch_id:
                                await send_batch_update(db, batch_id)

                            return
            else:
                # 查询分析记录状态
                analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
                if not analysis:
                    logger.error(f"分析记录不存在: analysis_id={analysis_id}")
                    return

                # 如果分析已完成或失败，退出轮询
                if analysis.status in ["completed", "failed", "canceled"]:
                    # 发送批处理更新
                    if batch_id:
                        await send_batch_update(db, batch_id)

                    return

                # 发送进度更新
                await manager.send_analysis_update(analysis_id, analysis.progress, analysis.status)

            # 等待重试间隔
            await asyncio.sleep(retry_interval)

        except Exception as e:
            logger.error(f"轮询分析状态失败: {e!s}")
            await asyncio.sleep(retry_interval)

    # 超过最大重试次数，更新分析状态为失败
    update_analysis_status(db, analysis_id, AnalysisStatus.FAILED, error_message="分析超时")
    await manager.send_analysis_update(analysis_id, 0, "failed", "分析超时")

    # 发送批处理更新
    if batch_id:
        await send_batch_update(db, batch_id)


async def fetch_analysis_results(db: Session, analysis_id: int, task_id: str) -> None:
    """
    获取分析结果

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        task_id: 任务ID
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(f"{ANALYSIS_ENGINE_URL}/results/{task_id}", timeout=30.0)

            if response.status_code != 200:
                logger.error(f"获取分析结果失败: status_code={response.status_code}")
                return

            result_data = response.json()

            # 创建结果目录
            result_dir = os.path.join(
                os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), str(analysis_id)
            )
            os.makedirs(result_dir, exist_ok=True)

            # 保存结果文件
            result_file = os.path.join(result_dir, "analysis_result.json")
            with open(result_file, "w", encoding="utf-8") as f:
                json.dump(result_data, f, indent=2)

            # 更新分析结果路径
            analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
            if analysis:
                analysis.result_path = result_file
                db.commit()

            # 保存函数信息
            if "functions" in result_data:
                save_functions(db, analysis_id, result_data["functions"])

            # 保存字符串信息
            if "strings" in result_data:
                save_strings(db, analysis_id, result_data["strings"])

            # 保存漏洞信息
            if "vulnerabilities" in result_data:
                save_vulnerabilities(db, analysis_id, result_data["vulnerabilities"])

    except Exception as e:
        logger.error(f"获取分析结果失败: {e!s}")


def update_analysis_status(
    db: Session,
    analysis_id: int,
    status: AnalysisStatus,
    progress: Optional[int] = None,
    error_message: Optional[str] = None,
) -> None:
    """
    更新分析状态

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        status: 分析状态
        progress: 进度百分比(0-100)
        error_message: 错误消息
    """
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        logger.error(f"分析记录不存在: analysis_id={analysis_id}")
        return

    # 更新状态
    analysis.status = status

    # 更新进度
    if progress is not None:
        analysis.progress = progress

    # 更新错误消息
    if error_message:
        analysis.error_message = error_message

    # 如果状态为完成或失败，设置结束时间
    if status in [AnalysisStatus.COMPLETED, AnalysisStatus.FAILED, AnalysisStatus.CANCELED]:
        analysis.end_time = datetime.now(UTC)

    # 提交更新
    db.commit()


def save_functions(db: Session, analysis_id: int, functions: List[Dict[str, Any]]) -> None:
    """
    保存函数信息

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        functions: 函数列表
    """
    for func_data in functions:
        function = Function(
            analysis_id=analysis_id,
            name=func_data.get("name", ""),
            address=func_data.get("address", ""),
            size=func_data.get("size", 0),
            complexity=func_data.get("complexity", 1.0),
            is_library=func_data.get("is_library", False),
            ai_annotation=func_data.get("ai_annotation"),
        )
        db.add(function)

    db.commit()


def save_strings(db: Session, analysis_id: int, strings: List[Dict[str, Any]]) -> None:
    """
    保存字符串信息

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        strings: 字符串列表
    """
    for string_data in strings:
        string = StringData(
            analysis_id=analysis_id,
            value=string_data.get("value", ""),
            address=string_data.get("address", ""),
        )
        db.add(string)

    db.commit()


def save_vulnerabilities(
    db: Session, analysis_id: int, vulnerabilities: List[Dict[str, Any]]
) -> None:
    """
    保存漏洞信息

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        vulnerabilities: 漏洞列表
    """
    for vuln_data in vulnerabilities:
        # 如果有函数地址，查找对应的函数ID
        function_id = None
        function_address = vuln_data.get("function_address")
        if function_address:
            function = (
                db.query(Function)
                .filter(Function.analysis_id == analysis_id, Function.address == function_address)
                .first()
            )
            if function:
                function_id = function.id

        vuln = Vulnerability(
            analysis_id=analysis_id,
            type=vuln_data.get("type", "unknown"),
            severity=vuln_data.get("severity", "Info"),
            description=vuln_data.get("description", ""),
            function_id=function_id,
            address=vuln_data.get("address"),
            confidence=vuln_data.get("confidence", "Medium"),
            metadata_json=(
                json.dumps(vuln_data.get("details", {})) if "details" in vuln_data else None
            ),
        )
        db.add(vuln)

    db.commit()


async def send_progress_updates(analysis_id: int, batch_id: Optional[str] = None) -> None:
    """
    定期发送进度更新

    Args:
        analysis_id: 分析ID
        batch_id: 批处理ID
    """
    try:
        # 导入Session类 (修: 原 `from ..database` = src.api.database 不存在)
        from ..handlers.database import SessionLocal

        while True:
            try:
                # 创建数据库会话
                db = SessionLocal()

                # 查询分析记录
                analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
                if not analysis:
                    logger.error(f"分析记录不存在: analysis_id={analysis_id}")
                    return

                # 如果分析已完成或失败，退出更新
                if analysis.status in [
                    AnalysisStatus.COMPLETED,
                    AnalysisStatus.FAILED,
                    AnalysisStatus.CANCELED,
                ]:
                    # 发送最终状态更新
                    await manager.send_analysis_update(
                        analysis_id,
                        analysis.progress,
                        analysis.status,
                        "分析已"
                        + ("完成" if analysis.status == AnalysisStatus.COMPLETED else "失败"),
                    )

                    # 发送批处理更新
                    if batch_id:
                        await send_batch_update(db, batch_id)

                    return

                # 发送进度更新
                await manager.send_analysis_update(
                    analysis_id,
                    analysis.progress,
                    analysis.status,
                    f"分析进行中... {analysis.progress}%",
                )

                # 发送批处理更新
                if batch_id:
                    await send_batch_update(db, batch_id)

            except Exception as e:
                logger.error(f"发送进度更新失败: {e!s}")
            finally:
                db.close()

            # 等待30秒
            await asyncio.sleep(30)
    except asyncio.CancelledError:
        logger.info(f"进度更新任务已取消: analysis_id={analysis_id}")
        # 正常退出
        return


async def send_batch_update(db: Session, batch_id: str) -> None:
    """
    发送批处理更新

    Args:
        db: 数据库会话
        batch_id: 批处理ID
    """
    try:
        # 查询该批次下的所有分析任务
        analyses = db.query(Analysis).filter(Analysis.batch_id == batch_id).all()

        if not analyses:
            logger.error(f"批量任务不存在: batch_id={batch_id}")
            return

        # 计算总体进度
        total_analyses = len(analyses)
        completed = sum(
            1
            for a in analyses
            if a.status
            in [AnalysisStatus.COMPLETED, AnalysisStatus.FAILED, AnalysisStatus.CANCELED]
        )
        total_progress = (
            sum(a.progress for a in analyses) / total_analyses if total_analyses > 0 else 0
        )

        # 统计各状态任务数量
        status_counts = {}
        for a in analyses:
            if a.status not in status_counts:
                status_counts[a.status] = 0
            status_counts[a.status] += 1

        # 确定整体状态
        if all(a.status == AnalysisStatus.COMPLETED for a in analyses):
            overall_status = "completed"
        elif any(a.status == AnalysisStatus.PROCESSING for a in analyses):
            overall_status = "processing"
        elif all(a.status == AnalysisStatus.FAILED for a in analyses):
            overall_status = "failed"
        elif any(a.status == AnalysisStatus.FAILED for a in analyses):
            overall_status = "partial_failed"
        else:
            overall_status = "pending"

        # 发送批处理更新
        await manager.broadcast(
            {
                "type": "batch_update",
                "data": {
                    "batch_id": batch_id,
                    "total_analyses": total_analyses,
                    "completed": completed,
                    "overall_progress": round(total_progress, 2),
                    "overall_status": overall_status,
                    "status_counts": status_counts,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            }
        )

    except Exception as e:
        logger.error(f"发送批处理更新失败: {e!s}")
