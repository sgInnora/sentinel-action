#!/usr/bin/env python3

"""
AutoGDB API服务

提供HTTP API来访问AutoGDB功能，包括分析二进制文件、APK和获取分析结果。
"""

import argparse
import asyncio
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Union

import uvicorn
from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

# 导入AutoGDB引擎
from src.api.mobsf_client import MobSFClient
from src.core.config import get_cors_origins
from src.modules.autogdb.autogdb_engine import AutoGDBEngine


# 创建日志记录器
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("autogdb_api")

# 创建FastAPI应用
app = FastAPI(
    title="AutoGDB API",
    description="提供AutoGDB功能的HTTP API接口，支持二进制和APK分析。",
    version="1.0.0",
)

# 添加CORS中间件
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 全局引擎实例
autogdb_engine = None
mobsf_client = None

# 结果存储
analysis_results = {}
results_dir = "analysis_results"


# 模型定义
class AnalysisOptions(BaseModel):
    """分析选项"""

    dynamic_analysis: bool = Field(False, description="是否执行动态分析")
    use_ai: bool = Field(True, description="是否使用AI增强分析")
    ai_provider: str = Field("openai", description="AI提供商(openai或anthropic)")
    ai_model: str = Field("gpt-4-turbo", description="AI模型名称")
    command_timeout: int = Field(60, description="命令超时时间(秒)")


class AnalysisRequest(BaseModel):
    """分析请求"""

    file_path: str = Field(..., description="文件路径")
    file_type: str = Field(..., description="文件类型(apk或binary)")
    options: Optional[AnalysisOptions] = Field(None, description="分析选项")


class AnalysisStatus(BaseModel):
    """分析状态"""

    analysis_id: str = Field(..., description="分析ID")
    status: str = Field(..., description="分析状态(pending, in_progress, completed, failed)")
    message: Optional[str] = Field(None, description="状态消息")


class HealthCheck(BaseModel):
    """健康检查响应"""

    status: str = Field(..., description="服务状态(healthy或unhealthy)")
    autogdb_status: bool = Field(..., description="AutoGDB引擎状态")
    mobsf_status: bool = Field(..., description="MobSF服务状态")
    message: Optional[str] = Field(None, description="状态消息")


# 获取或创建AutoGDB引擎
def get_autogdb_engine() -> Any:
    global autogdb_engine
    if autogdb_engine is None:
        autogdb_engine = AutoGDBEngine(
            config={
                "enable_ai_analysis": True,
                "debug": os.environ.get("AUTOGDB_DEBUG", "false").lower() == "true",
            }
        )
    return autogdb_engine


# 获取或创建MobSF客户端
async def get_mobsf_client() -> Any:
    global mobsf_client
    if mobsf_client is None:
        mobsf_client = MobSFClient()
    return mobsf_client


# 检查并创建结果目录
def ensure_results_dir() -> Any:
    global results_dir
    os.makedirs(results_dir, exist_ok=True)
    return results_dir


@app.on_event("startup")
async def startup_event() -> None:
    """启动事件处理"""
    # 确保结果目录存在
    ensure_results_dir()

    # 初始化引擎
    get_autogdb_engine()

    logger.info("AutoGDB API服务已启动")


@app.on_event("shutdown")
async def shutdown_event() -> None:
    """关闭事件处理"""
    global autogdb_engine

    # 关闭引擎
    if autogdb_engine:
        await autogdb_engine.close()
        autogdb_engine = None

    logger.info("AutoGDB API服务已关闭")


@app.get("/health", response_model=HealthCheck)
async def health_check() -> Any:
    """健康检查接口"""
    engine = get_autogdb_engine()
    mobsf = await get_mobsf_client()

    # 检查MobSF状态
    mobsf_health = await mobsf.check_health()
    mobsf_status = "error" not in mobsf_health

    return {
        "status": "healthy" if engine and mobsf_status else "unhealthy",
        "autogdb_status": engine is not None,
        "mobsf_status": mobsf_status,
        "message": "服务正常" if engine and mobsf_status else "部分服务不可用",
    }


@app.post("/analyze", response_model=AnalysisStatus)
async def analyze_file(request: AnalysisRequest, background_tasks: BackgroundTasks) -> Any:
    """分析文件接口"""
    global analysis_results

    # 检查文件是否存在
    if not os.path.exists(request.file_path):
        raise HTTPException(status_code=404, detail="文件不存在")

    # 获取引擎
    engine = get_autogdb_engine()
    if not engine:
        raise HTTPException(status_code=503, detail="AutoGDB引擎不可用")

    # 创建分析ID
    import uuid

    analysis_id = str(uuid.uuid4())[:12]

    # 添加到结果字典
    analysis_results[analysis_id] = {
        "status": "pending",
        "file_path": request.file_path,
        "file_type": request.file_type,
        "options": request.options.dict() if request.options else {},
    }

    # 启动后台任务
    background_tasks.add_task(
        run_analysis,
        analysis_id,
        request.file_path,
        request.file_type,
        request.options.dict() if request.options else {},
    )

    logger.info(f"已启动分析任务，ID: {analysis_id}")

    return {"analysis_id": analysis_id, "status": "pending", "message": "分析任务已启动"}


@app.post("/analyze/upload", response_model=AnalysisStatus)
async def upload_and_analyze(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    file_type: str = Form(...),
    dynamic_analysis: bool = Form(False),
    use_ai: bool = Form(True),
    ai_provider: str = Form("openai"),
    ai_model: str = Form("gpt-4-turbo"),
):
    """上传并分析文件接口"""
    # 确保结果目录存在
    result_dir = ensure_results_dir()

    # 保存上传的文件 — UUID 命名防止路径遍历
    import uuid as _uuid

    safe_ext = os.path.splitext(file.filename or "unknown")[1].lower()
    safe_name = f"{_uuid.uuid4().hex[:12]}{safe_ext}"
    file_path = os.path.join(result_dir, safe_name)
    if not os.path.realpath(file_path).startswith(os.path.realpath(result_dir)):
        raise HTTPException(status_code=400, detail="Invalid file path")

    try:
        with open(file_path, "wb") as f:
            content = await file.read()
            f.write(content)
    except Exception as e:
        logger.error(f"保存上传文件失败: {e}")
        raise HTTPException(status_code=500, detail=f"保存文件失败: {e!s}")

    # 构建分析选项
    options = {
        "dynamic_analysis": dynamic_analysis,
        "use_ai": use_ai,
        "ai_provider": ai_provider,
        "ai_model": ai_model,
    }

    # 获取引擎
    engine = get_autogdb_engine()
    if not engine:
        raise HTTPException(status_code=503, detail="AutoGDB引擎不可用")

    # 创建分析ID
    import uuid

    analysis_id = str(uuid.uuid4())[:12]

    # 添加到结果字典
    analysis_results[analysis_id] = {
        "status": "pending",
        "file_path": file_path,
        "file_type": file_type,
        "options": options,
        "file_name": file.filename,
    }

    # 启动后台任务
    background_tasks.add_task(run_analysis, analysis_id, file_path, file_type, options)

    logger.info(f"已启动上传文件的分析任务，ID: {analysis_id}")

    return {"analysis_id": analysis_id, "status": "pending", "message": "分析任务已启动"}


@app.get("/analysis/{analysis_id}", response_model=Dict[str, Any])
async def get_analysis_status(analysis_id: str) -> Any:
    """获取分析状态接口"""
    global analysis_results

    # 检查分析ID是否存在
    if analysis_id not in analysis_results:
        raise HTTPException(status_code=404, detail="分析ID不存在")

    # 检查结果文件
    result_file = os.path.join(ensure_results_dir(), f"{analysis_id}.json")

    # 如果结果文件存在，返回结果
    if os.path.exists(result_file):
        try:
            with open(result_file, encoding="utf-8") as f:
                result = json.load(f)

            # 更新状态
            analysis_results[analysis_id]["status"] = "completed"

            # 合并状态和结果
            return {"analysis_id": analysis_id, "status": "completed", "result": result}
        except Exception as e:
            logger.error(f"读取结果文件失败: {e}")
            analysis_results[analysis_id]["status"] = "failed"
            analysis_results[analysis_id]["error"] = str(e)

            return {"analysis_id": analysis_id, "status": "failed", "error": str(e)}

    # 返回当前状态
    return {
        "analysis_id": analysis_id,
        "status": analysis_results[analysis_id]["status"],
        "message": analysis_results[analysis_id].get("message", "分析进行中..."),
    }


@app.get("/analysis/{analysis_id}/download")
async def download_analysis_result(analysis_id: str) -> Any:
    """下载分析结果接口"""
    global analysis_results

    # 检查分析ID是否存在
    if analysis_id not in analysis_results:
        raise HTTPException(status_code=404, detail="分析ID不存在")

    # 检查结果文件
    result_file = os.path.join(ensure_results_dir(), f"{analysis_id}.json")

    # 如果结果文件存在，返回文件
    if os.path.exists(result_file):
        return FileResponse(
            result_file, media_type="application/json", filename=f"analysis_{analysis_id}.json"
        )
    raise HTTPException(status_code=404, detail="分析结果文件不存在")


@app.get("/analyses", response_model=List[Dict[str, Any]])
async def list_analyses() -> Any:
    """列出所有分析任务接口"""
    global analysis_results

    # 返回所有分析任务的状态
    return [
        {
            "analysis_id": analysis_id,
            "status": info["status"],
            "file_path": info.get("file_path", "未知"),
            "file_type": info.get("file_type", "未知"),
            "file_name": info.get("file_name", os.path.basename(info.get("file_path", "未知"))),
            "timestamp": info.get("timestamp", "未知"),
        }
        for analysis_id, info in analysis_results.items()
    ]


@app.post("/mobsf/analyze", response_model=Dict[str, Any])
async def analyze_with_mobsf(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
):
    """使用MobSF分析APK接口"""
    # 确保结果目录存在
    result_dir = ensure_results_dir()

    # 保存上传的文件 — UUID 命名防止路径遍历
    import uuid as _uuid

    safe_ext = os.path.splitext(file.filename or "unknown")[1].lower()
    safe_name = f"{_uuid.uuid4().hex[:12]}{safe_ext}"
    file_path = os.path.join(result_dir, safe_name)
    if not os.path.realpath(file_path).startswith(os.path.realpath(result_dir)):
        raise HTTPException(status_code=400, detail="Invalid file path")

    try:
        with open(file_path, "wb") as f:
            content = await file.read()
            f.write(content)
    except Exception as e:
        logger.error(f"保存上传文件失败: {e}")
        raise HTTPException(status_code=500, detail=f"保存文件失败: {e!s}")

    # 获取MobSF客户端
    mobsf = await get_mobsf_client()

    # 创建分析ID
    import uuid

    analysis_id = f"mobsf_{str(uuid.uuid4())[:12]}"

    # 添加到结果字典
    analysis_results[analysis_id] = {
        "status": "pending",
        "file_path": file_path,
        "file_type": "apk",
        "file_name": file.filename,
        "analyzer": "mobsf",
    }

    # 启动后台任务
    background_tasks.add_task(run_mobsf_analysis, analysis_id, file_path)

    logger.info(f"已启动MobSF分析任务，ID: {analysis_id}")

    return {"analysis_id": analysis_id, "status": "pending", "message": "MobSF分析任务已启动"}


@app.get("/mobsf/health", response_model=Dict[str, Any])
async def mobsf_health_check() -> Any:
    """MobSF健康检查接口"""
    mobsf = await get_mobsf_client()

    # 检查MobSF状态
    health = await mobsf.check_health()

    return {"status": "healthy" if "error" not in health else "unhealthy", "details": health}


async def run_analysis(
    analysis_id: str, file_path: str, file_type: str, options: Dict[str, Any]
) -> None:
    """后台运行分析任务"""
    global analysis_results

    # 更新状态
    analysis_results[analysis_id]["status"] = "in_progress"
    analysis_results[analysis_id]["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")

    # 获取引擎
    engine = get_autogdb_engine()

    try:
        # 执行分析
        logger.info(f"开始分析任务: {analysis_id}")
        result = await engine.analyze(file_path, file_type, options)

        # 保存结果
        result_file = os.path.join(ensure_results_dir(), f"{analysis_id}.json")
        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)

        # 更新状态
        analysis_results[analysis_id]["status"] = "completed"
        analysis_results[analysis_id]["result_file"] = result_file

        logger.info(f"分析任务完成: {analysis_id}")
    except Exception as e:
        logger.error(f"分析任务失败: {analysis_id} - {e}")

        # 更新状态
        analysis_results[analysis_id]["status"] = "failed"
        analysis_results[analysis_id]["error"] = str(e)

        # 保存错误信息
        result_file = os.path.join(ensure_results_dir(), f"{analysis_id}.json")
        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "error": str(e),
                    "analysis_id": analysis_id,
                    "file_path": file_path,
                    "file_type": file_type,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )


async def run_mobsf_analysis(analysis_id: str, file_path: str) -> None:
    """后台运行MobSF分析任务"""
    global analysis_results

    # 更新状态
    analysis_results[analysis_id]["status"] = "in_progress"
    analysis_results[analysis_id]["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")

    # 获取MobSF客户端
    mobsf = await get_mobsf_client()

    try:
        # 执行分析
        logger.info(f"开始MobSF分析任务: {analysis_id}")
        result = await mobsf.analyze_apk(file_path, ensure_results_dir())

        # 保存结果
        result_file = os.path.join(ensure_results_dir(), f"{analysis_id}.json")
        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)

        # 更新状态
        analysis_results[analysis_id]["status"] = "completed"
        analysis_results[analysis_id]["result_file"] = result_file

        logger.info(f"MobSF分析任务完成: {analysis_id}")
    except Exception as e:
        logger.error(f"MobSF分析任务失败: {analysis_id} - {e}")

        # 更新状态
        analysis_results[analysis_id]["status"] = "failed"
        analysis_results[analysis_id]["error"] = str(e)

        # 保存错误信息
        result_file = os.path.join(ensure_results_dir(), f"{analysis_id}.json")
        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(
                {"error": str(e), "analysis_id": analysis_id, "file_path": file_path},
                f,
                indent=2,
                ensure_ascii=False,
            )


def main() -> None:
    """主函数"""
    parser = argparse.ArgumentParser(description="AutoGDB API服务")
    parser.add_argument("--host", type=str, default="0.0.0.0", help="监听主机")
    parser.add_argument("--port", type=int, default=8888, help="监听端口")
    parser.add_argument("--debug", action="store_true", help="启用调试模式")
    args = parser.parse_args()

    # 启动服务
    uvicorn.run(app, host=args.host, port=args.port, log_level="debug" if args.debug else "info")


if __name__ == "__main__":
    main()
