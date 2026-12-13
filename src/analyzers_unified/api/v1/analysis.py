import os
import sys

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../")))
import datetime
import json
import logging
import os
import uuid
from datetime import timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from src.api import schemas, services
from src.api.dependencies.rbac import require_permission
from src.api.handlers import models
from src.api.handlers.database import get_db
from src.api.handlers.models import Permission
from src.api.handlers.models import User as DBUser
from src.api.services.analysis import process_analysis_task
from src.api.services.analysis_management import can_access_analysis, scope_analysis_query
from src.api.services.auth import get_current_user


# 配置日志
logger = logging.getLogger(__name__)


router = APIRouter(
    prefix="/analysis",
    tags=["analysis"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
)


@router.post(
    "/start",
    summary="启动分析任务",
    response_description="分析任务ID和初始状态",
)
async def start_analysis(request: schemas.AnalysisRequest, db: Session = Depends(get_db)) -> Any:
    """启动新的分析任务"""
    try:
        analysis = services.start_analysis_task(
            db=db,
            file_id=request.file_id,
            analysis_type=request.analysis_type or "static",
            options=request.options,
        )
        return {
            "analysis_id": analysis.id,
            "status": analysis.status,
            "message": "Analysis started successfully",
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to start analysis: {e}")
        raise HTTPException(status_code=500, detail="Failed to start analysis")


@router.get(
    "/{analysis_id}/status",
    summary="查询分析状态",
    response_description="分析进度和当前状态",
)
async def get_analysis_status(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取分析任务状态（无权限 → 404，避免存在性泄漏）。"""
    analysis = services.get_analysis(db, analysis_id)
    if analysis is None or not can_access_analysis(analysis, current_user):
        raise HTTPException(status_code=404, detail="Analysis not found")
    status = services.get_analysis_status(db, analysis_id)
    if "error" in status:
        raise HTTPException(status_code=404, detail=status["error"])
    return status


@router.get(
    "/{analysis_id}/result",
    summary="获取分析结果",
    response_description="完整分析结果(漏洞/统计/元数据)",
)
async def get_analysis_result(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取分析结果（无权限 → 404，避免存在性泄漏）。"""
    analysis = services.get_analysis(db, analysis_id)
    if analysis is None or not can_access_analysis(analysis, current_user):
        raise HTTPException(status_code=404, detail="Analysis not found")
    result = services.get_analysis_result(db, analysis_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.get(
    "/history",
    summary="分析历史记录",
    response_description="分页的分析任务列表",
)
async def get_analysis_history(
    skip: int = 0,
    limit: int = 100,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取分析历史记录（progressive tenant/owner scope）。"""
    analyses = services.get_analysis_history(
        db, skip=skip, limit=limit, status=status, current_user=current_user
    )
    return [
        {
            "id": a.id,
            "file_id": a.file_id,
            "status": a.status,
            "analysis_type": a.analysis_type,
            "start_time": a.start_time.isoformat() if a.start_time else None,
            "end_time": a.end_time.isoformat() if a.end_time else None,
            "progress": a.progress,
        }
        for a in analyses
    ]


@router.get("/statistics")
async def get_statistics(
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取分析统计信息（progressive tenant/owner scope）。"""
    return services.get_analysis_statistics(db, current_user=current_user)


def _generate_json_export(analysis_result: Dict[str, Any]) -> str:
    """生成JSON导出格式

    Args:
        analysis_result: 分析结果字典

    Returns:
        JSON字符串
    """
    return json.dumps(analysis_result, ensure_ascii=False, indent=2)


def _generate_html_export(analysis_result: Dict[str, Any]) -> str:
    """生成HTML导出格式

    Args:
        analysis_result: 分析结果字典

    Returns:
        HTML字符串
    """
    file_name = analysis_result.get("file_name") or "Unknown"
    analysis_type = analysis_result.get("analysis_type") or "Unknown"
    status = analysis_result.get("status") or "Unknown"
    created_time = analysis_result.get("created_time") or datetime.datetime.now().isoformat()

    # 提取关键信息
    vulnerabilities = analysis_result.get("vulnerabilities", [])
    functions = analysis_result.get("functions", [])
    strings = analysis_result.get("strings", [])

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>分析报告 - {file_name}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            background: linear-gradient(135deg, #f5f7fa 0%, #c3cfe2 100%);
            padding: 20px;
        }}
        .container {{
            max-width: 1000px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
            padding: 40px;
        }}
        h1, h2, h3 {{
            color: #2c3e50;
            margin: 20px 0 15px 0;
        }}
        h1 {{
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
            font-size: 2em;
        }}
        h2 {{
            border-left: 4px solid #3498db;
            padding-left: 15px;
            font-size: 1.5em;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 5px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            border: none;
            color: white;
            margin: 0;
            font-size: 2.5em;
        }}
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }}
        .info-card {{
            background: #f8f9fa;
            border: 1px solid #e9ecef;
            border-radius: 5px;
            padding: 15px;
        }}
        .info-card strong {{
            color: #3498db;
            display: block;
            font-size: 0.9em;
            text-transform: uppercase;
            margin-bottom: 5px;
        }}
        .info-card span {{
            font-size: 1.1em;
            color: #2c3e50;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
            border-radius: 5px;
            overflow: hidden;
            box-shadow: 0 2px 5px rgba(0,0,0,0.05);
        }}
        th {{
            background: #3498db;
            color: white;
            padding: 12px;
            text-align: left;
            font-weight: 600;
        }}
        td {{
            padding: 12px;
            border-bottom: 1px solid #e9ecef;
        }}
        tr:nth-child(even) {{
            background: #f8f9fa;
        }}
        tr:hover {{
            background: #e8f4f8;
        }}
        .section {{
            margin: 30px 0;
            padding: 20px;
            background: #f8f9fa;
            border-left: 4px solid #3498db;
            border-radius: 5px;
        }}
        .footer {{
            text-align: center;
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #e9ecef;
            color: #7f8c8d;
            font-size: 0.9em;
        }}
        .status-badge {{
            display: inline-block;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.9em;
            font-weight: 600;
        }}
        .status-completed {{
            background: #d4edda;
            color: #155724;
        }}
        .status-processing {{
            background: #fff3cd;
            color: #856404;
        }}
        .status-failed {{
            background: #f8d7da;
            color: #721c24;
        }}
        .empty-message {{
            text-align: center;
            color: #7f8c8d;
            padding: 20px;
            font-style: italic;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>安全分析报告</h1>
        </div>

        <div class="info-grid">
            <div class="info-card">
                <strong>文件名</strong>
                <span>{file_name}</span>
            </div>
            <div class="info-card">
                <strong>分析类型</strong>
                <span>{analysis_type}</span>
            </div>
            <div class="info-card">
                <strong>状态</strong>
                <span class="status-badge status-{status.lower()}">{status}</span>
            </div>
            <div class="info-card">
                <strong>生成时间</strong>
                <span>{created_time}</span>
            </div>
        </div>

        <h2>漏洞信息</h2>
        {_render_vulnerabilities_html(vulnerabilities)}

        <h2>函数信息</h2>
        {_render_functions_html(functions)}

        <h2>字符串信息</h2>
        {_render_strings_html(strings)}

        <div class="footer">
            <p>本报告由 Innora-Sentinel 自动生成</p>
            <p>生成时间: {datetime.datetime.now().isoformat()}</p>
        </div>
    </div>
</body>
</html>
"""
    return html


def _render_vulnerabilities_html(vulnerabilities: List[Dict[str, Any]]) -> str:
    """渲染漏洞HTML"""
    if not vulnerabilities:
        return '<div class="section"><div class="empty-message">未检测到漏洞</div></div>'

    html = '<div class="section"><table><thead><tr><th>#</th><th>漏洞名称</th><th>严重性</th><th>描述</th></tr></thead><tbody>'
    for i, vuln in enumerate(vulnerabilities, 1):
        name = vuln.get("name", "Unknown")
        severity = vuln.get("severity", "Low")
        description = vuln.get("description", "No description")
        html += f"<tr><td>{i}</td><td>{name}</td><td>{severity}</td><td>{description}</td></tr>"
    html += "</tbody></table></div>"
    return html


def _render_functions_html(functions: List[Dict[str, Any]]) -> str:
    """渲染函数HTML"""
    if not functions:
        return '<div class="section"><div class="empty-message">未找到函数信息</div></div>'

    html = '<div class="section"><table><thead><tr><th>#</th><th>函数名称</th><th>地址</th><th>大小</th></tr></thead><tbody>'
    for i, func in enumerate(functions[:50], 1):  # 限制显示前50个
        name = func.get("name", "Unknown")
        address = func.get("address", "0x0")
        size = func.get("size", "0")
        html += f"<tr><td>{i}</td><td>{name}</td><td>{address}</td><td>{size}</td></tr>"
    if len(functions) > 50:
        html += f'<tr><td colspan="4" style="text-align: center; color: #7f8c8d;">... 还有 {len(functions) - 50} 个函数</td></tr>'
    html += "</tbody></table></div>"
    return html


def _render_strings_html(strings: List[Dict[str, Any]]) -> str:
    """渲染字符串HTML"""
    if not strings:
        return '<div class="section"><div class="empty-message">未找到字符串信息</div></div>'

    html = '<div class="section"><table><thead><tr><th>#</th><th>字符串内容</th><th>地址</th></tr></thead><tbody>'
    for i, s in enumerate(strings[:50], 1):  # 限制显示前50个
        content = s.get("content", "")[:100]  # 限制字符串长度
        address = s.get("address", "0x0")
        html += f"<tr><td>{i}</td><td>{content}</td><td>{address}</td></tr>"
    if len(strings) > 50:
        html += f'<tr><td colspan="3" style="text-align: center; color: #7f8c8d;">... 还有 {len(strings) - 50} 个字符串</td></tr>'
    html += "</tbody></table></div>"
    return html


def _convert_html_to_pdf(html_content: str) -> Optional[bytes]:
    """将HTML转换为PDF

    Args:
        html_content: HTML内容

    Returns:
        PDF字节或None（如果weasyprint不可用）
    """
    try:
        from io import BytesIO

        from weasyprint import CSS, HTML

        pdf_buffer = BytesIO()
        HTML(string=html_content, base_url=None).write_pdf(pdf_buffer)
        pdf_buffer.seek(0)
        return pdf_buffer.getvalue()
    except ImportError:
        logger.warning("weasyprint库未安装，PDF转换将降级为HTML返回")
        return None
    except Exception as e:
        logger.warning(f"PDF转换失败: {e}，降级为HTML返回")
        return None


@router.post(
    "/{analysis_id}/export",
    summary="导出分析报告",
    response_description="导出文件路径或下载链接",
)
async def export_analysis_report(
    analysis_id: int, request: schemas.ExportRequest, db: Session = Depends(get_db)
):
    """导出分析报告"""
    try:
        # 获取分析结果
        result = services.get_analysis_result(db, analysis_id)
        if "error" in result:
            raise HTTPException(status_code=404, detail=result["error"])

        # 生成导出文件名（使用UUID避免冲突）
        export_id = str(uuid.uuid4())[:12]
        export_dir = os.path.join(os.getenv("EXPORT_DIR", "exports"), str(analysis_id))
        os.makedirs(export_dir, exist_ok=True)

        # 检查导出目录是否在预期位置（防止路径遍历）
        export_dir_resolved = Path(export_dir).resolve()
        base_dir_resolved = Path(os.getenv("EXPORT_DIR", "exports")).resolve()
        if not str(export_dir_resolved).startswith(str(base_dir_resolved)):
            raise ValueError("Invalid export directory path")

        # 根据格式生成导出
        if request.format == "json":
            content = _generate_json_export(result)
            file_path = os.path.join(export_dir, f"export_{export_id}.json")
            content_type = "application/json"

        elif request.format == "html":
            content = _generate_html_export(result)
            file_path = os.path.join(export_dir, f"export_{export_id}.html")
            content_type = "text/html"

        elif request.format == "pdf":
            # 先生成HTML
            html_content = _generate_html_export(result)

            # 尝试转换为PDF
            pdf_bytes = _convert_html_to_pdf(html_content)

            if pdf_bytes is not None:
                # PDF转换成功
                file_path = os.path.join(export_dir, f"export_{export_id}.pdf")
                with open(file_path, "wb") as f:
                    f.write(pdf_bytes)
                content = None
                content_type = "application/pdf"
            else:
                # 降级为HTML
                content = html_content
                file_path = os.path.join(export_dir, f"export_{export_id}.html")
                content_type = "text/html"
                logger.warning(f"PDF导出降级为HTML: analysis_id={analysis_id}")

        else:
            raise HTTPException(status_code=400, detail=f"不支持的导出格式: {request.format}")

        # 保存文件（如果是JSON或HTML）
        if content is not None:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(content)

        logger.info(
            f"成功导出分析报告: analysis_id={analysis_id}, format={request.format}, path={file_path}"
        )

        return {
            "export_id": export_id,
            "status": "completed",
            "format": request.format,
            "file_path": file_path,
            "content_type": content_type,
            "message": "Export completed successfully",
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"导出分析报告失败: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"导出失败: {e!s}")


@router.post("/{analysis_id}/cancel")
async def cancel_analysis(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """取消分析任务"""
    analysis = services.get_analysis(db, analysis_id)
    if analysis is None or not can_access_analysis(analysis, current_user):
        raise HTTPException(status_code=404, detail="Analysis not found")
    if services.cancel_analysis(db, analysis_id):
        return {"message": "Analysis cancelled successfully"}
    raise HTTPException(status_code=400, detail="Cannot cancel this analysis")


@router.post("/{analysis_id}/retry")
async def retry_analysis(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """重试失败的分析任务"""
    existing = services.get_analysis(db, analysis_id)
    if existing is None or not can_access_analysis(existing, current_user):
        raise HTTPException(status_code=404, detail="Analysis not found")
    analysis = services.retry_analysis(db, analysis_id)
    if analysis:
        return {
            "analysis_id": analysis.id,
            "status": analysis.status,
            "message": "Analysis retry started",
        }
    raise HTTPException(status_code=400, detail="Cannot retry this analysis")


@router.post("/callback/{analysis_id}")
async def analysis_callback(
    analysis_id: int, analysis_data: Dict[str, Any], db: Session = Depends(get_db)
):
    """接收分析引擎的回调，更新分析结果"""
    # 获取分析记录
    analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="分析记录不存在")

    # 保存分析结果文件
    result_dir = os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results")
    os.makedirs(result_dir, exist_ok=True)
    result_path = os.path.join(result_dir, f"analysis_{analysis_id}.json")

    with open(result_path, "w", encoding="utf-8") as f:
        json.dump(analysis_data, f, ensure_ascii=False, indent=2)

    # 更新分析状态
    services.update_analysis_status(
        db=db, analysis_id=analysis_id, status="completed", result_path=result_path
    )

    # 保存函数信息
    if "functions" in analysis_data:
        services.save_functions(db, analysis_id, analysis_data["functions"])

    # 保存字符串信息
    if "strings" in analysis_data:
        services.save_strings(db, analysis_id, analysis_data["strings"])

    # 处理函数调用关系
    # 首先需要获取刚保存的函数记录，以便获取其ID
    if "function_calls" in analysis_data:
        functions_map = {}
        db_functions = (
            db.query(models.Function).filter(models.Function.analysis_id == analysis_id).all()
        )

        # 创建地址到函数ID的映射
        for func in db_functions:
            functions_map[func.address] = func.id

        # 准备函数调用数据
        function_calls = []
        for call in analysis_data["function_calls"]:
            caller_address = call.get("caller_address")
            callee_address = call.get("callee_address")

            if caller_address in functions_map and callee_address in functions_map:
                function_calls.append(
                    {
                        "caller_id": functions_map[caller_address],
                        "callee_id": functions_map[callee_address],
                    }
                )

        # 保存函数调用关系
        if function_calls:
            services.save_function_calls(db, function_calls)

    return {"status": "success", "message": "分析结果已更新"}


@router.get("/engines")
async def list_engines() -> Any:
    """获取可用的分析引擎列表"""
    # 从环境变量或配置中获取引擎列表
    engines = os.getenv("AVAILABLE_ENGINES", "radare2,angr,ghidra").split(",")
    return {
        "engines": [
            {
                "id": engine,
                "name": engine.capitalize(),
                "description": f"{engine.capitalize()} 分析引擎",
            }
            for engine in engines
        ]
    }


@router.get("/fusion-strategies")
async def list_fusion_strategies() -> Any:
    """获取可用的结果融合策略"""
    strategies = [
        {
            "id": "weighted_average",
            "name": "加权平均",
            "description": "基于各引擎的预设权重对结果进行加权平均",
        },
        {
            "id": "majority_vote",
            "name": "多数投票",
            "description": "采用多数引擎的结果作为最终结果",
        },
        {
            "id": "confidence_based",
            "name": "置信度优先",
            "description": "优先采用高置信度引擎的结果",
        },
        {"id": "hierarchical", "name": "层次融合", "description": "按照引擎优先级顺序选择结果"},
    ]
    return {"strategies": strategies}


@router.get("/plugins")
async def list_plugins() -> Any:
    """获取可用的分析插件列表"""
    # 这里应该实际从分析引擎中获取插件列表
    # 此处为示例数据
    plugins = [
        {
            "id": "android_permissions_plugin",
            "name": "Android权限分析",
            "version": "1.0.0",
            "description": "分析Android应用的权限使用情况，并识别潜在的安全问题",
            "author": "Security Team",
            "supported_file_types": ["apk", "dex"],
            "enabled": True,
        },
        {
            "id": "crypto_detector_plugin",
            "name": "加密算法检测",
            "version": "1.0.0",
            "description": "检测二进制文件中使用的加密算法和密钥处理方式",
            "author": "Crypto Team",
            "supported_file_types": ["all"],
            "enabled": True,
        },
        {
            "id": "network_analyzer_plugin",
            "name": "网络通信分析",
            "version": "1.0.0",
            "description": "分析应用的网络通信模式和协议",
            "author": "Network Team",
            "supported_file_types": ["apk", "ipa", "exe"],
            "enabled": True,
        },
    ]
    return {"plugins": plugins}


@router.post("/config")
async def set_analysis_config(config: schemas.AnalysisConfig, db: Session = Depends(get_db)) -> Any:
    """更新全局分析配置"""
    # 这里应该保存配置到数据库或配置文件
    # 此处为示例实现
    config_file = os.getenv("CONFIG_FILE", "analysis_config.json")
    try:
        with open(config_file, "w", encoding="utf-8") as f:
            json.dump(config.dict(), f, indent=2)
        return {"status": "success", "message": "配置已更新"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"更新配置失败: {e!s}")


@router.get("/config")
async def get_analysis_config() -> Any:
    """获取当前的分析配置"""
    config_file = os.getenv("CONFIG_FILE", "analysis_config.json")
    try:
        if os.path.exists(config_file):
            with open(config_file, encoding="utf-8") as f:
                config = json.load(f)
            return {"config": config}
        # 返回默认配置
        default_config = schemas.AnalysisConfig(
            analysis_type=schemas.AnalysisType.STATIC,
            depth="standard",
            enable_ai=True,
            ai_models=["gpt-4"],
            timeout=300,
            max_memory=2048,
            enable_dynamic_analysis=False,
        )
        return {"config": default_config.dict()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"获取配置失败: {e!s}")


@router.post(
    "/batch",
    summary="批量分析",
    response_description="批次ID和各文件分析状态",
)
async def batch_analysis(
    request: schemas.BatchAnalysisRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """批量分析文件"""
    import datetime
    import uuid

    if not request.file_ids:
        raise HTTPException(status_code=400, detail="未提供文件ID列表")

    # 验证所有文件ID是否有效
    invalid_ids = []
    for file_id in request.file_ids:
        file = db.query(models.File).filter(models.File.id == file_id).first()
        if not file:
            invalid_ids.append(file_id)

    if invalid_ids:
        raise HTTPException(
            status_code=400, detail=f"以下文件ID无效: {', '.join(map(str, invalid_ids))}"
        )

    # 创建批处理组
    batch_id = str(uuid.uuid4())

    # 记录总文件数
    total_files = len(request.file_ids)

    # 对每个文件创建分析任务
    analysis_ids = []

    for index, file_id in enumerate(request.file_ids):
        file = db.query(models.File).filter(models.File.id == file_id).first()

        # 创建分析记录
        analysis = models.Analysis(
            file_id=file_id,
            status="pending",
            start_time=datetime.datetime.now(datetime.UTC),
            analysis_type=schemas.AnalysisType.STATIC,
            batch_id=batch_id,
            batch_index=index,
            batch_total=total_files,
            progress=0,
        )

        # 如果有配置，则保存
        if request.config:
            # 转换为JSON字符串存储
            analysis.config_json = json.dumps(request.config.dict())

        db.add(analysis)
        db.commit()
        db.refresh(analysis)

        analysis_ids.append(analysis.id)

        # 添加后台任务
        background_tasks.add_task(
            process_analysis_task,
            file_id=file_id,
            analysis_id=analysis.id,
            batch_id=batch_id,
            config=request.config.dict() if request.config else None,
        )

    # 将批量分析信息发送到WebSocket
    from ..services.websocket import manager

    background_tasks.add_task(
        manager.broadcast,
        {
            "type": "batch_created",
            "data": {
                "batch_id": batch_id,
                "total_files": total_files,
                "analysis_ids": analysis_ids,
                "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            },
        },
    )

    return {
        "status": "success",
        "message": f"已创建批量分析任务，共 {len(analysis_ids)} 个文件",
        "batch_id": batch_id,
        "analysis_ids": analysis_ids,
    }


@router.get("/batch/{batch_id}")
async def get_batch_status(
    batch_id: str,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取批量分析任务状态（仅返回当前用户/租户可见任务）。"""
    # 查询该批次下的所有分析任务，再做 progressive 过滤
    analyses_all = db.query(models.Analysis).filter(models.Analysis.batch_id == batch_id).all()
    analyses = [a for a in analyses_all if can_access_analysis(a, current_user)]

    if not analyses:
        raise HTTPException(status_code=404, detail="批量任务不存在")

    # 计算总体进度
    total_analyses = len(analyses)
    completed = sum(1 for a in analyses if a.status in ["completed", "failed", "canceled"])
    total_progress = sum(a.progress for a in analyses) / total_analyses if total_analyses > 0 else 0

    # 统计各状态任务数量
    status_counts = {}
    for a in analyses:
        if a.status not in status_counts:
            status_counts[a.status] = 0
        status_counts[a.status] += 1

    # 确定整体状态
    if all(a.status == "completed" for a in analyses):
        overall_status = "completed"
    elif any(a.status == "processing" for a in analyses):
        overall_status = "processing"
    elif all(a.status == "failed" for a in analyses):
        overall_status = "failed"
    elif any(a.status == "failed" for a in analyses):
        overall_status = "partial_failed"
    else:
        overall_status = "pending"

    return {
        "batch_id": batch_id,
        "total_analyses": total_analyses,
        "completed": completed,
        "overall_progress": round(total_progress, 2),
        "overall_status": overall_status,
        "status_counts": status_counts,
        "analyses": [
            {
                "analysis_id": a.id,
                "file_id": a.file_id,
                "status": a.status,
                "progress": a.progress,
                "start_time": a.start_time.isoformat() if a.start_time else None,
                "end_time": a.end_time.isoformat() if a.end_time else None,
            }
            for a in analyses
        ],
    }


def _restart_analysis_bg(file_id: int) -> None:
    """H10-Bug2: background task 用独立 session (request-scoped db 响应后已 close)。"""
    from src.api.handlers.database import SessionLocal

    bg_db = SessionLocal()
    try:
        services.start_analysis_task(db=bg_db, file_id=file_id)
    except Exception:
        logger.exception("restart_analysis background failed: file_id=%s", file_id)
    finally:
        bg_db.close()


@router.post("/{file_id}/restart")
async def restart_analysis(
    file_id: int,
    background_tasks: BackgroundTasks,
    engines: List[str] = None,
    db: Session = Depends(get_db),
):
    """重新开始文件分析"""
    # 获取文件记录
    file = services.get_file(db, file_id)
    if not file:
        raise HTTPException(status_code=404, detail="文件未找到")

    # 查找旧的分析记录并更新状态
    old_analysis = db.query(models.Analysis).filter(models.Analysis.file_id == file_id).first()
    if old_analysis:
        # 将旧分析标记为已废弃
        old_analysis.status = "deprecated"
        db.commit()

    # 创建新的分析任务 (H10-Bug2: 独立 session wrapper, 不复用 request-scoped db)
    background_tasks.add_task(_restart_analysis_bg, file_id=file_id)

    return {"message": "分析任务已重新启动"}


@router.post("/{file_id}/dynamic")
async def run_dynamic_analysis(
    file_id: int,
    config: schemas.DynamicAnalysisConfig,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """执行动态分析"""
    # 获取文件记录
    file = services.get_file(db, file_id)
    if not file:
        raise HTTPException(status_code=404, detail="文件未找到")

    # 检查文件类型是否支持
    supported_types = ["apk", "ipa", "elf", "exe", "dll", "so"]
    file_type = os.path.splitext(file.filename)[1].lower().replace(".", "")

    if file_type not in supported_types:
        raise HTTPException(
            status_code=400,
            detail=f"不支持动态分析此类型的文件: {file_type}。支持的类型: {', '.join(supported_types)}",
        )

    # 获取文件路径
    file_path = os.path.join(os.getenv("UPLOAD_DIR", "uploads"), file.filepath)
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="文件不存在于存储中")

    # 创建动态分析记录
    analysis = models.Analysis(
        file_id=file_id,
        status="pending",
        start_time=datetime.datetime.now(datetime.UTC),
        analysis_type="dynamic",
        config_json=json.dumps(config.dict()),
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # 启动动态分析后台任务
    background_tasks.add_task(
        services.start_dynamic_analysis_task,
        db=db,
        file_id=file_id,
        analysis_id=analysis.id,
        file_path=file_path,
        file_type=file_type,
        config=config.dict(),
    )

    return {"status": "success", "message": "动态分析任务已创建", "analysis_id": analysis.id}


@router.get("/dynamic/status/{analysis_id}")
async def get_dynamic_analysis_status(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取动态分析状态"""
    analysis = (
        db.query(models.Analysis)
        .filter(models.Analysis.id == analysis_id, models.Analysis.analysis_type == "dynamic")
        .first()
    )

    if not analysis or not can_access_analysis(analysis, current_user):
        raise HTTPException(status_code=404, detail="动态分析记录不存在")

    status_info = {
        "id": analysis.id,
        "status": analysis.status,
        "progress": analysis.progress or 0,
        "start_time": analysis.start_time.isoformat() if analysis.start_time else None,
        "end_time": analysis.end_time.isoformat() if analysis.end_time else None,
    }

    if analysis.status == "error" and analysis.error_message:
        status_info["error"] = analysis.error_message

    return status_info


@router.get("/dynamic/results/{analysis_id}")
async def get_dynamic_analysis_results(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取动态分析结果"""
    analysis = (
        db.query(models.Analysis)
        .filter(models.Analysis.id == analysis_id, models.Analysis.analysis_type == "dynamic")
        .first()
    )

    if not analysis or not can_access_analysis(analysis, current_user):
        raise HTTPException(status_code=404, detail="动态分析记录不存在")

    if analysis.status != "completed":
        raise HTTPException(
            status_code=400, detail=f"动态分析尚未完成，当前状态: {analysis.status}"
        )

    if not analysis.result_path or not os.path.exists(analysis.result_path):
        raise HTTPException(status_code=404, detail="分析结果文件不存在")

    try:
        with open(analysis.result_path, encoding="utf-8") as f:
            result_data = json.load(f)
        return result_data
    except Exception as e:
        logger.error(f"读取动态分析结果失败: {e!s}")
        raise HTTPException(status_code=500, detail=f"读取分析结果失败: {e!s}")


@router.get(
    "/status",
    summary="系统状态概览",
    response_description="分析系统运行状态和队列信息",
)
async def get_analysis_status_overview(
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """获取分析系统状态概览（scoped；禁止全局跨用户计数泄漏）。"""
    try:
        base = scope_analysis_query(db.query(models.Analysis), current_user)
        total_analyses = base.count()
        pending = base.filter(models.Analysis.status == "pending").count()
        processing = base.filter(models.Analysis.status == "processing").count()
        completed = base.filter(models.Analysis.status == "completed").count()
        failed = base.filter(models.Analysis.status == "failed").count()

        # 获取最近的分析记录（同 scope）
        recent_analyses = (
            scope_analysis_query(db.query(models.Analysis), current_user)
            .order_by(models.Analysis.start_time.desc())
            .limit(5)
            .all()
        )

        return {
            "service_status": "healthy",
            "total_analyses": total_analyses,
            "status_breakdown": {
                "pending": pending,
                "processing": processing,
                "completed": completed,
                "failed": failed,
            },
            "completion_rate": (completed / total_analyses * 100) if total_analyses > 0 else 0,
            "recent_analyses": [
                {
                    "id": analysis.id,
                    "status": analysis.status,
                    "file_name": analysis.file.filename if analysis.file else "Unknown",
                    "created_at": analysis.start_time.isoformat() if analysis.start_time else None,
                }
                for analysis in recent_analyses
            ],
            "engines_available": os.getenv("AVAILABLE_ENGINES", "radare2,angr,ghidra").split(","),
            "timestamp": datetime.datetime.now().isoformat(),
        }
    except Exception as e:
        logger.error(f"获取分析状态概览失败: {e!s}")
        # 即使数据库有问题，也要返回基本的健康状态
        return {
            "service_status": "degraded",
            "error": "Database connection issue",
            "engines_available": os.getenv("AVAILABLE_ENGINES", "radare2,angr,ghidra").split(","),
            "timestamp": datetime.datetime.now().isoformat(),
        }
