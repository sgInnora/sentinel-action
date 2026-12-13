import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
Reports Service - 报告生成服务
提供分析报告的生成和导出功能
"""

import asyncio
import json
import logging
import os
import shutil
import subprocess
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import aiofiles
from jinja2 import Environment, FileSystemLoader
from sqlalchemy.orm import Session


# 导入ReportLab库（作为wkhtmltopdf的备选方案）
try:
    from PIL import Image
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Image as ReportLabImage
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    has_reportlab = True
except ImportError:
    has_reportlab = False

from .. import schemas
from ..handlers import (
    models,  # ORM 模型 (待办C: 原 `from .. import models` 指向 Pydantic 包, 缺 Report/CreditTransaction 等 ORM 类)
)
from ..services import credits


# 配置日志
logger = logging.getLogger(__name__)

# 报告配置
REPORTS_DIR = os.getenv("REPORTS_DIR", "reports")
TEMPLATES_DIR = os.getenv("REPORT_TEMPLATES_DIR", "app/templates/reports")

# 确保目录存在
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(TEMPLATES_DIR, exist_ok=True)

# 初始化Jinja2环境
template_env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=True)


async def generate_report(
    db: Session,
    user_id: int,
    template_id: Optional[int] = None,
    entity_type: str = "analysis",
    entity_id: int = 0,
    name: str = "分析报告",
    output_format: str = "pdf",
    is_public: bool = False,
    skip_credits: bool = False,
) -> Tuple[bool, Optional[models.Report], Optional[str]]:
    """
    生成分析报告

    Args:
        db: 数据库会话
        user_id: 用户ID
        template_id: 模板ID
        entity_type: 实体类型（analysis, comparison, batch）
        entity_id: 实体ID
        name: 报告名称
        output_format: 输出格式（pdf, html, docx, sarif）
        is_public: 是否公开分享

    Returns:
        (成功标志, 报告对象, 错误消息)
    """
    try:
        # 获取用户
        user = db.query(models.User).filter(models.User.id == user_id).first()
        if not user:
            return False, None, "用户不存在"

        # 获取模板 (D1: template_id 为 None → fallback is_system 默认模板; 无则 lazy seed 创建)
        if template_id is None:
            template = (
                db.query(models.ReportTemplate)
                .filter(models.ReportTemplate.is_system.is_(True), models.ReportTemplate.is_active)
                .first()
            )
            if not template:
                # DB 无系统模板 → lazy seed (create_system_templates 已存在但零调用)
                await create_system_templates(db)
                template = (
                    db.query(models.ReportTemplate)
                    .filter(
                        models.ReportTemplate.is_system.is_(True), models.ReportTemplate.is_active
                    )
                    .first()
                )
        else:
            template = (
                db.query(models.ReportTemplate)
                .filter(models.ReportTemplate.id == template_id, models.ReportTemplate.is_active)
                .first()
            )
        if not template:
            return False, None, "报告模板不存在或已停用"

        # 检查模板权限
        if not template.is_public and template.creator_id != user_id and not template.is_system:
            return False, None, "您没有权限使用此模板"

        # 验证实体存在性
        if entity_type == "analysis":
            entity = (
                db.query(models.Analysis)
                .filter(models.Analysis.id == entity_id, models.Analysis.status == "completed")
                .first()
            )
            if not entity:
                return False, None, "分析不存在或未完成"

            # W1-B3④: 归属校验 (原导入 check_analysis_permission 不存在 → ImportError
            # 被外层 except 吞掉, 校验形同虚设)。内联 owner/tenant 检查:
            entity_owner = getattr(entity, "user_id", None)
            entity_tenant = getattr(entity, "tenant_id", None)
            user_tenant = getattr(user, "tenant_id", None)
            is_owner = entity_owner is not None and entity_owner == user_id
            same_tenant = (
                entity_tenant is not None
                and user_tenant is not None
                and entity_tenant == user_tenant
            )
            if not (is_owner or same_tenant):
                return False, None, "您没有权限查看此分析"

        elif entity_type == "comparison":
            # W1-B3④: comparison 分支补归属校验 (原仅验 batch 存在, 无归属)
            entity = db.query(models.Analysis).filter(models.Analysis.batch_id == entity_id).first()
            if not entity:
                return False, None, "比较不存在"
            entity_owner = getattr(entity, "user_id", None)
            entity_tenant = getattr(entity, "tenant_id", None)
            user_tenant = getattr(user, "tenant_id", None)
            is_owner = entity_owner is not None and entity_owner == user_id
            same_tenant = (
                entity_tenant is not None
                and user_tenant is not None
                and entity_tenant == user_tenant
            )
            if not (is_owner or same_tenant):
                return False, None, "您没有权限查看此比较"
        else:
            return False, None, f"不支持的实体类型: {entity_type}"

        # 计算报告生成成本 (D1: MVP skip_credits → 成本 0, 不扣积分, 用户决策)
        report_type = template.template_type
        cost = (
            0
            if skip_credits
            else credits.calculate_report_cost(report_type, entity_type, output_format, db)
        )

        # 检查用户积分
        if not skip_credits and user.credits < cost:
            return False, None, f"积分不足，需要 {cost} 积分，当前余额 {user.credits} 积分"

        # 加载模板数据
        template_data = json.loads(template.template_data)

        # 加载实体数据
        entity_data = await load_entity_data(db, entity_type, entity_id)
        if not entity_data:
            return False, None, f"无法加载 {entity_type} 数据"

        # 生成报告数据
        report_data = generate_report_data(template_data, entity_data, entity_type)

        # 生成报告文件
        # W1-B3①: output_name 加 user_id 前缀 — 原实现同秒同名会覆盖他人文件
        # (跨用户串档: A 的 file_path 指向 B 内容, download 直接吐出他人报告)
        user_key = f"u{getattr(user, 'id', 0)}_"
        file_path = await render_report(
            report_data=report_data,
            template_name=template_data.get("template_file", "default"),
            output_format=output_format,
            output_name=f"{user_key}{name}_{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}",
        )

        if not file_path:
            return False, None, "报告生成失败"

        # 存储报告记录（传播用户 tenant_id；不砖化：可空）
        report_tenant = getattr(user, "tenant_id", None)
        if report_tenant is None:
            try:
                from src.api.services.tenant_bootstrap import ensure_user_tenant

                report_tenant = ensure_user_tenant(db, user, backfill_owned_files=False)
            except Exception:
                logger.exception("ensure_user_tenant on report generate failed; continuing")
                report_tenant = getattr(user, "tenant_id", None)

        report = models.Report(
            name=name,
            user_id=user_id,
            tenant_id=report_tenant,
            template_id=template_id,
            entity_type=entity_type,
            entity_id=entity_id,
            report_data=json.dumps(report_data),
            output_format=output_format,
            file_path=file_path,
            credits_used=cost,
            is_public=is_public,
        )

        db.add(report)

        # 扣除用户积分 (D1: MVP skip_credits 跳过)
        if not skip_credits:
            success, transaction = await credits.deduct_user_credits(
                db=db,
                user_id=user_id,
                amount=cost,
                transaction_type="report_generation",
                description=f"生成{entity_type}报告: {name}",
                entity_type="report",
                entity_id=report.id,
            )

            if not success:
                return False, None, "积分扣除失败"

        db.commit()
        db.refresh(report)

        logger.info(f"用户 {user_id} 成功生成报告 {report.id}")
        return True, report, None

    except Exception as e:
        db.rollback()
        logger.error(f"报告生成失败: {e!s}")
        return False, None, f"报告生成失败: {e!s}"


async def load_entity_data(
    db: Session, entity_type: str, entity_id: int
) -> Optional[Dict[str, Any]]:
    """
    加载实体数据

    Args:
        db: 数据库会话
        entity_type: 实体类型
        entity_id: 实体ID

    Returns:
        实体数据字典
    """
    try:
        if entity_type == "analysis":
            # 获取分析记录
            analysis = (
                db.query(models.Analysis)
                .filter(models.Analysis.id == entity_id, models.Analysis.status == "completed")
                .first()
            )

            if not analysis or not analysis.result_path:
                return None

            # 读取分析结果文件
            async with aiofiles.open(analysis.result_path, encoding="utf-8") as f:
                analysis_data = json.loads(await f.read())

            # 获取文件信息
            file = db.query(models.File).filter(models.File.id == analysis.file_id).first()
            if not file:
                return None

            # 组合数据
            return {
                "analysis": {
                    "id": analysis.id,
                    "start_time": analysis.start_time.isoformat() if analysis.start_time else None,
                    "end_time": analysis.end_time.isoformat() if analysis.end_time else None,
                    "analysis_type": analysis.analysis_type,
                },
                "file": {
                    "id": file.id,
                    "filename": file.filename,
                    "file_type": file.file_type,
                    "file_size": file.file_size,
                    "hash_md5": file.hash_md5,
                    "hash_sha1": file.hash_sha1,
                    "hash_sha256": file.hash_sha256,
                },
                "results": analysis_data,
            }

        if entity_type == "comparison":
            # 这里的实现取决于您比较功能的具体实现
            # 作为示例，假设我们使用batch_id作为比较ID
            analysis_list = (
                db.query(models.Analysis)
                .filter(
                    models.Analysis.batch_id == entity_id, models.Analysis.status == "completed"
                )
                .all()
            )

            if not analysis_list or len(analysis_list) < 2:
                return None

            # 获取比较结果文件
            comparison_path = os.path.join(
                os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"),
                "comparisons",
                entity_id,
                "status.json",
            )

            if not os.path.exists(comparison_path):
                return None

            # 读取比较结果文件
            async with aiofiles.open(comparison_path, encoding="utf-8") as f:
                comparison_data = json.loads(await f.read())

            # 获取文件信息
            files = []
            for analysis in analysis_list:
                file = db.query(models.File).filter(models.File.id == analysis.file_id).first()
                if file:
                    files.append(
                        {
                            "id": file.id,
                            "filename": file.filename,
                            "file_type": file.file_type,
                            "file_size": file.file_size,
                            "hash_md5": file.hash_md5,
                            "hash_sha1": file.hash_sha1,
                            "hash_sha256": file.hash_sha256,
                        }
                    )

            # 组合数据
            return {
                "comparison": {
                    "id": entity_id,
                    "start_time": comparison_data.get("start_time"),
                    "end_time": comparison_data.get("end_time"),
                    "status": comparison_data.get("status"),
                },
                "files": files,
                "results": comparison_data,
            }

        return None

    except Exception as e:
        logger.error(f"加载实体数据失败: {e!s}")
        return None


def generate_report_data(
    template_data: Dict[str, Any], entity_data: Dict[str, Any], entity_type: str
) -> Dict[str, Any]:
    """
    根据模板和实体数据生成报告数据

    Args:
        template_data: 模板数据
        entity_data: 实体数据
        entity_type: 实体类型

    Returns:
        报告数据
    """
    # 获取模板中定义的部分
    sections = template_data.get("sections", [])

    # 结果数据
    result_data = {
        "title": template_data.get("title", "分析报告"),
        "subtitle": template_data.get("subtitle", ""),
        "generated_at": datetime.now(UTC).isoformat(),
        "entity_type": entity_type,
        "sections": [],
    }

    # 添加实体基本信息
    if entity_type == "analysis":
        result_data["file"] = entity_data.get("file", {})
        result_data["analysis"] = entity_data.get("analysis", {})
    elif entity_type == "comparison":
        result_data["files"] = entity_data.get("files", [])
        result_data["comparison"] = entity_data.get("comparison", {})

    # 处理每个部分
    for section in sections:
        section_type = section.get("type")
        section_title = section.get("title", "")

        if section_type == "summary":
            # 摘要部分
            section_data = {
                "type": "summary",
                "title": section_title,
                "content": generate_summary_section(entity_data, entity_type),
            }
        elif section_type == "functions":
            # 函数部分
            section_data = {
                "type": "functions",
                "title": section_title,
                "content": generate_functions_section(
                    entity_data, entity_type, section.get("options", {})
                ),
            }
        elif section_type == "vulnerabilities":
            # 漏洞部分
            section_data = {
                "type": "vulnerabilities",
                "title": section_title,
                "content": generate_vulnerabilities_section(
                    entity_data, entity_type, section.get("options", {})
                ),
            }
        elif section_type == "strings":
            # 字符串部分
            section_data = {
                "type": "strings",
                "title": section_title,
                "content": generate_strings_section(
                    entity_data, entity_type, section.get("options", {})
                ),
            }
        elif section_type == "binary_diff":
            # 二进制差异部分
            section_data = {
                "type": "binary_diff",
                "title": section_title,
                "content": generate_binary_diff_section(entity_data, section.get("options", {})),
            }
        elif section_type == "text":
            # 纯文本部分
            section_data = {
                "type": "text",
                "title": section_title,
                "content": section.get("content", ""),
            }
        else:
            # 未知部分类型
            continue

        result_data["sections"].append(section_data)

    return result_data


def generate_summary_section(entity_data: Dict[str, Any], entity_type: str) -> Dict[str, Any]:
    """生成摘要部分内容"""
    if entity_type == "analysis":
        results = entity_data.get("results", {})

        # 提取关键统计信息
        stats = {
            "function_count": len(results.get("functions", [])),
            "vulnerability_count": len(results.get("vulnerabilities", [])),
            "string_count": len(results.get("strings", [])),
            "critical_vulnerabilities": sum(
                1 for v in results.get("vulnerabilities", []) if v.get("severity") == "Critical"
            ),
            "high_vulnerabilities": sum(
                1 for v in results.get("vulnerabilities", []) if v.get("severity") == "High"
            ),
        }

        # 生成风险评分
        risk_score = (
            stats["critical_vulnerabilities"] * 10 + stats["high_vulnerabilities"] * 5
        ) / max(1, stats["function_count"] / 10)
        risk_score = min(max(risk_score, 0), 10)  # 限制在0-10之间

        risk_level = "低"
        if risk_score > 7:
            risk_level = "高"
        elif risk_score > 3:
            risk_level = "中"

        return {
            "stats": stats,
            "risk_score": round(risk_score, 1),
            "risk_level": risk_level,
            "analysis_time": entity_data.get("analysis", {}).get("end_time"),
        }

    if entity_type == "comparison":
        results = entity_data.get("results", {})

        # 提取比较摘要信息
        summary = results.get("summary", {})

        return {
            "comparison_summary": summary,
            "files_count": len(entity_data.get("files", [])),
            "comparison_time": entity_data.get("comparison", {}).get("end_time"),
        }

    return {}


def generate_functions_section(
    entity_data: Dict[str, Any], entity_type: str, options: Dict[str, Any]
) -> Dict[str, Any]:
    """生成函数部分内容"""
    if entity_type == "analysis":
        results = entity_data.get("results", {})
        functions = results.get("functions", [])

        # 应用筛选
        if "max_count" in options:
            functions = functions[: options["max_count"]]

        if "min_complexity" in options:
            functions = [
                f for f in functions if f.get("complexity", 0) >= options["min_complexity"]
            ]

        if "filter_library" in options and options["filter_library"]:
            functions = [f for f in functions if not f.get("is_library", False)]

        # 排序
        sort_by = options.get("sort_by", "complexity")
        reverse = options.get("sort_desc", True)

        if sort_by == "complexity":
            functions = sorted(functions, key=lambda f: f.get("complexity", 0), reverse=reverse)
        elif sort_by == "size":
            functions = sorted(functions, key=lambda f: f.get("size", 0), reverse=reverse)
        elif sort_by == "name":
            functions = sorted(functions, key=lambda f: f.get("name", ""), reverse=reverse)

        return {
            "functions": functions,
            "total_count": len(results.get("functions", [])),
            "displayed_count": len(functions),
        }

    return {"functions": []}


def generate_vulnerabilities_section(
    entity_data: Dict[str, Any], entity_type: str, options: Dict[str, Any]
) -> Dict[str, Any]:
    """生成漏洞部分内容"""
    if entity_type == "analysis":
        results = entity_data.get("results", {})
        vulnerabilities = results.get("vulnerabilities", [])

        # 应用筛选
        if "max_count" in options:
            vulnerabilities = vulnerabilities[: options["max_count"]]

        if "min_severity" in options:
            severity_levels = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
            min_level = severity_levels.get(options["min_severity"], 0)
            vulnerabilities = [
                v for v in vulnerabilities if severity_levels.get(v.get("severity"), 0) >= min_level
            ]

        # 排序
        sort_by = options.get("sort_by", "severity")
        reverse = options.get("sort_desc", True)

        if sort_by == "severity":
            severity_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
            vulnerabilities = sorted(
                vulnerabilities,
                key=lambda v: severity_order.get(v.get("severity"), 0),
                reverse=reverse,
            )
        elif sort_by == "confidence":
            confidence_order = {"High": 3, "Medium": 2, "Low": 1}
            vulnerabilities = sorted(
                vulnerabilities,
                key=lambda v: confidence_order.get(v.get("confidence"), 0),
                reverse=reverse,
            )
        elif sort_by == "type":
            vulnerabilities = sorted(
                vulnerabilities, key=lambda v: v.get("type", ""), reverse=reverse
            )

        # 按严重性分组
        grouped = {}
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "Unknown")
            if severity not in grouped:
                grouped[severity] = []
            grouped[severity].append(vuln)

        return {
            "vulnerabilities": vulnerabilities,
            "grouped": grouped,
            "total_count": len(results.get("vulnerabilities", [])),
            "displayed_count": len(vulnerabilities),
        }

    return {"vulnerabilities": []}


def generate_strings_section(
    entity_data: Dict[str, Any], entity_type: str, options: Dict[str, Any]
) -> Dict[str, Any]:
    """生成字符串部分内容"""
    if entity_type == "analysis":
        results = entity_data.get("results", {})
        strings = results.get("strings", [])

        # 应用筛选
        if "max_count" in options:
            strings = strings[: options["max_count"]]

        if "filter_interesting" in options and options["filter_interesting"]:
            strings = [s for s in strings if s.get("is_interesting", False)]

        if "min_length" in options:
            strings = [s for s in strings if len(s.get("value", "")) >= options["min_length"]]

        # 排序
        sort_by = options.get("sort_by", "value")
        reverse = options.get("sort_desc", False)

        if sort_by == "value":
            strings = sorted(strings, key=lambda s: s.get("value", ""), reverse=reverse)
        elif sort_by == "address":
            # 地址可能是十六进制字符串
            def get_addr(s: Any) -> Any:
                addr = s.get("address", "0")
                if isinstance(addr, str) and addr.startswith("0x"):
                    return int(addr, 16)
                return addr

            strings = sorted(strings, key=get_addr, reverse=reverse)

        return {
            "strings": strings,
            "total_count": len(results.get("strings", [])),
            "displayed_count": len(strings),
        }

    return {"strings": []}


def generate_binary_diff_section(
    entity_data: Dict[str, Any], options: Dict[str, Any]
) -> Dict[str, Any]:
    """生成二进制差异部分内容"""
    if "results" in entity_data and "binary_diff" in entity_data["results"]:
        binary_diff = entity_data["results"]["binary_diff"]

        # 提取重要变更
        significant_diffs = binary_diff.get("significant_diffs", [])

        # 应用筛选
        if "max_count" in options:
            significant_diffs = significant_diffs[: options["max_count"]]

        if "min_importance" in options:
            significant_diffs = [
                d for d in significant_diffs if d.get("importance", 0) >= options["min_importance"]
            ]

        # 变更集群
        change_clusters = binary_diff.get("change_clusters", [])

        return {
            "summary": binary_diff.get("summary", {}),
            "significant_diffs": significant_diffs,
            "change_clusters": change_clusters,
            "total_diffs": binary_diff.get("diffs_count", 0),
            "displayed_count": len(significant_diffs),
        }

    return {"binary_diff": {}}


async def generate_pdf_with_reportlab(
    report_data: Dict[str, Any], output_file: str, logo_path: Optional[str] = None
) -> bool:
    """
    使用ReportLab生成PDF报告

    Args:
        report_data: 报告数据
        output_file: 输出文件路径
        logo_path: Logo路径

    Returns:
        成功标志
    """
    if not has_reportlab:
        logger.error("未安装ReportLab，无法生成PDF")
        return False

    try:
        # 创建PDF文档
        doc = SimpleDocTemplate(
            output_file, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=36
        )

        # 获取样式
        styles = getSampleStyleSheet()
        title_style = styles["Heading1"]
        subtitle_style = styles["Heading2"]
        normal_style = styles["Normal"]

        # 创建内容
        story = []

        # 添加标题
        title = report_data.get("title", "分析报告")
        story.append(Paragraph(title, title_style))

        subtitle = report_data.get("subtitle", "")
        if subtitle:
            story.append(Paragraph(subtitle, subtitle_style))

        story.append(Spacer(1, 0.25 * inch))
        story.append(Paragraph(f"生成时间: {report_data.get('generated_at', '')}", normal_style))

        # 添加文件信息
        entity_type = report_data.get("entity_type", "")
        if entity_type == "analysis" and "file" in report_data:
            story.append(Spacer(1, 0.5 * inch))
            story.append(Paragraph("文件信息", subtitle_style))

            file_info = report_data.get("file", {})
            if file_info:
                data = [
                    ["文件名", file_info.get("filename", "")],
                    ["文件类型", file_info.get("file_type", "")],
                    ["文件大小", f"{file_info.get('file_size', '')} 字节"],
                ]

                if "hash_md5" in file_info:
                    data.append(["MD5 哈希", file_info.get("hash_md5", "")])
                if "hash_sha1" in file_info:
                    data.append(["SHA-1 哈希", file_info.get("hash_sha1", "")])
                if "hash_sha256" in file_info:
                    data.append(["SHA-256 哈希", file_info.get("hash_sha256", "")])

                table = Table(data, colWidths=[1.5 * inch, 4 * inch])
                table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (0, -1), colors.lightgrey),
                            ("GRID", (0, 0), (-1, -1), 1, colors.black),
                            ("PADDING", (0, 0), (-1, -1), 6),
                        ]
                    )
                )
                story.append(table)

        # 添加各个部分
        for section in report_data.get("sections", []):
            section_title = section.get("title", "")
            section_type = section.get("type", "")

            story.append(Spacer(1, 0.5 * inch))
            story.append(Paragraph(section_title, subtitle_style))

            # 根据不同的部分类型生成不同的内容
            if section_type == "summary":
                content = section.get("content", {})

                if entity_type == "analysis":
                    stats = content.get("stats", {})

                    # 摘要信息段落
                    summary_text = [
                        f"函数数量: {stats.get('function_count', 0)}",
                        f"漏洞数量: {stats.get('vulnerability_count', 0)} "
                        + f"(其中关键: {stats.get('critical_vulnerabilities', 0)}, "
                        + f"高危: {stats.get('high_vulnerabilities', 0)})",
                        f"字符串数量: {stats.get('string_count', 0)}",
                    ]

                    risk_level = content.get("risk_level", "")
                    risk_score = content.get("risk_score", 0)
                    summary_text.append(f"风险评分: {risk_score} / 10 ({risk_level}风险)")

                    for text in summary_text:
                        story.append(Paragraph(text, normal_style))
                        story.append(Spacer(1, 0.1 * inch))

            elif section_type == "text":
                content = section.get("content", "")
                story.append(Paragraph(content, normal_style))

        # 添加页脚
        story.append(Spacer(1, 1 * inch))
        footer_style = ParagraphStyle("footer", parent=normal_style, alignment=1)
        story.append(Paragraph("由 Rever 分析系统生成", footer_style))
        story.append(Paragraph(f"生成时间: {report_data.get('generated_at', '')}", footer_style))

        # 添加页眉Logo
        def add_page_elements(canvas: Any, doc: Any) -> None:
            # 保存状态
            canvas.saveState()

            # 插入Logo到右上角
            if logo_path and os.path.exists(logo_path):
                try:
                    # 获取Logo尺寸
                    img = Image.open(logo_path)
                    width, height = img.size

                    # 调整大小，保持比例，高度为30
                    aspect = width / height
                    img_width = 30 * aspect
                    img_height = 30

                    # 在右上角绘制Logo
                    canvas.drawImage(
                        logo_path,
                        doc.pagesize[0] - img_width - 72,
                        doc.pagesize[1] - img_height - 36,
                        width=img_width,
                        height=img_height,
                    )
                except Exception as e:
                    logger.warning(f"无法添加Logo: {e!s}")

            # 添加页码
            canvas.setFont("Helvetica", 9)
            canvas.drawString(doc.pagesize[0] / 2, 0.5 * inch, f"页码: {canvas.getPageNumber()}")

            # 恢复状态
            canvas.restoreState()

        # 构建PDF
        doc.build(story, onFirstPage=add_page_elements, onLaterPages=add_page_elements)
        return True

    except Exception as e:
        logger.error(f"ReportLab生成PDF失败: {e!s}")
        return False


async def render_report(
    report_data: Dict[str, Any], template_name: str, output_format: str, output_name: str
) -> Optional[str]:
    """
    渲染报告

    Args:
        report_data: 报告数据
        template_name: 模板名称
        output_format: 输出格式
        output_name: 输出文件名

    Returns:
        报告文件路径
    """
    try:
        # 确保报告目录存在
        os.makedirs(REPORTS_DIR, exist_ok=True)

        # 确保logo文件存在
        logo_path = os.path.join(os.getcwd(), "logo.png")
        if not os.path.exists(logo_path):
            logger.warning(f"Logo文件不存在: {logo_path}")
            logo_path = None

        # 如果模板不存在，使用默认模板
        template_path = os.path.join(TEMPLATES_DIR, f"{template_name}.html")
        if not os.path.exists(template_path):
            template_name = "default"
            template_path = os.path.join(TEMPLATES_DIR, "default.html")

            # 如果默认模板也不存在，创建一个
            if not os.path.exists(template_path):
                await create_default_template()

        # 渲染HTML
        template = template_env.get_template(f"{template_name}.html")
        html_content = template.render(**report_data, logo_path=logo_path)

        # 根据输出格式进行转换
        if output_format == "html":
            # 直接保存HTML
            output_file = os.path.join(REPORTS_DIR, f"{output_name}.html")
            async with aiofiles.open(output_file, "w", encoding="utf-8") as f:
                await f.write(html_content)

            return output_file

        if output_format == "pdf":
            output_file = os.path.join(REPORTS_DIR, f"{output_name}.pdf")

            # WeasyPrint 主路径 (canonical HTML→PDF 引擎, pyproject 声明, 与 html 格式视觉一致)。
            # wkhtmltopdf 上游已 archived 且从 Debian 12 移除, 生产装不上 → weasyprint 优先。
            # base_url=TEMPLATES_DIR 使 logo/相对 CSS 正确解析 (否则静默丢失且不触发降级)。
            # write_pdf 同步 CPU 密集 → asyncio.to_thread 避免阻塞事件循环。
            # 写临时文件后原子替换, 失败不留残缺 PDF; 缺 Pango 时 import 抛 OSError, 被 except 兜住降级。
            tmp_pdf = f"{output_file}.tmp"
            try:

                def _weasy_render() -> None:
                    from weasyprint import HTML

                    HTML(string=html_content, base_url=TEMPLATES_DIR).write_pdf(tmp_pdf)
                    os.replace(tmp_pdf, output_file)

                await asyncio.to_thread(_weasy_render)
                logger.info("使用WeasyPrint生成PDF")
                return output_file
            except Exception as e:
                logger.warning(f"WeasyPrint生成PDF失败, 降级到wkhtmltopdf/ReportLab: {e!s}")
                if os.path.exists(tmp_pdf):
                    try:
                        os.unlink(tmp_pdf)
                    except OSError:
                        pass

            # 尝试使用wkhtmltopdf
            try:
                # 检查wkhtmltopdf是否可用
                process = await asyncio.create_subprocess_exec(
                    "which", "wkhtmltopdf", stdout=subprocess.PIPE, stderr=subprocess.PIPE
                )
                stdout, stderr = await process.communicate()
                wkhtmltopdf_available = process.returncode == 0

                if wkhtmltopdf_available:
                    # 创建临时HTML文件
                    with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as temp:
                        temp_path = temp.name
                        temp.write(html_content.encode("utf-8"))

                    try:
                        # 构建wkhtmltopdf命令行参数
                        wkhtmltopdf_args = [
                            "wkhtmltopdf",
                            "--enable-local-file-access",
                            "--footer-center",
                            "页码: [page]/[topage]",
                        ]

                        # 如果logo存在，添加到每页的右上角
                        if logo_path:
                            # 计算logo大小和位置，设置为页眉右边
                            wkhtmltopdf_args.extend(
                                [
                                    "--header-html",
                                    f'<div style="text-align: right; margin: 10px 10px 0 0;"><img src="{logo_path}" style="height: 30px;"/></div>',
                                ]
                            )

                        # 添加输入和输出文件
                        wkhtmltopdf_args.extend([temp_path, output_file])

                        # 执行转换
                        process = await asyncio.create_subprocess_exec(
                            *wkhtmltopdf_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                        )

                        stdout, stderr = await process.communicate()

                        if process.returncode == 0:
                            return output_file
                        logger.warning(f"wkhtmltopdf转换失败: {stderr.decode()}")
                        # 失败时尝试使用ReportLab
                    finally:
                        # 删除临时文件
                        os.unlink(temp_path)
                else:
                    logger.info("wkhtmltopdf不可用，尝试使用ReportLab替代")
            except Exception as e:
                logger.warning(f"wkhtmltopdf执行失败: {e!s}")

            # 回退到ReportLab
            if has_reportlab:
                logger.info("使用ReportLab生成PDF")
                success = await generate_pdf_with_reportlab(report_data, output_file, logo_path)
                if success:
                    return output_file
            else:
                logger.error("未安装ReportLab，无法生成PDF")

        elif output_format == "docx":
            # 使用pandoc转换为DOCX
            output_file = os.path.join(REPORTS_DIR, f"{output_name}.docx")

            # 创建临时HTML文件
            with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as temp:
                temp_path = temp.name
                temp.write(html_content.encode("utf-8"))

            try:
                # 执行转换
                process = await asyncio.create_subprocess_exec(
                    "pandoc",
                    "-f",
                    "html",
                    "-t",
                    "docx",
                    "-o",
                    output_file,
                    temp_path,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )

                stdout, stderr = await process.communicate()

                if process.returncode != 0:
                    logger.error(f"DOCX转换失败: {stderr.decode()}")
                    return None

                return output_file

            finally:
                # 删除临时文件
                os.unlink(temp_path)

        elif output_format == "sarif":
            # 【c671 新增】SARIF 2.1.0 格式导出（OASIS 标准——静态分析互操作格式）
            # 复用 reporting 层的 SARIF 渲染器（sarif_renderer.py）——不重复实现
            from src.analyzers_unified.reporting.sarif_renderer import (
                findings_to_sarif,
                render_sarif_to_file,
            )

            # 从 report_data 中提取 findings 列表（兼容多种字段名）
            findings = (
                report_data.get("findings")
                or report_data.get("results")
                or report_data.get("vulnerabilities")
                or []
            )

            # 构建 SARIF 文档
            sarif_doc = findings_to_sarif(
                findings=findings,
                target_name=report_data.get("target_name", "unknown"),
                analysis_type=report_data.get("analysis_type", "security"),
                strategy=report_data.get("strategy", ""),
                workspace_id=report_data.get("workspace_id", ""),
                attack_paths=report_data.get("attack_paths"),
                compliance_mapping=report_data.get("compliance_mapping"),
            )

            # 写入文件
            output_file = os.path.join(REPORTS_DIR, f"{output_name}.sarif.json")
            render_sarif_to_file(sarif_doc, output_file)

            return output_file

        return None

    except Exception as e:
        logger.error(f"渲染报告失败: {e!s}")
        return None


async def create_default_template() -> None:
    """创建默认报告模板"""
    template_path = os.path.join(TEMPLATES_DIR, "default.html")

    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>{{ title }}</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 0; padding: 20px; color: #333; }
            .header { position: relative; text-align: center; margin-bottom: 30px; }
            .logo { position: absolute; top: 0; right: 0; height: 40px; }
            .subtitle { font-size: 18px; color: #666; margin-bottom: 10px; }
            .section { margin-bottom: 30px; }
            .section-title { font-size: 20px; color: #444; border-bottom: 1px solid #ddd; padding-bottom: 5px; margin-bottom: 15px; }
            table { width: 100%; border-collapse: collapse; margin: 15px 0; }
            th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
            th { background-color: #f5f5f5; }
            .summary-box { background-color: #f9f9f9; padding: 15px; border-radius: 5px; margin-bottom: 20px; }
            .risk-high { color: #d9534f; }
            .risk-medium { color: #f0ad4e; }
            .risk-low { color: #5cb85c; }
            .severity-Critical { background-color: #ffdddd; }
            .severity-High { background-color: #ffe6cc; }
            .severity-Medium { background-color: #fff9c4; }
            .footer { text-align: center; font-size: 12px; color: #777; margin-top: 30px; border-top: 1px solid #ddd; padding-top: 10px; }
        </style>
    </head>
    <body>
        <div class="header">
            {% if logo_path %}
            <img src="{{ logo_path }}" alt="Logo" class="logo" />
            {% endif %}
            <h1>{{ title }}</h1>
            {% if subtitle %}
            <div class="subtitle">{{ subtitle }}</div>
            {% endif %}
            <div>生成时间: {{ generated_at }}</div>
        </div>

        {% if entity_type == "analysis" %}
        <div class="section">
            <h2 class="section-title">文件信息</h2>
            <table>
                <tr>
                    <th>文件名</th>
                    <td>{{ file.filename }}</td>
                </tr>
                <tr>
                    <th>文件类型</th>
                    <td>{{ file.file_type }}</td>
                </tr>
                <tr>
                    <th>文件大小</th>
                    <td>{{ file.file_size }} 字节</td>
                </tr>
                {% if file.hash_md5 %}
                <tr>
                    <th>MD5 哈希</th>
                    <td>{{ file.hash_md5 }}</td>
                </tr>
                {% endif %}
                {% if file.hash_sha1 %}
                <tr>
                    <th>SHA-1 哈希</th>
                    <td>{{ file.hash_sha1 }}</td>
                </tr>
                {% endif %}
                {% if file.hash_sha256 %}
                <tr>
                    <th>SHA-256 哈希</th>
                    <td>{{ file.hash_sha256 }}</td>
                </tr>
                {% endif %}
            </table>
        </div>
        {% endif %}

        {% if entity_type == "comparison" %}
        <div class="section">
            <h2 class="section-title">比较信息</h2>
            <div>比较的文件:</div>
            <table>
                <tr>
                    <th>文件名</th>
                    <th>类型</th>
                    <th>大小</th>
                    <th>SHA-256</th>
                </tr>
                {% for file in files %}
                <tr>
                    <td>{{ file.filename }}</td>
                    <td>{{ file.file_type }}</td>
                    <td>{{ file.file_size }} 字节</td>
                    <td>{{ file.hash_sha256 }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
        {% endif %}

        {% for section in sections %}
        <div class="section">
            <h2 class="section-title">{{ section.title }}</h2>

            {% if section.type == "summary" %}
                <div class="summary-box">
                    {% if entity_type == "analysis" %}
                        <div>
                            <strong>函数数量:</strong> {{ section.content.stats.function_count }}
                        </div>
                        <div>
                            <strong>漏洞数量:</strong> {{ section.content.stats.vulnerability_count }}
                            (其中关键: {{ section.content.stats.critical_vulnerabilities }},
                            高危: {{ section.content.stats.high_vulnerabilities }})
                        </div>
                        <div>
                            <strong>字符串数量:</strong> {{ section.content.stats.string_count }}
                        </div>
                        <div>
                            <strong>风险评分:</strong>
                            <span class="risk-{% if section.content.risk_level == '高' %}high{% elif section.content.risk_level == '中' %}medium{% else %}low{% endif %}">
                                {{ section.content.risk_score }} / 10 ({{ section.content.risk_level }}风险)
                            </span>
                        </div>
                    {% elif entity_type == "comparison" %}
                        {% if section.content.comparison_summary %}
                        <table>
                            <tr>
                                <th>比较项</th>
                                <th>结果</th>
                            </tr>
                            {% for key, value in section.content.comparison_summary.items() %}
                            <tr>
                                <td>{{ key }}</td>
                                <td>{{ value }}</td>
                            </tr>
                            {% endfor %}
                        </table>
                        {% endif %}
                    {% endif %}
                </div>
            {% endif %}

            {% if section.type == "functions" %}
                <div>
                    显示 {{ section.content.displayed_count }} 个函数 (总共 {{ section.content.total_count }} 个)
                </div>
                {% if section.content.functions %}
                <table>
                    <tr>
                        <th>函数名</th>
                        <th>地址</th>
                        <th>大小</th>
                        <th>复杂度</th>
                        <th>库函数</th>
                    </tr>
                    {% for func in section.content.functions %}
                    <tr>
                        <td>{{ func.name }}</td>
                        <td>{{ func.address }}</td>
                        <td>{{ func.size }}</td>
                        <td>{{ func.complexity }}</td>
                        <td>{{ "是" if func.is_library else "否" }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% else %}
                <p>没有函数数据</p>
                {% endif %}
            {% endif %}

            {% if section.type == "vulnerabilities" %}
                <div>
                    显示 {{ section.content.displayed_count }} 个漏洞 (总共 {{ section.content.total_count }} 个)
                </div>
                {% if section.content.vulnerabilities %}
                <table>
                    <tr>
                        <th>类型</th>
                        <th>严重程度</th>
                        <th>描述</th>
                        <th>置信度</th>
                    </tr>
                    {% for vuln in section.content.vulnerabilities %}
                    <tr class="severity-{{ vuln.severity }}">
                        <td>{{ vuln.type }}</td>
                        <td>{{ vuln.severity }}</td>
                        <td>{{ vuln.description }}</td>
                        <td>{{ vuln.confidence }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% else %}
                <p>没有漏洞数据</p>
                {% endif %}
            {% endif %}

            {% if section.type == "strings" %}
                <div>
                    显示 {{ section.content.displayed_count }} 个字符串 (总共 {{ section.content.total_count }} 个)
                </div>
                {% if section.content.strings %}
                <table>
                    <tr>
                        <th>值</th>
                        <th>地址</th>
                    </tr>
                    {% for str in section.content.strings %}
                    <tr>
                        <td>{{ str.value }}</td>
                        <td>{{ str.address }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% else %}
                <p>没有字符串数据</p>
                {% endif %}
            {% endif %}

            {% if section.type == "binary_diff" %}
                {% if section.content.summary %}
                <div class="summary-box">
                    <div>
                        <strong>总函数数:</strong> {{ section.content.summary.total_functions }}
                    </div>
                    <div>
                        <strong>相同函数:</strong> {{ section.content.summary.identical_functions }}
                    </div>
                    <div>
                        <strong>修改函数:</strong> {{ section.content.summary.modified_functions }}
                    </div>
                    <div>
                        <strong>新增函数:</strong> {{ section.content.summary.added_functions }}
                    </div>
                    <div>
                        <strong>删除函数:</strong> {{ section.content.summary.removed_functions }}
                    </div>
                    <div>
                        <strong>关键变更:</strong> {{ section.content.summary.critical_changes }}
                    </div>
                </div>
                {% endif %}

                {% if section.content.significant_diffs %}
                <h3>重要变更</h3>
                <table>
                    <tr>
                        <th>函数名</th>
                        <th>状态</th>
                        <th>相似度</th>
                        <th>重要性</th>
                        <th>敏感函数</th>
                    </tr>
                    {% for diff in section.content.significant_diffs %}
                    <tr>
                        <td>{{ diff.function_name }}</td>
                        <td>{{ diff.status }}</td>
                        <td>{{ "%.2f"|format(diff.similarity) }}</td>
                        <td>{{ diff.importance }}/10</td>
                        <td>{{ "是" if diff.is_sensitive else "否" }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% endif %}
            {% endif %}

            {% if section.type == "text" %}
                <div>{{ section.content }}</div>
            {% endif %}
        </div>
        {% endfor %}

        <div class="footer">
            <p>由 Rever 分析系统生成</p>
            <p>生成时间: {{ generated_at }}</p>
        </div>
    </body>
    </html>
    """

    async with aiofiles.open(template_path, "w", encoding="utf-8") as f:
        await f.write(html_content)

    logger.info("已创建默认报告模板")


async def create_system_templates(db: Session) -> None:
    """创建系统默认模板"""

    # 检查是否已存在系统模板
    if db.query(models.ReportTemplate).filter(models.ReportTemplate.is_system).count() > 0:
        logger.info("系统报告模板已存在，跳过初始化")
        return

    # 创建标准分析报告模板
    standard_analysis = models.ReportTemplate(
        name="标准分析报告",
        description="包含基本文件信息、函数分析和漏洞分析的标准报告",
        template_type="analysis",
        is_system=True,
        template_data=json.dumps(
            {
                "title": "分析报告",
                "subtitle": "包含基本文件信息、函数分析和漏洞分析",
                "template_file": "default",
                "sections": [
                    {"type": "summary", "title": "分析摘要"},
                    {
                        "type": "functions",
                        "title": "函数分析",
                        "options": {
                            "max_count": 50,
                            "sort_by": "complexity",
                            "sort_desc": True,
                            "filter_library": True,
                        },
                    },
                    {
                        "type": "vulnerabilities",
                        "title": "漏洞分析",
                        "options": {
                            "min_severity": "Medium",
                            "sort_by": "severity",
                            "sort_desc": True,
                        },
                    },
                    {
                        "type": "strings",
                        "title": "字符串分析",
                        "options": {
                            "max_count": 30,
                            "filter_interesting": True,
                            "sort_by": "value",
                        },
                    },
                ],
            }
        ),
        is_public=True,
        is_active=True,
    )

    # 创建简洁分析报告模板
    brief_analysis = models.ReportTemplate(
        name="简洁分析报告",
        description="仅包含摘要和主要漏洞的简洁报告",
        template_type="analysis",
        is_system=True,
        template_data=json.dumps(
            {
                "title": "简洁分析报告",
                "subtitle": "摘要和主要发现",
                "template_file": "default",
                "sections": [
                    {"type": "summary", "title": "分析摘要"},
                    {
                        "type": "vulnerabilities",
                        "title": "主要漏洞",
                        "options": {
                            "min_severity": "High",
                            "sort_by": "severity",
                            "sort_desc": True,
                        },
                    },
                    {
                        "type": "text",
                        "title": "结论",
                        "content": "此报告提供了文件分析的高级概述。如需详细信息，请生成标准或详细分析报告。",
                    },
                ],
            }
        ),
        is_public=True,
        is_active=True,
    )

    # 创建标准比较报告模板
    standard_comparison = models.ReportTemplate(
        name="标准比较报告",
        description="包含文件比较和二进制差异分析的标准报告",
        template_type="comparison",
        is_system=True,
        template_data=json.dumps(
            {
                "title": "比较分析报告",
                "subtitle": "文件比较和二进制差异分析",
                "template_file": "default",
                "sections": [
                    {"type": "summary", "title": "比较摘要"},
                    {
                        "type": "binary_diff",
                        "title": "二进制差异分析",
                        "options": {"max_count": 50},
                    },
                    {
                        "type": "text",
                        "title": "说明",
                        "content": "本报告比较了两个二进制文件之间的差异。重要变更部分列出了最重要的函数变化。",
                    },
                ],
            }
        ),
        is_public=True,
        is_active=True,
    )

    # 添加到数据库
    db.add_all([standard_analysis, brief_analysis, standard_comparison])

    # 提交更改
    db.commit()

    logger.info("已创建系统报告模板")
