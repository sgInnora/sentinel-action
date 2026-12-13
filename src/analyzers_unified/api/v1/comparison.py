import os
import sys

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../")))
import asyncio
import json
import logging
import os
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from src.api import schemas, services
from src.api.dependencies.rbac import require_permission
from src.api.handlers import (
    models,  # ORM 模型 (原 `from src.api import models` 指 Pydantic 包, 缺 Analysis 等 ORM 类致 AttributeError)
)
from src.api.handlers.database import get_db
from src.api.handlers.models import Permission
from src.api.handlers.models import User as DBUser
from src.api.services.access_scope import can_access_file as _can_access_file
from src.api.services.analysis_management import can_access_analysis
from src.api.services.auth import get_current_user
from src.api.services.websocket import manager


router = APIRouter(
    prefix="/comparison",
    tags=["comparison"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
)

logger = logging.getLogger(__name__)


def _require_file(db: Session, file_id: int, current_user: DBUser) -> Any:
    f = services.get_file(db, file_id)
    if not f or not _can_access_file(f, current_user):
        raise HTTPException(status_code=404, detail=f"找不到ID为 {file_id} 的文件")
    return f


def _require_analysis(db: Session, analysis_id: int, current_user: DBUser) -> Any:
    a = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if not a or not can_access_analysis(a, current_user):
        raise HTTPException(status_code=404, detail=f"找不到分析 {analysis_id}")
    return a


def _latest_completed_analysis(db: Session, file_id: int, current_user: DBUser) -> None:
    """Latest completed analysis for a file that current_user can access."""
    rows = (
        db.query(models.Analysis)
        .filter(models.Analysis.file_id == file_id, models.Analysis.status == "completed")
        .order_by(models.Analysis.end_time.desc())
        .all()
    )
    for a in rows:
        if can_access_analysis(a, current_user):
            return a
    return None


def _require_completed_analysis_for_file(
    db: Session, file_id: int, current_user: DBUser, filename: str = ""
):
    a = _latest_completed_analysis(db, file_id, current_user)
    if a is None:
        label = filename or str(file_id)
        raise HTTPException(status_code=404, detail=f"文件 {label} 没有完成的分析")
    return a


@router.get("/")
async def compare_files(
    file1: int = Query(..., description="First file ID"),
    file2: int = Query(..., description="Second file ID"),
    comparison_type: str = Query(
        "all", description="Comparison type: all, binary, functions, strings, vulnerabilities"
    ),
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """比较两个分析文件的结果"""
    # 获取文件信息（progressive file isolation）
    file1_info = _require_file(db, file1, current_user)
    file2_info = _require_file(db, file2, current_user)

    # 获取最新的可访问分析结果（progressive analysis isolation）
    file1_analysis = _require_completed_analysis_for_file(
        db, file1, current_user, getattr(file1_info, "filename", str(file1))
    )
    file2_analysis = _require_completed_analysis_for_file(
        db, file2, current_user, getattr(file2_info, "filename", str(file2))
    )

    try:
        # 加载分析结果
        file1_result_path = file1_analysis.result_path
        file2_result_path = file2_analysis.result_path

        with open(file1_result_path, encoding="utf-8") as f1:
            file1_data = json.load(f1)

        with open(file2_result_path, encoding="utf-8") as f2:
            file2_data = json.load(f2)

        # 进行差异性分析
        comparison_data = compare_analysis_results(file1_info, file1_data, file2_info, file2_data)

        return comparison_data

    except Exception as e:
        logger.error(f"比较分析出错: {e!s}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"比较分析失败: {e!s}")


@router.get("/advanced-binary-diff")
async def advanced_binary_diff(
    file1: int = Query(..., description="First file ID"),
    file2: int = Query(..., description="Second file ID"),
    detail_level: str = Query("medium", description="Detail level: low, medium, high"),
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """高级二进制差异比较分析"""
    # 获取文件信息（progressive file isolation）
    file1_info = _require_file(db, file1, current_user)
    file2_info = _require_file(db, file2, current_user)

    # 获取最新的可访问分析结果（progressive analysis isolation）
    file1_analysis = _require_completed_analysis_for_file(
        db, file1, current_user, getattr(file1_info, "filename", str(file1))
    )
    file2_analysis = _require_completed_analysis_for_file(
        db, file2, current_user, getattr(file2_info, "filename", str(file2))
    )

    try:
        # 加载分析结果
        file1_result_path = file1_analysis.result_path
        file2_result_path = file2_analysis.result_path

        with open(file1_result_path, encoding="utf-8") as f1:
            file1_data = json.load(f1)

        with open(file2_result_path, encoding="utf-8") as f2:
            file2_data = json.load(f2)

        # 提取文件基本信息
        file1 = {
            "id": file1_info.id,
            "filename": file1_info.filename,
            "file_type": file1_info.file_type,
            "file_size": file1_info.file_size,
            "version": extract_version(file1_info.filename),
            "upload_time": file1_info.upload_time.isoformat() if file1_info.upload_time else None,
        }

        file2 = {
            "id": file2_info.id,
            "filename": file2_info.filename,
            "file_type": file2_info.file_type,
            "file_size": file2_info.file_size,
            "version": extract_version(file2_info.filename),
            "upload_time": file2_info.upload_time.isoformat() if file2_info.upload_time else None,
        }

        # 进行高级二进制差异分析
        binary_diff_data = perform_binary_diff_analysis(
            {
                "comparison_data": {
                    "file1_data": file1_data,
                    "file2_data": file2_data,
                    "file1_info": file1,
                    "file2_info": file2,
                    "detail_level": detail_level,
                }
            }
        )

        # 组合结果
        result = {
            "file1": file1,
            "file2": file2,
            "binary_diff": binary_diff_data,
            "comparison_type": "advanced_binary_diff",
            "detail_level": detail_level,
        }

        return result

    except Exception as e:
        logger.error(f"高级二进制差异分析出错: {e!s}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"高级二进制差异分析失败: {e!s}")


@router.get("/code-flow-diff")
async def code_flow_diff(
    file1: int = Query(..., description="First file ID"),
    file2: int = Query(..., description="Second file ID"),
    db: Session = Depends(get_db),
):
    """高级代码流差异分析"""
    # 获取文件信息
    file1_info = _require_file(db, file1, current_user)
    file2_info = _require_file(db, file2, current_user)

    # 获取最新的可访问分析结果（progressive analysis isolation）
    file1_analysis = _require_completed_analysis_for_file(
        db, file1, current_user, getattr(file1_info, "filename", str(file1))
    )
    file2_analysis = _require_completed_analysis_for_file(
        db, file2, current_user, getattr(file2_info, "filename", str(file2))
    )

    try:
        # 加载分析结果
        file1_result_path = file1_analysis.result_path
        file2_result_path = file2_analysis.result_path

        with open(file1_result_path, encoding="utf-8") as f1:
            file1_data = json.load(f1)

        with open(file2_result_path, encoding="utf-8") as f2:
            file2_data = json.load(f2)

        # 提取文件基本信息
        file1 = {
            "id": file1_info.id,
            "filename": file1_info.filename,
            "file_type": file1_info.file_type,
            "file_size": file1_info.file_size,
            "version": extract_version(file1_info.filename),
            "upload_time": file1_info.upload_time.isoformat() if file1_info.upload_time else None,
        }

        file2 = {
            "id": file2_info.id,
            "filename": file2_info.filename,
            "file_type": file2_info.file_type,
            "file_size": file2_info.file_size,
            "version": extract_version(file2_info.filename),
            "upload_time": file2_info.upload_time.isoformat() if file2_info.upload_time else None,
        }

        # 这里调用高级代码流分析功能
        # 在实际部署中，这里应该通过进程间通信或API调用分析引擎的高级代码流分析器
        # 这里我们模拟结果
        code_flow_diff = {
            "control_flow_changes": {
                "modified_functions": [],
                "added_functions": [],
                "removed_functions": [],
                "critical_path_changes": [],
            },
            "data_flow_changes": {
                "data_dependencies_changes": [],
                "sensitive_data_handling_changes": [],
            },
            "visualizations": {},
            "summary": {
                "total_functions_compared": 0,
                "significant_changes": 0,
                "risk_level": "Low",
            },
        }

        # 提取函数信息
        functions1 = file1_data.get("functions", [])
        functions2 = file2_data.get("functions", [])

        # 创建函数映射
        func_map1 = {f.get("name", ""): f for f in functions1 if "name" in f}
        func_map2 = {f.get("name", ""): f for f in functions2 if "name" in f}

        # 分析函数变化
        all_function_names = sorted(list(set(func_map1.keys()) | set(func_map2.keys())))
        code_flow_diff["summary"]["total_functions_compared"] = len(all_function_names)

        # 示例构建一些变化
        for name in all_function_names[:20]:  # 限制返回的结果数量
            if name in func_map1 and name in func_map2:
                # 检查函数是否有变化
                func1 = func_map1[name]
                func2 = func_map2[name]

                if func1.get("complexity", 0) != func2.get("complexity", 0) or func1.get(
                    "size", 0
                ) != func2.get("size", 0):
                    code_flow_diff["control_flow_changes"]["modified_functions"].append(
                        {
                            "name": name,
                            "complexity_change": func2.get("complexity", 0)
                            - func1.get("complexity", 0),
                            "size_change": func2.get("size", 0) - func1.get("size", 0),
                            "is_significant": abs(
                                func2.get("complexity", 0) - func1.get("complexity", 0)
                            )
                            > 1.0,
                        }
                    )

                    if abs(func2.get("complexity", 0) - func1.get("complexity", 0)) > 1.0:
                        code_flow_diff["summary"]["significant_changes"] += 1

            elif name in func_map1:
                code_flow_diff["control_flow_changes"]["removed_functions"].append(
                    {
                        "name": name,
                        "complexity": func_map1[name].get("complexity", 0),
                        "is_significant": func_map1[name].get("complexity", 0) > 2.0,
                    }
                )

                if func_map1[name].get("complexity", 0) > 2.0:
                    code_flow_diff["summary"]["significant_changes"] += 1

            else:  # 只在func_map2中
                code_flow_diff["control_flow_changes"]["added_functions"].append(
                    {
                        "name": name,
                        "complexity": func_map2[name].get("complexity", 0),
                        "is_significant": func_map2[name].get("complexity", 0) > 2.0,
                    }
                )

                if func_map2[name].get("complexity", 0) > 2.0:
                    code_flow_diff["summary"]["significant_changes"] += 1

        # 确定风险等级
        if code_flow_diff["summary"]["significant_changes"] > 5:
            code_flow_diff["summary"]["risk_level"] = "High"
        elif code_flow_diff["summary"]["significant_changes"] > 2:
            code_flow_diff["summary"]["risk_level"] = "Medium"

        # 返回结果
        result = {
            "file1": file1,
            "file2": file2,
            "code_flow_diff": code_flow_diff,
            "comparison_type": "code_flow_diff",
        }

        return result

    except Exception as e:
        logger.error(f"代码流差异分析出错: {e!s}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"代码流差异分析失败: {e!s}")


@router.get("/security-diff")
async def security_diff(
    file1: int = Query(..., description="First file ID"),
    file2: int = Query(..., description="Second file ID"),
    db: Session = Depends(get_db),
):
    """恶意代码检测和安全风险差异分析"""
    # 获取文件信息
    file1_info = _require_file(db, file1, current_user)
    file2_info = _require_file(db, file2, current_user)

    # 获取最新的可访问分析结果（progressive analysis isolation）
    file1_analysis = _require_completed_analysis_for_file(
        db, file1, current_user, getattr(file1_info, "filename", str(file1))
    )
    file2_analysis = _require_completed_analysis_for_file(
        db, file2, current_user, getattr(file2_info, "filename", str(file2))
    )

    try:
        # 加载分析结果
        file1_result_path = file1_analysis.result_path
        file2_result_path = file2_analysis.result_path

        with open(file1_result_path, encoding="utf-8") as f1:
            file1_data = json.load(f1)

        with open(file2_result_path, encoding="utf-8") as f2:
            file2_data = json.load(f2)

        # 提取文件基本信息
        file1 = {
            "id": file1_info.id,
            "filename": file1_info.filename,
            "file_type": file1_info.file_type,
            "file_size": file1_info.file_size,
            "version": extract_version(file1_info.filename),
            "upload_time": file1_info.upload_time.isoformat() if file1_info.upload_time else None,
        }

        file2 = {
            "id": file2_info.id,
            "filename": file2_info.filename,
            "file_type": file2_info.file_type,
            "file_size": file2_info.file_size,
            "version": extract_version(file2_info.filename),
            "upload_time": file2_info.upload_time.isoformat() if file2_info.upload_time else None,
        }

        # 这里模拟恶意代码检测差异分析
        # 在实际部署中，这里应该调用恶意代码检测引擎来分析两个文件
        security_diff = {
            "malicious_behaviors": {"file1": [], "file2": [], "added": [], "removed": []},
            "suspicious_patterns": {"file1": [], "file2": [], "added": [], "removed": []},
            "risk_assessment": {
                "file1": {"risk_score": 20, "risk_level": "Low"},
                "file2": {"risk_score": 35, "risk_level": "Medium"},
                "risk_change": "increased",
            },
            "recommendations": [],
        }

        # 模拟一些安全风险变化
        # 从vulnerabilities数据提取安全风险信息
        vulns1 = file1_data.get("vulnerabilities", [])
        vulns2 = file2_data.get("vulnerabilities", [])

        # 映射漏洞数据
        vuln_map1 = {v.get("name", ""): v for v in vulns1 if "name" in v}
        vuln_map2 = {v.get("name", ""): v for v in vulns2 if "name" in v}

        # 分析漏洞变化
        all_vuln_names = sorted(list(set(vuln_map1.keys()) | set(vuln_map2.keys())))

        # 处理可疑行为模式
        for name in all_vuln_names:
            if name in vuln_map1 and name in vuln_map2:
                # 漏洞在两个文件中都存在
                security_diff["suspicious_patterns"]["file1"].append(
                    {
                        "name": name,
                        "severity": vuln_map1[name].get("severity", "Low"),
                        "confidence": vuln_map1[name].get("confidence", "Medium"),
                    }
                )

                security_diff["suspicious_patterns"]["file2"].append(
                    {
                        "name": name,
                        "severity": vuln_map2[name].get("severity", "Low"),
                        "confidence": vuln_map2[name].get("confidence", "Medium"),
                    }
                )

                # 检查严重性是否有变化
                if vuln_map1[name].get("severity") != vuln_map2[name].get("severity"):
                    if severity_to_score(vuln_map2[name].get("severity")) > severity_to_score(
                        vuln_map1[name].get("severity")
                    ):
                        security_diff["suspicious_patterns"]["added"].append(
                            {
                                "name": name,
                                "change": "severity_increased",
                                "old_severity": vuln_map1[name].get("severity"),
                                "new_severity": vuln_map2[name].get("severity"),
                            }
                        )
                    else:
                        security_diff["suspicious_patterns"]["removed"].append(
                            {
                                "name": name,
                                "change": "severity_decreased",
                                "old_severity": vuln_map1[name].get("severity"),
                                "new_severity": vuln_map2[name].get("severity"),
                            }
                        )

            elif name in vuln_map1:
                # 漏洞只在文件1中存在
                security_diff["suspicious_patterns"]["file1"].append(
                    {
                        "name": name,
                        "severity": vuln_map1[name].get("severity", "Low"),
                        "confidence": vuln_map1[name].get("confidence", "Medium"),
                    }
                )

                security_diff["suspicious_patterns"]["removed"].append(
                    {
                        "name": name,
                        "severity": vuln_map1[name].get("severity", "Low"),
                        "change": "fixed",
                    }
                )

                if vuln_map1[name].get("severity") in ["Critical", "High"]:
                    security_diff["recommendations"].append(
                        f"安全性提升: 修复了 {name} ({vuln_map1[name].get('severity')}) 漏洞"
                    )

            else:  # 只在文件2中存在
                # 漏洞只在文件2中存在
                security_diff["suspicious_patterns"]["file2"].append(
                    {
                        "name": name,
                        "severity": vuln_map2[name].get("severity", "Low"),
                        "confidence": vuln_map2[name].get("confidence", "Medium"),
                    }
                )

                security_diff["suspicious_patterns"]["added"].append(
                    {
                        "name": name,
                        "severity": vuln_map2[name].get("severity", "Low"),
                        "change": "introduced",
                    }
                )

                if vuln_map2[name].get("severity") in ["Critical", "High"]:
                    security_diff["recommendations"].append(
                        f"安全性下降: 引入了新的 {name} ({vuln_map2[name].get('severity')}) 漏洞"
                    )

        # 添加一些基于权限的安全建议
        permissions1 = [p.get("name") for p in file1_data.get("permissions", [])]
        permissions2 = [p.get("name") for p in file2_data.get("permissions", [])]

        new_dangerous_permissions = [
            p for p in permissions2 if p not in permissions1 and is_dangerous_permission(p)
        ]

        if new_dangerous_permissions:
            for perm in new_dangerous_permissions:
                security_diff["recommendations"].append(
                    f"新增敏感权限: {perm} - 请检查此权限是否必要，并确保使用得当"
                )

        # 返回结果
        result = {
            "file1": file1,
            "file2": file2,
            "security_diff": security_diff,
            "comparison_type": "security_diff",
        }

        return result

    except Exception as e:
        logger.error(f"安全差异分析出错: {e!s}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"安全差异分析失败: {e!s}")


# 辅助函数
def severity_to_score(severity: str) -> int:
    """将严重性等级转换为数值分数"""
    severity_map = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    return severity_map.get(severity, 0)


def is_dangerous_permission(permission: str) -> bool:
    """检查权限是否敏感"""
    dangerous_patterns = [
        "CAMERA",
        "RECORD_AUDIO",
        "ACCESS_FINE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
        "READ_CONTACTS",
        "READ_CALL_LOG",
        "READ_SMS",
        "SEND_SMS",
        "RECEIVE_SMS",
        "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE",
        "READ_PHONE_STATE",
    ]
    return any(pattern in permission for pattern in dangerous_patterns)


def compare_analysis_results(
    file1_info: Any, file1_data: Any, file2_info: Any, file2_data: Any
) -> Any:
    """比较两个分析结果并生成差异报告"""

    # 准备文件基本信息
    file1 = {
        "id": file1_info.id,
        "filename": file1_info.filename,
        "file_type": file1_info.file_type,
        "file_size": file1_info.file_size,
        "version": extract_version(file1_info.filename),
        "upload_time": file1_info.upload_time.isoformat() if file1_info.upload_time else None,
    }

    file2 = {
        "id": file2_info.id,
        "filename": file2_info.filename,
        "file_type": file2_info.file_type,
        "file_size": file2_info.file_size,
        "version": extract_version(file2_info.filename),
        "upload_time": file2_info.upload_time.isoformat() if file2_info.upload_time else None,
    }

    # 提取漏洞数据
    vulnerabilities = compare_vulnerabilities(
        file1_data.get("vulnerabilities", []), file2_data.get("vulnerabilities", [])
    )

    # 提取权限数据
    permissions = compare_permissions(
        file1_data.get("permissions", []), file2_data.get("permissions", [])
    )

    # 提取函数数据
    functions = compare_functions(file1_data.get("functions", []), file2_data.get("functions", []))

    # 提取字符串数据
    strings = compare_strings(file1_data.get("strings", []), file2_data.get("strings", []))

    # 计算统计数据
    summary = calculate_summary(vulnerabilities, permissions, functions, strings)

    # 执行高级二进制差异分析（如果可用）
    binary_diff = {}
    if file1_info.file_type in ["elf", "pe", "so", "dll", "dex", "apk", "jar", "bin"]:
        # 准备用于二进制差异分析的数据
        binary_diff = perform_binary_diff_analysis(
            {
                "comparison_data": {
                    "file1_data": file1_data,
                    "file2_data": file2_data,
                    "file1_info": file1,
                    "file2_info": file2,
                }
            }
        )

    return {
        "file1": file1,
        "file2": file2,
        "summary": summary,
        "vulnerabilities": vulnerabilities,
        "permissions": permissions,
        "functions": functions,
        "strings": strings,
        "binary_diff": binary_diff,
    }


def extract_version(filename: Any) -> None:
    """从文件名中提取版本号"""
    import re

    # 尝试匹配常见的版本号模式
    patterns = [
        r"[vV]?(\d+\.\d+\.\d+(?:\.\d+)?)",  # 匹配x.y.z或x.y.z.w格式
        r"[vV]?(\d+_\d+_\d+(?:_\d+)?)",  # 匹配x_y_z或x_y_z_w格式
        r"[-_](\d+\.\d+\.\d+(?:\.\d+)?)",  # 匹配前导为-或_的版本号
    ]

    for pattern in patterns:
        match = re.search(pattern, filename)
        if match:
            return match.group(1).replace("_", ".")

    return None


def compare_vulnerabilities(vulns1: Any, vulns2: Any) -> Any:
    """比较两个文件的漏洞信息"""
    result = []

    # 创建漏洞名称到漏洞的映射
    vulns1_map = {v.get("name", ""): v for v in vulns1}
    vulns2_map = {v.get("name", ""): v for v in vulns2}

    # 所有漏洞名称集合
    all_names = set(vulns1_map.keys()) | set(vulns2_map.keys())

    for name in all_names:
        v1 = vulns1_map.get(name)
        v2 = vulns2_map.get(name)

        vuln_info = {
            "id": v1.get("id") if v1 else (v2.get("id") if v2 else name),
            "name": name,
            "severity": v1.get("severity") if v1 else (v2.get("severity") if v2 else "info"),
            "in_file1": name in vulns1_map,
            "in_file2": name in vulns2_map,
            "details": {},
        }

        # 添加详细信息
        if v1:
            vuln_info["details"]["location1"] = v1.get("location")
            vuln_info["details"]["confidence1"] = v1.get("confidence")

        if v2:
            vuln_info["details"]["location2"] = v2.get("location")
            vuln_info["details"]["confidence2"] = v2.get("confidence")

        result.append(vuln_info)

    return result


def compare_permissions(perms1: Any, perms2: Any) -> Any:
    """比较两个文件的权限信息"""
    result = []

    # 创建权限名称到权限的映射
    perms1_map = {p.get("name", ""): p for p in perms1}
    perms2_map = {p.get("name", ""): p for p in perms2}

    # 所有权限名称集合
    all_names = set(perms1_map.keys()) | set(perms2_map.keys())

    for name in all_names:
        p1 = perms1_map.get(name)
        p2 = perms2_map.get(name)

        perm_info = {
            "name": name,
            "description": p1.get("description") if p1 else (p2.get("description") if p2 else ""),
            "is_dangerous": (
                p1.get("is_dangerous", False)
                if p1
                else (p2.get("is_dangerous", False) if p2 else False)
            ),
            "in_file1": name in perms1_map,
            "in_file2": name in perms2_map,
        }

        # 添加使用情况信息
        if p1 and "used" in p1:
            perm_info["used_in_file1"] = p1.get("used")

        if p2 and "used" in p2:
            perm_info["used_in_file2"] = p2.get("used")

        result.append(perm_info)

    return result


def compare_functions(funcs1: Any, funcs2: Any) -> Any:
    """比较两个文件的函数信息"""
    result = []

    # 为了简化比较，我们用函数名称作为主键
    # 实际应用中，可能需要更复杂的算法来确定函数的匹配
    funcs1_map = {f.get("name", ""): f for f in funcs1}
    funcs2_map = {f.get("name", ""): f for f in funcs2}

    # 获取所有唯一函数名
    all_names = set(funcs1_map.keys()) | set(funcs2_map.keys())

    # 限制比较的函数数量，以避免结果过大
    max_functions = 1000
    if len(all_names) > max_functions:
        all_names = sorted(list(all_names))[:max_functions]

    for name in all_names:
        f1 = funcs1_map.get(name)
        f2 = funcs2_map.get(name)

        func_info = {
            "name": name,
            "in_file1": name in funcs1_map,
            "in_file2": name in funcs2_map,
        }

        if f1:
            func_info["address1"] = f1.get("address")
            func_info["complexity1"] = f1.get("complexity")

        if f2:
            func_info["address2"] = f2.get("address")
            func_info["complexity2"] = f2.get("complexity")

        # 检测函数是否被修改
        if f1 and f2:
            # 简单比较复杂度作为函数是否修改的指标
            func_info["modified"] = f1.get("complexity") != f2.get("complexity") or f1.get(
                "size"
            ) != f2.get("size")
        else:
            func_info["modified"] = False

        result.append(func_info)

    return result


def compare_strings(strings1: Any, strings2: Any) -> Any:
    """比较两个文件的字符串信息"""
    result = []

    # 为了简化，我们使用字符串值作为主键
    strings1_map = {s.get("value", ""): s for s in strings1}
    strings2_map = {s.get("value", ""): s for s in strings2}

    # 获取所有唯一字符串
    all_values = set(strings1_map.keys()) | set(strings2_map.keys())

    # 限制比较的字符串数量，优先保留标记为'interesting'的字符串
    interesting_strings = [
        v
        for v in all_values
        if (v in strings1_map and strings1_map[v].get("is_interesting", False))
        or (v in strings2_map and strings2_map[v].get("is_interesting", False))
    ]

    max_strings = 1000
    if len(all_values) > max_strings:
        # 优先保留interesting字符串，然后再随机保留其他字符串
        other_strings = list(all_values - set(interesting_strings))
        selected_others = other_strings[: max_strings - len(interesting_strings)]
        all_values = set(interesting_strings) | set(selected_others)

    for value in all_values:
        s1 = strings1_map.get(value)
        s2 = strings2_map.get(value)

        string_info = {
            "value": value,
            "in_file1": value in strings1_map,
            "in_file2": value in strings2_map,
            "is_interesting": (s1 and s1.get("is_interesting", False))
            or (s2 and s2.get("is_interesting", False)),
        }

        if s1:
            string_info["address1"] = s1.get("address")

        if s2:
            string_info["address2"] = s2.get("address")

        result.append(string_info)

    return result


def calculate_summary(vulnerabilities: Any, permissions: Any, functions: Any, strings: Any) -> Any:
    """计算比较结果的统计数据"""
    vuln_only_in_file1 = sum(1 for v in vulnerabilities if v["in_file1"] and not v["in_file2"])
    vuln_only_in_file2 = sum(1 for v in vulnerabilities if not v["in_file1"] and v["in_file2"])
    vuln_common = sum(1 for v in vulnerabilities if v["in_file1"] and v["in_file2"])

    perm_only_in_file1 = sum(1 for p in permissions if p["in_file1"] and not p["in_file2"])
    perm_only_in_file2 = sum(1 for p in permissions if not p["in_file1"] and p["in_file2"])
    perm_common = sum(1 for p in permissions if p["in_file1"] and p["in_file2"])

    perm_dangerous_in_file1 = sum(1 for p in permissions if p["in_file1"] and p["is_dangerous"])
    perm_dangerous_in_file2 = sum(1 for p in permissions if p["in_file2"] and p["is_dangerous"])

    func_only_in_file1 = sum(1 for f in functions if f["in_file1"] and not f["in_file2"])
    func_only_in_file2 = sum(1 for f in functions if not f["in_file1"] and f["in_file2"])
    func_common = sum(1 for f in functions if f["in_file1"] and f["in_file2"])
    func_modified = sum(1 for f in functions if f["in_file1"] and f["in_file2"] and f["modified"])

    str_only_in_file1 = sum(1 for s in strings if s["in_file1"] and not s["in_file2"])
    str_only_in_file2 = sum(1 for s in strings if not s["in_file1"] and s["in_file2"])
    str_common = sum(1 for s in strings if s["in_file1"] and s["in_file2"])
    str_interesting = sum(1 for s in strings if s["is_interesting"])

    return {
        "vulnerabilities": {
            "total": len(vulnerabilities),
            "common": vuln_common,
            "only_in_file1": vuln_only_in_file1,
            "only_in_file2": vuln_only_in_file2,
            "fixed": vuln_only_in_file1,  # 假设file1是旧版本，file2是新版本
            "new": vuln_only_in_file2,
        },
        "permissions": {
            "total": len(permissions),
            "common": perm_common,
            "only_in_file1": perm_only_in_file1,
            "only_in_file2": perm_only_in_file2,
            "dangerous_in_file1": perm_dangerous_in_file1,
            "dangerous_in_file2": perm_dangerous_in_file2,
        },
        "functions": {
            "total": len(functions),
            "common": func_common,
            "only_in_file1": func_only_in_file1,
            "only_in_file2": func_only_in_file2,
            "modified": func_modified,
        },
        "strings": {
            "total": len(strings),
            "common": str_common,
            "only_in_file1": str_only_in_file1,
            "only_in_file2": str_only_in_file2,
            "interesting": str_interesting,
        },
    }


@router.post("/batch")
async def batch_comparison(
    request: schemas.BatchComparisonRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """
    批量比较分析文件

    提交多个文件组合进行批量比较，通过WebSocket实时获取比较进度与结果
    """
    # 验证至少有2个文件组合
    if len(request.file_pairs) < 1:
        raise HTTPException(status_code=400, detail="至少需要一组文件进行比较")

    # 生成批处理ID
    batch_id = str(uuid.uuid4())

    # 准备批处理任务
    pairs = []
    for pair in request.file_pairs:
        file1_id = pair.file1_id
        file2_id = pair.file2_id

        # 验证文件存在
        file1 = _require_file(db, file1_id, current_user)

        file2 = _require_file(db, file2_id, current_user)

        # 查询文件的分析状态（progressive analysis isolation）
        file1_analysis = _latest_completed_analysis(db, file1_id, current_user)
        file2_analysis = _latest_completed_analysis(db, file2_id, current_user)

        if not file1_analysis:
            raise HTTPException(status_code=400, detail=f"文件 {file1.filename} 没有完成的分析")

        if not file2_analysis:
            raise HTTPException(status_code=400, detail=f"文件 {file2.filename} 没有完成的分析")

        pairs.append(
            {
                "file1_id": file1_id,
                "file2_id": file2_id,
                "file1_name": file1.filename,
                "file2_name": file2.filename,
                "file1_analysis_id": file1_analysis.id,
                "file2_analysis_id": file2_analysis.id,
            }
        )

    # 创建比较结果目录
    result_dir = os.path.join(
        os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), "comparisons", batch_id
    )
    os.makedirs(result_dir, exist_ok=True)

    # 保存批处理配置
    batch_config = {
        "batch_id": batch_id,
        "created_at": datetime.now(UTC).isoformat(),
        "total_pairs": len(pairs),
        "comparison_type": request.comparison_type,
        "file_pairs": pairs,
        "result_dir": result_dir,
    }

    with open(os.path.join(result_dir, "batch_config.json"), "w") as f:
        json.dump(batch_config, f, indent=2)

    # 启动后台任务处理比较
    background_tasks.add_task(
        process_batch_comparison, batch_id, pairs, result_dir, request.comparison_type
    )

    # 广播批处理开始消息
    await manager.send_comparison_update(
        batch_id, {"total_pairs": len(pairs), "comparison_type": request.comparison_type}, "started"
    )

    return {
        "batch_id": batch_id,
        "total_pairs": len(pairs),
        "status": "processing",
        "message": "批量比较已开始，请通过WebSocket接收实时更新",
    }


@router.get("/batch/{batch_id}")
async def get_batch_comparison_status(batch_id: str) -> Any:
    """
    获取批量比较状态

    返回批量比较的进度和状态信息
    """
    result_dir = os.path.join(
        os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), "comparisons", batch_id
    )
    config_path = os.path.join(result_dir, "batch_config.json")

    if not os.path.exists(config_path):
        raise HTTPException(status_code=404, detail=f"找不到批量比较: {batch_id}")

    # 读取批处理配置
    with open(config_path, encoding="utf-8") as f:
        batch_config = json.load(f)

    # 读取状态文件
    status_path = os.path.join(result_dir, "status.json")
    if os.path.exists(status_path):
        with open(status_path, encoding="utf-8") as f:
            status_data = json.load(f)
    else:
        status_data = {
            "total_pairs": batch_config["total_pairs"],
            "completed": 0,
            "progress": 0,
            "status": "processing",
            "results": [],
        }

    # 返回批量比较状态
    return {
        "batch_id": batch_id,
        "total_pairs": batch_config["total_pairs"],
        "completed": status_data["completed"],
        "progress": status_data["progress"],
        "status": status_data["status"],
        "comparison_type": batch_config["comparison_type"],
        "created_at": batch_config["created_at"],
        "summary": status_data.get("summary", {}),
    }


@router.get("/batch/{batch_id}/results")
async def get_batch_comparison_results(
    batch_id: str,
    limit: int = Query(50, description="每页结果数量"),
    offset: int = Query(0, description="结果偏移量"),
):
    """
    获取批量比较结果

    返回批量比较的详细结果，支持分页
    """
    result_dir = os.path.join(
        os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), "comparisons", batch_id
    )
    status_path = os.path.join(result_dir, "status.json")

    if not os.path.exists(status_path):
        raise HTTPException(status_code=404, detail=f"找不到批量比较结果: {batch_id}")

    # 读取状态文件
    with open(status_path, encoding="utf-8") as f:
        status_data = json.load(f)

    # 获取分页结果
    results = status_data.get("results", [])
    paginated_results = results[offset : offset + limit]

    return {
        "batch_id": batch_id,
        "total": len(results),
        "offset": offset,
        "limit": limit,
        "results": paginated_results,
    }


async def process_batch_comparison(
    batch_id: str, file_pairs: List[Dict[str, Any]], result_dir: str, comparison_type: str
):
    """
    处理批量比较任务

    Args:
        batch_id: 批处理ID
        file_pairs: 文件组合列表
        result_dir: 结果目录
        comparison_type: 比较类型
    """
    # 导入数据库会话 (修: `from ..handlers.database` = src.analyzers_unified.api.handlers.database 不存在 ModuleNotFoundError)
    from src.api.handlers.database import SessionLocal

    # 创建状态文件
    status = {
        "batch_id": batch_id,
        "total_pairs": len(file_pairs),
        "completed": 0,
        "progress": 0,
        "status": "processing",
        "start_time": datetime.now(UTC).isoformat(),
        "results": [],
    }

    # 保存初始状态
    with open(os.path.join(result_dir, "status.json"), "w") as f:
        json.dump(status, f, indent=2)

    # 广播初始进度
    await manager.send_comparison_update(
        batch_id,
        {"total_pairs": len(file_pairs), "completed": 0, "progress": 0, "status": "processing"},
    )

    # 处理每一组文件比较
    all_vulnerabilities = []
    all_permissions = []
    all_functions = []
    all_strings = []

    for i, pair in enumerate(file_pairs):
        try:
            # 创建数据库会话
            db = SessionLocal()

            # 获取文件信息
            file1_id = pair["file1_id"]
            file2_id = pair["file2_id"]
            file1_analysis_id = pair["file1_analysis_id"]
            file2_analysis_id = pair["file2_analysis_id"]

            # 更新比较进度
            status["progress"] = int((i / len(file_pairs)) * 100)
            await manager.send_comparison_update(
                batch_id,
                {
                    "total_pairs": len(file_pairs),
                    "completed": status["completed"],
                    "progress": status["progress"],
                    "status": "processing",
                    "current_pair": {
                        "file1_id": file1_id,
                        "file2_id": file2_id,
                        "file1_name": pair["file1_name"],
                        "file2_name": pair["file2_name"],
                    },
                },
            )

            # 获取文件信息
            file1 = _require_file(db, file1_id, current_user)
            file2 = _require_file(db, file2_id, current_user)

            # 获取分析结果
            file1_analysis = _require_analysis(db, file1_analysis_id, current_user)
            file2_analysis = _require_analysis(db, file2_analysis_id, current_user)

            # 加载分析结果
            with open(file1_analysis.result_path, encoding="utf-8") as f1:
                file1_data = json.load(f1)

            with open(file2_analysis.result_path, encoding="utf-8") as f2:
                file2_data = json.load(f2)

            # 执行比较分析
            comparison_data = compare_analysis_results(file1, file1_data, file2, file2_data)

            # 累积比较结果用于生成汇总报告
            all_vulnerabilities.extend(comparison_data["vulnerabilities"])
            all_permissions.extend(comparison_data["permissions"])
            all_functions.extend(comparison_data["functions"][:100])  # 限制数量以避免内存溢出
            all_strings.extend(comparison_data["strings"][:100])  # 限制数量以避免内存溢出

            # 保存比较结果
            pair_result_path = os.path.join(result_dir, f"comparison_{file1_id}_{file2_id}.json")
            with open(pair_result_path, "w", encoding="utf-8") as f:
                json.dump(comparison_data, f, indent=2)

            # 更新完成状态
            status["completed"] += 1
            status["results"].append(
                {
                    "file1_id": file1_id,
                    "file2_id": file2_id,
                    "file1_name": file1.filename,
                    "file2_name": file2.filename,
                    "result_path": pair_result_path,
                    "summary": comparison_data["summary"],
                }
            )

            # 保存更新的状态
            with open(os.path.join(result_dir, "status.json"), "w") as f:
                json.dump(status, f, indent=2)

            # 广播进度更新
            await manager.send_comparison_update(
                batch_id,
                {
                    "total_pairs": len(file_pairs),
                    "completed": status["completed"],
                    "progress": int((status["completed"] / len(file_pairs)) * 100),
                    "status": "processing",
                    "completed_pair": {
                        "file1_id": file1_id,
                        "file2_id": file2_id,
                        "file1_name": file1.filename,
                        "file2_name": file2.filename,
                        "summary": comparison_data["summary"],
                    },
                },
            )

        except Exception as e:
            logger.error(f"比较文件失败: {e!s}", exc_info=True)

            # 更新失败状态
            status["results"].append(
                {
                    "file1_id": pair["file1_id"],
                    "file2_id": pair["file2_id"],
                    "file1_name": pair["file1_name"],
                    "file2_name": pair["file2_name"],
                    "error": str(e),
                    "status": "failed",
                }
            )

            # 保存更新的状态
            with open(os.path.join(result_dir, "status.json"), "w") as f:
                json.dump(status, f, indent=2)

            # 广播错误信息
            await manager.send_comparison_update(
                batch_id,
                {
                    "pair": {
                        "file1_id": pair["file1_id"],
                        "file2_id": pair["file2_id"],
                        "file1_name": pair["file1_name"],
                        "file2_name": pair["file2_name"],
                    },
                    "error": str(e),
                },
                "error",
            )

        finally:
            db.close()

    # 生成汇总分析
    summary = calculate_batch_summary(
        all_vulnerabilities, all_permissions, all_functions, all_strings
    )
    status["summary"] = summary
    status["status"] = "completed"
    status["end_time"] = datetime.now(UTC).isoformat()
    status["progress"] = 100

    # 保存最终状态
    with open(os.path.join(result_dir, "status.json"), "w") as f:
        json.dump(status, f, indent=2)

    # 广播完成消息
    await manager.send_comparison_update(
        batch_id,
        {
            "total_pairs": len(file_pairs),
            "completed": status["completed"],
            "progress": 100,
            "status": "completed",
            "summary": summary,
        },
        "completed",
    )


def perform_binary_diff_analysis(data: Any) -> Any:
    """
    执行高级二进制差异分析

    Args:
        data: 比较数据字典，包含两个文件的分析结果

    Returns:
        二进制差异分析结果
    """
    try:
        logger.info("执行高级二进制差异分析")

        # 由于我们不能直接从API调用分析引擎，这里我们模拟分析结果
        # 在实际部署中，这里应该是通过进程间通信或API调用分析引擎服务

        file1_data = data["comparison_data"]["file1_data"]
        file2_data = data["comparison_data"]["file2_data"]

        # 提取函数数据进行深度比较
        functions1 = file1_data.get("functions", [])
        functions2 = file2_data.get("functions", [])

        # 创建函数映射，使用名称作为键
        func_map1 = {f.get("name", ""): f for f in functions1 if "name" in f}
        func_map2 = {f.get("name", ""): f for f in functions2 if "name" in f}

        # 获取所有唯一函数名
        all_names = set(func_map1.keys()) | set(func_map2.keys())

        # 分析结果
        diffs = []
        summary = {
            "total_functions": len(all_names),
            "identical_functions": 0,
            "modified_functions": 0,
            "added_functions": 0,
            "removed_functions": 0,
            "critical_changes": 0,
            "high_importance_changes": 0,
        }

        # 检测敏感函数模式
        sensitive_patterns = [
            r"crypto",
            r"encrypt",
            r"decrypt",
            r"password",
            r"auth",
            r"login",
            r"ssl",
            r"tls",
            r"certificate",
            r"permission",
            r"access",
            r"camera",
            r"location",
            r"contacts",
            r"exec",
            r"system",
            r"Runtime",
            r"ProcessBuilder",
            r"shell",
            r"download",
            r"upload",
            r"network",
            r"socket",
            r"connect",
            r"http",
            r"url",
            r"request",
            r"response",
        ]

        for name in all_names:
            # 检查函数是否存在于两个文件中
            in_file1 = name in func_map1
            in_file2 = name in func_map2

            if in_file1 and in_file2:
                # 比较两个函数
                func1 = func_map1[name]
                func2 = func_map2[name]

                # 计算相似度（这里使用简化的算法）
                similarity = 0.0

                # 基于大小的相似度
                if "size" in func1 and "size" in func2 and max(func1["size"], func2["size"]) > 0:
                    size_similarity = min(func1["size"], func2["size"]) / max(
                        func1["size"], func2["size"]
                    )
                    similarity += size_similarity * 0.3

                # 基于复杂度的相似度
                if "complexity" in func1 and "complexity" in func2:
                    complexity_diff = abs(func1["complexity"] - func2["complexity"])
                    complexity_similarity = max(
                        0, 1.0 - (complexity_diff / max(func1["complexity"], 1.0))
                    )
                    similarity += complexity_similarity * 0.3

                # 如果两个函数都是库函数或都不是库函数，增加相似度
                if func1.get("is_library", False) == func2.get("is_library", False):
                    similarity += 0.4

                # 检查是否为敏感函数
                is_sensitive = any(
                    re.search(pattern, name, re.IGNORECASE) for pattern in sensitive_patterns
                )

                # 判断状态
                if similarity > 0.95:
                    status = "identical"
                    summary["identical_functions"] += 1
                    importance = 0
                else:
                    status = "modified"
                    summary["modified_functions"] += 1

                    # 计算重要性
                    importance = 2  # 基础重要性

                    # 如果是敏感函数，增加重要性
                    if is_sensitive:
                        importance += 3

                    # 如果复杂度变化大，增加重要性
                    if "complexity" in func1 and "complexity" in func2:
                        complexity_change = abs(func1["complexity"] - func2["complexity"])
                        if complexity_change > 2.0:
                            importance += 3
                        elif complexity_change > 0.5:
                            importance += 1

                    # 记录重要变更
                    if importance >= 8:
                        summary["critical_changes"] += 1
                    elif importance >= 5:
                        summary["high_importance_changes"] += 1

                diff = {
                    "function_name": name,
                    "similarity": similarity,
                    "status": status,
                    "importance": min(10, importance),
                    "is_sensitive": is_sensitive,
                    "changes": {},
                }

                # 如果有变化，添加详细信息
                if status == "modified":
                    changes = {}

                    # 大小变化
                    if "size" in func1 and "size" in func2:
                        changes["size_change"] = func2["size"] - func1["size"]
                        changes["size_change_percent"] = (
                            (func2["size"] - func1["size"]) / max(func1["size"], 1)
                        ) * 100

                    # 复杂度变化
                    if "complexity" in func1 and "complexity" in func2:
                        changes["complexity_change"] = func2["complexity"] - func1["complexity"]
                        changes["complexity_change_percent"] = (
                            (func2["complexity"] - func1["complexity"])
                            / max(func1["complexity"], 0.1)
                        ) * 100

                    diff["changes"] = changes

                diffs.append(diff)

            elif in_file1:
                # 函数在旧版本存在，在新版本被移除
                summary["removed_functions"] += 1

                # 检查是否为敏感函数
                is_sensitive = any(
                    re.search(pattern, name, re.IGNORECASE) for pattern in sensitive_patterns
                )

                # 计算重要性
                importance = 1
                if is_sensitive:
                    importance += 3
                    summary["high_importance_changes"] += 1

                diffs.append(
                    {
                        "function_name": name,
                        "similarity": 0.0,
                        "status": "removed",
                        "importance": importance,
                        "is_sensitive": is_sensitive,
                        "changes": {"message": "Function was removed in the new version"},
                    }
                )

            else:
                # 函数在新版本新增
                summary["added_functions"] += 1

                # 检查是否为敏感函数
                is_sensitive = any(
                    re.search(pattern, name, re.IGNORECASE) for pattern in sensitive_patterns
                )

                # 计算重要性
                importance = 2  # 新增函数基础重要性
                if is_sensitive:
                    importance += 3
                    summary["high_importance_changes"] += 1

                diffs.append(
                    {
                        "function_name": name,
                        "similarity": 0.0,
                        "status": "added",
                        "importance": importance,
                        "is_sensitive": is_sensitive,
                        "changes": {"message": "Function was added in the new version"},
                    }
                )

        # 创建变更聚类
        change_clusters = []

        # 按照功能类型对变更进行分组
        function_categories = [
            (r"crypto|encrypt|decrypt", "加密功能"),
            (r"network|http|url|connect", "网络功能"),
            (r"auth|login|password", "认证功能"),
            (r"permission|access", "权限管理"),
            (r"camera|photo|image", "相机/图像功能"),
            (r"location|gps|map", "位置服务"),
            (r"contacts|phone|sms", "通讯录/短信功能"),
        ]

        for pattern, category_name in function_categories:
            # 找出与此类别匹配的修改函数
            matched_funcs = [
                diff
                for diff in diffs
                if diff["status"] in ["modified", "added", "removed"]
                and re.search(pattern, diff["function_name"], re.IGNORECASE)
            ]

            if matched_funcs:
                # 计算集群重要性
                importance = sum(func["importance"] for func in matched_funcs) / len(matched_funcs)

                change_clusters.append(
                    {
                        "category": category_name,
                        "functions": [func["function_name"] for func in matched_funcs],
                        "count": len(matched_funcs),
                        "importance": importance,
                        "added": sum(1 for func in matched_funcs if func["status"] == "added"),
                        "modified": sum(
                            1 for func in matched_funcs if func["status"] == "modified"
                        ),
                        "removed": sum(1 for func in matched_funcs if func["status"] == "removed"),
                    }
                )

        # 按重要性排序
        change_clusters.sort(key=lambda x: x["importance"], reverse=True)

        # 选择最重要的变更
        significant_diffs = sorted(
            [d for d in diffs if d["status"] != "identical"],
            key=lambda x: x["importance"],
            reverse=True,
        )[:20]

        return {
            "summary": summary,
            "significant_diffs": significant_diffs,
            "change_clusters": change_clusters,
            "diffs_count": len(diffs),
        }

    except Exception as e:
        logger.error(f"执行二进制差异分析失败: {e!s}", exc_info=True)
        return {"error": str(e), "summary": {"total_functions": 0, "modified_functions": 0}}


def calculate_batch_summary(
    vulnerabilities: Any, permissions: Any, functions: Any, strings: Any
) -> Any:
    """
    计算批量比较的汇总统计数据

    Args:
        vulnerabilities: 所有漏洞数据
        permissions: 所有权限数据
        functions: 所有函数数据
        strings: 所有字符串数据

    Returns:
        汇总统计数据
    """
    # 计算全局趋势和统计数据
    vuln_trends = {
        "new_total": sum(1 for v in vulnerabilities if not v["in_file1"] and v["in_file2"]),
        "fixed_total": sum(1 for v in vulnerabilities if v["in_file1"] and not v["in_file2"]),
        "severity": {
            "critical": sum(1 for v in vulnerabilities if v["severity"] == "Critical"),
            "high": sum(1 for v in vulnerabilities if v["severity"] == "High"),
            "medium": sum(1 for v in vulnerabilities if v["severity"] == "Medium"),
            "low": sum(1 for v in vulnerabilities if v["severity"] == "Low"),
            "info": sum(1 for v in vulnerabilities if v["severity"] == "Info"),
        },
    }

    perm_trends = {
        "new_total": sum(1 for p in permissions if not p["in_file1"] and p["in_file2"]),
        "removed_total": sum(1 for p in permissions if p["in_file1"] and not p["in_file2"]),
        "dangerous_new": sum(
            1 for p in permissions if not p["in_file1"] and p["in_file2"] and p["is_dangerous"]
        ),
        "dangerous_removed": sum(
            1 for p in permissions if p["in_file1"] and not p["in_file2"] and p["is_dangerous"]
        ),
    }

    func_trends = {
        "new_total": sum(1 for f in functions if not f["in_file1"] and f["in_file2"]),
        "removed_total": sum(1 for f in functions if f["in_file1"] and not f["in_file2"]),
        "modified_total": sum(
            1 for f in functions if f["in_file1"] and f["in_file2"] and f.get("modified", False)
        ),
    }

    str_trends = {
        "new_total": sum(1 for s in strings if not s["in_file1"] and s["in_file2"]),
        "removed_total": sum(1 for s in strings if s["in_file1"] and not s["in_file2"]),
        "interesting_total": sum(1 for s in strings if s["is_interesting"]),
    }

    return {
        "vulnerabilities": vuln_trends,
        "permissions": perm_trends,
        "functions": func_trends,
        "strings": str_trends,
        "total_comparisons": len(
            set(
                (v.get("file1_id", 0), v.get("file2_id", 0))
                for v in vulnerabilities
                if "file1_id" in v and "file2_id" in v
            )
        ),
    }
