import os
import sys

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
集成安全分析模块 - 整合安全分析功能到API服务
"""

import asyncio
import json
import logging
import os
import subprocess
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx

# 导入内部模块
from ..handlers.database import SessionLocal, get_db
from ..handlers.models import Analysis, File, SecurityFinding, SecurityPOC, SecurityRecommendation
from ..schemas import AnalysisStatus


# 配置日志
logger = logging.getLogger(__name__)

# 分析引擎路径
ANALYSIS_ENGINE_URL = os.getenv("ANALYSIS_ENGINE_URL", "http://localhost:8001")


async def analyze_security(
    file_id: int, analysis_id: int, background_tasks: Optional[Any] = None
) -> Any:
    """
    执行安全分析任务

    Args:
        file_id: 文件ID
        analysis_id: 分析ID
        background_tasks: 后台任务处理器(可选)

    Returns:
        分析结果字典
    """
    # 创建数据库会话
    db = SessionLocal()

    try:
        # 获取分析记录
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            logger.error(f"分析记录不存在: analysis_id={analysis_id}")
            return {"error": "分析记录不存在"}

        # 获取文件记录
        file = db.query(File).filter(File.id == file_id).first()
        if not file:
            logger.error(f"文件记录不存在: file_id={file_id}")
            return {"error": "文件记录不存在"}

        # 检查文件是否存在
        file_path = file.saved_path
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": "文件不存在"}

        # 检查文件类型是否支持
        supported_types = ["apk", "dex", "so", "jar", "class"]
        if file.file_type not in supported_types:
            logger.warning(f"文件类型 {file.file_type} 不在最佳支持列表中，但仍将尝试分析")

        # 尝试直接调用分析引擎插件
        try:
            # 首先尝试导入本地实现
            sys.path.append("/Users/anwu/Documents/code/Innora-Sentinel/analysis-engine")

            try:
                from plugins.security_analyzer import (
                    analyze_apk_security,
                    detect_anti_mechanisms,
                    generate_security_report,
                )
                from plugins.security_analyzer import analyze_security as engine_analyze_security

                # 使用本地实现分析文件
                if file.file_type == "apk":
                    result = await analyze_apk_security(file_path)
                else:
                    result = await engine_analyze_security(file_path, file.file_type)

                logger.info(f"使用本地安全分析引擎分析完成: {file_path}")

            except ImportError:
                logger.warning("无法导入本地安全分析模块，尝试通过API调用分析引擎")
                result = await _call_analysis_engine(file_path, file.file_type)

        except Exception as e:
            logger.error(f"调用分析引擎失败: {e!s}")
            result = await _fallback_analysis(file_path, file.file_type)

        # 保存结果
        if background_tasks:
            background_tasks.add_task(
                save_security_analysis_result, db=db, analysis_id=analysis_id, result=result
            )
        else:
            await save_security_analysis_result(db, analysis_id, result)

        return result

    except Exception as e:
        logger.error(f"安全分析过程中出错: {e!s}")
        return {"error": str(e)}
    finally:
        db.close()


async def _call_analysis_engine(file_path: str, file_type: str) -> Dict[str, Any]:
    """
    通过API调用分析引擎进行安全分析

    Args:
        file_path: 文件路径
        file_type: 文件类型

    Returns:
        分析结果字典
    """
    try:
        async with httpx.AsyncClient() as client:
            # 发送安全分析请求
            response = await client.post(
                f"{ANALYSIS_ENGINE_URL}/analyze/security",
                json={"file_path": file_path, "file_type": file_type},
                timeout=60.0,
            )

            if response.status_code == 200:
                return response.json()
            logger.error(f"分析引擎返回错误: {response.status_code}, {response.text}")
            return {"error": f"分析引擎返回错误: {response.status_code}"}

    except Exception as e:
        logger.error(f"调用分析引擎API失败: {e!s}")
        return {"error": f"调用分析引擎失败: {e!s}"}


async def _fallback_analysis(file_path: str, file_type: str) -> Dict[str, Any]:
    """
    在无法调用分析引擎时执行的备用分析

    Args:
        file_path: 文件路径
        file_type: 文件类型

    Returns:
        基本分析结果字典
    """
    logger.info(f"执行备用安全分析: {file_path}")

    # 提取字符串
    try:
        from src.utils.binary_strings import extract_strings_from_file

        strings = extract_strings_from_file(file_path)
    except Exception as e:
        logger.error(f"提取字符串失败: {e!s}")
        strings = []

    # 简单的模式匹配
    anti_root_patterns = [
        "superuser",
        "supersu",
        "rooted",
        "su",
        "rootcheck",
        "root detection",
        "root access",
        "isRooted",
    ]

    anti_emulator_patterns = [
        "emulator",
        "qemu",
        "goldfish",
        "ranchu",
        "generic",
        "android_id",
        "isEmulator",
        "DetectEmulator",
    ]

    fingerprint_patterns = [
        "fingerprint",
        "deviceid",
        "getDeviceId",
        "getImei",
        "getMacAddr",
        "androidId",
        "UUID",
    ]

    # 简单检测
    anti_root = []
    anti_emulator = []
    fingerprinting = []

    for s in strings:
        s_lower = s.lower()

        # 检测反root机制
        for pattern in anti_root_patterns:
            if pattern.lower() in s_lower:
                anti_root.append(
                    {
                        "name": "可能的反root检测",
                        "type": "anti_root",
                        "severity": "Medium",
                        "description": f"检测到可能的反root检测机制: {s}",
                        "matches": [
                            {
                                "match_type": "string",
                                "pattern": pattern,
                                "context": s,
                                "file": file_path,
                            }
                        ],
                        "detection_confidence": "low",
                    }
                )
                break

        # 检测反模拟器机制
        for pattern in anti_emulator_patterns:
            if pattern.lower() in s_lower:
                anti_emulator.append(
                    {
                        "name": "可能的反模拟器检测",
                        "type": "anti_emulator",
                        "severity": "Medium",
                        "description": f"检测到可能的反模拟器检测机制: {s}",
                        "matches": [
                            {
                                "match_type": "string",
                                "pattern": pattern,
                                "context": s,
                                "file": file_path,
                            }
                        ],
                        "detection_confidence": "low",
                    }
                )
                break

        # 检测设备指纹采集
        for pattern in fingerprint_patterns:
            if pattern.lower() in s_lower:
                fingerprinting.append(
                    {
                        "name": "可能的设备指纹采集",
                        "type": "device_fingerprinting",
                        "severity": "Medium",
                        "description": f"检测到可能的设备指纹采集: {s}",
                        "matches": [
                            {
                                "match_type": "string",
                                "pattern": pattern,
                                "context": s,
                                "file": file_path,
                            }
                        ],
                        "detection_confidence": "low",
                    }
                )
                break

    # 组织结果
    result = {
        "anti_root_mechanisms": anti_root,
        "anti_emulator_mechanisms": anti_emulator,
        "device_fingerprinting_mechanisms": fingerprinting,
        "other_security_mechanisms": [],
        "security_risk_summary": {
            "critical": 0,
            "high": 0,
            "medium": len(anti_root) + len(anti_emulator) + len(fingerprinting),
            "low": 0,
        },
        "poc_suggestions": [],
        "security_recommendations": [
            {
                "category": "general",
                "title": "备用分析建议",
                "description": "由于无法连接到完整的分析引擎，此分析结果基于简单的字符串匹配，可能不完整",
                "recommendations": [
                    "建议使用完整的安全分析引擎进行更深入的分析",
                    "当前结果可能存在误报或漏报",
                ],
            }
        ],
        "analysis_metadata": {
            "analyzer": "fallback",
            "file_path": file_path,
            "file_type": file_type,
            "analysis_time": datetime.now().isoformat(),
        },
    }

    return result


async def save_security_analysis_result(db: Any, analysis_id: int, result: Dict[str, Any]) -> None:
    """
    保存安全分析结果到数据库

    Args:
        db: 数据库会话
        analysis_id: 分析ID
        result: 分析结果
    """
    try:
        # 查询分析记录
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            logger.error(f"分析记录不存在: analysis_id={analysis_id}")
            return

        # 保存结果到文件
        results_dir = os.path.join(
            os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), str(analysis_id)
        )
        os.makedirs(results_dir, exist_ok=True)

        security_result_path = os.path.join(results_dir, "security_findings.json")
        with open(security_result_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        # 保存反root机制到数据库
        for finding in result.get("anti_root_mechanisms", []):
            db_finding = SecurityFinding(
                analysis_id=analysis_id,
                name=finding["name"],
                type="anti_root",
                severity=finding["severity"],
                description=finding["description"],
                matches=json.dumps(finding["matches"]),
                mitigation=finding.get("mitigation"),
                detection_confidence=finding["detection_confidence"],
            )
            db.add(db_finding)

        # 保存反模拟器机制到数据库
        for finding in result.get("anti_emulator_mechanisms", []):
            db_finding = SecurityFinding(
                analysis_id=analysis_id,
                name=finding["name"],
                type="anti_emulator",
                severity=finding["severity"],
                description=finding["description"],
                matches=json.dumps(finding["matches"]),
                mitigation=finding.get("mitigation"),
                detection_confidence=finding["detection_confidence"],
            )
            db.add(db_finding)

        # 保存设备指纹机制到数据库
        for finding in result.get("device_fingerprinting_mechanisms", []):
            db_finding = SecurityFinding(
                analysis_id=analysis_id,
                name=finding["name"],
                type="device_fingerprinting",
                severity=finding["severity"],
                description=finding["description"],
                matches=json.dumps(finding["matches"]),
                detection_confidence=finding["detection_confidence"],
            )
            db.add(db_finding)

        # 保存其他安全机制到数据库
        for finding in result.get("other_security_mechanisms", []):
            db_finding = SecurityFinding(
                analysis_id=analysis_id,
                name=finding["name"],
                type="other_security",
                severity=finding["severity"],
                description=finding["description"],
                matches=json.dumps(finding["matches"]),
                category=finding.get("category", "general"),
                detection_confidence=finding["detection_confidence"],
            )
            db.add(db_finding)

        # 保存POC建议
        for poc in result.get("poc_suggestions", []):
            db_poc = SecurityPOC(
                analysis_id=analysis_id,
                target_mechanism=poc["target_mechanism"],
                poc_type=poc["poc_type"],
                description=poc["description"],
                code_snippet=poc.get("code_snippet"),
                verification_steps=json.dumps(poc.get("verification_steps", [])),
            )
            db.add(db_poc)

        # 保存安全建议
        for rec in result.get("security_recommendations", []):
            db_rec = SecurityRecommendation(
                analysis_id=analysis_id,
                category=rec["category"],
                title=rec["title"],
                description=rec["description"],
                recommendations=json.dumps(rec["recommendations"]),
            )
            db.add(db_rec)

        # 更新分析记录
        if analysis.result_path and os.path.exists(analysis.result_path):
            # 如果已有结果文件，加载并添加安全分析结果
            try:
                with open(analysis.result_path, encoding="utf-8") as f:
                    analysis_data = json.load(f)

                # 添加安全分析结果
                analysis_data["security_findings"] = result

                # 保存更新后的结果
                with open(analysis.result_path, "w", encoding="utf-8") as f:
                    json.dump(analysis_data, f, indent=2)
            except Exception as e:
                logger.error(f"更新分析结果文件失败: {e!s}")

        # 提交更改
        db.commit()
        logger.info(f"安全分析结果已保存: analysis_id={analysis_id}")

    except Exception as e:
        logger.error(f"保存安全分析结果失败: {e!s}")
        db.rollback()


async def detect_anti_mechanisms_apk(file_id: int) -> Dict[str, Any]:
    """
    专门检测APK中的防root和反模拟器机制

    Args:
        file_id: 文件ID

    Returns:
        检测结果
    """
    # 创建数据库会话
    db = SessionLocal()

    try:
        # 获取文件记录
        file = db.query(File).filter(File.id == file_id).first()
        if not file:
            logger.error(f"文件记录不存在: file_id={file_id}")
            return {"error": "文件记录不存在"}

        # 检查文件是否存在
        file_path = file.saved_path
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": "文件不存在"}

        # 检查文件类型
        if file.file_type != "apk":
            logger.error(f"文件类型不是APK: {file.file_type}")
            return {"error": "只支持APK文件进行此类分析"}

        # 尝试直接调用分析引擎插件
        try:
            # 首先尝试导入本地实现
            sys.path.append("/Users/anwu/Documents/code/Innora-Sentinel/analysis-engine")

            try:
                from plugins.security_analyzer import detect_anti_mechanisms

                # 使用本地实现分析文件
                result = await detect_anti_mechanisms(file_path)
                logger.info(f"使用本地安全分析引擎检测完成: {file_path}")

            except ImportError:
                logger.warning("无法导入本地安全分析模块，尝试通过API调用分析引擎")

                # 调用分析引擎API
                async with httpx.AsyncClient() as client:
                    response = await client.post(
                        f"{ANALYSIS_ENGINE_URL}/analyze/anti-detection",
                        json={"file_path": file_path},
                        timeout=60.0,
                    )

                    if response.status_code == 200:
                        result = response.json()
                    else:
                        logger.error(f"分析引擎返回错误: {response.status_code}, {response.text}")
                        result = {"error": f"分析引擎返回错误: {response.status_code}"}

        except Exception as e:
            logger.error(f"调用分析引擎失败: {e!s}")

            # 执行备用检测
            result = {
                "anti_root_mechanisms": [],
                "anti_emulator_mechanisms": [],
                "poc_suggestions": [],
            }

            # 提取字符串
            try:
                from src.utils.binary_strings import extract_strings_from_file

                strings = extract_strings_from_file(file_path)
            except Exception as e:
                logger.error(f"提取字符串失败: {e!s}")
                strings = []

            # 执行简单检测
            anti_root_patterns = [
                "superuser",
                "supersu",
                "rooted",
                "su",
                "rootcheck",
                "root detection",
                "root access",
                "isRooted",
            ]

            anti_emulator_patterns = [
                "emulator",
                "qemu",
                "goldfish",
                "ranchu",
                "generic",
                "android_id",
                "isEmulator",
                "DetectEmulator",
            ]

            for s in strings:
                s_lower = s.lower()

                # 检测反root机制
                for pattern in anti_root_patterns:
                    if pattern.lower() in s_lower:
                        result["anti_root_mechanisms"].append(
                            {
                                "name": "可能的反root检测",
                                "type": "anti_root",
                                "severity": "Medium",
                                "description": f"检测到可能的反root检测机制: {s}",
                                "matches": [
                                    {
                                        "match_type": "string",
                                        "pattern": pattern,
                                        "context": s,
                                        "file": file_path,
                                    }
                                ],
                                "detection_confidence": "low",
                            }
                        )
                        break

                # 检测反模拟器机制
                for pattern in anti_emulator_patterns:
                    if pattern.lower() in s_lower:
                        result["anti_emulator_mechanisms"].append(
                            {
                                "name": "可能的反模拟器检测",
                                "type": "anti_emulator",
                                "severity": "Medium",
                                "description": f"检测到可能的反模拟器检测机制: {s}",
                                "matches": [
                                    {
                                        "match_type": "string",
                                        "pattern": pattern,
                                        "context": s,
                                        "file": file_path,
                                    }
                                ],
                                "detection_confidence": "low",
                            }
                        )
                        break

        return result

    except Exception as e:
        logger.error(f"检测防护机制过程中出错: {e!s}")
        return {"error": str(e)}
    finally:
        db.close()


async def generate_security_report(analysis_id: int) -> Dict[str, Any]:
    """
    生成安全分析报告

    Args:
        analysis_id: 分析ID

    Returns:
        安全报告字典
    """
    # 创建数据库会话
    db = SessionLocal()

    try:
        # 查询分析记录
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            logger.error(f"分析记录不存在: analysis_id={analysis_id}")
            return {"error": "分析记录不存在"}

        # 查询安全发现
        findings = (
            db.query(SecurityFinding).filter(SecurityFinding.analysis_id == analysis_id).all()
        )
        pocs = db.query(SecurityPOC).filter(SecurityPOC.analysis_id == analysis_id).all()
        recommendations = (
            db.query(SecurityRecommendation)
            .filter(SecurityRecommendation.analysis_id == analysis_id)
            .all()
        )

        # 准备报告数据
        anti_root_mechanisms = []
        anti_emulator_mechanisms = []
        device_fingerprinting_mechanisms = []
        other_security_mechanisms = []

        # 分类安全发现
        for finding in findings:
            finding_dict = {
                "id": finding.id,
                "name": finding.name,
                "type": finding.type,
                "severity": finding.severity,
                "description": finding.description,
                "matches": json.loads(finding.matches) if finding.matches else [],
                "mitigation": finding.mitigation,
                "detection_confidence": finding.detection_confidence,
            }

            if finding.type == "anti_root":
                anti_root_mechanisms.append(finding_dict)
            elif finding.type == "anti_emulator":
                anti_emulator_mechanisms.append(finding_dict)
            elif finding.type == "device_fingerprinting":
                device_fingerprinting_mechanisms.append(finding_dict)
            elif finding.type == "other_security":
                other_security_mechanisms.append(finding_dict)

        # 统计风险分布
        risk_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for finding in findings:
            severity = finding.severity.lower()
            if severity in risk_summary:
                risk_summary[severity] += 1

        # 转换POC建议
        poc_suggestions = []
        for poc in pocs:
            poc_dict = {
                "id": poc.id,
                "target_mechanism": poc.target_mechanism,
                "poc_type": poc.poc_type,
                "description": poc.description,
                "code_snippet": poc.code_snippet,
                "verification_steps": (
                    json.loads(poc.verification_steps) if poc.verification_steps else []
                ),
            }
            poc_suggestions.append(poc_dict)

        # 转换安全建议
        security_recommendations = []
        for rec in recommendations:
            rec_dict = {
                "id": rec.id,
                "category": rec.category,
                "title": rec.title,
                "description": rec.description,
                "recommendations": json.loads(rec.recommendations) if rec.recommendations else [],
            }
            security_recommendations.append(rec_dict)

        # 计算总体风险等级
        overall_risk = "low"
        if risk_summary["critical"] > 0:
            overall_risk = "critical"
        elif risk_summary["high"] > 0:
            overall_risk = "high"
        elif risk_summary["medium"] > 0:
            overall_risk = "medium"

        # 生成报告
        report = {
            "title": "应用安全机制分析报告",
            "summary": {
                "file_info": {
                    "file_id": analysis.file_id,
                    "analysis_id": analysis_id,
                    "analysis_date": (
                        analysis.start_time.isoformat() if analysis.start_time else None
                    ),
                },
                "risk_level": overall_risk,
                "findings_count": {
                    "anti_root_mechanisms": len(anti_root_mechanisms),
                    "anti_emulator_mechanisms": len(anti_emulator_mechanisms),
                    "device_fingerprinting_mechanisms": len(device_fingerprinting_mechanisms),
                    "other_security_mechanisms": len(other_security_mechanisms),
                    "total": len(findings),
                },
                "risk_distribution": risk_summary,
            },
            "detailed_findings": {
                "high_risk_findings": [
                    f for f in findings if f.severity.lower() in ["critical", "high"]
                ],
                "anti_root_mechanisms": anti_root_mechanisms,
                "anti_emulator_mechanisms": anti_emulator_mechanisms,
                "device_fingerprinting_mechanisms": device_fingerprinting_mechanisms,
                "other_security_mechanisms": other_security_mechanisms,
            },
            "poc_suggestions": poc_suggestions,
            "security_recommendations": security_recommendations,
            "report_metadata": {"generated_at": datetime.now().isoformat(), "version": "1.0.0"},
        }

        # 保存报告
        report_dir = os.path.join(
            os.getenv("ANALYSIS_RESULTS_DIR", "analysis_results"), str(analysis_id)
        )
        os.makedirs(report_dir, exist_ok=True)

        report_path = os.path.join(report_dir, "security_report.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        logger.info(f"安全报告已生成: analysis_id={analysis_id}")
        return report

    except Exception as e:
        logger.error(f"生成安全报告失败: {e!s}")
        return {"error": str(e)}
    finally:
        db.close()
