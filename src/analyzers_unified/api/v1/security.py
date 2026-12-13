"""Authenticated security-analysis API backed only by real analyzers."""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from fastapi import Path as ApiPath
from sqlalchemy.orm import Session

from src.api import schemas
from src.api.dependencies.rbac import require_permission
from src.api.handlers import models
from src.api.handlers.database import get_db
from src.api.handlers.models import Permission
from src.api.handlers.models import User as DBUser
from src.api.services.access_scope import can_access_file as _can_access_file
from src.api.services.analysis_management import can_access_analysis
from src.api.services.auth import get_current_user
from src.api.services.security_product import (
    SecurityBackendUnavailableError,
    analyze_security_target,
    detect_anti_target,
    generate_report_payload,
)


router = APIRouter(
    prefix="/security",
    tags=["security"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.RUN_ANALYSIS))],
)

logger = logging.getLogger(__name__)
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")


def _empty_findings_response() -> Dict[str, Any]:
    return {
        "backend_status": "persisted",
        "anti_root_mechanisms": [],
        "anti_emulator_mechanisms": [],
        "device_fingerprinting_mechanisms": [],
        "other_security_mechanisms": [],
        "security_risk_summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        },
        "poc_suggestions": [],
        "security_recommendations": [],
    }


def _confidence_label(value: Any) -> str:
    if isinstance(value, (int, float)):
        if value >= 0.8:
            return "high"
        if value >= 0.5:
            return "medium"
        return "low"
    text = str(value or "unknown").lower()
    return text if text in {"high", "medium", "low"} else "unknown"


def _finding_bucket(finding_type: str) -> str:
    return {
        "anti_root": "anti_root_mechanisms",
        "anti_emulator": "anti_emulator_mechanisms",
        "device_fingerprinting": "device_fingerprinting_mechanisms",
    }.get(finding_type, "other_security_mechanisms")


def _categorise_vulnerabilities(payload: Dict[str, Any]) -> Dict[str, Any]:
    result = _empty_findings_response()
    raw_results = payload.get("raw_results")
    if isinstance(raw_results, dict):
        result["backend_status"] = raw_results.get("backend_status", "persisted")
    for finding in payload.get("vulnerabilities", []) or []:
        if not isinstance(finding, dict):
            continue
        finding_type = str(finding.get("type") or "other_security")
        severity = str(finding.get("severity") or "info").lower()
        mechanism = {
            "id": finding.get("id"),
            "name": finding.get("name") or finding.get("title") or "Security finding",
            "type": finding_type,
            "severity": severity,
            "description": finding.get("description") or "No description provided",
            "matches": [
                {
                    "location": finding.get("location") or finding.get("file_path") or "",
                    "evidence": finding.get("evidence") or "",
                }
            ],
            "mitigation": finding.get("mitigation") or finding.get("remediation") or "",
            "detection_confidence": _confidence_label(
                finding.get("confidence") or finding.get("detection_confidence")
            ),
        }
        result[_finding_bucket(finding_type)].append(mechanism)
        if severity in result["security_risk_summary"]:
            result["security_risk_summary"][severity] += 1
    return result


def _backend_http_error(exc: Exception, *, operation: str) -> HTTPException:
    logger.warning("%s backend unavailable: %s", operation, exc)
    return HTTPException(
        status_code=503,
        detail={
            "code": "security_backend_unavailable",
            "operation": operation,
            "message": str(exc)[:500],
        },
    )


@router.post(
    "/analyze/{file_id}",
    summary="安全分析",
    response_description="漏洞扫描结果和风险评级",
    response_model=schemas.SecurityAnalysisResult,
)
async def analyze_file_security(
    file_id: int = ApiPath(..., description="文件ID"),
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """Run a real security analysis for an accessible file."""
    file = db.query(models.File).filter(models.File.id == file_id).first()
    if not file or not _can_access_file(file, current_user):
        raise HTTPException(status_code=404, detail="文件未找到")
    if not os.path.isfile(file.saved_path):
        raise HTTPException(status_code=404, detail="文件不存在")
    if file.file_type not in {"apk", "dex", "so", "jar", "smali", "class"}:
        raise HTTPException(status_code=400, detail="不支持的文件类型")

    try:
        result = await analyze_security_target(
            file.saved_path,
            file_id=file_id,
            file_type=file.file_type,
        )
        analysis_id = save_security_analysis_result(db=db, file_id=file_id, result=result)
        result["raw_results"]["persisted_analysis_id"] = analysis_id
        return result
    except SecurityBackendUnavailableError as exc:
        raise _backend_http_error(exc, operation="security_analysis") from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("安全分析失败")
        raise HTTPException(status_code=500, detail=f"安全分析失败: {exc!s}") from exc


@router.post(
    "/detect-anti/{file_id}",
    summary="反分析检测",
    response_description="反调试/反篡改/混淆检测结果",
    response_model=Dict[str, Any],
)
async def detect_anti_mechanisms_api(
    file_id: int = ApiPath(..., description="文件ID"),
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """Detect anti-analysis mechanisms using the real risk assessor."""
    file = db.query(models.File).filter(models.File.id == file_id).first()
    if not file or not _can_access_file(file, current_user):
        raise HTTPException(status_code=404, detail="文件未找到")
    if not os.path.isfile(file.saved_path):
        raise HTTPException(status_code=404, detail="文件不存在")
    if file.file_type != "apk":
        raise HTTPException(status_code=400, detail="仅支持APK文件进行此类分析")
    try:
        return await detect_anti_target(file.saved_path)
    except SecurityBackendUnavailableError as exc:
        raise _backend_http_error(exc, operation="anti_analysis_detection") from exc
    except Exception as exc:
        logger.exception("反检测机制分析失败")
        raise HTTPException(status_code=500, detail=f"分析失败: {exc!s}") from exc


@router.get(
    "/findings/{analysis_id}",
    summary="获取安全发现",
    response_description="安全发现列表(含CVSS/CWE)",
    response_model=Dict[str, Any],
)
async def get_security_findings(
    analysis_id: int = ApiPath(..., description="分析ID"),
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """Return persisted findings only for an accessible analysis."""
    analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if (
        not analysis
        or analysis.analysis_type != "security"
        or not can_access_analysis(analysis, current_user)
    ):
        raise HTTPException(status_code=404, detail="分析未找到")
    try:
        if analysis.result_path and os.path.isfile(analysis.result_path):
            with open(analysis.result_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            if isinstance(payload, dict):
                if isinstance(payload.get("vulnerabilities"), list):
                    return _categorise_vulnerabilities(payload)
                return payload

        security_findings = (
            db.query(models.SecurityFinding)
            .filter(models.SecurityFinding.analysis_id == analysis_id)
            .all()
        )
        result = _empty_findings_response()
        for finding in security_findings:
            severity = str(finding.severity or "info").lower()
            finding_dict = {
                "id": finding.id,
                "analysis_id": finding.analysis_id,
                "name": finding.name,
                "type": finding.type,
                "severity": severity,
                "description": finding.description,
                "matches": json.loads(finding.matches) if finding.matches else [],
                "mitigation": finding.mitigation,
                "detection_confidence": finding.detection_confidence,
            }
            result[_finding_bucket(finding.type)].append(finding_dict)
            if severity in result["security_risk_summary"]:
                result["security_risk_summary"][severity] += 1
        if not security_findings:
            result["interpretation"] = "no_persisted_findings_not_proof_of_safety"
        return result
    except (OSError, json.JSONDecodeError) as exc:
        logger.exception("安全发现结果文件无效")
        raise HTTPException(status_code=500, detail=f"安全发现结果文件无效: {exc!s}") from exc


@router.post(
    "/generate-report/{analysis_id}",
    summary="生成安全报告",
    response_description="安全分析Markdown报告",
    response_model=Dict[str, Any],
)
async def generate_security_analysis_report(
    analysis_id: int = ApiPath(..., description="分析ID"),
    db: Session = Depends(get_db),
    current_user: DBUser = Depends(get_current_user),
):
    """Generate a real report from the caller's scoped persisted findings."""
    analysis = db.query(models.Analysis).filter(models.Analysis.id == analysis_id).first()
    if (
        not analysis
        or analysis.analysis_type != "security"
        or not can_access_analysis(analysis, current_user)
    ):
        raise HTTPException(status_code=404, detail="分析未找到")
    try:
        findings = await get_security_findings(
            analysis_id=analysis_id, db=db, current_user=current_user
        )
        report = generate_report_payload(findings, target=f"analysis-{analysis_id}")
        base_dir = _security_results_root() / _analysis_scope_component(analysis) / "reports"
        report_path = base_dir / f"security_report_{analysis_id}.json"
        _write_json_atomic(report_path, report)
        return {
            "message": "报告生成成功",
            "report_file": report_path.name,
            "report": report,
        }
    except SecurityBackendUnavailableError as exc:
        raise _backend_http_error(exc, operation="security_report") from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("生成安全报告失败")
        raise HTTPException(status_code=500, detail=f"生成安全报告失败: {exc!s}") from exc


def _security_results_root() -> Path:
    configured = os.getenv("SENTINEL_SECURITY_RESULTS_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path(__file__).resolve().parents[4] / "analysis_results" / "security").resolve()


def _scope_component(file: Any) -> str:
    tenant_id = getattr(file, "tenant_id", None)
    owner_id = getattr(file, "owner_id", None)
    value = f"tenant-{tenant_id}" if tenant_id is not None else f"user-{owner_id}"
    if owner_id is None and tenant_id is None:
        raise ValueError("security_result_scope_required")
    if not _SAFE_ID.fullmatch(value):
        raise ValueError("invalid_security_result_scope")
    return value


def _analysis_scope_component(analysis: Any) -> str:
    tenant_id = getattr(analysis, "tenant_id", None)
    user_id = getattr(analysis, "user_id", None)
    value = f"tenant-{tenant_id}" if tenant_id is not None else f"user-{user_id}"
    if user_id is None and tenant_id is None:
        raise ValueError("security_result_scope_required")
    if not _SAFE_ID.fullmatch(value):
        raise ValueError("invalid_security_result_scope")
    return value


def _security_result_path(file: Any, analysis_id: int) -> Path:
    root = _security_results_root()
    scope_dir = (root / _scope_component(file) / f"file-{int(file.id)}").resolve()
    if root not in scope_dir.parents:
        raise ValueError("invalid_security_result_path")
    return scope_dir / f"security_findings_{int(analysis_id)}.json"


def _write_json_atomic(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    os.replace(temporary, path)


def save_security_analysis_result(db: Session, file_id: int, result: Dict[str, Any]) -> int:
    """Persist one isolated security-analysis record and its real findings."""
    file = db.query(models.File).filter(models.File.id == file_id).first()
    if not file:
        raise ValueError(f"file_not_found: {file_id}")
    now = datetime.now(UTC)
    analysis = models.Analysis(
        file_id=file_id,
        user_id=getattr(file, "owner_id", None),
        tenant_id=getattr(file, "tenant_id", None),
        status=result.get("status", "completed"),
        analysis_type="security",
        start_time=result.get("created_at") or now,
        end_time=result.get("completed_at") or now,
        progress=100,
    )
    try:
        db.add(analysis)
        db.flush()
        result.setdefault("raw_results", {})["persisted_analysis_id"] = int(analysis.id)
        result_path = _security_result_path(file, analysis.id)
        _write_json_atomic(result_path, result)
        analysis.result_path = str(result_path)
        _add_findings_to_db(db, analysis.id, result)
        db.commit()
        return int(analysis.id)
    except Exception:
        db.rollback()
        raise


def _iter_persistable_findings(result: Dict[str, Any]) -> None:
    for finding in result.get("vulnerabilities", []) or []:
        if isinstance(finding, dict):
            yield str(finding.get("type") or "other_security"), finding
    for bucket, finding_type in (
        ("anti_root_mechanisms", "anti_root"),
        ("anti_emulator_mechanisms", "anti_emulator"),
        ("device_fingerprinting_mechanisms", "device_fingerprinting"),
        ("other_security_mechanisms", "other_security"),
    ):
        for finding in result.get(bucket, []) or []:
            if isinstance(finding, dict):
                yield finding_type, finding


def _add_findings_to_db(db: Session, analysis_id: int, result: Dict[str, Any]) -> None:
    for finding_type, finding in _iter_persistable_findings(result):
        evidence = finding.get("matches")
        if evidence is None:
            evidence = [
                {
                    "location": finding.get("location") or finding.get("file_path") or "",
                    "evidence": finding.get("evidence") or "",
                }
            ]
        db.add(
            models.SecurityFinding(
                analysis_id=analysis_id,
                name=str(finding.get("name") or finding.get("title") or "Security finding"),
                type=(
                    finding_type
                    if finding_type
                    in {
                        "anti_root",
                        "anti_emulator",
                        "device_fingerprinting",
                    }
                    else "other_security"
                ),
                severity=str(finding.get("severity") or "info").lower(),
                description=str(
                    finding.get("description")
                    or finding.get("evidence")
                    or "No description provided"
                ),
                matches=json.dumps(evidence, ensure_ascii=False, default=str),
                mitigation=str(finding.get("mitigation") or finding.get("remediation") or ""),
                detection_confidence=_confidence_label(
                    finding.get("detection_confidence") or finding.get("confidence")
                ),
                category=str(finding.get("category") or finding_type),
            )
        )

    for poc in result.get("poc_suggestions", []) or []:
        if not isinstance(poc, dict):
            continue
        db.add(
            models.SecurityPOC(
                analysis_id=analysis_id,
                target_mechanism=str(poc.get("target_mechanism") or "unknown"),
                poc_type=str(poc.get("poc_type") or "manual_verification"),
                description=str(poc.get("description") or ""),
                code_snippet=str(poc.get("code_snippet") or ""),
                verification_steps=json.dumps(
                    poc.get("verification_steps", []), ensure_ascii=False
                ),
            )
        )

    for recommendation in result.get("security_recommendations", []) or []:
        if not isinstance(recommendation, dict):
            continue
        db.add(
            models.SecurityRecommendation(
                analysis_id=analysis_id,
                category=str(recommendation.get("category") or "general"),
                title=str(recommendation.get("title") or "Security recommendation"),
                description=str(recommendation.get("description") or ""),
                recommendations=json.dumps(
                    recommendation.get("recommendations", []), ensure_ascii=False
                ),
            )
        )


def save_findings_to_db(db: Session, analysis_id: int, result: Dict[str, Any]) -> None:
    """Compatibility entrypoint for callers that persist findings separately."""
    try:
        _add_findings_to_db(db, analysis_id, result)
        db.commit()
    except Exception:
        db.rollback()
        raise
