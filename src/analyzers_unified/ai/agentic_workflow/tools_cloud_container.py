#!/usr/bin/env python3
"""
Cloud & Container Security tools — wired to real local analyzers.

Top1 fix (2026-07-26): previous tool wrappers imported non-existent modules and
called non-existent methods (capability island / false availability). This file
uses empirically verified APIs only:

- src.analyzers_unified.security.cloud_native_analyzer.CloudNativeSecurityAnalyzer
- src.analyzers_unified.cloud.cloud_security_analyzer.CloudNativeSecurityScanner
- src.analyzers_unified.pentest.container_scanner.ContainerScanner
- src.analyzers_unified.pentest.cicd_scanner.CICDSecurityScanner
- CloudMetadataDetector from security.cloud_native_analyzer
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    from src.analyzers_unified.security.cloud_native_analyzer import (
        CloudMetadataDetector,
        CloudNativeSecurityAnalyzer,
    )

    _HAS_CLOUD_NATIVE = True
except ImportError:
    CloudNativeSecurityAnalyzer = None  # type: ignore
    CloudMetadataDetector = None  # type: ignore
    _HAS_CLOUD_NATIVE = False

try:
    from src.analyzers_unified.cloud.cloud_security_analyzer import CloudNativeSecurityScanner

    _HAS_CLOUD_SCANNER = True
except ImportError:
    CloudNativeSecurityScanner = None  # type: ignore
    _HAS_CLOUD_SCANNER = False

try:
    from src.analyzers_unified.pentest.container_scanner import ContainerScanner

    _HAS_CONTAINER_SCANNER = True
except ImportError:
    ContainerScanner = None  # type: ignore
    _HAS_CONTAINER_SCANNER = False

try:
    from src.analyzers_unified.pentest.cicd_scanner import CICDSecurityScanner

    _HAS_CICD_SCANNER = True
except ImportError:
    CICDSecurityScanner = None  # type: ignore
    _HAS_CICD_SCANNER = False


class CloudNativeScanInput(BaseModel):
    target_path: str = Field(
        description="Path to Dockerfile / K8s manifest / terraform file or dir"
    )
    scan_type: str = Field(
        default="auto",
        description="auto|dockerfile|kubernetes|terraform|docker",
    )


class DockerfileScanInput(BaseModel):
    dockerfile_path: str = Field(description="Dockerfile path")


class CICDPipelineScanInput(BaseModel):
    workflow_dir: str = Field(description="Workflow directory (e.g. .github/workflows)")


class CloudMetadataAccessInput(BaseModel):
    requests_data: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="HTTP request dicts with url/headers/method",
    )


def _issue_to_dict(obj: Any) -> Dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "__dict__"):
        d = {}
        for k, v in obj.__dict__.items():
            if k.startswith("_"):
                continue
            if hasattr(v, "value"):
                d[k] = v.value
            else:
                d[k] = v
        # normalize severity field names used by extractors
        sev = d.get("severity") or d.get("level")
        if hasattr(sev, "value"):
            sev = sev.value
        if sev is not None:
            d["severity"] = str(sev).lower()
        if "title" not in d and "rule" in d:
            d["title"] = d["rule"]
        return d
    return {"title": str(obj), "severity": "info"}


def _read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _load_json_or_yaml(path: str) -> Any:
    text = _read_text(path)
    try:
        return json.loads(text)
    except Exception:
        pass
    try:
        import yaml

        return yaml.safe_load(text)
    except Exception:
        return {"raw": text}


def _detect_type(path: str, explicit: str) -> str:
    if explicit and explicit != "auto":
        return explicit
    name = Path(path).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile"):
        return "dockerfile"
    if name.endswith((".tf", ".tf.json")):
        return "terraform"
    if name.endswith((".yml", ".yaml", ".json")):
        # cheap heuristic
        try:
            text = _read_text(path).lower()
        except Exception:
            text = ""
        if "kind:" in text and "apiversion" in text.replace(" ", ""):
            return "kubernetes"
        if "resource " in text and ("aws_" in text or "azurerm_" in text):
            return "terraform"
        if "from " in text and ("run " in text or "cmd " in text):
            return "dockerfile"
        return "kubernetes"
    return "dockerfile"


@tool("scan_cloud_native_security", args_schema=CloudNativeScanInput)
@standardize_tool_output
def scan_cloud_native_security(
    target_path: str,
    scan_type: str = "auto",
) -> Dict[str, Any]:
    """Scan cloud-native configs with real local analyzers (not stubs)."""
    if not target_path or not os.path.exists(target_path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"path_not_found: {target_path}",
            "findings": [],
        }
    if not (_HAS_CLOUD_NATIVE or _HAS_CLOUD_SCANNER):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "cloud_analyzers_unavailable",
            "findings": [],
        }

    st = _detect_type(target_path, scan_type)
    findings: List[Dict[str, Any]] = []
    risk_score = 0.0
    backend = []

    try:
        if st in {"dockerfile", "docker"}:
            content = _read_text(target_path)
            if _HAS_CLOUD_NATIVE:
                res = CloudNativeSecurityAnalyzer().analyze_dockerfile(content)
                findings.extend(res.get("findings") or [])
                risk_score = max(risk_score, float(res.get("risk_score") or 0))
                backend.append("security.cloud_native_analyzer")
            if _HAS_CLOUD_SCANNER:
                res2 = CloudNativeSecurityScanner().scan_dockerfile(content)
                findings.extend(res2.get("findings") or [])
                risk_score = max(risk_score, float(res2.get("risk_score") or 0))
                backend.append("cloud.cloud_security_analyzer")
        elif st == "kubernetes":
            manifest = _load_json_or_yaml(target_path)
            if not isinstance(manifest, dict):
                manifest = {"raw": manifest}
            if _HAS_CLOUD_NATIVE:
                res = CloudNativeSecurityAnalyzer().analyze_k8s_manifest(manifest)
                findings.extend(res.get("findings") or [])
                risk_score = max(risk_score, float(res.get("risk_score") or 0))
                backend.append("security.cloud_native_analyzer")
            if _HAS_CLOUD_SCANNER:
                res2 = CloudNativeSecurityScanner().scan_kubernetes(manifest)
                findings.extend(res2.get("findings") or [])
                risk_score = max(risk_score, float(res2.get("risk_score") or 0))
                backend.append("cloud.cloud_security_analyzer")
        elif st == "terraform":
            content = _read_text(target_path)
            if not _HAS_CLOUD_SCANNER:
                return {
                    "success": False,
                    "backend_status": "unavailable",
                    "error": "terraform_scanner_unavailable",
                    "findings": [],
                }
            res = CloudNativeSecurityScanner().scan_terraform(content)
            findings.extend(res.get("findings") or [])
            risk_score = float(res.get("risk_score") or 0)
            backend.append("cloud.cloud_security_analyzer")
        else:
            return {
                "success": False,
                "backend_status": "unavailable",
                "error": f"unsupported_scan_type: {st}",
                "findings": [],
            }
    except Exception as e:
        logger.exception("cloud native scan failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
        }

    norm = [_issue_to_dict(f) for f in findings]
    return {
        "success": True,
        "backend_status": "real",
        "scan_type": st,
        "target_path": target_path,
        "findings": norm,
        "findings_count": len(norm),
        "risk_score": risk_score,
        "backends": backend,
    }


@tool("scan_container_dockerfile", args_schema=DockerfileScanInput)
@standardize_tool_output
def scan_container_dockerfile(dockerfile_path: str) -> Dict[str, Any]:
    """Scan a Dockerfile with pentest.ContainerScanner (path-based real API)."""
    if not dockerfile_path or not os.path.exists(dockerfile_path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"dockerfile_not_found: {dockerfile_path}",
            "findings": [],
        }
    if not _HAS_CONTAINER_SCANNER:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "ContainerScanner_unavailable",
            "findings": [],
        }
    try:
        # Real API: scan_dockerfile(path: str) -> ScanResult
        result = ContainerScanner().scan_dockerfile(dockerfile_path)
        issues = getattr(result, "issues", []) or []
        findings = [_issue_to_dict(i) for i in issues]
        # enrich with cloud analyzers when available (content-based)
        if _HAS_CLOUD_SCANNER:
            content = _read_text(dockerfile_path)
            extra = CloudNativeSecurityScanner().scan_dockerfile(content)
            findings.extend(extra.get("findings") or [])
        critical = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
        high = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")
        return {
            "success": True,
            "backend_status": "real",
            "dockerfile_path": dockerfile_path,
            "findings": findings,
            "issues": findings,  # backward compatible key
            "findings_count": len(findings),
            "critical_count": critical,
            "high_count": high,
            "score": getattr(result, "score", None),
        }
    except Exception as e:
        logger.exception("dockerfile scan failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
        }


@tool("scan_cicd_pipeline", args_schema=CICDPipelineScanInput)
@standardize_tool_output
def scan_cicd_pipeline(workflow_dir: str) -> Dict[str, Any]:
    """Audit CI/CD workflows with real CICDSecurityScanner.scan_github_actions(dir)."""
    if not workflow_dir or not os.path.exists(workflow_dir):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"workflow_dir_not_found: {workflow_dir}",
            "findings": [],
        }
    if not _HAS_CICD_SCANNER:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "CICDSecurityScanner_unavailable",
            "findings": [],
        }
    try:
        # Real API: scan_github_actions(workflow_dir) -> List[CICDIssue]
        issues = CICDSecurityScanner().scan_github_actions(workflow_dir)
        findings = [_issue_to_dict(i) for i in (issues or [])]
        critical = sum(
            1
            for f in findings
            if str(f.get("severity", f.get("level", ""))).lower() in {"critical"}
        )
        # count workflow files for summary honesty
        total_workflows = 0
        for root, _, files in os.walk(workflow_dir):
            total_workflows += sum(1 for f in files if f.endswith((".yml", ".yaml")))
        return {
            "success": True,
            "backend_status": "real",
            "workflow_dir": workflow_dir,
            "findings": findings,
            "findings_count": len(findings),
            "critical_findings": critical,
            "total_workflows": total_workflows,
            "total_issues": len(findings),
        }
    except Exception as e:
        logger.exception("cicd scan failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
        }


@tool("detect_cloud_metadata_access", args_schema=CloudMetadataAccessInput)
@standardize_tool_output
def detect_cloud_metadata_access(
    requests_data: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Detect cloud metadata endpoint access using real CloudMetadataDetector."""
    if not _HAS_CLOUD_NATIVE or CloudMetadataDetector is None:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "CloudMetadataDetector_unavailable",
            "findings": [],
        }
    reqs = requests_data or []
    try:
        # Prefer analyzer facade when available
        if CloudNativeSecurityAnalyzer is not None:
            res = CloudNativeSecurityAnalyzer().analyze_network_requests(reqs)
            findings = res.get("findings") or []
            return {
                "success": True,
                "backend_status": "real",
                "findings": findings,
                "findings_count": len(findings),
                "risk_score": res.get("risk_score", 0),
                "request_count": len(reqs),
            }
        det = CloudMetadataDetector()
        raw = det.detect_metadata_access(reqs)
        findings = [_issue_to_dict(x) for x in (raw or [])]
        return {
            "success": True,
            "backend_status": "real",
            "findings": findings,
            "findings_count": len(findings),
            "request_count": len(reqs),
        }
    except Exception as e:
        logger.exception("metadata detect failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
        }
