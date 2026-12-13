#!/usr/bin/env python3
"""
App Widget Security & Background Scheduler Audit Tools (iter30 Cycle 17)
=========================================================================

2 tools:
  - audit_widget_security: RemoteViews data exposure, PendingIntent mutability, exported widget provider
  - audit_background_scheduler_security: JobScheduler/WorkManager/AlarmManager PendingIntent risks
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch4-6 quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool A: audit_widget_security
# =========================================================================

# Widget manifest indicators
_WIDGET_PROVIDER_PATTERN = re.compile(rb"AppWidgetProvider\b", re.IGNORECASE)
_APPWIDGET_INFO_PATTERN = re.compile(rb"appwidget-provider\b", re.IGNORECASE)
_REMOTE_VIEWS_PATTERN = re.compile(rb"RemoteViews\b")

# Widget update broadcast
_WIDGET_UPDATE_PATTERN = re.compile(rb"ACTION_APPWIDGET_UPDATE\b|onUpdate\b.*AppWidgetManager")

# PendingIntent in widget context
_WIDGET_PENDING_INTENT_PATTERNS = [
    (
        re.compile(rb"PendingIntent\.getActivity\b"),
        "get_activity",
        "PendingIntent.getActivity() in widget context",
    ),
    (
        re.compile(rb"PendingIntent\.getBroadcast\b"),
        "get_broadcast",
        "PendingIntent.getBroadcast() in widget context",
    ),
    (
        re.compile(rb"PendingIntent\.getService\b"),
        "get_service",
        "PendingIntent.getService() in widget context",
    ),
]

# Immutability flags
_FLAG_IMMUTABLE_PATTERN = re.compile(rb"FLAG_IMMUTABLE\b")
_FLAG_MUTABLE_PATTERN = re.compile(rb"FLAG_MUTABLE\b")

# Sensitive data patterns in widget context
_WIDGET_SENSITIVE_PATTERNS = [
    (
        re.compile(rb"setTextViewText\b.*(?:password|token|secret|key|pin|ssn)", re.IGNORECASE),
        "sensitive_text",
        "Sensitive data in widget text view",
    ),
    (
        re.compile(rb"RemoteViews\b.*(?:password|token|secret|balance|account)", re.IGNORECASE),
        "sensitive_remote_view",
        "Sensitive data in RemoteViews",
    ),
]


class WidgetSecurityInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_widget_security", args_schema=WidgetSecurityInput)
@standardize_tool_output
def audit_widget_security(apk_path: str) -> Dict[str, Any]:
    """Audit App Widget security: RemoteViews data exposure, PendingIntent mutability, exported widget provider risks."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        dex_data = b""
        xml_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            if "AndroidManifest.xml" in entries:
                manifest_data = zf.read("AndroidManifest.xml")

            # Read widget info XML files
            for entry in entries:
                if "appwidget" in entry.lower() or "widget" in entry.lower():
                    if entry.endswith(".xml"):
                        try:
                            xml_data += zf.read(entry)
                        except Exception:
                            pass

            for name in entries:
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        widget_findings: List[Dict[str, Any]] = []

        # Check for widget presence
        has_widget_provider = bool(_WIDGET_PROVIDER_PATTERN.search(dex_data)) or bool(
            _WIDGET_PROVIDER_PATTERN.search(manifest_data)
        )
        has_appwidget_info = bool(_APPWIDGET_INFO_PATTERN.search(xml_data)) or bool(
            _APPWIDGET_INFO_PATTERN.search(manifest_data)
        )
        has_remote_views = bool(_REMOTE_VIEWS_PATTERN.search(dex_data))
        has_widget_update = bool(_WIDGET_UPDATE_PATTERN.search(dex_data))

        if not has_widget_provider and not has_appwidget_info and not has_remote_views:
            return {
                "has_widgets": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "widget_findings": [],
                "recommendations": [],
            }

        # Check PendingIntent usage in widget context
        pending_intents: List[Dict[str, Any]] = []
        for pattern, name, description in _WIDGET_PENDING_INTENT_PATTERNS:
            if pattern.search(dex_data):
                pending_intents.append(
                    {
                        "type": name,
                        "description": description,
                    }
                )

        has_flag_immutable = bool(_FLAG_IMMUTABLE_PATTERN.search(dex_data))
        has_flag_mutable = bool(_FLAG_MUTABLE_PATTERN.search(dex_data))

        # Vulnerability: PendingIntent without FLAG_IMMUTABLE
        if pending_intents and not has_flag_immutable:
            vulnerabilities.append(
                {
                    "type": "widget_pending_intent_mutable",
                    "severity": "high",
                    "cwe": "CWE-927",
                    "description": "Widget uses PendingIntent without FLAG_IMMUTABLE — allows intent tampering by malicious apps",
                }
            )

        # Vulnerability: Explicit FLAG_MUTABLE in widget context
        if has_flag_mutable and has_remote_views:
            vulnerabilities.append(
                {
                    "type": "widget_explicit_mutable",
                    "severity": "medium",
                    "cwe": "CWE-927",
                    "description": "Widget uses FLAG_MUTABLE PendingIntent — may allow intent modification",
                }
            )

        # Check for sensitive data in widget views
        sensitive_data: List[Dict[str, Any]] = []
        for pattern, name, description in _WIDGET_SENSITIVE_PATTERNS:
            if pattern.search(dex_data):
                sensitive_data.append(
                    {
                        "type": name,
                        "description": description,
                    }
                )
                vulnerabilities.append(
                    {
                        "type": f"widget_{name}",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": f"Widget may expose sensitive data: {description}",
                    }
                )

        # Widget provider is always exported (by design)
        if has_widget_provider or has_appwidget_info:
            widget_findings.append(
                {
                    "finding": "widget_exported_by_design",
                    "description": "AppWidgetProvider receivers are exported by default — accessible to all apps via AppWidgetManager",
                }
            )

        # Widget update without proper validation
        if has_widget_update and not has_flag_immutable:
            vulnerabilities.append(
                {
                    "type": "widget_update_insecure",
                    "severity": "medium",
                    "cwe": "CWE-862",
                    "description": "Widget update handler without immutable PendingIntents — update broadcasts may be spoofed",
                }
            )

        # Cross-reference with PendingIntent audit
        pi_artifact = ArtifactRegistry.find("analyze_pending_intent_security")
        pi_vuln_count = 0
        if pi_artifact:
            pi_vuln_count = pi_artifact.get("vulnerability_count", 0)

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif high_count > 0 or len(vulnerabilities) > 2:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "low" if (has_widget_provider or has_appwidget_info) else "none"

        recommendations: List[str] = []
        if any(v["type"] == "widget_pending_intent_mutable" for v in vulnerabilities):
            recommendations.append(
                "Use PendingIntent.FLAG_IMMUTABLE for all widget PendingIntents (required on Android 12+)"
            )
        if sensitive_data:
            recommendations.append(
                "Never display sensitive data (passwords, tokens, balances) in widget RemoteViews — they are visible on lockscreen"
            )
        if any(v["type"] == "widget_update_insecure" for v in vulnerabilities):
            recommendations.append(
                "Validate widget update source in onUpdate() and use FLAG_IMMUTABLE PendingIntents"
            )
        if has_widget_provider and not vulnerabilities:
            recommendations.append(
                "Review widget data exposure — RemoteViews content is accessible to any app reading widget state"
            )

        return {
            "has_widgets": True,
            "has_widget_provider": has_widget_provider,
            "has_appwidget_info": has_appwidget_info,
            "has_remote_views": has_remote_views,
            "has_flag_immutable": has_flag_immutable,
            "has_flag_mutable": has_flag_mutable,
            "pending_intents": pending_intents,
            "sensitive_data": sensitive_data,
            "widget_findings": widget_findings,
            "pi_vuln_count": pi_vuln_count,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_widget_security failed: %s", e)
        # Backend integration (quality deepening)
        if _HAS_A_P_K_ANALYZER:
            try:
                _apk_be = APKAnalyzer(apk_path)
                _br = _apk_be.analyze()
                if isinstance(_br, dict):
                    result.setdefault("backend_findings", []).extend(
                        _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                    )
                    result["backend_enhanced"] = True
            except Exception:
                pass
        return {"error": str(e)}


# =========================================================================
# Tool B: audit_background_scheduler_security
# =========================================================================

# Background scheduler patterns
_SCHEDULER_PATTERNS = [
    (re.compile(rb"JobScheduler\b"), "job_scheduler", "Uses JobScheduler API"),
    (re.compile(rb"JobService\b"), "job_service", "Implements JobService"),
    (re.compile(rb"JobInfo\b"), "job_info", "Uses JobInfo builder"),
    (re.compile(rb"WorkManager\b"), "work_manager", "Uses WorkManager API"),
    (
        re.compile(rb"Worker\b.*doWork|doWork\b.*Worker"),
        "worker_impl",
        "Implements Worker.doWork()",
    ),
    (
        re.compile(rb"OneTimeWorkRequest\b|PeriodicWorkRequest\b"),
        "work_request",
        "Uses Work request builders",
    ),
    (re.compile(rb"AlarmManager\b"), "alarm_manager", "Uses AlarmManager API"),
    (
        re.compile(rb"setExact\b|setExactAndAllowWhileIdle\b"),
        "alarm_exact",
        "Uses exact alarm scheduling",
    ),
    (
        re.compile(rb"setRepeating\b|setInexactRepeating\b"),
        "alarm_repeating",
        "Uses repeating alarm",
    ),
    (
        re.compile(rb"GcmNetworkManager\b"),
        "gcm_network_manager",
        "Uses deprecated GcmNetworkManager",
    ),
]

# Exported service patterns for scheduler
_EXPORTED_JOB_SERVICE_PATTERN = re.compile(
    rb"JobService\b.*exported.*true|exported.*true.*JobService", re.DOTALL | re.IGNORECASE
)

# PendingIntent in scheduler context
_SCHEDULER_PI_PATTERNS = [
    (
        re.compile(rb"AlarmManager\b.*PendingIntent|PendingIntent\b.*AlarmManager"),
        "alarm_pending_intent",
        "PendingIntent used with AlarmManager",
    ),
]

# Network-triggered background tasks
_NETWORK_TRIGGER_PATTERNS = [
    (
        re.compile(rb"setRequiredNetworkType\b"),
        "network_trigger",
        "Background task triggered by network availability",
    ),
    (
        re.compile(rb"NETWORK_TYPE_CONNECTED\b|NETWORK_TYPE_UNMETERED\b"),
        "network_type",
        "Specific network type constraint",
    ),
]

# Sensitive operations in background
_BG_SENSITIVE_OPS = [
    (
        re.compile(
            rb"(?:doWork|onStartJob)\b.*(?:SharedPreferences|getSharedPreferences)",
            re.DOTALL | re.IGNORECASE,
        ),
        "bg_shared_prefs",
        "Background task accesses SharedPreferences",
    ),
    (
        re.compile(
            rb"(?:doWork|onStartJob)\b.*(?:SQLiteDatabase|ContentResolver)",
            re.DOTALL | re.IGNORECASE,
        ),
        "bg_database",
        "Background task accesses database",
    ),
    (
        re.compile(
            rb"(?:doWork|onStartJob)\b.*(?:HttpUrl|okhttp|Retrofit|URLConnection)",
            re.DOTALL | re.IGNORECASE,
        ),
        "bg_network",
        "Background task makes network requests",
    ),
]


class SchedulerSecurityInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_background_scheduler_security", args_schema=SchedulerSecurityInput)
@standardize_tool_output
def audit_background_scheduler_security(apk_path: str) -> Dict[str, Any]:
    """Audit background scheduler security: JobScheduler/WorkManager/AlarmManager PendingIntent risks, exported JobService, task hijacking."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        dex_data = b""

        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            if "AndroidManifest.xml" in entries:
                manifest_data = zf.read("AndroidManifest.xml")

            for name in entries:
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        scheduler_findings: List[Dict[str, Any]] = []
        sensitive_ops: List[Dict[str, Any]] = []

        # Check scheduler API usage
        has_job_scheduler = False
        has_work_manager = False
        has_alarm_manager = False
        has_gcm = False

        for pattern, name, description in _SCHEDULER_PATTERNS:
            if pattern.search(dex_data):
                scheduler_findings.append(
                    {
                        "api": name,
                        "description": description,
                    }
                )
                if name in ("job_scheduler", "job_service", "job_info"):
                    has_job_scheduler = True
                if name in ("work_manager", "worker_impl", "work_request"):
                    has_work_manager = True
                if name in ("alarm_manager", "alarm_exact", "alarm_repeating"):
                    has_alarm_manager = True
                if name == "gcm_network_manager":
                    has_gcm = True

        if not scheduler_findings:
            return {
                "has_schedulers": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "scheduler_findings": [],
                "recommendations": [],
            }

        # Check FLAG_IMMUTABLE in scheduler context
        has_flag_immutable = bool(_FLAG_IMMUTABLE_PATTERN.search(dex_data))

        # AlarmManager with PendingIntent
        for pattern, name, description in _SCHEDULER_PI_PATTERNS:
            if pattern.search(dex_data):
                if not has_flag_immutable:
                    vulnerabilities.append(
                        {
                            "type": "alarm_mutable_pending_intent",
                            "severity": "high",
                            "cwe": "CWE-927",
                            "description": "AlarmManager uses PendingIntent without FLAG_IMMUTABLE — allows alarm intent hijacking",
                        }
                    )

        # Deprecated GcmNetworkManager
        if has_gcm:
            vulnerabilities.append(
                {
                    "type": "deprecated_gcm",
                    "severity": "medium",
                    "cwe": "CWE-477",
                    "description": "Uses deprecated GcmNetworkManager — migrate to WorkManager for security patches",
                }
            )

        # Exported JobService without permission
        exported_job = bool(_EXPORTED_JOB_SERVICE_PATTERN.search(manifest_data))
        if exported_job:
            vulnerabilities.append(
                {
                    "type": "exported_job_service",
                    "severity": "high",
                    "cwe": "CWE-926",
                    "description": "JobService is exported — any app can schedule jobs through this service",
                }
            )

        # Check for sensitive operations in background tasks
        for pattern, name, description in _BG_SENSITIVE_OPS:
            if pattern.search(dex_data):
                sensitive_ops.append(
                    {
                        "type": name,
                        "description": description,
                    }
                )

        # Network-triggered tasks
        network_triggers: List[Dict[str, Any]] = []
        for pattern, name, description in _NETWORK_TRIGGER_PATTERNS:
            if pattern.search(dex_data):
                network_triggers.append(
                    {
                        "type": name,
                        "description": description,
                    }
                )

        # Exact alarm without justification
        has_exact_alarm = any(f["api"] == "alarm_exact" for f in scheduler_findings)
        if has_exact_alarm:
            vulnerabilities.append(
                {
                    "type": "exact_alarm_usage",
                    "severity": "low",
                    "cwe": "CWE-400",
                    "description": "Uses exact alarms — may drain battery and requires SCHEDULE_EXACT_ALARM permission on Android 12+",
                }
            )

        # Cross-reference with hardening score
        hardening_artifact = ArtifactRegistry.find("calculate_hardening_score")
        hardening_score = None
        if hardening_artifact:
            hardening_score = hardening_artifact.get("score")

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif high_count > 0 or len(vulnerabilities) > 2:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "low"

        recommendations: List[str] = []
        if any(v["type"] == "alarm_mutable_pending_intent" for v in vulnerabilities):
            recommendations.append(
                "Use PendingIntent.FLAG_IMMUTABLE for all AlarmManager PendingIntents"
            )
        if any(v["type"] == "deprecated_gcm" for v in vulnerabilities):
            recommendations.append(
                "Migrate from GcmNetworkManager to WorkManager — GCM is deprecated and no longer receives security updates"
            )
        if any(v["type"] == "exported_job_service" for v in vulnerabilities):
            recommendations.append(
                "Add android:permission='android.permission.BIND_JOB_SERVICE' to exported JobService"
            )
        if has_exact_alarm:
            recommendations.append(
                "Use inexact alarms where possible to reduce battery impact and avoid SCHEDULE_EXACT_ALARM requirement"
            )

        return {
            "has_schedulers": True,
            "has_job_scheduler": has_job_scheduler,
            "has_work_manager": has_work_manager,
            "has_alarm_manager": has_alarm_manager,
            "has_gcm": has_gcm,
            "has_flag_immutable": has_flag_immutable,
            "scheduler_findings": scheduler_findings,
            "sensitive_ops": sensitive_ops,
            "network_triggers": network_triggers,
            "hardening_score": hardening_score,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_background_scheduler_security failed: %s", e)
        # Backend integration (quality deepening)
        if _HAS_SECURITY_RULES_ENGINE:
            try:
                _be = SecurityRulesEngine()
                _br = _be.scan_apk(apk_path)
                if isinstance(_br, dict):
                    result.setdefault("backend_findings", []).extend(
                        _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                    )
                    result["backend_enhanced"] = True
            except Exception:
                pass
        return {"error": str(e)}
