#!/usr/bin/env python3
"""
DreamService & HealthConnect Security Audit Tools (iter30 Cycle 25)
===================================================================

2 tools:
  - audit_dream_service_security: UI spoofing via screensaver, phishing overlays
  - audit_health_connect_security: Health data leakage, excessive permissions
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration: APK analyzer + security rules (Batch2)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES = True
except ImportError:
    _HAS_SECURITY_RULES = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# DreamService patterns
# ──────────────────────────────────────────────────────────────
DREAM_DEX_PATTERNS = [
    {
        "pattern": rb"DreamService",
        "name": "DreamService",
        "description": "Android screensaver/daydream service",
    },
    {
        "pattern": rb"onDreamingStarted|onDreamingStopped",
        "name": "DreamLifecycle",
        "description": "Dream lifecycle callbacks",
    },
    {
        "pattern": rb"onAttachedToWindow",
        "name": "WindowAttach",
        "description": "Window attachment for overlay rendering",
    },
    {
        "pattern": rb"setContentView|addContentView",
        "name": "ContentView",
        "description": "Custom view rendering in dream",
    },
    {
        "pattern": rb"setInteractive",
        "name": "Interactive",
        "description": "Interactive dream (receives touch events)",
    },
    {
        "pattern": rb"setFullscreen",
        "name": "Fullscreen",
        "description": "Fullscreen dream overlay",
    },
    {
        "pattern": rb"BIND_DREAM_SERVICE",
        "name": "DreamPermission",
        "description": "Dream service binding permission",
    },
]

DREAM_MANIFEST_PATTERNS = [
    {
        "pattern": rb"BIND_DREAM_SERVICE",
        "name": "ManifestDreamPermission",
    },
    {
        "pattern": rb"android\.service\.dreams",
        "name": "ManifestDreamIntent",
    },
]


class AuditDreamServiceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_dream_service_security", args_schema=AuditDreamServiceInput)
@standardize_tool_output
def audit_dream_service_security(apk_path: str) -> Dict[str, Any]:
    """Audit DreamService (screensaver) security in an APK.

    Detects dream service abuse:
    - UI spoofing via fake lock screen overlays (CWE-1021)
    - Credential phishing during idle/charging state (CWE-451)
    - Interactive dreams intercepting touch events (CWE-300)
    - Fullscreen overlay hiding system UI (CWE-284)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for dp in DREAM_DEX_PATTERNS:
                if re.search(dp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": dp["name"],
                            "description": dp["description"],
                        }
                    )

            # Step 2: Manifest checks
            manifest_flags: List[str] = []
            for mp in DREAM_MANIFEST_PATTERNS:
                if re.search(mp["pattern"], manifest_data, re.IGNORECASE):
                    manifest_flags.append(mp["name"])

            has_dream = any(a["name"] == "DreamService" for a in api_usage)

            if not has_dream:
                return {
                    "has_dream_service": False,
                    "api_usage": [],
                    "manifest_flags": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # UI spoofing via custom content view
            has_content = any(a["name"] == "ContentView" for a in api_usage)
            has_fullscreen = any(a["name"] == "Fullscreen" for a in api_usage)
            if has_content:
                vulnerabilities.append(
                    {
                        "type": "ui_spoofing",
                        "severity": "high",
                        "cwe": "CWE-1021",
                        "description": (
                            "DreamService renders custom UI — can display fake lock "
                            "screen or login prompt when device is idle/charging"
                        ),
                    }
                )

            # Fullscreen overlay
            if has_fullscreen:
                vulnerabilities.append(
                    {
                        "type": "fullscreen_overlay",
                        "severity": "high",
                        "cwe": "CWE-451",
                        "description": (
                            "Dream uses fullscreen mode — completely covers system UI, "
                            "user cannot distinguish from real system screens"
                        ),
                    }
                )

            # Interactive dream (touch interception)
            has_interactive = any(a["name"] == "Interactive" for a in api_usage)
            if has_interactive:
                vulnerabilities.append(
                    {
                        "type": "touch_interception",
                        "severity": "high",
                        "cwe": "CWE-300",
                        "description": (
                            "Interactive dream receives touch events — can capture "
                            "PIN/password input from spoofed lock screen"
                        ),
                    }
                )

            # Credential phishing (content + interactive + sensitive keywords)
            has_phishing = bool(
                re.search(
                    rb"password|pin|unlock|login|authenticate|EditText|TextInput",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_content and has_interactive and has_phishing:
                vulnerabilities.append(
                    {
                        "type": "credential_phishing",
                        "severity": "critical",
                        "cwe": "CWE-451",
                        "description": (
                            "Dream combines interactive UI with credential-related "
                            "keywords — high confidence phishing lock screen"
                        ),
                    }
                )

            # Network exfiltration of captured data
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_interactive and has_network:
                vulnerabilities.append(
                    {
                        "type": "dream_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "Interactive dream with network capability — captured "
                            "credentials may be exfiltrated to remote server"
                        ),
                    }
                )

            # Missing BIND_DREAM_SERVICE permission
            has_dream_perm = "ManifestDreamPermission" in manifest_flags
            if not has_dream_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_dream_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "DreamService missing BIND_DREAM_SERVICE permission — "
                            "service may be bindable by unauthorized apps"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_content:
                recommendations.append(
                    "Review dream UI for phishing-like layouts (login forms, PINs)"
                )
            if has_interactive:
                recommendations.append(
                    "Verify interactive dream has legitimate use case (not credential capture)"
                )
            if has_fullscreen:
                recommendations.append(
                    "Ensure fullscreen dream clearly identifies itself as screensaver"
                )
            recommendations.append("Declare BIND_DREAM_SERVICE permission in manifest")
            recommendations.append(
                "Audit dream service for data collection and network transmission"
            )
            recommendations.append("Consider if DreamService is necessary for app functionality")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_dream_service": True,
                "has_content_view": has_content,
                "has_interactive": has_interactive,
                "has_fullscreen": has_fullscreen,
                "has_network": has_network,
                "has_dream_permission": has_dream_perm,
                "api_usage": [a["name"] for a in api_usage],
                "manifest_flags": manifest_flags,
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            # Backend integration (quality deepening)
            if _HAS_APK_ANALYZER:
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
            ArtifactRegistry.register("audit_dream_service_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_dream_service_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# HealthConnect Security
# ──────────────────────────────────────────────────────────────
HEALTH_DEX_PATTERNS = [
    {
        "pattern": rb"HealthConnectClient|HealthConnectManager",
        "name": "HealthConnect",
        "description": "Health Connect client/manager API",
    },
    {
        "pattern": rb"readRecords|getChangesToken|getChanges",
        "name": "ReadRecords",
        "description": "Read health records",
    },
    {
        "pattern": rb"writeRecords|insertRecords",
        "name": "WriteRecords",
        "description": "Write/insert health records",
    },
    {
        "pattern": rb"deleteRecords",
        "name": "DeleteRecords",
        "description": "Delete health records",
    },
    {
        "pattern": rb"HeartRateRecord|StepsRecord|BloodPressureRecord|BodyTemperatureRecord",
        "name": "VitalSigns",
        "description": "Vital signs health data types",
    },
    {
        "pattern": rb"SleepSessionRecord|ExerciseSessionRecord",
        "name": "ActivityData",
        "description": "Activity and sleep session data",
    },
    {
        "pattern": rb"WeightRecord|HeightRecord|BodyFatRecord|NutritionRecord",
        "name": "BodyMetrics",
        "description": "Body measurement and nutrition data",
    },
    {
        "pattern": rb"health\.READ_|health\.WRITE_",
        "name": "HealthPermission",
        "description": "Health Connect permissions",
    },
]


class AuditHealthConnectInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_health_connect_security", args_schema=AuditHealthConnectInput)
@standardize_tool_output
def audit_health_connect_security(apk_path: str) -> Dict[str, Any]:
    """Audit Health Connect API security in an APK (Android 14+).

    Detects health data handling issues:
    - Excessive health permission requests (CWE-250)
    - Health data exfiltration to remote servers (CWE-359)
    - Unencrypted health data storage (CWE-311)
    - Missing health data consent mechanisms (CWE-862)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for hp in HEALTH_DEX_PATTERNS:
                if re.search(hp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": hp["name"],
                            "description": hp["description"],
                        }
                    )

            has_health = any(a["name"] == "HealthConnect" for a in api_usage)

            if not has_health:
                return {
                    "has_health_connect": False,
                    "api_usage": [],
                    "data_types": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Data types accessed
            data_types: List[str] = []
            for a in api_usage:
                if a["name"] in ("VitalSigns", "ActivityData", "BodyMetrics"):
                    data_types.append(a["name"])

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Vital signs access (highest sensitivity)
            has_vitals = "VitalSigns" in data_types
            if has_vitals:
                vulnerabilities.append(
                    {
                        "type": "vital_signs_access",
                        "severity": "high",
                        "cwe": "CWE-359",
                        "description": (
                            "App reads vital signs (heart rate/blood pressure/temperature) — "
                            "highly sensitive PHI data requiring strict access controls"
                        ),
                    }
                )

            # Multiple data type access (excessive permissions)
            if len(data_types) >= 2:
                vulnerabilities.append(
                    {
                        "type": "excessive_health_access",
                        "severity": "high",
                        "cwe": "CWE-250",
                        "description": (
                            f"App accesses {len(data_types)} health data categories — "
                            "broad health data access suggests over-privileged app"
                        ),
                    }
                )

            # Network exfiltration of health data
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|Volley|URLConnection",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            has_read = any(a["name"] == "ReadRecords" for a in api_usage)
            if has_read and has_network:
                vulnerabilities.append(
                    {
                        "type": "health_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-359",
                        "description": (
                            "App reads health records and has network capability — "
                            "health data may be exfiltrated to remote server (HIPAA/GDPR risk)"
                        ),
                    }
                )

            # Health data deletion (tampering)
            has_delete = any(a["name"] == "DeleteRecords" for a in api_usage)
            if has_delete:
                vulnerabilities.append(
                    {
                        "type": "health_data_tampering",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "App can delete health records — may tamper with medical "
                            "history or hide evidence of health conditions"
                        ),
                    }
                )

            # Unencrypted health data storage
            has_file_write = bool(
                re.search(
                    rb"FileOutputStream|SharedPreferences|SQLiteDatabase|openFileOutput",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            has_encrypt = bool(
                re.search(
                    rb"encrypt|Cipher|AES|EncryptedSharedPreferences|EncryptedFile",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_read and has_file_write and not has_encrypt:
                vulnerabilities.append(
                    {
                        "type": "unencrypted_health_storage",
                        "severity": "high",
                        "cwe": "CWE-311",
                        "description": (
                            "Health data stored locally without encryption — "
                            "sensitive PHI accessible if device is compromised"
                        ),
                    }
                )

            # Write access (data injection)
            has_write = any(a["name"] == "WriteRecords" for a in api_usage)
            if has_write:
                vulnerabilities.append(
                    {
                        "type": "health_data_injection",
                        "severity": "medium",
                        "cwe": "CWE-20",
                        "description": (
                            "App writes health records — may inject false health data "
                            "affecting medical decisions or insurance claims"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_vitals:
                recommendations.append("Justify vital signs access with clear medical purpose")
            if has_network:
                recommendations.append(
                    "Encrypt health data before transmission (HIPAA/GDPR compliance)"
                )
            if not has_encrypt:
                recommendations.append(
                    "Use EncryptedSharedPreferences or EncryptedFile for local health data"
                )
            if has_delete:
                recommendations.append("Implement audit logging for health record deletions")
            recommendations.append("Request minimum necessary health permissions (least privilege)")
            recommendations.append("Implement explicit user consent for health data sharing")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_health_connect": True,
                "has_read": has_read,
                "has_write": has_write,
                "has_delete": has_delete,
                "has_vitals": has_vitals,
                "has_network": has_network,
                "has_encryption": has_encrypt,
                "data_types": data_types,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            # Backend integration (quality deepening)
            if _HAS_SECURITY_RULES:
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
            ArtifactRegistry.register("audit_health_connect_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_health_connect_security failed: %s", e)
        return {"error": str(e)}
