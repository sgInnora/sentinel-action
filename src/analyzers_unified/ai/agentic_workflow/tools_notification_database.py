#!/usr/bin/env python3
"""
Notification Channel Abuse & SQLite Database Security (iter30 C49)
===================================================================

2 tools:
  - audit_notification_abuse: Detect notification channel misuse including
    phishing via notifications, PendingIntent hijacking, notification data leakage,
    and foreground service abuse via notification channels.
  - audit_sqlite_security: Scan for SQL injection, unencrypted database storage,
    world-readable databases, and sensitive data in plaintext SQLite tables.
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

# Backend integration (quality deepening)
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

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# Notification Abuse Patterns
# ──────────────────────────────────────────────────────────────

NOTIFICATION_PATTERNS = {
    "notification_builder": {
        "pattern": rb"NotificationCompat\.Builder|Notification\.Builder",
        "type": "usage",
        "severity": "info",
    },
    "notification_channel": {
        "pattern": rb"NotificationChannel|createNotificationChannel",
        "type": "usage",
        "severity": "info",
    },
    "pending_intent_notification": {
        "pattern": rb"PendingIntent.*setContentIntent|setContentIntent.*PendingIntent",
        "type": "action",
        "severity": "medium",
    },
    "full_screen_intent": {
        "pattern": rb"setFullScreenIntent|fullScreenIntent",
        "type": "action",
        "severity": "high",
    },
    "custom_view_notification": {
        "pattern": rb"RemoteViews.*notification|setCustomContentView|setCustomBigContentView",
        "type": "action",
        "severity": "medium",
    },
    "notification_action": {
        "pattern": rb"addAction.*PendingIntent|Notification\.Action",
        "type": "action",
        "severity": "medium",
    },
    "foreground_service_notif": {
        "pattern": rb"startForeground\(|FOREGROUND_SERVICE",
        "type": "usage",
        "severity": "medium",
    },
}

NOTIFICATION_VULN_PATTERNS = {
    "notif_data_leak": {
        "pattern": rb"(?:setContentText|setContentTitle|setBigText)\([^)]*(?:password|token|secret|key|ssn|card)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Sensitive data exposed in notification text (visible on lock screen)",
    },
    "mutable_pending_notif": {
        "pattern": rb"PendingIntent\.(?:getActivity|getBroadcast|getService)\([^)]*(?:FLAG_MUTABLE|0\s*\))",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Mutable PendingIntent in notification (hijackable on Android <12)",
    },
    "implicit_intent_notif": {
        "pattern": rb"Intent\([^)]*\)(?!.*setComponent)(?!.*setClass)[\s\S]{0,200}setContentIntent",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Implicit intent in notification action (can be intercepted)",
    },
    "lock_screen_visibility": {
        "pattern": rb"VISIBILITY_PUBLIC|setVisibility\(.*PUBLIC",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Notification visible on lock screen (may leak sensitive info)",
    },
    "no_delete_intent": {
        "pattern": rb"NotificationCompat\.Builder(?!.*setDeleteIntent).*build\(\)",
        "severity": "low",
        "cwe": "CWE-404",
        "description": "No delete intent — notification dismissal not tracked",
    },
    "phishing_notification": {
        "pattern": rb"(?:setContentTitle|setContentText)\([^)]*(?:urgent|verify.*account|click.*here|update.*payment|suspended)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Notification with phishing-style text (social engineering)",
    },
}


class AuditNotificationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditSQLiteInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_notification_abuse", args_schema=AuditNotificationInput)
@standardize_tool_output
def audit_notification_abuse(apk_path: str) -> Dict[str, Any]:
    """Audit notification channels for security abuse patterns. Detects sensitive
    data leakage in notifications, mutable PendingIntent hijacking, phishing-style
    notifications, full-screen intent abuse, and lock screen visibility issues.

    Maps to CWE-200 (Info Exposure), CWE-927 (Improper Intent Verification),
    CWE-451 (UI Misrepresentation).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Notification usage
    usage_findings: List[Dict[str, Any]] = []
    has_notifications = False
    for name, info in NOTIFICATION_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            has_notifications = True
            usage_findings.append(
                {
                    "pattern": name,
                    "type": info["type"],
                    "count": len(matches),
                    "severity": info["severity"],
                }
            )

    # Vulnerability scan
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in NOTIFICATION_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    has_fullscreen = any(u["pattern"] == "full_screen_intent" for u in usage_findings)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2 or has_fullscreen:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_notification_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_notifications": has_notifications,
        "has_fullscreen_intent": has_fullscreen,
        "usage_patterns": usage_findings,
        "vulnerabilities": vulnerabilities,
        "remediation": [],
        "stats": {
            "notification_patterns": len(usage_findings),
            "vulnerabilities": len(vulnerabilities),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "notif_data_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never include sensitive data in notification text; use VISIBILITY_SECRET for private notifications"
        )
    if any(v["vulnerability"] == "mutable_pending_notif" for v in vulnerabilities):
        result["remediation"].append(
            "Use FLAG_IMMUTABLE for PendingIntents in notifications (required on Android 12+)"
        )
    if any(v["vulnerability"] == "phishing_notification" for v in vulnerabilities):
        result["remediation"].append(
            "Review notification text for social engineering patterns; avoid urgent/threatening language"
        )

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
    ArtifactRegistry.register("audit_notification_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# SQLite Security Patterns
# ──────────────────────────────────────────────────────────────

SQLITE_ACCESS_PATTERNS = {
    "sqlite_open": {
        "pattern": rb"SQLiteDatabase\.openOrCreate|openDatabase|getWritableDatabase|getReadableDatabase",
        "type": "access",
    },
    "sqlite_helper": {"pattern": rb"SQLiteOpenHelper|extends\s+SQLiteOpenHelper", "type": "helper"},
    "room_database": {"pattern": rb"RoomDatabase|@Database|Room\.databaseBuilder", "type": "room"},
}

SQLITE_VULN_PATTERNS = {
    "raw_query_injection": {
        "pattern": rb"rawQuery\([^)]*\+|rawQuery\([^)]*String\.format|rawQuery\([^)]*concat",
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "SQL injection via string concatenation in rawQuery()",
    },
    "exec_sql_injection": {
        "pattern": rb"execSQL\([^)]*\+|execSQL\([^)]*String\.format|execSQL\([^)]*concat",
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "SQL injection via string concatenation in execSQL()",
    },
    "no_parameterized": {
        "pattern": rb"rawQuery\(\s*\"[^\"]*'[^\"]*\"",
        "severity": "high",
        "cwe": "CWE-89",
        "description": "Raw SQL query with string literals (should use parameterized queries)",
    },
    "world_readable_db": {
        "pattern": rb"MODE_WORLD_READABLE.*(?:database|SQLite)|(?:database|SQLite).*MODE_WORLD_READABLE",
        "severity": "critical",
        "cwe": "CWE-276",
        "description": "World-readable database file",
    },
    "password_in_db": {
        "pattern": rb"(?:INSERT|VALUES|CREATE TABLE)[^;]*(?:password|passwd|secret|pin_code)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Password/secret stored in database column",
    },
    "token_in_db": {
        "pattern": rb"(?:INSERT|VALUES|CREATE TABLE)[^;]*(?:token|api_key|access_key|session_id)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Token/API key stored in database column",
    },
    "pii_in_db": {
        "pattern": rb"(?:INSERT|VALUES|CREATE TABLE)[^;]*(?:email|phone_number|ssn|credit_card|address)",
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "PII stored in database (may need encryption)",
    },
    "no_encryption": {
        "pattern": rb"SQLiteDatabase(?!.*SQLCipher)(?!.*encrypt)(?!.*Cipher)",
        "severity": "medium",
        "cwe": "CWE-311",
        "description": "Database without encryption (SQLCipher not detected)",
    },
}

SQLITE_SECURE_PATTERNS = {
    "sqlcipher": {
        "pattern": rb"SQLCipher|net\.zetetic\.database|import.*sqlcipher",
        "type": "encryption",
    },
    "parameterized": {
        "pattern": rb"rawQuery\([^,]*,\s*new\s+String|rawQuery\([^,]*,\s*selectionArgs|query\([^)]*selectionArgs",
        "type": "safe_query",
    },
    "room_migration": {"pattern": rb"Migration|@Entity|@ColumnInfo", "type": "room_safe"},
}


@tool("audit_sqlite_security", args_schema=AuditSQLiteInput)
@standardize_tool_output
def audit_sqlite_security(apk_path: str) -> Dict[str, Any]:
    """Audit SQLite database usage for security vulnerabilities. Detects SQL
    injection via rawQuery/execSQL string concatenation, unencrypted database
    storage, plaintext credentials/PII in tables, and world-readable databases.

    Checks for SQLCipher encryption and parameterized query usage.
    Maps to CWE-89 (SQL Injection), CWE-312 (Cleartext Storage), CWE-276.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # SQLite usage detection
    db_usage: List[Dict[str, Any]] = []
    has_sqlite = False
    for name, info in SQLITE_ACCESS_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            has_sqlite = True
            db_usage.append(
                {
                    "pattern": name,
                    "type": info["type"],
                    "count": len(matches),
                }
            )

    if not has_sqlite:
        result = {
            "tool": "audit_sqlite_security",
            "apk_path": apk_path,
            "risk_level": "info",
            "has_sqlite": False,
            "db_usage": [],
            "vulnerabilities": [],
            "secure_patterns": [],
            "stats": {"db_operations": 0, "vulnerabilities": 0},
            "summary": "No SQLite database usage detected",
        }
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
        ArtifactRegistry.register("audit_sqlite_security", result)
        return result

    # Vulnerability scan
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in SQLITE_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.IGNORECASE | re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Secure patterns
    secure_findings: List[Dict[str, Any]] = []
    for name, info in SQLITE_SECURE_PATTERNS.items():
        if re.search(info["pattern"], dex_data):
            secure_findings.append(
                {
                    "pattern": name,
                    "type": info["type"],
                }
            )

    uses_sqlcipher = any(s["pattern"] == "sqlcipher" for s in secure_findings)
    uses_parameterized = any(s["pattern"] == "parameterized" for s in secure_findings)
    uses_room = any(u["type"] == "room" for u in db_usage)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_sqlite_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_sqlite": True,
        "uses_sqlcipher": uses_sqlcipher,
        "uses_parameterized_queries": uses_parameterized,
        "uses_room": uses_room,
        "db_usage": db_usage,
        "vulnerabilities": vulnerabilities,
        "secure_patterns": secure_findings,
        "remediation": [],
        "stats": {
            "db_operations": sum(u["count"] for u in db_usage),
            "vulnerabilities": len(vulnerabilities),
            "critical": critical_count,
            "high": high_count,
            "secure_patterns": len(secure_findings),
        },
    }

    if any(
        v["vulnerability"] in ("raw_query_injection", "exec_sql_injection") for v in vulnerabilities
    ):
        result["remediation"].append(
            "Replace string concatenation in rawQuery/execSQL with parameterized queries (selectionArgs)"
        )
    if not uses_sqlcipher and any(v["cwe"] == "CWE-312" for v in vulnerabilities):
        result["remediation"].append("Encrypt database with SQLCipher for sensitive data storage")
    if not uses_room:
        result["remediation"].append(
            "Consider migrating to Room database for compile-time SQL validation"
        )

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
    ArtifactRegistry.register("audit_sqlite_security", result)
    return result
