#!/usr/bin/env python3
"""
SQL/ContentResolver Injection & External DEX/APK Dynamic Loading (iter30 C86)
=============================================================================

2 tools:
  - detect_sql_content_resolver_injection: Find SQL injection via raw
    queries, ContentResolver selection parameter injection, Room/SQLite
    unsafe query construction, and projection manipulation attacks.
  - audit_external_dex_dynamic_loading: Detect dynamic DEX/APK loading
    from untrusted sources, DexClassLoader with external paths, code
    loading from SD card/downloads, reflection-based class loading,
    and missing integrity verification for loaded code.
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
# SQL / ContentResolver Injection Patterns
# ──────────────────────────────────────────────────────────────

SQL_DEX_PATTERNS = {
    "raw_query_injection": {
        "pattern": rb"(?:rawQuery|execSQL|compileStatement)[^\x00]{0,300}(?:\+\s*|append|concat|format|String\.format|StringBuilder)[^\x00]{0,200}(?:selection|where|input|param|user|query)",
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "SQL injection via raw query concatenation (user input directly inserted into SQL statement)",
    },
    "content_resolver_selection": {
        "pattern": rb"(?:ContentResolver|getContentResolver)[^\x00]{0,300}(?:query|update|delete)[^\x00]{0,200}(?:selection|where|sortOrder)[^\x00]{0,100}(?:\+|concat|format|append)",
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "ContentResolver selection parameter injection (SQL injected via content provider query parameters)",
    },
    "room_raw_query_unsafe": {
        "pattern": rb"(?:RoomDatabase|@RawQuery|SimpleSQLiteQuery)[^\x00]{0,300}(?:query|rawQuery|SimpleSQLiteQuery)[^\x00]{0,200}(?:\+|concat|format|append|String\.format)",
        "severity": "high",
        "cwe": "CWE-89",
        "description": "Room database unsafe raw query (bypasses Room's parameterized query safety)",
    },
    "projection_manipulation": {
        "pattern": rb"(?:query|ContentResolver)[^\x00]{0,300}(?:projection|columns)[^\x00]{0,200}(?:input|user|param|getExtra|getIntent|getQueryParameter)",
        "severity": "high",
        "cwe": "CWE-89",
        "description": "SQL projection parameter manipulation (column names from untrusted input enables data extraction)",
    },
    "cursor_data_leak": {
        "pattern": rb"(?:Cursor|MatrixCursor|query)[^\x00]{0,300}(?:getString|getInt|getBlob|getColumnIndex)[^\x00]{0,200}(?:log|Log\.|broadcast|send|intent|SharedPreferences)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Database cursor data leaked to logs/broadcast (query results exposed to insecure channels)",
    },
}

SQL_SAFE_PATTERNS = {
    "parameterized_query": rb"(?:selectionArgs|bindString|bindLong|bindBlob|\?)[^\x00]{0,200}(?:query|rawQuery|selection|where)",
    "room_dao_safe": rb"(?:@Query|@Insert|@Update|@Delete|@Dao)[^\x00]{0,200}(?::param|:arg|Room|Entity)",
    "content_provider_permission": rb"(?:readPermission|writePermission|grantUriPermissions)[^\x00]{0,200}(?:android:permission|signature|signatureOrSystem)",
}


class DetectSqlInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditDynLoadInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_sql_content_resolver_injection", args_schema=DetectSqlInput)
@standardize_tool_output
def detect_sql_content_resolver_injection(apk_path: str) -> Dict[str, Any]:
    """Detect SQL injection and ContentResolver injection vulnerabilities.
    Finds raw query string concatenation, ContentResolver selection parameter
    injection, Room database unsafe raw queries, projection manipulation,
    and cursor data leakage to insecure channels.

    Maps to CWE-89 (SQL Injection), CWE-200 (Info Exposure).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in SQL_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in SQL_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_parameterized = any(s["pattern"] == "parameterized_query" for s in safe_patterns)
    has_room_safe = any(s["pattern"] == "room_dao_safe" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_sql_content_resolver_injection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_parameterized_queries": has_parameterized,
        "has_room_safe_dao": has_room_safe,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "raw_query_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Use parameterized queries with selectionArgs/bindString; never concatenate user input into SQL strings"
        )
    if any(v["vulnerability"] == "content_resolver_selection" for v in vulnerabilities):
        result["remediation"].append(
            "Pass selection arguments via selectionArgs parameter; validate ContentResolver query parameters"
        )
    if any(v["vulnerability"] == "room_raw_query_unsafe" for v in vulnerabilities):
        result["remediation"].append(
            "Use Room @Query annotations with :param syntax; avoid SimpleSQLiteQuery with string concatenation"
        )
    if any(v["vulnerability"] == "projection_manipulation" for v in vulnerabilities):
        result["remediation"].append(
            "Whitelist allowed column names for projection; never accept column names from untrusted input"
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
    ArtifactRegistry.register("detect_sql_content_resolver_injection", result)
    return result


# ──────────────────────────────────────────────────────────────
# External DEX / APK Dynamic Loading Patterns
# ──────────────────────────────────────────────────────────────

DYNLOAD_DEX_PATTERNS = {
    "dexclassloader_external": {
        "pattern": rb"(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)[^\x00]{0,300}(?:sdcard|external|download|cache|tmp|data/data)[^\x00]{0,200}(?:loadClass|findClass|loadDex)",
        "severity": "critical",
        "cwe": "CWE-494",
        "description": "DexClassLoader loading from external/writable path (attacker can replace DEX file for code execution)",
    },
    "remote_dex_download": {
        "pattern": rb"(?:DexClassLoader|PathClassLoader|dalvik\.system)[^\x00]{0,300}(?:http|https|url|download|URL|HttpURLConnection|OkHttp)[^\x00]{0,200}(?:\.dex|\.jar|\.apk|classes)",
        "severity": "critical",
        "cwe": "CWE-494",
        "description": "Remote DEX/JAR download and loading (code downloaded from network loaded without integrity check)",
    },
    "reflection_class_load": {
        "pattern": rb"(?:Class\.forName|ClassLoader|loadClass)[^\x00]{0,300}(?:getMethod|invoke|getDeclaredMethod|newInstance)[^\x00]{0,200}(?:input|param|user|getExtra|getIntent|config)",
        "severity": "high",
        "cwe": "CWE-470",
        "description": "Reflection-based class loading from untrusted input (class name from user input enables arbitrary code execution)",
    },
    "apk_self_update": {
        "pattern": rb"(?:PackageInstaller|installPackage|ACTION_INSTALL_PACKAGE)[^\x00]{0,300}(?:http|download|external|sdcard|cache)[^\x00]{0,200}(?:\.apk|install|update|replace)",
        "severity": "high",
        "cwe": "CWE-494",
        "description": "APK self-update from untrusted source (downloads and installs replacement APK without store verification)",
    },
    "native_lib_sideload": {
        "pattern": rb"(?:System\.load|Runtime\.loadLibrary|dlopen)[^\x00]{0,300}(?:sdcard|external|download|cache|tmp|data/data)[^\x00]{0,200}(?:\.so|lib|native)",
        "severity": "critical",
        "cwe": "CWE-427",
        "description": "Native library sideloading from writable path (attacker can replace .so file for native code execution)",
    },
    "no_code_integrity_check": {
        "pattern": rb"(?:DexClassLoader|loadClass|loadDex)[^\x00]{0,300}(?:new\s+File|FileInputStream|openFileInput)[^\x00]{0,200}(?!verify|checksum|hash|signature|MessageDigest|Certificate)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Dynamic code loading without integrity verification (no hash/signature check before loading external code)",
    },
}

DYNLOAD_SAFE_PATTERNS = {
    "code_signing_verify": rb"(?:MessageDigest|Signature|Certificate|PackageInfo)[^\x00]{0,200}(?:verify|checksum|sha256|sha512|digest)[^\x00]{0,100}(?:dex|jar|apk|load|class)",
    "internal_storage_only": rb"(?:getFilesDir|getCodeCacheDir|getDir)[^\x00]{0,200}(?:DexClassLoader|PathClassLoader|loadClass)",
    "play_core_update": rb"(?:AppUpdateManager|PlayCoreAPI|SplitInstallManager)[^\x00]{0,200}(?:requestUpdateFlow|startUpdateFlow|installModule)",
}


@tool("audit_external_dex_dynamic_loading", args_schema=AuditDynLoadInput)
@standardize_tool_output
def audit_external_dex_dynamic_loading(apk_path: str) -> Dict[str, Any]:
    """Audit external DEX/APK dynamic code loading security. Detects
    DexClassLoader with external writable paths, remote DEX download,
    reflection-based class loading from untrusted input, APK self-update
    from untrusted sources, native library sideloading, and missing
    code integrity verification.

    Maps to CWE-494 (Download Without Integrity), CWE-470 (Reflection),
    CWE-427 (Uncontrolled Search Path), CWE-345 (Verification).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in DYNLOAD_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in DYNLOAD_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_code_signing = any(s["pattern"] == "code_signing_verify" for s in safe_patterns)
    has_internal_only = any(s["pattern"] == "internal_storage_only" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_external_dex_dynamic_loading",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_code_signing": has_code_signing,
        "has_internal_storage_only": has_internal_only,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "dexclassloader_external" for v in vulnerabilities):
        result["remediation"].append(
            "Load DEX files only from internal app storage (getFilesDir); never use external/SD card paths for DexClassLoader"
        )
    if any(v["vulnerability"] == "remote_dex_download" for v in vulnerabilities):
        result["remediation"].append(
            "Verify downloaded code integrity with SHA-256/signature before loading; use Play Feature Delivery for modular code"
        )
    if any(v["vulnerability"] == "reflection_class_load" for v in vulnerabilities):
        result["remediation"].append(
            "Whitelist allowed class names for reflection; never load classes based on untrusted input"
        )
    if any(v["vulnerability"] == "native_lib_sideload" for v in vulnerabilities):
        result["remediation"].append(
            "Load native libraries only from APK lib/ directory; never use System.load with external paths"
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
    ArtifactRegistry.register("audit_external_dex_dynamic_loading", result)
    return result
