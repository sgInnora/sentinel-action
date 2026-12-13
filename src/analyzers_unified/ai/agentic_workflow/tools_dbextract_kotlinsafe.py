#!/usr/bin/env python3
"""
Database Extraction & Decryption + Kotlin Safety Patterns (iter41 P0 + C125)
=============================================================================
- extract_database_decrypt: SQLite/SQLCipher数据库发现+密钥评估+提取计划 (P0 G-108)
- audit_kotlin_safety_patterns: Kotlin特有安全模式审计 (C125)
"""

import logging
import os
import re
import sqlite3
import subprocess
import time
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration: APK analyzer + PoC generator (Batch2)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.poc_generator import PoCGeneratorInterface

    _HAS_POC_GENERATOR = True
except ImportError:
    _HAS_POC_GENERATOR = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool


# =============================================================================
# P0 G-108: extract_database_decrypt
# =============================================================================

# Database encryption patterns
_DB_PATTERNS: Dict[str, Dict[str, Any]] = {
    "sqlcipher": {
        "indicators": [
            "SQLCipher",
            "net.sqlcipher",
            "getWritableDatabase",
            "openOrCreateDatabase",
            "PRAGMA key",
            "PRAGMA cipher",
            "sqlcipher_export",
            "sqlcipher_codec",
        ],
        "min_matches": 2,
        "encryption": "sqlcipher",
        "difficulty": "medium",
        "description": "SQLCipher encrypted database — AES-256 CBC/GCM encryption",
    },
    "room_encrypted": {
        "indicators": [
            "Room",
            "RoomDatabase",
            "SupportSQLiteOpenHelper",
            "SQLCipher",
            "SupportFactory",
            "SafeHelperFactory",
            "net.sqlcipher",
            "getWritableDatabase",
        ],
        "min_matches": 3,
        "encryption": "room_sqlcipher",
        "difficulty": "medium",
        "description": "Room database with SQLCipher encryption — structured ORM + AES encryption",
    },
    "realm_encrypted": {
        "indicators": [
            "Realm",
            "RealmConfiguration",
            "encryptionKey",
            "io.realm",
            "RealmObject",
            "RealmResults",
            "setEncryptionKey",
            "RealmMigration",
        ],
        "min_matches": 3,
        "encryption": "realm",
        "difficulty": "high",
        "description": "Realm encrypted database — custom AES-256 encryption with 64-byte key",
    },
    "sqlite_plain": {
        "indicators": [
            "SQLiteDatabase",
            "SQLiteOpenHelper",
            "getWritableDatabase",
            "getReadableDatabase",
            "execSQL",
            "rawQuery",
            "ContentValues",
            "android.database.sqlite",
        ],
        "min_matches": 3,
        "encryption": "none",
        "difficulty": "low",
        "description": "Plain SQLite database — no encryption, directly readable",
    },
    "room_plain": {
        "indicators": [
            "Room",
            "RoomDatabase",
            "databaseBuilder",
            "Dao",
            "Entity",
            "Query",
            "Insert",
            "Delete",
        ],
        "min_matches": 3,
        "encryption": "none",
        "difficulty": "low",
        "description": "Room database without encryption — structured ORM, directly readable",
    },
    "custom_encrypted": {
        "indicators": [
            "Cipher",
            "SecretKeySpec",
            "AES",
            "encrypt",
            "decrypt",
            "getWritableDatabase",
            "SQLiteDatabase",
            "PBKDF2",
            "KeyGenerator",
        ],
        "min_matches": 4,
        "encryption": "custom",
        "difficulty": "high",
        "description": "Custom encrypted database — application-specific encryption wrapper",
    },
}

# Key material indicators
_KEY_SOURCES: Dict[str, Dict[str, Any]] = {
    "hardcoded_key": {
        "indicators": ["password", "secret", "db_key", "encryption_key", "masterKey"],
        "risk": "critical",
        "extractable": True,
        "description": "Hardcoded encryption key in code",
    },
    "shared_prefs_key": {
        "indicators": ["SharedPreferences", "getString", "db_password", "cipher_key"],
        "risk": "high",
        "extractable": True,
        "description": "Key stored in SharedPreferences",
    },
    "keystore_key": {
        "indicators": ["AndroidKeyStore", "KeyStore", "KeyGenerator", "getKey"],
        "risk": "medium",
        "extractable": False,
        "description": "Key in Android Keystore — hardware-backed on supported devices",
    },
    "pbkdf2_derived": {
        "indicators": ["PBKDF2", "PBEKeySpec", "SecretKeyFactory", "generateSecret"],
        "risk": "medium",
        "extractable": True,
        "description": "Key derived via PBKDF2 — requires password/salt to derive",
    },
    "biometric_gate": {
        "indicators": ["BiometricPrompt", "CryptoObject", "setUserAuthenticationRequired"],
        "risk": "low",
        "extractable": False,
        "description": "Key gated by biometric authentication",
    },
}

# Frida extraction scripts
_DB_EXTRACTION_SCRIPTS: Dict[str, str] = {
    "sqlcipher_key_hook": (
        "// Hook SQLCipher key extraction\n"
        "Java.perform(function() {\n"
        "  var SQLiteDatabase = Java.use('net.sqlcipher.database.SQLiteDatabase');\n"
        "  SQLiteDatabase.openOrCreateDatabase.overload("
        "'java.io.File', 'java.lang.String', "
        "'android.database.sqlite.SQLiteDatabase$CursorFactory'"
        ").implementation = function(f, pwd, factory) {\n"
        "    send({type:'db_key', path: f.toString(), key: pwd});\n"
        "    return this.openOrCreateDatabase(f, pwd, factory);\n"
        "  };\n"
        "});\n"
    ),
    "realm_key_hook": (
        "// Hook Realm encryption key\n"
        "Java.perform(function() {\n"
        "  var RealmConfig = Java.use('io.realm.RealmConfiguration$Builder');\n"
        "  RealmConfig.encryptionKey.implementation = function(key) {\n"
        "    send({type:'realm_key', key: Array.from(key)});\n"
        "    return this.encryptionKey(key);\n"
        "  };\n"
        "});\n"
    ),
}


class DbExtractInput(BaseModel):
    apk_path: str = Field(description="APK file path")


@tool("extract_database_decrypt", args_schema=DbExtractInput)
@standardize_tool_output
def extract_database_decrypt(apk_path: str = "") -> Dict[str, Any]:
    """
    SQLite/SQLCipher数据库发现+密钥评估+提取计划 (P0 G-108).

    分析:
    - 发现APK中使用的数据库类型(SQLite/SQLCipher/Realm/Room)
    - 评估加密强度和密钥存储方式
    - 识别密钥材料来源(硬编码/SharedPrefs/Keystore/PBKDF2)
    - 生成Frida密钥提取脚本
    - 制定离线提取计划
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = ""
    db_files_in_apk = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
                if entry.endswith((".db", ".sqlite", ".realm")):
                    db_files_in_apk.append(entry)
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    # Check if any database usage exists
    has_sqlite = any(
        p in dex_data for p in ["SQLiteDatabase", "SQLiteOpenHelper", "getWritableDatabase"]
    )
    has_room = "RoomDatabase" in dex_data or "Room.databaseBuilder" in dex_data
    has_realm = "io.realm" in dex_data or "RealmConfiguration" in dex_data
    has_sqlcipher = "SQLCipher" in dex_data or "net.sqlcipher" in dex_data

    if not has_sqlite and not has_room and not has_realm:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_database": False,
            "db_types_found": [],
            "databases": [],
            "key_sources": [],
            "extraction_scripts": [],
            "extraction_plan": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_DB_PATTERNS)},
        }

    # Detect database types
    databases = []
    for db_id, pattern_info in _DB_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        matches = sum(1 for ind in indicators if ind in dex_data)

        if matches >= min_matches:
            databases.append(
                {
                    "type": db_id,
                    "encryption": pattern_info["encryption"],
                    "difficulty": pattern_info["difficulty"],
                    "description": pattern_info["description"],
                    "confidence": round(min(matches / len(indicators), 1.0), 2),
                    "matched_indicators": matches,
                }
            )

    # Detect key material sources
    key_sources = []
    for key_id, key_info in _KEY_SOURCES.items():
        matches = sum(1 for ind in key_info["indicators"] if ind in dex_data)
        if matches >= 2:
            key_sources.append(
                {
                    "type": key_id,
                    "risk": key_info["risk"],
                    "extractable": key_info["extractable"],
                    "description": key_info["description"],
                    "confidence": round(min(matches / len(key_info["indicators"]), 1.0), 2),
                }
            )

    # Generate extraction scripts based on detected DB types
    extraction_scripts = []
    if has_sqlcipher:
        extraction_scripts.append(
            {
                "target": "sqlcipher",
                "script": _DB_EXTRACTION_SCRIPTS["sqlcipher_key_hook"],
                "description": "Hook SQLCipher openOrCreateDatabase to capture encryption key",
            }
        )
    if has_realm:
        extraction_scripts.append(
            {
                "target": "realm",
                "script": _DB_EXTRACTION_SCRIPTS["realm_key_hook"],
                "description": "Hook Realm encryptionKey to capture 64-byte key",
            }
        )

    # Build extraction plan
    extraction_plan = []
    encrypted_found = any(d["encryption"] != "none" for d in databases)
    plain_found = any(d["encryption"] == "none" for d in databases)

    if plain_found:
        extraction_plan.append(
            {
                "step": 1,
                "action": "adb_pull",
                "command": "adb pull /data/data/<package>/databases/ ./extracted_dbs/",
                "description": "Pull plain SQLite databases via ADB (requires root or run-as)",
            }
        )
    if encrypted_found:
        extraction_plan.append(
            {
                "step": 2 if plain_found else 1,
                "action": "frida_key_capture",
                "description": "Use Frida scripts to capture encryption keys at runtime",
            }
        )
        extraction_plan.append(
            {
                "step": 3 if plain_found else 2,
                "action": "decrypt_offline",
                "description": "Use captured key to decrypt database files offline",
            }
        )

    # Risk assessment
    if encrypted_found and any(k["extractable"] for k in key_sources):
        risk_level = "high"
    elif not encrypted_found:
        risk_level = "critical"
    elif encrypted_found and not any(k["extractable"] for k in key_sources):
        risk_level = "medium"
    else:
        risk_level = "low"

    # Remediation
    remediation = []
    if not encrypted_found:
        remediation.append("CRITICAL: Use SQLCipher or Realm encryption for all local databases")
    if any(k["type"] == "hardcoded_key" for k in key_sources):
        remediation.append(
            "Remove hardcoded database keys; derive keys from user credentials via PBKDF2"
        )
    if any(k["type"] == "shared_prefs_key" for k in key_sources):
        remediation.append("Move database keys from SharedPreferences to Android Keystore")
    if not any(k["type"] == "biometric_gate" for k in key_sources) and encrypted_found:
        remediation.append("Gate database key access with BiometricPrompt for sensitive data")

    elapsed = round(time.time() - start, 2)
    db_types_found = list(set(d["type"] for d in databases))

    output = {
        "risk_level": risk_level,
        "uses_database": True,
        "has_encryption": encrypted_found,
        "db_types_found": db_types_found,
        "db_files_in_apk": db_files_in_apk[:10],
        "databases": databases[:6],
        "key_sources": key_sources[:5],
        "extraction_scripts": extraction_scripts[:3],
        "extraction_plan": extraction_plan[:5],
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_DB_PATTERNS),
            "db_types_detected": len(databases),
            "key_sources_detected": len(key_sources),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_APK_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                output.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                output["backend_enhanced"] = True
        except Exception:
            pass

    # === R36 Backend Enrichment: PoCGeneratorInterface数据库提取PoC生成 ===
    if _HAS_POC_GENERATOR:
        try:
            poc_gen = PoCGeneratorInterface()
            poc_scripts = poc_gen.generate_database_extraction_poc(
                databases[:3] if databases else [], key_sources[:3] if key_sources else []
            )
            if poc_scripts:
                output["poc_enrichment"] = {
                    "available": True,
                    "poc_scripts": (
                        poc_scripts
                        if isinstance(poc_scripts, (dict, list))
                        else str(poc_scripts)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"PoCGeneratorInterface enrichment failed: {e}")

    ArtifactRegistry.register("extract_database_decrypt", output)
    return output


# =============================================================================
# C125: audit_kotlin_safety_patterns
# =============================================================================


class KotlinSafetyInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_KOTLIN_PATTERNS: Dict[str, Dict[str, Any]] = {
    "data_class_copy_bypass": {
        "indicators": [
            "copy",
            "data class",
            "Lkotlin/jvm/internal/DefaultConstructorMarker",
            "component1",
            "component2",
            "component3",
            "copy$default",
            "Intrinsics",
        ],
        "trigger_indicators": ["copy$default", "component1"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-20",
        "description": "Kotlin data class copy() can bypass constructor validation — "
        "attackers clone objects with modified fields skipping input checks",
        "remediation": "Add validation in init{} block or use sealed/value classes for sensitive data",
    },
    "unsafe_lazy_initialization": {
        "indicators": [
            "LazyThreadSafetyMode",
            "NONE",
            "lazy",
            "Lkotlin/Lazy",
            "getValue",
            "PUBLICATION",
            "SynchronizedLazyImpl",
            "UnsafeLazyImpl",
        ],
        "trigger_indicators": ["UnsafeLazyImpl", "NONE"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Kotlin lazy with NONE thread safety — race condition in multi-threaded access",
        "remediation": "Use LazyThreadSafetyMode.SYNCHRONIZED (default) for shared state",
    },
    "global_scope_leak": {
        "indicators": [
            "GlobalScope",
            "launch",
            "async",
            "Lkotlinx/coroutines/GlobalScope",
            "Dispatchers",
            "CoroutineScope",
        ],
        "trigger_indicators": ["GlobalScope"],
        "min_matches": 2,
        "severity": "high",
        "cwe": "CWE-401",
        "description": "GlobalScope coroutine survives Activity/Fragment lifecycle — "
        "memory leak and potential data exposure after component destruction",
        "remediation": "Use viewModelScope/lifecycleScope instead of GlobalScope; "
        "cancel coroutines in onDestroy()",
    },
    "companion_mutable_state": {
        "indicators": [
            "Companion",
            "INSTANCE",
            "var ",
            "Lkotlin/jvm/internal/Intrinsics",
            "Volatile",
            "AtomicReference",
            "companion object",
        ],
        "trigger_indicators": ["Companion", "INSTANCE"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Mutable state in companion object — shared across all instances, "
        "race condition without synchronization",
        "remediation": "Use AtomicReference/synchronized for companion mutable state; "
        "prefer dependency injection over static state",
    },
    "sealed_class_reflection_bypass": {
        "indicators": [
            "sealed",
            "when",
            "Class.forName",
            "getDeclaredConstructor",
            "setAccessible",
            "newInstance",
            "Lkotlin/reflect",
        ],
        "trigger_indicators": ["sealed", "Class.forName"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-470",
        "description": "Sealed class hierarchy bypassed via reflection — "
        "can create instances outside defined subclasses",
        "remediation": "Add runtime type checks; use @JsonTypeInfo with strict allowlist "
        "for deserialization",
    },
    "unsafe_type_cast": {
        "indicators": [
            "ClassCastException",
            "checkcast",
            "as ",
            "Lkotlin/TypeCastException",
            "CHECKCAST",
            "kotlin/Any",
        ],
        "trigger_indicators": ["ClassCastException", "CHECKCAST"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-704",
        "description": "Unsafe Kotlin type cast (as) without safety check — "
        "ClassCastException can crash app or bypass type-safe logic",
        "remediation": "Use safe cast (as?) with null check instead of unsafe cast (as)",
    },
    "null_safety_platform_bypass": {
        "indicators": [
            "NullPointerException",
            "checkNotNull",
            "checkParameterIsNotNull",
            "checkNotNullParameter",
            "Intrinsics",
            "throwNpe",
            "platform type",
            "java.lang",
        ],
        "trigger_indicators": ["checkNotNullParameter", "checkParameterIsNotNull"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-476",
        "description": "Platform types from Java interop bypass Kotlin null safety — "
        "Java methods returning null assigned to non-null Kotlin types",
        "remediation": "Add explicit null checks at Java/Kotlin boundaries; "
        "use @Nullable/@NonNull annotations in Java code",
    },
}


@tool("audit_kotlin_safety_patterns", args_schema=KotlinSafetyInput)
@standardize_tool_output
def audit_kotlin_safety_patterns(apk_path: str = "") -> Dict[str, Any]:
    """
    Kotlin特有安全模式审计 (C125).

    检测维度:
    - data class copy()构造器验证绕过
    - lazy初始化线程安全模式错误(NONE模式)
    - GlobalScope生命周期泄漏
    - companion object可变状态竞态
    - sealed class反射绕过
    - 不安全类型转换(as without ?)
    - Java互操作平台类型空安全绕过
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    # Check if Kotlin is used
    is_kotlin = any(
        p in dex_data
        for p in [
            "kotlin/jvm",
            "Lkotlin/",
            "kotlin.Metadata",
            "kotlinx/coroutines",
            "Intrinsics",
        ]
    )

    if not is_kotlin:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "is_kotlin": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_KOTLIN_PATTERNS)},
        }

    # Scan for Kotlin-specific vulnerabilities
    vulnerabilities = []
    for vuln_id, pattern_info in _KOTLIN_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        trigger = pattern_info.get("trigger_indicators", [])

        matches = sum(1 for ind in indicators if ind in dex_data)
        trigger_present = any(t in dex_data for t in trigger) if trigger else True

        if matches >= min_matches and trigger_present:
            vulnerabilities.append(
                {
                    "vulnerability": vuln_id,
                    "severity": pattern_info["severity"],
                    "cwe": pattern_info["cwe"],
                    "description": pattern_info["description"],
                    "confidence": round(min(matches / len(indicators), 1.0), 2),
                    "matched_indicators": matches,
                }
            )

    # Detect safe patterns
    safe_patterns = []
    if "viewModelScope" in dex_data or "lifecycleScope" in dex_data:
        safe_patterns.append("lifecycle_aware_coroutines")
    if "AtomicReference" in dex_data or "Volatile" in dex_data:
        safe_patterns.append("thread_safe_state")
    if "as?" in dex_data or "safe_cast" in dex_data.lower():
        safe_patterns.append("safe_cast_usage")
    if "@NonNull" in dex_data or "checkNotNull" in dex_data:
        safe_patterns.append("null_safety_annotations")
    if "Mutex" in dex_data or "synchronized" in dex_data:
        safe_patterns.append("synchronization_present")

    # Severity distribution
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulnerabilities:
        sev = v.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    if severity_counts["critical"] > 0:
        risk_level = "critical"
    elif severity_counts["high"] >= 2:
        risk_level = "critical"
    elif severity_counts["high"] >= 1:
        risk_level = "high"
    elif severity_counts["medium"] >= 2:
        risk_level = "medium"
    elif severity_counts["medium"] >= 1 or severity_counts["low"] >= 1:
        risk_level = "low"
    else:
        risk_level = "info"

    # Remediation
    remediation = []
    for v in vulnerabilities:
        rem = _KOTLIN_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "is_kotlin": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_KOTLIN_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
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
    ArtifactRegistry.register("audit_kotlin_safety_patterns", output)
    return output


# =============================================================================
# Phase5-B: DatabaseDecryptPipeline — 加密数据库离线解密+数据提取 (Amplify CIC)
# =============================================================================


class DatabaseDecryptPipeline:
    """
    加密数据库离线解密管线。

    流程: 检测DB类型 → 尝试密钥(Registry/字典) → 打开数据库 → 枚举表 → 提取敏感数据。

    支持: SQLCipher (via subprocess sqlcipher3/sqlite3) + Realm + Plain SQLite
    降级: 无密钥 → 字典攻击 → 报告需Frida动态捕获
    """

    # 常见默认密钥字典
    DICT_KEYS = [
        "",  # 空密码
        "123456",
        "password",
        "android",
        "default",
        "1234567890",
    ]

    # 敏感表/列名模式
    SENSITIVE_PATTERNS = [
        "password",
        "token",
        "secret",
        "key",
        "credential",
        "session",
        "cookie",
        "auth",
        "account",
        "phone",
        "email",
        "contact",
        "message",
        "sms",
        "call",
        "location",
        "gps",
        "lat",
        "lng",
        "device",
        "imei",
        "imsi",
        "mac_address",
        "ip_address",
    ]

    def __init__(self, package_name: str = "") -> None:
        self.package_name = package_name

    def decrypt_and_extract(
        self,
        db_path: str,
        keys: List[str] = None,
        max_rows: int = 100,
    ) -> Dict[str, Any]:
        """
        解密并提取数据库内容。

        Args:
            db_path: 数据库文件路径
            keys: 候选密钥列表(hex字符串)。None=自动从Registry+字典
            max_rows: 每表最大提取行数

        Returns:
            {success, db_type, key_used, key_source, tables, sensitive_data, ...}
        """
        if not db_path or not os.path.isfile(db_path):
            return {"success": False, "error": f"DB not found: {db_path}"}

        result = {
            "success": False,
            "db_path": db_path,
            "db_type": "unknown",
            "key_used": None,
            "key_source": "none",
            "tables": [],
            "sensitive_data": [],
            "total_rows": 0,
            "fallback_required": False,
            "recommendations": [],
        }

        # Step 1: 检测数据库类型
        db_type = self._detect_db_type(db_path)
        result["db_type"] = db_type

        # Step 2: 收集候选密钥
        candidate_keys = self._collect_keys(keys)

        # Step 3: 尝试打开
        if db_type == "plain_sqlite":
            return self._extract_plain_sqlite(db_path, result, max_rows)
        if db_type == "sqlcipher":
            return self._try_sqlcipher(db_path, candidate_keys, result, max_rows)
        if db_type == "realm":
            result["error"] = "Realm decryption requires realm-java binding (not yet automated)"
            result["fallback_required"] = True
            result["recommendations"].append(
                "Use Frida realm_key_hook to capture 64-byte encryption key, "
                "then use realm-studio or realm-java to open"
            )
            return result
        # 尝试作为plain SQLite
        plain_result = self._extract_plain_sqlite(db_path, result, max_rows)
        if not plain_result.get("success"):
            # 可能是加密的
            return self._try_sqlcipher(db_path, candidate_keys, result, max_rows)
        return plain_result

    def batch_decrypt(
        self,
        db_dir: str,
        keys: List[str] = None,
        max_rows: int = 50,
    ) -> Dict[str, Any]:
        """批量解密目录下所有数据库文件。"""
        if not db_dir or not os.path.isdir(db_dir):
            return {"success": False, "error": f"Directory not found: {db_dir}"}

        db_files = []
        for root, _, files in os.walk(db_dir):
            for f in files:
                if f.endswith((".db", ".sqlite", ".realm", ".sqlite3")):
                    db_files.append(os.path.join(root, f))

        results = []
        for dbf in db_files[:20]:  # 限制20个
            r = self.decrypt_and_extract(dbf, keys, max_rows)
            results.append(r)

        decrypted = sum(1 for r in results if r.get("success"))
        total_sensitive = sum(len(r.get("sensitive_data", [])) for r in results)

        return {
            "total_databases": len(db_files),
            "processed": len(results),
            "decrypted": decrypted,
            "total_sensitive_items": total_sensitive,
            "results": results,
        }

    def _detect_db_type(self, path: str) -> str:
        """检测数据库类型: plain_sqlite / sqlcipher / realm / unknown."""
        try:
            with open(path, "rb") as f:
                header = f.read(16)

            # SQLite magic: "SQLite format 3\0"
            if header[:15] == b"SQLite format 3":
                return "plain_sqlite"

            # Realm magic: "REALM" at offset 0 or specific pattern
            if b"REALM" in header[:8]:
                return "realm"

            # SQLCipher: 加密的SQLite,前16字节是salt,非SQLite magic
            if len(header) >= 16 and header[:6] != b"SQLite":
                # 检查文件大小(SQLCipher最小1024+16)
                fsize = os.path.getsize(path)
                if fsize >= 1040:
                    return "sqlcipher"

            return "unknown"
        except Exception:
            return "unknown"

    def _collect_keys(self, provided_keys: List[str] = None) -> List[Dict[str, str]]:
        """收集候选密钥: 提供的 + Registry + 字典。"""
        candidates = []

        # 1. 明确提供的密钥
        if provided_keys:
            for k in provided_keys:
                candidates.append({"key": k, "source": "provided"})

        # 2. ArtifactRegistry中的密钥
        for reg_key in [
            "hook_crypto_runtime",
            "trace_crypto_key_chain",
            "extract_database_decrypt",
            "auto_crypto_decrypt",
        ]:
            reg_data = ArtifactRegistry.find(reg_key)
            if isinstance(reg_data, dict):
                # 从crypto_calls中提取
                for call in reg_data.get("crypto_calls", reg_data.get("hooks", [])):
                    if isinstance(call, dict):
                        kv = call.get("key_hex") or call.get("key") or call.get("password")
                        if kv:
                            candidates.append({"key": str(kv), "source": f"registry:{reg_key}"})
                # 从keys列表中提取
                for k in reg_data.get("keys", reg_data.get("verified_keys", [])):
                    if isinstance(k, dict) and k.get("key_hex"):
                        candidates.append({"key": k["key_hex"], "source": f"registry:{reg_key}"})
                # sqlcipher_key直接字段
                if reg_data.get("db_key"):
                    candidates.append(
                        {"key": str(reg_data["db_key"]), "source": f"registry:{reg_key}"}
                    )

        # 3. 字典攻击
        for dk in self.DICT_KEYS:
            candidates.append({"key": dk, "source": "dict_attack"})

        # 4. package_name作为密钥
        if self.package_name:
            candidates.append({"key": self.package_name, "source": "package_name"})

        # 去重
        seen = set()
        unique = []
        for c in candidates:
            k = c["key"]
            if k not in seen:
                seen.add(k)
                unique.append(c)

        return unique

    def _try_sqlcipher(
        self,
        db_path: str,
        keys: List[Dict[str, str]],
        result: Dict,
        max_rows: int,
    ) -> Dict[str, Any]:
        """尝试用SQLCipher打开加密数据库。"""
        for key_info in keys[:30]:  # 最多尝试30个密钥
            key_val = key_info["key"]
            try:
                # 方法1: subprocess调sqlcipher3 CLI
                tables = self._sqlcipher_cli_query(
                    db_path, key_val, "SELECT name FROM sqlite_master WHERE type='table';"
                )
                if tables is not None and len(tables) > 0:
                    result["success"] = True
                    result["key_used"] = key_val[:8] + "..." if len(key_val) > 8 else key_val
                    result["key_source"] = key_info["source"]
                    result["tables"] = self._extract_tables_sqlcipher(
                        db_path, key_val, tables, max_rows
                    )
                    result["sensitive_data"] = self._find_sensitive_data(result["tables"])
                    result["total_rows"] = sum(t.get("row_count", 0) for t in result["tables"])
                    return result
            except Exception:
                continue

        # 所有密钥失败
        result["fallback_required"] = True
        result["error"] = f"All {len(keys)} keys failed"
        result["recommendations"] = [
            "Run extract_database_decrypt + hook_crypto_runtime with Frida to capture runtime key",
            "Check if app uses AndroidKeyStore-derived key (requires device runtime)",
        ]
        return result

    def _sqlcipher_cli_query(self, db_path: str, key: str, query: str) -> Optional[List[str]]:
        """通过sqlcipher3 CLI执行查询。"""
        # 尝试sqlcipher3, 降级到sqlite3
        for cli in ["sqlcipher3", "sqlcipher", "sqlite3"]:
            try:
                # 构建SQL命令
                sql_cmd = (
                    f"PRAGMA key = '{key}';\n{query}\n.quit\n"
                    if key and cli != "sqlite3"
                    else f"{query}\n.quit\n"
                )
                proc = subprocess.run(
                    [cli, db_path],
                    input=sql_cmd,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    lines = [l.strip() for l in proc.stdout.strip().split("\n") if l.strip()]
                    return lines
            except FileNotFoundError:
                continue
            except Exception:
                continue
        return None

    def _extract_tables_sqlcipher(
        self,
        db_path: str,
        key: str,
        table_names: List[str],
        max_rows: int,
    ) -> List[Dict]:
        """从SQLCipher数据库提取表数据。"""
        tables = []
        for tname in table_names[:20]:
            tname = tname.strip().strip("|").strip()
            if not tname or tname.startswith("sqlite_") or tname == "android_metadata":
                continue
            if not tname.replace("_", "").replace("-", "").isalnum():
                continue

            # 获取行数
            count_result = self._sqlcipher_cli_query(
                db_path, key, f"SELECT COUNT(*) FROM [{tname}];"
            )
            row_count = (
                int(count_result[0].strip())
                if count_result and count_result[0].strip().isdigit()
                else 0
            )

            # 获取schema
            schema_result = self._sqlcipher_cli_query(
                db_path, key, f"PRAGMA table_info([{tname}]);"
            )
            columns = []
            if schema_result:
                for line in schema_result:
                    parts = line.split("|")
                    if len(parts) >= 2:
                        columns.append(parts[1].strip())

            # 获取样本数据
            sample_result = self._sqlcipher_cli_query(
                db_path, key, f"SELECT * FROM [{tname}] LIMIT {max_rows};"
            )

            tables.append(
                {
                    "table_name": tname,
                    "columns": columns,
                    "row_count": row_count,
                    "sample_rows": (sample_result or [])[:max_rows],
                }
            )

        return tables

    def _extract_plain_sqlite(self, db_path: str, result: Dict, max_rows: int) -> Dict[str, Any]:
        """提取明文SQLite数据库。"""
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()

            # 枚举表
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            table_names = [row[0] for row in cursor.fetchall()]

            tables = []
            for tname in table_names[:20]:
                if tname.startswith("sqlite_") or tname == "android_metadata":
                    continue
                if not tname.replace("_", "").replace("-", "").isalnum():
                    continue

                cursor.execute(f"SELECT COUNT(*) FROM [{tname}]")
                row_count = cursor.fetchone()[0]

                cursor.execute(f"PRAGMA table_info([{tname}])")
                columns = [col[1] for col in cursor.fetchall()]

                cursor.execute(f"SELECT * FROM [{tname}] LIMIT {max_rows}")
                rows = cursor.fetchall()

                tables.append(
                    {
                        "table_name": tname,
                        "columns": columns,
                        "row_count": row_count,
                        "sample_rows": [list(r) for r in rows[:max_rows]],
                    }
                )

            conn.close()

            result["success"] = True
            result["db_type"] = "plain_sqlite"
            result["tables"] = tables
            result["sensitive_data"] = self._find_sensitive_data(tables)
            result["total_rows"] = sum(t.get("row_count", 0) for t in tables)
            return result

        except Exception as e:
            error_str = str(e)
            if "encrypted" in error_str.lower() or "not a database" in error_str.lower():
                result["db_type"] = "sqlcipher"
                result["error"] = "Database is encrypted (detected via sqlite3 error)"
                return result
            result["error"] = f"SQLite error: {error_str[:200]}"
            return result

    def _find_sensitive_data(self, tables: List[Dict]) -> List[Dict]:
        """在提取的数据中查找敏感信息。"""
        sensitive = []
        for table in tables:
            tname = table.get("table_name", "")
            columns = table.get("columns", [])
            rows = table.get("sample_rows", [])

            for col_idx, col_name in enumerate(columns):
                col_lower = col_name.lower()
                matched_pattern = None
                for pattern in self.SENSITIVE_PATTERNS:
                    if pattern in col_lower:
                        matched_pattern = pattern
                        break

                if matched_pattern:
                    values = []
                    for row in rows[:10]:
                        if isinstance(row, (list, tuple)) and col_idx < len(row):
                            val = row[col_idx]
                            if val is not None and str(val).strip():
                                values.append(str(val)[:100])
                        elif isinstance(row, str):
                            # CLI output format
                            parts = row.split("|")
                            if col_idx < len(parts) and parts[col_idx].strip():
                                values.append(parts[col_idx].strip()[:100])

                    if values:
                        sensitive.append(
                            {
                                "table": tname,
                                "column": col_name,
                                "pattern": matched_pattern,
                                "sample_count": len(values),
                                "samples": values[:5],
                            }
                        )

        return sensitive


class DatabaseDecryptInput(BaseModel):
    db_path: str = Field(default="", description="Database file path (or directory for batch)")
    keys: List[str] = Field(
        default=[], description="Candidate keys (hex). Empty=auto from Registry"
    )
    package_name: str = Field(default="", description="App package name")
    max_rows: int = Field(default=50, description="Max rows to extract per table")
    batch_mode: bool = Field(default=False, description="True=process directory of DB files")


@tool("decrypt_database_extract", args_schema=DatabaseDecryptInput)
@standardize_tool_output
def decrypt_database_extract(
    db_path: str = "",
    keys: List[str] = None,
    package_name: str = "",
    max_rows: int = 50,
    batch_mode: bool = False,
) -> Dict[str, Any]:
    """
    加密数据库离线解密+数据提取 (Phase5-B).

    支持SQLCipher/Realm/Plain SQLite。自动从ArtifactRegistry收集密钥。
    前置工具: extract_database_decrypt, hook_crypto_runtime
    """
    start = time.time()
    pipeline = DatabaseDecryptPipeline(package_name=package_name)

    if batch_mode and os.path.isdir(db_path):
        result = pipeline.batch_decrypt(db_path, keys, max_rows)
    elif db_path:
        result = pipeline.decrypt_and_extract(db_path, keys, max_rows)
    else:
        # 自动查找: 从extract_database_decrypt结果获取路径
        ext_result = ArtifactRegistry.find("extract_database_decrypt") or {}
        if isinstance(ext_result, dict):
            db_files = ext_result.get("db_files_in_apk", ext_result.get("databases", []))
            result = {
                "success": False,
                "error": "No db_path provided. Use extract_database_decrypt first.",
                "discovered_databases": db_files,
            }
        else:
            result = {"success": False, "error": "No db_path provided"}

    result["elapsed_sec"] = round(time.time() - start, 2)
    ArtifactRegistry.register("decrypt_database_extract", result)
    return result
