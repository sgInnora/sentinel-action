#!/usr/bin/env python3
"""
Binder IPC Race / Parcel Overflow & Multi-DEX Class Shadowing (iter30 C112)
===========================================================================

2 tools:
  - detect_binder_ipc_race_risks: Detect Binder IPC race conditions,
    Parcel overflow/underflow, TOCTOU in IPC, unprotected Binder
    transactions, and transaction size overflow.
  - detect_multidex_class_shadow_risks: Detect multi-DEX class shadowing,
    class loader chain manipulation, DEX load order exploitation,
    duplicate class injection, and hidden DEX payload.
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
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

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
# Binder IPC Race / Parcel Overflow Patterns
# ──────────────────────────────────────────────────────────────

BINDER_DEX_PATTERNS = {
    "binder_race_condition": {
        "pattern": rb"(?:Binder|IBinder|Parcel|Messenger|AIDL)[^\x00]{0,300}(?:transact|onTransact|sendMessage|handleMessage|obtain|recycle)[^\x00]{0,200}(?:thread|async|handler|concurrent|parallel|callback)[^\x00]{0,200}(?!synchronized|lock|mutex|atomic|volatile|semaphore)",
        "severity": "high",
        "cwe": "CWE-362",
        "description": "Binder IPC race condition (concurrent Binder transactions without synchronization; can cause TOCTOU or data corruption across processes)",
    },
    "parcel_overflow_underflow": {
        "pattern": rb"(?:Parcel|writeInt|writeLong|writeString|readInt|readLong|readString)[^\x00]{0,300}(?:create|obtain|marshall|unmarshall|write|read)[^\x00]{0,200}(?!check|validate|bound|limit|size|length|capacity|overflow|underflow)",
        "severity": "high",
        "cwe": "CWE-120",
        "description": "Parcel overflow/underflow (Parcel read/write without bounds checking; attacker can craft malicious Parcels causing memory corruption or info leak)",
    },
    "toctou_ipc": {
        "pattern": rb"(?:checkPermission|checkCallingPermission|enforcePermission|getCallingUid|getCallingPid)[^\x00]{0,300}(?:if|check|verify|validate)[^\x00]{0,200}(?:execute|perform|process|handle|invoke|call)[^\x00]{0,200}(?!atomic|transaction|synchronized|lock|single)",
        "severity": "high",
        "cwe": "CWE-367",
        "description": "TOCTOU in IPC permission check (permission verified then action executed non-atomically; attacker can race between check and use)",
    },
    "unprotected_binder_transaction": {
        "pattern": rb"(?:onTransact|Stub|Proxy|asInterface)[^\x00]{0,300}(?:TRANSACTION|FIRST_CALL|LAST_CALL|code)[^\x00]{0,200}(?!checkCallingPermission|enforceCallingPermission|getCallingUid|Binder\.getCallingUid|verifyCallingPackage)",
        "severity": "medium",
        "cwe": "CWE-862",
        "description": "Unprotected Binder transaction (IPC handler does not verify caller identity/permission; any app can invoke privileged operations)",
    },
    "transaction_size_overflow": {
        "pattern": rb"(?:Binder|Parcel|Bundle|Intent)[^\x00]{0,300}(?:putExtra|writeBundle|writeParcelable|putParcelable)[^\x00]{0,200}(?:large|big|array|list|map|bitmap|byte\[\])[^\x00]{0,200}(?!limit|max|check|truncate|compress|stream)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Transaction size overflow risk (large data passed via Binder without size limit; exceeding 1MB transaction buffer causes TransactionTooLargeException/crash)",
    },
}

BINDER_SAFE_PATTERNS = {
    "synchronized_binder": rb"(?:synchronized|ReentrantLock|AtomicReference|volatile|Semaphore)[^\x00]{0,200}(?:Binder|onTransact|transact|Parcel|IPC)",
    "permission_enforce": rb"(?:enforceCallingPermission|enforceCallingOrSelfPermission|checkCallingOrSelfPermission)[^\x00]{0,200}(?:onTransact|handleMessage|Stub|AIDL)",
    "parcel_bounds_check": rb"(?:dataAvail|dataSize|dataPosition|setDataPosition|dataCapacity)[^\x00]{0,200}(?:check|validate|bound|limit|if|assert)",
}


class DetectBinderRaceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectDexShadowInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_binder_ipc_race_risks", args_schema=DetectBinderRaceInput)
@standardize_tool_output
def detect_binder_ipc_race_risks(apk_path: str) -> Dict[str, Any]:
    """Detect Binder IPC race conditions and Parcel overflow risks.
    Finds race conditions, Parcel overflow/underflow, TOCTOU in IPC,
    unprotected Binder transactions, and transaction size overflow.

    Maps to CWE-362 (Race Condition), CWE-120 (Buffer Overflow),
    CWE-367 (TOCTOU), CWE-862 (Missing Authorization), CWE-400
    (Resource Exhaustion).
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
    for name, info in BINDER_DEX_PATTERNS.items():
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
    for name, pattern in BINDER_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_sync = any(s["pattern"] == "synchronized_binder" for s in safe_patterns)
    has_perm = any(s["pattern"] == "permission_enforce" for s in safe_patterns)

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
        "tool": "detect_binder_ipc_race_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_sync": has_sync,
        "has_perm": has_perm,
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

    if any(v["vulnerability"] == "binder_race_condition" for v in vulnerabilities):
        result["remediation"].append(
            "Synchronize Binder transaction handlers; use atomic operations for shared state; avoid mutable state in onTransact()"
        )
    if any(v["vulnerability"] == "parcel_overflow_underflow" for v in vulnerabilities):
        result["remediation"].append(
            "Validate Parcel data size with dataAvail() before reading; use try-catch for BadParcelableException; enforce size limits on inputs"
        )
    if any(v["vulnerability"] == "toctou_ipc" for v in vulnerabilities):
        result["remediation"].append(
            "Make permission check and action execution atomic; use enforceCallingPermission inside synchronized block; clear calling identity with Binder.clearCallingIdentity()"
        )
    if any(v["vulnerability"] == "unprotected_binder_transaction" for v in vulnerabilities):
        result["remediation"].append(
            "Add enforceCallingOrSelfPermission() to all onTransact handlers; verify caller UID/PID; restrict AIDL interfaces with signature-level permissions"
        )
    if any(v["vulnerability"] == "transaction_size_overflow" for v in vulnerabilities):
        result["remediation"].append(
            "Limit Binder transaction data to <500KB; use ContentProvider or shared memory for large data; compress bitmaps before IPC transfer"
        )

    # Backend integration (quality deepening)
    if _HAS_ENHANCED_BINARY_ANALYZER:
        try:
            _be = EnhancedBinaryAnalyzer()
            _br = _be.analyze_file(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_binder_ipc_race_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Multi-DEX Class Shadowing / Class Loader Chain Patterns
# ──────────────────────────────────────────────────────────────

DEXSHADOW_DEX_PATTERNS = {
    "class_shadowing_attack": {
        "pattern": rb"(?:classes2\.dex|classes3\.dex|classes4\.dex|multidex|MultiDex)[^\x00]{0,300}(?:load|define|findClass|loadClass|forName)[^\x00]{0,200}(?:override|replace|shadow|intercept|hook|patch)[^\x00]{0,200}(?!proguard|obfuscate|shrink|optimize)",
        "severity": "critical",
        "cwe": "CWE-427",
        "description": "Multi-DEX class shadowing (secondary DEX overrides primary class definitions; enables stealthy code replacement bypassing signature verification)",
    },
    "classloader_chain_manipulation": {
        "pattern": rb"(?:PathClassLoader|DexClassLoader|BaseDexClassLoader|InMemoryDexClassLoader|DelegateLastClassLoader)[^\x00]{0,300}(?:parent|delegate|chain|hierarchy|override|intercept)[^\x00]{0,200}(?:setParent|defineClass|loadClass|findClass)[^\x00]{0,200}(?!secure|verified|trusted|signature)",
        "severity": "high",
        "cwe": "CWE-470",
        "description": "ClassLoader chain manipulation (parent delegation modified to inject malicious class loader; enables class replacement at runtime)",
    },
    "dex_load_order_exploit": {
        "pattern": rb"(?:DexPathList|dexElements|makeDexElements|DexFile\.loadDex|openDexFile)[^\x00]{0,300}(?:insert|prepend|add|inject|first|before|priority|order)[^\x00]{0,200}(?!verify|validate|signature|integrity|checksum|hash)",
        "severity": "high",
        "cwe": "CWE-427",
        "description": "DEX load order exploitation (manipulated DEX element ordering to prioritize malicious classes; framework class interception possible)",
    },
    "duplicate_class_injection": {
        "pattern": rb"(?:defineClass|Unsafe\.defineClass|ClassLoader\.defineClass|DexFile)[^\x00]{0,300}(?:duplicate|redefine|replace|overwrite|same.*name|already.*loaded)[^\x00]{0,200}(?!error|exception|reject|prevent|check)",
        "severity": "high",
        "cwe": "CWE-694",
        "description": "Duplicate class injection (same class defined multiple times across DEX files; class resolution ambiguity enables behavior hijacking)",
    },
    "hidden_dex_payload": {
        "pattern": rb"(?:assets|raw|res|cache|filesDir)[^\x00]{0,300}(?:\.dex|\.jar|\.zip|\.bin|\.dat|\.so)[^\x00]{0,200}(?:load|open|read|execute|decrypt|extract|decompress)[^\x00]{0,200}(?!verify|validate|integrity|signature|checksum|hash|whitelist)",
        "severity": "critical",
        "cwe": "CWE-506",
        "description": "Hidden DEX payload (encrypted/obfuscated DEX loaded from app assets; classic dropper technique to evade static analysis)",
    },
}

DEXSHADOW_SAFE_PATTERNS = {
    "dex_integrity_verify": rb"(?:verify|validate|integrity|checksum|hash|signature|SHA256|MD5|CRC32)[^\x00]{0,200}(?:dex|DEX|class|ClassLoader|DexFile|DexPathList)",
    "classloader_restrict": rb"(?:sealed|final|immutable|read.*only)[^\x00]{0,200}(?:ClassLoader|DexClassLoader|PathClassLoader|parent|delegate)",
    "multidex_official": rb"(?:MultiDex\.install|AndroidX.*MultiDex|support\.multidex|multidex\.MultiDexApplication)[^\x00]{0,200}(?:install|onCreate|attachBaseContext)",
}


@tool("detect_multidex_class_shadow_risks", args_schema=DetectDexShadowInput)
@standardize_tool_output
def detect_multidex_class_shadow_risks(apk_path: str) -> Dict[str, Any]:
    """Detect multi-DEX class shadowing and class loader chain risks.
    Finds class shadowing attacks, ClassLoader chain manipulation, DEX
    load order exploitation, duplicate class injection, and hidden DEX
    payloads.

    Maps to CWE-427 (Uncontrolled Search Path), CWE-470 (Unsafe
    Reflection), CWE-694 (Use of Multiple Resources with Duplicate
    Identifier), CWE-506 (Embedded Malicious Code).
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
    for name, info in DEXSHADOW_DEX_PATTERNS.items():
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
    for name, pattern in DEXSHADOW_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_integrity = any(s["pattern"] == "dex_integrity_verify" for s in safe_patterns)
    has_official_multidex = any(s["pattern"] == "multidex_official" for s in safe_patterns)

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
        "tool": "detect_multidex_class_shadow_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_integrity": has_integrity,
        "has_official_multidex": has_official_multidex,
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

    if any(v["vulnerability"] == "class_shadowing_attack" for v in vulnerabilities):
        result["remediation"].append(
            "Verify DEX file integrity before loading; validate class definitions against expected hashes; use sealed ClassLoaders"
        )
    if any(v["vulnerability"] == "classloader_chain_manipulation" for v in vulnerabilities):
        result["remediation"].append(
            "Lock ClassLoader parent chain; use final/sealed ClassLoaders; detect parent delegation changes at runtime"
        )
    if any(v["vulnerability"] == "dex_load_order_exploit" for v in vulnerabilities):
        result["remediation"].append(
            "Verify dexElements ordering matches expected sequence; hash-check each DEX before loading; use integrity-verified MultiDex"
        )
    if any(v["vulnerability"] == "duplicate_class_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Detect duplicate class names across DEX files; reject ambiguous class definitions; enforce single-definition rule"
        )
    if any(v["vulnerability"] == "hidden_dex_payload" for v in vulnerabilities):
        result["remediation"].append(
            "Verify integrity of all loaded DEX/JAR files; whitelist expected DEX paths; detect runtime DEX extraction from assets"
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
    ArtifactRegistry.register("detect_multidex_class_shadow_risks", result)
    return result
