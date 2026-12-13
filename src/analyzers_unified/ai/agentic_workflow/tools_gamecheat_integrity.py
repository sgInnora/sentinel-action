#!/usr/bin/env python3
"""
Game Cheat Detection & Code Tamper/Self-Integrity (iter30 C104)
===============================================================

2 tools:
  - detect_game_cheat_risks: Detect vulnerability to memory editing
    (GameGuardian/Cheat Engine), speed hacks (clock manipulation),
    Xposed/Magisk module injection, value modification via /proc/mem,
    and missing server-side validation of game state.
  - audit_code_tamper_integrity: Detect missing APK signature self-check,
    absent code integrity verification, no repackaging detection,
    unprotected native library loading, and missing checksum validation.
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
# Game Cheat / Anti-Cheat Patterns
# ──────────────────────────────────────────────────────────────

GAMECHEAT_DEX_PATTERNS = {
    "memory_edit_vulnerable": {
        "pattern": rb"(?:score|coin|gold|gem|diamond|health|hp|mana|stamina|currency|balance|level|xp|experience)[^\x00]{0,300}(?:int|float|double|long|Integer|Float)[^\x00]{0,200}(?!encrypt|obfuscate|server|validate|verify|checksum|hash|sign)",
        "severity": "high",
        "cwe": "CWE-602",
        "description": "Memory-editable game values (score/currency/health stored as plain primitives; vulnerable to GameGuardian/Cheat Engine memory scanning)",
    },
    "speed_hack_vulnerable": {
        "pattern": rb"(?:System\.currentTimeMillis|SystemClock|nanoTime|uptimeMillis|elapsedRealtime)[^\x00]{0,300}(?:delta|elapsed|interval|duration|timer|cooldown|speed)[^\x00]{0,200}(?!server|ntp|sync|validate|verify|monotonic)",
        "severity": "high",
        "cwe": "CWE-602",
        "description": "Speed hack vulnerable (game timing based on client-side clock; speed hack tools can manipulate time to accelerate gameplay)",
    },
    "no_xposed_detection": {
        "pattern": rb"(?:de\.robv\.android\.xposed|XposedBridge|XC_MethodHook|EdXposed|LSPosed|Magisk|MagiskHide|zygisk|riru)[^\x00]{0,300}(?!detect|check|block|reject|isXposed|hasMagisk|isMagisk|findXposed)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "No Xposed/Magisk detection (framework hooking references present without detection logic; game logic can be modified at runtime)",
    },
    "proc_mem_vulnerable": {
        "pattern": rb"(?:/proc/self/mem|/proc/self/maps|ptrace|PTRACE_PEEKDATA|PTRACE_POKEDATA)[^\x00]{0,300}(?:read|write|modify|peek|poke|attach)[^\x00]{0,200}(?!detect|anti|block|prevent|TracerPid|ppid)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Process memory exposed to manipulation (ptrace/proc access for value modification without anti-debug protection)",
    },
    "client_side_validation": {
        "pattern": rb"(?:purchase|reward|win|achievement|unlock|premium|vip|pay)[^\x00]{0,300}(?:local|client|SharedPreferences|SQLite|file|cache)[^\x00]{0,200}(?!server|api|backend|verify|validate|receipt|signature)",
        "severity": "critical",
        "cwe": "CWE-602",
        "description": "Client-side only validation for purchases/rewards (premium/purchase state stored locally without server verification; trivially bypassable)",
    },
}

GAMECHEAT_SAFE_PATTERNS = {
    "anti_cheat_engine": rb"(?:AntiCheat|GameGuard|EasyAntiCheat|BattlEye|VAC|detectCheat|cheatDetection|integrityCheck)[^\x00]{0,200}(?:init|start|check|verify|detect|enable|protect)",
    "server_validation": rb"(?:server|backend|api)[^\x00]{0,200}(?:validate|verify|check|confirm|authorize)[^\x00]{0,200}(?:score|purchase|reward|state|result|transaction)",
    "value_encryption": rb"(?:encrypt|obfuscate|encode|cipher|protect)[^\x00]{0,200}(?:score|coin|gold|health|currency|balance|level|value|game\s*state)",
}


class DetectGameCheatInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditCodeTamperInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_game_cheat_risks", args_schema=DetectGameCheatInput)
@standardize_tool_output
def detect_game_cheat_risks(apk_path: str) -> Dict[str, Any]:
    """Detect game cheat and anti-cheat vulnerabilities. Finds
    memory-editable game values, speed hack susceptibility, missing
    Xposed/Magisk detection, process memory manipulation exposure,
    and client-side only purchase/reward validation.

    Maps to CWE-602 (Client-Side Enforcement of Server-Side Security),
    CWE-693 (Protection Mechanism Failure).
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
    for name, info in GAMECHEAT_DEX_PATTERNS.items():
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
    for name, pattern in GAMECHEAT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_anti_cheat = any(s["pattern"] == "anti_cheat_engine" for s in safe_patterns)
    has_server_validation = any(s["pattern"] == "server_validation" for s in safe_patterns)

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
        "tool": "detect_game_cheat_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_anti_cheat": has_anti_cheat,
        "has_server_validation": has_server_validation,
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

    if any(v["vulnerability"] == "memory_edit_vulnerable" for v in vulnerabilities):
        result["remediation"].append(
            "Encrypt/obfuscate game values in memory; use server-authoritative game state; implement memory integrity checks"
        )
    if any(v["vulnerability"] == "speed_hack_vulnerable" for v in vulnerabilities):
        result["remediation"].append(
            "Use server-side timestamps for game timing; validate client time deltas against server clock; detect abnormal speed"
        )
    if any(v["vulnerability"] == "no_xposed_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Detect Xposed/Magisk/LSPosed frameworks at runtime; check for hooking artifacts; block execution on modified environments"
        )
    if any(v["vulnerability"] == "proc_mem_vulnerable" for v in vulnerabilities):
        result["remediation"].append(
            "Check TracerPid in /proc/self/status for ptrace attach; implement anti-debug techniques; validate memory integrity"
        )
    if any(v["vulnerability"] == "client_side_validation" for v in vulnerabilities):
        result["remediation"].append(
            "Validate all purchases/rewards server-side; never trust client-reported state; use receipt verification for IAP"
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
    ArtifactRegistry.register("detect_game_cheat_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Code Tamper / Self-Integrity Patterns
# ──────────────────────────────────────────────────────────────

TAMPER_DEX_PATTERNS = {
    "no_signature_selfcheck": {
        "pattern": rb"(?:PackageManager|getPackageInfo|PackageInfo)[^\x00]{0,300}(?:signatures|signingInfo|GET_SIGNATURES|GET_SIGNING_CERTIFICATES)[^\x00]{0,200}(?!verify|check|compare|match|equals|validate|expected|known|hash|sha)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "No APK signature self-check (app reads signing info but does not verify against known certificate; repackaging goes undetected)",
    },
    "no_dex_integrity": {
        "pattern": rb"(?:classes\.dex|dex|dalvik)[^\x00]{0,300}(?:load|open|read|parse|execute)[^\x00]{0,200}(?!crc|checksum|hash|sha256|md5|verify|integrity|digest|sign)",
        "severity": "high",
        "cwe": "CWE-354",
        "description": "No DEX integrity verification (DEX files loaded without checksum validation; modified code will execute without detection)",
    },
    "no_repackage_detection": {
        "pattern": rb"(?:installer|installSource|getInstallerPackageName|getInstallSourceInfo)[^\x00]{0,300}(?!com\.android\.vending|com\.google\.android\.feedback|play\.store|verify|check|validate)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "No repackaging detection (installer source checked but not validated against Google Play; sideloaded repackaged APKs accepted)",
    },
    "unprotected_native_load": {
        "pattern": rb"(?:System\.loadLibrary|System\.load|Runtime\.loadLibrary)[^\x00]{0,300}(?:lib|native|jni|ndk)[^\x00]{0,200}(?!verify|checksum|hash|integrity|sign|certificate|sha)",
        "severity": "medium",
        "cwe": "CWE-426",
        "description": "Unprotected native library loading (JNI libraries loaded without integrity verification; vulnerable to library replacement attacks)",
    },
    "no_resource_checksum": {
        "pattern": rb"(?:assets|res|raw|resource)[^\x00]{0,300}(?:open|read|load|getAssets|openRawResource)[^\x00]{0,200}(?:config|key|cert|license|secret|model|data)[^\x00]{0,200}(?!checksum|hash|verify|integrity|digest|crc)",
        "severity": "medium",
        "cwe": "CWE-354",
        "description": "No resource checksum validation (sensitive assets loaded without integrity check; modified resources accepted silently)",
    },
}

TAMPER_SAFE_PATTERNS = {
    "signature_verification": rb"(?:verifySignature|checkSignature|expectedSignature|KNOWN_SIGNATURE|CERT_HASH|signingCertHash)[^\x00]{0,200}(?:verify|check|compare|match|equals|validate)",
    "integrity_check": rb"(?:checkIntegrity|verifyIntegrity|CRC32|checksumVerify|dexChecksum|apkHash|selfCheck)[^\x00]{0,200}(?:verify|check|validate|compare|assert|enforce)",
    "play_integrity": rb"(?:PlayIntegrity|SafetyNet|appIntegrity|PLAY_RECOGNIZED|IntegrityVerdict)[^\x00]{0,200}(?:request|verify|check|attest|validate|token)",
}


@tool("audit_code_tamper_integrity", args_schema=AuditCodeTamperInput)
@standardize_tool_output
def audit_code_tamper_integrity(apk_path: str) -> Dict[str, Any]:
    """Audit code tamper detection and self-integrity verification.
    Detects missing APK signature self-check, absent DEX integrity
    verification, no repackaging detection, unprotected native library
    loading, and missing resource checksum validation.

    Maps to CWE-345 (Insufficient Verification of Data Authenticity),
    CWE-354 (Improper Validation of Integrity Check Value),
    CWE-426 (Untrusted Search Path Element).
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
    for name, info in TAMPER_DEX_PATTERNS.items():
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
    for name, pattern in TAMPER_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_sig_verification = any(s["pattern"] == "signature_verification" for s in safe_patterns)
    has_integrity_check = any(s["pattern"] == "integrity_check" for s in safe_patterns)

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
        "tool": "audit_code_tamper_integrity",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_sig_verification": has_sig_verification,
        "has_integrity_check": has_integrity_check,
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

    if any(v["vulnerability"] == "no_signature_selfcheck" for v in vulnerabilities):
        result["remediation"].append(
            "Compare current APK signing certificate hash against hardcoded known-good value at startup; abort if mismatch"
        )
    if any(v["vulnerability"] == "no_dex_integrity" for v in vulnerabilities):
        result["remediation"].append(
            "Calculate and verify CRC32/SHA-256 of DEX files at runtime; detect modified bytecode before execution"
        )
    if any(v["vulnerability"] == "no_repackage_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Verify installer package is com.android.vending (Google Play); use Play Integrity API for enhanced repackaging detection"
        )
    if any(v["vulnerability"] == "unprotected_native_load" for v in vulnerabilities):
        result["remediation"].append(
            "Verify native library SHA-256 hash before System.loadLibrary; use ReLinker with integrity checks for safe loading"
        )
    if any(v["vulnerability"] == "no_resource_checksum" for v in vulnerabilities):
        result["remediation"].append(
            "Compute and verify checksums for sensitive assets (config/keys/models) at load time; reject tampered resources"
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
    ArtifactRegistry.register("audit_code_tamper_integrity", result)
    return result
