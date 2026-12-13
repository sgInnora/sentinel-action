#!/usr/bin/env python3
"""
Side-Channel Attack Detection & Dynamic Class Loading Security (iter30 C101)
=============================================================================

2 tools:
  - detect_side_channel_risks: Detect timing attack vulnerabilities in
    crypto/auth, cache-based side channels, observable execution time
    differences, power/EM analysis susceptibility via unprotected crypto,
    and process memory leakage via /proc.
  - audit_dynamic_class_loading: Detect insecure DexClassLoader from
    external paths, reflection on untrusted input, runtime class
    injection, downloaded code execution without verification, and
    native library loading from writable paths.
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
# Side-Channel Attack Patterns
# ──────────────────────────────────────────────────────────────

SIDECHANNEL_DEX_PATTERNS = {
    "timing_attack_auth": {
        "pattern": rb"(?:equals|compareTo|==)[^\x00]{0,200}(?:password|token|secret|key|pin|otp|hash|digest|signature)[^\x00]{0,200}(?!constantTimeEquals|MessageDigest\.isEqual|timingSafeEqual|SecureComparator|hmacCompare)",
        "severity": "high",
        "cwe": "CWE-208",
        "description": "Timing attack in authentication (string comparison with equals() leaks password/token length via response time)",
    },
    "crypto_timing_leak": {
        "pattern": rb"(?:verify|validate|check|compare)[^\x00]{0,200}(?:MAC|HMAC|signature|digest|hash)[^\x00]{0,200}(?:equals|compareTo|Arrays\.equals)[^\x00]{0,200}(?!constantTime|timingSafe|MessageDigest\.isEqual)",
        "severity": "high",
        "cwe": "CWE-208",
        "description": "Crypto timing leak (MAC/signature verification uses non-constant-time comparison enabling forgery)",
    },
    "observable_execution_branch": {
        "pattern": rb"(?:if|switch|case)[^\x00]{0,200}(?:isAdmin|role|privilege|accessLevel|permission)[^\x00]{0,300}(?:Thread\.sleep|delay|network|database|heavy|compute|encrypt|decrypt)",
        "severity": "medium",
        "cwe": "CWE-208",
        "description": "Observable execution time difference (privilege-dependent code paths with measurably different execution times)",
    },
    "proc_memory_leak": {
        "pattern": rb"(?:/proc/self/maps|/proc/self/mem|/proc/self/status|/proc/self/cmdline)[^\x00]{0,200}(?:read|open|File|BufferedReader|Scanner)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Process memory readable via /proc (sensitive data in process memory accessible through /proc filesystem)",
    },
    "unprotected_crypto_key": {
        "pattern": rb"(?:SecretKey|PrivateKey|KeyPair|AESKey|RSAKey)[^\x00]{0,300}(?:getEncoded|toByteArray|toString|serialize)[^\x00]{0,200}(?!AndroidKeyStore|KeyStore|HSM|SecureEnclave|destroy|clear|zero)",
        "severity": "high",
        "cwe": "CWE-311",
        "description": "Unprotected crypto key material (key bytes extracted from KeyStore without hardware protection; susceptible to memory dump)",
    },
}

SIDECHANNEL_SAFE_PATTERNS = {
    "constant_time_compare": rb"(?:constantTimeEquals|MessageDigest\.isEqual|timingSafeEqual|SecureComparator|hmacCompare|isEqualConstantTime)[^\x00]{0,200}(?:compare|verify|check|validate)",
    "hardware_key_protection": rb"(?:AndroidKeyStore|setIsStrongBoxBacked|setUserAuthenticationRequired|KeyGenParameterSpec)[^\x00]{0,200}(?:generate|create|build|init)",
    "memory_protection": rb"(?:destroyKeys|clearSecret|zeroMemory|Arrays\.fill\(.*0\)|SecretKeySpec\.destroy)[^\x00]{0,200}(?:key|secret|password|credential|sensitive)",
}


class DetectSideChannelInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditDynLoadInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_side_channel_risks", args_schema=DetectSideChannelInput)
@standardize_tool_output
def detect_side_channel_risks(apk_path: str) -> Dict[str, Any]:
    """Detect side-channel attack vulnerabilities. Finds timing attacks
    in authentication/crypto, observable execution time branches, process
    memory leakage via /proc, and unprotected crypto key material.

    Maps to CWE-208 (Observable Timing Discrepancy), CWE-200
    (Information Exposure), CWE-311 (Missing Encryption).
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
    for name, info in SIDECHANNEL_DEX_PATTERNS.items():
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
    for name, pattern in SIDECHANNEL_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_constant_time = any(s["pattern"] == "constant_time_compare" for s in safe_patterns)
    has_hw_protection = any(s["pattern"] == "hardware_key_protection" for s in safe_patterns)
    has_memory_protection = any(s["pattern"] == "memory_protection" for s in safe_patterns)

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
        "tool": "detect_side_channel_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_constant_time": has_constant_time,
        "has_hw_protection": has_hw_protection,
        "has_memory_protection": has_memory_protection,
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

    if any(v["vulnerability"] == "timing_attack_auth" for v in vulnerabilities):
        result["remediation"].append(
            "Use MessageDigest.isEqual() or constant-time comparison for password/token verification; never use String.equals()"
        )
    if any(v["vulnerability"] == "crypto_timing_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Replace Arrays.equals with MessageDigest.isEqual for MAC/signature verification to prevent timing oracle attacks"
        )
    if any(v["vulnerability"] == "unprotected_crypto_key" for v in vulnerabilities):
        result["remediation"].append(
            "Store keys in AndroidKeyStore with hardware backing; never call getEncoded() on sensitive keys; destroy after use"
        )
    if any(v["vulnerability"] == "proc_memory_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid storing secrets in process memory; zero-fill sensitive byte arrays after use; use char[] instead of String for passwords"
        )
    if any(v["vulnerability"] == "observable_execution_branch" for v in vulnerabilities):
        result["remediation"].append(
            "Ensure privilege-dependent code paths have similar execution times; avoid heavy operations in only one branch"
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
    ArtifactRegistry.register("detect_side_channel_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Dynamic Class Loading Security Patterns
# ──────────────────────────────────────────────────────────────

DYNLOAD_DEX_PATTERNS = {
    "dexclassloader_external": {
        "pattern": rb"(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader|BaseDexClassLoader)[^\x00]{0,300}(?:getExternalStorage|sdcard|download|cache|tmp|world_readable|MODE_WORLD)[^\x00]{0,200}(?!verify|hash|signature|checksum|integrity)",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "DexClassLoader from external path (loading DEX from writable/external storage allows code injection by other apps)",
    },
    "reflection_untrusted_input": {
        "pattern": rb"(?:Class\.forName|getMethod|getDeclaredMethod|invoke|newInstance)[^\x00]{0,300}(?:getIntent|getExtra|getParameter|getUserInput|editText|SharedPreferences|Bundle)[^\x00]{0,200}(?!whitelist|allowedClass|validate|check|sanitize|EXPECTED_CLASS)",
        "severity": "critical",
        "cwe": "CWE-470",
        "description": "Reflection with untrusted input (Class.forName/invoke called with user-controlled class/method names enabling arbitrary code execution)",
    },
    "downloaded_code_no_verify": {
        "pattern": rb"(?:download|fetch|update|patch|hotfix)[^\x00]{0,300}(?:\.dex|\.jar|\.apk|\.so|classes\.dex|DexClassLoader)[^\x00]{0,200}(?!verify|checksum|sha256|signature|hash|integrity|certificate)",
        "severity": "critical",
        "cwe": "CWE-494",
        "description": "Downloaded code without verification (DEX/JAR/SO files loaded from network without integrity verification)",
    },
    "native_lib_writable_path": {
        "pattern": rb"(?:System\.load|System\.loadLibrary|Runtime\.loadLibrary)[^\x00]{0,300}(?:getExternalStorage|sdcard|download|cache|tmp|data/local|world_writable)[^\x00]{0,200}(?!verify|hash|signature|integrity|app-lib|split)",
        "severity": "high",
        "cwe": "CWE-426",
        "description": "Native library from writable path (loading .so from world-writable directory enables library injection attacks)",
    },
    "runtime_class_injection": {
        "pattern": rb"(?:defineClass|loadClass|findClass|Unsafe\.defineClass)[^\x00]{0,300}(?:byte\[\]|ByteBuffer|InputStream|network|socket|url|download)[^\x00]{0,200}(?!verify|trusted|whitelist|signature|checksum)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Runtime class injection (defining classes from untrusted byte arrays enables arbitrary code loading)",
    },
}

DYNLOAD_SAFE_PATTERNS = {
    "code_verification": rb"(?:verifySignature|checkHash|sha256|checkIntegrity|verifyChecksum|PackageManager\.getPackageInfo)[^\x00]{0,200}(?:dex|jar|apk|so|library|code|class|download)",
    "classloader_restricted": rb"(?:setSecurityManager|AccessController|checkPermission|protectionDomain|CodeSource)[^\x00]{0,200}(?:classLoader|loadClass|define|create)",
    "app_private_path": rb"(?:getFilesDir|getCodeCacheDir|getDir\(|app-lib|split_config|base\.apk)[^\x00]{0,200}(?:DexClassLoader|PathClassLoader|System\.load|loadLibrary)",
}


@tool("audit_dynamic_class_loading", args_schema=AuditDynLoadInput)
@standardize_tool_output
def audit_dynamic_class_loading(apk_path: str) -> Dict[str, Any]:
    """Audit dynamic class loading security. Detects insecure
    DexClassLoader from external paths, reflection with untrusted input,
    downloaded code without verification, native library loading from
    writable paths, and runtime class injection.

    Maps to CWE-94 (Code Injection), CWE-470 (Unsafe Reflection),
    CWE-494 (Download Without Integrity), CWE-426 (Untrusted Search Path).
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

    has_code_verification = any(s["pattern"] == "code_verification" for s in safe_patterns)
    has_private_path = any(s["pattern"] == "app_private_path" for s in safe_patterns)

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
        "tool": "audit_dynamic_class_loading",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_code_verification": has_code_verification,
        "has_private_path": has_private_path,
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
            "Load DEX only from app-private directories (getFilesDir/getCodeCacheDir); never use external storage for class loading"
        )
    if any(v["vulnerability"] == "reflection_untrusted_input" for v in vulnerabilities):
        result["remediation"].append(
            "Whitelist allowed class/method names for reflection; never pass user input directly to Class.forName or invoke"
        )
    if any(v["vulnerability"] == "downloaded_code_no_verify" for v in vulnerabilities):
        result["remediation"].append(
            "Verify downloaded code with SHA-256 hash or signature before loading; reject modified DEX/JAR/SO files"
        )
    if any(v["vulnerability"] == "native_lib_writable_path" for v in vulnerabilities):
        result["remediation"].append(
            "Load native libraries only from APK-bundled paths; use ReLinker for safe library loading with integrity checks"
        )
    if any(v["vulnerability"] == "runtime_class_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Never define classes from untrusted byte arrays; use sealed class hierarchies and signature verification"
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
    ArtifactRegistry.register("audit_dynamic_class_loading", result)
    return result
