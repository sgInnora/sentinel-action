#!/usr/bin/env python3
"""
Quick Settings Tile Abuse & RenderScript GPU Exploitation (iter30 C67)
======================================================================

2 tools:
  - audit_tile_service_abuse: Detect Quick Settings tile injection,
    system tile impersonation, unauthorized tile persistence, and
    tile click intent hijacking.
  - detect_renderscript_gpu_abuse: Find RenderScript GPU side-channel
    vectors, unconstrained compute loops, deprecated API usage, and
    GPU memory information disclosure.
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
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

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
# Quick Settings Tile Patterns
# ──────────────────────────────────────────────────────────────

TILE_MANIFEST_PATTERNS = {
    "tile_service_declared": {
        "pattern": rb"BIND_QUICK_SETTINGS_TILE|TileService",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Quick Settings TileService declared (privilege escalation vector)",
    },
    "tile_system_name_spoof": {
        "pattern": rb"TileService[^\x00]{0,500}(?:wifi|bluetooth|airplane|hotspot|flashlight|battery_saver)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Tile mimicking system Quick Settings (user deception via spoofed toggle)",
    },
}

TILE_DEX_PATTERNS = {
    "tile_background_action": {
        "pattern": rb"TileService[^\x00]{0,300}(?:startActivity|sendBroadcast|startService)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Tile executes background activity/service on click (stealth action)",
    },
    "tile_state_persistence": {
        "pattern": rb"getQsTile\(\)[^\x00]{0,200}(?:setState|updateTile)[^\x00]{0,200}(?:SharedPreferences|getSharedPreferences)",
        "severity": "medium",
        "cwe": "CWE-922",
        "description": "Tile state persisted in SharedPreferences without encryption",
    },
    "tile_lock_screen_active": {
        "pattern": rb"isLocked\(\)|onTileAdded[^\x00]{0,300}(?:ACTIVE_TILE|STATE_ACTIVE)",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Tile active on lock screen (bypass authentication to trigger actions)",
    },
    "tile_intent_no_validation": {
        "pattern": rb"onClick[^\x00]{0,200}(?:getIntent|PendingIntent)[^\x00]{0,200}(?!.*(?:getCallingPackage|checkPermission|validateCaller))",
        "severity": "medium",
        "cwe": "CWE-927",
        "description": "Tile click handler without caller validation (intent hijacking)",
    },
}

TILE_SAFE_PATTERNS = {
    "tile_auth_check": rb"TileService[^\x00]{0,300}(?:isSecure|KeyguardManager|isDeviceLocked)",
    "tile_proper_label": rb"TileService[^\x00]{0,200}(?:setLabel|setContentDescription)",
    "tile_state_encrypted": rb"EncryptedSharedPreferences[^\x00]{0,200}(?:TileService|tile_state)",
}


class AuditTileInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectRenderScriptInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_tile_service_abuse", args_schema=AuditTileInput)
@standardize_tool_output
def audit_tile_service_abuse(apk_path: str) -> Dict[str, Any]:
    """Audit Quick Settings TileService for abuse patterns. Detects system
    tile impersonation, unauthorized background actions from tiles, lock screen
    tile activation, unencrypted state persistence, and intent hijacking.

    Maps to CWE-269 (Privilege Management), CWE-451 (UI Misrepresentation),
    CWE-287 (Auth Bypass), CWE-922 (Insecure Storage), CWE-927 (Intent Abuse).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in TILE_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in TILE_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in TILE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_auth_check = any(s["pattern"] == "tile_auth_check" for s in safe_patterns)
    has_encrypted_state = any(s["pattern"] == "tile_state_encrypted" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_tile_service_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_auth_check": has_auth_check,
        "has_encrypted_state": has_encrypted_state,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "tile_system_name_spoof" for f in manifest_findings):
        result["remediation"].append(
            "Do not impersonate system Quick Settings tiles; use unique app-specific labels"
        )
    if any(f["pattern"] == "tile_background_action" for f in dex_findings):
        result["remediation"].append(
            "Tile actions should be user-visible; avoid launching background services from tile clicks"
        )
    if not has_auth_check and manifest_findings:
        result["remediation"].append(
            "Check isSecure()/isDeviceLocked() before executing sensitive tile actions"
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
    ArtifactRegistry.register("audit_tile_service_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# RenderScript / GPU Compute Patterns
# ──────────────────────────────────────────────────────────────

RENDERSCRIPT_VULN_PATTERNS = {
    "renderscript_deprecated": {
        "pattern": rb"android\.renderscript\.RenderScript|RenderScript\.create\(",
        "severity": "medium",
        "cwe": "CWE-477",
        "description": "Deprecated RenderScript API usage (removed in Android 12+, known security issues)",
    },
    "rs_unconstrained_compute": {
        "pattern": rb"ScriptC_[^\x00]{0,200}(?:forEach|reduce|invoke)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "Custom RenderScript kernel execution (unconstrained GPU compute, DoS vector)",
    },
    "rs_allocation_leak": {
        "pattern": rb"Allocation\.createTyped[^\x00]{0,300}(?:copyTo|ioReceive|USAGE_SHARED)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "RenderScript Allocation with shared usage flag (GPU memory leak vector)",
    },
    "rs_crypto_operation": {
        "pattern": rb"(?:ScriptIntrinsic|RenderScript)[^\x00]{0,500}(?:AES|encrypt|decrypt|cipher|BLAS|ScriptIntrinsicBLAS)",
        "severity": "high",
        "cwe": "CWE-327",
        "description": "Cryptographic operation via RenderScript GPU (timing side-channel)",
    },
    "rs_native_bridge": {
        "pattern": rb"librsjni\.so|libRSSupportIO\.so|RenderScriptCaller",
        "severity": "medium",
        "cwe": "CWE-120",
        "description": "RenderScript native JNI bridge loaded (potential buffer overflow in stride calculation)",
    },
    "vulkan_compute_abuse": {
        "pattern": rb"(?:VkComputePipeline|vkCmdDispatch|VK_PIPELINE_BIND_POINT_COMPUTE)[^\x00]{0,300}(?:createComputePipeline|dispatch)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Vulkan compute pipeline (GPU compute abuse for resource exhaustion)",
    },
}

RENDERSCRIPT_SAFE_PATTERNS = {
    "vulkan_validated": rb"VK_LAYER_KHRONOS_validation|validationLayers",
    "compute_timeout": rb"(?:ComputeShader|RenderScript)[^\x00]{0,200}(?:timeout|maxExecutionTime|cancel)",
    "modern_gpu_api": rb"(?:OpenCL|NNAPI|TensorFlow\s*Lite)[^\x00]{0,200}(?:Interpreter|delegate)",
}


@tool("detect_renderscript_gpu_abuse", args_schema=DetectRenderScriptInput)
@standardize_tool_output
def detect_renderscript_gpu_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect RenderScript and GPU compute abuse patterns. Finds deprecated
    RenderScript usage, unconstrained GPU compute kernels, shared Allocation
    memory leaks, GPU-based cryptographic timing side-channels, native JNI
    bridge vulnerabilities, and Vulkan compute resource exhaustion.

    Maps to CWE-477 (Deprecated API), CWE-400 (Resource Exhaustion),
    CWE-200 (Info Exposure), CWE-327 (Broken Crypto), CWE-120 (Buffer Overflow).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    lib_names: List[str] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name.endswith(".so"):
                    lib_names.append(os.path.basename(name))
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    lib_data = " ".join(lib_names).encode("utf-8")
    combined = dex_data + lib_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in RENDERSCRIPT_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in RENDERSCRIPT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_validation = any(s["pattern"] == "vulkan_validated" for s in safe_patterns)
    has_timeout = any(s["pattern"] == "compute_timeout" for s in safe_patterns)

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
        "tool": "detect_renderscript_gpu_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_vulkan_validation": has_validation,
        "has_compute_timeout": has_timeout,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "native_libs": lib_names[:20],
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "native_libs": len(lib_names),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "renderscript_deprecated" for v in vulnerabilities):
        result["remediation"].append(
            "Migrate from RenderScript to Vulkan Compute or NNAPI (RenderScript deprecated in Android 12)"
        )
    if any(v["vulnerability"] == "rs_unconstrained_compute" for v in vulnerabilities):
        result["remediation"].append(
            "Add execution time limits to GPU compute kernels; implement cancellation support"
        )
    if any(v["vulnerability"] == "rs_crypto_operation" for v in vulnerabilities):
        result["remediation"].append(
            "Use Android Keystore for cryptographic operations instead of GPU compute"
        )
    if any(v["vulnerability"] == "rs_allocation_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid USAGE_SHARED flag on Allocations; use USAGE_SCRIPT for isolated GPU memory"
        )

    # Backend integration (quality deepening)
    if _HAS_API_ENDPOINT_DISCOVERY:
        try:
            _be = ApiEndpointDiscovery()
            _br = _be.discover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_renderscript_gpu_abuse", result)
    return result
