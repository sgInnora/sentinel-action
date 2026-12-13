#!/usr/bin/env python3
"""
MediaCodec & ActivityManager Security Audit Tools (iter30 Cycle 39)
===================================================================

2 tools:
  - audit_mediacodec_security: Media processing RCE, codec fuzzing surface, muxer abuse
  - audit_activity_manager_security: Task/process surveillance, app kill abuse, state leaks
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
# MediaCodec / MediaExtractor / MediaMuxer Security (API 16+)
# ──────────────────────────────────────────────────────────────
MEDIACODEC_DEX_PATTERNS = [
    {
        "pattern": rb"MediaCodec|android\.media\.MediaCodec",
        "name": "MediaCodec",
        "description": "Hardware/software codec for media encode/decode",
    },
    {
        "pattern": rb"MediaExtractor|setDataSource",
        "name": "MediaExtractor",
        "description": "Media container parser — primary attack surface for malformed files",
    },
    {
        "pattern": rb"MediaMuxer|addTrack|writeSampleData",
        "name": "MediaMuxer",
        "description": "Media muxer for output file creation",
    },
    {
        "pattern": rb"queueInputBuffer|dequeueOutputBuffer|getInputBuffer",
        "name": "BufferOps",
        "description": "Codec buffer operations — memory corruption surface",
    },
    {
        "pattern": rb"MediaFormat|KEY_MIME|video/avc|audio/mp4a",
        "name": "MediaFormat",
        "description": "Media format configuration for codec initialization",
    },
    {
        "pattern": rb"MediaRecorder|setAudioSource|setVideoSource",
        "name": "MediaRecorder",
        "description": "Audio/video recording via media framework",
    },
    {
        "pattern": rb"MediaDrm|MediaCrypto|getSecurityLevel",
        "name": "MediaDRM",
        "description": "DRM and crypto session management",
    },
]


class AuditMediaCodecInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_mediacodec_security", args_schema=AuditMediaCodecInput)
@standardize_tool_output
def audit_mediacodec_security(apk_path: str) -> Dict[str, Any]:
    """Audit MediaCodec/MediaExtractor usage for RCE via malformed media,
    buffer overflow in codec operations, and covert recording (CWE-119/120/200/400).

    Detects:
    - MediaExtractor parsing of untrusted media (Stagefright-class RCE surface)
    - Codec buffer manipulation for memory corruption
    - Covert audio/video recording via MediaRecorder
    - DRM session abuse for content extraction
    - Media muxer for exfiltration payload construction
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    pattern_hits: List[Dict[str, Any]] = []
    for pat in MEDIACODEC_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "MediaExtractor" in hit_names and "BufferOps" in hit_names:
        vulnerabilities.append(
            {
                "id": "stagefright_rce_surface",
                "severity": "critical",
                "cwe": "CWE-119",
                "title": "Stagefright-Class Media Parsing RCE Surface",
                "description": (
                    "App parses media files via MediaExtractor and processes buffers — "
                    "Stagefright-class vulnerability surface enabling remote code "
                    "execution via crafted MP4/MKV/WebM containers."
                ),
            }
        )

    if "MediaRecorder" in hit_names:
        vulnerabilities.append(
            {
                "id": "covert_av_recording",
                "severity": "critical",
                "cwe": "CWE-200",
                "title": "Covert Audio/Video Recording",
                "description": (
                    "App uses MediaRecorder to capture audio/video — enables "
                    "background surveillance recording of conversations and "
                    "environment without user awareness."
                ),
            }
        )

    if "BufferOps" in hit_names:
        vulnerabilities.append(
            {
                "id": "codec_buffer_manipulation",
                "severity": "high",
                "cwe": "CWE-120",
                "title": "Codec Buffer Manipulation",
                "description": (
                    "App directly manipulates codec input/output buffers — "
                    "improper bounds checking may lead to heap corruption, "
                    "information leaks, or arbitrary code execution."
                ),
            }
        )

    if "MediaMuxer" in hit_names:
        vulnerabilities.append(
            {
                "id": "media_muxer_exfiltration",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Media Muxer Data Exfiltration",
                "description": (
                    "App uses MediaMuxer to construct media output files — "
                    "can package stolen data into innocent-looking media "
                    "containers for covert exfiltration."
                ),
            }
        )

    if "MediaDRM" in hit_names:
        vulnerabilities.append(
            {
                "id": "drm_session_abuse",
                "severity": "medium",
                "cwe": "CWE-284",
                "title": "DRM Session Security Level Abuse",
                "description": (
                    "App accesses MediaDrm/MediaCrypto and probes security levels — "
                    "may attempt to downgrade DRM protection or extract "
                    "content decryption keys."
                ),
            }
        )

    if "MediaCodec" in hit_names and "MediaExtractor" not in hit_names:
        vulnerabilities.append(
            {
                "id": "standalone_codec_usage",
                "severity": "medium",
                "cwe": "CWE-400",
                "title": "Standalone Codec Usage Without Extractor",
                "description": (
                    "App uses MediaCodec without MediaExtractor suggesting "
                    "custom media parsing — bypasses standard container "
                    "validation increasing exploitation risk."
                ),
            }
        )

    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_mediacodec_security",
        "apk_path": apk_path,
        "api_surface": "MediaCodec/MediaExtractor/MediaMuxer (API 16+)",
        "pattern_hits": pattern_hits,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} media codec patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_mediacodec_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# ActivityManager Security Patterns (API 1+)
# ──────────────────────────────────────────────────────────────
ACTIVITY_MANAGER_DEX_PATTERNS = [
    {
        "pattern": rb"ActivityManager|android\.app\.ActivityManager",
        "name": "ActivityManagerAPI",
        "description": "Activity/task/process management system service",
    },
    {
        "pattern": rb"getRunningTasks|getRecentTasks|getAppTasks",
        "name": "TaskSurveillance",
        "description": "Running/recent task enumeration for user behavior monitoring",
    },
    {
        "pattern": rb"getRunningAppProcesses|getRunningServices|getProcessMemoryInfo",
        "name": "ProcessSurveillance",
        "description": "Running process and service enumeration",
    },
    {
        "pattern": rb"killBackgroundProcesses|forceStopPackage|restartPackage",
        "name": "ProcessKill",
        "description": "Background process termination capability",
    },
    {
        "pattern": rb"getMemoryInfo|isLowRamDevice|getMyMemoryState",
        "name": "MemoryProbe",
        "description": "System memory information probing",
    },
    {
        "pattern": rb"moveTaskToFront|isInLockTaskMode|setLockTaskPackages",
        "name": "TaskControl",
        "description": "Task foreground manipulation and lock task mode",
    },
    {
        "pattern": rb"clearApplicationUserData|getProcessesInErrorState",
        "name": "AppDataControl",
        "description": "Application data wiping and error state probing",
    },
]


class AuditActivityManagerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_activity_manager_security", args_schema=AuditActivityManagerInput)
@standardize_tool_output
def audit_activity_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit ActivityManager usage for task/process surveillance, background
    app killing, and lock task abuse (CWE-200/269/400/284).

    Detects:
    - Running task/process enumeration for user behavior profiling
    - Background process kill for security app removal
    - Lock task mode abuse for device kiosk hijacking
    - Application data wiping for evidence destruction
    - Memory probing for side-channel information leaks
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    pattern_hits: List[Dict[str, Any]] = []
    for pat in ACTIVITY_MANAGER_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "ProcessKill" in hit_names:
        vulnerabilities.append(
            {
                "id": "security_app_kill",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Background Process Kill for Security App Removal",
                "description": (
                    "App kills background processes or force-stops packages — "
                    "used to terminate antivirus, MDM agents, or security "
                    "monitoring apps to operate undetected."
                ),
            }
        )

    if "TaskSurveillance" in hit_names:
        vulnerabilities.append(
            {
                "id": "task_surveillance",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Running Task Surveillance",
                "description": (
                    "App enumerates running/recent tasks to monitor user activity — "
                    "reveals which apps user is using, when, and in what order "
                    "for behavioral profiling."
                ),
            }
        )

    if "ProcessSurveillance" in hit_names:
        vulnerabilities.append(
            {
                "id": "process_surveillance",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Running Process Surveillance",
                "description": (
                    "App enumerates running processes and services to fingerprint "
                    "installed security software, detect emulators/sandboxes, "
                    "and profile user environment."
                ),
            }
        )

    if "TaskControl" in hit_names:
        vulnerabilities.append(
            {
                "id": "lock_task_abuse",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Lock Task Mode / Kiosk Hijacking",
                "description": (
                    "App manipulates task foreground state or lock task mode — "
                    "can trap user in a single app (ransomware) or bring "
                    "phishing UI to foreground on top of banking apps."
                ),
            }
        )

    if "AppDataControl" in hit_names:
        vulnerabilities.append(
            {
                "id": "evidence_destruction",
                "severity": "high",
                "cwe": "CWE-269",
                "title": "Application Data Wiping",
                "description": (
                    "App clears application user data or probes error states — "
                    "enables evidence destruction after data theft or "
                    "disruption of other apps' functionality."
                ),
            }
        )

    if "MemoryProbe" in hit_names:
        vulnerabilities.append(
            {
                "id": "memory_side_channel",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Memory Information Side Channel",
                "description": (
                    "App probes system memory state for side-channel analysis — "
                    "memory pressure patterns can reveal app launch timing "
                    "and computational activity."
                ),
            }
        )

    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_activity_manager_security",
        "apk_path": apk_path,
        "api_surface": "ActivityManager (API 1+)",
        "pattern_hits": pattern_hits,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} activity manager patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_activity_manager_security", result)
    return result
