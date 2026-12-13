#!/usr/bin/env python3
"""
API Rate Abuse & Logic Bomb / Kill Switch Detection (iter30 C109)
================================================================

2 tools:
  - detect_api_rate_abuse_risks: Detect client-side DDoS capability,
    unbounded retry loops, connection pool exhaustion, missing request
    throttling, and aggressive polling patterns.
  - detect_logic_bomb_killswitch: Detect time-triggered malicious code,
    remote kill switches, date-based behavior changes, hidden backdoor
    commands, and conditional data destruction.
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
# API Rate Abuse / Resource Exhaustion Patterns
# ──────────────────────────────────────────────────────────────

RATEABUSE_DEX_PATTERNS = {
    "unbounded_retry_loop": {
        "pattern": rb"(?:while|for|retry|loop)[^\x00]{0,300}(?:request|http|api|fetch|send|connect|call)[^\x00]{0,200}(?!maxRetry|maxAttempts|retryLimit|backoff|exponential|delay|sleep|break|timeout|cancel)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "Unbounded retry loop (network requests retried indefinitely without limit; can flood servers during outages or act as DDoS amplifier)",
    },
    "connection_pool_exhaust": {
        "pattern": rb"(?:HttpURLConnection|OkHttpClient|HttpClient|Retrofit|Volley)[^\x00]{0,300}(?:new|create|build|open|connect)[^\x00]{0,200}(?!pool|reuse|singleton|shared|cached|connectionPool|maxIdle|keepAlive|close|disconnect)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Connection pool exhaustion risk (new HTTP clients created per request without pooling; can exhaust file descriptors and server connections)",
    },
    "aggressive_polling": {
        "pattern": rb"(?:Timer|ScheduledExecutor|Handler\.postDelayed|AlarmManager|setRepeating|scheduleAtFixedRate)[^\x00]{0,300}(?:1000|2000|500|100|50)[^\x00]{0,200}(?:request|fetch|poll|check|sync|update|api|http)[^\x00]{0,200}(?!adaptive|backoff|exponential|configurable|jitter|condition)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Aggressive polling pattern (frequent fixed-interval API polling without adaptive backoff; wastes battery and server resources)",
    },
    "no_request_throttle": {
        "pattern": rb"(?:onClick|onTouch|onSubmit|button|submit)[^\x00]{0,300}(?:request|api|http|send|fetch|post|put|delete)[^\x00]{0,200}(?!throttle|debounce|disable|cooldown|lock|pending|inProgress|loading|delay)",
        "severity": "medium",
        "cwe": "CWE-799",
        "description": "No request throttling on user actions (API calls triggered directly by button clicks without debounce; rapid tapping floods server)",
    },
    "parallel_request_flood": {
        "pattern": rb"(?:ExecutorService|ThreadPool|AsyncTask|CompletableFuture|coroutineScope|launch)[^\x00]{0,300}(?:submit|execute|start|launch|async)[^\x00]{0,200}(?:request|api|http|fetch|send)[^\x00]{0,200}(?!semaphore|limit|maxConcurrent|throttle|bounded|capacity|permits)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "Parallel request flood (concurrent API requests without concurrency limit; can overwhelm servers with burst traffic)",
    },
}

RATEABUSE_SAFE_PATTERNS = {
    "exponential_backoff": rb"(?:exponentialBackoff|ExponentialBackoff|backoff|BackoffPolicy|RetryPolicy)[^\x00]{0,200}(?:retry|delay|wait|sleep|factor|multiplier|jitter)",
    "request_throttle": rb"(?:throttle|debounce|RateLimiter|Throttler|requestLimit|maxRequests|cooldown)[^\x00]{0,200}(?:request|api|http|click|submit|action)",
    "connection_pool": rb"(?:connectionPool|ConnectionPool|OkHttpClient\.Builder|singleton|shared|cached|reuse)[^\x00]{0,200}(?:http|client|connection|pool|maxIdle|keepAlive)",
}


class DetectRateAbuseInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectLogicBombInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_api_rate_abuse_risks", args_schema=DetectRateAbuseInput)
@standardize_tool_output
def detect_api_rate_abuse_risks(apk_path: str) -> Dict[str, Any]:
    """Detect API rate abuse and resource exhaustion risks. Finds
    unbounded retry loops, connection pool exhaustion, aggressive
    polling, missing request throttling, and parallel request flooding.

    Maps to CWE-400 (Uncontrolled Resource Consumption),
    CWE-799 (Improper Control of Interaction Frequency).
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
    for name, info in RATEABUSE_DEX_PATTERNS.items():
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
    for name, pattern in RATEABUSE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_backoff = any(s["pattern"] == "exponential_backoff" for s in safe_patterns)
    has_throttle = any(s["pattern"] == "request_throttle" for s in safe_patterns)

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
        "tool": "detect_api_rate_abuse_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_backoff": has_backoff,
        "has_throttle": has_throttle,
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

    if any(v["vulnerability"] == "unbounded_retry_loop" for v in vulnerabilities):
        result["remediation"].append(
            "Set maximum retry count (3-5); implement exponential backoff with jitter; add circuit breaker for persistent failures"
        )
    if any(v["vulnerability"] == "connection_pool_exhaust" for v in vulnerabilities):
        result["remediation"].append(
            "Use singleton OkHttpClient with ConnectionPool; set maxIdleConnections and keepAliveDuration; close connections properly"
        )
    if any(v["vulnerability"] == "aggressive_polling" for v in vulnerabilities):
        result["remediation"].append(
            "Use adaptive polling intervals; implement WebSocket/SSE for real-time updates; increase poll interval exponentially on no-change"
        )
    if any(v["vulnerability"] == "no_request_throttle" for v in vulnerabilities):
        result["remediation"].append(
            "Debounce button clicks (300-500ms); disable submit button during request; use loading state to prevent duplicate submissions"
        )
    if any(v["vulnerability"] == "parallel_request_flood" for v in vulnerabilities):
        result["remediation"].append(
            "Limit concurrent requests with Semaphore; use bounded thread pool; implement per-endpoint rate limiting on client side"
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
    ArtifactRegistry.register("detect_api_rate_abuse_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Logic Bomb / Kill Switch Patterns
# ──────────────────────────────────────────────────────────────

LOGICBOMB_DEX_PATTERNS = {
    "time_triggered_code": {
        "pattern": rb"(?:Calendar\.getInstance|Date|LocalDate|System\.currentTimeMillis)[^\x00]{0,300}(?:after|before|isAfter|isBefore|compareTo|>|<|==)[^\x00]{0,200}(?:2025|2026|2027|2028|2029|2030|specific\s*date|expiry|deadline|trigger)[^\x00]{0,200}(?:delete|wipe|disable|block|destroy|format|encrypt|lock|exit|kill)",
        "severity": "critical",
        "cwe": "CWE-511",
        "description": "Time-triggered malicious code (date comparison triggers destructive action; classic time bomb pattern for ransomware/sabotage)",
    },
    "remote_kill_switch": {
        "pattern": rb"(?:remoteConfig|serverCommand|controlCommand|pushCommand|fcmPayload|remoteAction)[^\x00]{0,300}(?:kill|disable|wipe|destroy|shutdown|lock|block|format|delete\s*all|encrypt\s*all|self\s*destruct)",
        "severity": "critical",
        "cwe": "CWE-912",
        "description": "Remote kill switch (server-pushed command can trigger destructive actions like data wipe/device lock; potential ransomware vector)",
    },
    "hidden_backdoor_command": {
        "pattern": rb"(?:secret|hidden|debug|backdoor|master|god\s*mode|superuser|override)[^\x00]{0,200}(?:command|code|key|password|pin|sequence|gesture)[^\x00]{0,200}(?:admin|root|shell|execute|grant|unlock|bypass|escalate)[^\x00]{0,200}(?!test|mock|development|BuildConfig\.DEBUG)",
        "severity": "critical",
        "cwe": "CWE-912",
        "description": "Hidden backdoor command (secret code/gesture grants elevated access; undocumented admin/root bypass in production code)",
    },
    "conditional_data_destruction": {
        "pattern": rb"(?:if|when|switch)[^\x00]{0,200}(?:unpaid|expired|trial|deactivated|suspended|blacklisted|banned)[^\x00]{0,200}(?:delete|wipe|destroy|format|encrypt|corrupt|overwrite|truncate|drop)[^\x00]{0,200}(?:data|database|file|storage|photo|contact|message|account)",
        "severity": "high",
        "cwe": "CWE-511",
        "description": "Conditional data destruction (user data deleted/encrypted when subscription expires or account is suspended; potential extortion mechanism)",
    },
    "stealth_behavior_change": {
        "pattern": rb"(?:remoteConfig|featureFlag|abTest|serverConfig|dynamicConfig)[^\x00]{0,300}(?:enable|activate|switch|toggle)[^\x00]{0,200}(?:collect|track|record|monitor|harvest|exfiltrate|upload\s*contacts|read\s*sms|capture\s*screen|keylog)",
        "severity": "critical",
        "cwe": "CWE-506",
        "description": "Stealth behavior change via remote config (remote flags can enable surveillance features like contact harvesting/screen capture/keylogging)",
    },
}

LOGICBOMB_SAFE_PATTERNS = {
    "license_expiry_graceful": rb"(?:trial|subscription|license)[^\x00]{0,200}(?:expir|end|lapse)[^\x00]{0,200}(?:warn|notify|degrade|limit|restrict|read\s*only|disable\s*feature)[^\x00]{0,200}(?!delete|wipe|destroy|format|encrypt|corrupt)",
    "remote_config_audit": rb"(?:remoteConfig|featureFlag)[^\x00]{0,200}(?:log|audit|track|record|consent|user\s*approve|notify)[^\x00]{0,200}(?:change|update|enable|disable)",
    "transparent_data_policy": rb"(?:dataPolicy|privacyPolicy|termsOfService|userConsent|gdprConsent)[^\x00]{0,200}(?:show|display|present|accept|agree|acknowledge|read)",
}


@tool("detect_logic_bomb_killswitch", args_schema=DetectLogicBombInput)
@standardize_tool_output
def detect_logic_bomb_killswitch(apk_path: str) -> Dict[str, Any]:
    """Detect logic bombs, kill switches, and hidden backdoors. Finds
    time-triggered destructive code, remote kill switch commands, hidden
    backdoor access, conditional data destruction, and stealth behavior
    changes via remote configuration.

    Maps to CWE-511 (Logic/Time Bomb), CWE-912 (Hidden Functionality),
    CWE-506 (Embedded Malicious Code).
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
    for name, info in LOGICBOMB_DEX_PATTERNS.items():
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
    for name, pattern in LOGICBOMB_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_graceful_expiry = any(s["pattern"] == "license_expiry_graceful" for s in safe_patterns)
    has_config_audit = any(s["pattern"] == "remote_config_audit" for s in safe_patterns)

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
        "tool": "detect_logic_bomb_killswitch",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_graceful_expiry": has_graceful_expiry,
        "has_config_audit": has_config_audit,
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

    if any(v["vulnerability"] == "time_triggered_code" for v in vulnerabilities):
        result["remediation"].append(
            "Remove date-triggered destructive code; use graceful feature degradation for expiry; never delete user data based on time"
        )
    if any(v["vulnerability"] == "remote_kill_switch" for v in vulnerabilities):
        result["remediation"].append(
            "Remove remote kill/wipe capabilities; use standard MDM APIs for enterprise device management; audit all remote commands"
        )
    if any(v["vulnerability"] == "hidden_backdoor_command" for v in vulnerabilities):
        result["remediation"].append(
            "Remove all hidden access codes from production; use proper role-based access control; audit secret command patterns"
        )
    if any(v["vulnerability"] == "conditional_data_destruction" for v in vulnerabilities):
        result["remediation"].append(
            "Never destroy user data on subscription expiry; degrade to read-only mode; allow data export before account deletion"
        )
    if any(v["vulnerability"] == "stealth_behavior_change" for v in vulnerabilities):
        result["remediation"].append(
            "Audit all remote config flags for privacy impact; require user consent for behavior changes; log all config transitions"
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
    ArtifactRegistry.register("detect_logic_bomb_killswitch", result)
    return result
