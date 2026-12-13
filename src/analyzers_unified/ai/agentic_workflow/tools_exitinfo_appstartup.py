#!/usr/bin/env python3
"""
ApplicationExitInfo Leak + App Startup Security (iter46 C133 + C134)
====================================================================
- audit_exit_info_leak: ApplicationExitInfo数据泄露审计 (C133)
- audit_app_startup_security: App Startup初始化安全审计 (C134)
"""

import logging
import os
import time
import zipfile
from typing import Any, Dict

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch4-6 quality deepening)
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
except ImportError:
    from langchain.tools import tool


# =============================================================================
# C133: audit_exit_info_leak
# =============================================================================


class ExitInfoInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_EXIT_INFO_PATTERNS: Dict[str, Dict[str, Any]] = {
    "exit_reason_data_exposure": {
        "indicators": [
            "ApplicationExitInfo",
            "getHistoricalProcessExitReasons",
            "getReason",
            "getDescription",
            "getStatus",
            "REASON_CRASH",
            "REASON_ANR",
        ],
        "trigger_indicators": ["ApplicationExitInfo", "getHistoricalProcessExitReasons"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "ApplicationExitInfo data exposure — exit reasons and descriptions "
        "may contain stack traces, exception messages, and internal state "
        "that reveal implementation details to attackers",
        "remediation": "Filter sensitive information from exit info before logging; "
        "avoid transmitting raw exit descriptions to analytics servers",
    },
    "trace_data_leak": {
        "indicators": [
            "ApplicationExitInfo",
            "getTraceInputStream",
            "getProcessStateSummary",
            "BufferedReader",
            "InputStreamReader",
            "readLine",
        ],
        "trigger_indicators": ["getTraceInputStream", "getProcessStateSummary"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Process trace data leak — getTraceInputStream exposes full ANR "
        "trace dumps containing thread states, lock holders, and memory maps "
        "that reveal app architecture and potential vulnerabilities",
        "remediation": "Never transmit raw trace data externally; sanitize trace content "
        "before analytics; use aggregated crash metrics instead of raw traces",
    },
    "process_state_summary_leak": {
        "indicators": [
            "setProcessStateSummary",
            "getProcessStateSummary",
            "ApplicationExitInfo",
            "byte[]",
            "ByteArrayOutputStream",
            "writeBytes",
        ],
        "trigger_indicators": ["setProcessStateSummary", "getProcessStateSummary"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Process state summary data leak — custom state summary may contain "
        "sensitive runtime data (user tokens, session state, in-memory secrets) "
        "persisted across process death",
        "remediation": "Never include sensitive data in process state summary; encrypt "
        "state summary content; clear sensitive fields before setting summary",
    },
    "exit_info_analytics_export": {
        "indicators": [
            "ApplicationExitInfo",
            "getTimestamp",
            "getPid",
            "getPackageUid",
            "getImportance",
            "analytics",
            "report",
            "Firebase",
        ],
        "trigger_indicators": ["ApplicationExitInfo", "analytics"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Exit info exported to analytics — process exit metadata (timestamp, "
        "PID, UID, importance) sent to external analytics creates detailed "
        "device usage fingerprint",
        "remediation": "Aggregate exit info locally before reporting; avoid sending "
        "PID/UID/timestamp details; use anonymized crash counts only",
    },
    "crash_loop_oracle": {
        "indicators": [
            "ApplicationExitInfo",
            "REASON_CRASH",
            "REASON_CRASH_NATIVE",
            "getDescription",
            "getProcessName",
            "IllegalStateException",
        ],
        "trigger_indicators": ["REASON_CRASH", "REASON_CRASH_NATIVE"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-209",
        "description": "Crash loop oracle attack vector — detailed crash reasons and "
        "exception descriptions enable attackers to probe app behavior "
        "and discover input validation boundaries",
        "remediation": "Rate-limit exit info queries; do not expose crash descriptions "
        "in user-visible surfaces; use generic error messages externally",
    },
    "memory_info_exposure": {
        "indicators": [
            "ApplicationExitInfo",
            "getPss",
            "getRss",
            "getDescription",
            "REASON_LOW_MEMORY",
            "ActivityManager",
            "getMemoryInfo",
        ],
        "trigger_indicators": ["getPss", "getRss"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Memory info exposure via exit info — PSS/RSS values reveal app "
        "memory footprint, potentially indicating data volume and feature usage",
        "remediation": "Do not transmit memory metrics externally; use bucketed memory "
        "categories instead of exact PSS/RSS values for diagnostics",
    },
    "tombstone_data_access": {
        "indicators": [
            "ApplicationExitInfo",
            "REASON_SIGNALED",
            "getTraceInputStream",
            "signal",
            "tombstone",
            "native_crash",
        ],
        "trigger_indicators": ["REASON_SIGNALED", "tombstone"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-532",
        "description": "Native tombstone data access — signal-based exit info with trace "
        "stream exposes native crash tombstones containing register values, "
        "memory maps, and stack frames",
        "remediation": "Filter tombstone data before external reporting; extract only "
        "crash signature, not full register/memory content",
    },
}


@tool("audit_exit_info_leak", args_schema=ExitInfoInput)
@standardize_tool_output
def audit_exit_info_leak(apk_path: str = "") -> Dict[str, Any]:
    """
    ApplicationExitInfo数据泄露审计 (C133).

    检测维度:
    - 退出原因数据暴露(栈跟踪/异常消息)
    - 进程Trace数据泄漏(ANR trace)
    - 进程状态摘要泄漏(setProcessStateSummary)
    - 退出信息导出到分析平台
    - 崩溃循环Oracle攻击向量
    - 内存信息暴露(PSS/RSS)
    - Native Tombstone数据访问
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

    has_exit_info = any(
        p in dex_data
        for p in [
            "ApplicationExitInfo",
            "getHistoricalProcessExitReasons",
            "REASON_CRASH",
            "getTraceInputStream",
            "tombstone",
        ]
    )

    if not has_exit_info:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_exit_info": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_EXIT_INFO_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _EXIT_INFO_PATTERNS.items():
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

    safe_patterns = []
    if "sanitize" in dex_data or "redact" in dex_data:
        safe_patterns.append("trace_sanitization")
    if "aggregate" in dex_data or "bucketed" in dex_data:
        safe_patterns.append("aggregated_reporting")
    if "rateLimit" in dex_data or "throttle" in dex_data:
        safe_patterns.append("query_rate_limiting")
    if "encrypt" in dex_data:
        safe_patterns.append("encrypted_state_summary")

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

    remediation = []
    for v in vulnerabilities:
        rem = _EXIT_INFO_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_exit_info": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_EXIT_INFO_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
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
    ArtifactRegistry.register("audit_exit_info_leak", output)
    return output


# =============================================================================
# C134: audit_app_startup_security
# =============================================================================


class AppStartupInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_STARTUP_PATTERNS: Dict[str, Dict[str, Any]] = {
    "exposed_initializer_provider": {
        "indicators": [
            "InitializationProvider",
            "Initializer",
            "StartupProvider",
            "ContentProvider",
            "onCreate",
            "authorities",
            "exported",
        ],
        "trigger_indicators": ["InitializationProvider", "Initializer", "StartupProvider"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Exposed InitializationProvider — App Startup ContentProvider may be "
        "exported, allowing external apps to trigger initialization with "
        "controlled data or disrupt initialization order",
        "remediation": "Set android:exported=false for InitializationProvider; validate "
        "caller identity in custom ContentProvider; use manifest merging "
        "rules to prevent accidental export",
    },
    "initialization_order_abuse": {
        "indicators": [
            "Initializer",
            "dependencies",
            "create",
            "ProcessLifecycleOwner",
            "AppInitializer",
            "InitializerImpl",
            "getWorkManagerInitializer",
        ],
        "trigger_indicators": ["Initializer", "dependencies"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Initialization order manipulation — App Startup dependency graph "
        "may be exploited to run initializers in unexpected order, causing "
        "race conditions in security-critical setup (crypto, auth, etc.)",
        "remediation": "Declare explicit dependencies between security-critical initializers; "
        "add initialization completion verification before security operations",
    },
    "startup_data_injection": {
        "indicators": [
            "ContentProvider",
            "call",
            "getType",
            "query",
            "insert",
            "Bundle",
            "ContentValues",
        ],
        "trigger_indicators": ["ContentProvider", "call"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Startup data injection via ContentProvider — App Startup uses "
        "ContentProvider which may accept external calls/queries, enabling "
        "injection of malicious initialization parameters",
        "remediation": "Override call()/query() to reject external callers; use "
        "permission-protected ContentProvider; validate all initialization inputs",
    },
    "lazy_init_race_condition": {
        "indicators": [
            "lazy",
            "Lazy",
            "synchronized",
            "getInstance",
            "singleton",
            "double_checked",
            "volatile",
        ],
        "trigger_indicators": ["lazy", "Lazy", "getInstance"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Lazy initialization race condition — security components lazily "
        "initialized without proper synchronization, potentially allowing "
        "use of uninitialized security state",
        "remediation": "Use App Startup for eager initialization of security components; "
        "ensure thread-safe lazy init with proper synchronization primitives",
    },
    "manifest_provider_merge_conflict": {
        "indicators": [
            "ContentProvider",
            "authorities",
            "meta-data",
            "tools:node",
            "tools:replace",
            "manifest",
            "mergeRule",
            "manifestPlaceholders",
        ],
        "trigger_indicators": ["ContentProvider", "authorities"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Manifest provider merge conflict — third-party library ContentProviders "
        "merged into manifest may override security-critical initialization "
        "or expose unexpected provider authorities",
        "remediation": "Audit merged manifest for unexpected ContentProvider entries; "
        "use tools:remove for unwanted library providers; verify final "
        "manifest after build",
    },
    "multidex_startup_delay": {
        "indicators": [
            "MultiDex",
            "install",
            "Application",
            "attachBaseContext",
            "MultiDexApplication",
            "classes.dex",
            "classes2.dex",
        ],
        "trigger_indicators": ["MultiDex", "MultiDexApplication"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-362",
        "description": "MultiDex startup delay — security initialization in secondary DEX "
        "files delayed until MultiDex.install completes, creating a window "
        "where security checks are not yet active",
        "remediation": "Place security-critical code in primary classes.dex; use App "
        "Startup to ensure security init completes before other components",
    },
    "process_lifecycle_init_leak": {
        "indicators": [
            "ProcessLifecycleOwner",
            "Lifecycle",
            "ON_CREATE",
            "Application",
            "onCreate",
            "registerActivityLifecycleCallbacks",
            "ActivityLifecycleCallbacks",
        ],
        "trigger_indicators": ["ProcessLifecycleOwner", "registerActivityLifecycleCallbacks"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Process lifecycle initialization leak — lifecycle callbacks registered "
        "during startup may expose app state transitions to observers, enabling "
        "usage pattern tracking and timing-based attacks",
        "remediation": "Limit lifecycle observer registration to trusted components; "
        "avoid logging lifecycle events to external services during startup",
    },
}


@tool("audit_app_startup_security", args_schema=AppStartupInput)
@standardize_tool_output
def audit_app_startup_security(apk_path: str = "") -> Dict[str, Any]:
    """
    App Startup初始化安全审计 (C134).

    检测维度:
    - InitializationProvider暴露(exported ContentProvider)
    - 初始化顺序滥用(依赖图操纵)
    - 启动数据注入(ContentProvider call/query)
    - 懒初始化竞态条件(安全组件)
    - Manifest Provider合并冲突
    - MultiDex启动延迟(安全初始化窗口)
    - 进程生命周期初始化泄漏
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

    has_startup = any(
        p in dex_data
        for p in [
            "InitializationProvider",
            "Initializer",
            "StartupProvider",
            "ProcessLifecycleOwner",
            "AppInitializer",
            "MultiDex",
            "MultiDexApplication",
            "ContentProvider",
        ]
    )

    if not has_startup:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_app_startup": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_STARTUP_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _STARTUP_PATTERNS.items():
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

    safe_patterns = []
    if 'exported="false"' in dex_data or "exported=false" in dex_data:
        safe_patterns.append("provider_not_exported")
    if "checkCallingPermission" in dex_data or "enforceCallingPermission" in dex_data:
        safe_patterns.append("caller_permission_check")
    if "synchronized" in dex_data and "volatile" in dex_data:
        safe_patterns.append("thread_safe_init")
    if "securityInit" in dex_data or "initSecurity" in dex_data:
        safe_patterns.append("explicit_security_init")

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

    remediation = []
    for v in vulnerabilities:
        rem = _STARTUP_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_app_startup": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_STARTUP_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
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
    ArtifactRegistry.register("audit_app_startup_security", output)
    return output
