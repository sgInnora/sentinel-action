#!/usr/bin/env python3
"""
Runtime Data Extraction + Coroutine/Thread Safety (iter38 P0 + C122)
====================================================================
- extract_runtime_data: 运行时数据提取 (P0 G-107)
- audit_coroutine_thread_security: Kotlin协程/线程安全审计 (C122)
"""

import json
import logging
import os
import re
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
# P0 G-107: extract_runtime_data — 运行时数据提取
# =============================================================================

# Data extraction targets
_EXTRACTION_TARGETS = {
    "shared_preferences": {
        "path": "/data/data/{package}/shared_prefs/",
        "command": "run-as {package} ls shared_prefs/ 2>/dev/null || ls /data/data/{package}/shared_prefs/ 2>/dev/null",
        "sensitive_keys": [
            "password",
            "token",
            "secret",
            "key",
            "api_key",
            "session",
            "auth",
            "credential",
            "pin",
        ],
        "description": "SharedPreferences XML files",
    },
    "databases": {
        "path": "/data/data/{package}/databases/",
        "command": "run-as {package} ls databases/ 2>/dev/null || ls /data/data/{package}/databases/ 2>/dev/null",
        "sensitive_tables": ["users", "accounts", "credentials", "tokens", "sessions", "passwords"],
        "description": "SQLite database files",
    },
    "internal_files": {
        "path": "/data/data/{package}/files/",
        "command": "run-as {package} ls files/ 2>/dev/null || ls /data/data/{package}/files/ 2>/dev/null",
        "suspicious_extensions": [".json", ".xml", ".cfg", ".conf", ".key", ".pem", ".p12", ".jks"],
        "description": "Internal storage files",
    },
    "cache": {
        "path": "/data/data/{package}/cache/",
        "command": "run-as {package} ls cache/ 2>/dev/null || ls /data/data/{package}/cache/ 2>/dev/null",
        "description": "Cache directory contents",
    },
    "external_storage": {
        "path": "/sdcard/Android/data/{package}/",
        "command": "ls /sdcard/Android/data/{package}/ 2>/dev/null",
        "description": "External storage (world-readable on older Android)",
    },
}

# Sensitive data patterns in extracted content
_SENSITIVE_PATTERNS = {
    "api_key": re.compile(r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']?([a-zA-Z0-9_\-]{16,})', re.I),
    "token": re.compile(r'(?:token|jwt|bearer)\s*[=:]\s*["\']?([a-zA-Z0-9_\-\.]{20,})', re.I),
    "password": re.compile(r'(?:password|passwd|pwd)\s*[=:]\s*["\']?(.{4,50})', re.I),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "base64_secret": re.compile(r'(?:secret|key)\s*[=:]\s*["\']?([A-Za-z0-9+/]{32,}={0,2})', re.I),
    "url_with_creds": re.compile(r'https?://[^:]+:[^@]+@[^\s"\']+'),
}


def _adb_shell(device_id: str, cmd: str) -> Dict[str, Any]:
    """Execute ADB shell command."""
    try:
        full_cmd = ["adb"]
        if device_id:
            full_cmd += ["-s", device_id]
        full_cmd += ["shell", cmd]
        result = subprocess.run(full_cmd, capture_output=True, text=True, timeout=10)
        return {
            "success": result.returncode == 0 or bool(result.stdout.strip()),
            "stdout": result.stdout[:3000],
            "stderr": result.stderr[:500],
        }
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        return {"success": False, "stdout": "", "stderr": str(e)[:200]}


def _check_device() -> Optional[str]:
    """Check for connected ADB device."""
    try:
        result = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.strip().split("\n")[1:]:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[1] == "device":
                return parts[0]
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass
    return None


class RuntimeExtractInput(BaseModel):
    package_name: str = Field(description="Target package name")
    targets: str = Field(
        default="shared_preferences,databases",
        description="Comma-separated extraction targets",
    )
    read_content: bool = Field(
        default=False, description="Read file contents (requires root/run-as)"
    )


@tool("extract_runtime_data", args_schema=RuntimeExtractInput)
@standardize_tool_output
def extract_runtime_data(
    package_name: str = "",
    targets: str = "shared_preferences,databases",
    read_content: bool = False,
) -> Dict[str, Any]:
    """
    运行时数据提取工具 (P0 G-107).

    从运行中的Android应用提取:
    - SharedPreferences (明文密钥/Token/密码检测)
    - SQLite数据库 (敏感表/未加密检测)
    - 内部文件 (配置文件/密钥文件)
    - 缓存目录 (残留敏感数据)
    - 外部存储 (世界可读数据泄露)

    提取策略:
    - 优先 `run-as` (debuggable apps)
    - 降级 `su` (rooted devices)
    - 离线: 返回提取计划+ADB命令集

    依赖: ADB连接 + target app installed
    """
    start = time.time()

    if not package_name:
        return {"error": "package_name is required"}

    target_list = [t.strip() for t in targets.split(",") if t.strip()]
    valid_targets = [t for t in target_list if t in _EXTRACTION_TARGETS]
    if not valid_targets:
        valid_targets = ["shared_preferences", "databases"]

    device_id = _check_device()
    has_device = device_id is not None

    extractions = []
    sensitive_findings = []
    security_issues = []

    if has_device:
        for target_name in valid_targets:
            target_info = _EXTRACTION_TARGETS[target_name]
            cmd = target_info["command"].format(package=package_name)
            result = _adb_shell(device_id, cmd)

            extraction = {
                "target": target_name,
                "path": target_info["path"].format(package=package_name),
                "description": target_info["description"],
                "accessible": result["success"],
                "files": [],
            }

            if result["success"] and result["stdout"].strip():
                files = [f.strip() for f in result["stdout"].strip().split("\n") if f.strip()]
                extraction["files"] = files[:50]
                extraction["file_count"] = len(files)

                # Check for sensitive files
                if target_name == "shared_preferences":
                    for f in files:
                        if any(
                            key in f.lower()
                            for key in ["auth", "login", "session", "token", "secret"]
                        ):
                            sensitive_findings.append(
                                {
                                    "type": "sensitive_prefs_file",
                                    "file": f,
                                    "severity": "high",
                                    "description": f"SharedPreferences file with sensitive name: {f}",
                                }
                            )

                elif target_name == "databases":
                    for f in files:
                        if f.endswith(".db") and not f.endswith("-journal"):
                            if not any(
                                enc in f.lower() for enc in ["encrypted", "cipher", "secure"]
                            ):
                                security_issues.append(
                                    {
                                        "type": "unencrypted_database",
                                        "file": f,
                                        "severity": "high",
                                        "description": f"Database without encryption indicators: {f}",
                                    }
                                )

                elif target_name == "internal_files":
                    susp_ext = target_info.get("suspicious_extensions", [])
                    for f in files:
                        if any(f.endswith(ext) for ext in susp_ext):
                            sensitive_findings.append(
                                {
                                    "type": "suspicious_internal_file",
                                    "file": f,
                                    "severity": "medium",
                                    "description": f"Internal file with sensitive extension: {f}",
                                }
                            )

                elif target_name == "external_storage":
                    if files:
                        security_issues.append(
                            {
                                "type": "external_storage_data",
                                "file_count": len(files),
                                "severity": "medium",
                                "description": f"Data in external storage ({len(files)} files) — world-readable on Android <10",
                            }
                        )

                # Read content for sensitive pattern scanning
                if read_content and target_name == "shared_preferences":
                    for f in files[:5]:
                        cat_cmd = f"run-as {package_name} cat shared_prefs/{f} 2>/dev/null"
                        cat_result = _adb_shell(device_id, cat_cmd)
                        if cat_result["success"]:
                            content = cat_result["stdout"]
                            for pat_name, pat_re in _SENSITIVE_PATTERNS.items():
                                if pat_re.search(content):
                                    sensitive_findings.append(
                                        {
                                            "type": f"exposed_{pat_name}",
                                            "file": f,
                                            "severity": "critical",
                                            "description": f"Sensitive data ({pat_name}) found in plaintext: {f}",
                                        }
                                    )

            extractions.append(extraction)

        # Assess risk
        if any(f["severity"] == "critical" for f in sensitive_findings):
            risk_level = "critical"
        elif len(security_issues) >= 2 or any(f["severity"] == "high" for f in sensitive_findings):
            risk_level = "high"
        elif security_issues or sensitive_findings:
            risk_level = "medium"
        else:
            risk_level = "info"

        remediation = []
        if any(i["type"] == "unencrypted_database" for i in security_issues):
            remediation.append("Use SQLCipher or Room with SupportFactory for database encryption")
        if any(f["type"] == "sensitive_prefs_file" for f in sensitive_findings):
            remediation.append("Use EncryptedSharedPreferences for sensitive data storage")
        if any(i["type"] == "external_storage_data" for i in security_issues):
            remediation.append("Migrate to Scoped Storage; avoid storing data in external storage")
        if any("exposed_" in f["type"] for f in sensitive_findings):
            remediation.append(
                "CRITICAL: Remove plaintext secrets from SharedPreferences; use Android Keystore"
            )

        elapsed = round(time.time() - start, 2)
        output = {
            "status": "extracted",
            "risk_level": risk_level,
            "device_id": device_id,
            "extractions": extractions,
            "sensitive_findings": sensitive_findings,
            "security_issues": security_issues,
            "remediation": remediation,
            "stats": {
                "elapsed_seconds": elapsed,
                "targets_checked": len(valid_targets),
                "files_found": sum(e.get("file_count", len(e["files"])) for e in extractions),
                "sensitive_count": len(sensitive_findings),
                "issues_count": len(security_issues),
            },
        }
    else:
        # Offline mode — generate extraction plan
        extraction_commands = []
        for target_name in valid_targets:
            target_info = _EXTRACTION_TARGETS[target_name]
            extraction_commands.append(
                {
                    "target": target_name,
                    "description": target_info["description"],
                    "list_command": f"adb shell {target_info['command'].format(package=package_name)}",
                    "path": target_info["path"].format(package=package_name),
                }
            )

        elapsed = round(time.time() - start, 2)
        output = {
            "status": "offline_planned",
            "risk_level": "unknown",
            "device_id": None,
            "extraction_commands": extraction_commands,
            "message": "No device connected — extraction plan generated",
            "manual_steps": [
                "1. Connect device: adb devices",
                f"2. Ensure app installed: adb shell pm list packages | grep {package_name}",
                "3. Execute extraction commands above",
                "4. Scan extracted files for sensitive data patterns",
            ],
            "remediation": ["Connect Android device/emulator for runtime data extraction"],
            "stats": {"elapsed_seconds": elapsed, "targets_planned": len(valid_targets)},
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
    ArtifactRegistry.register("extract_runtime_data", output)
    return output


# =============================================================================
# C122: audit_coroutine_thread_security
# =============================================================================


class CoroutineThreadInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_THREAD_PATTERNS: Dict[str, Dict[str, Any]] = {
    "coroutine_unsafe_dispatcher": {
        "indicators": [
            "kotlinx/coroutines",
            "Dispatchers",
            "launch",
            "async",
            "GlobalScope",
            "CoroutineScope",
            "withContext",
            "Dispatchers.Main",
            "Dispatchers.IO",
        ],
        "trigger_indicators": ["GlobalScope"],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "GlobalScope coroutines — unstructured concurrency leaks, no lifecycle cancellation",
        "remediation": "Replace GlobalScope with viewModelScope/lifecycleScope for lifecycle-aware coroutine management",
    },
    "coroutine_exception_swallow": {
        "indicators": [
            "kotlinx/coroutines",
            "launch",
            "async",
            "CoroutineExceptionHandler",
            "SupervisorJob",
            "try",
            "catch",
            "Exception",
        ],
        "trigger_indicators": ["async"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-755",
        "description": "async{} without await/exception handling — silently swallowed exceptions may hide security failures",
        "remediation": "Always call .await() on Deferred results; use CoroutineExceptionHandler for structured error propagation",
    },
    "thread_unsafe_shared_state": {
        "indicators": [
            "HashMap",
            "ArrayList",
            "StringBuilder",
            "Thread",
            "Runnable",
            "synchronized",
            "volatile",
            "AtomicInteger",
            "ConcurrentHashMap",
        ],
        "trigger_indicators": ["Thread", "Runnable"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-362",
        "description": "Non-thread-safe collections used with multithreading — race conditions may corrupt shared data",
        "remediation": "Use ConcurrentHashMap/CopyOnWriteArrayList or Mutex/synchronized for shared state access",
    },
    "handler_memory_leak": {
        "indicators": [
            "Handler",
            "Looper",
            "Message",
            "postDelayed",
            "sendMessage",
            "handleMessage",
            "Activity",
            "Fragment",
            "WeakReference",
        ],
        "trigger_indicators": ["Handler", "postDelayed"],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-401",
        "description": "Handler with implicit Activity reference — delayed messages prevent garbage collection",
        "remediation": "Use WeakReference<Activity> in Handler or switch to lifecycleScope.launch { delay() }",
    },
    "asynctask_deprecation": {
        "indicators": [
            "AsyncTask",
            "doInBackground",
            "onPostExecute",
            "onPreExecute",
            "onProgressUpdate",
            "publishProgress",
        ],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Deprecated AsyncTask usage — serial execution on shared thread pool, no lifecycle awareness",
        "remediation": "Migrate to Kotlin Coroutines or java.util.concurrent.Executor",
    },
    "flow_sensitive_emission": {
        "indicators": [
            "kotlinx/coroutines/flow",
            "Flow",
            "StateFlow",
            "SharedFlow",
            "MutableStateFlow",
            "MutableSharedFlow",
            "emit",
            "collect",
            "password",
            "token",
        ],
        "trigger_indicators": ["MutableStateFlow", "MutableSharedFlow"],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive data in SharedFlow/StateFlow — hot streams may replay credentials to late collectors",
        "remediation": "Use Channel for one-time sensitive events; clear StateFlow value after consumption",
    },
    "executor_unbounded": {
        "indicators": [
            "Executors",
            "newCachedThreadPool",
            "newFixedThreadPool",
            "ExecutorService",
            "ThreadPoolExecutor",
            "submit",
            "execute",
            "Callable",
            "Future",
        ],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Unbounded thread pool (newCachedThreadPool) — can exhaust system resources under load",
        "remediation": "Use bounded thread pools with explicit queue limits; prefer Dispatchers.IO for coroutine-based concurrency",
    },
}


@tool("audit_coroutine_thread_security", args_schema=CoroutineThreadInput)
@standardize_tool_output
def audit_coroutine_thread_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Kotlin协程/线程安全审计 (C122).

    检测维度:
    - GlobalScope无结构化并发(生命周期泄露)
    - async{}未捕获异常(安全错误静默吞没)
    - 非线程安全集合共享(竞态条件)
    - Handler内存泄露(Activity引用)
    - AsyncTask废弃API(串行线程池)
    - SharedFlow/StateFlow敏感数据(热流重放)
    - 无界线程池(资源耗尽)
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

    # Detect concurrency usage
    uses_coroutines = "kotlinx/coroutines" in dex_data
    uses_threads = "Thread" in dex_data and "Runnable" in dex_data
    uses_executors = "ExecutorService" in dex_data or "Executors" in dex_data

    if not uses_coroutines and not uses_threads and not uses_executors:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_coroutines": False,
            "uses_threads": False,
            "uses_executors": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_THREAD_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _THREAD_PATTERNS.items():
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
    if "Mutex" in dex_data or "synchronized" in dex_data:
        safe_patterns.append("synchronization_used")
    if "viewModelScope" in dex_data or "lifecycleScope" in dex_data:
        safe_patterns.append("structured_concurrency")
    if "ConcurrentHashMap" in dex_data or "CopyOnWriteArrayList" in dex_data:
        safe_patterns.append("thread_safe_collections")
    if "WeakReference" in dex_data:
        safe_patterns.append("weak_references")
    if "CoroutineExceptionHandler" in dex_data:
        safe_patterns.append("exception_handling")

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
        rem = _THREAD_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_coroutines": uses_coroutines,
        "uses_threads": uses_threads,
        "uses_executors": uses_executors,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_THREAD_PATTERNS),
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
    ArtifactRegistry.register("audit_coroutine_thread_security", output)
    return output
