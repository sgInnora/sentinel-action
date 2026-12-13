#!/usr/bin/env python3
"""
ViewModel/StateFlow Security + Process Death State (iter44 C129 + C130)
=======================================================================
- audit_viewmodel_stateflow_security: ViewModel/LiveData/StateFlow数据泄漏审计 (C129)
- audit_process_death_state_security: 进程死亡状态恢复安全审计 (C130)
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

# Backend integration (Batch7-8 quality deepening)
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
# C129: audit_viewmodel_stateflow_security
# =============================================================================


class ViewModelSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_VIEWMODEL_PATTERNS: Dict[str, Dict[str, Any]] = {
    "viewmodel_sensitive_data": {
        "indicators": [
            "ViewModel",
            "MutableLiveData",
            "MutableStateFlow",
            "password",
            "token",
            "secret",
            "credential",
            "setValue",
            "postValue",
            "emit",
        ],
        "trigger_indicators": ["ViewModel", "MutableLiveData"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive data in ViewModel/LiveData — survives configuration "
        "changes and may be observed by multiple UI components",
        "remediation": "Clear sensitive data in onCleared(); use SingleLiveEvent "
        "for one-time sensitive emissions; encrypt in-memory data",
    },
    "stateflow_no_replay_control": {
        "indicators": [
            "MutableStateFlow",
            "StateFlow",
            "stateIn",
            "SharingStarted",
            "WhileSubscribed",
            "replay",
            "MutableSharedFlow",
        ],
        "trigger_indicators": ["MutableStateFlow", "StateFlow"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "StateFlow without replay control — late subscribers receive "
        "last emitted value, potentially exposing stale sensitive data",
        "remediation": "Use SharedFlow(replay=0) for sensitive emissions; "
        "clear StateFlow value when no longer needed",
    },
    "livedata_observe_forever": {
        "indicators": [
            "LiveData",
            "observeForever",
            "MutableLiveData",
            "removeObserver",
            "observe",
            "getValue",
            "postValue",
        ],
        "trigger_indicators": ["observeForever"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-401",
        "description": "LiveData.observeForever without cleanup — observer never removed, "
        "causing memory leak and continued data exposure after component death",
        "remediation": "Always pair observeForever with removeObserver in onDestroy; "
        "prefer lifecycle-aware observe() method",
    },
    "viewmodel_context_leak": {
        "indicators": [
            "ViewModel",
            "Context",
            "Activity",
            "Fragment",
            "Application",
            "getApplication",
            "AndroidViewModel",
            "view",
        ],
        "trigger_indicators": ["ViewModel", "Context"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-401",
        "description": "Context reference in ViewModel — Activity/Fragment reference "
        "in ViewModel causes memory leak and potential data exposure",
        "remediation": "Use AndroidViewModel for Application context only; "
        "never hold Activity/Fragment references in ViewModel",
    },
    "exposed_mutable_state": {
        "indicators": [
            "MutableLiveData",
            "MutableStateFlow",
            "MutableSharedFlow",
            "public",
            "val ",
            "var ",
            "LiveData",
        ],
        "trigger_indicators": ["MutableLiveData", "MutableStateFlow"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Mutable state exposed publicly — external components can "
        "modify ViewModel state, breaking single source of truth",
        "remediation": "Expose as immutable types (LiveData/StateFlow); "
        "keep MutableLiveData/MutableStateFlow as private backing fields",
    },
    "saved_state_unencrypted": {
        "indicators": [
            "SavedStateHandle",
            "saveable",
            "rememberSaveable",
            "savedStateHandle",
            "set",
            "get",
            "password",
            "token",
        ],
        "trigger_indicators": ["SavedStateHandle", "savedStateHandle"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data in SavedStateHandle — persisted across "
        "process death as unencrypted Bundle, accessible via debug tools",
        "remediation": "Never store sensitive data in SavedStateHandle; "
        "use EncryptedSharedPreferences for persistent sensitive state",
    },
    "viewmodel_shared_scope": {
        "indicators": [
            "activityViewModels",
            "navGraphViewModels",
            "sharedViewModel",
            "by viewModels",
            "ViewModelProvider",
            "ViewModelStoreOwner",
        ],
        "trigger_indicators": ["activityViewModels", "navGraphViewModels"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Shared ViewModel across multiple fragments — all fragments "
        "in navigation graph can access same data, expanding exposure surface",
        "remediation": "Scope sensitive ViewModels to smallest required lifecycle; "
        "use fragment-scoped ViewModels for sensitive operations",
    },
}


@tool("audit_viewmodel_stateflow_security", args_schema=ViewModelSecurityInput)
@standardize_tool_output
def audit_viewmodel_stateflow_security(apk_path: str = "") -> Dict[str, Any]:
    """
    ViewModel/LiveData/StateFlow数据泄漏审计 (C129).

    检测维度:
    - ViewModel中敏感数据存储(密码/token)
    - StateFlow无重放控制(陈旧数据暴露)
    - LiveData.observeForever内存泄漏
    - ViewModel引用Context(内存泄漏)
    - 可变状态公开暴露(MutableLiveData)
    - SavedStateHandle未加密敏感数据
    - 共享ViewModel作用域过大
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

    has_viewmodel = any(
        p in dex_data
        for p in [
            "ViewModel",
            "LiveData",
            "StateFlow",
            "MutableStateFlow",
        ]
    )

    if not has_viewmodel:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_viewmodel": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_VIEWMODEL_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _VIEWMODEL_PATTERNS.items():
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
    if "onCleared" in dex_data:
        safe_patterns.append("viewmodel_cleanup")
    if "asLiveData" in dex_data or "asStateFlow" in dex_data:
        safe_patterns.append("immutable_exposure")
    if "SingleLiveEvent" in dex_data or "Channel" in dex_data:
        safe_patterns.append("single_event_pattern")
    if "EncryptedSharedPreferences" in dex_data:
        safe_patterns.append("encrypted_persistence")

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
        rem = _VIEWMODEL_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_viewmodel": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_VIEWMODEL_PATTERNS),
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
    ArtifactRegistry.register("audit_viewmodel_stateflow_security", output)
    return output


# =============================================================================
# C130: audit_process_death_state_security
# =============================================================================


class ProcessDeathInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_PROCESS_STATE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "bundle_sensitive_data": {
        "indicators": [
            "onSaveInstanceState",
            "Bundle",
            "putString",
            "putSerializable",
            "putParcelable",
            "password",
            "token",
            "secret",
        ],
        "trigger_indicators": ["onSaveInstanceState", "Bundle"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data saved in instance state Bundle — persisted "
        "to disk during process death, unencrypted and accessible",
        "remediation": "Never save sensitive data in Bundle; use encrypted "
        "persistent storage for recovery after process death",
    },
    "parcelable_sensitive_fields": {
        "indicators": [
            "Parcelable",
            "writeToParcel",
            "createFromParcel",
            "CREATOR",
            "Parcel",
            "describeContents",
            "password",
            "token",
        ],
        "trigger_indicators": ["Parcelable", "writeToParcel"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "Sensitive fields in Parcelable objects — serialized data "
        "can be intercepted via IPC or persisted during state save",
        "remediation": "Mark sensitive fields as @Transient; exclude from "
        "writeToParcel; use custom serialization with encryption",
    },
    "activity_result_leak": {
        "indicators": [
            "setResult",
            "RESULT_OK",
            "Intent",
            "putExtra",
            "getIntent",
            "onActivityResult",
            "ActivityResultLauncher",
            "registerForActivityResult",
        ],
        "trigger_indicators": ["setResult", "onActivityResult"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Activity result contains sensitive data — result Intent data "
        "may persist in recent tasks and be accessible after process death",
        "remediation": "Clear sensitive Intent extras after consumption; "
        "use ViewModel for in-process data transfer instead of Intent",
    },
    "fragment_arguments_persist": {
        "indicators": [
            "setArguments",
            "getArguments",
            "Bundle",
            "requireArguments",
            "newInstance",
            "Fragment",
            "arguments",
        ],
        "trigger_indicators": ["setArguments", "getArguments"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "Fragment arguments persist across process death — Bundle data "
        "saved to disk and restored, potentially exposing sensitive args",
        "remediation": "Pass only IDs in Fragment arguments; fetch sensitive data "
        "from encrypted storage using the ID after restoration",
    },
    "navigation_args_sensitive": {
        "indicators": [
            "NavArgs",
            "SafeArgs",
            "navArgs",
            "navigate",
            "Bundle",
            "putString",
            "NavController",
            "destination",
        ],
        "trigger_indicators": ["NavArgs", "SafeArgs", "navArgs"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "Sensitive navigation arguments — Safe Args / NavArgs persist "
        "in back stack, surviving process death",
        "remediation": "Pass minimal references via navigation args; "
        "fetch sensitive data from secure storage at destination",
    },
    "compose_remember_persist": {
        "indicators": [
            "rememberSaveable",
            "remember",
            "mutableStateOf",
            "Saver",
            "listSaver",
            "mapSaver",
            "SavedStateHandle",
        ],
        "trigger_indicators": ["rememberSaveable"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "Compose rememberSaveable with sensitive data — state "
        "persisted via SavedStateHandle, unencrypted on disk",
        "remediation": "Use remember() (not rememberSaveable) for sensitive state; "
        "implement custom Saver with encryption for persistent state",
    },
    "recent_task_thumbnail": {
        "indicators": [
            "FLAG_SECURE",
            "WindowManager",
            "setFlags",
            "getWindow",
            "addFlags",
            "onPause",
            "onStop",
        ],
        "trigger_indicators": ["FLAG_SECURE"],
        "min_matches": 2,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "FLAG_SECURE usage for recent task thumbnail protection — "
        "checking if sensitive screens prevent screenshot in task switcher",
        "remediation": "Apply FLAG_SECURE to all Activities displaying sensitive data; "
        "clear sensitive Views in onPause()",
    },
}


@tool("audit_process_death_state_security", args_schema=ProcessDeathInput)
@standardize_tool_output
def audit_process_death_state_security(apk_path: str = "") -> Dict[str, Any]:
    """
    进程死亡状态恢复安全审计 (C130).

    检测维度:
    - Bundle中敏感数据保存(onSaveInstanceState)
    - Parcelable敏感字段序列化
    - Activity Result数据泄漏
    - Fragment Arguments持久化
    - Navigation Safe Args敏感数据
    - Compose rememberSaveable持久化
    - 最近任务截图保护(FLAG_SECURE)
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

    has_state_mgmt = any(
        p in dex_data
        for p in [
            "onSaveInstanceState",
            "Bundle",
            "Parcelable",
            "SavedStateHandle",
            "rememberSaveable",
        ]
    )

    if not has_state_mgmt:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "has_state_management": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_PROCESS_STATE_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _PROCESS_STATE_PATTERNS.items():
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
    if "FLAG_SECURE" in dex_data:
        safe_patterns.append("screenshot_protection")
    if "EncryptedSharedPreferences" in dex_data:
        safe_patterns.append("encrypted_state_storage")
    if "clearSavedState" in dex_data or "remove" in dex_data:
        safe_patterns.append("state_cleanup")
    if "Transient" in dex_data:
        safe_patterns.append("transient_sensitive_fields")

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
        rem = _PROCESS_STATE_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "has_state_management": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_PROCESS_STATE_PATTERNS),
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
    ArtifactRegistry.register("audit_process_death_state_security", output)
    return output
