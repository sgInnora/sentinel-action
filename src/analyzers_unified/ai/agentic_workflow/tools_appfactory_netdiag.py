#!/usr/bin/env python3
"""
AppComponentFactory Security + Connectivity Diagnostics (iter50 C141 + C142)
=============================================================================
- audit_app_component_factory: AppComponentFactory组件实例化劫持审计 (C141)
- audit_connectivity_diagnostics: ConnectivityDiagnostics网络信息泄露审计 (C142)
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
# C141: audit_app_component_factory
# =============================================================================


class AppComponentFactoryInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_FACTORY_PATTERNS: Dict[str, Dict[str, Any]] = {
    "activity_instantiation_hijack": {
        "indicators": [
            "AppComponentFactory",
            "instantiateActivity",
            "ClassLoader",
            "loadClass",
            "newInstance",
            "Instrumentation",
            "newActivity",
        ],
        "trigger_indicators": ["AppComponentFactory", "instantiateActivity"],
        "min_matches": 3,
        "severity": "critical",
        "cwe": "CWE-470",
        "description": "Activity instantiation hijack — custom AppComponentFactory overrides "
        "instantiateActivity to substitute malicious Activity implementations "
        "at class loading time, bypassing manifest declarations",
        "remediation": "Audit AppComponentFactory subclass; verify instantiated class matches "
        "manifest declaration; implement class integrity checks in factory",
    },
    "application_class_swap": {
        "indicators": [
            "AppComponentFactory",
            "instantiateApplication",
            "Application",
            "attachBaseContext",
            "ClassLoader",
            "createApplication",
        ],
        "trigger_indicators": ["AppComponentFactory", "instantiateApplication"],
        "min_matches": 3,
        "severity": "critical",
        "cwe": "CWE-470",
        "description": "Application class swap — AppComponentFactory replaces Application "
        "class during instantiation, injecting malicious initialization code "
        "that runs before any security checks in the original Application",
        "remediation": "Verify Application class integrity at instantiation; implement "
        "class hash validation; restrict AppComponentFactory to signed builds",
    },
    "provider_factory_injection": {
        "indicators": [
            "AppComponentFactory",
            "instantiateProvider",
            "ContentProvider",
            "attachInfo",
            "ProviderInfo",
            "getClassLoader",
        ],
        "trigger_indicators": ["AppComponentFactory", "instantiateProvider"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-470",
        "description": "ContentProvider factory injection — custom factory injects rogue "
        "ContentProvider that intercepts data queries meant for legitimate "
        "providers, enabling data theft and injection",
        "remediation": "Validate provider authority matches expected declarations; "
        "implement provider class signature verification in factory",
    },
    "receiver_factory_spoof": {
        "indicators": [
            "AppComponentFactory",
            "instantiateReceiver",
            "BroadcastReceiver",
            "onReceive",
            "IntentFilter",
            "registerReceiver",
        ],
        "trigger_indicators": ["AppComponentFactory", "instantiateReceiver"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-470",
        "description": "BroadcastReceiver factory spoof — factory creates rogue receivers "
        "that intercept sensitive broadcasts (SMS, BOOT_COMPLETED, PACKAGE_*) "
        "before legitimate handlers process them",
        "remediation": "Verify receiver class identity in factory; restrict factory "
        "receiver creation to known classes; log factory invocations",
    },
    "service_factory_replacement": {
        "indicators": [
            "AppComponentFactory",
            "instantiateService",
            "Service",
            "onBind",
            "onStartCommand",
            "ServiceInfo",
            "ComponentName",
        ],
        "trigger_indicators": ["AppComponentFactory", "instantiateService"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-470",
        "description": "Service factory replacement — factory substitutes bound service "
        "implementation, allowing interception of IPC calls and data "
        "flowing through AIDL interfaces to the original service",
        "remediation": "Validate service ComponentName in factory; implement AIDL "
        "caller verification; restrict service instantiation to manifest entries",
    },
    "classloader_manipulation": {
        "indicators": [
            "AppComponentFactory",
            "getClassLoader",
            "DexClassLoader",
            "PathClassLoader",
            "InMemoryDexClassLoader",
            "loadDex",
            "BaseDexClassLoader",
        ],
        "trigger_indicators": ["AppComponentFactory", "DexClassLoader"],
        "min_matches": 3,
        "severity": "critical",
        "cwe": "CWE-502",
        "description": "ClassLoader manipulation in factory — AppComponentFactory uses "
        "custom DexClassLoader to load components from external DEX files, "
        "enabling code injection from untrusted sources at component creation",
        "remediation": "Restrict ClassLoader in factory to app's own APK; validate DEX "
        "source integrity; block external ClassLoader paths in factory",
    },
    "factory_reflection_abuse": {
        "indicators": [
            "AppComponentFactory",
            "Class.forName",
            "getDeclaredConstructor",
            "setAccessible",
            "invoke",
            "Method",
            "Constructor",
        ],
        "trigger_indicators": ["AppComponentFactory", "Class.forName"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-470",
        "description": "Factory reflection abuse — AppComponentFactory uses reflection "
        "to instantiate hidden or private component classes, bypassing "
        "access controls and security restrictions on component creation",
        "remediation": "Avoid reflection in AppComponentFactory; use direct class "
        "references; implement allowlist for instantiatable classes",
    },
}


@tool("audit_app_component_factory", args_schema=AppComponentFactoryInput)
@standardize_tool_output
def audit_app_component_factory(apk_path: str = "") -> Dict[str, Any]:
    """
    AppComponentFactory组件实例化劫持审计 (C141).

    检测维度:
    - Activity实例化劫持(恶意Activity替换)
    - Application类替换(初始化代码注入)
    - ContentProvider工厂注入(数据拦截)
    - BroadcastReceiver工厂欺骗(广播劫持)
    - Service工厂替换(IPC拦截)
    - ClassLoader操纵(外部DEX加载)
    - 反射滥用(隐藏类实例化)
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

    has_factory = any(
        p in dex_data
        for p in [
            "AppComponentFactory",
            "instantiateActivity",
            "instantiateApplication",
            "instantiateProvider",
            "instantiateReceiver",
            "instantiateService",
        ]
    )

    if not has_factory:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_component_factory": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_FACTORY_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _FACTORY_PATTERNS.items():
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
    if "verifyClass" in dex_data or "checkSignature" in dex_data:
        safe_patterns.append("class_integrity_verification")
    if "allowList" in dex_data or "whitelist" in dex_data:
        safe_patterns.append("class_allowlist")
    if "sealed" in dex_data or "final" in dex_data:
        safe_patterns.append("sealed_factory_class")
    if "SecurityManager" in dex_data or "checkPermission" in dex_data:
        safe_patterns.append("factory_security_check")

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
        rem = _FACTORY_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_component_factory": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_FACTORY_PATTERNS),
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
    ArtifactRegistry.register("audit_app_component_factory", output)
    return output


# =============================================================================
# C142: audit_connectivity_diagnostics
# =============================================================================


class ConnectivityDiagnosticsInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_NETDIAG_PATTERNS: Dict[str, Dict[str, Any]] = {
    "network_topology_leak": {
        "indicators": [
            "ConnectivityDiagnosticsManager",
            "registerConnectivityDiagnosticsCallback",
            "ConnectivityReport",
            "getNetwork",
            "getLinkProperties",
            "getNetworkCapabilities",
        ],
        "trigger_indicators": [
            "ConnectivityDiagnosticsManager",
            "registerConnectivityDiagnosticsCallback",
        ],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Network topology leak — ConnectivityDiagnosticsManager callbacks expose "
        "detailed network configuration (DNS servers, routing table, gateway IPs, "
        "interface names) to app without user awareness",
        "remediation": "Minimize ConnectivityDiagnostics data collection; do not persist "
        "network topology data; limit diagnostics to active debugging sessions",
    },
    "data_stall_fingerprint": {
        "indicators": [
            "ConnectivityDiagnosticsManager",
            "DataStallReport",
            "onDataStallSuspected",
            "getDetectionMethod",
            "DETECTION_METHOD_DNS",
            "DETECTION_METHOD_TCP",
        ],
        "trigger_indicators": ["DataStallReport", "onDataStallSuspected"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Data stall fingerprinting — data stall detection events reveal "
        "network quality characteristics (DNS vs TCP detection method, timing) "
        "enabling ISP and connection type fingerprinting",
        "remediation": "Aggregate data stall reports locally; do not transmit individual "
        "stall events to analytics; use only for local connectivity decisions",
    },
    "network_validation_bypass": {
        "indicators": [
            "ConnectivityDiagnosticsManager",
            "ConnectivityReport",
            "NETWORK_VALIDATION_RESULT",
            "getAdditionalInfo",
            "CAPTIVE_PORTAL",
            "NETWORK_PROBE_DNS",
        ],
        "trigger_indicators": ["ConnectivityReport", "NETWORK_VALIDATION_RESULT"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Network validation bypass — monitoring validation results to detect "
        "captive portals and DNS probes, then circumventing network security "
        "checks by switching connections or spoofing validation success",
        "remediation": "Do not use validation results to bypass captive portals; "
        "respect network validation state; implement proper portal handling",
    },
    "connectivity_callback_abuse": {
        "indicators": [
            "ConnectivityManager",
            "registerNetworkCallback",
            "NetworkCallback",
            "onAvailable",
            "onLost",
            "onCapabilitiesChanged",
            "onLinkPropertiesChanged",
        ],
        "trigger_indicators": ["registerNetworkCallback", "NetworkCallback"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "Connectivity callback abuse — persistent network callbacks track "
        "WiFi/cellular transitions, SSID changes, VPN connections, revealing "
        "user mobility patterns and network switching behavior",
        "remediation": "Unregister network callbacks when not needed; do not persist "
        "network transition history; limit callback scope to needed networks",
    },
    "dns_resolver_leak": {
        "indicators": [
            "DnsResolver",
            "rawQuery",
            "query",
            "InetAddress",
            "getAllByName",
            "getByName",
            "DNS_RESOLVER",
        ],
        "trigger_indicators": ["DnsResolver", "rawQuery"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "DNS resolver information leak — DnsResolver API exposes DNS query "
        "results, resolver configuration, and query timing that reveals "
        "user browsing targets and DNS server identity",
        "remediation": "Use DNS-over-HTTPS for sensitive queries; minimize DNS query "
        "logging; implement DNS response caching to reduce query frequency",
    },
    "network_score_manipulation": {
        "indicators": [
            "NetworkScore",
            "NetworkAgent",
            "sendNetworkScore",
            "updateScore",
            "NETWORK_SCORE",
            "ConnectivityService",
            "NetworkFactory",
        ],
        "trigger_indicators": ["NetworkAgent", "sendNetworkScore"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Network score manipulation — NetworkAgent used to manipulate "
        "network preference scores, forcing traffic through attacker-controlled "
        "VPN or proxy networks with higher scores",
        "remediation": "Validate NetworkAgent source; restrict network scoring to "
        "system-signed apps; monitor score changes for anomalies",
    },
    "captive_portal_detection_abuse": {
        "indicators": [
            "CaptivePortal",
            "reportCaptivePortalDismissed",
            "ACTION_CAPTIVE_PORTAL_SIGN_IN",
            "CaptivePortalData",
            "getCaptivePortalData",
            "isCaptive",
        ],
        "trigger_indicators": ["CaptivePortal", "CaptivePortalData"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Captive portal detection abuse — monitoring captive portal state "
        "reveals user's network authentication status and physical location "
        "(airport, hotel, cafe WiFi identification via portal characteristics)",
        "remediation": "Do not use captive portal data for location inference; "
        "handle portal detection only for connectivity management",
    },
}


@tool("audit_connectivity_diagnostics", args_schema=ConnectivityDiagnosticsInput)
@standardize_tool_output
def audit_connectivity_diagnostics(apk_path: str = "") -> Dict[str, Any]:
    """
    ConnectivityDiagnostics网络信息泄露审计 (C142).

    检测维度:
    - 网络拓扑泄露(DNS/路由/网关暴露)
    - 数据阻塞指纹(ISP/连接类型识别)
    - 网络验证绕过(Captive Portal对抗)
    - Connectivity回调滥用(移动轨迹追踪)
    - DNS解析器泄露(浏览目标暴露)
    - 网络评分操纵(流量劫持)
    - Captive Portal检测滥用(物理位置推断)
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

    has_netdiag = any(
        p in dex_data
        for p in [
            "ConnectivityDiagnosticsManager",
            "DataStallReport",
            "ConnectivityReport",
            "DnsResolver",
            "NetworkAgent",
            "CaptivePortal",
            "registerNetworkCallback",
            "NetworkCallback",
        ]
    )

    if not has_netdiag:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_connectivity_diagnostics": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_NETDIAG_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _NETDIAG_PATTERNS.items():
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
    if "unregisterNetworkCallback" in dex_data:
        safe_patterns.append("callback_cleanup")
    if "DNS_OVER_HTTPS" in dex_data or "DoH" in dex_data:
        safe_patterns.append("encrypted_dns")
    if "INTERNET" in dex_data and "uses-permission" in dex_data:
        safe_patterns.append("permission_declared")
    if "rateLimit" in dex_data or "throttle" in dex_data:
        safe_patterns.append("query_rate_limiting")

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
        rem = _NETDIAG_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_connectivity_diagnostics": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_NETDIAG_PATTERNS),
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
    ArtifactRegistry.register("audit_connectivity_diagnostics", output)
    return output
