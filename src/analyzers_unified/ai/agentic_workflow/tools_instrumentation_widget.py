#!/usr/bin/env python3
"""
Android Instrumentation/Test Framework Abuse & RemoteViews Widget Injection (iter30 C78)
========================================================================================

2 tools:
  - detect_instrumentation_test_abuse: Find Instrumentation class
    misuse in production, UiAutomator/Espresso test framework
    remnants, startInstrumentation() privilege escalation, and
    test-only exported components left in release builds.
  - audit_remoteviews_widget_injection: Detect RemoteViews payload
    injection, AppWidgetProvider unvalidated updates, RemoteInput
    data theft, widget configuration activity exploitation, and
    cross-process view manipulation via AppWidgetHost.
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
# Instrumentation / Test Framework Abuse Patterns
# ──────────────────────────────────────────────────────────────

INSTRUMENTATION_MANIFEST_PATTERNS = {
    "instrumentation_tag": {
        "pattern": rb"<instrumentation[^>]*android:name[^>]*android:targetPackage",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "Instrumentation tag in manifest (test framework enabled in production build)",
    },
    "test_runner_manifest": {
        "pattern": rb"android\.test\.runner|android\.test\.InstrumentationTestRunner|AndroidJUnitRunner",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "Test runner declared in manifest (instrumentation test framework in release APK)",
    },
}

INSTRUMENTATION_DEX_PATTERNS = {
    "start_instrumentation": {
        "pattern": rb"(?:startInstrumentation|Context\.startInstrumentation)[^\x00]{0,300}(?:ComponentName|targetPackage|Bundle)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "startInstrumentation() call (cross-app privilege escalation via instrumentation)",
    },
    "uiautomator_production": {
        "pattern": rb"(?:UiAutomator|UiDevice|UiSelector|UiObject|UiScrollable)[^\x00]{0,300}(?:getInstance|findObject|click|setText|getFrom)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "UiAutomator framework in production (automated UI manipulation capability)",
    },
    "espresso_production": {
        "pattern": rb"(?:Espresso|ViewMatchers|ViewActions|ViewAssertions)[^\x00]{0,300}(?:onView|withId|perform|check|matches)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "Espresso test framework in production build (UI interaction test code left in release)",
    },
    "instrumentation_registry": {
        "pattern": rb"InstrumentationRegistry[^\x00]{0,300}(?:getInstrumentation|getTargetContext|getContext|getArguments)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "InstrumentationRegistry access in production (test context and arguments leak)",
    },
    "test_class_remnant": {
        "pattern": rb"(?:@RunWith|@Test|@Before|@After|TestCase|TestSuite)[^\x00]{0,200}(?:junit|test|assert|assertEquals)",
        "severity": "medium",
        "cwe": "CWE-489",
        "description": "JUnit test class remnants in production DEX (test code not stripped from release)",
    },
}

INSTRUMENTATION_SAFE_PATTERNS = {
    "debug_guard": rb"(?:BuildConfig\.DEBUG|isDebuggable)[^\x00]{0,200}(?:if|return|throw|exit|false)",
    "proguard_test_strip": rb"(?:-dontwarn.*test|-keep.*class.*Test)[^\x00]{0,200}(?:proguard|rules|shrink)",
    "release_check": rb"(?:isReleaseBuild|RELEASE|isProduction)[^\x00]{0,200}(?:if|return|disable)",
}


class DetectInstrumentationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditRemoteViewsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_instrumentation_test_abuse", args_schema=DetectInstrumentationInput)
@standardize_tool_output
def detect_instrumentation_test_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect Android Instrumentation and test framework abuse in production
    builds. Finds startInstrumentation() privilege escalation, UiAutomator/
    Espresso framework remnants, InstrumentationRegistry access, test runner
    declarations, and JUnit test classes left in release APKs.

    Maps to CWE-489 (Active Debug Code), CWE-269 (Improper Access Control).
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
    for name, info in INSTRUMENTATION_MANIFEST_PATTERNS.items():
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
    for name, info in INSTRUMENTATION_DEX_PATTERNS.items():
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
    for name, pattern in INSTRUMENTATION_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_debug_guard = any(s["pattern"] == "debug_guard" for s in safe_patterns)
    has_proguard_strip = any(s["pattern"] == "proguard_test_strip" for s in safe_patterns)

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
        "tool": "detect_instrumentation_test_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_debug_guard": has_debug_guard,
        "has_proguard_strip": has_proguard_strip,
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

    if any(f["pattern"] == "instrumentation_tag" for f in manifest_findings):
        result["remediation"].append(
            "Remove <instrumentation> tag from release AndroidManifest.xml; use separate test manifest"
        )
    if any(f["pattern"] == "start_instrumentation" for f in dex_findings):
        result["remediation"].append(
            "Never call startInstrumentation() in production; guard with BuildConfig.DEBUG check"
        )
    if any(f["pattern"] == "uiautomator_production" for f in dex_findings):
        result["remediation"].append(
            "Strip UiAutomator dependencies from release builds using ProGuard/R8 rules"
        )
    if any(f["pattern"] == "espresso_production" for f in dex_findings):
        result["remediation"].append(
            "Use androidTestImplementation for Espresso; ensure test dependencies excluded from release APK"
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
    ArtifactRegistry.register("detect_instrumentation_test_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# RemoteViews / AppWidget Injection Patterns
# ──────────────────────────────────────────────────────────────

WIDGET_MANIFEST_PATTERNS = {
    "appwidget_provider": {
        "pattern": rb"android\.appwidget\.provider|AppWidgetProvider[^>]*receiver",
        "severity": "medium",
        "cwe": "CWE-94",
        "description": "AppWidgetProvider declared (potential widget update injection surface)",
    },
    "widget_config_exported": {
        "pattern": rb"android:name=.*(?:Configure|Config).*(?:exported.*true|intent-filter)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Widget configuration activity exported (attacker can trigger widget setup with crafted data)",
    },
}

WIDGET_DEX_PATTERNS = {
    "remoteviews_settext_inject": {
        "pattern": rb"RemoteViews[^\x00]{0,300}(?:setTextViewText|setImageViewUri|setOnClickPendingIntent)[^\x00]{0,200}(?:getExtra|getIntent|fromUri|parse)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "RemoteViews content from untrusted source (widget text/image injection from external data)",
    },
    "widget_update_unvalidated": {
        "pattern": rb"(?:AppWidgetManager|updateAppWidget|partiallyUpdateAppWidget)[^\x00]{0,300}(?:RemoteViews|onUpdate|onReceive)[^\x00]{0,200}(?:getExtra|getIntent|fromBundle)",
        "severity": "high",
        "cwe": "CWE-20",
        "description": "Widget update with unvalidated data (AppWidgetManager.updateAppWidget with external input)",
    },
    "remoteinput_harvest": {
        "pattern": rb"RemoteInput[^\x00]{0,300}(?:getResultsFromIntent|getCharSequence|getDataResultsFromIntent)[^\x00]{0,200}(?:store|send|upload|log|SharedPreferences)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "RemoteInput data harvesting (notification reply data exfiltrated to storage/network)",
    },
    "widget_pendingintent_mutable": {
        "pattern": rb"(?:PendingIntent\.get(?:Activity|Broadcast|Service))[^\x00]{0,300}(?:RemoteViews|setOnClickPendingIntent)[^\x00]{0,200}(?:FLAG_MUTABLE|FLAG_UPDATE_CURRENT)",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Mutable PendingIntent in widget RemoteViews (intent hijacking via widget click handler)",
    },
    "appwidgethost_crossprocess": {
        "pattern": rb"AppWidgetHost[^\x00]{0,300}(?:createView|startListening|allocateAppWidgetId)[^\x00]{0,200}(?:bind|getAppWidgetIds|update)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "AppWidgetHost cross-process widget control (host app can manipulate foreign widgets)",
    },
}

WIDGET_SAFE_PATTERNS = {
    "widget_signature_check": rb"(?:AppWidgetManager|onUpdate)[^\x00]{0,200}(?:checkCallingPermission|getCallingUid|Binder\.getCallingUid)",
    "remoteinput_sanitize": rb"(?:RemoteInput|getResultsFromIntent)[^\x00]{0,200}(?:sanitize|validate|escape|Html\.escapeHtml)",
    "immutable_pending": rb"(?:PendingIntent)[^\x00]{0,200}(?:FLAG_IMMUTABLE|FLAG_NO_CREATE)",
}


@tool("audit_remoteviews_widget_injection", args_schema=AuditRemoteViewsInput)
@standardize_tool_output
def audit_remoteviews_widget_injection(apk_path: str) -> Dict[str, Any]:
    """Audit RemoteViews and AppWidget injection vulnerabilities. Detects
    widget content injection from untrusted sources, unvalidated
    AppWidgetManager updates, RemoteInput data harvesting, mutable
    PendingIntent in widget click handlers, and cross-process widget
    manipulation via AppWidgetHost.

    Maps to CWE-94 (Code Injection), CWE-20 (Input Validation),
    CWE-200 (Info Exposure), CWE-927 (Implicit Intent), CWE-284 (Access Control).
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
    for name, info in WIDGET_MANIFEST_PATTERNS.items():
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
    for name, info in WIDGET_DEX_PATTERNS.items():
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
    for name, pattern in WIDGET_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_signature_check = any(s["pattern"] == "widget_signature_check" for s in safe_patterns)
    has_immutable_pending = any(s["pattern"] == "immutable_pending" for s in safe_patterns)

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
        "tool": "audit_remoteviews_widget_injection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_signature_check": has_signature_check,
        "has_immutable_pending": has_immutable_pending,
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

    if any(f["pattern"] == "remoteviews_settext_inject" for f in dex_findings):
        result["remediation"].append(
            "Validate and sanitize all data before setting RemoteViews content; never use raw external input"
        )
    if any(f["pattern"] == "widget_pendingintent_mutable" for f in dex_findings):
        result["remediation"].append(
            "Use FLAG_IMMUTABLE for PendingIntents in RemoteViews; prevent intent tampering via widget clicks"
        )
    if any(f["pattern"] == "remoteinput_harvest" for f in dex_findings):
        result["remediation"].append(
            "Never persist RemoteInput reply data to insecure storage; use encrypted SharedPreferences or Keystore"
        )
    if any(f["pattern"] == "widget_config_exported" for f in manifest_findings):
        result["remediation"].append(
            "Do not export widget configuration activities; validate caller identity before applying widget settings"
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
    ArtifactRegistry.register("audit_remoteviews_widget_injection", result)
    return result
