#!/usr/bin/env python3
"""
Activity Embedding Security + Dynamic Theming Fingerprint (iter45 C131 + C132)
===============================================================================
- audit_activity_embedding_security: Activity Embedding/SplitController安全审计 (C131)
- audit_dynamic_theming_fingerprint: Dynamic Color/Material You指纹追踪审计 (C132)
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

# Backend integration: APK analyzer + security rules engine (Batch2)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES = True
except ImportError:
    _HAS_SECURITY_RULES = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool


# =============================================================================
# C131: audit_activity_embedding_security
# =============================================================================


class ActivityEmbeddingInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_EMBEDDING_PATTERNS: Dict[str, Dict[str, Any]] = {
    "embedding_data_exposure": {
        "indicators": [
            "SplitController",
            "SplitPairRule",
            "ActivityEmbeddingController",
            "SplitAttributes",
            "EmbeddingRule",
            "SharedPreferences",
            "ViewModel",
        ],
        "trigger_indicators": ["SplitController", "SplitPairRule", "ActivityEmbeddingController"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Activity embedding data exposure — split activities may share "
        "data across embedded containers, leaking sensitive state between "
        "activities displayed side-by-side",
        "remediation": "Isolate data scopes between embedded activities; validate "
        "embedding context before sharing ViewModel or SharedPreferences",
    },
    "adjacent_activity_sniffing": {
        "indicators": [
            "SplitPairRule",
            "SplitPairFilter",
            "ActivityFilter",
            "minWidthDp",
            "finishPrimaryWithSecondary",
            "clearTop",
            "singleTask",
        ],
        "trigger_indicators": ["SplitPairRule", "SplitPairFilter"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Adjacent activity sniffing risk — side-by-side embedded activities "
        "may observe UI content (screenshots, accessibility events) of paired activity",
        "remediation": "Apply FLAG_SECURE to sensitive embedded activities; restrict "
        "which activities can be paired via SplitPairFilter validation",
    },
    "split_rule_override": {
        "indicators": [
            "SplitPairFilter",
            "componentName",
            "intentAction",
            "wildcardMatch",
            "ActivityFilter",
            "RuleController",
            "registerRule",
            "clearRegisteredRules",
        ],
        "trigger_indicators": ["SplitPairFilter", "registerRule"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Split rule override vulnerability — overly permissive SplitPairFilter "
        "may allow malicious activities to be embedded alongside sensitive screens",
        "remediation": "Use explicit component names in SplitPairFilter; avoid wildcard "
        "intent action matching; validate paired activity signatures",
    },
    "placeholder_activity_hijack": {
        "indicators": [
            "SplitPlaceholderRule",
            "PlaceholderRule",
            "placeholder",
            "isSticky",
            "setSticky",
            "finishPrimaryWithPlaceholder",
            "SplitController",
        ],
        "trigger_indicators": ["SplitPlaceholderRule", "PlaceholderRule"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Placeholder activity hijack — SplitPlaceholderRule with sticky behavior "
        "may be exploited to inject fake UI in the placeholder pane",
        "remediation": "Validate placeholder Activity origin; use non-sticky placeholders "
        "for sensitive flows; implement origin checking in placeholder",
    },
    "drag_drop_across_splits": {
        "indicators": [
            "DragEvent",
            "onDragEvent",
            "startDragAndDrop",
            "ClipData",
            "DragShadowBuilder",
            "DRAG_FLAG_GLOBAL",
            "SplitController",
        ],
        "trigger_indicators": ["DragEvent", "startDragAndDrop"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Drag-and-drop data leak across splits — DRAG_FLAG_GLOBAL enables "
        "cross-activity drag operations, potentially leaking ClipData between "
        "embedded activities from different trust zones",
        "remediation": "Restrict DRAG_FLAG_GLOBAL usage; validate drag source/target; "
        "sanitize ClipData before accepting cross-activity drops",
    },
    "embedded_lifecycle_leak": {
        "indicators": [
            "ActivityEmbeddingController",
            "SplitInfo",
            "splitInfoList",
            "onSplitInfoChanged",
            "ActivityStack",
            "isPrimaryActivityVisible",
            "Lifecycle",
        ],
        "trigger_indicators": ["SplitInfo", "onSplitInfoChanged"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Embedded activity lifecycle information leak — SplitInfo callbacks "
        "expose visibility state of paired activities, enabling timing attacks",
        "remediation": "Limit SplitInfo observation to necessary components; "
        "avoid exposing paired activity state to untrusted code",
    },
    "embedding_taskid_confusion": {
        "indicators": [
            "taskId",
            "ActivityManager",
            "getRunningTasks",
            "moveTaskToFront",
            "taskAffinity",
            "SplitController",
            "launchMode",
        ],
        "trigger_indicators": ["taskId", "taskAffinity"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "Embedding task ID confusion — embedded activities sharing task "
        "may allow task hijacking or affinity-based attacks within split container",
        "remediation": "Set explicit taskAffinity for embedded activities; validate "
        "task ownership before trusting embedded activity callbacks",
    },
}


@tool("audit_activity_embedding_security", args_schema=ActivityEmbeddingInput)
@standardize_tool_output
def audit_activity_embedding_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Activity Embedding/SplitController安全审计 (C131).

    检测维度:
    - 嵌入Activity间数据泄露(SplitController)
    - 相邻Activity UI嗅探
    - SplitPairFilter规则覆盖(恶意Activity嵌入)
    - Placeholder Activity劫持
    - 跨Split拖放数据泄漏
    - 嵌入Activity生命周期信息泄露
    - 嵌入Task ID混淆(任务劫持)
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

    has_embedding = any(
        p in dex_data
        for p in [
            "SplitController",
            "SplitPairRule",
            "ActivityEmbeddingController",
            "SplitPlaceholderRule",
            "ActivityFilter",
        ]
    )

    if not has_embedding:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_activity_embedding": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_EMBEDDING_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _EMBEDDING_PATTERNS.items():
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
        safe_patterns.append("split_screenshot_protection")
    if "signatureCheck" in dex_data or "PackageManager" in dex_data:
        safe_patterns.append("embedding_origin_validation")
    if "clearRegisteredRules" in dex_data:
        safe_patterns.append("split_rule_cleanup")
    if "validateEmbedding" in dex_data or "isEmbedded" in dex_data:
        safe_patterns.append("embedding_context_check")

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
        rem = _EMBEDDING_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_activity_embedding": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_EMBEDDING_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_APK_ANALYZER:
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
    ArtifactRegistry.register("audit_activity_embedding_security", output)
    return output


# =============================================================================
# C132: audit_dynamic_theming_fingerprint
# =============================================================================


class DynamicThemingInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_THEMING_PATTERNS: Dict[str, Dict[str, Any]] = {
    "wallpaper_color_extraction": {
        "indicators": [
            "WallpaperColors",
            "getWallpaperColors",
            "onColorsChanged",
            "WallpaperManager",
            "primaryColor",
            "secondaryColor",
            "tertiaryColor",
        ],
        "trigger_indicators": ["WallpaperColors", "getWallpaperColors"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Wallpaper color extraction for fingerprinting — WallpaperColors API "
        "reveals user's wallpaper color palette, creating a unique device fingerprint "
        "trackable across sessions",
        "remediation": "Avoid extracting WallpaperColors; use DynamicColors.applyToActivities() "
        "instead of manual color extraction; review wallpaper access permissions",
    },
    "dynamic_color_fingerprint": {
        "indicators": [
            "DynamicColors",
            "harmonize",
            "colorScheme",
            "MaterialTheme",
            "dynamicLightColorScheme",
            "dynamicDarkColorScheme",
            "isAvailable",
        ],
        "trigger_indicators": ["DynamicColors", "dynamicLightColorScheme"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Dynamic color scheme as fingerprint — Material You dynamic colors "
        "vary per device wallpaper, creating a unique visual fingerprint "
        "that can be exfiltrated via CSS/accessibility",
        "remediation": "Do not transmit theme color values to servers; use static color "
        "schemes for analytics contexts; randomize exported theme data",
    },
    "theme_overlay_injection": {
        "indicators": [
            "ThemeOverlay",
            "ContextThemeWrapper",
            "applyStyle",
            "getTheme",
            "setTheme",
            "overlayTheme",
            "runtime_resource_overlay",
        ],
        "trigger_indicators": ["ThemeOverlay", "ContextThemeWrapper"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-94",
        "description": "Runtime theme overlay injection — dynamic theme application via "
        "ContextThemeWrapper/overlay may be exploited to alter UI appearance, "
        "hiding security indicators or spoofing trusted UI elements",
        "remediation": "Validate theme source before applying overlays; use hardcoded "
        "styles for security-critical UI (login, payment, permissions)",
    },
    "dark_mode_tracking": {
        "indicators": [
            "uiMode",
            "UI_MODE_NIGHT",
            "AppCompatDelegate",
            "setDefaultNightMode",
            "isDarkTheme",
            "Configuration",
            "nightMode",
        ],
        "trigger_indicators": ["UI_MODE_NIGHT", "isDarkTheme"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Dark mode preference tracking — night mode state transmitted to "
        "servers as part of analytics, contributing to user fingerprint",
        "remediation": "Do not include UI mode in analytics payloads; randomize "
        "or omit dark/light preference from server-sent data",
    },
    "font_scale_fingerprint": {
        "indicators": [
            "fontScale",
            "Configuration",
            "DisplayMetrics",
            "scaledDensity",
            "textSize",
            "sp",
            "adjustFontScale",
        ],
        "trigger_indicators": ["fontScale", "scaledDensity"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Font scale fingerprinting — font scale/display size settings "
        "reveal accessibility preferences, creating a persistent fingerprint "
        "across app installations",
        "remediation": "Do not transmit fontScale or display metrics to servers; "
        "use standard sp units without reading system font scale for analytics",
    },
    "display_density_fingerprint": {
        "indicators": [
            "DisplayMetrics",
            "densityDpi",
            "density",
            "xdpi",
            "ydpi",
            "widthPixels",
            "heightPixels",
            "getRealMetrics",
        ],
        "trigger_indicators": ["DisplayMetrics", "densityDpi"],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Display density/resolution fingerprinting — exact display metrics "
        "(DPI, resolution, physical size) uniquely identify device hardware",
        "remediation": "Avoid sending exact display metrics in analytics; use bucketed "
        "device categories (small/medium/large) instead of exact values",
    },
    "locale_accent_tracking": {
        "indicators": [
            "Locale",
            "getDefault",
            "LocaleList",
            "perAppLocale",
            "setApplicationLocales",
            "accent",
            "colorAccent",
        ],
        "trigger_indicators": ["Locale", "LocaleList"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Locale and accent color tracking — per-app locale combined with "
        "system accent color creates a unique user preference fingerprint",
        "remediation": "Use locale only for UI rendering; do not include locale/accent "
        "in server analytics; respect system locale without exfiltrating it",
    },
}


@tool("audit_dynamic_theming_fingerprint", args_schema=DynamicThemingInput)
@standardize_tool_output
def audit_dynamic_theming_fingerprint(apk_path: str = "") -> Dict[str, Any]:
    """
    Dynamic Color/Material You指纹追踪审计 (C132).

    检测维度:
    - 壁纸颜色提取指纹(WallpaperColors)
    - Dynamic Color方案唯一标识
    - 运行时主题覆盖注入(ThemeOverlay)
    - 暗色模式偏好追踪
    - 字体缩放指纹(fontScale)
    - 显示密度/分辨率指纹(DisplayMetrics)
    - 语言区域+强调色追踪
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

    has_theming = any(
        p in dex_data
        for p in [
            "DynamicColors",
            "WallpaperColors",
            "ThemeOverlay",
            "MaterialTheme",
            "dynamicLightColorScheme",
            "UI_MODE_NIGHT",
            "fontScale",
            "DisplayMetrics",
        ]
    )

    if not has_theming:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_dynamic_theming": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_THEMING_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _THEMING_PATTERNS.items():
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
    if "privacyPolicy" in dex_data or "GDPR" in dex_data:
        safe_patterns.append("privacy_policy_present")
    if "anonymize" in dex_data or "bucketed" in dex_data:
        safe_patterns.append("data_anonymization")
    if "doNotTrack" in dex_data or "optOut" in dex_data:
        safe_patterns.append("tracking_opt_out")
    if "staticColorScheme" in dex_data or "fixedTheme" in dex_data:
        safe_patterns.append("static_color_fallback")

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
        rem = _THEMING_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_dynamic_theming": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_THEMING_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES:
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
    ArtifactRegistry.register("audit_dynamic_theming_fingerprint", output)
    return output
