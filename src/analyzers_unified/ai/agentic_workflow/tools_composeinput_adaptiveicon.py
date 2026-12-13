#!/usr/bin/env python3
"""
Compose Input Security + Adaptive Icon Phishing (iter47 C135 + C136)
=====================================================================
- audit_compose_input_security: Jetpack Compose手势/输入安全审计 (C135)
- audit_adaptive_icon_phishing: Adaptive Icon仿冒/伪装审计 (C136)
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

# Backend integration: APK analyzer + ARSC parser (Batch2)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.arsc_parser import ResourceEntry

    _HAS_ARSC_PARSER = True
except ImportError:
    _HAS_ARSC_PARSER = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool


# =============================================================================
# C135: audit_compose_input_security
# =============================================================================


class ComposeInputSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_COMPOSE_INPUT_PATTERNS: Dict[str, Dict[str, Any]] = {
    "clickable_modifier_hijack": {
        "indicators": [
            "Modifier",
            "clickable",
            "combinedClickable",
            "onClick",
            "pointerInput",
            "detectTapGestures",
            "InteractionSource",
        ],
        "trigger_indicators": ["clickable", "combinedClickable", "detectTapGestures"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Compose clickable modifier hijack — overlapping clickable modifiers "
        "may intercept tap events intended for security-critical UI elements "
        "(login buttons, payment confirmations)",
        "remediation": "Ensure security-critical clickable composables have highest z-order; "
        "validate click source in onClick handlers; use semantics for a11y click",
    },
    "gesture_input_injection": {
        "indicators": [
            "pointerInput",
            "awaitPointerEventScope",
            "PointerEvent",
            "PointerInputChange",
            "detectDragGestures",
            "forEachGesture",
            "consume",
        ],
        "trigger_indicators": ["pointerInput", "awaitPointerEventScope"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Compose gesture input injection — raw pointer event handling "
        "without validation enables synthetic gesture injection to bypass "
        "UI-based security controls (pattern locks, gesture authentication)",
        "remediation": "Validate gesture timing and velocity; check isConsumed flag; "
        "use high-level gesture APIs instead of raw pointer events",
    },
    "keyboard_input_interception": {
        "indicators": [
            "TextField",
            "OutlinedTextField",
            "BasicTextField",
            "onValueChange",
            "visualTransformation",
            "keyboardOptions",
            "KeyboardType",
        ],
        "trigger_indicators": ["TextField", "BasicTextField"],
        "min_matches": 3,
        # c79 FP 判定（同族第 6 例回调模式）: onValueChange 是 Compose
        # 标准状态回调（所有 TextField 必有）, 存在≠拦截点——降级 medium
        # 并要求密码特征（PasswordVisualTransformation/KeyboardType.Password）
        # 才升 high（c75 Moch FP 抽样第九批产出）
        "severity": "medium",
        "cwe": "CWE-522",
        "description": "Compose TextField input interception — password/sensitive text field "
        "with onValueChange callback may expose keystrokes to observers "
        "or state management systems (ViewModel, StateFlow)",
        "remediation": "Use PasswordVisualTransformation for password fields; clear "
        "TextField state after sensitive input; avoid logging onValueChange",
    },
    "focus_manipulation": {
        "indicators": [
            "FocusRequester",
            "focusRequester",
            "requestFocus",
            "onFocusChanged",
            "FocusManager",
            "moveFocus",
            "clearFocus",
        ],
        "trigger_indicators": ["FocusRequester", "requestFocus"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Compose focus manipulation — programmatic focus changes can redirect "
        "user input to malicious composables, capturing text intended for "
        "legitimate input fields",
        "remediation": "Validate focus transitions for security-critical inputs; "
        "prevent programmatic focus steal during authentication flows",
    },
    "scroll_state_fingerprint": {
        "indicators": [
            "LazyListState",
            "rememberLazyListState",
            "firstVisibleItemIndex",
            "scrollToItem",
            "LazyColumn",
            "LazyRow",
            "ScrollState",
        ],
        "trigger_indicators": ["LazyListState", "firstVisibleItemIndex"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Compose scroll state fingerprinting — LazyList scroll position "
        "and visible items tracked for analytics, revealing user browsing "
        "patterns and content preferences",
        "remediation": "Do not transmit scroll positions to analytics; use aggregated "
        "engagement metrics instead of exact scroll offsets",
    },
    "bottom_sheet_data_exposure": {
        "indicators": [
            "BottomSheet",
            "ModalBottomSheet",
            "SheetState",
            "rememberModalBottomSheetState",
            "show",
            "hide",
            "sheetContent",
        ],
        "trigger_indicators": ["BottomSheet", "ModalBottomSheet"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Compose BottomSheet data exposure — modal bottom sheet content "
        "may remain in composition after dismissal, exposing sensitive data "
        "in memory and accessibility tree",
        "remediation": "Clear sensitive BottomSheet content on hide; use remember with "
        "key to force recomposition; remove from accessibility on dismiss",
    },
    "dialog_overlay_attack": {
        "indicators": [
            "Dialog",
            "AlertDialog",
            "DialogProperties",
            "dismissOnClickOutside",
            "dismissOnBackPress",
            "usePlatformDefaultWidth",
            "decorFitsSystemWindows",
        ],
        "trigger_indicators": ["Dialog", "AlertDialog"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-1021",
        "description": "Compose Dialog overlay attack — dialogs with dismissOnClickOutside "
        "may be overlaid by malicious UI, tricking users into confirming "
        "actions on hidden dialogs underneath overlays",
        "remediation": "Set dismissOnClickOutside=false for security-critical dialogs; "
        "verify dialog visibility before processing confirmations",
    },
}


@tool("audit_compose_input_security", args_schema=ComposeInputSecurityInput)
@standardize_tool_output
def audit_compose_input_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Jetpack Compose手势/输入安全审计 (C135).

    检测维度:
    - Clickable Modifier劫持(点击事件拦截)
    - Gesture输入注入(原始指针事件操纵)
    - TextField键盘输入拦截(密码泄漏)
    - Focus焦点操纵(输入重定向)
    - 滚动状态指纹(LazyList位置追踪)
    - BottomSheet数据暴露(关闭后残留)
    - Dialog覆盖攻击(点击劫持)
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

    has_compose_input = any(
        p in dex_data
        for p in [
            "Modifier",
            "clickable",
            "pointerInput",
            "TextField",
            "BasicTextField",
            "FocusRequester",
            "BottomSheet",
            "Dialog",
        ]
    )

    if not has_compose_input:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_compose_input": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_COMPOSE_INPUT_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _COMPOSE_INPUT_PATTERNS.items():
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
    if "PasswordVisualTransformation" in dex_data:
        safe_patterns.append("password_masking")
    if "FLAG_SECURE" in dex_data:
        safe_patterns.append("screenshot_protection")
    if "isConsumed" in dex_data or "consume" in dex_data:
        safe_patterns.append("gesture_consumption_check")
    if "semantics" in dex_data or "testTag" in dex_data:
        safe_patterns.append("accessibility_semantics")

    # c79 FP 判定: keyboard_input_interception 只有在出现密码特征
    # （PasswordVisualTransformation/KeyboardType.Password）时才保留
    # high 语义; 无密码特征的普通 TextField 回调是标准 Compose 模式
    # （已降级 medium）——有 password_masking 时进一步豁免
    if "password_masking" in safe_patterns:
        vulnerabilities = [
            v for v in vulnerabilities if v.get("vulnerability") != "keyboard_input_interception"
        ]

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
        rem = _COMPOSE_INPUT_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_compose_input": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_COMPOSE_INPUT_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_APK_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                output.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                output["backend_enhanced"] = True
        except Exception:
            pass

    # === R36 Backend Enrichment: ARSCParser资源解析增强 ===
    if _HAS_ARSC_PARSER:
        try:
            # ARSC解析器用于提取资源定义和icon配置
            from src.analyzers_unified.formats.apk.arsc_parser import ARSCParser

            parser = ARSCParser()
            resource_data = parser.parse_apk_resources(apk_path)
            if resource_data:
                output["arsc_enrichment"] = {
                    "available": True,
                    "resources": (
                        resource_data
                        if isinstance(resource_data, (dict, list))
                        else str(resource_data)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"ARSCParser enrichment failed: {e}")

    ArtifactRegistry.register("audit_compose_input_security", output)
    return output


# =============================================================================
# C136: audit_adaptive_icon_phishing
# =============================================================================


class AdaptiveIconInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_ICON_PATTERNS: Dict[str, Dict[str, Any]] = {
    "icon_masquerade": {
        "indicators": [
            "ic_launcher",
            "adaptive-icon",
            "foreground",
            "background",
            "mipmap",
            "anydpi",
            "drawable",
        ],
        "trigger_indicators": ["adaptive-icon", "ic_launcher"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Adaptive icon masquerade — app uses adaptive icon layers that may "
        "imitate system apps or trusted brands (banking, payment) to phish "
        "user credentials via app launcher disguise",
        "remediation": "Verify icon similarity against known brand assets during review; "
        "implement icon hash comparison in app store scanning pipeline",
    },
    "dynamic_icon_change": {
        "indicators": [
            "setComponentEnabledSetting",
            "activity-alias",
            "COMPONENT_ENABLED_STATE",
            "PackageManager",
            "DONT_KILL_APP",
            "icon",
        ],
        "trigger_indicators": ["setComponentEnabledSetting", "activity-alias"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Dynamic icon change — app uses activity-alias with "
        "setComponentEnabledSetting to change its launcher icon at runtime, "
        "potentially switching to a phishing icon after installation",
        "remediation": "Flag apps using dynamic icon switching; monitor "
        "setComponentEnabledSetting calls; restrict activity-alias icon changes",
    },
    "monochrome_icon_abuse": {
        "indicators": [
            "monochrome",
            "adaptive-icon",
            "android:monochrome",
            "themed_icon",
            "icon_background",
            "material_you",
            "vector",
        ],
        "trigger_indicators": ["monochrome", "themed_icon"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Monochrome themed icon abuse — Material You monochrome icon layer "
        "can be crafted to blend with system icons, making malicious app "
        "appear as a system utility in themed launchers",
        "remediation": "Verify monochrome icon distinctiveness; ensure app icons do not "
        "match system utility icon patterns when themed",
    },
    "launcher_shortcut_icon_spoof": {
        "indicators": [
            "ShortcutManager",
            "ShortcutInfo",
            "setIcon",
            "Icon.createWithBitmap",
            "Icon.createWithResource",
            "addDynamicShortcuts",
            "pushDynamicShortcut",
        ],
        "trigger_indicators": ["ShortcutManager", "setIcon"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Launcher shortcut icon spoofing — dynamic shortcuts created with "
        "custom icons mimicking system apps or banking apps, displayed "
        "directly on home screen as phishing vectors",
        "remediation": "Validate shortcut icon content against known brand assets; "
        "restrict shortcut creation to verified app contexts",
    },
    "notification_icon_phishing": {
        "indicators": [
            "NotificationCompat",
            "setSmallIcon",
            "setLargeIcon",
            "NotificationChannel",
            "Builder",
            "setContentTitle",
            "setContentText",
        ],
        "trigger_indicators": ["setSmallIcon", "setLargeIcon"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Notification icon phishing — notifications with spoofed icons "
        "and misleading titles/content mimic system or banking notifications "
        "to trick users into providing credentials",
        "remediation": "Verify notification icon matches app's own icon; flag apps "
        "using system-like notification icons; validate notification content",
    },
    "app_label_spoofing": {
        "indicators": [
            "android:label",
            "application",
            "activity",
            "setTitle",
            "setTaskDescription",
            "ActivityInfo",
            "loadLabel",
        ],
        "trigger_indicators": ["android:label", "setTaskDescription"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "App label spoofing — app name/label set to imitate trusted apps "
        "in task switcher and settings, combined with icon spoofing creates "
        "convincing phishing package",
        "remediation": "Check app label similarity to known apps; verify label consistency "
        "across manifest declarations; flag label changes at runtime",
    },
    "splash_screen_mimicry": {
        "indicators": [
            "SplashScreen",
            "installSplashScreen",
            "setKeepOnScreenCondition",
            "windowSplashScreen",
            "splashScreenTheme",
            "postSplashScreenTheme",
        ],
        "trigger_indicators": ["SplashScreen", "installSplashScreen"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Splash screen mimicry — custom splash screen designed to imitate "
        "another app's loading screen, creating false sense of app identity "
        "during credential entry",
        "remediation": "Verify splash screen branding matches app package identity; "
        "flag extended splash screen durations used for phishing flows",
    },
}


@tool("audit_adaptive_icon_phishing", args_schema=AdaptiveIconInput)
@standardize_tool_output
def audit_adaptive_icon_phishing(apk_path: str = "") -> Dict[str, Any]:
    """
    Adaptive Icon仿冒/伪装审计 (C136).

    检测维度:
    - 自适应图标伪装(品牌模仿)
    - 动态图标更换(运行时切换)
    - Monochrome主题图标滥用
    - 快捷方式图标欺骗
    - 通知图标钓鱼
    - 应用名称伪装(Label Spoofing)
    - 启动屏幕模仿(Splash Screen)
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = ""
    resource_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
                elif entry.endswith(".xml") or entry.startswith("res/"):
                    try:
                        raw = zf.read(entry)
                        resource_data += raw.decode("utf-8", errors="ignore")
                    except Exception:
                        pass
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    combined_data = dex_data + resource_data

    has_icon_features = any(
        p in combined_data
        for p in [
            "adaptive-icon",
            "ic_launcher",
            "setComponentEnabledSetting",
            "ShortcutManager",
            "SplashScreen",
            "monochrome",
            "activity-alias",
            "NotificationCompat",
        ]
    )

    if not has_icon_features:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "has_icon_features": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_ICON_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _ICON_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        trigger = pattern_info.get("trigger_indicators", [])

        matches = sum(1 for ind in indicators if ind in combined_data)
        trigger_present = any(t in combined_data for t in trigger) if trigger else True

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
    if "play_store_listing" in combined_data or "verified_publisher" in combined_data:
        safe_patterns.append("verified_publisher")
    if "signatureCheck" in combined_data or "PackageManager" in combined_data:
        safe_patterns.append("package_identity_check")
    if "brandAsset" in combined_data or "trademark" in combined_data:
        safe_patterns.append("brand_asset_validation")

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
        rem = _ICON_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "has_icon_features": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_ICON_PATTERNS),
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
    ArtifactRegistry.register("audit_adaptive_icon_phishing", output)
    return output
