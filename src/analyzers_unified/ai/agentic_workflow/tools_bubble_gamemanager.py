#!/usr/bin/env python3
"""
Notification Bubbles Security + Game Manager Security (iter49 C139 + C140)
==========================================================================
- audit_notification_bubbles: Notification Bubbles数据暴露/劫持审计 (C139)
- audit_game_manager_security: Game Manager/GameState安全审计 (C140)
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
# C139: audit_notification_bubbles
# =============================================================================


class NotificationBubblesInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_BUBBLE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "bubble_content_exposure": {
        "indicators": [
            "BubbleMetadata",
            "setBubbleMetadata",
            "createBubble",
            "Notification.BubbleMetadata",
            "BubbleMetadata.Builder",
            "setIntent",
            "setAutoExpandBubble",
        ],
        "trigger_indicators": ["BubbleMetadata", "setBubbleMetadata"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Notification bubble content exposure — bubble displays sensitive "
        "content (messages, account info) in a floating overlay accessible "
        "outside the app context, visible to screen recording and observers",
        "remediation": "Mask sensitive bubble content when app is backgrounded; implement "
        "FLAG_SECURE on bubble activity; clear bubble content on collapse",
    },
    "bubble_activity_hijack": {
        "indicators": [
            "BubbleMetadata",
            "setIntent",
            "PendingIntent",
            "getActivity",
            "allowEmbedded",
            "resizeableActivity",
            "documentLaunchMode",
        ],
        "trigger_indicators": ["BubbleMetadata", "setIntent", "PendingIntent"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-862",
        "description": "Bubble activity hijack — bubble PendingIntent launches embedded "
        "activity that can be manipulated by overlay attacks, as bubble "
        "activities run in a separate task with reduced security context",
        "remediation": "Use FLAG_IMMUTABLE for bubble PendingIntents; validate caller "
        "in bubble activity onCreate; restrict bubble activity to single task",
    },
    "bubble_shortcut_abuse": {
        "indicators": [
            "ShortcutInfo",
            "setLongLived",
            "ShortcutManager",
            "addDynamicShortcuts",
            "BubbleMetadata",
            "setShortcutId",
            "isLongLived",
        ],
        "trigger_indicators": ["setLongLived", "BubbleMetadata"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Bubble shortcut abuse — long-lived shortcuts bound to bubbles "
        "persist notification bubbles indefinitely, maintaining overlay "
        "presence for persistent data monitoring or phishing",
        "remediation": "Limit bubble shortcut lifetime; implement expiry for long-lived "
        "shortcuts; require user re-authorization for persistent bubbles",
    },
    "bubble_overflow_tracking": {
        "indicators": [
            "canBubble",
            "areBubblesAllowed",
            "BUBBLE_PREFERENCE",
            "NotificationManager",
            "areNotificationsEnabled",
            "getBubblePreference",
            "IMPORTANCE_DEFAULT",
        ],
        "trigger_indicators": ["canBubble", "areBubblesAllowed"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-359",
        "description": "Bubble overflow tracking — querying bubble permission status and "
        "notification channel configuration reveals user notification "
        "preferences and app engagement patterns",
        "remediation": "Do not transmit bubble preference status to analytics; use "
        "bubble status only for local UI decisions",
    },
    "bubble_auto_expand_phish": {
        "indicators": [
            "setAutoExpandBubble",
            "setSuppressNotification",
            "BubbleMetadata",
            "setDesiredHeight",
            "setDesiredHeightResId",
            "Builder",
        ],
        "trigger_indicators": ["setAutoExpandBubble", "setSuppressNotification"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Bubble auto-expand phishing — auto-expanding bubble with suppressed "
        "notification creates full overlay without user initiation, displaying "
        "phishing UI that appears as a legitimate system dialog",
        "remediation": "Never use setAutoExpandBubble(true) for sensitive content; "
        "always show notification alongside bubble; require user tap to expand",
    },
    "bubble_cross_conversation": {
        "indicators": [
            "Person",
            "setShortcutInfo",
            "MessagingStyle",
            "addMessage",
            "setConversationTitle",
            "BubbleMetadata",
            "setIcon",
        ],
        "trigger_indicators": ["Person", "MessagingStyle", "BubbleMetadata"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Bubble cross-conversation leak — messaging-style notifications with "
        "bubbles expose conversation history across bubble instances, "
        "leaking messages from other conversations in shared bubble context",
        "remediation": "Isolate bubble activities per conversation; clear messaging "
        "history on bubble collapse; use separate tasks per conversation",
    },
    "bubble_icon_spoof": {
        "indicators": [
            "BubbleMetadata",
            "setIcon",
            "Icon.createWithBitmap",
            "Icon.createWithResource",
            "createWithAdaptiveBitmap",
            "NotificationCompat",
            "setSmallIcon",
        ],
        "trigger_indicators": ["BubbleMetadata", "setIcon"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "Bubble icon spoofing — custom bubble icons mimic system app "
        "bubbles (messaging, email) to create phishing overlay that users "
        "trust as legitimate system notification",
        "remediation": "Validate bubble icon against app's own icon set; flag bubbles "
        "using icons similar to system or banking apps",
    },
}


@tool("audit_notification_bubbles", args_schema=NotificationBubblesInput)
@standardize_tool_output
def audit_notification_bubbles(apk_path: str = "") -> Dict[str, Any]:
    """
    Notification Bubbles数据暴露/劫持审计 (C139).

    检测维度:
    - Bubble内容暴露(敏感数据浮动窗口)
    - Bubble Activity劫持(PendingIntent操纵)
    - Bubble快捷方式滥用(持久化覆盖)
    - Bubble溢出追踪(用户偏好指纹)
    - Bubble自动展开钓鱼(无用户操作弹窗)
    - Bubble跨会话泄露(消息历史共享)
    - Bubble图标伪装(系统通知模仿)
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

    has_bubbles = any(
        p in dex_data
        for p in [
            "BubbleMetadata",
            "setBubbleMetadata",
            "canBubble",
            "areBubblesAllowed",
            "setAutoExpandBubble",
            "BUBBLE_PREFERENCE",
            "createBubble",
        ]
    )

    if not has_bubbles:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_bubbles": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_BUBBLE_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _BUBBLE_PATTERNS.items():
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
        safe_patterns.append("bubble_screenshot_protection")
    if "FLAG_IMMUTABLE" in dex_data:
        safe_patterns.append("immutable_bubble_intent")
    if "clearBubble" in dex_data or "cancel" in dex_data:
        safe_patterns.append("bubble_cleanup")
    if "areNotificationsEnabled" in dex_data:
        safe_patterns.append("notification_permission_check")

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
        rem = _BUBBLE_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_bubbles": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_BUBBLE_PATTERNS),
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
    ArtifactRegistry.register("audit_notification_bubbles", output)
    return output


# =============================================================================
# C140: audit_game_manager_security
# =============================================================================


class GameManagerSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_GAME_PATTERNS: Dict[str, Dict[str, Any]] = {
    "game_mode_exploit": {
        "indicators": [
            "GameManager",
            "getGameMode",
            "setGameState",
            "GAME_MODE_PERFORMANCE",
            "GAME_MODE_BATTERY",
            "GAME_MODE_STANDARD",
            "GAME_MODE_CUSTOM",
        ],
        "trigger_indicators": ["GameManager", "getGameMode", "setGameState"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Game Mode exploit — GameManager API used to force performance "
        "mode or custom game settings that bypass system thermal/battery "
        "protections, potentially causing device damage or denial of service",
        "remediation": "Validate game mode transitions; respect system mode restrictions; "
        "implement thermal throttling regardless of game mode setting",
    },
    "game_state_data_leak": {
        "indicators": [
            "GameState",
            "GameState.Builder",
            "setIsLoading",
            "setLabel",
            "setQuality",
            "setMode",
            "isLoading",
        ],
        "trigger_indicators": ["GameState", "GameState.Builder"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "GameState data leak — game state labels and quality settings "
        "expose gameplay information (current level, score, player status) "
        "to system services and Game Dashboard, enabling profiling",
        "remediation": "Minimize data in GameState labels; avoid exposing user-specific "
        "information; use generic labels without personal identifiers",
    },
    "game_intervention_bypass": {
        "indicators": [
            "GameManager",
            "getGameModeInfo",
            "isGameModeSupported",
            "GAME_MODE_PERFORMANCE",
            "isDownscalingAllowed",
            "isFpsOverrideAllowed",
            "GameModeInfo",
        ],
        "trigger_indicators": ["GameManager", "getGameModeInfo"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Game intervention bypass — querying game mode capabilities to "
        "detect and circumvent system game interventions (downscaling, "
        "FPS limits), maintaining resource-heavy behavior against policy",
        "remediation": "Do not query game interventions for bypass purposes; cooperate "
        "with system game mode settings; implement adaptive quality",
    },
    "game_session_tracking": {
        "indicators": [
            "GameManager",
            "GameSession",
            "onTransact",
            "getGameSessions",
            "GAME_SERVICE",
            "bindGameService",
            "IGameSession",
        ],
        "trigger_indicators": ["GameSession", "getGameSessions"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "Game session tracking — game session lifecycle tracked via "
        "GameManager service binding, collecting play duration, frequency, "
        "and engagement patterns for behavioral profiling",
        "remediation": "Anonymize game session telemetry; implement session data retention "
        "limits; require user opt-in for session tracking",
    },
    "frame_rate_manipulation": {
        "indicators": [
            "Surface",
            "setFrameRate",
            "getRefreshRate",
            "FRAME_RATE_COMPATIBILITY",
            "Display",
            "getSupportedModes",
            "CHANGE_FRAME_RATE",
        ],
        "trigger_indicators": ["setFrameRate", "FRAME_RATE_COMPATIBILITY"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-400",
        "description": "Frame rate manipulation — forcing high refresh rates via Surface "
        "or Display APIs drains battery excessively and may cause thermal "
        "issues, used as denial-of-service vector against device",
        "remediation": "Respect system frame rate policies; implement adaptive frame rate "
        "based on thermal state; do not force maximum refresh rate",
    },
    "game_overlay_abuse": {
        "indicators": [
            "GameManager",
            "SurfaceControl",
            "Transaction",
            "setLayer",
            "setAlpha",
            "setPosition",
            "SYSTEM_ALERT_WINDOW",
        ],
        "trigger_indicators": ["SurfaceControl", "setLayer"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "Game overlay abuse — SurfaceControl used to create transparent "
        "overlays during gameplay that intercept touch events or display "
        "fake in-game purchase dialogs to steal payment credentials",
        "remediation": "Restrict overlay creation during payment flows; validate surface "
        "layer ordering; implement overlay detection for critical UI",
    },
    "anti_cheat_circumvention": {
        "indicators": [
            "GameManager",
            "SafetyNet",
            "PlayIntegrity",
            "IntegrityManager",
            "requestIntegrityToken",
            "isInsideSecureHardware",
            "attestKey",
        ],
        "trigger_indicators": ["PlayIntegrity", "IntegrityManager"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "Anti-cheat circumvention — integrity verification tokens used "
        "for device attestation can be spoofed or replayed if not properly "
        "validated server-side, undermining anti-cheat protections",
        "remediation": "Validate integrity tokens server-side with nonce; implement "
        "additional behavioral anti-cheat; use hardware attestation keys",
    },
}


@tool("audit_game_manager_security", args_schema=GameManagerSecurityInput)
@standardize_tool_output
def audit_game_manager_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Game Manager/GameState安全审计 (C140).

    检测维度:
    - Game Mode滥用(绕过热保护/电池策略)
    - GameState数据泄露(游戏状态信息暴露)
    - Game Intervention绕过(系统降频对抗)
    - Game Session追踪(行为画像)
    - 帧率操纵(资源耗尽DoS)
    - Game Overlay滥用(游戏内覆盖钓鱼)
    - Anti-Cheat绕过(完整性验证欺骗)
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

    has_game = any(
        p in dex_data
        for p in [
            "GameManager",
            "GameState",
            "GAME_MODE",
            "GameSession",
            "setFrameRate",
            "SurfaceControl",
            "PlayIntegrity",
            "IntegrityManager",
        ]
    )

    if not has_game:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_game_api": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_GAME_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _GAME_PATTERNS.items():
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
    if "ThermalManager" in dex_data or "thermalStatus" in dex_data:
        safe_patterns.append("thermal_awareness")
    if "BATTERY_LOW" in dex_data or "getBatteryLevel" in dex_data:
        safe_patterns.append("battery_monitoring")
    if "serverValidation" in dex_data or "verifyIntegrity" in dex_data:
        safe_patterns.append("server_side_validation")
    if "rateLimit" in dex_data or "throttle" in dex_data:
        safe_patterns.append("frame_rate_throttling")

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
        rem = _GAME_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_game_api": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_GAME_PATTERNS),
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
    ArtifactRegistry.register("audit_game_manager_security", output)
    return output
