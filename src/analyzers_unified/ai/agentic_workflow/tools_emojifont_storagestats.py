#!/usr/bin/env python3
"""
EmojiCompat/Downloadable Font Security + StorageStats Leak (iter51 C143 + C144)
================================================================================
- audit_emoji_font_security: EmojiCompat/可下载字体安全审计 (C143)
- audit_storage_stats_leak: StorageStats存储信息泄露审计 (C144)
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
# C143: audit_emoji_font_security
# =============================================================================


class EmojiFontSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_EMOJI_FONT_PATTERNS: Dict[str, Dict[str, Any]] = {
    "downloadable_font_mitm": {
        "indicators": [
            "FontRequest",
            "FontsContractCompat",
            "fetchFonts",
            "FontFamilyResult",
            "FontInfo",
            "getUri",
            "FontProvider",
        ],
        "trigger_indicators": ["FontRequest", "FontsContractCompat"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-494",
        "description": "Downloadable font MITM — font requests to FontProvider can be "
        "intercepted or redirected to serve malformed font files containing "
        "exploit payloads targeting font rendering engine vulnerabilities",
        "remediation": "Verify font provider certificate chain; use bundled fonts for "
        "security-critical UI; implement font file integrity validation",
    },
    "emoji_compat_injection": {
        "indicators": [
            "EmojiCompat",
            "init",
            "EmojiCompat.Config",
            "BundledEmojiCompatConfig",
            "FontRequestEmojiCompatConfig",
            "setMetadataLoadStrategy",
            "LOAD_STRATEGY_MANUAL",
        ],
        "trigger_indicators": ["EmojiCompat", "init"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-494",
        "description": "EmojiCompat initialization injection — custom EmojiCompat config "
        "using FontRequestEmojiCompatConfig loads emoji metadata from external "
        "font provider, vulnerable to supply chain attacks on emoji rendering",
        "remediation": "Use BundledEmojiCompatConfig instead of downloadable config; "
        "verify emoji metadata integrity; implement fallback rendering",
    },
    "font_provider_spoof": {
        "indicators": [
            "FontProvider",
            "authority",
            "package",
            "certificates",
            "FontsContract",
            "getFont",
            "addFontFamily",
        ],
        "trigger_indicators": ["FontProvider", "authority"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-290",
        "description": "Font provider spoofing — custom FontProvider authority declarations "
        "can be spoofed to intercept font requests, serving malicious font "
        "files that exploit rendering engine memory corruption vulnerabilities",
        "remediation": "Restrict FontProvider queries to Google Play Services; verify "
        "provider package signature; implement certificate pinning for fonts",
    },
    "glyph_rendering_exploit": {
        "indicators": [
            "Typeface",
            "createFromAsset",
            "createFromFile",
            "Builder",
            "setWeight",
            "setItalic",
            "Paint.setTypeface",
        ],
        "trigger_indicators": ["Typeface", "createFromFile"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-120",
        "description": "Glyph rendering exploit — loading Typeface from untrusted file "
        "source can trigger buffer overflow in font parsing engine (FreeType, "
        "HarfBuzz), enabling remote code execution via crafted font files",
        "remediation": "Only load fonts from trusted app assets; validate font file format "
        "before loading; use Typeface.Builder with strict format checking",
    },
    "font_cache_poisoning": {
        "indicators": [
            "Typeface",
            "FontFamily",
            "addFont",
            "freeze",
            "registerGenericFamily",
            "SystemFonts",
            "getAvailableFonts",
        ],
        "trigger_indicators": ["FontFamily", "addFont"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-345",
        "description": "Font cache poisoning — manipulating font family registration "
        "to replace system fonts with lookalike fonts containing homoglyph "
        "characters, enabling phishing via visually identical but different text",
        "remediation": "Do not modify system font families; validate font glyph mappings; "
        "implement homoglyph detection for security-critical text display",
    },
    "emoji_span_tracking": {
        "indicators": [
            "EmojiSpan",
            "EmojiCompat",
            "process",
            "hasEmojiGlyph",
            "getEmojiMatch",
            "getLoadState",
            "registerInitCallback",
        ],
        "trigger_indicators": ["EmojiSpan", "hasEmojiGlyph"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Emoji span tracking — EmojiCompat processing callbacks reveal "
        "emoji usage patterns in user text, enabling content profiling "
        "based on emotional expression and communication style",
        "remediation": "Do not transmit EmojiCompat processing results to analytics; "
        "process emoji rendering locally without telemetry",
    },
    "variable_font_abuse": {
        "indicators": [
            "FontVariationAxis",
            "getOpenTypeAxisTag",
            "getMinValue",
            "getMaxValue",
            "Typeface.Builder",
            "setFontVariationSettings",
            "CSS_FONT_VARIATION",
        ],
        "trigger_indicators": ["FontVariationAxis", "setFontVariationSettings"],
        "min_matches": 2,
        "severity": "low",
        "cwe": "CWE-400",
        "description": "Variable font abuse — extreme font variation axis values can "
        "trigger excessive rendering computation, causing UI thread stalls "
        "and denial-of-service through rendering engine resource exhaustion",
        "remediation": "Clamp font variation values to reasonable ranges; implement "
        "rendering timeout for complex font configurations",
    },
}


@tool("audit_emoji_font_security", args_schema=EmojiFontSecurityInput)
@standardize_tool_output
def audit_emoji_font_security(apk_path: str = "") -> Dict[str, Any]:
    """
    EmojiCompat/可下载字体安全审计 (C143).

    检测维度:
    - 可下载字体中间人攻击(恶意字体注入)
    - EmojiCompat初始化注入(外部元数据篡改)
    - FontProvider欺骗(字体请求劫持)
    - Glyph渲染引擎利用(缓冲区溢出)
    - 字体缓存投毒(同形字符钓鱼)
    - Emoji Span追踪(表情使用画像)
    - 可变字体滥用(渲染DoS)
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

    has_emoji_font = any(
        p in dex_data
        for p in [
            "EmojiCompat",
            "FontRequest",
            "FontsContractCompat",
            "FontProvider",
            "Typeface",
            "FontFamily",
            "EmojiSpan",
            "FontVariationAxis",
        ]
    )

    if not has_emoji_font:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_emoji_font": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_EMOJI_FONT_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _EMOJI_FONT_PATTERNS.items():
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
    if "BundledEmojiCompatConfig" in dex_data:
        safe_patterns.append("bundled_emoji_config")
    if "certificates" in dex_data or "verifyCertificate" in dex_data:
        safe_patterns.append("font_certificate_check")
    if "createFromAsset" in dex_data:
        safe_patterns.append("asset_font_loading")
    if "LOAD_STRATEGY_MANUAL" in dex_data:
        safe_patterns.append("manual_load_strategy")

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
        rem = _EMOJI_FONT_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_emoji_font": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_EMOJI_FONT_PATTERNS),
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
    ArtifactRegistry.register("audit_emoji_font_security", output)
    return output


# =============================================================================
# C144: audit_storage_stats_leak
# =============================================================================


class StorageStatsLeakInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_STORAGE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "app_storage_profiling": {
        "indicators": [
            "StorageStatsManager",
            "queryStatsForUid",
            "queryStatsForPackage",
            "StorageStats",
            "getAppBytes",
            "getCacheBytes",
            "getDataBytes",
        ],
        "trigger_indicators": ["StorageStatsManager", "queryStatsForUid"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "App storage profiling — StorageStatsManager queries reveal "
        "per-app storage consumption (app size, data, cache) enabling "
        "inference of installed apps, usage intensity, and content type",
        "remediation": "Restrict StorageStatsManager queries to own UID; do not query "
        "other apps' storage stats; implement USAGE_STATS permission check",
    },
    "external_storage_enumeration": {
        "indicators": [
            "StorageStatsManager",
            "queryExternalStatsForUser",
            "ExternalStorageStats",
            "getTotalBytes",
            "getAudioBytes",
            "getVideoBytes",
            "getImageBytes",
        ],
        "trigger_indicators": ["queryExternalStatsForUser", "ExternalStorageStats"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "External storage enumeration — queryExternalStatsForUser reveals "
        "media content distribution (audio/video/image bytes) on device, "
        "enabling profiling of user media consumption habits",
        "remediation": "Do not query external storage stats for analytics; limit to "
        "storage management functionality; require explicit user consent",
    },
    "storage_volume_fingerprint": {
        "indicators": [
            "StorageManager",
            "getStorageVolumes",
            "StorageVolume",
            "getDescription",
            "getUuid",
            "isPrimary",
            "isRemovable",
        ],
        "trigger_indicators": ["getStorageVolumes", "StorageVolume"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Storage volume fingerprinting — enumerating StorageVolumes reveals "
        "device configuration (SD card presence, UUID, partition layout) "
        "creating persistent device fingerprint across app reinstalls",
        "remediation": "Do not collect volume UUIDs for fingerprinting; use volume info "
        "only for storage path resolution; avoid transmitting volume details",
    },
    "free_space_tracking": {
        "indicators": [
            "StorageManager",
            "getFreeBytes",
            "getTotalBytes",
            "getAllocatableBytes",
            "allocateBytes",
            "UUID_DEFAULT",
            "getUsableSpace",
        ],
        "trigger_indicators": ["getFreeBytes", "getAllocatableBytes"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Free space tracking — periodic free space queries reveal device "
        "storage consumption patterns over time, correlating with app "
        "installations, media downloads, and user activity",
        "remediation": "Query free space only when needed for write operations; "
        "do not persist space snapshots; avoid transmitting storage levels",
    },
    "cache_quota_abuse": {
        "indicators": [
            "StorageManager",
            "getCacheQuotaBytes",
            "getCacheSizeBytes",
            "setCacheBehaviorGroup",
            "setCacheBehaviorTombstone",
            "getCacheDir",
            "getExternalCacheDir",
        ],
        "trigger_indicators": ["getCacheQuotaBytes", "setCacheBehaviorGroup"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Cache quota abuse — manipulating cache behavior flags to claim "
        "excessive cache quotas, preventing other apps from caching and "
        "degrading overall device performance as storage fills",
        "remediation": "Respect system cache eviction policies; do not override cache "
        "behavior flags; implement proper cache size management",
    },
    "storage_intent_leak": {
        "indicators": [
            "ACTION_MANAGE_STORAGE",
            "ACTION_CLEAR_APP_CACHE",
            "EXTRA_UUID",
            "EXTRA_REQUESTED_BYTES",
            "StorageManager",
            "requestFreeBytes",
        ],
        "trigger_indicators": ["ACTION_MANAGE_STORAGE", "ACTION_CLEAR_APP_CACHE"],
        "min_matches": 2,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Storage management intent leak — broadcasting storage management "
        "intents reveals app's storage pressure state and requested cleanup "
        "amounts to other apps monitoring these broadcasts",
        "remediation": "Handle storage pressure internally; use directed intents for "
        "storage management; avoid broadcasting storage cleanup requests",
    },
    "disk_stats_provider_query": {
        "indicators": [
            "DiskStatsFileLogger",
            "getRecentPerf",
            "getDiskStats",
            "getBlockDeviceName",
            "getRecentSectors",
            "ioStats",
        ],
        "trigger_indicators": ["DiskStatsFileLogger", "getDiskStats"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Disk stats provider query — accessing disk performance statistics "
        "reveals I/O patterns, storage device type (eMMC, UFS, NVMe), and "
        "read/write workload characteristics for hardware fingerprinting",
        "remediation": "Do not access disk performance stats for analytics; restrict "
        "access to device management apps; implement access controls",
    },
}


@tool("audit_storage_stats_leak", args_schema=StorageStatsLeakInput)
@standardize_tool_output
def audit_storage_stats_leak(apk_path: str = "") -> Dict[str, Any]:
    """
    StorageStats存储信息泄露审计 (C144).

    检测维度:
    - App存储画像(安装/使用量推断)
    - 外部存储枚举(媒体消费习惯)
    - 存储卷指纹(设备硬件识别)
    - 可用空间追踪(活动模式推断)
    - 缓存配额滥用(资源耗尽DoS)
    - 存储Intent泄露(存储压力暴露)
    - 磁盘统计查询(硬件指纹)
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

    has_storage_stats = any(
        p in dex_data
        for p in [
            "StorageStatsManager",
            "StorageStats",
            "StorageVolume",
            "getFreeBytes",
            "getAllocatableBytes",
            "getCacheQuotaBytes",
            "ACTION_MANAGE_STORAGE",
            "DiskStatsFileLogger",
        ]
    )

    if not has_storage_stats:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_storage_stats": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_STORAGE_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _STORAGE_PATTERNS.items():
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
    if "PACKAGE_USAGE_STATS" in dex_data:
        safe_patterns.append("usage_stats_permission")
    if "ownUid" in dex_data or "getCallingUid" in dex_data:
        safe_patterns.append("own_uid_check")
    if "clearCache" in dex_data or "trimMemory" in dex_data:
        safe_patterns.append("cache_cleanup")
    if "deleteFile" in dex_data or "evict" in dex_data:
        safe_patterns.append("storage_eviction")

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
        rem = _STORAGE_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_storage_stats": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_STORAGE_PATTERNS),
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
    ArtifactRegistry.register("audit_storage_stats_leak", output)
    return output
