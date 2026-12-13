#!/usr/bin/env python3
"""
隐私监控广播接收器审计 + 加密调试符号检测 + GOT/PLT链分析 + 离线支付加密审计
+ DexAOP拦截映射 + JSBridge深度权限审计 (Alipay APK分析系列 P0+P1)
==========================================================================

6 tools (G-03 P0 + G-04~G-08 P1):
  - audit_surveillance_receivers:    审计隐私监控广播接收器（静态Manifest+DEX动态注册扫描）
  - detect_crypto_debug_symbols:     检测Native .so中残留的加密调试函数符号
  - analyze_got_plt_chain:           分析GOT/PLT可写条目的exploit链价值评分
  - audit_offline_payment_crypto:    审计离线支付加密实现（DES/3DES/弱密钥/硬编码种子）
  - map_dex_aop_hooks:               映射DEX级AOP字节码拦截（MethodVisitor/ClassVisitor）
  - deep_audit_jsbridge_acl:         JSBridge权限控制深度审计（permit() null/绕过/intent注入）
"""

import logging
import os
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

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
# Shared constants
# ──────────────────────────────────────────────────────────────

ELF_MAGIC = b"\x7fELF"

# Privacy-sensitive broadcast actions (22 categories from Alipay behavior monitoring)
SURVEILLANCE_ACTIONS: Dict[str, Dict[str, Any]] = {
    # Critical (score=3) - direct user surveillance
    "android.intent.action.PHONE_STATE": {
        "category": "call_monitoring",
        "severity": "critical",
        "score": 3,
    },
    "android.provider.Telephony.SMS_RECEIVED": {
        "category": "sms_monitoring",
        "severity": "critical",
        "score": 3,
    },
    "android.intent.action.NEW_OUTGOING_CALL": {
        "category": "call_monitoring",
        "severity": "critical",
        "score": 3,
    },
    "android.hardware.usb.action.USB_STATE": {
        "category": "device_state",
        "severity": "critical",
        "score": 3,
    },
    # High (score=2) - indirect surveillance
    "android.intent.action.SCREEN_ON": {
        "category": "screen_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.SCREEN_OFF": {
        "category": "screen_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.USER_PRESENT": {
        "category": "screen_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.net.conn.CONNECTIVITY_CHANGE": {
        "category": "network_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.net.wifi.STATE_CHANGE": {
        "category": "network_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.bluetooth.device.action.ACL_CONNECTED": {
        "category": "bluetooth_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.bluetooth.device.action.ACL_DISCONNECTED": {
        "category": "bluetooth_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.HEADSET_PLUG": {
        "category": "device_state",
        "severity": "high",
        "score": 2,
    },
    "android.media.AUDIO_BECOMING_NOISY": {
        "category": "audio_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.BATTERY_CHANGED": {
        "category": "device_state",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.BATTERY_LOW": {
        "category": "device_state",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.AIRPLANE_MODE": {
        "category": "device_state",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.TIME_SET": {
        "category": "time_monitoring",
        "severity": "high",
        "score": 2,
    },
    "android.intent.action.TIMEZONE_CHANGED": {
        "category": "time_monitoring",
        "severity": "high",
        "score": 2,
    },
    # Medium (score=1) - general monitoring
    "android.intent.action.PACKAGE_ADDED": {
        "category": "app_monitoring",
        "severity": "medium",
        "score": 1,
    },
    "android.intent.action.PACKAGE_REMOVED": {
        "category": "app_monitoring",
        "severity": "medium",
        "score": 1,
    },
    "android.intent.action.BOOT_COMPLETED": {
        "category": "persistence",
        "severity": "medium",
        "score": 1,
    },
    "android.intent.action.LOCALE_CHANGED": {
        "category": "device_state",
        "severity": "medium",
        "score": 1,
    },
}

# Dynamic registerReceiver patterns
DYNAMIC_REGISTER_PATTERNS = [
    re.compile(rb"registerReceiver\s*\("),
    re.compile(rb"IntentFilter\s*\("),
    re.compile(rb"addAction\s*\("),
]

# Sensitive API calls in receiver classes
SENSITIVE_APIS = [
    "getSystemService",
    "TelephonyManager",
    "LocationManager",
    "ClipboardManager",
    "SensorManager",
    "AudioManager",
    "CameraManager",
    "WifiManager",
    "BluetoothManager",
    "NotificationManager",
    "KeyguardManager",
    "FingerprintManager",
    "BiometricManager",
    "PackageManager",
    "ActivityManager",
    "ContentResolver",
]

# Data exfiltration patterns
EXFILTRATION_PATTERNS = [
    re.compile(rb"UserTrack|usertrack|user_track", re.IGNORECASE),
    re.compile(rb"analytics|telemetry|beacon", re.IGNORECASE),
    re.compile(rb"uploadLog|sendLog|reportEvent", re.IGNORECASE),
    re.compile(rb"HttpURLConnection|OkHttp|retrofit", re.IGNORECASE),
]


# ──────────────────────────────────────────────────────────────
# Shared helpers
# ──────────────────────────────────────────────────────────────


def _extract_strings(data: bytes, min_len: int = 4, max_count: int = 50000) -> List[str]:
    """Extract printable ASCII strings from binary data."""
    results: List[str] = []
    current: List[int] = []
    for b in data:
        if 0x20 <= b < 0x7F:
            current.append(b)
        else:
            if len(current) >= min_len:
                results.append(bytes(current).decode("ascii", errors="replace"))
                if len(results) >= max_count:
                    break
            current = []
    if current and len(current) >= min_len and len(results) < max_count:
        results.append(bytes(current).decode("ascii", errors="replace"))
    return results


def _read_file_from_apk(
    apk_path: str, inner_path: str, max_size: int = 10 * 1024 * 1024
) -> Optional[bytes]:
    """Read a file from APK archive safely."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            info = zf.getinfo(inner_path)
            if info.file_size > max_size:
                return None
            return zf.read(inner_path)
    except (KeyError, zipfile.BadZipFile, OSError):
        return None


def _list_apk_files(apk_path: str, prefix: str = "", suffix: str = "") -> List[str]:
    """List files in APK matching prefix/suffix."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            return [
                n
                for n in zf.namelist()
                if (not prefix or n.startswith(prefix)) and (not suffix or n.endswith(suffix))
            ]
    except (zipfile.BadZipFile, OSError):
        return []


def _scan_dex_strings(
    apk_path: str, pattern: re.Pattern, max_dex: int = 30
) -> List[Dict[str, str]]:
    """Scan all DEX files for regex pattern matches."""
    hits: List[Dict[str, str]] = []
    dex_files = _list_apk_files(apk_path, suffix=".dex")
    for dex_name in dex_files[:max_dex]:
        data = _read_file_from_apk(apk_path, dex_name)
        if not data:
            continue
        strings = _extract_strings(data, min_len=6)
        for s in strings:
            if pattern.search(s):
                hits.append({"dex": dex_name, "match": s[:200]})
    return hits


# ══════════════════════════════════════════════════════════════
# G-03 (P0): Surveillance Receiver Audit
# ══════════════════════════════════════════════════════════════


class AuditSurveillanceInput(BaseModel):
    """Input for surveillance receiver audit."""

    apk_path: str = Field(..., description="Path to APK file or extracted APK directory")
    include_dynamic: bool = Field(
        True, description="Also scan DEX for dynamic registerReceiver() calls"
    )
    severity_threshold: str = Field(
        "medium", description="Minimum severity to report: critical/high/medium"
    )


@tool("audit_surveillance_receivers", args_schema=AuditSurveillanceInput, return_direct=True)
@standardize_tool_output
def audit_surveillance_receivers(
    apk_path: str,
    include_dynamic: bool = True,
    severity_threshold: str = "medium",
) -> Dict[str, Any]:
    """Audit broadcast receivers for privacy surveillance behavior.

    Combines static AndroidManifest.xml analysis with DEX-level dynamic
    registerReceiver() scanning to detect comprehensive surveillance patterns
    (22 event types including screen state, calls, clipboard, BT, etc.).
    """
    if not os.path.exists(apk_path):
        return {"error": f"Path not found: {apk_path}"}

    is_apk = apk_path.endswith(".apk") and os.path.isfile(apk_path)
    findings: List[Dict[str, Any]] = []
    static_receivers: List[Dict[str, Any]] = []
    dynamic_receivers: List[Dict[str, Any]] = []
    surveillance_score = 0
    categories_seen: Set[str] = set()

    severity_rank = {"critical": 3, "high": 2, "medium": 1}
    min_rank = severity_rank.get(severity_threshold, 1)

    # ── Part A: Static manifest analysis ──
    manifest_data = None
    if is_apk:
        manifest_data = _read_file_from_apk(apk_path, "AndroidManifest.xml")
    else:
        manifest_path = os.path.join(apk_path, "AndroidManifest.xml")
        if os.path.isfile(manifest_path):
            try:
                with open(manifest_path, "rb") as f:
                    manifest_data = f.read()
            except OSError:
                pass

    if manifest_data:
        manifest_text = manifest_data.decode("utf-8", errors="replace")
        # Parse receiver elements
        receiver_pattern = re.compile(
            r"<receiver[^>]*android:name=[\"']([^\"']+)[\"'][^>]*>.*?</receiver>",
            re.DOTALL | re.IGNORECASE,
        )
        for match in receiver_pattern.finditer(manifest_text):
            receiver_name = match.group(1)
            block = match.group(0)
            # Extract intent-filter actions
            action_pattern = re.compile(
                r"<action\s+android:name=[\"']([^\"']+)[\"']",
                re.IGNORECASE,
            )
            actions = action_pattern.findall(block)
            surveillance_actions = []
            receiver_score = 0
            for action in actions:
                if action in SURVEILLANCE_ACTIONS:
                    info = SURVEILLANCE_ACTIONS[action]
                    if severity_rank.get(info["severity"], 0) >= min_rank:
                        surveillance_actions.append(
                            {
                                "action": action,
                                "category": info["category"],
                                "severity": info["severity"],
                                "score": info["score"],
                            }
                        )
                        receiver_score += info["score"]
                        categories_seen.add(info["category"])

            if surveillance_actions:
                exported = 'android:exported="true"' in block or 'android:exported="True"' in block
                static_receivers.append(
                    {
                        "receiver": receiver_name,
                        "actions": surveillance_actions,
                        "exported": exported,
                        "score": receiver_score,
                    }
                )
                surveillance_score += receiver_score

    # Also scan binary manifest for action strings (compiled XML)
    if manifest_data and not manifest_data.startswith(b"<?xml"):
        # Binary XML - scan for action strings directly
        for action_str, info in SURVEILLANCE_ACTIONS.items():
            if severity_rank.get(info["severity"], 0) < min_rank:
                continue
            if (
                action_str.encode("utf-8") in manifest_data
                or action_str.encode("utf-16-le") in manifest_data
            ):
                # Check if not already found via text parsing
                already_found = any(
                    any(a["action"] == action_str for a in r["actions"]) for r in static_receivers
                )
                if not already_found:
                    static_receivers.append(
                        {
                            "receiver": "(binary_manifest)",
                            "actions": [{"action": action_str, **info}],
                            "exported": False,
                            "score": info["score"],
                        }
                    )
                    surveillance_score += info["score"]
                    categories_seen.add(info["category"])

    # ── Part B: Dynamic registerReceiver() scanning ──
    if include_dynamic and is_apk:
        dex_files = _list_apk_files(apk_path, suffix=".dex")
        for dex_name in dex_files[:30]:
            data = _read_file_from_apk(apk_path, dex_name)
            if not data:
                continue
            strings = _extract_strings(data, min_len=8)
            # Find registerReceiver calls
            has_register = any("registerReceiver" in s for s in strings)
            if not has_register:
                continue

            # Find surveillance action strings in same DEX
            dex_actions: List[Dict[str, Any]] = []
            for s in strings:
                for action_str, info in SURVEILLANCE_ACTIONS.items():
                    if action_str in s and severity_rank.get(info["severity"], 0) >= min_rank:
                        dex_actions.append({"action": action_str, "context": s[:150], **info})
                        categories_seen.add(info["category"])

            # Find sensitive API usage
            sensitive_apis_found = [api for api in SENSITIVE_APIS if any(api in s for s in strings)]

            if dex_actions:
                dynamic_receivers.append(
                    {
                        "dex": dex_name,
                        "has_register_receiver": True,
                        "surveillance_actions": dex_actions,
                        "sensitive_apis": sensitive_apis_found[:20],
                        "action_count": len(dex_actions),
                    }
                )
                surveillance_score += sum(a.get("score", 1) for a in dex_actions)

    # ── Part C: Data exfiltration pattern detection ──
    exfiltration_hits: List[Dict[str, str]] = []
    if is_apk:
        dex_files = _list_apk_files(apk_path, suffix=".dex")
        for dex_name in dex_files[:10]:
            data = _read_file_from_apk(apk_path, dex_name)
            if not data:
                continue
            for pat in EXFILTRATION_PATTERNS:
                for m in pat.finditer(data[:5_000_000]):
                    ctx_start = max(0, m.start() - 30)
                    ctx_end = min(len(data), m.end() + 30)
                    context = data[ctx_start:ctx_end].decode("ascii", errors="replace")
                    exfiltration_hits.append({"dex": dex_name, "match": context[:200]})
                    if len(exfiltration_hits) >= 50:
                        break

    # ── Build findings ──
    risk_level = "low"
    if surveillance_score >= 20:
        risk_level = "critical"
    elif surveillance_score >= 10:
        risk_level = "high"
    elif surveillance_score >= 5:
        risk_level = "medium"

    for rec in static_receivers:
        findings.append(
            {
                "type": "static_surveillance_receiver",
                "receiver": rec["receiver"],
                "actions": rec["actions"],
                "exported": rec.get("exported", False),
                "score": rec["score"],
            }
        )

    for drec in dynamic_receivers:
        findings.append(
            {
                "type": "dynamic_surveillance_receiver",
                "dex": drec["dex"],
                "actions": drec["surveillance_actions"][:20],
                "sensitive_apis": drec["sensitive_apis"],
            }
        )

    result = {
        "surveillance_score": surveillance_score,
        "risk_level": risk_level,
        "categories_monitored": sorted(categories_seen),
        "category_count": len(categories_seen),
        "static_receivers": len(static_receivers),
        "dynamic_receivers": len(dynamic_receivers),
        "exfiltration_patterns": len(exfiltration_hits),
        "findings": findings[:50],
        "exfiltration_hits": exfiltration_hits[:20],
        "summary": (
            f"Surveillance score {surveillance_score}: "
            f"{len(static_receivers)} static + {len(dynamic_receivers)} dynamic receivers, "
            f"{len(categories_seen)} categories monitored, "
            f"{len(exfiltration_hits)} exfiltration patterns"
        ),
    }

    ArtifactRegistry.register("audit_surveillance_receivers", result)
    return result


# ══════════════════════════════════════════════════════════════
# G-04 (P1): Crypto Debug Symbol Detection
# ══════════════════════════════════════════════════════════════


class DetectCryptoDebugInput(BaseModel):
    """Input for crypto debug symbol detection."""

    apk_path: str = Field(..., description="Path to APK file or extracted APK directory")
    check_reachability: bool = Field(
        True, description="Check if debug symbols are referenced by PLT (reachability)"
    )


@tool("detect_crypto_debug_symbols", args_schema=DetectCryptoDebugInput, return_direct=True)
@standardize_tool_output
def detect_crypto_debug_symbols(
    apk_path: str,
    check_reachability: bool = True,
) -> Dict[str, Any]:
    """Detect residual cryptographic debug function symbols in native .so files.

    Scans ELF binaries for debug-only crypto symbols (BABASSL_debug,
    get_master_key, bntest_rand, SSL_set_debug, test_rsa, dummy_seed).
    Checks symbol reachability via PLT/GOT references to reduce false positives.
    """
    if not os.path.exists(apk_path):
        return {"error": f"Path not found: {apk_path}"}

    is_apk = apk_path.endswith(".apk") and os.path.isfile(apk_path)

    DEBUG_SYMBOLS = [
        re.compile(rb"BABASSL_debug|babassl_debug", re.IGNORECASE),
        re.compile(rb"get_master_key|SSL_get_master_key"),
        re.compile(rb"bntest_rand|BN_rand_test"),
        re.compile(rb"SSL_set_debug|ssl_set_debug"),
        re.compile(rb"test_rsa|rsa_test|RSA_test"),
        re.compile(rb"dummy_seed|test_seed|debug_seed"),
        re.compile(rb"EVP_test|evp_test_init"),
        re.compile(rb"debug_print_key|print_ssl_key|log_master_secret"),
        re.compile(rb"OPENSSL_debug|openssl_debug_init"),
    ]

    findings: List[Dict[str, Any]] = []

    def _scan_so(so_name: str, data: bytes) -> List[Dict[str, Any]]:
        """Scan a single .so file for debug symbols."""
        if not data.startswith(ELF_MAGIC):
            return []
        hits: List[Dict[str, Any]] = []
        strings = _extract_strings(data, min_len=6, max_count=80000)
        for pat in DEBUG_SYMBOLS:
            for s in strings:
                if pat.search(s.encode("ascii", errors="replace")):
                    reachable = "unknown"
                    if check_reachability:
                        # Simple PLT check: look for symbol in .plt/.rela sections
                        sym_bytes = s.encode("ascii", errors="replace")
                        # Count references to this string in the binary
                        ref_count = data.count(sym_bytes)
                        reachable = "likely" if ref_count > 2 else "unlikely"

                    # Check for debug section presence
                    has_debug_section = b".debug_info" in data or b".debug_line" in data

                    hits.append(
                        {
                            "lib": so_name,
                            "debug_symbol": s[:100],
                            "reachable": reachable,
                            "has_debug_section": has_debug_section,
                            "theoretical_risk": "high" if reachable == "likely" else "medium",
                        }
                    )
        return hits

    if is_apk:
        so_files = _list_apk_files(apk_path, prefix="lib/", suffix=".so")
        for so_name in so_files:
            data = _read_file_from_apk(apk_path, so_name, max_size=50 * 1024 * 1024)
            if data:
                findings.extend(_scan_so(so_name, data))
    else:
        for root, _, files in os.walk(apk_path):
            for fname in files:
                if fname.endswith(".so"):
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, "rb") as f:
                            data = f.read(50 * 1024 * 1024)
                        findings.extend(_scan_so(fname, data))
                    except OSError:
                        pass

    high_risk = [f for f in findings if f.get("theoretical_risk") == "high"]
    result = {
        "total_debug_symbols": len(findings),
        "high_risk_count": len(high_risk),
        "findings": findings[:50],
        "risk_level": "high" if high_risk else ("medium" if findings else "none"),
        "summary": f"Found {len(findings)} crypto debug symbols ({len(high_risk)} high-risk reachable)",
    }
    ArtifactRegistry.register("detect_crypto_debug_symbols", result)
    return result


# ══════════════════════════════════════════════════════════════
# G-05 (P1): GOT/PLT Exploit Chain Analysis
# ══════════════════════════════════════════════════════════════


class AnalyzeGotPltInput(BaseModel):
    """Input for GOT/PLT exploit chain analysis."""

    apk_path: str = Field(..., description="Path to APK file or extracted APK directory")
    score_threshold: int = Field(4, description="Minimum exploit chain score to report")


@tool("analyze_got_plt_chain", args_schema=AnalyzeGotPltInput, return_direct=True)
@standardize_tool_output
def analyze_got_plt_chain(
    apk_path: str,
    score_threshold: int = 4,
) -> Dict[str, Any]:
    """Analyze GOT/PLT writable entries for exploit chain value scoring.

    For each .so without FULL-RELRO, scores writable GOT entries by
    exploit value: system/execve/strcpy → +3, JNI functions → +2, others → +1.
    Only reports libraries with chain score >= threshold.
    """
    if not os.path.exists(apk_path):
        return {"error": f"Path not found: {apk_path}"}

    is_apk = apk_path.endswith(".apk") and os.path.isfile(apk_path)

    HIGH_VALUE_SYMBOLS = {
        "system": 3,
        "execve": 3,
        "execvp": 3,
        "popen": 3,
        "strcpy": 3,
        "strcat": 3,
        "sprintf": 3,
        "gets": 3,
        "SSL_CTX_new": 3,
        "SSL_new": 3,
        "EVP_EncryptInit": 3,
        "dlopen": 3,
        "dlsym": 3,
        "mprotect": 3,
    }
    JNI_PREFIXES = ["Java_", "JNI_OnLoad", "JNI_OnUnload"]

    findings: List[Dict[str, Any]] = []

    def _analyze_elf(so_name: str, data: bytes) -> Optional[Dict[str, Any]]:
        if not data.startswith(ELF_MAGIC) or len(data) < 64:
            return None

        # Check ELF class (32 or 64 bit)
        ei_class = data[4]
        is_64 = ei_class == 2

        # Check for RELRO via PT_GNU_RELRO and DT_BIND_NOW
        has_relro_segment = b"GNU_RELRO" in data or b"\x52\x45\x4c\x52\x4f" in data
        has_bind_now = b"BIND_NOW" in data

        if has_relro_segment and has_bind_now:
            relro = "full"
        elif has_relro_segment:
            relro = "partial"
        else:
            relro = "none"

        if relro == "full":
            return None  # GOT is read-only, no exploit chain

        # Extract symbols to score
        strings = _extract_strings(data, min_len=3, max_count=100000)
        chain_score = 0
        high_value: List[str] = []
        jni_count = 0

        for s in strings:
            if s in HIGH_VALUE_SYMBOLS:
                chain_score += HIGH_VALUE_SYMBOLS[s]
                high_value.append(s)
            elif any(s.startswith(p) for p in JNI_PREFIXES):
                chain_score += 2
                jni_count += 1

        # Add base score for remaining symbols (estimate)
        remaining = max(0, len(strings) - len(high_value) - jni_count)
        chain_score += min(remaining // 100, 5)  # Cap at +5 for generic symbols

        if chain_score >= score_threshold:
            return {
                "lib": so_name,
                "relro": relro,
                "chain_score": chain_score,
                "high_value_symbols": high_value[:20],
                "jni_functions": jni_count,
                "theoretical_risk": "high" if chain_score >= 10 else "medium",
            }
        return None

    if is_apk:
        so_files = _list_apk_files(apk_path, prefix="lib/", suffix=".so")
        for so_name in so_files:
            data = _read_file_from_apk(apk_path, so_name, max_size=50 * 1024 * 1024)
            if data:
                result = _analyze_elf(so_name, data)
                if result:
                    findings.append(result)
    else:
        for root, _, files in os.walk(apk_path):
            for fname in files:
                if fname.endswith(".so"):
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, "rb") as f:
                            data = f.read(50 * 1024 * 1024)
                        result = _analyze_elf(fname, data)
                        if result:
                            findings.append(result)
                    except OSError:
                        pass

    findings.sort(key=lambda x: x.get("chain_score", 0), reverse=True)
    result = {
        "vulnerable_libraries": len(findings),
        "max_chain_score": max((f["chain_score"] for f in findings), default=0),
        "findings": findings[:30],
        "risk_level": (
            "high"
            if any(f.get("chain_score", 0) >= 10 for f in findings)
            else ("medium" if findings else "none")
        ),
        "summary": f"{len(findings)} libraries with GOT overwrite potential (score>={score_threshold})",
    }
    ArtifactRegistry.register("analyze_got_plt_chain", result)
    return result


# ══════════════════════════════════════════════════════════════
# G-06 (P1): Offline Payment Crypto Audit
# ══════════════════════════════════════════════════════════════


class AuditOfflinePaymentInput(BaseModel):
    """Input for offline payment crypto audit."""

    apk_path: str = Field(..., description="Path to APK file or extracted APK directory")


@tool("audit_offline_payment_crypto", args_schema=AuditOfflinePaymentInput, return_direct=True)
@standardize_tool_output
def audit_offline_payment_crypto(apk_path: str) -> Dict[str, Any]:
    """Audit offline payment cryptographic implementation.

    Detects weak crypto in offline payment flows: DES usage, short key lengths,
    hardcoded seeds, and insecure key derivation. Combines DEX string scanning
    with API call pattern analysis (Cipher.getInstance, SecretKeySpec).
    """
    if not os.path.exists(apk_path):
        return {"error": f"Path not found: {apk_path}"}

    is_apk = apk_path.endswith(".apk") and os.path.isfile(apk_path)

    PAYMENT_CRYPTO_PATTERNS = {
        "des_usage": re.compile(r"(?i)(DES/ECB|DES/CBC|DESede|desEncrypt|desDecrypt|macDES)"),
        "weak_key": re.compile(r"(?i)(paymentKeyIndex|offlinePin|offlineKey|staticKey|fixedKey)"),
        "hardcoded_seed": re.compile(
            r"(?i)(hardcodedSeed|defaultSeed|test_key_|demo_key_|0123456789|abcdef)"
        ),
        "cipher_init": re.compile(r"Cipher\.getInstance\([\"']([^\"']+)[\"']\)"),
        "secretkey": re.compile(r"SecretKeySpec\s*\("),
        "key_derivation": re.compile(r"(?i)(PBKDF2|Argon2|bcrypt|SCrypt|SHA256withRSA)"),
    }

    findings: List[Dict[str, Any]] = []

    if is_apk:
        dex_files = _list_apk_files(apk_path, suffix=".dex")
        for dex_name in dex_files[:30]:
            data = _read_file_from_apk(apk_path, dex_name)
            if not data:
                continue
            strings = _extract_strings(data, min_len=4)
            text_blob = "\n".join(strings)

            for pattern_name, pattern in PAYMENT_CRYPTO_PATTERNS.items():
                matches = pattern.findall(text_blob)
                for m in matches[:10]:
                    severity = "high"
                    key_origin = "unknown"
                    if pattern_name == "des_usage":
                        severity = "high"
                    elif pattern_name == "hardcoded_seed":
                        severity = "high"
                        key_origin = "hardcoded"
                    elif pattern_name == "key_derivation":
                        severity = "low"
                        key_origin = "derived"
                    elif pattern_name == "weak_key":
                        severity = "high"
                        key_origin = "hardcoded"

                    findings.append(
                        {
                            "dex": dex_name,
                            "pattern": pattern_name,
                            "match": m if isinstance(m, str) else str(m),
                            "severity": severity,
                            "key_origin": key_origin,
                        }
                    )

        # Also check native libs for crypto patterns
        so_files = _list_apk_files(apk_path, prefix="lib/", suffix=".so")
        for so_name in so_files:
            data = _read_file_from_apk(apk_path, so_name, max_size=50 * 1024 * 1024)
            if not data or not data.startswith(ELF_MAGIC):
                continue
            strings = _extract_strings(data, min_len=4)
            for s in strings:
                if re.search(r"(?i)(DES_ecb_encrypt|DES_cbc_encrypt|DES_set_key)", s):
                    findings.append(
                        {
                            "lib": so_name,
                            "pattern": "native_des",
                            "match": s[:100],
                            "severity": "high",
                            "key_origin": "unknown",
                        }
                    )
                elif re.search(r"(?i)(AES_128|aes_256|EVP_aes)", s):
                    findings.append(
                        {
                            "lib": so_name,
                            "pattern": "native_aes",
                            "match": s[:100],
                            "severity": "low",
                            "key_origin": "unknown",
                        }
                    )

    high_count = sum(1 for f in findings if f.get("severity") == "high")
    result = {
        "total_findings": len(findings),
        "high_severity": high_count,
        "findings": findings[:50],
        "risk_level": "high" if high_count > 0 else ("medium" if findings else "none"),
        "summary": f"Found {len(findings)} offline payment crypto issues ({high_count} high severity)",
    }
    ArtifactRegistry.register("audit_offline_payment_crypto", result)
    return result


# ══════════════════════════════════════════════════════════════
# G-07 (P1): DexAOP Interception Map
# ══════════════════════════════════════════════════════════════


class MapDexAopInput(BaseModel):
    """Input for DexAOP interception mapping."""

    apk_path: str = Field(..., description="Path to APK file or extracted APK directory")
    scope_filter: str = Field(
        "", description="Package prefix filter (e.g. 'com/alipay') to limit scan scope"
    )


@tool("map_dex_aop_hooks", args_schema=MapDexAopInput, return_direct=True)
@standardize_tool_output
def map_dex_aop_hooks(apk_path: str, scope_filter: str = "") -> Dict[str, Any]:
    """Map DEX-level AOP bytecode interception points.

    Identifies MethodVisitor/ClassVisitor subclasses that intercept
    android.*/java.*/javax.* API calls via bytecode transformation.
    Also detects DexAOP/Athena-style hook bridges and ASM-based
    bytecode manipulation patterns.
    """
    if not os.path.exists(apk_path):
        return {"error": f"Path not found: {apk_path}"}

    is_apk = apk_path.endswith(".apk") and os.path.isfile(apk_path)

    AOP_PATTERNS = {
        "method_visitor": re.compile(r"MethodVisitor|visitMethodInsn|visitCode|visitInsn"),
        "class_visitor": re.compile(r"ClassVisitor|visitMethod|visitField|ClassWriter"),
        "hook_bridge": re.compile(
            r"(?i)(hookBridge|HookProxy|MethodHook|beforeMethod|afterMethod)"
        ),
        "dexaop": re.compile(r"(?i)(DexAOP|dex_aop|AopBridge|InstrumentBridge)"),
        "athena": re.compile(r"(?i)(athena.*hook|athena.*intercept|AthenaBridge)"),
        "invoke_redirect": re.compile(
            r"(?i)(invoke-static.*Bridge|invoke-virtual.*Proxy.*intercept)"
        ),
        "audio_intercept": re.compile(r"AudioRecord|MediaRecorder|AudioManager\.startRecording"),
        "camera_intercept": re.compile(r"Camera\.open|CameraManager\.openCamera|takePicture"),
        "location_intercept": re.compile(
            r"LocationManager\.requestLocationUpdates|getLastKnownLocation"
        ),
    }

    SYSTEM_API_PREFIXES = ["android.", "java.", "javax.", "dalvik."]

    findings: List[Dict[str, Any]] = []
    intercepted_apis: Set[str] = set()
    hook_classes: Set[str] = set()

    if is_apk:
        dex_files = _list_apk_files(apk_path, suffix=".dex")
        for dex_name in dex_files[:30]:
            data = _read_file_from_apk(apk_path, dex_name)
            if not data:
                continue
            strings = _extract_strings(data, min_len=6)

            # Apply scope filter
            if scope_filter:
                scope_strings = [s for s in strings if scope_filter in s]
                if not scope_strings:
                    continue

            text_blob = "\n".join(strings)
            dex_hooks: List[Dict[str, Any]] = []

            for pat_name, pat in AOP_PATTERNS.items():
                matches = pat.findall(text_blob)
                for m in matches[:20]:
                    match_str = m if isinstance(m, str) else str(m)
                    # Find associated class name
                    class_context = ""
                    for s in strings:
                        if match_str in s and ("/" in s or "." in s):
                            class_context = s[:150]
                            if any(s.startswith(p.replace(".", "/")) for p in SYSTEM_API_PREFIXES):
                                intercepted_apis.add(s[:100])
                            break

                    dex_hooks.append(
                        {
                            "pattern": pat_name,
                            "match": match_str[:100],
                            "class_context": class_context,
                        }
                    )
                    if class_context:
                        hook_classes.add(class_context[:80])

            if dex_hooks:
                findings.append(
                    {
                        "dex": dex_name,
                        "hooks": dex_hooks[:30],
                        "hook_count": len(dex_hooks),
                    }
                )

    # Categorize intercepted APIs
    api_categories: Dict[str, List[str]] = {}
    for api in intercepted_apis:
        if "Audio" in api or "MediaRecorder" in api:
            api_categories.setdefault("audio", []).append(api)
        elif "Camera" in api:
            api_categories.setdefault("camera", []).append(api)
        elif "Location" in api:
            api_categories.setdefault("location", []).append(api)
        elif "Crypto" in api or "Cipher" in api or "SSL" in api:
            api_categories.setdefault("crypto", []).append(api)
        else:
            api_categories.setdefault("other", []).append(api)

    total_hooks = sum(f.get("hook_count", 0) for f in findings)
    result = {
        "total_hook_points": total_hooks,
        "intercepted_system_apis": len(intercepted_apis),
        "hook_classes": len(hook_classes),
        "api_categories": {k: len(v) for k, v in api_categories.items()},
        "findings": findings[:30],
        "intercepted_apis_sample": sorted(intercepted_apis)[:30],
        "risk_level": "high" if total_hooks > 20 else ("medium" if total_hooks > 5 else "low"),
        "summary": f"{total_hooks} AOP hook points across {len(findings)} DEX files, {len(intercepted_apis)} system APIs intercepted",
    }
    ArtifactRegistry.register("map_dex_aop_hooks", result)
    return result


# ══════════════════════════════════════════════════════════════
# G-08 (P1): JSBridge Access Control Deep Audit
# ══════════════════════════════════════════════════════════════


class DeepAuditJsBridgeInput(BaseModel):
    """Input for JSBridge deep access control audit."""

    apk_path: str = Field(..., description="Path to APK file or extracted APK directory")
    whitelist_mode: bool = Field(
        True, description="True=strict whitelist audit, False=blacklist audit only"
    )


@tool("deep_audit_jsbridge_acl", args_schema=DeepAuditJsBridgeInput, return_direct=True)
@standardize_tool_output
def deep_audit_jsbridge_acl(
    apk_path: str,
    whitelist_mode: bool = True,
) -> Dict[str, Any]:
    """Deep audit of JSBridge access control (permit() analysis).

    Locates BridgeExtension.permit() implementations and classifies:
    - return null/true (no access control) → high risk
    - SchemeNeedVerify only → medium risk (CVE-9 opt-in flaw)
    - URL from intent extra without validation → high risk
    - Proper whitelist/domain check → low risk
    """
    if not os.path.exists(apk_path):
        return {"error": f"Path not found: {apk_path}"}

    is_apk = apk_path.endswith(".apk") and os.path.isfile(apk_path)

    BRIDGE_PATTERNS = {
        "bridge_extension": re.compile(r"BridgeExtension|BridgePlugin|JsBridge.*Extension"),
        "permit_method": re.compile(r"permit\s*\(|checkPermission|canExecute"),
        "return_null": re.compile(r"return\s+null|return\s+true"),
        "scheme_verify": re.compile(r"SchemeNeedVerify|schemeNeedVerify|scheme_need_verify"),
        "url_check": re.compile(
            r"(?i)(checkUrl|validateUrl|isUrlAllowed|domainWhitelist|urlWhitelist)"
        ),
        "intent_extra": re.compile(r"getStringExtra|getIntent.*getAction|getBundleExtra"),
        "webview_url": re.compile(r"WebView.*loadUrl|loadUrl\(|evaluateJavascript"),
    }

    HIGH_RISK_CATEGORIES = [
        "TradePayBridgeExtension",
        "PaymentBridgeExtension",
        "DCEPWallet",
        "LoginExtension",
        "VerifyIdentity",
        "BiometricBridge",
        "NFCBridgeExtension",
        "NfcPayExtension",
        "FileBridgeExtension",
        "UploadFile",
        "DownloadFile",
        "ClipboardBridge",
        "ScanBridge",
        "CameraBridge",
    ]

    findings: List[Dict[str, Any]] = []
    total_bridges = 0
    permit_null_count = 0
    scheme_only_count = 0
    proper_check_count = 0
    no_permit_count = 0

    if is_apk:
        dex_files = _list_apk_files(apk_path, suffix=".dex")
        for dex_name in dex_files[:30]:
            data = _read_file_from_apk(apk_path, dex_name)
            if not data:
                continue
            strings = _extract_strings(data, min_len=6)
            text_blob = "\n".join(strings)

            # Find BridgeExtension classes
            bridge_classes = [s for s in strings if BRIDGE_PATTERNS["bridge_extension"].search(s)]
            total_bridges += len(bridge_classes)

            for bridge_class in bridge_classes[:100]:
                has_permit = any(
                    "permit" in s.lower() and bridge_class.split("/")[-1].split(".")[-1][:10] in s
                    for s in strings
                )

                is_high_risk = any(cat in bridge_class for cat in HIGH_RISK_CATEGORIES)

                if not has_permit:
                    no_permit_count += 1
                    verdict = "no_permit_method"
                    severity = "high" if is_high_risk else "medium"
                elif BRIDGE_PATTERNS["return_null"].search(text_blob) and bridge_class in text_blob:
                    permit_null_count += 1
                    verdict = "permit_returns_null"
                    severity = "high"
                elif BRIDGE_PATTERNS["scheme_verify"].search(text_blob):
                    scheme_only_count += 1
                    verdict = "scheme_verify_only"
                    severity = "medium"
                elif BRIDGE_PATTERNS["url_check"].search(text_blob):
                    proper_check_count += 1
                    verdict = "has_url_check"
                    severity = "low"
                else:
                    verdict = "unknown"
                    severity = "medium"

                # Check intent extra injection risk
                intent_risk = False
                if BRIDGE_PATTERNS["intent_extra"].search(text_blob):
                    intent_risk = True
                    if verdict in ("permit_returns_null", "scheme_verify_only"):
                        severity = "high"

                findings.append(
                    {
                        "dex": dex_name,
                        "bridge_class": bridge_class[:150],
                        "verdict": verdict,
                        "severity": severity,
                        "is_high_risk_category": is_high_risk,
                        "intent_injection_risk": intent_risk,
                    }
                )

    # Statistics
    unprotected = permit_null_count + no_permit_count
    unprotected_pct = (unprotected / total_bridges * 100) if total_bridges > 0 else 0

    result = {
        "total_bridge_extensions": total_bridges,
        "permit_null": permit_null_count,
        "scheme_verify_only": scheme_only_count,
        "proper_url_check": proper_check_count,
        "no_permit_method": no_permit_count,
        "unprotected_percentage": round(unprotected_pct, 1),
        "findings": findings[:50],
        "high_risk_unprotected": [
            f for f in findings if f.get("is_high_risk_category") and f.get("severity") == "high"
        ][:20],
        "risk_level": (
            "critical"
            if unprotected_pct > 90
            else ("high" if unprotected_pct > 50 else ("medium" if unprotected_pct > 20 else "low"))
        ),
        "summary": (
            f"{total_bridges} BridgeExtensions: {unprotected} unprotected ({unprotected_pct:.1f}%), "
            f"{permit_null_count} return null, {scheme_only_count} scheme-only, "
            f"{proper_check_count} proper checks"
        ),
    }
    ArtifactRegistry.register("deep_audit_jsbridge_acl", result)
    return result
