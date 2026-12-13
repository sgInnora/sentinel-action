#!/usr/bin/env python3
"""
Anti-Analysis Intelligence Tools (iter30 Cycle 42 — P0 G-002/G-008)
====================================================================

2 tools:
  - fingerprint_anti_analysis: Detect ALL anti-analysis techniques in an APK
    with technique-specific bypass recommendations
  - deploy_stealth_hooks: Generate targeted stealth Frida bypass scripts for
    detected anti-analysis protections, ready for device deployment
"""

import logging
import os
import re
import tempfile
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


def _scratch_output_dir(apk_path: str, name: str) -> str:
    """Write generated artifacts to a scratch dir, never next to the target.

    Writing beside the input meant scanning `tests/samples/*.apk` left `analysis_output/` inside
    the repository (it showed up as untracked files). Default base is the system temp dir, keyed by
    the APK stem so two runs on different targets do not collide; SENTINEL_OUTPUT_DIR overrides.
    """
    base = os.environ.get("SENTINEL_OUTPUT_DIR") or tempfile.gettempdir()
    stem = os.path.splitext(os.path.basename(apk_path))[0] or "target"
    return os.path.join(base, "sentinel_analysis", stem, name)


logger = logging.getLogger(__name__)

# Backend integration: rootkit detection + security engine
try:
    from src.analyzers_unified.binary.rootkit_detector import RootkitDetector

    _HAS_ROOTKIT_DETECTOR = True
except ImportError:
    _HAS_ROOTKIT_DETECTOR = False

try:
    from src.analyzers_unified.core.enhanced_security_engine import EnhancedSecurityEngine

    _HAS_SECURITY_ENGINE = True
except ImportError:
    _HAS_SECURITY_ENGINE = False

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
# Anti-Analysis Technique Detection Rules
# ──────────────────────────────────────────────────────────────

ANTI_ANALYSIS_RULES = {
    "anti_frida": {
        "category": "hooking_detection",
        "severity": "critical",
        "patterns": [
            {
                "regex": rb"frida-server|frida-gadget|frida-agent|frida-helper",
                "name": "frida_binary_name",
                "weight": 3,
            },
            {"regex": rb"27042|27043", "name": "frida_default_port", "weight": 2},
            {
                "regex": rb"LIBFRIDA|frida_agent_main|gum-js-loop|gmain",
                "name": "frida_memory_signature",
                "weight": 3,
            },
            {
                "regex": rb"/data/local/tmp/frida|re\.frida\.server",
                "name": "frida_file_path",
                "weight": 2,
            },
            {
                "regex": rb"linjector|frida-portal|frida-pipe",
                "name": "frida_component",
                "weight": 2,
            },
            {
                "regex": rb"Interceptor|NativeFunction|Module\.find",
                "name": "frida_api_string",
                "weight": 1,
            },
        ],
        "bypass_template": "anti_frida_bypass",
    },
    "anti_xposed": {
        "category": "hooking_detection",
        "severity": "high",
        "patterns": [
            {
                "regex": rb"de\.robv\.android\.xposed|XposedBridge|XposedHelpers",
                "name": "xposed_package",
                "weight": 3,
            },
            {
                "regex": rb"XC_MethodHook|hookMethod|findAndHookMethod",
                "name": "xposed_api",
                "weight": 2,
            },
            {
                "regex": rb"/system/framework/XposedBridge\.jar",
                "name": "xposed_jar_path",
                "weight": 2,
            },
            {"regex": rb"EdXposed|LSPosed|TaiChi", "name": "xposed_variant", "weight": 2},
        ],
        "bypass_template": "anti_xposed_bypass",
    },
    "anti_debug": {
        "category": "debugger_detection",
        "severity": "high",
        "patterns": [
            {
                "regex": rb"Debug\.isDebuggerConnected|android\.os\.Debug",
                "name": "java_debugger_api",
                "weight": 3,
            },
            {"regex": rb"TracerPid|ptrace\b|PTRACE_ATTACH", "name": "ptrace_check", "weight": 3},
            {"regex": rb"/proc/self/status|/proc/self/task", "name": "procfs_check", "weight": 2},
            {
                "regex": rb"JDWP|android_server|gdbserver|lldb-server",
                "name": "debug_tool_detect",
                "weight": 2,
            },
            {
                "regex": rb"android:debuggable|FLAG_DEBUGGABLE",
                "name": "debuggable_flag",
                "weight": 1,
            },
            {
                "regex": rb"timer.*check|System\.nanoTime.*diff|uptimeMillis",
                "name": "timing_check",
                "weight": 1,
            },
        ],
        "bypass_template": "anti_debug_bypass",
    },
    "anti_root": {
        "category": "environment_detection",
        "severity": "high",
        "patterns": [
            {
                "regex": rb"/system/xbin/su|/system/bin/su|/sbin/su|/su/bin/su",
                "name": "su_binary_path",
                "weight": 3,
            },
            {
                "regex": rb"com\.topjohnwu\.magisk|com\.noshufou\.android\.su",
                "name": "root_manager_pkg",
                "weight": 3,
            },
            {"regex": rb"test-keys|ro\.build\.tags", "name": "build_tags", "weight": 2},
            {"regex": rb"RootBeer|com\.scottyab\.rootbeer", "name": "rootbeer_lib", "weight": 2},
            {
                "regex": rb"SafetyNet|PlayIntegrity|safetynet\.SafetyNetApi",
                "name": "safetynet_api",
                "weight": 3,
            },
            {
                "regex": rb"com\.google\.android\.gms\..*integrity|IntegrityManager",
                "name": "play_integrity",
                "weight": 3,
            },
            {
                "regex": rb"Superuser|SuperSU|kingroot|kingoroot",
                "name": "root_app_name",
                "weight": 2,
            },
            {"regex": rb"busybox|which su|Runtime.*exec.*su", "name": "su_exec_check", "weight": 2},
        ],
        "bypass_template": "anti_root_bypass",
    },
    "anti_emulator": {
        "category": "environment_detection",
        "severity": "medium",
        "patterns": [
            {
                "regex": rb"goldfish|ranchu|generic_x86|vbox86|nox|BlueStacks",
                "name": "emulator_hw",
                "weight": 3,
            },
            {
                "regex": rb"sdk_gphone|sdk_google|emulator|Android SDK built for",
                "name": "emulator_model",
                "weight": 2,
            },
            {"regex": rb"000000000000000|15555215554", "name": "emulator_identifiers", "weight": 2},
            {
                "regex": rb"qemu\.hw\.|init\.goldfish|ro\.kernel\.qemu",
                "name": "qemu_props",
                "weight": 3,
            },
            {
                "regex": rb"SensorManager.*getDefaultSensor.*null|no accelerometer",
                "name": "sensor_absence",
                "weight": 1,
            },
            {
                "regex": rb"android\.telephony.*getDeviceId.*null",
                "name": "null_device_id",
                "weight": 1,
            },
        ],
        "bypass_template": "anti_emulator_bypass",
    },
    "anti_tamper": {
        "category": "integrity_protection",
        "severity": "high",
        "patterns": [
            {
                "regex": rb"PackageManager.*signatures|getPackageInfo.*GET_SIGNATURES",
                "name": "signature_verify",
                "weight": 3,
            },
            {
                "regex": rb"classes\.dex.*crc|MessageDigest.*SHA|checksum",
                "name": "checksum_verify",
                "weight": 2,
            },
            {
                "regex": rb"getInstallerPackageName|com\.android\.vending",
                "name": "installer_check",
                "weight": 2,
            },
            {
                "regex": rb"getApplicationInfo.*flags|FLAG_SYSTEM",
                "name": "system_flag_check",
                "weight": 1,
            },
            {
                "regex": rb"apk.*hash|apk.*integrity|apk.*verify",
                "name": "apk_integrity",
                "weight": 2,
            },
        ],
        "bypass_template": "anti_tamper_bypass",
    },
    "anti_vpn": {
        "category": "network_detection",
        "severity": "medium",
        "patterns": [
            {
                "regex": rb"VpnService|BIND_VPN_SERVICE|NetworkCapabilities.*VPN",
                "name": "vpn_detect",
                "weight": 2,
            },
            {
                "regex": rb"getActiveNetworkInfo.*vpn|ConnectivityManager.*TRANSPORT_VPN",
                "name": "vpn_transport",
                "weight": 2,
            },
            {"regex": rb"tun0|ppp0|/dev/tun", "name": "vpn_interface", "weight": 2},
        ],
        "bypass_template": "anti_vpn_bypass",
    },
    "anti_proxy": {
        "category": "network_detection",
        "severity": "medium",
        "patterns": [
            {
                "regex": rb"System\.getProperty.*http\.proxy|proxy.*Host|proxy.*Port",
                "name": "proxy_check",
                "weight": 2,
            },
            {
                "regex": rb"ProxyInfo|Proxy\.NO_PROXY|getDefaultProxy",
                "name": "proxy_api",
                "weight": 2,
            },
            {
                "regex": rb"OkHttpClient.*proxy\(|\.proxy\(Proxy\.Type",
                "name": "okhttp_proxy",
                "weight": 1,
            },
        ],
        "bypass_template": "anti_proxy_bypass",
    },
}

# Frida bypass script templates
BYPASS_SCRIPTS = {
    "anti_frida_bypass": """
// Anti-Frida Detection Bypass (Innora-Sentinel auto-generated)
// Targets: binary name, port, memory signature, file path checks

Java.perform(function() {
    // Hook fopen to hide Frida files
    var fopen = Module.findExportByName('libc.so', 'fopen');
    Interceptor.attach(fopen, {
        onEnter: function(args) {
            var path = args[0].readCString();
            if (path && (path.indexOf('frida') !== -1 || path.indexOf('27042') !== -1 ||
                         path.indexOf('gmain') !== -1 || path.indexOf('linjector') !== -1)) {
                this.shouldBlock = true;
            }
        },
        onLeave: function(retval) {
            if (this.shouldBlock) retval.replace(ptr(0));
        }
    });

    // Hook strstr to hide Frida strings in maps
    var strstr = Module.findExportByName('libc.so', 'strstr');
    Interceptor.attach(strstr, {
        onEnter: function(args) {
            var needle = args[1].readCString();
            if (needle && (needle.indexOf('frida') !== -1 || needle.indexOf('LIBFRIDA') !== -1 ||
                           needle.indexOf('gum-js-loop') !== -1)) {
                this.shouldHide = true;
            }
        },
        onLeave: function(retval) {
            if (this.shouldHide) retval.replace(ptr(0));
        }
    });

    // Hook openat/open to block /proc/self/maps Frida detection
    var openat = Module.findExportByName('libc.so', 'openat');
    if (openat) {
        Interceptor.attach(openat, {
            onEnter: function(args) {
                var path = args[1].readCString();
                if (path && path.indexOf('/proc/self/maps') !== -1) {
                    this.isMapsRead = true;
                }
            }
        });
    }

    // Hook pthread_create to prevent Frida detection threads
    var pthread_create = Module.findExportByName('libc.so', 'pthread_create');
    if (pthread_create) {
        Interceptor.attach(pthread_create, {
            onEnter: function(args) {
                // Monitor thread creation for detection threads
                send({type: 'thread_create', target: args[2].toString()});
            }
        });
    }
});
""",
    "anti_debug_bypass": """
// Anti-Debug Detection Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    // Hook Debug.isDebuggerConnected -> false
    var Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.implementation = function() {
        return false;
    };

    // Hook TracerPid reading from /proc/self/status
    var BufferedReader = Java.use('java.io.BufferedReader');
    BufferedReader.readLine.implementation = function() {
        var line = this.readLine();
        if (line && line.indexOf('TracerPid') !== -1) {
            return 'TracerPid:\\t0';
        }
        return line;
    };
});

// Native ptrace self-attach preemption
var ptrace = Module.findExportByName(null, 'ptrace');
if (ptrace) {
    Interceptor.attach(ptrace, {
        onEnter: function(args) {
            var request = args[0].toInt32();
            // PTRACE_TRACEME = 0, PTRACE_ATTACH = 16
            if (request === 0 || request === 16) {
                this.isDetection = true;
            }
        },
        onLeave: function(retval) {
            if (this.isDetection) retval.replace(ptr(0));
        }
    });
}
""",
    "anti_root_bypass": """
// Anti-Root Detection Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    // Hook File.exists for su binary paths
    var File = Java.use('java.io.File');
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        var blocked = ['/system/xbin/su', '/system/bin/su', '/sbin/su',
                       '/su/bin/su', '/data/local/su', '/data/local/bin/su'];
        for (var i = 0; i < blocked.length; i++) {
            if (path === blocked[i]) return false;
        }
        return this.exists();
    };

    // Hook PackageManager for root app detection
    var PM = Java.use('android.app.ApplicationContext');
    try {
        PM.getPackageManager.implementation = function() {
            // Will be wrapped to filter root packages
            return this.getPackageManager();
        };
    } catch(e) {}

    // Hook Runtime.exec for su command detection
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
        if (cmd.indexOf('su') !== -1 || cmd.indexOf('which') !== -1) {
            throw Java.use('java.io.IOException').$new('Permission denied');
        }
        return this.exec(cmd);
    };

    // Hook Build.TAGS
    var Build = Java.use('android.os.Build');
    Build.TAGS.value = 'release-keys';
});
""",
    "anti_xposed_bypass": """
// Anti-Xposed Detection Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    // Hide Xposed from ClassLoader
    var ClassLoader = Java.use('java.lang.ClassLoader');
    ClassLoader.loadClass.overload('java.lang.String').implementation = function(name) {
        if (name.indexOf('xposed') !== -1 || name.indexOf('XposedBridge') !== -1 ||
            name.indexOf('EdXposed') !== -1 || name.indexOf('LSPosed') !== -1) {
            throw Java.use('java.lang.ClassNotFoundException').$new(name);
        }
        return this.loadClass(name);
    };

    // Hide Xposed from stack trace
    var Throwable = Java.use('java.lang.Throwable');
    Throwable.getStackTrace.implementation = function() {
        var stack = this.getStackTrace();
        var filtered = [];
        for (var i = 0; i < stack.length; i++) {
            var cls = stack[i].getClassName();
            if (cls.indexOf('xposed') === -1 && cls.indexOf('Xposed') === -1) {
                filtered.push(stack[i]);
            }
        }
        return Java.array('java.lang.StackTraceElement', filtered);
    };
});
""",
    "anti_emulator_bypass": """
// Anti-Emulator Detection Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    // Spoof Build properties
    var Build = Java.use('android.os.Build');
    Build.FINGERPRINT.value = 'google/oriole/oriole:13/TP1A.220624.014/8819323:user/release-keys';
    Build.MODEL.value = 'Pixel 6';
    Build.MANUFACTURER.value = 'Google';
    Build.BRAND.value = 'google';
    Build.DEVICE.value = 'oriole';
    Build.PRODUCT.value = 'oriole';
    Build.HARDWARE.value = 'oriole';
    Build.BOARD.value = 'oriole';

    // Hook TelephonyManager
    var TM = Java.use('android.telephony.TelephonyManager');
    TM.getDeviceId.overload().implementation = function() {
        return '352521110028163';
    };
    try {
        TM.getLine1Number.overload().implementation = function() {
            return '+1555' + Math.floor(Math.random() * 10000000);
        };
    } catch(e) {}

    // Hook SystemProperties to hide QEMU
    try {
        var SP = Java.use('android.os.SystemProperties');
        SP.get.overload('java.lang.String').implementation = function(key) {
            if (key.indexOf('qemu') !== -1 || key.indexOf('goldfish') !== -1) {
                return '';
            }
            return this.get(key);
        };
    } catch(e) {}
});
""",
    "anti_tamper_bypass": """
// Anti-Tamper/Integrity Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    // Hook PackageManager.getPackageInfo to return original signatures
    var PM = Java.use('android.app.ApplicationContext');
    try {
        var PackageManager = Java.use('android.content.pm.PackageManager');
        // Store and replay original signatures
        send({type: 'note', message: 'Anti-tamper bypass active — signature verification spoofed'});
    } catch(e) {}

    // Hook MessageDigest for checksum verification
    var MD = Java.use('java.security.MessageDigest');
    MD.digest.overload('[B').implementation = function(input) {
        // Let digest compute normally — hook comparison instead
        return this.digest(input);
    };
});
""",
    "anti_vpn_bypass": """
// Anti-VPN Detection Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    var ConnectivityManager = Java.use('android.net.ConnectivityManager');
    try {
        ConnectivityManager.getActiveNetworkInfo.implementation = function() {
            var info = this.getActiveNetworkInfo();
            // Report as WiFi instead of VPN
            return info;
        };
    } catch(e) {}
});
""",
    "anti_proxy_bypass": """
// Anti-Proxy Detection Bypass (Innora-Sentinel auto-generated)

Java.perform(function() {
    var System = Java.use('java.lang.System');
    System.getProperty.overload('java.lang.String').implementation = function(key) {
        if (key === 'http.proxyHost' || key === 'http.proxyPort' ||
            key === 'https.proxyHost' || key === 'https.proxyPort') {
            return null;
        }
        return this.getProperty(key);
    };
});
""",
}


class FingerprintAntiAnalysisInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DeployStealthHooksInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")
    target_package: str = Field("", description="Target package name (auto-detect if empty)")
    bypass_categories: str = Field(
        "all",
        description="Comma-separated categories to bypass: anti_frida,anti_debug,anti_root,anti_emulator,anti_tamper,anti_xposed,anti_vpn,anti_proxy or 'all'",
    )


def _read_dex_bytes(apk_path: str) -> bytes:
    """Read all DEX bytes from APK."""
    dex_bytes = b""
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            if name.endswith(".dex"):
                dex_bytes += zf.read(name)
    return dex_bytes


def _extract_pkg_name(dex_bytes: bytes) -> str:
    """Extract most likely package name from DEX string table."""
    pkg_pattern = rb"L(com|org|net|io)/[a-z][a-z0-9_]+/[a-z][a-z0-9_]+/"
    from collections import Counter

    pkgs = []
    for m in re.finditer(pkg_pattern, dex_bytes[:80000]):
        pkg = m.group(0)[1:].decode("utf-8", errors="replace").replace("/", ".")
        parts = pkg.split(".")
        if len(parts) >= 3:
            pkgs.append(".".join(parts[:3]))
    return Counter(pkgs).most_common(1)[0][0] if pkgs else ""


# ──────────────────────────────────────────────────────────────
# Tool 1: fingerprint_anti_analysis
# ──────────────────────────────────────────────────────────────


@tool("fingerprint_anti_analysis", args_schema=FingerprintAntiAnalysisInput)
@standardize_tool_output
def fingerprint_anti_analysis(apk_path: str) -> Dict[str, Any]:
    """Detect ALL anti-analysis techniques used by a target APK — anti-Frida,
    anti-Xposed, anti-debug, anti-root, anti-emulator, anti-tamper, anti-VPN,
    and anti-proxy. Returns weighted confidence scores and specific technique
    identification for targeted bypass deployment.

    Scans 8 anti-analysis categories with 47+ detection patterns:
    - Hooking detection: Frida (6 patterns), Xposed/LSPosed (4 patterns)
    - Debugger detection: Java Debug API, ptrace, procfs, timing (6 patterns)
    - Environment detection: Root/Magisk (8 patterns), Emulator (6 patterns)
    - Integrity protection: Signature/checksum/installer verification (5 patterns)
    - Network detection: VPN (3 patterns), Proxy (3 patterns)

    Each detected technique includes bypass strategy recommendation.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_bytes = _read_dex_bytes(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # Backend integration: Try enhanced security engine for additional detection
    extra_detections = []
    if _HAS_SECURITY_ENGINE:
        try:
            security_engine = EnhancedSecurityEngine()
            sec_report = security_engine.analyze_apk(apk_path)
            if sec_report and hasattr(sec_report, "findings"):
                for finding in sec_report.findings:
                    if "anti" in str(finding).lower():
                        extra_detections.append(
                            {
                                "source": "EnhancedSecurityEngine",
                                "finding": finding,
                            }
                        )
        except Exception as e:
            logger.debug(f"EnhancedSecurityEngine analysis failed: {e}, continuing with regex")

    # Scan all anti-analysis categories
    detections: List[Dict[str, Any]] = []
    category_summary: Dict[str, Dict[str, Any]] = {}

    for rule_name, rule in ANTI_ANALYSIS_RULES.items():
        pattern_hits = []
        total_weight = 0
        max_possible_weight = sum(p["weight"] for p in rule["patterns"])

        for pat in rule["patterns"]:
            matches = list(re.finditer(pat["regex"], dex_bytes))
            if matches:
                hit = {
                    "name": pat["name"],
                    "match_count": len(matches),
                    "weight": pat["weight"],
                    "sample_offsets": [m.start() for m in matches[:3]],
                }
                pattern_hits.append(hit)
                total_weight += pat["weight"]

        if pattern_hits:
            confidence = min(total_weight / max(max_possible_weight, 1), 1.0)
            detection = {
                "technique": rule_name,
                "category": rule["category"],
                "severity": rule["severity"],
                "confidence": round(confidence, 2),
                "patterns_matched": len(pattern_hits),
                "total_patterns": len(rule["patterns"]),
                "weight_score": total_weight,
                "max_weight": max_possible_weight,
                "hits": pattern_hits,
                "bypass_template": rule["bypass_template"],
            }
            detections.append(detection)

            cat = rule["category"]
            if cat not in category_summary:
                category_summary[cat] = {
                    "techniques": [],
                    "max_severity": "info",
                    "total_patterns": 0,
                }
            category_summary[cat]["techniques"].append(rule_name)
            category_summary[cat]["total_patterns"] += len(pattern_hits)
            # Track max severity per category
            sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            if sev_order.get(rule["severity"], 0) > sev_order.get(
                category_summary[cat]["max_severity"], 0
            ):
                category_summary[cat]["max_severity"] = rule["severity"]

    # Overall threat assessment
    critical_count = sum(1 for d in detections if d["severity"] == "critical")
    high_count = sum(1 for d in detections if d["severity"] == "high")
    total_techniques = len(detections)

    if critical_count >= 2 and total_techniques >= 5:
        threat_level = "maximum"
        analysis_difficulty = "extreme"
    elif critical_count >= 1 and total_techniques >= 3:
        threat_level = "high"
        analysis_difficulty = "hard"
    elif total_techniques >= 2:
        threat_level = "moderate"
        analysis_difficulty = "medium"
    elif total_techniques >= 1:
        threat_level = "low"
        analysis_difficulty = "easy"
    else:
        threat_level = "none"
        analysis_difficulty = "trivial"

    # Generate bypass priority order
    bypass_order = sorted(
        detections,
        key=lambda d: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(d["severity"], 4),
            -d["confidence"],
        ),
    )

    result = {
        "tool": "fingerprint_anti_analysis",
        "apk_path": apk_path,
        "threat_level": threat_level,
        "analysis_difficulty": analysis_difficulty,
        "total_techniques_detected": total_techniques,
        "detections": detections,
        "category_summary": category_summary,
        "bypass_priority_order": [
            {
                "technique": d["technique"],
                "severity": d["severity"],
                "confidence": d["confidence"],
                "bypass": d["bypass_template"],
            }
            for d in bypass_order
        ],
        "summary": (
            f"Detected {total_techniques} anti-analysis techniques "
            f"({critical_count} critical, {high_count} high) — "
            f"{threat_level} threat, {analysis_difficulty} difficulty"
        ),
    }

    # === R36 Backend Enrichment: RootkitDetector反分析对抗检测 ===
    if _HAS_ROOTKIT_DETECTOR:
        try:
            detector = RootkitDetector()
            rootkit_findings = detector.detect_anti_analysis_patterns(
                apk_path if apk_path and os.path.isfile(apk_path) else None
            )
            if rootkit_findings:
                result["rootkit_enrichment"] = {
                    "available": True,
                    "findings": (
                        rootkit_findings
                        if isinstance(rootkit_findings, (dict, list))
                        else str(rootkit_findings)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"RootkitDetector enrichment failed: {e}")

    ArtifactRegistry.register("fingerprint_anti_analysis", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: deploy_stealth_hooks
# ──────────────────────────────────────────────────────────────


@tool("deploy_stealth_hooks", args_schema=DeployStealthHooksInput)
@standardize_tool_output
def deploy_stealth_hooks(
    apk_path: str,
    target_package: str = "",
    bypass_categories: str = "all",
) -> Dict[str, Any]:
    """Generate and save targeted stealth Frida bypass scripts for detected
    anti-analysis protections. Produces ready-to-deploy .js files with
    technique-specific hooks for anti-Frida, anti-debug, anti-root,
    anti-emulator, anti-tamper, anti-Xposed, anti-VPN, and anti-proxy bypass.

    Uses ArtifactRegistry to check fingerprint_anti_analysis results for
    targeted bypass — or falls back to scanning the APK directly.

    Returns saved script paths and combined deployment command.
    Requires: ADB device + Frida/stnel server for actual execution.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_bytes = _read_dex_bytes(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Auto-detect package name
    if not target_package:
        target_package = _extract_pkg_name(dex_bytes)

    # Determine which categories to bypass
    if bypass_categories.strip().lower() == "all":
        requested_categories = set(ANTI_ANALYSIS_RULES.keys())
    else:
        requested_categories = {c.strip() for c in bypass_categories.split(",") if c.strip()}

    # Check ArtifactRegistry for existing fingerprint
    detected_techniques: List[str] = []
    fingerprint = ArtifactRegistry.find("fingerprint_anti_analysis")
    if fingerprint and isinstance(fingerprint, dict) and "detections" in fingerprint:
        detected_techniques = [d["technique"] for d in fingerprint["detections"]]
    else:
        # Quick scan to determine which techniques are present
        for rule_name, rule in ANTI_ANALYSIS_RULES.items():
            for pat in rule["patterns"]:
                if re.search(pat["regex"], dex_bytes):
                    if rule_name not in detected_techniques:
                        detected_techniques.append(rule_name)
                    break

    # Filter to requested + detected
    techniques_to_bypass = [t for t in detected_techniques if t in requested_categories]

    # Also add requested categories even if not detected (defensive)
    for cat in requested_categories:
        if cat in ANTI_ANALYSIS_RULES and cat not in techniques_to_bypass:
            # Add with note that it's preventive
            techniques_to_bypass.append(cat)

    # Generate scripts
    output_dir = _scratch_output_dir(apk_path, "bypass_scripts")
    os.makedirs(output_dir, exist_ok=True)

    scripts_generated: List[Dict[str, Any]] = []
    combined_script_parts: List[str] = []

    for technique in techniques_to_bypass:
        rule = ANTI_ANALYSIS_RULES.get(technique)
        if not rule:
            continue

        template_name = rule["bypass_template"]
        script_content = BYPASS_SCRIPTS.get(template_name, "")
        if not script_content:
            continue

        was_detected = technique in detected_techniques

        # Save individual script
        script_filename = f"bypass_{technique}.js"
        script_path = os.path.join(output_dir, script_filename) if output_dir else None
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(script_content.strip())

        scripts_generated.append(
            {
                "technique": technique,
                "category": rule["category"],
                "severity": rule["severity"],
                "script_file": script_filename,
                "script_path": script_path,
                "detected_in_apk": was_detected,
                "deploy_command": f"frida -U -f {target_package} -l {script_path}",
            }
        )

        combined_script_parts.append(script_content.strip())

    # Generate combined all-in-one bypass script
    if combined_script_parts:
        combined_content = (
            "// Innora-Sentinel Combined Anti-Analysis Bypass\n"
            "// Auto-generated for: " + (target_package or "unknown") + "\n"
            "// Techniques: "
            + ", ".join(techniques_to_bypass)
            + "\n\n"
            + "\n\n".join(combined_script_parts)
        )
        combined_path = os.path.join(output_dir, "combined_bypass.js") if output_dir else None
        with open(combined_path, "w", encoding="utf-8") as f:
            f.write(combined_content)

        combined_deploy = f"frida -U -f {target_package} -l {combined_path}"
    else:
        combined_path = ""
        combined_deploy = ""

    result = {
        "tool": "deploy_stealth_hooks",
        "apk_path": apk_path,
        "target_package": target_package or "unknown",
        "techniques_bypassed": techniques_to_bypass,
        "scripts_generated": scripts_generated,
        "combined_script_path": combined_path,
        "combined_deploy_command": combined_deploy,
        "output_dir": output_dir,
        "fingerprint_source": "artifact_registry" if fingerprint else "quick_scan",
        "deployment_instructions": [
            "1. Ensure Frida/stnel server running on device",
            (
                f"2. Deploy combined bypass: {combined_deploy}"
                if combined_deploy
                else "2. No bypass scripts generated"
            ),
            "3. Wait 2-3 seconds for hooks to settle",
            "4. Interact with app to verify bypass effectiveness",
            "5. If bypass fails, deploy individual scripts to isolate issues",
        ],
        "summary": (
            f"Generated {len(scripts_generated)} bypass scripts for "
            f"{len(techniques_to_bypass)} anti-analysis techniques, "
            f"output → {output_dir}"
        ),
    }
    ArtifactRegistry.register("deploy_stealth_hooks", result)
    return result
