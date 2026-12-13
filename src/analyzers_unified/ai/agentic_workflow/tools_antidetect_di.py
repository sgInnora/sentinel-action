#!/usr/bin/env python3
"""
Anti-Detection Iteration Loop + Dependency Injection Security (iter36 P0 + C120)
================================================================================
- anti_detection_iterate: AI驱动反检测迭代循环 (P0 G-103)
- audit_dependency_injection_security: Hilt/Dagger DI框架安全审计 (C120)
"""

import json
import logging
import os
import re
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
# P0 G-103: anti_detection_iterate — 反检测迭代循环
# =============================================================================

# Known anti-Frida/root detection patterns
_DETECTION_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "frida_port_check": {
        "indicators": ["27042", "frida-server", "frida-agent"],
        "bypass_strategy": "Hook socket.connect() to return ECONNREFUSED for port 27042",
        "difficulty": "low",
    },
    "frida_named_pipe": {
        "indicators": ["linjector", "frida", "/tmp/frida-", "gum-js-loop"],
        "bypass_strategy": "Hook opendir/readdir to filter Frida-related entries",
        "difficulty": "low",
    },
    "frida_module_detection": {
        "indicators": ["frida-gadget", "frida-agent", "libfrida"],
        "bypass_strategy": "Hook dlopen/dlsym to hide Frida libraries from module enumeration",
        "difficulty": "medium",
    },
    "root_su_binary": {
        "indicators": ["/system/xbin/su", "/system/bin/su", "which su", "Superuser"],
        "bypass_strategy": "Hook File.exists/access() to return false for su paths",
        "difficulty": "low",
    },
    "root_build_props": {
        "indicators": ["ro.build.tags=test-keys", "ro.debuggable=1", "ro.secure=0"],
        "bypass_strategy": "Hook SystemProperties.get() to return production values",
        "difficulty": "low",
    },
    "root_magisk": {
        "indicators": ["magisk", "MagiskManager", "/sbin/.magisk", "com.topjohnwu.magisk"],
        "bypass_strategy": "Hook PackageManager and filesystem to hide Magisk artifacts",
        "difficulty": "medium",
    },
    "emulator_detection": {
        "indicators": ["goldfish", "generic", "sdk_gphone", "emulator", "Build.FINGERPRINT"],
        "bypass_strategy": "Hook Build.* fields to return real device values",
        "difficulty": "low",
    },
    "debug_detection": {
        "indicators": [
            "isDebuggerConnected",
            "Debug.isDebuggerConnected",
            "android.os.Debug",
            "JDWP",
        ],
        "bypass_strategy": "Hook Debug.isDebuggerConnected() to return false",
        "difficulty": "low",
    },
    "integrity_check": {
        "indicators": ["PackageInfo", "signatures", "hashCode", "checksum", "CRC32"],
        "bypass_strategy": "Hook PackageManager.getPackageInfo() to return original signature",
        "difficulty": "high",
    },
    "timing_check": {
        "indicators": ["System.nanoTime", "SystemClock.elapsedRealtime", "uptimeMillis"],
        "bypass_strategy": "Hook timing functions to return consistent values during checks",
        "difficulty": "high",
    },
    "native_detection": {
        "indicators": ["ptrace", "PTRACE_TRACEME", "/proc/self/status", "TracerPid"],
        "bypass_strategy": "Hook ptrace to succeed and /proc reads to show TracerPid: 0",
        "difficulty": "high",
    },
    "ssl_pinning": {
        "indicators": [
            "CertificatePinner",
            "X509TrustManager",
            "checkServerTrusted",
            "SSLPeerUnverifiedException",
        ],
        "bypass_strategy": "Hook TrustManager.checkServerTrusted() to accept all certificates",
        "difficulty": "medium",
    },
}

# Bypass script templates per detection type
_BYPASS_TEMPLATES: Dict[str, str] = {
    "frida_port_check": """
Java.perform(function() {
    var Socket = Java.use('java.net.Socket');
    Socket.connect.overload('java.net.SocketAddress', 'int').implementation = function(addr, timeout) {
        var addrStr = addr.toString();
        if (addrStr.indexOf('27042') !== -1 || addrStr.indexOf('38042') !== -1) {
            throw Java.use('java.net.ConnectException').$new('Connection refused');
        }
        return this.connect(addr, timeout);
    };
});
""",
    "root_su_binary": """
Java.perform(function() {
    var File = Java.use('java.io.File');
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        if (path.indexOf('/su') !== -1 || path.indexOf('Superuser') !== -1 || path.indexOf('magisk') !== -1) {
            return false;
        }
        return this.exists();
    };
});
""",
    "debug_detection": """
Java.perform(function() {
    var Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.implementation = function() { return false; };
});
""",
    "ssl_pinning": """
Java.perform(function() {
    var TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustManagerImpl = Java.registerClass({
        name: 'sentinel.TrustAllManager',
        implements: [TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; },
        }
    });
    var ctx = SSLContext.getInstance('TLS');
    ctx.init(null, [TrustManagerImpl.$new()], null);
    SSLContext.setDefault(ctx);
});
""",
}


class AntiDetectInput(BaseModel):
    apk_path: str = Field(description="APK file path")
    max_rounds: int = Field(default=10, description="Max iteration rounds (1-20)")


@tool("anti_detection_iterate", args_schema=AntiDetectInput)
@standardize_tool_output
def anti_detection_iterate(
    apk_path: str = "",
    max_rounds: int = 10,
) -> Dict[str, Any]:
    """
    AI驱动的反检测迭代循环 (P0 G-103).

    流程:
    1. 扫描APK中的所有检测机制(12种已知模式)
    2. 按难度排序生成bypass策略
    3. 为每种检测生成对应的Frida bypass脚本
    4. 组装完整的bypass preamble脚本
    5. 评估预期绕过成功率

    迭代策略:
    - Round 1-3: 低难度检测(端口/su/调试器)
    - Round 4-7: 中难度检测(模块/Magisk/SSL)
    - Round 8-10: 高难度检测(完整性/时序/Native)

    依赖: frida_hook_execute (iter35) 执行生成的bypass脚本
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    max_rounds = max(1, min(max_rounds, 20))

    # Read DEX data
    dex_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    # 1. Detect all anti-analysis mechanisms
    detections_found = []
    for det_id, det_info in _DETECTION_SIGNATURES.items():
        matches = sum(1 for ind in det_info["indicators"] if ind in dex_data)
        if matches >= 1:
            detections_found.append(
                {
                    "detection_type": det_id,
                    "indicators_matched": matches,
                    "total_indicators": len(det_info["indicators"]),
                    "confidence": round(min(matches / len(det_info["indicators"]), 1.0), 2),
                    "bypass_strategy": det_info["bypass_strategy"],
                    "difficulty": det_info["difficulty"],
                }
            )

    if not detections_found:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "message": "No anti-analysis detection mechanisms found",
            "detections_found": 0,
            "bypass_scripts": [],
            "stats": {"elapsed_seconds": elapsed, "rounds_needed": 0},
        }

    # 2. Sort by difficulty (low → medium → high)
    difficulty_order = {"low": 0, "medium": 1, "high": 2}
    detections_found.sort(key=lambda d: difficulty_order.get(d["difficulty"], 9))

    # 3. Generate bypass scripts per round
    bypass_rounds = []
    round_num = 0
    for detection in detections_found:
        if round_num >= max_rounds:
            break
        round_num += 1
        det_type = detection["detection_type"]
        script = _BYPASS_TEMPLATES.get(det_type, f"// TODO: Generate bypass for {det_type}")
        bypass_rounds.append(
            {
                "round": round_num,
                "target": det_type,
                "difficulty": detection["difficulty"],
                "script_available": det_type in _BYPASS_TEMPLATES,
                "script_preview": script[:200] + "..." if len(script) > 200 else script.strip(),
                "expected_success_rate": {
                    "low": 0.95,
                    "medium": 0.75,
                    "high": 0.50,
                }.get(detection["difficulty"], 0.50),
            }
        )

    # 4. Assemble full bypass preamble
    preamble_parts = []
    for det_type in [d["detection_type"] for d in detections_found]:
        if det_type in _BYPASS_TEMPLATES:
            preamble_parts.append(f"// === Bypass: {det_type} ===")
            preamble_parts.append(_BYPASS_TEMPLATES[det_type].strip())

    full_preamble = "\n\n".join(preamble_parts)

    # 5. Calculate overall bypass assessment
    total_detections = len(detections_found)
    high_difficulty = sum(1 for d in detections_found if d["difficulty"] == "high")
    medium_difficulty = sum(1 for d in detections_found if d["difficulty"] == "medium")
    low_difficulty = sum(1 for d in detections_found if d["difficulty"] == "low")

    expected_overall = round(
        (low_difficulty * 0.95 + medium_difficulty * 0.75 + high_difficulty * 0.50)
        / max(total_detections, 1),
        2,
    )

    if expected_overall >= 0.8:
        risk_level = "low"
    elif expected_overall >= 0.6:
        risk_level = "medium"
    else:
        risk_level = "high"

    # Remediation (for the app developer)
    remediation = []
    if low_difficulty > 0:
        remediation.append(
            f"{low_difficulty} low-difficulty detections — consider multi-layered detection"
        )
    if medium_difficulty > 0:
        remediation.append(
            f"{medium_difficulty} medium-difficulty detections — add integrity/timing checks"
        )
    if high_difficulty > 0:
        remediation.append(
            f"{high_difficulty} high-difficulty detections — these resist standard bypass"
        )
    if not any(d["detection_type"] == "native_detection" for d in detections_found):
        remediation.append("No native-layer detection found — add ptrace/TracerPid checks")

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "detections_found": total_detections,
        "detection_breakdown": {
            "low_difficulty": low_difficulty,
            "medium_difficulty": medium_difficulty,
            "high_difficulty": high_difficulty,
        },
        "detections": detections_found,
        "bypass_rounds": bypass_rounds,
        "rounds_needed": len(bypass_rounds),
        "expected_bypass_rate": expected_overall,
        "preamble_script": full_preamble[:3000],
        "preamble_length": len(full_preamble),
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "signatures_checked": len(_DETECTION_SIGNATURES),
            "bypass_templates_available": len(_BYPASS_TEMPLATES),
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
    ArtifactRegistry.register("anti_detection_iterate", output)
    return output


# =============================================================================
# C120: audit_dependency_injection_security
# =============================================================================


class DISecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


DI_DEX_PATTERNS: Dict[str, Dict[str, Any]] = {
    "di_scope_mismatch": {
        "indicators": [
            "dagger",
            "hilt",
            "Singleton",
            "ActivityScoped",
            "ViewModelScoped",
            "FragmentScoped",
            "Component",
            "Provides",
            "Binds",
            "Module",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-668",
        "description": "DI scope mismatch — Singleton-scoped components may hold references to Activity-scoped objects causing memory leaks",
        "remediation": "Ensure component scopes match lifecycle; use @ViewModelScoped for ViewModel-bound dependencies",
    },
    "di_insecure_provider": {
        "indicators": [
            "Provides",
            "Module",
            "dagger",
            "hilt",
            "OkHttpClient",
            "Retrofit",
            "HttpClient",
            "SSLSocketFactory",
            "TrustManager",
            "HostnameVerifier",
        ],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-295",
        "description": "DI module provides insecure HTTP client — OkHttp/Retrofit without certificate pinning in @Provides",
        "remediation": "Configure CertificatePinner in the @Provides method for all network clients",
    },
    "di_exposed_secret": {
        "indicators": [
            "Provides",
            "Module",
            "dagger",
            "hilt",
            "API_KEY",
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "String",
            "Named",
            "Qualifier",
        ],
        "min_matches": 5,
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "Secrets provided via DI module — API keys/tokens as @Provides String constants",
        "remediation": "Use EncryptedSharedPreferences or Android Keystore for secrets, not @Provides constants",
    },
    "di_database_unencrypted": {
        "indicators": [
            "Provides",
            "Module",
            "dagger",
            "hilt",
            "Room",
            "RoomDatabase",
            "Database",
            "SQLiteOpenHelper",
            "DatabaseBuilder",
            "databaseBuilder",
            "inMemoryDatabaseBuilder",
        ],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Database provided via DI without encryption — Room/SQLite accessible if device rooted",
        "remediation": "Use SQLCipher or Room with SupportFactory for encrypted database in @Provides",
    },
    "di_context_leak": {
        "indicators": [
            "Singleton",
            "dagger",
            "hilt",
            "Component",
            "Context",
            "Activity",
            "Application",
            "inject",
            "field",
            "constructor",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-401",
        "description": "Activity Context injected into Singleton scope — causes memory leak and potential data exposure",
        "remediation": "Inject Application context for Singleton scope; use @ActivityContext only in @ActivityScoped",
    },
    "di_dynamic_feature_unverified": {
        "indicators": [
            "dagger",
            "hilt",
            "Module",
            "InstallIn",
            "DynamicFeature",
            "SplitCompat",
            "SplitInstallManager",
            "EntryPoint",
            "EntryPointAccessors",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-829",
        "description": "Dynamic Feature module uses DI without integrity verification — sideloaded modules bypass checks",
        "remediation": "Verify dynamic feature module signatures before DI component installation",
    },
}


def _detect_di_framework(dex_data: str) -> Dict[str, bool]:
    """Detect which DI framework is used."""
    return {
        "hilt": "dagger/hilt" in dex_data or "HiltAndroidApp" in dex_data,
        "dagger": "dagger" in dex_data and "Component" in dex_data,
        "koin": "koin" in dex_data or "org/koin/" in dex_data,
        "kodein": "kodein" in dex_data or "org/kodein/" in dex_data,
    }


@tool("audit_dependency_injection_security", args_schema=DISecurityInput)
@standardize_tool_output
def audit_dependency_injection_security(apk_path: str = "") -> Dict[str, Any]:
    """
    审计Hilt/Dagger依赖注入框架的安全风险 (C120).

    检测维度:
    - 作用域不匹配(Singleton持有Activity引用)
    - 不安全的网络客户端@Provides
    - DI模块暴露密钥/Token
    - 未加密数据库@Provides
    - Context泄露到Singleton
    - Dynamic Feature未验证DI组件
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

    di_frameworks = _detect_di_framework(dex_data)
    uses_di = any(di_frameworks.values())

    if not uses_di:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_di": False,
            "frameworks": di_frameworks,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "vulnerabilities": 0},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in DI_DEX_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        matches = sum(1 for ind in indicators if ind in dex_data)
        if matches >= min_matches:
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
    if "EncryptedSharedPreferences" in dex_data:
        safe_patterns.append("encrypted_storage")
    if "CertificatePinner" in dex_data:
        safe_patterns.append("certificate_pinning")
    if "SQLCipher" in dex_data or "SupportFactory" in dex_data:
        safe_patterns.append("encrypted_database")
    if "@ActivityContext" in dex_data or "ActivityContext" in dex_data:
        safe_patterns.append("scoped_context")
    if "ProGuard" in dex_data or "R8" in dex_data:
        safe_patterns.append("code_shrinking")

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
        rem = DI_DEX_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_di": True,
        "frameworks": di_frameworks,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "vulnerabilities": len(vulnerabilities),
            "patterns_checked": len(DI_DEX_PATTERNS),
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
    ArtifactRegistry.register("audit_dependency_injection_security", output)
    return output
