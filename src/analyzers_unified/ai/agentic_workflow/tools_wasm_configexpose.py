#!/usr/bin/env python3
"""
WebAssembly Security + Build Config Exposure (iter43 C127 + C128)
=================================================================
- audit_wasm_security: WebAssembly/WASM使用安全审计 (C127)
- audit_build_config_exposure: 构建配置泄露审计 (C128)
"""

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
# C127: audit_wasm_security
# =============================================================================


class WasmSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_WASM_PATTERNS: Dict[str, Dict[str, Any]] = {
    "wasm_execution_webview": {
        "indicators": [
            "WebAssembly",
            "wasm",
            "instantiate",
            "compile",
            "WebView",
            "evaluateJavascript",
            "loadUrl",
            "addJavascriptInterface",
            "Module",
        ],
        "trigger_indicators": ["WebAssembly", "wasm"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-94",
        "description": "WebAssembly execution in WebView — WASM modules can bypass "
        "JavaScript security restrictions and execute arbitrary computation",
        "remediation": "Validate WASM module integrity (hash check); restrict WebView "
        "to trusted origins; disable WebAssembly if not needed",
    },
    "wasm_memory_unsafe": {
        "indicators": [
            "WebAssembly",
            "Memory",
            "buffer",
            "grow",
            "ArrayBuffer",
            "SharedArrayBuffer",
            "Uint8Array",
            "DataView",
        ],
        "trigger_indicators": ["WebAssembly", "Memory"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-119",
        "description": "WASM linear memory direct access — buffer overflow/underflow "
        "in WASM module can corrupt shared memory",
        "remediation": "Bound-check all WASM memory access; use memory.grow() limits; "
        "isolate WASM memory from JavaScript heap",
    },
    "wasm_native_bridge": {
        "indicators": [
            "emscripten",
            "wasm-bindgen",
            "wasi",
            "System.loadLibrary",
            "native",
            "JNI",
            "WebAssembly",
            "importObject",
        ],
        "trigger_indicators": ["emscripten", "wasi", "wasm-bindgen"],
        "min_matches": 2,
        "severity": "high",
        "cwe": "CWE-426",
        "description": "WASM-to-native bridge — Emscripten/WASI compiled modules may "
        "expose native functions to web context",
        "remediation": "Audit WASM import table; restrict available host functions; "
        "validate all data crossing WASM boundary",
    },
    "wasm_crypto_offload": {
        "indicators": [
            "WebAssembly",
            "crypto",
            "encrypt",
            "decrypt",
            "hash",
            "sign",
            "verify",
            "AES",
            "SHA",
        ],
        "trigger_indicators": ["WebAssembly", "crypto"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-327",
        "description": "Cryptographic operations in WASM — custom crypto implementation "
        "in WASM may have side-channel vulnerabilities",
        "remediation": "Use platform crypto APIs (SubtleCrypto/Android Keystore) instead "
        "of WASM-based crypto; audit for timing attacks",
    },
    "wasm_dynamic_load": {
        "indicators": [
            "WebAssembly",
            "instantiateStreaming",
            "fetch",
            "Response",
            "compileStreaming",
            "URL",
            "XMLHttpRequest",
            "download",
        ],
        "trigger_indicators": ["instantiateStreaming", "compileStreaming"],
        "min_matches": 2,
        "severity": "critical",
        "cwe": "CWE-494",
        "description": "Dynamic WASM module loading from network — remote code execution "
        "if module source is not verified",
        "remediation": "Pin WASM module hash (SRI); load only from trusted origins; "
        "verify module integrity before instantiation",
    },
    "wasm_thread_shared": {
        "indicators": [
            "SharedArrayBuffer",
            "Atomics",
            "Worker",
            "postMessage",
            "WebAssembly",
            "thread",
            "SharedWorker",
            "ServiceWorker",
        ],
        "trigger_indicators": ["SharedArrayBuffer", "Atomics"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-362",
        "description": "WASM shared memory threading — race conditions in multi-threaded "
        "WASM (SharedArrayBuffer + Atomics) can cause data corruption",
        "remediation": "Use proper Atomics operations for all shared memory access; "
        "enable COOP/COEP headers for SharedArrayBuffer",
    },
    "wasm_obfuscation_hide": {
        "indicators": [
            "WebAssembly",
            "wasm",
            "obfuscate",
            "encrypt",
            "pack",
            "compress",
            "base64",
            "atob",
            "btoa",
        ],
        "trigger_indicators": ["WebAssembly", "wasm"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-506",
        "description": "WASM used to hide logic — app logic compiled to WASM binary "
        "to resist reverse engineering (potential malware indicator)",
        "remediation": "Flag WASM modules for manual security review; "
        "decompile WASM to WAT format for analysis",
    },
}


@tool("audit_wasm_security", args_schema=WasmSecurityInput)
@standardize_tool_output
def audit_wasm_security(apk_path: str = "") -> Dict[str, Any]:
    """
    WebAssembly/WASM使用安全审计 (C127).

    检测维度:
    - WebView中WASM执行(代码注入风险)
    - WASM线性内存直接访问(缓冲区溢出)
    - WASM-Native桥接(Emscripten/WASI暴露)
    - WASM加密操作(侧信道风险)
    - 网络动态WASM模块加载(RCE)
    - WASM共享内存线程(竞态条件)
    - WASM代码混淆隐藏(恶意软件指标)
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = ""
    asset_files = []
    wasm_files = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    dex_data += raw.decode("utf-8", errors="ignore")
                if entry.startswith("assets/"):
                    asset_files.append(entry)
                if entry.endswith((".wasm", ".wasm.gz")):
                    wasm_files.append(entry)
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    # Check if WASM is used
    has_wasm_code = "WebAssembly" in dex_data or "wasm" in dex_data
    has_wasm_files = len(wasm_files) > 0
    has_emscripten = "emscripten" in dex_data

    if not has_wasm_code and not has_wasm_files and not has_emscripten:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_wasm": False,
            "wasm_files": [],
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_WASM_PATTERNS)},
        }

    # Scan for WASM security patterns
    vulnerabilities = []
    for vuln_id, pattern_info in _WASM_PATTERNS.items():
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

    # Safe patterns
    safe_patterns = []
    if "integrity" in dex_data.lower() and "wasm" in dex_data.lower():
        safe_patterns.append("wasm_integrity_check")
    if "Content-Security-Policy" in dex_data:
        safe_patterns.append("csp_enabled")
    if "crossOriginIsolated" in dex_data:
        safe_patterns.append("cross_origin_isolation")

    # Severity distribution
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
        rem = _WASM_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_wasm": True,
        "wasm_files": wasm_files[:10],
        "has_emscripten": has_emscripten,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_WASM_PATTERNS),
            "wasm_files_found": len(wasm_files),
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
    ArtifactRegistry.register("audit_wasm_security", output)
    return output


# =============================================================================
# C128: audit_build_config_exposure
# =============================================================================


class BuildConfigInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_CONFIG_PATTERNS: Dict[str, Dict[str, Any]] = {
    "debug_flag_enabled": {
        "indicators": [
            "BuildConfig",
            "DEBUG",
            "true",
            "android:debuggable",
            "isDebuggable",
            "Log.d",
            "Log.v",
            "StrictMode",
        ],
        "trigger_indicators": ["BuildConfig", "DEBUG"],
        "min_matches": 3,
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "Debug mode enabled in production — debuggable APK allows "
        "runtime debugging, memory inspection, and code injection",
        "remediation": "Set debuggable=false in release builds; remove all debug "
        "BuildConfig flags; use ProGuard to strip debug code",
    },
    "staging_url_leak": {
        "indicators": [
            "staging",
            "dev.",
            "test.",
            "localhost",
            "10.0.2.2",
            "192.168.",
            "127.0.0.1",
            "BASE_URL",
            "API_URL",
            "ENDPOINT",
        ],
        "trigger_indicators": ["staging", "dev.", "localhost", "10.0.2.2"],
        "min_matches": 2,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Staging/development URLs in production build — internal "
        "endpoints exposed, may lack production security controls",
        "remediation": "Use build flavors to separate staging/production URLs; "
        "verify BASE_URL in CI/CD pipeline before release",
    },
    "test_credentials_leak": {
        "indicators": [
            "test_user",
            "test_password",
            "admin123",
            "test_api_key",
            "demo_token",
            "sandbox",
            "test_secret",
            "mock_",
        ],
        "trigger_indicators": ["test_user", "test_password", "test_api_key"],
        "min_matches": 1,
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "Test credentials hardcoded in production — test accounts "
        "may have elevated privileges or bypass authentication",
        "remediation": "Remove all test credentials from code; use build-time "
        "injection with CI/CD secrets management",
    },
    "version_info_exposure": {
        "indicators": [
            "BuildConfig",
            "VERSION_NAME",
            "VERSION_CODE",
            "BUILD_TYPE",
            "FLAVOR",
            "APPLICATION_ID",
            "versionName",
            "versionCode",
        ],
        "trigger_indicators": ["BuildConfig", "VERSION_NAME"],
        "min_matches": 3,
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Build version info accessible — version details can help "
        "attackers target known vulnerabilities for specific versions",
        "remediation": "Minimize exposed build metadata; don't display version "
        "in user-facing UI unless required",
    },
    "signing_config_leak": {
        "indicators": [
            "storePassword",
            "keyPassword",
            "keyAlias",
            "storeFile",
            ".jks",
            ".keystore",
            "signingConfig",
            "release",
        ],
        "trigger_indicators": ["storePassword", "keyPassword"],
        "min_matches": 2,
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "Signing configuration data in APK — keystore passwords "
        "or signing details hardcoded in app resources",
        "remediation": "Store signing config in CI/CD environment variables; "
        "never commit keystore passwords to source control",
    },
    "feature_flag_leak": {
        "indicators": [
            "FEATURE_",
            "ENABLE_",
            "TOGGLE_",
            "feature_flag",
            "remote_config",
            "FirebaseRemoteConfig",
            "LaunchDarkly",
        ],
        "trigger_indicators": ["FEATURE_", "ENABLE_", "TOGGLE_"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Feature flags visible in production — unreleased features "
        "can be discovered and potentially activated",
        "remediation": "Use server-side feature flags (Firebase Remote Config); "
        "strip unused feature code with R8/ProGuard",
    },
    "internal_comment_leak": {
        "indicators": [
            "TODO",
            "FIXME",
            "HACK",
            "XXX",
            "WORKAROUND",
            "TEMP",
            "REMOVE",
            "internal use",
            "not for production",
        ],
        "trigger_indicators": ["TODO", "FIXME", "HACK"],
        "min_matches": 2,
        "severity": "low",
        "cwe": "CWE-615",
        "description": "Internal development comments in production code — TODOs/FIXMEs "
        "reveal incomplete features and potential security gaps",
        "remediation": "Strip comments with ProGuard/R8; enforce no-TODO policy "
        "in CI/CD; use issue tracker instead of code comments",
    },
}


@tool("audit_build_config_exposure", args_schema=BuildConfigInput)
@standardize_tool_output
def audit_build_config_exposure(apk_path: str = "") -> Dict[str, Any]:
    """
    构建配置泄露审计 (C128).

    检测维度:
    - Debug标志泄露(debuggable=true)
    - 预发布/测试环境URL泄露(staging/localhost)
    - 测试凭据硬编码(test_user/test_password)
    - 版本信息暴露(BuildConfig)
    - 签名配置泄露(keystore密码)
    - Feature Flag泄露(未发布功能)
    - 内部注释泄露(TODO/FIXME/HACK)
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # c191: 流式扫描（逐 entry 读→检查→立即释放）——修复把全部
    # dex+res 拼接成单个巨型字符串导致的 +2GB 内存尖峰。
    # 子串存在性检查逐 entry 等价（entry 边界拼接不产生新子串）。
    has_build_config = False
    debuggable_seen: set = set()  # c191: 全局 debuggable 存在性（跨 entry 组合）
    indicator_hits: set = set()  # 全部 indicators 的命中集合
    trigger_hits: set = set()  # 全部 trigger_indicators 的命中集合
    safe_flags: set = set()  # safe pattern 探针
    all_indicators: set = set()
    all_triggers: set = set()
    for pinfo in _CONFIG_PATTERNS.values():
        all_indicators.update(pinfo["indicators"])
        all_triggers.update(pinfo.get("trigger_indicators", []))
    early_probe = {"staging", "DEBUG", "TODO"}
    early_hits: set = set()
    _SCAN_CHUNK_BYTES = 8 * 1024 * 1024  # 8MB 分块
    _SCAN_OVERLAP_BYTES = 512  # 重叠窗口（indicators 全 ASCII）

    def _scan_text(buf: bytes, is_dex: bool) -> None:
        if is_dex and (b"BuildConfig" in buf or b"versionName" in buf):
            nonlocal has_build_config
            has_build_config = True
        for ind in all_indicators:
            if ind.encode() in buf:
                indicator_hits.add(ind)
        for trg in all_triggers:
            if trg.encode() in buf:
                trigger_hits.add(trg)
        for probe in early_probe:
            if probe.encode() in buf:
                early_hits.add(probe)
        for flag, needles in (
            ("code_shrinking_enabled", (b"ProGuard", b"R8", b"minifyEnabled")),
            ("release_build_detected", (b"release",)),
            ("obfuscation_enabled", (b"obfuscate", b"Obfuscate")),
        ):
            if any(n in buf for n in needles):
                safe_flags.add(flag)
        if b"debuggable" in buf or b"Debuggable" in buf:
            debuggable_seen.add(True)
        if b"obfuscate" in buf or b"Obfuscate" in buf:
            safe_flags.add("obfuscation_enabled")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                is_dex = entry.endswith(".dex")
                is_res = entry == "AndroidManifest.xml" or entry.startswith("res/")
                if not (is_dex or is_res):
                    continue
                # c191: bytes 层分块检查（indicators 全 ASCII，bytes
                # 子串等价；分块 + 重叠窗口避免跨块漏匹配）——
                # 避免 decode 成 str 的拷贝放大与单 dex 全量驻留
                try:
                    with zf.open(entry) as stream:
                        overlap = b""
                        while True:
                            chunk = stream.read(_SCAN_CHUNK_BYTES)
                            if not chunk:
                                break
                            buf = overlap + chunk
                            _scan_text(buf, is_dex)
                            overlap = buf[-_SCAN_OVERLAP_BYTES:]
                except Exception:
                    continue
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    if not has_build_config and not early_hits:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "has_build_config": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_CONFIG_PATTERNS)},
        }

    # Scan for config exposure patterns
    vulnerabilities = []
    for vuln_id, pattern_info in _CONFIG_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        trigger = pattern_info.get("trigger_indicators", [])

        matches = sum(1 for ind in indicators if ind in indicator_hits)
        trigger_present = any(t in trigger_hits for t in trigger) if trigger else True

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

    # Safe patterns（c191: 流式扫描的命中集合；release_build_detected
    # 语义 = 全局有 release 且全局无 debuggable）
    if debuggable_seen:
        safe_flags.discard("release_build_detected")
    safe_patterns = [
        f
        for f in ("code_shrinking_enabled", "release_build_detected", "obfuscation_enabled")
        if f in safe_flags
    ]

    # Severity distribution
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
        rem = _CONFIG_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "has_build_config": has_build_config,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_CONFIG_PATTERNS),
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
    ArtifactRegistry.register("audit_build_config_exposure", output)
    return output
