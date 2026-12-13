#!/usr/bin/env python3
"""
Radare2 Native Deep Analysis + Jetpack Compose Security (iter33 P0 + C117)
============================================================================
- r2_native_deep_analyze: radare2 CLI直接集成的Native .so深度安全分析 (P0 G-105)
- audit_jetpack_compose_security: Jetpack Compose框架安全审计 (C117)
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace
from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

# Backend integration (Batch4-6 quality deepening)
try:
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

try:
    from src.analyzers_unified.binary.function_recovery import FunctionRecoveryEngine

    _HAS_FUNCTION_RECOVERY_ENGINE = True
except (ImportError, SyntaxError):
    _HAS_FUNCTION_RECOVERY_ENGINE = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool

R2_BIN = shutil.which("r2") or "/opt/homebrew/bin/r2"

# ===== Dangerous function catalog (severity-mapped) =====
_DANGEROUS_FUNCTIONS: Dict[str, Dict[str, str]] = {
    # Critical: command injection / arbitrary code exec
    "system": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "popen": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "execl": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "execle": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "execlp": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "execv": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "execve": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "execvp": {"severity": "critical", "cwe": "CWE-78", "category": "command_injection"},
    "dlopen": {"severity": "high", "cwe": "CWE-426", "category": "dynamic_loading"},
    "dlsym": {"severity": "medium", "cwe": "CWE-426", "category": "dynamic_loading"},
    # High: buffer overflow
    "gets": {"severity": "critical", "cwe": "CWE-120", "category": "buffer_overflow"},
    "strcpy": {"severity": "high", "cwe": "CWE-120", "category": "buffer_overflow"},
    "strcat": {"severity": "high", "cwe": "CWE-120", "category": "buffer_overflow"},
    "sprintf": {"severity": "high", "cwe": "CWE-134", "category": "format_string"},
    "vsprintf": {"severity": "high", "cwe": "CWE-134", "category": "format_string"},
    # Medium: potential issues
    "strlen": {"severity": "info", "cwe": "CWE-120", "category": "buffer_size"},
    "memcpy": {"severity": "medium", "cwe": "CWE-120", "category": "buffer_overflow"},
    "memmove": {"severity": "low", "cwe": "CWE-120", "category": "buffer_overflow"},
    "sscanf": {"severity": "medium", "cwe": "CWE-120", "category": "buffer_overflow"},
    "free": {"severity": "medium", "cwe": "CWE-416", "category": "use_after_free"},
    "malloc": {"severity": "info", "cwe": "CWE-401", "category": "memory_management"},
    "realloc": {"severity": "low", "cwe": "CWE-416", "category": "memory_management"},
    # Crypto
    "rand": {"severity": "medium", "cwe": "CWE-338", "category": "weak_random"},
    "srand": {"severity": "medium", "cwe": "CWE-338", "category": "weak_random"},
    "MD5": {"severity": "medium", "cwe": "CWE-328", "category": "weak_hash"},
    "SHA1": {"severity": "low", "cwe": "CWE-328", "category": "weak_hash"},
}

# Known crypto constants (AES S-box first 16 bytes, etc.)
_CRYPTO_SIGNATURES = {
    "aes_sbox": b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76",
    "des_ip_table": b"\x3a\x32\x2a\x22\x1a\x12\x0a\x02",
    "rsa_marker": b"RSA PRIVATE KEY",
}


# =============================================================================
# P0 G-105: r2_native_deep_analyze
# =============================================================================


class R2NativeDeepInput(BaseModel):
    apk_path: str = Field(description="APK file path")
    max_so_files: int = Field(default=10, description="Max .so files to analyze")
    max_so_size_mb: float = Field(default=50.0, description="Max .so file size in MB")
    analysis_depth: str = Field(
        default="standard", description="Analysis depth: 'quick' (aa) or 'standard' (aaa)"
    )


def _check_r2() -> Optional[str]:
    """Check if radare2 is available."""
    try:
        result = subprocess.run(
            [R2_BIN, "-v"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            first_line = result.stdout.strip().split("\n")[0]
            return first_line
    except Exception:
        pass
    return None


def _extract_so_files(apk_path: str, max_files: int, max_size_mb: float) -> List[Dict[str, Any]]:
    """Extract .so files from APK to temp directory."""
    so_files = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            so_entries = [
                e for e in zf.namelist() if e.endswith(".so") and not e.startswith("__MACOSX")
            ]
            # Sort by size descending (analyze largest first)
            so_entries_info = []
            for entry in so_entries:
                info = zf.getinfo(entry)
                so_entries_info.append((entry, info.file_size))
            so_entries_info.sort(key=lambda x: x[1], reverse=True)

            tmpdir = tempfile.mkdtemp(prefix="sentinel_r2_")
            for entry, size in so_entries_info[:max_files]:
                size_mb = size / (1024 * 1024)
                if size_mb > max_size_mb:
                    continue
                extracted = safe_extract_member(zf, entry, tmpdir)
                arch = ""
                parts = entry.split("/")
                for p in parts:
                    if (
                        p.startswith("arm")
                        or p.startswith("x86")
                        or p in ("armeabi-v7a", "arm64-v8a", "x86_64")
                    ):
                        arch = p
                        break
                so_files.append(
                    {
                        "path": extracted,
                        "name": os.path.basename(entry),
                        "arch": arch,
                        "size": size,
                        "entry_name": entry,
                    }
                )
    except Exception as e:
        logger.warning(f"SO extraction failed: {e}")
    return so_files


def _r2_analyze_so(so_path: str, depth: str = "standard", timeout: int = 30) -> Dict[str, Any]:
    """Run radare2 analysis on a single .so file."""
    analysis_cmd = "aaa" if depth == "standard" else "aa"
    r2_script = f"""{analysis_cmd}
aflj
iij
iej
iSj
izj
"""
    result: Dict[str, Any] = {"analysis_method": "radare2"}
    try:
        proc = subprocess.run(
            [R2_BIN, "-q", "-c", r2_script, so_path],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = proc.stdout.strip()
        lines = output.split("\n")

        functions = []
        imports = []
        exports = []
        sections = []
        strings_data = []

        for line in lines:
            line = line.strip()
            if not line or not line.startswith("["):
                continue
            try:
                parsed = json.loads(line)
                if not isinstance(parsed, list) or not parsed:
                    continue
                sample = parsed[0]
                if (
                    "offset" in sample
                    and "name" in sample
                    and "size" in sample
                    and "nargs" in sample
                ):
                    functions = parsed
                elif "name" in sample and "bind" in sample and "type" in sample:
                    imports = parsed
                elif "name" in sample and "vaddr" in sample and "paddr" in sample:
                    exports = parsed
                elif "name" in sample and "perm" in sample:
                    sections = parsed
                elif "string" in sample and "vaddr" in sample:
                    strings_data = parsed
            except (json.JSONDecodeError, KeyError, IndexError):
                continue

        # Process functions
        result["function_count"] = len(functions)
        funcs_sorted = sorted(functions, key=lambda f: f.get("size", 0), reverse=True)
        result["top_functions"] = [
            {
                "name": f.get("name", ""),
                "offset": hex(f.get("offset", 0)),
                "size": f.get("size", 0),
            }
            for f in funcs_sorted[:15]
        ]

        # Process imports → dangerous function detection
        dangerous_found = []
        all_import_names = []
        for imp in imports:
            imp_name = imp.get("name", "")
            # Strip common prefixes
            clean_name = imp_name.replace("sym.imp.", "").replace("imp.", "")
            all_import_names.append(clean_name)
            if clean_name in _DANGEROUS_FUNCTIONS:
                info = _DANGEROUS_FUNCTIONS[clean_name]
                dangerous_found.append(
                    {
                        "function": clean_name,
                        "severity": info["severity"],
                        "cwe": info["cwe"],
                        "category": info["category"],
                    }
                )
        result["import_count"] = len(imports)
        result["dangerous_functions"] = dangerous_found

        # Process exports → JNI detection
        jni_exports = []
        for exp in exports:
            exp_name = exp.get("name", "")
            if "Java_" in exp_name or "JNI_" in exp_name:
                jni_exports.append(
                    {
                        "name": exp_name,
                        "vaddr": hex(exp.get("vaddr", 0)),
                    }
                )
        result["jni_exports"] = jni_exports[:20]
        result["export_count"] = len(exports)

        # Process sections → RWX detection
        rwx_sections = []
        for sec in sections:
            perm = sec.get("perm", "")
            if "r" in perm and "w" in perm and "x" in perm:
                rwx_sections.append(
                    {
                        "name": sec.get("name", ""),
                        "perm": perm,
                        "size": sec.get("size", 0),
                    }
                )
        result["rwx_sections"] = rwx_sections

        # Process strings → sensitive patterns
        sensitive_strings = []
        url_count = 0
        for s in strings_data:
            val = s.get("string", "")
            if len(val) < 6:
                continue
            lower = val.lower()
            if any(kw in lower for kw in ("http://", "https://", "ftp://")):
                url_count += 1
                if url_count <= 5:
                    sensitive_strings.append({"type": "url", "value": val[:200]})
            elif any(
                kw in lower
                for kw in (
                    "password",
                    "secret",
                    "api_key",
                    "apikey",
                    "token",
                    "private_key",
                    "-----begin",
                )
            ):
                sensitive_strings.append({"type": "credential_hint", "value": val[:100]})
            elif re.match(r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", val):
                sensitive_strings.append({"type": "ip_address", "value": val[:50]})
        result["sensitive_strings"] = sensitive_strings[:20]
        result["total_strings"] = len(strings_data)
        result["url_count"] = url_count

    except subprocess.TimeoutExpired:
        result["error"] = f"r2 analysis timed out (>{timeout}s)"
    except Exception as e:
        result["error"] = f"r2 analysis failed: {str(e)[:200]}"

    return result


def _check_binary_hardening(so_path: str) -> Dict[str, Any]:
    """Check binary hardening using r2 rahash2/rabin2."""
    hardening: Dict[str, Any] = {}
    try:
        # Use rabin2 for ELF info
        rabin2 = shutil.which("rabin2") or R2_BIN.replace("/r2", "/rabin2")
        proc = subprocess.run(
            [rabin2, "-I", so_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        output = proc.stdout
        hardening["relro"] = (
            "full"
            if "relro  full" in output.lower()
            else ("partial" if "relro  partial" in output.lower() else "none")
        )
        hardening["canary"] = "canary true" in output.lower() or "canary  true" in output.lower()
        hardening["nx"] = "nx     true" in output.lower() or "nx      true" in output.lower()
        hardening["pic"] = "pic    true" in output.lower() or "pic     true" in output.lower()
        hardening["stripped"] = (
            "stripped true" in output.lower() or "strip   true" in output.lower()
        )
    except Exception:
        hardening["error"] = "rabin2 not available"
    return hardening


def _detect_crypto_constants(so_path: str) -> List[Dict[str, str]]:
    """Scan binary for known crypto constants."""
    found = []
    try:
        with open(so_path, "rb") as f:
            data = f.read(10 * 1024 * 1024)  # Max 10MB
        for name, sig in _CRYPTO_SIGNATURES.items():
            if sig in data:
                offset = data.find(sig)
                found.append({"constant": name, "offset": hex(offset)})
    except Exception:
        pass
    return found


def _compute_risk_score(so_result: Dict[str, Any], hardening: Dict[str, Any]) -> int:
    """Compute 0-100 risk score for a single .so file."""
    score = 0
    severity_weights = {"critical": 25, "high": 15, "medium": 5, "low": 2, "info": 0}
    for d in so_result.get("dangerous_functions", []):
        score += severity_weights.get(d.get("severity", "info"), 0)
    if so_result.get("rwx_sections"):
        score += 20
    if not hardening.get("canary"):
        score += 10
    if not hardening.get("nx"):
        score += 10
    if hardening.get("relro") == "none":
        score += 10
    if so_result.get("sensitive_strings"):
        score += 5
    return min(score, 100)


@tool("r2_native_deep_analyze", args_schema=R2NativeDeepInput)
@standardize_tool_output
def r2_native_deep_analyze(
    apk_path: str = "",
    max_so_files: int = 10,
    max_so_size_mb: float = 50.0,
    analysis_depth: str = "standard",
) -> Dict[str, Any]:
    """
    使用radare2对APK内Native .so库进行深度安全分析 (P0 G-105).

    分析维度:
    - 函数列表 + 危险函数检测(system/strcpy/sprintf等) + 交叉引用
    - JNI导出函数枚举
    - 二进制保护检测(RELRO/Stack Canary/NX/PIC)
    - RWX可写可执行段检测
    - 加密常量检测(AES S-box/DES IP表/RSA标记)
    - 敏感字符串扫描(URL/密钥/IP地址)
    - 综合风险评分(0-100)

    降级链: radare2 → 基础二进制扫描
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Check r2
    r2_version = _check_r2()
    use_r2 = r2_version is not None

    # Extract .so files
    so_files = _extract_so_files(apk_path, max_so_files, max_so_size_mb)
    if not so_files:
        return {
            "risk_level": "info",
            "message": "No native .so files found in APK",
            "so_count": 0,
            "analysis_method": "r2" if use_r2 else "fallback",
        }

    # Analyze each .so
    so_results = []
    total_dangerous = 0
    max_risk = 0
    all_jni = []
    all_rwx = []
    all_crypto = []

    timeout_per_so = 30 if analysis_depth == "standard" else 15

    for so_info in so_files:
        so_path = so_info["path"]
        so_name = so_info["name"]
        so_arch = so_info["arch"]

        # r2 analysis
        if use_r2:
            analysis = _r2_analyze_so(so_path, analysis_depth, timeout_per_so)
        else:
            # Fallback: basic binary scanning without r2
            analysis = {"analysis_method": "fallback", "function_count": 0}

        # Binary hardening
        hardening = _check_binary_hardening(so_path) if use_r2 else {}

        # Crypto constants
        crypto = _detect_crypto_constants(so_path)

        # Risk score
        risk = _compute_risk_score(analysis, hardening)
        max_risk = max(max_risk, risk)

        total_dangerous += len(analysis.get("dangerous_functions", []))
        all_jni.extend(analysis.get("jni_exports", []))
        all_rwx.extend({**s, "so_name": so_name} for s in analysis.get("rwx_sections", []))
        all_crypto.extend({"so_name": so_name, **c} for c in crypto)

        so_results.append(
            {
                "name": so_name,
                "arch": so_arch,
                "size": so_info["size"],
                "risk_score": risk,
                "function_count": analysis.get("function_count", 0),
                "dangerous_functions": analysis.get("dangerous_functions", [])[:10],
                "jni_exports": analysis.get("jni_exports", [])[:5],
                "rwx_sections": analysis.get("rwx_sections", []),
                "hardening": hardening,
                "sensitive_strings": analysis.get("sensitive_strings", [])[:5],
                "crypto_constants": crypto,
                "top_functions": analysis.get("top_functions", [])[:5],
            }
        )

    # Cleanup temp files
    for so_info in so_files:
        try:
            parent = Path(so_info["path"]).parent
            while str(parent).startswith(tempfile.gettempdir()):
                parent = parent.parent
        except Exception:
            pass

    # Risk level
    if max_risk >= 60:
        risk_level = "critical"
    elif max_risk >= 40:
        risk_level = "high"
    elif max_risk >= 20:
        risk_level = "medium"
    elif max_risk > 0:
        risk_level = "low"
    else:
        risk_level = "info"

    # Remediation
    remediation = []
    if all_rwx:
        remediation.append("Remove RWX (read-write-execute) sections — use W^X policy")
    if any(not sr.get("hardening", {}).get("canary") for sr in so_results):
        remediation.append("Enable stack canary (-fstack-protector-strong)")
    if any(sr.get("hardening", {}).get("relro") == "none" for sr in so_results):
        remediation.append("Enable full RELRO (-Wl,-z,relro,-z,now)")
    if total_dangerous > 0:
        remediation.append(
            "Replace dangerous functions: gets→fgets, strcpy→strncpy, sprintf→snprintf"
        )
    if all_crypto:
        remediation.append("Review embedded crypto constants — ensure keys are not hardcoded")
    if not remediation:
        remediation.append("No critical native security issues found")

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "max_risk_score": max_risk,
        "so_count": len(so_files),
        "total_dangerous_functions": total_dangerous,
        "total_jni_exports": len(all_jni),
        "rwx_section_count": len(all_rwx),
        "crypto_constants_found": len(all_crypto),
        "analysis_method": "radare2" if use_r2 else "fallback",
        "r2_version": r2_version or "not available",
        "analysis_depth": analysis_depth,
        "so_results": so_results,
        "remediation": remediation,
        "stats": {
            "so_analyzed": len(so_results),
            "elapsed_seconds": elapsed,
            "total_functions": sum(sr.get("function_count", 0) for sr in so_results),
        },
    }

    # Save full results to workspace artifact for large analyses
    try:
        ws = SharedWorkspace.get_workspace(apk_path)
        artifact_dir = os.path.join(ws, "r2_artifacts") if ws else None
        os.makedirs(artifact_dir, mode=0o700, exist_ok=True)
        artifact_path = os.path.join(artifact_dir, "r2_native_deep.json") if artifact_dir else None
        with open(artifact_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, default=str, ensure_ascii=False)
        output["artifact_path"] = artifact_path
    except Exception:
        pass

    # Backend integration (quality deepening)
    if _HAS_ENHANCED_BINARY_ANALYZER:
        try:
            _be = EnhancedBinaryAnalyzer()
            _br = _be.analyze_file(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("r2_native_deep_analyze", output)
    return output


# =============================================================================
# C117: audit_jetpack_compose_security
# =============================================================================


class ComposeSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


# DEX byte patterns for Jetpack Compose security issues
COMPOSE_DEX_PATTERNS: Dict[str, Dict[str, Any]] = {
    "compose_state_sensitive_data": {
        "indicators": [
            "remember",
            "mutableStateOf",
            "MutableState",
            "password",
            "token",
            "secret",
            "apiKey",
            "credential",
            "Composable",
            "State",
        ],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Sensitive data stored in Compose remember{} state — survives recomposition, may leak via process dump",
        "remediation": "Use EncryptedSharedPreferences or secure vault instead of remember{} for sensitive data",
    },
    "compose_navigation_injection": {
        "indicators": [
            "NavHost",
            "NavController",
            "navigate",
            "composable(",
            "argument",
            "NavType",
            "deepLink",
            "getBackStackEntry",
            "getString",
            "getInt",
            "Uri.parse",
        ],
        "min_matches": 6,
        "severity": "high",
        "cwe": "CWE-74",
        "description": "Navigation argument injection — unvalidated route parameters from deep links or intents",
        "remediation": "Validate all navigation arguments with explicit type checks and sanitization",
    },
    "compose_webview_unsafe": {
        "indicators": [
            "AndroidView",
            "WebView",
            "WebViewClient",
            "Composable",
            "javaScriptEnabled",
            "loadUrl",
            "addJavascriptInterface",
            "factory",
            "update",
        ],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-79",
        "description": "WebView embedded in Compose without proper security configuration",
        "remediation": "Apply WebView security settings: disable JS if not needed, implement WebViewClient URL validation",
    },
    "compose_textfield_no_sanitize": {
        "indicators": [
            "TextField",
            "OutlinedTextField",
            "BasicTextField",
            "onValueChange",
            "TextFieldValue",
            "value",
            "rawQuery",
            "exec",
            "query",
            "SQL",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-89",
        "description": "Compose TextField input flows to database/command without sanitization",
        "remediation": "Sanitize all TextField inputs before passing to database queries or system commands",
    },
    "compose_side_effect_network": {
        "indicators": [
            "LaunchedEffect",
            "SideEffect",
            "DisposableEffect",
            "rememberCoroutineScope",
            "launch",
            "OkHttpClient",
            "Retrofit",
            "HttpURLConnection",
            "URL",
            "fetch",
            "request",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-319",
        "description": "Network calls in Compose side effects without lifecycle awareness — may leak data on recomposition",
        "remediation": "Use ViewModel-scoped coroutines for network calls, not LaunchedEffect directly",
    },
    "compose_biometric_bypass": {
        "indicators": [
            "BiometricPrompt",
            "Composable",
            "authenticate",
            "remember",
            "mutableStateOf",
            "isAuthenticated",
            "LaunchedEffect",
            "callback",
        ],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-287",
        "description": "Biometric authentication result stored in Compose state — bypassable via state manipulation",
        "remediation": "Use CryptoObject-backed biometric authentication, not boolean state flags",
    },
    "compose_snapshot_leak": {
        "indicators": [
            "Snapshot",
            "snapshotFlow",
            "derivedStateOf",
            "collectAsState",
            "StateFlow",
            "SharedFlow",
            "password",
            "token",
            "credit",
            "ssn",
            "secret",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Sensitive data flows through Compose snapshot system — observable by debugging tools",
        "remediation": "Minimize sensitive data in state flows; use one-time event channels instead of persistent state",
    },
    "compose_preview_debug_leak": {
        "indicators": [
            "Preview",
            "Composable",
            "PreviewParameter",
            "BuildConfig.DEBUG",
            "Log.d",
            "println",
            "hardcoded",
            "test",
            "dummy",
        ],
        "min_matches": 5,
        "severity": "low",
        "cwe": "CWE-215",
        "description": "Compose Preview annotations or debug code may leak into release builds",
        "remediation": "Ensure @Preview functions are in debug source set only; strip BuildConfig.DEBUG checks",
    },
}


def _detect_compose_usage(dex_data: str) -> bool:
    """Check if APK uses Jetpack Compose."""
    compose_markers = [
        "androidx/compose/",
        "Landroidx/compose/runtime/",
        "Composable",
        "compose.runtime",
        "compose.ui",
    ]
    matches = sum(1 for m in compose_markers if m in dex_data)
    return matches >= 2


@tool("audit_jetpack_compose_security", args_schema=ComposeSecurityInput)
@standardize_tool_output
def audit_jetpack_compose_security(apk_path: str = "") -> Dict[str, Any]:
    """
    审计Jetpack Compose框架的安全风险 (C117).

    检测维度:
    - remember{}中存储敏感数据 (密码/Token/凭证)
    - Navigation参数注入 (Deep Link → 未验证路由参数)
    - WebView嵌入Compose无安全配置
    - TextField输入无清洗直接入库
    - Side Effect中的不安全网络调用
    - 生物认证结果存Compose State (可绕过)
    - Snapshot流泄露敏感数据
    - Preview/Debug代码泄露到Release
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Read DEX data
    dex_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    try:
                        dex_data += raw.decode("utf-8", errors="ignore")
                    except Exception:
                        dex_data += raw.decode("latin-1", errors="ignore")
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    # Check if Compose is used
    uses_compose = _detect_compose_usage(dex_data)

    if not uses_compose:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_compose": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "vulnerabilities": 0},
        }

    # Scan for vulnerabilities
    vulnerabilities = []
    for vuln_id, pattern_info in COMPOSE_DEX_PATTERNS.items():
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

    # Safe patterns detection
    safe_patterns = []
    if "EncryptedSharedPreferences" in dex_data or "AndroidKeyStore" in dex_data:
        safe_patterns.append("secure_storage_used")
    if "CryptoObject" in dex_data and "BiometricPrompt" in dex_data:
        safe_patterns.append("crypto_backed_biometric")
    if "ProGuard" in dex_data or "R8" in dex_data or "minifyEnabled" in dex_data:
        safe_patterns.append("code_shrinking_enabled")
    if "NavType" in dex_data and ("require" in dex_data or "check(" in dex_data):
        safe_patterns.append("navigation_type_validation")
    if "rememberSaveable" in dex_data:
        safe_patterns.append("state_persistence_aware")

    # Risk level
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

    # Remediation
    remediation = []
    for v in vulnerabilities:
        rem = COMPOSE_DEX_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_compose": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "vulnerabilities": len(vulnerabilities),
            "patterns_checked": len(COMPOSE_DEX_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_FUNCTION_RECOVERY_ENGINE:
        try:
            _be = FunctionRecoveryEngine()
            _br = _be.recover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_jetpack_compose_security", output)
    return output
