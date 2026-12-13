#!/usr/bin/env python3
"""
Native Symbol Deep Analysis + XML Injection Security (iter40 P0 + C124)
=======================================================================
- analyze_native_symbols_deep: SO库深度符号分析 (P0 G-105延伸)
- audit_xml_injection_security: XML注入/XXE/布局安全审计 (C124)
"""

import json
import logging
import os
import re
import subprocess
import time
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch7-8 quality deepening)
try:
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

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
# P0 G-105ext: analyze_native_symbols_deep
# =============================================================================

# Dangerous native functions by category
_DANGEROUS_IMPORTS: Dict[str, Dict[str, Any]] = {
    "memory_unsafe": {
        "functions": ["strcpy", "strcat", "sprintf", "gets", "scanf", "vsprintf", "strncpy"],
        "severity": "high",
        "cwe": "CWE-120",
        "description": "Memory-unsafe C functions — buffer overflow risk",
    },
    "format_string": {
        "functions": ["printf", "fprintf", "snprintf", "syslog", "vprintf"],
        "severity": "high",
        "cwe": "CWE-134",
        "description": "Format string functions — potential format string vulnerability if user input passed",
    },
    "command_exec": {
        "functions": ["system", "popen", "execve", "execvp", "fork", "vfork"],
        "severity": "critical",
        "cwe": "CWE-78",
        "description": "Command execution — OS command injection risk",
    },
    "file_ops": {
        "functions": ["fopen", "open", "chmod", "chown", "unlink", "rename", "mkdir"],
        "severity": "medium",
        "cwe": "CWE-22",
        "description": "File operations — path traversal risk if paths from untrusted input",
    },
    "network": {
        "functions": ["socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto"],
        "severity": "medium",
        "cwe": "CWE-319",
        "description": "Network functions — cleartext communication if no TLS",
    },
    "crypto_weak": {
        "functions": ["MD5_Init", "SHA1_Init", "DES_ecb_encrypt", "RC4", "rand", "srand"],
        "severity": "high",
        "cwe": "CWE-327",
        "description": "Weak cryptographic functions — MD5/SHA1/DES/RC4 are broken",
    },
    "dynamic_loading": {
        "functions": ["dlopen", "dlsym", "dlclose", "mmap", "mprotect"],
        "severity": "high",
        "cwe": "CWE-426",
        "description": "Dynamic loading — code injection via library substitution",
    },
    "anti_debug": {
        "functions": ["ptrace", "kill", "signal", "sigaction", "prctl"],
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "Anti-debugging primitives — may indicate anti-analysis behavior",
    },
}

# JNI registration patterns
_JNI_PATTERNS = [
    "JNI_OnLoad",
    "RegisterNatives",
    "FindClass",
    "GetMethodID",
    "GetFieldID",
    "CallVoidMethod",
    "CallObjectMethod",
    "NewStringUTF",
    "GetStringUTFChars",
    "ReleaseStringUTFChars",
    "GetByteArrayElements",
    "SetByteArrayRegion",
]


class NativeSymbolInput(BaseModel):
    apk_path: str = Field(description="APK file path")


@tool("analyze_native_symbols_deep", args_schema=NativeSymbolInput)
@standardize_tool_output
def analyze_native_symbols_deep(apk_path: str = "") -> Dict[str, Any]:
    """
    SO库深度符号分析 (P0 G-105延伸).

    分析:
    - 从APK提取所有.so文件
    - 用nm/strings分析导入符号表
    - 分类危险函数(内存不安全/命令注入/弱加密等)
    - 识别JNI注册模式
    - 检测硬编码字符串(URLs/keys/paths)
    - 评估Native层安全态势
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Extract .so files from APK
    so_files = {}
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".so") and "lib/" in entry:
                    so_data = zf.read(entry)
                    so_files[entry] = so_data
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    if not so_files:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "has_native_libs": False,
            "so_count": 0,
            "libraries": [],
            "dangerous_imports": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "libraries_analyzed": 0},
        }

    libraries = []
    all_dangerous = []
    all_jni = []
    hardcoded_strings = []

    for so_path, so_data in list(so_files.items())[:20]:  # Limit to 20 SOs
        lib_info = {
            "path": so_path,
            "size": len(so_data),
            "arch": _detect_arch(so_path),
        }

        # Analyze strings in the SO
        so_text = so_data.decode("utf-8", errors="ignore")

        # Check for dangerous imports
        lib_dangerous = []
        for cat_id, cat_info in _DANGEROUS_IMPORTS.items():
            matched_funcs = [f for f in cat_info["functions"] if f in so_text]
            if matched_funcs:
                lib_dangerous.append(
                    {
                        "category": cat_id,
                        "functions": matched_funcs[:5],
                        "severity": cat_info["severity"],
                        "cwe": cat_info["cwe"],
                        "description": cat_info["description"],
                    }
                )

        # JNI patterns
        jni_found = [p for p in _JNI_PATTERNS if p in so_text]

        # Hardcoded strings (URLs, paths, keys)
        url_matches = re.findall(r'https?://[^\x00\s"\']{5,100}', so_text)
        path_matches = re.findall(r'/data/[^\x00\s"\']{3,60}', so_text)
        key_matches = re.findall(
            r"(?:api[_-]?key|secret|token|password)[^\x00]{0,50}", so_text, re.I
        )

        lib_info["dangerous_imports"] = lib_dangerous
        lib_info["jni_functions"] = jni_found[:10]
        lib_info["hardcoded_urls"] = url_matches[:5]
        lib_info["hardcoded_paths"] = path_matches[:5]
        lib_info["suspicious_strings"] = len(key_matches)

        libraries.append(lib_info)
        all_dangerous.extend(lib_dangerous)
        all_jni.extend(jni_found)

        for url in url_matches[:3]:
            hardcoded_strings.append({"type": "url", "value": url[:100], "source": so_path})
        for km in key_matches[:3]:
            hardcoded_strings.append(
                {"type": "potential_secret", "value": km[:60], "source": so_path}
            )

    # Risk assessment
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for d in all_dangerous:
        sev = d.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    if severity_counts["critical"] > 0:
        risk_level = "critical"
    elif severity_counts["high"] >= 3:
        risk_level = "critical"
    elif severity_counts["high"] >= 1:
        risk_level = "high"
    elif severity_counts["medium"] >= 2:
        risk_level = "medium"
    else:
        risk_level = "low"

    remediation = []
    if any(d["category"] == "memory_unsafe" for d in all_dangerous):
        remediation.append(
            "Replace strcpy/strcat/sprintf with strncpy/strncat/snprintf bounded variants"
        )
    if any(d["category"] == "command_exec" for d in all_dangerous):
        remediation.append(
            "CRITICAL: Remove system()/popen() calls; use execve with validated arguments"
        )
    if any(d["category"] == "crypto_weak" for d in all_dangerous):
        remediation.append("Replace MD5/SHA1/DES with SHA-256/AES-GCM from OpenSSL or BoringSSL")
    if any(d["category"] == "dynamic_loading" for d in all_dangerous):
        remediation.append("Validate library paths and integrity before dlopen; use RTLD_NOW flag")
    if hardcoded_strings:
        remediation.append(
            "Remove hardcoded URLs/keys from native libraries; use runtime configuration"
        )

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "has_native_libs": True,
        "so_count": len(so_files),
        "libraries": libraries[:10],
        "dangerous_import_summary": severity_counts,
        "jni_functions_found": len(set(all_jni)),
        "hardcoded_strings": hardcoded_strings[:10],
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "libraries_analyzed": len(libraries),
            "dangerous_categories_found": len(set(d["category"] for d in all_dangerous)),
        },
    }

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
    ArtifactRegistry.register("analyze_native_symbols_deep", output)
    return output


def _detect_arch(so_path: str) -> str:
    """Detect architecture from SO path."""
    if "arm64" in so_path or "aarch64" in so_path:
        return "arm64-v8a"
    if "armeabi-v7a" in so_path:
        return "armeabi-v7a"
    if "x86_64" in so_path:
        return "x86_64"
    if "x86" in so_path:
        return "x86"
    return "unknown"


# =============================================================================
# C124: audit_xml_injection_security
# =============================================================================


class XmlInjectionInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_XML_PATTERNS: Dict[str, Dict[str, Any]] = {
    "xxe_vulnerable_parser": {
        "indicators": [
            "XMLReader",
            "SAXParser",
            "DocumentBuilder",
            "XmlPullParser",
            "XMLInputFactory",
            "setFeature",
            "parse",
            "newSAXParser",
        ],
        "trigger_indicators": ["XMLReader", "SAXParser", "DocumentBuilder"],
        "min_matches": 3,
        "severity": "critical",
        "cwe": "CWE-611",
        "description": "XML parser without XXE protection — external entity injection can read local files",
        "remediation": "Disable DTDs: setFeature('http://apache.org/xml/features/disallow-doctype-decl', true)",
    },
    "xml_injection_input": {
        "indicators": [
            "XmlSerializer",
            "startTag",
            "endTag",
            "attribute",
            "text",
            "getIntent",
            "getStringExtra",
            "getData",
            "getQueryParameter",
        ],
        "trigger_indicators": ["XmlSerializer", "startTag"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-91",
        "description": "User input injected into XML construction — XML injection via unsanitized intent data",
        "remediation": "Sanitize all user input before XML construction; use parameterized XML builders",
    },
    "xpath_injection": {
        "indicators": [
            "XPath",
            "XPathFactory",
            "evaluate",
            "compile",
            "XPathExpression",
            "getIntent",
            "getStringExtra",
        ],
        "trigger_indicators": ["XPath", "XPathFactory"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-643",
        "description": "XPath query with user input — XPath injection can bypass authentication logic",
        "remediation": "Use parameterized XPath queries; validate and sanitize input before XPath evaluation",
    },
    "layout_inflation_remote": {
        "indicators": [
            "LayoutInflater",
            "inflate",
            "RemoteViews",
            "setContentView",
            "addView",
            "WebView",
            "loadUrl",
            "loadData",
        ],
        "trigger_indicators": ["RemoteViews"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-94",
        "description": "Remote layout inflation — RemoteViews from untrusted source can execute code",
        "remediation": "Validate RemoteViews source package; restrict layout inflation to trusted content",
    },
    "xml_bomb_vulnerability": {
        "indicators": [
            "DocumentBuilder",
            "SAXParser",
            "parse",
            "InputStream",
            "ByteArrayInputStream",
            "BufferedReader",
            "InputStreamReader",
        ],
        "trigger_indicators": ["DocumentBuilder", "SAXParser"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-776",
        "description": "XML parser without size limits — Billion Laughs attack can cause DoS",
        "remediation": "Set entity expansion limits; use setFeature to limit DTD processing depth",
    },
    "xslt_injection": {
        "indicators": [
            "TransformerFactory",
            "Transformer",
            "transform",
            "StreamSource",
            "StreamResult",
            "newTransformer",
            "setParameter",
        ],
        "trigger_indicators": ["TransformerFactory", "Transformer"],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-91",
        "description": "XSLT transformation from untrusted source — can execute arbitrary code via XSLT extensions",
        "remediation": "Disable XSLT extensions; validate stylesheet source; use secure TransformerFactory configuration",
    },
    "shared_prefs_xml_inject": {
        "indicators": [
            "SharedPreferences",
            "edit",
            "putString",
            "getString",
            "getAll",
            "apply",
            "commit",
            "getSharedPreferences",
            "MODE_WORLD_READABLE",
        ],
        "trigger_indicators": ["MODE_WORLD_READABLE"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-732",
        "description": "SharedPreferences with world-readable mode — XML file readable by other apps",
        "remediation": "Use MODE_PRIVATE for all SharedPreferences; migrate to EncryptedSharedPreferences",
    },
}


@tool("audit_xml_injection_security", args_schema=XmlInjectionInput)
@standardize_tool_output
def audit_xml_injection_security(apk_path: str = "") -> Dict[str, Any]:
    """
    XML注入/XXE/布局安全审计 (C124).

    检测维度:
    - XXE外部实体注入(SAXParser/DocumentBuilder)
    - XML构造注入(用户输入直接写入XML)
    - XPath注入(动态查询)
    - RemoteViews布局膨胀(远程代码执行)
    - XML Bomb/十亿笑攻击(DoS)
    - XSLT注入(TransformerFactory)
    - SharedPreferences XML泄露(MODE_WORLD_READABLE)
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

    uses_xml_parser = any(
        p in dex_data for p in ["XMLReader", "SAXParser", "DocumentBuilder", "XmlPullParser"]
    )
    uses_xml_serializer = "XmlSerializer" in dex_data
    uses_xpath = "XPath" in dex_data or "XPathFactory" in dex_data

    if not uses_xml_parser and not uses_xml_serializer and not uses_xpath:
        # Check for SharedPreferences (always present in Android apps)
        if "SharedPreferences" not in dex_data:
            elapsed = round(time.time() - start, 2)
            return {
                "risk_level": "info",
                "uses_xml_parser": False,
                "uses_xpath": False,
                "vulnerabilities": [],
                "safe_patterns": [],
                "remediation": [],
                "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_XML_PATTERNS)},
            }

    vulnerabilities = []
    for vuln_id, pattern_info in _XML_PATTERNS.items():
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
    if "disallow-doctype-decl" in dex_data:
        safe_patterns.append("xxe_protection_enabled")
    if "FEATURE_SECURE_PROCESSING" in dex_data:
        safe_patterns.append("secure_processing_feature")
    if "XmlPullParser" in dex_data and "XMLReader" not in dex_data:
        safe_patterns.append("pull_parser_preferred")
    if "MODE_PRIVATE" in dex_data:
        safe_patterns.append("private_prefs_mode")
    if "InputFilter" in dex_data or "sanitize" in dex_data.lower():
        safe_patterns.append("input_sanitization")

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
        rem = _XML_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_xml_parser": uses_xml_parser,
        "uses_xml_serializer": uses_xml_serializer,
        "uses_xpath": uses_xpath,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_XML_PATTERNS),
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
    ArtifactRegistry.register("audit_xml_injection_security", output)
    return output
