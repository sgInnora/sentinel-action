#!/usr/bin/env python3
"""
Custom Decryptor Generation + Reflection/Proxy Security (iter39 P0 + C123)
==========================================================================
- generate_custom_decryptor: AI驱动解密器生成 (P0 G-104)
- audit_reflection_proxy_security: 反射/动态代理安全审计 (C123)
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

# Backend integration: crypto analysis engines (Batch2 quality deepening)
try:
    from src.analyzers_unified.binary.crypto_advanced import AdvancedCryptoAnalyzer

    _HAS_CRYPTO_BACKEND = True
except (ImportError, SyntaxError):
    _HAS_CRYPTO_BACKEND = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool


# =============================================================================
# P0 G-104: generate_custom_decryptor — 自定义解密器生成
# =============================================================================

# Known encryption patterns and their decryption strategies
_CRYPTO_PATTERNS: Dict[str, Dict[str, Any]] = {
    "aes_ecb": {
        "detection": ["AES", "ECB", "Cipher.getInstance"],
        "key_sources": ["SecretKeySpec", "getBytes", "hardcoded"],
        "weakness": "ECB mode — identical plaintext blocks produce identical ciphertext",
        "decryptor_template": "aes_ecb_decrypt",
        "difficulty": "easy",
    },
    "aes_cbc_static_iv": {
        "detection": ["AES", "CBC", "IvParameterSpec", "Cipher.getInstance"],
        "key_sources": ["SecretKeySpec", "getBytes", "IvParameterSpec"],
        "weakness": "Static IV — same plaintext always produces same ciphertext",
        "decryptor_template": "aes_cbc_static_iv_decrypt",
        "difficulty": "easy",
    },
    "aes_gcm": {
        "detection": ["AES", "GCM", "GCMParameterSpec", "Cipher.getInstance"],
        "key_sources": ["KeyGenerator", "SecretKeySpec", "AndroidKeyStore"],
        "weakness": "Secure if properly implemented; check for nonce reuse",
        "decryptor_template": "aes_gcm_decrypt",
        "difficulty": "hard",
    },
    "des_3des": {
        "detection": ["DES", "DESede", "TripleDES", "Cipher.getInstance"],
        "key_sources": ["SecretKeySpec", "DESedeKeySpec"],
        "weakness": "DES deprecated — 56-bit key brute-forceable; 3DES slow",
        "decryptor_template": "des_decrypt",
        "difficulty": "easy",
    },
    "rsa_textbook": {
        "detection": ["RSA", "Cipher.getInstance", "PublicKey", "PrivateKey"],
        "key_sources": ["KeyPairGenerator", "KeyStore", "PKCS8EncodedKeySpec"],
        "weakness": "Textbook RSA without padding — vulnerable to attacks",
        "decryptor_template": "rsa_decrypt",
        "difficulty": "medium",
    },
    "xor_obfuscation": {
        "detection": ["XOR", "^", "xor", "obfuscate", "deobfuscate"],
        "key_sources": ["hardcoded_byte", "string_constant"],
        "weakness": "XOR with static key — trivially reversible",
        "decryptor_template": "xor_decrypt",
        "difficulty": "easy",
    },
    "base64_encode": {
        "detection": ["Base64", "encode", "decode", "android.util.Base64"],
        "key_sources": [],
        "weakness": "Encoding, not encryption — no key needed to decode",
        "decryptor_template": "base64_decode",
        "difficulty": "trivial",
    },
    "custom_substitution": {
        "detection": ["charAt", "replace", "StringBuilder", "char[]", "mapping"],
        "key_sources": ["char_array", "lookup_table"],
        "weakness": "Custom substitution cipher — frequency analysis applicable",
        "decryptor_template": "substitution_decrypt",
        "difficulty": "medium",
    },
}

# Frida-based decryptor script templates
_DECRYPTOR_SCRIPTS: Dict[str, str] = {
    "aes_ecb_decrypt": """Java.perform(function() {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.doFinal.overload('[B').implementation = function(input) {
        var result = this.doFinal(input);
        send({type: 'decrypt', algo: 'AES/ECB', input: bytesToHex(input), output: bytesToHex(result)});
        return result;
    };
    function bytesToHex(bytes) {
        var hex = [];
        for (var i = 0; i < bytes.length; i++) hex.push(('0' + (bytes[i] & 0xFF).toString(16)).slice(-2));
        return hex.join('');
    }
});""",
    "xor_decrypt": """// XOR decrypt: hook String operations for XOR patterns
Java.perform(function() {
    var String = Java.use('java.lang.String');
    String.getBytes.overload().implementation = function() {
        var result = this.getBytes();
        send({type: 'string_bytes', value: this.toString(), length: result.length});
        return result;
    };
});""",
}


class DecryptorInput(BaseModel):
    apk_path: str = Field(description="APK file path")
    target_algorithm: str = Field(default="", description="Specific algorithm to target (optional)")


@tool("generate_custom_decryptor", args_schema=DecryptorInput)
@standardize_tool_output
def generate_custom_decryptor(
    apk_path: str = "",
    target_algorithm: str = "",
) -> Dict[str, Any]:
    """
    AI驱动的自定义解密器生成 (P0 G-104).

    流程:
    1. 扫描APK中的加密模式(8种已知模式)
    2. 识别密钥来源(硬编码/KeyStore/动态生成)
    3. 评估加密强度和可破解性
    4. 生成对应的Frida hook解密脚本
    5. 输出解密策略和工具脚本

    依赖: crypto_protocol_hunter (iter22) 提供的加密指纹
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

    # 1. Detect encryption patterns
    detected_crypto = []
    for crypto_id, crypto_info in _CRYPTO_PATTERNS.items():
        if target_algorithm and crypto_id != target_algorithm:
            continue
        detection_indicators = crypto_info["detection"]
        matches = sum(1 for ind in detection_indicators if ind in dex_data)
        if matches >= 2:
            detected_crypto.append(
                {
                    "pattern": crypto_id,
                    "matched_indicators": matches,
                    "total_indicators": len(detection_indicators),
                    "confidence": round(min(matches / len(detection_indicators), 1.0), 2),
                    "weakness": crypto_info["weakness"],
                    "difficulty": crypto_info["difficulty"],
                    "key_sources": crypto_info["key_sources"],
                }
            )

    if not detected_crypto:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "message": "No recognized encryption patterns found",
            "detected_patterns": 0,
            "decryptors": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_CRYPTO_PATTERNS)},
        }

    # 2. Sort by difficulty (easiest first)
    difficulty_order = {"trivial": 0, "easy": 1, "medium": 2, "hard": 3}
    detected_crypto.sort(key=lambda c: difficulty_order.get(c["difficulty"], 9))

    # 3. Generate decryptors
    decryptors = []
    for crypto in detected_crypto:
        template_name = _CRYPTO_PATTERNS[crypto["pattern"]]["decryptor_template"]
        script = _DECRYPTOR_SCRIPTS.get(template_name)

        decryptor = {
            "target_pattern": crypto["pattern"],
            "difficulty": crypto["difficulty"],
            "weakness": crypto["weakness"],
            "script_available": script is not None,
            "decryption_strategy": _get_decryption_strategy(crypto["pattern"]),
        }
        if script:
            decryptor["frida_script_preview"] = script[:300]

        decryptors.append(decryptor)

    # 4. Identify key extraction opportunities
    key_extraction = []
    if "SecretKeySpec" in dex_data and "getBytes" in dex_data:
        key_extraction.append(
            {
                "type": "hardcoded_key",
                "severity": "critical",
                "description": "Key derived from String.getBytes() — likely hardcoded, extractable",
            }
        )
    if "AndroidKeyStore" in dex_data:
        key_extraction.append(
            {
                "type": "keystore_key",
                "severity": "low",
                "description": "Key stored in AndroidKeyStore — hardware-backed, extraction requires root+TEE bypass",
            }
        )
    if "SharedPreferences" in dex_data and (
        "key" in dex_data.lower() or "secret" in dex_data.lower()
    ):
        key_extraction.append(
            {
                "type": "prefs_key",
                "severity": "high",
                "description": "Encryption key possibly stored in SharedPreferences — extractable via ADB",
            }
        )

    # 5. Assess overall decryptability
    easy_count = sum(1 for c in detected_crypto if c["difficulty"] in ("trivial", "easy"))
    total = len(detected_crypto)
    decryptability = round(easy_count / max(total, 1), 2)

    if decryptability >= 0.7:
        risk_level = "critical"
    elif decryptability >= 0.4:
        risk_level = "high"
    elif detected_crypto:
        risk_level = "medium"
    else:
        risk_level = "info"

    remediation = []
    if any(c["pattern"] == "aes_ecb" for c in detected_crypto):
        remediation.append("Replace AES/ECB with AES/GCM — ECB leaks plaintext patterns")
    if any(c["pattern"] == "des_3des" for c in detected_crypto):
        remediation.append("Migrate from DES/3DES to AES-256-GCM")
    if any(c["pattern"] == "xor_obfuscation" for c in detected_crypto):
        remediation.append("Replace XOR obfuscation with proper encryption (AES-GCM)")
    if any(c["pattern"] == "base64_encode" for c in detected_crypto):
        remediation.append("Base64 is encoding, not encryption — add proper encryption layer")
    if any(k["type"] == "hardcoded_key" for k in key_extraction):
        remediation.append(
            "CRITICAL: Move hardcoded keys to AndroidKeyStore or server-side key management"
        )

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "detected_patterns": len(detected_crypto),
        "crypto_analysis": detected_crypto,
        "decryptors": decryptors,
        "key_extraction": key_extraction,
        "decryptability_score": decryptability,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_CRYPTO_PATTERNS),
            "scripts_available": sum(1 for d in decryptors if d["script_available"]),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_CRYPTO_BACKEND:
        try:
            _be = AdvancedCryptoAnalyzer()
            _br = _be.analyze(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("generate_custom_decryptor", output)
    return output


def _get_decryption_strategy(pattern: str) -> str:
    strategies = {
        "aes_ecb": "1. Extract key via Frida hook on SecretKeySpec. 2. Decrypt offline with extracted key",
        "aes_cbc_static_iv": "1. Extract key+IV via Frida. 2. Decrypt with extracted key+IV",
        "aes_gcm": "1. Hook Cipher.init() to extract key+nonce. 2. Requires per-message nonce",
        "des_3des": "1. Extract key via Frida. 2. Brute-force if key derivation is weak",
        "rsa_textbook": "1. Extract public key. 2. Check for small key size. 3. Factor if < 2048-bit",
        "xor_obfuscation": "1. Known-plaintext attack. 2. XOR ciphertext with known prefix to recover key",
        "base64_encode": "Simply Base64.decode() — no key needed",
        "custom_substitution": "1. Frequency analysis. 2. Hook substitution function to extract mapping table",
    }
    return strategies.get(pattern, "Analyze custom algorithm via Frida runtime hooking")


# =============================================================================
# C123: audit_reflection_proxy_security
# =============================================================================


class ReflectionProxyInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_REFLECTION_PATTERNS: Dict[str, Dict[str, Any]] = {
    "reflection_hidden_api": {
        "indicators": [
            "Class.forName",
            "getDeclaredMethod",
            "getDeclaredField",
            "setAccessible",
            "invoke",
            "Method",
            "Field",
            "getMethod",
            "getDeclaredConstructor",
        ],
        "trigger_indicators": ["setAccessible"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-749",
        "description": "Reflection with setAccessible(true) — bypasses access modifiers to invoke hidden/restricted APIs",
        "remediation": "Avoid reflection on internal APIs; use public SDK methods. Register for StrictMode violations",
    },
    "reflection_code_injection": {
        "indicators": [
            "Class.forName",
            "newInstance",
            "getDeclaredMethod",
            "invoke",
            "ClassLoader",
            "loadClass",
            "DexClassLoader",
            "PathClassLoader",
        ],
        "trigger_indicators": ["DexClassLoader", "PathClassLoader"],
        "min_matches": 4,
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "Dynamic class loading via reflection — can execute arbitrary code from external DEX",
        "remediation": "Verify integrity of loaded DEX files; use code signing. Avoid loading classes from external storage",
    },
    "proxy_interface_abuse": {
        "indicators": [
            "Proxy.newProxyInstance",
            "InvocationHandler",
            "java.lang.reflect.Proxy",
            "invoke",
            "Method",
            "interfaces",
            "getInterfaces",
        ],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-502",
        "description": "Dynamic Proxy used to intercept interface calls — may modify security-critical method behavior",
        "remediation": "Validate proxy targets; use final classes for security-sensitive interfaces",
    },
    "reflection_permission_bypass": {
        "indicators": [
            "Class.forName",
            "getDeclaredMethod",
            "invoke",
            "ActivityManager",
            "PackageManager",
            "ContentResolver",
            "getSystemService",
            "setAccessible",
        ],
        "trigger_indicators": ["setAccessible", "getSystemService"],
        "min_matches": 5,
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "Reflection to access system services — may bypass permission checks on framework APIs",
        "remediation": "Use official SDK APIs with proper permission declarations instead of reflection",
    },
    "unsafe_deserialization": {
        "indicators": [
            "ObjectInputStream",
            "readObject",
            "Serializable",
            "Externalizable",
            "readResolve",
            "readExternal",
            "Class.forName",
            "newInstance",
        ],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-502",
        "description": "Java deserialization with reflection — gadget chain attacks possible",
        "remediation": "Use JSON/Protocol Buffers instead of Java serialization; implement lookAheadObjectInputStream",
    },
    "annotation_processor_abuse": {
        "indicators": [
            "getAnnotation",
            "getDeclaredAnnotations",
            "isAnnotationPresent",
            "Annotation",
            "Retention",
            "Target",
            "invoke",
        ],
        "min_matches": 4,
        "severity": "low",
        "cwe": "CWE-749",
        "description": "Runtime annotation processing via reflection — may expose internal metadata",
        "remediation": "Use compile-time annotation processing; avoid exposing runtime annotations with sensitive data",
    },
    "native_method_reflection": {
        "indicators": [
            "Class.forName",
            "getDeclaredMethod",
            "invoke",
            "native",
            "System.loadLibrary",
            "System.load",
            "JNI",
            "RegisterNatives",
        ],
        "trigger_indicators": ["System.loadLibrary", "System.load"],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-111",
        "description": "Reflection targeting native methods — may bypass JNI security boundaries",
        "remediation": "Validate native library integrity before loading; use JNI_OnLoad for controlled registration",
    },
}


@tool("audit_reflection_proxy_security", args_schema=ReflectionProxyInput)
@standardize_tool_output
def audit_reflection_proxy_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Java反射/动态代理安全审计 (C123).

    检测维度:
    - setAccessible绕过访问控制(隐藏API调用)
    - DexClassLoader动态代码注入
    - Proxy.newProxyInstance接口拦截
    - 反射绕过系统服务权限检查
    - ObjectInputStream反序列化(gadget chain)
    - 运行时注解处理泄露元数据
    - 反射调用native方法(JNI边界绕过)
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

    uses_reflection = "Class.forName" in dex_data or "getDeclaredMethod" in dex_data
    uses_proxy = "Proxy.newProxyInstance" in dex_data or "InvocationHandler" in dex_data
    uses_classloader = "DexClassLoader" in dex_data or "PathClassLoader" in dex_data

    if not uses_reflection and not uses_proxy and not uses_classloader:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_reflection": False,
            "uses_proxy": False,
            "uses_classloader": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_REFLECTION_PATTERNS)},
        }

    vulnerabilities = []
    for vuln_id, pattern_info in _REFLECTION_PATTERNS.items():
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
    if "SecurityManager" in dex_data:
        safe_patterns.append("security_manager")
    if "StrictMode" in dex_data:
        safe_patterns.append("strict_mode")
    if "final class" in dex_data or "sealed" in dex_data:
        safe_patterns.append("final_classes")
    if "verifySignature" in dex_data or "PackageManager.GET_SIGNATURES" in dex_data:
        safe_patterns.append("signature_verification")
    if "lookAhead" in dex_data or "ObjectInputFilter" in dex_data:
        safe_patterns.append("deserialization_filter")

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
        rem = _REFLECTION_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_reflection": uses_reflection,
        "uses_proxy": uses_proxy,
        "uses_classloader": uses_classloader,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_REFLECTION_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_CRYPTO_BACKEND:
        try:
            _be = AdvancedCryptoAnalyzer()
            _br = _be.analyze(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_reflection_proxy_security", output)
    return output
