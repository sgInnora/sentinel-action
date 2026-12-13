#!/usr/bin/env python3
"""
APK高级安全分析工具集 (biometric/custom-TLS/dev-leaks/miniprogram/anti-frida/UCB-shell)
=======================================================================================

6 tools:
  - analyze_biometric_auth_hookability: 分析生物认证实现的可Hook性（BiometricPrompt/IFAA/Toyger/ZOLOZ）
  - detect_custom_tls_protocol:         检测专有/自定义TLS实现（NAL/SlightSSL/MMTP/MMTLS/SPDY）
  - scan_developer_info_leaks:          扫描Native二进制文件中的开发者信息泄漏
  - analyze_miniprogram_engine:         分析小程序/WebView引擎攻击面（xRiver/Nebula/mPaaS/JSBridge）
  - analyze_anti_frida_timing:          分析反Frida/反插桩保护及Timing绕过窗口
  - analyze_ucb_shell_control:          深度分析SecurityGuard UCB Shell控制文件
"""

import io
import logging
import math
import os
import re
import struct
import zipfile
from typing import Any, Dict, List, Optional, Tuple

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
# ELF 常量
# ──────────────────────────────────────────────────────────────

ELF_MAGIC = b"\x7fELF"
ELF_DEBUG_SECTIONS = [
    ".debug_info",
    ".debug_abbrev",
    ".debug_line",
    ".debug_str",
    ".debug_loc",
    ".debug_ranges",
    ".debug_frame",
    ".debug_pubnames",
    ".debug_pubtypes",
    ".debug_aranges",
]


# ──────────────────────────────────────────────────────────────
# 通用辅助函数
# ──────────────────────────────────────────────────────────────


def _extract_strings(data: bytes, min_length: int = 6) -> List[str]:
    """从二进制数据中提取可打印ASCII字符串（长度>=min_length）。"""
    result: List[str] = []
    current: List[int] = []
    for byte in data:
        if 0x20 <= byte <= 0x7E:  # printable ASCII
            current.append(byte)
        else:
            if len(current) >= min_length:
                result.append(bytes(current).decode("ascii", errors="replace"))
            current = []
    if len(current) >= min_length:
        result.append(bytes(current).decode("ascii", errors="replace"))
    return result


def _shannon_entropy(data: bytes) -> float:
    """计算字节序列的Shannon熵（bits/byte）。"""
    if not data:
        return 0.0
    freq: Dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def _scan_strings_for_patterns(strings: List[str], patterns: List[str]) -> List[str]:
    """在字符串列表中查找匹配任意pattern的字符串，返回匹配的字符串列表。"""
    matched: List[str] = []
    for s in strings:
        for pat in patterns:
            if pat.lower() in s.lower():
                matched.append(s)
                break
    return matched


def _scan_dex_bytes(data: bytes, patterns: List[bytes]) -> List[str]:
    """在DEX原始字节中查找UTF-8字符串模式，返回匹配的模式字符串列表。"""
    found: List[str] = []
    for pat in patterns:
        if pat in data:
            found.append(pat.decode("utf-8", errors="replace"))
    return found


def _elf_section_names(data: bytes) -> List[str]:
    """从ELF二进制中提取节区名称列表。"""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return []
    elf_class = data[4]
    endian = data[5]
    end_char = "<" if endian == 1 else ">"
    try:
        if elf_class == 1:  # 32-bit
            (e_shoff,) = struct.unpack_from(f"{end_char}I", data, 32)
            (e_shentsize,) = struct.unpack_from(f"{end_char}H", data, 46)
            (e_shnum,) = struct.unpack_from(f"{end_char}H", data, 48)
            (e_shstrndx,) = struct.unpack_from(f"{end_char}H", data, 50)
        else:  # 64-bit
            (e_shoff,) = struct.unpack_from(f"{end_char}Q", data, 40)
            (e_shentsize,) = struct.unpack_from(f"{end_char}H", data, 58)
            (e_shnum,) = struct.unpack_from(f"{end_char}H", data, 60)
            (e_shstrndx,) = struct.unpack_from(f"{end_char}H", data, 62)

        if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
            return []

        shstrtab_off_field = e_shoff + e_shstrndx * e_shentsize
        if elf_class == 1:
            (sh_offset,) = struct.unpack_from(f"{end_char}I", data, shstrtab_off_field + 16)
            (sh_size,) = struct.unpack_from(f"{end_char}I", data, shstrtab_off_field + 20)
        else:
            (sh_offset,) = struct.unpack_from(f"{end_char}Q", data, shstrtab_off_field + 24)
            (sh_size,) = struct.unpack_from(f"{end_char}Q", data, shstrtab_off_field + 32)

        strtab = data[sh_offset : sh_offset + sh_size]
        names: List[str] = []

        for i in range(min(e_shnum, 128)):
            sh_off = e_shoff + i * e_shentsize
            if sh_off + 4 > len(data):
                break
            (sh_name_idx,) = struct.unpack_from(f"{end_char}I", data, sh_off)
            end_pos = strtab.find(b"\x00", sh_name_idx)
            if end_pos == -1:
                end_pos = sh_name_idx + 64
            name_bytes = strtab[sh_name_idx:end_pos]
            if name_bytes:
                names.append(name_bytes.decode("utf-8", errors="replace"))
        return names
    except (struct.error, IndexError):
        return []


# ──────────────────────────────────────────────────────────────
# Tool 1: analyze_biometric_auth_hookability
# ──────────────────────────────────────────────────────────────


class AnalyzeBiometricAuthInput(BaseModel):
    apk_path: str = Field(
        ..., description="Path to the APK file to analyze for biometric auth hookability"
    )


_BIOMETRIC_CALLBACK_CLASSES: List[Tuple[bytes, str, str]] = [
    (b"android/hardware/biometrics/BiometricPrompt", "BiometricPrompt", "biometric"),
    (
        b"android/hardware/biometrics/BiometricAuthenticator$AuthenticationCallback",
        "BiometricAuthenticator$AuthenticationCallback",
        "biometric",
    ),
    (
        b"android/hardware/face/FaceManager$AuthenticationCallback",
        "FaceManager$AuthenticationCallback",
        "face",
    ),
    (
        b"android/hardware/fingerprint/FingerprintManager$AuthenticationCallback",
        "FingerprintManager$AuthenticationCallback",
        "fingerprint",
    ),
    (
        b"androidx/biometric/BiometricPrompt$AuthenticationCallback",
        "BiometricPrompt$AuthenticationCallback",
        "biometric",
    ),
    (
        b"android/hardware/biometrics/BiometricPrompt$AuthenticationCallback",
        "BiometricPrompt$AuthenticationCallback",
        "biometric",
    ),
]

_HOOKABLE_CALLBACKS: Dict[str, Dict[str, str]] = {
    "BiometricPrompt$AuthenticationCallback": {
        "method": "onAuthenticationSucceeded",
        "bypass_method": "Hook onAuthenticationSucceeded, return forged AuthenticationResult with AUTHENTICATION_RESULT_TYPE_BIOMETRIC",
    },
    "FingerprintManager$AuthenticationCallback": {
        "method": "onAuthenticationSucceeded",
        "bypass_method": "Hook onAuthenticationSucceeded, craft FingerprintManager$AuthenticationResult with null CryptoObject",
    },
    "FaceManager$AuthenticationCallback": {
        "method": "onAuthenticationSucceeded",
        "bypass_method": "Hook onAuthenticationSucceeded or replace FaceManager service binding",
    },
    "BiometricAuthenticator$AuthenticationCallback": {
        "method": "onAuthenticationSucceeded",
        "bypass_method": "Hook callback at framework level via ART method dispatch",
    },
}

_IFAA_PATTERNS: List[bytes] = [
    b"ifaa",
    b"IFAA",
    b"IFAAService",
    b"IIFAAService",
    b"com/ifaa",
    b"com/antgroup/alipay/mobile/security/ifaa",
    b"org/ifaa/andromede/service",
]

_TOYGER_ZOLOZ_PATTERNS: List[bytes] = [
    b"com/alipay/zoloz/toyger",
    b"com/alipay/edge/face",
    b"libtoyger",
    b"libzoloz",
    b"Toyger",
    b"ZOLOZ",
    b"com/alipay/zoloz",
    b"FaceVerify",
    b"FacePay",
]

_BIOMETRIC_NATIVE_LIBS: List[str] = [
    "libtoyger.so",
    "libifaaprocessor.so",
    "libFalconFaceDynamic.so",
    "libzoloz.so",
    "libface_sdk.so",
    "libfacedetect.so",
    "libfaceid.so",
    "libFaceInter.so",
]

_BIOMETRIC_NATIVE_STRINGS: List[str] = [
    "ifaa_authenticate",
    "IFAA_EccSign",
    "BiometricPrompt",
    "toyger_init",
    "zoloz_face_verify",
    "facepay_verify",
    "ifaa_sign",
    "ifaa_get_idlist",
]

_SERVER_VERIFY_PATTERNS: List[bytes] = [
    b"verify_server",
    b"server_challenge",
    b"remote_attestation",
    b"attestation_response",
    b"serverVerify",
    b"serverChallenge",
    b"RemoteAttestation",
    b"attestation_token",
]


@tool(
    "analyze_biometric_auth_hookability", args_schema=AnalyzeBiometricAuthInput, return_direct=True
)
@standardize_tool_output
def analyze_biometric_auth_hookability(apk_path: str) -> Dict[str, Any]:
    """分析APK生物认证实现的可Hook性：检测BiometricPrompt/IFAA/Toyger/ZOLOZ回调类，
    识别Native生物认证库，判断是否存在服务端验证，评估绕过风险。

    对应 MASVS-AUTH-1 / CWE-287 (Improper Authentication)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    biometric_apis: List[Dict[str, Any]] = []
    hookable_callbacks: List[Dict[str, Any]] = []
    native_biometric_libs: List[Dict[str, Any]] = []
    server_verification_present = False
    ifaa_detected = False
    face_sdk_detected = False
    face_sdk_name = ""

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()

            dex_files = [n for n in all_names if re.match(r"classes\d*\.dex$", n)]
            all_dex_data = b""
            for dex_name in dex_files:
                try:
                    all_dex_data += zf.read(dex_name)
                except Exception:
                    pass

            seen_classes: set = set()
            for pattern_bytes, class_name, bio_type in _BIOMETRIC_CALLBACK_CLASSES:
                if pattern_bytes in all_dex_data:
                    if class_name not in seen_classes:
                        seen_classes.add(class_name)
                        biometric_apis.append({"class": class_name, "type": bio_type})
                        for cb_key, cb_info in _HOOKABLE_CALLBACKS.items():
                            if cb_key in class_name:
                                hookable_callbacks.append(
                                    {
                                        "class": class_name,
                                        "method": cb_info["method"],
                                        "bypass_method": cb_info["bypass_method"],
                                    }
                                )
                                break

            for pat in _IFAA_PATTERNS:
                if pat in all_dex_data:
                    ifaa_detected = True
                    break

            for pat in _TOYGER_ZOLOZ_PATTERNS:
                if pat in all_dex_data:
                    face_sdk_detected = True
                    if b"toyger" in pat.lower() or b"Toyger" in pat:
                        face_sdk_name = "toyger/zoloz"
                    elif b"edge/face" in pat or b"edge_face" in pat:
                        face_sdk_name = "edge_face"
                    elif not face_sdk_name:
                        face_sdk_name = "zoloz"
                    break

            for pat in _SERVER_VERIFY_PATTERNS:
                if pat in all_dex_data:
                    server_verification_present = True
                    break

            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                basename = os.path.basename(name)
                try:
                    raw = zf.read(name)
                except Exception:
                    continue

                if basename in _BIOMETRIC_NATIVE_LIBS:
                    native_biometric_libs.append({"name": basename, "size": len(raw)})
                    face_sdk_detected = True
                    if "toyger" in basename or "zoloz" in basename:
                        face_sdk_name = "toyger/zoloz"
                    elif "ifaa" in basename:
                        ifaa_detected = True
                    continue

                if raw[:4] == ELF_MAGIC:
                    strings = _extract_strings(raw[: 1024 * 1024], min_length=6)
                    for bio_str in _BIOMETRIC_NATIVE_STRINGS:
                        if any(bio_str in s for s in strings):
                            if basename not in [x["name"] for x in native_biometric_libs]:
                                native_biometric_libs.append({"name": basename, "size": len(raw)})
                            break

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    client_only_auth = not server_verification_present and (
        len(biometric_apis) > 0 or ifaa_detected
    )

    if client_only_auth and hookable_callbacks:
        risk_level = "CRITICAL"
    elif hookable_callbacks and len(hookable_callbacks) >= 2:
        risk_level = "CRITICAL"
    elif hookable_callbacks:
        risk_level = "HIGH"
    elif biometric_apis or face_sdk_detected:
        risk_level = "MEDIUM"
    elif native_biometric_libs:
        risk_level = "LOW"
    else:
        risk_level = "NONE"

    recommendations: List[str] = []
    if client_only_auth:
        recommendations.append(
            "HIGH: Client-only biometric auth detected — implement server-side challenge/response "
            "verification using BiometricPrompt.CryptoObject bound to a KeyStore key that requires "
            "user authentication to prevent local bypass."
        )
    if hookable_callbacks:
        recommendations.append(
            "Bind CryptoObject to a StrongBox-backed key with BIOMETRIC_STRONG requirement; "
            "use Keymaster attestation to prove key used on genuine hardware."
        )
    if ifaa_detected:
        recommendations.append(
            "IFAA detected: ensure IFAA SDK version >= 3.0 with server-side token validation; "
            "older versions are vulnerable to replay attacks."
        )
    if face_sdk_detected:
        recommendations.append(
            f"Face SDK ({face_sdk_name or 'unknown'}) detected: verify liveness detection is active "
            "and face templates are stored in TrustZone/TEE, not in app-writable storage."
        )
    if not recommendations:
        recommendations.append(
            "No biometric authentication detected; if added in future, implement server-side verification."
        )

    result = {
        "tool": "analyze_biometric_auth_hookability",
        "apk_path": apk_path,
        "biometric_apis": biometric_apis,
        "hookable_callbacks": hookable_callbacks,
        "ifaa_detected": ifaa_detected,
        "face_sdk_detected": face_sdk_detected,
        "face_sdk_name": face_sdk_name,
        "native_biometric_libs": native_biometric_libs,
        "server_verification_present": server_verification_present,
        "client_only_auth": client_only_auth,
        "risk_level": risk_level,
        "total_biometric_apis": len(biometric_apis),
        "recommendations": recommendations,
    }
    ArtifactRegistry.register("analyze_biometric_auth_hookability", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: detect_custom_tls_protocol
# ──────────────────────────────────────────────────────────────


class DetectCustomTlsInput(BaseModel):
    apk_path: str = Field(
        ..., description="Path to the APK file to analyze for custom TLS protocols"
    )


_NAL_FUNCTIONS: List[Tuple[str, str]] = [
    ("NAL_init_Tnet", "Initialize TNets transport layer"),
    ("NAL_start_Tnet", "Start TNets session manager"),
    ("NAL_session_Create", "Create new TNets session"),
    ("NAL_session_SubmitRequest", "Submit HTTP request over TNets"),
    ("NAL_set_slightssl_get_publicKey_cb", "Set public key callback for SlightSSL"),
    ("NAL_resolve_host", "Custom DNS resolution via TNets"),
    ("NAL_session_SendBioPing", "Send biometric-authenticated ping over TNets"),
    ("NAL_session_Destroy", "Destroy TNets session"),
    ("NAL_session_SetPriority", "Set session scheduling priority"),
    ("NAL_session_GetError", "Get last TNets error code"),
    ("NAL_global_init", "Global TNets library initialization"),
    ("NAL_session_SetTLSVersion", "Set TLS version for session"),
]

_SLIGHTSSL_PATTERNS: List[str] = [
    "slightssl",
    "easy_slightssl_init",
    "SLIGHT_SSL_read",
    "SLIGHT_SSL_write",
    "slight_ssl_ctx_new",
    "slightssl_connect",
]

_MMTP_PATTERNS: List[str] = [
    "mmtp",
    "MMTP_",
    "mmtp_session",
    "mmtp_init",
    "mmtp_connect",
    "mmtp_send",
]

_MMTLS_PATTERNS: List[str] = [
    "mmtls",
    "MMTLS_",
    "mars_",
    "mars_network",
    "mmtls_encrypt",
    "mmtls_handshake",
]

_SPDY_PATTERNS: List[str] = [
    "easy-spdy",
    "spdy_session",
    "spdy_stream",
    "spdy_ping",
    "spdy_goaway",
]

_CUSTOM_DNS_PATTERNS: List[str] = [
    "resolve_host",
    "custom_dns",
    "DoH",
    "dns_over_https",
    "httpdns",
    "HttpDns",
]

_JAVA_TRANSPORT_PATTERNS: List[bytes] = [
    b"org/android/spdy",
    b"com/alipay/mobile/common/transport/tnet",
    b"com/tencent/mars",
    b"com/tencent/mm/sdk/platformtools/MMNetCore",
    b"com/alibaba/wireless/security/open/tnet",
    b"com/alipay/mobile/nebula/transport",
    b"AlipayTNet",
    b"com/alipay/mobile/commonlib/proxy/tnet",
]


@tool("detect_custom_tls_protocol", args_schema=DetectCustomTlsInput, return_direct=True)
@standardize_tool_output
def detect_custom_tls_protocol(apk_path: str) -> Dict[str, Any]:
    """检测APK中的专有/自定义TLS协议实现：NAL/TNets API、SlightSSL、MMTP、
    MMTLS、WeChat Mars框架及自定义DNS。分析协议栈组成及安全风险。

    对应 MASVS-NETWORK-1 / CWE-326 (Inadequate Encryption Strength)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    custom_protocols: List[Dict[str, Any]] = []
    nal_api_functions: List[Dict[str, Any]] = []
    java_transport_classes: List[str] = []
    custom_dns_detected = False
    custom_tls_detected = False
    bio_authenticated_channel = False
    protocol_stack_parts: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()

            dex_files = [n for n in all_names if re.match(r"classes\d*\.dex$", n)]
            all_dex_data = b""
            for dex_name in dex_files:
                try:
                    all_dex_data += zf.read(dex_name)
                except Exception:
                    pass

            for pat in _JAVA_TRANSPORT_PATTERNS:
                if pat in all_dex_data:
                    java_transport_classes.append(pat.decode("utf-8", errors="replace"))

            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                basename = os.path.basename(name)
                try:
                    raw = zf.read(name)
                except Exception:
                    continue
                if raw[:4] != ELF_MAGIC:
                    continue

                scan_data = raw[: 2 * 1024 * 1024]
                strings = _extract_strings(scan_data, min_length=4)
                strings_set = set(strings)

                seen_nal_this_lib: set = set()
                for nal_func, nal_desc in _NAL_FUNCTIONS:
                    if any(nal_func in s for s in strings_set):
                        if nal_func not in seen_nal_this_lib:
                            seen_nal_this_lib.add(nal_func)
                            nal_api_functions.append(
                                {
                                    "name": nal_func,
                                    "size_bytes": len(raw),
                                    "description": nal_desc,
                                }
                            )
                            custom_tls_detected = True
                            if "BioPing" in nal_func or "Bio" in nal_func:
                                bio_authenticated_channel = True

                ssl_matches = _scan_strings_for_patterns(strings, _SLIGHTSSL_PATTERNS)
                if ssl_matches:
                    custom_tls_detected = True
                    existing = [p["name"] for p in custom_protocols]
                    if "SlightSSL" not in existing:
                        custom_protocols.append(
                            {
                                "name": "SlightSSL",
                                "type": "custom_tls",
                                "library": basename,
                                "confidence": "HIGH",
                            }
                        )
                        if "SlightSSL" not in protocol_stack_parts:
                            protocol_stack_parts.append("SlightSSL")

                mmtp_matches = _scan_strings_for_patterns(strings, _MMTP_PATTERNS)
                if mmtp_matches:
                    custom_tls_detected = True
                    existing = [p["name"] for p in custom_protocols]
                    if "MMTP" not in existing:
                        custom_protocols.append(
                            {
                                "name": "MMTP",
                                "type": "custom_transport",
                                "library": basename,
                                "confidence": "HIGH",
                            }
                        )
                        if "MMTP" not in protocol_stack_parts:
                            protocol_stack_parts.append("MMTP")

                mmtls_matches = _scan_strings_for_patterns(strings, _MMTLS_PATTERNS)
                if mmtls_matches:
                    custom_tls_detected = True
                    proto_name = (
                        "MMTLS"
                        if any("mmtls" in m.lower() for m in mmtls_matches)
                        else "WeChat-Mars"
                    )
                    existing = [p["name"] for p in custom_protocols]
                    if proto_name not in existing:
                        custom_protocols.append(
                            {
                                "name": proto_name,
                                "type": "custom_tls",
                                "library": basename,
                                "confidence": "HIGH",
                            }
                        )
                        if proto_name not in protocol_stack_parts:
                            protocol_stack_parts.append(proto_name)

                spdy_matches = _scan_strings_for_patterns(strings, _SPDY_PATTERNS)
                if spdy_matches:
                    existing = [p["name"] for p in custom_protocols]
                    if "SPDY" not in existing:
                        custom_protocols.append(
                            {
                                "name": "SPDY",
                                "type": "custom_http",
                                "library": basename,
                                "confidence": "MEDIUM",
                            }
                        )
                        if "SPDY/HTTP2" not in protocol_stack_parts:
                            protocol_stack_parts.append("SPDY/HTTP2")

                dns_matches = _scan_strings_for_patterns(strings, _CUSTOM_DNS_PATTERNS)
                if dns_matches:
                    custom_dns_detected = True
                    existing = [p["name"] for p in custom_protocols]
                    if "CustomDNS" not in existing:
                        custom_protocols.append(
                            {
                                "name": "CustomDNS",
                                "type": "custom_dns",
                                "library": basename,
                                "confidence": "MEDIUM",
                            }
                        )

            if nal_api_functions:
                existing_names = [p["name"] for p in custom_protocols]
                if "TNets/NAL" not in existing_names:
                    custom_protocols.insert(
                        0,
                        {
                            "name": "TNets/NAL",
                            "type": "custom_transport",
                            "library": "libssgmain.so or libsgmainso-*.so",
                            "confidence": "HIGH",
                        },
                    )
                if "MMTP" not in protocol_stack_parts:
                    protocol_stack_parts.insert(0, "MMTP")

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    stack_parts = list(dict.fromkeys(protocol_stack_parts))
    if not stack_parts and custom_tls_detected:
        stack_parts = ["CustomTLS"]
    stack_parts.append("TCP")
    protocol_stack = "→".join(stack_parts)

    if custom_tls_detected:
        risk_level = "HIGH"
    elif custom_dns_detected:
        risk_level = "MEDIUM"
    elif custom_protocols:
        risk_level = "LOW"
    else:
        risk_level = "NONE"

    seen_nal_names: set = set()
    unique_nal: List[Dict[str, Any]] = []
    for entry in nal_api_functions:
        if entry["name"] not in seen_nal_names:
            seen_nal_names.add(entry["name"])
            unique_nal.append(entry)
    nal_api_functions = unique_nal

    recommendations: List[str] = []
    if custom_tls_detected:
        recommendations.append(
            "Custom TLS implementation bypasses standard certificate validation; "
            "perform dynamic analysis to capture TLS master secrets via SSLKEYLOGFILE "
            "or hook NAL_session_SubmitRequest / SLIGHT_SSL_read/write to inspect plaintext."
        )
    if bio_authenticated_channel:
        recommendations.append(
            "NAL_session_SendBioPing detected: channel authentication is biometric-gated; "
            "hook BiometricPrompt callbacks before hooking NAL to obtain authenticated session token."
        )
    if custom_dns_detected:
        recommendations.append(
            "Custom DNS resolution may bypass system DNS; "
            "redirect DNS queries by hooking NAL_resolve_host or getaddrinfo at libc level."
        )
    if java_transport_classes:
        recommendations.append(
            f"Java transport layer classes detected: {java_transport_classes[:3]}; "
            "hook OkHttp/Retrofit interceptors at Java layer for plaintext request inspection."
        )
    if not recommendations:
        recommendations.append(
            "No custom TLS/transport protocols detected; standard certificate pinning analysis is sufficient."
        )

    result = {
        "tool": "detect_custom_tls_protocol",
        "apk_path": apk_path,
        "custom_protocols": custom_protocols,
        "nal_api_functions": nal_api_functions,
        "custom_dns_detected": custom_dns_detected,
        "custom_tls_detected": custom_tls_detected,
        "bio_authenticated_channel": bio_authenticated_channel,
        "protocol_stack": protocol_stack,
        "java_transport_classes": java_transport_classes,
        "total_custom_apis": len(nal_api_functions),
        "risk_level": risk_level,
        "recommendations": recommendations,
    }
    ArtifactRegistry.register("detect_custom_tls_protocol", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 3: scan_developer_info_leaks
# ──────────────────────────────────────────────────────────────


class ScanDeveloperInfoLeaksInput(BaseModel):
    apk_path: str = Field(
        ..., description="Path to the APK file to scan for developer information leaks"
    )


_BUILD_PATH_PATTERNS: List[Tuple[str, str]] = [
    ("/Users/", "build_path"),
    ("/home/", "build_path"),
    ("/root/", "build_path"),
    ("C:\\Users\\", "build_path"),
    ("/opt/actions-runner", "ci_path"),
    ("/home/runner", "ci_path"),
    ("/var/lib/jenkins", "ci_path"),
    ("/drone/", "ci_path"),
    ("/builds/", "ci_path"),
    ("/workspace/", "ci_path"),
    ("/github/workspace", "ci_path"),
    ("ANDROID_HOME", "sdk_path"),
    ("ANDROID_SDK_ROOT", "sdk_path"),
    (".gradle/", "sdk_path"),
    (".android/", "sdk_path"),
    ("compileSdkVersion", "build_metadata"),
    ("BUILD_HOSTNAME", "build_metadata"),
    ("BUILD_USER", "build_metadata"),
]

_INTERNAL_HOSTNAME_PATTERNS = [
    r"\b\w+\.internal\b",
    r"\b\w+\.corp\.\w+\b",
    r"\b\w+\.local\b",
    r"\b\w+\.intranet\b",
    r"\b\w+\.lan\b",
    r"\b\w+\.priv\b",
]

_EMAIL_REGEX = re.compile(r"\b[\w.+\-]+@[\w\-]+\.[\w.\-]+\b")
_USERNAME_FROM_PATH_RE = re.compile(r"(?:/Users/|/home/|C:\\Users\\)([A-Za-z0-9_.\-]+)")


@tool("scan_developer_info_leaks", args_schema=ScanDeveloperInfoLeaksInput, return_direct=True)
@standardize_tool_output
def scan_developer_info_leaks(apk_path: str) -> Dict[str, Any]:
    """扫描APK Native二进制文件中的开发者信息泄漏：构建路径、CI路径、
    SDK路径、用户名、内部主机名、邮箱地址及调试符号节区。

    对应 MASVS-RESILIENCE-4 / CWE-200 (Information Exposure)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    leaked_paths: List[Dict[str, Any]] = []
    leaked_usernames: List[Dict[str, Any]] = []
    leaked_hostnames: List[Dict[str, Any]] = []
    leaked_emails: List[Dict[str, Any]] = []
    debug_sections_found: List[str] = []
    debug_symbols_present = False

    seen_paths: set = set()
    seen_usernames: set = set()
    seen_hostnames: set = set()
    seen_emails: set = set()

    hostname_regexes = [re.compile(p) for p in _INTERNAL_HOSTNAME_PATTERNS]

    def _process_strings(strings: List[str], source_file: str) -> None:
        for s in strings:
            for prefix, path_type in _BUILD_PATH_PATTERNS:
                if prefix in s:
                    key = (s[:80], source_file)
                    if key not in seen_paths:
                        seen_paths.add(key)
                        leaked_paths.append(
                            {
                                "path": s[:160],
                                "source_file": source_file,
                                "type": path_type,
                            }
                        )
                    m = _USERNAME_FROM_PATH_RE.search(s)
                    if m:
                        uname = m.group(1)
                        ukey = (uname, source_file)
                        if ukey not in seen_usernames:
                            seen_usernames.add(ukey)
                            leaked_usernames.append(
                                {
                                    "username": uname,
                                    "source_file": source_file,
                                }
                            )
                    break

            for regex in hostname_regexes:
                m = regex.search(s)
                if m:
                    hostname = m.group(0)
                    hkey = (hostname, source_file)
                    if hkey not in seen_hostnames:
                        seen_hostnames.add(hkey)
                        leaked_hostnames.append(
                            {
                                "hostname": hostname,
                                "source_file": source_file,
                            }
                        )
                    break

            email_m = _EMAIL_REGEX.search(s)
            if email_m:
                email = email_m.group(0)
                if "example.com" not in email and "android.com" not in email:
                    ekey = (email, source_file)
                    if ekey not in seen_emails:
                        seen_emails.add(ekey)
                        leaked_emails.append(
                            {
                                "email": email,
                                "source_file": source_file,
                            }
                        )

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()

            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                basename = os.path.basename(name)
                try:
                    raw = zf.read(name)
                except Exception:
                    continue

                if raw[:4] != ELF_MAGIC:
                    continue

                sec_names = _elf_section_names(raw)
                for sec_name in sec_names:
                    if sec_name in ELF_DEBUG_SECTIONS and sec_name not in debug_sections_found:
                        debug_sections_found.append(sec_name)
                        debug_symbols_present = True

                scan_data = raw[: 2 * 1024 * 1024]
                strings = _extract_strings(scan_data, min_length=8)
                _process_strings(strings, basename)

            try:
                manifest_raw = zf.read("AndroidManifest.xml")
                manifest_strings = _extract_strings(manifest_raw, min_length=8)
                _process_strings(manifest_strings, "AndroidManifest.xml")
            except Exception:
                pass

            asset_names = [n for n in all_names if n.startswith("assets/")]
            for asset_name in asset_names[:50]:
                if any(
                    asset_name.endswith(ext)
                    for ext in [".db", ".so", ".apk", ".dex", ".png", ".jpg", ".gif", ".mp4"]
                ):
                    continue
                try:
                    asset_raw = zf.read(asset_name)
                    if len(asset_raw) > 512 * 1024:
                        asset_raw = asset_raw[: 512 * 1024]
                    asset_strings = _extract_strings(asset_raw, min_length=8)
                    _process_strings(asset_strings, asset_name)
                except Exception:
                    pass

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    has_build_path_with_username = bool(leaked_usernames)
    has_ci_paths = any(p["type"] == "ci_path" for p in leaked_paths)
    total_leaks = (
        len(leaked_paths) + len(leaked_usernames) + len(leaked_hostnames) + len(leaked_emails)
    )

    if has_build_path_with_username and (leaked_hostnames or leaked_emails):
        risk_level = "HIGH"
    elif has_build_path_with_username or (leaked_paths and not has_ci_paths):
        risk_level = "HIGH"
    elif has_ci_paths or leaked_emails or leaked_hostnames:
        risk_level = "MEDIUM"
    elif total_leaks > 0 or debug_symbols_present:
        risk_level = "LOW"
    else:
        risk_level = "NONE"

    recommendations: List[str] = []
    if debug_symbols_present:
        recommendations.append(
            f"Debug symbols detected in sections: {debug_sections_found[:5]}; "
            "strip binaries with `llvm-strip --strip-debug` or NDK `-fvisibility=hidden` before release builds."
        )
    if leaked_usernames:
        recommendations.append(
            f"Developer usernames leaked in SO strings: {[u['username'] for u in leaked_usernames[:3]]}; "
            "enable reproducible builds with --remap-path-prefix to replace absolute build paths."
        )
    if leaked_emails:
        recommendations.append(
            "Developer email addresses found in binary; review logging macros and assert() statements that may embed __FILE__/__FUNCTION__."
        )
    if leaked_hostnames:
        recommendations.append(
            "Internal hostnames/server addresses found; ensure dev/staging endpoints are not compiled into release builds."
        )
    if not recommendations:
        recommendations.append("No significant developer information leaks detected.")

    result = {
        "tool": "scan_developer_info_leaks",
        "apk_path": apk_path,
        "leaked_paths": leaked_paths[:50],
        "leaked_usernames": leaked_usernames[:20],
        "leaked_hostnames": leaked_hostnames[:20],
        "leaked_emails": leaked_emails[:20],
        "debug_symbols_present": debug_symbols_present,
        "debug_sections": debug_sections_found,
        "total_leaks": total_leaks,
        "risk_level": risk_level,
        "recommendations": recommendations,
    }
    ArtifactRegistry.register("scan_developer_info_leaks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 4: analyze_miniprogram_engine
# ──────────────────────────────────────────────────────────────


class AnalyzeMiniprogramEngineInput(BaseModel):
    apk_path: str = Field(
        ...,
        description="Path to the APK file to analyze for mini-program/WebView engine attack surface",
    )


_XRIVER_SO_PATTERNS: List[str] = [
    "libxriver-core.so",
    "libxriver-jsi-adapter.so",
    "libxriver_account_adapter.so",
    "libxriver-ccdn-adapter.so",
    "libxriver-jsruntime.so",
    "libxriver-base.so",
]
_XRIVER_STRING_PATTERNS: List[str] = ["xriver", "XRiver", "xRiver"]

_NEBULA_DEX_PATTERNS: List[bytes] = [
    b"com/alipay/mobile/nebula",
    b"com/alipay/android/phone/neoalipay/nebula",
    b"nebulakit",
    b"NebulaVEngine",
]
_NEBULA_ASSET_PATTERNS: List[str] = [
    "nebulax_app.db",
    "nebula_app.db",
    "nebula_apps.db",
    "nebulax.json",
    "nebula_config.json",
]

_MPAAS_SO_PATTERNS: List[str] = [
    "libmpaas_cppbase.so",
    "libmpaas_antdlog_service.so",
    "libmpaas_teclability.so",
    "libmpaas_core.so",
]
_MPAAS_ASSET_PATTERNS: List[str] = [
    "internal_mpaas_remote_bundles_info.json",
    "mpaas_remote_bundles_info.cfg",
    "mpaas_config.json",
    "mpaas_launcher.json",
]

_JSBRIDGE_WINDOW_PATTERNS: List[Tuple[bytes, str, str]] = [
    (b"window.ap", "window.ap", "Alipay JSBridge"),
    (b"window.my", "window.my", "Mini-App JSBridge"),
    (b"window.nebula", "window.nebula", "Nebula JSBridge"),
    (b"AlipayJSBridge", "AlipayJSBridge", "Alipay JSBridge"),
    (b"WeixinJSBridge", "WeixinJSBridge", "WeChat JSBridge"),
    (b"AlipayJSBridgeReady", "AlipayJSBridgeReady", "Alipay JSBridge"),
    (b"addJavascriptInterface", "addJavascriptInterface", "WebView Bridge"),
    (b"@JavascriptInterface", "@JavascriptInterface", "WebView Bridge"),
    (b"window.webkit.messageHandlers", "webkit.messageHandlers", "WKWebView JSBridge"),
]

_WEBVIEW_DB_PATTERNS: List[Tuple[str, str]] = [
    ("xriver_app.db", "xriver"),
    ("nebulax_app.db", "nebula"),
    ("nebula_app.db", "nebula"),
    ("apps.db", "generic"),
    ("mini_app.db", "generic"),
    ("wk_webkit.db", "webkit"),
    ("web_storage.db", "webkit"),
]


@tool("analyze_miniprogram_engine", args_schema=AnalyzeMiniprogramEngineInput, return_direct=True)
@standardize_tool_output
def analyze_miniprogram_engine(apk_path: str) -> Dict[str, Any]:
    """分析APK小程序/WebView引擎攻击面：检测xRiver/Nebula/mPaaS组件、
    JSBridge API接口、Native引擎库及WebView数据库。计算综合攻击面评分。

    对应 MASVS-PLATFORM-3 / CWE-749 (Exposed Dangerous Method)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    engines: List[Dict[str, Any]] = []
    jsbridge_apis: List[Dict[str, Any]] = []
    native_libs: List[Dict[str, Any]] = []
    config_files: List[Dict[str, Any]] = []
    databases: List[Dict[str, Any]] = []
    javascript_interfaces: List[Dict[str, Any]] = []

    xriver_components: List[str] = []
    nebula_components: List[str] = []
    mpaas_components: List[str] = []
    webview_components: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()

            dex_files = [n for n in all_names if re.match(r"classes\d*\.dex$", n)]
            all_dex_data = b""
            for dex_name in dex_files:
                try:
                    all_dex_data += zf.read(dex_name)
                except Exception:
                    pass

            for pat in _NEBULA_DEX_PATTERNS:
                if pat in all_dex_data:
                    nebula_components.append(pat.decode("utf-8", errors="replace"))

            seen_jsbridge: set = set()
            for pat_bytes, api_name, api_type in _JSBRIDGE_WINDOW_PATTERNS:
                if pat_bytes in all_dex_data:
                    if api_name not in seen_jsbridge:
                        seen_jsbridge.add(api_name)
                        jsbridge_apis.append(
                            {
                                "name": api_name,
                                "type": api_type,
                                "source": "DEX",
                            }
                        )

            ji_count = all_dex_data.count(b"@JavascriptInterface")
            if ji_count > 0:
                javascript_interfaces.append(
                    {
                        "class": "multiple (DEX scan)",
                        "method_count": ji_count,
                    }
                )

            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                basename = os.path.basename(name)
                try:
                    raw = zf.read(name)
                except Exception:
                    continue

                so_size = len(raw)

                if basename in _XRIVER_SO_PATTERNS:
                    xriver_components.append(basename)
                    native_libs.append({"name": basename, "size": so_size, "engine": "xriver"})
                    continue

                if basename in _MPAAS_SO_PATTERNS:
                    mpaas_components.append(basename)
                    native_libs.append({"name": basename, "size": so_size, "engine": "mpaas"})
                    continue

                if raw[:4] == ELF_MAGIC:
                    strings = _extract_strings(raw[: 512 * 1024], min_length=5)
                    for xr_pat in _XRIVER_STRING_PATTERNS:
                        if any(xr_pat in s for s in strings):
                            if basename not in xriver_components:
                                xriver_components.append(basename)
                                native_libs.append(
                                    {"name": basename, "size": so_size, "engine": "xriver"}
                                )
                            break

            for name in all_names:
                basename = os.path.basename(name)

                if basename in _NEBULA_ASSET_PATTERNS:
                    nebula_components.append(basename)
                    if basename.endswith(".db"):
                        databases.append({"name": basename, "engine": "nebula"})
                    else:
                        config_files.append({"path": name, "engine": "nebula"})

                if basename in _MPAAS_ASSET_PATTERNS:
                    mpaas_components.append(basename)
                    config_files.append({"path": name, "engine": "mpaas"})

                for db_name, db_engine in _WEBVIEW_DB_PATTERNS:
                    if basename == db_name:
                        databases.append({"name": basename, "engine": db_engine})
                        webview_components.append(basename)

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if xriver_components:
        engines.append(
            {
                "name": "xRiver",
                "type": "xriver",
                "components": list(set(xriver_components)),
            }
        )
    if nebula_components:
        engines.append(
            {
                "name": "Nebula",
                "type": "nebula",
                "components": list(set(nebula_components)),
            }
        )
    if mpaas_components:
        engines.append(
            {
                "name": "mPaaS",
                "type": "mpaas",
                "components": list(set(mpaas_components)),
            }
        )
    if webview_components or any(api["type"] == "WebView Bridge" for api in jsbridge_apis):
        engines.append(
            {
                "name": "Android WebView",
                "type": "webview",
                "components": list(set(webview_components)),
            }
        )

    jsbridge_count = len(jsbridge_apis)
    native_lib_count = len(native_libs)
    db_count = len(databases)
    raw_score = (jsbridge_count * 0.4) + (native_lib_count * 0.3) + (db_count * 0.3)
    attack_surface_score = round(min(raw_score, 10.0), 2)

    if attack_surface_score > 5.0:
        risk_level = "HIGH"
    elif attack_surface_score > 2.0 or engines:
        risk_level = "MEDIUM"
    elif jsbridge_apis:
        risk_level = "LOW"
    else:
        risk_level = "NONE"

    if risk_level == "MEDIUM" and len(engines) >= 2:
        risk_level = "HIGH"

    recommendations: List[str] = []
    if jsbridge_apis:
        bridge_names = [a["name"] for a in jsbridge_apis]
        recommendations.append(
            f"JSBridge APIs exposed: {bridge_names[:5]}; enumerate all @JavascriptInterface methods "
            "and verify each has proper input validation. Malicious JS in WebView can invoke any exposed method."
        )
    if xriver_components:
        recommendations.append(
            "xRiver engine detected: audit xRiver JSI adapter for unsafe native bindings; "
            "xRiver apps can execute arbitrary JS — verify app signature validation is enabled."
        )
    if nebula_components:
        recommendations.append(
            "Nebula engine detected: check nebula_app.db for cached mini-app code; "
            "verify Nebula's app signature/hash verification before executing cached JS bundles."
        )
    if mpaas_components:
        recommendations.append(
            "mPaaS detected: audit remote bundle configurations in mpaas_remote_bundles_info.json "
            "for insecure update endpoints that could be used for code injection."
        )
    if not recommendations:
        recommendations.append(
            "No mini-program engines detected; standard WebView security review applies."
        )

    result = {
        "tool": "analyze_miniprogram_engine",
        "apk_path": apk_path,
        "engines": engines,
        "jsbridge_apis": jsbridge_apis,
        "native_libs": native_libs,
        "config_files": config_files,
        "databases": databases,
        "javascript_interfaces": javascript_interfaces,
        "attack_surface_score": attack_surface_score,
        "total_components": len(engines),
        "risk_level": risk_level,
        "recommendations": recommendations,
    }
    ArtifactRegistry.register("analyze_miniprogram_engine", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 5: analyze_anti_frida_timing
# ──────────────────────────────────────────────────────────────


class AnalyzeAntiFridaTimingInput(BaseModel):
    apk_path: str = Field(
        ...,
        description="Path to the APK file to analyze for anti-Frida/anti-instrumentation protections",
    )


_ANTI_DEBUG_SO_PATTERNS: List[Tuple[str, str, str]] = [
    ("ptrace", "ptrace_based", "PTRACE_TRACEME anti-debug check"),
    ("PTRACE_TRACEME", "ptrace_based", "Direct PTRACE_TRACEME call to detect debugger attachment"),
    (
        "PR_SET_DUMPABLE",
        "ptrace_based",
        "prctl PR_SET_DUMPABLE to prevent coredump and debugger attach",
    ),
    ("/proc/self/maps", "proc_scanning", "Scan /proc/self/maps for injected frida-agent .so"),
    ("/proc/self/status", "proc_scanning", "Read TracerPid from /proc/self/status"),
    ("TracerPid", "proc_scanning", "Direct TracerPid check in /proc/self/status"),
    ("inotify_init", "inotify_watch", "inotify-based filesystem watch for tool injection"),
    ("inotify_add_watch", "inotify_watch", "inotify watch on /proc/self/ for debugger attachment"),
    ("waitpid", "fork_based", "fork+waitpid anti-debug pattern"),
]

_FRIDA_DETECTION_PATTERNS: List[Tuple[str, str]] = [
    ("27042", "port_scan"),
    ("27043", "port_scan"),
    ("frida-server", "process_name"),
    ("frida-helper", "process_name"),
    ("re.frida", "process_name"),
    ("frida-agent", "module_name"),
    ("frida-gadget", "module_name"),
    ("FRIDA_AGENT", "memory_pattern"),
    ("frida_agent_main", "memory_pattern"),
    ("gum-js-loop", "thread_name"),
    ("gmain", "thread_name"),
    ("linjector", "injector_name"),
    ("gdbus", "gdbus_frida"),
    ("frida-winjector", "injector_name"),
]

_ANTI_DEBUG_DEX_PATTERNS: List[bytes] = [
    b"android/os/Debug",
    b"isDebuggerConnected",
    b"Debug.waitForDebugger",
    b"android.os.Debug",
    b"debuggable",
    b"isDebuggable",
]

_INIT_PHASE_PATTERNS: List[Tuple[bytes, str, str]] = [
    (b"attachBaseContext", "attachBaseContext", "Earliest Application init phase"),
    (b"JNI_OnLoad", "JNI_OnLoad", "Native library loading phase (early)"),
    (b"SecurityGuard", "SecurityGuard_init", "SecurityGuard SDK initialization"),
    (b"sgmain", "sgmain_init", "libsgmainso initialization"),
    (b"Application.onCreate", "Application.onCreate", "Application lifecycle onCreate"),
    (b"onCreate", "onCreate", "Activity/Application onCreate"),
]


def _classify_bypass_difficulty(
    anti_debug_count: int,
    frida_detect_count: int,
    has_proc_scan: bool,
    has_fork: bool,
) -> str:
    """Determine bypass difficulty based on protection depth."""
    score = 0
    if anti_debug_count >= 5:
        score += 3
    elif anti_debug_count >= 3:
        score += 2
    elif anti_debug_count >= 1:
        score += 1
    if frida_detect_count >= 5:
        score += 3
    elif frida_detect_count >= 3:
        score += 2
    elif frida_detect_count >= 1:
        score += 1
    if has_proc_scan:
        score += 1
    if has_fork:
        score += 2

    if score >= 8:
        return "VERY_HARD"
    elif score >= 6:
        return "HARD"
    elif score >= 4:
        return "MODERATE"
    elif score >= 2:
        return "EASY"
    else:
        return "TRIVIAL"


@tool("analyze_anti_frida_timing", args_schema=AnalyzeAntiFridaTimingInput, return_direct=True)
@standardize_tool_output
def analyze_anti_frida_timing(apk_path: str) -> Dict[str, Any]:
    """分析APK反Frida/反插桩保护机制及Timing绕过窗口：检测ptrace/proc扫描/
    inotify/fork-based反调试，Frida特征端口/进程名/模块名检测，
    以及SecurityGuard初始化顺序分析。

    对应 MASVS-RESILIENCE-2 / CWE-693 (Protection Mechanism Failure)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    anti_debug_methods: List[Dict[str, Any]] = []
    frida_detection_methods: List[Dict[str, Any]] = []
    init_order: List[Dict[str, Any]] = []
    timing_windows: List[Dict[str, Any]] = []
    detected_frida_ports: List[int] = []
    spawn_bypass_possible = False

    seen_anti_debug: set = set()
    seen_frida_detect: set = set()
    seen_init_phases: set = set()

    has_proc_scan = False
    has_fork = False
    sg_in_application_class = False
    sg_only_in_sg_init = True

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()

            dex_files = [n for n in all_names if re.match(r"classes\d*\.dex$", n)]
            all_dex_data = b""
            for dex_name in dex_files:
                try:
                    all_dex_data += zf.read(dex_name)
                except Exception:
                    pass

            for pat in _ANTI_DEBUG_DEX_PATTERNS:
                if pat in all_dex_data:
                    key = pat.decode("utf-8", errors="replace")
                    if key not in seen_anti_debug:
                        seen_anti_debug.add(key)
                        anti_debug_methods.append(
                            {
                                "type": "java_debugger_check",
                                "pattern": key,
                                "source_file": "DEX",
                                "init_phase": "runtime",
                            }
                        )

            for pat_bytes, phase_name, phase_desc in _INIT_PHASE_PATTERNS:
                if pat_bytes in all_dex_data and phase_name not in seen_init_phases:
                    seen_init_phases.add(phase_name)
                    init_order.append(
                        {
                            "phase": phase_name,
                            "protection": (
                                "java_anti_debug" if b"isDebugger" in pat_bytes else "lifecycle"
                            ),
                            "description": phase_desc,
                        }
                    )

            if b"attachBaseContext" in all_dex_data and b"SecurityGuard" in all_dex_data:
                sg_in_application_class = True
                sg_only_in_sg_init = False

            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                basename = os.path.basename(name)
                try:
                    raw = zf.read(name)
                except Exception:
                    continue
                if raw[:4] != ELF_MAGIC:
                    continue

                scan_data = raw[: 2 * 1024 * 1024]
                strings = _extract_strings(scan_data, min_length=4)
                strings_set = set(strings)

                for pattern_str, detect_type, description in _ANTI_DEBUG_SO_PATTERNS:
                    if any(pattern_str in s for s in strings_set):
                        key = f"{pattern_str}:{basename}"
                        if key not in seen_anti_debug:
                            seen_anti_debug.add(key)
                            init_phase = (
                                "JNI_OnLoad"
                                if any(ip["phase"] == "JNI_OnLoad" for ip in init_order)
                                else "native_init"
                            )
                            anti_debug_methods.append(
                                {
                                    "type": detect_type,
                                    "pattern": pattern_str,
                                    "source_file": basename,
                                    "init_phase": init_phase,
                                }
                            )
                        if detect_type == "proc_scanning":
                            has_proc_scan = True
                        if detect_type == "fork_based":
                            has_fork = True

                for frida_pattern, frida_type in _FRIDA_DETECTION_PATTERNS:
                    if any(frida_pattern in s for s in strings_set):
                        key = f"{frida_pattern}:{basename}"
                        if key not in seen_frida_detect:
                            seen_frida_detect.add(key)
                            frida_detection_methods.append(
                                {
                                    "type": frida_type,
                                    "pattern": frida_pattern,
                                    "source_file": basename,
                                }
                            )
                        if frida_type == "port_scan":
                            try:
                                port = int(frida_pattern)
                                if port not in detected_frida_ports:
                                    detected_frida_ports.append(port)
                            except ValueError:
                                pass

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    phase_priority = {
        "attachBaseContext": 0,
        "JNI_OnLoad": 1,
        "SecurityGuard_init": 2,
        "sgmain_init": 3,
        "Application.onCreate": 4,
        "onCreate": 5,
        "runtime": 6,
    }
    init_order.sort(key=lambda x: phase_priority.get(x["phase"], 99))

    if sg_only_in_sg_init and not sg_in_application_class:
        spawn_bypass_possible = True
        timing_windows.append(
            {
                "window": "pre_SecurityGuard_init",
                "bypass_method": (
                    "Use frida --spawn mode: attach before SecurityGuard initializes; "
                    "hook ClassLoader.loadClass at spawn time before SecurityGuard checks are active."
                ),
                "confidence": "HIGH",
            }
        )
    elif sg_in_application_class:
        timing_windows.append(
            {
                "window": "zygote_pre_fork",
                "bypass_method": (
                    "SecurityGuard is early (attachBaseContext); "
                    "use ptrace-based spawn with breakpoint at dlopen(libsgmainso) to hook before first check."
                ),
                "confidence": "MEDIUM",
            }
        )

    if not anti_debug_methods and not frida_detection_methods:
        spawn_bypass_possible = True
        timing_windows.append(
            {
                "window": "no_protection_detected",
                "bypass_method": "No anti-debug/anti-Frida protection detected; standard Frida attach should work without timing constraints.",
                "confidence": "HIGH",
            }
        )
    elif frida_detection_methods and not has_proc_scan:
        timing_windows.append(
            {
                "window": "post_security_check",
                "bypass_method": (
                    "Port-scan based detection only (no /proc scanning); "
                    "use custom stnel port (43829) which is not in detection list to avoid port-scan bypass."
                ),
                "confidence": "HIGH",
            }
        )

    total_anti_debug = len(anti_debug_methods)
    total_frida_detect = len(frida_detection_methods)

    if spawn_bypass_possible and total_anti_debug == 0 and total_frida_detect == 0:
        risk_level = "NONE"
    elif spawn_bypass_possible:
        risk_level = "LOW"
    elif has_fork and has_proc_scan:
        risk_level = "HIGH"
    elif has_proc_scan or has_fork:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    bypass_difficulty = _classify_bypass_difficulty(
        total_anti_debug, total_frida_detect, has_proc_scan, has_fork
    )

    recommendations: List[str] = []
    if spawn_bypass_possible:
        recommendations.append(
            "Spawn bypass is possible: SecurityGuard is not initialized in Application.attachBaseContext; "
            "move security initialization earlier in the lifecycle to close this timing window."
        )
    if detected_frida_ports:
        recommendations.append(
            f"Frida default ports ({detected_frida_ports}) detected in detection logic; "
            "stnel uses port 43829 which is NOT in this detection list — use stnel instead of standard frida-server."
        )
    if not has_proc_scan:
        recommendations.append(
            "No /proc/self/maps scanning detected; standard frida-agent injection via LD_PRELOAD/ptrace "
            "may not be caught. Consider adding maps scanning to detect injected modules."
        )
    if not recommendations:
        recommendations.append(
            f"Strong anti-Frida protection detected (bypass difficulty: {bypass_difficulty}); "
            "use spawn-attach with patched frida-server binary to evade string-based detection."
        )

    result = {
        "tool": "analyze_anti_frida_timing",
        "apk_path": apk_path,
        "anti_debug_methods": anti_debug_methods,
        "frida_detection_methods": frida_detection_methods,
        "init_order": init_order,
        "timing_windows": timing_windows,
        "spawn_bypass_possible": spawn_bypass_possible,
        "detected_frida_ports": detected_frida_ports,
        "total_anti_debug": total_anti_debug,
        "total_frida_detect": total_frida_detect,
        "risk_level": risk_level,
        "bypass_difficulty": bypass_difficulty,
        "recommendations": recommendations,
    }
    ArtifactRegistry.register("analyze_anti_frida_timing", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 6: analyze_ucb_shell_control
# ──────────────────────────────────────────────────────────────


class AnalyzeUcbShellControlInput(BaseModel):
    apk_path: str = Field(
        ..., description="Path to the APK file to analyze for SecurityGuard UCB shell control files"
    )


_KEY_DERIVATION_PATTERNS: List[str] = [
    "PKCS5_PBKDF2_HMAC",
    "crypto_pwhash",
    "argon2",
    "ANDROID_ID",
    "Build.SERIAL",
    "getSignatures",
    "EVP_BytesToKey",
    "PBKDF2WithHmacSHA",
    "scrypt",
    "kdf_derive",
    "key_derive",
    "derive_key",
]

_UCBRG_PATTERNS: List[str] = [
    "ucbrg",
    "UCBRG",
    "UcbRegistryManager",
    "ucb_registry",
    "UCBRegistry",
]

_HIGH_ENTROPY_THRESHOLD = 7.2
_MED_ENTROPY_THRESHOLD = 6.0


def _classify_ucb_block(index: int, entropy: float, size: int) -> str:
    """Classify UCB block type based on position, entropy and size."""
    if entropy >= _HIGH_ENTROPY_THRESHOLD:
        if size == 32 and index == 0:
            return "hash_or_key"
        elif size == 32 and index == 1:
            return "key_or_hmac"
        elif size == 32 and index == 2:
            return "hmac"
        elif size == 16:
            return "iv_or_nonce"
        else:
            return "crypto_material"
    elif entropy >= _MED_ENTROPY_THRESHOLD:
        return "partial_entropy_data"
    else:
        return "low_entropy_data"


def _determine_ucb_structure(file_size: int) -> Tuple[int, str]:
    """Determine UCB structure: block count and type based on file size."""
    if file_size == 80:
        return 3, "v1_2x32B_1x16B"  # 2 × 32-byte blocks + 1 × 16-byte block
    elif file_size == 96:
        return 3, "v2_3x32B"  # 3 × 32-byte blocks
    elif file_size == 64:
        return 2, "v0_2x32B"  # 2 × 32-byte blocks (older format)
    elif file_size > 0 and file_size % 32 == 0:
        return file_size // 32, f"v_custom_{file_size // 32}x32B"
    else:
        return 0, "unknown"


def _extract_version_string(data: bytes) -> str:
    """Extract version string from a version.so file."""
    strings = _extract_strings(data, min_length=4)
    for s in strings:
        if re.match(r"^\d+\.\d+[\.\d]*$", s):
            return s
        if re.match(r"^v\d+\.\d+", s, re.IGNORECASE):
            return s
    for s in strings:
        m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}[\.\d]*)", s)
        if m:
            return m.group(1)
    return "unknown"


@tool("analyze_ucb_shell_control", args_schema=AnalyzeUcbShellControlInput, return_direct=True)
@standardize_tool_output
def analyze_ucb_shell_control(apk_path: str) -> Dict[str, Any]:
    """深度分析SecurityGuard UCB Shell控制文件：解析UCB文件结构（80/96字节格式），
    计算每个块的Shannon熵值，分类密钥/哈希/HMAC/IV类型，检测UCB注册管理器及
    密钥派生模式，评估完整性级别。

    对应 MASVS-RESILIENCE-3 / CWE-311 (Missing Encryption of Sensitive Data)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    ucb_files: List[Dict[str, Any]] = []
    block_analysis: List[Dict[str, Any]] = []
    entropy_per_file: List[Dict[str, Any]] = []
    key_derivation_indicators: List[Dict[str, Any]] = []
    version_files: List[Dict[str, Any]] = []
    associated_shell_files: List[Dict[str, Any]] = []
    ucbrg_detected = False
    header_version = 1

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()
            all_names_set = set(all_names)

            ucb_name_list = [
                n
                for n in all_names
                if n.startswith("lib/")
                and re.search(r"\.ucb(c|b)?\.so$", os.path.basename(n), re.IGNORECASE)
            ]

            version_name_list = [
                n
                for n in all_names
                if n.startswith("lib/")
                and re.search(r"\.version\.so$", os.path.basename(n), re.IGNORECASE)
            ]

            for ucb_path in ucb_name_list:
                basename = os.path.basename(ucb_path)
                try:
                    raw = zf.read(ucb_path)
                except Exception:
                    continue

                file_size = len(raw)
                block_count, structure_type = _determine_ucb_structure(file_size)

                ucb_entry = {
                    "name": basename,
                    "size": file_size,
                    "block_count": block_count,
                    "structure_type": structure_type,
                }
                ucb_files.append(ucb_entry)

                if structure_type.startswith("v2"):
                    header_version = 2

                if block_count > 0:
                    blocks_entropy: List[float] = []

                    if structure_type == "v1_2x32B_1x16B":
                        block_sizes = [32, 32, 16]
                    elif structure_type in ("v2_3x32B", "v0_2x32B"):
                        block_sizes = [32] * block_count
                    else:
                        block_sizes = [32] * block_count

                    offset = 0
                    for idx, bsize in enumerate(block_sizes):
                        block_data = raw[offset : offset + bsize]
                        if len(block_data) < bsize:
                            break
                        entropy = _shannon_entropy(block_data)
                        blocks_entropy.append(entropy)
                        block_type = _classify_ucb_block(idx, entropy, bsize)

                        block_analysis.append(
                            {
                                "ucb_file": basename,
                                "block_index": idx,
                                "offset": offset,
                                "size": bsize,
                                "entropy": entropy,
                                "type": block_type,
                            }
                        )
                        offset += bsize

                    avg_entropy = (
                        round(sum(blocks_entropy) / len(blocks_entropy), 4)
                        if blocks_entropy
                        else 0.0
                    )
                    entropy_per_file.append(
                        {
                            "file": basename,
                            "avg_entropy": avg_entropy,
                            "blocks": blocks_entropy,
                        }
                    )

                match = re.match(r"(lib\w+?)\.ucb(c|b)?\.so$", basename)
                if match:
                    base_name = match.group(1)
                    for other_name in all_names_set:
                        other_base = os.path.basename(other_name)
                        if (
                            other_base.startswith(base_name)
                            and other_base.endswith(".so")
                            and ".ucb" not in other_base
                            and ".version" not in other_base
                        ):
                            associated_shell_files.append(
                                {
                                    "ucb": basename,
                                    "shell_so": other_base,
                                }
                            )
                            break

            for ver_path in version_name_list:
                ver_basename = os.path.basename(ver_path)
                try:
                    ver_raw = zf.read(ver_path)
                    ver_string = _extract_version_string(ver_raw)
                    version_files.append({"name": ver_basename, "version_string": ver_string})
                except Exception:
                    version_files.append({"name": ver_basename, "version_string": "unknown"})

            sg_so_candidates = [
                n
                for n in all_names
                if n.startswith("lib/")
                and any(
                    sg_name in os.path.basename(n).lower()
                    for sg_name in ["sgmainso", "sgmain", "sgguard", "securityguard"]
                )
                and n.endswith(".so")
                and ".ucb" not in n
                and ".version" not in n
            ]

            kd_seen: set = set()
            for sg_path in sg_so_candidates[:3]:
                sg_basename = os.path.basename(sg_path)
                try:
                    sg_raw = zf.read(sg_path)
                except Exception:
                    continue
                if sg_raw[:4] != ELF_MAGIC:
                    continue

                sg_strings = _extract_strings(sg_raw[: 2 * 1024 * 1024], min_length=5)
                sg_strings_set = set(sg_strings)

                if not ucbrg_detected:
                    for ucbrg_pat in _UCBRG_PATTERNS:
                        if any(ucbrg_pat in s for s in sg_strings_set):
                            ucbrg_detected = True
                            break

                for kd_pat in _KEY_DERIVATION_PATTERNS:
                    indicator_key = f"{kd_pat}:{sg_basename}"
                    if indicator_key not in kd_seen and any(kd_pat in s for s in sg_strings_set):
                        kd_seen.add(indicator_key)
                        key_derivation_indicators.append(
                            {
                                "pattern": kd_pat,
                                "source_file": sg_basename,
                            }
                        )

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    all_block_entropies = [b["entropy"] for b in block_analysis]
    high_entropy_blocks = sum(1 for e in all_block_entropies if e >= _HIGH_ENTROPY_THRESHOLD)
    total_blocks = len(all_block_entropies)

    if total_blocks == 0:
        integrity_level = "NONE"
    elif ucbrg_detected and high_entropy_blocks == total_blocks and key_derivation_indicators:
        integrity_level = "STRONG"
    elif high_entropy_blocks >= max(1, int(total_blocks * 0.8)) and ucbrg_detected:
        integrity_level = "STRONG"
    elif high_entropy_blocks >= max(1, int(total_blocks * 0.6)):
        integrity_level = "MODERATE"
    elif high_entropy_blocks > 0:
        integrity_level = "WEAK"
    else:
        integrity_level = "NONE"

    recommendations: List[str] = []
    if ucb_files:
        recommendations.append(
            f"Found {len(ucb_files)} UCB shell control file(s); "
            "UCB files contain encrypted shell verification hashes — they cannot be patched without valid HMAC/hash regeneration. "
            "Use memory patching at runtime via stnel to bypass verification rather than file modification."
        )
    if integrity_level == "STRONG":
        recommendations.append(
            "STRONG integrity protection: all UCB blocks show cryptographic-level entropy with key derivation. "
            "Bypass requires hooking the verification function in libsgmainso at runtime; "
            "locate 'ucbrg' function table via exported symbol scan and hook the verify() entry."
        )
    elif integrity_level == "MODERATE":
        recommendations.append(
            "MODERATE integrity: some UCB blocks have lower entropy — may indicate partial static data. "
            "Analyze low-entropy blocks for predictable patterns that could reveal key material structure."
        )
    if key_derivation_indicators:
        kd_names = [k["pattern"] for k in key_derivation_indicators[:3]]
        recommendations.append(
            f"Key derivation detected ({kd_names}): UCB keys may be device-bound. "
            "Dynamic extraction required — hook key derivation function at runtime to obtain raw key bytes."
        )
    if not recommendations:
        recommendations.append(
            "No UCB shell control files detected; standard static analysis applies."
        )

    result = {
        "tool": "analyze_ucb_shell_control",
        "apk_path": apk_path,
        "ucb_files": ucb_files,
        "block_analysis": block_analysis,
        "entropy_per_file": entropy_per_file,
        "key_derivation_indicators": key_derivation_indicators,
        "version_files": version_files,
        "associated_shell_files": associated_shell_files,
        "ucbrg_detected": ucbrg_detected,
        "header_version": header_version,
        "integrity_level": integrity_level,
        "total_ucb_files": len(ucb_files),
        "recommendations": recommendations,
    }
    ArtifactRegistry.register("analyze_ucb_shell_control", result)
    return result
