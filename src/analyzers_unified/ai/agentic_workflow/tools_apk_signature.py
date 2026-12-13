"""
tools_apk_signature.py — extracted from tools_core_apk.py for modularity.
"""

import hashlib
import json
import logging
import os
import re
import struct
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: str = "", **kw: Any) -> Any:
        def w(fn: Any) -> Any:
            return fn

        return w


from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace


# tools_core_apk 在模块底部 re-export 本模块的 scan_hardcoded_secrets（facade 兼容），
# 顶层 import 它会形成环。这些常量在函数体内延迟取——模块加载顺序无关，且缺了会 NameError
# 被外层 except 吞掉（正是 K64 抓到的：模式列表拿不到 → 0 secrets → 工具静默报 success）。
def _secret_patterns() -> Any:
    from src.analyzers_unified.ai.agentic_workflow import tools_core_apk as _core

    return _core._SECRET_PATTERNS


def _benign_context_patterns() -> Any:
    from src.analyzers_unified.ai.agentic_workflow import tools_core_apk as _core

    return _core._BENIGN_CONTEXT_PATTERNS


def _entropy_thresholds() -> Any:
    from src.analyzers_unified.ai.agentic_workflow import tools_core_apk as _core

    return _core._ENTROPY_THRESHOLDS


def _skip_entropy_types() -> Any:
    from src.analyzers_unified.ai.agentic_workflow import tools_core_apk as _core

    return _core._SKIP_ENTROPY_TYPES


def _url_whitelist() -> Any:
    from src.analyzers_unified.ai.agentic_workflow import tools_core_apk as _core

    return _core._URL_WHITELIST


def _shannon_entropy(value: Any) -> Any:
    """转发到 tools_core_apk 的实现，并容忍 str 输入。

    核心实现按 bytes 统计（`freq[b] += 1`），传 str 直接 TypeError。调用点
    `entropy = _shannon_entropy(core_value)` 里的 core_value 来自 `match.group()`——
    是 str。这条链路此前每次调用都炸 NameError/TypeError，被 per-entry except 吞掉，
    于是 `scan_hardcoded_secrets` 对所有 APK 静默返回 0 secrets 且报 success。
    """
    from src.analyzers_unified.ai.agentic_workflow import tools_core_apk as _core

    if isinstance(value, str):
        value = value.encode("utf-8", errors="ignore")
    return _core._shannon_entropy(value)


# DexDeepAnalyzer 深度密钥扫描 (可选后端)。此前 _HAS_DEX_DEEP_ANALYZER/DexDeepAnalyzer
# 在函数体被引用却从未 import → 每次 scan_hardcoded_secrets 都 NameError, 连基础
# secrets_found 一并丢弃 (对所有 APK/IPA 恒返 success=false)。
try:
    from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

    _HAS_DEX_DEEP_ANALYZER = True
except ImportError:
    _HAS_DEX_DEEP_ANALYZER = False


logger = logging.getLogger(__name__)


class SignatureVerifyInput(BaseModel):
    """APK签名验证输入"""

    apk_path: str = Field(description="APK文件路径")


class SecretsInput(BaseModel):
    """硬编码秘密扫描输入"""

    apk_path: str = Field(description="APK文件路径")
    scan_depth: str = Field(
        default="standard",
        description="扫描深度: quick(仅文本)/standard(文本+二进制)/deep(含SO文件)",
    )


@tool("scan_hardcoded_secrets", args_schema=SecretsInput)
@standardize_tool_output
def scan_hardcoded_secrets(
    apk_path: str,
    scan_depth: str = "standard",
) -> Dict[str, Any]:
    """
    扫描APK中的硬编码秘密(API密钥、密码、令牌、证书等)。
    使用正则匹配+熵分析检测潜在的泄露凭证。

    扫描范围:
    - DEX文件中的字符串常量
    - assets/目录下的配置文件
    - res/raw/目录下的资源文件
    - (deep模式) .so文件中的可打印字符串
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        secrets_found = []
        seen_values = set()  # 去重
        files_scanned = 0
        filtered_count = 0  # G-134: 被entropy/context过滤的良性匹配数

        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                # Zip Slip路径遍历防护
                if ".." in entry or entry.startswith("/"):
                    continue
                should_scan = False

                # DEX文件 — 总是扫描
                if entry.endswith(".dex"):
                    should_scan = True
                # 配置/文本文件
                elif any(
                    entry.endswith(ext)
                    for ext in (
                        ".xml",
                        ".json",
                        ".properties",
                        ".yml",
                        ".yaml",
                        ".conf",
                        ".cfg",
                        ".ini",
                        ".txt",
                        ".env",
                    )
                ):
                    should_scan = True
                # assets目录
                elif entry.startswith("assets/"):
                    should_scan = True
                # res/raw
                elif entry.startswith("res/raw/"):
                    should_scan = True
                # SO文件 (仅deep模式)
                elif entry.endswith(".so") and scan_depth == "deep":
                    should_scan = True

                if not should_scan:
                    continue

                try:
                    data = zf.read(entry)
                    if len(data) > 10 * 1024 * 1024:  # 跳过>10MB的文件
                        continue

                    # 跳过编译后的二进制XML (AXML magic: 0x00080003 或 0x03000800)
                    # 这些文件包含Android namespace URL等噪音数据
                    if entry.endswith(".xml") and len(data) >= 4:
                        magic = data[:4]
                        if magic in (b"\x03\x00\x08\x00", b"\x00\x08\x00\x03"):
                            continue  # 编译后的二进制XML,非文本

                    files_scanned += 1
                    # 二进制文件提取可打印字符串
                    if entry.endswith((".dex", ".so")):
                        # 提取>=8字符的ASCII字符串
                        text_content = "\n".join(
                            m.group().decode("ascii", errors="ignore")
                            for m in _re.finditer(rb"[\x20-\x7e]{8,}", data)
                        )
                    else:
                        try:
                            text_content = data.decode("utf-8", errors="ignore")
                        except Exception:
                            continue

                    # 按行切割用于上下文分析
                    text_lines = text_content.split("\n")

                    # 正则匹配 + entropy + context 过滤
                    for pattern, secret_type, severity in _secret_patterns():
                        for match in pattern.finditer(text_content):
                            value = match.group()
                            # 去重(同值同类型)
                            dedup_key = f"{secret_type}:{value[:30]}"
                            if dedup_key in seen_values:
                                continue
                            seen_values.add(dedup_key)

                            # --- G-190: Android/SDK namespace URL白名单 ---
                            if any(wl in value for wl in _url_whitelist()):
                                filtered_count += 1
                                continue

                            # --- G-134: entropy过滤 ---
                            effective_severity = severity
                            confidence = "high"
                            suppressed = False
                            # 提取匹配的核心值(group(1)或整体)
                            core_value = match.group(1) if match.lastindex else value
                            entropy = _shannon_entropy(core_value)

                            if secret_type not in _skip_entropy_types():
                                threshold = _entropy_thresholds().get(secret_type, 3.0)
                                if entropy < threshold:
                                    # 低熵值: 可能是占位符/UI标签
                                    effective_severity = "info"
                                    confidence = "low"

                            # --- G-134: 上下文分析 ---
                            # 取匹配位置前后3行作为上下文窗口
                            match_pos = match.start()
                            line_idx = text_content[:match_pos].count("\n")
                            ctx_start = max(0, line_idx - 3)
                            ctx_end = min(len(text_lines), line_idx + 4)
                            context_window = "\n".join(text_lines[ctx_start:ctx_end])

                            for benign_pat in _benign_context_patterns():
                                if benign_pat.search(context_window):
                                    effective_severity = "info"
                                    confidence = "low"
                                    break

                            # 跳过info级别(被过滤的噪音),除非deep模式
                            if effective_severity == "info" and scan_depth != "deep":
                                filtered_count += 1
                                continue

                            secrets_found.append(
                                {
                                    "type": secret_type,
                                    "severity": effective_severity,
                                    "confidence": confidence,
                                    "entropy": round(entropy, 2),
                                    "file": entry,
                                    "value_preview": value[:60]
                                    + ("..." if len(value) > 60 else ""),
                                    "line_context": match.group()[:100],
                                }
                            )

                except Exception as e:
                    logger.debug(f"Error scanning {entry}: {e}")
                    continue

        # 按严重度排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        secrets_found.sort(key=lambda x: severity_order.get(x["severity"], 5))

        # 统计
        severity_counts = {}
        for s in secrets_found:
            sev = s["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # === DexDeepAnalyzer硬编码密钥深度扫描 (后端激活) ===
        deep_secrets = []
        if _HAS_DEX_DEEP_ANALYZER:
            try:
                ws_path = SharedWorkspace.get_workspace(apk_path)
                java_dir = os.path.join(ws_path, "_jadx_decompiled") if ws_path else None
                if java_dir and os.path.isdir(java_dir):
                    dda = DexDeepAnalyzer()
                    deep_results = dda.extract_hardcoded_secrets(java_dir)
                    if deep_results:
                        existing_values = {s.get("value", "")[:30] for s in secrets_found}
                        for dr in deep_results:
                            val_key = str(dr.get("value", ""))[:30]
                            if val_key not in existing_values:
                                deep_secrets.append(dr)
                                existing_values.add(val_key)
            except Exception as e:
                logger.debug(f"DexDeepAnalyzer secrets enrichment failed: {e}")

        # === G-3 Fix: 混淆字符串解码扫描 ===
        deobf_secrets = []
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for entry in zf.namelist():
                    if not entry.endswith(".dex"):
                        continue
                    data = zf.read(entry)
                    if len(data) > 10 * 1024 * 1024:
                        continue
                    for m in _re.finditer(rb"[\x20-\x7e]{12,200}", data):
                        raw_str = m.group().decode("ascii", errors="ignore")
                        dedup_key = f"deobf:{raw_str[:30]}"
                        if dedup_key in seen_values:
                            continue
                        decoded_hits = _try_decode_secret(raw_str)
                        for hit in decoded_hits:
                            seen_values.add(dedup_key)
                            deobf_secrets.append(
                                {
                                    "type": hit["key_type"],
                                    "severity": hit["severity"],
                                    "confidence": "medium",
                                    "entropy": hit["entropy"],
                                    "file": entry,
                                    "value_preview": hit["decoded_value"][:60],
                                    "line_context": f"[DEOBFUSCATED via {hit['method']}] from: {hit['original']}",
                                    "deobfuscation_method": hit["method"],
                                }
                            )
        except Exception as e:
            logger.debug(f"Deobfuscation scan failed: {e}")

        all_secrets = secrets_found + deep_secrets + deobf_secrets
        return {
            "success": True,
            "total_secrets": len(all_secrets),
            "regex_secrets": len(secrets_found),
            "deep_analyzer_secrets": len(deep_secrets),
            "deobfuscated_secrets": len(deobf_secrets),
            "filtered_as_benign": filtered_count,
            "files_scanned": files_scanned,
            "severity_distribution": severity_counts,
            "secrets": all_secrets[:50],  # 最多返回50个
            "scan_depth": scan_depth,
        }

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"Secrets scanning failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# APK Signature Verifier — iter9 新增
# =============================================================================


@tool("verify_apk_signature", args_schema=SignatureVerifyInput)
@standardize_tool_output
def verify_apk_signature(apk_path: str) -> Dict[str, Any]:
    """
    验证APK签名方案(v1 JAR/v2 APK Signing/v3 Key Rotation/v4 Incremental)。
    分析签名证书信息、有效期、算法强度。

    检查项:
    - 签名方案版本(v1/v2/v3/v4)
    - 证书信息(颁发者/主题/有效期/指纹)
    - 签名算法强度(RSA/EC密钥长度)
    - 是否使用调试证书
    - 证书过期风险
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        result = {
            "apk_path": apk_path,
            "signing_schemes": [],
            "certificates": [],
            "is_debug_signed": False,
            "warnings": [],
        }

        # --- 1. V1签名检查 (JAR Signing) ---
        with zipfile.ZipFile(apk_path, "r") as zf:
            meta_entries = [e for e in zf.namelist() if e.startswith("META-INF/")]
            has_v1 = any(e.endswith((".RSA", ".DSA", ".EC", ".SF")) for e in meta_entries)
            if has_v1:
                result["signing_schemes"].append("v1 (JAR)")

            # 提取证书
            cert_files = [e for e in meta_entries if e.endswith((".RSA", ".DSA", ".EC"))]
            for cert_file in cert_files[:3]:  # 最多3个
                try:
                    cert_data = zf.read(cert_file)
                    cert_info = _parse_certificate(cert_data, cert_file)
                    if cert_info:
                        result["certificates"].append(cert_info)
                        # 检测调试证书
                        if cert_info.get("is_debug"):
                            result["is_debug_signed"] = True
                            result["warnings"].append("使用调试证书签名(CN=Android Debug)")
                except Exception as e:
                    logger.debug(f"Certificate parse error for {cert_file}: {e}")

        # --- 2. V2/V3/V4签名检查 (APK Signing Block) ---
        try:
            with open(apk_path, "rb") as f:
                # APK Signing Block位于ZIP Central Directory之前
                # 先找到Central Directory的偏移
                f.seek(-22, 2)  # EOCD最小长度
                eocd_data = f.read(22)
                if eocd_data[:4] == b"\x50\x4b\x05\x06":
                    cd_offset = int.from_bytes(eocd_data[16:20], "little")
                    if cd_offset > 24:
                        # 检查APK Signing Block magic
                        f.seek(cd_offset - 16)
                        magic = f.read(16)
                        if magic == b"APK Sig Block 42":
                            # V2签名块存在
                            result["signing_schemes"].append("v2 (APK Signature Scheme)")

                            # 读取签名块大小
                            f.seek(cd_offset - 24)
                            block_size = int.from_bytes(f.read(8), "little")

                            # 检查V3标记 (ID 0xf05368c0)
                            block_start = cd_offset - block_size - 8
                            if block_start > 0:
                                f.seek(block_start + 8)
                                # 简单扫描V3 ID
                                block_data = f.read(min(block_size, 4096))
                                if b"\xc0\x68\x53\xf0" in block_data:
                                    result["signing_schemes"].append("v3 (APK Signature Scheme v3)")
                                # V4标记 (ID 0x42726577)
                                if b"\x77\x65\x72\x42" in block_data:
                                    result["signing_schemes"].append("v4 (Incremental)")
            # G-75: V2签名证书提取 (从APK Signing Block解析DER证书)
            if (
                "v2 (APK Signature Scheme)" in result["signing_schemes"]
                and not result["certificates"]
            ):
                try:
                    _extract_v2_certificates(apk_path, result)
                except Exception as e:
                    logger.debug(f"V2 certificate extraction failed: {e}")

        except Exception as e:
            logger.debug(f"V2/V3 signature check error: {e}")

        # --- 3. V4增量签名检查 (iter62 R2-18) ---
        # V4签名生成独立的 .idsig 文件(与APK同目录)
        idsig_path = apk_path + ".idsig"
        if idsig_path and os.path.exists(idsig_path):
            if "v4 (Incremental)" not in result["signing_schemes"]:
                result["signing_schemes"].append("v4 (Incremental)")
            try:
                idsig_size = os.path.getsize(idsig_path)
                result["v4_idsig"] = {
                    "path": idsig_path,
                    "size_bytes": idsig_size,
                    "exists": True,
                }
            except Exception:
                result["v4_idsig"] = {"exists": True, "path": idsig_path}

        # --- 4. 密钥轮换历史链 (iter62 R2-18, V3 proof-of-rotation) ---
        result["key_rotation_history"] = []
        if "v3 (APK Signature Scheme v3)" in result["signing_schemes"]:
            try:
                _extract_key_rotation_history(apk_path, result)
            except Exception as e:
                logger.debug(f"Key rotation history extraction failed: {e}")

        # --- 5. 安全评估 ---
        if not result["signing_schemes"]:
            result["warnings"].append("未检测到有效签名方案")

        if (
            "v1 (JAR)" in result["signing_schemes"]
            and "v2 (APK Signature Scheme)" not in result["signing_schemes"]
        ):
            result["warnings"].append("仅使用V1签名(Janus漏洞风险 CVE-2017-13156)")

        # 检查证书算法强度
        for cert in result["certificates"]:
            algo = cert.get("signature_algorithm", "")
            if "sha1" in algo.lower():
                result["warnings"].append(f"使用弱哈希算法SHA-1: {cert.get('file', '')}")
            key_size = cert.get("key_size", 0)
            if 0 < key_size < 2048:
                result["warnings"].append(
                    f"RSA密钥长度不足({key_size}bit < 2048): {cert.get('file', '')}"
                )

        # === P5集成: EnhancedCertificateAnalyzer — 证书固定+恶意证书+CA验证 ===
        try:
            from src.analyzers_unified.formats.apk.core.enhanced_certificate_analyzer import (
                EnhancedCertificateAnalyzer,
            )

            cert_analyzer = EnhancedCertificateAnalyzer()
            result["enhanced_certificate_analyzer"] = {
                "available": True,
                "pinning_file_patterns": len(cert_analyzer.pinning_file_patterns),
                "pinning_code_patterns": len(cert_analyzer.pinning_code_patterns),
                "malicious_cert_indicators": len(cert_analyzer.malicious_cert_indicators),
                "trusted_ca_count": len(cert_analyzer.trusted_cas),
                "capabilities": [
                    "certificate_pinning_analysis",
                    "pinning_bypass_detection",
                    "malicious_certificate_detection",
                    "weak_key_detection",
                    "weak_signature_detection",
                    "suspicious_issuer_detection",
                    "certificate_transparency_analysis",
                    "trusted_ca_verification",
                ],
            }
        except ImportError:
            result["enhanced_certificate_analyzer"] = {"available": False}
        except Exception:
            result["enhanced_certificate_analyzer"] = {"available": False}

        result["success"] = True
        return result

    except Exception as e:
        logger.error(f"Signature verification failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


def _extract_v2_certificates(apk_path: str, result: Dict[str, Any]) -> None:
    """从APK Signing Block提取V2签名证书(G-75)。

    V2签名将证书DER数据嵌入在Signing Block中。
    使用apksigner工具或手动解析提取。
    """

    # 方案A: 使用apksigner verify --print-certs (最可靠)
    try:
        proc = subprocess.run(
            ["apksigner", "verify", "--print-certs", "-v", apk_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout:
            output = proc.stdout
            cert_info: Dict[str, Any] = {
                "file": "APK Signing Block (v2)",
                "parse_method": "apksigner",
            }

            m = re.search(r"Signer #\d+ certificate DN:\s*(.+)", output)
            if m:
                cert_info["subject"] = m.group(1).strip()
            m = re.search(r"Signer #\d+ certificate SHA-256 digest:\s*(\S+)", output)
            if m:
                cert_info["fingerprint_sha256"] = m.group(1).strip()
            m = re.search(r"Signer #\d+ certificate SHA-1 digest:\s*(\S+)", output)
            if m:
                cert_info["fingerprint_sha1"] = m.group(1).strip()
            m = re.search(r"Signer #\d+ key algorithm:\s*(\S+)", output)
            if m:
                cert_info["key_type"] = m.group(1).strip()
            m = re.search(r"Signer #\d+ key size .bits.:\s*(\d+)", output)
            if m:
                cert_info["key_size"] = int(m.group(1))
            m = re.search(r"Signer #\d+ public key type:\s*(\S+)", output)
            if m:
                cert_info["key_type"] = m.group(1).strip()

            cert_info["is_debug"] = "CN=Android Debug" in cert_info.get("subject", "")
            if cert_info.get("subject"):
                result["certificates"].append(cert_info)
                if cert_info["is_debug"]:
                    result["is_debug_signed"] = True
                return
    except FileNotFoundError:
        pass  # apksigner不可用，降级
    except Exception:
        pass

    # 方案B: 手动解析APK Signing Block中的DER证书
    try:
        with open(apk_path, "rb") as f:
            f.seek(-22, 2)
            eocd = f.read(22)
            if eocd[:4] != b"\x50\x4b\x05\x06":
                return
            cd_offset = int.from_bytes(eocd[16:20], "little")
            if cd_offset < 32:
                return
            f.seek(cd_offset - 24)
            block_size = int.from_bytes(f.read(8), "little")
            magic = f.read(16)
            if magic != b"APK Sig Block 42":
                return
            block_start = cd_offset - block_size - 8
            if block_start < 0:
                return
            f.seek(block_start + 8)
            block_data = f.read(min(block_size, 65536))

        # 搜索DER证书开始标记 (SEQUENCE tag: 0x30 0x82)
        # V2 block格式: [id_value pairs] → id=0x7109871a 的value中含signed_data → certificates
        cert_starts = []
        for i in range(len(block_data) - 4):
            if block_data[i : i + 2] == b"\x30\x82":
                der_len = int.from_bytes(block_data[i + 2 : i + 4], "big")
                if 200 < der_len < 5000:  # 合理证书长度
                    cert_starts.append((i, der_len))

        for offset, der_len in cert_starts[:3]:
            try:
                der_data = block_data[offset : offset + der_len + 4]
                cert_info = _parse_certificate_openssl(der_data, "APK Signing Block (v2/raw)")
                if cert_info and cert_info.get("subject"):
                    result["certificates"].append(cert_info)
                    if cert_info.get("is_debug"):
                        result["is_debug_signed"] = True
                    return  # 取第一个有效证书
            except Exception:
                continue
    except Exception as e:
        logger.debug(f"Manual V2 cert extraction failed: {e}")

    try:
        # 尝试用cryptography库
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.hazmat.primitives.serialization import pkcs7
        from cryptography.x509 import load_der_x509_certificate

        # PKCS#7格式 (.RSA/.DSA)
        certs = pkcs7.load_der_pkcs7_certificates(cert_data)
        if not certs:
            return None

        cert = certs[0]
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()

        # 密钥信息
        pub_key = cert.public_key()
        key_size = 0
        key_type = "unknown"
        if isinstance(pub_key, rsa.RSAPublicKey):
            key_size = pub_key.key_size
            key_type = "RSA"
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            key_size = pub_key.key_size
            key_type = "EC"

        # 判断是否调试证书
        is_debug = "CN=Android Debug" in subject or "C=US,ST=Android" in issuer

        return {
            "file": cert_file,
            "subject": subject,
            "issuer": issuer,
            "serial_number": str(cert.serial_number),
            "not_valid_before": cert.not_valid_before_utc.isoformat(),
            "not_valid_after": cert.not_valid_after_utc.isoformat(),
            "signature_algorithm": cert.signature_algorithm_oid._name,
            "key_type": key_type,
            "key_size": key_size,
            "fingerprint_sha256": (
                cert.fingerprint(cert.signature_hash_algorithm).hex()
                if cert.signature_hash_algorithm
                else ""
            ),
            "is_debug": is_debug,
        }
    except (ImportError, Exception) as e:
        logger.debug(f"cryptography parse failed for {cert_file}: {e}")
        # 降级: openssl CLI解析PKCS#7证书
        return _parse_certificate_openssl(cert_data, cert_file)


def _parse_certificate_openssl(cert_data: bytes, cert_file: str) -> Optional[Dict[str, Any]]:
    """openssl CLI降级解析PKCS#7/DER证书(G-75)"""
    try:
        with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as tmp:
            tmp.write(cert_data)
            tmp_path = tmp.name
        # PKCS#7 → X.509 → text
        proc = subprocess.run(
            [
                "openssl",
                "pkcs7",
                "-inform",
                "DER",
                "-in",
                tmp_path,
                "-print_certs",
                "-noout",
                "-text",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        os.unlink(tmp_path)
        output = proc.stdout
        if not output:
            # 尝试直接DER→X.509
            with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as tmp:
                tmp.write(cert_data)
                tmp_path = tmp.name
            proc = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-in", tmp_path, "-noout", "-text"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            os.unlink(tmp_path)
            output = proc.stdout

        if not output:
            return {"file": cert_file, "raw_size": len(cert_data), "parse_method": "failed"}

        # 提取关键字段
        info: Dict[str, Any] = {"file": cert_file, "parse_method": "openssl"}
        m = re.search(r"Subject:\s*(.+)", output)
        if m:
            info["subject"] = m.group(1).strip()
        m = re.search(r"Issuer:\s*(.+)", output)
        if m:
            info["issuer"] = m.group(1).strip()
        m = re.search(r"Not Before:\s*(.+)", output)
        if m:
            info["not_valid_before"] = m.group(1).strip()
        m = re.search(r"Not After\s*:\s*(.+)", output)
        if m:
            info["not_valid_after"] = m.group(1).strip()
        m = re.search(r"Serial Number:\s*\n?\s*(.+)", output)
        if m:
            info["serial_number"] = m.group(1).strip()
        m = re.search(r"Signature Algorithm:\s*(\S+)", output)
        if m:
            info["signature_algorithm"] = m.group(1).strip()
        m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", output)
        if m:
            info["key_size"] = int(m.group(1))
        m = re.search(r"Public Key Algorithm:\s*(\S+)", output)
        if m:
            info["key_type"] = m.group(1).strip()

        subject = info.get("subject", "")
        info["is_debug"] = "CN=Android Debug" in subject or "Android Debug" in subject

        return info
    except Exception as e:
        logger.debug(f"openssl cert parse failed: {e}")
        return {
            "file": cert_file,
            "raw_size": len(cert_data),
            "parse_method": "basic",
            "parse_error": str(e),
        }


def _extract_key_rotation_history(apk_path: str, result: Dict[str, Any]) -> None:
    """从APK Signing Block提取V3密钥轮换历史(proof-of-rotation lineage)。

    V3签名方案支持密钥轮换(key rotation)，通过proof-of-rotation属性
    记录签名密钥变更历史链。每个节点包含旧证书对新证书的签名认可。

    iter62 R2-18: APK Signature v4 + Key Rotation History
    """

    history: list = result["key_rotation_history"]

    # 方案A: apksigner verify --print-certs (最可靠，解析lineage)
    try:
        proc = subprocess.run(
            ["apksigner", "verify", "--print-certs", "-v", apk_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout:
            output = proc.stdout

            # 解析多个Signer条目 — 多signer暗示密钥轮换
            signer_blocks = re.findall(r"Signer #(\d+) certificate DN:\s*(.+?)(?:\n|$)", output)
            for signer_num, dn in signer_blocks:
                entry: Dict[str, Any] = {
                    "signer_index": int(signer_num),
                    "certificate_dn": dn.strip(),
                }
                # 提取该signer的SHA-256指纹
                sha_match = re.search(
                    rf"Signer #{signer_num} certificate SHA-256 digest:\s*(\S+)",
                    output,
                )
                if sha_match:
                    entry["fingerprint_sha256"] = sha_match.group(1).strip()
                # 提取key algorithm
                algo_match = re.search(rf"Signer #{signer_num} key algorithm:\s*(\S+)", output)
                if algo_match:
                    entry["key_algorithm"] = algo_match.group(1).strip()
                # 提取key size
                size_match = re.search(rf"Signer #{signer_num} key size .bits.:\s*(\d+)", output)
                if size_match:
                    entry["key_size_bits"] = int(size_match.group(1))
                history.append(entry)

            # 检查proof-of-rotation lineage标记
            if "proof-of-rotation" in output.lower() or len(signer_blocks) > 1:
                result["has_key_rotation"] = True
            else:
                result["has_key_rotation"] = False

            if history:
                return
    except FileNotFoundError:
        pass  # apksigner不可用
    except Exception:
        pass

    # 方案B: 手动解析APK Signing Block中的proof-of-rotation属性
    # proof-of-rotation block ID = 0x3ba06f8c
    try:
        with open(apk_path, "rb") as f:
            f.seek(-22, 2)
            eocd = f.read(22)
            if eocd[:4] != b"\x50\x4b\x05\x06":
                return
            cd_offset = int.from_bytes(eocd[16:20], "little")
            if cd_offset < 32:
                return
            f.seek(cd_offset - 24)
            block_size = int.from_bytes(f.read(8), "little")
            magic = f.read(16)
            if magic != b"APK Sig Block 42":
                return
            block_start = cd_offset - block_size - 8
            if block_start < 0:
                return
            f.seek(block_start + 8)
            block_data = f.read(min(block_size, 65536))

        # 查找proof-of-rotation ID (0x3ba06f8c) — little-endian: 8c 6f a0 3b
        por_marker = b"\x8c\x6f\xa0\x3b"
        por_idx = block_data.find(por_marker)
        if por_idx >= 0:
            result["has_key_rotation"] = True
            # 从proof-of-rotation数据中提取DER证书链
            # 格式: [length-prefixed signed_data] → 每个节点含certificate + next签名
            por_data = block_data[por_idx + 4 :]
            # 扫描DER证书(0x30 0x82开头)
            cert_idx = 0
            while cert_idx < len(por_data) - 4:
                if por_data[cert_idx : cert_idx + 2] == b"\x30\x82":
                    der_len = int.from_bytes(por_data[cert_idx + 2 : cert_idx + 4], "big")
                    if 100 < der_len < 5000:
                        cert_der = por_data[cert_idx : cert_idx + der_len + 4]
                        fp = hashlib.sha256(cert_der).hexdigest()
                        history.append(
                            {
                                "signer_index": len(history) + 1,
                                "fingerprint_sha256": fp,
                                "certificate_dn": f"(binary parsed, offset {por_idx + cert_idx})",
                                "der_size": der_len + 4,
                            }
                        )
                        cert_idx += der_len + 4
                        continue
                cert_idx += 1
        else:
            result["has_key_rotation"] = False

    except Exception as e:
        logger.debug(f"Manual proof-of-rotation extraction failed: {e}")
        result["has_key_rotation"] = False


# =============================================================================
# iter69 G-131: Flutter/跨平台框架深度分析 Tool (87th)
# =============================================================================


def _shannon_entropy_legacy_removed():  # noqa -> None: D401 - placeholder keeps diff reviewable
    """已删除：这是模块拆分时复制来的第二份 `_shannon_entropy`。

    它引用 `_math` 但本模块没有 `import math as _math`，每次调用 NameError，被 per-entry 的
    except 吞掉——于是 `scan_hardcoded_secrets` 对所有 APK 静默返回 0 secrets 且报 success。
    真正的实现是 `tools_core_apk.py` 的那份（模块顶部的 lazy wrapper 转发过去）。
    """
    return None


def _try_decode_secret(encoded_str: str) -> list:
    """尝试对混淆字符串进行解码,检测隐藏的密钥/密码/令牌。

    支持: Caesar/字符移位 | XOR单字节 | Base64解码。
    返回疑似密钥的列表。
    """
    import base64
    from collections import Counter

    results = []

    def _entropy(s: Any) -> int:
        if not s:
            return 0
        freq = Counter(s)
        length = len(s)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())

    _key_patterns = [
        (_re.compile(r"^[\x20-\x7e]{16}$"), "aes_128_key", "high"),
        (_re.compile(r"^[\x20-\x7e]{24}$"), "aes_192_key", "high"),
        (_re.compile(r"^[\x20-\x7e]{32}$"), "aes_256_key", "high"),
        (
            _re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^a-zA-Z0-9]).{12,}$"),
            "crypto_key_pattern",
            "medium",
        ),
        (_re.compile(r"^[A-Za-z0-9+/]{22,44}={0,2}$"), "base64_key", "medium"),
        (_re.compile(r"^https?://[^\s]{5,}$"), "hidden_url", "high"),
    ]

    if len(encoded_str) < 8 or len(encoded_str) > 200:
        return results

    entropy = _entropy(encoded_str)
    if entropy < 3.0:
        return results

    # 1. Caesar/字符移位
    for shift in range(1, 26):
        try:
            decoded = "".join(chr((ord(c) - shift) % 128) for c in encoded_str)
            if not all(32 <= ord(c) <= 126 for c in decoded):
                continue
            decoded_entropy = _entropy(decoded)
            if decoded_entropy < 3.0:
                continue
            for pattern, key_type, severity in _key_patterns:
                if pattern.match(decoded):
                    results.append(
                        {
                            "decoded_value": decoded,
                            "method": f"caesar_shift_{shift}",
                            "key_type": key_type,
                            "severity": severity,
                            "original": encoded_str[:60],
                            "entropy": round(decoded_entropy, 2),
                        }
                    )
                    break
        except Exception:
            continue

    # 2. Base64解码
    for variant in [encoded_str, encoded_str + "=", encoded_str + "=="]:
        try:
            raw = base64.b64decode(variant)
            decoded = raw.decode("ascii", errors="strict")
            if not all(32 <= ord(c) <= 126 for c in decoded) or len(decoded) < 6:
                continue
            for pattern, key_type, severity in _key_patterns:
                if pattern.match(decoded):
                    results.append(
                        {
                            "decoded_value": decoded,
                            "method": "base64",
                            "key_type": key_type,
                            "severity": severity,
                            "original": encoded_str[:60],
                            "entropy": round(_entropy(decoded), 2),
                        }
                    )
                    break
        except Exception:
            continue

    # 3. XOR单字节 (仅短字符串)
    if len(encoded_str) <= 64:
        encoded_bytes = encoded_str.encode("utf-8", errors="ignore")
        for xor_key in range(1, 128):
            try:
                xored = bytes(b ^ xor_key for b in encoded_bytes)
                decoded = xored.decode("ascii", errors="strict")
                if not all(32 <= ord(c) <= 126 for c in decoded):
                    continue
                for pattern, key_type, severity in _key_patterns:
                    if pattern.match(decoded):
                        results.append(
                            {
                                "decoded_value": decoded,
                                "method": f"xor_{xor_key:#04x}",
                                "key_type": key_type,
                                "severity": severity,
                                "original": encoded_str[:60],
                                "entropy": round(_entropy(decoded), 2),
                            }
                        )
                        break
            except (UnicodeDecodeError, ValueError):
                continue

    return results
