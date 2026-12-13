"""audit_crypto_key_validity — 密钥有效性审计（cycle 36 工具批次 1）。

对 extract_crypto_materials 的 key vault + weak_crypto 做密钥级有效性审计:
- 弱算法使用（DES/3DES/RC4/MD5/SHA1）→ CWE-327/328
- ECB 模式 + NoPadding → CWE-327/780
- 硬编码密钥长度不足（AES-128 以下/RSA <2048）→ CWE-326/1204
- IV 复用（相同 IV 出现在多个调用点）→ CWE-1204
- 密钥复用（同一密钥指纹跨多个用途）→ CWE-321

与 extract_crypto_materials（提取+粗筛）的分工: 本工具做逐密钥判定 +
CWE 映射 + 修复建议, 输出可直接进 findings 管线。
"""

from __future__ import annotations

import hashlib
import logging
import os
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


try:
    from langchain_core.tools import tool
except ImportError:  # pragma: no cover - langchain 缺失时的降级

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

_MIN_AES_BITS = 128
_MIN_RSA_BITS = 2048

# 弱算法 → (CWE, severity, 修复建议)
_WEAK_ALGOS: Dict[str, Dict[str, str]] = {
    "DES": {"cwe": "CWE-327", "severity": "high", "fix": "Replace DES with AES-256 (GCM mode)"},
    "DESede": {"cwe": "CWE-327", "severity": "high", "fix": "Replace 3DES with AES-256 (GCM mode)"},
    "RC4": {
        "cwe": "CWE-327",
        "severity": "high",
        "fix": "RC4 is broken; use AES-256-GCM or ChaCha20-Poly1305",
    },
    "MD5": {
        "cwe": "CWE-328",
        "severity": "medium",
        "fix": "Use SHA-256+ for integrity; MD5 only for legacy non-security checksums",
    },
    "SHA1": {
        "cwe": "CWE-328",
        "severity": "medium",
        "fix": "Use SHA-256+ (SHA-1 collisions are practical)",
    },
    "SHA-1": {
        "cwe": "CWE-328",
        "severity": "medium",
        "fix": "Use SHA-256+ (SHA-1 collisions are practical)",
    },
}

_ECB_CWE = {
    "cwe": "CWE-327",
    "severity": "high",
    "fix": "Never use ECB for multi-block data; use GCM or CBC with random IV",
}
_NOPADDING_CWE = {
    "cwe": "CWE-780",
    "severity": "medium",
    "fix": "Use PKCS7 padding; NoPadding leaks block structure",
}

# 密钥类型 → 最小位宽
_MIN_BITS: Dict[str, int] = {"AES": _MIN_AES_BITS, "RSA": _MIN_RSA_BITS, "DSA": 2048}


class AuditCryptoKeyValidityInput(BaseModel):
    apk_path: str = Field(..., description="APK 文件路径")
    scan_native: bool = Field(True, description="是否扫描 native 库")


# ---------------------------------------------------------------------------
# 内部审计函数
# ---------------------------------------------------------------------------


def _fingerprint(material: str) -> str:
    return "CK-" + hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]


def _audit_weak_algos(weak_crypto: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """weak_crypto 粗筛结果 → 逐条密钥有效性 finding。"""
    findings: List[Dict[str, Any]] = []
    for item in weak_crypto:
        name = str(item.get("name", ""))
        samples = item.get("samples") or []
        for sample in samples[:5]:  # 每类最多 5 条, 防爆炸
            s = str(sample)
            for algo, meta in _WEAK_ALGOS.items():
                if algo.lower() in s.lower():
                    findings.append(
                        {
                            "check": "weak_algorithm",
                            "material": s,
                            "cwe": meta["cwe"],
                            "severity": meta["severity"],
                            "detail": f"Use of weak algorithm {algo} (count={item.get('count')})",
                            "fix": meta["fix"],
                        }
                    )
                    break
            if name == "ecb_mode" and "ECB" in s:
                findings.append(
                    {
                        "check": "ecb_mode",
                        "material": s,
                        "cwe": _ECB_CWE["cwe"],
                        "severity": _ECB_CWE["severity"],
                        "detail": "ECB mode detected (deterministic, leaks patterns)",
                        "fix": _ECB_CWE["fix"],
                    }
                )
            elif name == "weak_padding" and "NoPadding" in s:
                findings.append(
                    {
                        "check": "no_padding",
                        "material": s,
                        "cwe": _NOPADDING_CWE["cwe"],
                        "severity": _NOPADDING_CWE["severity"],
                        "detail": "NoPadding with block cipher leaks block structure",
                        "fix": _NOPADDING_CWE["fix"],
                    }
                )
    return findings


def _audit_key_vault(key_vault: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """key vault 逐密钥: 位宽/复用/IV 复用。"""
    findings: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}  # fingerprint → 出现次数
    iv_seen: Dict[str, int] = {}

    for mat in key_vault:
        material = str(mat.get("material", mat.get("value", "")))
        if not material:
            continue
        fp = _fingerprint(material)
        seen[fp] = seen.get(fp, 0) + 1

        # 位宽检查
        bits = mat.get("bits") or mat.get("key_size")
        ktype = str(mat.get("type", "")).upper()
        for prefix, min_bits in _MIN_BITS.items():
            if prefix in ktype and isinstance(bits, int) and bits < min_bits:
                findings.append(
                    {
                        "check": "undersized_key",
                        "material": material[:32] + "…",
                        "cwe": "CWE-326",
                        "severity": "high",
                        "detail": f"{ktype} key {bits} bits < minimum {min_bits}",
                        "fix": f"Use {prefix} with at least {min_bits} bits",
                    }
                )

        # IV 复用
        iv = mat.get("iv")
        if iv:
            iv_fp = _fingerprint(str(iv))
            iv_seen[iv_fp] = iv_seen.get(iv_fp, 0) + 1

    # 密钥复用（同一指纹出现 >1 次）
    for fp, n in seen.items():
        if n > 1:
            findings.append(
                {
                    "check": "key_reuse",
                    "material": fp,
                    "cwe": "CWE-321",
                    "severity": "medium",
                    "detail": f"Same key material used in {n} locations",
                    "fix": "Derive purpose-specific keys via HKDF instead of reusing one key",
                }
            )
    # IV 复用
    for fp, n in iv_seen.items():
        if n > 1:
            findings.append(
                {
                    "check": "iv_reuse",
                    "material": fp,
                    "cwe": "CWE-1204",
                    "severity": "high",
                    "detail": f"Same IV used in {n} encryptions — catastrophic for GCM/CBC",
                    "fix": "Generate a fresh random IV (96-bit for GCM) per encryption",
                }
            )
    return findings


# ---------------------------------------------------------------------------
# 工具主体
# ---------------------------------------------------------------------------


def _audit_crypto_key_validity_impl(apk_path: str, scan_native: bool = True) -> Dict[str, Any]:
    if not apk_path or not os.path.isfile(apk_path):
        return {"status": "error", "message": f"APK not found: {apk_path}"}

    # 复用 extract_crypto_materials 的提取层（不重复造轮子）
    from src.analyzers_unified.ai.agentic_workflow.tools_crypto_verify import (
        extract_crypto_materials,
    )

    raw = extract_crypto_materials.func(apk_path, scan_native=scan_native)
    if isinstance(raw, str):
        import json

        raw = json.loads(raw)
    vault_data = raw.get("data", raw) if isinstance(raw, dict) else {}

    key_vault = vault_data.get("key_vault") or []
    weak_crypto = vault_data.get("weak_crypto") or []

    findings = _audit_weak_algos(weak_crypto) + _audit_key_vault(key_vault)

    sev_rank = {"high": 3, "medium": 2, "low": 1}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 0), reverse=True)

    summary = {
        "total_findings": len(findings),
        "high": sum(1 for f in findings if f["severity"] == "high"),
        "medium": sum(1 for f in findings if f["severity"] == "medium"),
        "checks_run": [
            "weak_algorithm",
            "ecb_mode",
            "no_padding",
            "undersized_key",
            "key_reuse",
            "iv_reuse",
        ],
        "key_vault_size": len(key_vault),
    }
    return {
        "status": "success",
        "backend_status": "real",
        "apk_path": apk_path,
        "summary": summary,
        "findings": findings[:50],  # 截断防爆炸
        "findings_truncated": len(findings) > 50,
    }


@tool("audit_crypto_key_validity", args_schema=AuditCryptoKeyValidityInput)
@standardize_tool_output
def audit_crypto_key_validity(apk_path: str, scan_native: bool = True) -> Dict[str, Any]:
    """审计 APK 中加密密钥的有效性（弱算法/ECB/位宽/密钥与 IV 复用）。

    输入 extract_crypto_materials 的 key vault 与 weak_crypto 粗筛结果,
    做逐密钥级判定: CWE 映射 + severity + 修复建议, 可直接进 findings 管线。
    覆盖 CWE-327/328（弱算法）、CWE-326（位宽不足）、CWE-321（密钥复用）、
    CWE-1204（IV 复用）、CWE-780（NoPadding）。
    """
    return _audit_crypto_key_validity_impl(apk_path, scan_native)
