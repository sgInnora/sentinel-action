#!/usr/bin/env python3
"""
Evidence Aggregation Report + Unicode/BiDi Security (iter42 P0 + C126)
======================================================================
- aggregate_evidence_report: 多工具证据聚合+CVSS自动评分+结构化报告 (P0 G-108增强)
- audit_unicode_bidi_security: Unicode/BiDi/同形字攻击审计 (C126)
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

# Backend integration (Batch7-8 quality deepening)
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
# P0 G-108 Enhanced: aggregate_evidence_report
# =============================================================================

# CWE → CVSS v3.1 base score mapping (common Android CWEs)
_CWE_CVSS_MAP: Dict[str, Dict[str, Any]] = {
    "CWE-78": {
        "score": 9.8,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "label": "OS Command Injection",
    },
    "CWE-89": {
        "score": 9.8,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "label": "SQL Injection",
    },
    "CWE-611": {"score": 9.1, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "label": "XXE"},
    "CWE-327": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "label": "Weak Crypto",
    },
    "CWE-120": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "label": "Buffer Overflow",
    },
    "CWE-134": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "label": "Format String",
    },
    "CWE-22": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "label": "Path Traversal",
    },
    "CWE-319": {
        "score": 7.4,
        "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "label": "Cleartext Transmission",
    },
    "CWE-362": {
        "score": 7.0,
        "vector": "AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "label": "Race Condition",
    },
    "CWE-470": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "label": "Unsafe Reflection",
    },
    "CWE-643": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "label": "XPath Injection",
    },
    "CWE-91": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "label": "XML Injection",
    },
    "CWE-94": {
        "score": 8.1,
        "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "label": "Code Injection",
    },
    "CWE-426": {
        "score": 7.8,
        "vector": "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "label": "Untrusted Search Path",
    },
    "CWE-693": {
        "score": 5.3,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "label": "Protection Mechanism",
    },
    "CWE-732": {
        "score": 7.1,
        "vector": "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "label": "Incorrect Permissions",
    },
    "CWE-776": {
        "score": 7.5,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "label": "XML Bomb DoS",
    },
    "CWE-20": {
        "score": 5.3,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "label": "Input Validation",
    },
    "CWE-401": {
        "score": 5.3,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "label": "Memory Leak",
    },
    "CWE-476": {
        "score": 5.9,
        "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "label": "NULL Pointer",
    },
    "CWE-704": {
        "score": 5.3,
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "label": "Incorrect Type",
    },
}


class EvidenceReportInput(BaseModel):
    apk_path: str = Field(default="", description="APK file path (optional, for context)")
    include_tools: Optional[List[str]] = Field(
        default=None, description="Specific tool names to include (None = all)"
    )


@tool("aggregate_evidence_report", args_schema=EvidenceReportInput)
@standardize_tool_output
def aggregate_evidence_report(
    apk_path: str = "",
    include_tools: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    多工具证据聚合+CVSS自动评分+结构化报告 (P0 G-108增强).

    功能:
    - 从ArtifactRegistry收集所有工具输出
    - 提取漏洞发现并自动计算CVSS v3.1评分
    - 按严重程度排序、去重
    - 生成结构化证据报告(含来源引用)
    - 提供风险分布统计和修复优先级
    """
    start = time.time()

    # Collect all artifacts
    all_artifacts = ArtifactRegistry._registry
    if not all_artifacts:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "total_sources": 0,
            "findings": [],
            "cvss_scores": [],
            "risk_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "remediation_priority": [],
            "stats": {"elapsed_seconds": elapsed, "artifacts_processed": 0},
        }

    # Filter tools if specified — unwrap registry entry {"data": ..., "artifact_refs": ...}
    artifacts = {}
    for tool_name, entry in all_artifacts.items():
        if include_tools and tool_name not in include_tools:
            continue
        # ArtifactRegistry stores {"data": <actual>, "artifact_refs": [], "timestamp": ...}
        actual = entry.get("data", entry) if isinstance(entry, dict) else entry
        artifacts[tool_name] = actual

    # Extract findings from all artifacts
    findings = []
    seen_vulns = set()

    for tool_name, data in artifacts.items():
        if not isinstance(data, dict):
            continue

        # Extract vulnerabilities from standard format
        vulns = data.get("vulnerabilities", [])
        if isinstance(vulns, list):
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                vuln_id = v.get("vulnerability", v.get("type", "unknown"))
                dedup_key = f"{tool_name}:{vuln_id}"
                if dedup_key in seen_vulns:
                    continue
                seen_vulns.add(dedup_key)

                cwe = v.get("cwe", "")
                cvss_info = _CWE_CVSS_MAP.get(cwe, {})

                findings.append(
                    {
                        "source_tool": tool_name,
                        "vulnerability": vuln_id,
                        "severity": v.get("severity", "medium"),
                        "cwe": cwe,
                        "cvss_score": cvss_info.get("score", 0.0),
                        "cvss_vector": cvss_info.get("vector", ""),
                        "description": v.get("description", "")[:200],
                        "confidence": v.get("confidence", 0.5),
                    }
                )

        # Extract risk from non-vulnerability tools
        # G-BUG-11: 改善fallback finding的描述质量
        risk = data.get("risk_level", "")
        if risk in ("critical", "high") and not vulns:
            # 尝试从工具输出中提取更有意义的描述
            _desc_candidates = [
                data.get("summary", ""),
                data.get("risk_description", ""),
                data.get("note", ""),
                data.get("message", ""),
            ]
            _desc = next((d for d in _desc_candidates if d and len(str(d)) > 10), "")
            if not _desc:
                # 从findings/issues等已有字段提取
                for _fk in ("findings", "issues", "security_findings", "secrets"):
                    _items = data.get(_fk, [])
                    if isinstance(_items, list) and _items:
                        _first = _items[0] if isinstance(_items[0], dict) else {}
                        _desc = _first.get("description", _first.get("title", ""))
                        if _desc:
                            break
            if not _desc:
                _desc = f"{tool_name}: risk_level={risk}"
            findings.append(
                {
                    "source_tool": tool_name,
                    "vulnerability": f"{tool_name}_risk",
                    "severity": risk,
                    "cwe": "",
                    "cvss_score": 9.0 if risk == "critical" else 7.0,
                    "cvss_vector": "",
                    "description": str(_desc)[:200],
                    "confidence": 0.7,
                }
            )

    # Sort by CVSS score descending
    findings.sort(key=lambda f: f["cvss_score"], reverse=True)

    # Risk distribution
    risk_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        if sev in risk_dist:
            risk_dist[sev] += 1

    # CVSS score summary
    cvss_scores = []
    for f in findings[:20]:
        if f["cvss_score"] > 0:
            cvss_scores.append(
                {
                    "vulnerability": f["vulnerability"],
                    "cvss": f["cvss_score"],
                    "vector": f["cvss_vector"],
                    "source": f["source_tool"],
                }
            )

    # Overall risk
    if risk_dist["critical"] > 0:
        overall_risk = "critical"
    elif risk_dist["high"] >= 3:
        overall_risk = "critical"
    elif risk_dist["high"] >= 1:
        overall_risk = "high"
    elif risk_dist["medium"] >= 2:
        overall_risk = "medium"
    elif risk_dist["medium"] >= 1 or risk_dist["low"] >= 1:
        overall_risk = "low"
    else:
        overall_risk = "info"

    # Remediation priority (top findings needing fix)
    remediation_priority = []
    for f in findings[:10]:
        if f["cvss_score"] >= 7.0:
            remediation_priority.append(
                {
                    "vulnerability": f["vulnerability"],
                    "cvss": f["cvss_score"],
                    "priority": "P0" if f["cvss_score"] >= 9.0 else "P1",
                    "source": f["source_tool"],
                }
            )

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": overall_risk,
        "total_sources": len(artifacts),
        "total_findings": len(findings),
        "findings": findings[:15],
        "cvss_scores": cvss_scores[:10],
        "risk_distribution": risk_dist,
        "remediation_priority": remediation_priority[:8],
        "stats": {
            "elapsed_seconds": elapsed,
            "artifacts_processed": len(artifacts),
            "unique_cwes": len(set(f["cwe"] for f in findings if f["cwe"])),
            "avg_cvss": round(
                sum(f["cvss_score"] for f in findings if f["cvss_score"])
                / max(len([f for f in findings if f["cvss_score"]]), 1),
                1,
            ),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_A_P_K_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                output.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                output["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("aggregate_evidence_report", output)
    return output


# =============================================================================
# C126: audit_unicode_bidi_security
# =============================================================================


class UnicodeBidiInput(BaseModel):
    apk_path: str = Field(description="APK file path")


_UNICODE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "bidi_override_injection": {
        "indicators": [
            "\\u202e",
            "\\u202d",
            "\\u202c",
            "\\u200f",
            "\\u200e",
            "RLO",
            "LRO",
            "PDF",
            "RLM",
            "LRM",
            "RIGHT-TO-LEFT",
            "LEFT-TO-RIGHT",
        ],
        "trigger_indicators": ["\\u202e", "\\u202d", "RLO", "LRO"],
        "min_matches": 1,
        "severity": "high",
        "cwe": "CWE-1007",
        "description": "BiDi override characters in code — can disguise malicious filenames/URLs "
        "by reversing text direction (e.g., 'gpj.exe' appears as 'exe.jpg')",
        "remediation": "Strip BiDi control characters from user input; "
        "use Unicode normalization before display",
    },
    "homoglyph_domain_spoof": {
        "indicators": [
            "IDN",
            "punycode",
            "xn--",
            "Normalizer",
            "NFKC",
            "NFKD",
            "toASCII",
            "toUnicode",
            "confusable",
            "Homoglyph",
        ],
        "trigger_indicators": ["xn--", "punycode", "IDN"],
        "min_matches": 2,
        "severity": "high",
        "cwe": "CWE-1007",
        "description": "Internationalized domain name handling without confusable detection — "
        "homoglyph attacks can spoof legitimate domains (e.g., paypa1.com)",
        "remediation": "Use ICU confusable detection; normalize to ASCII before domain comparison; "
        "validate against known brand names",
    },
    "zero_width_injection": {
        "indicators": [
            "\\u200b",
            "\\u200c",
            "\\u200d",
            "\\ufeff",
            "ZERO WIDTH",
            "ZWNJ",
            "ZWJ",
            "BOM",
            "trim",
            "strip",
        ],
        "trigger_indicators": ["\\u200b", "\\u200c", "ZERO WIDTH"],
        "min_matches": 1,
        "severity": "medium",
        "cwe": "CWE-116",
        "description": "Zero-width characters in string processing — can bypass input validation, "
        "create invisible content, or fingerprint copied text",
        "remediation": "Strip zero-width characters from user input; "
        "use visible character validation for sensitive fields",
    },
    "unicode_normalization_bypass": {
        "indicators": [
            "Normalizer",
            "normalize",
            "NFC",
            "NFD",
            "NFKC",
            "NFKD",
            "java.text.Normalizer",
            "ICU",
            "equals",
            "equalsIgnoreCase",
        ],
        "trigger_indicators": ["Normalizer", "java.text.Normalizer"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-176",
        "description": "Unicode normalization inconsistency — different normalization forms "
        "allow bypass of string comparison (e.g., authentication, filtering)",
        "remediation": "Normalize all user input to NFKC before comparison; "
        "use consistent normalization throughout the application",
    },
    "emoji_smuggling": {
        "indicators": [
            "emoji",
            "\\ud83d",
            "\\ud83c",
            "surrogate",
            "Character.isHighSurrogate",
            "Character.isLowSurrogate",
            "codePointAt",
            "codePointCount",
        ],
        "trigger_indicators": ["Character.isHighSurrogate", "surrogate"],
        "min_matches": 2,
        "severity": "low",
        "cwe": "CWE-116",
        "description": "Surrogate pair handling in emoji processing — incorrect handling "
        "can cause string truncation or buffer issues",
        "remediation": "Use codePointAt/codePointCount instead of charAt/length for Unicode; "
        "handle surrogate pairs correctly in all string operations",
    },
    "text_segmentation_attack": {
        "indicators": [
            "BreakIterator",
            "Grapheme",
            "grapheme",
            "substring",
            "charAt",
            "length",
            "String.format",
            "TextUtils",
        ],
        "trigger_indicators": ["BreakIterator", "Grapheme"],
        "min_matches": 2,
        "severity": "medium",
        "cwe": "CWE-176",
        "description": "Text segmentation without grapheme cluster awareness — "
        "multi-codepoint characters (flags, skin tones) can break length "
        "validation and cause display issues",
        "remediation": "Use BreakIterator.getCharacterInstance() for text segmentation; "
        "count grapheme clusters instead of code units",
    },
    "locale_injection": {
        "indicators": [
            "Locale",
            "getDefault",
            "forLanguageTag",
            "NumberFormat",
            "DateFormat",
            "Currency",
            "setDefault",
            "Locale.ROOT",
        ],
        "trigger_indicators": ["setDefault", "Locale"],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-474",
        "description": "Locale-dependent formatting without pinning — decimal separator "
        "and date format vary by locale, causing parsing errors or "
        "financial calculation bugs",
        "remediation": "Use Locale.ROOT or Locale.US for machine-readable formats; "
        "pin locale for financial calculations and API communication",
    },
}


@tool("audit_unicode_bidi_security", args_schema=UnicodeBidiInput)
@standardize_tool_output
def audit_unicode_bidi_security(apk_path: str = "") -> Dict[str, Any]:
    """
    Unicode/BiDi/同形字攻击审计 (C126).

    检测维度:
    - BiDi方向覆盖注入(RLO/LRO文件名伪装)
    - 同形字域名欺骗(IDN/punycode)
    - 零宽字符注入(输入验证绕过/文本指纹)
    - Unicode标准化不一致(认证绕过)
    - Emoji/代理对处理错误(缓冲区截断)
    - 文本分段攻击(字形簇感知缺失)
    - Locale注入(数字/日期格式攻击)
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

    # Check basic string processing usage
    has_string_ops = any(
        p in dex_data
        for p in [
            "String",
            "substring",
            "equals",
            "format",
            "Normalizer",
            "Character",
            "Locale",
        ]
    )

    if not has_string_ops:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "has_unicode_handling": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "patterns_checked": len(_UNICODE_PATTERNS)},
        }

    # Scan for Unicode security patterns
    vulnerabilities = []
    for vuln_id, pattern_info in _UNICODE_PATTERNS.items():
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

    # Detect safe patterns
    safe_patterns = []
    if "NFKC" in dex_data or "NFKD" in dex_data:
        safe_patterns.append("unicode_normalization")
    if "Locale.ROOT" in dex_data or "Locale.US" in dex_data:
        safe_patterns.append("pinned_locale")
    if "BreakIterator" in dex_data:
        safe_patterns.append("grapheme_aware_segmentation")
    if "codePointAt" in dex_data or "codePointCount" in dex_data:
        safe_patterns.append("codepoint_aware_processing")
    if "toASCII" in dex_data:
        safe_patterns.append("idn_ascii_conversion")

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

    # Remediation
    remediation = []
    for v in vulnerabilities:
        rem = _UNICODE_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "has_unicode_handling": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "patterns_checked": len(_UNICODE_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES_ENGINE:
        try:
            _be = SecurityRulesEngine()
            _br = _be.scan_apk(apk_path)
            if isinstance(_br, dict):
                output.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                output["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_unicode_bidi_security", output)
    return output
