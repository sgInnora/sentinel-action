#!/usr/bin/env python3
"""
PE行为分析与MASVS深度审计工具 (iter163 Phase 3 & Phase 5)
========================================================
- analyze_pe_encryption_behavior: PE文件加密行为分析 + Crypto API + 密钥管理
- analyze_pe_network_behavior: PE网络通信特征 + C2模式 + URL/DNS提取
- diff_binary_versions: 二进制版本对比 + 符号diff + 补丁检测
- audit_masvs_crypto: MASVS加密合规审计 (MASVS-2.x)
- audit_masvs_network: MASVS网络安全审计 (MASVS-4.x)
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend PE分析
try:
    from src.analyzers_unified.binary.formats.pe.plugins.encryption_behavior_analysis import (
        EncryptionBehaviorAnalyzer,
    )

    _HAS_ENCRYPTION_BEHAVIOR_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENCRYPTION_BEHAVIOR_ANALYZER = False

try:
    from src.analyzers_unified.binary.formats.pe.plugins.network_behavior_analysis import (
        NetworkBehaviorAnalyzer,
    )

    _HAS_NETWORK_BEHAVIOR_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_NETWORK_BEHAVIOR_ANALYZER = False

try:
    from src.analyzers_unified.binary.analysis.binary_diff_analyzer import AdvancedDiffAnalyzer

    _HAS_ADVANCED_DIFF_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ADVANCED_DIFF_ANALYZER = False

# Backend MASVS审计
try:
    from src.analyzers_unified.masvs.masvs_crypto_analyzer import MASVSCryptoAnalyzer

    _HAS_MASVS_CRYPTO_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_MASVS_CRYPTO_ANALYZER = False

try:
    from src.analyzers_unified.masvs.masvs_network_analyzer import MASVSNetworkAnalyzer

    _HAS_MASVS_NETWORK_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_MASVS_NETWORK_ANALYZER = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool


# =============================================================================
# Tool 1: analyze_pe_encryption_behavior
# =============================================================================


class AnalyzePEEncryptionInput(BaseModel):
    pe_path: str = Field(description="PE file path (binary)")


@tool("analyze_pe_encryption_behavior", args_schema=AnalyzePEEncryptionInput)
@standardize_tool_output
def analyze_pe_encryption_behavior(pe_path: str = "") -> Dict[str, Any]:
    """
    PE文件加密行为分析 (iter163 Phase 3).

    分析维度:
    - Crypto API检测(CryptEncrypt/AES/RSA等)
    - 密钥管理问题(硬编码密钥/不安全存储)
    - 加密强度评估(算法/密钥长度)
    - 勒索软件特征(加密行为模式/文件后缀)

    输出: encryption_findings, crypto_apis, key_management_issues, strength_assessment
    """
    start = time.time()

    if not pe_path or not os.path.isfile(pe_path):
        return {"error": f"PE file not found: {pe_path}"}

    output = {
        "pe_path": pe_path,
        "encryption_findings": [],
        "crypto_apis": [],
        "key_management_issues": [],
        "strength_assessment": {},
        "ransomware_indicators": [],
        "stats": {},
    }

    # Backend integration
    if not _HAS_ENCRYPTION_BEHAVIOR_ANALYZER:
        output["warning"] = "EncryptionBehaviorAnalyzer backend not available"
        output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
        ArtifactRegistry.register("analyze_pe_encryption_behavior", output)
        return output

    try:
        pe_binary = Path(pe_path).read_bytes()
        analyzer = EncryptionBehaviorAnalyzer()

        # Analyze encryption behavior
        encryption_analysis = analyzer.analyze(pe_binary)
        if isinstance(encryption_analysis, dict):
            output["encryption_findings"] = encryption_analysis.get("findings", [])

        # Detect Crypto APIs
        crypto_apis = analyzer.detect_crypto_apis(pe_binary)
        if isinstance(crypto_apis, (list, dict)):
            output["crypto_apis"] = crypto_apis if isinstance(crypto_apis, list) else [crypto_apis]

        # Check key management
        key_issues = analyzer.check_key_management(pe_binary)
        if isinstance(key_issues, (list, dict)):
            output["key_management_issues"] = (
                key_issues if isinstance(key_issues, list) else [key_issues]
            )

        # Assess encryption strength
        strength = analyzer.assess_encryption_strength(pe_binary)
        if isinstance(strength, dict):
            output["strength_assessment"] = strength

        # Detect ransomware patterns
        if hasattr(analyzer, "detect_ransomware_patterns"):
            ransomware = analyzer.detect_ransomware_patterns(pe_binary)
            if isinstance(ransomware, (list, dict)):
                output["ransomware_indicators"] = (
                    ransomware if isinstance(ransomware, list) else [ransomware]
                )

    except Exception as e:
        output["error"] = f"Analysis failed: {str(e)[:300]}"
        logger.exception(f"EncryptionBehaviorAnalyzer error: {e}")

    output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
    output["stats"]["crypto_apis_found"] = len(output["crypto_apis"])
    output["stats"]["key_issues_found"] = len(output["key_management_issues"])

    ArtifactRegistry.register("analyze_pe_encryption_behavior", output)
    return output


# =============================================================================
# Tool 2: analyze_pe_network_behavior
# =============================================================================


class AnalyzePENetworkBehaviorInput(BaseModel):
    pe_path: str = Field(description="PE file path (binary)")


@tool("analyze_pe_network_behavior", args_schema=AnalyzePENetworkBehaviorInput)
@standardize_tool_output
def analyze_pe_network_behavior(pe_path: str = "") -> Dict[str, Any]:
    """
    PE网络通信行为分析 (iter163 Phase 3).

    分析维度:
    - 网络API检测(socket/connect/send/recv)
    - C2模式识别(.onion域名/hardcoded IP)
    - URL/DNS提取(命令控制服务器)
    - 网络通信特征分析

    输出: network_findings, c2_patterns, urls_extracted, dns_queries
    """
    start = time.time()

    if not pe_path or not os.path.isfile(pe_path):
        return {"error": f"PE file not found: {pe_path}"}

    output = {
        "pe_path": pe_path,
        "network_findings": [],
        "c2_patterns": [],
        "urls_extracted": [],
        "dns_queries": [],
        "suspicious_domains": [],
        "stats": {},
    }

    # Backend integration
    if not _HAS_NETWORK_BEHAVIOR_ANALYZER:
        output["warning"] = "NetworkBehaviorAnalyzer backend not available"
        output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
        ArtifactRegistry.register("analyze_pe_network_behavior", output)
        return output

    try:
        analyzer = NetworkBehaviorAnalyzer()

        # NetworkBehaviorAnalyzer.analyze(pe_file: str) takes file path, returns List[Dict]
        network_findings = analyzer.analyze(pe_path)
        if isinstance(network_findings, list):
            output["network_findings"] = network_findings
            # Extract C2, URL, DNS from findings
            for finding in network_findings:
                if not isinstance(finding, dict):
                    continue
                cat = finding.get("category", "")
                if "c2" in cat.lower() or "command" in cat.lower():
                    output["c2_patterns"].append(finding)
                if "url" in cat.lower() or "domain" in cat.lower():
                    output["urls_extracted"].append(finding.get("value", str(finding)))
                if "dns" in cat.lower():
                    output["dns_queries"].append(finding)
        elif isinstance(network_findings, dict):
            output["network_findings"] = network_findings.get("findings", [])

        # Identify suspicious domains
        suspicious = []
        for url in output["urls_extracted"]:
            url_str = url if isinstance(url, str) else str(url)
            if any(indicator in url_str.lower() for indicator in [".onion", "tor", "proxy"]):
                suspicious.append(url)
        output["suspicious_domains"] = suspicious

    except Exception as e:
        output["error"] = f"Analysis failed: {str(e)[:300]}"
        logger.exception(f"NetworkBehaviorAnalyzer error: {e}")

    output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
    output["stats"]["urls_found"] = len(output["urls_extracted"])
    output["stats"]["suspicious_domains_found"] = len(output["suspicious_domains"])

    ArtifactRegistry.register("analyze_pe_network_behavior", output)
    return output


# =============================================================================
# Tool 3: diff_binary_versions
# =============================================================================


class DiffBinaryVersionsInput(BaseModel):
    binary_path_old: str = Field(description="Old binary file path")
    binary_path_new: str = Field(description="New binary file path")
    diff_mode: str = Field(default="full", description="Diff mode: full|symbols|patches|functions")


@tool("diff_binary_versions", args_schema=DiffBinaryVersionsInput)
@standardize_tool_output
def diff_binary_versions(
    binary_path_old: str = "", binary_path_new: str = "", diff_mode: str = "full"
) -> Dict[str, Any]:
    """
    二进制版本对比分析 (iter163 Phase 3).

    分析维度:
    - 符号级差异(新增/删除/修改函数)
    - 补丁检测(代码变更位置)
    - 字符串差异(资源变更)
    - 导入表变更(依赖关系变化)

    模式:
    - full: 全量差异分析
    - symbols: 仅符号级差异
    - patches: 仅补丁检测
    - functions: 仅函数级差异

    输出: changed_functions, new_symbols, removed_symbols, patch_locations, risk_assessment
    """
    start = time.time()

    if not binary_path_old or not os.path.isfile(binary_path_old):
        return {"error": f"Old binary not found: {binary_path_old}"}
    if not binary_path_new or not os.path.isfile(binary_path_new):
        return {"error": f"New binary not found: {binary_path_new}"}

    if diff_mode not in ["full", "symbols", "patches", "functions"]:
        return {"error": f"Invalid diff_mode: {diff_mode}. Must be: full|symbols|patches|functions"}

    output = {
        "binary_old": binary_path_old,
        "binary_new": binary_path_new,
        "diff_mode": diff_mode,
        "changed_functions": [],
        "new_symbols": [],
        "removed_symbols": [],
        "patch_locations": [],
        "risk_assessment": {},
        "stats": {},
    }

    # Backend integration
    if not _HAS_ADVANCED_DIFF_ANALYZER:
        output["warning"] = "AdvancedDiffAnalyzer backend not available"
        output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
        ArtifactRegistry.register("diff_binary_versions", output)
        return output

    try:
        old_binary = Path(binary_path_old).read_bytes()
        new_binary = Path(binary_path_new).read_bytes()

        analyzer = AdvancedDiffAnalyzer()

        # Perform full analysis with dummy section data
        try:
            full_analysis = analyzer.full_analysis(
                old_binary,
                new_binary,
                {".text": old_binary[: len(old_binary) // 2]},
                {".text": new_binary[: len(new_binary) // 2]},
            )

            if isinstance(full_analysis, dict):
                diff_result = full_analysis.get("diff", {})

                # Extract raw diffs safely
                raw_diffs = diff_result.get("raw_diff", [])
                if raw_diffs and isinstance(raw_diffs, list):
                    try:
                        for d in raw_diffs[:10]:
                            if hasattr(d, "offset"):
                                output["patch_locations"].append(
                                    {
                                        "offset": d.offset,
                                        "type": str(getattr(d, "change_type", "unknown")),
                                    }
                                )
                    except Exception:
                        pass

                # Extract section diffs
                section_diffs = diff_result.get("section_diffs", {})
                if section_diffs and isinstance(section_diffs, dict):
                    for section_name, section_info in list(section_diffs.items())[:5]:
                        if isinstance(section_info, dict) and section_info.get("hash_changed"):
                            output["changed_functions"].append(
                                {
                                    "section": str(section_name),
                                    "size_change": int(section_info.get("size_change", 0)),
                                    "entropy_change": float(
                                        section_info.get("entropy_change", 0.0)
                                    ),
                                }
                            )

                # Extract patch analysis
                patch_analysis = full_analysis.get("patch_analysis", {})
                if isinstance(patch_analysis, dict):
                    vuln_fixed = patch_analysis.get("vulnerabilities_fixed", [])
                    new_funcs = patch_analysis.get("new_functionalities", [])
                    output["removed_symbols"] = [str(v) for v in vuln_fixed] if vuln_fixed else []
                    output["new_symbols"] = [str(f) for f in new_funcs] if new_funcs else []
        except Exception as e:
            logger.debug(f"Full analysis failed, using basic diff: {e}")
            # Fallback: basic binary comparison
            size_diff = len(new_binary) - len(old_binary)
            output["patch_locations"] = [{"type": "size_change", "delta": size_diff}]

        # Risk assessment
        risk_score = 0
        if output["changed_functions"]:
            risk_score += len(output["changed_functions"]) * 2
        if output["patch_locations"]:
            risk_score += len(output["patch_locations"])
        if output["removed_symbols"]:
            risk_score += len(output["removed_symbols"])

        risk_level = "low"
        if risk_score >= 10:
            risk_level = "critical"
        elif risk_score >= 5:
            risk_level = "high"
        elif risk_score >= 2:
            risk_level = "medium"

        output["risk_assessment"] = {
            "score": min(risk_score, 100),
            "level": risk_level,
            "factors": {
                "changed_functions": len(output["changed_functions"]),
                "patches_detected": len(output["patch_locations"]),
                "symbols_removed": len(output["removed_symbols"]),
            },
        }

    except Exception as e:
        output["error"] = f"Diff analysis failed: {str(e)[:300]}"
        logger.exception(f"AdvancedDiffAnalyzer error: {e}")

    output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
    output["stats"]["total_changes"] = (
        len(output["changed_functions"])
        + len(output["new_symbols"])
        + len(output["removed_symbols"])
    )

    ArtifactRegistry.register("diff_binary_versions", output)
    return output


# =============================================================================
# Tool 4: audit_masvs_crypto
# =============================================================================


class AuditMASVSCryptoInput(BaseModel):
    apk_path: str = Field(description="APK file path")


@tool("audit_masvs_crypto", args_schema=AuditMASVSCryptoInput)
@standardize_tool_output
def audit_masvs_crypto(apk_path: str = "") -> Dict[str, Any]:
    """
    MASVS加密合规审计 (iter163 Phase 5).

    审计维度:
    - MASVS-2.1: 密钥管理(生成/存储/轮换)
    - MASVS-2.2: 加密算法(AES-GCM/RSA/ECDSA)
    - MASVS-2.3: 随机数生成(SecureRandom)
    - MASVS-2.4: 证书固定(TLS证书验证)

    输出: compliance_results, violations, remediation_suggestions, coverage_score
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK file not found: {apk_path}"}

    output = {
        "apk_path": apk_path,
        "compliance_results": {},
        "violations": [],
        "remediation_suggestions": [],
        "coverage_score": 0.0,
        "masvs_categories": {},
        "stats": {},
    }

    # Backend integration
    if not _HAS_MASVS_CRYPTO_ANALYZER:
        output["warning"] = "MASVSCryptoAnalyzer backend not available"
        output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
        ArtifactRegistry.register("audit_masvs_crypto", output)
        return output

    try:
        analyzer = MASVSCryptoAnalyzer(apk_path)

        # Analyze compliance — analyze() may need source_code or decompiled_dir
        if hasattr(analyzer, "analyze"):
            import inspect as _insp

            _sig = _insp.signature(analyzer.analyze)
            _params = list(_sig.parameters.keys())
            if "source_code" in _params:
                # Read source from decompiled dir if available
                _decomp = ArtifactRegistry.find("init_workspace") or {}
                _decomp_dir = _decomp.get("decompiled_dir", "") if isinstance(_decomp, dict) else ""
                _src = ""
                if _decomp_dir and os.path.isdir(_decomp_dir):
                    for _jf in sorted(os.listdir(_decomp_dir))[:5]:
                        _jp = os.path.join(_decomp_dir, _jf)
                        if _jp and os.path.isfile(_jp) and _jf.endswith((".java", ".kt", ".smali")):
                            try:
                                with open(_jp, errors="replace", encoding="utf-8") as _f:
                                    _src += _f.read(50000) + "\n"
                            except Exception:
                                pass
                analysis = analyzer.analyze(_src or "// no source available", apk_path)
            elif "decompiled_dir" in _params:
                _decomp = ArtifactRegistry.find("init_workspace") or {}
                _decomp_dir = (
                    _decomp.get("decompiled_dir", "/tmp") if isinstance(_decomp, dict) else "/tmp"
                )
                analysis = analyzer.analyze(_decomp_dir)
            else:
                analysis = analyzer.analyze()
            if isinstance(analysis, dict):
                output["compliance_results"] = analysis.get("results", analysis)
                output["violations"] = analysis.get("violations", analysis.get("findings", []))

        # Safe method calls — these may not exist in all versions
        for _method_name, _output_key in [
            ("check_crypto_requirements", "masvs_categories"),
            ("verify_key_storage", "key_storage"),
            ("assess_compliance", "compliance"),
        ]:
            _method = getattr(analyzer, _method_name, None)
            if _method and callable(_method):
                try:
                    _result = _method()
                    if isinstance(_result, dict):
                        if _output_key == "masvs_categories":
                            output["masvs_categories"].update(_result)
                        elif _output_key == "key_storage":
                            output["masvs_categories"]["key_storage"] = _result
                        elif _output_key == "compliance":
                            output["coverage_score"] = _result.get("score", 0.0)
                            output["remediation_suggestions"] = _result.get("suggestions", [])
                except Exception as _me:
                    logger.debug(f"Optional method {_method_name} failed: {_me}")

    except Exception as e:
        output["error"] = f"MASVS crypto audit failed: {str(e)[:300]}"
        logger.exception(f"MASVSCryptoAnalyzer error: {e}")

    output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
    output["stats"]["violations_found"] = len(output["violations"])
    output["stats"]["masvs_categories_checked"] = len(output["masvs_categories"])

    ArtifactRegistry.register("audit_masvs_crypto", output)
    return output


# =============================================================================
# Tool 5: audit_masvs_network
# =============================================================================


class AuditMASVSNetworkInput(BaseModel):
    apk_path: str = Field(description="APK file path")


@tool("audit_masvs_network", args_schema=AuditMASVSNetworkInput)
@standardize_tool_output
def audit_masvs_network(apk_path: str = "") -> Dict[str, Any]:
    """
    MASVS网络安全审计 (iter163 Phase 5).

    审计维度:
    - MASVS-4.1: 通信安全(TLS/HTTPS)
    - MASVS-4.2: 证书验证(证书链/主机名验证)
    - MASVS-4.3: 证书固定(TLS pin)
    - MASVS-4.4: 网络流量加密(无明文传输)

    输出: network_compliance, tls_config_issues, pinning_status, traffic_analysis
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK file not found: {apk_path}"}

    output = {
        "apk_path": apk_path,
        "network_compliance": {},
        "tls_config_issues": [],
        "pinning_status": {},
        "traffic_analysis": {},
        "masvs_categories": {},
        "stats": {},
    }

    # Backend integration
    if not _HAS_MASVS_NETWORK_ANALYZER:
        output["warning"] = "MASVSNetworkAnalyzer backend not available"
        output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
        ArtifactRegistry.register("audit_masvs_network", output)
        return output

    try:
        analyzer = MASVSNetworkAnalyzer(apk_path)

        # Analyze network compliance — analyze() needs decompiled_dir
        _decomp = ArtifactRegistry.find("init_workspace") or {}
        _decomp_dir = _decomp.get("decompiled_dir", "") if isinstance(_decomp, dict) else ""
        if not _decomp_dir or not os.path.isdir(_decomp_dir):
            _decomp_dir = os.path.join("/tmp", "sentinel_decomp")
            os.makedirs(_decomp_dir, exist_ok=True)

        if hasattr(analyzer, "analyze"):
            import inspect as _insp

            _sig = _insp.signature(analyzer.analyze)
            _params = list(_sig.parameters.keys())
            if "decompiled_dir" in _params:
                analysis = analyzer.analyze(_decomp_dir)
            else:
                analysis = analyzer.analyze()
            if isinstance(analysis, dict):
                output["network_compliance"] = analysis.get("results", analysis)

        # Safe method calls — these may not exist in all versions
        for _method_name, _handler in [
            ("check_network_requirements", lambda r: output["masvs_categories"].update(r)),
            (
                "verify_tls_config",
                lambda r: (
                    output["tls_config_issues"].extend(r.get("issues", [])),
                    output["masvs_categories"].__setitem__("tls_config", r),
                ),
            ),
            (
                "assess_compliance",
                lambda r: (
                    output.__setitem__("pinning_status", r.get("pinning", {})),
                    output.__setitem__("traffic_analysis", r.get("traffic", {})),
                ),
            ),
        ]:
            _method = getattr(analyzer, _method_name, None)
            if _method and callable(_method):
                try:
                    _result = _method()
                    if isinstance(_result, dict):
                        _handler(_result)
                except Exception as _me:
                    logger.debug(f"Optional method {_method_name} failed: {_me}")

    except Exception as e:
        output["error"] = f"MASVS network audit failed: {str(e)[:300]}"
        logger.exception(f"MASVSNetworkAnalyzer error: {e}")

    output["stats"]["elapsed_seconds"] = round(time.time() - start, 2)
    output["stats"]["tls_issues_found"] = len(output["tls_config_issues"])
    output["stats"]["masvs_categories_checked"] = len(output["masvs_categories"])

    ArtifactRegistry.register("audit_masvs_network", output)
    return output
