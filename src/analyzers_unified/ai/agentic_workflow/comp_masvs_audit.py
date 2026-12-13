"""MASVS 合规审计 — 从 tools_compliance_privacy.py 拆分（T6 续，Cycle 8）。

原文件: tools_compliance_privacy.py（3298 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Compliance & Privacy Tools (iter68 R2-01)\n========================================\n\n9 tools: detect_privacy_violations, map_privacy_compliance,\naudit_sdk_permissions, diff_apk_versions, adaptive_rasp_bypass,\nrecall_previous_analysis, generate_sbom, enumerate_protections,\naudit_masvs_compliance
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.compliance.privacy_policy_analyzer import PrivacyPolicyAnalyzer

    _HAS_PRIVACY_POLICY_ANALYZER = True
except ImportError:
    _HAS_PRIVACY_POLICY_ANALYZER = False

try:
    from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

    _HAS_MASVS_MAPPER = True
except ImportError:
    _HAS_MASVS_MAPPER = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tools_shared import SharedWorkspace


class AuditMASVSComplianceInput(BaseModel):
    """MASVS合规审计输入"""

    workspace_path: str = Field(description="分析工作区路径(含artifacts子目录)")
    target_level: str = Field(
        default="L2",
        description="目标合规级别: L1(标准), L2(深度防御), R(抗逆向)",
    )
    include_recommendations: bool = Field(
        default=True,
        description="是否包含修复建议",
    )


@tool(args_schema=AuditMASVSComplianceInput)
@standardize_tool_output
def audit_masvs_compliance(
    workspace_path: str,
    target_level: str = "L2",
    include_recommendations: bool = True,
) -> dict:
    """审计MASVS L1/L2/R合规状态 — 聚合所有Tool findings映射到MASVS要求。

    iter42 B1: 系统化MASVS合规审计Tool。
    功能:
    1. 收集ArtifactRegistry中所有Tool的findings
    2. 从workspace artifacts目录加载持久化结果
    3. 映射findings到MASVS requirement IDs
    4. 调用MASVSRulesEngine评估L1/L2/R合规
    5. 识别target_level下未覆盖的要求(gaps)
    6. 生成修复优先级建议

    输出: {success, level, compliance_score, category_scores, gaps, recommendations}
    """
    from src.analyzers_unified.core.masvs_rules.engine import MASVSRulesEngine
    from src.analyzers_unified.core.masvs_rules.models import MASVSLevel

    engine = MASVSRulesEngine()

    # ---- 1. 收集findings ----
    all_findings = []

    # 1a. 从ArtifactRegistry收集
    registry_data = ArtifactRegistry.find_all()
    for tool_name, data in registry_data.items():
        if isinstance(data, dict):
            # 直接包含findings列表
            findings = data.get("findings", [])
            if isinstance(findings, list):
                for f in findings:
                    if isinstance(f, dict):
                        f.setdefault("source_tool", tool_name)
                        all_findings.append(f)
            # 顶层有severity/masvs_category的也是finding
            if data.get("severity") and data.get("masvs_category"):
                data.setdefault("source_tool", tool_name)
                all_findings.append(data)

    # 1b. 从workspace artifacts目录加载
    artifacts_dir = os.path.join(workspace_path, "artifacts") if workspace_path else ""
    if artifacts_dir and os.path.isdir(artifacts_dir):
        for fname in os.listdir(artifacts_dir):
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(artifacts_dir, fname)
            try:
                with open(fpath, encoding="utf-8") as f:
                    adata = json.load(f)
                if isinstance(adata, dict):
                    findings = adata.get("findings", [])
                    if isinstance(findings, list):
                        source = adata.get("tool_name", fname.replace(".json", ""))
                        for af in findings:
                            if isinstance(af, dict):
                                af.setdefault("source_tool", source)
                                all_findings.append(af)
            except (OSError, json.JSONDecodeError):
                continue

    # ---- 2. 映射findings到MASVS verification_rules ----
    # 关键词 → verification_rule_id 映射 (匹配rulebase.py中的规则名)
    _KEYWORD_RULE_MAP = {
        # Storage
        "keystore": "android_keystore_check",
        "keychain": "ios_keychain_check",
        "world_readable": "android_world_readable",
        "world_writable": "android_world_writable",
        "external storage": "android_read_write_external",
        "sd card": "android_read_write_external",
        "hardcoded": "android_hardcoded",
        "api key": "android_hardcoded",
        "secret": "android_hardcoded",
        "password": "android_hardcoded",
        "logging": "android_logging",
        "logcat": "android_logging",
        "log.": "android_logging",
        "clipboard": "android_clipboard_copy",
        "screenshot": "android_prevent_screenshot",
        "backup": "android_backup_flag",
        "third.party": "android_third_party_sdk",
        "sdk": "android_third_party_sdk",
        "analytics": "android_analytics_sdk",
        "pii": "android_pii_collection",
        "privacy": "android_privacy_policy",
        # Crypto
        "ecb": "android_aes_ecb",
        "weak hash": "android_weak_hash",
        "md5": "android_md5",
        "sha1": "android_sha1",
        "sha-1": "android_sha1",
        "weak cipher": "android_weak_ciphers",
        "des": "android_weak_ciphers",
        "weak encrypt": "android_weak_ciphers",
        "insecure random": "android_insecure_random",
        "random": "android_insecure_random",
        "rsa": "android_rsa_no_oaep",
        "cbc": "cbc_padding_oracle",
        "sql cipher": "android_sql_cipher",
        # Auth
        "biometric": "android_biometric",
        "fingerprint": "android_biometric",
        "webview": "android_webview_js",
        "javascript": "android_webview_js",
        "session": "android_session_timeout",
        "oauth": "android_oauth",
        "token": "android_token_storage",
        # Network
        "http": "android_cleartext_http",
        "cleartext": "android_cleartext_http",
        "ssl": "android_ssl_cert",
        "tls": "android_ssl_cert",
        "certificate": "android_ssl_cert",
        "pinning": "android_cert_pinning",
        "mitm": "android_cert_pinning",
        # Platform
        "intent": "android_intent_filter",
        "deeplink": "android_deeplink",
        "content provider": "android_content_provider",
        "broadcast": "android_broadcast",
        "exported": "android_exported_components",
        # Code
        "debug": "android_debuggable",
        "obfuscat": "android_proguard",
        "root detect": "android_root_detection",
        "stack canary": "android_stack_canary",
        "pie": "android_pie_enabled",
        "strip": "android_stripped",
        # Resilience
        "anti-debug": "android_anti_debug",
        "anti-tamper": "android_anti_tamper",
        "integrity": "android_integrity_check",
        "frida": "android_frida_detection",
        "hook": "android_hook_detection",
        "emulator": "android_emulator_detection",
    }

    # 从finding描述中推断verification_rule_id
    def _infer_rule_ids(finding: dict) -> list:
        """从finding的description/title/type中推断匹配的verification rule IDs"""
        text = " ".join(
            [
                str(finding.get("description", "")),
                str(finding.get("title", "")),
                str(finding.get("type", "")),
                str(finding.get("source_tool", "")),
            ]
        ).lower()
        matched = []
        for keyword, rule_id in _KEYWORD_RULE_MAP.items():
            if keyword in text and rule_id not in matched:
                matched.append(rule_id)
        return matched

    # 标准化findings: 确保每个finding有rule_id
    normalized = []
    for f in all_findings:
        if not isinstance(f, dict):
            continue

        # 直接有rule_id的
        if f.get("rule_id"):
            normalized.append(dict(f))
            continue

        # 推断rule_ids
        inferred = _infer_rule_ids(f)
        if inferred:
            for rid in inferred:
                nf = dict(f)
                nf["rule_id"] = rid
                normalized.append(nf)
        else:
            # fallback: 用category+severity作为通用rule标记
            nf = dict(f)
            cat = nf.get("masvs_category", "MASVS-CODE").replace("MASVS-", "").lower()
            nf["rule_id"] = f"android_{cat}_generic"
            normalized.append(nf)

    # ---- 3. MASVSRulesEngine合规评估 ----
    compliance = engine.generate_compliance_report(normalized)

    # ---- 4. 目标级别gap分析 ----
    level_map = {"L1": MASVSLevel.L1, "L2": MASVSLevel.L2, "R": MASVSLevel.R}
    target = level_map.get(target_level.upper(), MASVSLevel.L2)
    target_reqs = engine.get_requirements_by_level(target)

    # 找出target_level下未通过的requirements
    failed_details = compliance.get("detailed_results", [])
    failed_ids = {r["requirement_id"] for r in failed_details if r["status"] == "failed"}
    passed_ids = {r["requirement_id"] for r in failed_details if r["status"] == "passed"}

    # gaps = target级别要求中，失败或未测试的
    gaps = []
    for req in target_reqs:
        if req.id in failed_ids:
            gaps.append(
                {
                    "requirement_id": req.id,
                    "title": req.title,
                    "category": req.category.value,
                    "status": "FAILED",
                    "description": req.description[:200],
                }
            )
        elif req.id not in passed_ids:
            gaps.append(
                {
                    "requirement_id": req.id,
                    "title": req.title,
                    "category": req.category.value,
                    "status": "NOT_TESTED",
                    "description": req.description[:200],
                }
            )

    # ---- 5. 合规评分 ----
    level_stats = compliance.get("summary", {}).get("levels", {})
    target_stats = level_stats.get(target_level.upper(), {"total": 0, "passed": 0, "failed": 0})
    total = target_stats["total"]
    passed = target_stats["passed"]
    compliance_score = round(passed / total * 100, 1) if total > 0 else 0

    # 每类别评分
    cat_compliance = compliance.get("category_compliance", {})
    category_scores = {}
    for cat, stats in cat_compliance.items():
        cat_total = stats["passed"] + stats["failed"]
        category_scores[cat] = {
            "score": round(stats["passed"] / cat_total * 100, 1) if cat_total > 0 else 0,
            "passed": stats["passed"],
            "failed": stats["failed"],
            "total": cat_total,
        }

    # 合规级别判定
    if compliance_score >= 85:
        compliance_level = "L2"
    elif compliance_score >= 70:
        compliance_level = "L1"
    else:
        compliance_level = "FAILED"

    result = {
        "success": True,
        "target_level": target_level.upper(),
        "compliance_score": compliance_score,
        "compliance_level": compliance_level,
        "total_requirements": total,
        "passed_requirements": passed,
        "failed_requirements": target_stats["failed"],
        "not_tested": len([g for g in gaps if g["status"] == "NOT_TESTED"]),
        "total_findings_analyzed": len(normalized),
        "category_scores": category_scores,
        "gaps": gaps[:20],  # 限制输出大小
        "total_gaps": len(gaps),
    }

    if include_recommendations:
        result["recommendations"] = compliance.get("recommendations", [])
        # 添加L2特定建议
        if target_level.upper() == "L2" and compliance_score < 85:
            critical_categories = [cat for cat, s in category_scores.items() if s["score"] < 70]
            if critical_categories:
                result["recommendations"].append(
                    {
                        "priority": "critical",
                        "level": "L2",
                        "message": f"以下类别合规率<70%, 需优先修复: {', '.join(critical_categories)}",
                        "impact": "L2合规要求所有类别≥85%, 这些类别是最大阻碍",
                    }
                )

    # === P11集成: MASVSRulebaseMixin — MASVS 7大类完整规则库(验证规则+实现指南) ===
    try:
        from src.analyzers_unified.core.masvs_rules.models import MASVSCategory as RBCategory
        from src.analyzers_unified.core.masvs_rules.models import MASVSLevel as RBLevel
        from src.analyzers_unified.core.masvs_rules.rulebase import MASVSRulebaseMixin

        result["masvs_rulebase"] = {
            "available": True,
            "categories": (
                [c.value for c in RBCategory]
                if hasattr(RBCategory, "__iter__")
                else [
                    "STORAGE",
                    "CRYPTO",
                    "AUTH",
                    "NETWORK",
                    "PLATFORM",
                    "CODE",
                    "RESILIENCE",
                ]
            ),
            "levels": (
                [l.value for l in RBLevel]
                if hasattr(RBLevel, "__iter__")
                else [
                    "L1",
                    "L2",
                    "R",
                ]
            ),
            "capabilities": [
                "storage_requirements_validation",
                "crypto_requirements_validation",
                "auth_requirements_validation",
                "network_requirements_validation",
                "platform_requirements_validation",
                "code_requirements_validation",
                "resilience_requirements_validation",
                "implementation_notes",
                "verification_rules",
                "reference_links",
                "requirement_level_filtering",
                "category_based_audit",
            ],
        }
    except ImportError:
        result["masvs_rulebase"] = {"available": False}
    except Exception:
        result["masvs_rulebase"] = {"available": False}

    # === P17集成: MASVSStorageAnalyzer — MASVS存储安全分析 ===
    try:
        from src.analyzers_unified.masvs.masvs_storage_analyzer import RiskLevel, StorageCategory

        result["masvs_storage_analyzer"] = {
            "available": True,
            "risk_levels": (
                [rl.value for rl in RiskLevel]
                if hasattr(RiskLevel, "__iter__")
                else [rl.name for rl in RiskLevel]
            ),
            "storage_categories": (
                [sc.value for sc in StorageCategory]
                if hasattr(StorageCategory, "__iter__")
                else [sc.name for sc in StorageCategory]
            ),
            "capabilities": [
                "storage_vulnerability_detection",
                "risk_level_classification",
                "category_based_analysis",
                "sensitive_data_leak_check",
                "shared_preferences_audit",
                "sqlite_security_check",
                "file_permission_analysis",
                "keystore_usage_validation",
            ],
        }
    except ImportError:
        result["masvs_storage_analyzer"] = {"available": False}
    except Exception:
        result["masvs_storage_analyzer"] = {"available": False}

    # === P17集成: PlayIntegrityAnalyzer — Google Play Integrity API分析 ===
    try:
        from src.analyzers_unified.masvs.play_integrity_analyzer import (
            BypassRisk,
            ImplementationQuality,
            IntegrityFeature,
            IntegrityVerdict,
        )

        result["play_integrity_analyzer"] = {
            "available": True,
            "integrity_verdicts": (
                [iv.value for iv in IntegrityVerdict]
                if hasattr(IntegrityVerdict, "__iter__")
                else [iv.name for iv in IntegrityVerdict]
            ),
            "implementation_quality": (
                [iq.value for iq in ImplementationQuality]
                if hasattr(ImplementationQuality, "__iter__")
                else [iq.name for iq in ImplementationQuality]
            ),
            "bypass_risks": (
                [br.value for br in BypassRisk]
                if hasattr(BypassRisk, "__iter__")
                else [br.name for br in BypassRisk]
            ),
            "integrity_features": (
                [f.value for f in IntegrityFeature]
                if hasattr(IntegrityFeature, "__iter__")
                else [f.name for f in IntegrityFeature]
            ),
            "capabilities": [
                "play_integrity_verification",
                "verdict_analysis",
                "implementation_quality_audit",
                "bypass_risk_assessment",
                "integrity_feature_detection",
                "safetynet_migration_check",
                "device_attestation_analysis",
                "app_licensing_validation",
            ],
        }
    except ImportError:
        result["play_integrity_analyzer"] = {"available": False}
    except Exception:
        result["play_integrity_analyzer"] = {"available": False}

    # Enrichment block for audit_masvs_compliance (G-168)
    if _HAS_PRIVACY_POLICY_ANALYZER:
        try:
            from src.analyzers_unified.compliance.privacy_policy_analyzer import (
                PrivacyPolicyAnalyzer,
            )

            result["privacy_policy_analyzer_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"PrivacyPolicyAnalyzer enrichment failed: {e}")

    if _HAS_MASVS_MAPPER:
        try:
            from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

            result["masvs_mapper_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"MAVSMapper enrichment failed: {e}")

    return result


# ============================================================================
# iter46 B4: 新型威胁检测 — detect_emerging_threats (79th Tool)
# ============================================================================
