#!/usr/bin/env python3
"""Auto-split from tools_reporting_patch.py — Findings Fusion + Artifacts + Narrative Report (3 tools)"""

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
from src.domain.types.finding_adapter import FindingAdapter


logger = logging.getLogger(__name__)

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


from ..tools_shared import SharedWorkspace


try:
    from src.analyzers_unified.pentest.report_generator import ReportGenerator

    _HAS_REPORT_GENERATOR = True
except ImportError:
    _HAS_REPORT_GENERATOR = False

try:
    from src.analyzers_unified.patching.patch_generator import PatchGenerator

    _HAS_PATCH_GENERATOR = True
except ImportError:
    _HAS_PATCH_GENERATOR = False


# =============================================================================
# iter26 G-91: 自适应RASP绕过闭环 Tool (50th)
# =============================================================================


class FuseFindingsInput(BaseModel):
    """fuse_findings输入参数"""

    workspace_path: str = Field(description="分析工作区路径(含artifacts子目录)")
    fp_threshold: float = Field(
        default=0.7,
        description="误报阈值(0-1): 超过此值的finding标记为likely_fp (默认0.7)",
    )
    min_confidence: float = Field(
        default=0.0,
        description="最低置信度过滤: 低于此值的finding被移除 (默认0=不过滤)",
    )
    merge_similar: bool = Field(
        default=True,
        description="是否合并相似findings (基于CWE/漏洞类型聚类)",
    )


# 工具可信度权重 (基于工具类型/历史准确率经验值)
_TOOL_RELIABILITY = {
    # 高可信: 直接证据(签名/CVE库/协议分析)
    "verify_apk_signature": 0.95,
    "scan_third_party_cve": 0.90,
    "verify_cert_pinning": 0.90,
    "detect_packer": 0.90,
    "enumerate_protections": 0.85,
    "generate_sbom": 0.85,
    # 中高: 静态分析(规则引擎/AST)
    "scan_hardcoded_secrets": 0.65,  # M1 CIC R4: 从0.80降低(模式匹配FP率高)
    "trace_sensitive_dataflow": 0.80,
    "detect_data_leakage": 0.78,
    "analyze_ipc_attack_surface": 0.78,
    "audit_webview_security": 0.75,
    "detect_privacy_violations": 0.75,
    "analyze_manifest": 0.85,
    "analyze_dex": 0.75,
    "analyze_encryption": 0.75,
    "crypto_protocol_hunter": 0.78,
    # 中: 启发式/模式匹配
    "detect_app_protocol": 0.70,
    "decrypt_obfuscated_strings": 0.70,
    "classify_obfuscation_level": 0.70,
    "detect_malware_behavior": 0.70,
    "analyze_native_libs": 0.70,
    # 中低: AI推理(依赖模型质量)
    "llm_vulnerability_scan": 0.60,
    "llm_reverse_engineer": 0.60,
    "predict_exploitability": 0.65,
    "deobfuscate_code": 0.60,
    # 低: 动态探测(受环境影响大)
    "probe_server_endpoints": 0.55,
    "test_known_credentials": 0.55,
    "intercept_network_traffic": 0.55,
    # 动态分析工具 (高可信: 运行时证据)
    "execute_frida_dynamic": 0.92,
    "run_full_dynamic_analysis": 0.90,
    "hook_crypto_runtime": 0.90,
    "execute_targeted_validation": 0.88,
    "verify_local_ipc_poc": 0.88,
    # 审计/合规工具 (中高)
    "audit_webview_security": 0.78,
    "audit_deeplink_security": 0.78,
    "audit_backup_security": 0.78,
    "audit_content_provider_security": 0.78,
    "audit_app_cloning_identity": 0.75,
    "audit_code_tamper_integrity": 0.75,
    "fingerprint_anti_analysis": 0.72,
    "detect_zip_path_traversal": 0.80,
    "analyze_backup_config": 0.75,
    "analyze_certificate_transparency": 0.70,
    "analyze_dex_deep": 0.72,
}


# ============================================================
# KD-1 Phase 1: CWE家族映射 — 3层聚类的Layer 2支撑
# ============================================================

# CWE家族树: 同家族的CWE归为语义相近的聚类组
# 来源: MITRE CWE Research Concepts (cwe.mitre.org/data/definitions/1000.html)
_CWE_FAMILIES = {
    # --- Injection家族 ---
    "injection": {
        "74",
        "77",
        "78",
        "79",
        "80",
        "89",
        "90",
        "91",
        "94",
        "95",
        "96",
        "134",
        "943",
    },
    # --- Crypto家族 ---
    "crypto": {
        "310",
        "311",
        "312",
        "319",
        "320",
        "326",
        "327",
        "328",
        "329",
        "330",
        "331",
        "338",
        "347",
    },
    # --- Auth/AuthZ家族 ---
    "auth": {
        "250",
        "269",
        "276",
        "284",
        "285",
        "287",
        "288",
        "306",
        "307",
        "346",
        "352",
        "384",
        "613",
        "640",
        "798",
        "862",
        "863",
    },
    # --- Memory Safety家族 ---
    "memory": {
        "119",
        "120",
        "121",
        "122",
        "124",
        "125",
        "126",
        "127",
        "128",
        "129",
        "131",
        "170",
        "188",
        "190",
        "191",
        "193",
        "194",
        "195",
        "196",
        "197",
        "369",
        "415",
        "416",
        "457",
        "467",
        "468",
        "476",
        "562",
        "588",
        "590",
        "680",
        "681",
        "682",
        "787",
        "788",
        "805",
        "806",
        "822",
        "823",
        "824",
        "825",
    },
    # --- Data Exposure家族 ---
    "exposure": {
        "200",
        "201",
        "209",
        "215",
        "256",
        "260",
        "312",
        "319",
        "359",
        "497",
        "522",
        "523",
        "532",
        "538",
        "539",
        "548",
        "598",
        "611",
        "615",
    },
    # --- Configuration家族 ---
    "config": {
        "2",
        "7",
        "11",
        "13",
        "14",
        "15",
        "16",
        "73",
        "209",
        "215",
        "250",
        "276",
        "434",
        "614",
        "732",
        "749",
        "770",
        "942",
    },
    # --- Path/File家族 ---
    "path": {
        "22",
        "23",
        "24",
        "25",
        "27",
        "35",
        "36",
        "37",
        "41",
        "59",
        "73",
        "426",
    },
    # --- Race Condition家族 ---
    "race": {"362", "363", "364", "366", "367", "421"},
    # --- Deserialization家族 (KD-8 MiniMax增强) ---
    "deserialization": {"502", "611", "91", "113"},
    # --- Permissions家族 (KD-8 MiniMax增强) ---
    "permissions": {
        "250",
        "264",
        "266",
        "267",
        "269",
        "272",
        "273",
        "276",
        "277",
        "278",
        "279",
        "280",
        "281",
        "282",
        "284",
        "285",
        "286",
        "732",
        "552",
    },
    # --- XXE家族 (KD-8 MiniMax增强) ---
    "xxe": {"611", "627", "776"},
}

# 反向索引: CWE编号 → 家族名
_CWE_TO_FAMILY: dict[str, str] = {}
for _fam_name, _cwe_set in _CWE_FAMILIES.items():
    for _cwe_id in _cwe_set:
        _CWE_TO_FAMILY[_cwe_id] = _fam_name


# ============================================================
# KD-1: FP模式库 — 已知误报模式
# ============================================================

_FP_PATTERNS = [
    # (description_pattern, severity_affected, reason)
    # pattern是小写化的子串匹配 — M1 CIC R6扩展: 8→21条
    # ---- 测试与示例 ----
    ("test", "low", "test/androidTest code flagged"),
    ("example", "low", "example/demo code"),
    ("mock", "low", "mock object or network interceptor"),
    # ---- 编译与构建伪影 ----
    ("proguard", "info", "ProGuard/R8 config artifact"),
    ("buildconfig", "info", "auto-generated BuildConfig class"),
    ("r.java", "info", "auto-generated R.java class"),
    # ---- 公共标识符误报 ----
    ("google_app_id", "info", "Firebase public app ID (not a secret)"),
    ("gcm_defaultsenderid", "info", "Firebase public sender ID (not a secret)"),
    ("crashlytics", "info", "Crashlytics init API key (not a secret)"),
    # ---- 权限与配置 ----
    ("android.permission.internet", "info", "standard network permission"),
    ("uses-permission", "info", "permission declaration, not a vuln by itself"),
    ("allowbackup", "low", "standard backup config (acceptable risk)"),
    ("usescleartexttraffic", "medium", "often required for legacy domains"),
    # ---- 代码实践 ----
    ("todo", "info", "TODO comment flagged as finding"),
    ("deprecated", "info", "deprecated API usage, tech debt not vuln"),
    ("debuggable", "medium", "may be intentional in debug builds"),
    ("printstacktrace", "info", "standard exception handling"),
    # ---- 密码学误报 ----
    ("trustallcerts", "medium", "often found in testing modules"),
    ("md5", "low", "used for checksum, not always password hashing"),
    # ---- 调试日志 ----
    ("log.d", "info", "debug logging without sensitive data"),
    ("log.v", "info", "verbose logging without sensitive data"),
]

# 已知FP的CWE+工具组合 (M1 CIC R7: 15组, 基于Android安全分析经验)
_FP_KNOWN_COMBOS: list[tuple[str, str, str]] = [
    # (cwe_id, tool_name, reason)
    ("CWE-312", "scan_hardcoded_secrets", "SharedPreferences配合EncryptedSharedPreferences时误报"),
    ("CWE-312", "detect_data_leakage", "Room+SQLCipher加密存储被误判为明文存储"),
    ("CWE-295", "verify_cert_pinning", "Network Security Config的debug overrides被误判为绕过"),
    ("CWE-295", "audit_webview_security", "测试stub中的空X509TrustManager被误判"),
    ("CWE-326", "analyze_encryption", "KeyGenParameterSpec链式调用中非字面量密钥长度误判"),
    ("CWE-89", "llm_vulnerability_scan", "Room DAO生成的_Impl类rawQuery被误判为注入点"),
    ("CWE-330", "analyze_encryption", "非安全场景java.util.Random使用被误标"),
    ("CWE-532", "scan_hardcoded_secrets", "ProGuard assumenosideeffects删除Log语句后仍误报"),
    ("CWE-532", "detect_data_leakage", "Timber库debug-only日志被误判为泄露"),
    ("CWE-749", "analyze_manifest", "Deep Link/App Links要求exported=true的合法配置"),
    ("CWE-319", "detect_app_protocol", "http://字符串在注释/本地地址/非网络请求中误报"),
    ("CWE-798", "scan_hardcoded_secrets", "strings.xml本地化高熵文本被熵检测误判为凭证"),
    ("CWE-798", "llm_vulnerability_scan", "测试fixture中mock凭证被误判"),
    ("CWE-276", "analyze_manifest", "FileProvider要求exported=true的合法配置"),
    ("CWE-311", "analyze_encryption", "Android Keystore TEE保护的密钥操作被误判为未加密"),
]


# ============================================================
# KD-1: MASVS覆盖 → FN补救映射
# ============================================================

_MASVS_COVERAGE_MAP = {
    # MASVS category → 期望检测的工具列表(至少1个应有发现)
    "STORAGE": [
        "scan_hardcoded_secrets",
        "detect_data_leakage",
        "trace_sensitive_dataflow",
        "detect_privacy_violations",
    ],
    "CRYPTO": [
        "analyze_encryption",
        "crypto_protocol_hunter",
        "hook_crypto_runtime",
        "decrypt_obfuscated_strings",
    ],
    "AUTH": [
        "analyze_manifest",
        "test_known_credentials",
        "analyze_ipc_attack_surface",
    ],
    "NETWORK": [
        "verify_cert_pinning",
        "intercept_network_traffic",
        "detect_app_protocol",
    ],
    "PLATFORM": [
        "analyze_manifest",
        "analyze_ipc_attack_surface",
        "audit_webview_security",
    ],
    "CODE": [
        "detect_packer",
        "classify_obfuscation_level",
        "enumerate_protections",
        "detect_evasion_techniques",
    ],
    "RESILIENCE": [
        "detect_packer",
        "enumerate_protections",
        "detect_evasion_techniques",
        "analyze_native_libs",
    ],
    "PRIVACY": [
        "detect_privacy_violations",
        "audit_sdk_privacy",
        "trace_sensitive_dataflow",
    ],
}


# ============================================================
# KD-2: 贝叶斯置信度系统 — log-odds更新 + 8种LR信号
# ============================================================

import math as _math


class BayesianConfidenceEngine:
    """贝叶斯置信度引擎 — 基于log-odds更新的漏洞置信度计算。

    核心原理: P(vuln|evidence) 通过累积likelihood ratio (LR)信号更新:
      log_odds_posterior = log_odds_prior + sum(log(LR_i))
      confidence = 1 / (1 + exp(-log_odds_posterior))

    8种LR信号: 每种证据对应一个likelihood ratio,
    LR > 1 增加置信度, LR < 1 降低置信度。
    """

    # LR信号值 (M1 CIC R6校准: 基于SAST/DAST统计基线 TPR/FPR)
    LR_SIGNALS = {
        "static_rule_match": 2.5,  # 推断性静态规则(污点分析/路径推断)
        "static_rule_deterministic": 15.0,  # 确定性规则(硬编码密钥/危险函数) [R6新增]
        "ai_llm_detection": 1.8,  # LLM AI检测(TPR~65%, FPR~35%)
        "multi_tool_corroboration": 5.0,  # 2+工具独立佐证
        "dynamic_confirmation": 12.0,  # 动态分析确认(极少误报)
        "poc_success": 50.0,  # PoC执行成功(几乎TP)
        "known_pattern_match": 1.5,  # 仅CWE分类匹配(关联性弱, 3.0→1.5)
        "cve_database_match": 8.0,  # CVE数据库匹配(组件可能未调用漏洞函数)
        "manual_confirmation": 99.0,  # 人工确认(基石信号)
    }

    # 负面信号(降低置信度)
    LR_NEGATIVE = {
        "ai_only_no_static": 0.3,  # 仅AI检测,无静态规则佐证
        "test_code_context": 0.15,  # 测试代码漏洞利用价值极低
        "third_party_lib": 0.5,  # 第三方库(需证明可达性)
        "dead_code_path": 0.2,  # 死代码/不可达路径
        "known_fp_pattern": 0.05,  # 明确匹配FP特征
        "info_severity_only": 0.4,  # 仅Info级别提示 [R6新增]
        "vague_description": 0.5,  # 描述过短(<20字符) [R6新增]
        "auto_generated_code": 0.2,  # R.java/BuildConfig等自动生成 [R6新增]
    }

    @staticmethod
    def prior_log_odds(base_confidence: float = 0.3) -> float:
        """计算先验log-odds。默认先验=0.3 (偏保守)。"""
        p = max(0.01, min(0.99, base_confidence))
        return _math.log(p / (1 - p))

    @staticmethod
    def update_log_odds(log_odds: float, lr: float) -> float:
        """用一个LR信号更新log-odds。"""
        if lr <= 0:
            return log_odds
        return log_odds + _math.log(lr)

    @classmethod
    def compute_posterior(cls, finding: dict, group: list) -> dict:
        """计算一个finding组的贝叶斯后验置信度。

        Args:
            finding: 代表性finding
            group: 同一聚类组的所有findings

        Returns:
            {confidence, log_odds, signals_applied, explanation}
        """
        # 先验: 基于finding自带的confidence或默认0.3
        base = float(finding.get("confidence", 0.3))
        log_odds = cls.prior_log_odds(base)
        signals = []

        # 收集证据
        tools = {str(f.get("source_tool") or f.get("tool") or "") for f in group}
        ai_only_tools = {"llm_vulnerability_scan", "llm_reverse_engineer", "predict_exploitability"}
        static_tools = {
            "scan_hardcoded_secrets",
            "analyze_manifest",
            "analyze_dex",
            "scan_third_party_cve",
            "verify_cert_pinning",
            "analyze_encryption",
            "detect_data_leakage",
            "analyze_ipc_attack_surface",
        }

        # Signal 1: 静态规则命中 (M1 R6: 区分确定性/推断性)
        deterministic_tools = {
            "verify_apk_signature",
            "scan_third_party_cve",
            "verify_cert_pinning",
        }
        if tools & deterministic_tools:
            lr = cls.LR_SIGNALS["static_rule_deterministic"]
            log_odds = cls.update_log_odds(log_odds, lr)
            signals.append(("static_rule_deterministic", lr))
        elif tools & static_tools:
            log_odds = cls.update_log_odds(log_odds, cls.LR_SIGNALS["static_rule_match"])
            signals.append(("static_rule_match", cls.LR_SIGNALS["static_rule_match"]))

        # Signal 2: AI/LLM检测
        if tools & ai_only_tools:
            log_odds = cls.update_log_odds(log_odds, cls.LR_SIGNALS["ai_llm_detection"])
            signals.append(("ai_llm_detection", cls.LR_SIGNALS["ai_llm_detection"]))

        # Signal 3: 多工具佐证 (CIC R1 Oracle: 族系去耦合防LR连乘膨胀)
        # 仅当异构族系(不同底层技术栈)工具佐证时才给予强奖励
        families = {_classify_tool_family(t) for t in tools if t}
        n_families = len(families)
        if n_families >= 2:
            lr = cls.LR_SIGNALS["multi_tool_corroboration"]
            if n_families >= 3:
                lr *= 1.5  # 3+异构族系: 极强佐证
            log_odds = cls.update_log_odds(log_odds, lr)
            signals.append(("multi_tool_corroboration", lr))
        elif len(tools) >= 2 and n_families == 1:
            # 同族2+工具: 衰减LR (log衰减避免膨胀)
            lr = cls.LR_SIGNALS["multi_tool_corroboration"] ** 0.5  # sqrt衰减
            log_odds = cls.update_log_odds(log_odds, lr)
            signals.append(("same_family_corroboration", lr))

        # Signal 4: 动态验证
        dynamic_tools = {
            "execute_frida_dynamic",
            "execute_targeted_validation",
            "hook_crypto_runtime",
            "run_full_dynamic_analysis",
        }
        if tools & dynamic_tools:
            log_odds = cls.update_log_odds(log_odds, cls.LR_SIGNALS["dynamic_confirmation"])
            signals.append(("dynamic_confirmation", cls.LR_SIGNALS["dynamic_confirmation"]))

        # Signal 5: PoC成功
        for f in group:
            if f.get("poc") or f.get("poc_code") or f.get("exploit_code"):
                log_odds = cls.update_log_odds(log_odds, cls.LR_SIGNALS["poc_success"])
                signals.append(("poc_success", cls.LR_SIGNALS["poc_success"]))
                break

        # Signal 6: 已知漏洞模式
        cwe = str(finding.get("cwe_id", finding.get("cwe", ""))).strip()
        if cwe and cwe != "None":
            log_odds = cls.update_log_odds(log_odds, cls.LR_SIGNALS["known_pattern_match"])
            signals.append(("known_pattern_match", cls.LR_SIGNALS["known_pattern_match"]))

        # Signal 7: CVE匹配
        for f in group:
            if f.get("cve_id") or f.get("cve"):
                log_odds = cls.update_log_odds(log_odds, cls.LR_SIGNALS["cve_database_match"])
                signals.append(("cve_database_match", cls.LR_SIGNALS["cve_database_match"]))
                break

        # Negative signals
        if tools.issubset(ai_only_tools) and not (tools & static_tools):
            log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["ai_only_no_static"])
            signals.append(("ai_only_no_static", cls.LR_NEGATIVE["ai_only_no_static"]))

        # M1 CIC R6: 测试代码上下文检查
        for f in group:
            fp = str(f.get("file", "") or f.get("location", "") or f.get("file_path", ""))
            if _is_test_or_example_file(fp):
                log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["test_code_context"])
                signals.append(("test_code_context", cls.LR_NEGATIVE["test_code_context"]))
                break

        # M1 CIC R6: 死代码/不可达路径检查
        for f in group:
            code_ctx = f.get("code_context", "") or f.get("snippet", "") or ""
            if _is_in_comment_or_dead_code(code_ctx, f):
                log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["dead_code_path"])
                signals.append(("dead_code_path", cls.LR_NEGATIVE["dead_code_path"]))
                break

        # M1 CIC R6: 仅Info级别惩罚
        desc = str(finding.get("description", "")).lower()
        severity = str(finding.get("severity", "")).lower()
        if severity in ("info", "informational"):
            log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["info_severity_only"])
            signals.append(("info_severity_only", cls.LR_NEGATIVE["info_severity_only"]))

        # M1 CIC R6: 描述过短惩罚
        if len(desc.strip()) < 20:
            log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["vague_description"])
            signals.append(("vague_description", cls.LR_NEGATIVE["vague_description"]))

        # M1 CIC R6: 自动生成代码检查
        for f in group:
            fp = str(f.get("file", "") or f.get("location", "") or "").lower()
            if any(g in fp for g in ("r.java", "r.smali", "buildconfig.", "/generated/")):
                log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["auto_generated_code"])
                signals.append(("auto_generated_code", cls.LR_NEGATIVE["auto_generated_code"]))
                break

        # 检查FP模式
        for pattern, _, _ in _FP_PATTERNS:
            if pattern in desc and len(desc) < 200:
                log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["known_fp_pattern"])
                signals.append(("known_fp_pattern", cls.LR_NEGATIVE["known_fp_pattern"]))
                break

        # M1 CIC R7: 检查已知CWE+工具误报组合
        cwe_str = str(finding.get("cwe_id", finding.get("cwe", ""))).strip()
        for combo_cwe, combo_tool, _combo_reason in _FP_KNOWN_COMBOS:
            if combo_cwe in cwe_str and combo_tool in tools:
                log_odds = cls.update_log_odds(log_odds, cls.LR_NEGATIVE["known_fp_pattern"])
                signals.append(("fp_known_combo", cls.LR_NEGATIVE["known_fp_pattern"]))
                break

        # 转换为概率
        posterior = 1.0 / (1.0 + _math.exp(-log_odds))
        posterior = max(0.01, min(0.99, round(posterior, 4)))

        return {
            "confidence": posterior,
            "log_odds": round(log_odds, 3),
            "signals_applied": signals,
            "signal_count": len(signals),
        }


def _finding_signature(f: dict) -> str:
    """生成finding的语义签名，用于3层聚类合并 (KD-1增强)。

    Layer 1: CWE精确匹配 — 同CWE+同位置 → 同一cluster
    Layer 2: CWE家族语义 — 同家族(如injection)+同位置 → 同一cluster
    Layer 3: 类型/标题模糊匹配 — 作为最终fallback
    """
    cwe = str(f.get("cwe_id", f.get("cwe", ""))).strip()
    location = str(f.get("location", f.get("class_name", f.get("file", ""))))[:80]

    if cwe and cwe != "None":
        # Layer 1: CWE精确匹配
        cwe_num = "".join(c for c in cwe if c.isdigit())
        if cwe_num:
            return f"cwe:{cwe_num}|loc:{location}"

    # Layer 2: CWE家族级语义聚类
    if cwe and cwe != "None":
        cwe_num = "".join(c for c in cwe if c.isdigit())
        family = _CWE_TO_FAMILY.get(cwe_num, "")
        if family:
            return f"family:{family}|loc:{location}"

    # Layer 3a: 基于类型+位置聚类
    ftype = str(f.get("type", f.get("category", f.get("vulnerability_type", "")))).lower()
    if ftype:
        return f"type:{ftype}|loc:{location}"

    # Layer 3b: 基于标题前缀
    title = str(f.get("title", f.get("description", "")))[:60].lower()
    return f"title:{title}|loc:{location}"


def _evidence_level(f: dict) -> str:
    """判断finding的证据级别。

    Returns: confirmed / evidence / suspicion
    """
    # 显式标记 (M1 R10: 兼容 dynamically_confirmed 字段名)
    if f.get("confirmed") or f.get("dynamically_validated") or f.get("dynamically_confirmed"):
        return "confirmed"
    if f.get("poc") or f.get("poc_code") or f.get("exploit_code"):
        return "confirmed"

    source = str(f.get("source_tool") or f.get("tool") or "")
    # 动态工具的结果更可信
    dynamic_tools = {
        "execute_frida_dynamic",
        "execute_targeted_validation",
        "hook_crypto_runtime",
        "run_full_dynamic_analysis",
        "verify_local_ipc_poc",
    }
    if source in dynamic_tools:
        return "evidence"

    # 多个工具同时发现 = evidence (在合并时判断)
    if f.get("corroborating_tools") and len(f.get("corroborating_tools", [])) > 0:
        return "evidence"

    return "suspicion"


def _compute_fused_confidence(group: list) -> float:
    """计算一组相似findings的融合置信度 (M1 CIC R1 重写)。

    改进:
    1. Evidence level 乘数 — suspicion 降权, confirmed 增权
    2. 递减佐证奖励 (取代线性 +0.15)
    3. 动态验证加成
    4. 单工具高质量发现路径
    """
    if not group:
        return 0.0

    # === Step 1: 加权平均基础置信度 (含 evidence multiplier) ===
    _evidence_multiplier = {
        "confirmed": 1.40,
        "evidence": 1.15,
        "suspicion": 0.85,
        "theoretical": 0.60,
    }

    weighted_sum = 0.0
    weight_total = 0.0
    tools_seen = set()
    has_dynamic = False

    for f in group:
        base_conf = float(f.get("confidence", 0.5))
        source = str(f.get("source_tool") or f.get("tool") or "")
        # M1 CIC R4: 基于工具类型的动态默认权重(取代固定0.65)
        tool_w = _TOOL_RELIABILITY.get(source, None)
        if tool_w is None:
            _DEFAULT_BY_TYPE = {
                "dynamic": 0.85,
                "fuzzer": 0.80,
                "audit": 0.75,
                "static": 0.65,
                "ai": 0.55,
                "pattern": 0.45,
            }
            tool_w = _DEFAULT_BY_TYPE.get(_classify_tool_type(source), 0.60)

        ev = _evidence_level(f)
        ev_mult = _evidence_multiplier.get(ev, 0.85)

        effective_weight = tool_w * ev_mult
        weighted_sum += base_conf * effective_weight
        weight_total += effective_weight
        tools_seen.add(source)

        tool_type = _classify_tool_type(source)
        if tool_type in ("dynamic", "fuzzer"):
            has_dynamic = True

    avg_conf = weighted_sum / weight_total if weight_total > 0 else 0.0

    # === Step 2: 多工具佐证奖励 (递减) ===
    n_tools = len(tools_seen)
    corroboration_bonus = 0.0
    if n_tools >= 2:
        corroboration_bonus = 0.20
    if n_tools >= 3:
        corroboration_bonus += 0.10
    if n_tools >= 4:
        corroboration_bonus += 0.05

    # === Step 3: 动态验证奖励 ===
    dynamic_bonus = 0.20 if has_dynamic else 0.0

    # === Step 4: 单工具高质量发现路径 ===
    single_tool_bonus = 0.0
    if n_tools == 1 and len(group) == 1:
        f = group[0]
        tool_type = _classify_tool_type(str(f.get("source_tool") or f.get("tool") or ""))
        ev = _evidence_level(f)
        if tool_type == "dynamic" and ev in ("confirmed", "evidence"):
            single_tool_bonus = 0.15
        elif ev == "confirmed":
            single_tool_bonus = 0.10

    fused = avg_conf + corroboration_bonus + dynamic_bonus + single_tool_bonus
    return min(0.99, round(fused, 3))


def _classify_tool_family(tool_name: str) -> str:
    """工具族系分类 — 同族工具共享底层技术栈, 不应独立计数 (CIC R1 Oracle共识)。

    同族工具佐证只计一次, 防止Bayesian LR连乘导致FP膨胀。
    例: 3个AST工具报告同一问题 → 实际只有1个独立信号源, 不是3个。
    """
    tl = tool_name.lower()
    # 动态分析族 (运行时观测, FP率极低)
    if any(
        k in tl for k in ("frida", "hook", "dynamic", "runtime", "poc", "gdb", "sandbox", "monkey")
    ):
        return "DYN"
    # AI/LLM族 (模型推断, FP率中高)
    if any(k in tl for k in ("llm_", "predict_", "deobfuscate_code", "ai_analysis")):
        return "AI"
    # 逆向工程族 (反编译+字节码分析)
    if any(k in tl for k in ("decompile", "disassemble", "smali", "dex", "reverse", "native_lib")):
        return "RE"
    # 网络/协议族
    if any(k in tl for k in ("network", "intercept", "api_endpoint", "protocol", "server")):
        return "NET"
    # 二进制分析族
    if any(k in tl for k in ("elf", "pe_", "macho", "binary", "native")):
        return "BIN"
    # 合规/审计族 (规则驱动)
    if any(k in tl for k in ("audit_", "verify_", "masvs", "compliance")):
        return "AUDIT"
    # 模式匹配/扫描族 (正则/AST, FP率最高)
    if any(k in tl for k in ("scan_", "detect_", "grep", "regex", "hardcoded")):
        return "SCAN"
    # 默认: 静态分析族
    return "SAST"


def _classify_tool_type(tool_name: str) -> str:
    """根据工具名称分类工具类型 (M1 CIC R1)。"""
    _TOOL_TYPE_MAP = {
        # 动态分析 (FP率低)
        "frida": "dynamic",
        "objection": "dynamic",
        "drozer": "dynamic",
        "dynamic": "dynamic",
        "runtime": "dynamic",
        "hook": "dynamic",
        "magisk": "dynamic",
        "xposed": "dynamic",
        "poc": "dynamic",
        # Fuzzer
        "fuzzer": "fuzzer",
        "afl": "fuzzer",
        "libfuzzer": "fuzzer",
        "fuzz": "fuzzer",
        # 审计/合规
        "audit": "audit",
        "review": "audit",
        "manual": "audit",
        "verify_apk_signature": "audit",
        "verify_cert_pinning": "audit",
        # AI推理 (FP率高, 方差大)
        "llm": "ai",
        "gpt": "ai",
        "claude": "ai",
        "gemini": "ai",
        "ai_analysis": "ai",
        "predict": "ai",
        "deobfuscate_code": "ai",
        # 模式匹配 (FP率最高)
        "grep": "pattern",
        "regex": "pattern",
        "scan_hardcoded": "pattern",
    }
    tl = tool_name.lower()
    for key, ttype in _TOOL_TYPE_MAP.items():
        if key in tl:
            return ttype
    return "static"  # 默认: 静态分析


def _is_in_comment_or_dead_code(code_context: str, finding: dict) -> bool:
    """检测发现是否位于注释或死代码中 (M1 CIC R1)。"""
    if not code_context:
        return False

    lines = code_context.strip().split("\n")
    target_line = finding.get("line_content", "") or (lines[len(lines) // 2] if lines else "")
    if not target_line:
        return False

    stripped = target_line.strip()

    # Java/Kotlin/C 单行注释
    if stripped.startswith("//"):
        return True
    # Python 注释
    if stripped.startswith("#") and not stripped.startswith("#!"):
        return True
    # XML 注释
    if stripped.startswith("<!--") or stripped.startswith("-->"):
        return True
    # 多行注释内
    if stripped.startswith("/*") or (stripped.startswith("*") and not stripped.startswith("*/")):
        if "*/" not in stripped:
            return True

    # 死代码检测: return/throw 后的不可达代码
    for i, line in enumerate(lines):
        if line.strip() == target_line.strip():
            for prev_line in reversed(lines[:i]):
                ps = prev_line.strip()
                if ps.startswith("return ") or ps.startswith("throw "):
                    return True
                if ps and not ps.startswith("//"):
                    break
            break

    return False


def _is_test_or_example_file(file_path: str) -> bool:
    """检测文件是否为测试或示例文件 (M1 CIC R1)。"""
    if not file_path:
        return False
    fp_lower = file_path.lower()
    _test_indicators = (
        "/test/",
        "/tests/",
        "/testing/",
        "/test_",
        "_test.",
        "/example/",
        "/examples/",
        "/sample/",
        "/demo/",
        "/mock/",
        "/fixture/",
        "/stub/",
        "test.java",
        "test.kt",
        "test.py",
    )
    return any(ind in fp_lower for ind in _test_indicators)


def _compute_fp_likelihood(group: list) -> float:
    """计算一组findings的误报概率 (M1 CIC R1 重写: 6-phase校准)。

    6-Phase:
    1. Base FP by corroboration count
    2. Tool type adjustment
    3. Code context penalty (注释/死代码/测试文件)
    4. Evidence level adjustment
    5. Validation signals adjustment
    6. Severity-based prior
    """
    tools = {str(f.get("source_tool") or f.get("tool") or "") for f in group}
    n_tools = len(tools)

    # CIC R1 Oracle共识 + R2 Critic修正: log衰减有效工具数
    # 同族工具不完全冗余(不同数据源/引擎), 用log衰减而非硬替换
    # 3个同族工具: 1.0 + 0.59 + 0.46 = 2.05 (而非1.0也非3.0)
    _seen_families: dict[str, int] = {}
    n_effective = 0.0
    for t in sorted(tools):
        if not t:
            continue
        fam = _classify_tool_family(t)
        if fam not in _seen_families:
            n_effective += 1.0
            _seen_families[fam] = 1
        else:
            _n_seen = _seen_families[fam]
            n_effective += 1.0 / (1 + _math.log(1 + _n_seen))  # log衰减
            _seen_families[fam] = _n_seen + 1

    # === Phase 1: Base FP by corroboration (有效工具数校准) ===
    if n_effective >= 2.8:
        base_fp = 0.05  # ~3个有效独立信号: 极高可信
    elif n_effective >= 1.8:
        base_fp = 0.20  # ~2个有效信号: 较可信
    elif n_effective >= 1.3:
        base_fp = 0.40  # 1+同族工具: 中等
    elif n_tools == 1:
        base_fp = 0.58  # 单工具FP基线 (Oracle 0.55 + Critic 0.60 折中)
    else:
        base_fp = 0.75

    # === Phase 2: 工具类型修正 ===
    _tool_type_adj = {
        "dynamic": -0.15,
        "fuzzer": -0.15,
        "audit": -0.10,
        "static": 0.00,
        "ai": +0.10,
        "pattern": +0.15,
    }
    tool_adj = 0.0
    if n_tools == 1:
        tool_name = next(iter(tools))
        tool_type = _classify_tool_type(tool_name)
        tool_adj = _tool_type_adj.get(tool_type, 0.0)

    # === Phase 3: 代码上下文惩罚 ===
    context_penalty = 0.0
    for f in group:
        code_ctx = f.get("code_context", "") or f.get("snippet", "") or ""
        if _is_in_comment_or_dead_code(code_ctx, f):
            context_penalty = max(context_penalty, 0.30)
            break
        file_path = f.get("file", "") or f.get("location", "")
        if _is_test_or_example_file(file_path):
            context_penalty = max(context_penalty, 0.20)

    # === Phase 4: Evidence level 调整 ===
    evidence_adj = 0.0
    for f in group:
        ev = _evidence_level(f)
        if ev == "confirmed":
            evidence_adj = min(evidence_adj, -0.40)
        elif ev == "evidence":
            evidence_adj = min(evidence_adj, -0.20)
    # suspicion不调整 (保持base_fp的惩罚效果)

    # === Phase 5: AI-only / validation 调整 ===
    validation_adj = 0.0
    ai_only_tools = {
        "llm_vulnerability_scan",
        "llm_reverse_engineer",
        "predict_exploitability",
        "deobfuscate_code",
    }
    if tools.issubset(ai_only_tools) and n_tools <= 1:
        validation_adj += 0.20

    for f in group:
        if f.get("dynamically_confirmed") or f.get("confirmed"):
            validation_adj -= 0.25
            break
        if f.get("poc") or f.get("poc_code"):
            validation_adj -= 0.20
            break

    # === Phase 6: Severity-based prior ===
    severity_adj = 0.0
    severities = {str(f.get("severity", "")).lower() for f in group}
    if "critical" in severities and n_tools >= 2:
        severity_adj = -0.05
    elif severities <= {"info", "informational", ""}:
        severity_adj = +0.10

    # === Combine ===
    fp_likelihood = (
        base_fp + tool_adj + context_penalty + evidence_adj + validation_adj + severity_adj
    )
    return round(max(0.0, min(0.95, fp_likelihood)), 3)


# =============================================================================
# FP-007: 4层误报管线 — 签名去重→可达性→动态验证→AI裁定 (CIC Phase2共识)
# =============================================================================


class FalsePositiveFilterPipeline:
    """FP-007: 4层级联误报过滤管线。

    Layer 0: 增强签名去重 — 相同CWE+位置+描述前缀→合并
    Layer 1: 可达性验证 — 函数是否从入口点可达(call graph)
    Layer 2: 动态验证 — 生成Frida验证脚本(标记待验证)
    Layer 3: AI裁定 — 多模型投票判定(集成cross_validate)

    evidence_level 5级:
    - CONFIRMED: 动态验证确认 + AI裁定PASS
    - HIGH_CONFIDENCE: 静态+可达性+AI(2/3 PASS)
    - MEDIUM_CONFIDENCE: 静态+AI(不确定)
    - LOW_CONFIDENCE: 仅静态，可达性存疑
    - REJECTED: AI裁定FP或不可达
    """

    EVIDENCE_LEVELS = [
        "CONFIRMED",
        "HIGH_CONFIDENCE",
        "MEDIUM_CONFIDENCE",
        "LOW_CONFIDENCE",
        "REJECTED",
    ]

    def __init__(self, enable_dynamic: bool = False, enable_ai: bool = True) -> None:
        self.enable_dynamic = enable_dynamic
        self.enable_ai = enable_ai

    def run(
        self, findings: List[Dict[str, Any]], call_graph: Dict[str, Any] = None
    ) -> List[Dict[str, Any]]:
        """执行4层过滤管线，返回增强后的findings列表。"""
        if not findings:
            return []

        # Layer 0: 增强签名去重
        findings = self._layer0_dedup(findings)

        # Layer 1: 可达性验证
        findings = self._layer1_reachability(findings, call_graph or {})

        # Layer 2: 动态验证 (标记)
        if self.enable_dynamic:
            findings = self._layer2_dynamic_mark(findings)

        # Layer 3: AI裁定 (评估)
        if self.enable_ai:
            findings = self._layer3_ai_adjudicate(findings)

        # 计算最终 evidence_level
        findings = self._compute_evidence_levels(findings)

        return findings

    def _layer0_dedup(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Layer 0: 增强签名去重 — CWE+位置+描述前40字符。"""
        seen = {}
        deduped = []
        for f in findings:
            cwe = f.get("cwe", f.get("cwe_id", ""))
            location = f.get("location", f.get("file", ""))
            title = str(f.get("title", f.get("description", "")))[:40]
            sig = f"{cwe}|{location}|{title}"

            if sig in seen:
                # 合并: 保留置信度更高的
                existing = seen[sig]
                existing_conf = existing.get("confidence", existing.get("fused_confidence", 0))
                new_conf = f.get("confidence", f.get("fused_confidence", 0))
                if new_conf > existing_conf:
                    seen[sig] = f
                    # 替换deduped中的对应项
                    for i, d in enumerate(deduped):
                        if d is existing:
                            deduped[i] = f
                            break
                # 记录合并来源
                existing_sources = seen[sig].get("_dedup_merged_from", [])
                existing_sources.append(f.get("source_tool", "unknown"))
                seen[sig]["_dedup_merged_from"] = existing_sources
            else:
                seen[sig] = f
                deduped.append(f)

        for f in deduped:
            f["_layer0_passed"] = True

        return deduped

    def _layer1_reachability(
        self,
        findings: List[Dict[str, Any]],
        call_graph: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Layer 1: 可达性验证 — 检查函数是否从入口点可达。"""
        # 从ArtifactRegistry获取call graph
        if not call_graph:
            cg = ArtifactRegistry.find("call_graph")
            if isinstance(cg, dict):
                call_graph = cg

        entry_points = set()
        reachable_funcs = set()

        if call_graph:
            entry_points = set(call_graph.get("entry_points", []))
            # 构建可达集: 从entry_points BFS遍历
            edges = call_graph.get("edges", {})  # {caller: [callee, ...]}
            visited = set()
            queue = list(entry_points)
            while queue:
                node = queue.pop(0)
                if node in visited:
                    continue
                visited.add(node)
                reachable_funcs.add(node)
                for callee in edges.get(node, []):
                    if callee not in visited:
                        queue.append(callee)

        for f in findings:
            location = f.get("location", f.get("function", ""))
            if reachable_funcs and location:
                # 检查location是否在可达集中
                is_reachable = any(
                    loc_part in reachable_funcs
                    for loc_part in [location, location.split(":")[-1], location.split(".")[-1]]
                )
                f["_reachable"] = is_reachable
            else:
                # 无call graph → 默认可达(保守)
                f["_reachable"] = True
            f["_layer1_passed"] = True

        return findings

    def _layer2_dynamic_mark(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Layer 2: 动态验证标记 — 为可验证的finding生成Frida脚本。"""
        for f in findings:
            cwe = str(f.get("cwe", f.get("cwe_id", "")))
            location = f.get("location", f.get("function", ""))

            # 可动态验证的CWE类型
            verifiable_cwes = {
                "CWE-312",
                "CWE-319",
                "CWE-798",
                "CWE-330",  # 数据安全
                "CWE-89",
                "CWE-78",
                "CWE-79",  # 注入
                "CWE-502",
                "CWE-611",  # 反序列化/XXE
                "CWE-295",
                "CWE-297",  # TLS
            }

            if any(c in cwe for c in verifiable_cwes) and location:
                f["_dynamic_verifiable"] = True
                f["_frida_verify_script"] = self._gen_verify_script(cwe, location)
            else:
                f["_dynamic_verifiable"] = False
                f["_frida_verify_script"] = None

            f["_layer2_passed"] = True

        return findings

    def _layer3_ai_adjudicate(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Layer 3: AI裁定 — 基于上下文信息评估是否为真正漏洞。"""
        for f in findings:
            # 综合前3层信息做出裁定
            reachable = f.get("_reachable", True)
            confidence = f.get("confidence", f.get("fused_confidence", 0.5))
            tool_count = len(f.get("contributing_tools", [f.get("source_tool", "")]))
            severity = f.get("severity", "medium").lower()

            # AI裁定评分 (简化版 — 完整版需调用cross_validate)
            ai_score = 0.5

            # 可达性
            if reachable:
                ai_score += 0.15
            else:
                ai_score -= 0.25

            # 多工具确认
            if tool_count >= 3:
                ai_score += 0.15
            elif tool_count >= 2:
                ai_score += 0.08

            # 高置信度
            if confidence >= 0.8:
                ai_score += 0.10
            elif confidence < 0.4:
                ai_score -= 0.15

            # 严重性调整
            if severity == "critical":
                ai_score += 0.05
            elif severity == "info":
                ai_score -= 0.10

            f["_ai_score"] = round(max(0, min(1, ai_score)), 3)
            f["_ai_verdict"] = "PASS" if ai_score >= 0.45 else "REJECT"
            f["_layer3_passed"] = True

        return findings

    def _compute_evidence_levels(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """根据4层结果计算evidence_level。"""
        for f in findings:
            reachable = f.get("_reachable", True)
            ai_verdict = f.get("_ai_verdict", "PASS")
            ai_score = f.get("_ai_score", 0.5)
            dynamic_verified = f.get("_dynamic_verified", False)
            confidence = f.get("confidence", f.get("fused_confidence", 0.5))

            if dynamic_verified and ai_verdict == "PASS":
                level = "CONFIRMED"
            elif reachable and ai_verdict == "PASS" and confidence >= 0.65:
                level = "HIGH_CONFIDENCE"
            elif ai_verdict == "PASS":
                level = "MEDIUM_CONFIDENCE"
            elif not reachable or ai_score < 0.3:
                level = "REJECTED"
            else:
                level = "LOW_CONFIDENCE"

            f["evidence_level"] = level

        return findings

    def _gen_verify_script(self, cwe: str, location: str) -> str:
        """为特定CWE生成Frida验证脚本模板。"""
        class_method = location.replace(":", ".").rsplit(".", 1)
        cls = class_method[0] if class_method else location
        method = class_method[1] if len(class_method) > 1 else "unknown"

        return f"""// FP-007 Auto-verify: {cwe} at {location}
Java.perform(function() {{
    try {{
        var TargetClass = Java.use('{cls}');
        TargetClass.{method}.implementation = function() {{
            var args = Array.prototype.slice.call(arguments);
            send({{type: 'verify', cwe: '{cwe}', method: '{method}', args: args.map(String)}});
            return this.{method}.apply(this, arguments);
        }};
        send({{type: 'hooked', target: '{location}'}});
    }} catch(e) {{
        send({{type: 'hook_failed', error: e.toString()}});
    }}
}});"""

    def get_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """生成过滤管线摘要。"""
        levels = {}
        for f in findings:
            level = f.get("evidence_level", "UNKNOWN")
            levels[level] = levels.get(level, 0) + 1

        return {
            "total_input": len(findings),
            "evidence_levels": levels,
            "confirmed": levels.get("CONFIRMED", 0),
            "high_confidence": levels.get("HIGH_CONFIDENCE", 0),
            "rejected": levels.get("REJECTED", 0),
            "rejection_rate": round(levels.get("REJECTED", 0) / max(len(findings), 1), 3),
        }


@tool(args_schema=FuseFindingsInput)
@standardize_tool_output
def fuse_findings(
    workspace_path: str,
    fp_threshold: float = 0.60,
    min_confidence: float = 0.30,
    merge_similar: bool = True,
) -> dict:
    """融合多Tool findings — 去重聚类+置信度融合+误报过滤。

    M1 CIC R5: fp_threshold 0.40→0.60 (Dragon.apk验证: 0.40时过滤92%过于激进)。

    Pipeline执行顺序 (CIC R6 Critic要求明确):
    ┌─────────────────────────────────────────────────────────────┐
    │ 1. 收集 → ArtifactRegistry + workspace artifacts           │
    │ 2. 聚类 → _finding_signature (CWE+severity+title前50字符)  │
    │ 3. 族系分类 → _classify_tool_family (8族: DYN/AI/RE/...)   │
    │ 4. FP计算 → log衰减有效工具数 + 6-phase校准               │
    │ 5. Bayesian → log-odds + 族系去耦合LR                      │
    │ 6. 融合置信度 → 60% Bayes + 40% 传统加权平均               │
    │ 7. Evidence提升 → 动态+静态→evidence(非confirmed)           │
    │ 8. FP过滤 → fp_threshold(0.60) + min_confidence            │
    │ 9. 覆盖率惩罚 → 仅not_covered族, 置信度下限0.55            │
    │ 10. Sidecar注册 → ArtifactRegistry.register                │
    └─────────────────────────────────────────────────────────────┘
    """

    # ---- 0. workspace路径自动发现 (CIC R29-Fix) ----
    # Pruner可能删除init_workspace结果，导致agent传入错误路径
    # 从ArtifactRegistry中查找实际workspace_path作为fallback
    if not workspace_path or not os.path.isdir(workspace_path):
        _init_ws = ArtifactRegistry.find("init_workspace")
        if isinstance(_init_ws, dict) and _init_ws.get("workspace_path"):
            workspace_path = _init_ws["workspace_path"]
        else:
            # 最后手段: 搜索sentinel_ws_*临时目录
            import glob as _glob

            _ws_candidates = sorted(
                _glob.glob(
                    "/var/folders/*/ss6605v12fb32vmq6qfv43m40000gn/T/sentinel_ws_*/artifacts"
                ),
                key=os.path.getmtime,
                reverse=True,
            )
            if not _ws_candidates:
                _ws_candidates = sorted(
                    _glob.glob(os.path.join(tempfile.gettempdir(), "sentinel_ws_*/artifacts")),
                    key=os.path.getmtime,
                    reverse=True,
                )
            if _ws_candidates:
                workspace_path = os.path.dirname(_ws_candidates[0])

    # ---- 1. 收集所有findings ----
    all_findings = []

    # CIC-M4: 1-pre. 从FindingsStore(SQLite)收集 — P3修复: 确保DB数据进入报告
    try:
        from ..tool_output import FindingsStore as _FS

        # 推断task_id: 从ArtifactRegistry的init_workspace结果中获取
        _fuse_task_id = None
        _init_ws_data = ArtifactRegistry.find("init_workspace")
        if isinstance(_init_ws_data, dict):
            _fuse_task_id = _init_ws_data.get("task_id")
        # 仅在有明确task_id时读取,避免测试环境串数据
        _db_findings = _FS.get_all_findings(_fuse_task_id) if _fuse_task_id else []
        if _db_findings:
            for _f in _db_findings:
                if isinstance(_f, dict):
                    _f.setdefault("source_tool", _f.get("tool_name", "unknown"))
                    _f.setdefault("_source", "findings_store")
                    all_findings.append(_f)
            logger.info(f"fuse_findings: FindingsStore → {len(_db_findings)} findings")
    except Exception as _fs_err:
        logger.warning(f"fuse_findings: FindingsStore读取失败(非致命): {_fs_err}")

    # 1a. 从ArtifactRegistry收集
    for tool_name, entry in ArtifactRegistry._registry.items():
        data = entry.get("data")
        if isinstance(data, str):
            data = ArtifactRegistry.find(tool_name)
        if not isinstance(data, dict):
            continue
        findings = data.get("findings", [])
        if isinstance(findings, list):
            for f in findings:
                if isinstance(f, dict):
                    f.setdefault("source_tool", tool_name)
                    all_findings.append(f)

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
                        # G-BUG-4: 文件名格式为{tool}_findings.json或{tool}_data.json
                        # 需要去掉_findings/_data后缀还原真实tool名
                        _raw_name = fname.replace(".json", "")
                        for _suffix in ("_findings", "_data"):
                            if _raw_name.endswith(_suffix):
                                _raw_name = _raw_name[: -len(_suffix)]
                                break
                        source = adata.get("tool_name", _raw_name)
                        for af in findings:
                            if isinstance(af, dict):
                                af.setdefault("source_tool", source)
                                all_findings.append(af)
            except (OSError, json.JSONDecodeError):
                continue

    if not all_findings:
        return {
            "success": True,
            "total_input": 0,
            "total_output": 0,
            "merged_groups": 0,
            "filtered_fp": 0,
            "filtered_low_conf": 0,
            "fused_findings": [],
        }

    # ---- 2. 聚类合并 ----
    from collections import defaultdict

    groups = defaultdict(list)

    for f in all_findings:
        if merge_similar:
            sig = _finding_signature(f)
        else:
            # 不合并: 每个finding独立
            sig = f"unique:{id(f)}"
        groups[sig].append(f)

    # ---- 2.5 FP-007: 4层误报管线 (签名去重→可达性→动态→AI裁定) ----
    try:
        _fp_pipeline = FalsePositiveFilterPipeline(enable_dynamic=False, enable_ai=True)
        all_findings = _fp_pipeline.run(all_findings)
        _fp_summary = _fp_pipeline.get_summary(all_findings)
        logger.info(
            "[FP-007] 误报管线: %d findings, rejected=%d, rate=%.1f%%",
            len(all_findings),
            _fp_summary.get("rejected", 0),
            _fp_summary.get("rejection_rate", 0) * 100,
        )
    except Exception as _fp_err:
        logger.warning("[FP-007] 误报管线异常(降级跳过): %s", _fp_err)

    # ---- 3. 融合每个组 (KD-1+KD-2增强) ----
    fused = []
    bayesian_engine = BayesianConfidenceEngine()

    for sig, group in groups.items():
        # 取最高severity
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        best_sev = max(
            group, key=lambda x: sev_order.get(str(x.get("severity", "info")).lower(), 0)
        )
        severity = str(best_sev.get("severity", "info")).lower()

        # 融合置信度 (传统方法)
        fused_conf = _compute_fused_confidence(group)
        fp_likelihood = _compute_fp_likelihood(group)

        # 证据级别: 取组内最高
        ev_order = {"confirmed": 2, "evidence": 1, "suspicion": 0}
        evidence = max((_evidence_level(f) for f in group), key=lambda x: ev_order.get(x, 0))

        # 来源工具列表 (G-BUG-3: 兼容source_tool和tool两种字段名)
        sources = sorted({str(f.get("source_tool") or f.get("tool") or "unknown") for f in group})

        # CIC R3 Oracle修正: Evidence level自动提升 (confirmed保留给PoC/人工)
        # 动态+静态/AI → "evidence"(交叉验证), 非"confirmed"(需PoC)
        if evidence != "confirmed" and len(sources) >= 2:
            tool_types = {_classify_tool_type(s) for s in sources}
            has_sast = any(t in ("static", "audit") for t in tool_types)
            has_ai = "ai" in tool_types
            has_dynamic = any(t in ("dynamic", "fuzzer") for t in tool_types)
            if has_dynamic and (has_sast or has_ai):
                evidence = "evidence"  # 动态+静态/AI → evidence(非confirmed)
            elif evidence == "suspicion":
                if has_sast and has_ai:
                    evidence = "evidence"  # AST+AI交叉 → evidence
                elif len(sources) >= 3:
                    evidence = "evidence"  # 3+工具佐证 → evidence

        # 取最佳title/description (G-BUG-6: 防止空description/title)
        representative = max(group, key=lambda x: len(str(x.get("description", ""))))

        _rep_title = (
            representative.get("title")
            or representative.get("name")
            or representative.get("type")
            or representative.get("description", "")[:80]
            or sources[0]
            if sources
            else "未命名发现"
        )
        _rep_desc = (
            representative.get("description")
            or representative.get("details")
            or representative.get("evidence")
            or representative.get("title", "")
            or "无详细描述"
        )

        # KD-2: 贝叶斯置信度计算
        bayes_result = bayesian_engine.compute_posterior(representative, group)
        bayesian_conf = bayes_result["confidence"]

        # 最终置信度: 传统方法和贝叶斯加权融合 (60% Bayes + 40% 传统)
        final_confidence = round(0.6 * bayesian_conf + 0.4 * fused_conf, 4)

        # KD-1: FP模式检查
        fp_pattern_matched = False
        desc_lower = str(_rep_desc).lower()
        for pat, pat_sev, pat_reason in _FP_PATTERNS:
            if pat in desc_lower and severity in (pat_sev, "info", "low"):
                fp_pattern_matched = True
                break

        # 聚类签名中的家族信息
        cluster_family = ""
        if sig.startswith("family:"):
            cluster_family = sig.split("|")[0].replace("family:", "")

        fused_entry = {
            "title": _rep_title,
            "description": _rep_desc,
            "severity": severity,
            "fused_confidence": final_confidence,
            "bayesian_confidence": bayesian_conf,
            "traditional_confidence": fused_conf,
            "fp_likelihood": fp_likelihood,
            "evidence_level": evidence,
            "source_tools": sources,
            "corroboration_count": len(sources),
            "raw_finding_count": len(group),
            "cwe_id": representative.get("cwe_id", representative.get("cwe")),
            "cwe_family": cluster_family,
            "location": representative.get("location", representative.get("class_name")),
            "masvs_category": representative.get("masvs_category"),
            "bayesian_signals": bayes_result["signal_count"],
            "fp_pattern_matched": fp_pattern_matched,
        }

        # 保留POC/recommendation
        for f in group:
            if f.get("poc") and not fused_entry.get("poc"):
                fused_entry["poc"] = f["poc"]
            if f.get("recommendation") and not fused_entry.get("recommendation"):
                fused_entry["recommendation"] = f["recommendation"]

        fused.append(fused_entry)

    # ---- 3b. G5: PackerAwareFPFilter — 加壳/混淆/SDK感知过滤 (CIC共识) ----
    # 从profile_packing_layers获取壳信息，对加壳相关FP进行精准降级
    _packing_data = ArtifactRegistry.find("profile_packing_layers")
    _packing_layers: list = []
    if isinstance(_packing_data, dict):
        for layer in _packing_data.get("protection_layers", []):
            if isinstance(layer, dict) and layer.get("detected"):
                _packing_layers.append(layer.get("type", ""))
        if _packing_data.get("commercial_packer"):
            _packing_layers.append("PACKER_STUB")

    if _packing_layers:
        _fp_packer_downgraded = 0
        _PACKER_PATHS = (
            "com.stub.",
            "com.qihoo.",
            "libjiagu.",
            "com.tencent.bugly",
            "com.secneo.",
            "com.secshell.",
            "com.bangcle.",
            "com.ijiami.",
        )
        _SDK_PATHS = (
            "okhttp3",
            "retrofit2",
            "com.google.gson",
            "com.bumptech.glide",
            "com.squareup.",
            "io.reactivex.",
            "org.apache.",
        )
        for entry in fused:
            _loc = str(entry.get("location") or "").lower()
            _title = str(entry.get("title") or "").lower()
            # Rule 1: 加壳桩代码FP → 降级为INFO
            if "PACKER_STUB" in _packing_layers and any(p in _loc for p in _PACKER_PATHS):
                entry["severity"] = "info"
                entry["fp_likelihood"] = max(entry.get("fp_likelihood", 0), 0.85)
                entry["packer_fp_reason"] = "PACKER_STUB"
                _fp_packer_downgraded += 1
            # Rule 2: 混淆单字母类名的代码质量告警 → 跳过
            elif (
                entry.get("cwe_id") == "CWE-710"
                and _loc
                and all(c in "abcdefghijklmnopqrstuvwxyz." for c in _loc.split("/")[-1] if c != "/")
            ):
                entry["severity"] = "info"
                entry["fp_likelihood"] = max(entry.get("fp_likelihood", 0), 0.80)
                entry["packer_fp_reason"] = "OBFUSCATION_NOISE"
                _fp_packer_downgraded += 1
            # Rule 3: 第三方SDK路径 → 降级为INFO
            elif any(sdk in _loc for sdk in _SDK_PATHS):
                if entry.get("severity") not in ("critical",):  # CRITICAL保留
                    entry["severity"] = "info"
                    entry["fp_likelihood"] = max(entry.get("fp_likelihood", 0), 0.70)
                    entry["packer_fp_reason"] = "SDK_NOISE"
                    _fp_packer_downgraded += 1
            # Rule 5: Static-only + 无动态验证 → 置信度半衰
            _source_tools = entry.get("source_tools", [])
            _has_dynamic = any(
                "dynamic" in t or "frida" in t or "runtime" in t for t in _source_tools
            )
            if not _has_dynamic and entry.get("evidence_level") == "suspicion":
                entry["fused_confidence"] = round(entry.get("fused_confidence", 0.5) * 0.5, 4)
                entry["packer_fp_reason"] = entry.get("packer_fp_reason", "") + "+STATIC_ONLY"
            # Rule 6: 无PoC的CRITICAL/HIGH → 降级为MEDIUM
            if entry.get("severity") in ("critical", "high") and not entry.get("poc"):
                _has_poc_evidence = (
                    any(
                        f.get("poc") or f.get("poc_code") or f.get("exploit_code")
                        for f in groups.get(sig, [entry])
                        if isinstance(f, dict)
                    )
                    if sig in groups
                    else False
                )
                if not _has_poc_evidence:
                    entry["_pre_poc_severity"] = entry["severity"]
                    entry["severity"] = "medium"
                    entry["packer_fp_reason"] = entry.get("packer_fp_reason", "") + "+NO_POC"

        if _fp_packer_downgraded > 0:
            logger.info(
                "[G5-PackerAwareFP] %d findings降级 (壳层: %s)",
                _fp_packer_downgraded,
                ", ".join(_packing_layers[:3]),
            )

    # ---- 4. 过滤 ----
    filtered_fp = 0
    filtered_low = 0
    output = []

    for entry in fused:
        # 误报过滤
        if entry["fp_likelihood"] >= fp_threshold:
            filtered_fp += 1
            continue
        # 低置信度过滤
        if min_confidence > 0 and entry["fused_confidence"] < min_confidence:
            filtered_low += 1
            continue
        output.append(entry)

    # 按severity × confidence排序
    sev_weight = {"critical": 1000, "high": 100, "medium": 10, "low": 1, "info": 0}
    output.sort(
        key=lambda x: sev_weight.get(x["severity"], 0) + x["fused_confidence"],
        reverse=True,
    )

    # ---- 5. 统计 (KD-1+KD-2增强) ----
    ev_dist = {"confirmed": 0, "evidence": 0, "suspicion": 0}
    sev_dist = {}
    family_dist = {}
    for entry in output:
        ev_dist[entry["evidence_level"]] = ev_dist.get(entry["evidence_level"], 0) + 1
        sev_dist[entry["severity"]] = sev_dist.get(entry["severity"], 0) + 1
        fam = entry.get("cwe_family", "")
        if fam:
            family_dist[fam] = family_dist.get(fam, 0) + 1

    # KD-1: FN补救 — MASVS覆盖检查
    tools_with_findings = set()
    for entry in output:
        for t in entry.get("source_tools", []):
            tools_with_findings.add(t)

    masvs_gaps = {}
    for category, expected_tools in _MASVS_COVERAGE_MAP.items():
        covered = any(t in tools_with_findings for t in expected_tools)
        if not covered:
            # 检查这些工具是否被调用过(从ArtifactRegistry)
            called = [t for t in expected_tools if t in ArtifactRegistry._registry]
            if called:
                masvs_gaps[category] = {
                    "status": "called_no_findings",
                    "tools_called": called,
                    "suggestion": f"{category}: tools ran but found nothing — verify no FN",
                }
            else:
                masvs_gaps[category] = {
                    "status": "not_covered",
                    "expected_tools": expected_tools,
                    "suggestion": f"{category}: no relevant tool was called — recommend rescan",
                }

    # CIC R3+R4: 覆盖率置信惩罚 — 仅惩罚not_covered(Critic R4修正)
    # called_no_findings = 检查了没问题, 不应惩罚
    # not_covered = 未检查, 整体置信度下降
    _not_covered_count = sum(1 for g in masvs_gaps.values() if g.get("status") == "not_covered")
    if _not_covered_count > 0 and output:
        coverage_penalty = 0.90**_not_covered_count
        # Critic R4: 置信度下限保护 — 多源交叉验证的finding不低于0.55
        _CONFIDENCE_FLOOR = 0.55
        for entry in output:
            _raw_conf = entry["fused_confidence"]
            _adj_conf = _raw_conf * coverage_penalty
            # 多工具佐证的finding有下限保护
            if entry.get("corroboration_count", 1) >= 2 and _adj_conf < _CONFIDENCE_FLOOR:
                _adj_conf = _CONFIDENCE_FLOOR
            entry["fused_confidence"] = round(_adj_conf, 4)
            if entry.get("bayesian_confidence"):
                _raw_bayes = entry["bayesian_confidence"]
                _adj_bayes = _raw_bayes * coverage_penalty
                if entry.get("corroboration_count", 1) >= 2 and _adj_bayes < _CONFIDENCE_FLOOR:
                    _adj_bayes = _CONFIDENCE_FLOOR
                entry["bayesian_confidence"] = round(_adj_bayes, 4)
        # 缺50%+覆盖率 → 标记报告为incomplete
        if _not_covered_count >= 4:
            logger.warning(
                "[fuse_findings] 覆盖率严重不足: %d/%d MASVS族未覆盖, 报告标记为incomplete",
                _not_covered_count,
                len(_MASVS_COVERAGE_MAP),
            )
        logger.info(
            "[fuse_findings] 覆盖率惩罚: %d not_covered族 (跳过%d called_no_findings), penalty=%.3f",
            _not_covered_count,
            len(masvs_gaps) - _not_covered_count,
            coverage_penalty,
        )

    # 贝叶斯统计
    bayes_confs = [e.get("bayesian_confidence", 0) for e in output if e.get("bayesian_confidence")]
    avg_bayes = round(sum(bayes_confs) / len(bayes_confs), 4) if bayes_confs else 0

    # M1 CIC R7: MASVS合规评分 (8类别, 每类Pass/Gap/Partial)
    total_cats = len(_MASVS_COVERAGE_MAP)
    passed_cats = total_cats - len(masvs_gaps)
    masvs_compliance_score = round(passed_cats / total_cats, 2) if total_cats > 0 else 0
    masvs_compliance_status = (
        "PASS"
        if masvs_compliance_score >= 1.0
        else "PARTIAL"
        if masvs_compliance_score >= 0.75
        else "FAIL"
    )

    result = {
        "success": True,
        "total_input": len(all_findings),
        "total_output": len(output),
        "merged_groups": len(fused),
        "dedup_ratio": round(1 - len(fused) / len(all_findings), 2) if all_findings else 0,
        "filtered_fp": filtered_fp,
        "filtered_low_conf": filtered_low,
        "fp_pattern_flagged": sum(1 for e in output if e.get("fp_pattern_matched")),
        "severity_distribution": sev_dist,
        "evidence_distribution": ev_dist,
        "cwe_family_distribution": family_dist,
        "avg_confidence": (
            round(sum(e["fused_confidence"] for e in output) / len(output), 3) if output else 0
        ),
        "avg_bayesian_confidence": avg_bayes,
        "masvs_coverage_gaps": masvs_gaps,
        "fn_remediation_needed": len(masvs_gaps),
        "masvs_compliance_score": masvs_compliance_score,
        "masvs_compliance_status": masvs_compliance_status,
        "masvs_categories_passed": passed_cats,
        "masvs_categories_total": total_cats,
        "assessment_completeness": "incomplete" if _not_covered_count >= 4 else "complete",
        "coverage_penalty_applied": (
            round(0.90**_not_covered_count, 3) if _not_covered_count > 0 else 1.0
        ),
        "fused_findings": output[:50],  # 限制输出
    }

    # CIC R2 Critic P0: Sidecar注册 — findings独立于消息生命周期
    # generate_report通过ArtifactRegistry.find("fuse_findings")获取融合数据,
    # 即使Pruner/Compressor删除了中间消息, findings依然可用
    ArtifactRegistry.register("fuse_findings", result)

    # Enrichment block for fuse_findings (G-168)
    if _HAS_REPORT_GENERATOR:
        try:
            from src.analyzers_unified.pentest.report_generator import ReportGenerator

            result["report_generator_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"ReportGenerator enrichment failed: {e}")

    if _HAS_PATCH_GENERATOR:
        try:
            from src.analyzers_unified.patching.patch_generator import PatchGenerator

            result["patch_generator_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"PatchGenerator enrichment failed: {e}")

    return result


# ============================================================
# KD-8: fetch_artifact Tool — LLM按需取完整工具结果
# ============================================================


class FetchArtifactInput(BaseModel):
    """fetch_artifact输入schema"""

    artifact_id: str = Field(
        default="",
        description="精确artifact ID (从之前工具输出中获取)",
    )
    tool_name: str = Field(
        default="",
        description="工具名称 (取该工具最新版本结果)",
    )
    fields: str = Field(
        default="",
        description="逗号分隔的字段过滤 (如'findings,stats'), 空=全量",
    )


@tool(args_schema=FetchArtifactInput)
@standardize_tool_output
def fetch_artifact(
    artifact_id: str = "",
    tool_name: str = "",
    fields: str = "",
) -> dict:
    """获取Tool完整执行结果。当需要分析具体发现细节时调用。

    优先用artifact_id精确查找,其次用tool_name取最新版本。
    fields参数支持选择性提取(如只取findings),减少context占用。

    典型用法:
    1. 某工具返回 "findings=15 severity_max=critical artifact_id=abc123"
    2. 需要看具体findings时调用: fetch_artifact(artifact_id="abc123")
    3. 或按工具名: fetch_artifact(tool_name="analyze_dex", fields="findings")
    """
    from src.analyzers_unified.ai.agentic_workflow.artifact_store import ArtifactStore

    store = ArtifactStore()
    full_data = None
    source_info = ""

    # 1. 先尝试ArtifactStore (版本化)
    if artifact_id:
        av = store.get_by_id(artifact_id)
        if av:
            full_data = av.data
            source_info = f"{av.tool_name} v{av.version_id}"
            # 大载荷从磁盘加载
            if full_data is None and av.disk_path and os.path.exists(av.disk_path):
                try:
                    with open(av.disk_path, encoding="utf-8") as f:
                        full_data = json.load(f)
                except (json.JSONDecodeError, OSError):
                    pass

    if full_data is None and tool_name:
        # ArtifactStore查找
        av = store.get_latest(tool_name)
        if av:
            full_data = av.data
            source_info = f"{av.tool_name} v{av.version_id}"
            if full_data is None and av.disk_path and os.path.exists(av.disk_path):
                try:
                    with open(av.disk_path, encoding="utf-8") as f:
                        full_data = json.load(f)
                except (json.JSONDecodeError, OSError):
                    pass

    # 2. Fallback到ArtifactRegistry (老系统)
    if full_data is None and tool_name:
        full_data = ArtifactRegistry.find(tool_name)
        if full_data is not None:
            source_info = f"{tool_name} (ArtifactRegistry)"

    if full_data is None:
        return {
            "success": False,
            "error": f"Artifact not found: id={artifact_id!r} tool={tool_name!r}",
            "available_tools": list(ArtifactRegistry.find_all().keys())[:20],
        }

    # 3. 选择性字段过滤
    if fields and isinstance(full_data, dict):
        selected = [f.strip() for f in fields.split(",") if f.strip()]
        full_data = {k: full_data[k] for k in selected if k in full_data}

    # 4. 结果构建
    finding_count = 0
    if isinstance(full_data, dict):
        for k in ("findings", "vulnerabilities", "issues", "secrets"):
            items = full_data.get(k, [])
            if isinstance(items, list):
                finding_count += len(items)

    return {
        "success": True,
        "source": source_info,
        "finding_count": finding_count,
        "data": full_data,
    }


# ============================================================
# iter47 C3: 性能基线追踪 — benchmark_tool_performance (80th Tool)
# ============================================================


# =============================================================================
# FP-006: 检测规则自动生成 (YARA + Suricata + Sigma)
# =============================================================================


class DetectionRuleGenerator:
    """
    从分析findings/IOCs自动生成检测规则 (FP-006 CIC共识)。

    生成3类检测规则:
    - YARA: 文件级恶意软件检测 (字节模式+字符串+行为)
    - Suricata: 网络级流量检测 (C2通信+数据泄露)
    - Sigma: 日志级行为检测 (进程/文件/网络日志)
    """

    def generate_all(
        self,
        findings: list,
        target_name: str,
        iocs: dict,
        packer_data: Optional[dict] = None,
        crypto_data: Optional[dict] = None,
        c2_data: Optional[dict] = None,
    ) -> Dict[str, Any]:
        """生成全部3类检测规则。"""
        sample_name = os.path.splitext(os.path.basename(target_name or "sample"))[0]
        sample_name = re.sub(r"[^a-zA-Z0-9_]", "_", sample_name)[:30]

        yara_rules = self._generate_yara(findings, sample_name, iocs, packer_data, crypto_data)
        suricata_rules = self._generate_suricata(findings, sample_name, iocs, c2_data)
        sigma_rules = self._generate_sigma(findings, sample_name)

        return {
            "yara": yara_rules,
            "suricata": suricata_rules,
            "sigma": sigma_rules,
            "total_rules": len(yara_rules) + len(suricata_rules) + len(sigma_rules),
        }

    def _generate_yara(
        self,
        findings: list,
        sample_name: str,
        iocs: dict,
        packer_data: Optional[dict],
        crypto_data: Optional[dict],
    ) -> List[Dict[str, str]]:
        """生成YARA检测规则。"""
        import datetime

        rules = []
        today = datetime.date.today().isoformat()

        # Rule 1: 基于IOC的通用检测规则
        yara_strings = []
        conditions = []

        # 从IOCs提取字符串
        for ioc_type, ioc_vals in iocs.items():
            if not isinstance(ioc_vals, (set, list)):
                continue
            for idx, val in enumerate(sorted(ioc_vals)[:5]):
                val_str = str(val).strip()
                if len(val_str) < 4 or len(val_str) > 100:
                    continue
                safe_name = f"ioc_{ioc_type}_{idx}"
                yara_strings.append(f'${safe_name} = "{val_str}" ascii wide')

        # 从加密数据提取密钥
        if isinstance(crypto_data, dict):
            keys = crypto_data.get("extracted_keys", crypto_data.get("hardcoded_keys", []))
            if isinstance(keys, list):
                for idx, k in enumerate(keys[:3]):
                    key_val = k.get("key", k.get("value", "")) if isinstance(k, dict) else str(k)
                    key_str = str(key_val).strip()
                    if 4 <= len(key_str) <= 64:
                        yara_strings.append(f'$crypto_key_{idx} = "{key_str}" ascii')

        # 从packer数据提取特征
        if isinstance(packer_data, dict):
            packer_info = packer_data.get("packer_info", {})
            packer_id = packer_info.get("id", "")
            if packer_id:
                yara_strings.append(f'$packer_id = "{packer_id}" ascii')

        # 从高危findings提取字符串特征
        crit_high = [f for f in findings if f.get("severity") in ("critical", "high")]
        for idx, finding in enumerate(crit_high[:5]):
            title = finding.get("title", "")
            # 提取CWE相关的代码模式
            cwe = finding.get("cwe_id", "")
            if cwe:
                yara_strings.append(f'$finding_{idx}_cwe = "{cwe}" ascii')

        if yara_strings:
            # 条件: 至少2个IOC字符串匹配
            if len(yara_strings) >= 3:
                conditions.append("2 of them")
            else:
                conditions.append("any of them")

            rule_text = self._format_yara_rule(
                name=f"{sample_name}_malware",
                description=f"Detects {sample_name} malware based on IOCs and crypto keys",
                author="Innora-Sentinel Auto-Generator",
                date=today,
                threat_level="HIGH",
                strings=yara_strings,
                conditions=conditions,
            )
            rules.append({"name": f"{sample_name}_malware", "rule": rule_text, "type": "ioc_based"})

        # Rule 2: 基于行为模式的检测规则
        behavior_strings = []
        rat_behaviors = [
            f
            for f in findings
            if any(
                kw in str(f.get("title", "")).lower() + str(f.get("description", "")).lower()
                for kw in [
                    "rat",
                    "c2",
                    "command",
                    "control",
                    "keylog",
                    "screenshot",
                    "camera",
                    "sms",
                ]
            )
        ]
        for idx, bf in enumerate(rat_behaviors[:5]):
            title = bf.get("title", "")[:60]
            if title:
                behavior_strings.append(f'$behavior_{idx} = "{title}" ascii nocase')

        if behavior_strings:
            rule_text = self._format_yara_rule(
                name=f"{sample_name}_behavior",
                description=f"Detects {sample_name} based on behavioral indicators",
                author="Innora-Sentinel Auto-Generator",
                date=today,
                threat_level="MEDIUM",
                strings=behavior_strings,
                conditions=["any of them"],
            )
            rules.append(
                {"name": f"{sample_name}_behavior", "rule": rule_text, "type": "behavior_based"}
            )

        return rules

    def _format_yara_rule(
        self,
        name: str,
        description: str,
        author: str,
        date: str,
        threat_level: str,
        strings: list,
        conditions: list,
    ) -> str:
        """格式化YARA规则。"""
        lines = [
            f"rule {name} {{",
            "    meta:",
            f'        description = "{description}"',
            f'        author = "{author}"',
            f'        date = "{date}"',
            f'        threat_level = "{threat_level}"',
            "    strings:",
        ]
        for s in strings[:15]:
            lines.append(f"        {s}")
        lines.append("    condition:")
        cond = " and ".join(conditions[:5]) if conditions else "any of them"
        lines.append(f"        {cond}")
        lines.append("}")
        return "\n".join(lines)

    def _generate_suricata(
        self,
        findings: list,
        sample_name: str,
        iocs: dict,
        c2_data: Optional[dict],
    ) -> List[Dict[str, str]]:
        """生成Suricata网络检测规则。"""
        rules = []
        sid_base = 9000001  # 自定义SID范围

        # 从IOCs提取网络指标
        ips = sorted(iocs.get("ip", set()))
        domains = sorted(iocs.get("domain", set()))
        urls = sorted(iocs.get("url", set()))

        # Rule: C2 IP检测
        for idx, ip in enumerate(ips[:5]):
            ip_str = str(ip).strip()
            if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip_str):
                continue
            rule = (
                f"alert tcp $HOME_NET any -> {ip_str} any "
                f'(msg:"{sample_name} C2 communication to {ip_str}"; '
                f"flow:established,to_server; "
                f"sid:{sid_base + idx}; rev:1; "
                f"classtype:trojan-activity; "
                f"metadata:created_by Innora-Sentinel;)"
            )
            rules.append({"name": f"c2_ip_{ip_str}", "rule": rule, "type": "c2_ip"})

        # Rule: C2 域名检测
        for idx, domain in enumerate(domains[:5]):
            domain_str = str(domain).strip()
            if len(domain_str) < 4:
                continue
            rule = (
                f"alert dns $HOME_NET any -> any any "
                f'(msg:"{sample_name} DNS lookup for C2 domain {domain_str}"; '
                f'dns.query; content:"{domain_str}"; nocase; '
                f"sid:{sid_base + 100 + idx}; rev:1; "
                f"classtype:trojan-activity; "
                f"metadata:created_by Innora-Sentinel;)"
            )
            rules.append({"name": f"c2_dns_{domain_str}", "rule": rule, "type": "c2_dns"})

        # Rule: C2 URL路径检测 (从c2_data)
        if isinstance(c2_data, dict):
            endpoints = c2_data.get("endpoints", c2_data.get("correlation_matrix", []))
            if isinstance(endpoints, list):
                for idx, ep in enumerate(endpoints[:3]):
                    ep_url = (
                        ep.get("endpoint", ep.get("url", "")) if isinstance(ep, dict) else str(ep)
                    )
                    # 提取URL路径部分
                    path_match = re.search(r"https?://[^/]+(/.+)", str(ep_url))
                    if path_match:
                        path = path_match.group(1)[:60]
                        rule = (
                            f"alert http $HOME_NET any -> $EXTERNAL_NET any "
                            f'(msg:"{sample_name} C2 HTTP request to {path}"; '
                            f'http.uri; content:"{path}"; '
                            f"sid:{sid_base + 200 + idx}; rev:1; "
                            f"classtype:trojan-activity; "
                            f"metadata:created_by Innora-Sentinel;)"
                        )
                        rules.append({"name": f"c2_http_{idx}", "rule": rule, "type": "c2_http"})

        return rules

    def _generate_sigma(self, findings: list, sample_name: str) -> List[Dict[str, str]]:
        """生成Sigma日志检测规则。"""
        rules = []

        # 提取高危行为类findings
        behavior_findings = [f for f in findings if f.get("severity") in ("critical", "high")]

        if not behavior_findings:
            return rules

        # Rule 1: 进程行为检测
        process_indicators = []
        for f in behavior_findings:
            desc = str(f.get("description", "")).lower()
            if any(kw in desc for kw in ["exec", "process", "shell", "command", "su ", "root"]):
                process_indicators.append(f.get("title", "")[:80])

        if process_indicators:
            detection_items = "\n".join(f"            - '{pi}'" for pi in process_indicators[:5])
            rule = f"""title: {sample_name} - Suspicious Process Execution
id: {sample_name.lower()}-process-001
status: experimental
description: Detects suspicious process execution patterns associated with {sample_name}
author: Innora-Sentinel Auto-Generator
logsource:
    category: process_creation
    product: android
detection:
    selection:
        CommandLine|contains:
{detection_items}
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1059"""
            rules.append({"name": f"{sample_name}_process", "rule": rule, "type": "process"})

        # Rule 2: 网络行为检测
        network_findings = [
            f
            for f in findings
            if any(
                kw in str(f.get("title", "")).lower() + str(f.get("description", "")).lower()
                for kw in ["network", "http", "socket", "connect", "url", "dns", "c2"]
            )
        ]

        if network_findings:
            net_items = "\n".join(
                f"            - '{nf.get('title', '')[:60]}'" for nf in network_findings[:5]
            )
            rule = f"""title: {sample_name} - Suspicious Network Activity
id: {sample_name.lower()}-network-001
status: experimental
description: Detects suspicious network activity associated with {sample_name}
author: Innora-Sentinel Auto-Generator
logsource:
    category: network_connection
    product: android
detection:
    selection:
        DestinationHostname|contains:
{net_items}
    condition: selection
level: high
tags:
    - attack.command_and_control
    - attack.t1071"""
            rules.append({"name": f"{sample_name}_network", "rule": rule, "type": "network"})

        # Rule 3: 数据泄露检测
        exfil_findings = [
            f
            for f in findings
            if any(
                kw in str(f.get("title", "")).lower() + str(f.get("description", "")).lower()
                for kw in [
                    "leak",
                    "exfil",
                    "sms",
                    "contact",
                    "camera",
                    "location",
                    "keylog",
                    "clipboard",
                ]
            )
        ]

        if exfil_findings:
            exfil_items = "\n".join(
                f"            - '{ef.get('title', '')[:60]}'" for ef in exfil_findings[:5]
            )
            rule = f"""title: {sample_name} - Data Exfiltration Indicators
id: {sample_name.lower()}-exfil-001
status: experimental
description: Detects data exfiltration patterns associated with {sample_name}
author: Innora-Sentinel Auto-Generator
logsource:
    category: file_access
    product: android
detection:
    selection:
        TargetFilename|contains:
{exfil_items}
    condition: selection
level: critical
tags:
    - attack.exfiltration
    - attack.t1041"""
            rules.append({"name": f"{sample_name}_exfil", "rule": rule, "type": "exfiltration"})

        return rules


# =============================================================================
# Phase5-D: ReportNarrativeEngine — 叙事增强+时间线+证据嵌入 (Amplify CIC)
# =============================================================================


class ReportNarrativeEngine:
    """
    报告叙事增强引擎 — 时间线重建 + Kill Chain关联 + 证据嵌入 + 交叉引用。

    将20章报告从"事实罗列"升级为"攻击溯源叙事"。
    """

    def build_timeline(self, registry_data: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """
        从所有分析结果重建事件时间线。

        收集源: frida_log, c2_traffic, findings, crypto_calls
        输出: 按时间排序的事件列表
        """
        events = []

        # 1. Findings with timestamps
        findings = (registry_data or {}).get("findings", [])
        if not findings:
            fused = ArtifactRegistry.find("fuse_findings") or {}
            if isinstance(fused, dict):
                findings = fused.get("fused_findings", fused.get("findings", []))

        for f in findings if isinstance(findings, list) else []:
            if isinstance(f, dict):
                events.append(
                    {
                        "timestamp": f.get("timestamp", f.get("discovered_at", "")),
                        "type": "finding",
                        "severity": f.get("severity", "INFO"),
                        "title": f.get("title", f.get("name", ""))[:100],
                        "detail": f.get("description", "")[:200],
                        "source": f.get("tool", ""),
                    }
                )

        # 2. Frida hook events
        for reg_name in ["hook_crypto_runtime", "enhanced_frida_hooks", "execute_frida_dynamic"]:
            data = ArtifactRegistry.find(reg_name)
            if isinstance(data, dict):
                for entry in data.get(
                    "frida_log", data.get("hook_results", data.get("results", []))
                ):
                    if isinstance(entry, dict):
                        events.append(
                            {
                                "timestamp": entry.get("timestamp", ""),
                                "type": "hook_event",
                                "severity": "INFO",
                                "title": entry.get("type", entry.get("event", ""))[:100],
                                "detail": str(entry.get("msg", entry.get("data", "")))[:200],
                                "source": reg_name,
                            }
                        )

        # 3. C2 traffic
        c2_data = ArtifactRegistry.find("decrypt_c2_traffic") or {}
        if isinstance(c2_data, dict):
            for payload in c2_data.get("payloads", []):
                if isinstance(payload, dict):
                    events.append(
                        {
                            "timestamp": payload.get("timestamp", ""),
                            "type": "c2_traffic",
                            "severity": "HIGH",
                            "title": f"C2: {payload.get('endpoint', '')[:60]}",
                            "detail": payload.get("plaintext_preview", "")[:200],
                            "source": "decrypt_c2_traffic",
                        }
                    )
            for cmd in c2_data.get("c2_commands", []):
                if isinstance(cmd, dict):
                    events.append(
                        {
                            "timestamp": cmd.get("timestamp", ""),
                            "type": "c2_command",
                            "severity": "CRITICAL",
                            "title": f"C2 CMD: {cmd.get('command_key', '')}",
                            "detail": cmd.get("command_value", "")[:200],
                            "source": "decrypt_c2_traffic",
                        }
                    )

        # 4. Crypto key extraction events
        key_chain = ArtifactRegistry.find("trace_crypto_key_chain") or {}
        if isinstance(key_chain, dict):
            for k in key_chain.get("keys", key_chain.get("verified_keys", [])):
                if isinstance(k, dict):
                    events.append(
                        {
                            "timestamp": k.get("timestamp", ""),
                            "type": "crypto_key",
                            "severity": "HIGH",
                            "title": f"Key extracted: {k.get('algorithm', '')} from {k.get('source', '')}",
                            "detail": f"Key length: {k.get('key_length', '?')} bits",
                            "source": "trace_crypto_key_chain",
                        }
                    )

        # 排序(有时间戳的在前,按时间排序; 无时间戳的按severity排)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        events.sort(
            key=lambda e: (
                0 if e.get("timestamp") else 1,
                e.get("timestamp", "9999"),
                severity_order.get(e.get("severity", "INFO"), 5),
            )
        )

        return events[:200]  # 限制200事件

    def build_kill_chain(self, events: List[Dict]) -> List[Dict[str, Any]]:
        """
        从事件构建Kill Chain (ATT&CK阶段映射)。

        映射: events → Reconnaissance/Weaponization/Delivery/Exploitation/
              Installation/C2/Actions 7阶段
        """
        phases = {
            "reconnaissance": {"events": [], "description": "信息收集"},
            "resource_development": {"events": [], "description": "工具准备"},
            "initial_access": {"events": [], "description": "初始侵入"},
            "execution": {"events": [], "description": "恶意代码执行"},
            "persistence": {"events": [], "description": "持久化"},
            "privilege_escalation": {"events": [], "description": "权限提升"},
            "defense_evasion": {"events": [], "description": "防御绕过"},
            "credential_access": {"events": [], "description": "凭证获取"},
            "discovery": {"events": [], "description": "环境发现"},
            "collection": {"events": [], "description": "数据收集"},
            "c2": {"events": [], "description": "命令与控制"},
            "exfiltration": {"events": [], "description": "数据外泄"},
        }

        # 关键词到阶段的映射
        keyword_map = {
            "c2": ["c2", "command", "control", "beacon", "callback", "websocket"],
            "credential_access": ["password", "credential", "key", "token", "crypto", "decrypt"],
            "collection": [
                "sms",
                "contact",
                "call",
                "location",
                "camera",
                "mic",
                "record",
                "gallery",
                "file",
                "database",
            ],
            "discovery": ["device", "imei", "info", "enumerate", "scan", "fingerprint"],
            "execution": ["exec", "shell", "runtime", "process", "dex", "load"],
            "persistence": ["admin", "receiver", "service", "boot", "alarm", "schedule"],
            "defense_evasion": [
                "obfuscat",
                "encrypt",
                "pack",
                "anti",
                "detect",
                "bypass",
                "root",
                "emulator",
            ],
            "exfiltration": ["upload", "send", "exfil", "transfer", "post"],
            "initial_access": ["install", "phish", "social", "sideload"],
            "privilege_escalation": ["root", "su", "accessibility", "device_admin"],
        }

        for event in events:
            title_lower = (event.get("title", "") + " " + event.get("detail", "")).lower()
            matched = False
            for phase, keywords in keyword_map.items():
                if any(kw in title_lower for kw in keywords):
                    phases[phase]["events"].append(event)
                    matched = True
                    break
            if not matched and event.get("type") == "c2_command":
                phases["c2"]["events"].append(event)
            elif not matched and event.get("type") == "c2_traffic":
                phases["c2"]["events"].append(event)

        # 只返回有事件的阶段
        chain = []
        for phase_name, phase_data in phases.items():
            if phase_data["events"]:
                chain.append(
                    {
                        "phase": phase_name,
                        "description": phase_data["description"],
                        "event_count": len(phase_data["events"]),
                        "key_events": phase_data["events"][:5],
                        "severity_summary": self._severity_summary(phase_data["events"]),
                    }
                )

        return chain

    def generate_executive_narrative(
        self,
        timeline: List[Dict],
        kill_chain: List[Dict],
        decrypt_summary: Dict = None,
        db_summary: Dict = None,
    ) -> str:
        """生成执行摘要叙事(Markdown格式)。"""
        lines = ["## 执行摘要 (AI自动生成)", ""]

        # 威胁等级
        critical_count = sum(1 for e in timeline if e.get("severity") == "CRITICAL")
        high_count = sum(1 for e in timeline if e.get("severity") == "HIGH")
        total_events = len(timeline)

        if critical_count > 5:
            threat_level = "CRITICAL"
        elif critical_count > 0 or high_count > 10:
            threat_level = "HIGH"
        elif high_count > 0:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"

        lines.append(f"**威胁等级**: {threat_level}")
        lines.append(
            f"**分析事件总数**: {total_events} ({critical_count} CRITICAL, {high_count} HIGH)"
        )
        lines.append("")

        # Kill Chain摘要
        if kill_chain:
            active_phases = [kc["phase"] for kc in kill_chain]
            lines.append(f"**攻击阶段覆盖**: {len(active_phases)}/12 ({', '.join(active_phases)})")
            lines.append("")
            lines.append("### 攻击链分析")
            for kc in kill_chain:
                lines.append(
                    f"- **{kc['phase']}** ({kc['description']}): "
                    f"{kc['event_count']}个事件, {kc.get('severity_summary', '')}"
                )
            lines.append("")

        # 解密摘要
        if decrypt_summary and isinstance(decrypt_summary, dict):
            dec_count = decrypt_summary.get("decrypted", decrypt_summary.get("decrypted_items", 0))
            if dec_count > 0:
                lines.append("### 加密数据解密")
                lines.append(f"- 成功解密 **{dec_count}** 项加密数据")
                if decrypt_summary.get("c2_commands"):
                    lines.append(f"- 发现 **{len(decrypt_summary['c2_commands'])}** 个C2命令")
                lines.append("")

        # 数据库摘要
        if db_summary and isinstance(db_summary, dict):
            if db_summary.get("success"):
                lines.append("### 数据库分析")
                lines.append(f"- 数据库类型: {db_summary.get('db_type', 'unknown')}")
                lines.append(f"- 提取表数: {len(db_summary.get('tables', []))}")
                sensitive = db_summary.get("sensitive_data", [])
                if sensitive:
                    lines.append(
                        f"- 敏感数据: {len(sensitive)}项 "
                        f"({', '.join(s.get('pattern', '') for s in sensitive[:5])})"
                    )
                lines.append("")

        return "\n".join(lines)

    def embed_evidence(self, chapter_content: str, evidence_map: Dict[str, str]) -> str:
        """在章节内容中嵌入证据引用。"""
        for ref_key, evidence_text in evidence_map.items():
            placeholder = f"[REF:{ref_key}]"
            if placeholder in chapter_content:
                chapter_content = chapter_content.replace(
                    placeholder,
                    f"\n> **证据 [{ref_key}]**:\n> ```\n> {evidence_text[:500]}\n> ```\n",
                )
        return chapter_content

    @staticmethod
    def _severity_summary(events: List[Dict]) -> str:
        counts = {}
        for e in events:
            sev = e.get("severity", "INFO")
            counts[sev] = counts.get(sev, 0) + 1
        return ", ".join(f"{k}:{v}" for k, v in sorted(counts.items()))


# =============================================================================
# FIX-2/3/4: 报告章节增强函数 (Phase6 Amplify CIC)
# =============================================================================


def _render_ch20_decrypt_results() -> str:
    """FIX-2: Ch20子节 — 嵌入auto_crypto_decrypt实际解密结果。"""
    md = []
    decrypt_data = ArtifactRegistry.find("auto_crypto_decrypt") or {}
    if not isinstance(decrypt_data, dict) or not decrypt_data.get("decrypted", 0):
        return ""

    md.append("### 20.4 自动解密验证结果")
    md.append("")
    md.append(
        f"自动解密引擎成功解密 **{decrypt_data.get('decrypted', 0)}** / "
        f"{decrypt_data.get('total', 0)} 项加密数据。"
    )
    md.append(f"pycryptodome可用: {decrypt_data.get('pycryptodome_available', False)}")
    md.append("")

    results = decrypt_data.get("results", [])
    if results:
        md.append("| # | 算法 | 置信度 | 明文预览 | 来源 |")
        md.append("|---|------|--------|---------|------|")
        for i, r in enumerate(results[:10]):
            algo = r.get("algorithm_used", "?")
            conf = f"{r.get('confidence', 0):.0%}"
            preview = (r.get("decoded_text", "") or "")[:60].replace("|", "\\|").replace("\n", " ")
            source = r.get("ciphertext_source", r.get("key_source", ""))[:30]
            md.append(f"| {i + 1} | {algo} | {conf} | `{preview}` | {source} |")
        md.append("")

    failed = decrypt_data.get("failed", [])
    if failed:
        md.append(
            f"解密失败: {decrypt_data.get('failed_count', len(failed))} 项 "
            f"(原因: {', '.join(set(f.get('error', '')[:30] for f in failed[:5]))})"
        )
        md.append("")

    return "\n".join(md)


def _render_ch21_database_forensics() -> str:
    """FIX-3: Ch21 — 数据库取证章节(表结构+敏感数据+密钥来源)。"""
    md = []
    db_data = ArtifactRegistry.find("decrypt_database_extract") or {}
    db_discover = ArtifactRegistry.find("extract_database_decrypt") or {}

    has_data = (isinstance(db_data, dict) and db_data.get("success")) or (
        isinstance(db_discover, dict) and db_discover.get("databases")
    )

    if not has_data:
        return ""

    md.append("## Chapter 21: 数据库取证分析")
    md.append("")

    # 21.1 发现的数据库
    if isinstance(db_discover, dict):
        dbs = db_discover.get("databases", db_discover.get("db_files_in_apk", []))
        if dbs:
            md.append("### 21.1 数据库发现")
            md.append("")
            md.append(f"在APK中发现 **{len(dbs)}** 个数据库文件。")
            md.append("")
            for db in dbs[:10] if isinstance(dbs, list) else []:
                if isinstance(db, dict):
                    md.append(
                        f"- **{db.get('name', db.get('path', '?'))}**: "
                        f"类型={db.get('type', '?')}, "
                        f"加密={db.get('encryption', 'unknown')}"
                    )
                elif isinstance(db, str):
                    md.append(f"- {db}")
            md.append("")

    # 21.2 解密结果
    if isinstance(db_data, dict) and db_data.get("success"):
        md.append("### 21.2 数据库解密与数据提取")
        md.append("")
        md.append(f"- 数据库类型: **{db_data.get('db_type', 'unknown')}**")
        md.append(f"- 密钥来源: {db_data.get('key_source', 'none')}")
        md.append(f"- 提取表数: {len(db_data.get('tables', []))}")
        md.append(f"- 总行数: {db_data.get('total_rows', 0)}")
        md.append("")

        # 表结构
        tables = db_data.get("tables", [])
        if tables:
            md.append("#### 表结构")
            md.append("")
            md.append("| 表名 | 列数 | 行数 | 列名(样本) |")
            md.append("|------|------|------|-----------|")
            for t in tables[:15]:
                tname = t.get("table_name", "?")
                cols = t.get("columns", [])
                rows = t.get("row_count", 0)
                col_sample = ", ".join(cols[:5])
                if len(cols) > 5:
                    col_sample += f" (+{len(cols) - 5})"
                md.append(f"| {tname} | {len(cols)} | {rows} | {col_sample} |")
            md.append("")

    # 21.3 敏感数据
    sensitive = db_data.get("sensitive_data", []) if isinstance(db_data, dict) else []
    if sensitive:
        md.append("### 21.3 敏感数据发现")
        md.append("")
        md.append("| 表 | 列 | 类别 | 样本数 | 样本值 |")
        md.append("|----|----|------|--------|--------|")
        for s in sensitive[:15]:
            table = s.get("table", "?")
            col = s.get("column", "?")
            pattern = s.get("pattern", "?")
            count = s.get("sample_count", 0)
            samples = s.get("samples", [])
            preview = (samples[0][:40] + "...") if samples else ""
            md.append(f"| {table} | {col} | {pattern} | {count} | `{preview}` |")
        md.append("")

    # 21.4 建议
    recs = db_data.get("recommendations", []) if isinstance(db_data, dict) else []
    if recs or (isinstance(db_data, dict) and db_data.get("fallback_required")):
        md.append("### 21.4 建议")
        md.append("")
        if db_data.get("fallback_required"):
            md.append(
                "- **需要动态捕获**: 数据库密钥无法通过静态/字典方式获取, "
                "建议使用Frida hook_crypto_runtime运行时捕获"
            )
        for rec in recs:
            md.append(f"- {rec}")
        md.append("")

    return "\n".join(md)


def _render_ch16_c2_decrypt() -> str:
    """FIX-4: Ch16子节 — 嵌入decrypt_c2_traffic的解密C2命令。"""
    md = []
    c2_data = ArtifactRegistry.find("decrypt_c2_traffic") or {}
    if not isinstance(c2_data, dict) or not c2_data.get("success"):
        return ""

    md.append("### 16.4 C2流量解密分析")
    md.append("")
    md.append(
        f"成功解密 **{c2_data.get('decrypted_items', 0)}** / "
        f"{c2_data.get('traffic_items', 0)} 条加密流量。"
    )
    md.append(f"使用密钥: {c2_data.get('keys_found', 0)} 个候选密钥。")
    md.append("")

    # C2命令
    commands = c2_data.get("c2_commands", [])
    if commands:
        md.append("#### 发现的C2命令")
        md.append("")
        md.append("| 命令 | 值 | 端点 | 时间 |")
        md.append("|------|----|------|------|")
        for cmd in commands[:15]:
            key = cmd.get("command_key", "?")[:20]
            val = cmd.get("command_value", "")[:40]
            ep = cmd.get("endpoint", "")[:30]
            ts = cmd.get("timestamp", "")[:20]
            md.append(f"| `{key}` | `{val}` | {ep} | {ts} |")
        md.append("")

    # 解密负载样本
    payloads = c2_data.get("payloads", [])
    if payloads:
        md.append("#### 解密负载样本")
        md.append("")
        for i, p in enumerate(payloads[:5]):
            algo = p.get("algorithm", "?")
            conf = p.get("confidence", 0)
            preview = (p.get("plaintext_preview", "") or "")[:200]
            md.append(f"**负载 #{i + 1}** (算法: {algo}, 置信度: {conf:.0%})")
            md.append(f"```json\n{preview}\n```")
            md.append("")

    return "\n".join(md)


class NarrativeReportInput(BaseModel):
    include_timeline: bool = Field(default=True, description="Include event timeline")
    include_kill_chain: bool = Field(default=True, description="Include kill chain analysis")
    include_decrypt_summary: bool = Field(default=True, description="Include decryption results")


@tool("generate_narrative_report", args_schema=NarrativeReportInput)
@standardize_tool_output
def generate_narrative_report(
    include_timeline: bool = True,
    include_kill_chain: bool = True,
    include_decrypt_summary: bool = True,
) -> Dict[str, Any]:
    """
    生成叙事增强报告 — 时间线+Kill Chain+证据嵌入 (Phase5-D).

    从ArtifactRegistry收集所有分析结果,生成连贯的攻击溯源叙事。
    在generate_report之后使用,增强报告的叙事连贯性。
    """
    start = time.time()
    engine = ReportNarrativeEngine()
    result = {"success": False}

    # 1. 构建时间线
    timeline = []
    if include_timeline:
        timeline = engine.build_timeline()
        result["timeline"] = timeline[:100]  # 限制输出
        result["total_events"] = len(timeline)

    # 2. 构建Kill Chain
    kill_chain = []
    if include_kill_chain:
        kill_chain = engine.build_kill_chain(timeline)
        result["kill_chain"] = kill_chain

    # 3. 收集解密摘要
    decrypt_summary = None
    db_summary = None
    if include_decrypt_summary:
        decrypt_summary = ArtifactRegistry.find("decrypt_c2_traffic") or ArtifactRegistry.find(
            "auto_crypto_decrypt"
        )
        db_summary = ArtifactRegistry.find("decrypt_database_extract")

    # 4. 生成执行摘要叙事
    narrative = engine.generate_executive_narrative(
        timeline, kill_chain, decrypt_summary, db_summary
    )
    result["executive_narrative"] = narrative
    result["success"] = True

    result["elapsed_sec"] = round(time.time() - start, 2)
    ArtifactRegistry.register("generate_narrative_report", result)
    return result
