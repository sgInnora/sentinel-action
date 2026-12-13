"""
Strategy-based Tool Filtering — 策略级工具过滤器
================================================

问题: 390个工具全部绑定到LLM → ~75K tokens仅工具schemas → LLM被淹没只用29个
方案: 按策略过滤，每次绑定80-150个相关工具

Usage:
    from .tool_filter import get_tools_for_strategy
    filtered = get_tools_for_strategy("FULL_PENTEST", all_tools)
"""

import logging
from typing import Any, List, Optional, Set


logger = logging.getLogger(__name__)

# ============================================================
# CORE: 必须包含的基础工具 (~25)
# 无论任何策略都需要这些工具
# ============================================================
CORE_TOOLS: Set[str] = {
    # 初始化与画像
    "init_workspace",
    "generate_apk_profile",
    "analyze_manifest",
    "analyze_dex",
    "decompile_apk",
    "detect_packer",
    # 基础安全扫描
    "scan_hardcoded_secrets",
    "verify_apk_signature",
    "analyze_native_libs",
    "check_threat_intel",
    "scan_third_party_cve",
    "detect_data_leakage",
    # 报告与知识
    "generate_report",
    "generate_executive_summary",
    "fuse_findings",
    "persist_to_knowledge_graph",
    "query_knowledge_graph",
    "recall_previous_analysis",
    # 合规
    "audit_masvs_compliance",
    "enumerate_protections",
    "detect_privacy_violations",
    # 反混淆
    "deobfuscate_code",
    "classify_obfuscation_level",
}

# ============================================================
# STANDARD: 标准分析工具 (~70)
# 包含原始22个模块的主要工具
# ============================================================
STANDARD_TOOLS: Set[str] = {
    # Security Scan
    "detect_malware_behavior",
    "trace_api_calls",
    "analyze_encryption",
    "analyze_account_security",
    "analyze_decryption_protocol",
    "discover_api_endpoints",
    "audit_webview_security",
    "detect_cloud_baas_security",
    "compare_supply_chain_signatures",
    # Dynamic
    "generate_frida_script",
    "generate_anti_detection_bypass",
    "hook_crypto_runtime",
    "execute_auto_unpack",
    "execute_frida_dynamic",
    "verify_cert_pinning",
    "trace_dynamic_dex_loading",
    "track_hotfix_downloads",
    # AI Analysis
    "detect_app_protocol",
    "decrypt_obfuscated_strings",
    "detect_arxan_protection",
    "trace_sensitive_dataflow",
    "intercept_network_traffic",
    "crypto_protocol_hunter",
    "reverse_protobuf_schema",
    # Attack / Pentest
    "reconstruct_business_flow",
    "analyze_ipc_attack_surface",
    "assess_and_generate_poc",
    "verify_local_ipc_poc",
    "synthesize_attack_paths",
    "cross_validate_findings",
    "probe_server_endpoints",
    "test_known_credentials",
    "fuzz_ipc_endpoints",
    "fuzz_intent_extras",
    # Compliance
    "diff_apk_versions",
    "map_privacy_compliance",
    "audit_sdk_permissions",
    "generate_sbom",
    # AI Code Intelligence
    "llm_reverse_engineer",
    "llm_vulnerability_scan",
    "predict_exploitability",
    "discover_hook_targets",
    # Adversarial
    "detect_emerging_threats",
    "detect_evasion_techniques",
    # APK Deep
    "analyze_smali_bytecode",
    "analyze_dex_deep",
    "detect_dynamic_code_loading",
    "analyze_gradle_security",
    "detect_implicit_intent_hijack",
    "analyze_shared_prefs",
    # Behavioral
    "android_behavioral_to_vector",
    "android_search_similar_behaviors",
    "android_yara_match_behavior",
    # Threat Intel
    "query_threat_intelligence",
    # v2加速工具 — 通用 (toolchain v2.0)
    "yara_x_scan",
    "llm_batch_analyze",
    "llm_cached_query",
    "auto_map_mitre_attack",
    "llm_deobfuscate_names",
    # Supply Chain
    "verify_supply_chain_provenance",
    "detect_dependency_confusion",
    "analyze_certificate_transparency",
    # Knowledge
    "manage_hook_knowledge",
    # APK Advanced (iter54)
    "identify_crypto_libraries",
    "detect_ollvm_obfuscation",
    "execute_verification_workflow",
    "query_apk_knowledge_base",
    "scan_supply_chain_vulnerabilities",
    "detect_enhanced_vulnerability_patterns",
    # KG Reasoning (iter53)
    "infer_attack_chains",
    "analyze_cross_domain_threats",
    "discover_multi_hop_exploits",
    "assess_finding_confidence",
    # Binary Fusion (iter53)
    "fuse_binary_analysis",
    "analyze_jni_bridge_security",
    # v0.3.8: Android Exploit Pipeline (attack surface in standard)
    "android_attack_surface_analysis",
}

# ============================================================
# DYNAMIC: 动态分析专用工具 (~20)
# ============================================================
DYNAMIC_TOOLS: Set[str] = {
    "connect_device_farm",
    "explore_ui_monkey",
    "run_full_dynamic_analysis",
    "execute_targeted_validation",
    "debug_with_gdb",
    "analyze_runtime_memory",
    "trace_execution_coverage",
    "analyze_runtime_behavior",
    "analyze_wallet_runtime",
    "forensic_sqlcipher",
    "orchestrate_frida_hooks",
    "correlate_static_dynamic",
    "adaptive_rasp_bypass",
    "deploy_stealth_hooks",
    "fingerprint_anti_analysis",
    "select_dynamic_strategy",
    # Sandbox & Engine (iter54)
    "submit_to_sandbox",
    "manage_emulator_snapshots",
    "run_dynamic_analysis_engine",
    "batch_analyze_apks",
    "orchestrate_ai_analysis",
}

# ============================================================
# BINARY: 二进制/Native分析工具 (~20)
# ============================================================
BINARY_TOOLS: Set[str] = {
    "init_binary_workspace",
    "analyze_binary_headers",
    "scan_binary_strings",
    "analyze_cross_component_chains",
    "deep_analyze_native_binary",
    "generate_binary_exploit",
    "analyze_elf_security",
    "analyze_pe_threats",
    "analyze_macho_security",
    "analyze_ios_app",
    "detect_binary_threats",
    "run_sandbox_analysis",
    "execute_symbolic_analysis",
    "run_afl_fuzzing",
    "analyze_native_packing",
    "map_deobfuscation_targets",
    "analyze_web3_contract",
    "verify_vulnerability",
    # Binary Fusion (iter53)
    "audit_pe_deep_security",
    "audit_macho_deep_security",
    # v1 R2优化工具 (toolchain v2.0)
    "r2_decompile_function",
    "r2_decompile_with_llm",
    "r2_binary_info_json",
    "r2_function_analysis",
    "r2_vulnerability_patterns",
    "lief_string_extraction",
    "lief_binary_headers",
    # v2加速工具 — 二进制分析 (toolchain v2.0)
    "llm_decompile_function",
    "llm_batch_decompile",
    "angr_optimized_analyze",
    "chunked_disassemble",
    "smda_analyze_binary",
    "smda_function_similarity",
    "analyze_binary_similarity",
    "parallel_function_analysis",
    "esil_explore_paths",
}

# ============================================================
# PENTEST: 渗透测试专用工具 (~15)
# ============================================================
PENTEST_TOOLS: Set[str] = {
    "reconstruct_and_correlate",
    "audit_server_source",
    "run_pentest_framework",
    "scan_cloud_config",
    "analyze_attack_chain",
    "score_endpoint_security",
    "score_rasp_effectiveness",
    "generate_forensic_report",
    "generate_pentest_report",
    "generate_executable_patch",
    "generate_sarif_report",
    "audit_masvs_full",
    "analyze_wallet_security",
    # v0.3.8: Android Exploit Pipeline
    "android_attack_surface_analysis",
    "android_auto_exploit",
    "validate_android_poc",
}

# ============================================================
# UNPACK: 脱壳专用工具 (~10)
# ============================================================
UNPACK_TOOLS: Set[str] = {
    "profile_packing_layers",
    "unpack_with_memory_dump",
    "extract_crypto_materials",
    "verify_findings_consensus",
    "analyze_flutter_framework",
}

# ============================================================
# AUDIT_HIGH_VALUE: 高价值审计工具 (~40)
# 高频触发、高风险的Android安全审计
# ============================================================
AUDIT_HIGH_VALUE: Set[str] = {
    # 权限与Provider
    "audit_content_provider_security",
    "analyze_permission_risk_combinations",
    "audit_custom_permissions",
    "audit_fileprovider_security",
    "audit_pending_intent_security",
    # 存储与加密
    "audit_keystore_security",
    "audit_keystore_crypto",
    "audit_shared_preferences_security",
    "audit_sqlite_security",
    "audit_insecure_data_storage",
    # 网络与通信
    "audit_network_security_config",
    "audit_tls_certificate_security",
    "audit_websocket_security",
    "audit_bluetooth_security",
    "audit_nfc_security",
    # 组件安全
    "audit_exported_service_security",
    "audit_broadcast_receivers",
    "detect_fragment_injection",
    "audit_notification_security",
    "audit_deeplink_security",
    "detect_task_hijacking",
    # 混淆与完整性
    "audit_proguard_config",
    "detect_apk_repackaging",
    "audit_hybrid_framework_security",
    "audit_android_hardening",
    "detect_intent_redirection",
    "audit_root_emulator_detection",
    # 认证与会话
    "audit_biometric_implementation",
    "audit_autofill_security",
    "audit_credential_manager_security",
    "audit_session_management_security",
    "audit_oauth_jwt_token_security",
    # Web / JS
    "audit_jsbridge_security",
    "detect_webview_js_interface_injection",
    "detect_webview_xss_injection",
    "audit_webview_cache_cookie_theft",
    # 高危漏洞
    "detect_race_conditions",
    "detect_tapjacking_overlay",
    "detect_code_injection_vectors",
    "audit_native_memory_safety",
    "detect_zip_path_traversal",
}

# ============================================================
# QUALITY: 质量保证工具 (~5)
# ============================================================
QUALITY_TOOLS: Set[str] = {
    "selftest_tools",
    "benchmark_tool_performance",
    "fuzz_tool_inputs",
    "run_mutation_tests",
    "evaluate_detection_accuracy",
    "check_license_compatibility",
    # v2加速工具 — 效率监控 (toolchain v2.0)
    "get_tool_efficiency_report",
}

# ============================================================
# IOS_TOOLS: iOS安全分析工具 (~5)
# ============================================================
IOS_TOOLS: Set[str] = {
    "scan_private_apis_static_ios",
    "assess_private_api_risk_ios",
    "generate_frida_hooks_ios",
    "trace_runtime_behavior_ios",
    "audit_macho_entitlements",
    "detect_gatekeeper_bypass",
}

# ============================================================
# WEB3_TOOLS: Web3/区块链审计工具 (~5)
# ============================================================
WEB3_TOOLS: Set[str] = {
    "parse_smart_contract",
    "trace_evm_execution",
    "debug_wasm_contract",
    "analyze_multi_chain",
    "detect_flash_loan_attack",
    "analyze_web3_contract",  # 已有
    # Web3 Deep (iter53)
    "analyze_multi_chain_security",
    "debug_contract_runtime",
    "simulate_transaction_flow",
    "analyze_evm_bytecode",
}

# ============================================================
# CLOUD_TOOLS: 云原生/容器安全工具 (~4)
# ============================================================
CLOUD_TOOLS: Set[str] = {
    "scan_cloud_native_security",
    "scan_container_dockerfile",
    "scan_cicd_pipeline",
    "detect_cloud_metadata_access",
    "scan_cloud_config",  # 已有
}

# ============================================================
# APK_DEEP_TOOLS: APK深度分析+绕过工具 (~5)
# ============================================================
APK_DEEP_TOOLS: Set[str] = {
    "run_detection_bypass",
    "deep_analyze_apk_internals",
    "detect_task_hijacking",
    "extract_apk_strings_deep",
    "analyze_enhanced_binary_v2",
    # v2加速工具 — APK (toolchain v2.0)
    "build_dex_method_index",
}

# ============================================================
# MASVS_DEEP_TOOLS: MASVS深度合规+PE行为分析 (~5)
# ============================================================
MASVS_DEEP_TOOLS: Set[str] = {
    "analyze_pe_encryption_behavior",
    "analyze_pe_network_behavior",
    "diff_binary_versions",
    "audit_masvs_crypto",
    "audit_masvs_network",
    # ELF/Protocol Deep (iter53)
    "analyze_elf_hardening",
    "detect_elf_rootkit_indicators",
    "scan_elf_supply_chain",
    "analyze_network_protocol_deep",
    "detect_crypto_implementation_flaws",
    "analyze_tls_configuration_deep",
}

# ============================================================
# 策略→工具集映射
# ============================================================
STRATEGY_TOOL_SETS = {
    "FAST_LINT": {
        # CI/CD快速门控: 最小集 (~25)
        "sets": [CORE_TOOLS],
        "include_all_audit": False,
    },
    "STANDARD_STATIC": {
        # 标准静态分析 (~140)
        "sets": [CORE_TOOLS, STANDARD_TOOLS, AUDIT_HIGH_VALUE, APK_DEEP_TOOLS],
        "include_all_audit": False,
    },
    "DEEP_UNPACK": {
        # 深度脱壳 (~130)
        "sets": [
            CORE_TOOLS,
            STANDARD_TOOLS,
            UNPACK_TOOLS,
            DYNAMIC_TOOLS,
            AUDIT_HIGH_VALUE,
            APK_DEEP_TOOLS,
        ],
        "include_all_audit": False,
    },
    "NATIVE_AUDIT": {
        # Native代码审计 (~130)
        "sets": [
            CORE_TOOLS,
            STANDARD_TOOLS,
            BINARY_TOOLS,
            AUDIT_HIGH_VALUE,
            MASVS_DEEP_TOOLS,
            QUALITY_TOOLS,
        ],
        "include_all_audit": False,
    },
    "DEOBFUSCATE_FIRST": {
        # 反混淆优先 (~125)
        "sets": [CORE_TOOLS, STANDARD_TOOLS, UNPACK_TOOLS, AUDIT_HIGH_VALUE, APK_DEEP_TOOLS],
        "include_all_audit": False,
    },
    "FINANCIAL_DEEP": {
        # 金融深度分析 (~195)
        "sets": [
            CORE_TOOLS,
            STANDARD_TOOLS,
            DYNAMIC_TOOLS,
            PENTEST_TOOLS,
            BINARY_TOOLS,
            AUDIT_HIGH_VALUE,
            QUALITY_TOOLS,
            WEB3_TOOLS,
            APK_DEEP_TOOLS,
            MASVS_DEEP_TOOLS,
        ],
        "include_all_audit": False,
    },
    "FULL_PENTEST": {
        # 全栈渗透: 全量工具 (all)
        "sets": [],  # 特殊处理: 包含所有工具
        "include_all_audit": True,
    },
    "MASSIVE_APP": {
        # 巨型APP分治: 核心+标准 (~110)
        "sets": [CORE_TOOLS, STANDARD_TOOLS, AUDIT_HIGH_VALUE, APK_DEEP_TOOLS],
        "include_all_audit": False,
    },
    "BINARY_STATIC": {
        # 通用二进制: Binary为主 (~80)
        "sets": [CORE_TOOLS, BINARY_TOOLS, STANDARD_TOOLS, MASVS_DEEP_TOOLS, QUALITY_TOOLS],
        "include_all_audit": False,
    },
    # ---- 新增策略 ----
    "IOS_SECURITY": {
        # iOS安全审计 (~100)
        "sets": [
            CORE_TOOLS,
            STANDARD_TOOLS,
            IOS_TOOLS,
            BINARY_TOOLS,
            MASVS_DEEP_TOOLS,
            QUALITY_TOOLS,
        ],
        "include_all_audit": False,
    },
    "WEB3_AUDIT": {
        # Web3/区块链安全审计 (~100)
        "sets": [CORE_TOOLS, STANDARD_TOOLS, WEB3_TOOLS, BINARY_TOOLS, PENTEST_TOOLS],
        "include_all_audit": False,
    },
    "CLOUD_NATIVE": {
        # 云原生安全扫描 (~90)
        "sets": [CORE_TOOLS, STANDARD_TOOLS, CLOUD_TOOLS, PENTEST_TOOLS],
        "include_all_audit": False,
    },
    "FULL_SCAN": {
        # 确定性全量扫描 — 不经LLM, 直接执行所有适用工具
        # 由 full_scan.py sentinel_full_scan() 处理
        "sets": [],
        "include_all_audit": True,
    },
}


def get_tools_for_strategy(
    strategy: str,
    all_tools: List,
    extra_tool_names: Optional[Set[str]] = None,
) -> List:
    """根据策略过滤工具列表。

    Args:
        strategy: 分析策略名称 (9种之一)
        all_tools: 所有可用工具列表 (from get_all_tools())
        extra_tool_names: 额外要包含的工具名称 (可选)

    Returns:
        过滤后的工具列表
    """
    config = STRATEGY_TOOL_SETS.get(strategy)

    # 未知策略或FULL_PENTEST → 返回全部
    if config is None or config.get("include_all_audit"):
        logger.info(f"[ToolFilter] 策略 {strategy}: 使用全部 {len(all_tools)} 个工具")
        return all_tools

    # 合并所有配置的工具集
    allowed_names: Set[str] = set()
    for tool_set in config["sets"]:
        allowed_names |= tool_set

    # 添加额外工具
    if extra_tool_names:
        allowed_names |= extra_tool_names

    # 过滤
    filtered = [
        t for t in all_tools if getattr(t, "name", getattr(t, "__tool_name__", "")) in allowed_names
    ]

    logger.info(
        f"[ToolFilter] 策略 {strategy}: {len(filtered)}/{len(all_tools)} 工具 "
        f"(节省 {len(all_tools) - len(filtered)} 个工具的schema上下文)"
    )

    return filtered


def get_strategy_tool_count(strategy: str, total_tools: int = 0) -> int:
    """获取策略对应的工具数量估算。"""
    config = STRATEGY_TOOL_SETS.get(strategy)
    if config is None or config.get("include_all_audit"):
        return total_tools or 450  # 全量(动态)

    total = set()
    for tool_set in config["sets"]:
        total |= tool_set
    return len(total)


def list_strategies() -> List[str]:
    """列出所有可用策略名称。"""
    return sorted(STRATEGY_TOOL_SETS.keys())


# Phase 16: ToolRetriever singleton — 避免每次调用重建索引(8s)
_RETRIEVER_CACHE = None
_RETRIEVER_TOOL_COUNT = 0


def get_tools_with_retriever(
    strategy: str,
    all_tools: List,
    query: str = "",
    top_k: int = 30,
    extra_tool_names: Optional[Set[str]] = None,
    _retriever: Optional[Any] = None,
) -> List:
    """ToolRetriever增强的工具选择 (Phase 16).

    混合模式: 硬编码基础集 ∪ ToolRetriever动态检索结果。
    硬编码集保证核心工具不遗漏, ToolRetriever根据分析目标补充精准工具。

    Args:
        strategy: 分析策略名称
        all_tools: 所有可用工具列表
        query: 分析查询描述 (如 "APK SSL证书验证漏洞")
        top_k: ToolRetriever返回的最大工具数
        extra_tool_names: 额外要包含的工具名称
        _retriever: 注入的ToolRetriever实例 (测试用)

    Returns:
        过滤后的工具列表 (硬编码基础集 + 检索增强)
    """
    # 1. 硬编码基础集
    base_tools = get_tools_for_strategy(strategy, all_tools, extra_tool_names)
    base_names = {getattr(t, "name", getattr(t, "__tool_name__", "")) for t in base_tools}

    if not query:
        return base_tools

    # 2. ToolRetriever动态检索
    try:
        global _RETRIEVER_CACHE, _RETRIEVER_TOOL_COUNT
        if _retriever is None:
            # Phase 16: 启用向量搜索 + singleton缓存(避免每次8s重建)
            if _RETRIEVER_CACHE is not None and _RETRIEVER_TOOL_COUNT == len(all_tools):
                _retriever = _RETRIEVER_CACHE
            else:
                from .tool_retriever import ToolRetriever

                _retriever = ToolRetriever(use_vector=True)
                _retriever.build_index(all_tools)
                _RETRIEVER_CACHE = _retriever
                _RETRIEVER_TOOL_COUNT = len(all_tools)

        retrieved_names = set(
            _retriever.retrieve_tool_names(
                query,
                top_k=top_k,
                required_tools=extra_tool_names,
            )
        )
    except BaseException as e:
        logger.warning("[ToolFilter] ToolRetriever failed, using base set: %s", e)
        return base_tools

    # 3. 合并: 基础集 ∪ 检索结果
    merged_names = base_names | retrieved_names
    all_tool_map = {getattr(t, "name", getattr(t, "__tool_name__", "")): t for t in all_tools}
    merged = [all_tool_map[n] for n in merged_names if n in all_tool_map]

    logger.info(
        "[ToolFilter] 策略 %s + Retriever: %d基础 + %d检索 = %d合并 (新增 %d 个检索工具)",
        strategy,
        len(base_names),
        len(retrieved_names),
        len(merged),
        len(retrieved_names - base_names),
    )
    return merged
