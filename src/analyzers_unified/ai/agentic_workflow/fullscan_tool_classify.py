"""工具分类 + 参数填充 + 超时计算 + 设备运行时默认（base 层） — 从 full_scan.py 拆分（T6 续，Cycle 9）。

原文件: full_scan.py（3232 行）→ 拆分为 6 个 ≤1500 行子模块（分层 import，无循环依赖）。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


"""
Deterministic Full-Scan Engine — 确定性全量工具扫描引擎
========================================================

解决问题: LLM驱动的ReAct循环只能使用~29个工具(656工具schema淹没LLM注意力)
方案: 确定性执行所有适用工具, 不依赖LLM选择

工具参数分布 (从args_schema分析):
- 328 tools: 只需 apk_path
- 104 tools: 无必填参数
- 14 tools: 需要 workspace_path
- 26 tools: 需要 binary_path
- 52 tools: 需要其他参数 (file_path, ipa_path, etc.)

执行阶段:
- Stage 0 (Bootstrap): init_workspace, generate_apk_profile, verify_apk_signature
- Stage 1 (Decompile): decompile_apk, detect_packer
- Stage 2 (Mass Scan): 所有 apk_path-only + no-required-params 工具 (并行)
- Stage 3 (Workspace): workspace_path 依赖工具
- Stage 4 (Binary): binary_path 工具 (用APK内的.so)
- Stage 5 (Reporting): generate_report, generate_executive_summary
"""

import asyncio
import json
import logging
import os
import resource
import threading
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

# ============================================================
# 配置常量
# ============================================================

# 并发控制
# NOTE: ThreadPoolExecutor线程不可被asyncio.wait_for真正取消
# 所以并发数不宜过高, 否则长时间运行的线程会饱和CPU
# 2026-11-01 (C2-T5+R2 裁决): 默认 4→8 — 大样本基准 (39MB APK) 实测 -69.4%
# (4并发 median 4535s vs 8并发 1388s, TARGET_MET); 小样本 -2.6% 是串行段占比假象。
# RSS 不随并发恶化 (4/8 并发峰值相同 11530MB)。
# 回滚 = 改回 env var 旧值重启 (stage 边界执行, 非中途)。
MAX_CONCURRENT_TOOLS = int(
    os.environ.get("SENTINEL_MAX_CONCURRENT_TOOLS", "8")
)  # 同时执行的最大工具数
TOOL_TIMEOUT = 60  # 单工具超时(秒)
BATCH_SIZE = 16  # 每批并行工具数(信号量控制实际并发)
# 阶段总超时 (秒) - 防止整个阶段卡死
STAGE_TOTAL_TIMEOUT = 1800  # 30分钟, 超过则中止当前阶段剩余工具
# 单工具强制终止超时 (秒) - 超时后标记failed并继续
FORCE_KILL_TIMEOUT = 120
# Stage 4 二进制阶段最多扫描的 .so 数 (解除单 .so 限制; 上限防 N×工具运行成本失控)
MAX_BINARY_TARGETS = 3

# 重工具列表 — 基于Alipay 220MB APK全量扫描实测数据 (2026-03-18)
# 这些工具需要更长超时, 因为处理大APK时CPU密集
HEAVY_TOOLS: Dict[str, float] = {
    "jadx_decompile_source": 600,  # 反编译(406s@220MB)
    "r2_binary_info_json": 400,  # radare2分析(245s@220MB)
    "r2_native_deep_analyze": 300,  # radare2深度(180s@220MB)
    "esil_explore_paths": 200,  # ESIL符号执行(100s@220MB)
    "analyze_cryptoscope": 120,  # 加密分析(57s@220MB, +6GB RAM)
    "decompile_apk": 600,  # APK反编译(可能很慢)
    # 2026-11-01 (C2-T5 2LLM 核验后补充): 大样本基准实测 120s 截断的工具
    # (F4 证据: 72 次超时, findings 非确定性根因 — 慢 run 384 vs 快 run 815)
    "analyze_native_libs": 300,  # 原生库分析(5次超时@39MB样本)
    "scan_single_apk_batch": 300,  # APK批量扫描(4次超时)
    "angr_vsa_run": 400,  # angr VSA(2次超时)
    "angr_vfg_analyze": 400,  # angr VFG(2次超时)
    "vuln_yara_generate": 240,  # YARA规则生成
    "verify_cert_pinning": 240,  # 证书锁定验证
    "trace_dynamic_dex_loading": 240,  # 动态DEX加载追踪
    "test_ssl_bypass": 240,  # SSL绕过测试
    "symbolic_rule_refine": 300,  # 符号规则精化
    "symbolic_detect_use_after_free": 300,  # UAF符号检测
    "crypto_protocol_hunter": 240,  # 加密协议狩猎
    # 2026-11-28 (cycle 21 F6): scenario ELF 全链路实测 (certus-runtime 51MB
    # aarch64, /tmp/cycle20_elf_scan) 16 工具 60s 超时。init_binary_workspace
    # 实际 275.8s 完成 (+841MB) — 60s 截断丢弃了已完成 90% 的工作。
    # 大 ELF 下 angr/symbolic/反汇编系工具按实测耗时分级:
    "init_binary_workspace": 300,  # 二进制工作区初始化(275.8s@51MB ELF)
    "analyze_elf_security": 240,  # ELF 安全分析
    "analyze_pe_threats": 240,  # PE 威胁分析(跨格式复用路径)
    "analyze_business_logic": 240,  # 业务逻辑分析
    "detect_binary_threats": 240,  # 二进制威胁检测
    "chunked_disassemble": 300,  # 分块反汇编(51MB 全量)
    "emulate_binary": 300,  # 二进制仿真
    "angr_backward_slice": 240,  # angr 反向切片
    "angr_ddg_build": 240,  # angr DDG 构建
    "angr_optimized_analyze": 240,  # angr 优化分析
    "angr_resolve_indirect_calls": 240,  # angr 间接调用解析
    "execute_symbolic_analysis": 240,  # 符号执行
    "symbolic_detect_buffer_overflow": 240,  # 符号缓冲区溢出检测
    "symbolic_detect_format_string": 240,  # 符号格式串检测
    "symbolic_detect_integer_overflow": 240,  # 符号整数溢出检测
    "symbolic_detect_null_pointer": 240,  # 符号空指针检测
}

# 内存告警阈值
MEMORY_WARNING_MB = 4096  # 单工具内存超过4GB时告警

# Bootstrap工具 (Stage 0, 串行执行, 产出上下文)
BOOTSTRAP_TOOLS = [
    "init_workspace",
    "generate_apk_profile",
    "verify_apk_signature",
]

# Decompile工具 (Stage 1, 串行执行, 产出上下文)
DECOMPILE_TOOLS = [
    "decompile_apk",
    "detect_packer",
    "classify_obfuscation_level",
    "enumerate_protections",
]

# 报告工具 (Stage 5, 串行执行, 需要前面所有结果)
REPORTING_TOOLS = [
    "fuse_findings",
    "synthesize_attack_paths",
    "cross_validate_findings",
    "generate_report",
    "generate_executive_summary",
    "generate_pentest_report",
    "generate_sarif_report",
    "generate_forensic_report",
    "persist_to_knowledge_graph",
    # value-chain 修复: 以下 2 工具自采集 ArtifactRegistry (audit_masvs_full: find_all();
    # generate_narrative_report: find('fuse_findings')), 此前误分类到 Stage 2 mass_scan → 在
    # 空 registry 上跑产空报告 (MASVS 8-类合规评分/narrative kill-chain 全空)。移 Stage 5 后读
    # 完整分析数据。(generate_templated_report 靠 findings 参数, 无 context 注入, 不移=避免假修复)
    "audit_masvs_full",
    "generate_narrative_report",
]

# 生产者映射: 工具名 → {输出键: 上下文键}
# 基于实际工具返回值分析 (tools_core_apk.py)
PRODUCER_MAP: Dict[str, Dict[str, str]] = {
    "init_workspace": {
        "workspace_path": "workspace_path",
        "package_name": "package_name",
    },
    "generate_apk_profile": {
        "package_name": "package_name",
        "target_sdk": "target_sdk",
        "min_sdk": "min_sdk",
    },
    "decompile_apk": {
        "output_dir": "decompiled_path",
        "manifest_path": "manifest_path",
        "dex_dir": "dex_path",
    },
    "detect_packer": {
        "packer_name": "packer_name",
        "is_packed": "is_packed",
    },
}


def _calculate_timeout(apk_path: str, base_timeout: float) -> float:
    """根据APK大小动态计算超时。"""
    try:
        size_mb = os.path.getsize(apk_path) / (1024 * 1024)
    except OSError:
        return base_timeout
    if size_mb < 50:
        return base_timeout
    elif size_mb < 150:
        return base_timeout * 1.5
    else:
        return base_timeout * 2.0 + (size_mb - 150) * 0.5


# APK格式排除集 (复用nodes.py的定义)
# C2 (2026-10-31): 非 APK 输入 (elf/pe/macho) 时排除 APK/Android 专属工具。
# 根因: execute_auto_unpack 在 ELF 输入上运行时, 方案D 策略A 会把跨扫描累积的
# /tmp/sentinel_decompile_cache 全部读入内存 (无界字符串拼接) — 实测 +6.2GB
# (baseline_v1: aarch64_bti.elf rss_delta=6365.9MB, 元凶 execute_auto_unpack)。
# C2 (2026-10-31, T2c 核验后扩充): 非 APK 输入 (elf/pe/macho) 时排除 APK/Android
# 专属工具 (94 个, 全部经注册表验证存在)。
# 根因: execute_auto_unpack 在 ELF 输入上运行时, 方案D 策略A 会把跨扫描累积的
# /tmp/sentinel_decompile_cache 全部读入内存 (无界字符串拼接) — 实测 +6.2GB
# (baseline_v1: aarch64_bti.elf rss_delta=6365.9MB, 元凶 execute_auto_unpack)。
NON_APK_FORMAT_EXCLUSIONS: frozenset = frozenset(
    {
        "agent_analyze_apk",
        "ai_analyze_apk",
        "analyze_account_security",
        "analyze_android_permissions",
        "analyze_apk_business_logic",
        "analyze_apk_dynamically",
        "analyze_apk_mobsf",
        "analyze_apk_with_aapt",
        "analyze_dex",
        "analyze_dex_deep",
        "analyze_ipc_attack_surface",
        "analyze_wallet_runtime",
        "android_attack_surface_analysis",
        "android_auto_exploit",
        "android_behavioral_to_vector",
        "android_search_similar_behaviors",
        "android_yara_match_behavior",
        "assess_apk_risk_bypass",
        "audit_adb_backup_extraction",
        "audit_android_hardening",
        "audit_android_tv_leanback_abuse",
        "audit_apk_signature_scheme",
        "audit_external_dex_dynamic_loading",
        "audit_root_emulator_detection",
        "audit_system_ui_statusbar_abuse",
        "audit_webview_bridge",
        "audit_webview_cache_cookie_theft",
        "audit_webview_remote_debugging",
        "audit_webview_security",
        "batch_analyze_apks",
        "batch_scan_apks",
        "build_dex_method_index",
        "bypass_vm_detection",
        "carve_dex_from_dump",
        "check_apk_engines",
        "check_apkid_engine",
        "collect_apk_samples",
        "decompile_apk",
        "deep_analyze_apk_internals",
        "deobfuscate_dexguard",
        "detect_adb_wireless_debug_abuse",
        "detect_apk_in_so_shell",
        "detect_apk_repackaging",
        "detect_apk_signature_schemes",
        "detect_binder_ipc_race_risks",
        "detect_cloud_baas_security",
        "detect_emulator_evidence",
        "detect_multidex_class_shadow_risks",
        "detect_packer",
        "detect_tapjacking",
        "detect_tapjacking_overlay",
        "detect_webview_js_interface_injection",
        "detect_webview_xss_injection",
        "dex_taint_flows",
        "diff_apk_versions",
        "execute_auto_unpack",
        "execute_frida_dynamic",
        "explore_ui_monkey",
        "extract_apk_strings",
        "extract_apk_strings_deep",
        "frida_hook_execute",
        "fuzz_ipc_endpoints",
        "generate_anti_detection_bypass",
        "generate_apk_profile",
        "generate_frida_script",
        "get_apk_analysis_defaults",
        "get_apk_models_info",
        "get_apk_prefilter_info",
        "get_apk_tracker_info",
        "get_llm_ui_driver_info",
        "hook_crypto_runtime",
        "install_apk_on_device",
        "manage_emulator_snapshots",
        "map_dex_aop_hooks",
        "orchestrate_frida_hooks",
        "orchestrate_recursive_unpacking",
        "query_apk_knowledge_base",
        "run_full_dynamic_analysis",
        "run_webview_probe",
        "scan_apk_rules",
        "scan_apk_source_sast",
        "scan_apk_with_gitleaks",
        "scan_apk_with_semgrep",
        "scan_apkleaks_rules",
        "scan_single_apk_batch",
        "test_apk_account_security",
        "trace_dynamic_dex_loading",
        "track_hotfix_downloads",
        "uninstall_apk_from_device",
        "unpack_with_memory_dump",
        "validate_android_poc",
        "verify_apk_signature",
        "verify_cert_pinning",
        "verify_local_ipc_poc",
        "analyze_anti_frida_timing",
        "analyze_backup_config",
        "analyze_biometric_auth_hookability",
        "analyze_masvs_code",
        "analyze_masvs_platform",
        "analyze_miniprogram_engine",
        "analyze_permission_risk_combinations",
        "analyze_risk_sdk_fingerprint",
        "analyze_runtime_permission_abuse",
        "analyze_ucb_shell_control",
        "anti_detection_iterate",
        "audit_account_manager_security",
        "audit_activity_embedding_security",
        "audit_activity_manager_security",
        "audit_adaptive_icon_phishing",
        "audit_api_abuse_rate_bypass",
        "audit_api_security_misconfig",
        "audit_api_token_security",
        "audit_app_cloning_identity",
        "audit_app_component_factory",
        "audit_app_search_security",
        "audit_app_startup_security",
        "audit_appops_security",
        "audit_art_class_verification_bypass",
        "audit_autofill_security",
        "audit_automotive_car_service",
        "audit_background_scheduler_security",
        "audit_backup_security",
        "audit_binder_security",
        "audit_blob_store_security",
        "audit_broadcast_receivers",
        "audit_build_config_exposure",
        "audit_build_config_security",
        "audit_certificate_transparency",
        "audit_code_tamper_integrity",
        "audit_companion_device_security",
        "audit_compose_input_security",
        "audit_connectivity_diagnostics",
        "audit_content_capture_security",
        "audit_contentresolver_security",
        "audit_coroutine_thread_security",
        "audit_crash_reporting_security",
        "audit_credential_manager_security",
        "audit_credential_rotation_hygiene",
        "audit_cross_profile_security",
        "audit_crossplatform_bridge_security",
        "audit_custom_permissions",
        "audit_custom_tabs_security",
        "audit_data_binding_security",
        "audit_data_retention_deletion",
        "audit_decompression_xxe_attacks",
        "audit_dependency_injection_security",
        "audit_device_admin_mdm_abuse",
        "audit_device_fingerprinting_tracking",
        "audit_device_policy_security",
        "audit_documents_provider_security",
        "audit_download_manager_security",
        "audit_dream_service_security",
        "audit_dropbox_manager_security",
        "audit_dynamic_class_loading",
        "audit_dynamic_feature_security",
        "audit_dynamic_shortcut_security",
        "audit_dynamic_theming_fingerprint",
        "audit_emoji_font_security",
        "audit_error_handling_leaks",
        "audit_exit_info_leak",
        "audit_exported_service_security",
        "audit_fileprovider_security",
        "audit_firmware_verified_boot",
        "audit_foreground_service_types",
        "audit_game_manager_security",
        "audit_gesture_navigation_hijacking",
        "audit_health_connect_security",
        "audit_hybrid_framework_security",
        "audit_ime_behavior_profiling",
        "audit_inapp_billing_security",
        "audit_input_method_security",
        "audit_insecure_data_storage",
        "audit_install_session_hijacking",
        "audit_jetpack_compose_security",
        "audit_jsbridge_security",
        "audit_keychain_security",
        "audit_keyguard_lock_security",
        "audit_keystore_crypto",
        "audit_keystore_security",
        "audit_kotlin_multiplatform_security",
        "audit_kotlin_safety_patterns",
        "audit_logging_security",
        "audit_media_drm_protection",
        "audit_media_playback_hijacking",
        "audit_media_projection_security",
        "audit_media_session_security",
        "audit_mediacodec_security",
        "audit_memory_safety_config",
        "audit_network_security_config",
        "audit_notification_abuse",
        "audit_notification_bubbles",
        "audit_notification_listener_security",
        "audit_notification_security",
        "audit_oauth_jwt_token_security",
        "audit_obfuscation_quality",
        "audit_ondevice_ml_security",
        "audit_overlay_attack_security",
        "audit_package_installer_security",
        "audit_parental_restriction_bypass",
        "audit_pending_intent_security",
        "audit_permission_over_request",
        "audit_photo_picker_media_security",
        "audit_pip_multiwindow_leakage",
        "audit_power_manager_security",
        "audit_print_service_security",
        "audit_process_death_state_security",
        "audit_process_isolation_shareduid",
        "audit_proguard_config",
        "audit_pwa_service_worker_security",
        "audit_rate_limiting_bruteforce",
        "audit_reflection_proxy_security",
        "audit_remoteviews_widget_injection",
        "audit_resource_overlay_rro_abuse",
        "audit_restrictions_manager_security",
        "audit_role_manager_security",
        "audit_saf_permission_escalation",
        "audit_screen_capture_protection",
        "audit_screen_overlay_attacks",
        "audit_sdk_permissions",
        "audit_security_provider",
        "audit_sensor_covert_channels",
        "audit_sensor_privacy_security",
        "audit_session_management_security",
        "audit_settings_write_security",
        "audit_shared_preferences_security",
        "audit_slice_provider_security",
        "audit_speech_security",
        "audit_sqlite_security",
        "audit_storage_stats_leak",
        "audit_supply_chain_sdk",
        "audit_telecom_security",
        "audit_tile_service_abuse",
        "audit_tls_certificate_security",
        "audit_trust_agent_security",
        "audit_unicode_bidi_security",
        "audit_uri_scheme_security",
        "audit_usage_stats_security",
        "audit_usb_security",
        "audit_uwb_ranging_security",
        "audit_viewmodel_stateflow_security",
        "audit_vpn_service_security",
        "audit_wallpaper_service_security",
        "audit_wasm_security",
        "audit_websocket_security",
        "audit_widget_security",
        "audit_wifi_p2p_security",
        "audit_work_profile_security",
        "audit_xml_injection_security",
        "compare_supply_chain_signatures",
        "decrypt_obfuscated_strings",
        "detect_animation_resource_dos",
        "detect_api_rate_abuse_risks",
        "detect_app_cloning_firmware",
        "detect_app_cloning_risks",
        "detect_app_protocol",
        "detect_biometric_bypass",
        "detect_boot_persistence_directboot",
        "detect_bytecode_vm_engine",
        "detect_clipboard_exfiltration",
        "detect_clipboard_keylogging_abuse",
        "detect_cloud_sync_data_leak",
        "detect_code_injection_vectors",
        "detect_config_leak_risks",
        "detect_coroutine_scope_leak",
        "detect_custom_tls_protocol",
        "detect_data_leakage",
        "detect_deepfake_ai_content_risks",
        "detect_dns_hijacking_abuse",
        "detect_fcm_push_notification_abuse",
        "detect_fragment_injection",
        "detect_game_cheat_risks",
        "detect_gm_crypto_usage",
        "detect_grpc_mqtt_protocol_risks",
        "detect_hibernation_bypass",
        "detect_hotpatch_framework",
        "detect_insecure_deserialization",
        "detect_instrumentation_test_abuse",
        "detect_intent_redirection",
        "detect_locale_exploitation",
        "detect_logic_bomb_killswitch",
        "detect_manifest_placeholder_injection",
        "detect_mfa_weakness",
        "detect_nearby_share_exploitation",
        "detect_notification_channel_bypass",
        "detect_notification_content_leak",
        "detect_payment_fraud_risks",
        "detect_play_integrity_bypass",
        "detect_privacy_violations",
        "detect_race_conditions",
        "detect_redos_risks",
        "detect_renderscript_gpu_abuse",
        "detect_runtime_hook_framework",
        "detect_security_sdk",
        "detect_sensitive_logging_leakage",
        "detect_shared_memory_selinux_escape",
        "detect_side_channel_risks",
        "detect_sim_toolkit_ril_abuse",
        "detect_sms_ussd_interception",
        "detect_social_engineering_risks",
        "detect_sql_content_resolver_injection",
        "detect_strictmode_anr_abuse",
        "detect_testonly_flag_abuse",
        "detect_text_classifier_abuse",
        "detect_thermal_battery_sidechannel",
        "detect_third_party_sdk_trackers",
        "detect_tls_protocol_downgrade",
        "detect_weak_cryptography_usage",
        "detect_webrtc_data_leaks",
        "detect_wechat_protocol",
        "detect_wifi_security_risks",
        "detect_zip_path_traversal",
        "detect_zip_path_traversal_cert",
        "detect_zip_slip_archive_risks",
        "enumerate_protections",
        "extract_crypto_materials",
        "extract_database_decrypt",
        "fingerprint_anti_analysis",
        "generate_custom_decryptor",
        "generate_sbom",
        "init_workspace",
        "map_deobfuscation_targets",
        "profile_packing_layers",
        "scan_developer_info_leaks",
        "scan_hardcoded_secrets",
        "scan_log_data_leakage",
        "scan_resource_secrets",
        "score_endpoint_security",
        "trace_api_calls",
        "trace_sensitive_dataflow",
    }
)

# 会重新进入整条流水线的工具：它们不是「分析这个 APK」，而是「再跑一次全量扫描」。
# `scan_single_apk_batch` 内部就是 `asyncio.run(sentinel_full_scan(...))`，一旦被分进
# mass_scan 就变成自递归：一次扫描嵌套 16 层、每层在 worker 线程里另起 event loop、抢同一个
# 线程池，外层 215 个工具全部 30s 超时（实测 /tmp/fullscan_par.log）。扫描永远跑不完，
# 而现象只是「很慢」——所以既排除工具，也在入口加护栏。
PIPELINE_REENTRY_TOOLS: frozenset = frozenset(
    {
        "scan_single_apk_batch",
        "batch_scan_apks",
        "sentinel_full_scan",
        "sentinel_analyze",
        "run_full_scan",
    }
)

# 观测用：最近一次分类里因重入被排除的工具名（空列表 = 这次没遇到）。
REENTRY_SKIPPED: list[str] = []

# 进行中的扫描 (线程, 绝对路径) → 深度。用于拒绝嵌套调用。
_INFLIGHT_SCANS: dict[tuple[int, str], int] = {}

APK_FORMAT_EXCLUSIONS: frozenset = frozenset(
    {
        # iOS/Mach-O
        "analyze_ios_app",
        "analyze_ios_ml_anomaly",
        "analyze_ios_sandbox",
        "analyze_macho_security",
        "assess_private_api_risk_ios",
        "audit_macho_deep_security",
        "audit_macho_entitlements",
        "detect_gatekeeper_bypass",
        "generate_frida_hooks_ios",
        "generate_ios_report",
        "scan_private_apis_static_ios",
        "trace_runtime_behavior_ios",
        # PE
        "analyze_pe_encryption_behavior",
        "analyze_pe_network_behavior",
        "analyze_pe_threats",
        "audit_pe_deep_security",
        # ELF-only (these expect raw ELF binaries, not APK archives)
        "analyze_elf_security",
        "analyze_binary_headers",
        "init_binary_workspace",
        "lief_binary_headers",
        "lief_string_extraction",
        "analyze_runtime_memory",
        "debug_with_gdb",
        "trace_execution_coverage",
        "detect_integer_overflow",
        "smda_analyze_binary",
        "scan_binary_strings",  # needs binary file path, not APK
        "execute_symbolic_analysis",  # needs ELF binary, not APK
        "angr_optimized_analyze",  # needs ELF binary, not APK
        # Web3/Blockchain
        "analyze_evm_bytecode",
        "analyze_web3_contract",
        "detect_flash_loan_attack",
        "detect_flash_loan_attack_patterns",
        "parse_smart_contract",
        "trace_evm_execution",
        # Cloud-native
        "detect_cloud_metadata_access",
        "scan_cicd_pipeline",
        "scan_cloud_native_security",
        "scan_container_dockerfile",
        "scan_cloud_config",
    }
)

# 需要外部设备/服务的工具 (无设备时skip)
DEVICE_REQUIRED_TOOLS: frozenset = frozenset(
    {
        "connect_device_farm",
        "explore_ui_monkey",
        "execute_targeted_validation",
        "run_full_dynamic_analysis",
        "execute_frida_dynamic",
        "deploy_stealth_hooks",
        "orchestrate_frida_hooks",
        "adaptive_rasp_bypass",
        "manage_emulator_snapshots",
        "setup_physical_device_session",
        "teardown_physical_device_session",
        "probe_certus_early_attach",
        "rasp_bypass_iterate",
        "scan_heap_secrets",
        "scan_runtime_credentials",
        "audit_risk_control_hooks",
    }
)

FULLSCAN_DEVICE_RUNTIME_DEFAULTS: Dict[str, Dict[str, Any]] = {
    # Device-stage defaults request real runtime proof instead of leaving these
    # tools in generation-only mode. launch_mode=auto uses plan_live_inject:
    # TracerPid occupied → spawn + talsec_guard; running TracerPid=0 → PID
    # attach (seccomp-filtered apps still avoid spawn SIGSYS); not running → spawn.
    "audit_risk_control_hooks": {
        "execute_runtime": True,
        "runtime_wait_seconds": 8.0,
        "launch_mode": "auto",
    },
    "scan_heap_secrets": {
        "launch_mode": "auto",
    },
    "scan_runtime_credentials": {
        "execute_runtime": True,
        "runtime_wait_seconds": 12.0,
        "launch_mode": "auto",
    },
}

SAFE_SCAN_CONTEXT_KEYS: frozenset = frozenset(
    {
        "device_serial",
        "package_name",
        "target_package",
        "execute_runtime",
        "runtime_wait_seconds",
        "launch_mode",
        "scan_scope",
        "patterns",
        "max_results",
        "fullscan_device_runtime",
    }
)

# 参数无法自动填充的工具 (合理的skip, 不计入失败)
EXPECTED_SKIP_TOOLS: frozenset = frozenset(
    {
        "validate_android_poc",  # 需要 poc_script
        "assess_and_generate_poc",  # 需要 vulnerability_type
        "verify_local_ipc_poc",  # 需要 poc_id
        "generate_binary_exploit",  # 需要 target_library
        "batch_analyze_apks",  # 需要 apk_paths (多APK批处理)
        "decrypt_c2_traffic",
        "analyze_jadx_callgraph_security",
        "decrypt_database_extract",
        "probe_server_endpoints",
        "auto_crypto_decrypt",
        "fetch_artifact",
        "deobfuscate_dexguard",
        "bypass_vm_detection",
        "detect_app_anomaly",
        "analyze_binary_advanced",
        "analyze_keygen_mechanism",
        "r2_decompile_with_llm",
        "collect_apk_samples",
        "memscan_key_verify",  # 需要上游候选key/ciphertext, 不可盲填
    }
)


# ============================================================
# 数据结构
# ============================================================


@dataclass
class ToolResult:
    """单个工具执行结果"""

    tool_name: str
    status: str  # "success" | "failed" | "skipped" | "timeout"
    stage: int
    duration: float = 0.0
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    skip_reason: Optional[str] = None
    memory_mb: float = 0.0


@dataclass
class FullScanReport:
    """全量扫描报告"""

    apk_path: str
    start_time: float = 0.0
    end_time: float = 0.0
    total_tools: int = 0
    executed: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    timed_out: int = 0
    # C2-T5 任务3: 超时工具清单 — 使 findings 非确定性可见
    # (慢 run 384 vs 快 run 815 的根因 = 超时截断, 从静默丢失变为可见差异)
    timed_out_tools: list = field(default_factory=list)
    results: Dict[str, ToolResult] = field(default_factory=dict)
    stage_durations: Dict[int, float] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    findings_summary: Dict[str, int] = field(default_factory=dict)
    # F9 (cycle 21): 统一 findings 列表 — 与 findings_unified.json 同源,
    # 供调用方直接访问（此前对象模型无 findings 属性, CLI 脚本报
    # AttributeError; findings 只在磁盘文件, 对象与报告不一致）。
    findings: list = field(default_factory=list)
    # 拒绝/中止原因。空字符串 = 真的跑完了；0 工具也必须是显式状态，不能靠默认值装正常。
    error: str = ""

    def add_result(self, result: ToolResult) -> None:
        self.results[result.tool_name] = result
        if result.status == "success":
            self.succeeded += 1
        elif result.status == "failed":
            self.failed += 1
        elif result.status == "skipped":
            self.skipped += 1
        elif result.status == "timeout":
            self.timed_out += 1
            self.timed_out_tools.append(result.tool_name)
        self.executed += 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "apk_path": self.apk_path,
            "scan_time": {
                "start": self.start_time,
                "end": self.end_time,
                "duration_seconds": round(self.end_time - self.start_time, 1),
            },
            "coverage": {
                "total_tools": self.total_tools,
                "executed": self.executed,
                "succeeded": self.succeeded,
                "failed": self.failed,
                "skipped": self.skipped,
                "timed_out": self.timed_out,
                "timed_out_tools": sorted(self.timed_out_tools),
                "coverage_pct": round(self.executed / max(self.total_tools, 1) * 100, 1),
                "success_rate_pct": round(self.succeeded / max(self.executed, 1) * 100, 1),
            },
            "stage_durations": {f"stage_{k}": round(v, 1) for k, v in self.stage_durations.items()},
            "findings_summary": self.findings_summary,
            "tool_results": {
                name: {
                    "status": r.status,
                    "stage": r.stage,
                    "duration": round(r.duration, 2),
                    "error": r.error,
                    "skip_reason": r.skip_reason,
                    "has_data": r.data is not None,
                }
                for name, r in self.results.items()
            },
        }


# ============================================================
# 工具分类器
# ============================================================


def classify_tools(
    all_tools: list,
    file_format: str = "apk",
) -> Dict[str, list]:
    """将工具按执行阶段分类。

    基于args_schema的required字段分析:
    - Stage 0 (bootstrap): 初始化和画像工具
    - Stage 1 (decompile): 反编译和脱壳
    - Stage 2 (mass_scan): apk_path-only + no-required-params
    - Stage 3 (workspace): 需要workspace_path
    - Stage 4 (binary): 需要binary_path
    - Stage 5 (reporting): 报告生成

    Returns:
        Dict with stage names → tool lists
    """
    # 获取格式排除集 (C2: 非 APK 输入反向排除 APK 专属工具)
    if file_format == "apk":
        exclusions = APK_FORMAT_EXCLUSIONS
    else:
        exclusions = NON_APK_FORMAT_EXCLUSIONS

    # 预定义的阶段工具名
    bootstrap_set = set(BOOTSTRAP_TOOLS)
    decompile_set = set(DECOMPILE_TOOLS)
    reporting_set = set(REPORTING_TOOLS)
    device_set = DEVICE_REQUIRED_TOOLS
    reserved = bootstrap_set | decompile_set | reporting_set

    stages = {
        "bootstrap": [],  # Stage 0
        "decompile": [],  # Stage 1
        "mass_scan": [],  # Stage 2
        "workspace": [],  # Stage 3
        "binary": [],  # Stage 4
        "reporting": [],  # Stage 5
        "excluded": [],  # 格式不适用
        "device_skip": [],  # 需要设备
        "unfillable": [],  # 参数无法填充
    }

    for tool in all_tools:
        name = getattr(tool, "name", getattr(tool, "__tool_name__", ""))
        if not name:
            continue

        # 重入排除：扫描入口不能出现在它自己扫描的阶段里
        if name in PIPELINE_REENTRY_TOOLS:
            stages["excluded"].append(tool)
            REENTRY_SKIPPED.append(name)
            continue

        # 格式排除
        if name in exclusions:
            stages["excluded"].append(tool)
            continue

        # 预定义阶段
        if name in bootstrap_set:
            stages["bootstrap"].append(tool)
            continue
        if name in decompile_set:
            stages["decompile"].append(tool)
            continue
        if name in reporting_set:
            stages["reporting"].append(tool)
            continue

        # 需要设备的工具
        if name in device_set:
            stages["device_skip"].append(tool)
            continue

        # 预期跳过的工具
        if name in EXPECTED_SKIP_TOOLS:
            stages["unfillable"].append(tool)
            continue

        # 分析args_schema
        required_params = _get_required_params(tool)

        # 无必填参数 或 只需apk_path → mass_scan
        if not required_params or required_params <= {"apk_path"}:
            stages["mass_scan"].append(tool)
            continue

        # 需要workspace_path (可能还需apk_path)
        if "workspace_path" in required_params or "workspace_dir" in required_params:
            stages["workspace"].append(tool)
            continue

        # 需要binary_path
        if "binary_path" in required_params or "file_path" in required_params:
            stages["binary"].append(tool)
            continue

        # apk_path + 其他可选/可填参数
        if "apk_path" in required_params:
            stages["mass_scan"].append(tool)
            continue

        # 无法自动填充的工具
        stages["unfillable"].append(tool)

    return stages


def _get_required_params(tool: Any) -> Set[str]:
    """从工具的args_schema提取必填参数名。"""
    schema = getattr(tool, "args_schema", None)
    if not schema or not hasattr(schema, "model_fields"):
        return set()
    required = set()
    for fname, finfo in schema.model_fields.items():
        if finfo.is_required():
            required.add(fname)
    return required


def _get_all_params(tool: Any) -> Dict[str, bool]:
    """获取工具所有参数及其是否必填。"""
    schema = getattr(tool, "args_schema", None)
    if not schema or not hasattr(schema, "model_fields"):
        return {}
    return {fname: finfo.is_required() for fname, finfo in schema.model_fields.items()}


# ============================================================
# 参数填充
# ============================================================


def fill_tool_args(
    tool: Any,
    context: Dict[str, Any],
) -> Tuple[Dict[str, Any], Optional[str]]:
    """根据上下文自动填充工具参数。

    Returns:
        (filled_args, skip_reason) — skip_reason为None表示可执行
    """
    all_params = _get_all_params(tool)
    required = _get_required_params(tool)
    filled = {}
    tool_name = getattr(tool, "name", getattr(tool, "__tool_name__", ""))

    # 参数别名映射 (CIC T5: 补充3个高频遗漏)
    aliases = {
        "workspace_dir": "workspace_path",
        "output_dir": "workspace_path",
        "target": "apk_path",
        "target_path": "apk_path",
        "sample_path": "apk_path",
        "source_path": "workspace_path",
        "input_file": "apk_path",
        "manifest_path": "apk_path",  # 部分工具直接传APK, 自行解析manifest
        "package_name": "package_name",
        "target_package": "package_name",
        "workspace_id": "workspace_path",  # some tools use workspace_id instead
    }

    for param_name, is_required in all_params.items():
        # 直接匹配
        if param_name in context:
            filled[param_name] = context[param_name]
            continue
        # 别名匹配
        alias = aliases.get(param_name)
        if alias and alias in context:
            filled[param_name] = context[alias]
            continue
        # 必填参数无法填充 → 跳过此工具
        if is_required:
            return {}, f"Missing required param: {param_name}"

    _apply_fullscan_device_runtime_defaults(tool_name, all_params, filled, context)

    return filled, None


def _apply_fullscan_device_runtime_defaults(
    tool_name: str,
    all_params: Dict[str, bool],
    filled: Dict[str, Any],
    context: Dict[str, Any],
) -> None:
    """Enable real Certus spawn execution for FullScan device-stage tools."""
    if not context.get("fullscan_device_runtime"):
        return
    defaults = FULLSCAN_DEVICE_RUNTIME_DEFAULTS.get(tool_name)
    if not defaults:
        return
    for param_name, value in defaults.items():
        if param_name in all_params and param_name not in filled:
            filled[param_name] = value


# ============================================================
# 工具执行器
# ============================================================

_TOOL_THREAD_POOL = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_TOOLS * 4,  # 4倍冗余, 避免挂起工具占满池
    thread_name_prefix="fullscan",
)


_CHILD_PID_SOURCE: str | None = None
_REAPER_TLS = threading.local()

PipeIdentity = Tuple[int, int, int]  # (fd, st_dev, st_ino)
