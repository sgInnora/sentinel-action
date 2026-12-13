#!/usr/bin/env python3
"""
LangGraph Tool Registration for Innora-Sentinel — Facade (iter68 R2-01)
=======================================================================

This module is a backward-compatible facade. All tool implementations have
been extracted into domain-specific submodules (tools_*.py). This facade
re-exports everything for existing import compatibility.

Domain modules (iter68 R2-01):
  tools_shared.py            — SharedWorkspace + cross-module utilities
  tools_core_apk.py          — 10 core APK analysis tools
  tools_security_scan.py     — 13 security scanning tools
  tools_dynamic_analysis.py  — 10 dynamic analysis tools
  tools_ai_analysis.py       — 7 AI-driven analysis tools
  tools_attack_pentest.py    — 12 attack chain/pentest tools
  tools_compliance_privacy.py — 9 compliance/privacy tools
  tools_reporting_patch.py   — 4 reporting tools
  tools_adversarial.py       — 2 adversarial detection tools
  tools_quality_assurance.py — 4 quality assurance tools
  tools_knowledge.py         — 2 knowledge graph tools

Pre-existing split modules (iter36/38):
  tools_debug_runtime.py
  tools_binary_analysis.py
  tools_ai_code_intelligence.py
  tools_validation_orchestration.py
  tools_binary_generic.py

Phase 1 (iter163):
  tools_apk_deep_analysis.py  — 6 APK deep analysis tools

Phase 2 (iter163):
  tools_dynamic_advanced.py   — 4 dynamic analysis advanced tools

Phase 3 (iter163):
  tools_binary_crossplatform.py — 8 cross-platform binary analysis tools

Phase 4 (iter163):
  tools_protocol_threat.py      — 3 protocol analysis + threat intel tools

Phase 5 (iter163):
  tools_reporting_advanced.py   — 4 advanced reporting tools (SARIF/Forensic/Pentest/MASVS)

Phase 6 (iter163):
  tools_security_advanced.py    — 5 advanced security + pentest tools (Web3/Cloud/AttackChain/Pentest/Verify)
"""

import logging
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)

# ---- langchain_core / tool decorator (Phase 18: lazy) ----
LANGCHAIN_AVAILABLE = None  # Lazily probed in _ensure_modules_loaded()

_FAST_TOOL_MODULES: Dict[str, str] = {
    "scan_heap_secrets": "tools_runtime_memscan",
    "scan_runtime_credentials": "tools_runtime_memscan",
    "memscan_key_verify": "tools_runtime_memscan",
    "analyze_risk_sdk_fingerprint": "tools_risk_control_engine",
    "audit_risk_control_hooks": "tools_risk_control_engine",
    "setup_physical_device_session": "tools_certus_device_orchestration",
    "teardown_physical_device_session": "tools_certus_device_orchestration",
    "rasp_bypass_iterate": "tools_certus_device_orchestration",
    "dump_il2cpp_metadata": "tools_il2cpp_flutter_deep",
    "dump_flutter_dart_snapshot": "tools_il2cpp_flutter_deep",
}

# =============================================================================
# Re-exports from iter68 domain modules
# =============================================================================

# ---- Shared (eager — needed by all tools) ----
from src.analyzers_unified.ai.agentic_workflow.tools_shared import (  # noqa: F401
    SharedWorkspace,
    _estimate_obfuscation_level,
    _extract_package_name,
)


# =============================================================================
# Lazy Import Registry (Phase 18 — 启动优化)
# =============================================================================
# 所有tool模块延迟加载: import发生在get_all_tools()首次调用时，而非模块导入时。
# 将启动时间从~14s降至<1s。

_TOOL_MODULES = [
    "src.analyzers_unified.ai.agentic_workflow.tools_shared",
    "src.analyzers_unified.ai.agentic_workflow.tools_core_apk",
    "src.analyzers_unified.ai.agentic_workflow.tools_security_scan",
    "src.analyzers_unified.ai.agentic_workflow.tools_apk_signature",
    "src.analyzers_unified.ai.agentic_workflow.tools_dynamic_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_ai_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_attack_pentest",
    "src.analyzers_unified.ai.agentic_workflow.tools_compliance_privacy",
    "src.analyzers_unified.ai.agentic_workflow.tools_reporting_patch",
    "src.analyzers_unified.ai.agentic_workflow.tools_adversarial",
    "src.analyzers_unified.ai.agentic_workflow.tools_quality_assurance",
    "src.analyzers_unified.ai.agentic_workflow.tools_knowledge",
    "src.analyzers_unified.ai.agentic_workflow.tools_debug_runtime",
    "src.analyzers_unified.ai.agentic_workflow.tools_binary_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_ai_code_intelligence",
    "src.analyzers_unified.ai.agentic_workflow.tools_validation_orchestration",
    "src.analyzers_unified.ai.agentic_workflow.tools_binary_generic",
    "src.analyzers_unified.ai.agentic_workflow.tools_apk_deep_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_dynamic_advanced",
    "src.analyzers_unified.ai.agentic_workflow.tools_protocol_threat",
    "src.analyzers_unified.ai.agentic_workflow.tools_binary_crossplatform",
    "src.analyzers_unified.ai.agentic_workflow.tools_reporting_advanced",
    "src.analyzers_unified.ai.agentic_workflow.tools_security_advanced",
    "src.analyzers_unified.ai.agentic_workflow.tools_behavioral_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_threat_intelligence",
    "src.analyzers_unified.ai.agentic_workflow.tools_evaluation",
    "src.analyzers_unified.ai.agentic_workflow.tools_supply_chain",
    "src.analyzers_unified.ai.agentic_workflow.tools_supply_chain_advanced",
    "src.analyzers_unified.ai.agentic_workflow.tools_android_security_audit",
    "src.analyzers_unified.ai.agentic_workflow.tools_hardening_audit",
    "src.analyzers_unified.ai.agentic_workflow.tools_deeplink_task",
    "src.analyzers_unified.ai.agentic_workflow.tools_provider_permission",
    "src.analyzers_unified.ai.agentic_workflow.tools_permission_keystore",
    "src.analyzers_unified.ai.agentic_workflow.tools_hybrid_repack",
    "src.analyzers_unified.ai.agentic_workflow.tools_service_zipslip",
    "src.analyzers_unified.ai.agentic_workflow.tools_fragment_notification",
    "src.analyzers_unified.ai.agentic_workflow.tools_resource_backup",
    "src.analyzers_unified.ai.agentic_workflow.tools_provider_autofill",
    "src.analyzers_unified.ai.agentic_workflow.tools_fileprovider_proguard",
    "src.analyzers_unified.ai.agentic_workflow.tools_widget_scheduler",
    "src.analyzers_unified.ai.agentic_workflow.tools_media_billing",
    "src.analyzers_unified.ai.agentic_workflow.tools_ml_shortcut",
    "src.analyzers_unified.ai.agentic_workflow.tools_trust_contentcapture",
    "src.analyzers_unified.ai.agentic_workflow.tools_wallpaper_companion",
    "src.analyzers_unified.ai.agentic_workflow.tools_usagestats_dropbox",
    "src.analyzers_unified.ai.agentic_workflow.tools_blobstore_download",
    "src.analyzers_unified.ai.agentic_workflow.tools_vpn_print",
    "src.analyzers_unified.ai.agentic_workflow.tools_dream_health",
    "src.analyzers_unified.ai.agentic_workflow.tools_sensor_uwb",
    "src.analyzers_unified.ai.agentic_workflow.tools_appsearch_role",
    "src.analyzers_unified.ai.agentic_workflow.tools_nfc_credential",
    "src.analyzers_unified.ai.agentic_workflow.tools_ime_telecom",
    "src.analyzers_unified.ai.agentic_workflow.tools_crossprofile_wifip2p",
    "src.analyzers_unified.ai.agentic_workflow.tools_notification_account",
    "src.analyzers_unified.ai.agentic_workflow.tools_devicepolicy_media",
    "src.analyzers_unified.ai.agentic_workflow.tools_speech_restrictions",
    "src.analyzers_unified.ai.agentic_workflow.tools_installer_power",
    "src.analyzers_unified.ai.agentic_workflow.tools_bluetooth_documents",
    "src.analyzers_unified.ai.agentic_workflow.tools_geofence_overlay",
    "src.analyzers_unified.ai.agentic_workflow.tools_appops_workprofile",
    "src.analyzers_unified.ai.agentic_workflow.tools_keychain_settings",
    "src.analyzers_unified.ai.agentic_workflow.tools_mediacodec_activitymgr",
    "src.analyzers_unified.ai.agentic_workflow.tools_usb_binder",
    "src.analyzers_unified.ai.agentic_workflow.tools_deep_unpack",
    "src.analyzers_unified.ai.agentic_workflow.tools_anti_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_crypto_verify",
    "src.analyzers_unified.ai.agentic_workflow.tools_crypto_key_validity",
    "src.analyzers_unified.ai.agentic_workflow.tools_license_compliance",
    "src.analyzers_unified.ai.agentic_workflow.tools_compliance_framework_map",
    "src.analyzers_unified.ai.agentic_workflow.tools_dependency_confusion",
    "src.analyzers_unified.ai.agentic_workflow.tools_hermes_deep",
    "src.analyzers_unified.ai.agentic_workflow.tools_native_restore",
    "src.analyzers_unified.ai.agentic_workflow.tools_strategy_endpoint",
    "src.analyzers_unified.ai.agentic_workflow.tools_broadcast_clipboard",
    "src.analyzers_unified.ai.agentic_workflow.tools_log_websocket",
    "src.analyzers_unified.ai.agentic_workflow.tools_permission_prefs",
    "src.analyzers_unified.ai.agentic_workflow.tools_notification_database",
    "src.analyzers_unified.ai.agentic_workflow.tools_jsbridge_redirect",
    "src.analyzers_unified.ai.agentic_workflow.tools_memory_injection",
    "src.analyzers_unified.ai.agentic_workflow.tools_race_overlay",
    "src.analyzers_unified.ai.agentic_workflow.tools_backup_deeplink",
    "src.analyzers_unified.ai.agentic_workflow.tools_keystore_taskhijack",
    "src.analyzers_unified.ai.agentic_workflow.tools_cert_zippath",
    "src.analyzers_unified.ai.agentic_workflow.tools_provider_biometric",
    "src.analyzers_unified.ai.agentic_workflow.tools_pendingintent_screen",
    "src.analyzers_unified.ai.agentic_workflow.tools_parcelable_uischeme",
    "src.analyzers_unified.ai.agentic_workflow.tools_keyguard_apitoken",
    "src.analyzers_unified.ai.agentic_workflow.tools_integrity_webrtc",
    "src.analyzers_unified.ai.agentic_workflow.tools_netsecconfig_strictmode",
    "src.analyzers_unified.ai.agentic_workflow.tools_camera_buildconfig",
    "src.analyzers_unified.ai.agentic_workflow.tools_photopicker_cloning",
    "src.analyzers_unified.ai.agentic_workflow.tools_gesture_hibernation",
    "src.analyzers_unified.ai.agentic_workflow.tools_fgservice_notifchannel",
    "src.analyzers_unified.ai.agentic_workflow.tools_sensor_deviceadmin",
    "src.analyzers_unified.ai.agentic_workflow.tools_tile_renderscript",
    "src.analyzers_unified.ai.agentic_workflow.tools_aab_instantapp",
    "src.analyzers_unified.ai.agentic_workflow.tools_parental_imeprofiling",
    "src.analyzers_unified.ai.agentic_workflow.tools_automotive_simtoolkit",
    "src.analyzers_unified.ai.agentic_workflow.tools_pip_locale",
    "src.analyzers_unified.ai.agentic_workflow.tools_mediaplayback_locspoof",
    "src.analyzers_unified.ai.agentic_workflow.tools_textclassifier_installsession",
    "src.analyzers_unified.ai.agentic_workflow.tools_art_shmem",
    "src.analyzers_unified.ai.agentic_workflow.tools_saf_thermal",
    "src.analyzers_unified.ai.agentic_workflow.tools_androidtv_adbwireless",
    "src.analyzers_unified.ai.agentic_workflow.tools_nearbyshare_systemui",
    "src.analyzers_unified.ai.agentic_workflow.tools_instrumentation_widget",
    "src.analyzers_unified.ai.agentic_workflow.tools_bootpersist_rro",
    "src.analyzers_unified.ai.agentic_workflow.tools_testonly_processiso",
    "src.analyzers_unified.ai.agentic_workflow.tools_memsafety_manifestmerge",
    "src.analyzers_unified.ai.agentic_workflow.tools_crossplatform_coroutine",
    "src.analyzers_unified.ai.agentic_workflow.tools_dns_webviewcache",
    "src.analyzers_unified.ai.agentic_workflow.tools_oauth_fcm",
    "src.analyzers_unified.ai.agentic_workflow.tools_fingerprint_clipboard",
    "src.analyzers_unified.ai.agentic_workflow.tools_sqlinject_dynload",
    "src.analyzers_unified.ai.agentic_workflow.tools_weakcrypto_apiabuse",
    "src.analyzers_unified.ai.agentic_workflow.tools_logging_xxe",
    "src.analyzers_unified.ai.agentic_workflow.tools_webviewjs_datastorage",
    "src.analyzers_unified.ai.agentic_workflow.tools_backup_nfc",
    "src.analyzers_unified.ai.agentic_workflow.tools_location_overlay",
    "src.analyzers_unified.ai.agentic_workflow.tools_ble_wifi",
    "src.analyzers_unified.ai.agentic_workflow.tools_sms_native",
    "src.analyzers_unified.ai.agentic_workflow.tools_session_tracker",
    "src.analyzers_unified.ai.agentic_workflow.tools_clone_webviewdebug",
    "src.analyzers_unified.ai.agentic_workflow.tools_rootdetect_tls",
    "src.analyzers_unified.ai.agentic_workflow.tools_zipslip_ratelimit",
    "src.analyzers_unified.ai.agentic_workflow.tools_errorleak_webviewxss",
    "src.analyzers_unified.ai.agentic_workflow.tools_deserial_apisec",
    "src.analyzers_unified.ai.agentic_workflow.tools_permaudit_dataretention",
    "src.analyzers_unified.ai.agentic_workflow.tools_sidechannel_dynload",
    "src.analyzers_unified.ai.agentic_workflow.tools_supplychain_logsec",
    "src.analyzers_unified.ai.agentic_workflow.tools_firmware_appclone",
    "src.analyzers_unified.ai.agentic_workflow.tools_gamecheat_integrity",
    "src.analyzers_unified.ai.agentic_workflow.tools_drm_crashreport",
    "src.analyzers_unified.ai.agentic_workflow.tools_deepfake_payfraud",
    "src.analyzers_unified.ai.agentic_workflow.tools_configleak_phishing",
    "src.analyzers_unified.ai.agentic_workflow.tools_obfquality_mfaweak",
    "src.analyzers_unified.ai.agentic_workflow.tools_rateabuse_logicbomb",
    "src.analyzers_unified.ai.agentic_workflow.tools_tlsdowngrade_pwa",
    "src.analyzers_unified.ai.agentic_workflow.tools_keyrotation_cloudsync",
    "src.analyzers_unified.ai.agentic_workflow.tools_binderrace_dexshadow",
    "src.analyzers_unified.ai.agentic_workflow.tools_notifleak_sigscheme",
    "src.analyzers_unified.ai.agentic_workflow.tools_redos_animdos",
    "src.analyzers_unified.ai.agentic_workflow.tools_jadx_grpc",
    "src.analyzers_unified.ai.agentic_workflow.tools_sourceaudit_customtabs",
    "src.analyzers_unified.ai.agentic_workflow.tools_r2native_compose",
    "src.analyzers_unified.ai.agentic_workflow.tools_callgraph_kmp",
    "src.analyzers_unified.ai.agentic_workflow.tools_certus_device_orchestration",
    "src.analyzers_unified.ai.agentic_workflow.tools_fridaexec_databinding",
    "src.analyzers_unified.ai.agentic_workflow.tools_antidetect_di",
    "src.analyzers_unified.ai.agentic_workflow.tools_pocexec_contentresolver",
    "src.analyzers_unified.ai.agentic_workflow.tools_runtimeextract_threadsafe",
    "src.analyzers_unified.ai.agentic_workflow.tools_decryptor_reflection",
    "src.analyzers_unified.ai.agentic_workflow.tools_nativesym_xmlinject",
    "src.analyzers_unified.ai.agentic_workflow.tools_dbextract_kotlinsafe",
    "src.analyzers_unified.ai.agentic_workflow.tools_evidence_unicode",
    "src.analyzers_unified.ai.agentic_workflow.tools_il2cpp_flutter_deep",
    "src.analyzers_unified.ai.agentic_workflow.tools_risk_control_engine",
    "src.analyzers_unified.ai.agentic_workflow.tools_runtime_memscan",
    "src.analyzers_unified.ai.agentic_workflow.tools_wasm_configexpose",
    "src.analyzers_unified.ai.agentic_workflow.tools_viewmodel_processstate",
    "src.analyzers_unified.ai.agentic_workflow.tools_embedding_dynamictheme",
    "src.analyzers_unified.ai.agentic_workflow.tools_exitinfo_appstartup",
    "src.analyzers_unified.ai.agentic_workflow.tools_composeinput_adaptiveicon",
    "src.analyzers_unified.ai.agentic_workflow.tools_wearable_slice",
    "src.analyzers_unified.ai.agentic_workflow.tools_bubble_gamemanager",
    "src.analyzers_unified.ai.agentic_workflow.tools_appfactory_netdiag",
    "src.analyzers_unified.ai.agentic_workflow.tools_emojifont_storagestats",
    "src.analyzers_unified.ai.agentic_workflow.tools_nistcsf_reachability",
    "src.analyzers_unified.ai.agentic_workflow.tools_dynamic_sandbox",
    "src.analyzers_unified.ai.agentic_workflow.tools_firmware_analysis",
    "src.analyzers_unified.ai.agentic_workflow.tools_dynamic_emulation",
]

_modules_loaded = False


def _ensure_modules_loaded() -> None:
    """Lazy-load all tool modules into sys.modules for auto-discovery."""
    global _modules_loaded, LANGCHAIN_AVAILABLE
    if _modules_loaded:
        return
    if LANGCHAIN_AVAILABLE is None:
        LANGCHAIN_AVAILABLE = False
    import importlib

    for mod_path in _TOOL_MODULES:
        try:
            importlib.import_module(mod_path)
        except Exception as e:
            logger.debug("Skipped tool module %s: %s", mod_path, e)
    _modules_loaded = True


def __getattr__(name: str) -> None:
    """Module-level __getattr__ for backward-compatible lazy imports.

    Supports: from langgraph_tools import generate_report
    Triggers lazy loading of the module containing the requested symbol.
    """
    if name == "get_tool_by_name":

        def _lazy_get_tool_by_name(tool_name: str) -> None:
            fast_tool = _get_fast_tool_by_name(tool_name)
            if fast_tool is not None:
                return fast_tool
            actual = globals().get("get_tool_by_name")
            if actual is not None and actual is not _lazy_get_tool_by_name:
                return actual(tool_name)
            return None

        return _lazy_get_tool_by_name
    if name.startswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    _ensure_modules_loaded()
    import sys

    # Search all loaded tool modules for the attribute
    pkg_prefix = __name__.rsplit(".", 1)[0] + "."
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith(pkg_prefix) and "tools_" in mod_name:
            if hasattr(mod, name):
                return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# =============================================================================
# Tool Auto-Discovery (iter55 R2-12)
# =============================================================================

_discovered_tools_cache: Optional[List] = None


def _get_fast_tool_by_name(name: str) -> None:
    """Resolve selected FULL_PENTEST v2 tools without full module discovery."""
    module_name = _FAST_TOOL_MODULES.get(name)
    if not module_name:
        return None
    import importlib

    base_package = __name__.rsplit(".", 1)[0]
    try:
        module = importlib.import_module(f"{base_package}.{module_name}")
    except Exception as e:
        logger.error("Error loading fast tool module %s: %s", module_name, e)
        return None
    obj = getattr(module, name, None)
    if obj is None:
        return None
    if hasattr(obj, "__tool_name__") or (
        hasattr(obj, "name") and hasattr(obj, "args_schema") and hasattr(obj, "invoke")
    ):
        return obj
    return None


def _auto_discover_tools() -> List:
    """自动发现本模块及子模块中所有 StructuredTool 实例。"""
    global _discovered_tools_cache
    if _discovered_tools_cache is not None:
        return list(_discovered_tools_cache)

    # Phase 18: Lazy-load all tool modules before scanning
    _ensure_modules_loaded()

    import sys

    tools = []
    seen_names: Set[str] = set()

    # 扫描的模块列表
    scan_modules = [
        sys.modules.get(__name__),  # langgraph_tools.py 本身 (re-exports)
    ]
    # 扫描子模块 (tools_* 域模块)
    pkg_prefix = __name__.rsplit(".", 1)[0] + "."  # agentic_workflow.
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith(pkg_prefix) and "tools_" in mod_name:
            scan_modules.append(mod)

    structured_tool_type = None
    try:
        from langchain_core.tools import StructuredTool

        structured_tool_type = StructuredTool
    except Exception:
        structured_tool_type = None

    for mod in scan_modules:
        if mod is None:
            continue
        for attr_name in dir(mod):
            obj = getattr(mod, attr_name, None)
            if obj is None:
                continue
            is_tool = False
            tool_name = None
            if hasattr(obj, "__tool_name__"):
                is_tool = True
                tool_name = obj.__tool_name__
            elif hasattr(obj, "name") and hasattr(obj, "args_schema") and hasattr(obj, "invoke"):
                is_tool = True
                tool_name = getattr(obj, "name", None)
            elif structured_tool_type is not None and isinstance(obj, structured_tool_type):
                is_tool = True
                tool_name = obj.name
            if is_tool and tool_name and tool_name not in seen_names:
                seen_names.add(tool_name)
                tools.append(obj)

    # str() 包裹: 防 name 为非 str (如测试注入的 MagicMock) 时 sort 比较崩 (MagicMock < str)
    tools.sort(key=lambda t: str(getattr(t, "name", getattr(t, "__tool_name__", "")) or ""))

    _discovered_tools_cache = tools
    logger.info("ToolAutoRegistry: discovered %d tools via introspection", len(tools))
    return list(tools)


def get_all_tools() -> List:
    """获取所有注册的Tool — 自动发现(iter55 R2-12)。"""
    return _auto_discover_tools()


def get_tool_by_name(name: str) -> Any:
    """根据名称获取Tool"""
    fast_tool = _get_fast_tool_by_name(name)
    if fast_tool is not None:
        return fast_tool
    tools_map = {getattr(t, "name", getattr(t, "__tool_name__", "")): t for t in get_all_tools()}
    return tools_map.get(name)
