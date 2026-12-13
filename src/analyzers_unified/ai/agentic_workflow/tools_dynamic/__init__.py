"""
tools_dynamic — Dynamic Analysis Tools Package
================================================

Split from tools_dynamic_analysis.py (7212 lines → 4 sub-modules).
Re-exports all public symbols for backward compatibility.
"""

# Frida Scripts
# Crypto Hooking
from .tools_crypto_hook import hook_crypto_runtime

# Crypto Unpack
from .tools_crypto_unpack import (
    AutoCryptoDecryptInput,
    AutoCryptoDecryptor,
    AutoUnpackInput,
    CryptoKeyChainTracer,
    DexScorer,
    EnhancedFridaHookInput,
    TraceCryptoKeyChainInput,
    auto_crypto_decrypt,
    enhanced_frida_hooks,
    execute_auto_unpack,
    trace_crypto_key_chain,
)
from .tools_frida_scripts import (
    AntiDetectionBypassInput,
    BusinessFlowInput,
    CryptoRuntimeHookInput,  # defined alongside other Input classes
    FridaScriptInput,
    ThreatIntelInput,
    _check_device_health,
    generate_anti_detection_bypass,
    generate_frida_script,
)

# Runtime Analysis
from .tools_runtime_analysis import (
    DeviceFarmInput,
    DynamicDexTracingInput,
    FridaDynamicInput,
    MonkeyExploreInput,
    SSLPinningInput,
    TrackHotfixDownloadsInput,
    connect_device_farm,
    execute_frida_dynamic,
    explore_ui_monkey,
    trace_dynamic_dex_loading,
    track_hotfix_downloads,
    verify_cert_pinning,
)


__all__ = [
    # Frida Scripts
    "FridaScriptInput",
    "AntiDetectionBypassInput",
    "generate_frida_script",
    "generate_anti_detection_bypass",
    "_check_device_health",
    # Crypto Hook
    "CryptoRuntimeHookInput",
    "hook_crypto_runtime",
    # Crypto Unpack
    "AutoUnpackInput",
    "DexScorer",
    "CryptoKeyChainTracer",
    "TraceCryptoKeyChainInput",
    "EnhancedFridaHookInput",
    "AutoCryptoDecryptor",
    "AutoCryptoDecryptInput",
    "execute_auto_unpack",
    "trace_crypto_key_chain",
    "enhanced_frida_hooks",
    "auto_crypto_decrypt",
    # Runtime Analysis
    "FridaDynamicInput",
    "SSLPinningInput",
    "DeviceFarmInput",
    "MonkeyExploreInput",
    "DynamicDexTracingInput",
    "TrackHotfixDownloadsInput",
    "execute_frida_dynamic",
    "verify_cert_pinning",
    "connect_device_farm",
    "explore_ui_monkey",
    "trace_dynamic_dex_loading",
    "track_hotfix_downloads",
]
