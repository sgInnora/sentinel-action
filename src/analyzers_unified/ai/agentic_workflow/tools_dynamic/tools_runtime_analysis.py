"""运行时分析工具 facade — 3112 行拆分为 6 个 ≤1500 行子模块（T6 收尾，Cycle 10）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - rt_frida_dynamic.py       — Frida 动态分析
  - rt_ssl_devicefarm.py      — SSL 证书固定验证 + 设备农场连接
  - rt_monkey_explore.py      — UI Monkey 探索
  - rt_dex_tracing.py         — 动态 DEX 加载追踪
  - rt_hotfix_tracking.py     — 热修复下载追踪

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from src.analyzers_unified.ai.agentic_workflow.tools_dynamic.rt_dex_tracing import (  # noqa: F401
    DynamicDexTracingInput,
    _calc_entropy,
    _generate_dex_tracing_script,
    trace_dynamic_dex_loading,
)

# ---- re-export（向后兼容，绝对 import） ----
from src.analyzers_unified.ai.agentic_workflow.tools_dynamic.rt_frida_dynamic import (  # noqa: F401
    FridaDynamicInput,
    _categorize_frida_events,
    _generate_default_dynamic_script,
    _generate_enhanced_dynamic_script,
    execute_frida_dynamic,
)
from src.analyzers_unified.ai.agentic_workflow.tools_dynamic.rt_hotfix_tracking import (  # noqa: F401
    TrackHotfixDownloadsInput,
    _generate_hotfix_network_hook,
    _generate_mmap_dlopen_hook,
    track_hotfix_downloads,
)
from src.analyzers_unified.ai.agentic_workflow.tools_dynamic.rt_monkey_explore import (  # noqa: F401
    MonkeyExploreInput,
    _vlm_analyze_screenshots,
    explore_ui_monkey,
)
from src.analyzers_unified.ai.agentic_workflow.tools_dynamic.rt_ssl_devicefarm import (  # noqa: F401
    DeviceFarmInput,
    SSLPinningInput,
    _check_cloud_provider,
    _connect_local_usb,
    _connect_remote_adb,
    _get_adb_device_info,
    _get_upload_command,
    connect_device_farm,
    verify_cert_pinning,
)


__all__ = [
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
    "_generate_enhanced_dynamic_script",
    "_categorize_frida_events",
    "_generate_default_dynamic_script",
    "_connect_local_usb",
    "_connect_remote_adb",
    "_check_cloud_provider",
    "_get_adb_device_info",
    "_get_upload_command",
    "_vlm_analyze_screenshots",
    "_calc_entropy",
    "_generate_dex_tracing_script",
    "_generate_hotfix_network_hook",
    "_generate_mmap_dlopen_hook",
]
