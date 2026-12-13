"""APK 核心分析工具 facade — 3829 行拆分为 7 个 ≤1500 行子模块（T6，Cycle 6）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - apk_workspace_manifest.py  — 工作区初始化 + Manifest 分析
  - apk_native_libs.py         — Native 库分析（r2 深度）
  - apk_dex_analysis.py        — DEX 分析
  - apk_decompile_profile.py   — APK 反编译 + Profile 生成
  - apk_flutter_framework.py  — Flutter/跨平台框架分析
  - apk_dwarf_attribution.py  — DWARF 归因提取 + 开发者归因

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from .apk_decompile_profile import (  # noqa: F401
    APKProfileInput,
    DecompileAPKInput,
    _calculate_entropy,
    decompile_apk,
    generate_apk_profile,
)
from .apk_dex_analysis import (  # noqa: F401
    _enrich_dex_with_dynamic_data,
    _get_unpack_suggestion,
    _shannon_entropy,
    analyze_dex,
)
from .apk_dwarf_attribution import (  # noqa: F401
    DeveloperAttributionInput,
    DWARFAttributionExtractor,
    extract_developer_attribution,
)
from .apk_flutter_framework import (  # noqa: F401
    FlutterAnalysisInput,
    _analyze_flutter_details,
    _analyze_react_native_details,
    _analyze_unity_details,
    _detect_communication_bridges,
    _detect_cross_platform_frameworks,
    _framework_security_check,
    _list_extractable_assets,
    analyze_flutter_framework,
)

# ---- re-export（向后兼容） ----
from .apk_input_schemas import (  # noqa: F401
    DexAnalysisInput,
    EncryptionAnalysisInput,
    InitWorkspaceInput,
    ManifestAnalysisInput,
    NativeLibAnalysisInput,
    WeChatProtocolInput,
)
from .apk_native_libs import (  # noqa: F401
    _extract_jni_mappings,
    _fallback_analyze_so,
    _r2_analyze_single_so,
    _r2_deep_analyze_libs,
    _r2_save_and_summarize,
    analyze_native_libs,
)
from .apk_workspace_manifest import analyze_manifest, init_workspace  # noqa: F401


__all__ = [
    "InitWorkspaceInput",
    "ManifestAnalysisInput",
    "NativeLibAnalysisInput",
    "DexAnalysisInput",
    "EncryptionAnalysisInput",
    "WeChatProtocolInput",
    "DecompileAPKInput",
    "APKProfileInput",
    "FlutterAnalysisInput",
    "DWARFAttributionExtractor",
    "DeveloperAttributionInput",
    "init_workspace",
    "analyze_manifest",
    "analyze_native_libs",
    "analyze_dex",
    "decompile_apk",
    "generate_apk_profile",
    "analyze_flutter_framework",
    "extract_developer_attribution",
]
