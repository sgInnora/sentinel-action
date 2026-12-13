"""全量扫描引擎 facade — 3232 行拆分为 6 个 ≤1500 行子模块（T6 续，Cycle 9）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在（分层 import，无循环依赖）:
  - fullscan_tool_classify.py    — base 层: 工具分类 + 参数填充 + 超时计算 + 设备运行时默认
  - fullscan_pipe_safety.py      — safety 层: 管道安全
  - fullscan_execute.py          — execute 层: 工具执行引擎
  - fullscan_binary_stage.py     — binary stage 层: 二进制阶段执行 + exploit 验证
  - fullscan_scan_impl.py        — scan impl 层: 全量扫描实现 + 入口

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from src.analyzers_unified.ai.agentic_workflow.fullscan_binary_stage import (  # noqa: F401
    _apply_exploit_verification,
    _execute_binary_stage,
    _find_native_libs,
    _is_real_runtime,
    _maybe_exploit_verify,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_execute import (  # noqa: F401
    _chain_finding_to_unified,
    _drain_stage,
    _execute_batch,
    _execute_serial,
    _execute_tool,
    _load_offloaded_artifact,
    _unwrap_result,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_pipe_safety import (  # noqa: F401
    _find_adopted_pipe_holders,
    _get_child_pids,
    _get_new_readonly_pipe_fds,
    _get_readonly_pipe_identities,
    _reap_orphaned_subprocesses,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_scan_impl import (  # noqa: F401
    _ad_reject,
    _scan_impl,
    _summarize_findings,
    sentinel_full_scan,
    sentinel_full_scan_sync,
)

# ---- re-export（向后兼容） ----
from src.analyzers_unified.ai.agentic_workflow.fullscan_tool_classify import (  # noqa: F401
    _INFLIGHT_SCANS,
    APK_FORMAT_EXCLUSIONS,
    FULLSCAN_DEVICE_RUNTIME_DEFAULTS,
    HEAVY_TOOLS,
    MEMORY_WARNING_MB,
    NON_APK_FORMAT_EXCLUSIONS,
    PIPELINE_REENTRY_TOOLS,
    REPORTING_TOOLS,
    TOOL_TIMEOUT,
    FullScanReport,
    ToolResult,
    _apply_fullscan_device_runtime_defaults,
    _calculate_timeout,
    _get_all_params,
    _get_required_params,
    classify_tools,
    fill_tool_args,
)


__all__ = [
    "ToolResult",
    "FullScanReport",
    "TOOL_TIMEOUT",
    "HEAVY_TOOLS",
    "MEMORY_WARNING_MB",
    "APK_FORMAT_EXCLUSIONS",
    "NON_APK_FORMAT_EXCLUSIONS",
    "REPORTING_TOOLS",
    "PIPELINE_REENTRY_TOOLS",
    "FULLSCAN_DEVICE_RUNTIME_DEFAULTS",
    "_INFLIGHT_SCANS",
    "classify_tools",
    "fill_tool_args",
    "_calculate_timeout",
    "_get_required_params",
    "_get_all_params",
    "_apply_fullscan_device_runtime_defaults",
    "_get_readonly_pipe_identities",
    "_get_new_readonly_pipe_fds",
    "_find_adopted_pipe_holders",
    "_get_child_pids",
    "_reap_orphaned_subprocesses",
    "_execute_tool",
    "_load_offloaded_artifact",
    "_unwrap_result",
    "_chain_finding_to_unified",
    "_execute_batch",
    "_drain_stage",
    "_execute_serial",
    "_find_native_libs",
    "_execute_binary_stage",
    "_is_real_runtime",
    "_apply_exploit_verification",
    "_maybe_exploit_verify",
    "_scan_impl",
    "_ad_reject",
    "_summarize_findings",
    "sentinel_full_scan_sync",
    "sentinel_full_scan",
]
