"""SLO 目标：写成数据，不写成文档里的承诺。

每条目标都指向 `ops/prometheus/sentinel_rules.yml` 里的一条告警。没有告警的 SLO 等于没人看，
没有 SLO 的告警等于阈值凭感觉——所以 `scripts/ci/alert_rules_check.py` 要求两边一一对应。
"""

from __future__ import annotations


SLO_SCHEMA = "sentinel.slo/v1"

# `budget` 的写法故意是「一个时间窗口内允许发生多少次」，因为它能被规则直接表达；
# 百分比目标会被翻译成同样的东西，只是中间要多一步，容易翻译错。
SLO_TARGETS: tuple[dict[str, object], ...] = (
    {
        "id": "availability",
        "statement": "必须依赖全部 real 时 /health/ready 才报 ok",
        "objective": "required checks failing == 0 持续 99% 的时间（30d）",
        "alert": "SentinelReadinessFailing",
        "owner": "platform",
    },
    {
        "id": "mcp-tool-success",
        "statement": "已声明的 MCP 工具调用失败率 < 1%",
        "objective": "5m rate(errors) <= 0.2/s per tool for 99% of the month",
        "alert": "SentinelMcpToolErrors",
        "owner": "platform",
    },
    {
        "id": "mcp-instrumentation",
        "statement": "RED 指标自身可写（否则等于监控盲区）",
        "objective": "increase(metric_failures) == 0（持续）",
        "alert": "SentinelMcpMetricsRecordingBroken",
        "owner": "platform",
    },
    {
        "id": "auth-rejections",
        "statement": "鉴权拒绝是稳定的小量，不是持续爆发",
        "objective": "每 route 401/403 rate <= 1/s 持续 90% 时间",
        "alert": "SentinelHttpRejectionBurst",
        "owner": "security",
    },
    {
        "id": "path-guard",
        "statement": "路径守卫拒绝应来自越界尝试，而不是误配置",
        "objective": "15m 内同类原因 <= 5 次",
        "alert": "SentinelPathRejectionsOutsideRoots",
        "owner": "security",
    },
    {
        "id": "pipeline-liveness",
        "statement": "扫描阶段不会静默挂住",
        "objective": "任一阶段心跳年龄 <= 600s",
        "alert": "SentinelStageStalled",
        "owner": "analysis",
    },
    {
        "id": "backend-latency",
        "statement": "外部后端不会无限期挂着",
        "objective": "单次在飞时长 <= 120s",
        "alert": "SentinelBackendCallsStuck",
        "owner": "analysis",
    },
    {
        "id": "backend-timeouts",
        "statement": "后端超时是偶发而不是常态",
        "objective": "15m 内每后端 <= 3 次",
        "alert": "SentinelBackendTimeouts",
        "owner": "analysis",
    },
    {
        "id": "thread-budget",
        "statement": "线程预算留有余量（否则后台任务被拒）",
        "objective": "threads/budget <= 0.8",
        "alert": "SentinelThreadBudgetExhausted",
        "owner": "platform",
    },
    {
        "id": "thread-hygiene",
        "statement": "非 daemon 线程受控（否则退出会被 join 卡住）",
        "objective": "非 daemon 线程 <= 40",
        "alert": "SentinelNonDaemonThreadsGrowing",
        "owner": "platform",
    },
    {
        "id": "no-silent-degradation",
        "statement": "后台 worker 拒绝次数为 0（拒绝即功能静默降级）",
        "objective": "15m 内 increase(refused) == 0",
        "alert": "SentinelBackgroundWorkerRefusals",
        "owner": "platform",
    },
    {
        "id": "tool-registry-integrity",
        "statement": "工具注册表不能有导入失败（工具会在没有声音地变少）",
        "objective": "import_failures == 0",
        "alert": "SentinelRegistryImportFailures",
        "owner": "platform",
    },
    {
        "id": "metrics-completeness",
        "statement": "/metrics 的每一段都在（采集器失败即该段缺失）",
        "objective": "collector failures == 0",
        "alert": "SentinelMetricsCollectorFailing",
        "owner": "platform",
    },
)
