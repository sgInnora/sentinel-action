"""Agent-as-a-Service executor — LLM-driven 自主 agent 深度分析 (sentinel_analyze).

Agent-as-a-Service 模式: 客户传目标文件 + 策略 → 服务端 LLM ReAct agent 自主编排
676 工具 + ai0day 推理 → 端到端深度报告。源码/ai0day 模型权重**全在服务端**, 客户
只得 findings + final_report (远程托管 = REST SaaS 同等源码保护)。

对称 l1_executor.execute_l1_scan / l3_executor.execute_l3_scan, 供 SaaS 两条执行路径
(in-process _run_scan_job / Redis worker process_job) 共享。同步接口 (内部 asyncio.run
包装 async sentinel_analyze)。

agent LLM 经 AI Gateway 路由 (provider="gateway"), 默认可配置到 ai0day (本地 offensive
security 微调模型, config ai_integration.json ai0day endpoint 127.0.0.1:8767) 或其他。
"""

import asyncio
import logging
import time
from typing import Any, Dict

from src.api.services.l3_executor import _convert_findings


logger = logging.getLogger(__name__)


def _run_agent_sync(file_path: str, strategy: str, provider: str, model: str) -> Dict[str, Any]:
    """同步跑 async sentinel_analyze (无 loop → asyncio.run; 有 loop → 新 loop)。"""
    from src.analyzers_unified.ai.agentic_workflow.graph import sentinel_analyze

    def _coro() -> Any:
        # 注: sentinel_analyze 自动检测文件格式 (iter38 全格式), 无 file_format 参数
        # → execute_agent_scan 的 file_format 仅为 API 对称保留, 不转发。
        return sentinel_analyze(
            file_path,
            strategy=strategy,
            provider=provider,
            model=model,
        )

    try:
        return asyncio.run(_coro())
    except RuntimeError as e:
        # 仅"已有运行中 event loop"才 fallback; 其他 RuntimeError 必须 re-raise,
        # 否则 new_event_loop 重跑 _coro() = 双重执行 + 掩盖真实错误。
        if "event loop" not in str(e).lower():
            raise
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_coro())
        finally:
            loop.close()


def execute_agent_scan(
    file_path: str,
    file_format: str = "apk",
    *,
    strategy: str = "auto",
    provider: str = "gateway",
    model: str = "ai0day",
) -> Dict[str, Any]:
    """Agent-as-a-Service: LLM ReAct agent 自主编排 676 工具 + ai0day 推理 → 深度报告.

    源码/ai0day 权重服务端, 返回 execute_l1_scan 兼容格式 + final_report (自然语言报告)。
    strategy: auto/fast/deep_crypto/anti_packer/full_pentest/binary (见 sentinel_analyze)。

    注: agent 分析含多轮 LLM ReAct + 工具调用, 分钟级 (取决于 strategy/max_iterations)。
    """
    start = time.time()
    result = _run_agent_sync(file_path, strategy, provider, model)

    raw_findings = result.get("findings") or []
    findings = _convert_findings(raw_findings)
    status = result.get("status", "")
    iterations = result.get("iteration", 0)
    elapsed = round(time.time() - start, 3)

    logger.info(
        "[Agent] sentinel_analyze done: status=%s, %d findings, %d iterations, %.1fs",
        status,
        len(findings),
        iterations,
        elapsed,
    )
    return {
        # completed/completed_partial → done; terminated/error → failed。
        # completed_partial (context overflow 后 CIC-M3 收尾, graph.py:2186) 仍带
        # 有效 findings, 不应误标 failed 致客户端丢弃 (诚实: 部分完成≠失败)。
        "status": "done" if status in ("completed", "completed_partial") else "failed",
        "findings": findings,
        "final_report": result.get("final_report") or "",
        # agent 无固定工具集概念: succeeded=findings 数, total_tools=ReAct 迭代数
        "succeeded": len(findings),
        "total_tools": iterations,
        "failed": 0,
        "iterations": iterations,
        "strategy": strategy,
        "terminate_reason": result.get("terminate_reason", ""),
        "duration_seconds": elapsed,
    }
