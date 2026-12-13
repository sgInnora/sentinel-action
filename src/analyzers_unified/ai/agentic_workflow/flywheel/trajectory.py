"""flywheel.trajectory — RSI 数据飞轮轨迹记录层（方案 1，P0）。

设计（NeoHorse-1 routing harness 思路）：
- 纯旁路采集：不改变 autonomous 链执行逻辑，只记录
- 四元组：任务意图（capability demand）+ 工具调用序列（含参数/耗时/
  内存）+ 中间结果 + 最终判定
- 落盘 JSONL（append-only，每行一个完整轨迹）
- 脱敏：目标路径脱敏 + findings 敏感数据脱敏

用途：
1. 飞轮原始语料（post-training 数据）
2. 经验库提取（方案 6）
3. 质量评估（方案 8）
4. PoC 重放验证（方案 7）
"""

from __future__ import annotations

import json
import os
import re
import resource
import time
import uuid
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------

# 轨迹落盘目录（默认 .planning/flywheel/trajectories/）
# trajectory.py 在 src/analyzers_unified/ai/agentic_workflow/flywheel/ → parents[5]=仓库根
TRAJECTORY_DIR = Path(
    os.environ.get(
        "FLYWHEEL_TRAJECTORY_DIR",
        Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "trajectories",
    )
)

# 是否启用轨迹记录（默认开，可 env 关闭）
ENABLED = os.environ.get("FLYWHEEL_TRAJECTORY_ENABLED", "1") != "0"

# 脱敏：目标路径只保留文件名
_PATH_RE = re.compile(r"^(/[^/]+)+/")


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _peak_memory_mb() -> int:
    """当前进程峰值内存（MB）。macOS 用 maxrss/1024，Linux 用 maxrss/1024。"""
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS: bytes, Linux: KB
        if os.uname().sysname == "Darwin":
            return int(usage / 1024 / 1024)
        return int(usage / 1024)
    except Exception:  # noqa: BLE001
        return 0


def _sanitize_target(target: str) -> str:
    """目标路径脱敏：只保留文件名（去掉绝对路径）。"""
    if not target:
        return target
    # 去掉目录部分
    name = target.rsplit("/", 1)[-1]
    return name


def _sanitize_findings(findings: list[dict]) -> list[dict]:
    """findings 脱敏：key 名级 + 内容级 PII 模式检测 + evidence 截断（c226, TOP30 方案 26）。

    三层脱敏:
    1. key 名级 + 内容级 PII（c226 新增）: 敏感 key 名 → 值整体替换
       <REDACTED>; PII 模式 regex 检测（email/phone/aws_key/jwt/
       credit_card/ip_address 等 16 类）→ 替换为 [REDACTED:type]
    2. evidence 截断（原有）: >200 字符截断 + "..."
    """
    # 步骤 1: PII 脱敏（key 名级 + 内容级, c226 新增; 失败降级到 key 名级）
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.privacy_redaction import (
            redact_findings,
        )

        findings = redact_findings(findings)
    except Exception:  # noqa: BLE001 - 脱敏失败降级到 key 名级
        sensitive_keys = {
            "password",
            "secret",
            "token",
            "api_key",
            "apikey",
            "private_key",
            "credential",
            "passwd",
        }
        findings = [
            {k: ("<REDACTED>" if k.lower() in sensitive_keys else v) for k, v in f.items()}
            for f in findings
        ]

    # 步骤 2: evidence 截断（原有逻辑, 在 PII 脱敏之后应用）
    sanitized = []
    for f in findings:
        sf = dict(f)
        ev = sf.get("evidence") or sf.get("context") or ""
        if isinstance(ev, str) and len(ev) > 200:
            sf["evidence"] = ev[:200] + "..."
        sanitized.append(sf)
    return sanitized


# ---------------------------------------------------------------------------
# 轨迹记录器
# ---------------------------------------------------------------------------


class TrajectoryRecorder:
    """RSI 数据飞轮轨迹记录器（纯旁路采集）。

    用法：
        rec = TrajectoryRecorder(target="app.apk", intent="secret_extraction")
        rec.start_round(0, decision={"tools": ["detect_data_leakage"]}, source="llm")
        rec.record_tool_call("detect_data_leakage", status="ok", duration_s=1.2,
                              findings_count=3)
        rec.end_round()
        rec.finish(findings=[...], evidence_triples=[...])
    """

    def __init__(self, target: str, intent: str, enabled: bool = ENABLED) -> None:
        self.trace_id = str(uuid.uuid4())
        self.target = target
        self.sanitized_target = _sanitize_target(target)
        self.intent = intent
        self.enabled = enabled
        self.started_at = _now_iso()
        self._start_time = time.time()
        self._start_mem = _peak_memory_mb()
        self.rounds: list[dict] = []
        self._current_round: dict | None = None
        self._cumulative_findings = 0

    def start_round(self, round_no: int, decision: dict, source: str) -> None:
        """开始一轮决策。"""
        self._current_round = {
            "round": round_no,
            "decision": decision,
            "source": source,
            "tool_calls": [],
            "findings_count": 0,
            "cumulative_findings": self._cumulative_findings,
        }
        self.rounds.append(self._current_round)

    def record_tool_call(
        self,
        tool: str,
        status: str,
        duration_s: float,
        findings_count: int = 0,
        error: str | None = None,
        memory_peak_mb: int | None = None,
    ) -> None:
        """记录一次工具调用。"""
        if self._current_round is None:
            return
        call = {
            "tool": tool,
            "status": status,
            "duration_s": round(duration_s, 3),
            "findings_count": findings_count,
        }
        if error:
            call["error"] = error[:200]
        if memory_peak_mb is not None:
            call["memory_peak_mb"] = memory_peak_mb
        self._current_round["tool_calls"].append(call)
        self._current_round["findings_count"] += findings_count
        self._cumulative_findings += findings_count

    def end_round(self) -> None:
        """结束当前轮。"""
        self._current_round = None

    def finish(self, findings: list[dict], evidence_triples: list[dict], rounds_used: int) -> dict:
        """完成轨迹，落盘 JSONL，返回轨迹 dict。"""
        trajectory = {
            "trace_id": self.trace_id,
            "target": self.sanitized_target,
            "intent": self.intent,
            "started_at": self.started_at,
            "ended_at": _now_iso(),
            "total_duration_s": round(time.time() - self._start_time, 3),
            "memory_peak_mb": _peak_memory_mb(),
            "rounds": self.rounds,
            "final": {
                "findings": _sanitize_findings(findings),
                "evidence_triples": evidence_triples,
                "rounds_used": rounds_used,
                "total_findings": len(findings),
            },
        }
        if self.enabled:
            self._persist(trajectory)
        return trajectory

    def _persist(self, trajectory: dict) -> None:
        """落盘 JSONL（append-only）。"""
        try:
            TRAJECTORY_DIR.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now(UTC).strftime("%Y-%m-%d")
            path = TRAJECTORY_DIR / f"{date_str}.jsonl"
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(trajectory, ensure_ascii=False, default=str) + "\n")
        except Exception:  # noqa: BLE001 - 记录失败不阻塞分析
            pass


def record_tool_with_timing(name: str, target: str) -> dict:
    """执行工具并记录耗时/内存（供 TrajectoryRecorder 使用）。

    c223: 集成失败诊断与重试（TOP30 方案 14）——失败 → 诊断 →
    重试策略 → 有界重试; retry_trace 随结果返回（进飞轮轨迹数据）。

    返回 (result_dict, timing_dict)。
    """
    from src.analyzers_unified.ai.agentic_workflow import tool_registry

    start = time.time()
    start_mem = _peak_memory_mb()
    result = _run_tool_with_retry_impl(name, target)
    duration = time.time() - start
    timing = {
        "duration_s": round(duration, 3),
        "memory_peak_mb": _peak_memory_mb(),
        "memory_delta_mb": _peak_memory_mb() - start_mem,
    }
    return result, timing


def _run_tool_impl(name: str, target: str) -> dict:
    """工具执行实现（从 tools_autonomous._run_tool 提取）。"""
    from src.analyzers_unified.ai.agentic_workflow import tool_registry

    for t in tool_registry.get_all_tools():
        if getattr(t, "name", None) == name:
            fn = getattr(t, "func", t)
            try:
                out = fn(target)
                data = out
                for _ in range(3):
                    if isinstance(data, str):
                        data = json.loads(data)
                    elif (
                        isinstance(data, dict)
                        and "findings" not in data
                        and isinstance(data.get("data"), (dict, str))
                    ):
                        data = data["data"]
                    else:
                        break
                return {"tool": name, "status": "ok", "result": data}
            except Exception as exc:  # noqa: BLE001
                return {"tool": name, "status": "error", "error": str(exc)[:200]}
    return {"tool": name, "status": "not_found"}


def _run_tool_with_retry_impl(name: str, target: str, max_retries: int = 2) -> dict:
    """带失败诊断与重试的工具执行（c223, TOP30 方案 14）。

    流程: 执行 → 失败 → 诊断（分类）→ 重试策略 → 有界重试。
    重试结果附带 retry_trace（诊断 + 策略 + 尝试次数）。
    """
    from src.analyzers_unified.ai.agentic_workflow.failure_diagnosis import (
        diagnose_failure,
        plan_retry,
    )

    result = _run_tool_impl(name, target)
    if result.get("status") == "ok":
        return result

    retry_trace: list[dict] = []
    attempt = 0
    while attempt < max_retries:
        diagnosis = diagnose_failure(name, result.get("error", ""), result)
        strategy = plan_retry(diagnosis, attempt_count=attempt, max_retries=max_retries)
        retry_trace.append(
            {
                "attempt": attempt,
                "diagnosis": diagnosis,
                "strategy": strategy.to_dict(),
            }
        )
        if strategy.action not in ("retry_same", "retry_adjusted"):
            # SKIP / SWITCH_TOOL / DEGRADE → 不重试, 直接返回带诊断的结果
            result["retry_trace"] = retry_trace
            return result
        # 重试
        attempt += 1
        result = _run_tool_impl(name, target)
        if result.get("status") == "ok":
            result["retry_trace"] = retry_trace
            return result

    # 重试耗尽 → 最终诊断记录
    diagnosis = diagnose_failure(name, result.get("error", ""), result)
    strategy = plan_retry(diagnosis, attempt_count=attempt, max_retries=max_retries)
    retry_trace.append(
        {
            "attempt": attempt,
            "diagnosis": diagnosis,
            "strategy": strategy.to_dict(),
        }
    )
    result["retry_trace"] = retry_trace
    return result
