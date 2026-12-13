#!/usr/bin/env python3
"""
MultiPhaseHookOrchestrator (top20 #12)
======================================
在 ONE certus device session 内顺序串联多个 certus hook 相位
(spawn_script / attach_script / spawn_probe / probe / early_attach), 统一 device
session 生命周期 + 阶段间状态传递 + 失败降级 + 反欺骗证据聚合。

设计原则 (纯复用, 零重写 certus 调用):
- 复用 tools_certus_device_orchestration 的 4 子进程原语 + setup/teardown/early_attach @tool
- 全部原语注入 (默认真实), 单测注入 mock 验证编排逻辑 (非 mock 子进程内部)
- backend_status 三态: dry_run/mock 永不标 real; 无证据 → unavailable; 真机有证据 → real

完整 spec + 对抗评审: .planning/12_multiphase_orchestrator_spec.md
  + .planning/llm_outputs/workflow_mphoo_review_{architect,antideception,skeptic}.md

NOTE: 本 class 不加 @tool — 它是内部编排 class, 非 LLM 可调用工具 (防 tool_registry 误注册)。
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable, Dict, List, Optional


logger = logging.getLogger(__name__)

# 复用真实原语 (module-level, 可注入)
from src.analyzers_unified.ai.agentic_workflow.tools_certus_device_orchestration import (
    _run_certus_attach_script_subprocess,
    _run_certus_probe_subprocess,
    _run_certus_spawn_probe_subprocess,
    _run_certus_spawn_script_subprocess,
    probe_certus_early_attach,
    setup_physical_device_session,
    teardown_physical_device_session,
)


# ===========================================================================
# 枚举 + Phase 模型
# ===========================================================================


class HookType(StrEnum):
    """相位类型 → 派发原语。"""

    SPAWN_SCRIPT = "spawn_script"  # _run_certus_spawn_script_subprocess (需 script)
    ATTACH_SCRIPT = "attach_script"  # _run_certus_attach_script_subprocess (需 script, 目标须运行)
    SPAWN_PROBE = "spawn_probe"  # _run_certus_spawn_probe_subprocess (无脚本存活探针)
    PROBE = "probe"  # _run_certus_probe_subprocess (需 process_pid/pid_from_state)
    EARLY_ATTACH = "early_attach"  # probe_certus_early_attach (@tool, 自带 restore)


class FailPolicy(StrEnum):
    FAIL_FAST = "fail_fast"  # 失败 → 中止剩余 phase (标 aborted)
    CONTINUE = "continue"  # 失败 → 记录续行


# probe/spawn_probe 返回 probe_messages; spawn_script/attach_script 返回 parsed_messages
_MESSAGE_KEY = {
    HookType.SPAWN_PROBE: "probe_messages",
    HookType.PROBE: "probe_messages",
    HookType.SPAWN_SCRIPT: "parsed_messages",
    HookType.ATTACH_SCRIPT: "parsed_messages",
}


@dataclass
class HookPhase:
    name: str
    hook_type: HookType
    script: Optional[str] = None  # SPAWN_SCRIPT/ATTACH_SCRIPT 必填
    activity_name: Optional[str] = None  # EARLY_ATTACH
    process_pid: Optional[int] = None  # PROBE: 显式 pid
    pid_from_state: Optional[str] = None  # PROBE: 从 state[key] 取 spawn_pid/attach_pid
    precondition: Optional[Callable[[Dict[str, Any]], bool]] = None
    on_fail: FailPolicy = FailPolicy.FAIL_FAST
    force_stop_before: bool = False  # am force-stop package (防 PID 冲突)
    extra_params: Dict[str, Any] = field(default_factory=dict)
    timeout_seconds: Optional[float] = None


# ===========================================================================
# Orchestrator
# ===========================================================================


class MultiPhaseHookOrchestrator:
    """多相位 certus hook 编排器。run(phases) 在单 session 内顺序执行。"""

    def __init__(
        self,
        serial: str,
        package_name: str,
        *,
        dry_run: bool = False,
        setup_fn: Callable[..., Any] = setup_physical_device_session,
        teardown_fn: Callable[..., Any] = teardown_physical_device_session,
        early_attach_fn: Callable[..., Any] = probe_certus_early_attach,
        spawn_script_fn: Callable[..., Any] = _run_certus_spawn_script_subprocess,
        attach_script_fn: Callable[..., Any] = _run_certus_attach_script_subprocess,
        spawn_probe_fn: Callable[..., Any] = _run_certus_spawn_probe_subprocess,
        probe_fn: Callable[..., Any] = _run_certus_probe_subprocess,
        adb_run: Optional[Callable[[List[str]], Any]] = None,
    ) -> None:
        self.serial = serial
        self.package_name = package_name
        self.dry_run = dry_run
        self._setup_fn = setup_fn
        self._teardown_fn = teardown_fn
        self._early_attach_fn = early_attach_fn
        self._spawn_script_fn = spawn_script_fn
        self._attach_script_fn = attach_script_fn
        self._spawn_probe_fn = spawn_probe_fn
        self._probe_fn = probe_fn
        self._adb_run = adb_run or self._default_adb_run

    # ── 调用边界适配器 (地基) ────────────────────────────────────────────
    @staticmethod
    def _call_tool_fn(fn: Callable[..., Any], **kwargs: Any) -> Dict[str, Any]:
        """调用原语并归一为 dict。

        @tool/@standardize_tool_output 包装函数返回 JSON 字符串 (STO envelope);
        注入的 mock / 裸子进程原语返回 dict。统一解包 (含双层 data 嵌套)。
        """
        raw = fn(**kwargs)
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                return {"_unparseable": raw[:500]}
        if hasattr(raw, "content"):  # 兼容 message-like 返回
            content = raw.content
            raw = json.loads(content) if isinstance(content, str) else content
        if isinstance(raw, dict) and "data" in raw:
            inner = raw["data"]
            if isinstance(inner, dict) and "data" in inner:
                return inner["data"] if isinstance(inner["data"], dict) else inner
            return inner if isinstance(inner, dict) else {"data": inner}
        return raw if isinstance(raw, dict) else {"result": raw}

    def _default_adb_run(self, args: List[str]) -> Dict[str, Any]:
        adb = shutil.which("adb") or "adb"
        try:
            r = subprocess.run(
                [adb, "-s", self.serial, *args],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return {"returncode": r.returncode, "stdout": r.stdout.strip()[-300:]}
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)[:200]}

    # ── 入口校验 ──────────────────────────────────────────────────────────
    @staticmethod
    def _validate(phases: List[HookPhase]) -> None:
        if not phases:
            raise ValueError("phases list is empty")
        names = [p.name for p in phases]
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate phase names: {names}")
        for p in phases:
            if p.hook_type in (HookType.SPAWN_SCRIPT, HookType.ATTACH_SCRIPT) and not p.script:
                raise ValueError(f"phase '{p.name}' ({p.hook_type}) requires script")
            if p.hook_type == HookType.PROBE and p.process_pid is None and not p.pid_from_state:
                raise ValueError(f"phase '{p.name}' (probe) requires process_pid or pid_from_state")

    # ── 证据归一 (反欺骗 hoist) ───────────────────────────────────────────
    @staticmethod
    def _extract_phase_evidence(hook_type: HookType, raw: Dict[str, Any]) -> Dict[str, Any]:
        msg_key = _MESSAGE_KEY.get(hook_type, "parsed_messages")
        messages = raw.get(msg_key) or []
        ev: Dict[str, Any] = {
            "hook_type": str(hook_type),
            "script_loaded": bool(raw.get("script_loaded")),
            "messages_received": int(raw.get("messages_received") or 0),
            "messages": list(messages)[:200],  # cap 防内存累积
            "script_errors": raw.get("script_errors") or [],
            "worker_timeout": bool(raw.get("worker_timeout")),
            "worker_exit_code": raw.get("worker_exit_code"),
            "error": raw.get("error"),
        }
        if raw.get("spawn_pid") is not None:
            ev["spawn_pid"] = raw.get("spawn_pid")
        if raw.get("attach_pid") is not None:
            ev["attach_pid"] = raw.get("attach_pid")
        if hook_type == HookType.EARLY_ATTACH:
            ev["ready"] = bool(raw.get("ready"))
            ev["strategy_status"] = raw.get("strategy_status")
            ev["success"] = bool(raw.get("ready"))
        else:
            ev["success"] = (
                ev["script_loaded"] and ev["messages_received"] > 0 and not ev["worker_timeout"]
            )
        return ev

    # ── dispatch ──────────────────────────────────────────────────────────
    def _dispatch(self, phase: HookPhase, state: Dict[str, Any]) -> Dict[str, Any]:
        extra = dict(phase.extra_params)
        subprocess_retry = int(extra.pop("subprocess_retry", 0) or 0)
        if phase.timeout_seconds is not None:
            extra.setdefault("timeout_seconds", phase.timeout_seconds)

        ht = phase.hook_type
        if ht == HookType.SPAWN_SCRIPT:
            fn, kw = (
                self._spawn_script_fn,
                dict(
                    serial=self.serial,
                    package_name=self.package_name,
                    script_source=phase.script,
                    **extra,
                ),
            )
        elif ht == HookType.ATTACH_SCRIPT:
            fn, kw = (
                self._attach_script_fn,
                dict(
                    serial=self.serial,
                    package_name=self.package_name,
                    script_source=phase.script,
                    **extra,
                ),
            )
        elif ht == HookType.SPAWN_PROBE:
            fn, kw = (
                self._spawn_probe_fn,
                dict(
                    serial=self.serial,
                    package_name=self.package_name,
                    **extra,
                ),
            )
        elif ht == HookType.PROBE:
            pid = phase.process_pid
            if pid is None and phase.pid_from_state:
                prior = state.get(phase.pid_from_state, {}) or {}
                pid = prior.get("spawn_pid") or prior.get("attach_pid")
            if pid is None:
                return {
                    "error": f"could not resolve process_pid from state "
                    f"key '{phase.pid_from_state}'"
                }
            fn, kw = (
                self._probe_fn,
                dict(
                    serial=self.serial,
                    process_name=self.package_name,
                    process_pid=int(pid),
                    **extra,
                ),
            )
        elif ht == HookType.EARLY_ATTACH:
            fn, kw = (
                self._early_attach_fn,
                dict(
                    package_name=self.package_name,
                    activity_name=phase.activity_name,
                    device_serial=self.serial,
                    **extra,
                ),
            )
        else:  # pragma: no cover - StrEnum 已穷尽
            return {"error": f"unknown hook_type {ht}"}

        raw = self._call_tool_fn(fn, **kw)
        attempts = 0
        while raw.get("worker_timeout") and attempts < subprocess_retry:
            attempts += 1
            logger.warning(
                "phase '%s' worker_timeout, retry %d/%d", phase.name, attempts, subprocess_retry
            )
            raw = self._call_tool_fn(fn, **kw)
        return raw

    # ── run ──────────────────────────────────────────────────────────────
    def run(self, phases: List[HookPhase]) -> Dict[str, Any]:
        self._validate(phases)

        result: Dict[str, Any] = {
            "serial": self.serial,
            "package_name": self.package_name,
            "dry_run": self.dry_run,
            "ready": False,
            "short_circuit": False,
            "completed": False,
            "aborted": False,
            "phases_skipped_all": False,
            "phases": {},
            "teardown": None,
            "teardown_failed": False,
            "backend_status": "unavailable",
            "execution_proof": {},
        }
        state: Dict[str, Any] = result["phases"]  # precondition 读取累积证据
        session: Dict[str, Any] = {}
        local_port: Optional[int] = None

        try:
            # 1. setup (verify_certus=True: 探测 LIGHT 进程, 与目标 PID 不同, 无 double-attach)
            session = self._call_tool_fn(
                self._setup_fn,
                device_serial=self.serial,
                verify_certus=True,
            )
            local_port = session.get("local_port")
            result["execution_proof"]["session"] = session.get("execution_proof", {})
            ready = bool(session.get("ready"))
            proof = session.get("execution_proof", {}) or {}
            result["ready"] = ready

            # 2. 守门: 未 ready 或 proof 含 blocker → short_circuit
            if not ready or proof.get("blocker"):
                result["short_circuit"] = True
                result["short_circuit_reason"] = (
                    proof.get("blocker")
                    or session.get("error")
                    or session.get("certus_verify_error")
                    or "device session not ready"
                )
                return result

            # 3. 顺序执行
            aborted = False
            for phase in phases:
                if aborted:
                    state[phase.name] = {"status": "aborted", "hook_type": str(phase.hook_type)}
                    continue

                # precondition
                if phase.precondition is not None:
                    try:
                        passed = bool(phase.precondition(dict(state)))
                    except Exception as e:  # noqa: BLE001
                        state[phase.name] = {
                            "status": "precondition_error",
                            "hook_type": str(phase.hook_type),
                            "error": str(e)[:300],
                        }
                        if phase.on_fail == FailPolicy.FAIL_FAST:
                            aborted = True
                        continue
                    if not passed:
                        state[phase.name] = {
                            "status": "skipped",
                            "hook_type": str(phase.hook_type),
                            "skip_reason": "precondition returned False",
                        }
                        continue

                # force_stop_before (防 PID 冲突)
                if phase.force_stop_before:
                    self._adb_run(["shell", "am", "force-stop", self.package_name])

                # dispatch + 证据归一
                raw = self._dispatch(phase, state)
                ev = self._extract_phase_evidence(phase.hook_type, raw)
                ev["status"] = "success" if ev["success"] else "failed"
                state[phase.name] = ev

                if not ev["success"] and phase.on_fail == FailPolicy.FAIL_FAST:
                    aborted = True

            result["aborted"] = aborted

            # 4. 聚合标志
            statuses = [v.get("status") for v in state.values()]
            result["phases_skipped_all"] = bool(phases) and all(s == "skipped" for s in statuses)
            result["completed"] = not aborted and not result["short_circuit"]

            # 5. backend_status 三态 (反欺骗)
            has_evidence = any(v.get("status") == "success" for v in state.values())
            if not has_evidence:
                result["backend_status"] = "unavailable"
            else:
                result["backend_status"] = "simulated" if self.dry_run else "real"

            return result
        finally:
            # 6. teardown 保证 (解析返回, 浮现失败)
            try:
                td = self._call_tool_fn(
                    self._teardown_fn,
                    device_serial=self.serial,
                    local_port=local_port,
                )
                result["teardown"] = td
                # None-is-False 陷阱修复: td={} (unwrap 失败) 时 forwards_removed 为 None,
                # `None is False`=False 不触发 → 补 forward_error / 缺字段判定
                if (
                    td.get("status") == "error"
                    or td.get("forwards_removed") is False
                    or "forward_error" in td
                    or "forwards_removed" not in td
                ):
                    result["teardown_failed"] = True
            except Exception as e:  # noqa: BLE001
                result["teardown"] = {"error": str(e)[:300]}
                result["teardown_failed"] = True
            result["execution_proof"]["phases"] = dict(result["phases"])
            result["execution_proof"]["teardown"] = result["teardown"]
