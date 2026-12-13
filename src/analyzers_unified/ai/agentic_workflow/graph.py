"""
Agentic Workflow Graph
======================
使用 LangGraph 组装 ReAct Agent 状态图。

iter7 CONVERGED方案:
- 引入 ToolNode 替代旧的 Executor (engine.analyze() 黑盒)
- 13个@tool + StandardToolOutput 统一输出层
- SqliteSaver Checkpointer 持久化 (断点恢复/崩溃恢复)
- MemorySaver 保留用于测试
- thread_id = task_id (直接复用业务ID)
- ReAct Loop: Planner → Agent ↔ ToolNode → Reflector → END/Agent

图拓扑:
    START → Planner → Agent ←→ ToolNode
                          ↓
                      Reflector → END / → Agent


iter16 M1:
- ConcurrentToolNode: asyncio.gather并行执行多个tool_calls
- 策略prompt增加并行批次指令
- 平均耗时降低40-60%
"""

import asyncio
import concurrent.futures
import json  # 2026-05-22 (吸自 WSL Ron): 模块级缺失致 line 2129 NameError
import logging
import os
import shutil
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional


# G-82 v3: 专用工具执行线程池 — 替代asyncio.to_thread的默认池
# 避免默认池(min(32, cpu_count+4))被超时工具耗尽导致引擎死锁
# Task #19: max_workers=32 — 8并发 × 最多4个超时后台任务 = 32
_TOOL_THREAD_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=32,
    thread_name_prefix="SentinelTool",
)

# 加载 ~/.env 中的 API Keys (MINIMAX_API_KEY 等)
try:
    from dotenv import load_dotenv

    load_dotenv(os.path.expanduser("~/.env"), override=False)
except ImportError:
    pass

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import ToolMessage
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from .analysis_state import AnalysisState, create_initial_state
from .graph_utils import (
    _FINDING_KEYS,
    _MASVS_KEYWORD_MAP,
    _TOOL_MASVS_MAP,
    _aggregate_findings_from_messages,
    _auto_classify_masvs,
    _detect_dynamic_environment,
    _extract_findings_from_state,
    _extract_findings_from_tool_content,
    _extract_tools_from_messages,
    _extract_workspace_id,
    _load_report_from_workspace,
    _normalize_finding,
)
from .nodes import agent_node, planner_node, reflector_node
from .tool_filter import get_tools_for_strategy, get_tools_with_retriever
from .tool_output import ArtifactRegistry, FindingsStore, ToolCleanupManager, get_tool_timeout
from .tool_registry import get_all_tools


logger = logging.getLogger(__name__)


class ConcurrentToolNode:
    """
    替代LangGraph默认ToolNode，支持并发执行多个tool_calls。

    当LLM一次返回多个tool_calls时（如同时调用analyze_manifest和
    verify_apk_signature），默认ToolNode串行执行。本类使用asyncio.gather
    并行执行独立的tool_calls，降低40-60%总耗时。

    容错策略:
    - 单个tool崩溃不影响其他并行tool
    - 超时自动截断(默认120秒/tool)
    - 错误信息写入ToolMessage供Agent参考
    """

    def __init__(
        self,
        tools: List,
        handle_tool_errors: bool = True,
        messages_key: str = "messages",
        max_concurrency: int = 5,
        tool_timeout: int = 120,
    ):
        self.tool_map = {}
        for t in tools:
            name = getattr(t, "name", getattr(t, "__name__", str(t)))
            self.tool_map[name] = t
        self.handle_tool_errors = handle_tool_errors
        self.messages_key = messages_key
        self.max_concurrency = max_concurrency
        self.tool_timeout = tool_timeout
        # 保留一个标准ToolNode作为fallback
        self._fallback = ToolNode(
            tools,
            handle_tool_errors=handle_tool_errors,
            messages_key=messages_key,
        )
        # iter18: workspace_id缓存 — 避免每次从消息历史扫描
        self._cached_workspace_id = ""
        # 增量持久化: task_id缓存
        self._cached_task_id = ""
        # G-82 v3: 延迟任务注册表 — 超时后asyncio.shield保持的后台任务
        # {tool_name: asyncio.Task} — 完成后自动回收到ArtifactRegistry
        self._deferred_tasks: Dict[str, asyncio.Task] = {}

    def _recover_deferred_tasks(self, tool_calls: list) -> None:
        """G-82 v3: 检查超时后台任务是否已完成，回收结果到ArtifactRegistry。

        在每次工具执行前调用，检查之前超时的工具是否在后台完成了。
        如果完成: 回收结果 → 更新ArtifactRegistry → 去重逻辑自动使用缓存。
        """
        if not self._deferred_tasks:
            return

        recovered = []
        for tname, task in list(self._deferred_tasks.items()):
            if task.done():
                if task.cancelled():
                    recovered.append(tname)
                    continue
                exc = task.exception()
                if exc is not None:
                    logger.warning(f"[DeferredTask] 工具 '{tname}' 超时后失败: {exc}")
                    recovered.append(tname)
                    continue
                try:
                    _result = task.result()
                    import json as _j

                    from .tool_output import ArtifactRegistry, _process_result

                    _processed = _process_result(tname, str(_result) if _result else "")
                    try:
                        _parsed = _j.loads(_processed)
                        if isinstance(_parsed, dict) and _parsed.get("status") != "error":
                            ArtifactRegistry.register(tname, _parsed.get("data", _parsed))
                    except Exception as _e:
                        logger.debug("Non-critical: %s", _e)
                    recovered.append(tname)
                    logger.info(f"[DeferredTask] 工具 '{tname}' 超时后完成, 结果已回收")
                except Exception as e:
                    logger.warning(f"[DeferredTask] 工具 '{tname}' 回收异常: {e}")
                    recovered.append(tname)
        # 清理已完成的deferred tasks
        for tname in recovered:
            self._deferred_tasks.pop(tname, None)

    def _register_deferred_task(self, tool_name: str, task: asyncio.Task) -> None:
        """G-82 v3: 注册超时的asyncio.Task用于后续回收。

        使用add_done_callback自动在任务完成时回收结果到ArtifactRegistry。
        """

        def _on_task_done(t: Any, _tname: Any = tool_name) -> None:
            """后台任务完成回调: 自动回收结果 (Gemini Review Fix: 安全异常处理)"""
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                logger.warning(f"[DeferredTask] 工具 '{_tname}' 在超时后失败: {exc}")
                return
            try:
                _result = t.result()
                import json as _j

                from .tool_output import ArtifactRegistry, _process_result

                _processed = _process_result(_tname, str(_result) if _result else "")
                try:
                    _parsed = _j.loads(_processed)
                    if isinstance(_parsed, dict) and _parsed.get("status") != "error":
                        ArtifactRegistry.register(_tname, _parsed.get("data", _parsed))
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)
                logger.info(
                    f"[DeferredTask] 工具 '{_tname}' 在超时后完成, 结果已自动回收到ArtifactRegistry"
                )
            except Exception as _e:
                logger.warning(f"[DeferredTask] 工具 '{_tname}' 回收异常: {_e}")

        task.add_done_callback(_on_task_done)
        # 如果有旧的deferred task，保留(不取消)
        self._deferred_tasks[tool_name] = task
        logger.info(
            f"[DeferredTask] 工具 '{tool_name}' 超时, "
            f"后台任务已注册 (active={len(self._deferred_tasks)})"
        )

    def _extract_workspace_context(self, state: dict) -> Dict[str, str]:
        """G-160: 从state/messages中提取workspace上下文供自动注入。"""
        ctx: Dict[str, str] = {}
        if not self._cached_workspace_id:
            messages = state.get(self.messages_key, [])
            self._cached_workspace_id = _extract_workspace_id(messages)
        if self._cached_workspace_id:
            ctx["workspace_id"] = self._cached_workspace_id
            ctx["workspace_path"] = self._cached_workspace_id
        return ctx

    def _inject_context(self, tool_call: dict, ctx: Dict[str, str]) -> None:
        """G-160: 向tool_call.args中注入缺失的必需上下文字段。

        解决的问题: LLM Agent有时遗漏workspace_path/workspace_id/findings等
        必需参数，导致Pydantic ValidationError (TrustWallet实战6/71失败)。
        """
        if not ctx:
            return
        tool_name = tool_call.get("name", "")
        tool = self.tool_map.get(tool_name)
        if not tool:
            return
        args = tool_call.get("args", {})

        # 获取工具的input schema以识别必需字段
        properties = {}
        required_fields = set()
        if hasattr(tool, "args_schema") and tool.args_schema:
            try:
                schema = (
                    tool.args_schema.model_json_schema()
                    if hasattr(tool.args_schema, "model_json_schema")
                    else getattr(tool.args_schema, "schema", lambda: {})()
                )
                properties = schema.get("properties", {})
                required_fields = set(schema.get("required", []))
            except Exception as schema_err:
                logger.warning(
                    f"[G-160] Tool '{tool_name}' schema解析失败: "
                    f"{type(schema_err).__name__}: {schema_err}. "
                    f"上下文注入将被跳过。"
                )

        injected = []
        for field_name in ("workspace_path", "workspace_id"):
            if field_name in properties and field_name not in args and field_name in ctx:
                args[field_name] = ctx[field_name]
                injected.append(field_name)

        # M3-Fix: workspace_dir — 大多数工具用此参数名而非workspace_path
        # 当工具有workspace_dir参数但未提供时，注入workspace_path值
        if "workspace_dir" in properties and "workspace_dir" not in args:
            ws_value = ctx.get("workspace_path", "")
            if ws_value:
                args["workspace_dir"] = ws_value
                injected.append("workspace_dir")

        # findings字段: 如果required但缺失，注入空JSON数组
        if "findings" in required_fields and "findings" not in args:
            args["findings"] = "[]"
            injected.append("findings")

        if injected:
            tool_call["args"] = args
            logger.debug(
                "G-160 AUTO_INJECT: %s ← %s",
                tool_name,
                injected,
            )

    async def __call__(self, state: dict) -> dict:
        """执行tool_calls，多个时并发"""
        # H10 fix: 防止实例复用时跨 scan 数据泄露
        _metadata = state.get("metadata", {})
        _current_task_id = (
            state.get("task_id", "")
            or (isinstance(_metadata, dict) and _metadata.get("task_id", ""))
            or ""
        )
        if _current_task_id and _current_task_id != self._cached_task_id:
            self._cached_workspace_id = ""
            self._cached_task_id = _current_task_id
            self._deferred_tasks = {}

        messages = state.get(self.messages_key, [])
        if not messages:
            return {self.messages_key: []}

        last_msg = messages[-1]
        tool_calls = getattr(last_msg, "tool_calls", None) or []

        if not tool_calls:
            return {self.messages_key: []}

        # CIC Fix 6b + R8-S5: 硬限制tool_calls数量
        # 超出限制的tool_calls生成"被系统拦截"的ToolMessage(而非静默丢弃)
        # 防止AIMessage.tool_calls与ToolMessage数量不匹配导致API 400错误
        _MAX_TOOL_CALLS_PER_STEP = 10
        _blocked_msgs = []
        if len(tool_calls) > _MAX_TOOL_CALLS_PER_STEP:
            _blocked = tool_calls[_MAX_TOOL_CALLS_PER_STEP:]
            logger.warning(
                f"[ConcurrentToolNode] LLM生成{len(tool_calls)}个tool_calls, "
                f"截断到{_MAX_TOOL_CALLS_PER_STEP}个 "
                f"(拦截: {[tc.get('name', '?') for tc in _blocked]})"
            )
            # 为被拦截的tool_calls生成占位ToolMessage — 维持API协议完整性
            for _btc in _blocked:
                _blocked_msgs.append(
                    ToolMessage(
                        content=(
                            f'{{"status":"blocked","tool":"{_btc.get("name", "?")}","message":'
                            f'"System concurrency limit ({_MAX_TOOL_CALLS_PER_STEP}) exceeded. '
                            f'This tool was not executed. Call it in the next round."}}'
                        ),
                        tool_call_id=_btc.get("id", ""),
                        name=_btc.get("name", ""),
                    )
                )
            tool_calls = tool_calls[:_MAX_TOOL_CALLS_PER_STEP]

        # G-160: 自动注入缺失的workspace上下文到所有tool_calls
        ws_ctx = self._extract_workspace_context(state)
        if ws_ctx:
            for tc in tool_calls:
                self._inject_context(tc, ws_ctx)

        # ── Deferred Task 回收: 检查超时后台任务是否已完成 ────────
        # asyncio.shield保持的后台任务完成后自动回收到ArtifactRegistry
        self._recover_deferred_tasks(tool_calls)

        # ── Tool Dedup: 精确工具去重 (Fix 9: 状态机驱动) ────────────
        # 规则:
        # 1. 成功工具(in _successful_tools) → 完全去重,返回缓存
        # 2. 超时工具(in _all_called but not _successful, retry < MAX) → 允许重试
        # 3. permanently_failed工具 → 完全去重,返回失败缓存
        # 4. 从未调用的工具 → 正常执行
        _meta = state.get("metadata", {})
        _successful = set(_meta.get("_successful_tools", [])) if isinstance(_meta, dict) else set()
        _perm_failed = (
            set(_meta.get("_permanently_failed_tools", [])) if isinstance(_meta, dict) else set()
        )
        # CIC R29-Fix: terminal chain工具(聚合/报告)豁免DEDUP
        # 这些工具需要在分析后期重新调用以获取完整数据
        _DEDUP_EXEMPT = {"fuse_findings", "generate_report", "generate_executive_summary"}
        _dedup_set = (_successful | _perm_failed) - _DEDUP_EXEMPT
        if _dedup_set:
            try:
                from .tool_output import ArtifactRegistry

                _has_registry = True
            except ImportError:
                _has_registry = False

            deduped_calls = []
            cached_msgs = []
            for tc in tool_calls:
                _tname = tc.get("name", "")
                if _tname in _dedup_set:
                    _cached = ArtifactRegistry.find(_tname) if _has_registry else None
                    # CIC v19-Fix: permanently_failed工具即使无缓存也必须跳过
                    # 防止LLM反复调用已知失败工具(bypass_vm×18次问题)
                    if _cached is not None or _tname in _perm_failed:
                        import json as _j

                        _is_pf = _tname in _perm_failed
                        _is_timeout = isinstance(_cached, dict) and _cached.get("_timed_out")
                        if _is_pf:
                            _status = "permanently_failed"
                        elif _is_timeout:
                            _status = "partial (timed_out)"
                        else:
                            _status = "success"
                        _summary = _j.dumps(
                            {
                                "status": _status,
                                "dedup": True,
                                "message": f"工具{_tname}已在之前执行({_status})，返回缓存结果",
                                "cached_keys": (
                                    list(_cached.keys())[:10]
                                    if isinstance(_cached, dict)
                                    else ("none" if _cached is None else "scalar")
                                ),
                            },
                            ensure_ascii=False,
                        )
                        cached_msgs.append(
                            ToolMessage(
                                content=_summary,
                                tool_call_id=tc["id"],
                                name=_tname,
                            )
                        )
                        logger.info(f"[DEDUP] 跳过工具 {_tname} ({_status})")
                        continue
                deduped_calls.append(tc)

            if cached_msgs and not deduped_calls:
                return {self.messages_key: cached_msgs}
            if cached_msgs:
                tool_calls = deduped_calls

        else:
            cached_msgs = []

        # 单个tool_call → 直接执行(G-160: 统一走_execute_single_tool保证注入生效)
        if len(tool_calls) == 1:
            tc = tool_calls[0]
            result = await self._execute_single_tool(tc, asyncio.Semaphore(1))
            # _execute_single_tool 总是返回 ToolMessage (异常已在内部处理为Error ToolMessage)
            tool_msgs = cached_msgs + [result] + _blocked_msgs
            self._post_process_findings(messages, tool_msgs)
            return {self.messages_key: tool_msgs}

        # 多个tool_calls → 并发执行
        logger.info(
            f"[ConcurrentToolNode] 并发执行 {len(tool_calls)} 个工具: "
            f"{[tc['name'] for tc in tool_calls]}"
        )
        start_time = time.time()

        semaphore = asyncio.Semaphore(self.max_concurrency)
        tasks = [self._execute_single_tool(tc, semaphore) for tc in tool_calls]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 构建ToolMessage列表
        tool_messages = []
        for tc, result in zip(tool_calls, results):
            if isinstance(result, Exception):
                if self.handle_tool_errors:
                    tool_messages.append(
                        ToolMessage(
                            content=f"Error: {type(result).__name__}: {result}",
                            tool_call_id=tc["id"],
                            name=tc["name"],
                        )
                    )
                else:
                    raise result
            else:
                tool_messages.append(result)

        elapsed = time.time() - start_time
        serial_estimate = elapsed * min(len(tool_calls), self.max_concurrency)
        logger.info(
            f"[ConcurrentToolNode] {len(tool_calls)}个工具并发完成, "
            f"耗时{elapsed:.1f}s (串行估计~{serial_estimate:.1f}s)"
        )

        # 合并缓存命中 + 被拦截的ToolMessage
        if cached_msgs or _blocked_msgs:
            tool_messages = cached_msgs + tool_messages + _blocked_msgs

        # iter18: 持久化findings到workspace artifacts
        self._post_process_findings(messages, tool_messages)

        # CIC-M6: 将workspace_id备份到metadata,防止Pruner删除init_workspace消息后丢失
        _result = {self.messages_key: tool_messages}
        if self._cached_workspace_id and os.path.isdir(self._cached_workspace_id):
            _cur_meta = state.get("metadata", {})
            if not _cur_meta.get("workspace_id"):
                _result["metadata"] = {**_cur_meta, "workspace_id": self._cached_workspace_id}

        return _result

    @staticmethod
    def _coerce_tool_args(tool_name: str, tool: Any, args: dict) -> dict:
        """LLM function calling参数类型自动修正。

        常见不匹配:
        - LLM传string给List[str] (如 "a,b" → ["a","b"])
        - LLM传string给bool (如 "true" → True)
        - LLM传int给str (如 123 → "123")
        - LLM传dict给str (序列化为JSON字符串)

        基于tool的Pydantic schema自动修正，避免ValidationError。
        """
        if not hasattr(tool, "args_schema") or not tool.args_schema:
            return args
        try:
            schema = (
                tool.args_schema.model_json_schema()
                if hasattr(tool.args_schema, "model_json_schema")
                else getattr(tool.args_schema, "schema", lambda: {})()
            )
        except Exception:
            return args

        properties = schema.get("properties", {})
        coerced = dict(args)
        for field_name, field_schema in properties.items():
            if field_name not in coerced:
                continue
            val = coerced[field_name]
            field_type = field_schema.get("type", "")
            # anyOf/oneOf handling (Optional fields)
            if not field_type and "anyOf" in field_schema:
                for sub in field_schema["anyOf"]:
                    if sub.get("type") != "null":
                        field_type = sub.get("type", "")
                        field_schema = sub
                        break

            # string → array: 先尝试JSON解析,再降级逗号分割
            # P22-fix: 逗号分割可能破坏含逗号的路径/值(如"/data/com.app,v2/lib")
            if field_type == "array" and isinstance(val, str):
                import json as _json_mod

                _parsed_arr = None
                # 优先: JSON数组格式 (LLM可能传'["a","b"]')
                if val.startswith("["):
                    try:
                        _parsed_arr = _json_mod.loads(val)
                        if isinstance(_parsed_arr, list):
                            coerced[field_name] = [str(v) for v in _parsed_arr if v]
                    except (ValueError, TypeError):
                        _parsed_arr = None
                if _parsed_arr is None:
                    # 降级: 逗号分割,但只在有多个逗号分隔段时
                    parts = [v.strip() for v in val.split(",") if v.strip()]
                    if len(parts) > 1:
                        coerced[field_name] = parts
                    else:
                        # 单值: 包装为单元素数组(不做split,避免破坏路径)
                        coerced[field_name] = [val] if val.strip() else []
            # dict → array: LLM传 {"reason": "..."} 给 List[str] 时提取值
            elif field_type == "array" and isinstance(val, dict):
                coerced[field_name] = [str(v) for v in val.values() if v]
            # string → boolean
            elif field_type == "boolean" and isinstance(val, str):
                coerced[field_name] = val.lower() in ("true", "1", "yes")
            # int/number → string
            elif field_type == "string" and isinstance(val, (int, float)):
                coerced[field_name] = str(val)
            # dict → string (JSON serialize)
            elif field_type == "string" and isinstance(val, dict):
                import json as _json_mod

                coerced[field_name] = _json_mod.dumps(val, ensure_ascii=False)
            # string → integer
            elif field_type == "integer" and isinstance(val, str):
                try:
                    coerced[field_name] = int(val)
                except ValueError:
                    pass
            # string → object/dict: JSON parse
            elif field_type == "object" and isinstance(val, str):
                import json as _json_mod

                try:
                    coerced[field_name] = _json_mod.loads(val)
                except (ValueError, TypeError):
                    pass

        return coerced

    @staticmethod
    def _count_findings(content: str) -> int:
        """从工具输出中提取实际findings数量(结构化解析)。

        优先JSON解析找findings/vulnerabilities列表长度,
        回退到行级'severity'字段匹配(排除非finding上下文)。
        """
        import json as _json
        import re as _re

        if not content or len(content) < 10:
            return 0

        # 1) 尝试JSON解析 — standardize_tool_output返回JSON格式
        try:
            data = _json.loads(content)
            if isinstance(data, dict):
                for key in ("findings", "vulnerabilities", "issues", "results"):
                    val = data.get(key)
                    if isinstance(val, list):
                        return len(val)
                # 检查data字段内嵌的findings
                inner = data.get("data", {})
                if isinstance(inner, dict):
                    for key in ("findings", "vulnerabilities"):
                        val = inner.get(key)
                        if isinstance(val, list):
                            return len(val)
            elif isinstance(data, list):
                # 直接返回列表中有severity字段的项数
                return sum(1 for item in data if isinstance(item, dict) and "severity" in item)
        except (ValueError, TypeError):
            pass

        # 2) 回退: 计算独立的"severity"字段出现次数(排除日志/错误噪音)
        return len(
            _re.findall(
                r'"severity"\s*:\s*"(?:critical|high|medium|low|info)"', content, _re.IGNORECASE
            )
        )

    async def _execute_single_tool(
        self, tool_call: dict, semaphore: asyncio.Semaphore
    ) -> ToolMessage:
        """执行单个tool_call — ConcurrentToolNode是唯一超时权威 (G-82 v3)。

        架构变更(v3):
        - 装饰器层(standardize_tool_output)不再管理超时/线程
        - 本方法通过asyncio.to_thread + asyncio.wait_for统一管理超时
        - 超时后使用asyncio.shield保持后台任务,允许延迟回收结果
        - 消除了v2的双线程池问题(asyncio.to_thread + ThreadPoolExecutor)
        """
        async with semaphore:
            tool_name = tool_call["name"]
            tool_args = tool_call.get("args", {})
            tool_call_id = tool_call["id"]
            _tool_start_time = time.time()

            tool = self.tool_map.get(tool_name)
            if not tool:
                return ToolMessage(
                    content=f"Error: Unknown tool '{tool_name}'",
                    tool_call_id=tool_call_id,
                    name=tool_name,
                )

            # 参数类型自动修正: 防止LLM传错类型导致ValidationError
            tool_args = self._coerce_tool_args(tool_name, tool, tool_args)

            # P2-8: 工具依赖链检查 — 上游工具超时/失败时注入降级提示
            try:
                from .tool_output import check_tool_dependencies

                _dep_warn = check_tool_dependencies(tool_name)
                if _dep_warn:
                    logger.info(f"[DepCheck] {tool_name}: {_dep_warn}")
                    tool_args["_dependency_warning"] = _dep_warn
            except ImportError:
                pass

            # T1.2: 工具调用审计日志 — 记录开始
            try:
                from .tool_permissions import audit_tool_invocation

                audit_tool_invocation(tool_name, tool_args, result_status="started")
            except Exception:
                pass  # 审计不阻塞工具执行

            # v5-fix: 单个ToolMessage内容上限 — 防止巨大输出撑爆LLM上下文
            _MAX_TOOL_OUTPUT_CHARS = 30_000  # 30KB ~= 7.5K tokens

            # G-82 v3: 自定义线程池 + asyncio.shield保持后台任务
            # 使用_TOOL_THREAD_POOL替代asyncio.to_thread的默认池,防止线程池耗尽
            loop = asyncio.get_running_loop()
            _inner_task = asyncio.ensure_future(
                loop.run_in_executor(_TOOL_THREAD_POOL, tool.invoke, tool_args)
            )

            # Task #18: per-tool分级超时; 未配置工具回落构造函数 self.tool_timeout
            # (原丢弃调用方传入的 tool_timeout, 用硬编码 120 — 静默失效缺陷)
            _per_tool_timeout = get_tool_timeout(tool_name, default=self.tool_timeout)
            try:
                result = await asyncio.wait_for(
                    asyncio.shield(_inner_task),
                    timeout=_per_tool_timeout,
                )
                content = str(result) if result is not None else ""
                # v5-fix + CIC Fix 6a: 截断过大输出并注册完整数据到ArtifactRegistry
                if len(content) > _MAX_TOOL_OUTPUT_CHARS:
                    # 先注册完整输出到ArtifactRegistry (之前只声称注册但未实际执行)
                    try:
                        from .tool_output import ArtifactRegistry

                        ArtifactRegistry.register(f"{tool_name}_full_output", content)
                    except Exception as _reg_err:
                        logger.debug("ArtifactRegistry注册失败: %s", _reg_err)
                    _head = content[: _MAX_TOOL_OUTPUT_CHARS - 200]
                    _tail = content[-200:]
                    content = (
                        f"{_head}\n...[截断: {len(content)}→{_MAX_TOOL_OUTPUT_CHARS}字符, "
                        f"完整数据已注册到ArtifactRegistry(key={tool_name}_full_output)]...\n{_tail}"
                    )
                    logger.info(
                        f"[ConcurrentToolNode] 工具 '{tool_name}' 输出过大, "
                        f"截断: {len(str(result))}→{len(content)} chars"
                    )
                # v2.0: 效率监控 — 记录成功执行 (结构化findings计数)
                try:
                    from .tools_efficiency_monitor import record_tool_execution

                    record_tool_execution(
                        tool_name,
                        time.time() - _tool_start_time,
                        findings_count=self._count_findings(content),
                        success=True,
                    )
                except Exception:
                    pass
                # T1.2: 审计日志 — 记录成功
                try:
                    from .tool_permissions import audit_tool_invocation

                    audit_tool_invocation(
                        tool_name,
                        tool_args,
                        result_status="success",
                        duration_ms=(time.time() - _tool_start_time) * 1000,
                    )
                except Exception:
                    pass
                return ToolMessage(
                    content=content,
                    tool_call_id=tool_call_id,
                    name=tool_name,
                )
            except TimeoutError:
                # G-82 v3: shield阻止了_inner_task被cancel — 后台继续运行
                # 注册deferred task用于后续回收
                self._register_deferred_task(tool_name, _inner_task)

                # 注册partial结果到ArtifactRegistry — 防止去重逻辑认为未调用
                try:
                    from .tool_output import ArtifactRegistry

                    ArtifactRegistry.register(
                        tool_name,
                        {
                            "_timed_out": True,
                            "timeout_seconds": _per_tool_timeout,
                            "message": f"Tool timed out after {_per_tool_timeout}s, "
                            f"background task still running",
                        },
                    )
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

                logger.warning(
                    f"[ConcurrentToolNode] 工具 '{tool_name}' "
                    f"超时({_per_tool_timeout}s), 后台任务继续运行 "
                    f"(active_deferred={len(self._deferred_tasks)})"
                )
                # v2.0: 效率监控 — 记录超时
                try:
                    from .tools_efficiency_monitor import record_tool_execution

                    record_tool_execution(
                        tool_name,
                        _per_tool_timeout,
                        success=False,
                        error="timeout",
                    )
                except Exception:
                    pass
                # T1.2: 审计日志 — 记录超时
                try:
                    from .tool_permissions import audit_tool_invocation

                    audit_tool_invocation(
                        tool_name,
                        tool_args,
                        result_status="timeout",
                        duration_ms=_per_tool_timeout * 1000,
                    )
                except Exception:
                    pass
                return ToolMessage(
                    content=(
                        f'{{"status":"partial","tool":"{tool_name}",'
                        f'"timeout":{_per_tool_timeout},'
                        f'"message":"Tool timed out. Background task still running '
                        f'and may recover results later. DO NOT retry."}}'
                    ),
                    tool_call_id=tool_call_id,
                    name=tool_name,
                )
            except Exception as e:
                # 异常时取消后台任务(不需要deferred recovery)
                _inner_task.cancel()
                logger.warning(
                    f"[ConcurrentToolNode] 工具 '{tool_name}' 异常: {type(e).__name__}: {e}"
                )
                # CIC v19-Fix: 注册失败结果到ArtifactRegistry — 防止DEDUP跳过失效
                # 没有注册时,permanently_failed工具会被LLM反复调用(bypass_vm×18次)
                try:
                    from .tool_output import ArtifactRegistry

                    ArtifactRegistry.register(
                        tool_name,
                        {
                            "_error": True,
                            "error_type": type(e).__name__,
                            "message": f"Tool failed: {type(e).__name__}: {str(e)[:200]}",
                        },
                    )
                except Exception:
                    pass
                # v2.0: 效率监控 — 记录异常
                try:
                    from .tools_efficiency_monitor import record_tool_execution

                    record_tool_execution(
                        tool_name,
                        time.time() - _tool_start_time,
                        success=False,
                        error=f"{type(e).__name__}: {str(e)[:100]}",
                    )
                except Exception:
                    pass
                # T1.2: 审计日志 — 记录失败
                try:
                    from .tool_permissions import audit_tool_invocation

                    audit_tool_invocation(
                        tool_name,
                        tool_args,
                        result_status="error",
                        duration_ms=(time.time() - _tool_start_time) * 1000,
                        error=f"{type(e).__name__}: {str(e)[:200]}",
                    )
                except Exception:
                    pass
                if self.handle_tool_errors:
                    return ToolMessage(
                        content=f"Error: {type(e).__name__}: {e}",
                        tool_call_id=tool_call_id,
                        name=tool_name,
                    )
                raise

    def _post_process_findings(
        self,
        prev_messages: list,
        new_messages: list,
    ):
        """
        iter18: 从工具返回结果中提取findings并持久化到workspace artifacts。

        解决 findings=0 根因: 工具产生的findings只存在于ToolMessage中,
        generate_report扫描workspace/artifacts/时找不到任何数据。

        此方法在每批工具执行后自动运行:
        1. 从消息历史中定位workspace_id
        2. 解析每个ToolMessage的StandardToolOutput
        3. 提取findings并写入workspace/artifacts/{tool_name}_findings.json
        """
        import json as json_mod

        # 1. 查找workspace_id (使用缓存避免重复扫描)
        if not self._cached_workspace_id:
            self._cached_workspace_id = _extract_workspace_id(prev_messages + new_messages)

        workspace_id = self._cached_workspace_id
        if not workspace_id or not os.path.isdir(workspace_id):
            return

        # 2. 创建artifacts目录
        artifacts_dir = os.path.join(workspace_id, "artifacts")
        os.makedirs(artifacts_dir, exist_ok=True)

        # 3. 从每个ToolMessage提取findings
        total_persisted = 0
        for msg in new_messages:
            name = getattr(msg, "name", "") or ""
            content = getattr(msg, "content", "") or ""
            if (
                not content
                or content.startswith("Error:")
                or name in ("generate_report", "init_workspace", "persist_to_knowledge_graph")
            ):
                continue

            # G-BUG-CRITICAL: 持久化完整工具输出数据(供报告深度分析章节使用)
            # 不论是否有findings, 只要ArtifactRegistry有数据就保存
            try:
                from src.analyzers_unified.ai.agentic_workflow.tool_output import (
                    ArtifactRegistry as _AR,
                )

                full_data = _AR.find(name)
                if isinstance(full_data, dict) and len(full_data) > 1:
                    data_path = os.path.join(artifacts_dir, f"{name}_data.json")
                    with open(data_path, "w", encoding="utf-8") as df:
                        json_mod.dump(full_data, df, indent=2, ensure_ascii=False, default=str)
            except Exception as _e:
                logger.debug("Non-critical: %s", _e)  # 非关键路径

            findings = _extract_findings_from_tool_content(content, name)
            if not findings:
                continue

            # 写入artifact文件 (追加模式)
            artifact_path = os.path.join(
                artifacts_dir,
                f"{name}_findings.json",
            )
            existing = []
            if os.path.exists(artifact_path):
                try:
                    with open(artifact_path) as f:
                        data = json_mod.load(f)
                    existing = data.get("findings", []) if isinstance(data, dict) else data
                except (OSError, json_mod.JSONDecodeError) as read_err:
                    logger.warning(
                        f"[FindingsCollector] 读取已有findings失败, 将覆盖: "
                        f"{artifact_path}: {type(read_err).__name__}: {read_err}"
                    )
                    existing = []
                except Exception as unexpected:
                    logger.error(
                        f"[FindingsCollector] 读取时意外异常: {artifact_path}: {unexpected}"
                    )
                    existing = []

            # 去重: 基于 (title, description, severity) 组合键
            existing_keys = set()
            for f_item in existing:
                if isinstance(f_item, dict):
                    key = (
                        f_item.get("title", ""),
                        f_item.get("description", "")[:200],
                        f_item.get("severity", ""),
                    )
                    existing_keys.add(key)
            deduped_new = []
            for f_item in findings:
                if isinstance(f_item, dict):
                    key = (
                        f_item.get("title", ""),
                        f_item.get("description", "")[:200],
                        f_item.get("severity", ""),
                    )
                    if key not in existing_keys:
                        deduped_new.append(f_item)
                        existing_keys.add(key)
                else:
                    deduped_new.append(f_item)
            existing.extend(deduped_new)
            try:
                with open(artifact_path, "w", encoding="utf-8") as f:
                    json_mod.dump(
                        {"findings": existing},
                        f,
                        indent=2,
                        ensure_ascii=False,
                        default=str,
                    )
            except OSError as io_err:
                logger.error(
                    f"[FindingsCollector] 写入失败: {artifact_path}: "
                    f"{type(io_err).__name__}: {io_err} "
                    f"({len(findings)} findings未保存)"
                )
                continue

            total_persisted += len(findings)
            logger.info(f"[FindingsCollector] {name}: {len(findings)} findings → {artifact_path}")

            # 增量持久化到FindingsStore (SQLite)
            try:
                if self._cached_task_id:
                    FindingsStore.persist_tool_result(
                        task_id=self._cached_task_id,
                        tool_name=name,
                        findings=findings,
                    )
            except ValueError as val_err:
                logger.error(f"[FindingsStore] 数据格式错误(需修复代码): {name}: {val_err}")
            except (ConnectionError, OSError) as conn_err:
                logger.warning(f"[FindingsStore] 临时故障(将在下次重试): {name}: {conn_err}")
            except Exception as store_err:
                logger.error(
                    f"[FindingsStore] 意外异常: {name}: {type(store_err).__name__}: {store_err}"
                )

        if total_persisted:
            logger.info(
                f"[FindingsCollector] 批次合计: {total_persisted} findings 持久化到 {artifacts_dir}"
            )


# =============================================================================
# Findings提取辅助函数 (iter18: 解决findings=0)
# =============================================================================

# 不同工具存放findings的key名称
# G-161: 扩展覆盖所有已知工具输出变体, 消除提取盲区


# 关键词 → MASVS映射 (比reporting_patch中更完整)


def build_analysis_graph(
    llm: BaseChatModel,
    tools: Optional[List] = None,
    checkpointer_mode: str = "sqlite",
    checkpoint_db_path: Optional[str] = None,
    judge_llm: Optional[BaseChatModel] = None,
    strategy: Optional[str] = None,
    file_format: Optional[str] = None,
    analysis_query: str = "",
    use_supervisor: bool = False,
):
    """
    构建并编译基于 LangGraph 的 ReAct Agent Workflow。

    Args:
        llm: BaseChatModel实例 (ChatOpenAI/ChatGoogleGenAI 等)
             必须支持 .bind_tools() 方法
        tools: 工具列表，默认使用 langgraph_tools.get_all_tools()
        checkpointer_mode: 持久化模式
            - "sqlite": SqliteSaver (默认, 支持崩溃恢复)
            - "memory": MemorySaver (仅测试, 进程退出丢失)
            - "none": 无持久化
        checkpoint_db_path: SQLite数据库路径 (仅sqlite模式)
        judge_llm: LLM-as-Judge用的小模型 (可选, 为None则使用静态规则)

    Returns:
        CompiledGraph: 编译好的 LangGraph 图

    Usage:
        from langchain_openai import ChatOpenAI

        llm = ChatOpenAI(
            base_url="http://127.0.0.1:8767/v1",
            model="gemini-2.5-pro",
            api_key="not-needed",
        )
        graph = build_analysis_graph(llm)

        # 运行 — thread_id 直接使用 task_id
        config = {
            "configurable": {"thread_id": task_id},
            "recursion_limit": 50,
        }
        result = graph.invoke(initial_state, config=config)

        # 断点恢复 — 崩溃后使用同一 thread_id
        resumed = graph.invoke(None, config=config)
    """

    # 1. 初始化工具集 + 策略过滤 + format-aware裁剪
    if tools is None:
        all_tools = get_all_tools()
        if strategy and analysis_query:
            tools = get_tools_with_retriever(strategy, all_tools, query=analysis_query)
        elif strategy:
            tools = get_tools_for_strategy(strategy, all_tools)
        else:
            tools = all_tools

    # P6: FULL_PENTEST format-aware裁剪 — 492工具全绑定会稀释LLM注意力
    # 按文件格式排除不相关工具(APK分析不需要PE/ELF/iOS工具)
    _pre_filter = len(tools)
    if file_format and strategy == "FULL_PENTEST":
        from .node_utils import (
            _FORMAT_EXCLUSIONS,  # 2026-05-22 (吸 Ron): _FORMAT_EXCLUSIONS 在 node_utils.py:82
        )

        _exclusions = _FORMAT_EXCLUSIONS.get(file_format, frozenset())
        if _exclusions:
            tools = [
                t
                for t in tools
                if getattr(t, "name", getattr(t, "__tool_name__", "")) not in _exclusions
            ]
            logger.info(
                f"[P6] FULL_PENTEST format={file_format}: "
                f"裁剪 {_pre_filter}→{len(tools)} 工具 "
                f"(排除 {_pre_filter - len(tools)} 个不相关工具)"
            )

    logger.info(
        f"构建ReAct Graph: {len(tools)}个工具" + (f" (策略: {strategy})" if strategy else "")
    )

    # 2. LLM绑定工具 (function calling)
    llm_with_tools = llm.bind_tools(tools)

    # 3. 创建ConcurrentToolNode (iter16: 并发执行多tool_calls)
    # Task #18: per-tool超时取代统一超时(get_tool_timeout函数)
    # Task #19: 并发5→8 — M3 Max 128GB可支撑, 配合线程池32 workers
    _tool_timeout = 180 if strategy == "FULL_PENTEST" else 120
    tool_node = ConcurrentToolNode(
        tools,
        handle_tool_errors=True,
        messages_key="messages",
        max_concurrency=8,
        tool_timeout=_tool_timeout,
    )

    # 4. 初始化状态图
    workflow = StateGraph(AnalysisState)

    # 5. 包装节点，注入外部依赖
    async def planner_wrapper(state: AnalysisState) -> Any:
        return await planner_node(state, tools)

    async def agent_wrapper(state: AnalysisState) -> Any:
        return await agent_node(state, llm_with_tools)

    async def reflector_wrapper(state: AnalysisState) -> Any:
        return await reflector_node(state, judge_llm=judge_llm)

    # 6. 添加节点
    workflow.add_node("planner", planner_wrapper)
    workflow.add_node("agent", agent_wrapper)
    workflow.add_node("tools", tool_node)
    workflow.add_node("reflector", reflector_wrapper)

    # Phase 19: 可选Supervisor节点 — 在planner和agent之间注入分析规划
    if use_supervisor:
        try:
            from .agent_supervisor import SupervisorNode

            _supervisor_node = SupervisorNode(mode="plan", enabled=True)

            async def supervisor_wrapper(state: Any) -> Any:
                return await _supervisor_node(state)

            workflow.add_node("supervisor", supervisor_wrapper)
            logger.info("[build_analysis_graph] Supervisor node enabled (plan mode)")
        except (ImportError, Exception) as _sup_err:
            use_supervisor = False
            logger.warning("SupervisorNode unavailable: %s", _sup_err)

    # 7. 定义数据流边 (Edges)
    # START → Planner (初始化system prompt和目标)
    workflow.add_edge(START, "planner")
    if use_supervisor:
        # Planner → Supervisor → Agent
        workflow.add_edge("planner", "supervisor")
        workflow.add_edge("supervisor", "agent")
    else:
        # Planner → Agent (原有行为)
        workflow.add_edge("planner", "agent")
    # ToolNode → Agent (工具执行完毕,回到Agent继续推理)
    workflow.add_edge("tools", "agent")

    # 8. Agent条件边: 是否调用工具?
    # tools_condition 检查AI消息是否包含tool_calls
    # - "tools" → ToolNode执行
    # - "__end__" → 映射到Reflector (质量门控)
    workflow.add_conditional_edges(
        "agent",
        tools_condition,
        {
            "tools": "tools",
            "__end__": "reflector",
        },
    )

    # 9. Reflector条件边: 继续还是结束?
    def reflector_router(state: AnalysisState) -> str:
        """Reflector决策路由 — CIC共识Fix 3: 确定性终止门控。

        代码级布尔检查优先于LLM Judge,避免Judge幻觉导致的无效重试。
        终止条件: generate_report已成功执行 (metadata可靠数据,不依赖messages)。
        """
        # CIC-M2: 最高优先级 — CRITICAL上下文溢出终止信号
        # 在should_continue之前检查,防止agent再次LLM调用导致二次OOM
        _meta = state.get("metadata", {})
        if _meta.get("_routing_override") == "END_CRITICAL":
            _succ_count = len(set(_meta.get("_successful_tools", [])))
            logger.info(
                f"[reflector_router] END_CRITICAL: 上下文溢出强制终止, "
                f"successful_tools={_succ_count}, "
                f"sentinel_analyze后处理将组装emergency report"
            )
            return END

        if state.get("should_terminate", False):
            return END
        if not state.get("should_continue", True):
            return END

        # CIC共识Fix 3: 确定性终止门控
        # 当generate_report已成功执行时,允许终止(不再强制继续)
        _successful = set(_meta.get("_successful_tools", []))

        # CIC R8-S2 + R9-Q3: CRITICAL压缩后强制终止
        # 条件1: generate_report已成功 → 正常终止
        # 条件2: generate_report已尝试但失败 → 也终止(防止95%+ token死循环)
        if _meta.get("_ctx_force_report"):
            _all_called = set(_meta.get("_all_called_tools", []))
            if "generate_report" in _successful:
                logger.info(
                    "[reflector_router] CRITICAL强制终止: 上下文已达极限, "
                    f"报告已生成, successful_tools={len(_successful)}"
                )
                return END
            if "generate_report" in _all_called:
                # generate_report已调用但失败 — 强制END防止死循环
                logger.warning(
                    "[reflector_router] CRITICAL安全终止: generate_report已尝试但失败, "
                    f"强制终止防止95%+ token死循环, successful_tools={len(_successful)}"
                )
                return END

        if "generate_report" in _successful:
            # 报告已生成,检查是否coverage也达标
            _forced = _meta.get("forced_strategy", "")
            if _forced in ("FULL_PENTEST", "FINANCIAL_DEEP", "MASSIVE_APP"):
                # 深度策略: 需要Judge确认(可能还有未覆盖工具)
                # 但如果should_continue=True说明Reflector认为还要继续
                pass  # 由上面的should_continue控制
            else:
                # 非深度策略: 报告生成即可终止
                logger.info(
                    "[reflector_router] 确定性终止: generate_report已成功, "
                    f"successful_tools={len(_successful)}"
                )
                return END

        return "agent"

    workflow.add_conditional_edges(
        "reflector",
        reflector_router,
        {
            "agent": "agent",
            END: END,
        },
    )

    # 10. 编译图 (Checkpointer — 由sentinel_analyze传入或按mode创建)
    if checkpointer_mode == "external" and checkpoint_db_path is not None:
        # sentinel_analyze已创建好的AsyncSqliteSaver，通过checkpoint_db_path传入
        checkpointer = checkpoint_db_path  # 这里复用参数传递checkpointer对象
        logger.info("外部Checkpointer (AsyncSqliteSaver, 崩溃可恢复)")
    elif checkpointer_mode == "memory":
        checkpointer = MemorySaver()
        logger.info("MemorySaver Checkpointer (仅测试, 无崩溃恢复)")
    else:
        checkpointer = None
        logger.warning("无Checkpointer (不推荐)")

    compiled = workflow.compile(checkpointer=checkpointer)

    logger.info("ReAct Graph 编译完成")
    return compiled


# =============================================================================
# LLM Provider 工厂 (iter17: 多provider路由)
# =============================================================================

# 已验证支持function calling的provider配置
_PROVIDER_CONFIGS = {
    "minimax": {
        "type": "openai_compat",
        "base_url": "http://127.0.0.1:8767/v1",  # 通过Gateway代理,避免直连CLOSE_WAIT挂死
        "api_key": "not-needed",
        "default_model": "MiniMax-M2.5-highspeed",
        "supports_tool_calling": True,
        "no_safety_filter": True,  # 无内容过滤,适合安全研究
        "models": {
            "MiniMax-M2.5": {"context": 204800, "speed": "60tps", "thinking": True},
            "MiniMax-M2.5-highspeed": {"context": 204800, "speed": "100tps", "thinking": True},
        },
    },
    "zai": {
        "type": "openai_compat",
        "base_url": "https://api.z.ai/api/coding/paas/v4",
        "api_key_env": "ZAI_API_KEY",
        "default_model": "glm-5",
        "supports_tool_calling": True,
    },
    "gemini": {
        "type": "native_google",
        "api_key_env": "GOOGLE_API_KEY",
        "fallback_key_env": "GEMINI_API_KEY",
        "default_model": "gemini-2.5-pro",
        "supports_tool_calling": True,
    },
    "anthropic": {
        "type": "native_anthropic",
        "api_key_env": "ANTHROPIC_API_KEY",
        "default_model": "claude-sonnet-4-5-20250929",
        "supports_tool_calling": True,
    },
    "gateway": {
        "type": "openai_compat",
        "base_url": "http://127.0.0.1:8767/v1",
        "api_key": "not-needed",
        "default_model": "gemini-2.5-flash",
        "supports_tool_calling": True,
        "models": {
            "gemini-3.1-pro-high": {"context": 1048576, "speed": "30tps", "thinking": True},
            "gemini-3.1-pro-preview": {"context": 1048576, "speed": "40tps", "thinking": True},
            "gemini-2.5-pro": {"context": 1048576, "speed": "40tps", "thinking": True},
            "gemini-2.5-flash": {"context": 1048576, "speed": "80tps", "thinking": True},
            "gemini-3-flash-preview": {"context": 1048576, "speed": "80tps", "thinking": False},
            "kimi-k2.5": {"context": 262144, "speed": "50tps", "thinking": True},
            "deepseek-v3.2": {"context": 131072, "speed": "30tps", "thinking": True},
            "qwen3-coder:480b": {"context": 131072, "speed": "20tps", "thinking": True},
        },
    },
}

# 策略 → 最优LLM自动选择 (上下文需求驱动)
# v7-fix: Antigravity宕机 + Ollama Cloud不支持492工具tool_call
# MiniMax原生支持OpenAI tool calling + 204K上下文
_STRATEGY_LLM_DEFAULTS = {
    "FULL_PENTEST": {
        "provider": "minimax",
        "model": "MiniMax-M2.5-highspeed",
        "context": 204800,
        "reason": "MiniMax highspeed 100tps, 204K ctx, native tool_call",
    },
    "MASSIVE_APP": {
        "provider": "minimax",
        "model": "MiniMax-M2.5-highspeed",
        "context": 204800,
        "reason": "MiniMax highspeed for large app analysis",
    },
    "FINANCIAL_DEEP": {
        "provider": "minimax",
        "model": "MiniMax-M2.5-highspeed",
        "context": 204800,
        "reason": "MiniMax highspeed for financial deep analysis",
    },
}

# 上下文溢出时的降级链: MiniMax优先, Ollama Cloud/Gemini备选
_CONTEXT_FALLBACK_CHAIN = [
    {"provider": "minimax", "model": "MiniMax-M2.5-highspeed", "context": 204800},
    {"provider": "minimax", "model": "MiniMax-M2.5", "context": 204800},
    {"provider": "gateway", "model": "gemini-3.1-pro-high", "context": 1048576},
]


def _create_llm(
    provider: str,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout: int = 120,
    streaming: bool = False,
) -> "BaseChatModel":
    """
    创建LLM实例，支持多provider路由 (iter17)。

    Args:
        provider: "zai" | "gemini" | "anthropic" | "gateway" | "openai"
        model: 模型名称 (None=使用provider默认)
        base_url: 覆盖provider默认base_url
        api_key: 覆盖provider默认api_key
        timeout: 请求超时秒数
        streaming: 启用SSE流式(FULL_PENTEST防止Gateway连接超时)
    """
    config = _PROVIDER_CONFIGS.get(provider, {})
    effective_model = model or config.get("default_model", "glm-5")
    ptype = config.get("type", "openai_compat")

    # 解析API key
    if api_key:
        effective_api_key = api_key
    elif config.get("api_key"):
        effective_api_key = config["api_key"]
    elif config.get("api_key_env"):
        effective_api_key = os.environ.get(config["api_key_env"], "")
        if not effective_api_key and config.get("fallback_key_env"):
            effective_api_key = os.environ.get(config["fallback_key_env"], "")
        if not effective_api_key:
            raise ValueError(f"Provider '{provider}' 需要环境变量 {config['api_key_env']}")
    else:
        effective_api_key = "not-needed"

    logger.info(f"创建LLM: provider={provider}, model={effective_model}, type={ptype}")

    # Native Google Gemini (langchain-google-genai)
    if ptype == "native_google":
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError:
            raise ImportError("pip install langchain-google-genai")
        if effective_api_key and effective_api_key != "not-needed":
            os.environ["GOOGLE_API_KEY"] = effective_api_key
        return ChatGoogleGenerativeAI(
            model=effective_model,
            temperature=0,
            request_timeout=timeout,
        )

    # Native Anthropic (langchain-anthropic)
    if ptype == "native_anthropic":
        try:
            from langchain_anthropic import ChatAnthropic
        except ImportError:
            raise ImportError("pip install langchain-anthropic")
        return ChatAnthropic(
            model=effective_model,
            api_key=effective_api_key,
            temperature=0,
            timeout=timeout,
        )

    # OpenAI-compatible (ChatOpenAI) — for zai, gateway, openai
    from langchain_openai import ChatOpenAI

    effective_base_url = base_url or config.get("base_url", "http://127.0.0.1:8767/v1")

    # E2E Fix: 自定义httpx client — 禁用连接池idle timeout防止TCP断连
    # 问题: 工具执行60+秒时TCP连接被Gateway idle timeout关闭,
    # 导致后续LLM调用死锁(httpx不检测broken connection)
    import httpx as _httpx

    _http_client = _httpx.Client(
        timeout=_httpx.Timeout(timeout, connect=30.0),
        limits=_httpx.Limits(
            max_keepalive_connections=0,  # 禁用keepalive连接池 → 每次新建连接
            max_connections=10,
        ),
    )
    _async_http_client = _httpx.AsyncClient(
        timeout=_httpx.Timeout(timeout, connect=30.0),
        limits=_httpx.Limits(
            max_keepalive_connections=0,  # 每次LLM调用新建TCP连接
            max_connections=10,
        ),
    )

    return ChatOpenAI(
        base_url=effective_base_url,
        model=effective_model,
        api_key=effective_api_key,
        temperature=0,
        request_timeout=timeout,
        max_retries=3,
        streaming=streaming,
        http_client=_http_client,
        http_async_client=_async_http_client,
    )


# =============================================================================
# 统一入口: sentinel_analyze (iter15 GAP-01, iter17 multi-provider)
# =============================================================================


async def sentinel_analyze(
    apk_path: str,
    *,
    strategy: str = "auto",
    max_iterations: int = 15,
    model: str = "MiniMax-M2.5-highspeed",
    provider: str = "minimax",
    judge_model: str = "MiniMax-M2.5-highspeed",
    judge_provider: str = "minimax",
    judge_timeout: int = 60,
    base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    checkpointer_mode: str = "sqlite",
    task_id: Optional[str] = None,
    resume_successful_tools: Optional[list] = None,
    use_supervisor: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Innora-Sentinel 统一分析入口 (iter15 GAP-01, iter17 multi-provider, iter38 全格式)。

    输入一个文件路径(APK/ELF/PE/Mach-O) → 自动检测格式 → 选择策略 → 返回完整结果。

    Args:
        apk_path: 文件绝对路径 (APK/ELF/PE/Mach-O/DLL/SO/dylib)
        strategy: 分析策略
            - "auto": 根据文件格式+画像自动选择 (默认)
            - "fast": 快速扫描 (仅静态, max_iterations=5)
            - "deep_crypto": 深度加密破解 (APK)
            - "anti_packer": 加壳对抗优先 (APK)
            - "full_pentest": 全面渗透测试
            - "binary": 二进制静态分析 (ELF/PE/Mach-O)
        max_iterations: 最大ReAct迭代次数 (默认15)
        model: Agent LLM模型名称 (默认MiniMax-M2.5-highspeed)
        provider: Agent LLM provider
            - "minimax": MiniMax M2.5-highspeed (默认, 204K上下文, 100tps, tool calling+thinking)
            - "zai": Z.AI GLM-5 (支持function calling)
            - "gateway": AI Gateway (OpenAI兼容, 多模型路由)
            - "anthropic": Claude (原生API)
            - "gemini": Google Gemini (需API key)
        judge_model: Judge LLM模型名称 (默认MiniMax-M2.5-highspeed)
        judge_provider: Judge LLM provider (默认minimax, 无内容过滤适合安全研究)
        base_url: 自定义API基地址 (覆盖provider默认)
        api_key: 自定义API密钥 (覆盖provider默认)
        checkpointer_mode: 持久化模式 (sqlite/memory/none)
        task_id: 任务ID (默认自动生成UUID)

    Returns:
        Dict包含:
        - task_id: 任务ID
        - status: 最终状态 (completed/terminated)
        - findings: 安全发现列表
        - final_report: 最终报告
        - iteration: 总迭代次数
        - terminate_reason: 终止原因

    Usage:
        import asyncio
        # APK分析
        result = asyncio.run(sentinel_analyze("/path/to/app.apk"))
        # ELF二进制分析
        result = asyncio.run(sentinel_analyze("/path/to/binary.elf"))
        # PE分析
        result = asyncio.run(sentinel_analyze("/path/to/program.exe"))
    """

    # 1. 参数校验 + 路径遍历防御
    import pathlib

    apk_path = str(pathlib.Path(apk_path).resolve())
    if not os.path.exists(apk_path):
        raise FileNotFoundError(f"文件不存在: {apk_path}")

    # P6-fix: 清理nodes.py模块级缓存,防止跨分析任务污染mandatory工具集
    try:
        from src.analyzers_unified.ai.agentic_workflow.nodes import (
            _full_pentest_by_format as _fp_cache,
        )

        _fp_cache.clear()
        logger.debug("Cleared _full_pentest_by_format cache for new analysis")
    except (ImportError, AttributeError):
        pass

    # G-188: 清理全局单例状态，防止跨分析数据污染
    # 优化: 如果是同一个文件的重复分析，保留ArtifactRegistry数据加速
    import hashlib as _hl

    from src.analyzers_unified.ai.agentic_workflow.tool_output import check_file_size_limit

    try:
        _fsize = os.path.getsize(apk_path)
        with open(apk_path, "rb") as _af:
            _h = _hl.sha256(_af.read(10 * 1024 * 1024))
        _h.update(str(_fsize).encode())
        _current_hash = _h.hexdigest()[:16]
    except Exception:
        _current_hash = ""

    if resume_successful_tools:
        # Resume mode: skip ArtifactRegistry clear, preserve restored data
        ArtifactRegistry.register("__file_hash__", _current_hash)
        logger.info(
            "ArtifactRegistry preserved (resume mode: %s, %d artifacts)",
            _current_hash,
            len(ArtifactRegistry.find_all()),
        )
    else:
        _prev_hash = ArtifactRegistry.find("__file_hash__")
        if _prev_hash != _current_hash:
            # 不同文件: 全量清理
            ArtifactRegistry.clear()
            ArtifactRegistry.register("__file_hash__", _current_hash)
            try:
                from src.analyzers_unified.ai.agentic_workflow.artifact_store import ArtifactStore

                ArtifactStore().clear()
            except Exception as _e:
                logger.debug("Non-critical: %s", _e)
            logger.info("ArtifactRegistry cleared (new file: %s)", _current_hash)
        else:
            # 同一文件: 保留已有数据，跳过清理
            logger.info(
                "ArtifactRegistry preserved (same file: %s, %d artifacts)",
                _current_hash,
                len(ArtifactRegistry.find_all()),
            )

    # iter43 D3: 文件大小限制
    check_file_size_limit(apk_path)

    # iter38: 自动格式检测 — 支持 APK/ELF/PE/Mach-O
    from src.analyzers_unified.ai.agentic_workflow.tools_binary_generic import detect_binary_format

    file_format = detect_binary_format(apk_path)
    is_binary = file_format in ("elf", "pe", "macho", "macho_fat")
    is_apk = file_format == "apk" or apk_path.endswith(".apk")
    is_firmware = file_format.startswith("firmware") or file_format == "firmware"
    is_router_config = file_format == "router_config"

    if not is_apk and not is_binary and not is_firmware and not is_router_config:
        raise ValueError(
            f"不支持的文件格式: {apk_path} (检测为: {file_format}). "
            f"支持: APK, ELF, PE, Mach-O, Firmware(.bin/.img), RouterConfig(.rsc/.cfg)"
        )

    # IoT自动策略路由: 固件/config backup自动使用FIRMWARE_ANALYSIS
    if (is_firmware or is_router_config) and strategy != "FIRMWARE_ANALYSIS":
        logger.info(
            f"[{apk_path}] 检测到固件/配置文件({file_format}), 自动切换策略→FIRMWARE_ANALYSIS"
        )
        strategy = "FIRMWARE_ANALYSIS"

    if task_id is None:
        task_id = uuid.uuid4().hex[:12]

    # 增量持久化: 记录分析开始
    try:
        FindingsStore.start_analysis(
            task_id=task_id,
            file_path=apk_path,
            strategy=strategy,
            model=model,
        )
    except Exception as fs_err:
        logger.warning(f"[{task_id}] FindingsStore.start_analysis失败(非致命): {fs_err}")

    # 2. 全量扫描模式 (确定性执行所有适用工具, 不依赖LLM)
    _strategy_lower = strategy.lower() if isinstance(strategy, str) else strategy
    if _strategy_lower in ("full_scan", "fullscan", "all_tools"):
        from .full_scan import sentinel_full_scan

        logger.info(f"[{task_id}] full_scan模式: 确定性执行所有适用工具 (不依赖LLM选择)")
        _output_dir = os.path.join(os.path.dirname(apk_path), "fullscan_results")
        _fs_report = await sentinel_full_scan(
            apk_path,
            output_dir=_output_dir,
            file_format=file_format,
        )
        return {
            "task_id": task_id,
            "strategy": "full_scan",
            "status": "completed",
            "total_tools": _fs_report.total_tools,
            "executed": _fs_report.executed,
            "succeeded": _fs_report.succeeded,
            "failed": _fs_report.failed,
            "skipped": _fs_report.skipped,
            "timed_out": _fs_report.timed_out,
            "coverage_pct": round(_fs_report.executed / max(_fs_report.total_tools, 1) * 100, 1),
            "duration_seconds": round(_fs_report.end_time - _fs_report.start_time, 1),
            "findings_summary": _fs_report.findings_summary,
            "output_dir": _output_dir,
            "report": _fs_report.to_dict(),
        }

    # 2b. 策略映射 (iter38: 二进制格式自动路由)
    if is_binary and strategy == "auto":
        # 非APK二进制 → 自动选择BINARY_STATIC
        strategy = "binary"

    strategy_map = {
        "auto": ("STANDARD_STATIC", max_iterations),
        "fast": ("STANDARD_STATIC" if is_apk else "BINARY_STATIC", 5),
        "deep_crypto": ("FINANCIAL_DEEP", max_iterations),
        "anti_packer": ("DEEP_UNPACK", max_iterations),
        "full_pentest": ("FULL_PENTEST", max(max_iterations, 500)),
        "binary": ("BINARY_STATIC", max_iterations),
        "ios": ("IOS_SECURITY", max_iterations),
        "web3": ("WEB3_AUDIT", max_iterations),
        "cloud": ("CLOUD_NATIVE", max_iterations),
    }
    # G-BUG-P0: 策略名大小写归一化 — "FULL_PENTEST"→"full_pentest"
    # 之前传入大写策略名(如"FULL_PENTEST")会因case不匹配落到默认STANDARD_STATIC
    _strategy_key = strategy.lower() if isinstance(strategy, str) else strategy
    initial_strategy, effective_max_iter = strategy_map.get(
        _strategy_key, ("BINARY_STATIC" if is_binary else "STANDARD_STATIC", max_iterations)
    )

    # 2b. 策略驱动的LLM自动选择 — 大策略自动升级到1M上下文模型
    # 用户显式指定model/provider时尊重用户选择，否则按策略自动选最优
    _user_explicit_model = model != "MiniMax-M2.5-highspeed" or provider != "minimax"
    if not _user_explicit_model and initial_strategy in _STRATEGY_LLM_DEFAULTS:
        _auto_llm = _STRATEGY_LLM_DEFAULTS[initial_strategy]
        provider = _auto_llm["provider"]
        model = _auto_llm["model"]
        logger.info(
            f"[{task_id}] 策略'{initial_strategy}'自动选择LLM: "
            f"{provider}/{model} (context={_auto_llm['context'] // 1024}K, "
            f"reason={_auto_llm['reason']})"
        )

    logger.info(
        f"[{task_id}] sentinel_analyze 启动: "
        f"file={os.path.basename(apk_path)} ({file_format}), "
        f"strategy={strategy}({initial_strategy}), "
        f"max_iter={effective_max_iter}, model={model}, provider={provider}"
    )

    # 3. 初始化Agent LLM (必须支持function calling)
    # E2E-fix: 180s per-call timeout (MiniMax正常<60s, Gateway 300s max)
    # 之前600s导致死连接时等10分钟, 实际上180s足够处理474工具schema
    _llm_timeout = (
        180 if initial_strategy in ("FULL_PENTEST", "MASSIVE_APP", "FINANCIAL_DEEP") else 120
    )
    _llm_streaming = initial_strategy in ("FULL_PENTEST", "MASSIVE_APP", "FINANCIAL_DEEP")
    llm = _create_llm(
        provider, model, base_url, api_key, timeout=_llm_timeout, streaming=_llm_streaming
    )

    # 3b. 初始化Judge LLM (仅文本评估,不需要function calling)
    # G-BUG-14: Judge LLM创建失败时自动降级到main LLM
    try:
        judge_llm = _create_llm(judge_provider, judge_model, timeout=judge_timeout)
    except (ValueError, Exception) as _judge_err:
        logger.warning(
            f"[{task_id}] Judge LLM ({judge_provider}/{judge_model}) 创建失败: "
            f"{_judge_err} — 降级使用main LLM作为Judge"
        )
        judge_llm = llm

    # 4. 创建Checkpointer (async环境)
    # Phase 16: 构建analysis_query用于ToolRetriever增强 (moved before if/else)
    _format_labels = {
        "apk": "APK Android mobile app security",
        "elf": "ELF Linux binary analysis",
        "pe": "PE Windows executable analysis",
        "macho": "Mach-O macOS binary analysis",
        "firmware": "IoT firmware embedded device",
        "firmware_squashfs": "IoT firmware SquashFS embedded device",
        "firmware_uimage": "IoT firmware U-Boot uImage embedded device",
        "router_config": "router configuration backup network device",
    }
    # Phase 16: 策略感知query — 将策略关键词注入检索query提升精准度
    _strategy_keywords = {
        "FULL_PENTEST": "penetration testing exploit vulnerability exploitation",
        "DEEP_UNPACK": "packer obfuscation deobfuscate unpack",
        "DEOBFUSCATE_FIRST": "obfuscation deobfuscation code hiding",
        "FINANCIAL_DEEP": "financial banking payment transaction fraud",
        "NATIVE_AUDIT": "native code C++ JNI NDK binary analysis",
        "FIRMWARE_ANALYSIS": "firmware IoT embedded MQTT CoAP QEMU",
        "FAST_LINT": "quick scan lint basic security check",
        "IOS_SECURITY": "iOS Swift Objective-C Mach-O keychain",
        "WEB3_AUDIT": "blockchain smart contract Web3 DeFi",
        "CLOUD_NATIVE": "cloud container Docker Kubernetes API",
    }
    _analysis_query = (
        f"{os.path.basename(apk_path)} "
        f"{_format_labels.get(file_format, file_format)} "
        f"{_strategy_keywords.get(initial_strategy, '')} "
        f"vulnerability security analysis"
    ).strip()

    _checkpointer_conn = None  # 引用保持，防GC
    if checkpointer_mode == "sqlite":
        import aiosqlite

        db_path = os.path.join(
            os.path.expanduser("~"),
            ".sentinel",
            "checkpoints.db",
        )
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        _checkpointer_conn = await aiosqlite.connect(db_path)
        _async_checkpointer = AsyncSqliteSaver(_checkpointer_conn)
        await _async_checkpointer.setup()
        logger.info(f"AsyncSqliteSaver → {db_path} (崩溃可恢复)")

        # Phase 19: 深度策略自动启用Multi-Agent Supervisor
        if use_supervisor is None:
            use_supervisor = initial_strategy in (
                "FULL_PENTEST",
                "FINANCIAL_DEEP",
                "MASSIVE_APP",
                "FIRMWARE_ANALYSIS",
            )
        if use_supervisor:
            logger.info(f"[{task_id}] Multi-Agent Supervisor enabled (strategy={initial_strategy})")

        # 通过external模式传入build_analysis_graph
        graph = build_analysis_graph(
            llm=llm,
            judge_llm=judge_llm,
            checkpointer_mode="external",
            checkpoint_db_path=_async_checkpointer,
            strategy=initial_strategy,
            file_format=file_format,
            analysis_query=_analysis_query,
            use_supervisor=use_supervisor,
        )
    else:
        # Phase 19: 深度策略自动启用Multi-Agent Supervisor
        if use_supervisor is None:
            use_supervisor = initial_strategy in (
                "FULL_PENTEST",
                "FINANCIAL_DEEP",
                "MASSIVE_APP",
                "FIRMWARE_ANALYSIS",
            )
        if use_supervisor:
            logger.info(f"[{task_id}] Multi-Agent Supervisor enabled (strategy={initial_strategy})")

        graph = build_analysis_graph(
            llm=llm,
            judge_llm=judge_llm,
            checkpointer_mode=checkpointer_mode,
            strategy=initial_strategy,
            file_format=file_format,
            analysis_query=_analysis_query,
            use_supervisor=use_supervisor,
        )

    # 5. 创建初始状态
    initial_state = create_initial_state(
        task_id=task_id,
        input_data=apk_path,
        analysis_type="security",
        max_iterations=effective_max_iter,
    )

    # 5b. 启动环境检测 — 探测ADB/Frida/GDB可用性，注入metadata
    # 使 LLM 知道设备已连接，主动调用动态分析工具
    _dynamic_env = _detect_dynamic_environment()

    # 6. 策略注入到metadata (G-65: 修复策略传递断裂, iter38: 格式信息)
    # G-CTX: 注入model_name → Reflector按模型真实context计算token limit
    _model_ctx = (
        _PROVIDER_CONFIGS.get(provider, {}).get("models", {}).get(model, {}).get("context", 0)
    )
    if not _model_ctx:
        # 未在_PROVIDER_CONFIGS中找到 → 按模型名前缀推断
        _mn_lower = (model or "").lower()
        if "gemini" in _mn_lower:
            _model_ctx = 1_048_576
        elif "minimax" in _mn_lower:
            _model_ctx = 204_800
        elif "claude" in _mn_lower:
            _model_ctx = 200_000
        elif "kimi" in _mn_lower or "deepseek" in _mn_lower:
            _model_ctx = 131_072
        else:
            _model_ctx = 128_000  # 保守默认
    # 有效token limit = 模型context的80%（留20%给输出）
    _effective_token_limit = int(_model_ctx * 0.80)
    initial_state["metadata"] = {
        "auto_strategy": _strategy_key in ("auto", "binary"),
        "apk_path": apk_path,
        "file_format": file_format,
        "is_binary": is_binary,
        "forced_strategy": initial_strategy if _strategy_key not in ("auto", "binary") else None,
        "dynamic_env": _dynamic_env,
        "model_name": model,
        "provider": provider,
        "model_context": _model_ctx,
        "token_limit": _effective_token_limit,
    }
    # Resume support: inject previously successful tools into metadata
    # so DEDUP and coverage tracking work correctly from the start
    if resume_successful_tools:
        initial_state["metadata"]["_successful_tools"] = sorted(set(resume_successful_tools))
        logger.info(
            f"[{task_id}] Resume: {len(resume_successful_tools)} tools pre-loaded as successful"
        )
    logger.info(
        f"[{task_id}] model={model}, context={_model_ctx}, effective_limit={_effective_token_limit}"
    )

    # 7. 运行Graph
    # recursion_limit必须足够高: 每次Agent→ToolNode循环消耗2步,
    # 36个工具批量调用通常需要7-10轮, 每轮2步=14-20步,
    # 加上Planner+Reflector+迭代, 需要大幅余量
    config = {
        "configurable": {"thread_id": task_id},
        "recursion_limit": int(
            os.environ.get("SENTINEL_RECURSION_LIMIT") or max(effective_max_iter * 15, 100)
        ),  # 2026-05-23 (吸 Ron)
    }

    logger.info(f"[{task_id}] 开始ReAct分析循环...")

    # G-189: 异常恢复 — LLM Provider故障时保留已收集的部分结果
    # Context overflow fallback: retry with larger-context model via ai-gateway
    _graph_error: Optional[Exception] = None
    final_state = None  # None表示未初始化, 区别于空dict{}
    _context_fallback_used = False

    try:
        final_state = await graph.ainvoke(initial_state, config=config)
    except Exception as e:
        err_str = str(e).lower()
        is_context_overflow = (
            "context" in err_str or "2013" in err_str or "token" in err_str or "too long" in err_str
        )

        # Context overflow: 尝试切换到更大上下文的模型重新执行
        if is_context_overflow and not _context_fallback_used:
            # 尝试从fallback chain中找到比当前模型更大上下文的候选
            _current_ctx = (
                _PROVIDER_CONFIGS.get(provider, {})
                .get("models", {})
                .get(model, {})
                .get("context", 204800)
            )

            for _fb in _CONTEXT_FALLBACK_CHAIN:
                if _fb["context"] > _current_ctx:
                    _context_fallback_used = True
                    _fb_provider = _fb["provider"]
                    _fb_model = _fb["model"]
                    logger.warning(
                        f"[{task_id}] 上下文溢出! 切换模型: "
                        f"{provider}/{model}({_current_ctx // 1024}K) → "
                        f"{_fb_provider}/{_fb_model}({_fb['context'] // 1024}K)"
                    )
                    try:
                        # 创建更大上下文的LLM
                        _fb_llm = _create_llm(
                            _fb_provider,
                            _fb_model,
                            timeout=_llm_timeout,
                        )
                        # 重建Graph (新thread_id避免checkpointer状态冲突)
                        _fb_task_id = f"{task_id}_fb"
                        _fb_graph = build_analysis_graph(
                            llm=_fb_llm,
                            judge_llm=judge_llm,
                            checkpointer_mode=checkpointer_mode,
                            strategy=initial_strategy,
                            file_format=file_format,
                        )
                        _fb_config = {
                            "configurable": {"thread_id": _fb_task_id},
                            "recursion_limit": config["recursion_limit"],
                        }
                        # 用原始初始状态重跑 (不是resume,因为模型换了)
                        final_state = await _fb_graph.ainvoke(
                            initial_state,
                            config=_fb_config,
                        )
                        logger.info(f"[{task_id}] Fallback模型执行成功: {_fb_provider}/{_fb_model}")
                    except Exception as fb_err:
                        logger.error(
                            f"[{task_id}] Fallback模型也失败: {type(fb_err).__name__}: {fb_err}"
                        )
                        _graph_error = fb_err
                    break
            else:
                # 所有fallback都不比当前大，直接记录错误
                _graph_error = e

        # 非上下文溢出错误(含500/timeout) 或 fallback也失败
        # v5-fix: 所有Graph异常都尝试从checkpointer恢复部分结果
        if final_state is None:
            _graph_error = _graph_error or e
            logger.error(
                f"[{task_id}] Graph执行异常: {type(e).__name__}: {e}. "
                f"尝试从checkpointer恢复部分状态..."
            )
            # 尝试从checkpointer恢复最后已知状态
            try:
                snapshot = await graph.aget_state(config)
                if snapshot and snapshot.values:
                    final_state = snapshot.values
                    logger.info(
                        f"[{task_id}] 从checkpointer恢复部分状态: "
                        f"messages={len(final_state.get('messages', []))}, "
                        f"iteration={final_state.get('iteration', 0)}"
                    )
                else:
                    logger.warning(f"[{task_id}] Checkpointer无可恢复的状态")
            except Exception as ckpt_err:
                logger.error(
                    f"[{task_id}] Checkpointer恢复也失败: {type(ckpt_err).__name__}: {ckpt_err}"
                )

    # 完全失败: Graph崩溃 + Checkpointer也无数据 → 尝试从ArtifactRegistry收集已有结果
    if final_state is None:
        error_msg = (
            f"分析执行失败且无法恢复。原始错误: {type(_graph_error).__name__}: {_graph_error}"
            if _graph_error
            else "分析未产生任何结果"
        )
        logger.error(f"[{task_id}] {error_msg}")

        # v5-fix: 即使Graph崩溃, 也尝试从ArtifactRegistry收集已执行工具的findings
        _salvage_findings = []
        _salvage_tools = []
        try:
            registered = ArtifactRegistry.find_all()
            _salvage_tools = sorted(registered.keys())
            for tool_name in _salvage_tools:
                data = ArtifactRegistry.find(tool_name)
                if isinstance(data, dict):
                    for fk in ("findings", "vulnerabilities", "issues", "secrets"):
                        items = data.get(fk, [])
                        if isinstance(items, list):
                            for item in items:
                                if isinstance(item, dict):
                                    _salvage_findings.append(item)
            if _salvage_findings:
                logger.info(
                    f"[{task_id}] Graph崩溃恢复: 从ArtifactRegistry抢救 "
                    f"{len(_salvage_findings)} findings, {len(_salvage_tools)} tools"
                )
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return {
            "task_id": task_id,
            "status": "error",
            "findings": _salvage_findings,
            "errors": [f"GraphExecutionError: {error_msg}"],
            "messages": [],
            "called_tools": _salvage_tools,
            "final_report": None,
            "iteration": 0,
            "terminate_reason": "graph_crash_unrecoverable",
        }

    # 8. 提取结果
    messages = final_state.get("messages", [])
    workspace_id = final_state.get("workspace_id", "")
    _final_meta = final_state.get("metadata", {})

    # Phase 19: Supervisor后处理 — 汇总Agent域分工结果
    _supervisor_summary = None
    if use_supervisor and _final_meta.get("supervisor_plan"):
        _supervisor_summary = {
            "plan": _final_meta["supervisor_plan"],
            "plan_used": True,
        }
        logger.info(
            f"[{task_id}] Supervisor plan was active: "
            f"{_final_meta['supervisor_plan'].get('execution_order', 'N/A')}"
        )

    # 8a. workspace_id恢复 — CIC-M3: 多层fallback(不含正则启发式)
    if not workspace_id:
        # 层2: metadata备份 (M6: init_workspace成功时写入)
        workspace_id = _final_meta.get("workspace_id", "")
    if not workspace_id:
        # 层3: 从ToolMessages提取 (Pruner可能已删除)
        workspace_id = _extract_workspace_id(messages)
    if workspace_id:
        if not os.path.isdir(workspace_id):
            logger.warning(f"[{task_id}] workspace_id={workspace_id} 目录不存在, 清空")
            workspace_id = ""
        else:
            logger.info(f"[{task_id}] workspace_id恢复成功: {workspace_id}")

    # 8b. 提取已调用工具列表
    called_tools = _extract_tools_from_messages(messages)

    # 8b. 框架级强制: 如果Agent没有调用generate_report, 自动补调
    if "generate_report" not in called_tools and workspace_id:
        logger.warning(f"[{task_id}] Agent未调用generate_report, 框架层自动补调")
        try:
            # iter18: 从ToolMessages聚合findings传给generate_report
            import json as _json_mod

            from .langgraph_tools import generate_report as _gen_report_tool

            aggregated = _aggregate_findings_from_messages(messages)
            findings_json_str = _json_mod.dumps(
                aggregated,
                ensure_ascii=False,
                default=str,
            )
            logger.info(f"[{task_id}] 框架层聚合 {len(aggregated)} findings 传入generate_report")
            # G-67: 根据策略传递扩展参数
            report_params = {
                "workspace_id": workspace_id,
                "findings_json": findings_json_str,
                "analysis_type": "security",
                "target_name": os.path.basename(apk_path),
            }
            if initial_strategy in ("FULL_PENTEST", "FINANCIAL_DEEP"):
                report_params["include_attack_paths"] = True
                report_params["include_server_analysis"] = True
                report_params["include_credential_results"] = True
            report_result = _gen_report_tool.invoke(report_params)
            called_tools.add("generate_report")
            logger.info(f"[{task_id}] 框架层generate_report完成: {type(report_result).__name__}")
        except Exception as e:
            logger.warning(f"[{task_id}] 框架层generate_report失败: {e}")

    # 8c. 提取 findings — CIC-M3: FindingsStore(SQLite)优先,再fallback到workspace/messages
    # P3修复: FindingsStore是持久化存储,不受Pruner/OOM影响
    findings = final_state.get("findings", [])
    if not findings:
        try:
            from .tool_output import FindingsStore as _FS

            _db_findings = _FS.get_all_findings(task_id)
            if _db_findings:
                findings = _db_findings
                logger.info(f"[{task_id}] FindingsStore恢复{len(findings)}个findings")
        except Exception as _fs_err:
            logger.debug(f"[{task_id}] FindingsStore读取失败: {_fs_err}")
    if not findings:
        findings = _extract_findings_from_state(messages, workspace_id)
    # iter18: 如果workspace提取也为空，直接从ToolMessages聚合
    if not findings:
        findings = _aggregate_findings_from_messages(messages)

    # 8c-2. 统一normalize: 确保所有findings都有title (G-BUG-14)
    # _extract_findings_from_state和final_state.get("findings")不经过_normalize_finding
    # 导致从workspace文件和generate_report输出的findings缺少title
    _normalized = []
    for _f in findings:
        if not isinstance(_f, dict):
            continue
        if not _f.get("title"):
            _tool_name = _f.get("source_tool") or _f.get("tool") or "unknown"
            # 应用fallback链 — 但排除含tool名的惰性值
            _candidates = []
            for _key in ("vulnerability", "vuln_name", "category", "type", "rule", "pattern"):
                _val = _f.get(_key, "")
                if not _val or not isinstance(_val, str):
                    continue
                # 排除惰性值: "tool_name_risk", "High-risk finding from tool"
                if _tool_name in _val and _val.endswith(("_risk", "_finding")):
                    continue
                if "High-risk finding from" in _val:
                    continue
                _candidates.append(_val)
            _title = _candidates[0] if _candidates else ""
            # 如果仍然为空, 从description生成简短title
            if not _title:
                _desc = str(_f.get("description", ""))
                if _desc and "High-risk finding from" not in _desc:
                    # 生成可读的短标题: 取description前80字符
                    _title = _desc[:80].rstrip(".")
                else:
                    # 工具名→人类可读title映射
                    _TOOL_TITLE_MAP = {
                        "analyze_native_symbols_deep": "Native Library Symbol Security Risk",
                        "analyze_native_packing": "Native Code Packing/Protection Issue",
                        "anti_detection_iterate": "Anti-Analysis Detection Bypass",
                        "analyze_encryption": "Cryptographic Implementation Issue",
                        "detect_data_leakage": "Data Leakage Risk",
                        "audit_source_code_security": "Source Code Security Issue",
                        "detect_zip_path_traversal": "Zip Path Traversal Risk",
                    }
                    _title = _TOOL_TITLE_MAP.get(
                        _tool_name, f"{_tool_name.replace('_', ' ').title()} Finding"
                    )
            _f["title"] = _title
        # G-BUG-14b: 修复惰性description "High-risk finding from <tool>"
        _desc = str(_f.get("description", ""))
        _tool = _f.get("source_tool") or _f.get("tool") or ""
        if "High-risk finding from" in _desc:
            # 尝试用vulnerability或其他字段替换
            _better = _f.get("vulnerability", "") or _f.get("message", "") or _f.get("details", "")
            if _better and isinstance(_better, str) and "High-risk" not in _better:
                _f["description"] = _better
            else:
                _f["description"] = f"{_tool}: {_f.get('title', 'security issue detected')}"
        if not _f.get("source_tool") and _f.get("tool"):
            _f["source_tool"] = _f["tool"]
    findings = [f for f in findings if isinstance(f, dict)]

    # 8d. 提取 final_report (从workspace文件)
    final_report = final_state.get("final_report")
    if not final_report and workspace_id:
        final_report = _load_report_from_workspace(workspace_id)

    # 8e. 提取 executive_summary (G-BUG-14c: 从ArtifactRegistry或ToolMessage)
    executive_summary = {}
    try:
        es_data = ArtifactRegistry.find("generate_executive_summary")
        if isinstance(es_data, dict):
            executive_summary = es_data
    except Exception as _e:
        logger.debug("Non-critical: %s", _e)
    if not executive_summary:
        # 从ToolMessage fallback
        from langchain_core.messages import ToolMessage as _TM

        for msg in reversed(messages):
            if isinstance(msg, _TM) and getattr(msg, "name", "") == "generate_executive_summary":
                try:
                    _es = json.loads(getattr(msg, "content", "{}"))
                    if isinstance(_es, dict):
                        _inner = _es.get("data", _es)
                        if isinstance(_inner, str):
                            _inner = json.loads(_inner)
                        if isinstance(_inner, dict):
                            executive_summary = _inner
                except (json.JSONDecodeError, TypeError):
                    pass
                break

    # CIC-M5: CRITICAL终止后处理 — 纯Python组装emergency report(不调LLM)
    _is_critical_end = _final_meta.get("_routing_override") == "END_CRITICAL"
    _raw_status = final_state.get("status", "unknown")
    if _is_critical_end and not final_report and findings:
        logger.info(
            f"[{task_id}] CIC-M5: CRITICAL终止后处理, "
            f"组装emergency report ({len(findings)} findings)"
        )
        _sev_counts = {}
        for _f in findings:
            _s = _f.get("severity", "MEDIUM") if isinstance(_f, dict) else "MEDIUM"
            _sev_counts[_s] = _sev_counts.get(_s, 0) + 1
        final_report = {
            "report_type": "emergency_raw",
            "generated_at": int(__import__("time").time()),
            "target": os.path.basename(apk_path),
            "task_id": task_id,
            "termination_reason": "context_overflow_critical",
            "summary": {
                "total_findings": len(findings),
                "severity_breakdown": _sev_counts,
                "warning": (
                    "Report generated in emergency mode due to context overflow. "
                    "LLM synthesis skipped. Raw findings preserved."
                ),
            },
            "findings": findings,
        }

    # G-189: 错误状态标记
    errors = final_state.get("errors", [])
    if _graph_error is not None:
        errors.append(f"GraphExecutionError: {type(_graph_error).__name__}: {_graph_error}")

    # CIC-M3: status修正 — completing→completed_partial, executing+无error→completed
    if _graph_error:
        _final_status = "error"
    elif _raw_status == "completing" or _is_critical_end:
        _final_status = "completed_partial"
    elif _raw_status == "executing" and findings:
        # graph正常END但status未更新(常见于soft-stop路径)
        _final_status = "completed"
    else:
        _final_status = _raw_status

    result = {
        "task_id": task_id,
        "status": _final_status,
        "findings": findings,
        "final_report": final_report,
        "executive_summary": executive_summary,
        "iteration": final_state.get("iteration", 0),
        "terminate_reason": (
            f"graph_error: {type(_graph_error).__name__}"
            if _graph_error
            else (
                "context_overflow_critical"
                if _is_critical_end
                else final_state.get("terminate_reason")
            )
        ),
        "errors": errors,
        "messages": messages,
        "called_tools": sorted(called_tools),
    }
    # Phase 19: 添加supervisor结果
    if _supervisor_summary:
        result["supervisor"] = _supervisor_summary

    logger.info(
        f"[{task_id}] sentinel_analyze 完成: "
        f"status={result['status']}, "
        f"findings={len(findings)}, "
        f"iterations={result['iteration']}, "
        f"tools={len(called_tools)}"
    )

    # 增量持久化: 保留workspace到 ~/.sentinel/analyses/{task_id}/
    if workspace_id and os.path.isdir(workspace_id):
        import shutil

        persist_dir = os.path.join(
            os.path.expanduser("~"),
            ".sentinel",
            "analyses",
            task_id,
        )
        try:
            if os.path.exists(persist_dir):
                shutil.rmtree(persist_dir)
            shutil.copytree(workspace_id, persist_dir)
            result["persisted_workspace"] = persist_dir
            logger.info(f"[{task_id}] workspace保留到 {persist_dir}")
        except Exception as cp_err:
            logger.warning(f"[{task_id}] workspace保留失败(非致命): {cp_err}")

    # 增量持久化: 记录分析完成
    try:
        FindingsStore.finish_analysis(
            task_id=task_id,
            status=result["status"],
        )
    except Exception as fs_err:
        logger.warning(f"[{task_id}] FindingsStore.finish_analysis失败(非致命): {fs_err}")

    # Phase 16: FindingConverter — 转换findings为UnifiedFinding + 持久化
    unified_findings = []
    try:
        from src.domain.types.finding_converter import FindingConverter

        for f_dict in findings:
            if isinstance(f_dict, dict):
                tool_name = f_dict.get("source_tool") or f_dict.get("tool") or ""
                ufs = FindingConverter.from_tool_output_multi(f_dict, tool_name=tool_name)
                unified_findings.extend(ufs)
        if unified_findings:
            persisted = FindingsStore.persist_unified(task_id, unified_findings)
            logger.info(
                f"[{task_id}] Phase 16: {len(findings)} findings → "
                f"{len(unified_findings)} UnifiedFindings, persisted={persisted}"
            )
            result["unified_findings_count"] = len(unified_findings)
    except Exception as uf_err:
        logger.warning(f"[{task_id}] FindingConverter失败(非致命): {uf_err}")

    # H1 Scope Check — Stage 2: validate scope BEFORE FP suppression (CIC 30-round consensus)
    if unified_findings:
        try:
            from src.analyzers_unified.formats.apk.scope_checker import ScopeChecker

            scope_checker = ScopeChecker()
            scope_result = scope_checker.check_findings(
                [uf.model_dump() for uf in unified_findings]
            )
            _scope_blocked = len(scope_result.blocked)
            _scope_warned = len(scope_result.warned)
            if _scope_blocked > 0:
                _blocked_ids = {b[0].get("id") for b in scope_result.blocked}
                for uf in unified_findings:
                    if uf.id in _blocked_ids:
                        uf.verification_status = "scope_violation"
                        verdict = next(
                            (v for f, v in scope_result.blocked if f.get("id") == uf.id),
                            None,
                        )
                        if verdict:
                            uf.metadata["scope_violation_reasons"] = verdict.reasons
                            uf.metadata["prerequisite_tags"] = list(verdict.prerequisite_tags)
            if _scope_warned > 0:
                for finding_dict, verdict in scope_result.warned:
                    fid = finding_dict.get("id")
                    for uf in unified_findings:
                        if uf.id == fid:
                            uf.metadata["scope_warnings"] = verdict.reasons
                            uf.metadata["prerequisite_tags"] = list(verdict.prerequisite_tags)
            if _scope_blocked > 0 or _scope_warned > 0:
                logger.info(
                    f"[{task_id}] Scope Check: {_scope_blocked} blocked, "
                    f"{_scope_warned} warned, {len(scope_result.passed)} passed"
                )
            result["scope_check"] = {
                "blocked": _scope_blocked,
                "warned": _scope_warned,
                "passed": len(scope_result.passed),
                "mode": scope_checker.mode,
            }
        except ImportError:
            pass
        except Exception as sc_err:
            logger.warning(f"[{task_id}] Scope Check failed (non-fatal): {sc_err}")

    # H1 FP Suppression — CIC 30-round consensus: filter known FPs before MOAT
    if unified_findings:
        try:
            from src.analyzers_unified.formats.apk.fp_suppression import FPSuppressionEngine

            fp_engine = FPSuppressionEngine()
            fp_result = fp_engine.filter_findings([uf.model_dump() for uf in unified_findings])
            _suppressed_count = len(fp_result.suppressed)
            _verification_count = len(fp_result.needs_verification)
            if _suppressed_count > 0:
                _suppressed_ids = {s[0].get("id") for s in fp_result.suppressed}
                for uf in unified_findings:
                    if uf.id in _suppressed_ids:
                        uf.verification_status = "false_positive"
                        uf.metadata["fp_suppression_rule"] = next(
                            (s[1].rule_id for s in fp_result.suppressed if s[0].get("id") == uf.id),
                            "unknown",
                        )
                logger.info(
                    f"[{task_id}] FP Suppression: {_suppressed_count} suppressed, "
                    f"{_verification_count} need verification, "
                    f"{len(fp_result.passed)} passed"
                )
            result["fp_suppression"] = {
                "suppressed": _suppressed_count,
                "needs_verification": _verification_count,
                "passed": len(fp_result.passed),
            }
        except ImportError:
            pass  # FP suppression module not available, skip
        except Exception as fp_err:
            logger.warning(f"[{task_id}] FP Suppression失败(非致命): {fp_err}")

    # Phase 16: MOAT验证闭环 (仅FULL_PENTEST/FINANCIAL_DEEP + 有发现时启用)
    if unified_findings and initial_strategy in ("FULL_PENTEST", "FINANCIAL_DEEP", "IOS_SECURITY"):
        try:
            from .verification_graph import verify_findings_batch

            # 只验证HIGH/CRITICAL severity的发现
            critical_findings = [
                uf for uf in unified_findings if uf.severity in ("CRITICAL", "HIGH")
            ]
            if critical_findings:
                verification_results = await verify_findings_batch(
                    [
                        {
                            "finding_id": uf.id,
                            "title": uf.title,
                            "severity": uf.severity,
                            "cwe_id": uf.cwe_id or "",
                            "description": uf.description[:500],
                        }
                        for uf in critical_findings[:20]
                    ],
                    max_concurrent=3,
                    timeout_s=60.0,
                )
                _verified = 0
                _fp = 0
                # MOAT闭环: 将验证结果写回UnifiedFinding对象
                _finding_map = {uf.id: uf for uf in unified_findings}
                for vr in verification_results:
                    fid = vr.get("finding_id", "")
                    verdict = vr.get("verdict", "")
                    uf_obj = _finding_map.get(fid)
                    if uf_obj and verdict in ("confirmed", "false_positive"):
                        uf_obj.verification_status = verdict
                        uf_obj.validator_tool = vr.get("validator_tool", "verification_graph")
                        if verdict == "confirmed":
                            _verified += 1
                        else:
                            _fp += 1
                logger.info(
                    f"[{task_id}] MOAT验证: {len(critical_findings)} HIGH/CRITICAL → "
                    f"{_verified} confirmed, {_fp} false_positive, "
                    f"{len(verification_results)} total"
                )
                result["moat_verification"] = {
                    "total": len(verification_results),
                    "confirmed": _verified,
                    "false_positive": _fp,
                    "results": verification_results,
                }
                # 重新持久化更新了验证状态的findings
                if _verified + _fp > 0:
                    try:
                        FindingsStore.persist_unified(task_id, unified_findings)
                    except Exception:
                        pass  # 非致命
        except Exception as moat_err:
            logger.warning(f"[{task_id}] MOAT验证失败(非致命): {moat_err}")

    # Phase 16+ (2026-05-23 吸自 WSL Ron, 修对方 import typo): 异构多模型共识核准.
    # opt-in via SENTINEL_CONSENSUS_PANEL=1 (默认开); 复用 ConsensusEngine + 真实传输 (ollama.com).
    # 对 HIGH/CRITICAL 投票核准, 写回 verification_status.
    if (
        os.environ.get("SENTINEL_CONSENSUS_PANEL", "1") != "0"
        and os.environ.get("OLLAMA_CLOUD_API_KEY")
        and unified_findings
    ):
        try:
            from ..consensus_panel import enrich_findings_with_evidence as _cp_enrich
            from ..consensus_panel import verify_findings as _cp_verify

            _cp_targets = [uf for uf in unified_findings if uf.severity in ("CRITICAL", "HIGH")][
                :20
            ]
            if _cp_targets:
                _src = os.environ.get("CONSENSUS_SOURCE_PATHS")
                if _src:
                    try:
                        _ne = _cp_enrich(_cp_targets, _src.split(":"))
                        if _ne:
                            FindingsStore.persist_unified(task_id, unified_findings)
                            logger.info(f"[{task_id}] 证据enrich: {_ne} findings 已附证据并持久化")
                    except Exception:
                        pass
                _cp_in = [
                    {
                        "finding_type": uf.title,
                        "type": uf.title,
                        "severity": str(uf.severity),
                        "description": (uf.description or "")[:600],
                        "file_path": getattr(uf, "file_path", "") or "",
                        "cwe_id": uf.cwe_id or "",
                        "raw_json": (
                            "\n".join(uf.evidence)[:1200] if getattr(uf, "evidence", None) else ""
                        ),
                    }
                    for uf in _cp_targets
                ]
                _cp_res = await _cp_verify(_cp_in)
                _conf = _fp = 0
                for uf, r in zip(_cp_targets, _cp_res):
                    lbl = r.get("consensus_label")
                    if lbl in ("CONFIRMED", "CONFIRMED_BY_ARBITER"):
                        uf.verification_status = "confirmed"
                        uf.validator_tool = "consensus_panel"
                        _conf += 1
                    elif lbl in (
                        "FALSE_POSITIVE",
                        "FALSE_POSITIVE_BY_ARBITER",
                        "LIKELY_HALLUCINATION",
                    ):
                        uf.verification_status = "false_positive"
                        uf.validator_tool = "consensus_panel"
                        _fp += 1
                result["consensus_panel"] = {
                    "verified": len(_cp_res),
                    "confirmed": _conf,
                    "false_positive": _fp,
                    "results": _cp_res,
                }
                logger.info(
                    f"[{task_id}] 多模型共识核准: {len(_cp_res)} -> {_conf} confirmed, {_fp} FP"
                )
                try:
                    FindingsStore.persist_unified(task_id, unified_findings)
                except Exception:
                    pass
        except Exception as _cp_err:
            logger.warning(f"[{task_id}] 多模型共识核准失败(非致命): {_cp_err}")

    # Phase 16: Cross-Tool Correlation Engine — 多源关联+攻击链构建+推理证据链
    if unified_findings and len(unified_findings) >= 2:
        try:
            from .correlation_engine import CorrelationEngine

            corr_engine = CorrelationEngine()
            correlated = corr_engine.correlate(unified_findings)
            corr_summary = corr_engine.summary(correlated)
            result["correlation"] = {
                "summary": corr_summary,
                "attack_chains": [r.to_dict() for r in correlated if r.chain_type != "isolated"],
                "total_correlated": len(correlated),
            }
            logger.info(
                f"[{task_id}] Correlation: {corr_summary['total_correlated']} correlated, "
                f"{corr_summary['attack_chains']} chains, "
                f"{corr_summary['severity_changes']}"
            )
        except Exception as corr_err:
            logger.warning(f"[{task_id}] CorrelationEngine失败(非致命): {corr_err}")

    # G-193: 分析完成后清理临时文件和会话状态
    try:
        cleaned = ToolCleanupManager.cleanup_all()
        if cleaned.get("cleaned", 0) > 0:
            logger.info(
                f"[{task_id}] 清理临时文件: {cleaned['cleaned']} cleaned, "
                f"{cleaned.get('failed', 0)} failed"
            )
        ArtifactRegistry.clear()
        # KD-8: 同步清理ArtifactStore
        try:
            from src.analyzers_unified.ai.agentic_workflow.artifact_store import ArtifactStore

            ArtifactStore().clear()
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)
    except Exception as cleanup_err:
        logger.warning(f"[{task_id}] 清理失败(非致命): {cleanup_err}")

    # 关闭AsyncSqliteSaver连接
    if _checkpointer_conn is not None:
        try:
            await _checkpointer_conn.close()
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

    return result


# =============================================================================
# 结果提取辅助函数 (iter17)
# =============================================================================


def sentinel_analyze_sync(apk_path: str, **kwargs: Any) -> Dict[str, Any]:
    """sentinel_analyze 的同步包装器，供CLI使用"""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        raise RuntimeError("检测到已运行的事件循环，请直接使用 await sentinel_analyze()")
    return asyncio.run(sentinel_analyze(apk_path, **kwargs))
