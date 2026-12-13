"""ai0day 自主逆向引擎 — 无限 token 云端推理 (2026-11-04)。

替代过时的本地 MLX qwen3-32b 设定 (模型已不存在于本机)。
ai0day lane 经 ocx 网关 (127.0.0.1:10100) 提供 OpenAI 兼容 chat API,
token 无限, 任务特化模型路由:

- DECOMPILE / TYPE_INFERENCE / CONTROL_FLOW → ai0day/ai0day-code
- VULNERABILITY → ai0day/ai0day-vuln_triage
- ALGORITHM_DETECT / OBFUSCATION_RESTORE / DATA_FLOW → ai0day/ai0day-reverse_analysis

接口与 MLXReverseEngine 完全兼容 (analyze/batch_analyze/get_stats/
is_available/load_model/unload_model), IterativeAnalyzer 无需改动。

配置 (环境变量):
- AI0DAY_GATEWAY_URL: ocx 网关地址 (默认 http://127.0.0.1:10100/v1)
- AI0DAY_REVERSE_MODEL: 覆盖默认模型路由
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .mlx_reverse_engine import AnalysisTask, FunctionContext, ReverseResult, parse_c_ast


logger = logging.getLogger(__name__)

# 任务 → ai0day 特化模型路由
TASK_MODEL_ROUTING: Dict[AnalysisTask, str] = {
    AnalysisTask.DECOMPILE: "ai0day/ai0day-code",
    AnalysisTask.TYPE_INFERENCE: "ai0day/ai0day-code",
    AnalysisTask.CONTROL_FLOW: "ai0day/ai0day-code",
    AnalysisTask.VULNERABILITY: "ai0day/ai0day-vuln_triage",
    AnalysisTask.FUNCTION_NAME: "ai0day/ai0day-reverse_analysis",
    AnalysisTask.ALGORITHM_DETECT: "ai0day/ai0day-reverse_analysis",
    AnalysisTask.OBFUSCATION_RESTORE: "ai0day/ai0day-reverse_analysis",
    AnalysisTask.DATA_FLOW: "ai0day/ai0day-reverse_analysis",
}

DEFAULT_MODEL = "ai0day/ai0day-reverse_analysis"

# 系统提示: 安全研究定位 (逆向分析专家)
SYSTEM_PROMPT = (
    "You are an expert binary reverse engineer and security researcher. "
    "You analyze assembly code, decompile functions, detect vulnerabilities, "
    "and identify cryptographic algorithms. Be precise, technical, and "
    "concise. When uncertain, state your confidence level explicitly."
)


class AI0DayReverseEngine:
    """ai0day 云端逆向引擎 — 无限 token, 任务特化模型路由。

    与 MLXReverseEngine 接口兼容; 无本地 GPU 依赖,
    推理经 ocx 网关的 OpenAI 兼容 /chat/completions。
    """

    def __init__(
        self,
        model: Optional[str] = None,
        max_tokens: int = 4096,
        temperature: float = 0.2,
        cache_size: int = 1000,
        gateway_url: Optional[str] = None,
        request_timeout: int = 300,
    ):
        self.model = model or os.environ.get("AI0DAY_REVERSE_MODEL") or DEFAULT_MODEL
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.gateway_url = (
            gateway_url or os.environ.get("AI0DAY_GATEWAY_URL") or "http://127.0.0.1:10100/v1"
        ).rstrip("/")
        self.request_timeout = request_timeout
        self._loaded = False
        self._available: Optional[bool] = None

        # LRU 语义缓存 (与 MLX 引擎一致: assembly_hash -> result)
        self._cache: Dict[str, ReverseResult] = {}
        self._cache_size = cache_size
        self._cache_hits = 0
        self._cache_misses = 0
        self._total_inferences = 0
        self._total_tokens = 0
        self._total_time_ms = 0.0

    # ---- 接口兼容 (MLXReverseEngine) ----

    @property
    def is_available(self) -> bool:
        """检查 ai0day 网关可达性 (缓存结果, 避免重复探测)。"""
        if self._available is not None:
            return self._available
        try:
            req = urllib.request.Request(f"{self.gateway_url}/models", method="GET")
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            model_ids = [m.get("id", "") for m in data.get("data", [])]
            # 网关活着且有 ai0day 模型即可用
            self._available = any("ai0day" in mid for mid in model_ids)
            if self._available:
                logger.info(
                    f"ai0day gateway OK: {self.gateway_url} "
                    f"({sum(1 for m in model_ids if 'ai0day' in m)} ai0day models)"
                )
            else:
                logger.warning(f"ai0day gateway up but no ai0day models: {self.gateway_url}")
        except Exception as e:
            logger.warning(f"ai0day gateway unreachable: {self.gateway_url} ({e})")
            self._available = False
        return self._available

    def load_model(self) -> bool:
        """ai0day 无本地模型 — 验证网关可达即视为加载成功。"""
        if self._loaded:
            return True
        if not self.is_available:
            logger.error("ai0day gateway not available — cannot load")
            return False
        self._loaded = True
        logger.info(f"ai0day engine ready: model={self.model} gateway={self.gateway_url}")
        return True

    def unload_model(self) -> None:
        """ai0day 无本地资源 — 清空缓存即可。"""
        self._cache.clear()
        self._loaded = False
        logger.info("ai0day engine unloaded (cache cleared)")

    def analyze(
        self,
        func_ctx: FunctionContext,
        task: AnalysisTask = AnalysisTask.DECOMPILE,
        extra_context: str = "",
    ) -> ReverseResult:
        """执行单次逆向分析 (与 MLXReverseEngine.analyze 签名一致)。"""
        cache_key = self._make_cache_key(func_ctx, task, extra_context)
        if cache_key in self._cache:
            self._cache_hits += 1
            return self._cache[cache_key]
        self._cache_misses += 1

        if not self._loaded and not self.load_model():
            return ReverseResult(
                task=task,
                confidence=0.0,
                output="ERROR: ai0day gateway not available",
                metadata={"error": "gateway_unavailable", "backend": "ai0day"},
            )

        # 任务特化模型路由
        model = TASK_MODEL_ROUTING.get(task, self.model)
        prompt = self._build_prompt(func_ctx, task, extra_context)

        start = time.time()
        try:
            output_text, token_count = self._generate(model, prompt)
            # 网关持续负载下可能返回空响应 (tokens<=1) — 重试一次
            if token_count <= 1 or not output_text.strip():
                logger.warning(
                    f"ai0day empty response (tokens={token_count}), retrying once: model={model}"
                )
                time.sleep(2)
                output_text, token_count = self._generate(model, prompt)
        except Exception as e:
            logger.error(f"ai0day inference failed: {e}")
            return ReverseResult(
                task=task,
                confidence=0.0,
                output=f"ERROR: ai0day inference failed: {e}",
                metadata={"error": str(e), "backend": "ai0day", "model": model},
            )
        elapsed_ms = (time.time() - start) * 1000

        self._total_inferences += 1
        self._total_tokens += token_count
        self._total_time_ms += elapsed_ms

        result = ReverseResult(
            task=task,
            confidence=self._estimate_confidence(output_text, task),
            output=self._clean_output(output_text, task),
            metadata={
                "address": func_ctx.address,
                "arch": func_ctx.arch,
                "model": model,
                "backend": "ai0day",
            },
            inference_time_ms=elapsed_ms,
            token_count=token_count,
        )

        # G05: 反编译输出解析为结构化 AST
        if task == AnalysisTask.DECOMPILE:
            result.ast_nodes = parse_c_ast(result.output)

        self._update_cache(cache_key, result)
        logger.info(
            f"ai0day analysis: addr={func_ctx.address:#x} task={task.value} "
            f"confidence={result.confidence:.2f} time={elapsed_ms:.0f}ms "
            f"tokens={token_count} model={model}"
        )
        return result

    def batch_analyze(
        self,
        functions: List[FunctionContext],
        task: AnalysisTask = AnalysisTask.DECOMPILE,
    ) -> List[ReverseResult]:
        """批量分析 (顺序执行, ai0day 无本地并发限制)。"""
        return [self.analyze(f, task) for f in functions]

    def get_stats(self) -> Dict[str, Any]:
        total_requests = self._cache_hits + self._cache_misses
        hit_rate = self._cache_hits / max(total_requests, 1)
        avg_ms = self._total_time_ms / max(self._total_inferences, 1)
        return {
            "model": self.model,
            "backend": "ai0day",
            "gateway": self.gateway_url,
            "loaded": self._loaded,
            "total_inferences": self._total_inferences,
            "total_tokens": self._total_tokens,
            "avg_inference_ms": round(avg_ms, 0),
            "cache_size": len(self._cache),
            "cache_hit_rate": round(hit_rate, 3),
            "cache_hits": self._cache_hits,
            "cache_misses": self._cache_misses,
        }

    # ---- 内部方法 ----

    def _generate(self, model: str, prompt: str) -> Tuple[str, int]:
        """OpenAI 兼容 chat/completions 调用 (ocx 网关)。"""
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }
        req = urllib.request.Request(
            f"{self.gateway_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.request_timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        text = data["choices"][0]["message"].get("content", "")
        usage = data.get("usage") or {}
        token_count = int(usage.get("completion_tokens") or max(1, int(len(text.split()) * 1.3)))
        return text, token_count

    def _build_prompt(
        self,
        func_ctx: FunctionContext,
        task: AnalysisTask,
        extra_context: str = "",
    ) -> str:
        """构建任务 prompt (复用 MLX 引擎的模板逻辑)。"""
        from .mlx_reverse_engine import REVERSE_PROMPTS

        template = REVERSE_PROMPTS.get(task, REVERSE_PROMPTS[AnalysisTask.DECOMPILE])
        context = ""
        if func_ctx.decompiled:
            context += f"Known decompiled code:\n```c\n{func_ctx.decompiled}\n```\n"
        if func_ctx.call_refs:
            context += f"Called by functions at: {[hex(r) for r in func_ctx.call_refs]}\n"
        if extra_context:
            context += f"Previous analysis:\n{extra_context}\n"

        return template.format(
            arch=func_ctx.arch,
            address=hex(func_ctx.address),
            assembly=func_ctx.assembly,
            context=context,
        )

    def _make_cache_key(
        self, func_ctx: FunctionContext, task: AnalysisTask, extra_context: str
    ) -> str:
        import hashlib

        # 与 MLX 引擎一致: 必须包含汇编内容 (不同函数可能同地址, 如全部 @0x0 的导入桩)
        content = f"{func_ctx.address}:{task.value}:{func_ctx.assembly[:500]}:{extra_context[:200]}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def _estimate_confidence(self, output: str, task: AnalysisTask) -> float:
        """启发式置信度估计 (与 MLX 引擎一致)。"""
        if not output or output.startswith("ERROR"):
            return 0.0
        score = 0.5
        # 结构化输出加分
        if "```" in output:
            score += 0.15
        if task == AnalysisTask.DECOMPILE and ("return" in output or "int " in output):
            score += 0.15
        if task == AnalysisTask.VULNERABILITY and any(
            k in output.lower() for k in ("cve", "overflow", "injection", "weakness")
        ):
            score += 0.15
        # 明确的置信度声明
        if "confidence" in output.lower():
            score += 0.05
        # 过短输出降分
        if len(output) < 50:
            score -= 0.2
        return min(max(score, 0.0), 1.0)

    def _clean_output(self, output: str, task: AnalysisTask) -> str:
        """清理模型输出 (去 thinking 标签等)。"""
        import re

        # 去 <think >...</think > 推理标签 (qwen3 风格)
        cleaned = re.sub(r"<think(?:ing)?>.*?</think(?:ing)?>", "", output, flags=re.DOTALL)
        return cleaned.strip()

    def _update_cache(self, key: str, result: ReverseResult) -> None:
        if len(self._cache) >= self._cache_size:
            # 简单 FIFO 淘汰
            oldest = next(iter(self._cache))
            del self._cache[oldest]
        self._cache[key] = result


def discover_ai0day_models(gateway_url: Optional[str] = None) -> List[Dict[str, Any]]:
    """列出网关上的 ai0day 模型 (CLI --list-models 用)。"""
    base = (
        gateway_url or os.environ.get("AI0DAY_GATEWAY_URL") or "http://127.0.0.1:10100/v1"
    ).rstrip("/")
    try:
        req = urllib.request.Request(f"{base}/models", method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return [
            {"id": m["id"], "owned_by": m.get("owned_by", "ai0day")}
            for m in data.get("data", [])
            if "ai0day" in m.get("id", "")
        ]
    except Exception as e:
        logger.warning(f"Cannot list ai0day models: {e}")
        return []


__all__ = [
    "AI0DayReverseEngine",
    "TASK_MODEL_ROUTING",
    "DEFAULT_MODEL",
    "discover_ai0day_models",
]
