#!/usr/bin/env python3

"""
代码专用大语言模型管理器 (v2 — AI Gateway)
==========================================

通过 AI Gateway (127.0.0.1:8767) 调用40+个LLM模型进行代码分析。
彻底替代旧版 Transformers 本地模型方案。

支持任务:
- 漏洞检测 (vulnerability_detection)
- 代码相似性 (code_similarity)
- 反混淆 (deobfuscation)
- 自动逆向 (auto_reverse)
- Exploit生成 (exploit_generation)
- 通用分析 (code_analysis)
"""

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class CodeLanguage(Enum):
    """支持的代码语言"""

    PYTHON = "python"
    JAVA = "java"
    C = "c"
    CPP = "cpp"
    JAVASCRIPT = "javascript"
    GOLANG = "go"
    RUST = "rust"
    ASSEMBLY = "assembly"
    BYTECODE = "bytecode"
    SMALI = "smali"
    KOTLIN = "kotlin"
    SWIFT = "swift"
    OBJECTIVE_C = "objective_c"
    UNKNOWN = "unknown"


class ModelType(Enum):
    """模型类型"""

    VULNERABILITY_DETECTION = "vulnerability_detection"
    CODE_SIMILARITY = "code_similarity"
    DEOBFUSCATION = "deobfuscation"
    AUTO_REVERSE = "auto_reverse"
    EXPLOIT_GENERATION = "exploit_generation"
    CODE_ANALYSIS = "code_analysis"


@dataclass
class ModelConfig:
    """模型配置"""

    name: str
    model_path: str
    tokenizer_path: Optional[str] = None
    model_type: ModelType = ModelType.CODE_ANALYSIS
    max_length: int = 512
    batch_size: int = 8
    temperature: float = 0.1
    device: str = "auto"
    cache_size: int = 100
    enable_quantization: bool = False


@dataclass
class CodeAnalysisResult:
    """代码分析结果"""

    analysis_type: str
    confidence: float
    result: Dict[str, Any]
    processing_time: float
    model_used: str
    metadata: Dict[str, Any] = field(default_factory=dict)


# 任务→Gateway模型路由 (含降级链: primary → fallback1 → fallback2)
_TASK_MODEL_ROUTING = {
    ModelType.DEOBFUSCATION: ["qwen3-coder:480b", "MiniMax-M2.5", "claude-sonnet-4-6"],
    ModelType.VULNERABILITY_DETECTION: ["deepseek-v3.2", "MiniMax-M2.5", "claude-sonnet-4-6"],
    ModelType.CODE_SIMILARITY: ["gemini-2.5-flash", "MiniMax-M2.5", "claude-sonnet-4-6"],
    ModelType.AUTO_REVERSE: ["qwen3-coder:480b", "MiniMax-M2.5", "claude-sonnet-4-6"],
    ModelType.EXPLOIT_GENERATION: ["qwen3-coder:480b", "MiniMax-M2.5", "claude-sonnet-4-6"],
    ModelType.CODE_ANALYSIS: ["gemini-2.5-flash", "MiniMax-M2.5", "claude-sonnet-4-6"],
}

# Gateway 配置
_GATEWAY_BASE_URL = os.environ.get("SENTINEL_GATEWAY_URL", "http://127.0.0.1:8767/v1")


class CodeLLMManager:
    """代码专用大语言模型管理器 (v2 — AI Gateway)"""

    def __init__(self, config_path: Optional[str] = None) -> None:
        self.config_path = config_path
        self.models_config: Dict[str, ModelConfig] = {}
        self.statistics = {
            "total_inferences": 0,
            "total_processing_time": 0.0,
            "model_usage_count": {},
            "error_count": 0,
            "gateway_calls": 0,
        }
        self._http_client = None
        logger.debug("CodeLLMManager v2 (AI Gateway) 初始化完成")

    def _get_http_client(self) -> str:
        """每次请求创建新 httpx AsyncClient (避免 event loop 不兼容)"""
        try:
            import httpx

            # LangGraph ConcurrentToolNode 在不同 event loop 中执行工具
            # 复用 AsyncClient 会导致 "Event loop is closed" 错误
            # is_closed 无法检测 event loop 不匹配,必须每次创建新 client
            # 连接开销可忽略: Gateway 在 localhost, <1ms 建连
            return httpx.AsyncClient(
                base_url=_GATEWAY_BASE_URL,
                timeout=httpx.Timeout(120.0, connect=10.0),
                headers={"Authorization": "Bearer not-needed"},
            )
        except ImportError:
            logger.warning("httpx未安装, 降级到aiohttp")
            return "aiohttp"

    async def load_model(self, model_name: str) -> bool:
        """Gateway模式不需要预加载, 始终返回True"""
        return True

    async def analyze_code(
        self,
        code: str,
        language: CodeLanguage,
        analysis_type: ModelType,
    ) -> CodeAnalysisResult:
        """通过 AI Gateway 分析代码 (含3级模型降级链)"""
        start_time = time.time()
        models = _TASK_MODEL_ROUTING.get(analysis_type, ["gemini-2.5-flash"])
        if isinstance(models, str):
            models = [models]

        # 构建 prompt
        system_prompt = self._build_system_prompt(analysis_type)
        user_prompt = self._build_user_prompt(code, language, analysis_type)

        last_error = None
        for model in models:
            try:
                response_text = await self._call_gateway(
                    model=model,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    temperature=0.1,
                    max_tokens=4096,
                )

                # 解析响应
                result = self._parse_response(response_text, analysis_type, code)
                processing_time = time.time() - start_time

                self.statistics["total_inferences"] += 1
                self.statistics["total_processing_time"] += processing_time
                self.statistics["model_usage_count"][model] = (
                    self.statistics["model_usage_count"].get(model, 0) + 1
                )

                return CodeAnalysisResult(
                    analysis_type=analysis_type.value,
                    confidence=result.get("confidence", 0.7),
                    result=result,
                    processing_time=processing_time,
                    model_used=f"gateway/{model}",
                    metadata={
                        "code_length": len(code),
                        "language": language.value if hasattr(language, "value") else str(language),
                    },
                )

            except Exception as e:
                last_error = e
                logger.warning(
                    f"AI Gateway模型 {model} 失败 ({analysis_type.value}): {e}, 尝试下一个模型"
                )
                continue

        # 所有模型都失败
        processing_time = time.time() - start_time
        logger.error(
            f"AI Gateway代码分析全部失败 ({analysis_type.value}), 已尝试 {len(models)} 个模型: {last_error}"
        )
        self.statistics["error_count"] += 1
        fallback = self._heuristic_analysis(code, language, analysis_type)
        return CodeAnalysisResult(
            analysis_type=analysis_type.value,
            confidence=fallback.get("confidence", 0.3),
            result=fallback,
            processing_time=processing_time,
            model_used="heuristic_fallback",
        )

    async def _call_gateway(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        max_tokens: int = 4096,
    ) -> str:
        """调用 AI Gateway OpenAI兼容接口"""
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        client = self._get_http_client()
        self.statistics["gateway_calls"] += 1

        if client == "aiohttp":
            return await self._call_with_aiohttp(payload)

        import httpx

        try:
            resp = await client.post("/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]
        except httpx.ConnectError:
            logger.warning("AI Gateway不可达, 尝试NAS备用")
            async with httpx.AsyncClient(
                base_url="http://192.168.80.2:8765/v1",
                timeout=httpx.Timeout(120.0),
                headers={"Authorization": "Bearer not-needed"},
            ) as fallback_client:
                resp = await fallback_client.post("/chat/completions", json=payload)
                resp.raise_for_status()
                data = resp.json()
                return data["choices"][0]["message"]["content"]
        except httpx.HTTPStatusError as e:
            # 500/502/503 = 熔断器开启或后端故障, 抛出让 analyze_code 降级到下一个模型
            raise RuntimeError(f"Gateway HTTP {e.response.status_code} for model {model}") from e

    async def _call_with_aiohttp(self, payload: dict) -> str:
        """aiohttp 后备方案"""
        import aiohttp

        url = f"{_GATEWAY_BASE_URL}/chat/completions"
        async with aiohttp.ClientSession() as session:
            async with session.post(
                url,
                json=payload,
                headers={"Authorization": "Bearer not-needed"},
                timeout=aiohttp.ClientTimeout(total=120),
            ) as resp:
                data = await resp.json()
                return data["choices"][0]["message"]["content"]

    def _build_system_prompt(self, analysis_type: ModelType) -> str:
        """构建系统prompt"""
        prompts = {
            ModelType.DEOBFUSCATION: (
                "你是代码反混淆专家。分析混淆代码，还原原始逻辑。"
                '输出JSON: {"deobfuscated_code": "还原后代码", '
                '"obfuscation_detected": true/false, '
                '"complexity_assessment": "low/medium/high", '
                '"suggested_techniques": ["技术列表"], '
                '"reasoning": "分析推理过程", "confidence": 0.0-1.0}'
            ),
            ModelType.VULNERABILITY_DETECTION: (
                "你是安全漏洞检测专家。分析代码中的安全漏洞。"
                '输出JSON: {"vulnerability_detected": true/false, '
                '"vulnerabilities": [{"type": "CWE-XX", "description": "", '
                '"severity": "critical/high/medium/low", "line": N}], '
                '"confidence": 0.0-1.0, "reasoning": ""}'
            ),
            ModelType.AUTO_REVERSE: (
                "你是逆向工程专家。分析二进制/汇编代码，恢复高级语言表示。"
                '输出JSON: {"decompiled_code": "反编译代码", '
                '"function_name": "推断的函数名", '
                '"algorithm_detected": "算法类型", "confidence": 0.0-1.0}'
            ),
            ModelType.EXPLOIT_GENERATION: (
                "你是安全研究员。为给定的漏洞代码生成概念验证(PoC)。"
                "仅用于安全测试和漏洞修复。"
                '输出JSON: {"exploit_code": "PoC代码", '
                '"attack_vector": "", "confidence": 0.0-1.0}'
            ),
            ModelType.CODE_SIMILARITY: (
                "你是代码分析专家。提取代码特征用于相似性比较。"
                '输出JSON: {"features": {}, "summary": "", "confidence": 0.0-1.0}'
            ),
            ModelType.CODE_ANALYSIS: (
                "你是代码分析专家。深度分析代码的结构、功能和潜在问题。"
                '输出JSON: {"analysis": "", "issues": [], "confidence": 0.0-1.0}'
            ),
        }
        return prompts.get(analysis_type, prompts[ModelType.CODE_ANALYSIS])

    def _build_user_prompt(
        self,
        code: str,
        language: CodeLanguage,
        analysis_type: ModelType,
    ) -> str:
        """构建用户prompt"""
        lang_str = language.value if hasattr(language, "value") else str(language)
        # 截断过长代码
        if len(code) > 8000:
            code = code[:8000] + "\n...[truncated]"
        return f"语言: {lang_str}\n\n```\n{code}\n```\n\n请分析并输出JSON结果。"

    def _parse_response(
        self,
        response_text: str,
        analysis_type: ModelType,
        original_code: str,
    ) -> Dict[str, Any]:
        """解析LLM响应为结构化结果"""
        # 尝试提取JSON
        result = {}
        try:
            # 找到JSON块
            text = response_text.strip()
            if "```json" in text:
                text = text.split("```json")[1].split("```")[0].strip()
            elif "```" in text:
                text = text.split("```")[1].split("```")[0].strip()
            result = json.loads(text)
        except (json.JSONDecodeError, IndexError):
            # 非JSON响应 — 包装为结果
            result = {
                "raw_response": response_text[:2000],
                "confidence": 0.5,
            }

        # 确保必要字段
        if analysis_type == ModelType.DEOBFUSCATION:
            result.setdefault("deobfuscated_code", original_code)
            result.setdefault("obfuscation_detected", False)
            result.setdefault("complexity_assessment", "unknown")
            result.setdefault("suggested_techniques", [])
            result.setdefault("reasoning", "")
        elif analysis_type == ModelType.VULNERABILITY_DETECTION:
            result.setdefault("vulnerability_detected", False)
            result.setdefault("vulnerabilities", [])

        result.setdefault("confidence", 0.6)
        return result

    def _heuristic_analysis(
        self,
        code: str,
        language: CodeLanguage,
        analysis_type: ModelType,
    ) -> Dict[str, Any]:
        """启发式分析后备 (Gateway不可用时)"""
        if analysis_type == ModelType.VULNERABILITY_DETECTION:
            patterns = ["strcpy", "gets", "sprintf", "eval(", "exec(", "system("]
            found = [p for p in patterns if p in code]
            return {
                "vulnerability_detected": len(found) > 0,
                "found_patterns": found,
                "confidence": min(0.6, len(found) * 0.15),
            }
        if analysis_type == ModelType.DEOBFUSCATION:
            return {
                "deobfuscated_code": code,
                "obfuscation_detected": False,
                "complexity_assessment": "unknown",
                "suggested_techniques": [],
                "reasoning": "Gateway不可用，返回原始代码",
                "confidence": 0.1,
            }
        return {"analysis": "heuristic_fallback", "confidence": 0.3}

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        avg_time = 0.0
        if self.statistics["total_inferences"] > 0:
            avg_time = (
                self.statistics["total_processing_time"] / self.statistics["total_inferences"]
            )
        return {
            **self.statistics,
            "average_processing_time": avg_time,
            "gateway_url": _GATEWAY_BASE_URL,
            "backend": "ai_gateway_v2",
        }

    def clear_cache(self) -> None:
        """清空缓存 (Gateway模式无需缓存)"""
        pass

    async def shutdown(self) -> None:
        """关闭管理器"""
        if self._http_client and self._http_client != "aiohttp":
            await self._http_client.aclose()
            self._http_client = None

    async def batch_analyze(
        self,
        code_samples: List[Tuple[str, CodeLanguage]],
        analysis_type: ModelType,
    ) -> List[CodeAnalysisResult]:
        """批量分析代码"""
        tasks = [self.analyze_code(code, lang, analysis_type) for code, lang in code_samples]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        processed = []
        for i, r in enumerate(results):
            if isinstance(r, Exception):
                code, lang = code_samples[i]
                processed.append(
                    CodeAnalysisResult(
                        analysis_type=analysis_type.value,
                        confidence=0.0,
                        result={"error": str(r)},
                        processing_time=0.0,
                        model_used="error",
                    )
                )
            else:
                processed.append(r)
        return processed


# 便捷函数
async def analyze_code_with_llm(
    code: str,
    language: str = "unknown",
    analysis_type: str = "vulnerability_detection",
) -> Dict[str, Any]:
    """便捷的代码分析函数"""
    manager = CodeLLMManager()
    lang_enum = CodeLanguage.UNKNOWN
    for lang in CodeLanguage:
        if lang.value.lower() == language.lower():
            lang_enum = lang
            break
    type_enum = ModelType.CODE_ANALYSIS
    for mt in ModelType:
        if mt.value.lower() == analysis_type.lower():
            type_enum = mt
            break
    result = await manager.analyze_code(code, lang_enum, type_enum)
    return result.__dict__
