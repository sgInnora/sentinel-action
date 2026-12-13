"""
MLX Reverse Engineering Engine
===============================

基于Apple MLX框架的本地二进制逆向分析引擎。
利用Metal GPU加速qwen3-32b-abliterated(Qwen3-32B无审查4bit量化)模型推理，实现零成本、
隐私安全的AI驱动反编译和逆向分析。

技术来源:
- LLM4Decompile (Microsoft, 3.2k stars) - LLM反编译架构
- DeGPT - GPT驱动反编译器
- MLX (Apple, 16.8k stars) - Apple Silicon原生ML框架
- mlx-lm (Apple, 1.2k stars) - MLX LLM推理库

硬件要求:
- Apple Silicon (M1/M2/M3) + 统一内存 >= 32GB
- Metal 3 GPU (推荐M3 Max 40核)
"""

import hashlib
import json
import logging
import os
import time
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# tree-sitter-c 用于把 LLM 反编译文本输出解析为结构化 AST (G05)。
# 可选依赖, 缺失时 ast_nodes 优雅降级为 None (同 sast_engine 模式)。
try:
    import tree_sitter
    import tree_sitter_c

    _HAS_TREE_SITTER_C = True
except ImportError:
    _HAS_TREE_SITTER_C = False

# 进程级缓存的 C parser (Language/Parser 构造可复用)
_C_PARSER = None


def _get_c_parser() -> None:
    """获取 (缓存的) tree-sitter C parser, 不可用时返回 None。"""
    global _C_PARSER
    if not _HAS_TREE_SITTER_C:
        return None
    if _C_PARSER is None:
        try:
            lang = tree_sitter.Language(tree_sitter_c.language())
            _C_PARSER = tree_sitter.Parser(lang)
        except Exception as e:
            logger.warning(f"tree-sitter C parser 初始化失败: {e}")
            return None
    return _C_PARSER


# 控制流节点类型
_CONTROL_FLOW_TYPES = {
    "if_statement",
    "for_statement",
    "while_statement",
    "do_statement",
    "switch_statement",
}


def _ts_find_function_name(declarator: Any) -> Optional[str]:
    """从 function_definition 的 declarator 子树定位函数名 identifier。"""
    if declarator is None:
        return None
    if declarator.type == "identifier":
        return declarator.text.decode("utf-8", errors="ignore")
    for child in declarator.children:
        name = _ts_find_function_name(child)
        if name:
            return name
    return None


def parse_c_ast(code: str) -> Optional[Dict[str, Any]]:
    """把 C/伪代码文本解析为结构化 AST 摘要 (G05)。

    返回 dict 含 function_defs / variable_decls / control_flow 统计;
    tree-sitter-c 不可用、空输入或解析异常时返回 None (fallback)。

    Returns
    -------
    Optional[Dict]: {
        "function_count": int,
        "functions": [{"name": str, "param_count": int}],
        "variable_count": int,
        "variable_decls": [str],
        "control_flow": {"if_statement": int, ...},
        "has_parse_errors": bool,
        "node_count": int,
    }
    """
    parser = _get_c_parser()
    if parser is None or not code or not code.strip():
        return None

    try:
        tree = parser.parse(code.encode("utf-8", errors="ignore"))
        root = tree.root_node

        functions: List[Dict[str, Any]] = []
        variable_decls: List[str] = []
        control_flow: Counter = Counter()
        node_count = 0

        def visit(node: Any) -> None:
            nonlocal node_count
            node_count += 1

            if node.type == "function_definition":
                declarator = node.child_by_field_name("declarator")
                name = _ts_find_function_name(declarator)
                # 参数个数: 找 parameter_list
                param_count = 0
                if declarator is not None:
                    plist = _ts_find_param_list(declarator)
                    if plist is not None:
                        param_count = sum(
                            1 for c in plist.children if c.type == "parameter_declaration"
                        )
                functions.append(
                    {
                        "name": name or "<anonymous>",
                        "param_count": param_count,
                    }
                )

            elif (
                node.type == "declaration"
                and node.parent is not None
                and node.parent.type in ("compound_statement", "translation_unit")
            ):
                # 函数体内/顶层的变量声明
                text = node.text.decode("utf-8", errors="ignore").strip()
                if text:
                    variable_decls.append(text[:120])

            elif node.type in _CONTROL_FLOW_TYPES:
                control_flow[node.type] += 1

            for child in node.children:
                visit(child)

        visit(root)

        # fallback: 解析出错且未提取到任何函数 = 实质解析失败 -> None
        # (含 ≥1 函数的部分解析仍保留, LLM 输出常有小语法瑕疵)
        if root.has_error and not functions and not variable_decls:
            return None

        return {
            "function_count": len(functions),
            "functions": functions,
            "variable_count": len(variable_decls),
            "variable_decls": variable_decls,
            "control_flow": dict(control_flow),
            "has_parse_errors": root.has_error,
            "node_count": node_count,
        }
    except Exception as e:
        logger.debug(f"C AST 解析失败 (fallback to None): {e}")
        return None


def _ts_find_param_list(node: Any) -> None:
    """在 declarator 子树中定位 parameter_list 节点。"""
    if node.type == "parameter_list":
        return node
    for child in node.children:
        found = _ts_find_param_list(child)
        if found is not None:
            return found
    return None


class AnalysisTask(StrEnum):
    """逆向分析任务类型"""

    DECOMPILE = "decompile"
    FUNCTION_NAME = "function_name"
    VULNERABILITY = "vulnerability"
    ALGORITHM_DETECT = "algorithm_detect"
    OBFUSCATION_RESTORE = "obfuscation_restore"
    TYPE_INFERENCE = "type_inference"
    CONTROL_FLOW = "control_flow"
    DATA_FLOW = "data_flow"


@dataclass
class ReverseResult:
    """逆向分析结果"""

    task: AnalysisTask
    confidence: float
    output: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    inference_time_ms: float = 0.0
    token_count: int = 0
    round_num: int = 1
    ast_nodes: Optional[Dict[str, Any]] = None  # 反编译输出的结构化 AST (G05)


@dataclass
class FunctionContext:
    """函数上下文，用于迭代分析"""

    address: int
    name: str
    assembly: str
    size: int
    call_refs: List[int] = field(default_factory=list)
    data_refs: List[int] = field(default_factory=list)
    decompiled: Optional[str] = None
    predicted_name: Optional[str] = None
    complexity: int = 0
    arch: str = "x86_64"


# 针对不同任务的专业Prompt模板
# 借鉴 LLM4Decompile 的 prompt engineering 策略
REVERSE_PROMPTS = {
    AnalysisTask.DECOMPILE: """You are an expert binary reverse engineer specializing in decompilation.
Given the following {arch} assembly code from function at address {address}:

```asm
{assembly}
```

{context}

Decompile this assembly into clean, readable C/C++ source code.
Rules:
1. Infer meaningful variable names from register usage patterns
2. Restore control flow structures (if/else, while, for, switch)
3. Identify standard library calls and use proper function signatures
4. Add brief comments for complex logic
5. Output ONLY the C/C++ code, no explanations

```c
""",
    AnalysisTask.FUNCTION_NAME: """You are a binary analysis expert specializing in function identification.
Given the following {arch} assembly code:

```asm
{assembly}
```

Call references: {call_refs}
Data references: {data_refs}

Predict the most likely function name and purpose.
Output JSON:
{{"name": "predicted_function_name", "purpose": "brief description", "category": "crypto|network|file_io|memory|string|math|init|cleanup|handler|unknown", "confidence": 0.0-1.0}}
""",
    AnalysisTask.VULNERABILITY: """You are a senior vulnerability researcher.
Analyze the following {arch} assembly/decompiled code for security vulnerabilities:

```
{assembly}
```

{context}

Identify ALL potential vulnerabilities. For each, provide:
- Vulnerability type (CWE ID)
- Severity (Critical/High/Medium/Low)
- Location (instruction offset or line)
- Exploitation difficulty
- Recommended fix

Output JSON array:
[{{"cwe": "CWE-xxx", "severity": "High", "location": "0x...", "description": "...", "exploit_difficulty": "Easy|Medium|Hard", "fix": "..."}}]
""",
    AnalysisTask.ALGORITHM_DETECT: """You are a cryptography and algorithm expert.
Analyze the following {arch} assembly code to identify implemented algorithms:

```asm
{assembly}
```

Identify:
1. Cryptographic algorithms (AES, RSA, SHA, MD5, RC4, etc.)
2. Compression algorithms (zlib, lz4, lzma, etc.)
3. Encoding schemes (Base64, XOR, custom)
4. Standard data structures and algorithms

Output JSON:
[{{"algorithm": "name", "type": "crypto|compression|encoding|data_structure", "confidence": 0.0-1.0, "evidence": "brief explanation", "key_constants": ["0x..."]}}]
""",
    AnalysisTask.OBFUSCATION_RESTORE: """You are an expert in code deobfuscation and malware analysis.
The following {arch} assembly appears to be obfuscated:

```asm
{assembly}
```

{context}

Identify obfuscation techniques used and restore the original logic:
1. Control flow flattening → restore original structure
2. Dead code insertion → identify and remove
3. String encryption → decrypt if possible
4. API hashing → resolve hash to API name
5. Opaque predicates → simplify

Output the deobfuscated logic as pseudocode with annotations.
""",
    AnalysisTask.TYPE_INFERENCE: """You are a type system expert analyzing binary code.
Given the following {arch} assembly with register/memory access patterns:

```asm
{assembly}
```

Infer types for all variables and parameters:
1. Function signature (return type, parameter types)
2. Local variable types
3. Struct/class field layouts
4. Pointer types and levels of indirection

Output JSON:
{{"signature": "return_type func(param1_type, ...)", "locals": {{"var_name": "type"}}, "structs": [{{"name": "...", "fields": [{{"offset": 0, "type": "...", "name": "..."}}]}}]}}
""",
}


class MLXReverseEngine:
    """
    MLX本地逆向分析引擎

    利用Apple Silicon统一内存架构和Metal GPU加速，
    在本地运行大语言模型进行二进制逆向分析。

    特性:
    - 零API成本（完全本地推理）
    - 数据隐私保护（二进制不出设备）
    - MPS GPU加速（M3 Max 40核GPU）
    - 支持6种逆向分析任务
    - LRU语义缓存降低重复推理

    性能指标 (qwen3-32b-abliterated-mlx-4bit, M3 Max 128GB):
    - 推理速度: ~45 tokens/s
    - 内存占用: ~18GB
    - 单函数反编译: 3-8s
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        max_tokens: int = 4096,
        temperature: float = 0.2,
        cache_size: int = 1000,
        decompile_model_url: Optional[str] = None,
    ):
        self.model_path = model_path or os.path.expanduser(
            "~/.models/qwen3-32b-abliterated-mlx-4bit"
        )
        self.max_tokens = max_tokens
        self.temperature = temperature
        self._model = None
        self._tokenizer = None
        self._loaded = False

        # 远程反编译服务 (LLM4Decompile-9b MLX via mlx_lm.server, G04)
        # 设置 DECOMPILE_MODEL_URL 时, DECOMPILE 任务走 HTTP OpenAI 兼容接口,
        # 不在本进程内加载模型 (省内存 + 专用反编译模型)。
        self.decompile_model_url = (
            decompile_model_url or os.environ.get("DECOMPILE_MODEL_URL") or None
        )
        # 远程模型名 (mlx_lm.server 以 --model 的完整路径作为 model id;
        # 传目录名会 404, 必须用绝对路径)。可用 DECOMPILE_MODEL_NAME 覆盖。
        self.decompile_model_name = os.environ.get("DECOMPILE_MODEL_NAME") or os.path.expanduser(
            "~/models/llm4decompile-9b-mlx"
        )

        # LRU语义缓存 (assembly_hash -> result)
        self._cache: Dict[str, ReverseResult] = {}
        self._cache_size = cache_size
        self._cache_hits = 0
        self._cache_misses = 0
        self._total_inferences = 0
        self._total_tokens = 0

    @property
    def is_available(self) -> bool:
        """检查MLX环境是否可用"""
        # 远程反编译服务模式: 不依赖本地 MLX GPU
        if self.decompile_model_url:
            return True
        try:
            import mlx.core as mx

            return mx.default_device().type == "gpu"
        except ImportError:
            return False

    def load_model(self) -> bool:
        """加载MLX模型到GPU内存"""
        # 远程服务模式: 无需进程内加载, 推理走 HTTP
        if self.decompile_model_url:
            self._loaded = True
            return True
        if self._loaded:
            return True

        try:
            from mlx_lm import load

            logger.info(f"Loading MLX model: {self.model_path}")
            start = time.time()
            self._model, self._tokenizer = load(self.model_path)
            elapsed = time.time() - start
            self._loaded = True
            logger.info(f"MLX model loaded in {elapsed:.1f}s, GPU memory allocated")
            return True
        except Exception as e:
            logger.error(f"Failed to load MLX model: {e}")
            return False

    def unload_model(self) -> None:
        """释放模型内存，显式清理GPU资源"""
        self._model = None
        self._tokenizer = None
        self._loaded = False
        # 显式触发MLX内存回收
        try:
            import mlx.core as mx

            mx.clear_memory_cache()
        except Exception:
            pass
        import gc

        gc.collect()
        logger.info("MLX model unloaded, GPU memory released")

    def analyze(
        self,
        func_ctx: FunctionContext,
        task: AnalysisTask = AnalysisTask.DECOMPILE,
        extra_context: str = "",
    ) -> ReverseResult:
        """
        执行单次逆向分析

        Args:
            func_ctx: 函数上下文（汇编代码、地址、引用等）
            task: 分析任务类型
            extra_context: 额外上下文信息（如前一轮分析结果）

        Returns:
            ReverseResult 分析结果
        """
        # 检查缓存
        cache_key = self._make_cache_key(func_ctx, task, extra_context)
        if cache_key in self._cache:
            self._cache_hits += 1
            cached = self._cache[cache_key]
            logger.debug(f"Cache hit for {func_ctx.address:#x} task={task.value}")
            return cached

        self._cache_misses += 1

        if not self._loaded:
            if not self.load_model():
                return ReverseResult(
                    task=task,
                    confidence=0.0,
                    output="ERROR: MLX model not available",
                    metadata={"error": "model_not_loaded"},
                )

        # 构建prompt
        prompt = self._build_prompt(func_ctx, task, extra_context)

        # 执行推理
        start = time.time()
        output_text, token_count = self._generate(prompt)
        elapsed_ms = (time.time() - start) * 1000

        self._total_inferences += 1
        self._total_tokens += token_count

        # 构建结果
        result = ReverseResult(
            task=task,
            confidence=self._estimate_confidence(output_text, task),
            output=self._clean_output(output_text, task),
            metadata={
                "address": func_ctx.address,
                "arch": func_ctx.arch,
                "model": (
                    self.decompile_model_name
                    if self.decompile_model_url
                    else Path(self.model_path).name
                ),
                "backend": "remote" if self.decompile_model_url else "local_mlx",
            },
            inference_time_ms=elapsed_ms,
            token_count=token_count,
        )

        # G05: 反编译输出解析为结构化 AST (tree-sitter-c, 失败则 None)
        if task == AnalysisTask.DECOMPILE:
            result.ast_nodes = parse_c_ast(result.output)

        # 写入缓存
        self._update_cache(cache_key, result)

        logger.info(
            f"MLX analysis: addr={func_ctx.address:#x} task={task.value} "
            f"confidence={result.confidence:.2f} time={elapsed_ms:.0f}ms "
            f"tokens={token_count}"
        )
        return result

    def batch_analyze(
        self,
        functions: List[FunctionContext],
        task: AnalysisTask = AnalysisTask.DECOMPILE,
    ) -> List[ReverseResult]:
        """
        批量分析多个函数

        利用MLX统一内存架构的优势，避免CPU-GPU数据传输开销。
        """
        results = []
        for func in functions:
            result = self.analyze(func, task)
            results.append(result)
        return results

    def get_stats(self) -> Dict[str, Any]:
        """返回引擎统计信息"""
        total_requests = self._cache_hits + self._cache_misses
        hit_rate = self._cache_hits / max(total_requests, 1)
        return {
            "model": Path(self.model_path).name,
            "loaded": self._loaded,
            "total_inferences": self._total_inferences,
            "total_tokens": self._total_tokens,
            "cache_size": len(self._cache),
            "cache_hit_rate": round(hit_rate, 3),
            "cache_hits": self._cache_hits,
            "cache_misses": self._cache_misses,
        }

    # ---- 内部方法 ----

    def _build_prompt(
        self, func_ctx: FunctionContext, task: AnalysisTask, extra_context: str
    ) -> str:
        """构建任务Prompt"""
        # 远程 LLM4Decompile 服务: 使用其原生 prompt 格式 (非 Qwen chat)
        # 参考 LLM4Binary/llm4decompile-9b-v2 model card
        if self.decompile_model_url and task == AnalysisTask.DECOMPILE:
            asm = func_ctx.assembly[:8000]
            return f"# This is the assembly code:\n{asm}\n# What is the source code?\n"

        template = REVERSE_PROMPTS.get(task, REVERSE_PROMPTS[AnalysisTask.DECOMPILE])

        context_str = ""
        if extra_context:
            context_str = f"Previous analysis context:\n{extra_context}\n"
        if func_ctx.decompiled:
            context_str += f"Previous decompilation attempt:\n```c\n{func_ctx.decompiled}\n```\n"
        if func_ctx.predicted_name:
            context_str += f"Predicted function name: {func_ctx.predicted_name}\n"

        prompt_body = template.format(
            arch=func_ctx.arch,
            address=f"{func_ctx.address:#x}",
            assembly=func_ctx.assembly[:8000],  # 限制输入长度
            context=context_str,
            call_refs=func_ctx.call_refs[:20],
            data_refs=func_ctx.data_refs[:20],
        )

        # Qwen2.5 chat format
        return (
            f"<|im_start|>system\n"
            f"You are an expert binary reverse engineer with 20 years of experience. "
            f"You specialize in x86, ARM, and MIPS architectures. "
            f"Always provide precise, production-quality output.<|im_end|>\n"
            f"<|im_start|>user\n{prompt_body}<|im_end|>\n"
            f"<|im_start|>assistant\n"
        )

    def _generate_remote(self, prompt: str) -> Tuple[str, int]:
        """
        通过 HTTP 调用远程 mlx_lm.server (OpenAI 兼容 /v1/completions)。

        用于 LLM4Decompile-9b MLX 反编译服务 (G04)。失败时抛异常,
        由调用方按 ZSERP 处理 (不静默降级到错误输出)。
        """
        import json as _json
        import urllib.request

        base = self.decompile_model_url
        if not base:
            raise RuntimeError("decompile_model_url not configured")
        url = base.rstrip("/") + "/v1/completions"
        payload = {
            "model": self.decompile_model_name,
            "prompt": prompt,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }
        req = urllib.request.Request(
            url,
            data=_json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = _json.loads(resp.read().decode("utf-8"))

        text = data["choices"][0].get("text", "")
        usage = data.get("usage") or {}
        token_count = int(usage.get("completion_tokens") or max(1, int(len(text.split()) * 1.3)))
        return text, token_count

    def _generate(self, prompt: str) -> Tuple[str, int]:
        """
        执行MLX推理

        使用 stream_generate 直接控制参数传递，避免 generate()
        kwargs 透传链导致的 generate_step() 参数兼容性问题。
        mlx_lm 0.30.5: generate_step 仅接受 sampler，不接受 temp。
        """
        # 远程反编译服务模式: 走 HTTP, 不加载本地模型
        if self.decompile_model_url:
            return self._generate_remote(prompt)

        import traceback

        import mlx.core as mx
        from mlx_lm.generate import stream_generate
        from mlx_lm.sample_utils import make_sampler
        from mlx_lm.tokenizer_utils import TokenizerWrapper

        sampler = make_sampler(temp=self.temperature)

        try:
            text = ""
            gen_tokens = 0
            for response in stream_generate(
                self._model,
                self._tokenizer,
                prompt,
                max_tokens=self.max_tokens,
                sampler=sampler,
            ):
                text += response.text
                gen_tokens = response.generation_tokens

            token_count = gen_tokens if gen_tokens > 0 else int(len(text.split()) * 1.3)
            return text, token_count

        except TypeError as e:
            # 捕获参数不兼容的精确错误位置
            tb = traceback.format_exc()
            logger.error(f"MLX generate TypeError: {e}\n{tb}")

            # Fallback: 直接调用 generate_step 绕过所有中间层
            logger.info("Falling back to direct generate_step call...")
            try:
                from mlx_lm.generate import generate_step

                tokenizer = self._tokenizer
                if not isinstance(tokenizer, TokenizerWrapper):
                    tokenizer = TokenizerWrapper(tokenizer)

                add_special = tokenizer.bos_token is None or not prompt.startswith(
                    tokenizer.bos_token or ""
                )
                prompt_tokens = mx.array(tokenizer.encode(prompt, add_special_tokens=add_special))
                detokenizer = tokenizer.detokenizer

                text = ""
                for n, (token, _logprobs) in enumerate(
                    generate_step(
                        prompt_tokens,
                        self._model,
                        max_tokens=self.max_tokens,
                        sampler=sampler,
                    )
                ):
                    if token.item() in tokenizer.eos_token_ids:
                        break
                    detokenizer.add_token(token.item())
                    if (n + 1) >= self.max_tokens:
                        break

                detokenizer.finalize()
                text = str(detokenizer)
                return text, n + 1

            except Exception as e2:
                logger.error(f"Fallback generate_step also failed: {e2}\n{traceback.format_exc()}")
                raise

        except Exception as e:
            logger.error(f"MLX generate failed: {e}\n{traceback.format_exc()}")
            raise

    def _estimate_confidence(self, output: str, task: AnalysisTask) -> float:
        """启发式估算输出置信度"""
        if not output or len(output.strip()) < 10:
            return 0.0

        confidence = 0.5  # 基础分

        # JSON任务：验证输出格式
        if task in (
            AnalysisTask.FUNCTION_NAME,
            AnalysisTask.VULNERABILITY,
            AnalysisTask.ALGORITHM_DETECT,
            AnalysisTask.TYPE_INFERENCE,
        ):
            try:
                json.loads(output.strip())
                confidence += 0.3  # JSON格式正确
            except json.JSONDecodeError:
                confidence -= 0.2

        # 反编译任务：检查代码结构
        if task == AnalysisTask.DECOMPILE:
            code_indicators = ["{", "}", "return", "(", ")", ";"]
            matched = sum(1 for ind in code_indicators if ind in output)
            confidence += min(matched * 0.05, 0.3)

        # 长度合理性
        if 50 < len(output) < 10000:
            confidence += 0.1
        elif len(output) < 20:
            confidence -= 0.2

        return max(0.0, min(1.0, confidence))

    def _clean_output(self, output: str, task: AnalysisTask) -> str:
        """清理模型输出"""
        text = output.strip()
        # 移除markdown代码块标记
        if text.startswith("```"):
            first_newline = text.find("\n")
            if first_newline != -1:
                text = text[first_newline + 1 :]
        if text.endswith("```"):
            text = text[:-3].rstrip()

        # JSON任务提取JSON
        if task in (
            AnalysisTask.FUNCTION_NAME,
            AnalysisTask.VULNERABILITY,
            AnalysisTask.ALGORITHM_DETECT,
            AnalysisTask.TYPE_INFERENCE,
        ):
            # 查找JSON边界
            start = text.find("{") if "{" in text else text.find("[")
            end = text.rfind("}") + 1 if "}" in text else text.rfind("]") + 1
            if start != -1 and end > start:
                text = text[start:end]

        return text

    def _make_cache_key(
        self, func_ctx: FunctionContext, task: AnalysisTask, extra_context: str
    ) -> str:
        """生成缓存键"""
        content = f"{func_ctx.address}:{task.value}:{func_ctx.assembly[:500]}:{extra_context[:200]}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def _update_cache(self, key: str, result: ReverseResult) -> None:
        """更新LRU缓存"""
        if len(self._cache) >= self._cache_size:
            # 简单FIFO淘汰
            oldest_key = next(iter(self._cache))
            del self._cache[oldest_key]
        self._cache[key] = result
