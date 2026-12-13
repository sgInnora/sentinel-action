"""
Security Model Router
---------------------

基于 ai_integration.json 的任务路由引擎。
根据任务类型和内容敏感度，自动选择最优模型和Provider。

核心功能:
- task_routing: 21种任务类型 → 最优 provider:model 映射
- content_filter_detection: 检测可能触发公有模型过滤的内容 → 路由到 MLX
- fallback_chain: 按任务类型提供有序降级链
- analysis_mode: 根据场景选择分析模式 (security-deep/fast-scan/etc.)
"""

import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# 安全敏感关键词 - 可能触发公有模型内容过滤
SECURITY_SENSITIVE_PATTERNS = [
    # 恶意软件分析
    r"malware",
    r"trojan",
    r"ransomware",
    r"backdoor",
    r"rootkit",
    r"keylogger",
    r"spyware",
    r"botnet",
    r"payload",
    # 漏洞利用
    r"exploit",
    r"shellcode",
    r"rop\s+chain",
    r"gadget",
    r"buffer\s+overflow",
    r"heap\s+spray",
    r"use.after.free",
    # 逆向工程
    r"disassembl",
    r"decompil",
    r"reverse\s+engineer",
    r"anti.debug",
    r"anti.tamper",
    r"packer",
    r"unpack",
    # 攻击技术
    r"injection",
    r"privilege\s+escalat",
    r"lateral\s+movement",
    r"exfiltrat",
    r"c2\s+server",
    r"command\s+and\s+control",
    # MITRE ATT&CK
    r"T1\d{3,4}",
    r"ATT&CK",
    r"mitre",
]

_COMPILED_PATTERNS = [re.compile(p, re.IGNORECASE) for p in SECURITY_SENSITIVE_PATTERNS]

# Circuit breaker defaults
CIRCUIT_BREAKER_THRESHOLD = 3  # consecutive failures before tripping
CIRCUIT_BREAKER_COOLDOWN = 300  # seconds (5 minutes)


@dataclass
class RoutingDecision:
    """路由决策结果"""

    provider: str
    model: str
    reason: str
    fallback_chain: List[str] = field(default_factory=list)
    analysis_mode: str = "standard"
    content_filter_bypass: bool = False
    confidence: float = 1.0

    @property
    def spec(self) -> str:
        """返回 provider:model 规格字符串"""
        return f"{self.provider}:{self.model}" if self.model else self.provider


# 模型能力矩阵: 每种任务类型的候选模型（按优先级排序）
# 格式: "provider:model" 或 "provider" (使用primary_model)
MODEL_CAPABILITY_MATRIX: Dict[str, List[str]] = {
    # 代码分析: ai-cli 代码专精模型优先，MLX 仅作最低备选
    "decompilation": [
        "ollama-cloud:qwen3-coder:480b",
        "ollama-cloud:deepseek-v3.1:671b",
        "ollama-cloud:devstral-2:123b",
        "ollama-cloud:kimi-k2:1t",
        "zai:glm-5",
        "mlx-local",
    ],
    "code_analysis": [
        "ollama-cloud:qwen3-coder:480b",
        "ollama-cloud:deepseek-v3.1:671b",
        "ollama-cloud:devstral-2:123b",
        "zai:glm-5",
        "ollama-cloud:cogito-2.1:671b",
        "mlx-local",
    ],
    "type_inference": [
        "ollama-cloud:qwen3-coder:480b",
        "ollama-cloud:deepseek-v3.1:671b",
        "ollama-cloud:cogito-2.1:671b",
        "zai:glm-5",
        "mlx-local",
    ],
    # 安全分析: 深度推理模型优先
    "vulnerability_scan": [
        "ollama-cloud:deepseek-v3.1:671b",
        "zai:glm-5",
        "ollama-cloud:mistral-large-3:675b",
        "ollama-cloud:cogito-2.1:671b",
        "ollama-cloud:kimi-k2:1t",
        "mlx-local",
    ],
    "malware_analysis": [
        "ollama-cloud:deepseek-v3.1:671b",
        "ollama-cloud:kimi-k2:1t",
        "ollama-cloud:mistral-large-3:675b",
        "zai:glm-5",
        "mlx-local",
    ],
    "obfuscation_restore": [
        "ollama-cloud:deepseek-v3.1:671b",
        "ollama-cloud:kimi-k2:1t",
        "ollama-cloud:qwen3-coder:480b",
        "zai:glm-5",
        "mlx-local",
    ],
    "mitre_attack_mapping": [
        "ollama-cloud:deepseek-v3.1:671b",
        "zai:glm-5",
        "ollama-cloud:mistral-large-3:675b",
        "ollama-cloud:kimi-k2:1t",
        "mlx-local",
    ],
    # 加密/算法: 推理能力强的模型
    "algorithm_detection": [
        "ollama-cloud:qwen3-coder:480b",
        "ollama-cloud:cogito-2.1:671b",
        "ollama-cloud:deepseek-v3.1:671b",
        "zai:glm-5",
        "mlx-local",
    ],
    # 威胁情报: 需要广泛知识
    "cve_correlation": [
        "gemini:gemini-3-pro",
        "ollama-cloud:deepseek-v3.1:671b",
        "zai:glm-5",
        "ollama-cloud:kimi-k2:1t",
        "mlx-local",
    ],
    "threat_intelligence": [
        "gemini:gemini-3-pro",
        "ollama-cloud:deepseek-v3.1:671b",
        "zai:glm-5",
        "ollama-cloud:mistral-large-3:675b",
        "mlx-local",
    ],
    # 报告: 语言能力强的模型
    "security_report": [
        "zai:glm-5",
        "ollama-cloud:kimi-k2:1t",
        "ollama-cloud:deepseek-v3.1:671b",
        "anthropic:claude-sonnet-4",
        "mlx-local",
    ],
    # 快速筛选: 轻量模型
    "quick_screening": [
        "zai:glm-4-flash",
        "ollama-cloud:ministral-3:3b",
        "ollama-cloud:devstral-small-2:24b",
    ],
    # 最终仲裁: ai0day-ultrathink 优化中 → Claude Code Opus 4.8 优先, 降级
    # Sonnet/GLM-5.2/DeepSeek-v4-pro (后两经 ai-gateway 实测可用). route_multi
    # 3 路面板取前三 (opus + glm-5.2 + deepseek-v4-pro).
    "final_arbitration": [
        "anthropic:claude-opus-4-8",
        "ai0day:glm-5.2",
        "ai0day:deepseek-v4-pro",
        "anthropic:claude-sonnet-4-6",
        "ai0day:ai0day",
    ],
}


class SecurityModelRouter:
    """
    安全模型路由器

    从 config/ai_integration.json 加载路由规则，
    根据任务类型和内容自动选择最优模型。

    用法:
        router = SecurityModelRouter()
        decision = router.route_task("malware_analysis")
        decision = router.route_content(content, task_type="decompilation")
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        Args:
            config_path: ai_integration.json 路径，默认从项目根目录加载
        """
        self._config_path = config_path or self._find_config()
        self._config: Dict[str, Any] = {}
        self._task_routing: Dict[str, Any] = {}
        self._fallback_chains: Dict[str, List[str]] = {}
        self._analysis_modes: Dict[str, Any] = {}
        self._ai_services: Dict[str, Any] = {}
        # Circuit breaker: provider_name → {"failures": int, "tripped_at": float|None}
        self._circuit_breaker: Dict[str, Dict[str, Any]] = {}

        self._load_config()

    def _find_config(self) -> str:
        """查找 ai_integration.json"""
        candidates = [
            os.path.join(os.path.dirname(__file__), "../../../../config/ai_integration.json"),
            os.path.join(os.getcwd(), "config/ai_integration.json"),
        ]
        for path in candidates:
            expanded = os.path.abspath(path)
            if os.path.isfile(expanded):
                return expanded
        raise FileNotFoundError("ai_integration.json not found. Searched: " + ", ".join(candidates))

    def _load_config(self) -> None:
        """加载并解析配置"""
        try:
            with open(self._config_path, encoding="utf-8") as f:
                self._config = json.load(f)

            self._ai_services = self._config.get("ai_services", {})
            self._task_routing = self._config.get("task_routing", {})
            self._analysis_modes = self._config.get("analysis_modes", {})
            self._fallback_chains = self._config.get("error_handling", {}).get(
                "fallback_chains", {}
            )

            logger.info(
                f"SecurityModelRouter loaded: {len(self._task_routing)} task routes, "
                f"{len(self._fallback_chains)} fallback chains, "
                f"{len(self._analysis_modes)} analysis modes"
            )
        except Exception as e:
            logger.error(f"Failed to load ai_integration.json: {e}")
            self._config = {}

    # ------------------------------------------------------------------
    # 公开 API
    # ------------------------------------------------------------------

    def route_task(self, task_type: str) -> RoutingDecision:
        """
        根据任务类型路由到最优模型

        Args:
            task_type: 任务类型 (如 "malware_analysis", "decompilation", "cve_correlation" 等)

        Returns:
            RoutingDecision 路由决策
        """
        route = self._task_routing.get(task_type)
        if not route:
            return self._default_decision(f"未知任务类型: {task_type}")

        provider, model = self._parse_provider_model(route["primary"])
        fallback = [self._normalize_provider(f) for f in route.get("fallback", [])]
        reason = route.get("reason", "")

        # Circuit breaker: skip tripped primary, promote from fallback
        if not self._is_provider_available(provider) and fallback:
            original = provider
            for fb_spec in fallback:
                fb_provider, fb_model = self._parse_provider_model(fb_spec)
                if self._is_provider_available(fb_provider):
                    provider, model = fb_provider, fb_model
                    reason = f"circuit breaker skipped '{original}': {reason}"
                    logger.info(
                        f"route_task: skipped tripped provider '{original}', using '{provider}'"
                    )
                    break

        # 判断是否需要内容过滤绕过
        bypass = provider in ("mlx-local", "ai0day", "ai0day-ultrathink")

        # 选择分析模式
        mode = self._select_mode_for_task(task_type, provider)

        return RoutingDecision(
            provider=provider,
            model=model,
            reason=reason,
            fallback_chain=fallback,
            analysis_mode=mode,
            content_filter_bypass=bypass,
        )

    def route_content(
        self,
        content: str,
        task_type: Optional[str] = None,
        force_local: bool = False,
    ) -> RoutingDecision:
        """
        根据内容分析路由到最优模型。
        如果内容可能触发公有模型过滤，自动路由到 MLX。

        Args:
            content: 待分析内容
            task_type: 可选任务类型提示
            force_local: 强制使用本地模型

        Returns:
            RoutingDecision
        """
        if force_local:
            return self._mlx_decision("强制本地模式")

        # 检测安全敏感内容
        sensitivity = self._detect_sensitivity(content)

        if sensitivity >= 3:
            return self._mlx_decision(
                f"检测到{sensitivity}个安全敏感特征，公有模型可能拒绝",
                analysis_mode="security-deep",
            )

        if sensitivity >= 1:
            # 中等敏感 - 优先 MLX，有 fallback
            decision = self._mlx_decision(
                f"检测到{sensitivity}个安全敏感特征，MLX优先处理",
                analysis_mode="mlx-unrestricted",
            )
            decision.fallback_chain = [
                "ollama-cloud:deepseek-v3.1:671b",
                "zai:glm-5",
            ]
            decision.confidence = 0.8
            return decision

        # 非敏感内容，使用任务路由
        if task_type:
            return self.route_task(task_type)

        return self._default_decision("非敏感内容，使用默认路由")

    def route_multi(
        self,
        task_type: str,
        n: int = 3,
        content: str = "",
        force_local: bool = False,
    ) -> List[RoutingDecision]:
        """
        路由到 N 个不同模型用于 TripleCheck 并行分析。

        确保 provider 多样性：不会全部来自同一 provider。
        基于 MODEL_CAPABILITY_MATRIX 选择最适合的模型组合。

        Args:
            task_type: 任务类型
            n: 需要的模型数量（默认 3）
            content: 可选的分析内容（用于敏感度检测）
            force_local: 强制使用本地模型

        Returns:
            N 个 RoutingDecision 列表
        """
        decisions: List[RoutingDecision] = []
        used_specs: set = set()

        # 检测内容敏感度（仅用于分析模式选择，不强制 MLX）
        sensitivity = self._detect_sensitivity(content) if content else 0

        # 获取候选模型列表（ai-cli 模型优先，MLX 仅最低备选）
        candidates = MODEL_CAPABILITY_MATRIX.get(
            task_type, MODEL_CAPABILITY_MATRIX.get("vulnerability_scan", [])
        )

        # 从 task_routing 获取 primary 作为首选
        primary_decision = self.route_task(task_type)
        # 如果 primary 是 MLX 且有更好的 ai-cli 候选，跳过 MLX
        if primary_decision.provider == "mlx-local" and not force_local and candidates:
            for alt_spec in candidates:
                alt_provider, alt_model = self._parse_provider_model(alt_spec)
                if alt_provider != "mlx-local":
                    mode = self._select_mode_for_task(task_type, alt_provider)
                    primary_decision = RoutingDecision(
                        provider=alt_provider,
                        model=alt_model,
                        reason=f"ai-cli优先替代MLX: {task_type}",
                        analysis_mode=mode,
                        content_filter_bypass=False,
                        confidence=0.9,
                    )
                    break

        primary_spec = primary_decision.spec
        if primary_spec not in used_specs:
            decisions.append(primary_decision)
            used_specs.add(primary_spec)

        # 从候选列表填充到 N 个，确保 provider 多样性
        providers_used = {d.provider for d in decisions}
        for candidate_spec in candidates:
            if len(decisions) >= n:
                break

            provider, model = self._parse_provider_model(candidate_spec)
            full_spec = f"{provider}:{model}"

            # 跳过已选中的模型
            if full_spec in used_specs:
                continue

            # Circuit breaker: skip tripped providers
            if not self._is_provider_available(provider):
                continue

            # provider 多样性检查: 同一 provider 最多 2 个模型
            provider_count = sum(1 for d in decisions if d.provider == provider)
            if provider_count >= 2:
                continue

            mode = self._select_mode_for_task(task_type, provider)
            decision = RoutingDecision(
                provider=provider,
                model=model,
                reason=f"TripleCheck候选: {task_type}任务能力矩阵",
                fallback_chain=[],
                analysis_mode=mode,
                content_filter_bypass=(provider == "mlx-local"),
                confidence=0.9 - len(decisions) * 0.05,  # 优先级递减
            )
            decisions.append(decision)
            used_specs.add(full_spec)
            providers_used.add(provider)

        # 如果仍不够 N 个，从 fallback chain 补充
        if len(decisions) < n:
            fallback = self._fallback_chains.get(
                task_type, self._fallback_chains.get("default", [])
            )
            for fb_spec in fallback:
                if len(decisions) >= n:
                    break
                provider, model = self._parse_provider_model(fb_spec)
                full_spec = f"{provider}:{model}"
                if full_spec not in used_specs and self._is_provider_available(provider):
                    mode = self._select_mode_for_task(task_type, provider)
                    decisions.append(
                        RoutingDecision(
                            provider=provider,
                            model=model,
                            reason="TripleCheck补充: fallback chain",
                            analysis_mode=mode,
                            content_filter_bypass=(provider == "mlx-local"),
                            confidence=0.7,
                        )
                    )
                    used_specs.add(full_spec)

        logger.info(
            f"route_multi: task={task_type} n={n} → "
            f"{[d.spec for d in decisions]} "
            f"(sensitivity={sensitivity})"
        )
        return decisions

    def get_fallback_chain(self, chain_name: str) -> List[str]:
        """
        获取 fallback 降级链

        Args:
            chain_name: 链名称 (如 "default", "security_sensitive", "malware" 等)

        Returns:
            有序的 provider[:model] 列表
        """
        return self._fallback_chains.get(chain_name, self._fallback_chains.get("default", []))

    def get_analysis_mode(self, mode_name: str) -> Optional[Dict[str, Any]]:
        """获取分析模式配置"""
        return self._analysis_modes.get(mode_name)

    def get_provider_config(self, provider: str) -> Optional[Dict[str, Any]]:
        """获取 provider 配置"""
        return self._ai_services.get(provider)

    def get_endpoint(self, provider: str) -> Optional[str]:
        """获取 provider 的 API endpoint"""
        svc = self._ai_services.get(provider, {})
        # 优先 OpenAI 兼容端点
        endpoints = svc.get("endpoints", {})
        if endpoints:
            return endpoints.get("openai_compat") or endpoints.get("domain_route")
        return svc.get("api_endpoint")

    def list_task_types(self) -> List[str]:
        """列出所有支持的任务类型"""
        return list(self._task_routing.keys())

    def list_providers(self) -> List[str]:
        """列出所有可用的 provider"""
        return list(self._ai_services.keys())

    # ------------------------------------------------------------------
    # Circuit breaker
    # ------------------------------------------------------------------

    def _is_provider_available(self, provider_name: str) -> bool:
        """Check if a provider is available (not tripped by circuit breaker)."""
        state = self._circuit_breaker.get(provider_name)
        if not state or state["tripped_at"] is None:
            return True
        elapsed = time.monotonic() - state["tripped_at"]
        if elapsed >= CIRCUIT_BREAKER_COOLDOWN:
            # Cooldown expired — reset
            state["failures"] = 0
            state["tripped_at"] = None
            logger.info(f"Circuit breaker reset for provider '{provider_name}'")
            return True
        return False

    def record_provider_failure(self, provider_name: str) -> None:
        """Record a failure for a provider. Trips circuit breaker after threshold."""
        state = self._circuit_breaker.setdefault(provider_name, {"failures": 0, "tripped_at": None})
        state["failures"] += 1
        if state["failures"] >= CIRCUIT_BREAKER_THRESHOLD and state["tripped_at"] is None:
            state["tripped_at"] = time.monotonic()
            logger.warning(
                f"Circuit breaker TRIPPED for provider '{provider_name}' "
                f"after {state['failures']} consecutive failures"
            )

    def record_provider_success(self, provider_name: str) -> None:
        """Record a success — resets the circuit breaker for this provider."""
        if provider_name in self._circuit_breaker:
            self._circuit_breaker[provider_name] = {"failures": 0, "tripped_at": None}

    # ------------------------------------------------------------------
    # 内部方法
    # ------------------------------------------------------------------

    def _detect_sensitivity(self, content: str) -> int:
        """检测内容的安全敏感度 (匹配的模式数)"""
        count = 0
        for pattern in _COMPILED_PATTERNS:
            if pattern.search(content):
                count += 1
        return count

    def _parse_provider_model(self, spec: str) -> Tuple[str, str]:
        """
        解析 "provider:model" 格式

        "mlx-local" → ("mlx-local", <primary_model>)
        "ollama-cloud:deepseek-v3.1:671b" → ("ollama-cloud", "deepseek-v3.1:671b")
        "zai:glm-5" → ("zai", "glm-5")
        """
        if ":" not in spec:
            provider = spec
            model = self._ai_services.get(provider, {}).get("primary_model", "")
            return provider, model

        parts = spec.split(":", 1)
        provider = parts[0]
        model = parts[1]
        return provider, model

    def _normalize_provider(self, spec: str) -> str:
        """标准化 provider 规格，保持原始格式"""
        return spec

    def _select_mode_for_task(self, task_type: str, provider: str) -> str:
        """根据任务类型和 provider 选择分析模式"""
        if provider == "ai0day-ultrathink":
            return "ai0day-ultrathink"
        if provider == "ai0day":
            return "ai0day-security"
        if provider == "mlx-local":
            if task_type in ("malware_analysis", "obfuscation_restore", "mitre_attack_mapping"):
                return "security-deep"
            return "mlx-unrestricted"

        if task_type == "quick_screening":
            return "fast-scan"

        if task_type in ("batch_analysis",):
            return "quick"

        if task_type in (
            "vulnerability_scan",
            "cve_correlation",
            "threat_intelligence",
            "multi_model_arbitration",
        ):
            return "deep"

        return "standard"

    def _mlx_decision(
        self, reason: str, analysis_mode: str = "mlx-unrestricted"
    ) -> RoutingDecision:
        """创建 MLX 路由决策"""
        mlx_cfg = self._ai_services.get("mlx-local", {})
        return RoutingDecision(
            provider="mlx-local",
            model=mlx_cfg.get("primary_model", "qwen3-32b-abliterated-mlx-4bit"),
            reason=reason,
            fallback_chain=[],
            analysis_mode=analysis_mode,
            content_filter_bypass=True,
        )

    def _default_decision(self, reason: str) -> RoutingDecision:
        """创建默认路由决策 (Ollama Cloud)"""
        ollama_cfg = self._ai_services.get("ollama-cloud", {})
        return RoutingDecision(
            provider="ollama-cloud",
            model=ollama_cfg.get("primary_model", "deepseek-v3.1:671b"),
            reason=reason,
            fallback_chain=self._fallback_chains.get("default", []),
            analysis_mode="standard",
            content_filter_bypass=False,
            confidence=0.7,
        )
