"""
智能AI服务封装

集成SmartModelRouter到AIService，提供：
- 动态模型选择
- 熔断器支持
- 故障转移
- 成本优化
"""

import logging
import os
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# 尝试导入SmartModelRouter
try:
    from src.infrastructure.ai_clients.core.smart_model_router import (
        SmartModelRouter,
        TaskComplexity,
        create_router,
    )

    SMART_ROUTER_AVAILABLE = True
except ImportError:
    SMART_ROUTER_AVAILABLE = False
    logger.warning("SmartModelRouter not available, falling back to basic AI service")


class SmartAIService:
    """集成智能路由的AI服务"""

    def __init__(
        self,
        enable_smart_routing: bool = True,
        default_provider: Optional[str] = None,
    ):
        self.enable_smart_routing = enable_smart_routing and SMART_ROUTER_AVAILABLE

        # 如果启用智能路由，初始化路由器
        if self.enable_smart_routing:
            try:
                self.router = create_router()
                logger.info("SmartModelRouter initialized successfully")
            except Exception as e:
                logger.error(f"Failed to initialize SmartModelRouter: {e}")
                self.enable_smart_routing = False
                self.router = None
        else:
            self.router = None

        # 使用传统的AIService作为后备
        if not self.enable_smart_routing or self.router is None:
            from src.api.services.ai_service import AIService

            self.ai_service = AIService(provider_name=default_provider)
            logger.info("Using basic AIService (smart routing disabled)")
        else:
            self.ai_service = None

    def generate_response(
        self,
        prompt: str,
        task_complexity: Optional[str] = None,
        prefer_local: bool = False,
    ) -> str:
        """生成响应，使用智能路由"""
        if not self.enable_smart_routing or self.router is None:
            return self.ai_service.generate_response(prompt)

        # 确定任务复杂度
        complexity = TaskComplexity.MEDIUM
        if task_complexity:
            try:
                complexity = TaskComplexity(task_complexity.lower())
            except ValueError:
                pass

        # 使用路由器选择最佳模型
        try:
            decision = self.router.select_model(
                task_complexity=complexity,
                prefer_local=prefer_local,
            )

            logger.info(
                f"Smart routing selected: {decision.model_name} "
                f"(confidence: {decision.confidence:.2f})"
            )

            # 使用选中的模型生成响应
            # 这里需要适配不同的provider
            return self._generate_with_model(decision.model_name, prompt)

        except Exception as e:
            logger.error(f"Smart routing failed: {e}, falling back to default")
            return self.ai_service.generate_response(prompt)

    def _generate_with_model(self, model_name: str, prompt: str) -> str:
        """使用指定模型生成响应"""
        # 解析模型名称获取provider
        provider_name = self._get_provider_for_model(model_name)

        from src.api.services.ai_service import AIService

        service = AIService(provider_name=provider_name, model=model_name)
        return service.generate_response(prompt)

    def _get_provider_for_model(self, model_name: str) -> str:
        """根据模型名称推断provider"""
        model_lower = model_name.lower()

        if "claude" in model_lower:
            return "claude"
        if "gpt" in model_lower or "openai" in model_lower:
            return "openai"
        if "ollama" in model_lower or "qwen" in model_lower or "local" in model_lower:
            return "ollama"
        return "ollama"  # 默认

    def get_available_models(self) -> List[Dict[str, Any]]:
        """获取可用模型列表"""
        if not self.enable_smart_routing or self.router is None:
            return [{"name": "default", "provider": "ollama"}]

        try:
            models = self.router.list_available_models()
            return [
                {
                    "name": m.name,
                    "provider": m.provider,
                    "tier": m.tier.value if hasattr(m.tier, "value") else str(m.tier),
                    "latency_p50": m.latency_p50,
                    "cost_per_1k": m.cost_per_1k,
                    "success_rate": m.success_rate,
                }
                for m in models
            ]
        except Exception as e:
            logger.error(f"Failed to list models: {e}")
            return []

    def get_circuit_breaker_status(self) -> Dict[str, Any]:
        """获取熔断器状态"""
        if not self.enable_smart_routing or self.router is None:
            return {"status": "disabled"}

        try:
            return self.router.get_circuit_breaker_status()
        except Exception as e:
            logger.error(f"Failed to get CB status: {e}")
            return {"error": str(e)}


# 全局实例
_smart_ai_service: Optional[SmartAIService] = None


def get_smart_ai_service() -> SmartAIService:
    """获取全局智能AI服务实例"""
    global _smart_ai_service
    if _smart_ai_service is None:
        enable_routing = os.getenv("ENABLE_SMART_ROUTING", "true").lower() == "true"
        _smart_ai_service = SmartAIService(enable_smart_routing=enable_routing)
    return _smart_ai_service
