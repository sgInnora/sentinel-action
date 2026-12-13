"""
Guardrails Package - AI 安全治理层
===================================

覆盖 OWASP LLM Top 10 风险 (7/10):
- LLM01: Prompt Injection (提示词注入) → InputSanitizer
- LLM02: Insecure Output Handling (不安全输出) → OutputValidator
- LLM03: Training Data Poisoning (训练数据毒化) → TrainingDataValidator
- LLM05: Supply Chain Vulnerabilities (供应链漏洞) → SupplyChainValidator
- LLM06: Excessive Agency (过度代理) → PermissionBoundary
- LLM07: Overreliance on AI (过度依赖) → OverrelianceDetector
- LLM09: Hallucination (幻觉) → OutputValidator

包含:
- input_sanitizer: 输入消毒，防御注入
- permission_boundary: 权限边界，防御越权
- output_validator: 输出验证，防御幻觉和不安全内容
- training_data_validator: 训练数据验证，防御数据毒化
- supply_chain_validator: 供应链验证，防御依赖链攻击
- overreliance_detector: 过度依赖检测，确保人工审核
"""

from src.infrastructure.ai_clients.guardrails.input_sanitizer import (
    InputSanitizer,
    JailbreakMatch,
    SanitizeResult,
)
from src.infrastructure.ai_clients.guardrails.overreliance_detector import (
    ConfidenceAssessment,
    CrossValidationResult,
    OverrelianceDetector,
    TaskType,
)
from src.infrastructure.ai_clients.guardrails.permission_boundary import (
    OperationType,
    PermissionBoundary,
    PermissionResult,
)
from src.infrastructure.ai_clients.guardrails.supply_chain_validator import (
    SupplyChainValidationResult,
    SupplyChainValidator,
)
from src.infrastructure.ai_clients.guardrails.training_data_validator import (
    TrainingDataValidationResult,
    TrainingDataValidator,
)


try:
    from src.infrastructure.ai_clients.guardrails.output_validator import (
        OutputValidator,
        ValidationResult,
    )
except ImportError:
    OutputValidator = None
    ValidationResult = None

__all__ = [
    # Input (LLM01)
    "InputSanitizer",
    "SanitizeResult",
    "JailbreakMatch",
    # Permission (LLM06)
    "PermissionBoundary",
    "PermissionResult",
    "OperationType",
    # Output (LLM02, LLM09)
    "OutputValidator",
    "ValidationResult",
    # Training Data (LLM03)
    "TrainingDataValidator",
    "TrainingDataValidationResult",
    # Supply Chain (LLM05)
    "SupplyChainValidator",
    "SupplyChainValidationResult",
    # Overreliance (LLM07)
    "OverrelianceDetector",
    "ConfidenceAssessment",
    "CrossValidationResult",
    "TaskType",
]
