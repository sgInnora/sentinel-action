"""
推理引擎包

提供基于知识图谱的高级推理能力，包括关系推理、规则推理、不确定性推理和跨领域知识连接。
"""

import logging


logger = logging.getLogger(__name__)

# Core exports (must succeed)
from .inference_engine import InferenceEngine
from .models import InferenceResult


# Optional submodule imports (may fail due to dependency/splitting issues)
try:
    from .rule_engine import (
        Rule,
        RuleAction,
        RuleActionType,
        RuleCondition,
        RuleConditionOperator,
        RuleEngine,
        RuleType,
    )
except Exception as e:
    logger.debug(f"rule_engine import failed: {e}")

try:
    from .relation_inference import RelationInferenceEngine
except Exception as e:
    logger.debug(f"relation_inference import failed: {e}")

try:
    from .uncertainty import UncertaintyHandler, UncertaintyModel
except Exception as e:
    logger.debug(f"uncertainty import failed: {e}")

try:
    from .cross_domain import CrossDomainConnector, DomainConnection, DomainType
except Exception as e:
    logger.debug(f"cross_domain import failed: {e}")

try:
    from .domain_transfer_patterns import (
        DomainKnowledgeTransfer,
        DomainTransferPattern,
        DomainTransferPatternMiner,
    )
except Exception as e:
    logger.debug(f"domain_transfer_patterns import failed: {e}")

try:
    from .domain_transfer_enhancement import (
        CrossDomainMetapath,
        EnhancedCrossDomainConnector,
        enhance_cross_domain_connector,
    )
except Exception as e:
    logger.debug(f"domain_transfer_enhancement import failed: {e}")

try:
    from .rule_engine_enhancement import (
        EnhancedRuleEngine,
        RuleGenerator,
        RuleOptimizer,
        RuleTemplate,
        RuleVisualizer,
        enhance_rule_engine,
    )
except Exception as e:
    logger.debug(f"rule_engine_enhancement import failed: {e}")

try:
    from .relation_inference_enhancement import (
        EnhancedRelationInferenceEngine,
        ProbabilisticRelationModel,
        RelationCompositionStrategy,
        RelationPath,
        RelationPathFinder,
        RelationPatternMatcher,
        RelationRuleDiscovery,
        RelationRuleTemplate,
        enhance_relation_inference_engine,
    )
except Exception as e:
    logger.debug(f"relation_inference_enhancement import failed: {e}")

try:
    from .inference_engine_enhancement import (
        EnhancedInferenceEngine,
        InferenceChain,
        InferenceRequest,
        InferenceStrategy,
        QueryOptimizationParams,
        ReasoningStep,
        ReasoningType,
        StreamingResultsBuffer,
        enhance_inference_engine,
    )
except Exception as e:
    logger.debug(f"inference_engine_enhancement import failed: {e}")

try:
    from .rule_engine_advanced import (
        AdvancedRuleEngine,
        DistributedRuleEvaluator,
        RuleExecutionEvent,
        RuleExecutionMonitor,
        RulePatternLearner,
        RuleSet,
        RuleSetStatus,
        RuleSetVersion,
        further_enhance_rule_engine,
    )
except Exception as e:
    logger.debug(f"rule_engine_advanced import failed: {e}")

__all__ = [
    "InferenceEngine",
    "InferenceResult",
]
