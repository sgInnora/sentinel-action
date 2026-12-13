"""
AI-Driven Binary Reverse Engineering Module
============================================

融合50+ GitHub最佳逆向项目优点，以MLX/MPS GPU驱动
实现无限次迭代遍历逆向分析的强大能力。

核心组件:
- MLXReverseEngine: MLX本地推理引擎（qwen3-32b-abliterated-mlx-4bit）
- IterativeAnalyzer: 多轮迭代分析循环器
- ModelVoter: 多模型投票反编译系统
- MPSAccelerator: MPS GPU加速层

Phase 18: 全部改为延迟导入, 避免import ai/__init__.py时加载所有heavy模块。
"""

from typing import Any


__all__ = [
    "MLXReverseEngine",
    "IterativeAnalyzer",
    "ModelVoter",
    "AnalysisOrchestrator",
    "TripleCheckResult",
    "DifficultyLevel",
    "MPSAccelerator",
    # Reverse Analysis Pipeline
    "ReverseAnalysisPipeline",
    "PipelineStage",
    "PipelineContext",
    "AppCategory",
    "ProtectionType",
    "FrameworkType",
    # Crypto Extraction Orchestrator
    "CryptoExtractionOrchestrator",
    "CryptoMaterial",
    "CryptoAnalysisResult",
    "CryptoType",
    "KeySource",
    "ValidationStatus",
    # Assembly Summarizer
    "AssemblySummarizer",
    "AssemblySummaryResult",
    "Architecture",
    "BinaryFormat",
    "SummaryDepth",
    # Decompilation Engine
    "DecompilationEngine",
    "DecompilationResult",
    "DecompiledFunction",
    "RefinedFunction",
    "DecompilerBackend",
    "SourceLanguage",
    "RefinementLevel",
    # Vulnerability Assessor
    "VulnerabilityAssessor",
    "VulnerabilityFinding",
    "VulnAssessmentResult",
    "VulnSeverity",
    "VulnCategory",
    "AssessmentMode",
    "VulnBinaryFormat",
    # Multi-LLM Collaborative Engine
    "MultiLLMEngine",
    "MultiLLMAnalysisResult",
    "ConsensusEngine",
    "ResultMerger",
    "AnalysisTier",
    "ConsensusStrength",
    "EscalationAction",
    "BinaryTarget",
    # Analysis Bridge (LLM ↔ Binary Analyzer)
    "AnalysisBridge",
    "BridgeAnalysisResult",
    "AnalysisContext",
    "ParsedFinding",
    "AnalysisStep",
    "StepResult",
    "PromptTemplate",
    "AnalysisDepth",
    "BinaryType",
]

# Lazy import registry: symbol → (module_path, attr_name)
_LAZY_IMPORTS = {
    # MLX Reverse Engine
    "MLXReverseEngine": ("mlx_reverse_engine", "MLXReverseEngine"),
    # Iterative Analyzer
    "IterativeAnalyzer": ("iterative_analyzer", "IterativeAnalyzer"),
    # Model Voter
    "ModelVoter": ("model_voter", "ModelVoter"),
    "AnalysisOrchestrator": ("model_voter", "AnalysisOrchestrator"),
    "TripleCheckResult": ("model_voter", "TripleCheckResult"),
    "DifficultyLevel": ("model_voter", "DifficultyLevel"),
    # MPS Accelerator
    "MPSAccelerator": ("mps_accelerator", "MPSAccelerator"),
    # Reverse Pipeline
    "ReverseAnalysisPipeline": ("reverse_pipeline", "ReverseAnalysisPipeline"),
    "PipelineStage": ("reverse_pipeline", "PipelineStage"),
    "PipelineContext": ("reverse_pipeline", "PipelineContext"),
    "AppCategory": ("reverse_pipeline", "AppCategory"),
    "ProtectionType": ("reverse_pipeline", "ProtectionType"),
    "FrameworkType": ("reverse_pipeline", "FrameworkType"),
    # Crypto Orchestrator
    "CryptoExtractionOrchestrator": ("crypto_orchestrator", "CryptoExtractionOrchestrator"),
    "CryptoMaterial": ("crypto_orchestrator", "CryptoMaterial"),
    "CryptoAnalysisResult": ("crypto_orchestrator", "CryptoAnalysisResult"),
    "CryptoType": ("crypto_orchestrator", "CryptoType"),
    "KeySource": ("crypto_orchestrator", "KeySource"),
    "ValidationStatus": ("crypto_orchestrator", "ValidationStatus"),
    # Assembly Summarizer
    "AssemblySummarizer": ("assembly_summarizer", "AssemblySummarizer"),
    "AssemblySummaryResult": ("assembly_summarizer", "AssemblySummaryResult"),
    "Architecture": ("assembly_summarizer", "Architecture"),
    "BinaryFormat": ("assembly_summarizer", "BinaryFormat"),
    "SummaryDepth": ("assembly_summarizer", "SummaryDepth"),
    # Decompilation Engine
    "DecompilationEngine": ("decompilation_engine", "DecompilationEngine"),
    "DecompilationResult": ("decompilation_engine", "DecompilationResult"),
    "DecompiledFunction": ("decompilation_engine", "DecompiledFunction"),
    "RefinedFunction": ("decompilation_engine", "RefinedFunction"),
    "DecompilerBackend": ("decompilation_engine", "DecompilerBackend"),
    "SourceLanguage": ("decompilation_engine", "SourceLanguage"),
    "RefinementLevel": ("decompilation_engine", "RefinementLevel"),
    # Vulnerability Assessor
    "VulnerabilityAssessor": ("vulnerability_assessor", "VulnerabilityAssessor"),
    "VulnerabilityFinding": ("vulnerability_assessor", "VulnerabilityFinding"),
    "VulnAssessmentResult": ("vulnerability_assessor", "VulnAssessmentResult"),
    "VulnSeverity": ("vulnerability_assessor", "VulnSeverity"),
    "VulnCategory": ("vulnerability_assessor", "VulnCategory"),
    "AssessmentMode": ("vulnerability_assessor", "AssessmentMode"),
    "VulnBinaryFormat": ("vulnerability_assessor", "BinaryFormat"),
    # Multi-LLM Engine
    "MultiLLMEngine": ("multi_llm_engine", "MultiLLMEngine"),
    "MultiLLMAnalysisResult": ("multi_llm_engine", "MultiLLMAnalysisResult"),
    "ConsensusEngine": ("multi_llm_engine", "ConsensusEngine"),
    "ResultMerger": ("multi_llm_engine", "ResultMerger"),
    "AnalysisTier": ("multi_llm_engine", "AnalysisTier"),
    "ConsensusStrength": ("multi_llm_engine", "ConsensusStrength"),
    "EscalationAction": ("multi_llm_engine", "EscalationAction"),
    "BinaryTarget": ("multi_llm_engine", "BinaryTarget"),
    # Analysis Bridge
    "AnalysisBridge": ("analysis_bridge", "AnalysisBridge"),
    "BridgeAnalysisResult": ("analysis_bridge", "BridgeAnalysisResult"),
    "AnalysisContext": ("analysis_bridge", "AnalysisContext"),
    "ParsedFinding": ("analysis_bridge", "ParsedFinding"),
    "AnalysisStep": ("analysis_bridge", "AnalysisStep"),
    "StepResult": ("analysis_bridge", "StepResult"),
    "PromptTemplate": ("analysis_bridge", "PromptTemplate"),
    "AnalysisDepth": ("analysis_bridge", "AnalysisDepth"),
    "BinaryType": ("analysis_bridge", "BinaryType"),
}


def __getattr__(name: str) -> Any:
    """延迟导入: 按需加载AI子模块，避免import时加载所有heavy依赖。"""
    if name in _LAZY_IMPORTS:
        module_name, attr_name = _LAZY_IMPORTS[name]
        import importlib

        mod = importlib.import_module(f".{module_name}", __package__)
        return getattr(mod, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
