#!/usr/bin/env python3
"""
AI Engine Integrator
------------------

This module provides comprehensive integration between AI services and analysis engines.
It serves as the central hub for coordinating AI-powered analysis tasks across different
components of the Innora-Sentinel system.
"""

import json
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Type, Union

from src.infrastructure.ai_clients.core.analysis_pipeline import AnalysisPipeline
from src.infrastructure.ai_clients.core.base import AIService, AIServiceError, PromptError
from src.infrastructure.ai_clients.core.model_selector import SmartModelSelector
from src.infrastructure.ai_clients.prompts.template_processor import TemplateProcessor
from src.infrastructure.ai_clients.services.factory import create_ai_service, get_provider_status


# Configure logging
logger = logging.getLogger(__name__)


class AnalysisType:
    """Constants for different types of analysis"""

    BINARY = "binary"
    FUNCTION = "function"
    CRYPTO = "crypto"
    VULNERABILITY = "vulnerability"
    MEMORY = "memory"
    NETWORK = "network"
    MALWARE = "malware"
    APK = "apk"
    CODE = "code"
    GENERAL = "general"


class AnalysisContext:
    """Container for analysis context information"""

    def __init__(
        self,
        context_type: str,
        content: Any,
        metadata: Optional[Dict[str, Any]] = None,
        artifacts: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize analysis context

        Args:
            context_type: Type of analysis (see AnalysisType)
            content: Primary content to analyze
            metadata: Additional metadata about the content
            artifacts: Related artifacts (files, outputs, etc.)
        """
        self.type = context_type
        self.content = content
        self.metadata = metadata or {}
        self.artifacts = artifacts or {}
        self.history = []
        self.created_at = time.time()

    def add_artifact(
        self, name: str, content: Any, metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Add an artifact to the context"""
        self.artifacts[name] = {
            "content": content,
            "metadata": metadata or {},
            "created_at": time.time(),
        }

    def add_history_entry(
        self, engine: str, action: str, result: Any, metadata: Optional[Dict[str, Any]] = None
    ):
        """Add an entry to the analysis history"""
        self.history.append(
            {
                "engine": engine,
                "action": action,
                "result": result,
                "metadata": metadata or {},
                "timestamp": time.time(),
            }
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert context to dictionary"""
        return {
            "type": self.type,
            "content": self.content,
            "metadata": self.metadata,
            "artifacts": self.artifacts,
            "history": self.history,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AnalysisContext":
        """Create context from dictionary"""
        context = cls(
            context_type=data["type"],
            content=data["content"],
            metadata=data.get("metadata", {}),
            artifacts=data.get("artifacts", {}),
        )
        context.history = data.get("history", [])
        context.created_at = data.get("created_at", time.time())
        return context


class AIEngineIntegrator:
    """
    Central integrator for AI services and analysis engines

    This class provides a unified interface for performing AI-powered analysis
    across different engines and components of the system.
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        template_dir: Optional[str] = None,
        custom_template_dir: Optional[str] = None,
        analysis_pipeline: Optional[AnalysisPipeline] = None,
    ):
        """
        Initialize the AI Engine Integrator

        Args:
            config: Configuration for the integrator
            template_dir: Directory for prompt templates
            custom_template_dir: Directory for custom prompt templates
            analysis_pipeline: Existing analysis pipeline to use (or create new)
        """
        self.config = config or {}

        # Initialize template processor
        self.template_processor = TemplateProcessor(
            templates_dir=template_dir,
            custom_templates_dir=custom_template_dir,
            cache_templates=True,
        )

        # Initialize or use provided analysis pipeline
        self.analysis_pipeline = analysis_pipeline or self._create_analysis_pipeline()

        # Initialize engine registry - mapping analysis types to handler functions
        self.engine_registry = self._initialize_engine_registry()

        # Cache for engine adapters
        self.engine_adapters = {}

        # Initialize event handlers
        self.event_handlers = {}

        logger.info("AI Engine Integrator initialized successfully")

    def _create_analysis_pipeline(self) -> AnalysisPipeline:
        """Create and configure analysis pipeline"""
        # Get API keys from config or environment
        claude_api_key = self.config.get("claude_api_key") or os.getenv("ANTHROPIC_API_KEY")
        claude_model = self.config.get("claude_model") or os.getenv(
            "CLAUDE_MODEL", "claude-3-sonnet-20240229"
        )

        ollama_base_url = self.config.get("ollama_base_url") or os.getenv(
            "OLLAMA_API_BASE", "http://localhost:11434"
        )
        ollama_model = self.config.get("ollama_model") or os.getenv("OLLAMA_MODEL", "llama3")

        # Create pipeline with configuration from settings
        pipeline = AnalysisPipeline(
            claude_api_key=claude_api_key,
            claude_model=claude_model,
            ollama_base_url=ollama_base_url,
            ollama_model=ollama_model,
            enable_cache=self.config.get("enable_cache", True),
            enable_auto_learning=self.config.get("enable_auto_learning", True),
            enable_knowledge_transfer=self.config.get("enable_knowledge_transfer", True),
            enable_smart_selection=self.config.get("enable_smart_selection", True),
            cache_config=self.config.get("cache_config"),
            model_selector_config=self.config.get("model_selector_config"),
        )

        return pipeline

    def _initialize_engine_registry(self) -> Dict[str, Callable]:
        """Initialize registry mapping analysis types to handler functions"""
        registry = {
            AnalysisType.BINARY: self.analyze_binary,
            AnalysisType.FUNCTION: self.analyze_function,
            AnalysisType.CRYPTO: self.analyze_crypto,
            AnalysisType.VULNERABILITY: self.analyze_vulnerability,
            AnalysisType.MEMORY: self.analyze_memory,
            AnalysisType.NETWORK: self.analyze_network,
            AnalysisType.MALWARE: self.analyze_malware,
            AnalysisType.APK: self.analyze_apk,
            AnalysisType.CODE: self.analyze_code,
            AnalysisType.GENERAL: self.analyze_general,
        }
        return registry

    def analyze(
        self, context: AnalysisContext, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Perform analysis using the appropriate engine based on context type

        Args:
            context: Analysis context with content and metadata
            options: Analysis options

        Returns:
            Analysis results
        """
        options = options or {}
        analysis_type = context.type

        # Trigger pre-analysis event
        self._trigger_event(
            "pre_analysis", {"context": context, "options": options, "analysis_type": analysis_type}
        )

        # Get handler for analysis type
        handler = self.engine_registry.get(analysis_type)
        if not handler:
            logger.warning(f"No handler registered for analysis type: {analysis_type}")
            handler = self.analyze_general

        # Perform analysis
        try:
            start_time = time.time()
            results = handler(context, options)
            duration = time.time() - start_time

            # Add performance metadata
            if isinstance(results, dict) and "metadata" in results:
                results["metadata"]["analysis_duration"] = duration

            # Add history entry
            context.add_history_entry(
                engine=f"ai_integrator_{analysis_type}",
                action="analyze",
                result={"status": "success", "duration": duration},
                metadata={"options": options},
            )

            # Trigger post-analysis event
            self._trigger_event(
                "post_analysis",
                {
                    "context": context,
                    "options": options,
                    "analysis_type": analysis_type,
                    "results": results,
                    "duration": duration,
                    "status": "success",
                },
            )

            return results

        except Exception as e:
            logger.error(f"Error in analysis: {e!s}", exc_info=True)

            # Add history entry for failure
            context.add_history_entry(
                engine=f"ai_integrator_{analysis_type}",
                action="analyze",
                result={"status": "error", "error": str(e)},
                metadata={"options": options},
            )

            # Trigger error event
            self._trigger_event(
                "analysis_error",
                {
                    "context": context,
                    "options": options,
                    "analysis_type": analysis_type,
                    "error": str(e),
                },
            )

            return {
                "error": str(e),
                "success": False,
                "metadata": {"analysis_type": analysis_type, "timestamp": time.time()},
            }

    def analyze_binary(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze binary content"""
        # Prepare prompt using appropriate template
        template_id = options.get("template_id", "binary_analysis")

        # Extract binary content and format
        binary_content = context.content
        if isinstance(binary_content, bytes):
            # For raw binary, use hexdump-like format
            from binascii import hexlify

            hex_content = hexlify(binary_content).decode("ascii")
            formatted_content = ""
            for i in range(0, len(hex_content), 32):
                chunk = hex_content[i : i + 32]
                addr = f"{i // 2:08x}"
                formatted_line = f"{addr}:  {' '.join([chunk[j : j + 2] for j in range(0, min(32, len(chunk)), 2)])}"
                formatted_content += formatted_line + "\n"
        else:
            # For textual representation, use as is
            formatted_content = str(binary_content)

        # Prepare template parameters
        params = {
            "binary_content": formatted_content,
            "analysis_type": options.get("analysis_subtype", "General Binary Analysis"),
            "architecture": context.metadata.get("architecture", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        # Specify model preference based on options
        model_preference = options.get("model_preference", "auto")

        # Use analysis pipeline to perform the analysis
        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"binary_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["binary_analysis", context.metadata.get("file_type", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        # Enhance result with additional metadata
        result["metadata"]["binary_info"] = {
            "architecture": context.metadata.get("architecture"),
            "file_type": context.metadata.get("file_type"),
            "size": context.metadata.get("size"),
        }

        return result

    def analyze_function(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a specific function"""
        # Similar implementation to analyze_binary but specialized for functions
        template_id = options.get("template_id", "function_analysis")

        params = {
            "function_code": context.content,
            "analysis_type": options.get("analysis_subtype", "Function Analysis"),
            "language": context.metadata.get("language", "unknown"),
            "function_name": context.metadata.get("function_name", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"function_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["function_analysis", context.metadata.get("language", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_crypto(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze cryptographic code or operations"""
        # Access crypto-specialized analysis engine if available
        try:
            from src.core.security.crypto_analyzer import CryptoAnalyzer

            analyzer = self._get_engine_adapter("crypto", CryptoAnalyzer)

            # If direct analysis is possible, use the specialized engine
            if analyzer.can_analyze_directly(context.content, context.metadata):
                direct_result = analyzer.analyze(
                    content=context.content, metadata=context.metadata, options=options
                )

                # Add AI enhancements to the result
                enhanced_result = self._enhance_analysis_with_ai(
                    direct_result, context, "crypto_result_enhancement", options
                )

                return enhanced_result
        except ImportError:
            logger.info("CryptoAnalyzer not available, using AI-only analysis")

        # Fallback to AI-only analysis
        template_id = options.get("template_id", "crypto_analysis")

        params = {
            "crypto_content": context.content,
            "analysis_type": options.get("analysis_subtype", "Cryptographic Analysis"),
            "algorithm": context.metadata.get("algorithm", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"crypto_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["crypto_analysis", context.metadata.get("algorithm", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_vulnerability(
        self, context: AnalysisContext, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Analyze content for security vulnerabilities"""
        template_id = options.get("template_id", "vulnerability_assessment")

        params = {
            "content": context.content,
            "analysis_type": options.get("analysis_subtype", "Vulnerability Assessment"),
            "language": context.metadata.get("language", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        # Vulnerability analysis typically benefits from more advanced models
        model_preference = options.get("model_preference", "claude")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"vulnerability_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["vulnerability_analysis", context.metadata.get("language", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_memory(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze memory dumps or patterns"""
        template_id = options.get("template_id", "memory_analysis")

        # Format memory dump for analysis
        memory_content = context.content
        if isinstance(memory_content, bytes):
            # Format the binary memory dump
            from binascii import hexlify

            hex_content = hexlify(memory_content).decode("ascii")
            formatted_content = ""
            for i in range(0, len(hex_content), 32):
                chunk = hex_content[i : i + 32]
                addr = f"{i // 2:08x}"
                hex_part = " ".join([chunk[j : j + 2] for j in range(0, min(32, len(chunk)), 2)])
                ascii_part = "".join(
                    [
                        (
                            chr(int(chunk[j : j + 2], 16))
                            if 32 <= int(chunk[j : j + 2], 16) < 127
                            else "."
                        )
                        for j in range(0, min(32, len(chunk)), 2)
                    ]
                )
                formatted_content += f"{addr}:  {hex_part.ljust(48)}  |{ascii_part}|\n"
        else:
            formatted_content = str(memory_content)

        params = {
            "memory_content": formatted_content,
            "analysis_type": options.get("analysis_subtype", "Memory Analysis"),
            "architecture": context.metadata.get("architecture", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"memory_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["memory_analysis"],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_network(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze network traffic or protocols"""
        template_id = options.get("template_id", "network_analysis")

        params = {
            "network_content": context.content,
            "analysis_type": options.get("analysis_subtype", "Network Analysis"),
            "protocol": context.metadata.get("protocol", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"network_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["network_analysis", context.metadata.get("protocol", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_malware(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze potential malware"""
        template_id = options.get("template_id", "malware_analysis")

        params = {
            "malware_content": context.content,
            "analysis_type": options.get("analysis_subtype", "Malware Analysis"),
            "file_type": context.metadata.get("file_type", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        # Malware analysis typically needs advanced models
        model_preference = options.get("model_preference", "claude")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"malware_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["malware_analysis", context.metadata.get("file_type", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_apk(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze APK content"""
        # Try to use specialized APK analysis if available
        try:
            from src.analyzers_unified.formats.apk.mobsf_analyzer import MobSFAnalyzer

            analyzer = self._get_engine_adapter("apk", MobSFAnalyzer)

            # Use specialized analyzer if possible
            if analyzer.is_available() and context.metadata.get("apk_path"):
                direct_result = analyzer.analyze_apk(
                    apk_path=context.metadata.get("apk_path"), options=options
                )

                # Enhance with AI analysis
                enhanced_result = self._enhance_analysis_with_ai(
                    direct_result, context, "apk_result_enhancement", options
                )

                return enhanced_result
        except ImportError:
            logger.info("MobSFAnalyzer not available, using AI-only analysis")

        # Fallback to AI-only analysis
        template_id = options.get("template_id", "apk_analysis")

        # Extract relevant APK information for analysis
        apk_info = {
            "package_name": context.metadata.get("package_name", "unknown"),
            "version": context.metadata.get("version", "unknown"),
            "sdk_version": context.metadata.get("sdk_version", "unknown"),
            "permissions": context.metadata.get("permissions", []),
            "activities": context.metadata.get("activities", []),
            "services": context.metadata.get("services", []),
            "receivers": context.metadata.get("receivers", []),
            "providers": context.metadata.get("providers", []),
        }

        # Format apk_info as a readable string
        apk_info_str = json.dumps(apk_info, indent=2)

        params = {
            "apk_content": apk_info_str,
            "analysis_type": options.get("analysis_subtype", "APK Analysis"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"apk_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["apk_analysis"],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_code(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze code content"""
        template_id = options.get("template_id", "code_analysis")

        params = {
            "code_content": context.content,
            "analysis_type": options.get("analysis_subtype", "Code Analysis"),
            "language": context.metadata.get("language", "unknown"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"code_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["code_analysis", context.metadata.get("language", "unknown")],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def analyze_general(self, context: AnalysisContext, options: Dict[str, Any]) -> Dict[str, Any]:
        """General purpose analysis for content that doesn't fit other categories"""
        template_id = options.get("template_id", "general_analysis")

        params = {
            "content": context.content,
            "analysis_type": options.get("analysis_subtype", "General Analysis"),
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"general_info": context.metadata},
            model_preference=model_preference,
            cache_tags=["general_analysis"],
            force_refresh=options.get("force_refresh", False),
        )

        return result

    def _get_engine_adapter(self, engine_type: str, engine_class: type) -> Any:
        """Get or create an engine adapter instance"""
        if engine_type not in self.engine_adapters:
            self.engine_adapters[engine_type] = engine_class()
        return self.engine_adapters[engine_type]

    def _enhance_analysis_with_ai(
        self,
        analysis_result: Dict[str, Any],
        context: AnalysisContext,
        template_id: str,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Enhance analysis results with AI insights"""
        # Prepare parameters for AI enhancement
        params = {
            "analysis_result": json.dumps(analysis_result, indent=2),
            "analysis_type": context.type,
            "additional_context": context.metadata.get("description", ""),
        }

        model_preference = options.get("model_preference", "auto")

        # Use analysis pipeline for enhancement
        enhancement_result = self.analysis_pipeline.analyze(
            content=self.template_processor.render_prompt(template_id, params, model_preference),
            context={"original_result": analysis_result},
            model_preference=model_preference,
            cache_tags=[f"{context.type}_enhancement"],
            force_refresh=options.get("force_refresh", False),
        )

        # Merge original result with enhancement
        enhanced_result = analysis_result.copy()
        enhanced_result["ai_enhancement"] = enhancement_result.get("result", {})
        enhanced_result["metadata"]["enhanced"] = True
        enhanced_result["metadata"]["enhancement_model"] = enhancement_result.get(
            "model", "unknown"
        )

        return enhanced_result

    def register_event_handler(self, event_type: str, handler: Callable) -> None:
        """Register an event handler"""
        if event_type not in self.event_handlers:
            self.event_handlers[event_type] = []
        self.event_handlers[event_type].append(handler)
        logger.debug(f"Registered event handler for {event_type}")

    def _trigger_event(self, event_type: str, event_data: Dict[str, Any]) -> None:
        """Trigger event handlers for a specific event type"""
        handlers = self.event_handlers.get(event_type, [])
        for handler in handlers:
            try:
                handler(event_type, event_data)
            except Exception as e:
                logger.error(f"Error in event handler for {event_type}: {e!s}")

    def get_status(self) -> Dict[str, Any]:
        """Get current status of the AI Engine Integrator"""
        status = {
            "analysis_pipeline": {
                "stats": self.analysis_pipeline.get_stats(),
                "models": {
                    "claude": self.analysis_pipeline.analyzer.claude_model,
                    "ollama": self.analysis_pipeline.analyzer.learning_manager.ollama_model,
                },
            },
            "providers": get_provider_status(),
            "templates": {"count": len(self.template_processor.list_available_templates())},
            "registered_event_handlers": {
                event_type: len(handlers) for event_type, handlers in self.event_handlers.items()
            },
        }
        return status

    def optimize(self) -> Dict[str, Any]:
        """Optimize the AI Engine Integrator components"""
        results = {"optimized": False, "actions": []}

        # Optimize pipeline
        pipeline_result = self.analysis_pipeline.optimize()
        if pipeline_result.get("optimized", False):
            results["optimized"] = True
            results["actions"].extend(pipeline_result.get("actions", []))

        # Refresh templates
        self.template_processor.refresh_templates()
        results["actions"].append("Refreshed template cache")

        # Clear any unnecessary adapters
        if len(self.engine_adapters) > 5:  # Arbitrary threshold
            self.engine_adapters = {}
            results["actions"].append("Cleared engine adapter cache")

        if results["actions"]:
            results["optimized"] = True

        return results
