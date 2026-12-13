#!/usr/bin/env python3
"""
Web3 Security Analysis Orchestrator

Coordinates the Web3 security analysis process, managing multiple adapters,
ensuring proper execution flow, and aggregating results.

Author: Claude
Date: 2025-04-15
"""

import asyncio
import json
import logging
import os
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from .adapters.arbitrum_adapter import ArbitrumAdapter
from .adapters.base_adapter import BaseAdapter
from .adapters.certora_adapter import CertoraAdapter
from .adapters.defi_vulnerability_scanner import DeFiVulnerabilityScanner
from .adapters.foundry_adapter import FoundryAdapter
from .adapters.multi_chain_adapter import MultiChainAdapter
from .adapters.mythril_adapter import MythrilAdapter
from .adapters.optimism_adapter import OptimismAdapter
from .adapters.slither_adapter import SlitherAdapter
from .adapters.universal_adapter import UniversalAdapter
from .adapters.zksync_adapter import ZksyncAdapter
from .ai.security_analyzer import AISecurityAnalyzer
from .core.contract_parser import UnifiedContractParser
from .core.result_aggregator import ResultAggregator
from .dynamic.transaction_simulator import TransactionSimulator
from .knowledge.adapter import Web3KnowledgeGraphAdapter
from .models import (
    AggregatedResult,
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class OrchestratorError(Exception):
    """Orchestrator error class"""

    pass


class Web3SecurityOrchestrator:
    """
    Web3 Security Analysis Orchestrator

    Manages the security analysis workflow for Web3 smart contracts, coordinating
    multiple adapters, AI-enhanced analysis, and verification of findings.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        Initialize orchestrator

        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.initialized = False

        # Create parser
        self.parser = UnifiedContractParser()

        # Create result aggregator
        self.result_aggregator = ResultAggregator()

        # Initialize adapter registry
        self.adapters: Dict[str, UniversalAdapter] = {}

        # Initialize adapter class registry
        self.adapter_classes: Dict[str, Type[UniversalAdapter]] = {
            "slither": SlitherAdapter,
            "mythril": MythrilAdapter,
            "foundry": FoundryAdapter,
            "certora": CertoraAdapter,
            "defi_scanner": DeFiVulnerabilityScanner,
            "multi_chain": MultiChainAdapter,
            "transaction_simulator": TransactionSimulator,
            "ai": AISecurityAnalyzer,
            "base": BaseAdapter,
            "optimism": OptimismAdapter,
            "arbitrum": ArbitrumAdapter,
            "zksync": ZksyncAdapter,
        }

        # Chain to adapter mapping
        self.chain_adapters: Dict[str, List[str]] = {
            "ethereum": ["slither", "mythril", "foundry", "certora", "defi_scanner"],
            "optimism": ["slither", "mythril", "optimism"],
            "arbitrum": ["slither", "mythril", "arbitrum"],
            "base": ["slither", "mythril", "base"],
            "polygon": ["slither", "mythril"],
            "zksync": ["slither", "zksync"],
            "all": ["multi_chain"],
        }

        # Contract type to adapter mapping
        self.contract_type_adapters: Dict[str, List[str]] = {
            "ERC20": ["slither", "mythril", "defi_scanner"],
            "ERC721": ["slither", "mythril", "defi_scanner"],
            "AMM": ["slither", "mythril", "defi_scanner"],
            "Lending": ["slither", "mythril", "defi_scanner"],
            "Bridge": ["slither", "mythril", "multi_chain", "defi_scanner"],
            "DAO": ["slither", "mythril", "defi_scanner"],
            "Unknown": ["slither", "mythril"],
        }

        # Special feature adapters
        self.special_adapters: Dict[str, List[str]] = {
            "verification": ["transaction_simulator"],
            "ai_enhancement": ["ai"],
            "knowledge_integration": ["knowledge_graph"],
        }

        # Initialize knowledge graph adapter
        self.knowledge_adapter = None

        # Analysis work queue
        self.analysis_queue = asyncio.Queue()
        self.results_cache: Dict[str, Dict[str, Any]] = {}

        # Analysis statistics
        self.stats = {
            "contracts_analyzed": 0,
            "total_findings": 0,
            "verified_findings": 0,
            "false_positives": 0,
            "execution_times": {},
            "adapter_errors": {},
        }

    async def initialize(self) -> bool:
        """
        Initialize orchestrator

        Returns:
            True if initialization successful, False otherwise
        """
        if self.initialized:
            return True

        try:
            # Initialize AI analyzer first (if enabled)
            if self.config.get("use_ai", True):
                ai_config = self.config.get("ai_config", {})
                if "ai" not in self.adapters:
                    self.adapters["ai"] = AISecurityAnalyzer(ai_config)
                if not await self.adapters["ai"].initialize():
                    logger.warning(
                        "Failed to initialize AI analyzer, continuing without AI enhancement"
                    )

            # Initialize knowledge graph adapter (if enabled)
            if self.config.get("enable_knowledge_graph", False):
                kg_config = self.config.get("knowledge_graph_config", {})
                try:
                    self.knowledge_adapter = Web3KnowledgeGraphAdapter(kg_config)
                    logger.info("Knowledge graph adapter initialized")
                except Exception as e:
                    logger.warning(f"Failed to initialize knowledge graph adapter: {e}")

            # Other initialization tasks
            # ...

            self.initialized = True
            logger.info("Web3 security orchestrator initialized successfully")
            return True

        except Exception as e:
            logger.error(f"Failed to initialize Web3 security orchestrator: {e}")
            return False

    async def _ensure_initialized(self) -> bool:
        """
        Ensure orchestrator is initialized

        Returns:
            True if initialization successful, False otherwise
        """
        if not self.initialized:
            self.initialized = await self.initialize()
        return self.initialized

    async def analyze_contract(
        self, contract_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Analyze smart contract

        Args:
            contract_path: Path to contract file or directory
            options: Analysis options

        Returns:
            Analysis results

        Raises:
            OrchestratorError: If analysis fails
        """
        await self._ensure_initialized()
        options = options or {}

        try:
            # Parse contract
            contract_model = self.parser.parse(contract_path, options.get("language"))

            # Determine target chain
            target_chain = options.get("target_chain", "ethereum").lower()

            # Determine contract type
            contract_type = contract_model.contract_type or "Unknown"

            # Determine which adapters to use
            adapters_to_use = self._determine_adapters(target_chain, contract_type, options)

            # Run analysis with selected adapters
            analysis_results = await self._run_analysis(contract_model, adapters_to_use, options)

            # Aggregate results
            aggregated_result = await self._aggregate_results(
                contract_model, analysis_results, options
            )

            # Verify findings if requested
            if options.get("verify_findings", False):
                aggregated_result = await self._verify_findings(
                    contract_model, aggregated_result, options
                )

            # Enhance with AI if requested
            if options.get("use_ai", True) and "ai" in self.adapters:
                aggregated_result = await self._enhance_with_ai(
                    contract_model, aggregated_result, options
                )

            # Integrate with knowledge graph if requested
            if options.get("enable_knowledge_graph", False) and self.knowledge_adapter:
                await self._integrate_with_knowledge_graph(
                    contract_model, aggregated_result, options
                )

            # Update statistics
            self._update_stats(aggregated_result)

            # Prepare results
            return {
                "success": True,
                "contract_model": contract_model.to_dict(),
                "adapters_used": list(analysis_results.keys()),
                "aggregated_result": aggregated_result.to_dict(),
                "analysis_results": {
                    name: result.to_dict() for name, result in analysis_results.items()
                },
            }

        except Exception as e:
            logger.error(f"Contract analysis failed: {e}")
            import traceback

            logger.debug(traceback.format_exc())
            return {"success": False, "error": str(e)}

    async def batch_analyze_contracts(
        self, contract_paths: List[str], options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Analyze multiple contracts

        Args:
            contract_paths: List of contract file or directory paths
            options: Analysis options

        Returns:
            Analysis results
        """
        results = {}

        # Determine concurrency limit
        max_concurrency = options.get("max_concurrency", 3)

        # Create analysis tasks
        tasks = []
        for path in contract_paths:
            contract_options = options.copy() if options else {}
            contract_options["contract_path"] = path
            task = self.analyze_contract(path, contract_options)
            tasks.append(task)

        # Run tasks with limited concurrency
        completed_results = []
        for i in range(0, len(tasks), max_concurrency):
            batch = tasks[i : i + max_concurrency]
            batch_results = await asyncio.gather(*batch, return_exceptions=True)
            completed_results.extend(batch_results)

        # Process results
        for i, path in enumerate(contract_paths):
            if isinstance(completed_results[i], Exception):
                results[path] = {"success": False, "error": str(completed_results[i])}
            else:
                results[path] = completed_results[i]

        return {
            "success": True,
            "batch_results": results,
            "statistics": {
                "total_contracts": len(contract_paths),
                "successful": sum(1 for r in results.values() if r.get("success", False)),
                "failed": sum(1 for r in results.values() if not r.get("success", False)),
            },
        }

    async def validate_findings(
        self,
        contract_model: ContractModel,
        findings: List[SecurityFinding],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[SecurityFinding]:
        """
        Validate security findings with transaction simulation or other methods

        Args:
            contract_model: Contract model
            findings: List of security findings to validate
            options: Validation options

        Returns:
            Updated list of security findings with validation information
        """
        if not findings:
            return []

        options = options or {}
        validated_findings = []

        # Prepare transaction simulator if requested
        if options.get("use_simulation", True):
            simulator_config = options.get("transaction_simulator_config", {})
            if "transaction_simulator" not in self.adapters:
                self.adapters["transaction_simulator"] = TransactionSimulator(simulator_config)
                await self.adapters["transaction_simulator"].initialize()

            # Validate findings with simulator
            simulator = self.adapters["transaction_simulator"]
            for finding in findings:
                try:
                    validated_finding = await simulator.validate_finding(
                        contract_model, finding, options
                    )
                    validated_findings.append(validated_finding)
                except Exception as e:
                    logger.warning(f"Failed to validate finding {finding.id}: {e}")
                    validated_findings.append(finding)
        else:
            validated_findings = findings

        # Use AI to further analyze validation results
        if options.get("use_ai", True) and "ai" in self.adapters:
            ai_analyzer = self.adapters["ai"]

            # Analyze each finding with AI
            ai_validated_findings = []
            for finding in validated_findings:
                try:
                    enhanced_finding = await ai_analyzer.validate_finding(
                        contract_model, finding, options
                    )
                    ai_validated_findings.append(enhanced_finding)
                except Exception as e:
                    logger.warning(f"AI finding validation failed for {finding.id}: {e}")
                    ai_validated_findings.append(finding)

            validated_findings = ai_validated_findings

        return validated_findings

    def _determine_adapters(
        self, target_chain: str, contract_type: str, options: Dict[str, Any]
    ) -> List[str]:
        """
        Determine which adapters to use for analysis

        Args:
            target_chain: Target blockchain
            contract_type: Contract type
            options: Analysis options

        Returns:
            List of adapter names to use
        """
        # If adapters are explicitly specified, use those
        if "tools" in options:
            specified_adapters = [t for t in options["tools"] if t in self.adapter_classes]
            if specified_adapters:
                return specified_adapters

        # Otherwise, determine adapters based on chain and contract type
        chain_specific = self.chain_adapters.get(target_chain, self.chain_adapters["ethereum"])
        type_specific = self.contract_type_adapters.get(
            contract_type, self.contract_type_adapters["Unknown"]
        )

        # Get unique adapters from both lists
        adapters_to_use = list(set(chain_specific) | set(type_specific))

        # Add special adapters based on options
        if options.get("verify_findings", False):
            adapters_to_use.extend(self.special_adapters["verification"])

        if options.get("use_ai", True):
            adapters_to_use.append("ai")

        # Remove duplicates and ensure all adapters exist
        adapters_to_use = [a for a in adapters_to_use if a in self.adapter_classes]

        return adapters_to_use

    async def _run_analysis(
        self, contract_model: ContractModel, adapters_to_use: List[str], options: Dict[str, Any]
    ) -> Dict[str, AnalysisResult]:
        """
        Run analysis with selected adapters

        Args:
            contract_model: Contract model to analyze
            adapters_to_use: List of adapter names to use
            options: Analysis options

        Returns:
            Dictionary mapping adapter names to analysis results
        """
        results = {}

        # Initialize adapters if not already done
        for adapter_name in adapters_to_use:
            if adapter_name not in self.adapters:
                adapter_config = options.get(f"{adapter_name}_config", {})
                self.adapters[adapter_name] = self.adapter_classes[adapter_name](adapter_config)
                await self.adapters[adapter_name].initialize()

        # Run adapters in parallel
        analysis_tasks = []
        for adapter_name in adapters_to_use:
            adapter = self.adapters[adapter_name]
            task = adapter.analyze(contract_model, options)
            analysis_tasks.append((adapter_name, task))

        # Process results as they complete
        for adapter_name, task in analysis_tasks:
            try:
                result = await task
                results[adapter_name] = result

                # Log success
                finding_count = len(result.findings)
                logger.info(f"Adapter {adapter_name} found {finding_count} issues")

            except Exception as e:
                logger.error(f"Adapter {adapter_name} failed: {e}")

                # Record error in statistics
                if adapter_name not in self.stats["adapter_errors"]:
                    self.stats["adapter_errors"][adapter_name] = 0
                self.stats["adapter_errors"][adapter_name] += 1

        return results

    async def _aggregate_results(
        self,
        contract_model: ContractModel,
        analysis_results: Dict[str, AnalysisResult],
        options: Dict[str, Any],
    ) -> AggregatedResult:
        """
        Aggregate analysis results

        Args:
            contract_model: Contract model
            analysis_results: Dictionary mapping adapter names to analysis results
            options: Analysis options

        Returns:
            Aggregated analysis result
        """
        # Extract all findings
        all_findings = []
        for adapter_name, result in analysis_results.items():
            all_findings.extend(result.findings)

        # Aggregate results
        aggregated_result = self.result_aggregator.aggregate(
            list(analysis_results.values()), contract_model
        )

        # Add metadata about adapters used
        aggregated_result.tools_used = list(analysis_results.keys())

        # Add statistics
        aggregated_result.statistics = self._calculate_statistics(all_findings)

        return aggregated_result

    async def _verify_findings(
        self,
        contract_model: ContractModel,
        aggregated_result: AggregatedResult,
        options: Dict[str, Any],
    ) -> AggregatedResult:
        """
        Verify findings with transaction simulation

        Args:
            contract_model: Contract model
            aggregated_result: Aggregated analysis result
            options: Verification options

        Returns:
            Updated aggregated result with verification information
        """
        # Skip if no findings to verify
        if not aggregated_result.findings:
            return aggregated_result

        try:
            # Priority for verification: CRITICAL > HIGH > MEDIUM
            # Start with the most severe findings
            priority_findings = sorted(
                aggregated_result.findings,
                key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
                    f.severity.value, 5
                ),
            )

            # Determine verification limit
            verification_limit = options.get("verification_limit", 10)
            findings_to_verify = priority_findings[:verification_limit]

            # Validate findings
            verified_findings = await self.validate_findings(
                contract_model, findings_to_verify, options
            )

            # Update findings in the aggregated result
            verified_ids = {f.id for f in verified_findings}
            for i, finding in enumerate(aggregated_result.findings):
                if finding.id in verified_ids:
                    # Replace with verified version
                    for vf in verified_findings:
                        if vf.id == finding.id:
                            aggregated_result.findings[i] = vf
                            break

            # Update summary information
            verified_count = sum(
                1
                for f in verified_findings
                if "Verified: True" in f.description or "验证结果: 已确认" in f.description
            )
            false_positive_count = sum(
                1
                for f in verified_findings
                if "False Positive" in f.description or "误报" in f.description
            )

            aggregated_result.summary["verified_findings"] = verified_count
            aggregated_result.summary["false_positives"] = false_positive_count
            aggregated_result.summary["verification_status"] = "completed"

            return aggregated_result

        except Exception as e:
            logger.error(f"Finding verification failed: {e}")
            aggregated_result.summary["verification_status"] = "failed"
            aggregated_result.summary["verification_error"] = str(e)
            return aggregated_result

    async def _enhance_with_ai(
        self,
        contract_model: ContractModel,
        aggregated_result: AggregatedResult,
        options: Dict[str, Any],
    ) -> AggregatedResult:
        """
        Enhance analysis results with AI

        Args:
            contract_model: Contract model
            aggregated_result: Aggregated analysis result
            options: AI options

        Returns:
            AI-enhanced aggregated result
        """
        if "ai" not in self.adapters:
            return aggregated_result

        try:
            ai_analyzer = self.adapters["ai"]

            # Get AI assessment
            assessment = await ai_analyzer.perform_security_assessment(
                contract_model,
                aggregated_result.findings,
                {
                    "assessment_type": options.get("ai_assessment_type", "comprehensive"),
                    "include_recommendations": True,
                },
            )

            # Add AI assessment to result summary
            if assessment:
                aggregated_result.summary["ai_assessment"] = {
                    "overall_rating": assessment.get("overall_rating", ""),
                    "risk_score": assessment.get("risk_score", 0),
                    "strengths": assessment.get("strengths", [])[:3],  # Top 3 strengths
                    "weaknesses": assessment.get("weaknesses", [])[:3],  # Top 3 weaknesses
                    "recommendations": assessment.get("recommendations", [])[
                        :5
                    ],  # Top 5 recommendations
                }

            # If requested, perform deep analysis
            if options.get("perform_deep_analysis", False):
                deep_analysis = await ai_analyzer.perform_deep_analysis(
                    contract_model,
                    aggregated_result.findings,
                    {
                        "depth_level": options.get("depth_level", "maximum"),
                        "analysis_focus": options.get(
                            "analysis_focus", ["logic_flaws", "attack_vectors", "edge_cases"]
                        ),
                    },
                )

                if deep_analysis and "consensus_analysis" in deep_analysis:
                    consensus = deep_analysis["consensus_analysis"]

                    # Extract critical issues from deep analysis
                    critical_issues = consensus.get("critical_issues", [])
                    if critical_issues:
                        aggregated_result.summary["deep_analysis_issues"] = critical_issues[
                            :3
                        ]  # Top 3 critical issues

            return aggregated_result

        except Exception as e:
            logger.error(f"AI enhancement failed: {e}")
            return aggregated_result

    async def _integrate_with_knowledge_graph(
        self,
        contract_model: ContractModel,
        aggregated_result: AggregatedResult,
        options: Dict[str, Any],
    ) -> None:
        """
        Integrate results with knowledge graph

        Args:
            contract_model: Contract model
            aggregated_result: Aggregated analysis result
            options: Knowledge graph options

        Returns:
            None
        """
        if not self.knowledge_adapter:
            return

        try:
            # Integrate contract
            contract_entity_id = await self.knowledge_adapter.integrate_contract(contract_model)

            # Integrate analysis result
            entity_ids = await self.knowledge_adapter.integrate_analysis_result(aggregated_result)

            # Enrich context if requested
            if options.get("enrich_context", False):
                enriched_context = await self.knowledge_adapter.enrich_analysis_context(
                    contract_model
                )
                aggregated_result.summary["knowledge_graph"] = {
                    "entity_id": contract_entity_id,
                    "entity_count": len(entity_ids),
                    "enriched_context": enriched_context,
                }

        except Exception as e:
            logger.error(f"Knowledge graph integration failed: {e}")

    def _calculate_statistics(self, findings: List[SecurityFinding]) -> Dict[str, Any]:
        """
        Calculate statistics from findings

        Args:
            findings: List of security findings

        Returns:
            Statistics dictionary
        """
        # Count by severity
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        # Count by category
        category_counts = {}

        # Process each finding
        for finding in findings:
            # Update severity counts
            severity = finding.severity.value
            if severity in severity_counts:
                severity_counts[severity] += 1

            # Update category counts
            category = finding.category
            if category not in category_counts:
                category_counts[category] = 0
            category_counts[category] += 1

        # Calculate risk score (weighted sum of severities)
        severity_weights = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}

        risk_score = sum(severity_counts[s] * severity_weights[s] for s in severity_counts)

        # Normalize risk score (0-100)
        max_possible_score = len(findings) * severity_weights["critical"]
        normalized_risk_score = min(100, (risk_score / max(1, max_possible_score)) * 100)

        return {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "risk_score": normalized_risk_score,
        }

    def _update_stats(self, aggregated_result: AggregatedResult) -> None:
        """
        Update orchestrator statistics

        Args:
            aggregated_result: Aggregated analysis result

        Returns:
            None
        """
        # Update contract count
        self.stats["contracts_analyzed"] += 1

        # Update finding counts
        self.stats["total_findings"] += len(aggregated_result.findings)

        # Update verified findings count
        verified_count = aggregated_result.summary.get("verified_findings", 0)
        self.stats["verified_findings"] += verified_count

        # Update false positives count
        false_positives = aggregated_result.summary.get("false_positives", 0)
        self.stats["false_positives"] += false_positives
