#!/usr/bin/env python3
"""
Universal Web3 Security Adapter Interface

Defines a unified interface for all Web3 security adapters, providing a
consistent API for contract analysis across different chains, tools, and methods.

Author: Claude
Date: 2025-04-15
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Union

from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class UniversalAdapter(ABC):
    """Universal adapter interface for Web3 security analysis"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        Initialize adapter

        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.name = self.__class__.__name__
        self.version = "1.0.0"
        self.initialized = False

    @abstractmethod
    async def initialize(self) -> bool:
        """
        Initialize adapter

        Returns:
            True if initialization successful, False otherwise
        """
        pass

    @abstractmethod
    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        Analyze smart contract

        Args:
            contract_model: Contract model to analyze
            options: Optional analysis options

        Returns:
            Analysis result
        """
        pass

    @abstractmethod
    async def validate_finding(
        self,
        contract_model: ContractModel,
        finding: SecurityFinding,
        options: Optional[Dict[str, Any]] = None,
    ) -> SecurityFinding:
        """
        Validate a security finding with more detailed analysis

        Args:
            contract_model: Contract model to analyze
            finding: Security finding to validate
            options: Optional validation options

        Returns:
            Updated security finding with validation information
        """
        pass

    async def get_capabilities(self) -> Dict[str, Any]:
        """
        Get adapter capabilities

        Returns:
            Dictionary of adapter capabilities
        """
        return {
            "name": self.name,
            "version": self.version,
            "supported_languages": ["solidity"],
            "supported_chains": ["ethereum"],
            "features": ["static_analysis"],
            "verification_capabilities": ["basic"],
        }

    async def _ensure_initialized(self) -> bool:
        """
        Ensure adapter is initialized

        Returns:
            True if initialization successful, False otherwise
        """
        if not self.initialized:
            self.initialized = await self.initialize()
        return self.initialized

    async def create_base_result(
        self, contract_model: ContractModel, start_time: datetime
    ) -> AnalysisResult:
        """
        Create base analysis result

        Args:
            contract_model: Contract model being analyzed
            start_time: Analysis start time

        Returns:
            Base analysis result
        """
        analysis_id = f"{self.name.lower()}_{start_time.strftime('%Y%m%d%H%M%S')}"

        end_time = datetime.now()
        execution_time = (end_time - start_time).total_seconds()

        return AnalysisResult(
            analysis_id=analysis_id,
            tool_name=self.name,
            tool_version=self.version,
            findings=[],
            execution_time=execution_time,
            success=True,
            metadata={
                "contract_type": contract_model.contract_type,
                "contract_language": contract_model.language.value,
                "analysis_time": start_time.isoformat(),
            },
            created_at=end_time.isoformat(),
        )

    def create_error_result(
        self, contract_model: ContractModel, start_time: datetime, error: Exception
    ) -> AnalysisResult:
        """
        Create error analysis result

        Args:
            contract_model: Contract model being analyzed
            start_time: Analysis start time
            error: Error that occurred during analysis

        Returns:
            Error analysis result
        """
        analysis_id = f"{self.name.lower()}_{start_time.strftime('%Y%m%d%H%M%S')}"

        end_time = datetime.now()
        execution_time = (end_time - start_time).total_seconds()

        return AnalysisResult(
            analysis_id=analysis_id,
            tool_name=self.name,
            tool_version=self.version,
            findings=[],
            execution_time=execution_time,
            success=False,
            error_message=str(error),
            metadata={
                "contract_type": contract_model.contract_type,
                "contract_language": contract_model.language.value,
                "analysis_time": start_time.isoformat(),
            },
            created_at=end_time.isoformat(),
        )
