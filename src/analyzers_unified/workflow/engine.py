"""
Unified Workflow Engine
=======================

The Orchestrator that drives the analysis pipeline based on the UIR state.
"""

import asyncio
import logging
from typing import Any, Dict, Optional

from src.analyzers_unified.adapters.registry import registry as adapter_registry
from src.analyzers_unified.workflow.ai_strategist import AIStrategist, AnalysisDecision
from src.analyzers_unified.workflow.converters import AFLConverter, AngrConverter, GhidraConverter
from src.analyzers_unified.workflow.uir import UIR


logger = logging.getLogger(__name__)


class UnifiedWorkflowEngine:
    """
    Manages the lifecycle of a binary analysis task using the Unified Pipeline.
    """

    def __init__(self, uir: UIR) -> None:
        self.uir = uir
        self.converters = {
            "ghidra": GhidraConverter(),
            "angr": AngrConverter(),
            "aflpp": AFLConverter(),
        }
        self.registry = adapter_registry
        self.ai_strategist = AIStrategist()

    async def run_static_analysis(self) -> None:
        """Step 1: Run Static Analysis (Ghidra)."""
        logger.info("Starting Static Analysis with Ghidra...")
        adapter = self.registry.get_adapter("ghidra")
        if adapter:
            # Assuming adapter.analyze returns a dict compatible with converter
            raw_result = adapter.analyze(self.uir.binary)
            self.uir = self.converters["ghidra"].to_uir(raw_result, self.uir)
            logger.info("Static Analysis Complete. UIR updated.")
        else:
            logger.warning("Ghidra adapter not available. Skipping static analysis.")

    async def run_symbolic_execution(self, target_func: Any) -> None:
        """Step 2: Run Symbolic Execution (Angr) on interested functions."""
        logger.info(f"Starting Symbolic Execution with Angr on {target_func.name}...")
        adapter = self.registry.get_adapter("angr")
        if adapter:
            # Assuming adapter.solve_path returns raw result
            raw_result = adapter.solve_path(target_func.address)
            self.uir = self.converters["angr"].to_uir(raw_result, self.uir)
            logger.info("Symbolic Execution Complete.")
        else:
            logger.warning("Angr adapter not available.")

    async def run_fuzzing(self, target_func: Any) -> None:
        """Step 3: Run Fuzzing (AFL++) if high complexity."""
        logger.info(f"Starting Fuzzing with AFL++ on {target_func.name}...")
        adapter = self.registry.get_adapter("afl")
        if adapter:
            # Assuming adapter.start_fuzzing is async or we wrap it
            # config = {"target": target_func.name, ...}
            # await adapter.start_fuzzing(config)
            logger.info("Fuzzing Complete (Mocked).")
        else:
            logger.warning("AFL++ adapter not available.")

    async def execute_pipeline(self) -> Any:
        """Execute the AI-driven pipeline."""
        # 1. Always start with Static Analysis to populate UIR
        await self.run_static_analysis()

        # 2. AI Loop
        max_steps = 5
        for _ in range(max_steps):
            decision = self.ai_strategist.decide_next_step(self.uir)
            logger.info(
                f"AI Decision: {decision.action} on {decision.target} (Confidence: {decision.confidence})"
            )

            if decision.action == "stop":
                break

            if decision.action == "symbolic":
                await self.run_symbolic_execution(decision.target)
            elif decision.action == "fuzz":
                await self.run_fuzzing(decision.target)
            elif decision.action == "verify_crash":
                # Implement crash verification logic (GDB)
                logger.info("Verifying crash (Not implemented yet)")
                pass

            # Re-evaluate after each step (UIR updated)

        return self.uir
