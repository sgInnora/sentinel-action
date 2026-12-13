"""Ghidra adapter for the unified reverse engineering platform."""

from .adapter import GhidraAdapter


# from .workflow import (
#     GhidraDecompilationStage,
#     GhidraVulnerabilityAnalysisStage,
#     GhidraCryptoAnalysisStage,
#     register_ghidra_workflow_stages
# )

# Register workflow stages
# register_ghidra_workflow_stages()

__all__ = [
    "GhidraAdapter",
    # "GhidraDecompilationStage",
    # "GhidraVulnerabilityAnalysisStage",
    # "GhidraCryptoAnalysisStage"
]
