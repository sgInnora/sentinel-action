#!/usr/bin/env python3
"""
Web3/Blockchain Audit Tools (iter84 Web3 Integration)
=====================================================

5 specialized tools for blockchain security analysis:
  - parse_smart_contract: Solidity/Vyper AST + CFG extraction
  - trace_evm_execution: EVM opcode/storage/gas tracing
  - debug_wasm_contract: WebAssembly contract debugging hooks
  - analyze_multi_chain: Cross-chain vulnerability detection
  - detect_flash_loan_attack: Flash loan vulnerability analysis

These tools integrate Web3 backend modules for comprehensive blockchain analysis.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration
try:
    from src.domain.web3.core.contract_parser import UnifiedContractParser

    _HAS_CONTRACT_PARSER = True
except (ImportError, SyntaxError):
    _HAS_CONTRACT_PARSER = False

try:
    from src.domain.web3.dynamic.debug.evm_tracer import EVMTracer, TraceLevel

    _HAS_EVM_TRACER = True
except (ImportError, SyntaxError):
    _HAS_EVM_TRACER = False

try:
    from src.domain.web3.dynamic.debug.wasm_debug_hooks import TraceLevel as WASMTraceLevel
    from src.domain.web3.dynamic.debug.wasm_debug_hooks import WASMDebugHooks

    _HAS_WASM_DEBUG_HOOKS = True
except (ImportError, SyntaxError):
    _HAS_WASM_DEBUG_HOOKS = False

try:
    from src.domain.web3.adapters.multi_chain_adapter import MultiChainAdapter

    _HAS_MULTI_CHAIN_ADAPTER = True
except (ImportError, SyntaxError):
    _HAS_MULTI_CHAIN_ADAPTER = False

try:
    from src.domain.web3.adapters.flash_loan_adapter import FlashLoanAdapter

    _HAS_FLASH_LOAN_ADAPTER = True
except (ImportError, SyntaxError):
    _HAS_FLASH_LOAN_ADAPTER = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        """Fallback tool decorator"""

        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool 1: parse_smart_contract
# =========================================================================


class ParseSmartContractInput(BaseModel):
    """Smart contract parsing input."""

    contract_source: str = Field(
        ...,
        description=(
            "Smart contract source code (Solidity/Vyper/Go/Rust) as string, "
            "or file path (if starts with /) to contract file"
        ),
    )
    parse_mode: str = Field(
        default="full",
        description=(
            "Parsing mode: full (AST+CFG+vulnerabilities), "
            "ast (AST only), cfg (control flow graph), vulnerabilities (security issues)"
        ),
    )


@tool("parse_smart_contract", args_schema=ParseSmartContractInput)
@standardize_tool_output
def parse_smart_contract(
    contract_source: str,
    parse_mode: str = "full",
) -> Dict[str, Any]:
    """Parse smart contract source code and extract AST, CFG, and vulnerabilities.

    Supports multiple languages (Solidity, Vyper, Go, Rust) and generates:
    - Abstract Syntax Tree (AST) for code structure
    - Control Flow Graph (CFG) for execution paths
    - Security vulnerability patterns

    Args:
        contract_source: Contract source code or file path
        parse_mode: Type of analysis (full/ast/cfg/vulnerabilities)

    Returns:
        Parsed contract structure, AST, CFG, and detected vulnerabilities
    """
    parse_mode = parse_mode.lower().strip()
    if parse_mode not in ("full", "ast", "cfg", "vulnerabilities"):
        parse_mode = "full"

    result: Dict[str, Any] = {
        "parse_mode": parse_mode,
        "ast": None,
        "cfg": None,
        "vulnerabilities": [],
        "contract_info": {},
    }

    if not _HAS_CONTRACT_PARSER:
        return {
            "status": "error",
            "message": "Contract parser backend not available",
            "data": result,
        }

    try:
        # Determine if source is file path or inline code
        contract_content = contract_source
        if contract_source.startswith("/") and os.path.isfile(contract_source):
            try:
                with open(contract_source, encoding="utf-8") as f:
                    contract_content = f.read()
                result["contract_info"]["source_file"] = contract_source
            except (OSError, UnicodeDecodeError) as e:
                return {
                    "status": "error",
                    "message": f"Failed to read contract file: {e}",
                    "data": result,
                }

        parser = UnifiedContractParser()

        # Extract AST if needed
        if parse_mode in ("full", "ast"):
            try:
                ast = parser.extract_ast(contract_content)
                result["ast"] = ast
            except Exception as e:
                logger.warning("AST extraction failed: %s", e)
                result["ast"] = {"error": str(e)}

        # Extract CFG if needed
        if parse_mode in ("full", "cfg"):
            try:
                if result["ast"]:
                    cfg = parser.extract_cfg(result["ast"])
                    result["cfg"] = cfg
            except Exception as e:
                logger.warning("CFG extraction failed: %s", e)
                result["cfg"] = {"error": str(e)}

        # Extract vulnerabilities if needed
        if parse_mode in ("full", "vulnerabilities"):
            try:
                vulns = parser.extract_vulnerabilities(contract_content)
                result["vulnerabilities"] = vulns
            except Exception as e:
                logger.warning("Vulnerability extraction failed: %s", e)
                result["vulnerabilities"] = []

        # Get contract metadata
        try:
            info = parser.extract_contract_info(contract_content)
            result["contract_info"].update(info)
        except Exception as e:
            logger.debug("Contract info extraction failed: %s", e)

        return {
            "status": "success",
            "message": f"Smart contract parsed in {parse_mode} mode with AST/CFG extraction",
            "data": result,
        }

    except Exception as e:
        logger.error("Contract parsing failed: %s", e)
        return {
            "status": "error",
            "message": f"Smart contract parsing failed: {e}",
            "data": result,
            "error_details": str(e),
        }


# =========================================================================
# Tool 2: trace_evm_execution
# =========================================================================


class TraceEVMExecutionInput(BaseModel):
    """EVM execution tracing input."""

    transaction_data: str = Field(
        ...,
        description="Transaction data as hex string or JSON (containing to/from/data/value)",
    )
    trace_mode: str = Field(
        default="full",
        description="Trace mode: full (all), opcodes (instructions only), storage (state changes), gas (consumption analysis)",
    )


@tool("trace_evm_execution", args_schema=TraceEVMExecutionInput)
@standardize_tool_output
def trace_evm_execution(
    transaction_data: str,
    trace_mode: str = "full",
) -> Dict[str, Any]:
    """Trace EVM execution with detailed opcode, storage, and gas analysis.

    Provides low-level EVM execution tracing including:
    - Opcode execution sequence
    - Stack/memory operations
    - Storage read/write patterns
    - Gas usage breakdown

    Args:
        transaction_data: Transaction hex or JSON
        trace_mode: Analysis level (full/opcodes/storage/gas)

    Returns:
        Execution trace, opcode analysis, storage changes, gas metrics
    """
    trace_mode = trace_mode.lower().strip()
    if trace_mode not in ("full", "opcodes", "storage", "gas"):
        trace_mode = "full"

    result: Dict[str, Any] = {
        "trace_mode": trace_mode,
        "opcodes": [],
        "storage_changes": [],
        "gas_analysis": {},
        "trace_events": 0,
    }

    if not _HAS_EVM_TRACER:
        return {
            "status": "error",
            "message": "EVM tracer backend not available",
            "data": result,
        }

    try:
        # Parse transaction data
        tx_dict = {}
        if transaction_data.startswith("{"):
            tx_dict = json.loads(transaction_data)
        else:
            # Assume hex transaction data
            tx_dict = {"data": transaction_data}

        # Select trace level based on mode
        if trace_mode == "opcodes":
            evm_trace_level = TraceLevel.MINIMAL
        elif trace_mode == "storage":
            evm_trace_level = TraceLevel.STANDARD
        elif trace_mode == "gas":
            evm_trace_level = TraceLevel.DETAILED
        else:  # full
            evm_trace_level = TraceLevel.FULL

        tracer = EVMTracer(trace_level=evm_trace_level)

        # Trace transaction execution
        if trace_mode in ("full", "opcodes"):
            try:
                opcodes = tracer.trace_transaction(tx_dict)
                result["opcodes"] = opcodes
            except Exception as e:
                logger.warning("Opcode tracing failed: %s", e)

        # Trace storage changes
        if trace_mode in ("full", "storage"):
            try:
                storage = tracer.trace_storage_changes(tx_dict)
                result["storage_changes"] = storage
            except Exception as e:
                logger.warning("Storage tracing failed: %s", e)

        # Analyze gas usage
        if trace_mode in ("full", "gas"):
            try:
                gas = tracer.analyze_gas(tx_dict)
                result["gas_analysis"] = gas
            except Exception as e:
                logger.warning("Gas analysis failed: %s", e)

        result["trace_events"] = len(result["opcodes"]) + len(result["storage_changes"])

        return {
            "status": "success",
            "message": f"EVM transaction traced in {trace_mode} mode with detailed analysis",
            "data": result,
        }

    except (json.JSONDecodeError, ValueError) as e:
        logger.error("Transaction data parsing failed: %s", e)
        return {
            "status": "error",
            "message": f"Invalid transaction data format: {e}",
            "data": result,
            "error_details": str(e),
        }
    except Exception as e:
        logger.error("EVM tracing failed: %s", e)
        return {
            "status": "error",
            "message": f"EVM execution tracing failed: {e}",
            "data": result,
            "error_details": str(e),
        }


# =========================================================================
# Tool 3: debug_wasm_contract
# =========================================================================


class DebugWASMContractInput(BaseModel):
    """WASM contract debugging input."""

    wasm_path: str = Field(
        ...,
        description="Path to WASM file (.wasm) or hex-encoded WASM bytecode",
    )
    debug_mode: str = Field(
        default="analyze",
        description="Debug mode: analyze (structure), trace (execution), hook (function interception), memory (memory analysis)",
    )


@tool("debug_wasm_contract", args_schema=DebugWASMContractInput)
@standardize_tool_output
def debug_wasm_contract(
    wasm_path: str,
    debug_mode: str = "analyze",
) -> Dict[str, Any]:
    """Debug WebAssembly contracts with execution tracing and function hooks.

    Supports WASM smart contract analysis including:
    - Contract structure analysis
    - Execution path tracing
    - Function call interception
    - Memory access patterns

    Args:
        wasm_path: Path to WASM file or bytecode hex
        debug_mode: Analysis type (analyze/trace/hook/memory)

    Returns:
        WASM analysis including function hooks, memory analysis, execution traces
    """
    debug_mode = debug_mode.lower().strip()
    if debug_mode not in ("analyze", "trace", "hook", "memory"):
        debug_mode = "analyze"

    result: Dict[str, Any] = {
        "debug_mode": debug_mode,
        "functions": [],
        "memory_regions": [],
        "imports": [],
        "exports": [],
        "execution_trace": [],
    }

    if not _HAS_WASM_DEBUG_HOOKS:
        return {
            "status": "error",
            "message": "WASM debug hooks backend not available",
            "data": result,
        }

    try:
        # Load WASM bytecode
        wasm_data = None
        if wasm_path.startswith("/") and os.path.isfile(wasm_path):
            try:
                with open(wasm_path, "rb") as f:
                    wasm_data = f.read()
                result["wasm_file"] = wasm_path
            except OSError as e:
                return {
                    "status": "error",
                    "message": f"Failed to read WASM file: {e}",
                    "data": result,
                }
        else:
            # Assume hex-encoded bytecode
            try:
                wasm_data = bytes.fromhex(wasm_path)
            except ValueError as e:
                return {
                    "status": "error",
                    "message": f"Invalid WASM bytecode format: {e}",
                    "data": result,
                }

        # Select trace level based on mode
        if debug_mode == "analyze":
            wasm_trace_level = WASMTraceLevel.MINIMAL
        elif debug_mode == "trace":
            wasm_trace_level = WASMTraceLevel.STANDARD
        elif debug_mode == "hook":
            wasm_trace_level = WASMTraceLevel.DETAILED
        else:  # memory
            wasm_trace_level = WASMTraceLevel.DEBUG

        hooks = WASMDebugHooks(trace_level=wasm_trace_level)

        # Analyze WASM structure
        if debug_mode in ("analyze", "hook"):
            try:
                structure = hooks.analyze(wasm_data)
                result["functions"] = structure.get("functions", [])
                result["imports"] = structure.get("imports", [])
                result["exports"] = structure.get("exports", [])
                result["memory_regions"] = structure.get("memory", [])
            except Exception as e:
                logger.warning("WASM structure analysis failed: %s", e)

        # Debug execution if requested
        if debug_mode in ("trace", "hook"):
            try:
                execution = hooks.debug_execution(wasm_data)
                result["execution_trace"] = execution.get("trace", [])
            except Exception as e:
                logger.warning("WASM execution debugging failed: %s", e)

        # Hook functions if requested
        if debug_mode in ("hook", "memory"):
            try:
                hooks_info = hooks.hook_functions(wasm_data)
                result["hooked_functions"] = hooks_info
            except Exception as e:
                logger.warning("WASM function hooking failed: %s", e)

        return {
            "status": "success",
            "message": f"WASM contract debugged in {debug_mode} mode with execution analysis",
            "data": result,
        }

    except Exception as e:
        logger.error("WASM debugging failed: %s", e)
        return {
            "status": "error",
            "message": f"WASM contract debugging failed: {e}",
            "data": result,
            "error_details": str(e),
        }


# =========================================================================
# Tool 4: analyze_multi_chain
# =========================================================================


class AnalyzeMultiChainInput(BaseModel):
    """Multi-chain analysis input."""

    target_address: str = Field(
        ...,
        description="Smart contract address or account to analyze",
    )
    chains: str = Field(
        default="all",
        description="Target chains: all, ethereum, bsc, polygon, arbitrum, optimism, or comma-separated list",
    )


@tool("analyze_multi_chain", args_schema=AnalyzeMultiChainInput)
@standardize_tool_output
def analyze_multi_chain(
    target_address: str,
    chains: str = "all",
) -> Dict[str, Any]:
    """Analyze contract across multiple blockchains for cross-chain vulnerabilities.

    Detects cross-chain risks including:
    - Bridge vulnerabilities
    - Multi-chain asset tracking
    - Cross-chain attack vectors
    - Bridge protocol issues

    Args:
        target_address: Contract or account address
        chains: Blockchain networks to analyze

    Returns:
        Cross-chain analysis, bridge vulnerabilities, multi-chain risks
    """
    chains_lower = chains.lower().strip()
    if chains_lower == "all":
        target_chains = [
            "ethereum",
            "bsc",
            "polygon",
            "arbitrum",
            "optimism",
            "linea",
            "scroll",
            "zksync",
        ]
    else:
        target_chains = [c.strip() for c in chains_lower.split(",")]

    result: Dict[str, Any] = {
        "target_address": target_address,
        "chains_analyzed": target_chains,
        "cross_chain_findings": [],
        "bridge_vulnerabilities": [],
        "asset_tracking": {},
        "chain_summaries": {},
    }

    if not _HAS_MULTI_CHAIN_ADAPTER:
        return {
            "status": "error",
            "message": "Multi-chain adapter backend not available",
            "data": result,
        }

    try:
        adapter = MultiChainAdapter()

        # Analyze on each chain
        for chain in target_chains:
            try:
                chain_result = adapter.analyze_contract(target_address, chain)
                result["chain_summaries"][chain] = {
                    "status": "analyzed",
                    "contracts_found": len(chain_result.get("contracts", [])),
                    "vulnerabilities": chain_result.get("vulnerabilities", []),
                }
            except Exception as e:
                logger.warning("Analysis failed for chain %s: %s", chain, e)
                result["chain_summaries"][chain] = {"status": "error", "error": str(e)}

        # Scan for cross-chain patterns
        try:
            cross_chain = adapter.scan_cross_chain(target_address)
            result["cross_chain_findings"] = cross_chain.get("findings", [])
        except Exception as e:
            logger.warning("Cross-chain scanning failed: %s", e)

        # Detect bridge vulnerabilities
        try:
            bridge_vulns = adapter.detect_bridge_vulnerabilities(target_address)
            result["bridge_vulnerabilities"] = bridge_vulns
        except Exception as e:
            logger.warning("Bridge vulnerability detection failed: %s", e)

        # Track assets across chains
        try:
            asset_info = adapter.track_assets_cross_chain(target_address)
            result["asset_tracking"] = asset_info
        except Exception as e:
            logger.warning("Asset tracking failed: %s", e)

        return {
            "status": "success",
            "message": f"Cross-chain analysis completed for {target_address} across {len(target_chains)} chains",
            "data": result,
        }

    except Exception as e:
        logger.error("Multi-chain analysis failed: %s", e)
        return {
            "status": "error",
            "message": f"Multi-chain analysis failed: {e}",
            "data": result,
            "error_details": str(e),
        }


# =========================================================================
# Tool 5: detect_flash_loan_attack
# =========================================================================


class DetectFlashLoanAttackInput(BaseModel):
    """Flash loan attack detection input."""

    transaction_data: str = Field(
        ...,
        description="Transaction data as JSON or transaction hash",
    )
    analysis_depth: str = Field(
        default="standard",
        description="Analysis depth: quick (basic), standard (detailed), deep (comprehensive with simulation)",
    )


@tool("detect_flash_loan_attack_patterns", args_schema=DetectFlashLoanAttackInput)
@standardize_tool_output
def detect_flash_loan_attack_patterns(
    transaction_data: str,
    analysis_depth: str = "standard",
) -> Dict[str, Any]:
    """Detect flash loan attacks and analyze DeFi vulnerability patterns.

    Identifies flash loan exploitation including:
    - Flash loan usage detection
    - Price manipulation vectors
    - Reentrancy in flash loan context
    - Attack chain analysis

    Args:
        transaction_data: Transaction JSON or hash
        analysis_depth: Analysis level (quick/standard/deep)

    Returns:
        Flash loan detection, attack vector analysis, vulnerability assessment
    """
    analysis_depth = analysis_depth.lower().strip()
    if analysis_depth not in ("quick", "standard", "deep"):
        analysis_depth = "standard"

    result: Dict[str, Any] = {
        "analysis_depth": analysis_depth,
        "flash_loan_detected": False,
        "flash_loan_type": None,
        "attack_vectors": [],
        "risk_assessment": {},
        "simulation_results": None,
    }

    if not _HAS_FLASH_LOAN_ADAPTER:
        return {
            "status": "error",
            "message": "Flash loan adapter backend not available",
            "data": result,
        }

    try:
        # Parse transaction data
        tx_dict = {}
        if transaction_data.startswith("{"):
            tx_dict = json.loads(transaction_data)
        else:
            # Assume transaction hash or contract code
            tx_dict = {"data": transaction_data}

        adapter = FlashLoanAdapter()

        # FlashLoanAdapter only has analyze(contract_model, options) — use it
        try:
            import asyncio

            from src.domain.web3.models import ContractLanguage, ContractModel

            contract_model = ContractModel(
                id=tx_dict.get("to", tx_dict.get("contract", "unknown")),
                name="flash_loan_target",
                language=ContractLanguage.SOLIDITY,
                source_code={"main.sol": tx_dict.get("data", "")},
            )
            # 安全的async→sync桥接（兼容daemon线程 + Python 3.13）
            _coro = adapter.analyze(contract_model, {"depth": analysis_depth})
            try:
                analysis = asyncio.run(_coro)
            except RuntimeError:
                # 已有事件循环运行时，用线程池隔离
                import concurrent.futures

                _coro2 = adapter.analyze(contract_model, {"depth": analysis_depth})
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as _pool:
                    analysis = _pool.submit(asyncio.run, _coro2).result(timeout=60)

            if hasattr(analysis, "findings"):
                for f in analysis.findings:
                    finding_dict = f if isinstance(f, dict) else {"description": str(f)}
                    if "flash_loan" in str(finding_dict).lower():
                        result["flash_loan_detected"] = True
                        result["flash_loan_type"] = finding_dict.get("type", "unknown")
                    result.setdefault("attack_vectors", []).append(finding_dict)
            if hasattr(analysis, "metadata"):
                result["risk_assessment"] = (
                    analysis.metadata.get("risk", {}) if isinstance(analysis.metadata, dict) else {}
                )
        except Exception as e:
            logger.warning("Flash loan analysis failed: %s", e)

        return {
            "status": "success",
            "message": f"Flash loan attack analysis completed with {analysis_depth} depth",
            "data": result,
        }

    except (json.JSONDecodeError, ValueError) as e:
        logger.error("Transaction data parsing failed: %s", e)
        return {
            "status": "error",
            "message": f"Invalid transaction data format: {e}",
            "data": result,
            "error_details": str(e),
        }
    except Exception as e:
        logger.error("Flash loan attack detection failed: %s", e)
        return {
            "status": "error",
            "message": f"Flash loan attack detection failed: {e}",
            "data": result,
            "error_details": str(e),
        }
