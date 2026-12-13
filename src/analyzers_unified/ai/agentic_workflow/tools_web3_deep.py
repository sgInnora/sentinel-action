"""
LangGraph Agent Tools: Web3 Deep Analysis — Web3/区块链深度安全分析工具集
================================================================================
Auto-discovered by tool_registry.py

5 tools:
- analyze_multi_chain_security: 多链智能合约安全分析
- debug_contract_runtime: 合约运行时调试与追踪
- simulate_transaction_flow: 交易流模拟与分析
- analyze_evm_bytecode: EVM字节码深度分析
- detect_flash_loan_attack: 闪电贷攻击检测
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        """Fallback tool decorator"""

        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            func.__args_schema__ = args_schema
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tool_output import ArtifactRegistry, make_tool_output, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports with fallback
# ============================================================================

try:
    from src.domain.web3.adapters.multi_chain_adapter import MultiChainAdapter

    _HAS_MULTI_CHAIN = True
except ImportError:
    _HAS_MULTI_CHAIN = False
    logger.debug("MultiChainAdapter not available")

try:
    from src.domain.web3.dynamic.debug.web3_debug_adapter import Web3DynamicDebugAdapter

    _HAS_DEBUG_ADAPTER = True
except ImportError:
    _HAS_DEBUG_ADAPTER = False
    logger.debug("Web3DynamicDebugAdapter not available")

try:
    from src.domain.web3.dynamic.debug.evm_tracer import EVMTracer

    _HAS_EVM_TRACER = True
except ImportError:
    _HAS_EVM_TRACER = False
    logger.debug("EVMTracer not available")

try:
    from src.domain.web3.dynamic.transaction_simulator import TransactionSimulator

    _HAS_TX_SIMULATOR = True
except ImportError:
    _HAS_TX_SIMULATOR = False
    logger.debug("TransactionSimulator not available")

try:
    from src.domain.web3.dynamic.debug.evm_emulator import EVMEmulator

    _HAS_EVM_EMULATOR = True
except ImportError:
    _HAS_EVM_EMULATOR = False
    logger.debug("EVMEmulator not available")

try:
    from src.domain.web3.detectors.flash_loan_detector import FlashLoanDetector

    _HAS_FLASH_LOAN = True
except ImportError:
    _HAS_FLASH_LOAN = False
    logger.debug("FlashLoanDetector not available")

try:
    from src.domain.web3.adapters.defi_vulnerability_scanner import DeFiVulnerabilityScanner

    _HAS_DEFI_SCANNER = True
except ImportError:
    _HAS_DEFI_SCANNER = False
    logger.debug("DeFiVulnerabilityScanner not available")


# ============================================================================
# Pydantic Input Schemas
# ============================================================================


class MultiChainSecurityInput(BaseModel):
    """多链安全分析输入"""

    contract_address: str = Field(description="智能合约地址")
    chain: str = Field(
        default="ethereum", description="目标链 (ethereum/bsc/polygon/arbitrum/optimism)"
    )
    source_code: Optional[str] = Field(default=None, description="合约源码 (Solidity/Vyper)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class ContractDebugInput(BaseModel):
    """合约运行时调试输入"""

    contract_address: str = Field(description="智能合约地址")
    function_signature: str = Field(description="函数签名 (如 transfer(address,uint256))")
    call_args: Optional[List[str]] = Field(default=None, description="函数参数列表")
    chain: str = Field(default="ethereum", description="目标链")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class TransactionSimInput(BaseModel):
    """交易流模拟输入"""

    transactions: List[Dict[str, Any]] = Field(
        description="交易列表，每个包含from/to/value/data字段"
    )
    chain: str = Field(default="ethereum", description="目标链")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class EVMBytecodeInput(BaseModel):
    """EVM字节码分析输入"""

    bytecode: str = Field(description="合约字节码 (0x开头)")
    contract_name: Optional[str] = Field(default=None, description="合约名称 (可选)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class FlashLoanDetectionInput(BaseModel):
    """闪电贷攻击检测输入"""

    contract_address: str = Field(description="目标合约地址")
    transaction_hash: Optional[str] = Field(default=None, description="可疑交易哈希")
    chain: str = Field(default="ethereum", description="目标链")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tool: analyze_multi_chain_security
# ============================================================================


@tool("analyze_multi_chain_security", args_schema=MultiChainSecurityInput)
@standardize_tool_output
def analyze_multi_chain_security(
    contract_address: str,
    chain: str = "ethereum",
    source_code: Optional[str] = None,
    workspace_dir: str = "/tmp",
) -> str:
    """多链智能合约安全分析 — 统一跨链漏洞检测(Ethereum/BSC/Polygon/Arbitrum/Optimism)。
    分析合约在目标链上的安全问题：重入攻击、权限提升、整数溢出、存储冲突等。"""
    if not _HAS_MULTI_CHAIN:
        return {"status": "error", "error_details": "MultiChainAdapter backend not available"}

    adapter = MultiChainAdapter()
    result = adapter.analyze_contract(contract_address, chain=chain)

    if source_code:
        try:
            source_result = adapter.analyze_source(source_code, chain=chain)
            if isinstance(result, dict) and isinstance(source_result, dict):
                result.setdefault("source_analysis", source_result)
        except Exception as e:
            logger.warning("Source code analysis failed: %s", e)

    findings = []
    if isinstance(result, dict):
        findings = result.get("vulnerabilities", result.get("findings", []))

    output = {
        "contract_address": contract_address,
        "chain": chain,
        "total_findings": len(findings) if isinstance(findings, list) else 0,
        "findings": findings[:50] if isinstance(findings, list) else findings,
        "risk_summary": result.get("risk_summary", {}) if isinstance(result, dict) else {},
        "chain_specific_issues": (
            result.get("chain_specific", []) if isinstance(result, dict) else []
        ),
    }

    ArtifactRegistry.register("analyze_multi_chain_security", output)
    return output


# ============================================================================
# Tool: debug_contract_runtime
# ============================================================================


@tool("debug_contract_runtime", args_schema=ContractDebugInput)
@standardize_tool_output
def debug_contract_runtime(
    contract_address: str,
    function_signature: str,
    call_args: Optional[List[str]] = None,
    chain: str = "ethereum",
    workspace_dir: str = "/tmp",
) -> str:
    """合约运行时调试 — 追踪EVM执行流、状态变更、Gas消耗和内部调用。
    使用调试适配器+EVM追踪器对智能合约进行运行时分析。"""
    if not _HAS_DEBUG_ADAPTER and not _HAS_EVM_TRACER:
        return {
            "status": "error",
            "error_details": "Web3 debug backends not available (need Web3DynamicDebugAdapter or EVMTracer)",
        }

    trace_result = {}
    debug_result = {}

    if _HAS_DEBUG_ADAPTER:
        adapter = Web3DynamicDebugAdapter()
        debug_result = adapter.debug_contract(
            contract_address=contract_address,
            function_signature=function_signature,
            args=call_args or [],
        )

    if _HAS_EVM_TRACER:
        tracer = EVMTracer()
        trace_result = tracer.trace_execution(
            contract_address=contract_address,
            function_signature=function_signature,
        )

    output = {
        "contract_address": contract_address,
        "function": function_signature,
        "execution_trace": trace_result.get("trace", []) if isinstance(trace_result, dict) else [],
        "state_changes": (
            trace_result.get("state_changes", []) if isinstance(trace_result, dict) else []
        ),
        "gas_analysis": debug_result.get("gas", {}) if isinstance(debug_result, dict) else {},
        "internal_calls": (
            debug_result.get("internal_calls", []) if isinstance(debug_result, dict) else []
        ),
        "opcodes_executed": trace_result.get("opcodes", 0) if isinstance(trace_result, dict) else 0,
        "vulnerabilities_in_trace": (
            debug_result.get("vulnerabilities", []) if isinstance(debug_result, dict) else []
        ),
    }

    ArtifactRegistry.register("debug_contract_runtime", output)
    return output


# ============================================================================
# Tool: simulate_transaction_flow
# ============================================================================


@tool("simulate_transaction_flow", args_schema=TransactionSimInput)
@standardize_tool_output
def simulate_transaction_flow(
    transactions: List[Dict[str, Any]],
    chain: str = "ethereum",
    workspace_dir: str = "/tmp",
) -> str:
    """交易流模拟 — 模拟多步交易序列，分析状态变更和Gas消耗。
    用于测试复杂DeFi场景（闪电贷、套利路径、清算流程）的安全性。"""
    if not _HAS_TX_SIMULATOR:
        return {"status": "error", "error_details": "TransactionSimulator backend not available"}

    simulator = TransactionSimulator()
    results = []
    total_gas = 0

    for i, tx in enumerate(transactions[:20]):
        try:
            sim_result = simulator.simulate_tx(tx)
            if isinstance(sim_result, dict):
                results.append(
                    {
                        "tx_index": i,
                        "success": sim_result.get("success", False),
                        "gas_used": sim_result.get("gas_used", 0),
                        "state_changes": sim_result.get("state_changes", []),
                        "events": sim_result.get("events", []),
                        "return_value": sim_result.get("return_value"),
                    }
                )
                total_gas += sim_result.get("gas_used", 0)
            else:
                results.append({"tx_index": i, "raw_result": str(sim_result)[:500]})
        except Exception as e:
            results.append({"tx_index": i, "error": str(e)})

    output = {
        "chain": chain,
        "total_transactions": len(transactions),
        "simulated": len(results),
        "total_gas_used": total_gas,
        "results": results,
        "net_effect": simulator.analyze_effects() if hasattr(simulator, "analyze_effects") else {},
    }

    ArtifactRegistry.register("simulate_transaction_flow", output)
    return output


# ============================================================================
# Tool: analyze_evm_bytecode
# ============================================================================


@tool("analyze_evm_bytecode", args_schema=EVMBytecodeInput)
@standardize_tool_output
def analyze_evm_bytecode(
    bytecode: str,
    contract_name: Optional[str] = None,
    workspace_dir: str = "/tmp",
) -> str:
    """EVM字节码深度分析 — 反汇编、控制流图构建、符号执行和漏洞检测。
    直接分析编译后的字节码，无需源码即可发现安全问题。"""
    if not _HAS_EVM_EMULATOR:
        return {"status": "error", "error_details": "EVMEmulator backend not available"}

    emulator = EVMEmulator()

    clean_bytecode = bytecode.strip()
    if clean_bytecode.startswith("0x"):
        clean_bytecode = clean_bytecode[2:]

    exec_result = emulator.execute_bytecode(bytes.fromhex(clean_bytecode))
    gas_result = {}
    if hasattr(emulator, "analyze_gas"):
        gas_result = emulator.analyze_gas(clean_bytecode)

    vulnerabilities = []
    if isinstance(exec_result, dict):
        vulnerabilities = exec_result.get("vulnerabilities", [])

    output = {
        "contract_name": contract_name or "unknown",
        "bytecode_length": len(clean_bytecode) // 2,
        "opcodes": exec_result.get("opcodes", [])[:100] if isinstance(exec_result, dict) else [],
        "control_flow": (
            exec_result.get("control_flow", {}) if isinstance(exec_result, dict) else {}
        ),
        "vulnerabilities": vulnerabilities[:30],
        "gas_analysis": gas_result if isinstance(gas_result, dict) else {},
        "function_selectors": (
            exec_result.get("selectors", []) if isinstance(exec_result, dict) else []
        ),
        "storage_layout": exec_result.get("storage", {}) if isinstance(exec_result, dict) else {},
    }

    ArtifactRegistry.register("analyze_evm_bytecode", output)
    return output


# ============================================================================
# Tool: detect_flash_loan_attack
# ============================================================================


@tool("detect_flash_loan_attack", args_schema=FlashLoanDetectionInput)
@standardize_tool_output
def detect_flash_loan_attack(
    contract_address: str,
    transaction_hash: Optional[str] = None,
    chain: str = "ethereum",
    workspace_dir: str = "/tmp",
) -> str:
    """闪电贷攻击检测 — 识别闪电贷漏洞、价格操纵和DeFi协议攻击向量。
    结合FlashLoanDetector和DeFi漏洞扫描器进行双重检测。"""
    if not _HAS_FLASH_LOAN and not _HAS_DEFI_SCANNER:
        return {"status": "error", "error_details": "Flash loan detection backends not available"}

    flash_findings = []
    defi_findings = []

    if _HAS_FLASH_LOAN:
        detector = FlashLoanDetector()
        try:
            import asyncio

            from src.domain.web3.models import ContractLanguage, ContractModel

            _contract = ContractModel(
                id=contract_address,
                name="target",
                language=ContractLanguage.SOLIDITY,
                source_code={"main.sol": ""},
            )
            _opts = {"transaction_hash": transaction_hash} if transaction_hash else {}
            try:
                _det_result = asyncio.run(detector.detect(_contract, _opts))
                flash_result = (
                    _det_result.__dict__
                    if hasattr(_det_result, "__dict__") and not isinstance(_det_result, dict)
                    else _det_result
                )
            except RuntimeError:
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as _pool:
                    _det_result = _pool.submit(
                        asyncio.run, detector.detect(_contract, _opts)
                    ).result(timeout=60)
                    flash_result = (
                        _det_result.__dict__
                        if hasattr(_det_result, "__dict__") and not isinstance(_det_result, dict)
                        else _det_result
                    )
        except Exception as _e:
            logger.warning("FlashLoanDetector.detect failed: %s", _e)
            flash_result = {}
        if isinstance(flash_result, dict):
            flash_findings = flash_result.get("attacks", flash_result.get("findings", []))
        elif isinstance(flash_result, list):
            flash_findings = flash_result

    if _HAS_DEFI_SCANNER:
        scanner = DeFiVulnerabilityScanner()
        try:
            import asyncio

            from src.domain.web3.models import ContractLanguage, ContractModel

            _defi_contract = ContractModel(
                id=contract_address,
                name="defi_target",
                language=ContractLanguage.SOLIDITY,
                source_code={"main.sol": ""},
            )
            try:
                _defi_raw = asyncio.run(scanner.analyze(_defi_contract))
                defi_result = (
                    _defi_raw.__dict__
                    if hasattr(_defi_raw, "__dict__") and not isinstance(_defi_raw, dict)
                    else _defi_raw
                )
            except RuntimeError:
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as _pool:
                    _defi_raw = _pool.submit(asyncio.run, scanner.analyze(_defi_contract)).result(
                        timeout=60
                    )
                    defi_result = (
                        _defi_raw.__dict__
                        if hasattr(_defi_raw, "__dict__") and not isinstance(_defi_raw, dict)
                        else _defi_raw
                    )
        except Exception as _e:
            logger.warning("DeFiVulnerabilityScanner.analyze failed: %s", _e)
            defi_result = {}
        if isinstance(defi_result, dict):
            defi_findings = defi_result.get("vulnerabilities", [])
        elif isinstance(defi_result, list):
            defi_findings = defi_result

    all_findings = []
    for f in flash_findings[:20]:
        entry = f if isinstance(f, dict) else {"description": str(f)}
        entry["source"] = "flash_loan_detector"
        all_findings.append(entry)
    for f in defi_findings[:20]:
        entry = f if isinstance(f, dict) else {"description": str(f)}
        entry["source"] = "defi_vulnerability_scanner"
        all_findings.append(entry)

    output = {
        "contract_address": contract_address,
        "chain": chain,
        "transaction_hash": transaction_hash,
        "flash_loan_indicators": len(flash_findings),
        "defi_vulnerabilities": len(defi_findings),
        "total_findings": len(all_findings),
        "findings": all_findings,
        "risk_level": "critical" if flash_findings else ("high" if defi_findings else "low"),
    }

    ArtifactRegistry.register("detect_flash_loan_attack", output)
    return output
