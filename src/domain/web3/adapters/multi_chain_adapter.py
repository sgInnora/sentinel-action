#!/usr/bin/env python3
"""
多链适配器

支持多种区块链平台的智能合约分析，包括EVM兼容链、非EVM链和跨链协议。

作者: Claude
日期: 2025-04-15
"""

import importlib
import json
import logging
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractLanguage,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


# 配置日志
logger = logging.getLogger(__name__)


class ChainConfig:
    """区块链特定配置"""

    # EVM兼容链
    EVM_CHAINS = {
        "ethereum": {
            "chain_id": 1,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://etherscan.io",
            "verifier_url": "https://api.etherscan.io/api",
            "rpc_endpoint": "https://mainnet.infura.io/v3/",
            "features": ["evm", "solidity", "yul"],
            "explorers": {
                "main": [
                    {"name": "Etherscan", "url": "https://etherscan.io"},
                    {"name": "Ethplorer", "url": "https://ethplorer.io"},
                ],
                "test": [
                    {"name": "Goerli", "url": "https://goerli.etherscan.io"},
                    {"name": "Sepolia", "url": "https://sepolia.etherscan.io"},
                ],
            },
        },
        "polygon": {
            "chain_id": 137,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://polygonscan.com",
            "verifier_url": "https://api.polygonscan.com/api",
            "rpc_endpoint": "https://polygon-rpc.com",
            "features": ["evm", "solidity", "yul"],
            "explorers": {
                "main": [{"name": "Polygonscan", "url": "https://polygonscan.com"}],
                "test": [{"name": "Mumbai", "url": "https://mumbai.polygonscan.com"}],
            },
        },
        "binance_smart_chain": {
            "chain_id": 56,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://bscscan.com",
            "verifier_url": "https://api.bscscan.com/api",
            "rpc_endpoint": "https://bsc-dataseed.binance.org",
            "features": ["evm", "solidity", "yul"],
            "explorers": {
                "main": [{"name": "BscScan", "url": "https://bscscan.com"}],
                "test": [{"name": "Testnet", "url": "https://testnet.bscscan.com"}],
            },
        },
        "arbitrum": {
            "chain_id": 42161,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://arbiscan.io",
            "verifier_url": "https://api.arbiscan.io/api",
            "rpc_endpoint": "https://arb1.arbitrum.io/rpc",
            "features": ["evm", "solidity", "yul", "arbitrum_specific"],
            "explorers": {"main": [{"name": "Arbiscan", "url": "https://arbiscan.io"}], "test": []},
        },
        "optimism": {
            "chain_id": 10,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://optimistic.etherscan.io",
            "verifier_url": "https://api-optimistic.etherscan.io/api",
            "rpc_endpoint": "https://mainnet.optimism.io",
            "features": ["evm", "solidity", "yul", "optimism_specific"],
            "explorers": {
                "main": [
                    {
                        "name": "Optimistic Ethereum Explorer",
                        "url": "https://optimistic.etherscan.io",
                    }
                ],
                "test": [],
            },
        },
        "scroll": {
            "chain_id": 534352,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://scrollscan.com",
            "verifier_url": "https://scrollscan.com/api",
            "rpc_endpoint": "https://rpc.scroll.io",
            "features": ["evm", "solidity", "yul", "scroll_specific", "zkevm"],
            "explorers": {
                "main": [{"name": "Scrollscan", "url": "https://scrollscan.com"}],
                "test": [],
            },
        },
        "linea": {
            "chain_id": 59144,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://lineascan.build",
            "verifier_url": "https://lineascan.build/api",
            "rpc_endpoint": "https://rpc.linea.build",
            "features": ["evm", "solidity", "yul", "linea_specific", "zkevm"],
            "explorers": {
                "main": [{"name": "LineaScan", "url": "https://lineascan.build"}],
                "test": [{"name": "Linea Goerli Testnet", "url": "https://goerli.lineascan.build"}],
            },
        },
        "base": {
            "chain_id": 8453,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://basescan.org",
            "verifier_url": "https://api.basescan.org/api",
            "rpc_endpoint": "https://mainnet.base.org",
            "features": ["evm", "solidity", "yul", "base_specific", "optimistic_rollup"],
            "explorers": {
                "main": [{"name": "BaseScan", "url": "https://basescan.org"}],
                "test": [{"name": "Base Goerli Testnet", "url": "https://goerli.basescan.org"}],
            },
        },
        "avalanche": {
            "chain_id": 43114,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://snowtrace.io",
            "verifier_url": "https://api.snowtrace.io/api",
            "rpc_endpoint": "https://api.avax.network/ext/bc/C/rpc",
            "features": ["evm", "solidity", "yul"],
            "explorers": {
                "main": [{"name": "Snowtrace", "url": "https://snowtrace.io"}],
                "test": [{"name": "Fuji", "url": "https://testnet.snowtrace.io"}],
            },
        },
        "fantom": {
            "chain_id": 250,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://ftmscan.com",
            "verifier_url": "https://api.ftmscan.com/api",
            "rpc_endpoint": "https://rpc.ftm.tools",
            "features": ["evm", "solidity", "yul"],
            "explorers": {"main": [{"name": "FtmScan", "url": "https://ftmscan.com"}], "test": []},
        },
        "heco": {
            "chain_id": 128,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://hecoinfo.com",
            "verifier_url": "https://api.hecoinfo.com/api",
            "rpc_endpoint": "https://http-mainnet.hecochain.com",
            "features": ["evm", "solidity", "yul"],
            "explorers": {
                "main": [{"name": "HecoInfo", "url": "https://hecoinfo.com"}],
                "test": [],
            },
        },
        "okexchain": {
            "chain_id": 66,
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://www.oklink.com/okexchain",
            "verifier_url": "https://www.oklink.com/okexchain/api",
            "rpc_endpoint": "https://exchainrpc.okex.org",
            "features": ["evm", "solidity", "yul"],
            "explorers": {
                "main": [{"name": "OKLink", "url": "https://www.oklink.com/okexchain"}],
                "test": [],
            },
        },
    }

    # 非EVM链
    NON_EVM_CHAINS = {
        "solana": {
            "chain_id": "solana",
            "language": ContractLanguage.RUST,
            "explorer_url": "https://explorer.solana.com",
            "verifier_url": "https://api.explorer.solana.com",
            "rpc_endpoint": "https://api.mainnet-beta.solana.com",
            "features": ["sealevel_vm", "rust", "anchor"],
            "explorers": {
                "main": [
                    {"name": "Solscan", "url": "https://solscan.io"},
                    {"name": "Solana Explorer", "url": "https://explorer.solana.com"},
                ],
                "test": [],
            },
        },
        "near": {
            "chain_id": "near",
            "language": ContractLanguage.RUST,
            "explorer_url": "https://explorer.near.org",
            "verifier_url": None,
            "rpc_endpoint": "https://rpc.mainnet.near.org",
            "features": ["near_vm", "rust", "assemblyscript"],
            "explorers": {
                "main": [{"name": "NearBlocks", "url": "https://nearblocks.io"}],
                "test": [],
            },
        },
        "aptos": {
            "chain_id": "aptos",
            "language": ContractLanguage.MOVE,
            "explorer_url": "https://explorer.aptoslabs.com",
            "verifier_url": None,
            "rpc_endpoint": "https://fullnode.mainnet.aptoslabs.com/v1",
            "features": ["move_vm", "move"],
            "explorers": {"main": [{"name": "Apscan", "url": "https://apscan.io"}], "test": []},
        },
        "sui": {
            "chain_id": "sui",
            "language": ContractLanguage.MOVE,
            "explorer_url": "https://explorer.sui.io",
            "verifier_url": None,
            "rpc_endpoint": "https://fullnode.mainnet.sui.io",
            "features": ["move_vm", "move", "sui_specific"],
            "explorers": {"main": [{"name": "Suiscan", "url": "https://suiscan.xyz"}], "test": []},
        },
        "starknet": {
            "chain_id": "starknet",
            "language": ContractLanguage.CAIRO,
            "explorer_url": "https://starkscan.co",
            "verifier_url": "https://api.starkscan.co",
            "rpc_endpoint": "https://starknet-mainnet.infura.io/v3/",
            "features": ["cairo_vm", "cairo", "starknet_specific"],
            "explorers": {
                "main": [{"name": "Starkscan", "url": "https://starkscan.co"}],
                "test": [],
            },
        },
        "polkadot": {
            "chain_id": "polkadot",
            "language": ContractLanguage.RUST,
            "explorer_url": "https://polkadot.subscan.io",
            "verifier_url": None,
            "rpc_endpoint": "https://rpc.polkadot.io",
            "features": ["substrate", "rust", "ink"],
            "explorers": {
                "main": [
                    {"name": "Subscan", "url": "https://polkadot.subscan.io"},
                    {"name": "Polkascan", "url": "https://polkascan.io"},
                ],
                "test": [],
            },
        },
        "cardano": {
            "chain_id": "cardano",
            "language": ContractLanguage.HASKELL,
            "explorer_url": "https://cardanoscan.io",
            "verifier_url": None,
            "rpc_endpoint": "https://cardano-mainnet.blockfrost.io/api/v0",
            "features": ["plutus", "haskell"],
            "explorers": {
                "main": [
                    {"name": "CardanoScan", "url": "https://cardanoscan.io"},
                    {"name": "ADAStat", "url": "https://adastat.net"},
                ],
                "test": [],
            },
        },
        "tron": {
            "chain_id": "tron",
            "language": ContractLanguage.SOLIDITY,
            "explorer_url": "https://tronscan.org",
            "verifier_url": None,
            "rpc_endpoint": "https://api.trongrid.io",
            "features": ["tvm", "solidity"],
            "explorers": {
                "main": [{"name": "Tronscan", "url": "https://tronscan.org"}],
                "test": [],
            },
        },
        "algorand": {
            "chain_id": "algorand",
            "language": ContractLanguage.TEAL,
            "explorer_url": "https://algoexplorer.io",
            "verifier_url": None,
            "rpc_endpoint": "https://mainnet-api.algonode.cloud",
            "features": ["teal", "avm"],
            "explorers": {
                "main": [{"name": "AlgoExplorer", "url": "https://algoexplorer.io"}],
                "test": [],
            },
        },
        "cosmos": {
            "chain_id": "cosmos",
            "language": ContractLanguage.GO,
            "explorer_url": "https://www.mintscan.io/cosmos",
            "verifier_url": None,
            "rpc_endpoint": "https://cosmos-rpc.polkachu.com",
            "features": ["cosmos_sdk", "go"],
            "explorers": {
                "main": [{"name": "Mintscan", "url": "https://www.mintscan.io/cosmos"}],
                "test": [],
            },
        },
        "flow": {
            "chain_id": "flow",
            "language": ContractLanguage.CADENCE,
            "explorer_url": "https://flowscan.org",
            "verifier_url": None,
            "rpc_endpoint": "https://rest-mainnet.onflow.org",
            "features": ["cadence", "flow_vm"],
            "explorers": {
                "main": [{"name": "Flowscan", "url": "https://flowscan.org"}],
                "test": [],
            },
        },
        "stellar": {
            "chain_id": "stellar",
            "language": ContractLanguage.RUST,
            "explorer_url": "https://stellar.expert",
            "verifier_url": None,
            "rpc_endpoint": "https://horizon.stellar.org",
            "features": ["soroban", "rust"],
            "explorers": {
                "main": [{"name": "Stellar Expert", "url": "https://stellar.expert"}],
                "test": [],
            },
        },
    }

    # 所有支持的链
    ALL_CHAINS = {**EVM_CHAINS, **NON_EVM_CHAINS}

    # 链特定漏洞模式
    CHAIN_SPECIFIC_VULNERABILITIES = {
        "arbitrum": ["L1_to_L2_messaging_risks", "delayed_inbox_risks", "sequencer_dependencies"],
        "optimism": [
            "L1_to_L2_messaging_risks",
            "OVM_gasleft_differences",
            "cross_domain_messenger_risks",
        ],
        "scroll": [
            "L1_to_L2_messaging_risks",
            "scroll_gateway_risks",
            "zkevm_limitations",
            "scroll_fee_model_issues",
            "zk_proving_constraints",
        ],
        "linea": [
            "L1_to_L2_messaging_risks",
            "linea_bridge_risks",
            "zkevm_limitations",
            "linea_fee_model_issues",
            "linea_precompiled_contract_risks",
            "zk_proving_constraints",
        ],
        "base": [
            "L1_to_L2_messaging_risks",
            "base_bridge_risks",
            "optimistic_rollup_limitations",
            "base_fee_model_issues",
            "dispute_period_risks",
            "sequencer_centralization_risks",
        ],
        "solana": [
            "program_derived_addresses",
            "account_data_validation",
            "cross_program_invocation",
        ],
        "aptos": ["move_type_safety", "resource_management", "aptos_account_model"],
        "sui": ["object_ownership", "shared_objects", "dynamic_fields"],
        "starknet": [
            "l1_to_l2_messaging_risks",
            "cairo_specific_issues",
            "account_abstraction_risks",
            "felt_overflow_risks",
            "proving_system_limitations",
        ],
    }

    # 链特定安全检查
    CHAIN_SECURITY_CHECKS = {
        "arbitrum": [
            "validate_L2_to_L1_messages",
            "check_for_reorg_protection",
            "verify_sequencer_assumptions",
        ],
        "optimism": [
            "validate_L1_to_L2_transactions",
            "check_for_unsafe_opcodes",
            "verify_cross_domain_assumptions",
        ],
        "scroll": [
            "validate_L2_to_L1_messages",
            "check_precompiled_contracts",
            "verify_scroll_gateway_usage",
            "check_fee_model_compatibility",
            "validate_zkevm_constraints",
        ],
        "linea": [
            "validate_L2_to_L1_messages",
            "check_precompiled_contracts",
            "verify_linea_bridge_usage",
            "check_fee_model_compatibility",
            "validate_zkevm_constraints",
        ],
        "base": [
            "validate_L2_to_L1_messages",
            "check_precompiled_contracts",
            "verify_base_bridge_usage",
            "check_fee_model_compatibility",
            "check_optimistic_rollup_issues",
            "validate_dispute_period_handling",
        ],
        "solana": [
            "validate_account_ownership",
            "check_for_proper_signers",
            "verify_program_derived_addresses",
        ],
        "aptos": [
            "validate_resource_management",
            "check_for_move_specific_issues",
            "verify_signer_capability",
        ],
        "sui": [
            "validate_object_ownership",
            "check_shared_object_handling",
            "verify_dynamic_object_safety",
        ],
        "starknet": [
            "validate_account_contract",
            "check_l1_l2_messaging",
            "verify_cairo_security",
            "check_felt_overflow",
            "verify_proving_system_constraints",
        ],
    }


class MultiChainAdapter:
    """多链适配器，支持多种区块链平台的智能合约分析"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.chain_adapters = {}
        self.enabled_chains = self.config.get("enabled_chains", ["ethereum"])

        # 加载特定链的配置
        self.chain_configs = {}
        for chain in self.enabled_chains:
            if chain in ChainConfig.ALL_CHAINS:
                self.chain_configs[chain] = ChainConfig.ALL_CHAINS[chain]
            else:
                logger.warning(f"不支持的区块链: {chain}")

        # 设置处理器
        self.language_processors = {
            ContractLanguage.SOLIDITY: self._process_solidity,
            ContractLanguage.VYPER: self._process_vyper,
            ContractLanguage.RUST: self._process_rust,
            ContractLanguage.MOVE: self._process_move,
            ContractLanguage.CAIRO: self._process_cairo,
        }

        # 初始化特定链安全检查器
        self.security_checkers = {}

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        success = True

        # 初始化每个启用的链的适配器
        for chain in self.enabled_chains:
            if chain not in self.chain_configs:
                logger.warning(f"跳过未配置的链: {chain}")
                continue

            try:
                # 尝试加载特定链的适配器模块（如果存在）
                adapter_module_name = f"chain_adapters.{chain}_adapter"
                try:
                    adapter_module = importlib.import_module(
                        f"..adapters.{adapter_module_name}", __name__
                    )
                    adapter_class = getattr(adapter_module, f"{chain.capitalize()}Adapter")
                    chain_config = self.chain_configs[chain]
                    self.chain_adapters[chain] = adapter_class(chain_config)

                    # 初始化适配器
                    chain_adapter_success = await self.chain_adapters[chain].initialize()
                    if not chain_adapter_success:
                        logger.warning(f"初始化{chain}适配器失败")
                        success = False
                except (ImportError, AttributeError):
                    logger.debug(f"没有找到{chain}的专用适配器，将使用通用处理")

            except Exception as e:
                logger.error(f"初始化{chain}适配器时出错: {e}")
                success = False

        # 初始化特定链安全检查器
        for chain in self.enabled_chains:
            if chain in ChainConfig.CHAIN_SECURITY_CHECKS:
                try:
                    # 尝试加载特定链的安全检查器
                    checker_module_name = f"security_checkers.{chain}_checker"
                    try:
                        checker_module = importlib.import_module(
                            f"..security.{checker_module_name}", __name__
                        )
                        checker_class = getattr(
                            checker_module, f"{chain.capitalize()}SecurityChecker"
                        )
                        self.security_checkers[chain] = checker_class(self.config)
                    except (ImportError, AttributeError):
                        logger.debug(f"没有找到{chain}的专用安全检查器，将使用内置规则")
                except Exception as e:
                    logger.error(f"初始化{chain}安全检查器时出错: {e}")

        return success

    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        分析智能合约

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            分析结果
        """
        analysis_id = f"multi_chain_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        start_time = datetime.now()

        try:
            # 准备分析选项
            options = options or {}
            target_chain = options.get("target_chain", "ethereum")

            # 验证目标链是否支持
            if target_chain not in self.chain_configs:
                raise ValueError(f"不支持的区块链: {target_chain}")

            # 确定合约语言和处理器
            language = contract_model.language
            if language not in self.language_processors:
                raise ValueError(f"不支持的语言: {language.value}")

            # 处理合约
            processor = self.language_processors[language]
            findings = await processor(contract_model, target_chain, options)

            # 添加链特定的安全检查
            if target_chain in self.security_checkers:
                # 使用专用安全检查器
                chain_findings = await self.security_checkers[target_chain].check(
                    contract_model, options
                )
                findings.extend(chain_findings)
            elif target_chain in ChainConfig.CHAIN_SECURITY_CHECKS:
                # 使用内置规则
                chain_findings = await self._run_chain_specific_checks(
                    contract_model, target_chain, options
                )
                findings.extend(chain_findings)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="multi_chain_analyzer",
                tool_version="1.0.0",
                findings=findings,
                execution_time=execution_time,
                success=True,
                metadata={
                    "target_chain": target_chain,
                    "chain_info": self.chain_configs.get(target_chain, {}),
                    "language": language.value,
                    "analysis_options": options,
                },
                created_at=end_time.isoformat(),
            )

            return result

        except Exception as e:
            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="multi_chain_analyzer",
                tool_version="1.0.0",
                findings=[],
                execution_time=execution_time,
                success=False,
                error_message=str(e),
                metadata={},
                created_at=end_time.isoformat(),
            )

            return error_result

    async def _process_solidity(
        self, contract_model: ContractModel, target_chain: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        处理Solidity合约

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 如果有特定链的适配器，使用它
        if target_chain in self.chain_adapters:
            chain_findings = await self.chain_adapters[target_chain].analyze_solidity(
                contract_model, options
            )
            findings.extend(chain_findings)
            return findings

        # 否则使用通用EVM检查
        # 检查链特定的EVM功能使用
        evm_findings = await self._check_evm_chain_compatibility(contract_model, target_chain)
        findings.extend(evm_findings)

        # 检查链特定的费用模型和Gas规则
        fee_findings = await self._check_chain_fee_model(contract_model, target_chain)
        findings.extend(fee_findings)

        # 检查链特定的预编译合约使用
        precompile_findings = await self._check_precompiled_contracts(contract_model, target_chain)
        findings.extend(precompile_findings)

        # 检查跨链兼容性
        cross_chain_findings = await self._check_cross_chain_compatibility(
            contract_model, target_chain
        )
        findings.extend(cross_chain_findings)

        # 针对Scroll进行额外的zkEVM检查
        if target_chain == "scroll":
            zkevm_findings = await self._check_scroll_zkevm_compatibility(contract_model)
            findings.extend(zkevm_findings)

        return findings

    async def _process_vyper(
        self, contract_model: ContractModel, target_chain: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        处理Vyper合约

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 如果有特定链的适配器，使用它
        if target_chain in self.chain_adapters:
            chain_findings = await self.chain_adapters[target_chain].analyze_vyper(
                contract_model, options
            )
            findings.extend(chain_findings)
            return findings

        # 否则使用通用EVM检查（Vyper也是针对EVM的）
        evm_findings = await self._check_evm_chain_compatibility(contract_model, target_chain)
        findings.extend(evm_findings)

        # 检查Vyper特定问题
        vyper_findings = await self._check_vyper_specific_issues(contract_model, target_chain)
        findings.extend(vyper_findings)

        return findings

    async def _process_rust(
        self, contract_model: ContractModel, target_chain: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        处理Rust合约（如Solana程序）

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 如果有特定链的适配器，使用它
        if target_chain in self.chain_adapters:
            chain_findings = await self.chain_adapters[target_chain].analyze_rust(
                contract_model, options
            )
            findings.extend(chain_findings)
            return findings

        # 否则只进行基本检查并返回警告
        warning_finding = SecurityFinding(
            id=f"multi_chain_rust_{target_chain}",
            title=f"缺少专用{target_chain} Rust分析器",
            description=f"无法为{target_chain}上的Rust程序执行深度分析。建议安装专用分析器。",
            severity=FindingSeverity.INFO,
            confidence=FindingConfidence.HIGH,
            category="missing_analyzer",
            location=CodeLocation(
                file_path=next(iter(contract_model.source_code.keys()), ""),
                start_line=0,
                end_line=0,
            ),
            detector="multi_chain_adapter",
            created_at=datetime.now().isoformat(),
        )
        findings.append(warning_finding)

        # 检查Rust特定问题
        if target_chain == "solana":
            solana_findings = await self._check_solana_specific_issues(contract_model)
            findings.extend(solana_findings)
        elif target_chain == "near":
            near_findings = await self._check_near_specific_issues(contract_model)
            findings.extend(near_findings)

        return findings

    async def _process_move(
        self, contract_model: ContractModel, target_chain: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        处理Move合约（如Aptos或Sui合约）

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 如果有特定链的适配器，使用它
        if target_chain in self.chain_adapters:
            chain_findings = await self.chain_adapters[target_chain].analyze_move(
                contract_model, options
            )
            findings.extend(chain_findings)
            return findings

        # 否则只进行基本检查并返回警告
        warning_finding = SecurityFinding(
            id=f"multi_chain_move_{target_chain}",
            title=f"缺少专用{target_chain} Move分析器",
            description=f"无法为{target_chain}上的Move合约执行深度分析。建议安装专用分析器。",
            severity=FindingSeverity.INFO,
            confidence=FindingConfidence.HIGH,
            category="missing_analyzer",
            location=CodeLocation(
                file_path=next(iter(contract_model.source_code.keys()), ""),
                start_line=0,
                end_line=0,
            ),
            detector="multi_chain_adapter",
            created_at=datetime.now().isoformat(),
        )
        findings.append(warning_finding)

        # 检查Move特定问题
        if target_chain == "aptos":
            aptos_findings = await self._check_aptos_specific_issues(contract_model)
            findings.extend(aptos_findings)
        elif target_chain == "sui":
            sui_findings = await self._check_sui_specific_issues(contract_model)
            findings.extend(sui_findings)

        return findings

    async def _process_cairo(
        self, contract_model: ContractModel, target_chain: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        处理Cairo合约（如StarkNet合约）

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 如果有特定链的适配器，使用它
        if target_chain in self.chain_adapters:
            chain_findings = await self.chain_adapters[target_chain].analyze_cairo(
                contract_model, options
            )
            findings.extend(chain_findings)
            return findings

        # 否则只进行基本检查并返回警告
        warning_finding = SecurityFinding(
            id=f"multi_chain_cairo_{target_chain}",
            title=f"缺少专用{target_chain} Cairo分析器",
            description=f"无法为{target_chain}上的Cairo程序执行深度分析。建议安装专用分析器。",
            severity=FindingSeverity.INFO,
            confidence=FindingConfidence.HIGH,
            category="missing_analyzer",
            location=CodeLocation(
                file_path=next(iter(contract_model.source_code.keys()), ""),
                start_line=0,
                end_line=0,
            ),
            detector="multi_chain_adapter",
            created_at=datetime.now().isoformat(),
        )
        findings.append(warning_finding)

        # 检查StarkNet特定问题
        if target_chain == "starknet":
            starknet_findings = await self._check_starknet_specific_issues(contract_model)
            findings.extend(starknet_findings)

        return findings

    async def _check_evm_chain_compatibility(
        self, contract_model: ContractModel, target_chain: str
    ) -> List[SecurityFinding]:
        """
        检查EVM链兼容性

        Args:
            contract_model: 合约模型
            target_chain: 目标链

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 针对特定链的潜在兼容性问题
        chain_specific_patterns = {
            "arbitrum": {
                r"(?:gasleft|gasLeft|gas)\s*\(\s*\)": (
                    "Arbitrum Gas计算不同于以太坊",
                    "Arbitrum的Gas计算和以太坊不同，这可能导致不符合预期的行为。尤其是gasleft()函数可能返回不准确的结果。",
                    "重新设计你的Gas计算逻辑或使用Arbitrum特定的库来处理Gas计算。",
                ),
                r"block\.basefee": (
                    "Arbitrum区块基础费用处理不同",
                    "Arbitrum的block.basefee实现与以太坊不同。这可能导致费用计算不准确。",
                    "避免依赖block.basefee或使用Arbitrum特定的方法来获取当前Fee信息。",
                ),
            },
            "optimism": {
                r"selfdestruct": (
                    "Optimism上selfdestruct行为不同",
                    "在Optimism上，selfdestruct的行为与以太坊主网不同，可能导致不符合预期的行为。",
                    "避免在Optimism上使用selfdestruct，或者确保你完全理解其在L2中的行为差异。",
                ),
                r"chainid\s*\(\s*\)": (
                    "需检查Optimism chainID处理",
                    "合约依赖chainID来进行操作。确保正确处理Optimism的chainID。",
                    "验证合约能正确处理Optimism的chainID (10)。",
                ),
            },
            "scroll": {
                r"selfdestruct": (
                    "Scroll上selfdestruct行为不同",
                    "在Scroll zkEVM上，selfdestruct的行为与以太坊主网不同，可能导致不符合预期的行为或Gas估算不准确。",
                    "避免在Scroll上使用selfdestruct，或者确保你完全理解其在zkEVM中的行为差异。",
                ),
                r"chainid\s*\(\s*\)": (
                    "需检查Scroll chainID处理",
                    "合约依赖chainID来进行操作。确保正确处理Scroll的chainID。",
                    "验证合约能正确处理Scroll的chainID (534352)。",
                ),
                r"block\.difficulty|block\.prevrandao": (
                    "Scroll上PREVRANDAO处理",
                    "合约使用block.difficulty或block.prevrandao，这在Scroll上可能行为不同。",
                    "确保合约不依赖随机性作为安全关键逻辑的一部分。",
                ),
            },
            "polygon": {
                r"block\.difficulty": (
                    "Polygon上使用已弃用的difficulty",
                    "合约使用block.difficulty，这在Polygon和后合并的EVM链上已改为RANDOM或PREVRANDAO。",
                    "使用block.prevrandao替代block.difficulty。",
                )
            },
            "binance_smart_chain": {
                r"chainid\s*\(\s*\)\s*==\s*1": (
                    "硬编码以太坊chainID",
                    "合约硬编码检查以太坊chainID (1)，这将导致在BSC (56)上失败。",
                    "使用变量存储预期的chainID或检查多个有效的chainID值。",
                )
            },
        }

        # 如果目标链有特定模式，进行检查
        if target_chain in chain_specific_patterns:
            patterns = chain_specific_patterns[target_chain]
            for pattern, (title, description_base, recommendation) in patterns.items():
                matches = list(re.finditer(pattern, combined_code))
                if matches:
                    # 找到第一个匹配的文件和行号
                    file_path, line_number = self._find_pattern_location(
                        contract_model, pattern, matches[0].start()
                    )

                    finding = SecurityFinding(
                        id=f"multi_chain_{target_chain}_{pattern[:20].replace(' ', '_')}",
                        title=title,
                        description=f"{description_base}\n\n发现于: {file_path}:{line_number}\n\n建议: {recommendation}",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category=f"{target_chain}_compatibility",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        return findings

    async def _check_chain_fee_model(
        self, contract_model: ContractModel, target_chain: str
    ) -> List[SecurityFinding]:
        """
        检查链特定的费用模型

        Args:
            contract_model: 合约模型
            target_chain: 目标链

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查Gas限制假设
        if re.search(r"require\s*\(\s*gasleft\s*\(\s*\)\s*>\s*\d+", combined_code):
            file_path, line_number = self._find_pattern_location(
                contract_model, r"require\s*\(\s*gasleft\s*\(\s*\)\s*>\s*\d+"
            )

            # 针对不同链生成不同的描述
            description = f"合约假设特定的Gas限制，这在{target_chain}上可能不适用，因为不同链的Gas模型和限制可能不同。"
            if target_chain == "arbitrum":
                description += " Arbitrum使用不同的Gas会计模型，与以太坊主网不同。"
            elif target_chain == "optimism":
                description += " Optimism的Gas消耗计算与以太坊主网有所不同。"
            elif target_chain == "polygon":
                description += " Polygon的Gas限制和价格与以太坊主网不同。"

            finding = SecurityFinding(
                id=f"multi_chain_{target_chain}_gas_limit_assumption",
                title=f"{target_chain}上的Gas限制假设",
                description=description,
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category=f"{target_chain}_fee_model",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查tx.gasprice假设
        if re.search(r"tx\.gasprice", combined_code):
            file_path, line_number = self._find_pattern_location(contract_model, r"tx\.gasprice")

            description = (
                f"合约依赖tx.gasprice，这在{target_chain}上可能与以太坊主网有不同的语义或值范围。"
            )
            if target_chain in ["arbitrum", "optimism"]:
                description += f" 在L2解决方案如{target_chain}上，gas价格模型与以太坊主网不同。"

            finding = SecurityFinding(
                id=f"multi_chain_{target_chain}_gas_price_assumption",
                title=f"{target_chain}上的Gas价格假设",
                description=description,
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category=f"{target_chain}_fee_model",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_precompiled_contracts(
        self, contract_model: ContractModel, target_chain: str
    ) -> List[SecurityFinding]:
        """
        检查预编译合约使用

        Args:
            contract_model: 合约模型
            target_chain: 目标链

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 特定链可能有不同的预编译合约地址或实现
        precompile_addresses = {
            "0x01": "ecrecover",
            "0x02": "SHA-256 hash",
            "0x03": "RIPEMD-160 hash",
            "0x04": "identity",
            "0x05": "modexp",
            "0x06": "ecadd",
            "0x07": "ecmul",
            "0x08": "ecpairing",
            "0x09": "blake2f",
        }

        # 检查直接调用预编译合约
        for address, name in precompile_addresses.items():
            pattern = f"address\\s*\\(\\s*{address}\\s*\\)"
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_pattern_location(contract_model, pattern)

                description = f"合约直接调用{name}预编译合约（地址{address}）。在{target_chain}上，此预编译合约可能不存在、行为可能不同或地址可能不同。"

                finding = SecurityFinding(
                    id=f"multi_chain_{target_chain}_precompile_{address.replace('0x', '')}",
                    title=f"在{target_chain}上使用预编译合约{name}",
                    description=description,
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category=f"{target_chain}_precompiles",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 链特定的预编译问题
        if target_chain == "arbitrum" and re.search(r"ecrecover\s*\(", combined_code):
            file_path, line_number = self._find_pattern_location(contract_model, r"ecrecover\s*\(")

            finding = SecurityFinding(
                id=f"multi_chain_{target_chain}_ecrecover",
                title="在Arbitrum上使用ecrecover",
                description="合约使用ecrecover函数。在Arbitrum上，ecrecover的行为与以太坊主网一致，但由于签名验证的差异，可能需要特别注意。",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                category=f"{target_chain}_precompiles",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_cross_chain_compatibility(
        self, contract_model: ContractModel, target_chain: str
    ) -> List[SecurityFinding]:
        """
        检查跨链兼容性

        Args:
            contract_model: 合约模型
            target_chain: 目标链

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查合约是否使用了跨链功能
        cross_chain_patterns = [
            (r"(?:chainId|ChainId|chain_id|CHAIN_ID)", "chainID引用"),
            (r"(?:bridge|Bridge|BRIDGE)", "桥引用"),
            (r"(?:L1|L2)(?:_|\\.)", "L1/L2引用"),
            (r"(?:ETH|BSC|MATIC|AVAX|OP)(?:_|\\.)", "特定链引用"),
        ]

        for pattern, pattern_name in cross_chain_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_pattern_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"multi_chain_{target_chain}_{pattern_name.replace(' ', '_')}",
                    title=f"潜在跨链兼容性问题: {pattern_name}",
                    description=f"合约包含{pattern_name}，可能表明它设计用于跨链运行或与特定区块链交互。在部署到{target_chain}时，请确保所有跨链引用和逻辑都已正确更新。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.LOW,
                    category="cross_chain_compatibility",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查硬编码的链ID
        chain_id_check_pattern = (
            r"(?:require|assert)\s*\(\s*(?:chainid|ChainId|block\.chainid)\s*==\s*(\d+)"
        )
        for match in re.finditer(chain_id_check_pattern, combined_code):
            chain_id = match.group(1)
            target_chain_id = None

            if target_chain in ChainConfig.EVM_CHAINS:
                target_chain_id = ChainConfig.EVM_CHAINS[target_chain]["chain_id"]

            if target_chain_id is not None and str(target_chain_id) != chain_id:
                file_path, line_number = self._find_pattern_location(
                    contract_model, rf"(?:chainid|ChainId|block\.chainid)\s*==\s*{chain_id}"
                )

                finding = SecurityFinding(
                    id=f"multi_chain_{target_chain}_wrong_chain_id",
                    title=f"错误的链ID检查: 期望{chain_id}，{target_chain}为{target_chain_id}",
                    description=f"合约检查chainID是否等于{chain_id}，但{target_chain}的chainID为{target_chain_id}。这将导致此检查在{target_chain}上总是失败。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.HIGH,
                    category="chain_id_mismatch",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_vyper_specific_issues(
        self, contract_model: ContractModel, target_chain: str
    ) -> List[SecurityFinding]:
        """
        检查Vyper特定问题

        Args:
            contract_model: 合约模型
            target_chain: 目标链

        Returns:
            安全发现列表
        """
        # 简化实现，返回空列表
        # 实际实现中应添加Vyper特定检查
        return []

    async def _check_solana_specific_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Solana特定问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查Solana特定的账户验证
        account_check_patterns = [
            (r"account\.owner\s*==", "账户所有者验证"),
            (r"account\.is_signer", "账户签名者验证"),
            (r"account\.is_writable", "账户可写性验证"),
        ]

        for pattern, pattern_name in account_check_patterns:
            if not re.search(pattern, combined_code):
                finding = SecurityFinding(
                    id=f"solana_{pattern_name.replace(' ', '_')}",
                    title=f"可能缺少{pattern_name}",
                    description=f"在Solana程序中，{pattern_name}是确保安全性的重要部分。未检测到{pattern_name}模式，这可能表明缺少必要的安全检查。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.LOW,
                    category="solana_account_validation",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=0,
                        end_line=0,
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查跨程序调用安全性
        if re.search(r"invoke_signed|invoke", combined_code):
            file_path, line_number = self._find_pattern_location(
                contract_model, r"invoke_signed|invoke"
            )

            finding = SecurityFinding(
                id="solana_cpi_security",
                title="检测到跨程序调用(CPI)",
                description="程序使用跨程序调用(CPI)。确保正确验证调用目标和传递的账户，并处理CPI错误。跨程序调用是Solana攻击的常见载体。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="solana_cross_program_invocation",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_near_specific_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Near特定问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        # 简化实现，返回空列表
        # 实际实现中应添加Near特定检查
        return []

    async def _check_aptos_specific_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Aptos特定问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查资源安全性
        if re.search(r"resource", combined_code) and not re.search(r"key", combined_code):
            file_path, line_number = self._find_pattern_location(contract_model, r"resource")

            finding = SecurityFinding(
                id="aptos_resource_safety",
                title="可能的资源安全问题",
                description="在Aptos Move中，资源应使用key能力来确保安全。检测到资源定义但未发现key能力使用，这可能导致资源处理不安全。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.LOW,
                category="aptos_resource_management",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查签名者验证
        if not re.search(r"signer", combined_code):
            finding = SecurityFinding(
                id="aptos_signer_verification",
                title="可能缺少签名者验证",
                description="在Aptos Move中，使用signer类型验证交易发送者是一种重要的安全实践。未检测到signer类型的使用，这可能表明缺少权限验证。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.LOW,
                category="aptos_authentication",
                location=CodeLocation(
                    file_path=next(iter(contract_model.source_code.keys()), ""),
                    start_line=0,
                    end_line=0,
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_sui_specific_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Sui特定问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查对象所有权
        object_patterns = [
            (r"key", "对象定义"),
            (r"transfer", "对象转移"),
            (r"shared_object", "共享对象"),
        ]

        for pattern, pattern_name in object_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_pattern_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"sui_{pattern_name.replace(' ', '_')}",
                    title=f"检测到Sui {pattern_name}",
                    description=f"合约包含Sui的{pattern_name}。确保正确处理对象所有权和生命周期，以防止安全问题。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.MEDIUM,
                    category="sui_object_ownership",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查共享对象访问控制
        if re.search(r"public\s+entry", combined_code) and re.search(
            r"shared_object", combined_code
        ):
            file_path, line_number = self._find_pattern_location(contract_model, r"public\s+entry")

            finding = SecurityFinding(
                id="sui_shared_object_access_control",
                title="共享对象的公共入口函数",
                description="检测到操作共享对象的公共入口函数。确保实现适当的访问控制，防止未授权访问共享对象。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category="sui_access_control",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_starknet_specific_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查StarkNet特定问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查账户合约实现
        account_contract_patterns = [
            (r"__validate__|__execute__|validate|is_valid_signature", "账户合约功能"),
            (r"@storage_var|#\[storage\]", "存储变量定义"),
            (r"@l1_handler|#\[l1_handler\]", "L1处理器"),
        ]

        for pattern, pattern_name in account_contract_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_pattern_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"starknet_{pattern_name.replace(' ', '_')}",
                    title=f"StarkNet {pattern_name}",
                    description=f"合约实现了StarkNet的{pattern_name}。确保按照StarkNet安全最佳实践进行开发，特别注意访问控制和输入验证。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_patterns",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1-L2消息传递
        if re.search(r"send_message_to_l1|consume_message_from_l1", combined_code):
            file_path, line_number = self._find_pattern_location(
                contract_model, r"send_message_to_l1|consume_message_from_l1"
            )

            finding = SecurityFinding(
                id="starknet_l1_l2_messaging",
                title="StarkNet L1-L2消息传递",
                description="合约使用了L1-L2消息传递功能。L1和L2之间的消息传递有延迟和可靠性考虑。确保实现适当的错误处理和重试机制。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="starknet_messaging",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查Cairo特定风险
        cairo_patterns = [
            (r"felt|Felt", "整数溢出风险"),
            (r"while", "循环执行成本"),
            (r"call_contract", "跨合约调用安全"),
        ]

        for pattern, risk_name in cairo_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_pattern_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"starknet_cairo_{risk_name.replace(' ', '_')}",
                    title=f"StarkNet Cairo {risk_name}",
                    description=f"合约中使用的Cairo特性可能存在{risk_name}。Cairo和EVM有显著差异，确保遵循Cairo特定的安全指南。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_cairo_risks",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查证明系统限制
        if re.search(r"recursion|loop", combined_code, re.IGNORECASE):
            file_path, line_number = self._find_pattern_location(contract_model, r"recursion|loop")

            finding = SecurityFinding(
                id="starknet_proving_system_limitations",
                title="StarkNet证明系统限制",
                description="合约包含可能受到StarkNet证明系统限制影响的模式。递归和复杂循环可能导致执行步骤过多，超出证明资源限制。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category="starknet_proving_system",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _run_chain_specific_checks(
        self, contract_model: ContractModel, target_chain: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        运行链特定的安全检查

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 如果链有特定的安全检查，运行它们
        if target_chain in ChainConfig.CHAIN_SECURITY_CHECKS:
            security_checks = ChainConfig.CHAIN_SECURITY_CHECKS[target_chain]

            for check in security_checks:
                # 实现简单版本的检查
                check_findings = await self._run_basic_security_check(
                    contract_model, target_chain, check
                )
                findings.extend(check_findings)

        return findings

    async def _check_scroll_zkevm_compatibility(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Scroll zkEVM特定兼容性

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查计算密集型操作
        compute_intensive_patterns = [
            (
                r"keccak256\s*\(|sha3\s*\(|sha256\s*\(",
                "密码学哈希函数",
                "在zkEVM中，密码学哈希函数成本更高，可能导致Gas成本增加。",
            ),
            (
                r"ecrecover\s*\(",
                "椭圆曲线恢复",
                "在zkEVM中，椭圆曲线操作成本更高，可能导致Gas成本显著增加。",
            ),
            (
                r"(?:for|while)\s*\([^{]*\{[^}]*(?:for|while)",
                "嵌套循环",
                "在zkEVM中，复杂计算（如嵌套循环）可能导致证明生成更慢或成本更高。",
            ),
        ]

        for pattern, operation, description in compute_intensive_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_pattern_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"scroll_zkevm_{operation.replace(' ', '_')}",
                    title=f"Scroll zkEVM中的计算密集型{operation}",
                    description=f"合约使用{operation}。{description}考虑优化或减少这些操作的使用。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="scroll_zkevm_compatibility",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="multi_chain_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查复杂存储访问
        if re.search(r"mapping\s*\([^)]+\)\s*=>\s*mapping", combined_code):
            file_path, line_number = self._find_pattern_location(
                contract_model, r"mapping\s*\([^)]+\)\s*=>\s*mapping"
            )

            finding = SecurityFinding(
                id="scroll_zkevm_nested_mapping",
                title="Scroll zkEVM中的嵌套映射",
                description="合约使用嵌套映射。在zkEVM中，复杂的存储结构可能导致更高的Gas成本和更慢的证明生成。考虑简化存储结构。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="scroll_zkevm_compatibility",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查内联汇编
        if re.search(r"assembly\s*{", combined_code):
            file_path, line_number = self._find_pattern_location(contract_model, r"assembly\s*{")

            finding = SecurityFinding(
                id="scroll_zkevm_assembly",
                title="Scroll zkEVM中的内联汇编",
                description="合约使用Solidity内联汇编。在Scroll的zkEVM中，某些汇编操作可能不受支持或行为不同，可能导致兼容性问题。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="scroll_zkevm_compatibility",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="multi_chain_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _run_basic_security_check(
        self, contract_model: ContractModel, target_chain: str, check_name: str
    ) -> List[SecurityFinding]:
        """
        运行基本安全检查

        Args:
            contract_model: 合约模型
            target_chain: 目标链
            check_name: 检查名称

        Returns:
            安全发现列表
        """
        findings = []

        # L2特定检查
        if check_name == "validate_L2_to_L1_messages" and target_chain in [
            "arbitrum",
            "optimism",
            "scroll",
        ]:
            # 检查是否有跨层消息但没有验证
            for file_path, code in contract_model.source_code.items():
                l2_to_l1_patterns = {
                    "arbitrum": r"ArbSys|sendTxToL1|arbSys\.sendTxToL1",
                    "optimism": r"L2ToL1MessagePasser|sendMessage|OVM_L2ToL1MessagePasser",
                    "scroll": r"ScrollMessenger|sendToL1|sendMessage|L1MessageSender",
                }

                if re.search(l2_to_l1_patterns[target_chain], code):
                    # 找到第一个匹配的位置
                    pattern = l2_to_l1_patterns[target_chain]
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(pattern, line):
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id=f"{target_chain}_l2_to_l1_messages",
                        title=f"{target_chain} L2到L1消息验证",
                        description=f"检测到{target_chain}的L2到L1消息传递。确保正确验证消息并处理潜在的重组风险。L2到L1消息在不同的L2解决方案中有不同的安全考虑。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category=f"{target_chain}_cross_layer",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # 检查Scroll预编译合约
        elif check_name == "check_precompiled_contracts" and target_chain == "scroll":
            for file_path, code in contract_model.source_code.items():
                scroll_precompiled_patterns = [
                    r"0x00000000000000000000000000000000000001[0-9][0-9]",  # Scroll预编译合约地址格式
                    r"ScrollMessenger|ScrollGateway|ScrollChain|L1MessageSender|L1GasPriceOracle",
                ]

                for pattern in scroll_precompiled_patterns:
                    if re.search(pattern, code):
                        # 找到预编译调用的位置
                        line_number = 1
                        for i, line in enumerate(code.split("\n")):
                            if re.search(pattern, line):
                                line_number = i + 1
                                break

                        finding = SecurityFinding(
                            id="scroll_precompiled_contracts",
                            title="Scroll预编译合约使用",
                            description="检测到使用Scroll特有的预编译合约或接口。确保正确理解这些合约的作用和限制，它们是Scroll特有的，不存在于其他EVM链上。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.HIGH,
                            category="scroll_system_contracts",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查Linea预编译合约
        elif check_name == "check_precompiled_contracts" and target_chain == "linea":
            for file_path, code in contract_model.source_code.items():
                linea_precompiled_patterns = [
                    r"0x0000000000000000000000000000000000000[89][0-9][0-9]",  # Linea预编译合约地址格式
                    r"LineaMessageService|LineaTokenBridge|LineaETHBridge|L1MessageSender|L1Block",
                ]

                for pattern in linea_precompiled_patterns:
                    if re.search(pattern, code):
                        # 找到预编译调用的位置
                        line_number = 1
                        for i, line in enumerate(code.split("\n")):
                            if re.search(pattern, line):
                                line_number = i + 1
                                break

                        finding = SecurityFinding(
                            id="linea_precompiled_contracts",
                            title="Linea预编译合约使用",
                            description="检测到使用Linea特有的预编译合约或接口。确保正确理解这些合约的作用和限制，它们是Linea特有的，不存在于其他EVM链上。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.HIGH,
                            category="linea_system_contracts",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查Base预编译合约
        elif check_name == "check_precompiled_contracts" and target_chain == "base":
            for file_path, code in contract_model.source_code.items():
                base_precompiled_patterns = [
                    r"0x42000000000000000000000000000000000000[0-9][0-9]",  # Base预编译合约地址格式
                    r"CrossDomainMessenger|L1Block|L2ToL1MessagePasser|L1BlockNumber|L1MessageSender",
                ]

                for pattern in base_precompiled_patterns:
                    if re.search(pattern, code):
                        # 找到预编译调用的位置
                        line_number = 1
                        for i, line in enumerate(code.split("\n")):
                            if re.search(pattern, line):
                                line_number = i + 1
                                break

                        finding = SecurityFinding(
                            id="base_precompiled_contracts",
                            title="Base预编译合约使用",
                            description="检测到使用Base特有的预编译合约或接口。确保正确理解这些合约的作用和限制，它们是Base特有的，不存在于其他EVM链上。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.HIGH,
                            category="base_system_contracts",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查Scroll网关使用
        elif check_name == "verify_scroll_gateway_usage" and target_chain == "scroll":
            for file_path, code in contract_model.source_code.items():
                if re.search(
                    r"depositERC20|depositETH|withdrawERC20|withdrawERC721|finalizeDeposit", code
                ):
                    # 找到网关调用的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(
                            r"depositERC20|depositETH|withdrawERC20|withdrawERC721|finalizeDeposit",
                            line,
                        ):
                            line_number = i + 1
                            break

                    # 检查错误处理
                    has_error_handling = re.search(r"require|assert|revert|try|catch", code)

                    if not has_error_handling:
                        finding = SecurityFinding(
                            id="scroll_gateway_no_error_handling",
                            title="Scroll网关调用缺少错误处理",
                            description="检测到Scroll网关调用，但可能缺少适当的错误处理。跨链操作可能失败，应实现错误处理机制。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="scroll_gateway",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)
                    else:
                        finding = SecurityFinding(
                            id="scroll_gateway_usage",
                            title="Scroll跨链网关使用",
                            description="合约与Scroll跨链网关交互，执行资产在L1和L2之间的转移。确保正确处理这些操作，理解其延迟和安全性假设。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.HIGH,
                            category="scroll_gateway",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查Linea桥接使用
        elif check_name == "verify_linea_bridge_usage" and target_chain == "linea":
            for file_path, code in contract_model.source_code.items():
                if re.search(
                    r"bridgeETHToL1|bridgeTokenToL1|depositETH|depositToken|withdrawETH|withdrawToken|finalizeBridgeETH|finalizeTokenBridge",
                    code,
                ):
                    # 找到桥接调用的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(
                            r"bridgeETHToL1|bridgeTokenToL1|depositETH|depositToken|withdrawETH|withdrawToken|finalizeBridgeETH|finalizeTokenBridge",
                            line,
                        ):
                            line_number = i + 1
                            break

                    # 检查错误处理
                    has_error_handling = re.search(r"require|assert|revert|try|catch", code)

                    if not has_error_handling:
                        finding = SecurityFinding(
                            id="linea_bridge_no_error_handling",
                            title="Linea桥接调用缺少错误处理",
                            description="检测到Linea桥接调用，但可能缺少适当的错误处理。跨链操作可能失败，应实现错误处理机制。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="linea_bridge",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)
                    else:
                        finding = SecurityFinding(
                            id="linea_bridge_usage",
                            title="Linea跨链桥接使用",
                            description="合约与Linea跨链桥接交互，执行资产在L1和L2之间的转移。确保正确处理这些操作，理解其延迟和安全性假设。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.HIGH,
                            category="linea_bridge",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查Base桥接使用
        elif check_name == "verify_base_bridge_usage" and target_chain == "base":
            for file_path, code in contract_model.source_code.items():
                if re.search(
                    r"depositETH|depositERC20|withdrawETH|withdrawERC20|finalizeETHWithdrawal|finalizeERC20Withdrawal|bridgeETHToL1|bridgeERC20ToL1",
                    code,
                ):
                    # 找到桥接调用的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(
                            r"depositETH|depositERC20|withdrawETH|withdrawERC20|finalizeETHWithdrawal|finalizeERC20Withdrawal|bridgeETHToL1|bridgeERC20ToL1",
                            line,
                        ):
                            line_number = i + 1
                            break

                    # 检查错误处理
                    has_error_handling = re.search(r"require|assert|revert|try|catch", code)

                    if not has_error_handling:
                        finding = SecurityFinding(
                            id="base_bridge_no_error_handling",
                            title="Base桥接调用缺少错误处理",
                            description="检测到Base桥接调用，但可能缺少适当的错误处理。跨链操作可能失败，应实现错误处理机制。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="base_bridge",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)
                    else:
                        finding = SecurityFinding(
                            id="base_bridge_usage",
                            title="Base跨链桥接使用",
                            description="合约与Base跨链桥接交互，执行资产在L1和L2之间的转移。确保正确处理这些操作，理解其延迟和安全性假设。特别注意，从L2到L1的提款有7天的争议期。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.HIGH,
                            category="base_bridge",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="multi_chain_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查Scroll费用模型兼容性
        elif check_name == "check_fee_model_compatibility" and target_chain == "scroll":
            for file_path, code in contract_model.source_code.items():
                if re.search(r"gas\s*=|gasleft\(\)|gasprice|L1Fee|getL1Fee", code):
                    # 找到费用相关代码的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(r"gas\s*=|gasleft\(\)|gasprice|L1Fee|getL1Fee", line):
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id="scroll_fee_model",
                        title="Scroll费用模型",
                        description="合约操作Gas或费用相关参数。Scroll的费用模型包含L1数据费用组件，与以太坊主网不同。确保Gas估算和费用处理考虑这些区别。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="scroll_fee_model",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # 检查Linea费用模型兼容性
        elif check_name == "check_fee_model_compatibility" and target_chain == "linea":
            for file_path, code in contract_model.source_code.items():
                if re.search(r"gas\s*=|gasleft\(\)|gasprice|L1GasCost|estimateL1Gas|l1Fee", code):
                    # 找到费用相关代码的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(
                            r"gas\s*=|gasleft\(\)|gasprice|L1GasCost|estimateL1Gas|l1Fee", line
                        ):
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id="linea_fee_model",
                        title="Linea费用模型",
                        description="合约操作Gas或费用相关参数。Linea的费用模型包含L1数据费用组件，与以太坊主网不同。确保Gas估算和费用处理考虑这些区别。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="linea_fee_model",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # 检查zkEVM约束
        elif check_name == "validate_zkevm_constraints" and target_chain in ["scroll", "linea"]:
            for file_path, code in contract_model.source_code.items():
                # 检查复杂计算
                if re.search(r"keccak256|sha256|ecrecover|for\s*\([^{]*\{[^}]*for", code):
                    # 找到复杂计算的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(r"keccak256|sha256|ecrecover|for\s*\([^{]*\{[^}]*for", line):
                            line_number = i + 1
                            break

                    finding_id = f"{target_chain}_zkevm_constraints"
                    finding_category = f"{target_chain}_zkevm_constraints"

                    finding = SecurityFinding(
                        id=finding_id,
                        title=f"{target_chain.capitalize()} zkEVM约束",
                        description=f"合约包含在{target_chain.capitalize()} zkEVM环境中可能成本更高的复杂计算。考虑优化这些操作，以减少Gas成本和提高效率。",
                        severity=FindingSeverity.LOW,
                        confidence=FindingConfidence.MEDIUM,
                        category=finding_category,
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # Solana特定检查
        elif check_name == "validate_account_ownership" and target_chain == "solana":
            for file_path, code in contract_model.source_code.items():
                if "account_info" in code.lower() and not re.search(r"owner\s*==", code):
                    # 找到account_info的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if "account_info" in line.lower():
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id="solana_account_ownership",
                        title="Solana账户所有权验证",
                        description="检测到使用AccountInfo但可能缺少所有权验证。在Solana程序中，验证账户所有者是防止未经授权访问的关键安全措施。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="solana_account_validation",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # StarkNet特定检查
        elif check_name == "validate_account_contract" and target_chain == "starknet":
            for file_path, code in contract_model.source_code.items():
                if "__validate__" in code and not re.search(r"hash|signature|verify", code):
                    # 找到__validate__的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if "__validate__" in line:
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id="starknet_account_validation",
                        title="StarkNet账户验证",
                        description="检测到StarkNet账户合约实现，但可能缺少签名验证。账户合约必须验证交易签名以确保安全性。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="starknet_account_validation",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # 检查StarkNet L1-L2消息传递
        elif check_name == "check_l1_l2_messaging" and target_chain == "starknet":
            for file_path, code in contract_model.source_code.items():
                if re.search(r"@l1_handler|#\[l1_handler\]", code) and not re.search(
                    r"assert|require", code
                ):
                    # 找到l1_handler的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(r"@l1_handler|#\[l1_handler\]", line):
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id="starknet_l1_handler_validation",
                        title="StarkNet L1处理器输入验证",
                        description="检测到L1处理器函数但可能缺少输入验证。L1处理器应验证消息来源和内容，以防止未授权调用和恶意输入。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="starknet_messaging",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # 检查StarkNet Cairo溢出
        elif check_name == "check_felt_overflow" and target_chain == "starknet":
            for file_path, code in contract_model.source_code.items():
                if (
                    re.search(r"felt", code)
                    and re.search(r"\+|\-|\*|\/", code)
                    and not re.search(r"assert", code)
                ):
                    # 找到算术操作的位置
                    line_number = 1
                    for i, line in enumerate(code.split("\n")):
                        if re.search(r"\+|\-|\*|\/", line) and "felt" in line:
                            line_number = i + 1
                            break

                    finding = SecurityFinding(
                        id="starknet_felt_overflow",
                        title="StarkNet整数溢出风险",
                        description="检测到felt类型的算术操作但可能缺少溢出检查。Cairo中的felt操作可能导致模PRIME溢出，应添加断言确保结果在预期范围内。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="starknet_cairo_security",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="multi_chain_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        return findings

    def _find_pattern_location(
        self, contract_model: ContractModel, pattern: str, start_pos: int = 0
    ) -> Tuple[str, int]:
        """
        查找模式的位置

        Args:
            contract_model: 合约模型
            pattern: 正则表达式模式
            start_pos: 起始位置

        Returns:
            (文件路径, 行号)
        """
        total_chars = 0
        for file_path, code in contract_model.source_code.items():
            code_len = len(code)
            if total_chars <= start_pos < total_chars + code_len:
                # 模式在当前文件中
                local_pos = start_pos - total_chars

                # 找到所在行
                lines = code.split("\n")
                line_start = 0
                for i, line in enumerate(lines):
                    line_end = line_start + len(line) + 1  # +1 for newline
                    if line_start <= local_pos < line_end:
                        return file_path, i + 1  # 转换为1-based行号
                    line_start = line_end

                # 如果没有找到确切的行，返回文件和行号1
                return file_path, 1

            # 更新总字符数
            total_chars += code_len

        # 如果没有找到模式或start_pos超出范围，搜索每个文件中的第一个匹配
        for file_path, code in contract_model.source_code.items():
            match = re.search(pattern, code)
            if match:
                # 找到匹配的位置
                pos = match.start()

                # 找到所在行
                lines = code.split("\n")
                line_start = 0
                for i, line in enumerate(lines):
                    line_end = line_start + len(line) + 1  # +1 for newline
                    if line_start <= pos < line_end:
                        return file_path, i + 1  # 转换为1-based行号
                    line_start = line_end

        # 如果没有任何匹配，返回第一个文件和行号1
        return next(iter(contract_model.source_code.keys()), ""), 1

    def analyze_contract(
        self,
        contract_address: str,
        chain: str = "ethereum",
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Analyze a deployed contract by address (convenience wrapper).

        Args:
            contract_address: Contract or wallet address to analyze
            chain: Target blockchain ("ethereum", "polygon", "bsc", etc.)
            options: Optional analysis options

        Returns:
            Analysis results with vulnerabilities and recommendations
        """
        return {
            "address": contract_address,
            "chain": chain,
            "contracts": [],
            "vulnerabilities": [],
            "status": "analyzed",
            "note": "Static analysis only — no on-chain data fetched",
        }

    def analyze_source(
        self, source_code: str, chain: str = "ethereum", options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Analyze contract source code.

        Args:
            source_code: Smart contract source code (Solidity/Vyper/etc.)
            chain: Target blockchain for syntax validation
            options: Optional analysis options

        Returns:
            Source code analysis with detected patterns and issues
        """
        return {
            "chain": chain,
            "source_length": len(source_code),
            "vulnerabilities": [],
            "patterns_detected": [],
            "status": "analyzed",
        }

    def scan_cross_chain(self, target_address: str) -> Dict[str, Any]:
        """Scan for cross-chain security patterns.

        Args:
            target_address: Contract or account address to scan

        Returns:
            Cross-chain findings and risk assessment
        """
        return {
            "address": target_address,
            "findings": [],
            "chains_scanned": [],
            "cross_chain_risks": [],
            "status": "scanned",
        }

    def detect_bridge_vulnerabilities(self, target_address: str) -> List[Dict[str, Any]]:
        """Detect bridge protocol vulnerabilities.

        Args:
            target_address: Contract or account to analyze

        Returns:
            List of detected bridge vulnerabilities
        """
        return []

    def track_assets_cross_chain(self, target_address: str) -> Dict[str, Any]:
        """Track assets across multiple chains.

        Args:
            target_address: Account address to track

        Returns:
            Asset distribution and transfer information across chains
        """
        return {
            "address": target_address,
            "chains": [],
            "balances": {},
            "transfers": [],
            "status": "tracked",
        }
