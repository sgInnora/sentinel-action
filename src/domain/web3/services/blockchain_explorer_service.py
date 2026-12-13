#!/usr/bin/env python3
"""
区块链浏览器服务

提供区块链浏览器查询和整合功能，支持多链查询、合约验证和交易监控。

作者: Claude
日期: 2025-04-25
"""

import json
import logging
import os
import re
import urllib.parse
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..adapters.multi_chain_adapter import ChainConfig


# 配置日志
logger = logging.getLogger(__name__)


class BlockchainExplorerService:
    """区块链浏览器服务，集成多种区块链浏览器，提供统一接口"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化服务

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 从ChainConfig加载所有区块链配置
        self.evm_chains = ChainConfig.EVM_CHAINS
        self.non_evm_chains = ChainConfig.NON_EVM_CHAINS
        self.all_chains = ChainConfig.ALL_CHAINS

        # 跨链浏览器
        self.cross_chain_explorers = [
            {"name": "DappRadar", "url": "https://dappradar.com"},
            {"name": "DeBank", "url": "https://debank.com"},
        ]

        # 缓存浏览器链接，按链和类型组织
        self.explorer_urls = self._cache_explorer_urls()

    def _cache_explorer_urls(self) -> Dict[str, Dict[str, List[Dict[str, str]]]]:
        """
        缓存所有浏览器URL

        Returns:
            按链和类型（主网/测试网）组织的浏览器URL
        """
        explorer_urls = {}

        # 处理所有链
        for chain_id, chain_config in self.all_chains.items():
            explorer_urls[chain_id] = {}

            # 如果有explorers字段，使用它
            if "explorers" in chain_config:
                explorer_urls[chain_id]["main"] = chain_config["explorers"].get("main", [])
                explorer_urls[chain_id]["test"] = chain_config["explorers"].get("test", [])
            # 否则使用explorer_url字段
            elif "explorer_url" in chain_config:
                explorer_urls[chain_id]["main"] = [
                    {"name": chain_id.capitalize(), "url": chain_config["explorer_url"]}
                ]
                explorer_urls[chain_id]["test"] = []

        return explorer_urls

    def get_explorers(self, chain_id: str, is_testnet: bool = False) -> List[Dict[str, str]]:
        """
        获取指定链的浏览器列表

        Args:
            chain_id: 链ID
            is_testnet: 是否为测试网

        Returns:
            浏览器列表，每个元素包含名称和URL
        """
        net_type = "test" if is_testnet else "main"

        if chain_id not in self.explorer_urls:
            logger.warning(f"未找到链{chain_id}的浏览器信息")
            return []

        return self.explorer_urls[chain_id][net_type]

    def get_all_explorers(self) -> Dict[str, Dict[str, List[Dict[str, str]]]]:
        """
        获取所有浏览器列表

        Returns:
            所有浏览器列表，按链和网络类型组织
        """
        return self.explorer_urls

    def get_cross_chain_explorers(self) -> List[Dict[str, str]]:
        """
        获取跨链浏览器列表

        Returns:
            跨链浏览器列表
        """
        return self.cross_chain_explorers

    def get_contract_url(
        self, chain_id: str, contract_address: str, explorer_index: int = 0
    ) -> Optional[str]:
        """
        获取合约在浏览器中的URL

        Args:
            chain_id: 链ID
            contract_address: 合约地址
            explorer_index: 使用的浏览器索引，默认为0（第一个可用浏览器）

        Returns:
            浏览器URL，如果找不到则返回None
        """
        explorers = self.get_explorers(chain_id)
        if not explorers or explorer_index >= len(explorers):
            return None

        explorer = explorers[explorer_index]
        base_url = explorer["url"]

        # 根据不同链构建合约URL
        if chain_id in self.evm_chains:
            return f"{base_url}/address/{contract_address}"
        if chain_id == "solana":
            return f"{base_url}/address/{contract_address}"
        if chain_id == "near":
            return f"{base_url}/address/{contract_address}"
        if chain_id == "aptos":
            return f"{base_url}/account/{contract_address}"
        if chain_id == "sui":
            return f"{base_url}/object/{contract_address}"
        if chain_id == "starknet":
            return f"{base_url}/contract/{contract_address}"
        if chain_id == "polkadot":
            return f"{base_url}/account/{contract_address}"
        if chain_id == "tron":
            return f"{base_url}/#/contract/{contract_address}"
        # 默认返回通用格式
        return f"{base_url}/address/{contract_address}"

    def get_transaction_url(
        self, chain_id: str, tx_hash: str, explorer_index: int = 0
    ) -> Optional[str]:
        """
        获取交易在浏览器中的URL

        Args:
            chain_id: 链ID
            tx_hash: 交易哈希
            explorer_index: 使用的浏览器索引，默认为0（第一个可用浏览器）

        Returns:
            浏览器URL，如果找不到则返回None
        """
        explorers = self.get_explorers(chain_id)
        if not explorers or explorer_index >= len(explorers):
            return None

        explorer = explorers[explorer_index]
        base_url = explorer["url"]

        # 根据不同链构建交易URL
        if chain_id in self.evm_chains:
            return f"{base_url}/tx/{tx_hash}"
        if chain_id == "solana":
            return f"{base_url}/tx/{tx_hash}"
        if chain_id == "near":
            return f"{base_url}/txns/{tx_hash}"
        if chain_id == "aptos":
            return f"{base_url}/txn/{tx_hash}"
        if chain_id == "sui":
            return f"{base_url}/txblock/{tx_hash}"
        if chain_id == "starknet":
            return f"{base_url}/tx/{tx_hash}"
        if chain_id == "polkadot":
            return f"{base_url}/extrinsic/{tx_hash}"
        if chain_id == "tron":
            return f"{base_url}/#/transaction/{tx_hash}"
        # 默认返回通用格式
        return f"{base_url}/tx/{tx_hash}"

    def get_block_url(
        self, chain_id: str, block_number: Union[int, str], explorer_index: int = 0
    ) -> Optional[str]:
        """
        获取区块在浏览器中的URL

        Args:
            chain_id: 链ID
            block_number: 区块号或区块哈希
            explorer_index: 使用的浏览器索引，默认为0（第一个可用浏览器）

        Returns:
            浏览器URL，如果找不到则返回None
        """
        explorers = self.get_explorers(chain_id)
        if not explorers or explorer_index >= len(explorers):
            return None

        explorer = explorers[explorer_index]
        base_url = explorer["url"]

        # 判断是区块号还是区块哈希
        is_hash = isinstance(block_number, str) and (
            block_number.startswith("0x") or len(block_number) >= 40
        )

        # 根据不同链构建区块URL
        if chain_id in self.evm_chains:
            return f"{base_url}/block/{block_number}"
        if chain_id == "solana":
            path = "block" if not is_hash else "blockhash"
            return f"{base_url}/{path}/{block_number}"
        if chain_id == "near":
            return f"{base_url}/blocks/{block_number}"
        if chain_id == "aptos":
            return f"{base_url}/block/{block_number}"
        if chain_id == "sui":
            return f"{base_url}/block/{block_number}"
        if chain_id == "starknet":
            return f"{base_url}/block/{block_number}"
        if chain_id == "polkadot":
            return f"{base_url}/block/{block_number}"
        if chain_id == "tron":
            return f"{base_url}/#/block/{block_number}"
        # 默认返回通用格式
        return f"{base_url}/block/{block_number}"

    def get_token_url(
        self, chain_id: str, token_address: str, explorer_index: int = 0
    ) -> Optional[str]:
        """
        获取代币在浏览器中的URL

        Args:
            chain_id: 链ID
            token_address: 代币地址
            explorer_index: 使用的浏览器索引，默认为0（第一个可用浏览器）

        Returns:
            浏览器URL，如果找不到则返回None
        """
        explorers = self.get_explorers(chain_id)
        if not explorers or explorer_index >= len(explorers):
            return None

        explorer = explorers[explorer_index]
        base_url = explorer["url"]

        # 根据不同链构建代币URL
        if chain_id in self.evm_chains:
            return f"{base_url}/token/{token_address}"
        if chain_id == "solana":
            return f"{base_url}/token/{token_address}"
        if chain_id == "near":
            return f"{base_url}/token/{token_address}"
        if chain_id == "tron":
            return f"{base_url}/#/token20/{token_address}"
        # 对于其他链，默认使用合约URL
        return self.get_contract_url(chain_id, token_address, explorer_index)

    def generate_verification_url(
        self, chain_id: str, contract_address: str, explorer_index: int = 0
    ) -> Optional[str]:
        """
        生成合约验证URL

        Args:
            chain_id: 链ID
            contract_address: 合约地址
            explorer_index: 使用的浏览器索引，默认为0（第一个可用浏览器）

        Returns:
            验证URL，如果找不到则返回None
        """
        explorers = self.get_explorers(chain_id)
        if not explorers or explorer_index >= len(explorers):
            return None

        explorer = explorers[explorer_index]
        base_url = explorer["url"]

        # 仅EVM兼容链支持合约验证
        if chain_id in self.evm_chains:
            return f"{base_url}/verifyContract?a={contract_address}"

        return None

    def format_explorer_links(
        self, chain_id: str, contract_address: str = None, tx_hash: str = None
    ) -> str:
        """
        格式化浏览器链接为Markdown格式

        Args:
            chain_id: 链ID
            contract_address: 合约地址（可选）
            tx_hash: 交易哈希（可选）

        Returns:
            格式化后的Markdown文本
        """
        explorers = self.get_explorers(chain_id)
        if not explorers:
            return f"未找到链 {chain_id} 的浏览器"

        result = f"### {chain_id.capitalize()} 浏览器链接\n\n"

        for i, explorer in enumerate(explorers):
            result += f"**{explorer['name']}**:\n"

            if contract_address:
                contract_url = self.get_contract_url(chain_id, contract_address, i)
                if contract_url:
                    result += f"- 合约: [{contract_address}]({contract_url})\n"

            if tx_hash:
                tx_url = self.get_transaction_url(chain_id, tx_hash, i)
                if tx_url:
                    result += f"- 交易: [{tx_hash}]({tx_url})\n"

            result += "\n"

        return result


def init_explorer_service(config: Optional[Dict[str, Any]] = None) -> BlockchainExplorerService:
    """
    初始化区块链浏览器服务

    Args:
        config: 配置字典

    Returns:
        BlockchainExplorerService实例
    """
    return BlockchainExplorerService(config)
