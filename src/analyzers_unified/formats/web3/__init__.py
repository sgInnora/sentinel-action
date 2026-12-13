"""
Web3格式分析器模块

提供统一的Web3智能合约分析功能，包括以太坊、BSC、Polygon等多链支持。
集成到analyzers_unified框架中，提供企业级Web3安全分析能力。

主要功能:
- 智能合约安全分析
- DeFi协议风险评估
- 跨链分析支持
- 闪电贷攻击检测
- 形式化验证
- 合规性检查

支持的区块链:
- Ethereum (EVM)
- Binance Smart Chain
- Polygon
- Arbitrum
- Optimism
- zkSync Era
- Starknet

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

from .contract_analyzer import ContractAnalyzer
from .defi_analyzer import DeFiAnalyzer
from .web3_analyzer import Web3Analyzer


__all__ = ["Web3Analyzer", "ContractAnalyzer", "DeFiAnalyzer"]

__version__ = "0.3.8-beta"
