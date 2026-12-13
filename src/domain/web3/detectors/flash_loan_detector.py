#!/usr/bin/env python3
"""
闪电贷攻击检测器

专门用于检测智能合约中潜在的闪电贷攻击向量，包括价格操纵攻击、
调用顺序依赖、协议状态依赖以及可能的闪电贷重入。

作者: Claude
日期: 2025-04-22
"""

import logging
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from ..models import (
    CodeLocation,
    ContractLanguage,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


# 配置日志
logger = logging.getLogger(__name__)


class FlashLoanDetector:
    """闪电贷攻击检测器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化检测器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 闪电贷提供者接口和关键函数
        self.flash_loan_providers = {
            # Aave
            "IFlashLoanReceiver": "Aave闪电贷接收器接口",
            "executeOperation": "Aave闪电贷回调函数",
            "flashLoan": "Aave闪电贷函数",
            "FLASHLOAN_PREMIUM_TOTAL": "Aave闪电贷费用常量",
            # Uniswap/SushiSwap
            "flash": "Uniswap V3闪电贷函数",
            "uniswapV3FlashCallback": "Uniswap V3闪电贷回调",
            "uniswapV2Call": "Uniswap V2闪电交换回调",
            # dYdX
            "flashloan": "dYdX闪电贷函数",
            "callFunction": "dYdX闪电贷回调",
            "DydxFlashloanBase": "dYdX闪电贷基类",
            # Balancer
            "flashLoan": "Balancer闪电贷函数",
            "receiveFlashLoan": "Balancer闪电贷回调",
            # Maker
            "dssFlash": "Maker闪电贷合约",
            "flashLoan": "Maker闪电贷函数",
            "onFlashLoan": "Maker闪电贷回调",
            # Euler
            "flashLoan": "Euler闪电贷函数",
            "onFlashLoan": "Euler闪电贷回调",
            # 通用ERC-3156
            "IERC3156FlashBorrower": "ERC3156闪电贷借款人接口",
            "onFlashLoan": "ERC3156闪电贷回调函数",
            "flashLoan": "ERC3156闪电贷函数",
            "maxFlashLoan": "ERC3156最大闪电贷额度函数",
            "flashFee": "ERC3156闪电贷费用函数",
        }

        # 价格依赖合约
        self.price_dependent_contracts = {
            # 去中心化交易所
            "UniswapV2Router": "Uniswap V2路由器",
            "UniswapV3Router": "Uniswap V3路由器",
            "SwapRouter": "Uniswap V2/V3兼容路由器",
            "SushiSwapRouter": "SushiSwap路由器",
            "PancakeRouter": "PancakeSwap路由器",
            "CurvePool": "Curve池",
            "BalancerVault": "Balancer资金库",
            # 预言机相关
            "ChainlinkOracle": "Chainlink预言机",
            "PriceOracle": "价格预言机",
            "PythOracle": "Pyth预言机",
            "oracle": "通用预言机",
            "getPrice": "获取价格函数",
            "getPriceUSD": "获取USD价格函数",
            "latestAnswer": "Chainlink最新价格答案",
            "latestRoundData": "Chainlink最新轮次数据",
            # 借贷平台
            "Comptroller": "Compound控制器",
            "CToken": "Compound代币",
            "AavePool": "Aave借贷池",
            "LendingPool": "通用借贷池",
        }

        # 重入风险函数
        self.reentry_risk_functions = {
            "transfer": "ERC20转账函数",
            "transferFrom": "ERC20代理转账函数",
            "safeTransfer": "安全ERC20转账函数",
            "safeTransferFrom": "安全ERC20代理转账函数",
            "balanceOf": "ERC20余额查询函数",
            "call": "低级调用函数",
            "delegatecall": "委托调用函数",
            "send": "发送ETH函数",
        }

        # 存款/借款操作函数
        self.deposit_borrow_functions = {
            "deposit": "存款函数",
            "withdraw": "提款函数",
            "borrow": "借款函数",
            "repay": "还款函数",
            "liquidate": "清算函数",
            "mint": "铸造函数",
            "burn": "销毁函数",
            "supply": "供应函数",
            "redeem": "赎回函数",
        }

    async def initialize(self) -> bool:
        """
        初始化检测器

        Returns:
            初始化是否成功
        """
        logger.info("初始化闪电贷攻击检测器")
        return True

    async def detect(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> List[SecurityFinding]:
        """
        检测闪电贷攻击向量

        Args:
            contract_model: 合约模型
            options: 检测选项

        Returns:
            安全发现列表
        """
        findings = []

        # 检查合约语言
        if contract_model.language != ContractLanguage.SOLIDITY:
            logger.info(f"闪电贷检测器当前只支持Solidity合约，跳过{contract_model.language}语言")
            return findings

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 1. 检查合约是否为闪电贷使用者
        is_flash_loan_user = self._is_flash_loan_user(combined_code)

        if is_flash_loan_user:
            # 2. 检查价格依赖问题
            price_findings = await self._check_price_dependency(contract_model, combined_code)
            findings.extend(price_findings)

            # 3. 检查重入问题
            reentry_findings = await self._check_reentry_risk(contract_model, combined_code)
            findings.extend(reentry_findings)

            # 4. 检查重复闪电贷问题
            nested_findings = await self._check_nested_flash_loans(contract_model, combined_code)
            findings.extend(nested_findings)

            # 5. 检查闪电贷安全模式
            safety_findings = await self._check_flash_loan_safety(contract_model, combined_code)
            findings.extend(safety_findings)

        # 6. 检查预言机价格操纵风险
        oracle_findings = await self._check_oracle_manipulation(contract_model, combined_code)
        findings.extend(oracle_findings)

        # 7. 检查借贷平台风险
        lending_findings = await self._check_lending_protocol_risks(contract_model, combined_code)
        findings.extend(lending_findings)

        return findings

    def _is_flash_loan_user(self, code: str) -> bool:
        """
        检查合约是否为闪电贷使用者

        Args:
            code: 合约代码

        Returns:
            是否为闪电贷使用者
        """
        # 检查是否使用任何闪电贷相关函数或接口
        for pattern in self.flash_loan_providers:
            if re.search(f"\\b{pattern}\\b", code):
                return True

        # 检查闪电贷关键词
        flash_loan_keywords = [r"flash\s*loan", r"flashloan", r"flash\s*borrow", r"borrow\s*flash"]

        for keyword in flash_loan_keywords:
            if re.search(keyword, code, re.IGNORECASE):
                return True

        return False

    async def _check_price_dependency(
        self, contract_model: ContractModel, code: str
    ) -> List[SecurityFinding]:
        """
        检查价格依赖问题

        Args:
            contract_model: 合约模型
            code: 合约代码

        Returns:
            安全发现列表
        """
        findings = []

        # 检查是否依赖价格相关合约
        for pattern, description in self.price_dependent_contracts.items():
            if re.search(f"\\b{pattern}\\b", code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                # 检查是否在闪电贷回调中使用价格相关合约
                callbacks = [
                    "executeOperation",
                    "uniswapV3FlashCallback",
                    "uniswapV2Call",
                    "callFunction",
                    "receiveFlashLoan",
                    "onFlashLoan",
                ]

                for callback in callbacks:
                    if callback in code:
                        # 提取闪电贷回调函数体
                        callback_pattern = f"{callback}[^{{]*{{([^}}]*)}}"
                        callback_match = re.search(callback_pattern, code, re.DOTALL)

                        if callback_match and pattern in callback_match.group(1):
                            finding = SecurityFinding(
                                id=f"flash_loan_price_manipulation_{pattern}",
                                title=f"闪电贷价格操纵风险: {description}",
                                description=f"合约在闪电贷回调函数内使用{description}，同时也包含闪电贷功能。"
                                + "这种模式可能允许攻击者通过闪电贷临时操纵池或市场价格，从而利用价格敏感操作获利。\n\n"
                                + "建议:\n"
                                + "1. 使用时间加权平均价格(TWAP)而非即时价格\n"
                                + "2. 使用多个独立预言机源，并取中位数\n"
                                + "3. 实现价格变动限制，拒绝超出正常范围的价格",
                                severity=FindingSeverity.HIGH,
                                confidence=FindingConfidence.MEDIUM,
                                category="flash_loan_attack",
                                location=CodeLocation(
                                    file_path=file_path,
                                    start_line=line_number,
                                    end_line=line_number,
                                ),
                                detector="flash_loan_detector",
                                created_at=datetime.now().isoformat(),
                            )
                            findings.append(finding)
                            break

        return findings

    async def _check_reentry_risk(
        self, contract_model: ContractModel, code: str
    ) -> List[SecurityFinding]:
        """
        检查重入问题

        Args:
            contract_model: 合约模型
            code: 合约代码

        Returns:
            安全发现列表
        """
        findings = []

        # 检查闪电贷回调中是否有重入风险
        callbacks = [
            "executeOperation",
            "uniswapV3FlashCallback",
            "uniswapV2Call",
            "callFunction",
            "receiveFlashLoan",
            "onFlashLoan",
        ]

        for callback in callbacks:
            if callback in code:
                # 提取闪电贷回调函数体
                callback_pattern = f"{callback}[^{{]*{{([^}}]*)}}"
                callback_match = re.search(callback_pattern, code, re.DOTALL)

                if callback_match:
                    callback_body = callback_match.group(1)

                    # 检查回调函数中的重入风险
                    for pattern, description in self.reentry_risk_functions.items():
                        if re.search(f"\\b{pattern}\\b", callback_body):
                            file_path, line_number = self._find_function_location(
                                contract_model, callback
                            )

                            # 检查是否使用了重入锁或检查-效果-交互模式
                            has_reentrancy_protection = any(
                                [
                                    "nonReentrant" in code,
                                    "ReentrancyGuard" in code,
                                    "_lock" in callback_body,
                                    "_locked" in callback_body,
                                    "lock" in callback_body,
                                    "mutex" in code,
                                    # 检查-效果-交互模式的初步检查
                                    re.search(
                                        r"require\s*\([^;]*\)[^;]*;[^}]*\b" + pattern + r"\b",
                                        callback_body,
                                    ),
                                ]
                            )

                            if not has_reentrancy_protection:
                                finding = SecurityFinding(
                                    id=f"flash_loan_reentry_{pattern}",
                                    title=f"闪电贷重入风险: {description}",
                                    description=f"闪电贷回调函数'{callback}'中使用了{description}，但没有检测到重入保护措施。"
                                    + "如果目标合约是恶意的或受到攻击者控制，可能导致重入攻击。\n\n"
                                    + "建议:\n"
                                    + "1. 使用OpenZeppelin的ReentrancyGuard\n"
                                    + "2. 实现检查-效果-交互模式\n"
                                    + "3. 添加明确的重入锁",
                                    severity=FindingSeverity.HIGH,
                                    confidence=FindingConfidence.MEDIUM,
                                    category="flash_loan_attack",
                                    location=CodeLocation(
                                        file_path=file_path,
                                        start_line=line_number,
                                        end_line=line_number,
                                    ),
                                    detector="flash_loan_detector",
                                    created_at=datetime.now().isoformat(),
                                )
                                findings.append(finding)

        return findings

    async def _check_nested_flash_loans(
        self, contract_model: ContractModel, code: str
    ) -> List[SecurityFinding]:
        """
        检查嵌套闪电贷问题

        Args:
            contract_model: 合约模型
            code: 合约代码

        Returns:
            安全发现列表
        """
        findings = []

        # 检查闪电贷回调中是否有嵌套闪电贷
        callbacks = [
            "executeOperation",
            "uniswapV3FlashCallback",
            "uniswapV2Call",
            "callFunction",
            "receiveFlashLoan",
            "onFlashLoan",
        ]

        for callback in callbacks:
            if callback in code:
                # 提取闪电贷回调函数体
                callback_pattern = f"{callback}[^{{]*{{([^}}]*)}}"
                callback_match = re.search(callback_pattern, code, re.DOTALL)

                if callback_match:
                    callback_body = callback_match.group(1)

                    # 检查回调函数中的嵌套闪电贷
                    for pattern in self.flash_loan_providers:
                        if re.search(f"\\b{pattern}\\b", callback_body) and pattern != callback:
                            file_path, line_number = self._find_function_location(
                                contract_model, callback
                            )

                            finding = SecurityFinding(
                                id=f"flash_loan_nested_{pattern}",
                                title="嵌套闪电贷风险",
                                description=f"检测到在闪电贷回调函数'{callback}'中使用另一个闪电贷函数'{pattern}'。"
                                + "嵌套闪电贷可以放大攻击规模，增加价格操纵的影响，并可能创建复杂的攻击链。\n\n"
                                + "建议:\n"
                                + "1. 避免在闪电贷回调中使用另一个闪电贷\n"
                                + "2. 如有必要，实现额外安全检查\n"
                                + "3. 考虑交易额度限制和异常检测机制",
                                severity=FindingSeverity.HIGH,
                                confidence=FindingConfidence.HIGH,
                                category="flash_loan_attack",
                                location=CodeLocation(
                                    file_path=file_path,
                                    start_line=line_number,
                                    end_line=line_number,
                                ),
                                detector="flash_loan_detector",
                                created_at=datetime.now().isoformat(),
                            )
                            findings.append(finding)
                            break

        return findings

    async def _check_flash_loan_safety(
        self, contract_model: ContractModel, code: str
    ) -> List[SecurityFinding]:
        """
        检查闪电贷安全模式

        Args:
            contract_model: 合约模型
            code: 合约代码

        Returns:
            安全发现列表
        """
        findings = []

        # 检查闪电贷回调中是否有安全检查
        callbacks = [
            "executeOperation",
            "uniswapV3FlashCallback",
            "uniswapV2Call",
            "callFunction",
            "receiveFlashLoan",
            "onFlashLoan",
        ]

        for callback in callbacks:
            if callback in code:
                file_path, line_number = self._find_function_location(contract_model, callback)

                # 提取闪电贷回调函数体
                callback_pattern = f"{callback}[^{{]*{{([^}}]*)}}"
                callback_match = re.search(callback_pattern, code, re.DOTALL)

                if callback_match:
                    callback_body = callback_match.group(1)

                    # 检查回调开始时是否有安全检查
                    has_sender_check = re.search(
                        r"require\s*\(\s*(?:msg\.sender|_sender)\s*==", callback_body
                    )

                    has_address_check = re.search(
                        r"require\s*\(\s*(?:address\s*\()?\s*.*\s*(?:\))?\s*==", callback_body
                    )

                    if not (has_sender_check or has_address_check):
                        finding = SecurityFinding(
                            id=f"flash_loan_callback_no_auth_{callback}",
                            title="闪电贷回调缺少发送者验证",
                            description=f"闪电贷回调函数'{callback}'似乎缺少发送者或地址验证。"
                            + "缺少适当的验证可能允许未授权调用者触发闪电贷回调，"
                            + "可能导致资金损失或安全漏洞。\n\n"
                            + "建议:\n"
                            + "1. 在回调开始时验证msg.sender\n"
                            + "2. 确保只有指定的闪电贷提供者可以调用回调\n"
                            + "3. 考虑实现白名单机制",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="flash_loan_attack",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_detector",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

                    # 检查回调是否有足够的还款验证
                    has_repay_check = any(
                        [
                            "return true" in callback_body.lower(),
                            "return abi.encode" in callback_body.lower(),
                            "return keccak256" in callback_body.lower(),
                            ".transfer(" in callback_body,
                            ".transferFrom(" in callback_body,
                            ".safeTransfer(" in callback_body,
                            ".safeTransferFrom(" in callback_body,
                            "approve(" in callback_body,
                        ]
                    )

                    if not has_repay_check:
                        finding = SecurityFinding(
                            id=f"flash_loan_callback_no_repay_{callback}",
                            title="闪电贷回调可能缺少还款逻辑",
                            description=f"闪电贷回调函数'{callback}'似乎缺少清晰的还款逻辑。"
                            + "闪电贷必须在同一交易中还款，否则交易将回滚。"
                            + "确保正确实现还款逻辑，包括任何适用的费用。\n\n"
                            + "建议:\n"
                            + "1. 确保显式转账还款金额\n"
                            + "2. 检查余额是否足够覆盖本金和费用\n"
                            + "3. 对每个不同闪电贷提供者实现正确的返回值",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.LOW,
                            category="flash_loan_attack",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_detector",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        return findings

    async def _check_oracle_manipulation(
        self, contract_model: ContractModel, code: str
    ) -> List[SecurityFinding]:
        """
        检查预言机价格操纵风险

        Args:
            contract_model: 合约模型
            code: 合约代码

        Returns:
            安全发现列表
        """
        findings = []

        # 预言机访问模式
        oracle_patterns = [
            "oracle",
            "Oracle",
            "chainlink",
            "Chainlink",
            "price",
            "Price",
            "pyth",
            "Pyth",
            "getPrice",
            "latestAnswer",
            "latestRoundData",
        ]

        # 检查是否依赖预言机
        uses_oracle = False
        oracle_pattern = ""
        oracle_location = ("", 0)

        for pattern in oracle_patterns:
            if re.search(f"\\b{pattern}\\b", code):
                uses_oracle = True
                oracle_pattern = pattern
                oracle_location = self._find_code_location(contract_model, f"\\b{pattern}\\b")
                break

        if uses_oracle:
            # 检查是否使用及时性检查
            has_timestamp_check = re.search(
                r"require\s*\(\s*(?:block\.timestamp|now)\s*(?:-|<)\s*\w+\s*(?:>|<|<=|>=|==)\s*\d+",
                code,
            )

            # 检查是否使用过时检查
            has_staleness_check = re.search(
                r"timestamp|updatedAt|heartbeat|roundId|answer.*round|round.*answer",
                code,
                re.IGNORECASE,
            )

            # 检查是否使用多重预言机或中位数
            has_multiple_oracle = any(
                [
                    len(re.findall(oracle_pattern, code)) > 2,  # 同一类型的预言机使用多次
                    re.search(
                        r"median|average|avg|mean", code, re.IGNORECASE
                    ),  # 使用中位数或平均值
                    re.search(r"oracle\w*\[\]", code),  # 预言机数组
                ]
            )

            # 检查是否有价格偏差检查
            has_deviation_check = re.search(
                r"deviation|diff|change|percent|slippage|tolerance", code, re.IGNORECASE
            )

            # 检查预言机保护措施
            if not (
                has_timestamp_check
                or has_staleness_check
                or has_multiple_oracle
                or has_deviation_check
            ):
                file_path, line_number = oracle_location

                finding = SecurityFinding(
                    id=f"oracle_manipulation_{oracle_pattern}",
                    title="预言机操纵风险",
                    description=f"合约使用{oracle_pattern}预言机，但缺乏足够的保护措施来防止价格操纵攻击。"
                    + "没有实施价格及时性检查、过时数据检查、多重预言机或价格偏差检查。"
                    + "这可能导致合约易受闪电贷辅助的价格操纵攻击。\n\n"
                    + "建议:\n"
                    + "1. 实现价格及时性检查，确保数据足够新鲜\n"
                    + "2. 使用多个独立预言机并取中位数\n"
                    + "3. 实现价格偏差限制，拒绝过大的价格变化\n"
                    + "4. 考虑使用TWAP而非即时价格",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="price_manipulation",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="flash_loan_detector",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_lending_protocol_risks(
        self, contract_model: ContractModel, code: str
    ) -> List[SecurityFinding]:
        """
        检查借贷平台风险

        Args:
            contract_model: 合约模型
            code: 合约代码

        Returns:
            安全发现列表
        """
        findings = []

        # 检查是否使用借贷/存款功能
        uses_lending = False
        lending_function = ""
        lending_location = ("", 0)

        for function, description in self.deposit_borrow_functions.items():
            if re.search(f"\\b{function}\\b", code):
                uses_lending = True
                lending_function = function
                lending_location = self._find_code_location(contract_model, f"\\b{function}\\b")
                break

        if uses_lending and self._is_flash_loan_user(code):
            file_path, line_number = lending_location

            # 检查闪电贷回调中是否使用借贷功能
            callbacks = [
                "executeOperation",
                "uniswapV3FlashCallback",
                "uniswapV2Call",
                "callFunction",
                "receiveFlashLoan",
                "onFlashLoan",
            ]

            for callback in callbacks:
                if callback in code:
                    # 提取闪电贷回调函数体
                    callback_pattern = f"{callback}[^{{]*{{([^}}]*)}}"
                    callback_match = re.search(callback_pattern, code, re.DOTALL)

                    if callback_match and lending_function in callback_match.group(1):
                        finding = SecurityFinding(
                            id=f"flash_loan_lending_platform_{lending_function}",
                            title=f"闪电贷借贷平台操纵风险: {lending_function}",
                            description=f"合约在闪电贷回调函数内使用{lending_function}操作，这是借贷平台中的关键功能。"
                            + "此模式是多个著名DeFi攻击的基础，允许攻击者利用价格操纵和流动性变化来获利。\n\n"
                            + "建议:\n"
                            + "1. 实现借款上限\n"
                            + "2. 使用健壮的预言机和价格验证\n"
                            + "3. 监控资金池健康度指标\n"
                            + "4. 添加流动性和借贷比例限制",
                            severity=FindingSeverity.CRITICAL,
                            confidence=FindingConfidence.HIGH,
                            category="flash_loan_attack",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_detector",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)
                        break

        return findings

    def _combine_source_code(self, contract_model: ContractModel) -> str:
        """
        合并所有源代码

        Args:
            contract_model: 合约模型

        Returns:
            合并后的源代码
        """
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code
        return combined_code

    def _find_code_location(self, contract_model: ContractModel, pattern: str) -> Tuple[str, int]:
        """
        查找代码模式的位置

        Args:
            contract_model: 合约模型
            pattern: 正则表达式模式

        Returns:
            (文件路径, 行号)
        """
        for file_path, code in contract_model.source_code.items():
            match = re.search(pattern, code)
            if match:
                # 计算行号
                line_number = 1
                for i, line in enumerate(code[: match.start()].split("\n")):
                    line_number = i + 1
                return file_path, line_number

        # 如果没有找到，返回第一个文件和行号1
        return next(iter(contract_model.source_code.keys()), ""), 1

    def _find_function_location(
        self, contract_model: ContractModel, function_name: str
    ) -> Tuple[str, int]:
        """
        查找函数的位置

        Args:
            contract_model: 合约模型
            function_name: 函数名

        Returns:
            (文件路径, 行号)
        """
        # 匹配函数声明
        patterns = [
            f"function\\s+{function_name}\\s*\\(",  # 标准函数声明
            f"function\\s+{function_name}\\s*<",  # 泛型函数声明
            f"function\\s+{function_name}\\s+",  # 带修饰符的函数声明
            f"\\b{function_name}\\b\\s*\\(",  # 简单函数调用或定义
        ]

        for file_path, code in contract_model.source_code.items():
            for pattern in patterns:
                match = re.search(pattern, code)
                if match:
                    # 计算行号
                    line_number = 1
                    for i, line in enumerate(code[: match.start()].split("\n")):
                        line_number = i + 1
                    return file_path, line_number

        # 如果没有找到，返回第一个文件和行号1
        return next(iter(contract_model.source_code.keys()), ""), 1
