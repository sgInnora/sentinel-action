#!/usr/bin/env python3
"""
闪电贷安全分析适配器

专门用于分析闪电贷合约的安全问题，包括重入攻击、价格操纵、缺乏验证等。
适用于使用Aave、dYdX、Uniswap、Balancer等平台闪电贷功能的合约。

作者: Claude
日期: 2025-04-15
"""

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


class FlashLoanAdapter:
    """闪电贷安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 闪电贷平台标识模式
        self.flash_loan_platforms = {
            # Aave闪电贷标识
            r"flashLoan\s*\(": "Aave闪电贷",
            r"IFlashLoanReceiver": "Aave闪电贷接收器",
            r"executeOperation\s*\(": "Aave闪电贷回调",
            # dYdX闪电贷标识
            r"flashloan\.": "dYdX闪电贷",
            r"operate\s*\(\s*\[\s*Actions\.": "dYdX闪电贷",
            # Uniswap闪电贷标识
            r"flash\s*\(": "Uniswap闪电贷",
            r"uniswapV2Call\s*\(": "Uniswap闪电贷回调",
            r"UniswapV2Pair": "Uniswap闪电贷",
            # Balancer闪电贷标识
            r"flashLoan\s*\(\s*recipient": "Balancer闪电贷",
            r"receiveFlashLoan\s*\(": "Balancer闪电贷回调",
            r"BalancerFlashLoan": "Balancer闪电贷",
            # ERC-3156闪电贷标识
            r"IERC3156FlashBorrower": "ERC-3156闪电贷",
            r"IERC3156FlashLender": "ERC-3156闪电贷",
            r"onFlashLoan\s*\(": "ERC-3156闪电贷回调",
            # Maker DSR闪电贷标识
            r"flashMint\s*\(": "Maker DSR闪电贷",
            r"onFlashMint\s*\(": "Maker DSR闪电贷回调",
        }

        # 重入攻击保护模式
        self.reentrancy_protection_patterns = {
            r"ReentrancyGuard": "使用OpenZeppelin ReentrancyGuard",
            r"nonReentrant": "使用nonReentrant修饰符",
            r"reentrancy_lock": "使用重入锁",
            r"_locked\s*=\s*true": "使用锁定变量",
            r"require\s*\(\s*!locked\s*,": "使用锁定状态检查",
            r"require\s*\(\s*!_entered\s*,": "使用进入状态检查",
        }

        # 价格操纵保护模式
        self.price_manipulation_protection_patterns = {
            r"Oracle": "使用预言机",
            r"getChainlinkPrice": "使用Chainlink价格",
            r"getUniswapPrice": "使用Uniswap价格",
            r"twap": "使用时间加权平均价格",
            r"TWAP": "使用时间加权平均价格",
            r"PriceOracle": "使用价格预言机",
        }

        # 闪电贷回调验证模式
        self.callback_validation_patterns = {
            r"require\s*\(\s*msg\.sender\s*==\s*address\s*\(\s*[\w\.]+\s*\)": "验证msg.sender",
            r"isContract\s*\(": "验证合约调用者",
            r"require\s*\(\s*[\w\.]+\s*\.[\w\.]+\s*==": "验证合约状态",
            r"require\s*\(\s*balanceOf\s*\(.+\)\s*>=": "验证余额条件",
        }

        # 闪电贷攻击模式
        self.flash_loan_attack_patterns = {
            # 多交易攻击模式
            r"swap\s*\(.+\).+swap\s*\(": "连续交易模式",
            r"borrow\s*\(.+\).+borrow\s*\(": "连续借贷模式",
            r"deposit\s*\(.+\).+withdraw\s*\(": "快速存取模式",
            # 常见价格操纵触发器
            r"update(Price|Rate|Value)": "价格/率/值更新触发",
            r"set(Price|Rate|Value)": "价格/率/值设置触发",
            r"(recalculate|compute)(Price|Rate|Value)": "价格/率/值重算触发",
            # 资产转移模式
            r"transfer\s*\(.+\).+transfer\s*\(": "连续转账模式",
            r"transferFrom\s*\(.+\).+transferFrom\s*\(": "连续授权转账模式",
        }

        # 闪电贷回调特征
        self.flash_loan_callback_functions = [
            "executeOperation",  # Aave
            "uniswapV2Call",  # Uniswap
            "receiveFlashLoan",  # Balancer
            "onFlashLoan",  # ERC-3156
            "onFlashMint",  # MakerDAO
        ]

        # 回调资金验证模式
        self.callback_funds_validation_patterns = {
            r"balanceOf\s*\(.+\)": "余额检查",
            r"token\s*\.\s*balanceOf": "代币余额检查",
            r"address\s*\(\s*this\s*\)\s*\.\s*balance": "ETH余额检查",
            r"return\s+true": "无条件返回true",
            r"return\s+[\w\.]+\s*\+\s*[\w\.]+": "返回金额计算",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化闪电贷安全分析适配器")
        return True

    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        分析智能合约

        Args:
            contract_model: 合约模型
            options: 可选的分析选项

        Returns:
            分析结果
        """
        analysis_id = f"flash_loan_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        start_time = datetime.now()

        try:
            # 准备分析选项
            options = options or {}

            # 执行分析
            findings = []

            # 检查合约是否使用闪电贷
            is_flash_loan = await self._check_is_flash_loan(contract_model)

            if is_flash_loan:
                logger.info("检测到闪电贷合约，进行专门分析")

                # 1. 检查重入攻击保护
                reentrancy_findings = await self._check_reentrancy_protection(contract_model)
                findings.extend(reentrancy_findings)

                # 2. 检查价格操纵保护
                price_manipulation_findings = await self._check_price_manipulation_protection(
                    contract_model
                )
                findings.extend(price_manipulation_findings)

                # 3. 检查闪电贷回调验证
                callback_findings = await self._check_callback_validation(contract_model)
                findings.extend(callback_findings)

                # 4. 检查闪电贷攻击模式
                attack_pattern_findings = await self._check_attack_patterns(contract_model)
                findings.extend(attack_pattern_findings)

                # 5. 检查资金平衡验证
                funds_validation_findings = await self._check_funds_validation(contract_model)
                findings.extend(funds_validation_findings)

                # 6. 检查闪电贷权限控制
                permission_findings = await self._check_permission_control(contract_model)
                findings.extend(permission_findings)

                # 7. 检查错误处理机制
                error_handling_findings = await self._check_error_handling(contract_model)
                findings.extend(error_handling_findings)
            else:
                logger.info("未检测到闪电贷使用，跳过专门分析")
                finding = SecurityFinding(
                    id="no_flash_loan_detected",
                    title="未检测到闪电贷使用",
                    description="当前合约未检测到闪电贷相关的调用或接口实现。如果合约确实使用了闪电贷机制，但使用了非标准或自定义实现，建议手动审查。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.MEDIUM,
                    category="flash_loan_detection",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="flash_loan_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="flash_loan_analyzer",
                tool_version="1.0.0",
                findings=findings,
                execution_time=execution_time,
                success=True,
                metadata={
                    "is_flash_loan": is_flash_loan,
                    "contract_type": contract_model.contract_type,
                    "analysis_options": options,
                },
                created_at=end_time.isoformat(),
            )

            return result

        except Exception as e:
            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 记录错误并返回失败结果
            logger.error(f"分析闪电贷合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="flash_loan_analyzer",
                tool_version="1.0.0",
                findings=[],
                execution_time=execution_time,
                success=False,
                error_message=str(e),
                metadata={},
                created_at=end_time.isoformat(),
            )

            return error_result

    async def _check_is_flash_loan(self, contract_model: ContractModel) -> bool:
        """
        检查合约是否使用闪电贷

        Args:
            contract_model: 合约模型

        Returns:
            是否使用闪电贷
        """
        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否包含闪电贷平台标识
        for pattern in self.flash_loan_platforms.keys():
            if re.search(pattern, combined_code):
                return True

        # 检查是否包含闪电贷回调函数
        for function in self.flash_loan_callback_functions:
            if re.search(rf"function\s+{function}", combined_code):
                return True

        return False

    async def _check_reentrancy_protection(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查重入攻击保护

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否有重入保护
        has_protection = False
        protection_details = []

        for pattern, description in self.reentrancy_protection_patterns.items():
            if re.search(pattern, combined_code):
                has_protection = True
                protection_details.append(description)

        # 对每个闪电贷回调函数检查是否有重入保护
        callback_without_protection = []

        for callback in self.flash_loan_callback_functions:
            if re.search(rf"function\s+{callback}", combined_code):
                # 检查这个回调函数是否有重入保护
                # 提取函数体
                match = re.search(
                    rf"function\s+{callback}[^{{]*{{([^}}]*)}}", combined_code, re.DOTALL
                )
                if match:
                    func_body = match.group(1)
                    has_func_protection = False

                    for pattern in self.reentrancy_protection_patterns.keys():
                        if re.search(pattern, func_body) or re.search(
                            rf"function\s+{callback}.*nonReentrant", combined_code
                        ):
                            has_func_protection = True
                            break

                    if not has_func_protection:
                        callback_without_protection.append(callback)

        if not has_protection:
            # 找到第一个闪电贷回调函数的位置
            file_path = ""
            line_number = 1

            for callback in self.flash_loan_callback_functions:
                if re.search(rf"function\s+{callback}", combined_code):
                    file_path, line_number = self._find_code_location(
                        contract_model, rf"function\s+{callback}"
                    )
                    break

            finding = SecurityFinding(
                id="flash_loan_no_reentrancy_protection",
                title="闪电贷合约缺少重入攻击保护",
                description="合约使用闪电贷功能但未检测到任何重入攻击保护机制。闪电贷操作可能导致回调到恶意合约，"
                + "如果没有适当的重入保护，可能导致资金损失。建议实现ReentrancyGuard或使用nonReentrant修饰符。",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                category="flash_loan_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="flash_loan_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)
        elif callback_without_protection:
            # 找到第一个没有保护的回调函数的位置
            file_path, line_number = self._find_code_location(
                contract_model, rf"function\s+{callback_without_protection[0]}"
            )

            finding = SecurityFinding(
                id="flash_loan_callback_without_reentrancy_protection",
                title="闪电贷回调函数缺少重入攻击保护",
                description=f"检测到以下闪电贷回调函数缺少重入保护: {', '.join(callback_without_protection)}。"
                + "闪电贷回调是重入攻击的常见目标，缺少保护可能导致资金损失。"
                + "建议为所有回调函数添加nonReentrant修饰符或其他重入保护。",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.MEDIUM,
                category="flash_loan_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="flash_loan_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)
        else:
            # 找到第一个闪电贷平台使用的位置
            file_path = ""
            line_number = 1

            for pattern in self.flash_loan_platforms.keys():
                if re.search(pattern, combined_code):
                    file_path, line_number = self._find_code_location(contract_model, pattern)
                    break

            finding = SecurityFinding(
                id="flash_loan_with_reentrancy_protection",
                title="闪电贷合约已实现重入攻击保护",
                description=f"合约使用闪电贷功能并已实现重入攻击保护: {', '.join(protection_details)}。"
                + "这是安全实践的正面示例，可以防止潜在的重入攻击。",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.HIGH,
                category="flash_loan_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="flash_loan_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_price_manipulation_protection(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查价格操纵保护

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否依赖AMM价格
        depends_on_amm_price = re.search(
            r"(UniswapV[23]|SushiSwap|PancakeSwap|getAmountOut|getReserves|price[0O]f|get[Pp]rice)",
            combined_code,
        )

        # 检查是否有价格操纵保护
        has_protection = False
        protection_details = []

        for pattern, description in self.price_manipulation_protection_patterns.items():
            if re.search(pattern, combined_code):
                has_protection = True
                protection_details.append(description)

        if depends_on_amm_price and not has_protection:
            # 找到AMM价格使用的位置
            file_path, line_number = self._find_code_location(
                contract_model,
                r"(UniswapV[23]|SushiSwap|PancakeSwap|getAmountOut|getReserves|price[0O]f|get[Pp]rice)",
            )

            finding = SecurityFinding(
                id="flash_loan_no_price_manipulation_protection",
                title="闪电贷合约依赖AMM价格但缺少价格操纵保护",
                description="合约使用闪电贷功能并依赖AMM(如Uniswap)的价格，但未检测到任何价格操纵保护机制。"
                + "闪电贷可用于临时操纵AMM价格，这可能导致合约基于操纵的价格做出不正确的决策。"
                + "建议使用时间加权平均价格(TWAP)或可信的预言机(如Chainlink)来防止价格操纵。",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                category="flash_loan_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="flash_loan_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)
        elif depends_on_amm_price:
            # 找到价格保护的位置
            file_path = ""
            line_number = 1

            for pattern in self.price_manipulation_protection_patterns.keys():
                if re.search(pattern, combined_code):
                    file_path, line_number = self._find_code_location(contract_model, pattern)
                    break

            finding = SecurityFinding(
                id="flash_loan_with_price_manipulation_protection",
                title="闪电贷合约实现了价格操纵保护",
                description=f"合约使用闪电贷功能并依赖AMM价格，但已实现价格操纵保护: {', '.join(protection_details)}。"
                + "这可以防止闪电贷导致的价格操纵攻击。",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.HIGH,
                category="flash_loan_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="flash_loan_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_callback_validation(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查闪电贷回调验证

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查每个闪电贷回调函数是否有验证
        for callback in self.flash_loan_callback_functions:
            if re.search(rf"function\s+{callback}", combined_code):
                # 提取函数体
                match = re.search(
                    rf"function\s+{callback}[^{{]*{{([^}}]*)}}", combined_code, re.DOTALL
                )
                if match:
                    func_body = match.group(1)
                    has_validation = False
                    validation_details = []

                    for pattern, description in self.callback_validation_patterns.items():
                        if re.search(pattern, func_body):
                            has_validation = True
                            validation_details.append(description)

                    if not has_validation:
                        file_path, line_number = self._find_code_location(
                            contract_model, rf"function\s+{callback}"
                        )

                        finding = SecurityFinding(
                            id=f"flash_loan_callback_no_validation_{callback}",
                            title=f"闪电贷回调函数 {callback} 缺少验证",
                            description=f"检测到闪电贷回调函数 {callback} 没有适当的验证机制。"
                            + "闪电贷回调应验证调用者身份、合约状态或资金余额，以防止恶意调用。建议添加验证。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.HIGH,
                            category="flash_loan_security",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)
                    else:
                        file_path, line_number = self._find_code_location(
                            contract_model, rf"function\s+{callback}"
                        )

                        finding = SecurityFinding(
                            id=f"flash_loan_callback_with_validation_{callback}",
                            title=f"闪电贷回调函数 {callback} 有适当验证",
                            description=f"检测到闪电贷回调函数 {callback} 实现了验证机制: {', '.join(validation_details)}。"
                            + "这是闪电贷安全实践的正面示例。",
                            severity=FindingSeverity.INFO,
                            confidence=FindingConfidence.HIGH,
                            category="flash_loan_security",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        return findings

    async def _check_attack_patterns(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查闪电贷攻击模式

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查可疑的攻击模式
        for pattern, description in self.flash_loan_attack_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"flash_loan_suspicious_pattern_{description.replace(' ', '_')}",
                    title=f"闪电贷合约包含可疑模式: {description}",
                    description=f"检测到闪电贷合约中的可疑模式: {description}。这种模式常见于闪电贷攻击中，"
                    + "应仔细审查相关代码以确保没有安全漏洞。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="flash_loan_security",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="flash_loan_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_funds_validation(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查资金平衡验证

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查每个闪电贷回调函数的资金验证
        for callback in self.flash_loan_callback_functions:
            if re.search(rf"function\s+{callback}", combined_code):
                # 提取函数体
                match = re.search(
                    rf"function\s+{callback}[^{{]*{{([^}}]*)}}", combined_code, re.DOTALL
                )
                if match:
                    func_body = match.group(1)
                    has_funds_validation = False
                    returns_unconditional_true = False

                    # 检查返回值是否无条件为true
                    if re.search(r"return\s+true\s*;", func_body):
                        returns_unconditional_true = True

                    # 检查是否有资金验证
                    for pattern, _ in self.callback_funds_validation_patterns.items():
                        if re.search(pattern, func_body):
                            has_funds_validation = True
                            break

                    if returns_unconditional_true and not has_funds_validation:
                        file_path, line_number = self._find_code_location(
                            contract_model, rf"function\s+{callback}"
                        )

                        finding = SecurityFinding(
                            id=f"flash_loan_callback_no_funds_validation_{callback}",
                            title=f"闪电贷回调函数 {callback} 无条件返回true且缺少资金验证",
                            description=f"检测到闪电贷回调函数 {callback} 无条件返回true且没有验证资金余额。"
                            + "这可能允许借款人不归还闪电贷资金。建议在返回前验证所有所需的资金都已归还。",
                            severity=FindingSeverity.CRITICAL,
                            confidence=FindingConfidence.HIGH,
                            category="flash_loan_security",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)
                    elif not has_funds_validation:
                        file_path, line_number = self._find_code_location(
                            contract_model, rf"function\s+{callback}"
                        )

                        finding = SecurityFinding(
                            id=f"flash_loan_callback_no_funds_validation_{callback}_with_check",
                            title=f"闪电贷回调函数 {callback} 缺少明确的资金验证",
                            description=f"检测到闪电贷回调函数 {callback} 没有明确验证资金余额。"
                            + "虽然函数返回值不是无条件的true，但最佳实践是显式验证所有借款资金已归还。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.MEDIUM,
                            category="flash_loan_security",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        return findings

    async def _check_permission_control(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查闪电贷权限控制

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否有闪电贷调用
        flash_loan_calls = False
        for pattern in self.flash_loan_platforms.keys():
            if re.search(pattern, combined_code):
                flash_loan_calls = True
                break

        if flash_loan_calls:
            # 检查是否有权限控制
            has_permission_control = re.search(
                r"onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner|Ownable|_owner|auth",
                combined_code,
            )

            if not has_permission_control:
                # 找到第一个闪电贷调用的位置
                file_path = ""
                line_number = 1

                for pattern in self.flash_loan_platforms.keys():
                    if re.search(pattern, combined_code):
                        file_path, line_number = self._find_code_location(contract_model, pattern)
                        break

                finding = SecurityFinding(
                    id="flash_loan_no_permission_control",
                    title="闪电贷调用缺少权限控制",
                    description="合约实现了闪电贷调用但没有适当的权限控制机制。"
                    + "这可能允许任何用户调用合约的闪电贷功能，增加安全风险。"
                    + "建议限制闪电贷调用只能由授权的地址执行。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="flash_loan_security",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="flash_loan_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_error_handling(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查错误处理机制

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否有try-catch结构或revert条件
        has_error_handling = re.search(
            r"try\s*{.*}\s*catch|require\s*\(|revert\s*\(|assert\s*\(", combined_code
        )

        # 检查闪电贷回调函数
        for callback in self.flash_loan_callback_functions:
            if re.search(rf"function\s+{callback}", combined_code):
                # 提取函数体
                match = re.search(
                    rf"function\s+{callback}[^{{]*{{([^}}]*)}}", combined_code, re.DOTALL
                )
                if match:
                    func_body = match.group(1)

                    # 检查回调函数中是否有错误处理
                    has_callback_error_handling = re.search(
                        r"try\s*{.*}\s*catch|require\s*\(|revert\s*\(|assert\s*\(", func_body
                    )

                    if not has_callback_error_handling:
                        file_path, line_number = self._find_code_location(
                            contract_model, rf"function\s+{callback}"
                        )

                        finding = SecurityFinding(
                            id=f"flash_loan_callback_no_error_handling_{callback}",
                            title=f"闪电贷回调函数 {callback} 缺少错误处理",
                            description=f"检测到闪电贷回调函数 {callback} 没有实现错误处理机制。"
                            + "闪电贷操作可能因为多种原因失败，不处理这些错误可能导致不一致的合约状态。"
                            + "建议添加适当的错误处理和回滚机制。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.MEDIUM,
                            category="flash_loan_security",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="flash_loan_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查闪电贷调用处的错误处理
        for pattern in self.flash_loan_platforms.keys():
            match = re.search(pattern, combined_code)
            if match:
                # 找到调用位置
                start_pos = match.start()
                # 查找周围50个字符是否有错误处理
                surrounding_code = combined_code[
                    max(0, start_pos - 100) : min(len(combined_code), start_pos + 200)
                ]

                # 检查周围代码是否有错误处理
                has_surrounding_error_handling = re.search(
                    r"try\s*{.*}\s*catch|require\s*\(|revert\s*\(|assert\s*\(", surrounding_code
                )

                if not has_surrounding_error_handling and not has_error_handling:
                    file_path, line_number = self._find_code_location(contract_model, pattern)

                    finding = SecurityFinding(
                        id=f"flash_loan_call_no_error_handling_{pattern.replace('\\s*\\(', '').replace('\\', '')}",
                        title="闪电贷调用缺少错误处理",
                        description="检测到闪电贷调用处没有错误处理机制。闪电贷调用可能由于多种原因失败，"
                        + "如流动性不足或参数错误。不处理这些错误可能导致资金损失或合约状态不一致。"
                        + "建议使用try-catch结构或检查调用结果。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="flash_loan_security",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="flash_loan_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)
                    break  # 只添加一次这种类型的发现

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
