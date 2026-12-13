#!/usr/bin/env python3
"""
Base专用安全分析适配器

为Base提供专门的安全分析功能，包括OP Stack特性分析、
预编译合约检查、L1-L2消息传递验证和Base特有功能分析。

作者: Claude
日期: 2025-04-23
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


class BaseAdapter:
    """Base专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # Base特定的预编译合约
        self.base_precompiled_contracts = {
            "0x4200000000000000000000000000000000000002": "OVM_L1BlockNumber",
            "0x4200000000000000000000000000000000000007": "L1MessageSender",
            "0x4200000000000000000000000000000000000010": "L1Block",
            "0x4200000000000000000000000000000000000015": "BaseL1CrossDomainMessenger",
            "0x4200000000000000000000000000000000000016": "BaseBridge",
            "0x4200000000000000000000000000000000000018": "L2ToL1MessagePasser",
            "0x4200000000000000000000000000000000000019": "L2CrossDomainMessenger",
        }

        # Base特定的L1-L2交互函数
        self.base_l1_l2_patterns = {
            "sendMessage": "发送消息到L1",
            "sendMessageToL1": "发送消息到L1",
            "relayMessage": "中继消息",
            "relayMessageToL1": "中继消息到L1",
            "processMessageFromL1": "处理来自L1的消息",
            "sendETHToL1": "发送ETH到L1",
            "finalizeWithdrawalTransaction": "完成提款交易",
            "proveWithdrawalTransaction": "证明提款交易",
            "depositTransaction": "存款交易",
        }

        # Base特定的函数和特性
        self.base_features = {
            "CrossDomainMessenger": "跨域消息传递器",
            "L1Block": "L1区块信息",
            "L2ToL1MessagePasser": "L2到L1消息传递",
            "L1BlockNumber": "L1区块号",
            "L1MessageSender": "L1消息发送者",
            "depositETH": "存入ETH",
            "withdrawETH": "提取ETH",
            "withdrawTo": "提取到",
        }

        # Base特定的漏洞模式
        self.base_vulnerability_patterns = {
            r"assert\s*\(\s*block\.number\s*[<>=!]+": "基于区块号的逻辑",
            r"assert\s*\(\s*tx\.origin\s*==": "依赖tx.origin",
            r"selfdestruct\s*\(": "使用selfdestruct",
            r"blockhash\s*\(": "使用blockhash函数",
            r"assembly\s*\{": "使用内联汇编",
            r"delegatecall\s*\(": "使用delegatecall",
        }

        # Base特定的Gas和费用模型
        self.base_gas_patterns = {
            r"gasleft\(\)": "gasleft函数",
            r"gas\s*=": "Gas参数设置",
            r"gasprice": "Gas价格引用",
            r"l1Fee|l1GasUsed|l1BaseFee": "L1费用相关",
        }

        # Base特定的桥接接口
        self.base_bridge_patterns = {
            "depositETH": "存入ETH",
            "depositERC20": "存入ERC20",
            "withdrawETH": "提取ETH",
            "withdrawERC20": "提取ERC20",
            "finalizeETHWithdrawal": "完成ETH提取",
            "finalizeERC20Withdrawal": "完成ERC20提取",
            "bridgeETHToL1": "ETH桥接到L1",
            "bridgeERC20ToL1": "ERC20桥接到L1",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化Base适配器")
        return True

    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        分析智能合约

        Args:
            contract_model: The contract model to analyze.
            options: Optional analysis options.

        Returns:
            Analysis result.
        """
        analysis_id = f"base_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        start_time = datetime.now()

        try:
            # 准备分析选项
            options = options or {}

            # 执行分析
            findings = []

            # 根据合约语言选择处理方式
            if contract_model.language == ContractLanguage.SOLIDITY:
                solidity_findings = await self.analyze_solidity(contract_model, options)
                findings.extend(solidity_findings)
            else:
                # 其他语言暂不支持
                logger.warning(f"Base适配器暂不支持{contract_model.language}语言")
                finding = SecurityFinding(
                    id="base_unsupported_language",
                    title=f"不支持的合约语言: {contract_model.language}",
                    description=f"Base适配器目前只支持Solidity合约。检测到{contract_model.language}，无法提供完整分析。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="compatibility",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="base_analyzer",
                tool_version="1.0.0",
                findings=findings,
                execution_time=execution_time,
                success=True,
                metadata={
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
            logger.error(f"分析Base合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="base_analyzer",
                tool_version="1.0.0",
                findings=[],
                execution_time=execution_time,
                success=False,
                error_message=str(e),
                metadata={},
                created_at=end_time.isoformat(),
            )

            return error_result

    async def analyze_solidity(
        self, contract_model: ContractModel, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        分析Solidity合约

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 1. 检查预编译合约使用
        precompile_findings = await self._check_precompiled_contracts(contract_model)
        findings.extend(precompile_findings)

        # 2. 检查L1-L2交互
        l1_l2_findings = await self._check_l1_l2_interaction(contract_model)
        findings.extend(l1_l2_findings)

        # 3. 检查Base特定函数使用
        feature_findings = await self._check_base_specific_features(contract_model)
        findings.extend(feature_findings)

        # 4. 检查Base特定漏洞
        vulnerability_findings = await self._check_base_vulnerabilities(contract_model)
        findings.extend(vulnerability_findings)

        # 5. 检查Gas模型使用
        gas_findings = await self._check_gas_usage(contract_model)
        findings.extend(gas_findings)

        # 6. 检查跨链桥接和网关使用
        bridge_findings = await self._check_bridge_usage(contract_model)
        findings.extend(bridge_findings)

        # 7. 检查乐观汇总特定问题
        optimistic_findings = await self._check_optimistic_rollup_issues(contract_model)
        findings.extend(optimistic_findings)

        return findings

    async def _check_precompiled_contracts(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Base预编译合约使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查直接的预编译合约地址使用
        for address, name in self.base_precompiled_contracts.items():
            address_pattern = address.replace("0x", "0[xX]")
            if re.search(f"{address_pattern}", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"{address_pattern}"
                )

                finding = SecurityFinding(
                    id=f"base_precompiled_{name.lower().replace(' ', '_')}",
                    title=f"直接使用Base预编译合约: {name}",
                    description=f"合约直接引用Base预编译合约{name} ({address})。预编译合约的直接使用可能导致跨版本兼容性问题，建议使用接口或库。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="base_precompiled_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查通过接口使用预编译合约
        interface_patterns = [
            r"interface\s+ICrossDomainMessenger",
            r"interface\s+IL1Block",
            r"interface\s+IL2ToL1MessagePasser",
            r"interface\s+IL1MessageSender",
            r"interface\s+IBridge",
        ]

        for pattern in interface_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 提取接口名称
                match = re.search(pattern, combined_code)
                interface_name = match.group(0).replace("interface ", "").strip()

                finding = SecurityFinding(
                    id=f"base_interface_{interface_name.lower()}",
                    title=f"使用Base系统接口: {interface_name}",
                    description=f"合约使用Base系统接口{interface_name}。确保正确理解该接口的安全限制和使用要点，尤其是在系统升级后可能发生变化。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="base_system_interfaces",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_l1_l2_interaction(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查L1-L2交互

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查L1-L2交互函数使用
        for pattern, description in self.base_l1_l2_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"base_l1_l2_{pattern}",
                    title=f"使用Base {description}",
                    description=f"合约使用Base的{description}函数进行L1-L2交互。请注意以下关键事项:\n"
                    + "1. Base（基于OP Stack）的L1-L2消息有延迟和争议期考虑\n"
                    + "2. 从L2到L1的消息需要经过争议期（通常为1周）\n"
                    + "3. 应实现适当的错误恢复和超时处理机制\n"
                    + "4. 跨层消息应验证来源和消息内容",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="base_messaging",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

                # 检查是否有错误处理和验证
                if pattern in [
                    "processMessageFromL1",
                    "relayMessage",
                    "finalizeWithdrawalTransaction",
                ]:
                    validation_patterns = [
                        r"require\s*\(.*sender",
                        r"require\s*\(.*from",
                        r"require\s*\(.*origin",
                        r"require\s*\(.*l1",
                        r"assert\s*\(",
                    ]

                    has_validation = False
                    for validation_pattern in validation_patterns:
                        if re.search(validation_pattern, combined_code):
                            has_validation = True
                            break

                    if not has_validation:
                        finding = SecurityFinding(
                            id=f"base_l1_l2_{pattern}_no_validation",
                            title=f"{description}缺少验证",
                            description=f"合约使用{description}功能但可能缺少适当的来源验证。"
                            + "跨层消息应验证发送者和内容，防止伪造消息和欺骗攻击。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="base_messaging",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="base_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

                # 检查重放保护
                if pattern in ["sendMessage", "sendMessageToL1", "sendETHToL1"]:
                    replay_protection_patterns = [
                        r"nonce",
                        r"Nonce",
                        r"timestamp",
                        r"Timestamp",
                        r"block\.number",
                    ]

                    has_replay_protection = False
                    for replay_pattern in replay_protection_patterns:
                        if re.search(replay_pattern, combined_code):
                            has_replay_protection = True
                            break

                    if not has_replay_protection:
                        finding = SecurityFinding(
                            id=f"base_l1_l2_{pattern}_no_replay_protection",
                            title=f"{description}缺少重放保护",
                            description=f"合约使用{description}功能但可能缺少重放保护机制。"
                            + "建议实现nonce或时间戳检查以防止消息重放攻击。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.MEDIUM,
                            category="base_messaging",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="base_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        return findings

    async def _check_base_specific_features(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Base特定功能

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Base特定功能使用
        for pattern, description in self.base_features.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"base_feature_{pattern.lower()}",
                    title=f"使用Base特定功能: {description}",
                    description=f"合约使用Base特定功能: {description} ({pattern})。这会导致合约与其他EVM链不兼容。"
                    + "如果合约需要跨链部署，建议实现兼容性层或条件逻辑。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="base_compatibility",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1区块信息访问
        if re.search(r"L1Block|l1BlockNumber|getL1BlockNumber", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1Block|l1BlockNumber|getL1BlockNumber"
            )

            finding = SecurityFinding(
                id="base_l1_block_info",
                title="访问L1区块信息",
                description="合约访问L1区块信息。请注意，L1区块信息在Base上有延迟，不是实时的。"
                + "不应使用L1区块信息作为即时决策的依据，尤其是时间敏感操作。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.HIGH,
                category="base_l1_info",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_base_vulnerabilities(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Base特定漏洞

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Base特定漏洞模式
        for pattern, description in self.base_vulnerability_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"base_vulnerability_{pattern[:20].replace(' ', '_').replace('(', '').replace(')', '')}",
                    title=f"Base特定风险: {description}",
                    description=f"检测到在Base环境中存在风险的模式: {description}。"
                    + "Base中的某些EVM功能可能有微妙差异，可能导致不同的行为或额外风险。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="base_security",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查时间戳依赖
        if re.search(r"block\.timestamp", combined_code):
            file_path, line_number = self._find_code_location(contract_model, r"block\.timestamp")

            finding = SecurityFinding(
                id="base_block_timestamp",
                title="依赖区块时间戳",
                description="合约依赖block.timestamp。在Base上，区块时间戳和以太坊主网可能有差异。"
                + "如果合约依赖精确的时间戳进行关键决策，可能会导致不一致的行为。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="base_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查交易超时和延迟
        if re.search(r"deadline|timeout|validUntil", combined_code) and not re.search(
            r"\+\s*\d+\s*hours|\+\s*\d+\s*days", combined_code
        ):
            file_path, line_number = self._find_code_location(
                contract_model, r"deadline|timeout|validUntil"
            )

            finding = SecurityFinding(
                id="base_transaction_timeout",
                title="交易超时和延迟考虑",
                description="合约使用了交易截止时间或超时，但可能没有考虑Base上的交易可能比以太坊主网有更高的延迟。"
                + "建议使用更长的超时窗口，以适应L2可能的延迟。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.LOW,
                category="base_ux",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_gas_usage(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查Gas使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Base特定的Gas和费用模型
        for pattern, description in self.base_gas_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"base_gas_{pattern.replace('\\(\\)', '').replace('\\s*', '')}",
                    title=f"Base Gas模型: {description}",
                    description=f"合约使用{description}，这在Base中可能与以太坊主网有不同的行为。"
                    + "Base的Gas计算和费用结构包含L1数据费用，应确保适当考虑这些差异。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="base_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查高Gas成本操作
        high_gas_patterns = [
            (r"(?:for|while)\s*\(", "循环操作"),
            (r"new\s+\w+\[\]", "动态数组创建"),
            (r"storage", "存储操作"),
        ]

        for pattern, operation in high_gas_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"base_high_gas_{operation.replace(' ', '_')}",
                    title=f"Base中的高Gas成本{operation}",
                    description=f"合约使用{operation}，这在Base中可能导致比以太坊主网更高的Gas成本，"
                    + "因为L2交易还包含L1数据费用组件。考虑优化Gas使用以降低成本。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.LOW,
                    category="base_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1费用计算
        if re.search(r"l1Fee|getL1Fee|l1GasUsed|l1BaseFee", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"l1Fee|getL1Fee|l1GasUsed|l1BaseFee"
            )

            finding = SecurityFinding(
                id="base_l1_fee_calculation",
                title="Base L1费用计算",
                description="合约计算或引用L1费用。Base的交易成本包括L1数据费用和L2执行费用。"
                + "确保正确理解L1费用计算机制，避免费用估算不足导致交易失败或超额收费。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="base_gas",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_bridge_usage(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查桥接使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Base桥接使用
        for pattern, description in self.base_bridge_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"base_bridge_{pattern}",
                    title=f"使用Base桥接: {description}",
                    description=f"合约使用Base桥接的{description}功能。跨链资产转移存在以下风险:\n"
                    + "1. 跨链交易有延迟，不是即时的\n"
                    + "2. 从L2到L1的提款有7天争议期\n"
                    + "3. 应实现适当的错误处理机制\n"
                    + "4. 应验证跨链消息的有效性和完整性",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="base_bridge",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

                # 检查是否有错误处理
                if pattern.startswith("finalize") or pattern.startswith("withdraw"):
                    error_handling_patterns = [
                        r"try\s*{",
                        r"catch",
                        r"require\s*\(",
                        r"revert\s*\(",
                    ]

                    has_error_handling = False
                    for error_pattern in error_handling_patterns:
                        if re.search(error_pattern, combined_code):
                            has_error_handling = True
                            break

                    if not has_error_handling:
                        finding = SecurityFinding(
                            id=f"base_bridge_{pattern}_no_error_handling",
                            title=f"{description}缺少错误处理",
                            description=f"合约使用{description}功能但可能缺少适当的错误处理。"
                            + "跨链操作可能失败，应实现适当的错误处理和恢复机制。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="base_bridge",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="base_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查自定义桥接合约
        bridge_patterns = [r"[Bb]ridge", r"[Cc]ross[Cc]hain", r"L1[Tt]oL2", r"L2[Tt]oL1"]

        for pattern in bridge_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"base_custom_bridge_{pattern.lower()}",
                    title="自定义跨链桥接逻辑",
                    description="检测到可能的自定义跨链桥接逻辑。自定义桥接存在以下风险:\n"
                    + "1. 消息重放和双花攻击\n"
                    + "2. 跨链状态不一致\n"
                    + "3. 消息丢失和延迟处理\n"
                    + "建议使用Base官方桥接和消息系统以确保安全。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.LOW,
                    category="base_bridge",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="base_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break

        return findings

    async def _check_optimistic_rollup_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查乐观汇总特定问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否有合约从L2发送重要信息到L1
        if re.search(r"sendMessage|sendToL1|withdrawTo", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"sendMessage|sendToL1|withdrawTo"
            )

            finding = SecurityFinding(
                id="base_optimistic_withdrawal_time",
                title="Base乐观汇总提款时间",
                description="合约从Base（L2）发送消息到以太坊（L1）。注意，Base作为乐观汇总，"
                + "从L2到L1的消息需要等待7天的争议期才能最终处理。"
                + "确保你的应用逻辑能够处理这种延迟，并向用户清楚地传达这一信息。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="base_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查是否有对sequencer不可用的处理
        if not re.search(r"sequencer|Sequencer|SEQUENCER", combined_code) and re.search(
            r"L1Block|L1MessageSender|CrossDomainMessenger", combined_code
        ):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1Block|L1MessageSender|CrossDomainMessenger"
            )

            finding = SecurityFinding(
                id="base_sequencer_dependency",
                title="Base sequencer依赖",
                description="合约依赖Base的跨域消息传递，但可能没有考虑sequencer不可用的情况。"
                + "Base作为乐观汇总依赖中心化sequencer。建议实现应急机制，"
                + "以处理sequencer故障或审查的情况，尤其是对于关键功能。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="base_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查对L1回滚的处理
        has_l1_to_l2 = re.search(r"processMessageFromL1|receiveMessage", combined_code)
        has_rollback_handling = re.search(r"reorg|rollback|Reorg|Rollback", combined_code)

        if has_l1_to_l2 and not has_rollback_handling:
            file_path, line_number = self._find_code_location(
                contract_model, r"processMessageFromL1|receiveMessage"
            )

            finding = SecurityFinding(
                id="base_l1_rollback_handling",
                title="缺少L1回滚处理",
                description="合约处理来自L1的消息，但可能没有考虑L1链回滚的情况。"
                + "以太坊主网可能发生短暂回滚，导致Base处理的L1消息被撤销。"
                + "建议实现适当的回滚处理机制，或等待足够的L1确认后再处理消息。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category="base_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="base_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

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
