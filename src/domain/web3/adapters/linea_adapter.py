#!/usr/bin/env python3
"""
Linea专用安全分析适配器

为Linea提供专门的安全分析功能，包括zkEVM指令集分析、
预编译合约检查、L1-L2消息传递验证和Linea特有功能分析。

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


class LineaAdapter:
    """Linea专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # Linea特定的预编译合约
        self.linea_precompiled_contracts = {
            "0x0000000000000000000000000000000000000800": "L1MessageSender",
            "0x0000000000000000000000000000000000000801": "L1MessageRelayer",
            "0x0000000000000000000000000000000000000802": "L1Block",
            "0x0000000000000000000000000000000000000810": "LineaTokenBridge",
            "0x0000000000000000000000000000000000000811": "LineaETHBridge",
            "0x0000000000000000000000000000000000000812": "LineaMessageService",
        }

        # Linea特定的L1-L2交互函数
        self.linea_l1_l2_patterns = {
            "sendMessage": "发送消息到L1",
            "relayMessage": "中继消息",
            "processMessageFromL1": "处理来自L1的消息",
            "sendETHToL1": "发送ETH到L1",
            "sendTokenToL1": "发送Token到L1",
            "claimMessageFromL2": "从L2认领消息",
            "finalizeBridgeETH": "完成ETH桥接",
            "finalizeTokenBridge": "完成Token桥接",
        }

        # Linea特定的函数和特性
        self.linea_features = {
            "LineaMessageService": "Linea消息传递服务",
            "LineaTokenBridge": "Linea代币桥接",
            "LineaETHBridge": "Linea ETH桥接",
            "L1MessageSender": "L1消息发送者",
            "L1Block": "L1区块信息",
            "getL1BlockHash": "获取L1区块哈希",
            "estimateL1GasCost": "估算L1 Gas成本",
        }

        # Linea特定的漏洞模式
        self.linea_vulnerability_patterns = {
            r"assert\s*\(\s*block\.number\s*[<>=!]+": "基于区块号的逻辑",
            r"assert\s*\(\s*tx\.origin\s*==": "依赖tx.origin",
            r"selfdestruct\s*\(": "使用selfdestruct",
            r"blockhash\s*\(": "使用blockhash函数",
            r"assembly\s*\{": "使用内联汇编",
            r"delegatecall\s*\(": "使用delegatecall",
        }

        # Linea特定的Gas和费用模型
        self.linea_gas_patterns = {
            r"gasleft\(\)": "gasleft函数",
            r"gas\s*=": "Gas参数设置",
            r"gasprice": "Gas价格引用",
            r"L1GasCost": "L1 Gas成本",
        }

        # Linea特定的桥接接口
        self.linea_bridge_patterns = {
            "bridgeETHToL1": "ETH桥接到L1",
            "bridgeTokenToL1": "Token桥接到L1",
            "depositETH": "存入ETH",
            "depositToken": "存入Token",
            "withdrawETH": "提取ETH",
            "withdrawToken": "提取Token",
            "finalizeBridgeETH": "完成ETH桥接",
            "finalizeTokenBridge": "完成Token桥接",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化Linea适配器")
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
        analysis_id = f"linea_{datetime.now().strftime('%Y%m%d%H%M%S')}"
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
                logger.warning(f"Linea适配器暂不支持{contract_model.language}语言")
                finding = SecurityFinding(
                    id="linea_unsupported_language",
                    title=f"不支持的合约语言: {contract_model.language}",
                    description=f"Linea适配器目前只支持Solidity合约。检测到{contract_model.language}，无法提供完整分析。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="compatibility",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="linea_analyzer",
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
            logger.error(f"分析Linea合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="linea_analyzer",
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

        # 3. 检查Linea特定函数使用
        feature_findings = await self._check_linea_specific_features(contract_model)
        findings.extend(feature_findings)

        # 4. 检查Linea特定漏洞
        vulnerability_findings = await self._check_linea_vulnerabilities(contract_model)
        findings.extend(vulnerability_findings)

        # 5. 检查Gas模型使用
        gas_findings = await self._check_gas_usage(contract_model)
        findings.extend(gas_findings)

        # 6. 检查跨链桥接和网关使用
        bridge_findings = await self._check_bridge_usage(contract_model)
        findings.extend(bridge_findings)

        # 7. 检查ZK证明相关的限制
        zk_findings = await self._check_zk_limitations(contract_model)
        findings.extend(zk_findings)

        return findings

    async def _check_precompiled_contracts(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Linea预编译合约使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查直接的预编译合约地址使用
        for address, name in self.linea_precompiled_contracts.items():
            address_pattern = address.replace("0x", "0[xX]")
            if re.search(f"{address_pattern}", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"{address_pattern}"
                )

                finding = SecurityFinding(
                    id=f"linea_precompiled_{name.lower().replace(' ', '_')}",
                    title=f"直接使用Linea预编译合约: {name}",
                    description=f"合约直接引用Linea预编译合约{name} ({address})。预编译合约的直接使用可能导致跨版本兼容性问题，建议使用接口或库。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="linea_precompiled_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查通过接口使用预编译合约
        interface_patterns = [
            r"interface\s+ILineaMessageService",
            r"interface\s+ILineaTokenBridge",
            r"interface\s+ILineaETHBridge",
            r"interface\s+IL1MessageSender",
            r"interface\s+IL1Block",
        ]

        for pattern in interface_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 提取接口名称
                match = re.search(pattern, combined_code)
                interface_name = match.group(0).replace("interface ", "").strip()

                finding = SecurityFinding(
                    id=f"linea_interface_{interface_name.lower()}",
                    title=f"使用Linea系统接口: {interface_name}",
                    description=f"合约使用Linea系统接口{interface_name}。确保正确理解该接口的安全限制和使用要点，尤其是在系统升级后可能发生变化。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="linea_system_interfaces",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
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
        for pattern, description in self.linea_l1_l2_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"linea_l1_l2_{pattern}",
                    title=f"使用Linea {description}",
                    description=f"合约使用Linea的{description}函数进行L1-L2交互。请注意以下关键事项:\n"
                    + "1. Linea的L1-L2消息有延迟和最终性考虑\n"
                    + "2. 消息可能因为L2回滚而丢失\n"
                    + "3. 应实现适当的错误恢复和超时处理机制\n"
                    + "4. 跨层消息应验证来源和消息内容",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="linea_messaging",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

                # 检查是否有错误处理和验证
                if pattern in [
                    "processMessageFromL1",
                    "relayMessage",
                    "finalizeBridgeETH",
                    "finalizeTokenBridge",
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
                            id=f"linea_l1_l2_{pattern}_no_validation",
                            title=f"{description}缺少验证",
                            description=f"合约使用{description}功能但可能缺少适当的来源验证。"
                            + "跨层消息应验证发送者和内容，防止伪造消息和欺骗攻击。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="linea_messaging",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="linea_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

                # 检查重放保护
                if pattern in ["sendMessage", "sendETHToL1", "sendTokenToL1"]:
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
                            id=f"linea_l1_l2_{pattern}_no_replay_protection",
                            title=f"{description}缺少重放保护",
                            description=f"合约使用{description}功能但可能缺少重放保护机制。"
                            + "建议实现nonce或时间戳检查以防止消息重放攻击。",
                            severity=FindingSeverity.MEDIUM,
                            confidence=FindingConfidence.MEDIUM,
                            category="linea_messaging",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="linea_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        return findings

    async def _check_linea_specific_features(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Linea特定功能

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Linea特定功能使用
        for pattern, description in self.linea_features.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"linea_feature_{pattern.lower()}",
                    title=f"使用Linea特定功能: {description}",
                    description=f"合约使用Linea特定功能: {description} ({pattern})。这会导致合约与其他EVM链不兼容。"
                    + "如果合约需要跨链部署，建议实现兼容性层或条件逻辑。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="linea_compatibility",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1区块信息访问
        if re.search(r"L1Block|l1BlockInfo|getL1BlockHash", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1Block|l1BlockInfo|getL1BlockHash"
            )

            finding = SecurityFinding(
                id="linea_l1_block_info",
                title="访问L1区块信息",
                description="合约访问L1区块信息。请注意，L1区块信息在Linea上有延迟，不是实时的。"
                + "不应使用L1区块信息作为即时决策的依据，尤其是时间敏感操作。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.HIGH,
                category="linea_l1_info",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="linea_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_linea_vulnerabilities(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Linea特定漏洞

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Linea特定漏洞模式
        for pattern, description in self.linea_vulnerability_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"linea_vulnerability_{pattern[:20].replace(' ', '_').replace('(', '').replace(')', '')}",
                    title=f"Linea特定风险: {description}",
                    description=f"检测到在Linea环境中存在风险的模式: {description}。"
                    + "Linea中的某些EVM功能可能有微妙差异，可能导致不同的行为或额外风险。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="linea_security",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查时间戳依赖
        if re.search(r"block\.timestamp", combined_code):
            file_path, line_number = self._find_code_location(contract_model, r"block\.timestamp")

            finding = SecurityFinding(
                id="linea_block_timestamp",
                title="依赖区块时间戳",
                description="合约依赖block.timestamp。在Linea上，区块时间戳和以太坊主网可能有差异。"
                + "如果合约依赖精确的时间戳进行关键决策，可能会导致不一致的行为。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="linea_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="linea_adapter",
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
                id="linea_transaction_timeout",
                title="交易超时和延迟考虑",
                description="合约使用了交易截止时间或超时，但可能没有考虑Linea上的交易可能比以太坊主网有更高的延迟。"
                + "建议使用更长的超时窗口，以适应L2可能的延迟。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.LOW,
                category="linea_ux",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="linea_adapter",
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

        # 检查Linea特定的Gas和费用模型
        for pattern, description in self.linea_gas_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"linea_gas_{pattern.replace('\\(\\)', '').replace('\\s*', '')}",
                    title=f"Linea Gas模型: {description}",
                    description=f"合约使用{description}，这在Linea中可能与以太坊主网有不同的行为。"
                    + "Linea的Gas计算和费用结构包含L1数据费用，应确保适当考虑这些差异。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="linea_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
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
                    id=f"linea_high_gas_{operation.replace(' ', '_')}",
                    title=f"Linea中的高Gas成本{operation}",
                    description=f"合约使用{operation}，这在Linea中可能导致比以太坊主网更高的Gas成本，"
                    + "因为L2交易还包含L1数据费用组件。考虑优化Gas使用以降低成本。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.LOW,
                    category="linea_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1费用计算
        if re.search(r"L1GasCost|estimateL1Gas|l1Fee", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1GasCost|estimateL1Gas|l1Fee"
            )

            finding = SecurityFinding(
                id="linea_l1_fee_calculation",
                title="Linea L1费用计算",
                description="合约计算或引用L1费用。Linea的交易成本包括L1数据费用和L2执行费用。"
                + "确保正确理解L1费用计算机制，避免费用估算不足导致交易失败或超额收费。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="linea_gas",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="linea_adapter",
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

        # 检查Linea桥接使用
        for pattern, description in self.linea_bridge_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"linea_bridge_{pattern}",
                    title=f"使用Linea桥接: {description}",
                    description=f"合约使用Linea桥接的{description}功能。跨链资产转移存在以下风险:\n"
                    + "1. 跨链交易有延迟，不是即时的\n"
                    + "2. 桥接合约可能有升级或更改\n"
                    + "3. 应实现适当的错误处理机制\n"
                    + "4. 应验证跨链消息的有效性和完整性",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="linea_bridge",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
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
                            id=f"linea_bridge_{pattern}_no_error_handling",
                            title=f"{description}缺少错误处理",
                            description=f"合约使用{description}功能但可能缺少适当的错误处理。"
                            + "跨链操作可能失败，应实现适当的错误处理和恢复机制。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="linea_bridge",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="linea_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        # 检查自定义桥接合约
        bridge_patterns = [r"[Bb]ridge", r"[Cc]ross[Cc]hain", r"L1[Tt]oL2", r"L2[Tt]oL1"]

        for pattern in bridge_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"linea_custom_bridge_{pattern.lower()}",
                    title="自定义跨链桥接逻辑",
                    description="检测到可能的自定义跨链桥接逻辑。自定义桥接存在以下风险:\n"
                    + "1. 消息重放和双花攻击\n"
                    + "2. 跨链状态不一致\n"
                    + "3. 消息丢失和延迟处理\n"
                    + "建议使用Linea官方桥接和消息系统以确保安全。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.LOW,
                    category="linea_bridge",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break

        return findings

    async def _check_zk_limitations(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查ZK证明系统的限制

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查潜在的计算密集型操作
        compute_intensive_patterns = [
            (r"keccak256\s*\(|sha3\s*\(|sha256\s*\(", "密码学哈希函数"),
            (r"ecrecover\s*\(", "椭圆曲线恢复"),
            (r"(?:for|while)\s*\([^{]*\{[^}]*(?:for|while)", "嵌套循环"),
        ]

        for pattern, operation in compute_intensive_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"linea_zk_intensive_{operation.replace(' ', '_')}",
                    title=f"在Linea zkEVM中的计算密集型{operation}",
                    description=f"合约使用{operation}，这在Linea的zkEVM中可能导致更高的计算成本和更长的证明时间。"
                    + "虽然这些操作是支持的，但在zkEVM环境中它们的成本可能显著高于标准EVM。考虑优化或替代方案。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="linea_zk_limitations",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查复杂存储访问模式
        storage_patterns = [
            (r"mapping\s*\([^)]+\)\s*=>\s*mapping", "嵌套映射"),
            (r"bytes\s+storage|string\s+storage", "动态存储数组"),
            (r"\[\s*\]\s+storage", "动态存储数组"),
        ]

        for pattern, storage_type in storage_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"linea_zk_storage_{storage_type.replace(' ', '_')}",
                    title=f"在Linea zkEVM中的复杂存储: {storage_type}",
                    description=f"合约使用{storage_type}，这在Linea的zkEVM中可能导致更复杂的存储证明和更高的Gas成本。"
                    + "复杂的存储访问模式在zk证明系统中可能产生额外开销。考虑简化存储结构以提高效率。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.LOW,
                    category="linea_zk_limitations",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="linea_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查内联汇编使用
        if re.search(r"assembly\s*{", combined_code):
            file_path, line_number = self._find_code_location(contract_model, r"assembly\s*{")

            finding = SecurityFinding(
                id="linea_zk_assembly",
                title="在Linea zkEVM中使用内联汇编",
                description="合约使用Solidity内联汇编。在Linea的zkEVM中，某些汇编操作可能不受支持或行为不同。"
                + "内联汇编可能导致与zkEVM兼容性问题，应谨慎使用并充分测试。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="linea_zk_limitations",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="linea_adapter",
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
