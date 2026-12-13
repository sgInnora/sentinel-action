#!/usr/bin/env python3
"""
Arbitrum专用安全分析适配器

为Arbitrum提供专门的安全分析功能，包括Optimistic Rollup特性分析、
预编译合约检查、L1-L2消息传递验证和Arbitrum特有功能分析。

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


class ArbitrumAdapter:
    """Arbitrum专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # Arbitrum特定的预编译合约
        self.arbitrum_precompiled_contracts = {
            "0x0000000000000000000000000000000000000064": "ArbSys",
            "0x000000000000000000000000000000000000006C": "ArbRetryableTx",
            "0x0000000000000000000000000000000000000066": "ArbGasInfo",
            "0x0000000000000000000000000000000000000065": "ArbAddressTable",
            "0x000000000000000000000000000000000000006F": "ArbStatistics",
            "0x000000000000000000000000000000000000006E": "ArbOwnerPublic",
        }

        # Arbitrum特定的L1-L2交互函数
        self.arbitrum_l1_l2_patterns = {
            "sendTxToL1": "发送交易到L1",
            "sendMessageToL1": "发送消息到L1",
            "createRetryableTicket": "创建可重试票据",
            "redeem": "赎回重试票据",
            "submitRetryableTx": "提交可重试交易",
            "processMessageFromL1": "处理来自L1的消息",
        }

        # Arbitrum特定的函数和特性
        self.arbitrum_features = {
            "ArbSys": "Arbitrum系统接口",
            "ArbRetryableTx": "Arbitrum可重试交易",
            "ArbGasInfo": "Arbitrum Gas信息",
            "ArbAddressTable": "Arbitrum地址表",
            "L1BlockNumber": "L1区块号",
            "sendArbMessage": "发送Arbitrum消息",
            "getL1GasEstimate": "获取L1 Gas估计",
        }

        # Arbitrum特定的漏洞模式
        self.arbitrum_vulnerability_patterns = {
            r"assert\s*\(\s*block\.number\s*[<>=!]+": "基于区块号的逻辑",
            r"assert\s*\(\s*tx\.origin\s*==": "依赖tx.origin",
            r"selfdestruct\s*\(": "使用selfdestruct",
            r"blockhash\s*\(": "使用blockhash函数",
            r"assembly\s*\{": "使用内联汇编",
            r"delegatecall\s*\(": "使用delegatecall",
        }

        # Arbitrum特定的Gas和费用模型
        self.arbitrum_gas_patterns = {
            r"gasleft\(\)": "gasleft函数",
            r"gas\s*=": "Gas参数设置",
            r"gasprice": "Gas价格引用",
            r"L1GasEstimate": "L1 Gas估计",
        }

        # Arbitrum特定的桥接接口
        self.arbitrum_bridge_patterns = {
            "outboundTransfer": "转账出站",
            "depositEth": "存入ETH",
            "withdrawEth": "提取ETH",
            "sendEthToL1": "发送ETH到L1",
            "sendTokenToL1": "发送Token到L1",
            "finalizeInboundTransfer": "完成入站转账",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化Arbitrum适配器")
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
        analysis_id = f"arbitrum_{datetime.now().strftime('%Y%m%d%H%M%S')}"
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
                logger.warning(f"Arbitrum适配器暂不支持{contract_model.language}语言")
                finding = SecurityFinding(
                    id="arbitrum_unsupported_language",
                    title=f"不支持的合约语言: {contract_model.language}",
                    description=f"Arbitrum适配器目前只支持Solidity合约。检测到{contract_model.language}，无法提供完整分析。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="compatibility",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="arbitrum_analyzer",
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
            logger.error(f"分析Arbitrum合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="arbitrum_analyzer",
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

        # 3. 检查Arbitrum特定函数使用
        feature_findings = await self._check_arbitrum_specific_features(contract_model)
        findings.extend(feature_findings)

        # 4. 检查Arbitrum特定漏洞
        vulnerability_findings = await self._check_arbitrum_vulnerabilities(contract_model)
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
        检查Arbitrum预编译合约使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查直接的预编译合约地址使用
        for address, name in self.arbitrum_precompiled_contracts.items():
            address_pattern = address.replace("0x", "0[xX]")
            if re.search(f"{address_pattern}", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"{address_pattern}"
                )

                finding = SecurityFinding(
                    id=f"arbitrum_precompiled_{name.lower().replace(' ', '_')}",
                    title=f"直接使用Arbitrum预编译合约: {name}",
                    description=f"合约直接引用Arbitrum预编译合约{name} ({address})。预编译合约的直接使用可能导致跨版本兼容性问题，建议使用接口或库。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="arbitrum_precompiled_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查通过接口使用预编译合约
        interface_patterns = [
            r"interface\s+IArbSys",
            r"interface\s+IArbRetryableTx",
            r"interface\s+IArbGasInfo",
            r"interface\s+IArbAddressTable",
        ]

        for pattern in interface_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 提取接口名称
                match = re.search(pattern, combined_code)
                interface_name = match.group(0).replace("interface ", "").strip()

                finding = SecurityFinding(
                    id=f"arbitrum_interface_{interface_name.lower()}",
                    title=f"使用Arbitrum系统接口: {interface_name}",
                    description=f"合约使用Arbitrum系统接口{interface_name}。确保正确理解该接口的安全限制和使用要点，尤其是在系统升级后可能发生变化。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="arbitrum_system_interfaces",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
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

        # 检查L1->L2消息处理
        l1_to_l2_patterns = [
            r"processMessageFromL1",
            r"ArbRetryableTx",
            r"createRetryableTicket",
            r"redeem",
        ]

        for pattern in l1_to_l2_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"arbitrum_l1_to_l2_{pattern.lower()}",
                    title=f"Arbitrum L1到L2交互: {pattern}",
                    description="合约处理来自L1的消息或使用可重试票据。确保正确验证消息来源和权限，并处理重试逻辑。"
                    + "Arbitrum的L1->L2消息在一定时间内可重试，如果不正确处理可能导致安全问题。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="arbitrum_l1_l2_interaction",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L2->L1消息发送
        l2_to_l1_patterns = [r"sendTxToL1", r"sendMessageToL1", r"sendEthToL1"]

        for pattern in l2_to_l1_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 检查是否有争议期处理
                dispute_period_handled = re.search(
                    r"7\s*days|168\s*hours|604800\s*seconds", combined_code
                )

                severity = (
                    FindingSeverity.HIGH if not dispute_period_handled else FindingSeverity.MEDIUM
                )
                confidence = FindingConfidence.MEDIUM

                description = "合约从Arbitrum发送消息到以太坊主网。Arbitrum作为乐观汇总，从L2到L1的消息需要等待大约7天的争议期才能最终确认。"

                if not dispute_period_handled:
                    description += " 警告：未检测到代码中处理争议期的逻辑，这可能导致用户错误假设消息已最终确认。"

                description += " 确保您的应用逻辑考虑了这种延迟，并向用户清楚地传达这一信息。"

                finding = SecurityFinding(
                    id=f"arbitrum_l2_to_l1_{pattern.lower()}",
                    title=f"Arbitrum L2到L1交互: {pattern}",
                    description=description,
                    severity=severity,
                    confidence=confidence,
                    category="arbitrum_l1_l2_interaction",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_arbitrum_specific_features(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Arbitrum特定功能

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Arbitrum特定功能的使用
        for feature, description in self.arbitrum_features.items():
            if re.search(feature, combined_code):
                file_path, line_number = self._find_code_location(contract_model, feature)

                finding = SecurityFinding(
                    id=f"arbitrum_feature_{feature.lower()}",
                    title=f"使用Arbitrum特定功能: {description}",
                    description=f"合约使用Arbitrum特定的{description}功能。这会使合约与其他EVM链不兼容，确保用户了解这一限制。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="arbitrum_specific_features",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1区块访问
        if re.search(r"L1BlockNumber|arbSys\.arbBlockNumber", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1BlockNumber|arbSys\.arbBlockNumber"
            )

            finding = SecurityFinding(
                id="arbitrum_l1_block_access",
                title="访问Arbitrum L1区块信息",
                description="合约访问以太坊L1区块信息。请注意，Arbitrum上的L1区块信息有延迟，不应用于时间敏感的逻辑。确保您的合约能够处理这种延迟。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="arbitrum_l1_data_access",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="arbitrum_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_arbitrum_vulnerabilities(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Arbitrum特定漏洞

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查漏洞模式
        for pattern, vulnerability in self.arbitrum_vulnerability_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                description = f"在Arbitrum上，{vulnerability}可能导致不同于以太坊主网的行为。"
                severity = FindingSeverity.MEDIUM

                if "区块号" in vulnerability:
                    description += " 在Arbitrum上，区块号不具有与以太坊主网相同的语义，不应用于时间测量或超时逻辑。"
                elif "tx.origin" in vulnerability:
                    description += (
                        " 在Arbitrum上，tx.origin可能有不同的安全含义，特别是对于跨链交互。"
                    )
                elif "selfdestruct" in vulnerability:
                    description += " 在Arbitrum上，selfdestruct操作可能有不同的行为或性能特性。"
                    severity = FindingSeverity.HIGH
                elif "blockhash" in vulnerability:
                    description += " 在Arbitrum上，blockhash函数可能返回与以太坊主网不同的值或具有不同的可用性。"
                elif "内联汇编" in vulnerability:
                    description += " 在Arbitrum上，某些汇编操作可能有不同的行为或成本。"
                    severity = FindingSeverity.HIGH
                elif "delegatecall" in vulnerability:
                    description += (
                        " 在Arbitrum上，delegatecall在与预编译合约交互时可能有不可预期的行为。"
                    )
                    severity = FindingSeverity.HIGH

                finding = SecurityFinding(
                    id=f"arbitrum_vulnerability_{vulnerability.replace(' ', '_')}",
                    title=f"Arbitrum潜在问题: {vulnerability}",
                    description=description,
                    severity=severity,
                    confidence=FindingConfidence.MEDIUM,
                    category="arbitrum_vulnerabilities",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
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

        # 检查Arbitrum特定的Gas和费用模型
        for pattern, description in self.arbitrum_gas_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"arbitrum_gas_{pattern.replace('\\(\\)', '').replace('\\s*', '')}",
                    title=f"Arbitrum Gas模型: {description}",
                    description=f"合约使用{description}，这在Arbitrum中可能与以太坊主网有不同的行为。"
                    + "Arbitrum的Gas计算比以太坊更复杂，包括L1和L2计算组件。应确保适当考虑这些差异。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="arbitrum_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1组件计算
        if re.search(r"getL1GasEstimate|getL1BaseFeeEstimate|ArbGasInfo", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"getL1GasEstimate|getL1BaseFeeEstimate|ArbGasInfo"
            )

            finding = SecurityFinding(
                id="arbitrum_l1_gas_estimation",
                title="Arbitrum L1 Gas估计",
                description="合约尝试估计Arbitrum交易的L1 Gas成本。请注意，这些估计可能不准确，并且随时间变化。"
                + "确保合约能够处理估计不准确的情况，并考虑添加适当的缓冲以避免交易失败。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="arbitrum_gas",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="arbitrum_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_bridge_usage(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查Arbitrum桥接使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查桥接函数调用
        for function, description in self.arbitrum_bridge_patterns.items():
            if re.search(function, combined_code):
                file_path, line_number = self._find_code_location(contract_model, function)

                # 检查错误处理
                has_error_handling = re.search(r"require|assert|revert|try|catch", combined_code)

                severity = FindingSeverity.MEDIUM
                confidence = FindingConfidence.MEDIUM
                description_text = (
                    f"合约使用Arbitrum桥接{description}功能。跨链资产转移需要处理以下风险："
                )

                if not has_error_handling:
                    severity = FindingSeverity.HIGH
                    description_text += (
                        "\n警告：未检测到适当的错误处理。桥接操作可能失败，应实现错误处理机制。"
                    )

                description_text += """
1. L2→L1转移有7天争议期，需要明确向用户传达
2. 桥接操作可能因多种原因失败，包括Gas不足、合约错误或网络问题
3. 在系统升级期间，桥接功能可能暂时不可用

建议实现适当的错误处理、超时和回退机制，确保资金安全。"""

                finding = SecurityFinding(
                    id=f"arbitrum_bridge_{function.lower()}",
                    title=f"Arbitrum桥接使用: {description}",
                    description=description_text,
                    severity=severity,
                    confidence=confidence,
                    category="arbitrum_bridge",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="arbitrum_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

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

        # 检查是否使用sendTxToL1或sendMessageToL1
        if re.search(r"sendTxToL1|sendMessageToL1", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"sendTxToL1|sendMessageToL1"
            )

            finding = SecurityFinding(
                id="arbitrum_optimistic_confirmation_time",
                title="Arbitrum乐观汇总确认时间",
                description="合约从Arbitrum（L2）发送消息到以太坊（L1）。请注意，Arbitrum作为乐观汇总，"
                + "从L2到L1的消息需要等待争议期（约7天）才能最终确认。"
                + "确保您的应用逻辑能够处理这种延迟，并向用户清楚地传达这一信息。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="arbitrum_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="arbitrum_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查是否有对sequencer不可用的处理
        if not re.search(r"sequencer|Sequencer|SEQUENCER", combined_code) and re.search(
            r"ArbSys|sendTxToL1|L1MessageSender", combined_code
        ):
            file_path, line_number = self._find_code_location(
                contract_model, r"ArbSys|sendTxToL1|L1MessageSender"
            )

            finding = SecurityFinding(
                id="arbitrum_sequencer_dependency",
                title="Arbitrum sequencer依赖",
                description="合约依赖Arbitrum的跨域消息传递，但可能没有考虑sequencer不可用的情况。"
                + "Arbitrum作为乐观汇总依赖中心化sequencer。建议实现应急机制，"
                + "以处理sequencer故障或审查的情况，尤其是对于关键功能。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="arbitrum_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="arbitrum_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查可重试票据处理
        if re.search(r"createRetryableTicket|redeem", combined_code):
            # 检查是否有超时处理
            has_timeout_handling = re.search(
                r"timeout|Timeout|expiryTime|ExpiryTime", combined_code
            )

            file_path, line_number = self._find_code_location(
                contract_model, r"createRetryableTicket|redeem"
            )

            severity = FindingSeverity.MEDIUM
            confidence = FindingConfidence.MEDIUM
            description = (
                "合约使用Arbitrum可重试票据功能。可重试票据有以下特性：\n"
                "1. 它们有有限的重试窗口，过期后无法赎回\n"
                "2. 它们需要足够的Gas预付款才能执行\n"
            )

            if not has_timeout_handling:
                severity = FindingSeverity.HIGH
                description += (
                    "警告：未检测到可重试票据的超时处理。应实现适当的超时处理以防止资金丢失。\n"
                )

            description += "建议实现监控和超时处理机制，确保可重试票据不会无法执行而导致资金锁定。"

            finding = SecurityFinding(
                id="arbitrum_retryable_ticket_handling",
                title="Arbitrum可重试票据处理",
                description=description,
                severity=severity,
                confidence=confidence,
                category="arbitrum_retryable_tickets",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="arbitrum_adapter",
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
