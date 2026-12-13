#!/usr/bin/env python3
"""
Optimism专用安全分析适配器

为Optimism提供专门的安全分析功能，包括Optimistic Rollup特性分析、
预编译合约检查、L1-L2消息传递验证和Optimism特有功能分析。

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


class OptimismAdapter:
    """Optimism专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # Optimism特定的预编译合约
        self.optimism_precompiled_contracts = {
            "0x4200000000000000000000000000000000000002": "OVM_L1BlockNumber",
            "0x4200000000000000000000000000000000000006": "L1MessageSender",
            "0x4200000000000000000000000000000000000007": "L2ToL1MessagePasser",
            "0x420000000000000000000000000000000000000a": "L1Block",
            "0x4200000000000000000000000000000000000010": "GasPriceOracle",
            "0x4200000000000000000000000000000000000015": "L1BlockNumber",
            "0x4200000000000000000000000000000000000016": "L1BlockL2GasUsed",
            "0x4200000000000000000000000000000000000042": "OVM_DeployerWhitelist",
        }

        # Optimism特定的L1-L2交互函数
        self.optimism_l1_l2_patterns = {
            "CrossDomainMessenger": "跨域消息传递器",
            "sendMessage": "发送跨域消息",
            "relayMessage": "中继跨域消息",
            "L1CrossDomainMessenger": "L1跨域消息传递器",
            "L2CrossDomainMessenger": "L2跨域消息传递器",
            "xDomainMessageSender": "跨域消息发送者",
        }

        # Optimism特定的函数和特性
        self.optimism_features = {
            "OVM_": "Optimism虚拟机",
            "L1Block": "L1区块信息",
            "L1BlockNumber": "L1区块号",
            "L1MessageSender": "L1消息发送者",
            "L2ToL1MessagePasser": "L2到L1消息传递器",
            "GasPriceOracle": "Gas价格预言机",
        }

        # Optimism特定的漏洞模式
        self.optimism_vulnerability_patterns = {
            r"assert\s*\(\s*block\.number\s*[<>=!]+": "基于区块号的逻辑",
            r"assert\s*\(\s*tx\.origin\s*==": "依赖tx.origin",
            r"selfdestruct\s*\(": "使用selfdestruct",
            r"blockhash\s*\(": "使用blockhash函数",
            r"assembly\s*\{": "使用内联汇编",
            r"delegatecall\s*\(": "使用delegatecall",
        }

        # Optimism特定的Gas和费用模型
        self.optimism_gas_patterns = {
            r"gasleft\(\)": "gasleft函数",
            r"gas\s*=": "Gas参数设置",
            r"gasprice": "Gas价格引用",
            r"GasPriceOracle": "Gas价格预言机",
        }

        # Optimism特定的桥接接口
        self.optimism_bridge_patterns = {
            "depositETH": "存入ETH",
            "depositERC20": "存入ERC20",
            "withdrawETH": "提取ETH",
            "withdrawERC20": "提取ERC20",
            "finalizeETHWithdrawal": "完成ETH提款",
            "finalizeERC20Withdrawal": "完成ERC20提款",
            "StandardBridge": "标准桥接器",
            "L1StandardBridge": "L1标准桥接器",
            "L2StandardBridge": "L2标准桥接器",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化Optimism适配器")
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
        analysis_id = f"optimism_{datetime.now().strftime('%Y%m%d%H%M%S')}"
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
                logger.warning(f"Optimism适配器暂不支持{contract_model.language}语言")
                finding = SecurityFinding(
                    id="optimism_unsupported_language",
                    title=f"不支持的合约语言: {contract_model.language}",
                    description=f"Optimism适配器目前只支持Solidity合约。检测到{contract_model.language}，无法提供完整分析。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="compatibility",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="optimism_analyzer",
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
            logger.error(f"分析Optimism合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="optimism_analyzer",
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

        # 3. 检查Optimism特定函数使用
        feature_findings = await self._check_optimism_specific_features(contract_model)
        findings.extend(feature_findings)

        # 4. 检查Optimism特定漏洞
        vulnerability_findings = await self._check_optimism_vulnerabilities(contract_model)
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
        检查Optimism预编译合约使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查直接的预编译合约地址使用
        for address, name in self.optimism_precompiled_contracts.items():
            address_pattern = address.replace("0x", "0[xX]")
            if re.search(f"{address_pattern}", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"{address_pattern}"
                )

                finding = SecurityFinding(
                    id=f"optimism_precompiled_{name.lower().replace(' ', '_')}",
                    title=f"直接使用Optimism预编译合约: {name}",
                    description=f"合约直接引用Optimism预编译合约{name} ({address})。预编译合约的直接使用可能导致跨版本兼容性问题，建议使用接口或库。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="optimism_precompiled_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查通过接口使用预编译合约
        interface_patterns = [
            r"interface\s+IOVMEth|OVM_ETH",
            r"interface\s+IL1Block|L1Block",
            r"interface\s+IL2ToL1MessagePasser|L2ToL1MessagePasser",
            r"interface\s+IGasPriceOracle|GasPriceOracle",
        ]

        for pattern in interface_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 提取接口名称
                match = re.search(pattern, combined_code)
                interface_name = match.group(0).replace("interface ", "").strip()

                finding = SecurityFinding(
                    id=f"optimism_interface_{interface_name.lower()}",
                    title=f"使用Optimism系统接口: {interface_name}",
                    description=f"合约使用Optimism系统接口{interface_name}。确保正确理解该接口的安全限制和使用要点，尤其是在系统升级后可能发生变化。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="optimism_system_interfaces",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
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

        # 检查跨域消息传递
        for pattern, description in self.optimism_l1_l2_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                severity = FindingSeverity.MEDIUM

                # 检查是否有重放保护
                has_replay_protection = re.search(r"nonce|xDomainMessageSender", combined_code)
                if not has_replay_protection and pattern in ["sendMessage", "relayMessage"]:
                    severity = FindingSeverity.HIGH

                finding = SecurityFinding(
                    id=f"optimism_l1_l2_{pattern.lower()}",
                    title=f"Optimism跨域消息: {description}",
                    description=f"合约使用Optimism的{description}功能，这涉及L1和L2之间的消息传递。"
                    + "跨域消息可能存在重放和权限问题。确保实现适当的验证和权限检查。"
                    + ("" if has_replay_protection else " 警告：未检测到重放保护机制。"),
                    severity=severity,
                    confidence=FindingConfidence.MEDIUM,
                    category="optimism_cross_domain_messaging",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L2到L1消息发送
        if re.search(r"L2ToL1MessagePasser|sendMessage|messenger\.sendMessage", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L2ToL1MessagePasser|sendMessage|messenger\.sendMessage"
            )

            # 检查是否有争议期处理
            dispute_period_handled = re.search(
                r"7\s*days|168\s*hours|604800\s*seconds", combined_code
            )

            severity = (
                FindingSeverity.HIGH if not dispute_period_handled else FindingSeverity.MEDIUM
            )

            description = (
                "合约从Optimism (L2)发送消息到以太坊主网(L1)。Optimism作为乐观汇总，"
                + "从L2到L1的消息需要等待大约7天的争议期才能最终确认。"
            )

            if not dispute_period_handled:
                description += (
                    " 警告：未检测到代码中处理争议期的逻辑，这可能导致用户错误假设消息已最终确认。"
                )

            description += " 确保您的应用逻辑考虑了这种延迟，并向用户清楚地传达这一信息。"

            finding = SecurityFinding(
                id="optimism_l2_to_l1_message",
                title="Optimism L2到L1消息传递",
                description=description,
                severity=severity,
                confidence=FindingConfidence.MEDIUM,
                category="optimism_cross_domain_messaging",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_optimism_specific_features(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Optimism特定功能

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查Optimism特定功能的使用
        for feature, description in self.optimism_features.items():
            if re.search(feature, combined_code):
                file_path, line_number = self._find_code_location(contract_model, feature)

                finding = SecurityFinding(
                    id=f"optimism_feature_{feature.lower()}",
                    title=f"使用Optimism特定功能: {description}",
                    description=f"合约使用Optimism特定的{description}功能。这会使合约与其他EVM链不兼容，确保用户了解这一限制。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="optimism_specific_features",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1区块访问
        if re.search(r"L1Block|L1BlockNumber|l1BlockNumber", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1Block|L1BlockNumber|l1BlockNumber"
            )

            finding = SecurityFinding(
                id="optimism_l1_block_access",
                title="访问Optimism L1区块信息",
                description="合约访问以太坊L1区块信息。请注意，在Optimism上的L1区块信息有延迟，不应用于时间敏感的逻辑。确保您的合约能够处理这种延迟。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="optimism_l1_data_access",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_optimism_vulnerabilities(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Optimism特定漏洞

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查漏洞模式
        for pattern, vulnerability in self.optimism_vulnerability_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                description = f"在Optimism上，{vulnerability}可能导致不同于以太坊主网的行为。"
                severity = FindingSeverity.MEDIUM

                if "区块号" in vulnerability:
                    description += " 在Optimism上，区块号不具有与以太坊主网相同的语义，不应用于时间测量或超时逻辑。"
                elif "tx.origin" in vulnerability:
                    description += (
                        " 在Optimism上，tx.origin可能有不同的安全含义，特别是对于跨链交互。"
                    )
                elif "selfdestruct" in vulnerability:
                    description += " 在Optimism上，selfdestruct操作可能有不同的行为或性能特性。"
                    severity = FindingSeverity.HIGH
                elif "blockhash" in vulnerability:
                    description += " 在Optimism上，blockhash函数可能返回与以太坊主网不同的值或具有不同的可用性。"
                elif "内联汇编" in vulnerability:
                    description += " 在Optimism上，某些汇编操作可能有不同的行为或成本。"
                    severity = FindingSeverity.HIGH
                elif "delegatecall" in vulnerability:
                    description += (
                        " 在Optimism上，delegatecall在与预编译合约交互时可能有不可预期的行为。"
                    )
                    severity = FindingSeverity.HIGH

                finding = SecurityFinding(
                    id=f"optimism_vulnerability_{vulnerability.replace(' ', '_')}",
                    title=f"Optimism潜在问题: {vulnerability}",
                    description=description,
                    severity=severity,
                    confidence=FindingConfidence.MEDIUM,
                    category="optimism_vulnerabilities",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查未初始化的代理实现
        if (
            re.search(r"Proxy|proxy|UUPS|ERC1967", combined_code)
            and re.search(r"initialize", combined_code)
            and not re.search(r"_initialized|initializer\(\)", combined_code)
        ):
            file_path, line_number = self._find_code_location(contract_model, r"initialize")

            finding = SecurityFinding(
                id="optimism_unprotected_initialize",
                title="Optimism上潜在的未保护初始化函数",
                description="合约似乎使用代理模式但可能没有适当保护初始化函数。在Optimism上，这可能导致实现合约被攻击者初始化。"
                + "确保所有初始化函数都有适当的保护，防止未经授权的初始化。",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.MEDIUM,
                category="optimism_proxy_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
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

        # 检查Optimism特定的Gas和费用模型
        for pattern, description in self.optimism_gas_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"optimism_gas_{pattern.replace('\\(\\)', '').replace('\\s*', '')}",
                    title=f"Optimism Gas模型: {description}",
                    description=f"合约使用{description}，这在Optimism中可能与以太坊主网有不同的行为。"
                    + "Optimism使用的Gas计算与以太坊主网不同，特别是对于L1数据费用。应确保适当考虑这些差异。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="optimism_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查L1数据费用
        if re.search(r"GasPriceOracle|getL1Fee|l1BaseFee|l1FeeScalar", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"GasPriceOracle|getL1Fee|l1BaseFee|l1FeeScalar"
            )

            finding = SecurityFinding(
                id="optimism_l1_data_fee",
                title="Optimism L1数据费用",
                description="合约访问或计算Optimism的L1数据费用。在Optimism上，交易费用包括L2执行费用和L1数据费用两部分。"
                + "L1数据费用可能波动很大，取决于以太坊主网的拥堵情况。确保合约能够处理费用波动，并考虑实现适当的缓冲机制。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="optimism_gas",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_bridge_usage(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查Optimism桥接使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查桥接函数调用
        for function, description in self.optimism_bridge_patterns.items():
            if re.search(function, combined_code):
                file_path, line_number = self._find_code_location(contract_model, function)

                # 检查错误处理
                has_error_handling = re.search(r"require|assert|revert|try|catch", combined_code)

                severity = FindingSeverity.MEDIUM
                confidence = FindingConfidence.MEDIUM
                description_text = (
                    f"合约使用Optimism桥接{description}功能。跨链资产转移需要处理以下风险："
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
                    id=f"optimism_bridge_{function.lower()}",
                    title=f"Optimism桥接使用: {description}",
                    description=description_text,
                    severity=severity,
                    confidence=confidence,
                    category="optimism_bridge",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="optimism_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查自定义桥接合约
        if re.search(r"class\s+.*Bridge", combined_code) or re.search(
            r"contract\s+.*Bridge", combined_code
        ):
            file_path, line_number = self._find_code_location(
                contract_model, r"class\s+.*Bridge|contract\s+.*Bridge"
            )

            finding = SecurityFinding(
                id="optimism_custom_bridge",
                title="自定义Optimism桥接合约",
                description="检测到可能的自定义桥接合约。自定义桥接存在严重的安全风险，包括资金丢失和锁定风险。"
                + "建议使用经过审计的官方桥接合约，如StandardBridge。如果必须使用自定义桥接，确保实现以下安全措施："
                + "\n1. 防重放保护\n2. 消息来源验证\n3. 完整的错误处理"
                + "\n4. 资金恢复机制\n5. 争议期处理\n6. 审计和全面测试",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.MEDIUM,
                category="optimism_bridge",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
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

        # 检查是否考虑了L2→L1消息确认延迟
        if re.search(r"L2ToL1MessagePasser|sendMessage", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"L2ToL1MessagePasser|sendMessage"
            )

            finding = SecurityFinding(
                id="optimism_message_confirmation_delay",
                title="Optimism L2→L1消息确认延迟",
                description="合约从Optimism（L2）发送消息到以太坊（L1）。作为乐观汇总，"
                + "Optimism的L2→L1消息需要等待争议期（约7天）才能在L1上被验证和处理。"
                + "确保您的应用逻辑能够处理这种延迟，并明确向用户传达这一信息。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="optimism_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查是否考虑了sequencer失败的情况
        if re.search(r"sendMessage|bridge|StandardBridge", combined_code) and not re.search(
            r"sequencer|Sequencer|SEQUENCER", combined_code
        ):
            file_path, line_number = self._find_code_location(
                contract_model, r"sendMessage|bridge|StandardBridge"
            )

            finding = SecurityFinding(
                id="optimism_sequencer_dependency",
                title="Optimism sequencer依赖",
                description="合约依赖Optimism的跨域消息传递或桥接功能，但可能没有考虑sequencer不可用的情况。"
                + "Optimism作为乐观汇总依赖中心化sequencer。建议实现应急机制，"
                + "以处理sequencer故障或审查的情况，尤其是对于关键功能。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                category="optimism_optimistic_rollup",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查对L1区块信息的假设
        if re.search(r"L1Block|L1BlockNumber", combined_code) and re.search(
            r"require\s*\(", combined_code
        ):
            file_path, line_number = self._find_code_location(
                contract_model, r"L1Block|L1BlockNumber"
            )

            finding = SecurityFinding(
                id="optimism_l1_block_assumptions",
                title="Optimism L1区块假设",
                description="合约访问L1区块信息并可能对其做出假设。在Optimism上，L1区块信息可能有延迟或不准确。"
                + "避免对L1区块信息做出严格假设，尤其是在权限控制或时间敏感逻辑中。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category="optimism_l1_data",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="optimism_adapter",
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
