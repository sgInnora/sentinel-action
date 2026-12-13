#!/usr/bin/env python3
"""
zkSync Era专用安全分析适配器

为zkSync Era提供专门的安全分析功能，包括zkEVM指令集分析、
系统合约安全检查、账户抽象和原生支付令牌验证等。

作者: Claude
日期: 2025-04-22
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


class ZkSyncEraAdapter:
    """zkSync Era专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # zkSync Era特定的系统合约
        self.zksync_system_contracts = {
            "0x0000000000000000000000000000000000000001": "ContractDeployer",
            "0x0000000000000000000000000000000000000002": "NonceHolder",
            "0x0000000000000000000000000000000000000008": "L1Messenger",
            "0x0000000000000000000000000000000000000006": "EthToken",
            "0x0000000000000000000000000000000000000000": "BootloaderUtilities",
            "0x0000000000000000000000000000000000008001": "L1Messenger",
            "0x0000000000000000000000000000000000008002": "MsgValueSimulator",
        }

        # zkSync Era特定的Paymaster系统
        self.zksync_paymaster_patterns = {
            "IPaymaster": "支付主接口",
            "validateAndPayForPaymasterTransaction": "交易验证和支付函数",
            "postTransaction": "交易后回调函数",
            "paymasterParams": "支付主参数",
            "ApprovalBasedPaymaster": "基于批准的支付主",
        }

        # zkSync Era特定的账户抽象模式
        self.zksync_account_abstraction_patterns = {
            "IAccount": "账户接口",
            "validateTransaction": "交易验证函数",
            "executeTransaction": "交易执行函数",
            "payForTransaction": "交易支付函数",
            "prepareForPaymaster": "支付主准备函数",
        }

        # zkSync Era特定的L1-L2交互函数
        self.zksync_l1_l2_patterns = {
            "sendToL1": "发送消息到L1",
            "sendMessageToL1": "发送消息到L1",
            "requestL2Transaction": "请求L2交易",
            "consumeMessageFromL1": "消费来自L1的消息",
            "l2TransactionHash": "L2交易哈希",
        }

        # zkSync Era特定的opcode和系统函数
        self.zksync_opcodes = {
            "to_l1": "向L1发送消息",
            "mimic_call": "模拟调用",
            "system_mimic_call": "系统模拟调用",
            "mimic_call_byref": "通过引用模拟调用",
            "rawcall": "原始调用",
        }

        # zkSync Era特有特性和语法
        self.zksync_features = {
            "systemCall": "系统调用",
            "ergsLeft": "剩余可用Ergs（Gas）",
            "ergsPerPubdataByteLimit": "每字节Pubdata的Ergs限制",
            "gasleft": "剩余Gas函数",
            "create2": "创建2合约函数",
            "create": "创建合约函数",
            "call": "调用函数",
        }

        # zkSync Era特定的漏洞模式
        self.zksync_vulnerability_patterns = {
            r"delegatecall\s*\(": "使用delegatecall（zkSync Era中风险更高）",
            r"selfdestruct\s*\(": "使用selfdestruct（zkSync Era中机制不同）",
            r"(block\.coinbase|block\.difficulty|block\.gaslimit)": "依赖EVM特定区块属性",
            r"require\s*\(\s*tx\.origin\s*==": "依赖tx.origin（不适用于支付主场景）",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化zkSync Era适配器")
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
        analysis_id = f"zksync_era_{datetime.now().strftime('%Y%m%d%H%M%S')}"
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
                logger.warning(f"zkSync Era适配器暂不支持{contract_model.language}语言")
                finding = SecurityFinding(
                    id="zksync_era_unsupported_language",
                    title=f"不支持的合约语言: {contract_model.language}",
                    description=f"zkSync Era适配器目前只支持Solidity合约。检测到{contract_model.language}，无法提供完整分析。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="compatibility",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="zksync_era_analyzer",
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
            logger.error(f"分析zkSync Era合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="zksync_era_analyzer",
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

        # 2. 检查Paymaster实现
        paymaster_findings = await self._check_paymaster_implementation(contract_model)
        findings.extend(paymaster_findings)

        # 3. 检查账户抽象实现
        account_findings = await self._check_account_abstraction(contract_model)
        findings.extend(account_findings)

        # 4. 检查L1-L2交互
        l1_l2_findings = await self._check_l1_l2_interaction(contract_model)
        findings.extend(l1_l2_findings)

        # 5. 检查zkSync特定函数使用
        opcode_findings = await self._check_zksync_specific_opcodes(contract_model)
        findings.extend(opcode_findings)

        # 6. 检查zkSync特定漏洞
        vulnerability_findings = await self._check_zksync_vulnerabilities(contract_model)
        findings.extend(vulnerability_findings)

        # 7. 检查Gas模型使用
        gas_findings = await self._check_gas_usage(contract_model)
        findings.extend(gas_findings)

        # 8. 检查合约部署机制
        deployment_findings = await self._check_deployment_mechanisms(contract_model)
        findings.extend(deployment_findings)

        return findings

    async def _check_precompiled_contracts(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查zkSync预编译合约使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查直接的系统合约地址使用
        for address, name in self.zksync_system_contracts.items():
            address_pattern = address.replace("0x", "0[xX]")
            if re.search(f"{address_pattern}", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"{address_pattern}"
                )

                finding = SecurityFinding(
                    id=f"zksync_era_system_contract_{name.lower()}",
                    title=f"直接使用zkSync Era系统合约: {name}",
                    description=f"合约直接引用zkSync Era系统合约{name} ({address})。系统合约的直接使用可能导致跨版本兼容性问题，建议使用接口或库。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_era_system_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查通过接口使用系统合约
        interface_patterns = [
            r"interface\s+IL1Messenger",
            r"IContractDeployer",
            r"INonceHolder",
            r"IEthToken",
            r"IBootloaderUtilities",
        ]

        for pattern in interface_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 提取合约名称
                match = re.search(pattern, combined_code)
                interface_name = match.group(0).replace("interface ", "").strip()

                finding = SecurityFinding(
                    id=f"zksync_era_interface_{interface_name.lower()}",
                    title=f"使用zkSync Era系统合约接口: {interface_name}",
                    description=f"合约使用zkSync Era系统合约接口{interface_name}。确保正确理解该接口的安全限制和使用要点，尤其是在系统升级后可能发生变化。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_era_system_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_paymaster_implementation(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Paymaster实现

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否是Paymaster实现
        is_paymaster = False
        for pattern, description in self.zksync_paymaster_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                is_paymaster = True
                break

        if is_paymaster:
            # 检查validateAndPayForPaymasterTransaction实现
            if "validateAndPayForPaymasterTransaction" in combined_code:
                file_path, line_number = self._find_code_location(
                    contract_model, "validateAndPayForPaymasterTransaction"
                )

                # 检查是否有授权验证
                has_auth_check = re.search(
                    r"require\s*\(.*sender.*==|require\s*\(.*owner|require\s*\(.*auth|onlyOwner",
                    combined_code,
                )

                if not has_auth_check:
                    finding = SecurityFinding(
                        id="zksync_era_paymaster_no_auth",
                        title="Paymaster缺少授权验证",
                        description="检测到Paymaster实现，但validateAndPayForPaymasterTransaction可能缺少足够的授权验证。"
                        + "Paymaster应该验证交易发送者和参数，防止未授权用户使用您的资金支付费用。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_era_paymaster",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_era_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

                # 检查是否有重放保护
                has_replay_protection = re.search(
                    r"nonce|Nonce|hash|Hash|valid[Uu]ntil|deadline", combined_code
                )

                if not has_replay_protection:
                    finding = SecurityFinding(
                        id="zksync_era_paymaster_no_replay_protection",
                        title="Paymaster缺少重放保护",
                        description="检测到Paymaster实现，但可能缺少足够的重放保护机制。"
                        + "建议实现nonce检查或时间戳验证，防止签名和批准被重放攻击。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_era_paymaster",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_era_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

            # 检查postTransaction实现
            if "postTransaction" in combined_code:
                file_path, line_number = self._find_code_location(contract_model, "postTransaction")

                # 检查是否有状态恢复逻辑
                has_state_recovery = re.search(r"revert|require\s*\(.*context", combined_code)

                if not has_state_recovery:
                    finding = SecurityFinding(
                        id="zksync_era_paymaster_post_transaction",
                        title="Paymaster postTransaction实现风险",
                        description="检测到Paymaster的postTransaction实现，但可能缺少适当的状态恢复逻辑。"
                        + "postTransaction是关键的清理函数，应谨慎实现，避免状态不一致或资金损失。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_era_paymaster",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_era_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        return findings

    async def _check_account_abstraction(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查账户抽象实现

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否是账户合约
        is_account = False
        for pattern, description in self.zksync_account_abstraction_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                is_account = True
                break

        if is_account:
            # 检查validateTransaction实现
            if "validateTransaction" in combined_code:
                file_path, line_number = self._find_code_location(
                    contract_model, "validateTransaction"
                )

                # 检查是否有签名验证
                has_signature_validation = re.search(
                    r"ecrecover|ECDSA\.recover|signature|hash|verify", combined_code
                )

                if not has_signature_validation:
                    finding = SecurityFinding(
                        id="zksync_era_account_no_signature_validation",
                        title="账户合约可能缺少签名验证",
                        description="检测到zkSync Era账户合约实现，但validateTransaction可能缺少签名验证。"
                        + "账户合约应该验证交易签名以确保只有授权用户才能发起交易。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_era_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_era_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

                # 检查是否有重放保护
                has_replay_protection = re.search(r"nonce|Nonce", combined_code)

                if not has_replay_protection:
                    finding = SecurityFinding(
                        id="zksync_era_account_no_nonce_protection",
                        title="账户合约可能缺少重放保护",
                        description="检测到zkSync Era账户合约实现，但validateTransaction可能缺少nonce检查。"
                        + "没有nonce检查可能导致交易被重放攻击。账户合约应实现nonce管理。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_era_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_era_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

            # 检查executeTransaction实现
            if "executeTransaction" in combined_code:
                file_path, line_number = self._find_code_location(
                    contract_model, "executeTransaction"
                )

                # 检查是否有错误处理
                has_error_handling = re.search(r"try|catch|require|revert", combined_code)

                if not has_error_handling:
                    finding = SecurityFinding(
                        id="zksync_era_account_no_error_handling",
                        title="账户合约可能缺少错误处理",
                        description="检测到zkSync Era账户合约实现，但executeTransaction可能缺少错误处理。"
                        + "没有适当的错误处理可能导致交易失败时账户状态不一致。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_era_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_era_adapter",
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
        for pattern, description in self.zksync_l1_l2_patterns.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"zksync_era_l1_l2_{pattern}",
                    title=f"使用zkSync Era {description}",
                    description=f"合约使用zkSync Era的{description}函数进行L1-L2交互。请注意以下关键事项:\n"
                    + "1. L1-L2消息有延迟和最终性考虑\n"
                    + "2. 消息可能在链回滚时丢失\n"
                    + "3. 应实现适当的错误恢复机制\n"
                    + "4. 跨层消息应验证来源和消息内容",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_era_messaging",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

                # 检查是否有错误处理和验证
                if pattern in ["consumeMessageFromL1", "requestL2Transaction"]:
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
                            id=f"zksync_era_l1_l2_{pattern}_no_validation",
                            title=f"{description}缺少验证",
                            description=f"合约使用{description}功能但可能缺少适当的来源验证。"
                            + "跨层消息应验证发送者和内容，防止伪造消息和欺骗攻击。",
                            severity=FindingSeverity.HIGH,
                            confidence=FindingConfidence.MEDIUM,
                            category="zksync_era_messaging",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="zksync_era_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

        return findings

    async def _check_zksync_specific_opcodes(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查zkSync特定操作码使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查zkSync特定操作码和函数
        for pattern, description in {**self.zksync_opcodes, **self.zksync_features}.items():
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"zksync_era_opcode_{pattern}",
                    title=f"使用zkSync Era特定{description}",
                    description=f"合约使用zkSync Era特定的{description} ({pattern})。这种zkSync特有功能会导致合约与标准EVM不兼容。"
                    + "确保了解其安全限制，并在合约需要跨链部署时提供替代实现。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_era_compatibility",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_zksync_vulnerabilities(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查zkSync特定漏洞

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查zkSync特定漏洞模式
        for pattern, description in self.zksync_vulnerability_patterns.items():
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"zksync_era_vulnerability_{pattern[:20].replace(' ', '_').replace('(', '').replace(')', '')}",
                    title=f"zkSync Era特定风险: {description}",
                    description=f"检测到在zkSync Era环境中存在风险的模式: {description}。"
                    + "zkSync Era中的EVM兼容性存在细微差异，可能导致不同的行为或额外风险。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_era_security",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查自定义逻辑下的tx.origin依赖
        if re.search(r"tx\.origin", combined_code) and re.search(
            r"paymaster|account|IAccount|validateTransaction", combined_code
        ):
            file_path, line_number = self._find_code_location(contract_model, r"tx\.origin")

            finding = SecurityFinding(
                id="zksync_era_tx_origin_in_aa",
                title="账户抽象中使用tx.origin",
                description="在zkSync Era账户抽象或支付主合约中使用tx.origin可能导致意外行为。"
                + "在账户抽象环境中，tx.origin概念与标准EVM有所不同，尤其是在使用支付主时。",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.MEDIUM,
                category="zksync_era_security",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="zksync_era_adapter",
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

        # 检查Pubdata使用
        if re.search(r"ergsPerPubdataByteLimit|ergsPerPubdata", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"ergsPerPubdataByteLimit|ergsPerPubdata"
            )

            finding = SecurityFinding(
                id="zksync_era_pubdata_usage",
                title="zkSync Era Pubdata使用",
                description="合约操作zkSync Era的Pubdata设置。Pubdata是zkSync Era独特的概念，"
                + "它直接影响链下数据可用性成本。不正确使用可能导致交易失败或过高成本。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="zksync_era_gas",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="zksync_era_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查zkSync特定Gas概念
        if re.search(r"gasleft\(\)|ergsLeft", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"gasleft\(\)|ergsLeft"
            )

            finding = SecurityFinding(
                id="zksync_era_gas_model",
                title="使用zkSync Era Gas模型",
                description="合约使用zkSync Era特定的Gas模型概念。zkSync Era使用Ergs而非传统Gas，"
                + "并且计算方式不同。确保Gas逻辑适用于zkSync环境，避免因Gas限制导致交易失败。",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.HIGH,
                category="zksync_era_gas",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="zksync_era_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_deployment_mechanisms(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查合约部署机制

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查zkSync Era创建合约方法
        create_patterns = [
            (r"create2|CREATE2", "create2方法"),
            (r"create\s*\((?!2)", "create方法"),
            (r"new\s+\w+", "new关键字构造"),
        ]

        for pattern, description in create_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"zksync_era_deployment_{pattern.split('|')[0].replace('\\s*\\((?!2)', '').replace('\\s+\\w+', '')}",
                    title=f"zkSync Era合约部署: {description}",
                    description=f"合约使用{description}部署新合约。在zkSync Era中，合约部署有特定的Gas成本模型和限制。"
                    + "与标准EVM不同，zkSync Era需要在部署时考虑Pubdata成本。确保为部署操作分配足够Gas。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_era_deployment",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_era_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break

        # 检查使用zkSync Era特定部署系统
        if re.search(r"ContractDeployer|create(Account|Contract)WithSalt", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"ContractDeployer|create(Account|Contract)WithSalt"
            )

            finding = SecurityFinding(
                id="zksync_era_contract_deployer",
                title="使用zkSync Era专用部署系统",
                description="合约使用zkSync Era特定的合约部署机制，如ContractDeployer或createWithSalt方法。"
                + "这些方法是zkSync特有的，会导致合约与标准EVM环境不兼容。如需部署跨链合约，请提供标准EVM兼容的替代实现。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                category="zksync_era_deployment",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="zksync_era_adapter",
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
