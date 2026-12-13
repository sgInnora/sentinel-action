#!/usr/bin/env python3
"""
zkSync专用安全分析适配器

为zkSync Era提供专门的安全分析功能，包括zkEVM特定问题检测、证明系统相关风险分析、
L1和L2交互验证、账户抽象安全分析等。

作者: Claude
日期: 2025-04-20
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


class ZkSyncAdapter:
    """zkSync专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # zkSync特定的预编译合约
        self.zksync_precompiles = {
            "0x0000000000000000000000000000000000008001": "L1Messenger",
            "0x0000000000000000000000000000000000008002": "MsgValueSimulator",
            "0x0000000000000000000000000000000000008003": "EthCall",
            "0x0000000000000000000000000000000000008004": "KnownCodesStorage",
            "0x0000000000000000000000000000000000008006": "L1MessageSender",
            "0x0000000000000000000000000000000000008010": "SystemContext",
        }

        # zkSync特定的操作码和内置函数
        self.zksync_opcodes = {
            "to_l1": "向L1发送消息",
            "call_contract_l1": "调用L1上的合约",
            "get_msg_value": "获取交易值",
            "get_bootloader_memory": "访问Bootloader内存",
            "call_contract": "调用L2上的合约",
            "mimic_call": "模拟合约调用",
        }

        # zkSync系统合约和库
        self.zksync_system_contracts = {
            "IContractDeployer": "合约部署器接口",
            "IL1Messenger": "L1消息传递接口",
            "ISystemContext": "系统上下文接口",
            "INonceHolder": "Nonce持有者接口",
            "IEthToken": "ETH代币接口",
            "IKnownCodesStorage": "已知代码存储接口",
            "IImmutableSimulator": "不可变模拟器接口",
            "IAccountCodeStorage": "账户代码存储接口",
        }

        # 账户抽象相关模式
        self.account_abstraction_patterns = {
            "validateTransaction": "交易验证函数",
            "executeTransaction": "交易执行函数",
            "payForTransaction": "交易支付函数",
            "prepareForPaymaster": "Paymaster准备函数",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化zkSync适配器")
        return True

    async def analyze_solidity(
        self, contract_model: ContractModel, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        分析zkSync Solidity合约

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查zkSync特定的问题
        # 1. 检查预编译合约使用
        precompile_findings = await self._check_precompiled_contracts(contract_model)
        findings.extend(precompile_findings)

        # 2. 检查zkEVM特定操作码和内置函数
        opcode_findings = await self._check_zkevm_opcodes(contract_model)
        findings.extend(opcode_findings)

        # 3. 检查L1-L2交互
        l1_l2_findings = await self._check_l1_l2_interaction(contract_model)
        findings.extend(l1_l2_findings)

        # 4. 检查账户抽象相关功能
        account_findings = await self._check_account_abstraction(contract_model)
        findings.extend(account_findings)

        # 5. 检查系统合约和库使用
        system_contract_findings = await self._check_system_contracts(contract_model)
        findings.extend(system_contract_findings)

        # 6. 检查合约部署相关安全问题
        deployment_findings = await self._check_contract_deployment(contract_model)
        findings.extend(deployment_findings)

        # 7. 检查Gas使用问题
        gas_findings = await self._check_gas_usage(contract_model)
        findings.extend(gas_findings)

        # 8. 检查证明系统相关问题
        proving_findings = await self._check_proving_system(contract_model)
        findings.extend(proving_findings)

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
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查预编译合约地址使用
        for address, name in self.zksync_precompiles.items():
            # 查找完整地址
            if address.lower() in combined_code.lower():
                file_path, line_number = self._find_code_location(contract_model, address)

                finding = SecurityFinding(
                    id=f"zksync_precompile_{name.lower()}",
                    title=f"使用zkSync预编译合约: {name}",
                    description=f"合约使用zkSync特定的预编译合约 {name} (地址: {address})。"
                    + "这些预编译合约仅在zkSync网络上可用，并且可能在未来版本中发生变化。"
                    + "确保正确调用接口并处理可能的错误。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_precompiles",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 查找接口名称
            pattern = f"\\b{name}\\b"
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"zksync_precompile_interface_{name.lower()}",
                    title=f"使用zkSync预编译合约接口: {name}",
                    description=f"合约使用zkSync特定的预编译合约接口 {name}。"
                    + "确保接口定义与zkSync网络上的实际预编译合约匹配，并正确处理跨版本兼容性。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_precompiles",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_zkevm_opcodes(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查zkEVM特定操作码和内置函数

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

        # 检查zkSync特定的内置函数和操作码
        for opcode, description in self.zksync_opcodes.items():
            pattern = f"\\b{opcode}\\b"
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"zksync_opcode_{opcode}",
                    title=f"使用zkSync特定操作码: {opcode}",
                    description=f"合约使用zkSync特定的操作码或内置函数 '{opcode}' ({description})。"
                    + "这些操作码仅在zkSync网络上可用，并且可能导致在其他EVM兼容链上部署失败。"
                    + "确保正确使用并考虑跨链兼容性问题。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_opcodes",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查内联汇编中的zkSync特定指令
        assembly_pattern = r"assembly\s*{([^}]*)}"
        for match in re.finditer(assembly_pattern, combined_code):
            assembly_block = match.group(1)
            for opcode in self.zksync_opcodes.keys():
                if re.search(f"\\b{opcode}\\b", assembly_block):
                    # 找到匹配的文件和行号
                    start_pos = match.start()
                    file_path, line_number = self._find_position_location(contract_model, start_pos)

                    finding = SecurityFinding(
                        id=f"zksync_assembly_opcode_{opcode}",
                        title=f"内联汇编中使用zkSync特定指令: {opcode}",
                        description=f"在内联汇编中检测到zkSync特定指令 '{opcode}'。"
                        + "内联汇编中使用非标准指令可能导致在其他EVM兼容链上执行失败。"
                        + "确保仅在zkSync网络上部署此合约或提供替代实现。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.HIGH,
                        category="zksync_assembly",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_adapter",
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
        combined_code = ""
        for _, code in contract_model.source_code.items():
            combined_code += code

        # 检查L1到L2消息
        l1_to_l2_patterns = [
            r"IL1Messenger",
            r"sendToL1",
            r"requestL2Transaction",
            r"L1_TO_L2_MESSENGER",
            r"l1ToL2",
        ]

        for pattern in l1_to_l2_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 检查是否有消息验证
                has_validation = re.search(r"verify|validate|check", combined_code, re.IGNORECASE)

                finding_severity = (
                    FindingSeverity.MEDIUM if not has_validation else FindingSeverity.LOW
                )

                finding = SecurityFinding(
                    id=f"zksync_l1_l2_interaction_{pattern}",
                    title="跨层消息交互",
                    description="合约包含L1-L2跨层消息交互。"
                    + (
                        "未检测到消息验证逻辑，可能存在安全风险。"
                        if not has_validation
                        else "检测到消息验证模式。"
                    )
                    + "\n\nzkSync的跨层消息机制需要特别注意以下几点："
                    + "\n1. L1到L2消息可能因为证明系统延迟而延迟执行"
                    + "\n2. L2到L1消息需要等待最终性证明"
                    + "\n3. 跨层消息可能会因为网络拥塞或升级而失败",
                    severity=finding_severity,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_cross_layer",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break  # 找到一个模式就足够了

        # 检查L2到L1消息
        l2_to_l1_patterns = [r"sendToL1", r"sendMessageToL1", r"L2_TO_L1_MESSENGER", r"l2ToL1"]

        for pattern in l2_to_l1_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"zksync_l2_to_l1_message_{pattern}",
                    title="L2到L1消息传递",
                    description="合约使用L2到L1消息传递功能。"
                    + "\n\n在zkSync中，L2到L1消息："
                    + "\n1. 需要等待批次提交和证明生成，可能需要几个小时"
                    + "\n2. 需要在L1上手动执行，会产生额外的gas成本"
                    + "\n3. 消息大小受限，过大的消息会增加成本"
                    + "\n\n确保正确处理这些限制并实现适当的故障恢复机制。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_cross_layer",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break  # 找到一个模式就足够了

        return findings

    async def _check_account_abstraction(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查账户抽象相关功能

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

        # 检查账户抽象接口实现
        is_account = False
        for function_name in self.account_abstraction_patterns.keys():
            if re.search(f"function\\s+{function_name}\\b", combined_code):
                is_account = True
                break

        if is_account:
            # 检查可能的安全问题

            # 1. 检查是否有签名验证
            has_signature_validation = re.search(
                r"ecrecover|signature|verify|ECDSA", combined_code, re.IGNORECASE
            )
            if not has_signature_validation:
                # 找到合约定义位置
                contract_match = re.search(r"contract\s+(\w+)", combined_code)
                if contract_match:
                    contract_pos = contract_match.start()
                    file_path, line_number = self._find_position_location(
                        contract_model, contract_pos
                    )

                    finding = SecurityFinding(
                        id="zksync_account_no_signature_validation",
                        title="账户合约可能缺少签名验证",
                        description="检测到账户抽象合约实现，但未发现明确的签名验证逻辑。"
                        + "账户合约应该验证交易签名以确保只有授权用户才能发起交易。"
                        + "缺少适当的签名验证可能允许未授权访问账户。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

            # 2. 检查重放保护
            has_replay_protection = re.search(
                r"nonce|nonceHolder|incrementNonce", combined_code, re.IGNORECASE
            )
            if not has_replay_protection:
                # 找到validateTransaction位置
                validate_match = re.search(r"function\s+validateTransaction", combined_code)
                if validate_match:
                    validate_pos = validate_match.start()
                    file_path, line_number = self._find_position_location(
                        contract_model, validate_pos
                    )

                    finding = SecurityFinding(
                        id="zksync_account_no_replay_protection",
                        title="账户合约可能缺少重放保护",
                        description="检测到账户抽象合约实现，但未发现明确的重放保护逻辑（如nonce检查）。"
                        + "没有nonce检查或其他重放保护机制，可能导致交易被重放攻击。"
                        + "应使用INonceHolder接口或类似机制来防止交易重放。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

            # 3. 检查验证函数中是否有足够的Gas检查
            validate_tx_block = ""
            validate_match = re.search(
                r"function\s+validateTransaction[^{]*{([^}]*)}", combined_code, re.DOTALL
            )
            if validate_match:
                validate_tx_block = validate_match.group(1)

                has_gas_check = re.search(r"gas|gasleft", validate_tx_block, re.IGNORECASE)
                if not has_gas_check:
                    validate_pos = validate_match.start()
                    file_path, line_number = self._find_position_location(
                        contract_model, validate_pos
                    )

                    finding = SecurityFinding(
                        id="zksync_account_no_gas_check",
                        title="账户合约validateTransaction可能缺少Gas检查",
                        description="账户合约的validateTransaction函数中未检测到Gas检查。"
                        + "缺少Gas检查可能导致验证通过但执行失败的情况，或者被用于DoS攻击。"
                        + "建议实现Gas检查以确保交易有足够的Gas来完成执行。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="zksync_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # 检查Paymaster相关功能
        if "paymaster" in combined_code.lower() or "paymasterParams" in combined_code:
            # 找到与Paymaster相关的代码位置
            paymaster_match = re.search(r"paymaster|PaymasterParams", combined_code, re.IGNORECASE)
            if paymaster_match:
                paymaster_pos = paymaster_match.start()
                file_path, line_number = self._find_position_location(contract_model, paymaster_pos)

                finding = SecurityFinding(
                    id="zksync_paymaster_usage",
                    title="使用zkSync Paymaster功能",
                    description="合约使用zkSync特有的Paymaster功能。Paymaster允许第三方为用户的交易支付费用。"
                    + "在实现或与Paymaster交互时需注意以下安全考虑："
                    + "\n1. 确保适当的访问控制和速率限制，防止耗尽资金"
                    + "\n2. 考虑拒绝服务攻击，如恶意用户耗尽Paymaster资金的可能性"
                    + "\n3. 验证参数和签名，防止未经授权的交易"
                    + "\n4. 记住validateAndPayForPaymasterTransaction和postTransaction函数需要遵循特定的接口",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_paymaster",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_system_contracts(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查系统合约和库使用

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

        # 检查zkSync系统合约和库引用
        for contract_name, description in self.zksync_system_contracts.items():
            if re.search(f"\\b{contract_name}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{contract_name}\\b"
                )

                finding = SecurityFinding(
                    id=f"zksync_system_contract_{contract_name.lower()}",
                    title=f"使用zkSync系统合约: {contract_name}",
                    description=f"合约引用了zkSync特定的系统合约或接口: {contract_name} ({description})。"
                    + "系统合约是zkSync网络的核心组件，但它们的行为可能在网络升级后发生变化。"
                    + "确保使用最新的接口定义并考虑网络升级的兼容性问题。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_system_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查对zkSync特定库的引用
        zksync_libraries = [
            "ZkSyncLib",
            "SystemContractsCaller",
            "Utils",
            "EfficientCall",
            "Constants",
        ]

        for library in zksync_libraries:
            if re.search(f"\\b{library}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{library}\\b"
                )

                finding = SecurityFinding(
                    id=f"zksync_library_{library.lower()}",
                    title=f"使用zkSync特定库: {library}",
                    description=f"合约使用zkSync特定的库: {library}。"
                    + "这些库仅在zkSync网络上可用，并可能在网络升级后发生变化。"
                    + "确保使用最新版本的库并考虑跨链兼容性问题。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="zksync_libraries",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_contract_deployment(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查合约部署相关安全问题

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

        # 检查CREATE2工厂和合约部署器
        deployment_patterns = [
            r"ContractDeployer",
            r"create2",
            r"CREATE2",
            r"CREATE",
            r"deployContract",
            r"deployFromL1",
            r"safeCreate2",
        ]

        for pattern in deployment_patterns:
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"zksync_deployment_{pattern.lower()}",
                    title=f"zkSync合约部署: {pattern}",
                    description=f"合约使用 {pattern} 进行合约部署。"
                    + "在zkSync上，合约部署有以下特殊考虑："
                    + "\n1. CREATE2地址计算方式与以太坊类似，但有zkSync特定的盐值处理"
                    + "\n2. 使用ContractDeployer预编译合约可以降低部署成本"
                    + "\n3. 合约创建可以使用特定的force参数覆盖现有合约（谨慎使用）"
                    + "\n4. 创建合约的bytecode将存储在KnownCodesStorage中",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_deployment",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break  # 找到一个模式就足够了

        # 检查不可变合约模式
        if re.search(r"immutable|Immutable", combined_code):
            file_path, line_number = self._find_code_location(
                contract_model, r"immutable|Immutable"
            )

            finding = SecurityFinding(
                id="zksync_immutable_contracts",
                title="使用zkSync不可变合约模式",
                description="合约可能使用zkSync的不可变合约模式。"
                + "在zkSync上，不可变合约有特殊的存储和执行模型，使用ImmutableSimulator进行处理。"
                + "确保理解不可变合约的限制和优势，包括它们如何影响合约的可升级性和存储访问。",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.LOW,
                category="zksync_deployment",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="zksync_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    async def _check_gas_usage(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查Gas使用问题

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

        # 检查Gas相关函数和模式
        gas_patterns = [r"gas\s*\(", r"gasleft\s*\(", r"gasLimit", r"gasPrice"]

        for pattern in gas_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"zksync_gas_usage_{pattern.replace(r'\s*\(', '').replace(r'\s*', '')}",
                    title="zkSync Gas使用注意事项",
                    description="合约包含Gas相关操作，需注意zkSync的Gas模型与以太坊存在差异："
                    + "\n1. zkSync使用两种Gas计费：执行Gas（与以太坊类似）和证明生成Gas（特定于零知识证明）"
                    + "\n2. 某些操作在zkSync上的Gas成本与以太坊不同，如存储访问和加密操作"
                    + "\n3. gas()和gasleft()函数存在但返回值可能与以太坊有所不同"
                    + "\n4. 交易的实际Gas消耗会受到证明系统优化的影响",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_gas",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break  # 找到一个模式就足够了

        # 检查批量处理模式
        bulk_patterns = [r"multicall", r"batch", r"bulkProcess"]

        for pattern in bulk_patterns:
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                finding = SecurityFinding(
                    id=f"zksync_batch_processing_{pattern}",
                    title="批量处理操作",
                    description=f"合约包含批量处理模式（{pattern}）。在zkSync上，批量处理特别有效，"
                    + "因为它可以减少证明生成成本。然而，需要考虑以下几点："
                    + "\n1. 确保批量操作有适当的Gas限制，防止批次过大导致交易失败"
                    + "\n2. 实现故障安全机制，允许在批处理失败时执行部分操作"
                    + "\n3. 考虑批处理中的交易顺序依赖性可能导致的风险",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.MEDIUM,
                    category="zksync_gas_optimization",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="zksync_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
                break  # 找到一个模式就足够了

        return findings

    async def _check_proving_system(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查证明系统相关问题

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

        # 检查与块证明或批次相关的操作
        proving_patterns = [
            r"batch|Batch",
            r"proof|Proof",
            r"verify|Verify",
            r"commit|Commit",
            r"execute|Execute",
            r"finalize|Finalize",
        ]

        for pattern in proving_patterns:
            if re.search(f"\\b{pattern}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{pattern}\\b"
                )

                # 检查上下文以确定是否与证明系统相关
                # 这是一个简化的实现，实际中需要更复杂的分析
                if re.search(r"L1|L2|bridge|zkSync|proof", combined_code, re.IGNORECASE):
                    finding = SecurityFinding(
                        id=f"zksync_proving_system_{pattern.split('|')[0]}",
                        title="可能与zkSync证明系统相关的操作",
                        description="合约可能包含与zkSync证明系统相关的操作。zkSync的证明系统有以下特点："
                        + "\n1. 交易首先被打包成批次，然后生成证明，最后提交到L1"
                        + "\n2. 批次处理和证明生成可能需要几个小时，影响L2到L1消息的最终确认"
                        + "\n3. 依赖证明系统最终性的合约应实现适当的超时和恢复机制"
                        + "\n4. 证明系统升级可能影响与之交互的合约",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.LOW,
                        category="zksync_proving_system",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="zksync_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)
                    break  # 找到一个相关模式就足够了

        return findings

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

    def _find_position_location(
        self, contract_model: ContractModel, position: int
    ) -> Tuple[str, int]:
        """
        查找位置在哪个文件和行号

        Args:
            contract_model: 合约模型
            position: 字符位置

        Returns:
            (文件路径, 行号)
        """
        total_chars = 0
        for file_path, code in contract_model.source_code.items():
            code_len = len(code)
            if total_chars <= position < total_chars + code_len:
                # 位置在当前文件中
                local_pos = position - total_chars

                # 计算行号
                line_number = 1
                for i, line in enumerate(code[:local_pos].split("\n")):
                    line_number = i + 1

                return file_path, line_number

            total_chars += code_len

        # 如果没有找到，返回第一个文件和行号1
        return next(iter(contract_model.source_code.keys()), ""), 1
