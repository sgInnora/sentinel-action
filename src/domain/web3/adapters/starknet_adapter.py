#!/usr/bin/env python3
"""
StarkNet专用安全分析适配器

为StarkNet提供专门的安全分析功能，包括Cairo语言特定问题检测、证明系统相关风险分析、
L1和L2交互验证、账户抽象安全分析等。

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


class StarkNetAdapter:
    """StarkNet专用安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # StarkNet特定的预编译合约/系统合约
        self.starknet_system_contracts = {
            "0x0100000000000000000000000000000000000001": "ContractAddress",
            "0x0100000000000000000000000000000000000002": "GpsStatementVerifier",
            "0x0100000000000000000000000000000000000005": "CairoVerifier",
            "0x0100000000000000000000000000000000000006": "Account",
            "0x0100000000000000000000000000000000000007": "FeeToken",
        }

        # StarkNet特定的操作和函数
        self.starknet_operations = {
            "storage_read": "读取存储",
            "storage_write": "写入存储",
            "emit_event": "发出事件",
            "call_contract": "调用合约",
            "deploy": "部署合约",
            "get_caller_address": "获取调用者地址",
            "get_contract_address": "获取合约地址",
            "get_block_number": "获取区块号",
        }

        # Cairo特定的语言结构
        self.cairo_language_patterns = {
            "@view": "视图函数",
            "@external": "外部函数",
            "@constructor": "构造函数",
            "@storage_var": "存储变量",
            "@event": "事件定义",
            "assert": "断言检查",
        }

        # Cairo 1.0特定的语言结构
        self.cairo_1_language_patterns = {
            "#[view]": "视图函数",
            "#[external]": "外部函数",
            "#[constructor]": "构造函数",
            "#[contract]": "合约定义",
            "#[event]": "事件定义",
            "#[storage]": "存储定义",
            "#[l1_handler]": "L1处理器",
        }

        # 账户抽象相关模式
        self.account_abstraction_patterns = {
            "__validate__": "交易验证函数",
            "__execute__": "交易执行函数",
            "__validate_declare__": "声明验证函数",
            "__validate_deploy__": "部署验证函数",
            "validate": "验证函数",
            "is_valid_signature": "签名验证函数",
        }

        # L1-L2交互相关函数
        self.l1_l2_messaging_patterns = {
            "send_message_to_l1": "向L1发送消息",
            "consume_message_from_l1": "消费来自L1的消息",
            "l1_handler": "L1消息处理器",
            "@l1_handler": "L1消息处理器",
            "#[l1_handler]": "L1消息处理器",
            "L1_CONTRACT_ADDRESS": "L1合约地址",
            "l1ToL2": "L1到L2消息",
            "l2ToL1": "L2到L1消息",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化StarkNet适配器")
        return True

    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        分析合约

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}
        analysis_id = f"starknet_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        start_time = datetime.now()

        try:
            # 检查合约语言
            if contract_model.language != ContractLanguage.CAIRO:
                logger.warning(f"StarkNetAdapter: 期望CAIRO语言，但收到{contract_model.language}")

            # 分析Cairo合约
            findings = await self.analyze_cairo(contract_model, options)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="starknet_analyzer",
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
            logger.error(f"StarkNet分析错误: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="starknet_analyzer",
                tool_version="1.0.0",
                findings=[],
                execution_time=execution_time,
                success=False,
                error_message=str(e),
                metadata={},
                created_at=end_time.isoformat(),
            )

            return error_result

    async def analyze_cairo(
        self, contract_model: ContractModel, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        分析StarkNet Cairo合约

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        # 1. 检查Cairo语言结构使用
        language_findings = await self._check_cairo_language_patterns(contract_model)
        findings.extend(language_findings)

        # 2. 检查StarkNet特定操作和函数
        operation_findings = await self._check_starknet_operations(contract_model)
        findings.extend(operation_findings)

        # 3. 检查L1-L2交互
        l1_l2_findings = await self._check_l1_l2_interaction(contract_model)
        findings.extend(l1_l2_findings)

        # 4. 检查账户抽象相关功能
        account_findings = await self._check_account_abstraction(contract_model)
        findings.extend(account_findings)

        # 5. 检查系统合约和库使用
        system_contract_findings = await self._check_system_contracts(contract_model)
        findings.extend(system_contract_findings)

        # 6. 检查Cairo特定安全问题
        cairo_findings = await self._check_cairo_specific_issues(contract_model)
        findings.extend(cairo_findings)

        # 7. 检查证明系统相关问题
        proving_findings = await self._check_proving_system(contract_model)
        findings.extend(proving_findings)

        # 8. 检查Cairo 1.0特定功能
        cairo_1_findings = await self._check_cairo_1_features(contract_model)
        findings.extend(cairo_1_findings)

        return findings

    async def _check_cairo_language_patterns(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Cairo语言结构使用

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是Cairo 0.x还是Cairo 1.0
        is_cairo_1 = "#[" in combined_code
        patterns = self.cairo_1_language_patterns if is_cairo_1 else self.cairo_language_patterns

        # 检查Cairo特定的语言结构
        for pattern, description in patterns.items():
            if re.search(f"\\b{re.escape(pattern)}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{re.escape(pattern)}\\b"
                )

                # 有些模式可能需要特定的安全检查
                if pattern == "assert" or pattern == "assert_not_zero":
                    # 检查断言后是否有错误消息
                    has_error_message = re.search(r"assert\s*\([^,]+,\s*['\"]", combined_code)

                    if not has_error_message:
                        finding = SecurityFinding(
                            id="starknet_assert_no_message",
                            title="Cairo断言缺少错误消息",
                            description="合约中的断言没有提供错误消息。为断言添加描述性错误消息可以提高合约的可调试性和用户体验。",
                            severity=FindingSeverity.LOW,
                            confidence=FindingConfidence.HIGH,
                            category="starknet_code_quality",
                            location=CodeLocation(
                                file_path=file_path, start_line=line_number, end_line=line_number
                            ),
                            detector="starknet_adapter",
                            created_at=datetime.now().isoformat(),
                        )
                        findings.append(finding)

                # 对于其他模式，只记录信息类发现
                finding = SecurityFinding(
                    id=f"starknet_cairo_{pattern.replace('@', '').replace('#[', '').replace(']', '')}",
                    title=f"使用Cairo {description}",
                    description=f"合约使用了Cairo的{description} ({pattern})。确保按照StarkNet的最佳实践使用该功能。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="starknet_cairo_patterns",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_starknet_operations(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查StarkNet特定操作和函数

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查StarkNet特定的操作和函数
        for operation, description in self.starknet_operations.items():
            if re.search(f"\\b{operation}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{operation}\\b"
                )

                severity = FindingSeverity.INFO
                confidence = FindingConfidence.HIGH

                # 对特定操作进行更详细的检查
                if operation == "storage_write":
                    # 检查是否有访问控制
                    if not re.search(r"assert\s+[^=]*=\s*get_caller_address\(\)", combined_code):
                        severity = FindingSeverity.MEDIUM
                        confidence = FindingConfidence.MEDIUM

                finding = SecurityFinding(
                    id=f"starknet_operation_{operation}",
                    title=f"使用StarkNet {description}操作",
                    description=f"合约使用了StarkNet特定的{description}操作 ({operation})。"
                    + (
                        "该操作涉及状态修改，确保实施了适当的访问控制。"
                        if operation == "storage_write"
                        else "确保正确使用该操作，遵循StarkNet的最佳实践。"
                    ),
                    severity=severity,
                    confidence=confidence,
                    category="starknet_operations",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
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

        # 检查L1-L2交互模式
        for pattern, description in self.l1_l2_messaging_patterns.items():
            if re.search(f"\\b{re.escape(pattern)}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{re.escape(pattern)}\\b"
                )

                finding = SecurityFinding(
                    id=f"starknet_l1_l2_{pattern.replace('@', '').replace('#[', '').replace(']', '')}",
                    title=f"StarkNet {description}",
                    description=f"合约使用StarkNet的{description}功能。L1和L2之间的消息传递有以下风险：\n"
                    f"1. L1到L2消息有确认延迟\n"
                    f"2. L2到L1消息需要等待验证，通常需要几个小时\n"
                    f"3. 消息处理失败需要适当的错误处理机制\n"
                    f"4. 跨层消息传递可能受到网络升级的影响\n"
                    f"应当为所有跨层消息实现适当的处理机制和错误恢复策略。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="starknet_messaging",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

                # 检查是否有错误处理
                is_l1_handler = pattern in ["l1_handler", "@l1_handler", "#[l1_handler]"]
                if (
                    is_l1_handler
                    and "assert" not in combined_code
                    and "require" not in combined_code
                ):
                    finding = SecurityFinding(
                        id="starknet_l1_handler_no_validation",
                        title="L1处理器缺少输入验证",
                        description="合约实现了L1处理器但似乎缺少输入验证。任何人都可以从L1向StarkNet合约发送消息，"
                        "因此L1处理器应该实现严格的输入验证和来源检查，以防止恶意输入或未授权访问。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.MEDIUM,
                        category="starknet_messaging",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="starknet_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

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
        combined_code = self._combine_source_code(contract_model)

        # 检查是否是账户合约（实现了账户接口的合约）
        is_account = False
        account_function = None
        for function_name in self.account_abstraction_patterns.keys():
            if re.search(f"\\b{function_name}\\b", combined_code):
                is_account = True
                account_function = function_name
                break

        if is_account:
            # 检查可能的安全问题

            # 1. 检查是否有签名验证
            has_signature_validation = re.search(
                r"verify|signature|ecdsa|pedersen|hash", combined_code, re.IGNORECASE
            )
            if not has_signature_validation:
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{account_function}\\b"
                )

                finding = SecurityFinding(
                    id="starknet_account_no_signature_validation",
                    title="账户合约可能缺少签名验证",
                    description="检测到StarkNet账户合约实现，但未发现明确的签名验证逻辑。"
                    + "账户合约应该验证交易签名以确保只有授权用户才能发起交易。"
                    + "缺少适当的签名验证可能允许未授权账户操作。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_account_abstraction",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 2. 检查重放保护
            has_nonce_protection = re.search(
                r"nonce|get_nonce|set_nonce|check_nonce|transaction_hash",
                combined_code,
                re.IGNORECASE,
            )
            if not has_nonce_protection:
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{account_function}\\b"
                )

                finding = SecurityFinding(
                    id="starknet_account_no_nonce_protection",
                    title="账户合约可能缺少重放保护",
                    description="检测到StarkNet账户合约实现，但未发现明确的nonce检查逻辑。"
                    + "没有nonce检查或其他重放保护机制，可能导致交易被重放攻击。"
                    + "应实现适当的nonce管理机制来防止交易重放。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_account_abstraction",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 3. 检查多签支持
            has_multi_sig_patterns = re.search(
                r"multi\w*sig|threshold|quorum|signature\w*count", combined_code, re.IGNORECASE
            )
            if has_multi_sig_patterns:
                has_threshold_validation = re.search(
                    r"assert\s+[^<]*>=\s*[\w_]+threshold", combined_code
                ) or re.search(r"assert\s+[^<]*>=\s*required", combined_code)
                if not has_threshold_validation:
                    file_path, line_number = self._find_code_location(
                        contract_model, r"multi\w*sig|threshold|quorum"
                    )

                    finding = SecurityFinding(
                        id="starknet_account_multisig_validation",
                        title="多签账户可能缺少阈值验证",
                        description="检测到StarkNet多签账户实现，但未发现明确的签名阈值验证。"
                        + "多签账户应该验证签名数量达到必要的阈值，以确保安全操作。"
                        + "缺少阈值验证可能降低多签账户的安全性。",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="starknet_account_abstraction",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="starknet_adapter",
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
        combined_code = self._combine_source_code(contract_model)

        # 检查StarkNet系统合约地址引用
        for address, name in self.starknet_system_contracts.items():
            # 查找完整地址
            if address.lower() in combined_code.lower():
                file_path, line_number = self._find_code_location(contract_model, address)

                finding = SecurityFinding(
                    id=f"starknet_system_contract_{name.lower()}",
                    title=f"使用StarkNet系统合约: {name}",
                    description=f"合约引用了StarkNet系统合约 {name} (地址: {address})。"
                    + "系统合约是StarkNet网络的核心组件，但它们的行为可能在网络升级后发生变化。"
                    + "确保了解该系统合约的功能和限制，并在StarkNet网络升级后更新代码。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    category="starknet_system_contracts",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 检查StarkNet常用库引用
        starknet_libraries = [
            "starkware.cairo.common",
            "openzeppelin.cairo",
            "cairo_contracts",
            "IAccount",
            "IERC20",
            "IERC721",
            "cairo_assert",
        ]

        for library in starknet_libraries:
            if re.search(f"\\b{re.escape(library)}\\b", combined_code):
                file_path, line_number = self._find_code_location(
                    contract_model, f"\\b{re.escape(library)}\\b"
                )

                finding = SecurityFinding(
                    id=f"starknet_library_{library.replace('.', '_')}",
                    title=f"使用StarkNet库: {library}",
                    description=f"合约引用了StarkNet库: {library}。"
                    + "确保使用最新版本的库，并注意库代码可能存在的安全漏洞。"
                    + "建议定期更新依赖库，并关注StarkNet社区的安全公告。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.HIGH,
                    category="starknet_libraries",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_cairo_specific_issues(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检查Cairo特定安全问题

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 1. 检查整数溢出处理
        if re.search(r"felt|u256|uint256", combined_code) and not re.search(
            r"assert\s+[^=]*<\s*PRIME", combined_code
        ):
            file_path, line_number = self._find_code_location(contract_model, r"felt|u256|uint256")

            finding = SecurityFinding(
                id="starknet_cairo_integer_overflow",
                title="可能存在整数溢出风险",
                description="Cairo中的felt类型可能存在整数溢出风险。与以太坊Solidity的整数溢出不同，"
                + "Cairo中的整数溢出表现为模PRIME的计算，可能导致意外行为。"
                + "建议在执行重要计算前添加边界检查，确保值不会溢出。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category="starknet_cairo_issues",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="starknet_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 2. 检查存储变量安全
        storage_var_pattern = r"@storage_var|#\[storage\]"
        if re.search(storage_var_pattern, combined_code):
            file_path, line_number = self._find_code_location(contract_model, storage_var_pattern)

            # 检查是否有适当的访问控制
            function_with_storage_write = re.search(
                r"(func|fn)\s+(\w+)[^{]*{[^}]*storage_write", combined_code
            )
            has_access_control = False
            if function_with_storage_write:
                func_name = function_with_storage_write.group(2)
                func_body = re.search(
                    rf"(func|fn)\s+{func_name}[^{{]*{{([^}}]*)}}", combined_code, re.DOTALL
                )
                if func_body and re.search(
                    r"assert|require|get_caller_address", func_body.group(2)
                ):
                    has_access_control = True

            if not has_access_control:
                finding = SecurityFinding(
                    id="starknet_cairo_storage_access_control",
                    title="存储变量可能缺少访问控制",
                    description="合约定义了存储变量，但可能缺少适当的访问控制机制。"
                    + "未受保护的存储变量可能被未授权用户修改，导致安全风险。"
                    + "建议为所有修改存储变量的函数添加适当的访问控制检查。",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_cairo_issues",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # 3. 检查递归风险
        if re.search(r"(func|fn)\s+(\w+)[^{]*{[^}]*\2\s*\(", combined_code):
            file_path, line_number = self._find_code_location(contract_model, r"(func|fn)\s+(\w+)")

            finding = SecurityFinding(
                id="starknet_cairo_recursion",
                title="检测到潜在的递归调用",
                description="合约中存在递归函数调用。Cairo中的递归可能导致执行成本过高或失败。"
                + "StarkNet对执行步骤有限制，过深的递归可能超出这些限制。"
                + "建议重构代码以使用循环而非递归，或确保递归深度有明确的限制。",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.MEDIUM,
                category="starknet_cairo_issues",
                location=CodeLocation(
                    file_path=file_path, start_line=line_number, end_line=line_number
                ),
                detector="starknet_adapter",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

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
        combined_code = self._combine_source_code(contract_model)

        # 检查与计算资源相关的模式
        resource_intensive_patterns = [
            (r"while\s*\(", "循环结构"),
            (r"\[.*\.\.\.*\]", "数组范围操作"),
            (r"dict|Dictionary|Map|HashMap", "字典操作"),
            (r"recursion|recursive", "递归调用"),
        ]

        for pattern, name in resource_intensive_patterns:
            if re.search(pattern, combined_code):
                file_path, line_number = self._find_code_location(contract_model, pattern)

                finding = SecurityFinding(
                    id=f"starknet_resource_intensive_{name.replace(' ', '_')}",
                    title=f"潜在的资源密集型操作: {name}",
                    description=f"合约包含可能消耗大量证明资源的{name}。"
                    + "StarkNet的证明系统对计算复杂度较为敏感。资源密集型操作可能导致:\n"
                    + "1. 交易执行成本增加\n"
                    + "2. 在极端情况下导致交易失败\n"
                    + "3. 潜在的DOS风险\n"
                    + f"建议优化{name}，确保其规模是可预测和有界的。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_proving_system",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_cairo_1_features(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查Cairo 1.0特定功能

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否使用Cairo 1.0
        is_cairo_1 = "#[contract]" in combined_code or "#[starknet::contract]" in combined_code

        if is_cairo_1:
            # 检查是否有完整的合约接口
            if not re.search(r"#\[external\]|#\[view\]", combined_code):
                file_path, line_number = self._find_code_location(contract_model, r"#\[contract\]")

                finding = SecurityFinding(
                    id="starknet_cairo1_no_external_functions",
                    title="Cairo 1.0合约可能缺少外部接口",
                    description="检测到Cairo 1.0合约，但未发现任何标记为#[external]或#[view]的函数。"
                    + "合约需要至少一个外部可访问的函数才能与之交互。"
                    + "建议添加适当标记的函数以允许与合约交互。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="starknet_cairo1",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查存储结构
            if "#[storage]" not in combined_code and re.search(r"storage\.", combined_code):
                file_path, line_number = self._find_code_location(contract_model, r"storage\.")

                finding = SecurityFinding(
                    id="starknet_cairo1_missing_storage_struct",
                    title="Cairo 1.0存储定义不完整",
                    description="检测到Cairo 1.0合约使用了storage访问，但未找到#[storage]结构定义。"
                    + "在Cairo 1.0中，存储变量应在带有#[storage]属性的结构中定义。"
                    + "建议使用proper存储结构定义存储变量。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="starknet_cairo1",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="starknet_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查特殊的Cairo 1.0函数
            cairo_1_special_functions = [
                (r"trait\s+\w+", "特征(trait)定义"),
                (r"impl\s+\w+\s+for\s+\w+", "特征实现"),
                (r"#\[derive\([^\)]+\)\]", "derive属性"),
            ]

            for pattern, name in cairo_1_special_functions:
                if re.search(pattern, combined_code):
                    file_path, line_number = self._find_code_location(contract_model, pattern)

                    finding = SecurityFinding(
                        id=f"starknet_cairo1_{name.replace('(', '').replace(')', '').replace(' ', '_')}",
                        title=f"Cairo 1.0 {name}",
                        description=f"合约使用了Cairo 1.0的{name}。这是Cairo 1.0的新特性，确保按照最佳实践使用，"
                        + "并注意可能的向后兼容性问题。",
                        severity=FindingSeverity.INFO,
                        confidence=FindingConfidence.HIGH,
                        category="starknet_cairo1",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="starknet_adapter",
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
