#!/usr/bin/env python3
"""
代币安全分析适配器

专门用于分析ERC20、ERC721和ERC1155等代币合约的安全问题，包括重入攻击、授权问题、权限管理等。
适用于各种代币标准和自定义代币实现。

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


class TokenSecurityAdapter:
    """代币安全分析适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 代币标准识别模式
        self.token_standards = {
            "ERC20": {
                "interface_pattern": r"(IERC20|ERC20|IERC20\.sol|ERC20\.sol)",
                "function_patterns": [
                    r"function\s+transfer\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+approve\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+transferFrom\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+balanceOf\s*\(\s*address\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+allowance\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*\)",
                ],
                "state_vars": [
                    r"mapping\s*\(\s*address\s*=>\s*uint256\s*\)\s+[_a-zA-Z0-9]+",
                    r"mapping\s*\(\s*address\s*=>\s*mapping\s*\(\s*address\s*=>\s*uint256\s*\)\s*\)\s+[_a-zA-Z0-9]+",
                ],
            },
            "ERC721": {
                "interface_pattern": r"(IERC721|ERC721|IERC721\.sol|ERC721\.sol)",
                "function_patterns": [
                    r"function\s+transferFrom\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+safeTransferFrom\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*[,)]",
                    r"function\s+ownerOf\s*\(\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+approve\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+getApproved\s*\(\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+setApprovalForAll\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*bool\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+isApprovedForAll\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*\)",
                ],
            },
            "ERC1155": {
                "interface_pattern": r"(IERC1155|ERC1155|IERC1155\.sol|ERC1155\.sol)",
                "function_patterns": [
                    r"function\s+safeTransferFrom\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*,\s*bytes\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+safeBatchTransferFrom\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\[\]\s+[_a-zA-Z0-9]+\s*,\s*uint256\[\]\s+[_a-zA-Z0-9]+\s*,\s*bytes\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+balanceOf\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*uint256\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+balanceOfBatch\s*\(\s*address\[\]\s+[_a-zA-Z0-9]+\s*,\s*uint256\[\]\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+setApprovalForAll\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*bool\s+[_a-zA-Z0-9]+\s*\)",
                    r"function\s+isApprovedForAll\s*\(\s*address\s+[_a-zA-Z0-9]+\s*,\s*address\s+[_a-zA-Z0-9]+\s*\)",
                ],
            },
        }

        # 常见的代币漏洞模式
        self.vulnerability_patterns = {
            # ERC20中的approve-transferFrom竞争条件
            "approve_frontrunning": r"approve\s*\(.*\)[^;]*;",
            # Missing 返回值检查
            "missing_return_value_check": r"[^=]*\.\s*transfer\s*\([^;]*\);",
            # 缺少零地址检查
            "missing_zero_address_check": r"(transfer|transferFrom|mint)\s*\([^;]*\)\s*[^{]*{(?![^}]*require\s*\(\s*[\w\.]+\s*!=\s*address\s*\(\s*0\s*\)|!=\s*0x0+)",
            # 缺少重入保护
            "missing_reentrancy_guard": r"(transfer|transferFrom)\s*\([^;]*\)\s*[^{]*{(?![^}]*nonReentrant)",
            # 缺少事件发射
            "missing_transfer_event": r"function\s+transfer[^{]*{(?![^}]*emit\s+Transfer)",
            "missing_approval_event": r"function\s+approve[^{]*{(?![^}]*emit\s+Approval)",
            # 可用来操纵代币余额的自毁
            "selfdestruct_with_token_balance": r"selfdestruct\s*\([^;]*\);",
            # 未保护的铸币函数
            "unprotected_mint": r"function\s+mint[^{]*{(?![^}]*onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner)",
            # 未保护的销毁函数
            "unprotected_burn": r"function\s+burn[^{]*{(?![^}]*onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner)",
            # 缺少事务检查
            "unchecked_transfer": r"transfer[^;]*;(?![^;]*require\s*\([^;]*\))",
            # 整数溢出（在Solidity 0.8.0之前）
            "integer_overflow": r"uint\d+\s+[a-zA-Z0-9_]+\s*\+\s*[^;]*;",
            # 可操纵的基于区块信息的逻辑
            "manipulable_block_info": r"block\.(timestamp|number|hash)",
            # 未使用SafeERC20库
            "not_using_safe_erc20": r"using\s+SafeERC20\s+for\s+IERC20|using\s+SafeERC20\s+for\s+ERC20",
            # 代币费用/税务实现
            "token_fee_implementation": r"(fee|tax)\s*=\s*|(fee|tax)Rate",
            # 黑名单功能
            "blacklist_feature": r"(blacklist|blackListed|blacklisted|frozen|banned)",
            # 管理员控制的矿工税
            "admin_controlled_fees": r"(fee|tax).*(owner|admin|governance)",
            # 替换授权操作没有先归零
            "approval_race_condition": r"function\s+approve\s*\([^{]*\{(?![^}]*require\s*\(\s*\_allowances\s*\[[^]]*\]\s*\[[^]]*\]\s*==\s*0|\s*==\s*0x0+)",
        }

        # 漏洞解释
        self.vulnerability_explanations = {
            "approve_frontrunning": "代币的approve方法容易受到前端运行攻击。攻击者可以在用户尝试更改授权金额前消耗原有授权，应考虑使用increaseAllowance/decreaseAllowance或先将授权归零。",
            "missing_return_value_check": "某些ERC20代币不遵循标准，可能返回false而不是revert。应使用SafeERC20库或检查返回值。",
            "missing_zero_address_check": "检测到转账、铸币或授权操作没有检查接收地址是否为零地址。向零地址发送代币将导致这些代币永久丢失。",
            "missing_reentrancy_guard": "代币转移函数没有重入保护。虽然标准ERC20不直接调用外部代码，但有些代币实现了钩子(如ERC777)，可能导致重入攻击。",
            "missing_transfer_event": "transfer函数没有发出Transfer事件。这违反了ERC20标准，可能影响依赖事件的外部系统。",
            "missing_approval_event": "approve函数没有发出Approval事件。这违反了ERC20标准，可能影响依赖事件的外部系统。",
            "selfdestruct_with_token_balance": "合约中使用了selfdestruct，如果合约持有代币，这些代币将无法取回，导致永久丢失。",
            "unprotected_mint": "铸币函数没有适当的访问控制。没有限制的铸币函数可能导致代币供应过度膨胀，损害代币价值。",
            "unprotected_burn": "销毁函数没有适当的访问控制。没有限制的销毁函数可能允许攻击者恶意销毁他人的代币。",
            "unchecked_transfer": "检测到代币转移后没有验证是否成功。失败的转移可能导致合约状态不一致。",
            "integer_overflow": "检测到可能的整数溢出风险。在Solidity 0.8.0之前，整数操作不会自动检查溢出。",
            "manipulable_block_info": "合约逻辑依赖区块信息(如时间戳)，矿工可能在一定程度上操纵这些值。",
            "not_using_safe_erc20": "未检测到使用SafeERC20库。SafeERC20可帮助处理不遵循标准的ERC20代币，提高安全性。",
            "token_fee_implementation": "检测到代币实现了交易费用或税务机制。虽然不一定有害，但应确保透明实现并适当披露。",
            "blacklist_feature": "检测到黑名单功能。中心化控制的黑名单可能违背去中心化原则，应明确披露这种功能。",
            "admin_controlled_fees": "检测到管理员可控制的费用机制。应确保这些权力有适当的限制和透明度。",
            "approval_race_condition": "在更改授权前没有先将授权归零。建议先检查现有授权是否为零，或使用increaseAllowance/decreaseAllowance。",
        }

        # 代币特殊功能标识
        self.special_features = {
            # 可升级性
            "upgradeable": r"(UUPSUpgradeable|Initializable|upgradeToAndCall|upgradeableTo|_authorizeUpgrade)",
            # 暂停功能
            "pausable": r"(Pausable|whenNotPaused|whenPaused|pause\s*\(|unpause\s*\()",
            # 角色控制
            "access_control": r"(AccessControl|onlyRole|hasRole|_setupRole)",
            # 代币销毁
            "burnable": r"(ERC20Burnable|burn\s*\(|burnFrom\s*\()",
            # 代币铸造
            "mintable": r"(ERC20Mintable|mint\s*\()",
            # 代币上限
            "capped": r"(ERC20Capped|cap\s*\(\s*\)|_cap)",
            # 基于时间的锁定
            "time_lock": r"(TimelockController|releaseTime|unlock\s*\(|lockUntil)",
            # 代币分期释放
            "vesting": r"(TokenVesting|vestedAmount|release\s*\(|cliff|vesting)",
            # 投票功能
            "votes": r"(ERC20Votes|delegate\s*\(|delegateBySig|getVotes|getPastVotes)",
            # 快照功能
            "snapshot": r"(ERC20Snapshot|_snapshot|_valueAt)",
            # 代币回收
            "token_recovery": r"(recoverERC20|rescueTokens|sweepToken)",
            # 批量转账
            "batch_transfer": r"(batchTransfer|multiTransfer|transferMultiple)",
            # 代币分红
            "dividend": r"(dividend|distribute|claim\s*\(|claimable|reward|distribution)",
            # 代币税收/转账费用
            "fee_on_transfer": r"(transferFee|fee|tax|reflection|rebase)",
            # 代币抵押
            "staking": r"(stake\s*\(|unstake\s*\(|staking|reward|STAKER|Staker)",
            # 流动性提供
            "liquidity": r"(addLiquidity|removeLiquidity|pool|swap|pair|AMM)",
            # 代币锁定/托管
            "escrow": r"(escrow|lock\s*\(|release\s*\(|timelock)",
            # 反机器人措施
            "anti_bot": r"(antiBot|botPrevention|isBot|maxTxAmount|cooldown|rateLimit)",
            # 代币回扣
            "cashback": r"(cashback|rebate|reward|bonus|giveback)",
        }

        # 所有者特权检查
        self.owner_privilege_patterns = {
            # 所有者可铸造
            "owner_can_mint": r"function\s+mint[^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))",
            # 所有者可烧毁他人代币
            "owner_can_burn_others": r"function\s+burn[^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))[^}]*(?!msg\.sender|_msgSender\(\))",
            # 所有者可冻结代币转移
            "owner_can_freeze": r"(?:freeze|pause)\s*\([^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))",
            # 所有者可黑名单用户
            "owner_can_blacklist": r"(?:blacklist|ban)\s*\([^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))",
            # 所有者可设置/修改费用
            "owner_can_set_fees": r"(?:setFee|updateFee|setTax|updateTax)\s*\([^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))",
            # 所有者可自行转移他人代币
            "owner_can_transfer_others": r"function\s+(?:transferFrom|forceTransfer|adminTransfer)[^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))[^}]*(?!allowance|approve)",
            # 所有者可暂停所有功能
            "owner_can_pause_all": r"function\s+pause\s*\([^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))",
            # 所有者可升级合约
            "owner_can_upgrade": r"function\s+(?:upgrade|updateImplementation|setImplementation)[^{]*{\s*[^}]*(?:onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner\s*\))",
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        logger.info("初始化代币安全分析适配器")
        return True

    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        分析代币合约

        Args:
            contract_model: 合约模型
            options: 可选的分析选项

        Returns:
            分析结果
        """
        analysis_id = f"token_security_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        start_time = datetime.now()

        try:
            # 准备分析选项
            options = options or {}

            # 执行分析
            findings = []

            # 1. 检测代币标准类型
            token_type, confidence = await self._detect_token_type(contract_model)

            if token_type == "unknown":
                logger.info("未检测到标准代币合约")
                finding = SecurityFinding(
                    id="not_standard_token",
                    title="未检测到标准代币合约",
                    description="未检测到ERC20、ERC721或ERC1155标准代币实现。如果这是一个自定义代币实现，请确保它符合相关标准并通过了全面测试。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_detection",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)
            else:
                logger.info(f"检测到{token_type}代币合约，置信度: {confidence}")

                # 添加代币类型发现
                finding = SecurityFinding(
                    id=f"token_type_{token_type}",
                    title=f"检测到{token_type}代币合约",
                    description=f"合约实现了{token_type}代币标准，置信度: {confidence}。",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.valueOf(confidence),
                    category="token_detection",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=1,
                        end_line=1,
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

                # 2. 检查代币漏洞
                vulnerability_findings = await self._check_vulnerabilities(
                    contract_model, token_type
                )
                findings.extend(vulnerability_findings)

                # 3. 检测特殊功能
                feature_findings = await self._detect_special_features(contract_model)
                findings.extend(feature_findings)

                # 4. 检查所有者特权
                privilege_findings = await self._check_owner_privileges(contract_model)
                findings.extend(privilege_findings)

                # 5. 检查代币安全最佳实践
                best_practice_findings = await self._check_best_practices(
                    contract_model, token_type
                )
                findings.extend(best_practice_findings)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="token_security_analyzer",
                tool_version="1.0.0",
                findings=findings,
                execution_time=execution_time,
                success=True,
                metadata={
                    "token_type": token_type,
                    "token_confidence": confidence,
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
            logger.error(f"分析代币合约时出错: {e!s}")

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="token_security_analyzer",
                tool_version="1.0.0",
                findings=[],
                execution_time=execution_time,
                success=False,
                error_message=str(e),
                metadata={},
                created_at=end_time.isoformat(),
            )

            return error_result

    async def _detect_token_type(self, contract_model: ContractModel) -> Tuple[str, str]:
        """
        检测代币类型

        Args:
            contract_model: 合约模型

        Returns:
            (代币类型, 置信度)
        """
        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 对每种代币类型计算分数
        type_scores = {}

        for token_type, patterns in self.token_standards.items():
            score = 0

            # 检查接口模式
            if re.search(patterns["interface_pattern"], combined_code):
                score += 3

            # 检查函数模式
            for pattern in patterns["function_patterns"]:
                if re.search(pattern, combined_code):
                    score += 1

            # 对于ERC20，还检查状态变量
            if token_type == "ERC20" and "state_vars" in patterns:
                for pattern in patterns["state_vars"]:
                    if re.search(pattern, combined_code):
                        score += 1

            type_scores[token_type] = score

        # 查找最高分
        max_score = 0
        max_type = "unknown"

        for token_type, score in type_scores.items():
            if score > max_score:
                max_score = score
                max_type = token_type

        # 确定置信度
        confidence = "LOW"
        if max_score >= 5:
            confidence = "HIGH"
        elif max_score >= 3:
            confidence = "MEDIUM"

        return max_type, confidence

    async def _check_vulnerabilities(
        self, contract_model: ContractModel, token_type: str
    ) -> List[SecurityFinding]:
        """
        检查代币漏洞

        Args:
            contract_model: 合约模型
            token_type: 代币类型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 过滤适用于当前代币类型的漏洞模式
        applicable_patterns = {}

        for pattern_id, pattern in self.vulnerability_patterns.items():
            # ERC20特定漏洞
            if token_type == "ERC20" and pattern_id in [
                "approve_frontrunning",
                "missing_return_value_check",
                "missing_transfer_event",
                "missing_approval_event",
                "not_using_safe_erc20",
                "approval_race_condition",
            ]:
                applicable_patterns[pattern_id] = pattern

            # ERC721特定漏洞
            elif token_type == "ERC721" and pattern_id in [
                "missing_zero_address_check",
                "selfdestruct_with_token_balance",
                "unprotected_mint",
                "unprotected_burn",
            ]:
                applicable_patterns[pattern_id] = pattern

            # ERC1155特定漏洞
            elif token_type == "ERC1155" and pattern_id in [
                "missing_zero_address_check",
                "selfdestruct_with_token_balance",
                "unprotected_mint",
                "unprotected_burn",
            ]:
                applicable_patterns[pattern_id] = pattern

            # 通用漏洞
            elif pattern_id in [
                "missing_reentrancy_guard",
                "missing_zero_address_check",
                "selfdestruct_with_token_balance",
                "unprotected_mint",
                "unprotected_burn",
                "unchecked_transfer",
                "integer_overflow",
                "manipulable_block_info",
                "token_fee_implementation",
                "blacklist_feature",
                "admin_controlled_fees",
            ]:
                applicable_patterns[pattern_id] = pattern

        # 检查每个漏洞模式
        for pattern_id, pattern in applicable_patterns.items():
            # 某些模式需要特殊处理
            if pattern_id == "not_using_safe_erc20":
                if not re.search(pattern, combined_code):
                    file_path, line_number = self._find_erc20_usage_location(contract_model)

                    finding = SecurityFinding(
                        id="token_vulnerability_not_using_safe_erc20",
                        title="未使用SafeERC20库",
                        description=f"合约与ERC20代币交互但未使用SafeERC20库。{self.vulnerability_explanations[pattern_id]}",
                        severity=FindingSeverity.MEDIUM,
                        confidence=FindingConfidence.MEDIUM,
                        category="token_vulnerabilities",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="token_security_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)
                continue

            # 检查漏洞模式
            match = re.search(pattern, combined_code)
            if match:
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 确定严重性
                severity = FindingSeverity.MEDIUM
                if pattern_id in [
                    "unprotected_mint",
                    "missing_reentrancy_guard",
                    "selfdestruct_with_token_balance",
                ]:
                    severity = FindingSeverity.HIGH
                elif pattern_id in [
                    "missing_transfer_event",
                    "missing_approval_event",
                    "manipulable_block_info",
                ]:
                    severity = FindingSeverity.LOW

                finding = SecurityFinding(
                    id=f"token_vulnerability_{pattern_id}",
                    title=f"代币漏洞: {self._get_readable_title(pattern_id)}",
                    description=self.vulnerability_explanations.get(pattern_id, "未知漏洞"),
                    severity=severity,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_vulnerabilities",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _detect_special_features(
        self, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        检测代币特殊功能

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查每个特殊功能
        for feature_id, pattern in self.special_features.items():
            match = re.search(pattern, combined_code)
            if match:
                file_path, line_number = self._find_code_location(contract_model, pattern)

                # 确定严重性 - 大多数功能只是信息性的
                severity = FindingSeverity.INFO

                # 一些功能需要更高的关注
                if feature_id in ["upgradeable", "pausable", "fee_on_transfer", "anti_bot"]:
                    severity = FindingSeverity.LOW

                description = f"合约实现了{self._get_readable_title(feature_id)}功能。"

                # 为特定功能添加额外说明
                if feature_id == "upgradeable":
                    description += "可升级合约允许更新逻辑，但也引入集中化风险。确保升级机制有适当的治理和时间锁。"
                elif feature_id == "pausable":
                    description += "暂停功能允许停止合约操作，可能影响用户对代币的使用。确保暂停权限受到适当控制。"
                elif feature_id == "fee_on_transfer":
                    description += "合约在转账时收取费用。确保这些费用透明且合理，并明确告知用户。"
                elif feature_id == "blacklist_feature" in feature_id:
                    description += "合约实现了黑名单功能，允许限制特定地址。这种中心化控制可能违背去中心化原则。"

                finding = SecurityFinding(
                    id=f"token_feature_{feature_id}",
                    title=f"代币特性: {self._get_readable_title(feature_id)}",
                    description=description,
                    severity=severity,
                    confidence=FindingConfidence.HIGH,
                    category="token_features",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    async def _check_owner_privileges(self, contract_model: ContractModel) -> List[SecurityFinding]:
        """
        检查所有者特权

        Args:
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # 检查是否有所有者/管理员模式
        has_owner = re.search(
            r"Ownable|_owner|onlyOwner|owner\s*\(\s*\)|require\s*\(\s*msg\.sender\s*==\s*owner",
            combined_code,
        )

        if has_owner:
            # 检查每个特权
            for privilege_id, pattern in self.owner_privilege_patterns.items():
                match = re.search(pattern, combined_code)
                if match:
                    file_path, line_number = self._find_code_location(contract_model, pattern)

                    # 设置严重性
                    severity = FindingSeverity.MEDIUM
                    if privilege_id in ["owner_can_transfer_others", "owner_can_burn_others"]:
                        severity = FindingSeverity.HIGH

                    description = f"合约所有者拥有{self._get_readable_title(privilege_id)}的特权。"

                    # 添加额外说明
                    if privilege_id == "owner_can_mint":
                        description += "无限制的铸币权可能导致代币供应膨胀，影响代币价值。考虑实现上限或分阶段铸币。"
                    elif privilege_id == "owner_can_burn_others":
                        description += "这允许所有者销毁任何用户的代币，代表着严重的中心化权力。"
                    elif privilege_id == "owner_can_freeze":
                        description += "这允许所有者冻结代币转移，可能影响用户对其资产的控制。"
                    elif privilege_id == "owner_can_blacklist":
                        description += "这允许所有者限制特定地址使用代币，与去中心化原则相冲突。"
                    elif privilege_id == "owner_can_set_fees":
                        description += "费用变更应透明且有上限，以防止滥用。"
                    elif privilege_id == "owner_can_transfer_others":
                        description += "这允许所有者转移任何用户的代币，代表着严重的中心化控制。"
                    elif privilege_id == "owner_can_pause_all":
                        description += "暂停功能应有时间限制和明确的恢复条件。"
                    elif privilege_id == "owner_can_upgrade":
                        description += "可升级性引入集中化风险，考虑实现时间锁和多签名控制。"

                    finding = SecurityFinding(
                        id=f"token_privilege_{privilege_id}",
                        title=f"所有者特权: {self._get_readable_title(privilege_id)}",
                        description=description,
                        severity=severity,
                        confidence=FindingConfidence.HIGH,
                        category="token_owner_privileges",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="token_security_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        return findings

    async def _check_best_practices(
        self, contract_model: ContractModel, token_type: str
    ) -> List[SecurityFinding]:
        """
        检查代币安全最佳实践

        Args:
            contract_model: 合约模型
            token_type: 代币类型

        Returns:
            安全发现列表
        """
        findings = []

        # 合并所有源代码
        combined_code = self._combine_source_code(contract_model)

        # ERC20最佳实践
        if token_type == "ERC20":
            # 检查是否有decimals函数
            has_decimals = re.search(r"function\s+decimals\s*\(\s*\)", combined_code)
            if not has_decimals:
                file_path = next(iter(contract_model.source_code.keys()), "")
                line_number = 1

                finding = SecurityFinding(
                    id="token_best_practice_missing_decimals",
                    title="缺少decimals函数",
                    description="ERC20代币应实现decimals函数以指定代币小数位数。没有这个函数可能导致与前端和其他合约的集成问题。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_best_practices",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查是否实现了name和symbol
            has_name_symbol = re.search(
                r"function\s+name\s*\(\s*\)|function\s+symbol\s*\(\s*\)", combined_code
            )
            if not has_name_symbol:
                file_path = next(iter(contract_model.source_code.keys()), "")
                line_number = 1

                finding = SecurityFinding(
                    id="token_best_practice_missing_name_symbol",
                    title="缺少name或symbol函数",
                    description="ERC20代币应实现name和symbol函数以提供代币标识信息。没有这些函数可能导致前端显示和用户体验问题。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_best_practices",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查是否使用了SafeMath（对于Solidity < 0.8）
            solidity_version_match = re.search(
                r"pragma\s+solidity\s+(\^|~|>=|>)?\s*([0-9]+\.[0-9]+\.[0-9]+|[0-9]+\.[0-9]+)",
                combined_code,
            )
            if solidity_version_match:
                version = solidity_version_match.group(2)
                major, minor = map(int, version.split(".")[:2])

                if (major == 0 and minor < 8) and not re.search(r"using\s+SafeMath", combined_code):
                    file_path, line_number = self._find_code_location(
                        contract_model, r"pragma\s+solidity"
                    )

                    finding = SecurityFinding(
                        id="token_best_practice_missing_safemath",
                        title="在Solidity < 0.8版本中未使用SafeMath",
                        description="合约使用Solidity < 0.8版本但未使用SafeMath库。这可能导致整数溢出漏洞。Solidity 0.8.0之前的版本不会自动检查算术溢出。",
                        severity=FindingSeverity.HIGH,
                        confidence=FindingConfidence.HIGH,
                        category="token_best_practices",
                        location=CodeLocation(
                            file_path=file_path, start_line=line_number, end_line=line_number
                        ),
                        detector="token_security_adapter",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        # ERC721最佳实践
        elif token_type == "ERC721":
            # 检查是否支持ERC721Metadata
            has_metadata = re.search(r"function\s+tokenURI\s*\(\s*uint256", combined_code)
            if not has_metadata:
                file_path = next(iter(contract_model.source_code.keys()), "")
                line_number = 1

                finding = SecurityFinding(
                    id="token_best_practice_missing_metadata",
                    title="缺少ERC721Metadata支持",
                    description="ERC721代币应实现tokenURI函数以提供NFT元数据信息。没有这个函数可能导致NFT在市场和钱包中显示不正确。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_best_practices",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查是否实现了onERC721Received检查
            has_on_received_check = re.search(
                r"IERC721Receiver\(to\)\.onERC721Received|ERC721Holder", combined_code
            )
            if not has_on_received_check and re.search(
                r"function\s+safeTransferFrom", combined_code
            ):
                file_path, line_number = self._find_code_location(
                    contract_model, r"function\s+safeTransferFrom"
                )

                finding = SecurityFinding(
                    id="token_best_practice_missing_receiver_check",
                    title="可能缺少onERC721Received实现",
                    description="检测到safeTransferFrom函数但可能缺少对接收者onERC721Received函数的检查。这是防止NFT发送到不支持它们的合约的重要安全检查。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_best_practices",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        # ERC1155最佳实践
        elif token_type == "ERC1155":
            # 检查是否支持URI
            has_uri = re.search(r"function\s+uri\s*\(\s*uint256", combined_code)
            if not has_uri:
                file_path = next(iter(contract_model.source_code.keys()), "")
                line_number = 1

                finding = SecurityFinding(
                    id="token_best_practice_missing_uri",
                    title="缺少uri函数",
                    description="ERC1155代币应实现uri函数以提供代币元数据信息。没有这个函数可能导致代币在市场和钱包中显示不正确。",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_best_practices",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查是否实现了onERC1155Received检查
            has_on_received_check = re.search(
                r"IERC1155Receiver\(to\)\.onERC1155Received|ERC1155Holder", combined_code
            )
            if not has_on_received_check and re.search(
                r"function\s+safeTransferFrom", combined_code
            ):
                file_path, line_number = self._find_code_location(
                    contract_model, r"function\s+safeTransferFrom"
                )

                finding = SecurityFinding(
                    id="token_best_practice_missing_receiver_check",
                    title="可能缺少onERC1155Received实现",
                    description="检测到safeTransferFrom函数但可能缺少对接收者onERC1155Received函数的检查。这是防止代币发送到不支持它们的合约的重要安全检查。",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    category="token_best_practices",
                    location=CodeLocation(
                        file_path=file_path, start_line=line_number, end_line=line_number
                    ),
                    detector="token_security_adapter",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    def _get_readable_title(self, snake_case_id: str) -> str:
        """
        将下划线分隔的ID转换为可读标题

        Args:
            snake_case_id: 下划线分隔的ID

        Returns:
            可读标题
        """
        return " ".join(word.capitalize() for word in snake_case_id.split("_"))

    def _find_erc20_usage_location(self, contract_model: ContractModel) -> Tuple[str, int]:
        """
        查找ERC20使用的位置

        Args:
            contract_model: 合约模型

        Returns:
            (文件路径, 行号)
        """
        for file_path, code in contract_model.source_code.items():
            for pattern in [
                r"IERC20",
                r"ERC20",
                r"\.transfer\(",
                r"\.transferFrom\(",
                r"\.approve\(",
            ]:
                match = re.search(pattern, code)
                if match:
                    # 计算行号
                    line_number = 1
                    for i, line in enumerate(code[: match.start()].split("\n")):
                        line_number = i + 1
                    return file_path, line_number

        # 如果没有找到，返回第一个文件和行号1
        return next(iter(contract_model.source_code.keys()), ""), 1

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
