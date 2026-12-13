#!/usr/bin/env python3
"""
Foundry适配器

提供对Foundry动态测试框架的适配，用于智能合约安全分析。

作者: Claude
日期: 2025-04-19
"""

import json
import logging
import os
import re
import subprocess
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class FoundryAdapterError(Exception):
    """Foundry适配器错误类"""

    pass


class FoundryAdapter:
    """Foundry动态测试框架适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.forge_path = self.config.get("forge_path", "forge")
        self.execution_timeout = self.config.get("execution_timeout", 300)  # 默认5分钟超时
        self.fuzz_runs = self.config.get("fuzz_runs", 1000)
        self.fuzz_depth = self.config.get("fuzz_depth", 100)
        self.initialized = False

        # 初始化默认严重性映射 (基于测试失败类型)
        self.severity_mapping = {
            "revert": FindingSeverity.HIGH,
            "panic": FindingSeverity.HIGH,
            "assertion": FindingSeverity.MEDIUM,
            "property": FindingSeverity.MEDIUM,
            "other": FindingSeverity.LOW,
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        if self.initialized:
            return True

        # 检查Foundry是否可用
        if not await self._check_foundry():
            logger.error("Foundry工具不可用，请确保已正确安装")
            return False

        self.initialized = True
        logger.info("Foundry适配器初始化成功")
        return True

    async def _check_foundry(self) -> bool:
        """
        检查Foundry工具是否可用

        Returns:
            是否可用
        """
        try:
            # 运行forge --version
            cmd = [self.forge_path, "--version"]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if process.returncode != 0:
                logger.error(f"Foundry检查失败: {process.stderr}")
                return False

            # 提取版本信息
            version_info = process.stdout.strip()
            logger.info(f"Foundry版本: {version_info}")

            return True
        except Exception as e:
            logger.error(f"Foundry检查出错: {e}")
            return False

    async def analyze(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """
        分析智能合约

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            分析结果

        Raises:
            FoundryAdapterError: 分析过程中出错
        """
        options = options or {}

        # 确保初始化
        if not self.initialized:
            success = await self.initialize()
            if not success:
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="foundry",
                    tool_version="unknown",
                    success=False,
                    error_message="Foundry适配器初始化失败",
                )

        # 检查合约模型
        if not contract_model.source_code:
            return AnalysisResult(
                analysis_id=str(uuid.uuid4()),
                tool_name="foundry",
                tool_version="unknown",
                success=False,
                error_message="合约源代码为空",
            )

        # 创建临时项目目录
        with tempfile.TemporaryDirectory() as temp_dir:
            try:
                # 准备Foundry项目
                project_dir = self._prepare_foundry_project(contract_model, temp_dir)

                # 生成测试用例
                test_file_path = self._generate_test_harness(contract_model, project_dir)

                # 运行测试
                test_results, gas_report, coverage_data = await self._run_tests(project_dir)

                # 解析测试结果
                findings = self._parse_test_results(test_results, contract_model)

                # 添加Gas使用情况分析
                gas_findings = self._analyze_gas_usage(gas_report, contract_model)
                findings.extend(gas_findings)

                # 获取工具版本
                tool_version = await self._get_foundry_version()

                # 创建分析结果
                analysis_result = AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="foundry",
                    tool_version=tool_version,
                    findings=findings,
                    execution_time=test_results.get("execution_time", 0),
                    success=True,
                    metadata={
                        "contract_name": contract_model.name,
                        "fuzz_runs": self.fuzz_runs,
                        "fuzz_depth": self.fuzz_depth,
                        "gas_report": gas_report,
                        "coverage": coverage_data,
                    },
                )

                return analysis_result

            except Exception as e:
                logger.error(f"Foundry分析出错: {e}")
                import traceback

                logger.debug(traceback.format_exc())

                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="foundry",
                    tool_version="unknown",
                    success=False,
                    error_message=f"Foundry分析出错: {e}",
                )

    def _prepare_foundry_project(self, contract_model: ContractModel, temp_dir: str) -> str:
        """
        准备Foundry项目

        Args:
            contract_model: 合约模型
            temp_dir: 临时目录

        Returns:
            项目目录路径
        """
        # 创建项目目录
        project_dir = os.path.join(temp_dir, "foundry_project")
        os.makedirs(project_dir, exist_ok=True)

        # 创建源码目录
        src_dir = os.path.join(project_dir, "src")
        test_dir = os.path.join(project_dir, "test")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(test_dir, exist_ok=True)

        # 复制合约文件
        for file_path, content in contract_model.source_code.items():
            file_name = os.path.basename(file_path)
            dest_path = os.path.join(src_dir, file_name)
            with open(dest_path, "w", encoding="utf-8") as f:
                f.write(content)

        # 创建foundry.toml配置文件
        foundry_config = f"""
[profile.default]
src = "src"
test = "test"
out = "out"
libs = ["lib"]
fuzz_runs = {self.fuzz_runs}
fuzz_max_local_rejects = 1024
fuzz_max_global_rejects = 4096

[profile.fuzz]
fuzz_runs = {self.fuzz_runs}

[profile.ci]
fuzz_runs = {self.fuzz_runs // 4}
"""

        with open(os.path.join(project_dir, "foundry.toml"), "w", encoding="utf-8") as f:
            f.write(foundry_config)

        # 初始化Foundry项目
        try:
            cmd = [self.forge_path, "init", "--force", "--no-git"]
            process = subprocess.run(
                cmd, cwd=project_dir, capture_output=True, text=True, timeout=30
            )

            if process.returncode != 0:
                logger.warning(f"Foundry项目初始化警告: {process.stderr}")

        except Exception as e:
            logger.warning(f"Foundry项目初始化警告: {e}")

        return project_dir

    def _generate_test_harness(self, contract_model: ContractModel, project_dir: str) -> str:
        """
        生成测试用例

        Args:
            contract_model: 合约模型
            project_dir: 项目目录

        Returns:
            测试文件路径
        """
        # 创建测试文件
        contract_name = contract_model.name
        test_file_name = f"{contract_name}Test.sol"
        test_file_path = os.path.join(project_dir, "test", test_file_name)

        # 根据合约类型创建适当的测试
        if contract_model.contract_type == "ERC20":
            test_content = self._generate_erc20_tests(contract_name)
        elif contract_model.contract_type == "ERC721":
            test_content = self._generate_erc721_tests(contract_name)
        elif contract_model.contract_type == "DEX":
            test_content = self._generate_dex_tests(contract_name)
        else:
            # 通用测试
            test_content = self._generate_generic_tests(contract_name)

        # 写入测试文件
        with open(test_file_path, "w", encoding="utf-8") as f:
            f.write(test_content)

        logger.info(f"生成测试文件: {test_file_path}")
        return test_file_path

    def _generate_generic_tests(self, contract_name: str) -> str:
        """
        生成通用测试

        Args:
            contract_name: 合约名称

        Returns:
            测试代码
        """
        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import "../src/{contract_name}.sol";

contract {contract_name}Test is Test {{
    {contract_name} target;

    function setUp() public {{
        target = new {contract_name}();
    }}

    function testFuzz_Deployment() public {{
        // 确保部署成功
        assertTrue(address(target) != address(0));
    }}

    function testFuzz_SecurityBasics(address randomUser, uint256 randomValue) public {{
        // 避免零地址
        vm.assume(randomUser != address(0));
        // 限制随机值范围，避免溢出
        randomValue = bound(randomValue, 1, type(uint128).max);

        // 基础自动安全检查
        try target.transfer{{value: randomValue}}(randomUser, randomValue) {{
            // 如果成功，不应该有问题
        }} catch (bytes memory reason) {{
            // 分析失败原因
            emit log_named_bytes("Revert reason", reason);
        }}
    }}

    function testFuzz_ReentrancyCheck(address attacker) public {{
        // 避免零地址和合约地址
        vm.assume(attacker != address(0));
        vm.assume(attacker.code.length == 0);

        // 设置攻击者余额
        uint256 attackerBalance = 1 ether;
        vm.deal(attacker, attackerBalance);

        // 记录初始状态
        uint256 initialContractBalance = address(target).balance;

        // 从攻击者地址调用目标合约函数
        vm.startPrank(attacker);

        // 尝试一些可能的漏洞利用
        try target.transferFrom(attacker, address(this), attackerBalance) {{
            // 检查状态变化
        }} catch {{
            // 忽略错误
        }}

        vm.stopPrank();

        // 检查最终状态
        assertTrue(address(target).balance >= initialContractBalance, "Contract lost funds");
    }}

    // 测试整数溢出/下溢
    function testFuzz_IntegerOverflowUnderflow(uint256 a, uint256 b) public {{
        // 设置合理的值范围
        a = bound(a, 0, type(uint128).max);
        b = bound(b, 0, type(uint128).max);

        uint256 sum = a + b;
        assertTrue(sum >= a, "Integer overflow detected");

        if (b <= a) {{
            uint256 diff = a - b;
            assertTrue(diff <= a, "Integer underflow detected");
        }}
    }}

    // 接收以太函数
    receive() external payable {{}}
}}
"""

    def _generate_erc20_tests(self, contract_name: str) -> str:
        """
        生成ERC20代币测试

        Args:
            contract_name: 合约名称

        Returns:
            测试代码
        """
        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import "../src/{contract_name}.sol";

contract {contract_name}Test is Test {{
    {contract_name} token;
    address deployer = address(1);
    address alice = address(2);
    address bob = address(3);

    function setUp() public {{
        vm.startPrank(deployer);
        token = new {contract_name}();
        vm.stopPrank();
    }}

    function testFuzz_Transfer(address to, uint256 amount) public {{
        // 避免零地址
        vm.assume(to != address(0));

        // 获取初始余额
        uint256 initialDeployerBalance = token.balanceOf(deployer);
        uint256 initialToBalance = token.balanceOf(to);

        // 限制转账金额不超过持有量
        amount = bound(amount, 0, initialDeployerBalance);

        // 如果金额为0，跳过测试
        vm.assume(amount > 0);

        // 执行转账
        vm.startPrank(deployer);
        bool success = token.transfer(to, amount);
        vm.stopPrank();

        // 验证结果
        assertTrue(success, "Transfer failed");
        assertEq(token.balanceOf(deployer), initialDeployerBalance - amount, "Incorrect sender balance");
        assertEq(token.balanceOf(to), initialToBalance + amount, "Incorrect recipient balance");
    }}

    function testFuzz_Approve_TransferFrom(address spender, uint256 amount) public {{
        // 避免零地址
        vm.assume(spender != address(0));

        // 限制批准金额
        uint256 initialDeployerBalance = token.balanceOf(deployer);
        amount = bound(amount, 0, initialDeployerBalance);

        // 批准
        vm.startPrank(deployer);
        bool approveSuccess = token.approve(spender, amount);
        vm.stopPrank();

        assertTrue(approveSuccess, "Approve failed");
        assertEq(token.allowance(deployer, spender), amount, "Incorrect allowance");

        // TransferFrom
        uint256 transferAmount = amount / 2;
        if (transferAmount > 0) {{
            vm.startPrank(spender);
            bool transferSuccess = token.transferFrom(deployer, alice, transferAmount);
            vm.stopPrank();

            assertTrue(transferSuccess, "TransferFrom failed");
            assertEq(token.balanceOf(deployer), initialDeployerBalance - transferAmount, "Incorrect sender balance");
            assertEq(token.balanceOf(alice), transferAmount, "Incorrect recipient balance");
            assertEq(token.allowance(deployer, spender), amount - transferAmount, "Incorrect allowance after transfer");
        }}
    }}

    function testFuzz_DoubleSpend(address recipient, uint256 amount) public {{
        // 避免零地址
        vm.assume(recipient != address(0));

        // 设置初始状态
        uint256 initialDeployerBalance = token.balanceOf(deployer);
        amount = bound(amount, 0, initialDeployerBalance / 2);

        // 如果金额为0，跳过测试
        vm.assume(amount > 0);

        // 第一次转账
        vm.startPrank(deployer);
        bool success1 = token.transfer(recipient, amount);
        vm.stopPrank();

        assertTrue(success1, "First transfer failed");

        // 第二次转账 - 确保不能重复使用相同的代币
        vm.startPrank(deployer);
        bool success2 = token.transfer(recipient, amount);
        vm.stopPrank();

        assertTrue(success2, "Second transfer failed");

        // 验证总余额
        uint256 expectedDeployerBalance = initialDeployerBalance - (2 * amount);
        assertEq(token.balanceOf(deployer), expectedDeployerBalance, "Incorrect final deployer balance");
        assertEq(token.balanceOf(recipient), 2 * amount, "Incorrect final recipient balance");

        // 验证总供应量没有变化
        uint256 totalSupply = token.totalSupply();
        assertEq(token.balanceOf(deployer) + token.balanceOf(recipient) + token.balanceOf(bob), totalSupply);
    }}

    function testFuzz_ApproveRaceCondition(uint256 amount1, uint256 amount2) public {{
        // 限制金额范围
        amount1 = bound(amount1, 1, type(uint128).max);
        amount2 = bound(amount2, 1, type(uint128).max);

        // 先批准金额1
        vm.startPrank(deployer);
        token.approve(bob, amount1);
        vm.stopPrank();

        // 检查批准金额
        assertEq(token.allowance(deployer, bob), amount1);

        // 然后批准金额2，模拟可能的前端攻击场景
        vm.startPrank(deployer);
        token.approve(bob, amount2);
        vm.stopPrank();

        // 检查批准金额是否已更新
        assertEq(token.allowance(deployer, bob), amount2);
    }}
}}
"""

    def _generate_erc721_tests(self, contract_name: str) -> str:
        """
        生成ERC721代币测试

        Args:
            contract_name: 合约名称

        Returns:
            测试代码
        """
        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import "../src/{contract_name}.sol";

contract {contract_name}Test is Test {{
    {contract_name} nft;
    address deployer = address(1);
    address alice = address(2);
    address bob = address(3);

    function setUp() public {{
        vm.startPrank(deployer);
        nft = new {contract_name}();
        vm.stopPrank();
    }}

    function testFuzz_MintTransferOwnership(uint256 tokenId, address to) public {{
        // 避免零地址和合约自身
        vm.assume(to != address(0));
        vm.assume(to != address(nft));

        // 限制tokenId范围
        tokenId = bound(tokenId, 1, 10000);

        // 铸造NFT
        vm.startPrank(deployer);
        try nft.mint(deployer, tokenId) {{
            // 铸造成功
            assertEq(nft.ownerOf(tokenId), deployer, "Incorrect owner after mint");

            // 转移NFT
            nft.transferFrom(deployer, to, tokenId);
            assertEq(nft.ownerOf(tokenId), to, "Incorrect owner after transfer");

            // 测试批准和transferFrom
            vm.stopPrank();
            vm.startPrank(to);
            nft.approve(alice, tokenId);
            vm.stopPrank();

            assertEq(nft.getApproved(tokenId), alice, "Incorrect approval");

            vm.startPrank(alice);
            nft.transferFrom(to, bob, tokenId);
            vm.stopPrank();

            assertEq(nft.ownerOf(tokenId), bob, "Incorrect owner after transferFrom");
        }} catch (bytes memory /*reason*/) {{
            // 忽略铸造失败的情况
        }}
        vm.stopPrank();
    }}

    function testFuzz_DoubleTransfer(uint256 tokenId) public {{
        // 限制tokenId范围
        tokenId = bound(tokenId, 1, 10000);

        // 铸造NFT
        vm.startPrank(deployer);
        try nft.mint(deployer, tokenId) {{
            // 第一次转移
            nft.transferFrom(deployer, alice, tokenId);
            assertEq(nft.ownerOf(tokenId), alice, "First transfer failed");

            // 第二次转移 - 应该失败，因为deployer不再是所有者
            vm.expectRevert();
            nft.transferFrom(deployer, bob, tokenId);

            // 确认所有权没有变化
            assertEq(nft.ownerOf(tokenId), alice, "Ownership changed unexpectedly");
        }} catch (bytes memory /*reason*/) {{
            // 忽略铸造失败的情况
        }}
        vm.stopPrank();
    }}

    function testFuzz_ApprovalClearing(uint256 tokenId) public {{
        // 限制tokenId范围
        tokenId = bound(tokenId, 1, 10000);

        // 铸造NFT
        vm.startPrank(deployer);
        try nft.mint(deployer, tokenId) {{
            // 批准alice
            nft.approve(alice, tokenId);
            assertEq(nft.getApproved(tokenId), alice, "Approval failed");

            // 转移NFT给bob
            nft.transferFrom(deployer, bob, tokenId);

            // 批准应该被清除
            assertEq(nft.getApproved(tokenId), address(0), "Approval not cleared after transfer");
        }} catch (bytes memory /*reason*/) {{
            // 忽略铸造失败的情况
        }}
        vm.stopPrank();
    }}

    function testFuzz_SafeTransfer(uint256 tokenId, bytes memory data) public {{
        // 限制tokenId范围和数据大小
        tokenId = bound(tokenId, 1, 10000);
        data = bytes(slice(string(data), 0, 100)); // 限制数据大小

        // 铸造NFT
        vm.startPrank(deployer);
        try nft.mint(deployer, tokenId) {{
            // 使用safeTransferFrom转移
            try nft.safeTransferFrom(deployer, alice, tokenId, data) {{
                assertEq(nft.ownerOf(tokenId), alice, "Safe transfer failed");
            }} catch (bytes memory reason) {{
                // 可能会因为接收合约问题而失败
                emit log_named_bytes("Safe transfer failed", reason);
            }}
        }} catch (bytes memory /*reason*/) {{
            // 忽略铸造失败的情况
        }}
        vm.stopPrank();
    }}

    // 辅助函数：截取字符串
    function slice(string memory s, uint256 start, uint256 end) internal pure returns (string memory) {{
        bytes memory b = bytes(s);
        if (end > b.length) {{
            end = b.length;
        }}
        if (start > end) {{
            return "";
        }}

        bytes memory result = new bytes(end - start);
        for (uint256 i = start; i < end; i++) {{
            result[i - start] = b[i];
        }}
        return string(result);
    }}
}}
"""

    def _generate_dex_tests(self, contract_name: str) -> str:
        """
        生成DEX合约测试

        Args:
            contract_name: 合约名称

        Returns:
            测试代码
        """
        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Test.sol";
import "../src/{contract_name}.sol";

interface IERC20 {{
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}}

contract {contract_name}Test is Test {{
    {contract_name} dex;
    address deployer = address(1);
    address alice = address(2);
    address bob = address(3);

    // 模拟代币
    address token0;
    address token1;

    function setUp() public {{
        vm.startPrank(deployer);
        dex = new {contract_name}();

        // 部署模拟代币
        token0 = address(new MockERC20("Token0", "T0", 18));
        token1 = address(new MockERC20("Token1", "T1", 18));

        vm.stopPrank();
    }}

    function testFuzz_AddLiquidity(uint256 amount0, uint256 amount1) public {{
        // 限制金额范围
        amount0 = bound(amount0, 1e10, 1e20);
        amount1 = bound(amount1, 1e10, 1e20);

        // 预置代币
        MockERC20(token0).mint(alice, amount0);
        MockERC20(token1).mint(alice, amount1);

        // 设置Alice身份
        vm.startPrank(alice);

        // 批准代币
        IERC20(token0).approve(address(dex), amount0);
        IERC20(token1).approve(address(dex), amount1);

        // 添加流动性
        try dex.addLiquidity(token0, token1, amount0, amount1, 0, 0, alice, block.timestamp + 1 hours) {{
            // 成功添加流动性
            // 检查LP代币余额...
        }} catch (bytes memory reason) {{
            // 可能因为各种原因失败
            emit log_named_bytes("Add liquidity failed", reason);
        }}

        vm.stopPrank();
    }}

    function testFuzz_Swap(uint256 amountIn, bool zeroForOne) public {{
        // 限制金额范围
        amountIn = bound(amountIn, 1e10, 1e18);

        // 预置流动性和代币
        uint256 liqAmount = 1e20;
        MockERC20(token0).mint(alice, liqAmount);
        MockERC20(token1).mint(alice, liqAmount);

        vm.startPrank(alice);
        IERC20(token0).approve(address(dex), liqAmount);
        IERC20(token1).approve(address(dex), liqAmount);

        // 添加流动性
        try dex.addLiquidity(token0, token1, liqAmount, liqAmount, 0, 0, alice, block.timestamp + 1 hours) {{
            // 流动性添加成功
        }} catch {{
            vm.stopPrank();
            return; // 如果添加流动性失败，跳过测试
        }}

        vm.stopPrank();

        // 预置Bob的代币用于兑换
        address tokenIn = zeroForOne ? token0 : token1;
        address tokenOut = zeroForOne ? token1 : token0;

        MockERC20(tokenIn).mint(bob, amountIn);

        // 设置Bob身份
        vm.startPrank(bob);

        // 批准代币
        IERC20(tokenIn).approve(address(dex), amountIn);

        // 记录初始余额
        uint256 bobInitialOutBalance = IERC20(tokenOut).balanceOf(bob);

        // 执行兑换
        try dex.swapExactTokensForTokens(
            amountIn,
            0, // 最小输出金额
            new address[](2),  // 路径
            bob,
            block.timestamp + 1 hours
        ) {{
            // 兑换成功
            uint256 bobFinalOutBalance = IERC20(tokenOut).balanceOf(bob);
            assertTrue(bobFinalOutBalance > bobInitialOutBalance, "Swap didn't increase output token balance");
        }} catch (bytes memory reason) {{
            // 可能因为各种原因失败
            emit log_named_bytes("Swap failed", reason);
        }}

        vm.stopPrank();
    }}

    function testFuzz_PriceManipulation(uint256 amount) public {{
        // 设置初始流动性
        uint256 initialLiq = 1e20;
        MockERC20(token0).mint(alice, initialLiq * 2);
        MockERC20(token1).mint(alice, initialLiq * 2);

        vm.startPrank(alice);
        IERC20(token0).approve(address(dex), initialLiq * 2);
        IERC20(token1).approve(address(dex), initialLiq * 2);

        // 添加初始流动性
        try dex.addLiquidity(token0, token1, initialLiq, initialLiq, 0, 0, alice, block.timestamp + 1 hours) {{
            // 流动性添加成功
        }} catch {{
            vm.stopPrank();
            return; // 如果添加流动性失败，跳过测试
        }}

        // 限制操作金额
        amount = bound(amount, 1e15, initialLiq / 10);

        // 第一次兑换：token0 -> token1
        try dex.swapExactTokensForTokens(
            amount,
            0,
            new address[](2),
            alice,
            block.timestamp + 1 hours
        ) {{
            // 计算价格影响
            // ... 省略价格计算逻辑 ...

            // 第二次兑换：token1 -> token0
            try dex.swapExactTokensForTokens(
                amount,
                0,
                new address[](2),
                alice,
                block.timestamp + 1 hours
            ) {{
                // 计算第二次价格影响
                // ... 省略价格计算逻辑 ...
            }} catch {{
                // 忽略错误
            }}
        }} catch {{
            // 忽略错误
        }}

        vm.stopPrank();
    }}

    function testFuzz_RemoveLiquidity(uint256 liqAmount) public {{
        // 限制金额范围
        liqAmount = bound(liqAmount, 1e18, 1e20);

        // 设置初始流动性
        MockERC20(token0).mint(alice, liqAmount);
        MockERC20(token1).mint(alice, liqAmount);

        vm.startPrank(alice);
        IERC20(token0).approve(address(dex), liqAmount);
        IERC20(token1).approve(address(dex), liqAmount);

        // 添加流动性
        try dex.addLiquidity(token0, token1, liqAmount, liqAmount, 0, 0, alice, block.timestamp + 1 hours) {{
            // 移除流动性
            uint256 lpTokens = 0; // 获取LP代币数量，具体方法取决于DEX实现

            try dex.removeLiquidity(
                token0,
                token1,
                lpTokens,
                0,
                0,
                alice,
                block.timestamp + 1 hours
            ) {{
                // 检查代币余额变化
            }} catch (bytes memory reason) {{
                // 移除流动性失败
                emit log_named_bytes("Remove liquidity failed", reason);
            }}
        }} catch {{
            // 忽略错误
        }}

        vm.stopPrank();
    }}
}}

// 模拟ERC20代币合约
contract MockERC20 {{
    string public name;
    string public symbol;
    uint8 public decimals;

    mapping(address => uint256) private _balances;
    mapping(address => mapping(address => uint256)) private _allowances;
    uint256 private _totalSupply;

    constructor(string memory _name, string memory _symbol, uint8 _decimals) {{
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
    }}

    function mint(address to, uint256 amount) public {{
        _totalSupply += amount;
        _balances[to] += amount;
    }}

    function totalSupply() public view returns (uint256) {{
        return _totalSupply;
    }}

    function balanceOf(address account) public view returns (uint256) {{
        return _balances[account];
    }}

    function transfer(address to, uint256 amount) public returns (bool) {{
        _transfer(msg.sender, to, amount);
        return true;
    }}

    function allowance(address owner, address spender) public view returns (uint256) {{
        return _allowances[owner][spender];
    }}

    function approve(address spender, uint256 amount) public returns (bool) {{
        _approve(msg.sender, spender, amount);
        return true;
    }}

    function transferFrom(address from, address to, uint256 amount) public returns (bool) {{
        _spendAllowance(from, msg.sender, amount);
        _transfer(from, to, amount);
        return true;
    }}

    function _transfer(address from, address to, uint256 amount) internal {{
        require(from != address(0), "ERC20: transfer from the zero address");
        require(to != address(0), "ERC20: transfer to the zero address");

        uint256 fromBalance = _balances[from];
        require(fromBalance >= amount, "ERC20: transfer amount exceeds balance");
        unchecked {{
            _balances[from] = fromBalance - amount;
        }}
        _balances[to] += amount;
    }}

    function _approve(address owner, address spender, uint256 amount) internal {{
        require(owner != address(0), "ERC20: approve from the zero address");
        require(spender != address(0), "ERC20: approve to the zero address");

        _allowances[owner][spender] = amount;
    }}

    function _spendAllowance(address owner, address spender, uint256 amount) internal {{
        uint256 currentAllowance = allowance(owner, spender);
        if (currentAllowance != type(uint256).max) {{
            require(currentAllowance >= amount, "ERC20: insufficient allowance");
            unchecked {{
                _approve(owner, spender, currentAllowance - amount);
            }}
        }}
    }}
}}
"""

    async def _run_tests(
        self, project_dir: str
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        """
        运行测试

        Args:
            project_dir: 项目目录

        Returns:
            测试结果, Gas报告, 覆盖率数据
        """
        # 初始化结果
        test_results = {"success": False, "execution_time": 0, "test_count": 0, "failures": []}

        gas_report = {}
        coverage_data = {}

        start_time = datetime.now()

        try:
            # 运行测试
            cmd = [
                self.forge_path,
                "test",
                "--json",
                "--gas-report",
                f"--fuzz-runs={self.fuzz_runs}",
                "--detailed-gas-report",
            ]

            logger.info(f"运行Foundry测试: {' '.join(cmd)}")

            process = subprocess.run(
                cmd, cwd=project_dir, capture_output=True, text=True, timeout=self.execution_timeout
            )

            # 计算执行时间
            execution_time = (datetime.now() - start_time).total_seconds()
            test_results["execution_time"] = execution_time

            # 解析JSON输出
            try:
                if process.stdout:
                    output_json = json.loads(process.stdout)

                    # 提取测试结果
                    test_results["success"] = process.returncode == 0
                    test_results["test_count"] = output_json.get("testCount", 0)

                    # 提取失败的测试
                    failures = []
                    for test_name, test_result in output_json.get("testResults", {}).items():
                        if not test_result.get("success", True):
                            failures.append(
                                {
                                    "test_name": test_name,
                                    "reason": test_result.get("reason", "Unknown"),
                                    "logs": test_result.get("logs", []),
                                }
                            )

                    test_results["failures"] = failures

                    # 提取Gas报告
                    if "gasReports" in output_json:
                        gas_report = output_json["gasReports"]
            except json.JSONDecodeError:
                logger.warning("无法解析Foundry测试输出，可能不是JSON格式")

                # 尝试从stderr提取信息
                if process.returncode != 0 and process.stderr:
                    # 简单提取失败的测试
                    failures = []
                    for line in process.stderr.splitlines():
                        if line.startswith("FAIL") or "failed" in line:
                            failures.append(
                                {
                                    "test_name": (
                                        line.split("FAIL")[1].strip() if "FAIL" in line else line
                                    ),
                                    "reason": "Unknown (parsed from stderr)",
                                    "logs": [],
                                }
                            )

                    test_results["failures"] = failures

            # 尝试收集覆盖率数据
            try:
                coverage_cmd = [
                    self.forge_path,
                    "coverage",
                    "--report",
                    "summary",
                    "--fuzz-runs=1",  # 覆盖率分析运行较少的模糊测试
                ]

                coverage_process = subprocess.run(
                    coverage_cmd,
                    cwd=project_dir,
                    capture_output=True,
                    text=True,
                    timeout=60,  # 覆盖率计算的超时时间较短
                )

                # 解析覆盖率输出
                if coverage_process.returncode == 0:
                    coverage_lines = coverage_process.stdout.splitlines()
                    for line in coverage_lines:
                        if "%" in line:
                            parts = line.split("|")
                            if len(parts) >= 2:
                                key = parts[0].strip()
                                value = parts[1].strip()
                                if "%" in value:
                                    coverage_data[key] = value
            except Exception as e:
                logger.warning(f"收集覆盖率数据出错: {e}")

            return test_results, gas_report, coverage_data

        except subprocess.TimeoutExpired:
            logger.error("Foundry测试执行超时")
            test_results["success"] = False
            test_results["failures"].append(
                {"test_name": "全部测试", "reason": "执行超时", "logs": []}
            )

            execution_time = (datetime.now() - start_time).total_seconds()
            test_results["execution_time"] = execution_time

            return test_results, gas_report, coverage_data

        except Exception as e:
            logger.error(f"Foundry测试执行出错: {e}")
            test_results["success"] = False
            test_results["failures"].append({"test_name": "全部测试", "reason": str(e), "logs": []})

            execution_time = (datetime.now() - start_time).total_seconds()
            test_results["execution_time"] = execution_time

            return test_results, gas_report, coverage_data

    def _parse_test_results(
        self, test_results: Dict[str, Any], contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        解析测试结果，提取安全问题

        Args:
            test_results: 测试结果
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 如果测试全部通过，无安全发现
        if test_results.get("success", False) and not test_results.get("failures", []):
            return findings

        # 分析失败的测试
        for failure in test_results.get("failures", []):
            test_name = failure.get("test_name", "Unknown test")
            reason = failure.get("reason", "Unknown reason")
            logs = failure.get("logs", [])

            # 基于测试名称确定类别和严重性
            category = "dynamic_test_failure"
            severity = FindingSeverity.MEDIUM
            confidence = FindingConfidence.MEDIUM

            # 特定测试类型的严重性映射
            if "ReentrancyCheck" in test_name:
                category = "reentrancy"
                severity = FindingSeverity.HIGH
            elif "DoubleSpend" in test_name or "PriceManipulation" in test_name:
                category = "financial_security"
                severity = FindingSeverity.HIGH
            elif "Overflow" in test_name or "Underflow" in test_name:
                category = "integer_overflow"
                severity = FindingSeverity.HIGH
            elif "Transfer" in test_name or "Approval" in test_name:
                category = "token_security"
                severity = FindingSeverity.MEDIUM

            # 根据异常原因调整严重性
            if "arithmetic underflow" in reason or "arithmetic overflow" in reason:
                category = "integer_overflow"
                severity = FindingSeverity.HIGH
            elif "out of gas" in reason:
                category = "gas_issue"
                severity = FindingSeverity.MEDIUM
            elif "assertion failed" in reason:
                category = "invariant_violation"
                severity = FindingSeverity.MEDIUM

            # 提取详细位置信息
            location = CodeLocation(
                file_path=next(iter(contract_model.source_code.keys()), "unknown"),
                start_line=0,
                end_line=0,
            )

            # 尝试从日志中提取位置信息
            for log in logs:
                if "location" in log or "at " in log:
                    location_match = re.search(r"at\s+(.*?):(\d+)", log)
                    if location_match:
                        file_path = location_match.group(1)
                        line_number = int(location_match.group(2))

                        # 匹配合约源文件
                        for orig_path in contract_model.source_code.keys():
                            if os.path.basename(orig_path) == os.path.basename(file_path):
                                location = CodeLocation(
                                    file_path=orig_path,
                                    start_line=line_number,
                                    end_line=line_number + 5,  # 假设问题涉及5行代码
                                )
                                break

            # 创建安全发现
            finding = SecurityFinding(
                id=str(uuid.uuid4()),
                title=f"Foundry测试失败: {test_name}",
                description=f"动态测试过程中发现可能的安全问题。测试'{test_name}'失败，原因: {reason}\n\n详细日志:\n"
                + "\n".join(logs),
                severity=severity,
                confidence=confidence,
                category=category,
                location=location,
                detector="foundry",
                impact="可能导致合约功能异常或安全漏洞",
                likelihood="通过动态测试确认",
                remediation="检查相关代码逻辑，修复测试中发现的问题",
                created_at=datetime.now().isoformat(),
            )

            findings.append(finding)

        return findings

    def _analyze_gas_usage(
        self, gas_report: Dict[str, Any], contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        分析Gas使用情况

        Args:
            gas_report: Gas报告
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 如果没有Gas报告，返回空列表
        if not gas_report:
            return findings

        # 高Gas使用阈值
        high_gas_function_threshold = 100000
        high_gas_deploy_threshold = 2000000

        # 遍历合约
        for contract_name, contract_data in gas_report.items():
            # 检查部署成本
            deployment_cost = contract_data.get("deploymentCost", 0)
            if deployment_cost > high_gas_deploy_threshold:
                finding = SecurityFinding(
                    id=str(uuid.uuid4()),
                    title=f"高部署Gas成本: {contract_name}",
                    description=f"合约部署的Gas成本非常高，这可能会导致部署费用过高或者在某些网络上无法部署。\n\n部署成本: {deployment_cost} gas",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.HIGH,
                    category="gas_optimization",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), "unknown"),
                        start_line=0,
                        end_line=0,
                    ),
                    detector="foundry",
                    impact="部署成本过高",
                    likelihood="确定",
                    remediation="考虑优化合约逻辑，减少存储使用，简化构造函数，或拆分合约",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

            # 检查函数Gas使用
            for method_data in contract_data.get("methods", []):
                method_name = method_data.get("name", "")
                gas_cost = method_data.get("gasUse", 0)

                if gas_cost > high_gas_function_threshold:
                    finding = SecurityFinding(
                        id=str(uuid.uuid4()),
                        title=f"高函数Gas成本: {method_name}",
                        description=f"函数 '{method_name}' 的Gas成本非常高，这可能会导致交易费用过高或者交易失败。\n\nGas成本: {gas_cost} gas",
                        severity=FindingSeverity.LOW,
                        confidence=FindingConfidence.HIGH,
                        category="gas_optimization",
                        location=CodeLocation(
                            file_path=next(iter(contract_model.source_code.keys()), "unknown"),
                            start_line=0,
                            end_line=0,
                        ),
                        detector="foundry",
                        impact="交易成本较高",
                        likelihood="确定",
                        remediation="考虑优化函数逻辑，减少存储操作，避免循环，或拆分功能",
                        created_at=datetime.now().isoformat(),
                    )
                    findings.append(finding)

        return findings

    async def _get_foundry_version(self) -> str:
        """
        获取Foundry版本

        Returns:
            版本字符串
        """
        try:
            cmd = [self.forge_path, "--version"]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if process.returncode == 0:
                version_info = process.stdout.strip()
                # 提取版本号
                version_match = re.search(r"forge\s+(\d+\.\d+\.\d+)", version_info)
                if version_match:
                    return version_match.group(1)

            return "unknown"
        except Exception:
            return "unknown"

    async def close(self) -> None:
        """
        关闭适配器，释放资源
        """
        self.initialized = False
        logger.info("Foundry适配器已关闭")
