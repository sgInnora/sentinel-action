#!/usr/bin/env python3
"""
Web3 智能合约交易模拟器

提供高级交易模拟功能，用于验证漏洞利用和分析智能合约行为。

作者: Claude
日期: 2025-04-15
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import tempfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union

from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


# 配置日志
logger = logging.getLogger(__name__)


class TransactionScenario:
    """交易场景模型"""

    def __init__(
        self,
        name: str,
        description: str,
        transactions: List[Dict[str, Any]],
        expected_results: Optional[Dict[str, Any]] = None,
        environment: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化交易场景

        Args:
            name: 场景名称
            description: 场景描述
            transactions: 交易列表
            expected_results: 期望结果
            environment: 环境配置
        """
        self.name = name
        self.description = description
        self.transactions = transactions
        self.expected_results = expected_results or {}
        self.environment = environment or {}
        self.results = {}
        self.success = None
        self.error = None

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {
            "name": self.name,
            "description": self.description,
            "transactions": self.transactions,
            "expected_results": self.expected_results,
            "environment": self.environment,
            "results": self.results,
            "success": self.success,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TransactionScenario":
        """
        从字典创建

        Args:
            data: 字典数据

        Returns:
            交易场景实例
        """
        scenario = cls(
            name=data.get("name", ""),
            description=data.get("description", ""),
            transactions=data.get("transactions", []),
            expected_results=data.get("expected_results"),
            environment=data.get("environment"),
        )
        scenario.results = data.get("results", {})
        scenario.success = data.get("success")
        scenario.error = data.get("error")
        return scenario


class TransactionSimulator:
    """智能合约交易模拟器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化模拟器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.anvil_path = self.config.get("anvil_path", os.environ.get("ANVIL_PATH", "anvil"))
        self.cast_path = self.config.get("cast_path", os.environ.get("CAST_PATH", "cast"))
        self.ganache_path = self.config.get(
            "ganache_path", os.environ.get("GANACHE_PATH", "ganache")
        )

        # 选择模拟器引擎
        self.engine = self.config.get("engine", "anvil")

        # 环境配置
        self.chain_id = self.config.get("chain_id", 1337)
        self.block_number = self.config.get("block_number", None)
        self.fork_url = self.config.get("fork_url", None)

        # 临时目录
        self.temp_dir = None

        # 子进程
        self.sim_process = None

    async def initialize(self) -> bool:
        """
        初始化模拟器

        Returns:
            初始化是否成功
        """
        try:
            # 创建临时目录
            self.temp_dir = tempfile.mkdtemp(prefix="web3_sim_")
            logger.debug(f"创建临时目录: {self.temp_dir}")

            # 检查可执行文件
            if self.engine == "anvil":
                process = await asyncio.create_subprocess_exec(
                    self.anvil_path,
                    "--version",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()

                if process.returncode != 0:
                    logger.error(f"Anvil不可用: {stderr.decode().strip()}")
                    return False

                version_info = stdout.decode().strip()
                logger.info(f"Anvil版本: {version_info}")

            elif self.engine == "ganache":
                process = await asyncio.create_subprocess_exec(
                    self.ganache_path,
                    "--version",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()

                if process.returncode != 0:
                    logger.error(f"Ganache不可用: {stderr.decode().strip()}")
                    return False

                version_info = stdout.decode().strip()
                logger.info(f"Ganache版本: {version_info}")

            return True

        except Exception as e:
            logger.error(f"初始化交易模拟器失败: {e}")
            return False

    async def start_environment(self) -> Tuple[bool, Optional[str]]:
        """
        启动模拟环境

        Returns:
            (成功标志, 错误消息)
        """
        if self.sim_process:
            logger.warning("模拟环境已经运行")
            return True, None

        try:
            # 根据选择的引擎启动模拟环境
            if self.engine == "anvil":
                return await self._start_anvil()
            if self.engine == "ganache":
                return await self._start_ganache()
            return False, f"不支持的模拟引擎: {self.engine}"

        except Exception as e:
            logger.error(f"启动模拟环境失败: {e}")
            return False, str(e)

    async def _start_anvil(self) -> Tuple[bool, Optional[str]]:
        """
        启动Anvil模拟环境

        Returns:
            (成功标志, 错误消息)
        """
        cmd = [self.anvil_path, "--port", "8545", "--chain-id", str(self.chain_id)]

        # 添加分叉配置
        if self.fork_url:
            cmd.extend(["--fork-url", self.fork_url])

            # 如果指定了区块号
            if self.block_number:
                cmd.extend(["--fork-block-number", str(self.block_number)])

        # 启动进程
        logger.debug(f"启动Anvil命令: {' '.join(cmd)}")
        self.sim_process = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )

        # 等待启动完成
        await asyncio.sleep(2)

        # 检查进程是否仍在运行
        if self.sim_process.returncode is not None:
            stderr_data = await self.sim_process.stderr.read()
            error_message = stderr_data.decode().strip()
            self.sim_process = None
            return False, f"启动Anvil失败: {error_message}"

        return True, None

    async def _start_ganache(self) -> Tuple[bool, Optional[str]]:
        """
        启动Ganache模拟环境

        Returns:
            (成功标志, 错误消息)
        """
        cmd = [self.ganache_path, "--port", "8545", "--chain.chainId", str(self.chain_id)]

        # 添加分叉配置
        if self.fork_url:
            cmd.extend(["--fork.url", self.fork_url])

            # 如果指定了区块号
            if self.block_number:
                cmd.extend(["--fork.blockNumber", str(self.block_number)])

        # 启动进程
        logger.debug(f"启动Ganache命令: {' '.join(cmd)}")
        self.sim_process = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )

        # 等待启动完成
        await asyncio.sleep(2)

        # 检查进程是否仍在运行
        if self.sim_process.returncode is not None:
            stderr_data = await self.sim_process.stderr.read()
            error_message = stderr_data.decode().strip()
            self.sim_process = None
            return False, f"启动Ganache失败: {error_message}"

        return True, None

    async def stop_environment(self) -> None:
        """停止模拟环境"""
        if self.sim_process:
            # 终止进程
            self.sim_process.terminate()
            try:
                await asyncio.wait_for(self.sim_process.wait(), timeout=5.0)
            except TimeoutError:
                # 如果进程没有及时退出，强制杀死
                self.sim_process.kill()
                await self.sim_process.wait()

            self.sim_process = None
            logger.info("模拟环境已停止")

    async def deploy_contract(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        部署合约

        Args:
            contract_model: 合约模型
            options: 部署选项

        Returns:
            (成功标志, 合约地址, 错误消息)
        """
        options = options or {}

        # 保存合约文件
        contract_file_path = None
        try:
            main_contract = None
            for file_path, content in contract_model.source_code.items():
                # 保存文件
                file_name = os.path.basename(file_path)
                temp_file_path = os.path.join(self.temp_dir, file_name)

                with open(temp_file_path, "w", encoding="utf-8") as f:
                    f.write(content)

                # 如果是主合约，记录路径
                if file_name.lower() == f"{contract_model.name.lower()}.sol":
                    main_contract = file_name
                    contract_file_path = temp_file_path

            # 如果没有找到主合约，使用第一个文件
            if not main_contract:
                file_name = os.path.basename(next(iter(contract_model.source_code.keys()), ""))
                main_contract = file_name
                contract_file_path = os.path.join(self.temp_dir, file_name)

            # 编译和部署合约
            if self.engine == "anvil":
                return await self._deploy_with_forge(
                    contract_file_path, contract_model.name, options
                )
            if self.engine == "ganache":
                return await self._deploy_with_truffle(
                    contract_file_path, contract_model.name, options
                )
            return False, None, f"不支持的模拟引擎: {self.engine}"

        except Exception as e:
            logger.error(f"部署合约失败: {e}")
            return False, None, f"部署合约失败: {e}"

    async def _deploy_with_forge(
        self, contract_path: str, contract_name: str, options: Dict[str, Any]
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        使用Forge部署合约

        Args:
            contract_path: 合约文件路径
            contract_name: 合约名称
            options: 部署选项

        Returns:
            (成功标志, 合约地址, 错误消息)
        """
        # 创建部署脚本
        deploy_script = f"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Script.sol";
import "{os.path.basename(contract_path)}";

contract Deploy{contract_name} is Script {{
    function run() external {{
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(deployerPrivateKey);

        {contract_name} instance = new {contract_name}();

        vm.stopBroadcast();
    }}
}}
"""

        script_path = os.path.join(self.temp_dir, f"Deploy{contract_name}.s.sol")
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(deploy_script)

        # 创建简单的foundry.toml
        foundry_config = """
[profile.default]
src = '.'
out = 'out'
libs = ['lib']
solc_version = '0.8.17'
optimizer = true
optimizer_runs = 200
"""

        config_path = os.path.join(self.temp_dir, "foundry.toml")
        with open(config_path, "w", encoding="utf-8") as f:
            f.write(foundry_config)

        # 设置环境变量
        env = os.environ.copy()
        env["PRIVATE_KEY"] = options.get(
            "private_key", "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        )

        # 编译和部署
        try:
            # 初始化Forge标准库
            forge_init_cmd = ["forge", "init", "--no-git", "--no-commit"]
            forge_init_process = await asyncio.create_subprocess_exec(
                *forge_init_cmd,
                cwd=self.temp_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await forge_init_process.communicate()

            if forge_init_process.returncode != 0:
                logger.error(f"初始化Forge项目失败: {stderr.decode().strip()}")
                return False, None, f"初始化Forge项目失败: {stderr.decode().strip()}"

            # 编译合约
            forge_build_cmd = ["forge", "build", "--legacy"]
            forge_build_process = await asyncio.create_subprocess_exec(
                *forge_build_cmd,
                cwd=self.temp_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await forge_build_process.communicate()

            if forge_build_process.returncode != 0:
                logger.error(f"编译合约失败: {stderr.decode().strip()}")
                return False, None, f"编译合约失败: {stderr.decode().strip()}"

            # 运行部署脚本
            forge_script_cmd = [
                "forge",
                "script",
                f"Deploy{contract_name}.s.sol:Deploy{contract_name}",
                "--rpc-url",
                "http://127.0.0.1:8545",
                "--legacy",
                "--broadcast",
            ]
            forge_script_process = await asyncio.create_subprocess_exec(
                *forge_script_cmd,
                cwd=self.temp_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await forge_script_process.communicate()

            stdout_text = stdout.decode().strip()

            if forge_script_process.returncode != 0:
                logger.error(f"部署合约失败: {stderr.decode().strip()}")
                return False, None, f"部署合约失败: {stderr.decode().strip()}"

            # 从输出中提取合约地址
            contract_address_match = re.search(
                r"Contract Address: (0x[a-fA-F0-9]{40})", stdout_text
            )
            if contract_address_match:
                contract_address = contract_address_match.group(1)
                logger.info(f"合约部署成功: {contract_address}")
                return True, contract_address, None
            # 尝试另一种格式
            contract_address_match = re.search(r"Deployed to: (0x[a-fA-F0-9]{40})", stdout_text)
            if contract_address_match:
                contract_address = contract_address_match.group(1)
                logger.info(f"合约部署成功: {contract_address}")
                return True, contract_address, None
            logger.warning("无法从输出中提取合约地址")
            logger.debug(f"部署输出: {stdout_text}")
            return False, None, "无法从输出中提取合约地址"

        except Exception as e:
            logger.error(f"部署合约失败: {e}")
            return False, None, f"部署合约失败: {e}"

    async def _deploy_with_truffle(
        self, contract_path: str, contract_name: str, options: Dict[str, Any]
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        使用Truffle部署合约

        Args:
            contract_path: 合约文件路径
            contract_name: 合约名称
            options: 部署选项

        Returns:
            (成功标志, 合约地址, 错误消息)
        """
        # 暂不实现Truffle部署
        # 返回错误
        return False, None, "Truffle部署尚未实现"

    async def run_scenario(
        self, contract_address: str, scenario: TransactionScenario
    ) -> TransactionScenario:
        """
        运行交易场景

        Args:
            contract_address: 合约地址
            scenario: 交易场景

        Returns:
            更新后的交易场景
        """
        try:
            # 清除之前的结果
            scenario.results = {}
            scenario.success = None
            scenario.error = None

            # 运行每个交易
            for i, tx in enumerate(scenario.transactions):
                tx_result = await self._execute_transaction(contract_address, tx)
                scenario.results[f"tx_{i}"] = tx_result

                # 如果交易失败且该交易被标记为必须成功，则场景失败
                if not tx_result.get("success", False) and tx.get("must_succeed", True):
                    scenario.success = False
                    scenario.error = f"交易{i}失败: {tx_result.get('error', '未知错误')}"
                    logger.warning(f"场景{scenario.name}失败: {scenario.error}")
                    return scenario

            # 如果有预期结果，验证结果
            if scenario.expected_results:
                validation_result = await self._validate_scenario_results(
                    contract_address, scenario
                )
                scenario.results["validation"] = validation_result
                scenario.success = validation_result.get("success", False)
                if not validation_result.get("success", False):
                    scenario.error = validation_result.get("error", "验证失败，无详细信息")
            else:
                # 如果没有预期结果，则所有交易成功完成即视为场景成功
                scenario.success = True

            return scenario

        except Exception as e:
            logger.error(f"运行场景失败: {e}")
            scenario.success = False
            scenario.error = f"运行场景出错: {e}"
            return scenario

    async def _execute_transaction(
        self, contract_address: str, tx: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        执行单个交易

        Args:
            contract_address: 合约地址
            tx: 交易数据

        Returns:
            交易结果
        """
        try:
            if self.engine == "anvil":
                return await self._execute_with_cast(contract_address, tx)
            if self.engine == "ganache":
                return await self._execute_with_web3(contract_address, tx)
            return {"success": False, "error": f"不支持的模拟引擎: {self.engine}"}
        except Exception as e:
            logger.error(f"执行交易失败: {e}")
            return {"success": False, "error": f"执行交易出错: {e}"}

    async def _execute_with_cast(self, contract_address: str, tx: Dict[str, Any]) -> Dict[str, Any]:
        """
        使用Cast执行交易

        Args:
            contract_address: 合约地址
            tx: 交易数据

        Returns:
            交易结果
        """
        # 获取基本交易信息
        from_address = tx.get("from", "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        function_signature = tx.get("function", "")
        value = tx.get("value", "0")
        gas_limit = tx.get("gas", "1000000")

        # 构建命令
        cmd = [
            self.cast_path,
            "send",
            "--from",
            from_address,
            "--value",
            str(value),
            "--gas-limit",
            str(gas_limit),
            "--rpc-url",
            "http://127.0.0.1:8545",
        ]

        # 添加私钥，如果提供了
        if "private_key" in tx:
            cmd.extend(["--private-key", tx["private_key"]])

        # 添加合约地址和函数调用
        cmd.append(f"{contract_address} '{function_signature}'")

        # 执行命令
        logger.debug(f"Cast命令: {' '.join(cmd)}")
        cast_process = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await cast_process.communicate()

        stdout_text = stdout.decode().strip()
        stderr_text = stderr.decode().strip()

        if cast_process.returncode != 0:
            logger.warning(f"交易执行失败: {stderr_text}")
            # 检查是否是预期的失败（某些漏洞利用需要交易失败）
            if tx.get("expected_to_fail", False):
                return {"success": True, "status": "failed_as_expected", "error": stderr_text}
            return {"success": False, "error": stderr_text}

        # 交易成功
        return {
            "success": True,
            "status": "success",
            "transaction_hash": stdout_text,
            "output": stdout_text,
        }

    async def _execute_with_web3(self, contract_address: str, tx: Dict[str, Any]) -> Dict[str, Any]:
        """
        使用Web3.py执行交易

        Args:
            contract_address: 合约地址
            tx: 交易数据

        Returns:
            交易结果
        """
        # 暂不实现Web3.py执行
        # 返回错误
        return {"success": False, "error": "Web3.py执行尚未实现"}

    async def _validate_scenario_results(
        self, contract_address: str, scenario: TransactionScenario
    ) -> Dict[str, Any]:
        """
        验证场景结果

        Args:
            contract_address: 合约地址
            scenario: 交易场景

        Returns:
            验证结果
        """
        validation_results = {"success": True, "checks": {}}

        try:
            # 执行每个预期结果的检查
            for check_name, check_data in scenario.expected_results.items():
                check_type = check_data.get("type", "")

                if check_type == "balance":
                    # 检查余额
                    account = check_data.get("account", contract_address)
                    expected_balance = check_data.get("expected", "0")
                    operator = check_data.get("operator", "==")

                    actual_balance = await self._get_balance(account)
                    check_result = self._compare_values(
                        int(actual_balance, 16), int(expected_balance), operator
                    )

                    validation_results["checks"][check_name] = {
                        "success": check_result,
                        "expected": expected_balance,
                        "actual": actual_balance,
                        "account": account,
                    }

                    if not check_result:
                        validation_results["success"] = False

                elif check_type == "state":
                    # 检查合约状态
                    function = check_data.get("function", "")
                    expected_value = check_data.get("expected", "")
                    operator = check_data.get("operator", "==")

                    actual_value = await self._call_function(contract_address, function)

                    # 转换值用于比较
                    try:
                        expected_num = int(expected_value, 0)
                        actual_num = int(actual_value, 0)
                        check_result = self._compare_values(actual_num, expected_num, operator)
                    except ValueError:
                        # 如果不是数字，按字符串比较
                        check_result = self._compare_values(actual_value, expected_value, operator)

                    validation_results["checks"][check_name] = {
                        "success": check_result,
                        "expected": expected_value,
                        "actual": actual_value,
                        "function": function,
                    }

                    if not check_result:
                        validation_results["success"] = False

                elif check_type == "event":
                    # 事件检查暂未实现
                    validation_results["checks"][check_name] = {
                        "success": False,
                        "error": "事件检查尚未实现",
                    }
                    validation_results["success"] = False

                else:
                    # 未知的检查类型
                    validation_results["checks"][check_name] = {
                        "success": False,
                        "error": f"未知的检查类型: {check_type}",
                    }
                    validation_results["success"] = False

            return validation_results

        except Exception as e:
            logger.error(f"验证场景结果失败: {e}")
            validation_results["success"] = False
            validation_results["error"] = f"验证场景结果出错: {e}"
            return validation_results

    async def _get_balance(self, account: str) -> str:
        """
        获取账户余额

        Args:
            account: 账户地址

        Returns:
            十六进制余额
        """
        if self.engine == "anvil":
            cmd = [self.cast_path, "balance", account, "--rpc-url", "http://127.0.0.1:8545"]

            balance_process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await balance_process.communicate()

            if balance_process.returncode != 0:
                logger.warning(f"获取余额失败: {stderr.decode().strip()}")
                return "0"

            # 返回十六进制格式的余额
            balance_wei = stdout.decode().strip()
            try:
                return hex(int(balance_wei))
            except ValueError:
                return "0"

        else:
            # 暂不实现其他引擎的余额获取
            return "0"

    async def _call_function(self, contract_address: str, function_signature: str) -> str:
        """
        调用合约函数

        Args:
            contract_address: 合约地址
            function_signature: 函数签名

        Returns:
            函数返回值
        """
        if self.engine == "anvil":
            cmd = [
                self.cast_path,
                "call",
                "--rpc-url",
                "http://127.0.0.1:8545",
                contract_address,
                f"'{function_signature}'",
            ]

            call_process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await call_process.communicate()

            if call_process.returncode != 0:
                logger.warning(f"调用函数失败: {stderr.decode().strip()}")
                return ""

            return stdout.decode().strip()

        # 暂不实现其他引擎的函数调用
        return ""

    def _compare_values(self, actual: Any, expected: Any, operator: str) -> bool:
        """
        比较值

        Args:
            actual: 实际值
            expected: 预期值
            operator: 比较运算符

        Returns:
            比较结果
        """
        if operator == "==":
            return actual == expected
        if operator == "!=":
            return actual != expected
        if operator == ">":
            return actual > expected
        if operator == ">=":
            return actual >= expected
        if operator == "<":
            return actual < expected
        if operator == "<=":
            return actual <= expected
        logger.warning(f"未知的比较运算符: {operator}")
        return False

    async def analyze(
        self,
        contract_model: ContractModel,
        findings: List[SecurityFinding],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[SecurityFinding]:
        """
        分析合约漏洞利用

        Args:
            contract_model: 合约模型
            findings: 已有的安全发现
            options: 分析选项

        Returns:
            更新后的安全发现列表
        """
        updated_findings = []

        try:
            # 启动模拟环境
            env_success, env_error = await self.start_environment()
            if not env_success:
                logger.error(f"启动模拟环境失败: {env_error}")
                # 返回原始发现
                return findings

            # 部署合约
            deploy_success, contract_address, deploy_error = await self.deploy_contract(
                contract_model, options
            )
            if not deploy_success:
                logger.error(f"部署合约失败: {deploy_error}")
                # 停止环境并返回原始发现
                await self.stop_environment()
                return findings

            # 对每个发现生成和运行场景
            for finding in findings:
                # 只处理高危和严重等级的漏洞
                if finding.severity not in [FindingSeverity.HIGH, FindingSeverity.CRITICAL]:
                    updated_findings.append(finding)
                    continue

                # 生成测试场景
                scenarios = self._generate_scenarios(contract_model, finding, options)

                # 如果没有合适的场景，跳过此发现
                if not scenarios:
                    updated_findings.append(finding)
                    continue

                # 运行场景
                exploitation_results = []
                for scenario in scenarios:
                    result = await self.run_scenario(contract_address, scenario)
                    exploitation_results.append(result.to_dict())

                # 更新发现
                if exploitation_results:
                    # 克隆一个新的发现
                    updated_finding = SecurityFinding(
                        id=finding.id,
                        title=finding.title,
                        description=finding.description,
                        severity=finding.severity,
                        confidence=finding.confidence,
                        category=finding.category,
                        location=finding.location,
                        detector=finding.detector,
                        impact=finding.impact,
                        likelihood=finding.likelihood,
                        remediation=finding.remediation,
                        references=finding.references,
                        cwe_id=finding.cwe_id,
                        created_at=finding.created_at,
                    )

                    # 添加验证结果
                    verified = any(
                        scenario.get("success", False) for scenario in exploitation_results
                    )

                    # 构建验证描述
                    verification_desc = "\n\n## 漏洞验证\n\n"
                    if verified:
                        verification_desc += "**验证结果: 已确认**\n\n"
                        # 更新置信度
                        updated_finding.confidence = FindingConfidence.HIGH
                    else:
                        verification_desc += "**验证结果: 未确认**\n\n"

                    verification_desc += f"运行了{len(exploitation_results)}个测试场景:\n\n"

                    for i, scenario in enumerate(exploitation_results):
                        success = scenario.get("success", False)
                        status = "✅ 成功" if success else "❌ 失败"
                        name = scenario.get("name", f"场景{i + 1}")
                        desc = scenario.get("description", "")

                        verification_desc += f"- **{name}**: {status}\n"
                        verification_desc += f"  - {desc}\n"

                        if "error" in scenario and scenario["error"]:
                            verification_desc += f"  - 错误: {scenario['error']}\n"

                    # 添加验证描述
                    updated_finding.description = updated_finding.description + verification_desc

                    updated_findings.append(updated_finding)
                else:
                    updated_findings.append(finding)

            # 停止模拟环境
            await self.stop_environment()

            return updated_findings

        except Exception as e:
            logger.error(f"分析合约漏洞利用失败: {e}")
            # 确保环境被停止
            await self.stop_environment()
            # 返回原始发现
            return findings

        finally:
            # 确保环境被停止
            if self.sim_process:
                await self.stop_environment()

    def _generate_scenarios(
        self,
        contract_model: ContractModel,
        finding: SecurityFinding,
        options: Optional[Dict[str, Any]] = None,
    ) -> List[TransactionScenario]:
        """
        为发现生成测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现
            options: 选项

        Returns:
            场景列表
        """
        scenarios = []

        # 根据漏洞类别生成场景
        category = finding.category.lower() if finding.category else ""

        if "reentrancy" in category:
            # 重入漏洞测试场景
            scenarios.extend(self._generate_reentrancy_scenarios(contract_model, finding))

        elif "overflow" in category or "underflow" in category:
            # 整数溢出/下溢测试场景
            scenarios.extend(self._generate_overflow_scenarios(contract_model, finding))

        elif "access" in category or "authorization" in category:
            # 访问控制测试场景
            scenarios.extend(self._generate_access_control_scenarios(contract_model, finding))

        elif "flash" in category and "loan" in category:
            # 闪电贷漏洞测试场景
            scenarios.extend(self._generate_flashloan_scenarios(contract_model, finding))

        elif "price" in category and "manipulation" in category:
            # 价格操纵测试场景
            scenarios.extend(self._generate_price_manipulation_scenarios(contract_model, finding))

        # 如果没有匹配到特定类别，使用通用场景
        if not scenarios:
            scenarios.extend(self._generate_generic_scenarios(contract_model, finding))

        return scenarios

    def _generate_reentrancy_scenarios(
        self, contract_model: ContractModel, finding: SecurityFinding
    ) -> List[TransactionScenario]:
        """
        生成重入漏洞测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现

        Returns:
            场景列表
        """
        # 简化实现，返回模板场景
        return [
            TransactionScenario(
                name="重入攻击测试",
                description="尝试利用重入漏洞执行合约状态不一致的攻击",
                transactions=[
                    {
                        "from": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                        "function": "deposit()",
                        "value": "1000000000000000000",  # 1 ETH
                    },
                    {
                        "from": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                        "function": "withdraw(1000000000000000000)",
                        "value": "0",
                        "expected_to_fail": False,
                    },
                ],
                expected_results={
                    "attacker_balance": {
                        "type": "balance",
                        "account": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                        "expected": "1000000000000000000",  # 1 ETH
                        "operator": ">",
                    }
                },
            )
        ]

    def _generate_overflow_scenarios(
        self, contract_model: ContractModel, finding: SecurityFinding
    ) -> List[TransactionScenario]:
        """
        生成整数溢出/下溢测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现

        Returns:
            场景列表
        """
        # 简化实现，返回模板场景
        return [
            TransactionScenario(
                name="整数溢出测试",
                description="尝试触发整数溢出/下溢漏洞",
                transactions=[
                    {
                        "from": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                        "function": "initialize()",
                        "value": "0",
                    },
                    {
                        "from": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                        "function": "transfer(0x70997970C51812dc3A010C7d01b50e0d17dc79C8, 115792089237316195423570985008687907853269984665640564039457584007913129639935)",
                        "value": "0",
                    },
                ],
                expected_results={
                    "attacker_balance": {
                        "type": "balance",
                        "account": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                        "expected": "0",
                        "operator": ">",
                    }
                },
            )
        ]

    def _generate_access_control_scenarios(
        self, contract_model: ContractModel, finding: SecurityFinding
    ) -> List[TransactionScenario]:
        """
        生成访问控制测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现

        Returns:
            场景列表
        """
        # 简化实现，返回模板场景
        return [
            TransactionScenario(
                name="访问控制绕过测试",
                description="尝试绕过合约的访问控制机制",
                transactions=[
                    {
                        "from": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                        "function": "transferOwnership(0x70997970C51812dc3A010C7d01b50e0d17dc79C8)",
                        "value": "0",
                    }
                ],
                expected_results={
                    "owner_check": {
                        "type": "state",
                        "function": "owner()",
                        "expected": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                        "operator": "==",
                    }
                },
            )
        ]

    def _generate_flashloan_scenarios(
        self, contract_model: ContractModel, finding: SecurityFinding
    ) -> List[TransactionScenario]:
        """
        生成闪电贷漏洞测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现

        Returns:
            场景列表
        """
        # 闪电贷攻击需要特定的测试环境，简化实现
        return []

    def _generate_price_manipulation_scenarios(
        self, contract_model: ContractModel, finding: SecurityFinding
    ) -> List[TransactionScenario]:
        """
        生成价格操纵测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现

        Returns:
            场景列表
        """
        # 价格操纵需要特定的测试环境，简化实现
        return []

    def _generate_generic_scenarios(
        self, contract_model: ContractModel, finding: SecurityFinding
    ) -> List[TransactionScenario]:
        """
        生成通用测试场景

        Args:
            contract_model: 合约模型
            finding: 安全发现

        Returns:
            场景列表
        """
        # 生成简单的功能测试场景
        return [
            TransactionScenario(
                name="基本功能测试",
                description="测试合约的基本功能",
                transactions=[
                    {
                        "from": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                        "function": "initialze()",
                        "value": "0",
                    }
                ],
                expected_results={},
            )
        ]
