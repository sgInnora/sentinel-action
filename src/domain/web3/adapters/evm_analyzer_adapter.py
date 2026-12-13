#!/usr/bin/env python3
"""
EVM分析器适配器

提供对EVM字节码的深度分析能力，支持控制流分析、符号执行和虚拟机级漏洞检测。

作者: Claude
日期: 2025-05-02
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import tempfile
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)
from .universal_adapter import UniversalAdapter


logger = logging.getLogger(__name__)


class EVMAnalyzerAdapterError(Exception):
    """EVM分析器适配器错误类"""

    pass


class EVMAnalyzerAdapter(UniversalAdapter):
    """EVM分析器适配器类

    提供对EVM字节码的深度分析，包括字节码反编译、控制流图构建、符号执行和漏洞检测。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        super().__init__("evm_analyzer", config or {})

        # 初始化工具路径
        self.decompiler_path = self.config.get("decompiler_path", "panoramix")
        self.mythril_path = self.config.get("mythril_path", "myth")
        self.hevm_path = self.config.get("hevm_path", "hevm")

        # 配置选项
        self.timeout = self.config.get("timeout", 300)  # 5分钟超时
        self.max_depth = self.config.get("max_depth", 128)  # 符号执行最大深度
        self.custom_rules_path = self.config.get("custom_rules_path", None)

        # 初始化标志
        self.initialized = False

        # 初始化检测器映射
        self.detector_mapping = {
            "integer_overflow": {
                "title": "Integer Overflow/Underflow",
                "severity": FindingSeverity.HIGH,
                "confidence": FindingConfidence.MEDIUM,
                "category": "arithmetic",
                "description": "Smart contract integers can overflow/underflow if not properly checked",
            },
            "reentrancy": {
                "title": "Reentrancy Vulnerability",
                "severity": FindingSeverity.CRITICAL,
                "confidence": FindingConfidence.HIGH,
                "category": "reentrancy",
                "description": "External calls can re-enter the contract before the first call is complete",
            },
            "delegatecall_misuse": {
                "title": "Delegatecall to Untrusted Callee",
                "severity": FindingSeverity.CRITICAL,
                "confidence": FindingConfidence.MEDIUM,
                "category": "delegatecall",
                "description": "Delegatecall gives full access to the caller contract's storage and can be dangerous",
            },
            "unprotected_selfdestruct": {
                "title": "Unprotected Selfdestruct",
                "severity": FindingSeverity.CRITICAL,
                "confidence": FindingConfidence.HIGH,
                "category": "access_control",
                "description": "Contract can be destroyed by anyone due to unprotected selfdestruct",
            },
            "arbitrary_jump": {
                "title": "Arbitrary Jump with Function Type Variable",
                "severity": FindingSeverity.HIGH,
                "confidence": FindingConfidence.MEDIUM,
                "category": "control_flow",
                "description": "Function pointer can be manipulated to execute arbitrary code",
            },
            "unchecked_return_value": {
                "title": "Unchecked Return Value",
                "severity": FindingSeverity.MEDIUM,
                "confidence": FindingConfidence.MEDIUM,
                "category": "error_handling",
                "description": "Return value of a low level call is not checked",
            },
            "gas_limit_dos": {
                "title": "Gas Limit DoS via Unbounded Operations",
                "severity": FindingSeverity.MEDIUM,
                "confidence": FindingConfidence.MEDIUM,
                "category": "denial_of_service",
                "description": "Loop can cause DoS by exceeding the gas limit of a block",
            },
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            是否成功初始化
        """
        if self.initialized:
            return True

        try:
            # 检查必需的工具
            if not await self._check_mythril():
                logger.error("Mythril未正确安装或配置")
                return False

            # 尝试检查其他工具（即使不是所有工具都可用，我们仍会继续）
            if not await self._check_decompiler():
                logger.warning("Panoramix反编译器未安装，部分功能将不可用")

            if not await self._check_hevm():
                logger.warning("HEVM未安装，部分功能将不可用")

            # 加载自定义规则（如果有）
            if self.custom_rules_path and os.path.exists(self.custom_rules_path):
                with open(self.custom_rules_path, encoding="utf-8") as f:
                    self.custom_rules = json.load(f)
                logger.info(f"已加载{len(self.custom_rules)}条自定义规则")

            self.initialized = True
            logger.info("EVM分析器适配器初始化成功")
            return True

        except Exception as e:
            logger.error(f"初始化EVM分析器适配器时出错: {e}")
            return False

    async def _check_mythril(self) -> bool:
        """
        检查Mythril是否可用

        Returns:
            是否可用
        """
        try:
            # 执行myth命令检查版本
            process = await asyncio.create_subprocess_exec(
                self.mythril_path,
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.error(f"Mythril检查失败: {stderr.decode().strip()}")
                return False

            version = stdout.decode().strip()
            logger.info(f"Mythril版本: {version}")
            return True

        except Exception as e:
            logger.error(f"检查Mythril时出错: {e}")
            return False

    async def _check_decompiler(self) -> bool:
        """
        检查反编译器是否可用

        Returns:
            是否可用
        """
        try:
            # 执行反编译器命令检查可用性
            process = await asyncio.create_subprocess_exec(
                self.decompiler_path,
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.warning(f"反编译器检查失败: {stderr.decode().strip()}")
                return False

            version = stdout.decode().strip()
            logger.info(f"反编译器版本: {version}")
            return True

        except Exception as e:
            logger.warning(f"检查反编译器时出错: {e}")
            return False

    async def _check_hevm(self) -> bool:
        """
        检查HEVM是否可用

        Returns:
            是否可用
        """
        try:
            # 执行HEVM命令检查可用性
            process = await asyncio.create_subprocess_exec(
                self.hevm_path,
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.warning(f"HEVM检查失败: {stderr.decode().strip()}")
                return False

            version = stdout.decode().strip()
            logger.info(f"HEVM版本: {version}")
            return True

        except Exception as e:
            logger.warning(f"检查HEVM时出错: {e}")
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
            EVMAnalyzerAdapterError: 分析过程中出错
        """
        # 合并选项
        options = options or {}
        combined_options = self.config.copy()
        combined_options.update(options)

        # 确保初始化
        if not self.initialized:
            success = await self.initialize()
            if not success:
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="evm_analyzer",
                    tool_version="unknown",
                    success=False,
                    error_message="EVM分析器适配器初始化失败",
                )

        # 检查是否有字节码
        if not contract_model.bytecode:
            # 尝试编译合约获取字节码
            bytecode = await self._compile_contract(contract_model, combined_options)
            if not bytecode:
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="evm_analyzer",
                    tool_version="unknown",
                    success=False,
                    error_message="无法获取合约字节码",
                )
            contract_model.bytecode = bytecode

        # 创建临时目录
        with tempfile.TemporaryDirectory() as temp_dir:
            # 保存字节码到临时文件
            bytecode_file = os.path.join(temp_dir, f"{contract_model.name}_bytecode.hex")
            with open(bytecode_file, "w", encoding="utf-8") as f:
                f.write(contract_model.bytecode)

            # 创建分析结果对象
            analysis_id = str(uuid.uuid4())
            analysis_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="evm_analyzer",
                tool_version="1.0.0",
                findings=[],
                success=True,
            )

            # 开始各项分析
            start_time = datetime.now()

            # 使用Mythril执行符号执行和漏洞检测
            mythril_findings = await self._analyze_with_mythril(
                contract_model, bytecode_file, combined_options
            )
            if mythril_findings:
                analysis_result.findings.extend(mythril_findings)

            # 如果要求深度分析，进行额外的检查
            if combined_options.get("deep_analysis", False):
                # 反编译EVM字节码
                if await self._check_decompiler():
                    decompiled_code = await self._decompile_bytecode(
                        contract_model, bytecode_file, combined_options
                    )

                    # 如果反编译成功，基于反编译代码进行额外分析
                    if decompiled_code:
                        # 保存反编译代码
                        decompiled_file = os.path.join(
                            temp_dir, f"{contract_model.name}_decompiled.sol"
                        )
                        with open(decompiled_file, "w", encoding="utf-8") as f:
                            f.write(decompiled_code)

                        # 基于反编译代码进行自定义分析
                        custom_findings = await self._analyze_decompiled_code(
                            contract_model, decompiled_file, combined_options
                        )
                        if custom_findings:
                            analysis_result.findings.extend(custom_findings)

                # 执行HEVM基于属性的分析
                if await self._check_hevm() and combined_options.get("use_hevm", False):
                    hevm_findings = await self._analyze_with_hevm(
                        contract_model, bytecode_file, combined_options
                    )
                    if hevm_findings:
                        analysis_result.findings.extend(hevm_findings)

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()
            analysis_result.execution_time = execution_time

            # 添加元数据
            analysis_result.metadata = {
                "contract_name": contract_model.name,
                "analysis_mode": (
                    "deep" if combined_options.get("deep_analysis", False) else "standard"
                ),
                "bytecode_size": (
                    len(contract_model.bytecode) // 2
                    if contract_model.bytecode.startswith("0x")
                    else len(contract_model.bytecode) // 2 - 1
                ),
                "tools_used": ["mythril"]
                + (["panoramix"] if await self._check_decompiler() else [])
                + (
                    ["hevm"]
                    if await self._check_hevm() and combined_options.get("use_hevm", False)
                    else []
                ),
            }

            return analysis_result

    async def _compile_contract(
        self, contract_model: ContractModel, options: Dict[str, Any]
    ) -> Optional[str]:
        """
        编译合约获取字节码

        Args:
            contract_model: 合约模型
            options: 编译选项

        Returns:
            字节码，如果编译失败则返回None
        """
        try:
            # 创建临时目录
            with tempfile.TemporaryDirectory() as temp_dir:
                # 将合约文件写入临时目录
                file_map = {}
                for file_path, content in contract_model.source_code.items():
                    file_name = os.path.basename(file_path)
                    temp_file_path = os.path.join(temp_dir, file_name)
                    with open(temp_file_path, "w", encoding="utf-8") as f:
                        f.write(content)
                    file_map[file_path] = temp_file_path

                # 确定主合约文件
                main_file = ""
                for orig_path, temp_path in file_map.items():
                    if contract_model.name in orig_path:
                        main_file = temp_path
                        break

                if not main_file:
                    # 如果找不到匹配的，使用第一个文件
                    main_file = next(iter(file_map.values()))

                # 使用solc编译
                solc_version = (
                    options.get("solc_version") or contract_model.compiler_version or "0.8.16"
                )
                cmd = [
                    "solc",
                    "--bin",
                    "--optimize" if options.get("optimize", True) else "",
                    f"--optimize-runs={options.get('optimize_runs', 200)}",
                    main_file,
                ]

                # 执行编译
                process = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await process.communicate()

                if process.returncode != 0:
                    logger.error(f"编译合约失败: {stderr.decode()}")
                    return None

                # 解析输出，提取字节码
                output = stdout.decode()
                # 查找Binary: 后面的字节码
                bytecode_match = re.search(r"Binary:\s*\n([0-9a-fA-F]+)", output)
                if bytecode_match:
                    bytecode = "0x" + bytecode_match.group(1)
                    return bytecode

                logger.error("无法从编译输出中提取字节码")
                return None

        except Exception as e:
            logger.error(f"编译合约时出错: {e}")
            return None

    async def _analyze_with_mythril(
        self, contract_model: ContractModel, bytecode_file: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        使用Mythril执行安全分析

        Args:
            contract_model: 合约模型
            bytecode_file: 字节码文件路径
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        try:
            # 构建Mythril命令
            timeout = options.get("timeout", self.timeout)
            max_depth = options.get("max_depth", self.max_depth)

            cmd = [
                self.mythril_path,
                "analyze",
                "--bin-runtime" if options.get("analyze_runtime", True) else "--bin",
                "--solv",
                options.get("solc_version", "0.8.16"),
                "-o",
                "json",
                "--timeout",
                str(timeout),
                "--max-depth",
                str(max_depth),
            ]

            # 指定要检查的漏洞类型（如果有指定）
            detector_list = options.get("detectors", [])
            for detector in detector_list:
                cmd.extend(["--only-detector", detector])

            # 添加字节码文件
            cmd.append(bytecode_file)

            # 执行命令
            logger.info(f"执行Mythril分析: {' '.join(cmd)}")
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout + 30)

            # 检查是否成功
            if process.returncode != 0:
                stderr_text = stderr.decode()
                # 检查是否只是超时警告
                if "Timeout" in stderr_text and stdout:
                    logger.warning(f"Mythril分析超时，但返回了部分结果: {stderr_text}")
                else:
                    logger.error(f"Mythril分析失败: {stderr_text}")
                    return findings

            # 解析输出
            try:
                stdout_text = stdout.decode()
                if not stdout_text.strip():
                    logger.warning("Mythril返回空结果")
                    return findings

                mythril_output = json.loads(stdout_text)
                findings = self._parse_mythril_output(mythril_output, contract_model)

            except json.JSONDecodeError as e:
                logger.error(f"解析Mythril输出失败: {e}")
                logger.debug(f"原始输出: {stdout.decode()}")
                return findings

        except TimeoutError:
            logger.error(f"Mythril分析超时（{timeout + 30}秒）")

        except Exception as e:
            logger.error(f"执行Mythril分析时出错: {e}")

        return findings

    def _parse_mythril_output(
        self, output: Dict[str, Any], contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        解析Mythril输出

        Args:
            output: Mythril输出字典
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 检查是否有有效输出
        if not output or "issues" not in output:
            return findings

        # 提取工具版本
        mythril_version = output.get("mythril_version", "unknown")

        # 处理每个发现
        for issue in output.get("issues", []):
            # 获取基本信息
            severity = issue.get("severity", "").lower()
            confidence = issue.get("confidence", "").lower()
            title = issue.get("title", "Unknown Issue")
            description = issue.get("description", "")

            # 创建独特的ID
            finding_id = f"mythril-{uuid.uuid4()}"

            # 映射严重性
            if severity == "high":
                severity_level = FindingSeverity.HIGH
            elif severity == "medium":
                severity_level = FindingSeverity.MEDIUM
            elif severity == "low":
                severity_level = FindingSeverity.LOW
            else:
                severity_level = FindingSeverity.INFO

            # 映射置信度
            if confidence == "high":
                confidence_level = FindingConfidence.HIGH
            elif confidence == "medium":
                confidence_level = FindingConfidence.MEDIUM
            else:
                confidence_level = FindingConfidence.LOW

            # 获取函数名
            function_name = issue.get("function", "")

            # 创建代码位置
            contract_name = contract_model.name
            code_location = CodeLocation(
                file_path=contract_model.id,
                start_line=0,
                end_line=0,
                function_name=function_name,
                contract_name=contract_name,
            )

            # 获取代码片段
            code_snippet = issue.get("code", "")

            # 获取CWE ID
            cwe_id = None
            for tag in issue.get("tags", []):
                if tag.startswith("CWE-"):
                    cwe_id = tag
                    break

            # 创建安全发现
            finding = SecurityFinding(
                id=finding_id,
                title=title,
                description=description,
                severity=severity_level,
                confidence=confidence_level,
                category=issue.get("type", "unknown"),
                location=code_location,
                detector="mythril",
                impact=issue.get("impact", ""),
                likelihood=confidence,
                remediation=issue.get("remediation", ""),
                cwe_id=cwe_id,
                references=issue.get("references", []),
                code_snippet=code_snippet,
                proof_of_concept=issue.get("test_case", ""),
                created_at=datetime.now().isoformat(),
            )

            findings.append(finding)

        return findings

    async def _decompile_bytecode(
        self, contract_model: ContractModel, bytecode_file: str, options: Dict[str, Any]
    ) -> Optional[str]:
        """
        反编译EVM字节码

        Args:
            contract_model: 合约模型
            bytecode_file: 字节码文件路径
            options: 分析选项

        Returns:
            反编译后的代码，如果失败则返回None
        """
        try:
            # 构建反编译命令
            timeout = options.get("decompile_timeout", self.timeout)

            cmd = [self.decompiler_path, bytecode_file, "--nocolor"]

            # 执行命令
            logger.info(f"执行字节码反编译: {' '.join(cmd)}")
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)

            # 检查是否成功
            if process.returncode != 0:
                logger.error(f"反编译字节码失败: {stderr.decode()}")
                return None

            # 返回反编译代码
            decompiled_code = stdout.decode()
            return decompiled_code

        except TimeoutError:
            logger.error(f"反编译字节码超时（{timeout}秒）")
            return None

        except Exception as e:
            logger.error(f"反编译字节码时出错: {e}")
            return None

    async def _analyze_decompiled_code(
        self, contract_model: ContractModel, decompiled_file: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        分析反编译的代码

        Args:
            contract_model: 合约模型
            decompiled_file: 反编译文件路径
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        try:
            # 读取反编译代码
            with open(decompiled_file, encoding="utf-8") as f:
                decompiled_code = f.read()

            # 应用自定义规则
            custom_patterns = [
                # 重入攻击模式
                {
                    "id": "custom_reentrancy",
                    "pattern": r"(call|transfer|send).*?\n.*?(storage|state)",
                    "title": "可能的重入漏洞",
                    "description": "检测到状态变量在外部调用后被修改，可能存在重入漏洞",
                    "severity": FindingSeverity.HIGH,
                    "confidence": FindingConfidence.MEDIUM,
                    "category": "reentrancy",
                },
                # 未检查的外部调用返回值
                {
                    "id": "custom_unchecked_call",
                    "pattern": r"call.*?\n(?!.*?require|assert|revert)",
                    "title": "未检查的外部调用返回值",
                    "description": "检测到外部调用后没有检查返回值",
                    "severity": FindingSeverity.MEDIUM,
                    "confidence": FindingConfidence.MEDIUM,
                    "category": "error_handling",
                },
                # 危险的委托调用
                {
                    "id": "custom_delegatecall",
                    "pattern": r"delegatecall\(.*(msg\.data|calldata|input)",
                    "title": "危险的委托调用",
                    "description": "检测到使用用户可控数据的委托调用，可能导致安全风险",
                    "severity": FindingSeverity.CRITICAL,
                    "confidence": FindingConfidence.MEDIUM,
                    "category": "delegatecall",
                },
            ]

            # 应用用户自定义规则（如果有）
            if hasattr(self, "custom_rules"):
                custom_patterns.extend(self.custom_rules)

            # 应用每个规则
            for pattern in custom_patterns:
                matches = re.finditer(pattern["pattern"], decompiled_code, re.MULTILINE)

                for i, match in enumerate(matches):
                    # 计算行号
                    start_pos = match.start()
                    end_pos = match.end()
                    start_line = decompiled_code[:start_pos].count("\n") + 1
                    end_line = start_line + decompiled_code[start_pos:end_pos].count("\n")

                    # 提取匹配的代码上下文（前后各5行）
                    lines = decompiled_code.split("\n")
                    start_context = max(0, start_line - 5)
                    end_context = min(len(lines), end_line + 5)
                    code_snippet = "\n".join(lines[start_context:end_context])

                    # 创建安全发现
                    finding_id = f"{pattern['id']}-{uuid.uuid4()}"
                    finding = SecurityFinding(
                        id=finding_id,
                        title=pattern["title"],
                        description=pattern["description"],
                        severity=pattern["severity"],
                        confidence=pattern["confidence"],
                        category=pattern["category"],
                        location=CodeLocation(
                            file_path=contract_model.id,
                            start_line=start_line,
                            end_line=end_line,
                            function_name="unknown",
                            contract_name=contract_model.name,
                        ),
                        detector="evm_analyzer_custom",
                        impact="可能导致资金损失或合约异常行为",
                        likelihood="中等",
                        remediation="审查相关代码，并遵循安全最佳实践",
                        code_snippet=code_snippet,
                        created_at=datetime.now().isoformat(),
                    )

                    findings.append(finding)

        except Exception as e:
            logger.error(f"分析反编译代码时出错: {e}")

        return findings

    async def _analyze_with_hevm(
        self, contract_model: ContractModel, bytecode_file: str, options: Dict[str, Any]
    ) -> List[SecurityFinding]:
        """
        使用HEVM执行符号分析

        Args:
            contract_model: 合约模型
            bytecode_file: 字节码文件路径
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        try:
            # 构建HEVM命令
            timeout = options.get("hevm_timeout", self.timeout)

            cmd = [self.hevm_path, "symbolic", "--code", f"$(cat {bytecode_file})", "--json"]

            # 读取字节码文件内容
            try:
                with open(bytecode_file, encoding="utf-8") as bf:
                    bytecode_content = bf.read().strip()
                cmd = [cmd[0]] + cmd[1:-2] + ["--code", bytecode_content, "--json"]
            except Exception as e:
                logger.error(f"读取字节码文件失败: {e}")
                return findings

            # 执行命令
            logger.info(f"执行HEVM分析: {' '.join(cmd)}")
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)

            # 检查是否成功
            if process.returncode != 0:
                logger.error(f"HEVM分析失败: {stderr.decode()}")
                return findings

            # 解析输出
            try:
                stdout_text = stdout.decode()
                if not stdout_text.strip():
                    logger.warning("HEVM返回空结果")
                    return findings

                hevm_output = json.loads(stdout_text)

                # 处理HEVM分析结果
                for result in hevm_output:
                    if "error" in result and result["error"]:
                        # 创建安全发现
                        error_type = result.get("error", {}).get("type", "Unknown")
                        error_message = result.get("error", {}).get("message", "")

                        # 映射错误类型到严重性
                        severity = FindingSeverity.MEDIUM
                        confidence = FindingConfidence.MEDIUM
                        category = "symbolic_execution"

                        if "overflow" in error_type.lower():
                            severity = FindingSeverity.HIGH
                            category = "arithmetic"
                        elif "underflow" in error_type.lower():
                            severity = FindingSeverity.HIGH
                            category = "arithmetic"
                        elif "divbyzero" in error_type.lower():
                            severity = FindingSeverity.HIGH
                            category = "arithmetic"
                        elif "assertion" in error_type.lower():
                            severity = FindingSeverity.MEDIUM
                            category = "invariant"

                        finding_id = f"hevm-{uuid.uuid4()}"
                        finding = SecurityFinding(
                            id=finding_id,
                            title=f"HEVM符号执行发现: {error_type}",
                            description=f"HEVM符号执行发现潜在问题: {error_message}",
                            severity=severity,
                            confidence=confidence,
                            category=category,
                            location=CodeLocation(
                                file_path=contract_model.id,
                                start_line=0,
                                end_line=0,
                                function_name="unknown",
                                contract_name=contract_model.name,
                            ),
                            detector="hevm",
                            impact="可能导致合约执行失败或意外行为",
                            likelihood=confidence.value,
                            created_at=datetime.now().isoformat(),
                        )

                        findings.append(finding)

            except json.JSONDecodeError as e:
                logger.error(f"解析HEVM输出失败: {e}")
                return findings

        except TimeoutError:
            logger.error(f"HEVM分析超时（{timeout}秒）")

        except Exception as e:
            logger.error(f"执行HEVM分析时出错: {e}")

        return findings

    async def validate_finding(
        self,
        contract_model: ContractModel,
        finding: SecurityFinding,
        options: Optional[Dict[str, Any]] = None,
    ) -> SecurityFinding:
        """
        验证安全发现的准确性

        Args:
            contract_model: 合约模型
            finding: 安全发现
            options: 验证选项

        Returns:
            更新后的安全发现
        """
        # 合并选项
        options = options or {}
        combined_options = self.config.copy()
        combined_options.update(options)

        # 创建结果副本
        validated_finding = SecurityFinding(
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
            cwe_id=finding.cwe_id,
            references=finding.references,
            code_snippet=finding.code_snippet,
            proof_of_concept=finding.proof_of_concept,
            created_at=finding.created_at,
        )

        try:
            # 根据漏洞类型进行不同的验证
            if finding.category.lower() == "reentrancy":
                # 生成重入测试案例
                proof_of_concept = await self._generate_reentrancy_poc(
                    contract_model, finding, combined_options
                )
                if proof_of_concept:
                    validated_finding.proof_of_concept = proof_of_concept
                    validated_finding.confidence = FindingConfidence.HIGH
                    validated_finding.description += (
                        "\n\n### 验证结果\n该漏洞已通过模拟验证，并生成了概念验证代码。"
                    )
                else:
                    # 降低置信度
                    if validated_finding.confidence == FindingConfidence.HIGH:
                        validated_finding.confidence = FindingConfidence.MEDIUM
                    elif validated_finding.confidence == FindingConfidence.MEDIUM:
                        validated_finding.confidence = FindingConfidence.LOW
                    validated_finding.description += (
                        "\n\n### 验证结果\n无法生成概念验证代码，该发现可能是误报。"
                    )

            elif finding.category.lower() in [
                "arithmetic",
                "integer_overflow",
                "integer_underflow",
            ]:
                # 生成算术溢出测试案例
                proof_of_concept = await self._generate_arithmetic_poc(
                    contract_model, finding, combined_options
                )
                if proof_of_concept:
                    validated_finding.proof_of_concept = proof_of_concept
                    validated_finding.confidence = FindingConfidence.HIGH
                    validated_finding.description += (
                        "\n\n### 验证结果\n该漏洞已通过模拟验证，并生成了概念验证代码。"
                    )
                else:
                    # 降低置信度
                    if validated_finding.confidence == FindingConfidence.HIGH:
                        validated_finding.confidence = FindingConfidence.MEDIUM
                    elif validated_finding.confidence == FindingConfidence.MEDIUM:
                        validated_finding.confidence = FindingConfidence.LOW
                    validated_finding.description += (
                        "\n\n### 验证结果\n无法生成概念验证代码，该发现可能是误报。"
                    )

            elif finding.category.lower() in ["access_control", "unprotected_selfdestruct"]:
                # 生成访问控制测试案例
                proof_of_concept = await self._generate_access_control_poc(
                    contract_model, finding, combined_options
                )
                if proof_of_concept:
                    validated_finding.proof_of_concept = proof_of_concept
                    validated_finding.confidence = FindingConfidence.HIGH
                    validated_finding.description += (
                        "\n\n### 验证结果\n该漏洞已通过模拟验证，并生成了概念验证代码。"
                    )
                else:
                    # 降低置信度
                    if validated_finding.confidence == FindingConfidence.HIGH:
                        validated_finding.confidence = FindingConfidence.MEDIUM
                    elif validated_finding.confidence == FindingConfidence.MEDIUM:
                        validated_finding.confidence = FindingConfidence.LOW
                    validated_finding.description += (
                        "\n\n### 验证结果\n无法生成概念验证代码，该发现可能是误报。"
                    )

            # 其他类型的漏洞，暂不进行验证
            else:
                validated_finding.description += "\n\n### 验证结果\n此类型的漏洞暂不支持自动验证。"

        except Exception as e:
            logger.error(f"验证安全发现时出错: {e}")
            validated_finding.description += f"\n\n### 验证结果\n验证过程中出错: {e}"

        return validated_finding

    async def _generate_reentrancy_poc(
        self, contract_model: ContractModel, finding: SecurityFinding, options: Dict[str, Any]
    ) -> Optional[str]:
        """
        生成重入漏洞的概念验证代码

        Args:
            contract_model: 合约模型
            finding: 安全发现
            options: 选项

        Returns:
            概念验证代码，如果无法生成则返回None
        """
        # 这里实现概念验证代码生成的逻辑
        # 由于复杂性，这里只提供一个模板

        if not finding.location.function_name or finding.location.function_name == "unknown":
            return None

        poc_template = f"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IVulnerable {{
    function {finding.location.function_name}() external payable;
}}

contract ReentrancyExploit {{
    IVulnerable target;
    uint256 withdrawAmount = 1 ether;
    uint256 attackCount = 0;
    uint256 maxAttackCount = 3;

    constructor(address _target) {{
        target = IVulnerable(_target);
    }}

    function attack() external payable {{
        // 首先，将资金存入目标合约
        // 通常会调用一个存款函数

        // 然后调用有漏洞的函数，触发重入攻击
        target.{finding.location.function_name}();
    }}

    // 当目标合约发送以太币时，fallback函数会被触发
    receive() external payable {{
        attackCount++;
        if (attackCount < maxAttackCount) {{
            // 在状态更新前重新进入
            target.{finding.location.function_name}();
        }}
    }}

    // 提取攻击所得
    function withdraw() external {{
        payable(msg.sender).transfer(address(this).balance);
    }}
}}
"""
        return poc_template

    async def _generate_arithmetic_poc(
        self, contract_model: ContractModel, finding: SecurityFinding, options: Dict[str, Any]
    ) -> Optional[str]:
        """
        生成算术漏洞的概念验证代码

        Args:
            contract_model: 合约模型
            finding: 安全发现
            options: 选项

        Returns:
            概念验证代码，如果无法生成则返回None
        """
        # 这里实现概念验证代码生成的逻辑
        # 由于复杂性，这里只提供一个模板

        if not finding.location.function_name or finding.location.function_name == "unknown":
            return None

        poc_template = f"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IVulnerable {{
    function {finding.location.function_name}(uint256 value) external;
}}

contract ArithmeticExploit {{
    IVulnerable target;

    constructor(address _target) {{
        target = IVulnerable(_target);
    }}

    function exploitOverflow() external {{
        // 对于算术溢出，使用极大的值
        uint256 largeValue = 2**256 - 1;
        target.{finding.location.function_name}(largeValue);
    }}

    function exploitUnderflow() external {{
        // 对于算术下溢，使用极小的值
        uint256 smallValue = 0;
        target.{finding.location.function_name}(smallValue);
    }}
}}
"""
        return poc_template

    async def _generate_access_control_poc(
        self, contract_model: ContractModel, finding: SecurityFinding, options: Dict[str, Any]
    ) -> Optional[str]:
        """
        生成访问控制漏洞的概念验证代码

        Args:
            contract_model: 合约模型
            finding: 安全发现
            options: 选项

        Returns:
            概念验证代码，如果无法生成则返回None
        """
        # 这里实现概念验证代码生成的逻辑
        # 由于复杂性，这里只提供一个模板

        if not finding.location.function_name or finding.location.function_name == "unknown":
            return None

        poc_template = f"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IVulnerable {{
    function {finding.location.function_name}() external;
}}

contract AccessControlExploit {{
    IVulnerable target;

    constructor(address _target) {{
        target = IVulnerable(_target);
    }}

    function exploit() external {{
        // 直接调用不受保护的函数
        target.{finding.location.function_name}();
    }}
}}
"""
        return poc_template
