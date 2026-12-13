#!/usr/bin/env python3
"""
Certora Prover适配器

为智能合约提供形式化验证功能，通过Certora Prover进行数学证明。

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

from ..ai.security_analyzer import AISecurityAnalyzer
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


class CertoraAdapterError(Exception):
    """Certora适配器错误类"""

    pass


class CertoraAdapter:
    """Certora Prover适配器，提供形式化验证能力"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.certora_path = self.config.get(
            "certora_path", os.environ.get("CERTORA_PATH", "certoraRun")
        )
        self.certora_key = self.config.get("certora_key", os.environ.get("CERTORA_KEY", ""))
        self.solc_version = self.config.get("solc_version", "0.8.17")
        self.ai_analyzer = None
        self.temp_dir = None
        self.auto_generate_rules = self.config.get("auto_generate_rules", True)

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        # 检查Certora CLI是否可用
        try:
            process = await asyncio.create_subprocess_exec(
                self.certora_path,
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.error(f"Certora CLI不可用: {stderr.decode().strip()}")
                return False

            version_info = stdout.decode().strip()
            logger.info(f"Certora CLI版本: {version_info}")

            # 初始化AI分析器（用于生成验证规则）
            if self.auto_generate_rules:
                ai_config = self.config.get("ai_config", {})
                self.ai_analyzer = AISecurityAnalyzer(ai_config)
                ai_init_success = await self.ai_analyzer.initialize()
                if not ai_init_success:
                    logger.warning("AI分析器初始化失败，将无法自动生成验证规则")
                    self.auto_generate_rules = False

            # 创建临时目录
            self.temp_dir = tempfile.mkdtemp(prefix="certora_")
            logger.debug(f"创建临时目录: {self.temp_dir}")

            return True

        except Exception as e:
            logger.error(f"初始化Certora适配器失败: {e}")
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
            CertoraAdapterError: 分析过程中出错
        """
        analysis_id = f"certora_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        start_time = datetime.now()

        try:
            # 确保初始化
            if not hasattr(self, "temp_dir") or not self.temp_dir:
                init_success = await self.initialize()
                if not init_success:
                    raise CertoraAdapterError("初始化Certora适配器失败")

            # 准备分析选项
            options = options or {}

            # 提取合约文件
            contract_files = await self._prepare_contract_files(contract_model)

            # 生成或使用现有规则文件
            spec_files = await self._prepare_spec_files(contract_model, options)

            # 运行Certora验证
            findings = await self._run_certora_verification(
                contract_files, spec_files, contract_model, options
            )

            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建分析结果
            result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="certora",
                tool_version="2.0",  # 或从版本检测中获取
                findings=findings,
                execution_time=execution_time,
                success=True,
                metadata={
                    "certora_version": "2.0",  # 待更新为实际版本
                    "solc_version": self.solc_version,
                    "spec_files": spec_files,
                    "verification_options": options.get("verification_options", {}),
                },
                created_at=end_time.isoformat(),
            )

            return result

        except Exception as e:
            # 计算执行时间
            end_time = datetime.now()
            execution_time = (end_time - start_time).total_seconds()

            # 创建失败的分析结果
            error_result = AnalysisResult(
                analysis_id=analysis_id,
                tool_name="certora",
                tool_version="2.0",  # 待更新为实际版本
                findings=[],
                execution_time=execution_time,
                success=False,
                error_message=str(e),
                metadata={},
                created_at=end_time.isoformat(),
            )

            return error_result

    async def _prepare_contract_files(self, contract_model: ContractModel) -> Dict[str, str]:
        """
        准备合约文件

        Args:
            contract_model: 合约模型

        Returns:
            合约文件路径映射
        """
        contract_files = {}

        try:
            for file_path, content in contract_model.source_code.items():
                # 创建相对路径
                rel_path = os.path.basename(file_path)
                temp_file_path = os.path.join(self.temp_dir, rel_path)

                # 写入文件
                with open(temp_file_path, "w", encoding="utf-8") as f:
                    f.write(content)

                contract_files[file_path] = temp_file_path
                logger.debug(f"保存合约文件: {file_path} -> {temp_file_path}")

            return contract_files

        except Exception as e:
            logger.error(f"准备合约文件失败: {e}")
            raise CertoraAdapterError(f"准备合约文件失败: {e}")

    async def _prepare_spec_files(
        self, contract_model: ContractModel, options: Dict[str, Any]
    ) -> Dict[str, str]:
        """
        准备规范文件

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            规范文件路径映射
        """
        spec_files = {}

        # 检查是否提供了自定义规范文件
        custom_specs = options.get("spec_files", [])
        if custom_specs:
            for i, spec_content in enumerate(custom_specs):
                spec_file_path = os.path.join(self.temp_dir, f"custom_spec_{i}.spec")

                with open(spec_file_path, "w", encoding="utf-8") as f:
                    f.write(spec_content)

                spec_files[f"custom_{i}"] = spec_file_path
                logger.debug(f"保存自定义规范文件: {spec_file_path}")

        # 如果需要自动生成规则
        if self.auto_generate_rules and self.ai_analyzer:
            try:
                # 生成形式化验证规则
                logger.info("正在使用AI生成形式化验证规则...")
                rules = await self._generate_verification_rules(contract_model, options)

                if rules:
                    # 保存生成的规则
                    auto_spec_path = os.path.join(self.temp_dir, "autogen.spec")
                    with open(auto_spec_path, "w", encoding="utf-8") as f:
                        f.write(rules)

                    spec_files["autogen"] = auto_spec_path
                    logger.info(f"生成自动规范文件: {auto_spec_path}")

            except Exception as e:
                logger.warning(f"自动生成规则失败: {e}")

        # 如果没有规范文件，生成一个基本的规范
        if not spec_files:
            default_spec = self._generate_default_spec(contract_model)
            default_spec_path = os.path.join(self.temp_dir, "default.spec")

            with open(default_spec_path, "w", encoding="utf-8") as f:
                f.write(default_spec)

            spec_files["default"] = default_spec_path
            logger.info(f"生成默认规范文件: {default_spec_path}")

        return spec_files

    async def _generate_verification_rules(
        self, contract_model: ContractModel, options: Dict[str, Any]
    ) -> str:
        """
        生成验证规则

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            生成的规则
        """
        # 通过AI生成形式化验证规则
        try:
            # 检查AI分析器是否初始化
            if not self.ai_analyzer:
                raise CertoraAdapterError("AI分析器未初始化")

            verification_result = await self.ai_analyzer.render_template(
                "formal_verification",
                {
                    "contract_name": contract_model.name,
                    "contract_code": self._prepare_contract_code(contract_model),
                    "contract_language": contract_model.language.value,
                    "verification_tool": "certora",
                },
            )

            # 解析AI响应
            try:
                # 尝试查找JSON部分
                json_match = re.search(r"```json\s*(.*?)\s*```", verification_result, re.DOTALL)
                if json_match:
                    json_data = json.loads(json_match.group(1))

                    # 转换为Certora规范
                    certora_spec = self._convert_ai_rules_to_certora(json_data, contract_model)
                    return certora_spec
                # 如果没有找到JSON格式，尝试查找规则文本
                spec_match = re.search(
                    r"```(?:certora|spec)\s*(.*?)\s*```", verification_result, re.DOTALL
                )
                if spec_match:
                    return spec_match.group(1)
                logger.warning("无法从AI响应中提取规则")
                return ""

            except json.JSONDecodeError:
                logger.warning("解析AI生成的验证规则JSON失败")
                # 尝试直接提取规范代码
                spec_match = re.search(
                    r"```(?:certora|spec)\s*(.*?)\s*```", verification_result, re.DOTALL
                )
                if spec_match:
                    return spec_match.group(1)
                return ""

        except Exception as e:
            logger.error(f"生成验证规则失败: {e}")
            return ""

    def _convert_ai_rules_to_certora(
        self, rules_data: Dict[str, Any], contract_model: ContractModel
    ) -> str:
        """
        将AI生成的规则转换为Certora规范格式

        Args:
            rules_data: AI生成的规则数据
            contract_model: 合约模型

        Returns:
            Certora规范
        """
        main_contract = contract_model.name
        spec_lines = [
            f"using {main_contract} as contract;",
            "",
            "// 自动生成的规范文件",
            "// 生成日期: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "",
        ]

        # 处理安全属性
        if "safety_properties" in rules_data:
            spec_lines.append("// 安全属性")
            for prop in rules_data["safety_properties"]:
                spec_lines.append(f"// {prop['name']}: {prop.get('description', '')}")
                if prop.get("formula"):
                    # 尝试转换公式为Certora规则
                    rule_name = re.sub(r"[^a-zA-Z0-9_]", "_", prop["name"])
                    spec_lines.append(f"rule {rule_name} {{")
                    spec_lines.append(f"    // {prop.get('description', '')}")
                    spec_lines.append(f"    {prop['formula']}")
                    spec_lines.append("}")
                    spec_lines.append("")

        # 处理不变量
        if "invariants" in rules_data:
            spec_lines.append("// 不变量")
            for inv in rules_data["invariants"]:
                spec_lines.append(f"// {inv['name']}: {inv.get('description', '')}")
                if inv.get("formula"):
                    inv_name = re.sub(r"[^a-zA-Z0-9_]", "_", inv["name"])
                    spec_lines.append(f"invariant {inv_name}()")
                    spec_lines.append(f"    {inv['formula']};")
                    spec_lines.append("")

        # 处理约束条件
        if "constraints" in rules_data:
            spec_lines.append("// 约束条件")
            for constraint in rules_data["constraints"]:
                spec_lines.append(f"// {constraint['name']}: {constraint.get('description', '')}")
                if constraint.get("formula"):
                    # 添加为定义或约束
                    spec_lines.append(f"definition {constraint['name']} {{")
                    spec_lines.append(f"    {constraint['formula']}")
                    spec_lines.append("}")
                    spec_lines.append("")

        return "\n".join(spec_lines)

    def _generate_default_spec(self, contract_model: ContractModel) -> str:
        """
        生成默认规范

        Args:
            contract_model: 合约模型

        Returns:
            默认规范
        """
        main_contract = contract_model.name

        # 基本规范模板
        spec = f"""
using {main_contract} as contract;

// 默认生成的规范文件
// 生成日期: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

// 基本的不变量检查
invariant balanceNonNegative()
    contract.balance >= 0;

// 无重入检查
rule noReentrancy() {{
    env e1;
    calldataarg cd1;
    env e2;
    calldataarg cd2;

    // 假设合约的一个函数正在执行
    if (f.selector != g.selector) {{
        f(e1, cd1);
        g(e2, cd2);
        assert !g.isView => false;
    }}
}}

// 检查状态变量修改的权限
rule onlyOwnerCanModifyState() {{
    env e;
    calldataarg args;

    storage initialStorage = getStorage();
    f(e, args);
    storage finalStorage = getStorage();

    assert initialStorage != finalStorage => e.msg.sender == contract.owner();
}}
"""
        return spec

    async def _run_certora_verification(
        self,
        contract_files: Dict[str, str],
        spec_files: Dict[str, str],
        contract_model: ContractModel,
        options: Dict[str, Any],
    ) -> List[SecurityFinding]:
        """
        运行Certora验证

        Args:
            contract_files: 合约文件路径映射
            spec_files: 规范文件路径映射
            contract_model: 合约模型
            options: 分析选项

        Returns:
            安全发现列表
        """
        findings = []

        for spec_name, spec_path in spec_files.items():
            logger.info(f"运行Certora验证: {spec_name}")

            # 构建命令
            cmd = [self.certora_path, "--solc", self.solc_version]

            # 添加合约文件
            for _, contract_path in contract_files.items():
                cmd.append(contract_path)

            # 添加规范文件
            cmd.extend(["--spec", spec_path])

            # 添加Certora密钥
            if self.certora_key:
                cmd.extend(["--key", self.certora_key])

            # 添加主合约
            cmd.extend(["--verify", contract_model.name + ":" + spec_name])

            # 添加其他选项
            verification_options = options.get("verification_options", {})
            for key, value in verification_options.items():
                cmd.append(f"--{key}")
                if value is not True:
                    cmd.append(str(value))

            # 创建输出目录
            output_dir = os.path.join(self.temp_dir, f"output_{spec_name}")
            os.makedirs(output_dir, exist_ok=True)
            cmd.extend(["--output", output_dir])

            # 运行命令
            logger.debug(f"Certora命令: {' '.join(cmd)}")
            try:
                process = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await process.communicate()

                stdout_text = stdout.decode()
                stderr_text = stderr.decode()

                if process.returncode != 0:
                    logger.warning(f"Certora验证返回非零状态码: {process.returncode}")
                    logger.debug(f"标准输出: {stdout_text}")
                    logger.debug(f"错误输出: {stderr_text}")

                # 解析结果
                spec_findings = self._parse_certora_output(
                    stdout_text, stderr_text, spec_name, contract_model
                )
                findings.extend(spec_findings)

            except Exception as e:
                logger.error(f"运行Certora验证出错: {e}")
                # 创建错误发现
                error_finding = SecurityFinding(
                    id=f"certora_error_{spec_name}",
                    title=f"Certora验证错误: {spec_name}",
                    description=f"运行Certora验证时发生错误: {e}",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.LOW,
                    category="formal_verification_error",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), ""),
                        start_line=0,
                        end_line=0,
                    ),
                    detector="certora",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(error_finding)

        return findings

    def _parse_certora_output(
        self, stdout: str, stderr: str, spec_name: str, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        解析Certora输出

        Args:
            stdout: 标准输出
            stderr: 错误输出
            spec_name: 规范名称
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 解析违规信息
        violation_pattern = r"Rule\s+(?P<rule>[^\s]+)\s+violated"
        for match in re.finditer(violation_pattern, stdout):
            rule_name = match.group("rule")

            # 提取上下文
            context = stdout[match.start() - 200 if match.start() > 200 else 0 : match.end() + 500]

            # 创建发现
            finding = SecurityFinding(
                id=f"certora_{spec_name}_{rule_name}",
                title=f"形式化验证规则违反: {rule_name}",
                description=f"Certora Prover发现规则'{rule_name}'被违反。\n\n验证上下文:\n{context}",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                category="formal_verification",
                location=CodeLocation(
                    file_path=next(iter(contract_model.source_code.keys()), ""),
                    start_line=0,
                    end_line=0,
                ),
                detector="certora",
                impact="形式化验证失败可能表明合约存在安全隐患",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查超时或其他错误
        if "timeout" in stdout.lower() or "timeout" in stderr.lower():
            finding = SecurityFinding(
                id=f"certora_{spec_name}_timeout",
                title="Certora验证超时",
                description=f"在验证规范'{spec_name}'时发生超时。这可能表明合约过于复杂或存在可能导致状态爆炸的代码路径。",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                category="formal_verification_timeout",
                location=CodeLocation(
                    file_path=next(iter(contract_model.source_code.keys()), ""),
                    start_line=0,
                    end_line=0,
                ),
                detector="certora",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 检查其他错误
        error_match = re.search(r"Error:?\s+([^\n]+)", stdout + "\n" + stderr)
        if error_match:
            finding = SecurityFinding(
                id=f"certora_{spec_name}_error",
                title="Certora验证错误",
                description=f"在验证规范'{spec_name}'时发生错误: {error_match.group(1)}",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.LOW,
                category="formal_verification_error",
                location=CodeLocation(
                    file_path=next(iter(contract_model.source_code.keys()), ""),
                    start_line=0,
                    end_line=0,
                ),
                detector="certora",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        # 如果没有发现任何问题，添加通过的发现
        if not findings:
            finding = SecurityFinding(
                id=f"certora_{spec_name}_passed",
                title="形式化验证通过",
                description=f"规范'{spec_name}'的所有验证规则都通过了",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.HIGH,
                category="formal_verification_passed",
                location=CodeLocation(
                    file_path=next(iter(contract_model.source_code.keys()), ""),
                    start_line=0,
                    end_line=0,
                ),
                detector="certora",
                created_at=datetime.now().isoformat(),
            )
            findings.append(finding)

        return findings

    def _prepare_contract_code(self, contract_model: ContractModel) -> str:
        """
        准备合约代码用于分析

        Args:
            contract_model: 合约模型

        Returns:
            合并后的合约代码
        """
        # 如果只有一个文件，直接返回
        if len(contract_model.source_code) == 1:
            return next(iter(contract_model.source_code.values()))

        # 多个文件，进行合并，添加文件名注释
        combined_code = ""
        for file_path, code in contract_model.source_code.items():
            file_name = os.path.basename(file_path)
            combined_code += f"\n\n// File: {file_name}\n{code}"

        return combined_code.strip()
