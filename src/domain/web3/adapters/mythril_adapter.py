#!/usr/bin/env python3
"""
Mythril适配器

提供对Mythril形式化验证工具的适配，用于智能合约安全分析。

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
from typing import Any, Dict, List, Optional, Set, Union

from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class MythrilAdapterError(Exception):
    """Mythril适配器错误类"""

    pass


class MythrilAdapter:
    """Mythril形式化验证工具适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.mythril_path = self.config.get("mythril_path", "myth")
        self.solc_version = self.config.get("solc_version")
        self.execution_timeout = self.config.get("execution_timeout", 300)  # 默认5分钟超时
        self.max_depth = self.config.get("max_depth", 32)
        self.initialized = False

        # 初始化默认严重性映射
        self.severity_mapping = {
            "High": FindingSeverity.HIGH,
            "Medium": FindingSeverity.MEDIUM,
            "Low": FindingSeverity.LOW,
            "Informational": FindingSeverity.INFO,
        }

        # 初始化默认置信度映射
        self.confidence_mapping = {
            "High": FindingConfidence.HIGH,
            "Medium": FindingConfidence.MEDIUM,
            "Low": FindingConfidence.LOW,
        }

    async def initialize(self) -> bool:
        """
        初始化适配器

        Returns:
            初始化是否成功
        """
        if self.initialized:
            return True

        # 检查Mythril是否可用
        if not await self._check_mythril():
            logger.error("Mythril工具不可用，请确保已正确安装")
            return False

        self.initialized = True
        logger.info("Mythril适配器初始化成功")
        return True

    async def _check_mythril(self) -> bool:
        """
        检查Mythril工具是否可用

        Returns:
            是否可用
        """
        try:
            # 运行myth version
            cmd = [self.mythril_path, "version"]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if process.returncode != 0:
                logger.error(f"Mythril检查失败: {process.stderr}")
                return False

            # 提取版本信息
            version_info = process.stdout.strip()
            logger.info(f"Mythril版本: {version_info}")

            return True
        except Exception as e:
            logger.error(f"Mythril检查出错: {e}")
            return False

    def _get_analysis_args(self, contract_file: str) -> List[str]:
        """
        获取分析参数

        Args:
            contract_file: 合约文件路径

        Returns:
            分析参数列表
        """
        args = ["analyze", contract_file, "--json", "--max-depth", str(self.max_depth)]

        # 添加Solidity编译器版本参数
        if self.solc_version:
            args.extend(["--solv", self.solc_version])

        # 添加超时参数
        if self.execution_timeout:
            args.extend(["--execution-timeout", str(self.execution_timeout)])

        return args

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
            MythrilAdapterError: 分析过程中出错
        """
        options = options or {}

        # 确保初始化
        if not self.initialized:
            success = await self.initialize()
            if not success:
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="mythril",
                    tool_version="unknown",
                    success=False,
                    error_message="Mythril适配器初始化失败",
                )

        # 检查合约模型
        if not contract_model.source_code:
            return AnalysisResult(
                analysis_id=str(uuid.uuid4()),
                tool_name="mythril",
                tool_version="unknown",
                success=False,
                error_message="合约源代码为空",
            )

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

            # 构建Mythril命令
            cmd = [self.mythril_path] + self._get_analysis_args(main_file)

            # 执行分析
            start_time = datetime.now()
            try:
                logger.info(f"正在执行Mythril分析: {' '.join(cmd)}")
                process = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.execution_timeout + 60,  # 添加一些额外时间用于处理
                )

                end_time = datetime.now()
                execution_time = (end_time - start_time).total_seconds()

                # 检查是否成功
                if process.returncode != 0:
                    logger.error(f"Mythril分析失败: {process.stderr}")
                    return AnalysisResult(
                        analysis_id=str(uuid.uuid4()),
                        tool_name="mythril",
                        tool_version="unknown",
                        success=False,
                        error_message=f"Mythril分析失败: {process.stderr}",
                        execution_time=execution_time,
                    )

                # 解析输出
                try:
                    mythril_output = json.loads(process.stdout)
                    findings = self._parse_mythril_output(mythril_output, file_map)

                    # 获取工具版本
                    version_match = re.search(r"Mythril version: ([\d\.]+)", process.stderr)
                    tool_version = version_match.group(1) if version_match else "unknown"

                    # 创建分析结果
                    analysis_result = AnalysisResult(
                        analysis_id=str(uuid.uuid4()),
                        tool_name="mythril",
                        tool_version=tool_version,
                        findings=findings,
                        execution_time=execution_time,
                        success=True,
                        metadata={
                            "contract_name": contract_model.name,
                            "max_depth": self.max_depth,
                            "solc_version": self.solc_version or "default",
                        },
                    )

                    return analysis_result

                except json.JSONDecodeError as e:
                    logger.error(f"解析Mythril输出失败: {e}")
                    return AnalysisResult(
                        analysis_id=str(uuid.uuid4()),
                        tool_name="mythril",
                        tool_version="unknown",
                        success=False,
                        error_message=f"解析Mythril输出失败: {e}",
                        execution_time=execution_time,
                    )

            except subprocess.TimeoutExpired:
                logger.error("Mythril分析超时")
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="mythril",
                    tool_version="unknown",
                    success=False,
                    error_message="Mythril分析超时",
                    execution_time=self.execution_timeout,
                )

            except Exception as e:
                logger.error(f"Mythril分析出错: {e}")
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="mythril",
                    tool_version="unknown",
                    success=False,
                    error_message=f"Mythril分析出错: {e}",
                    execution_time=(datetime.now() - start_time).total_seconds(),
                )

    def _parse_mythril_output(
        self, output: Dict[str, Any], file_map: Dict[str, str]
    ) -> List[SecurityFinding]:
        """
        解析Mythril输出

        Args:
            output: Mythril输出字典
            file_map: 文件路径映射

        Returns:
            安全发现列表
        """
        findings = []

        # 反转文件映射
        reverse_file_map = {v: k for k, v in file_map.items()}

        # 处理检测结果
        for issue in output.get("issues", []):
            # 提取基本信息
            title = issue.get("title", "Unknown Issue")
            description = issue.get("description", "")
            swc_id = issue.get("swc-id")
            severity = issue.get("severity", "Medium")
            confidence = issue.get("confidence", "Medium")

            # 映射严重性和置信度
            severity_mapped = self.severity_mapping.get(severity, FindingSeverity.MEDIUM)
            confidence_mapped = self.confidence_mapping.get(confidence, FindingConfidence.MEDIUM)

            # 提取位置信息
            location = None
            source_map = issue.get("sourceMap")
            source_format = issue.get("sourceFormat")

            if source_map and source_format == "evm-byzantium-bytecode":
                # 对于字节码格式，我们需要从跟踪中提取位置
                location = self._extract_location_from_bytecode(issue, reverse_file_map)
            else:
                filename = issue.get("filename", "")
                # 映射回原始文件路径
                if filename in reverse_file_map:
                    filename = reverse_file_map[filename]

                # 获取位置信息
                line_number = issue.get("lineno", 0)

                location = CodeLocation(
                    file_path=filename,
                    start_line=line_number,
                    end_line=line_number + 5,  # 假设问题涉及5行代码
                )

            # 如果无法确定位置，使用默认值
            if not location:
                location = CodeLocation(file_path="unknown", start_line=0, end_line=0)

            # 提取代码片段
            code_snippet = issue.get("code", "")

            # 创建安全发现
            finding = SecurityFinding(
                id=str(uuid.uuid4()),
                title=title,
                description=description,
                severity=severity_mapped,
                confidence=confidence_mapped,
                category=f"SWC-{swc_id}" if swc_id else "unknown",
                location=location,
                detector="mythril",
                impact=(
                    f"{severity} impact as defined by SWC-{swc_id}" if swc_id else "Unknown impact"
                ),
                likelihood=confidence,
                remediation=issue.get("recommendation", ""),
                code_snippet=code_snippet,
                references=[
                    (
                        f"https://swcregistry.io/docs/SWC-{swc_id}"
                        if swc_id
                        else "https://mythril-classic.readthedocs.io/"
                    )
                ],
                created_at=datetime.now().isoformat(),
            )

            findings.append(finding)

        return findings

    def _extract_location_from_bytecode(
        self, issue: Dict[str, Any], file_map: Dict[str, str]
    ) -> Optional[CodeLocation]:
        """
        从字节码位置信息中提取代码位置

        Args:
            issue: 问题信息
            file_map: 文件路径映射

        Returns:
            代码位置对象或None
        """
        # 提取跟踪信息
        trace = issue.get("debug", {}).get("trace", [])
        if not trace:
            return None

        # 查找源代码位置信息
        for step in trace:
            if "source" in step:
                source_info = step["source"]
                filename = source_info.get("filename", "")

                # 映射回原始文件路径
                if filename in file_map:
                    filename = file_map[filename]

                start_line = source_info.get("begin", {}).get("line", 0)
                end_line = source_info.get("end", {}).get("line", 0)

                return CodeLocation(
                    file_path=filename,
                    start_line=start_line,
                    end_line=max(end_line, start_line + 1),
                )

        return None

    async def close(self) -> None:
        """
        关闭适配器，释放资源
        """
        self.initialized = False
        logger.info("Mythril适配器已关闭")
