#!/usr/bin/env python3
"""
Slither适配器

提供对Slither静态分析工具的适配，用于智能合约安全分析。

作者: Claude
日期: 2025-04-12
"""

import json
import logging
import os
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


class SlitherAdapterError(Exception):
    """Slither适配器错误类"""

    pass


class SlitherAdapter:
    """Slither静态分析工具适配器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.slither_path = self.config.get("slither_path", "slither")
        self.solc_version = self.config.get("solc_version")
        self.enabled_detectors = self.config.get("enabled_detectors", [])
        self.disabled_detectors = self.config.get("disabled_detectors", [])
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

        # 检查Slither是否可用
        if not await self._check_slither():
            logger.error("Slither工具不可用，请确保已正确安装")
            return False

        self.initialized = True
        logger.info("Slither适配器初始化成功")
        return True

    async def _check_slither(self) -> bool:
        """
        检查Slither工具是否可用

        Returns:
            是否可用
        """
        try:
            # 运行slither --version
            cmd = [self.slither_path, "--version"]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if process.returncode != 0:
                logger.error(f"Slither检查失败: {process.stderr}")
                return False

            # 提取版本信息
            version_info = process.stdout.strip()
            logger.info(f"Slither版本: {version_info}")

            return True
        except Exception as e:
            logger.error(f"Slither检查出错: {e}")
            return False

    def _get_detector_args(self) -> List[str]:
        """
        获取检测器参数

        Returns:
            检测器参数列表
        """
        args = []

        # 添加启用的检测器
        for detector in self.enabled_detectors:
            args.extend(["--detect", detector])

        # 添加禁用的检测器
        for detector in self.disabled_detectors:
            args.extend(["--exclude", detector])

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
            SlitherAdapterError: 分析过程中出错
        """
        options = options or {}

        # 确保初始化
        if not self.initialized:
            success = await self.initialize()
            if not success:
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="slither",
                    tool_version="unknown",
                    success=False,
                    error_message="Slither适配器初始化失败",
                )

        # 检查合约模型
        if not contract_model.source_code:
            return AnalysisResult(
                analysis_id=str(uuid.uuid4()),
                tool_name="slither",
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

            # 构建Slither命令
            cmd = [self.slither_path, "--json", "-"]

            # 添加检测器参数
            cmd.extend(self._get_detector_args())

            # 添加编译器版本参数
            if self.solc_version or contract_model.compiler_version:
                solver_version = self.solc_version or contract_model.compiler_version
                cmd.extend(["--solc-solcs-select", solver_version])

            # 添加主合约文件
            cmd.append(main_file)

            # 执行分析
            start_time = datetime.now()
            try:
                logger.info(f"正在执行Slither分析: {' '.join(cmd)}")
                process = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=300,  # 设置超时时间为5分钟
                )

                end_time = datetime.now()
                execution_time = (end_time - start_time).total_seconds()

                # 检查是否成功
                if process.returncode != 0:
                    logger.error(f"Slither分析失败: {process.stderr}")
                    return AnalysisResult(
                        analysis_id=str(uuid.uuid4()),
                        tool_name="slither",
                        tool_version="unknown",
                        success=False,
                        error_message=f"Slither分析失败: {process.stderr}",
                        execution_time=execution_time,
                    )

                # 解析输出
                try:
                    slither_output = json.loads(process.stdout)
                    findings = self._parse_slither_output(slither_output, file_map)

                    # 获取工具版本
                    tool_version = slither_output.get("slither_version", "unknown")

                    # 创建分析结果
                    analysis_result = AnalysisResult(
                        analysis_id=str(uuid.uuid4()),
                        tool_name="slither",
                        tool_version=tool_version,
                        findings=findings,
                        execution_time=execution_time,
                        success=True,
                        metadata={
                            "contract_name": contract_model.name,
                            "detectors_run": slither_output.get("detectors", []),
                            "solc_version": slither_output.get("solc_version", "unknown"),
                        },
                    )

                    return analysis_result

                except json.JSONDecodeError as e:
                    logger.error(f"解析Slither输出失败: {e}")
                    return AnalysisResult(
                        analysis_id=str(uuid.uuid4()),
                        tool_name="slither",
                        tool_version="unknown",
                        success=False,
                        error_message=f"解析Slither输出失败: {e}",
                        execution_time=execution_time,
                    )

            except subprocess.TimeoutExpired:
                logger.error("Slither分析超时")
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="slither",
                    tool_version="unknown",
                    success=False,
                    error_message="Slither分析超时",
                    execution_time=300,
                )

            except Exception as e:
                logger.error(f"Slither分析出错: {e}")
                return AnalysisResult(
                    analysis_id=str(uuid.uuid4()),
                    tool_name="slither",
                    tool_version="unknown",
                    success=False,
                    error_message=f"Slither分析出错: {e}",
                    execution_time=(datetime.now() - start_time).total_seconds(),
                )

    def _parse_slither_output(
        self, output: Dict[str, Any], file_map: Dict[str, str]
    ) -> List[SecurityFinding]:
        """
        解析Slither输出

        Args:
            output: Slither输出字典
            file_map: 文件路径映射

        Returns:
            安全发现列表
        """
        findings = []

        # 反转文件映射
        reverse_file_map = {v: k for k, v in file_map.items()}

        # 处理检测结果
        for detector in output.get("results", {}).get("detectors", []):
            # 提取基本信息
            detector_id = detector.get("check", "unknown")
            description = detector.get("description", "")
            impact = detector.get("impact", "Unknown")
            confidence = detector.get("confidence", "Unknown")

            # 映射严重性和置信度
            severity = self.severity_mapping.get(impact, FindingSeverity.INFO)
            confidence_level = self.confidence_mapping.get(confidence, FindingConfidence.LOW)

            # 提取位置信息
            locations = []
            for element in detector.get("elements", []):
                source_mapping = element.get("source_mapping", {})
                filename = source_mapping.get("filename_absolute", "")

                # 映射回原始文件路径
                if filename in reverse_file_map:
                    filename = reverse_file_map[filename]

                # 获取位置信息
                start_line = source_mapping.get("start_line", 0)
                end_line = source_mapping.get("end_line", 0)

                # 添加位置
                if filename and start_line > 0:
                    locations.append(
                        {"file_path": filename, "start_line": start_line, "end_line": end_line}
                    )

            # 使用第一个位置作为主要位置
            main_location = None
            if locations:
                main_location = CodeLocation(**locations[0])
            else:
                # 如果没有位置信息，使用默认值
                main_location = CodeLocation(file_path="unknown", start_line=0, end_line=0)

            # 提取代码片段
            code_snippet = detector.get("code", "")

            # 创建安全发现
            finding = SecurityFinding(
                id=str(uuid.uuid4()),
                title=detector.get("title", detector_id),
                description=description,
                severity=severity,
                confidence=confidence_level,
                category=detector.get("check", "other"),
                location=main_location,
                detector="slither",
                impact=impact,
                likelihood=confidence,
                remediation=detector.get("recommendation", ""),
                code_snippet=code_snippet,
                references=detector.get("references", []),
                created_at=datetime.now().isoformat(),
            )

            findings.append(finding)

        return findings

    async def close(self) -> None:
        """
        关闭适配器，释放资源
        """
        self.initialized = False
        logger.info("Slither适配器已关闭")
