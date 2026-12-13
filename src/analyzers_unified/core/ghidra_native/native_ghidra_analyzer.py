"""
Ghidra原生分析器
==============

统一的Ghidra分析器接口，集成所有Ghidra原生功能。

主要功能:
- 统一的分析接口
- 配置管理和验证
- 错误处理和恢复
- 性能监控和优化
"""

import asyncio
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .ghidra_manager import GhidraAnalysisConfig, GhidraNativeManager, GhidraProject
from .result_parser import GhidraAnalysisResult, GhidraResultParser
from .script_generator import GhidraScriptGenerator


logger = logging.getLogger(__name__)


class NativeGhidraAnalyzer:
    """Ghidra原生分析器"""

    def __init__(
        self, ghidra_home: Optional[str] = None, config: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        初始化Ghidra原生分析器

        Args:
            ghidra_home: Ghidra安装目录
            config: 分析器配置
        """
        # 基本配置
        self.name = "ghidra_native"
        self.version = "1.0.0"
        self.config = config or {}

        # 初始化组件
        self.manager = GhidraNativeManager(ghidra_home)
        self.script_generator = GhidraScriptGenerator()
        self.result_parser = GhidraResultParser()

        # 状态管理
        self.is_initialized = False
        self.active_analyses = {}
        self.analysis_history = []

        # 性能统计
        self.performance_stats = {
            "total_analyses": 0,
            "successful_analyses": 0,
            "failed_analyses": 0,
            "average_duration": 0.0,
            "total_duration": 0.0,
        }

        logger.info("Ghidra原生分析器初始化完成")

    async def initialize(self) -> bool:
        """
        初始化分析器

        Returns:
            初始化是否成功
        """
        try:
            if self.is_initialized:
                return True

            # 验证Ghidra环境
            status = self.manager.get_manager_status()
            logger.info(f"Ghidra环境状态: {status}")

            self.is_initialized = True
            logger.info("Ghidra原生分析器初始化成功")
            return True

        except Exception as e:
            logger.error(f"Ghidra原生分析器初始化失败: {e}")
            return False

    async def analyze(
        self, binary_path: str, analysis_config: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件

        Args:
            binary_path: 二进制文件路径
            analysis_config: 分析配置

        Returns:
            分析结果
        """
        start_time = datetime.now()
        analysis_id = f"ghidra_{int(start_time.timestamp())}"

        try:
            # 确保初始化
            if not self.is_initialized:
                await self.initialize()

            # 验证文件
            if not Path(binary_path).exists():
                raise FileNotFoundError(f"二进制文件不存在: {binary_path}")

            # 构建分析配置
            config = self._build_analysis_config(analysis_config)

            logger.info(f"开始Ghidra原生分析: {binary_path}")
            logger.debug(f"分析配置: {config.__dict__}")

            # 注册分析任务
            self.active_analyses[analysis_id] = {
                "binary_path": binary_path,
                "start_time": start_time,
                "config": config,
                "status": "running",
            }

            # 执行分析
            raw_result = await self.manager.analyze_binary(binary_path=binary_path, config=config)

            # 解析结果
            if raw_result.get("success", False):
                parsed_result = await self.result_parser.parse_analysis_result(raw_result)

                # 后处理
                final_result = await self._post_process_result(parsed_result, binary_path, config)

                # 更新统计
                self._update_performance_stats(start_time, True)

                # 记录历史
                self._record_analysis_history(analysis_id, binary_path, True, final_result)

                logger.info(f"Ghidra分析成功完成: {binary_path}")
                return final_result
            error_msg = raw_result.get("error", "分析失败")
            logger.error(f"Ghidra分析失败: {error_msg}")

            # 更新统计
            self._update_performance_stats(start_time, False)

            # 记录历史
            self._record_analysis_history(analysis_id, binary_path, False, {"error": error_msg})

            return {
                "success": False,
                "analyzer": self.name,
                "version": self.version,
                "binary_path": binary_path,
                "error": error_msg,
                "timestamp": datetime.now().isoformat(),
            }

        except Exception as e:
            logger.error(f"Ghidra分析异常: {e}")

            # 更新统计
            self._update_performance_stats(start_time, False)

            # 记录历史
            self._record_analysis_history(analysis_id, binary_path, False, {"error": str(e)})

            return {
                "success": False,
                "analyzer": self.name,
                "version": self.version,
                "binary_path": binary_path,
                "error": str(e),
                "timestamp": datetime.now().isoformat(),
            }

        finally:
            # 清理活动分析
            if analysis_id in self.active_analyses:
                del self.active_analyses[analysis_id]

    async def batch_analyze(
        self, binary_paths: List[str], analysis_config: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        批量分析二进制文件

        Args:
            binary_paths: 二进制文件路径列表
            analysis_config: 分析配置

        Returns:
            分析结果列表
        """
        if not self.is_initialized:
            await self.initialize()

        logger.info(f"开始批量Ghidra分析，文件数量: {len(binary_paths)}")

        # 构建分析配置
        config = self._build_analysis_config(analysis_config)

        # 使用管理器的批量分析功能
        results = await self.manager.batch_analyze(binary_paths, config)

        # 后处理每个结果
        processed_results = []
        for result in results:
            if result.get("success", False):
                try:
                    parsed_result = await self.result_parser.parse_analysis_result(result)
                    final_result = await self._post_process_result(
                        parsed_result, result.get("binary_path", ""), config
                    )
                    processed_results.append(final_result)
                except Exception as e:
                    logger.error(f"后处理结果失败: {e}")
                    processed_results.append(
                        {
                            "success": False,
                            "error": f"后处理失败: {e}",
                            "binary_path": result.get("binary_path", ""),
                        }
                    )
            else:
                processed_results.append(result)

        logger.info(
            f"批量分析完成，成功: {sum(1 for r in processed_results if r.get('success', False))}"
        )
        return processed_results

    async def analyze_with_custom_script(
        self, binary_path: str, custom_script: str, analysis_config: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        使用自定义脚本分析

        Args:
            binary_path: 二进制文件路径
            custom_script: 自定义Ghidra脚本内容
            analysis_config: 分析配置

        Returns:
            分析结果
        """
        # 构建配置并添加自定义脚本
        config_dict = analysis_config or {}
        config_dict["custom_script"] = custom_script

        return await self.analyze(binary_path, config_dict)

    def _build_analysis_config(self, user_config: Optional[Dict[str, Any]]) -> GhidraAnalysisConfig:
        """
        构建分析配置

        Args:
            user_config: 用户配置

        Returns:
            Ghidra分析配置对象
        """
        # 默认配置
        default_config = {
            "analysis_type": "comprehensive",
            "include_functions": True,
            "include_strings": True,
            "include_cross_references": True,
            "include_vulnerabilities": True,
            "include_imports": True,
            "include_exports": True,
            "include_memory_layout": True,
            "include_decompilation": False,  # 默认关闭，因为耗时较长
            "max_function_size": 10000,
            "timeout": 600,
            "script_timeout": 300,
            "cleanup_project": True,
            "output_format": "json",
        }

        # 合并用户配置
        if user_config:
            default_config.update(user_config)

        # 合并全局配置
        if self.config:
            for key, value in self.config.items():
                if key not in default_config or default_config[key] is None:
                    default_config[key] = value

        return GhidraAnalysisConfig(**default_config)

    async def _post_process_result(
        self, result: GhidraAnalysisResult, binary_path: str, config: GhidraAnalysisConfig
    ) -> Dict[str, Any]:
        """
        后处理分析结果

        Args:
            result: 解析后的结果
            binary_path: 二进制文件路径
            config: 分析配置

        Returns:
            最终结果
        """
        try:
            # 基本结果结构
            final_result = {
                "success": result.success,
                "analyzer": self.name,
                "version": self.version,
                "binary_path": binary_path,
                "analysis_type": result.analysis_type,
                "timestamp": result.timestamp,
                "config": config.__dict__,
            }

            # 添加程序信息
            if result.program_info:
                final_result["program_info"] = result.program_info

            # 添加分析数据
            final_result["analysis_data"] = {
                "functions": {
                    "count": len(result.functions),
                    "details": [
                        {
                            "name": f.name,
                            "entry_point": f.entry_point,
                            "size": f.size,
                            "is_library": f.is_library,
                            "parameters_count": len(f.parameters),
                            "callers_count": len(f.callers),
                            "callees_count": len(f.callees),
                        }
                        for f in result.functions[:100]  # 限制数量
                    ],
                },
                "strings": {
                    "count": len(result.strings),
                    "categories": self._categorize_strings(result.strings),
                    "risk_summary": self._summarize_string_risks(result.strings),
                    "details": [
                        {
                            "address": s.address,
                            "value": s.value[:100],  # 限制长度
                            "category": s.category,
                            "risk_level": s.risk_level,
                        }
                        for s in result.strings[:200]  # 限制数量
                    ],
                },
                "imports": {
                    "count": len(result.imports),
                    "libraries": self._group_imports_by_library(result.imports),
                    "details": result.imports[:100],  # 限制数量
                },
                "exports": {
                    "count": len(result.exports),
                    "details": result.exports[:100],  # 限制数量
                },
                "memory_layout": {
                    "blocks_count": len(result.memory_blocks),
                    "total_size": sum(block.get("size", 0) for block in result.memory_blocks),
                    "executable_blocks": len(
                        [
                            b
                            for b in result.memory_blocks
                            if b.get("permissions", {}).get("execute", False)
                        ]
                    ),
                    "writable_blocks": len(
                        [
                            b
                            for b in result.memory_blocks
                            if b.get("permissions", {}).get("write", False)
                        ]
                    ),
                    "details": result.memory_blocks,
                },
            }

            # 添加安全分析
            if result.security_features or result.vulnerabilities:
                final_result["security_analysis"] = {
                    "security_features": [
                        {"name": sf.name, "status": sf.status, "details": sf.details}
                        for sf in result.security_features
                    ],
                    "vulnerabilities": [
                        {
                            "type": v.type,
                            "severity": v.severity,
                            "description": v.description,
                            "confidence": v.confidence,
                        }
                        for v in result.vulnerabilities
                    ],
                    "risk_score": self._calculate_risk_score(result),
                }

            # 添加高级分析
            if result.code_flow or result.data_flow:
                final_result["advanced_analysis"] = {
                    "code_flow": result.code_flow,
                    "data_flow": result.data_flow,
                    "complexity_metrics": self._calculate_complexity_metrics(result),
                }

            # 添加统计信息
            final_result["statistics"] = result.statistics

            # 添加质量信息
            final_result["quality_info"] = {
                "parsing_errors": result.parsing_errors,
                "data_completeness": self._assess_data_completeness(result),
                "confidence_score": self._calculate_confidence_score(result),
            }

            return final_result

        except Exception as e:
            logger.error(f"后处理结果失败: {e}")
            return {
                "success": False,
                "analyzer": self.name,
                "version": self.version,
                "binary_path": binary_path,
                "error": f"后处理失败: {e}",
                "timestamp": datetime.now().isoformat(),
            }

    def _categorize_strings(self, strings: List) -> Dict[str, int]:
        """对字符串进行分类统计"""
        categories = {}
        for string in strings:
            category = string.category if hasattr(string, "category") else "general"
            categories[category] = categories.get(category, 0) + 1
        return categories

    def _summarize_string_risks(self, strings: List) -> Dict[str, int]:
        """汇总字符串风险"""
        risks = {"high": 0, "medium": 0, "low": 0, "none": 0}
        for string in strings:
            risk_level = string.risk_level if hasattr(string, "risk_level") else "none"
            if risk_level in risks:
                risks[risk_level] += 1
        return risks

    def _group_imports_by_library(self, imports: List[Dict[str, Any]]) -> Dict[str, int]:
        """按库对导入进行分组"""
        libraries = {}
        for imp in imports:
            library = imp.get("library", "unknown")
            libraries[library] = libraries.get(library, 0) + 1
        return libraries

    def _calculate_risk_score(self, result: GhidraAnalysisResult) -> float:
        """计算风险分数"""
        try:
            risk_score = 0.0

            # 基于漏洞数量和严重程度
            for vuln in result.vulnerabilities:
                severity_weights = {"high": 0.8, "medium": 0.5, "low": 0.2}
                risk_score += severity_weights.get(vuln.severity, 0.1)

            # 基于字符串风险
            high_risk_strings = len([s for s in result.strings if s.risk_level == "high"])
            risk_score += high_risk_strings * 0.1

            # 标准化到0-10分
            return min(10.0, risk_score)

        except Exception:
            return 0.0

    def _calculate_complexity_metrics(self, result: GhidraAnalysisResult) -> Dict[str, Any]:
        """计算复杂度指标"""
        try:
            metrics = {
                "function_complexity": 0.0,
                "call_graph_complexity": 0.0,
                "data_flow_complexity": 0.0,
            }

            # 函数复杂度
            if result.functions:
                avg_function_size = sum(f.size for f in result.functions) / len(result.functions)
                metrics["function_complexity"] = min(10.0, avg_function_size / 100)

            # 调用图复杂度
            total_calls = sum(len(f.callees) for f in result.functions)
            if result.functions:
                avg_calls = total_calls / len(result.functions)
                metrics["call_graph_complexity"] = min(10.0, avg_calls / 5)

            # 数据流复杂度
            if result.data_flow:
                ref_count = result.data_flow.get("data_reference_count", 0)
                metrics["data_flow_complexity"] = min(10.0, ref_count / 1000)

            return metrics

        except Exception:
            return {
                "function_complexity": 0.0,
                "call_graph_complexity": 0.0,
                "data_flow_complexity": 0.0,
            }

    def _assess_data_completeness(self, result: GhidraAnalysisResult) -> float:
        """评估数据完整性"""
        try:
            total_sections = 8
            completed_sections = 0

            if result.functions:
                completed_sections += 1
            if result.strings:
                completed_sections += 1
            if result.imports:
                completed_sections += 1
            if result.exports:
                completed_sections += 1
            if result.memory_blocks:
                completed_sections += 1
            if result.cross_references:
                completed_sections += 1
            if result.security_features:
                completed_sections += 1
            if result.vulnerabilities:
                completed_sections += 1

            return completed_sections / total_sections

        except Exception:
            return 0.0

    def _calculate_confidence_score(self, result: GhidraAnalysisResult) -> float:
        """计算分析置信度分数"""
        try:
            base_score = 1.0

            # 减去解析错误的影响
            error_penalty = min(len(result.parsing_errors) * 0.1, 0.5)
            base_score -= error_penalty

            # 基于数据完整性调整
            completeness = self._assess_data_completeness(result)
            base_score *= completeness

            return max(0.0, min(1.0, base_score))

        except Exception:
            return 0.5

    def _update_performance_stats(self, start_time: datetime, success: bool) -> None:
        """更新性能统计"""
        try:
            duration = (datetime.now() - start_time).total_seconds()

            self.performance_stats["total_analyses"] += 1
            self.performance_stats["total_duration"] += duration

            if success:
                self.performance_stats["successful_analyses"] += 1
            else:
                self.performance_stats["failed_analyses"] += 1

            # 更新平均时长
            if self.performance_stats["total_analyses"] > 0:
                self.performance_stats["average_duration"] = (
                    self.performance_stats["total_duration"]
                    / self.performance_stats["total_analyses"]
                )

        except Exception as e:
            logger.warning(f"更新性能统计失败: {e}")

    def _record_analysis_history(
        self, analysis_id: str, binary_path: str, success: bool, result: Dict[str, Any]
    ) -> None:
        """记录分析历史"""
        try:
            history_entry = {
                "analysis_id": analysis_id,
                "binary_path": binary_path,
                "success": success,
                "timestamp": datetime.now().isoformat(),
                "result_summary": (
                    {
                        "functions_count": result.get("analysis_data", {})
                        .get("functions", {})
                        .get("count", 0),
                        "strings_count": result.get("analysis_data", {})
                        .get("strings", {})
                        .get("count", 0),
                        "risk_score": result.get("security_analysis", {}).get("risk_score", 0.0),
                    }
                    if success
                    else {"error": result.get("error", "unknown")}
                ),
            }

            self.analysis_history.append(history_entry)

            # 限制历史记录数量
            if len(self.analysis_history) > 1000:
                self.analysis_history = self.analysis_history[-500:]

        except Exception as e:
            logger.warning(f"记录分析历史失败: {e}")

    def get_status(self) -> Dict[str, Any]:
        """获取分析器状态"""
        manager_status = self.manager.get_manager_status()

        return {
            "analyzer": self.name,
            "version": self.version,
            "is_initialized": self.is_initialized,
            "active_analyses": len(self.active_analyses),
            "performance_stats": self.performance_stats,
            "ghidra_manager": manager_status,
            "analysis_history_count": len(self.analysis_history),
        }

    async def shutdown(self) -> None:
        """关闭分析器"""
        logger.info("关闭Ghidra原生分析器...")

        # 关闭管理器
        await self.manager.shutdown()

        # 清理状态
        self.active_analyses.clear()
        self.is_initialized = False

        logger.info("Ghidra原生分析器已关闭")
