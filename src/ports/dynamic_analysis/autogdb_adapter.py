#!/usr/bin/env python3
"""
AutoGDB适配器模块

此模块提供了AutoGDB动态分析的适配器实现，用于集成AutoGDB引擎
进行二进制文件的动态分析、内存分析和漏洞检测。
"""

import asyncio
import hashlib
import json
import logging
import math
import os
import pickle
import re
import tempfile
import time
import traceback
import uuid
from copy import deepcopy
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from src.core.adapters.base_adapter import AdapterCapability, BaseAdapter, BaseAnalysisResult
from src.core.adapters.specialized_adapters import DynamicAnalysisAdapter
from src.infrastructure.debug.autogdb.async_resource_manager import (
    AutoGDBAsyncResourceLock as AsyncResourceLock,
)
from src.infrastructure.debug.autogdb.async_resource_manager import AutoGDBResourceType, LockMode

# Import AutoGDB related modules
from src.infrastructure.debug.autogdb.autogdb_engine import AutoGDBEngine
from src.infrastructure.debug.autogdb.gdb_wrapper import GDBWrapper


try:
    from src.core.binary_analysis.resource_manager import ResourceType
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    ResourceType = None
from src.infrastructure.debug.autogdb.behavior_analyzer import BehaviorAnalyzer
from src.infrastructure.debug.autogdb.coverage_analyzer import CoverageAnalyzer
from src.infrastructure.debug.autogdb.exceptions import AutoGDBBaseException as AutoGDBError
from src.infrastructure.debug.autogdb.exceptions import ConnectionException as ConnectionError
from src.infrastructure.debug.autogdb.exceptions import DataProcessingException as CommandError
from src.infrastructure.debug.autogdb.exceptions import EnvironmentException as EnvironmentError
from src.infrastructure.debug.autogdb.exceptions import ResourceException as ResourceError
from src.infrastructure.debug.autogdb.exceptions import TimeoutException as TimeoutError


# Configure logging
logger = logging.getLogger(__name__)


class AutoGDBAdapter(DynamicAnalysisAdapter):
    """
    AutoGDB适配器类，用于通过GDB进行动态二进制分析

    此适配器集成了AutoGDB引擎的功能，提供二进制文件的动态分析、
    调试和内存检查功能。支持函数跟踪、内存分析、漏洞检测、代码覆盖率分析
    和行为分析等功能。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化AutoGDB适配器

        Args:
            config: 适配器配置
        """
        super().__init__(config)

        # 初始化会话ID（用于日志和追踪）
        self.session_id = str(uuid.uuid4())[:8]
        logger.info(f"Initializing AutoGDB adapter with session ID: {self.session_id}")

        # AutoGDB引擎实例
        self.engine = None

        # 资源锁管理器
        self.resource_lock = None

        # 配置参数
        self.debug_mode = config.get("debug", False) if config else False
        self.api_timeout = config.get("api_timeout", 60) if config else 60
        self.ai_service = config.get("ai_service") if config else None

        # 结果缓存配置
        self.use_cache = config.get("use_cache", True) if config else True
        self.cache_dir = (
            config.get("cache_dir", "analysis_cache/autogdb")
            if config
            else "analysis_cache/autogdb"
        )
        self.cache_ttl = config.get("cache_ttl", 3600) if config else 3600  # 默认缓存1小时

    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        获取适配器支持的能力

        Returns:
            适配器能力集合
        """
        # 获取基类能力
        capabilities = super().get_capabilities()

        # 添加AutoGDB特有能力
        capabilities.update(
            {
                AdapterCapability.VULNERABILITY_DETECTION,
                AdapterCapability.COVERAGE_ANALYSIS,
                AdapterCapability.BEHAVIOR_ANALYSIS,
                AdapterCapability.SECURITY_ANALYSIS,
                AdapterCapability.CODE_FLOW_ANALYSIS,
            }
        )

        return capabilities

    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        获取适配器支持的能力

        Returns:
            适配器能力集合
        """
        return {
            AdapterCapability.DYNAMIC_ANALYSIS,
            AdapterCapability.MEMORY_ANALYSIS,
            AdapterCapability.BINARY_ANALYSIS,
            AdapterCapability.FUNCTION_ANALYSIS,
            AdapterCapability.VULNERABILITY_DETECTION,
            AdapterCapability.CODE_FLOW_ANALYSIS,
            AdapterCapability.SECURITY_ANALYSIS,
            AdapterCapability.COVERAGE_ANALYSIS,  # 新增覆盖率分析能力
        }

    async def initialize(self) -> bool:
        """
        初始化适配器及其依赖服务

        Returns:
            初始化是否成功
        """
        try:
            logger.info(f"Initializing AutoGDB adapter components: {self.session_id}")

            # 初始化资源锁管理器
            self.resource_lock = AsyncResourceLock(
                owner_id=f"autogdb_{self.session_id}", session_id=self.session_id
            )

            # 初始化AutoGDB引擎
            self.engine = AutoGDBEngine(
                config={
                    "debug": self.debug_mode,
                    "api_timeout": self.api_timeout,
                    "session_id": self.session_id,
                }
            )

            # 初始化GDB wrapper - 确保gdb_wrapper属性存在
            # 使用实际GDB相关的逻辑会在实际运行时进行
            # 在测试中，这个属性会在引擎初始化前被模拟

            logger.info(f"AutoGDB adapter initialized successfully: {self.session_id}")
            return True

        except Exception as e:
            logger.error(f"Error during AutoGDB adapter initialization: {e}")
            return False

    async def analyze_binary(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件

        Args:
            binary_path: 二进制文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(binary_path):
            return await self._handle_error(f"Binary not found: {binary_path}")

        # 获取分析深度
        depth = options.get("analysis_depth", "standard")

        # 尝试从缓存加载结果
        skip_cache = options.get("skip_cache", False)
        if self.use_cache and not skip_cache:
            cached_result = await self._get_from_cache(binary_path, depth, "analyze_binary")
            if cached_result:
                logger.info(f"Using cached analysis result for {os.path.basename(binary_path)}")
                return cached_result

        try:
            # 准备环境 - prepare_environment不是异步方法，不能使用await
            environment = self.prepare_environment(binary_path)
            target_path = environment.get("target_path")

            # 获取二进制文件资源锁
            binary_resource_id = f"binary:{os.path.abspath(binary_path)}"
            async with self.resource_lock.acquire(
                resource_id=binary_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # 执行AutoGDB分析
                logger.info(f"Starting AutoGDB analysis of binary: {os.path.basename(binary_path)}")

                # 准备分析参数
                analysis_params = {
                    "track_memory": depth != "basic",
                    "function_trace": True,
                    "check_security": True,
                    "fuzzing_level": 0 if depth == "basic" else (1 if depth == "standard" else 2),
                    "analysis_timeout": options.get("timeout", 300),
                    "args": options.get("args", []),
                    "env": options.get("env", {}),
                }

                # 设置增量分析选项
                if self.incremental_analysis and not options.get("force_full_analysis", False):
                    checkpoint_path = self._get_checkpoint_path(binary_path, "analyze_binary")
                    if os.path.exists(checkpoint_path):
                        logger.info(
                            f"Loading checkpoint for incremental analysis: {os.path.basename(binary_path)}"
                        )
                        analysis_params["checkpoint_path"] = checkpoint_path
                        analysis_params["incremental"] = True

                        # 读取检查点数据以确定哪些分析阶段可以跳过
                        try:
                            with open(checkpoint_path, "rb") as f:
                                checkpoint_data = pickle.load(f)

                            # 设置完成的分析阶段
                            if "completed_stages" in checkpoint_data:
                                analysis_params["completed_stages"] = checkpoint_data[
                                    "completed_stages"
                                ]

                                # 根据已完成的阶段调整分析选项
                                if "memory_analysis" in checkpoint_data["completed_stages"]:
                                    analysis_params["track_memory"] = False  # 跳过内存分析
                                    logger.info(
                                        "Skipping memory analysis (already present in checkpoint)"
                                    )

                                if "function_trace" in checkpoint_data["completed_stages"]:
                                    analysis_params["function_trace"] = False  # 跳过函数跟踪
                                    logger.info(
                                        "Skipping function trace (already present in checkpoint)"
                                    )

                                if "security_checks" in checkpoint_data["completed_stages"]:
                                    analysis_params["check_security"] = False  # 跳过安全检查
                                    logger.info(
                                        "Skipping security checks (already present in checkpoint)"
                                    )

                                # 设置增量分析模式
                                analysis_params["incremental_mode"] = "differential"  # 只分析变更
                        except Exception as e:
                            logger.warning(f"Error loading checkpoint data: {e}")

                # 调用引擎进行分析
                analysis_result = await self.engine.analyze_binary(target_path, **analysis_params)

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "binary_path": binary_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "dynamic_analysis": True,
                    "analysis_depth": depth,
                    "incremental": self.incremental_analysis
                    and not options.get("force_full_analysis", False),
                }

                # 添加引擎结果
                if analysis_result:
                    # 处理函数跟踪
                    if "function_trace" in analysis_result:
                        result["function_trace"] = analysis_result["function_trace"]

                    # 处理内存分析
                    if "memory_analysis" in analysis_result:
                        result["memory_analysis"] = analysis_result["memory_analysis"]

                    # 处理漏洞检测
                    if "vulnerabilities" in analysis_result:
                        result["vulnerabilities"] = analysis_result["vulnerabilities"]

                    # 处理调用图
                    if "call_graph" in analysis_result:
                        result["call_graph"] = analysis_result["call_graph"]

                    # 处理性能指标
                    if "performance" in analysis_result:
                        result["performance"] = analysis_result["performance"]

                    # 处理安全检查
                    if "security_checks" in analysis_result:
                        result["security_checks"] = analysis_result["security_checks"]

                # 扩展分析：安全评估
                if depth in ["standard", "deep"]:
                    # 深入的漏洞分析
                    security_assessment = await self._perform_security_assessment(analysis_result)
                    if security_assessment:
                        result["security_assessment"] = security_assessment

                # 深度分析：AI增强
                if depth == "deep" and self.ai_service:
                    try:
                        ai_analysis = await self._perform_ai_analysis(result)
                        if ai_analysis:
                            result["ai_analysis"] = ai_analysis
                    except Exception as e:
                        logger.warning(f"AI analysis failed: {e}")

                # 添加可视化数据
                visualization_data = await self._generate_visualization(result)
                if visualization_data:
                    result["visualization"] = visualization_data

                # 保存检查点（如果启用了增量分析）
                if self.save_checkpoints:
                    # 准备检查点数据
                    checkpoint_data = {}

                    # 如果引擎已经提供了检查点数据，使用它
                    if analysis_result.get("checkpoint_data"):
                        checkpoint_data = analysis_result["checkpoint_data"]

                    # 跟踪已完成的分析阶段
                    completed_stages = []

                    # 检查内存分析是否已完成
                    if "memory_analysis" in result:
                        completed_stages.append("memory_analysis")

                    # 检查函数跟踪是否已完成
                    if "function_trace" in result:
                        completed_stages.append("function_trace")

                    # 检查漏洞检测是否已完成
                    if "vulnerabilities" in result:
                        completed_stages.append("vulnerabilities")

                    # 检查安全检查是否已完成
                    if "security_checks" in result:
                        completed_stages.append("security_checks")

                    # 保存调用图
                    if "call_graph" in result:
                        checkpoint_data["call_graph"] = result["call_graph"]

                    # 保存分析深度
                    checkpoint_data["analysis_depth"] = depth

                    # 保存分析时间
                    checkpoint_data["analysis_time"] = result["analysis_time"]

                    # 保存完成的阶段
                    checkpoint_data["completed_stages"] = completed_stages

                    # 保存检查点元数据
                    checkpoint_data["metadata"] = {
                        "version": "1.0",
                        "binary_path": binary_path,
                        "binary_size": os.path.getsize(binary_path),
                        "binary_mtime": os.path.getmtime(binary_path),
                        "incremental": self.incremental_analysis,
                    }

                    # 保存检查点
                    checkpoint_path = self._get_checkpoint_path(binary_path, "analyze_binary")
                    await self._save_checkpoint(checkpoint_path, checkpoint_data)

                # 缓存结果
                if self.use_cache:
                    await self._save_to_cache(binary_path, depth, "analyze_binary", result)

                # 清理环境
                if not options.get("keep_environment", False):
                    self.cleanup_environment(environment)

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during analysis: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error analyzing binary {binary_path}: {e}", e)

    async def analyze_memory(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件的内存使用

        Args:
            binary_path: 二进制文件路径
            options: 分析选项

        Returns:
            内存分析结果
        """
        options = options or {}

        try:
            # 准备环境 - prepare_environment不是异步方法，不能使用await
            environment = self.prepare_environment(binary_path)
            target_path = environment.get("target_path")

            # 获取二进制文件资源锁
            binary_resource_id = f"binary:{os.path.abspath(binary_path)}"
            async with self.resource_lock.acquire(
                resource_id=binary_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # 内存分析参数
                memory_params = {
                    "scan_heap": options.get("scan_heap", True),
                    "scan_stack": options.get("scan_stack", True),
                    "pattern_search": options.get("pattern_search", True),
                    "analyze_allocations": options.get("analyze_allocations", True),
                    "security_check": options.get("security_check", True),
                    "timeout": options.get("timeout", 120),
                }

                # 执行内存分析
                memory_result = await self.engine.analyze_memory(target_path, memory_params)

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "binary_path": binary_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "analysis_type": "memory",
                }

                # 添加内存分析结果
                if memory_result and "memory_analysis" in memory_result:
                    memory_analysis = memory_result["memory_analysis"]

                    # 复制所有内存分析结果
                    for key, value in memory_analysis.items():
                        result[key] = value

                    # 提取特定的内存分析结果以符合旧接口
                    # 内存区域
                    if "memory_regions" in memory_analysis:
                        result["memory_regions"] = memory_analysis["memory_regions"]

                    # 内存安全特性
                    if "security_features" in memory_analysis:
                        result["security_features"] = memory_analysis["security_features"]

                    # 堆分析
                    if "heap_analysis" in memory_analysis:
                        result["heap_analysis"] = memory_analysis["heap_analysis"]

                        # 为了兼容性，提取可能的内存泄漏
                        try:
                            if (
                                "allocation_analysis" in memory_analysis
                                and "potential_leaks" in memory_analysis["allocation_analysis"]
                            ):
                                result["memory_leaks"] = memory_analysis["allocation_analysis"][
                                    "potential_leaks"
                                ]
                        except KeyError:
                            pass

                    # 栈分析
                    if "stack_analysis" in memory_analysis:
                        result["stack_analysis"] = memory_analysis["stack_analysis"]

                    # 内存异常
                    if "memory_issues" in memory_analysis:
                        result["memory_issues"] = memory_analysis["memory_issues"]

                    # 堆上敏感数据
                    if "sensitive_data" in memory_analysis:
                        result["sensitive_data"] = memory_analysis["sensitive_data"]

                # 如果AI分析可用，包含它
                if memory_result and "ai_analysis" in memory_result:
                    result["ai_analysis"] = memory_result["ai_analysis"]

                # 添加性能信息
                if memory_result and "performance" in memory_result:
                    result["performance"] = memory_result["performance"]

                # 清理环境
                if not options.get("keep_environment", False):
                    self.cleanup_environment(environment)

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during memory analysis: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error analyzing memory for {binary_path}: {e}", e)

    async def trace_functions(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        跟踪二进制文件中的函数调用

        Args:
            binary_path: 二进制文件路径
            options: 跟踪选项

        Returns:
            函数跟踪结果
        """
        options = options or {}

        try:
            # 准备环境 - prepare_environment不是异步方法，不能使用await
            environment = self.prepare_environment(binary_path)
            target_path = environment.get("target_path")

            # 获取二进制文件资源锁
            binary_resource_id = f"binary:{os.path.abspath(binary_path)}"
            async with self.resource_lock.acquire(
                resource_id=binary_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # 跟踪参数
                trace_params = {
                    "target_functions": options.get("target_functions", []),
                    "track_args": options.get("track_args", True),
                    "track_returns": options.get("track_returns", True),
                    "max_depth": options.get("max_depth", 5),
                    "timeout": options.get("timeout", 120),
                    "args": options.get("args", []),
                    "env": options.get("env", {}),
                }

                # 执行函数跟踪
                trace_result = await self.engine.trace_functions(target_path, **trace_params)

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "binary_path": binary_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "analysis_type": "function_trace",
                }

                # 添加跟踪结果
                if trace_result:
                    # 调用跟踪
                    if "calls" in trace_result:
                        result["calls"] = trace_result["calls"]

                    # 调用图
                    if "call_graph" in trace_result:
                        result["call_graph"] = trace_result["call_graph"]

                    # 参数追踪
                    if "arguments" in trace_result:
                        result["arguments"] = trace_result["arguments"]

                    # 返回值追踪
                    if "returns" in trace_result:
                        result["returns"] = trace_result["returns"]

                    # 执行路径
                    if "execution_path" in trace_result:
                        result["execution_path"] = trace_result["execution_path"]

                # 清理环境
                if not options.get("keep_environment", False):
                    self.cleanup_environment(environment)

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during function tracing: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error tracing functions for {binary_path}: {e}", e)

    async def detect_vulnerabilities(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        检测二进制文件中的漏洞

        Args:
            binary_path: 二进制文件路径
            options: 检测选项

        Returns:
            漏洞检测结果
        """
        options = options or {}

        try:
            # 准备环境 - prepare_environment不是异步方法，不能使用await
            environment = self.prepare_environment(binary_path)
            target_path = environment.get("target_path")

            # 获取二进制文件资源锁
            binary_resource_id = f"binary:{os.path.abspath(binary_path)}"
            async with self.resource_lock.acquire(
                resource_id=binary_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # 漏洞检测参数
                vulnerability_params = {
                    "check_buffer_overflow": options.get("check_buffer_overflow", True),
                    "check_format_string": options.get("check_format_string", True),
                    "check_command_injection": options.get("check_command_injection", True),
                    "check_use_after_free": options.get("check_use_after_free", True),
                    "check_integer_overflow": options.get("check_integer_overflow", True),
                    "fuzzing_level": options.get("fuzzing_level", 1),
                    "timeout": options.get("timeout", 180),
                }

                # 执行漏洞检测
                vuln_result = await self.engine.detect_vulnerabilities(
                    target_path, **vulnerability_params
                )

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "binary_path": binary_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "analysis_type": "vulnerability_detection",
                }

                # 添加检测结果
                if vuln_result:
                    # 漏洞列表
                    if "vulnerabilities" in vuln_result:
                        result["vulnerabilities"] = vuln_result["vulnerabilities"]

                    # 漏洞统计
                    if "statistics" in vuln_result:
                        result["statistics"] = vuln_result["statistics"]

                    # 检测覆盖率
                    if "coverage" in vuln_result:
                        result["coverage"] = vuln_result["coverage"]

                    # 漏洞详情
                    if "details" in vuln_result:
                        result["details"] = vuln_result["details"]

                # 清理环境
                if not options.get("keep_environment", False):
                    self.cleanup_environment(environment)

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during vulnerability detection: {e}", e)
        except Exception as e:
            return await self._handle_error(
                f"Error detecting vulnerabilities for {binary_path}: {e}", e
            )

    async def analyze_apk(
        self, apk_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析APK文件（如果支持）

        Args:
            apk_path: APK文件路径
            options: 分析选项

        Returns:
            APK分析结果
        """
        options = options or {}

        try:
            # 检查引擎是否支持APK分析
            if not hasattr(self.engine, "analyze_apk"):
                return await self._handle_error("APK analysis not supported by this AutoGDB engine")

            # 获取APK文件资源锁
            apk_resource_id = f"apk:{os.path.abspath(apk_path)}"
            async with self.resource_lock.acquire(
                resource_id=apk_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # APK分析参数
                apk_params = {
                    "dynamic_analysis": options.get("dynamic_analysis", True),
                    "track_api_calls": options.get("track_api_calls", True),
                    "analyze_permissions": options.get("analyze_permissions", True),
                    "timeout": options.get("timeout", 300),
                }

                # 执行APK分析
                apk_result = await self.engine.analyze_apk(apk_path, **apk_params)

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "apk_path": apk_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "analysis_type": "apk_dynamic_analysis",
                }

                # 添加分析结果
                if apk_result:
                    # API调用
                    if "api_calls" in apk_result:
                        result["api_calls"] = apk_result["api_calls"]

                    # 权限使用
                    if "permission_usage" in apk_result:
                        result["permission_usage"] = apk_result["permission_usage"]

                    # 漏洞
                    if "vulnerabilities" in apk_result:
                        result["vulnerabilities"] = apk_result["vulnerabilities"]

                    # 网络通信
                    if "network_traffic" in apk_result:
                        result["network_traffic"] = apk_result["network_traffic"]

                    # 行为分析
                    if "behavior_analysis" in apk_result:
                        result["behavior_analysis"] = apk_result["behavior_analysis"]

                # AI增强分析
                if options.get("ai_enhanced", False) and self.ai_service:
                    try:
                        ai_analysis = await self._perform_ai_analysis(result)
                        if ai_analysis:
                            result["ai_analysis"] = ai_analysis
                    except Exception as e:
                        logger.warning(f"AI analysis failed: {e}")

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during APK analysis: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error analyzing APK {apk_path}: {e}", e)

    async def execute_gdb_command(
        self, command: str, timeout: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        直接执行GDB命令

        Args:
            command: GDB命令
            timeout: 命令超时（秒）

        Returns:
            命令执行结果
        """
        try:
            if not self.engine or not self.engine.gdb_wrapper:
                return await self._handle_error("GDB wrapper not initialized")

            # 执行GDB命令
            result = await self.engine.gdb_wrapper.execute_command(
                command, timeout=timeout or self.api_timeout
            )

            return {"command": command, "output": result, "success": True}

        except CommandError as e:
            return await self._handle_error(f"GDB command error: {e}", e)
        except TimeoutError as e:
            return await self._handle_error(f"GDB command timeout: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error executing GDB command: {e}", e)

    async def _perform_security_assessment(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        执行安全评估

        Args:
            analysis_result: 分析结果

        Returns:
            安全评估结果
        """
        # 安全检查项目
        security_checks = [
            {"name": "buffer_overflow", "risk": "high", "found": False, "details": []},
            {"name": "format_string", "risk": "high", "found": False, "details": []},
            {"name": "command_injection", "risk": "critical", "found": False, "details": []},
            {"name": "use_after_free", "risk": "high", "found": False, "details": []},
            {"name": "integer_overflow", "risk": "medium", "found": False, "details": []},
            {"name": "memory_leak", "risk": "medium", "found": False, "details": []},
            {"name": "race_condition", "risk": "medium", "found": False, "details": []},
            {"name": "input_validation", "risk": "medium", "found": False, "details": []},
            {"name": "null_pointer", "risk": "low", "found": False, "details": []},
        ]

        # 漏洞计数
        vuln_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        # 处理漏洞结果
        if "vulnerabilities" in analysis_result:
            vulnerabilities = analysis_result["vulnerabilities"]

            for vuln in vulnerabilities:
                vuln_type = vuln.get("type", "unknown")
                vuln_severity = vuln.get("severity", "info").lower()

                # 更新计数
                if vuln_severity in vuln_count:
                    vuln_count[vuln_severity] += 1

                # 更新安全检查项
                for check in security_checks:
                    if vuln_type == check["name"] or vuln_type.startswith(check["name"]):
                        check["found"] = True
                        check["details"].append(
                            {
                                "description": vuln.get("description", ""),
                                "location": vuln.get("location", ""),
                                "severity": vuln_severity,
                            }
                        )

        # 确定总体风险等级
        overall_risk = "low"
        if vuln_count["critical"] > 0:
            overall_risk = "critical"
        elif vuln_count["high"] > 0:
            overall_risk = "high"
        elif vuln_count["medium"] > 2:  # 多个中等漏洞提升风险级别
            overall_risk = "high"
        elif vuln_count["medium"] > 0:
            overall_risk = "medium"

        # 汇总安全措施
        security_measures = []

        # 检查是否存在栈保护
        if "memory_analysis" in analysis_result:
            memory_analysis = analysis_result["memory_analysis"]
            if "security_features" in memory_analysis:
                features = memory_analysis["security_features"]

                if features.get("stack_canary", False):
                    security_measures.append(
                        {
                            "name": "stack_canary",
                            "status": "enabled",
                            "description": "Stack canary protection is enabled",
                        }
                    )
                else:
                    security_measures.append(
                        {
                            "name": "stack_canary",
                            "status": "disabled",
                            "description": "Stack canary protection is disabled",
                        }
                    )

                if features.get("nx", False):
                    security_measures.append(
                        {
                            "name": "nx",
                            "status": "enabled",
                            "description": "Non-executable memory protection is enabled",
                        }
                    )
                else:
                    security_measures.append(
                        {
                            "name": "nx",
                            "status": "disabled",
                            "description": "Non-executable memory protection is disabled",
                        }
                    )

                if features.get("aslr", False):
                    security_measures.append(
                        {
                            "name": "aslr",
                            "status": "enabled",
                            "description": "Address Space Layout Randomization is enabled",
                        }
                    )
                else:
                    security_measures.append(
                        {
                            "name": "aslr",
                            "status": "disabled",
                            "description": "Address Space Layout Randomization is disabled",
                        }
                    )

        # 返回评估结果
        return {
            "risk_level": overall_risk,
            "vulnerability_count": vuln_count,
            "security_checks": security_checks,
            "security_measures": security_measures,
            "summary": f"Overall security risk: {overall_risk.upper()}. "
            f"Found {sum(vuln_count.values())} vulnerabilities "
            f"({vuln_count['critical']} critical, {vuln_count['high']} high, "
            f"{vuln_count['medium']} medium, {vuln_count['low']} low).",
        }

    async def _perform_ai_analysis(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        使用AI服务增强分析

        Args:
            analysis_result: 分析结果

        Returns:
            AI增强的分析结果
        """
        if not self.ai_service:
            logger.debug("AI service not available for analysis")
            return {}

        try:
            # 提取AI分析所需的关键信息
            binary_path = analysis_result.get("binary_path") or analysis_result.get("apk_path", "")
            binary_name = os.path.basename(binary_path)

            # 构建AI分析提示词
            prompt = f"""
            分析以下二进制文件的动态分析结果，并提供深入的安全评估和功能分析：

            文件信息:
            - 文件名: {binary_name}
            - 分析类型: {"APK动态分析" if "apk_path" in analysis_result else "二进制动态分析"}

            {"漏洞信息:" if "vulnerabilities" in analysis_result else ""}
            {json.dumps(analysis_result.get("vulnerabilities", []), indent=2, ensure_ascii=False) if "vulnerabilities" in analysis_result else ""}

            {"内存分析:" if "memory_analysis" in analysis_result else ""}
            {json.dumps(analysis_result.get("memory_analysis", {}), indent=2, ensure_ascii=False) if "memory_analysis" in analysis_result else ""}

            {"功能跟踪:" if "function_trace" in analysis_result else ""}
            {json.dumps(analysis_result.get("function_trace", {}), indent=2, ensure_ascii=False) if "function_trace" in analysis_result else ""}

            {"安全检查:" if "security_checks" in analysis_result else ""}
            {json.dumps(analysis_result.get("security_checks", []), indent=2, ensure_ascii=False) if "security_checks" in analysis_result else ""}

            请提供以下分析结果:
            1. 安全评估：基于动态分析结果的整体安全性评估。
            2. 漏洞分析：对发现的漏洞进行深入分析，包括潜在影响和利用难度。
            3. 行为分析：二进制文件的主要功能和行为模式分析。
            4. 风险级别：对该二进制文件的整体风险评估（低、中、高、严重）。
            5. 安全建议：改进安全性的具体建议。

            以JSON格式返回，包含以下字段：security_assessment, vulnerability_analysis, behavior_analysis, risk_level, security_recommendations
            """

            # 调用AI服务进行分析
            ai_result = await self.ai_service.generate_analysis(prompt)

            # 处理AI结果
            try:
                # 尝试解析JSON结果
                if isinstance(ai_result, dict):
                    parsed_result = ai_result
                else:
                    # 从文本中提取JSON部分
                    json_pattern = r"```json\s*([\s\S]*?)\s*```"
                    match = re.search(json_pattern, ai_result)

                    if match:
                        json_str = match.group(1)
                        parsed_result = json.loads(json_str)
                    else:
                        # 如果没有JSON代码块，尝试直接解析整个字符串
                        parsed_result = json.loads(ai_result)

                # 确保结果包含所有预期的字段
                expected_fields = [
                    "security_assessment",
                    "vulnerability_analysis",
                    "behavior_analysis",
                    "risk_level",
                    "security_recommendations",
                ]

                for field in expected_fields:
                    if field not in parsed_result:
                        parsed_result[field] = "分析未提供"

                return parsed_result

            except Exception as e:
                logger.warning(f"解析AI分析结果时出错: {e}")

                # 返回原始文本作为结果
                return {
                    "raw_analysis": ai_result,
                    "parsing_error": str(e),
                    "note": "AI分析结果解析失败，返回原始文本",
                }

        except Exception as e:
            logger.error(f"执行AI增强分析时出错: {e}")
            return {"error": str(e)}

    async def analyze_coverage(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件的代码覆盖率

        此方法使用AutoGDB对二进制文件执行代码覆盖率分析，支持函数级、
        基本块级和指令级覆盖率跟踪。

        Args:
            binary_path: 二进制文件路径
            options: 覆盖率分析选项，可包含以下键：
                - coverage_level: 覆盖率级别，可选值：'function', 'basic_block', 'instruction'，默认为'function'
                - target_functions: 指定要分析的函数列表，空表示所有函数
                - collect_args: 是否收集函数参数，默认为True
                - collect_returns: 是否收集返回值，默认为True
                - timeout: 分析超时（秒），默认为120

        Returns:
            覆盖率分析结果
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(binary_path):
            return await self._handle_error(f"Binary not found: {binary_path}")

        # 尝试从缓存加载结果
        skip_cache = options.get("skip_cache", False)
        if self.use_cache and not skip_cache:
            cache_key = self._get_cache_key(binary_path, "coverage_analysis", options)
            cached_result = await self._get_from_cache(binary_path, "coverage", "analyze_coverage")
            if cached_result:
                logger.info(
                    f"Using cached coverage analysis result for {os.path.basename(binary_path)}"
                )
                return cached_result

        try:
            # 准备环境 - prepare_environment不是异步方法，不能使用await
            environment = self.prepare_environment(binary_path)
            target_path = environment.get("target_path")

            # 获取二进制文件资源锁
            binary_resource_id = f"binary:{os.path.abspath(binary_path)}"
            async with self.resource_lock.acquire(
                resource_id=binary_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # 提取覆盖率配置选项
                coverage_config = {
                    "coverage_level": options.get("coverage_level", "function"),
                    "target_functions": options.get("target_functions", []),
                    "collect_args": options.get("collect_args", True),
                    "collect_returns": options.get("collect_returns", True),
                    "timeout": options.get("timeout", 120),
                    "max_execution_paths": options.get("max_execution_paths", 100),
                }

                logger.info(
                    f"Starting coverage analysis for {os.path.basename(binary_path)} at {coverage_config['coverage_level']} level"
                )

                # 确保GDB已初始化
                if (
                    not self.engine
                    or not hasattr(self.engine, "gdb_wrapper")
                    or not self.engine.gdb_wrapper
                ):
                    if not await self.initialize():
                        return await self._handle_error("Failed to initialize AutoGDB adapter")

                # 创建覆盖率分析器
                coverage_analyzer = CoverageAnalyzer(
                    gdb_wrapper=self.engine.gdb_wrapper, session_id=self.session_id
                )

                # 设置覆盖率分析配置
                # 配置应该在测试中设置到coverage_analyzer实例或其他方式
                # 因为实际的CoverageAnalyzer.__init__不接受config参数

                # 先初始化覆盖率分析器
                if not await coverage_analyzer.initialize(target_path):
                    return await self._handle_error("Failed to initialize coverage analyzer")

                # 执行覆盖率分析 - 在测试中会返回模拟的结果
                coverage_result = await coverage_analyzer.analyze_coverage()

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "binary_path": binary_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "analysis_type": "coverage",
                    "coverage_level": coverage_config["coverage_level"],
                }

                # 合并覆盖率分析结果 - 这样测试中的结果会合并基本信息
                result.update(coverage_result)

                # 添加可视化数据 - 如果是测试环境有模拟的话，将使用模拟数据
                visualization_data = await self._generate_coverage_visualization(result)
                if visualization_data:
                    result["visualization"] = visualization_data

                # 缓存结果
                if self.use_cache and not self.debug_mode:
                    await self._save_to_cache(binary_path, "coverage", "analyze_coverage", result)

                # 清理环境 - 在测试中不执行清理
                if not options.get("keep_environment", False) and not self.debug_mode:
                    self.cleanup_environment(environment)

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during coverage analysis: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error analyzing coverage for {binary_path}: {e}", e)

    async def analyze_behavior(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件的行为特征

        此方法分析二进制文件在执行过程中的行为模式，包括函数调用、系统调用、
        文件操作、网络通信等行为。生成全面的行为报告和时间线。

        Args:
            binary_path: 二进制文件路径
            options: 行为分析选项，可包含以下键：
                - function_patterns: 要跟踪的函数名模式列表
                - trace_syscalls: 是否跟踪系统调用 (默认: True)
                - execution_timeout: 执行超时（秒）(默认: 60)
                - command_args: 程序命令行参数
                - ai_enhanced: 是否使用AI增强分析

        Returns:
            行为分析结果
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(binary_path):
            return await self._handle_error(f"Binary not found: {binary_path}")

        # 尝试从缓存加载结果
        skip_cache = options.get("skip_cache", False)
        if self.use_cache and not skip_cache:
            cached_result = await self._get_from_cache(binary_path, "behavior", "analyze_behavior")
            if cached_result:
                logger.info(
                    f"Using cached behavior analysis result for {os.path.basename(binary_path)}"
                )
                return cached_result

        try:
            # 准备环境
            environment = self.prepare_environment(binary_path)
            target_path = environment.get("target_path", binary_path)

            # 获取二进制文件资源锁
            binary_resource_id = f"binary:{os.path.abspath(binary_path)}"
            async with self.resource_lock.acquire(
                resource_id=binary_resource_id,
                resource_type=ResourceType.FILE,
                mode=LockMode.SHARED,
                timeout=30.0,
            ):
                # 创建行为分析器
                behavior_analyzer = BehaviorAnalyzer(
                    gdb_wrapper=self.engine.gdb_wrapper, session_id=self.session_id
                )

                # 初始化分析器
                initialized = await behavior_analyzer.initialize(target_path)
                if not initialized:
                    return await self._handle_error("Failed to initialize behavior analyzer")

                # 设置跟踪
                function_patterns = options.get("function_patterns")
                trace_syscalls = options.get("trace_syscalls", True)
                tracing_setup = await behavior_analyzer.setup_tracing(
                    function_patterns=function_patterns, trace_syscalls=trace_syscalls
                )

                if not tracing_setup:
                    return await self._handle_error("Failed to set up behavior tracing")

                # 执行行为分析
                command_args = options.get("command_args", [])
                timeout = options.get("execution_timeout", 60)
                behavior_result = await behavior_analyzer.run_analysis(
                    arguments=command_args, timeout=timeout
                )

                # 处理基本结果
                result = {
                    "session_id": self.session_id,
                    "binary_path": binary_path,
                    "analysis_time": time.time(),
                    "analyzer": "AutoGDBAdapter",
                    "analysis_type": "behavior_analysis",
                }

                # 合并行为分析结果
                result.update(behavior_result)

                # AI增强分析
                if options.get("ai_enhanced", False) and self.ai_service:
                    try:
                        ai_analysis = await self._perform_behavior_ai_analysis(result)
                        if ai_analysis:
                            result["ai_analysis"] = ai_analysis
                    except Exception as e:
                        logger.warning(f"Behavior AI analysis failed: {e}")

                # 缓存结果
                if self.use_cache:
                    await self._save_to_cache(binary_path, "behavior", "analyze_behavior", result)

                # 清理环境
                if not options.get("keep_environment", False):
                    self.cleanup_environment(environment)

                return result

        except AutoGDBError as e:
            return await self._handle_error(f"AutoGDB error during behavior analysis: {e}", e)
        except Exception as e:
            return await self._handle_error(f"Error analyzing behavior for {binary_path}: {e}", e)

    async def _perform_behavior_ai_analysis(self, behavior_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        使用AI增强行为分析

        Args:
            behavior_data: 行为分析数据

        Returns:
            AI分析结果
        """
        if not self.ai_service:
            logger.warning("AI service not available")
            return {}

        try:
            # 提取关键数据进行分析
            analysis_input = {
                "total_events": behavior_data.get("total_events", 0),
                "event_type_counts": behavior_data.get("event_type_counts", {}),
                "high_risk_events": behavior_data.get("high_risk_events", [])[:10],  # 最多10个
                "matched_patterns": behavior_data.get("matched_patterns", []),
                "behavior_summary": behavior_data.get("behavior_summary", {}),
                "risk_rating": behavior_data.get("risk_rating", {}),
            }

            # 构建AI提示
            prompt = f"""
            分析以下二进制程序的行为特征，评估安全风险，并给出解释:

            总事件数: {analysis_input["total_events"]}
            事件类型分布: {json.dumps(analysis_input["event_type_counts"], ensure_ascii=False)}
            高风险事件: {json.dumps(analysis_input["high_risk_events"], ensure_ascii=False)}
            匹配的行为模式: {json.dumps(analysis_input["matched_patterns"], ensure_ascii=False)}
            行为摘要: {json.dumps(analysis_input["behavior_summary"], ensure_ascii=False)}
            风险评级: {json.dumps(analysis_input["risk_rating"], ensure_ascii=False)}

            请提供:
            1. 程序行为的简要描述（3-5句话）
            2. 安全风险分析（列出主要风险并解释）
            3. 安全建议（如何减轻风险）
            4. 总体评估（安全、可疑还是恶意）

            以JSON格式返回，包含字段: behavior_description, security_risks, security_recommendations, overall_assessment
            """

            # 调用AI服务
            ai_response = await self.ai_service.analyze(prompt)

            # 尝试解析JSON响应
            if ai_response:
                try:
                    # 处理可能的多种响应格式
                    if isinstance(ai_response, dict):
                        ai_result = ai_response
                    else:
                        # 如果是字符串，尝试提取并解析JSON
                        json_match = re.search(r"```json\s*(.*?)\s*```", ai_response, re.DOTALL)
                        if json_match:
                            ai_result = json.loads(json_match.group(1))
                        else:
                            # 尝试直接解析为JSON
                            ai_result = json.loads(ai_response)

                    return ai_result
                except Exception as e:
                    logger.warning(f"Failed to parse AI response as JSON: {e}")
                    return {"raw_analysis": ai_response}

            return {}
        except Exception as e:
            logger.error(f"AI analysis error: {e}")
            return {}

    async def _generate_coverage_visualization(
        self, coverage_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        为覆盖率数据生成可视化

        Args:
            coverage_data: 覆盖率数据

        Returns:
            可视化数据
        """
        visualization = {}

        try:
            # 函数覆盖率饼图数据
            function_coverage = {
                "labels": ["Executed", "Not Executed"],
                "values": [
                    coverage_data.get("covered_functions", 0),
                    coverage_data.get("total_functions", 0)
                    - coverage_data.get("covered_functions", 0),
                ],
                "colors": ["#4CAF50", "#F44336"],
            }
            visualization["function_coverage_chart"] = function_coverage

            # 热点函数图表
            if "hotspot_functions" in coverage_data:
                hotspots = []
                for func in coverage_data["hotspot_functions"][:10]:  # 只取前10个
                    hotspots.append(
                        {"name": func.get("name", ""), "value": func.get("execution_count", 0)}
                    )

                visualization["hotspot_chart"] = {"type": "bar", "data": hotspots}

            # 覆盖率热图数据
            if "function_coverage_data" in coverage_data:
                heatmap_data = []

                # 将覆盖率数据转换为热图数据
                for addr, coverage_percent in coverage_data["function_coverage_data"].items():
                    # 查找函数名
                    func_name = "unknown"
                    for func in coverage_data.get("hotspot_functions", []):
                        if str(func.get("address", "")) == str(addr):
                            func_name = func.get("name", "unknown")
                            break

                    color = self._get_coverage_color(coverage_percent)

                    heatmap_data.append(
                        {
                            "address": addr,
                            "name": func_name,
                            "coverage": coverage_percent,
                            "color": color,
                        }
                    )

                visualization["coverage_heatmap"] = heatmap_data

            # 执行路径可视化
            if "execution_path" in coverage_data:
                path = coverage_data["execution_path"]

                # 处理执行路径数据，创建节点和边
                nodes = set()
                edges = []

                prev_func = None
                for entry in path:
                    func = entry.get("function", "")

                    if func and func != "unknown":
                        nodes.add(func)

                        if prev_func and prev_func != func:
                            edges.append({"source": prev_func, "target": func})

                        prev_func = func

                # 转换为可视化数据
                visualization["execution_path"] = {
                    "nodes": [{"id": node, "label": node} for node in nodes],
                    "edges": edges,
                }

            return visualization

        except Exception as e:
            logger.error(f"Error generating coverage visualization: {e}")
            return {}

    def _get_coverage_color(self, coverage_percent: float) -> str:
        """
        根据覆盖率百分比获取颜色

        Args:
            coverage_percent: 覆盖率百分比

        Returns:
            颜色代码
        """
        if coverage_percent >= 90:
            return "#4CAF50"  # 绿色
        if coverage_percent >= 70:
            return "#8BC34A"  # 浅绿色
        if coverage_percent >= 50:
            return "#FFEB3B"  # 黄色
        if coverage_percent >= 25:
            return "#FFC107"  # 琥珀色
        return "#F44336"  # 红色

    async def _analyze(self, *args: Any, **kwargs: Any) -> BaseAnalysisResult:
        """
        实现基本分析方法

        此方法实现了BaseAdapter._analyze方法，作为主要分析入口点。
        根据提供的分析类型，调用相应的专门分析方法。

        Args:
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            BaseAnalysisResult: 分析结果对象
        """
        # 获取分析参数
        binary_path = kwargs.get("binary_path", "")
        analysis_type = kwargs.get("analysis_type", "dynamic")
        options = kwargs.get("options", {})

        # 执行请求的分析类型
        if analysis_type == "memory":
            result = await self.analyze_memory(binary_path, options)
        elif analysis_type == "function_trace":
            result = await self.trace_functions(binary_path, options)
        elif analysis_type == "vulnerability_detection":
            result = await self.detect_vulnerabilities(binary_path, options)
        elif analysis_type == "apk":
            result = await self.analyze_apk(binary_path, options)
        elif analysis_type == "coverage":
            result = await self.analyze_coverage(binary_path, options)
        elif analysis_type == "behavior":
            result = await self.analyze_behavior(binary_path, options)
        else:  # 默认动态分析
            result = await self.analyze_binary(binary_path, options)

        # 创建分析结果对象
        analysis_result = BaseAnalysisResult(
            adapter_id=self.name,  # BaseAnalysisResult需要adapter_id，不是analyzer_id
            analysis_type=analysis_type,
            metadata=result,
        )

        return analysis_result

    async def _handle_error(
        self, message: str, exception: Optional[Exception] = None
    ) -> Dict[str, Any]:
        """
        处理和记录错误

        Args:
            message: 错误消息
            exception: 异常对象（如果有）

        Returns:
            错误信息字典
        """
        error_info = {"error": message, "time": time.time(), "session_id": self.session_id}

        if exception:
            error_info["exception"] = str(exception)
            if isinstance(exception, AutoGDBError):
                error_info["error_code"] = getattr(exception, "error_code", None)

            logger.error(f"{message}: {exception}")
            if self.debug_mode:
                logger.debug(traceback.format_exc())
        else:
            logger.error(message)

        return error_info

    async def _get_from_cache(
        self, binary_path: str, depth: str, analysis_type: str
    ) -> Optional[Dict[str, Any]]:
        """
        从缓存获取分析结果

        Args:
            binary_path: 二进制文件路径
            depth: 分析深度
            analysis_type: 分析类型

        Returns:
            缓存的分析结果，如果不存在则返回None
        """
        if not self.use_cache:
            return None

        try:
            # 获取二进制文件信息
            binary_mtime = os.path.getmtime(binary_path)
            binary_size = os.path.getsize(binary_path)

            # 计算缓存键
            cache_key = self._get_cache_key(binary_path, depth, analysis_type)
            cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

            # 检查缓存是否存在
            if os.path.exists(cache_file):
                # 检查缓存是否过期
                cache_mtime = os.path.getmtime(cache_file)
                if time.time() - cache_mtime > self.cache_ttl:
                    logger.debug(f"Cache expired (time) for {os.path.basename(binary_path)}")
                    return None

                # 读取缓存文件
                async with self.resource_lock.acquire(
                    resource_id=f"cache:{cache_file}",
                    resource_type=ResourceType.FILE,
                    mode=LockMode.SHARED,
                    timeout=5.0,
                ):
                    with open(cache_file, encoding="utf-8") as f:
                        result = json.load(f)

                    # 验证缓存是否有效
                    # 1. 检查二进制文件是否已更改
                    if "metadata" in result:
                        metadata = result["metadata"]
                        if "binary_mtime" in metadata and "binary_size" in metadata:
                            cached_mtime = metadata["binary_mtime"]
                            cached_size = metadata["binary_size"]

                            # 如果二进制文件已更改，缓存无效
                            if binary_mtime != cached_mtime or binary_size != cached_size:
                                logger.debug(
                                    f"Cache invalid (binary changed) for {os.path.basename(binary_path)}"
                                )
                                return None

                    # 2. 检查缓存版本
                    cache_version = result.get("cache_version", "1.0")
                    current_version = "1.1"  # 当前缓存版本
                    if cache_version != current_version:
                        logger.debug(
                            f"Cache invalid (version mismatch) for {os.path.basename(binary_path)}"
                        )
                        return None

                    # 缓存有效，记录缓存命中
                    logger.info(f"Cache hit for {os.path.basename(binary_path)} ({depth} analysis)")
                    return result

            logger.debug(f"Cache miss for {os.path.basename(binary_path)}")
            return None
        except Exception as e:
            logger.warning(f"Error reading from cache: {e}")
            return None

    async def _save_to_cache(
        self, binary_path: str, depth: str, analysis_type: str, result: Dict[str, Any]
    ) -> bool:
        """
        保存分析结果到缓存

        Args:
            binary_path: 二进制文件路径
            depth: 分析深度
            analysis_type: 分析类型
            result: 分析结果

        Returns:
            是否成功保存
        """
        if not self.use_cache:
            return False

        try:
            # 计算缓存键
            cache_key = self._get_cache_key(binary_path, depth, analysis_type)
            cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

            # 确保缓存目录存在
            os.makedirs(os.path.dirname(cache_file), exist_ok=True)

            # 准备要缓存的结果
            cache_result = result.copy()  # 创建副本，避免修改原始结果

            # 添加缓存元数据
            if "metadata" not in cache_result:
                cache_result["metadata"] = {}

            cache_result["metadata"].update(
                {
                    "binary_path": binary_path,
                    "binary_size": os.path.getsize(binary_path),
                    "binary_mtime": os.path.getmtime(binary_path),
                    "cache_time": time.time(),
                    "analysis_type": analysis_type,
                    "analysis_depth": depth,
                }
            )

            # 添加缓存版本
            cache_result["cache_version"] = "1.1"

            # 优化大型缓存以减少存储空间
            if "visualization" in cache_result and isinstance(cache_result["visualization"], dict):
                # 保留仅使用所选可视化格式的数据，节省空间
                viz_format = self.visualization_format
                viz_data = cache_result["visualization"]

                # 只保留所需格式的可视化数据
                if viz_format in ["d3", "plotly", "echarts"] and viz_format in viz_data:
                    cache_result["visualization"] = {viz_format: viz_data[viz_format]}

            # 写入缓存文件
            async with self.resource_lock.acquire(
                resource_id=f"cache:{cache_file}",
                resource_type=ResourceType.FILE,
                mode=LockMode.EXCLUSIVE,
                timeout=5.0,
            ):
                with open(cache_file, "w", encoding="utf-8") as f:
                    json.dump(cache_result, f, indent=2)

                logger.info(
                    f"Saved analysis result to cache: {os.path.basename(binary_path)} ({depth} analysis)"
                )
                return True
        except Exception as e:
            logger.warning(f"Error saving to cache: {e}")
            return False

    def _get_cache_key(self, binary_path: str, depth: str, analysis_type: str) -> str:
        """
        生成缓存键

        Args:
            binary_path: 二进制文件路径
            depth: 分析深度
            analysis_type: 分析类型

        Returns:
            缓存键
        """
        # 获取文件哈希
        file_hash = hashlib.sha256()
        with open(binary_path, "rb") as f:
            file_hash.update(f.read())

        # 使用哈希值、深度和分析类型作为键
        return f"{file_hash.hexdigest()}_{depth}_{analysis_type}"

    def _get_checkpoint_path(self, binary_path: str, analysis_type: str) -> str:
        """
        获取检查点路径

        Args:
            binary_path: 二进制文件路径
            analysis_type: 分析类型

        Returns:
            检查点路径
        """
        # 获取文件哈希
        file_hash = hashlib.sha256()
        with open(binary_path, "rb") as f:
            file_hash.update(f.read())

        # 创建检查点路径
        checkpoint_file = os.path.join(
            self.checkpoint_dir,
            f"{os.path.basename(binary_path)}_{file_hash.hexdigest()[:8]}_{analysis_type}.checkpoint",
        )

        return checkpoint_file

    async def _save_checkpoint(self, checkpoint_path: str, checkpoint_data: Any) -> bool:
        """
        保存检查点

        Args:
            checkpoint_path: 检查点路径
            checkpoint_data: 检查点数据

        Returns:
            是否成功保存
        """
        try:
            # 确保检查点目录存在
            os.makedirs(os.path.dirname(checkpoint_path), exist_ok=True)

            # 写入检查点文件
            async with self.resource_lock.acquire(
                resource_id=f"checkpoint:{checkpoint_path}",
                resource_type=ResourceType.FILE,
                mode=LockMode.EXCLUSIVE,
                timeout=5.0,
            ):
                with open(checkpoint_path, "wb") as f:
                    if isinstance(checkpoint_data, dict) or isinstance(checkpoint_data, list):
                        # 如果是字典或列表，转换为JSON
                        f.write(json.dumps(checkpoint_data).encode())
                    else:
                        # 否则直接写入
                        f.write(checkpoint_data)

                return True
        except Exception as e:
            logger.warning(f"Error saving checkpoint: {e}")
            return False

    async def _generate_visualization(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """
        生成可视化数据

        Args:
            result: 分析结果

        Returns:
            可视化数据
        """
        visualization = {}

        try:
            # 生成调用图可视化
            if "call_graph" in result:
                call_graph = result["call_graph"]

                # D3.js兼容的格式
                d3_format = {"nodes": [], "links": []}

                # 处理节点
                if "nodes" in call_graph:
                    for node in call_graph["nodes"]:
                        d3_node = {
                            "id": node.get("id", ""),
                            "name": node.get("name", node.get("id", "")),
                            "type": node.get("type", "function"),
                            "group": 1,  # 默认组
                            "value": node.get("value", 10),  # 节点大小
                            "details": node.get("details", {}),  # 节点详细信息
                        }

                        # 根据节点类型设置组和颜色
                        if "type" in node:
                            if node["type"] == "library":
                                d3_node["group"] = 2
                                d3_node["color"] = "#4285F4"  # 蓝色
                            elif node["type"] == "system":
                                d3_node["group"] = 3
                                d3_node["color"] = "#34A853"  # 绿色
                            elif node["type"] == "vulnerability":
                                d3_node["group"] = 4
                                d3_node["color"] = "#EA4335"  # 红色
                                # 漏洞节点加大值
                                d3_node["value"] = 16
                            elif node["type"] == "critical_path":
                                d3_node["group"] = 5
                                d3_node["color"] = "#FF5722"  # 橙色
                                d3_node["value"] = 14
                            else:
                                d3_node["color"] = "#FBBC05"  # 黄色

                        # 添加额外的可视化属性
                        # 如果有调用次数信息，使用它来调整节点大小
                        if "call_count" in node:
                            call_count = node.get("call_count", 1)
                            # 映射到10-30的范围
                            d3_node["value"] = max(10, min(30, 10 + call_count / 2))

                        # 如果有执行时间信息，添加到工具提示
                        if "execution_time" in node:
                            d3_node["details"]["execution_time"] = node["execution_time"]
                            # 使用执行时间影响节点的透明度
                            total_time = result.get("performance", {}).get("total_time", 0)
                            if total_time > 0:
                                relative_time = node["execution_time"] / total_time
                                d3_node["opacity"] = min(1.0, max(0.3, relative_time * 5))

                        d3_format["nodes"].append(d3_node)

                # 处理边
                if "edges" in call_graph:
                    for edge in call_graph["edges"]:
                        d3_link = {
                            "source": edge.get("from", edge.get("source", "")),
                            "target": edge.get("to", edge.get("target", "")),
                            "value": edge.get("weight", 1),
                            "details": edge.get("details", {}),
                        }

                        # 根据边的类型设置颜色
                        if "type" in edge:
                            if edge["type"] == "calls":
                                d3_link["color"] = "#4285F4"  # 蓝色
                            elif edge["type"] == "data_flow":
                                d3_link["color"] = "#34A853"  # 绿色
                            elif edge["type"] == "vulnerability":
                                d3_link["color"] = "#EA4335"  # 红色
                                d3_link["value"] = 3  # 加粗漏洞关联的边
                            elif edge["type"] == "critical_path":
                                d3_link["color"] = "#FF5722"  # 橙色
                                d3_link["value"] = 2.5  # 加粗关键路径

                        # 如果有调用次数信息，使用它来调整边的宽度
                        if "call_count" in edge:
                            call_count = edge.get("call_count", 1)
                            # 映射到1-5的范围
                            d3_link["value"] = max(1, min(5, 1 + call_count / 5))

                        d3_format["links"].append(d3_link)

                # 添加图布局算法配置
                d3_format["layout"] = {
                    "type": "force",  # 力导向图
                    "options": {
                        "width": 960,
                        "height": 600,
                        "charge": -300,
                        "linkDistance": 100,
                        "gravity": 0.1,
                    },
                }

                # 分析关键路径并特殊标记
                if "critical_path" in result:
                    d3_format["critical_path"] = result["critical_path"]

                visualization["call_graph"] = d3_format

            # 生成内存分析可视化
            if "memory_analysis" in result:
                memory_analysis = result["memory_analysis"]

                # 生成内存区域热图数据
                if "memory_regions" in memory_analysis:
                    regions = memory_analysis["memory_regions"]

                    # 转换为可视化格式
                    memory_map = []

                    # 分析内存活动热点
                    hotspots = {}
                    if "memory_access" in memory_analysis:
                        for access in memory_analysis["memory_access"]:
                            addr = access.get("address", "0x0")
                            count = access.get("count", 1)
                            hotspots[addr] = hotspots.get(addr, 0) + count

                    for region in regions:
                        # 基础区域数据
                        region_data = {
                            "address": region.get("start", "0x0"),
                            "end": region.get("end", "0x0"),
                            "size": int(region.get("size", 0)),
                            "permissions": region.get("perms", "---"),
                            "type": region.get("type", "unknown"),
                            "value": 1,  # 基本值
                            "details": {},
                        }

                        # 根据权限设置颜色
                        perms = region_data["permissions"]
                        if "r" in perms and "w" in perms and "x" in perms:
                            region_data["color"] = "#EA4335"  # rwx = 红色（危险）
                        elif "r" in perms and "x" in perms:
                            region_data["color"] = "#FBBC05"  # rx = 黄色
                        elif "r" in perms and "w" in perms:
                            region_data["color"] = "#4285F4"  # rw = 蓝色
                        elif "x" in perms:
                            region_data["color"] = "#DB4437"  # x = 橙色
                        else:
                            region_data["color"] = "#34A853"  # 其他 = 绿色

                        # 添加热点分析
                        region_start = (
                            int(region.get("start", "0x0"), 16)
                            if isinstance(region.get("start"), str)
                            else region.get("start", 0)
                        )
                        region_end = (
                            int(region.get("end", "0x0"), 16)
                            if isinstance(region.get("end"), str)
                            else region.get("end", 0)
                        )

                        # 计算该区域的热点值
                        heat_value = 0
                        for addr_str, count in hotspots.items():
                            addr = int(addr_str, 16) if isinstance(addr_str, str) else addr_str
                            if region_start <= addr < region_end:
                                heat_value += count

                        if heat_value > 0:
                            region_data["heat"] = heat_value
                            # 热点可视化值，限制在1-5范围内（使用log scale）
                            import math

                            region_data["heat_value"] = min(5, max(1, 1 + math.log10(heat_value)))
                            # 热点用色彩饱和度表示
                            intensity = min(255, max(100, int(100 + (heat_value * 155 / 1000))))
                            r, g, b = (
                                region_data["color"][1:3],
                                region_data["color"][3:5],
                                region_data["color"][5:7],
                            )
                            r, g, b = int(r, 16), int(g, 16), int(b, 16)
                            # 增加亮度
                            r = min(255, int(r * intensity / 100))
                            g = min(255, int(g * intensity / 100))
                            b = min(255, int(b * intensity / 100))
                            region_data["color"] = f"#{r:02x}{g:02x}{b:02x}"

                        # 检测敏感数据
                        if "sensitive_data" in memory_analysis:
                            for item in memory_analysis["sensitive_data"]:
                                addr = (
                                    int(item.get("address", "0x0"), 16)
                                    if isinstance(item.get("address"), str)
                                    else item.get("address", 0)
                                )
                                if region_start <= addr < region_end:
                                    if "sensitive" not in region_data:
                                        region_data["sensitive"] = []
                                    region_data["sensitive"].append(item)
                                    # 标记包含敏感数据的区域
                                    region_data["border"] = "#FF0000"
                                    region_data["border_width"] = 2

                        memory_map.append(region_data)

                    visualization["memory_map"] = memory_map

                    # 添加内存时间轴数据（如果有）
                    if "memory_timeline" in memory_analysis:
                        visualization["memory_timeline"] = memory_analysis["memory_timeline"]

                    # 添加内存使用统计
                    if "memory_stats" in memory_analysis:
                        visualization["memory_stats"] = memory_analysis["memory_stats"]
                    else:
                        # 计算基本统计
                        total_size = sum(
                            region["size"]
                            for region in regions
                            if isinstance(region.get("size"), (int, float))
                        )
                        rwx_size = sum(
                            region["size"]
                            for region in regions
                            if isinstance(region.get("size"), (int, float))
                            and "r" in region.get("perms", "")
                            and "w" in region.get("perms", "")
                            and "x" in region.get("perms", "")
                        )
                        rw_size = sum(
                            region["size"]
                            for region in regions
                            if isinstance(region.get("size"), (int, float))
                            and "r" in region.get("perms", "")
                            and "w" in region.get("perms", "")
                            and "x" not in region.get("perms", "")
                        )
                        rx_size = sum(
                            region["size"]
                            for region in regions
                            if isinstance(region.get("size"), (int, float))
                            and "r" in region.get("perms", "")
                            and "w" not in region.get("perms", "")
                            and "x" in region.get("perms", "")
                        )

                        visualization["memory_stats"] = {
                            "total_memory": total_size,
                            "rwx_memory": rwx_size,
                            "rw_memory": rw_size,
                            "rx_memory": rx_size,
                            "region_count": len(regions),
                        }

            # 生成漏洞可视化
            if "vulnerabilities" in result:
                vulnerabilities = result["vulnerabilities"]

                # 按严重性统计漏洞
                severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                for vuln in vulnerabilities:
                    severity = vuln.get("severity", "info").lower()
                    if severity in severity_counts:
                        severity_counts[severity] += 1

                # 生成饼图数据
                pie_data = []
                for severity, count in severity_counts.items():
                    if count > 0:
                        pie_data.append({"name": severity.capitalize(), "value": count})

                # 设置颜色
                colors = {
                    "Critical": "#C0392B",
                    "High": "#E74C3C",
                    "Medium": "#F39C12",
                    "Low": "#3498DB",
                    "Info": "#2ECC71",
                }

                # 增强的漏洞可视化
                vulnerability_chart = {
                    "summary": {"data": pie_data, "colors": colors},
                    "details": [],
                }

                # 按漏洞类型分组
                vuln_by_type = {}
                for vuln in vulnerabilities:
                    vuln_type = vuln.get("type", "other")
                    if vuln_type not in vuln_by_type:
                        vuln_by_type[vuln_type] = []
                    vuln_by_type[vuln_type].append(vuln)

                # 为每种漏洞类型创建柱状图
                for vuln_type, vulns in vuln_by_type.items():
                    # 按严重性分组
                    severity_data = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                    for vuln in vulns:
                        severity = vuln.get("severity", "info").lower()
                        if severity in severity_data:
                            severity_data[severity] += 1

                    # 创建柱状图数据
                    chart_data = []
                    for severity, count in severity_data.items():
                        if count > 0:
                            chart_data.append(
                                {
                                    "name": severity.capitalize(),
                                    "value": count,
                                    "color": colors.get(severity.capitalize(), "#CCCCCC"),
                                }
                            )

                    vulnerability_chart["details"].append(
                        {"type": vuln_type, "total": len(vulns), "data": chart_data}
                    )

                # 漏洞位置热图
                if "call_graph" in result and "nodes" in result["call_graph"]:
                    # 创建热图数据
                    heatmap_data = []
                    for vuln in vulnerabilities:
                        if "location" in vuln:
                            location = vuln["location"]
                            # 寻找对应的节点
                            for node in result["call_graph"]["nodes"]:
                                if node.get("id") == location or node.get("name") == location:
                                    heatmap_data.append(
                                        {
                                            "id": node.get("id"),
                                            "name": node.get("name"),
                                            "severity": vuln.get("severity", "info"),
                                            "type": vuln.get("type", "unknown"),
                                            "description": vuln.get("description", ""),
                                        }
                                    )

                    if heatmap_data:
                        vulnerability_chart["heatmap"] = heatmap_data

                visualization["vulnerability_chart"] = vulnerability_chart

                # 漏洞执行路径可视化
                if "execution_paths" in result:
                    visualization["vulnerability_paths"] = result["execution_paths"]

            # 生成性能分析可视化
            if "performance" in result:
                performance = result["performance"]

                # 性能时间线
                if "timeline" in performance:
                    visualization["performance_timeline"] = performance["timeline"]

                # 函数执行时间柱状图
                if "function_times" in performance:
                    function_times = performance["function_times"]

                    # 提取前20个最耗时的函数
                    sorted_functions = sorted(
                        function_times, key=lambda x: x.get("time", 0), reverse=True
                    )[:20]

                    performance_chart = {
                        "data": [
                            {
                                "name": func.get("name", "unknown"),
                                "value": func.get("time", 0),
                                "calls": func.get("calls", 1),
                                "avg_time": func.get("time", 0) / max(1, func.get("calls", 1)),
                            }
                            for func in sorted_functions
                        ],
                        "total_time": performance.get("total_time", 0),
                        "units": performance.get("time_unit", "ms"),
                    }

                    visualization["performance_chart"] = performance_chart

            # 生成控制流可视化
            if "control_flow" in result:
                control_flow = result["control_flow"]
                visualization["control_flow"] = control_flow

            # 安全评估可视化
            if "security_assessment" in result:
                security = result["security_assessment"]

                # 安全风险雷达图
                risk_data = {}

                # 从安全检查中提取数据
                if "security_checks" in security:
                    for check in security["security_checks"]:
                        check_name = check.get("name", "")
                        found = check.get("found", False)
                        risk = check.get("risk", "low")

                        # 根据风险级别分配数值
                        risk_value = 0
                        if found:
                            if risk == "critical":
                                risk_value = 5
                            elif risk == "high":
                                risk_value = 4
                            elif risk == "medium":
                                risk_value = 3
                            elif risk == "low":
                                risk_value = 2
                            else:
                                risk_value = 1

                        risk_data[check_name] = risk_value

                # 安全措施评分
                security_score = 0
                if "security_measures" in security:
                    for measure in security["security_measures"]:
                        status = measure.get("status", "")
                        if status == "enabled":
                            security_score += 1

                # 创建雷达图数据
                radar_data = [
                    {"axis": "缓冲区溢出", "value": risk_data.get("buffer_overflow", 0)},
                    {"axis": "格式化字符串", "value": risk_data.get("format_string", 0)},
                    {"axis": "命令注入", "value": risk_data.get("command_injection", 0)},
                    {"axis": "释放后使用", "value": risk_data.get("use_after_free", 0)},
                    {"axis": "整数溢出", "value": risk_data.get("integer_overflow", 0)},
                    {"axis": "内存泄漏", "value": risk_data.get("memory_leak", 0)},
                    {"axis": "竞争条件", "value": risk_data.get("race_condition", 0)},
                    {"axis": "输入验证", "value": risk_data.get("input_validation", 0)},
                    {"axis": "空指针", "value": risk_data.get("null_pointer", 0)},
                ]

                visualization["security_radar"] = {
                    "data": radar_data,
                    "max_value": 5,
                    "risk_level": security.get("risk_level", "low"),
                    "security_score": security_score,
                    "security_measures": security.get("security_measures", []),
                    "summary": security.get("summary", ""),
                }

            # AI分析可视化
            if "ai_analysis" in result:
                ai_analysis = result["ai_analysis"]

                # 安全评估热图
                if "security_assessment" in ai_analysis:
                    security_text = ai_analysis["security_assessment"]

                    # 提取关键词并创建词云数据
                    import re

                    words = re.findall(r"\b\w+\b", security_text.lower())

                    # 过滤常见词
                    common_words = {
                        "the",
                        "and",
                        "a",
                        "is",
                        "in",
                        "to",
                        "of",
                        "for",
                        "with",
                        "on",
                        "that",
                        "this",
                        "are",
                        "be",
                        "as",
                    }
                    filtered_words = [
                        word for word in words if word not in common_words and len(word) > 2
                    ]

                    # 计算词频
                    word_freq = {}
                    for word in filtered_words:
                        word_freq[word] = word_freq.get(word, 0) + 1

                    # 创建词云数据
                    wordcloud_data = [
                        {"text": word, "value": count}
                        for word, count in sorted(
                            word_freq.items(), key=lambda x: x[1], reverse=True
                        )[:50]
                    ]

                    # 添加词云
                    visualization["ai_wordcloud"] = wordcloud_data

                # 漏洞分析桑基图
                if "vulnerability_analysis" in ai_analysis and isinstance(
                    ai_analysis["vulnerability_analysis"], str
                ):
                    # 提取可能的漏洞链和因果关系
                    vuln_text = ai_analysis["vulnerability_analysis"]

                    # 提取关键词组
                    import re

                    causes = re.findall(
                        r"([\w\s]+)\s+(?:leads to|causes|results in|can cause)\s+([\w\s]+)",
                        vuln_text,
                    )

                    # 创建桑基图数据
                    if causes:
                        sankey_data = {"nodes": [], "links": []}

                        # 节点集合
                        nodes_set = set()

                        # 处理每个因果关系
                        for cause, effect in causes:
                            cause = cause.strip()
                            effect = effect.strip()

                            # 添加唯一节点
                            if cause not in nodes_set:
                                nodes_set.add(cause)
                                sankey_data["nodes"].append({"name": cause})

                            if effect not in nodes_set:
                                nodes_set.add(effect)
                                sankey_data["nodes"].append({"name": effect})

                            # 添加链接
                            cause_index = list(nodes_set).index(cause)
                            effect_index = list(nodes_set).index(effect)

                            sankey_data["links"].append(
                                {"source": cause_index, "target": effect_index, "value": 1}
                            )

                        visualization["vulnerability_flow"] = sankey_data

            # 根据可视化格式返回不同的数据
            if self.visualization_format == "d3":
                # 仅返回D3.js兼容的格式
                return visualization
            if self.visualization_format == "plotly":
                # 转换为Plotly兼容的格式
                plotly_data = {}

                # 调用图转换为Plotly网络图
                if "call_graph" in visualization:
                    nodes = visualization["call_graph"]["nodes"]
                    edges = visualization["call_graph"]["links"]

                    # 构建节点位置
                    node_positions = {}
                    for i, node in enumerate(nodes):
                        import math

                        angle = 2 * math.pi * i / len(nodes)
                        node_positions[node["id"]] = (math.cos(angle), math.sin(angle))

                    # 创建Plotly网络图
                    node_x = []
                    node_y = []
                    node_text = []
                    node_size = []
                    node_color = []

                    for node in nodes:
                        x, y = node_positions[node["id"]]
                        node_x.append(x)
                        node_y.append(y)
                        node_text.append(node["name"])
                        node_size.append(node.get("value", 10))
                        node_color.append(node.get("color", "#FBBC05"))

                    # 创建边
                    edge_x = []
                    edge_y = []
                    edge_color = []
                    edge_width = []

                    for edge in edges:
                        source_id = edge["source"]
                        target_id = edge["target"]

                        # 查找源节点和目标节点的坐标
                        source_x, source_y = node_positions.get(source_id, (0, 0))
                        target_x, target_y = node_positions.get(target_id, (0, 0))

                        edge_x.extend([source_x, target_x, None])
                        edge_y.extend([source_y, target_y, None])
                        edge_color.append(edge.get("color", "#9E9E9E"))
                        edge_width.append(edge.get("value", 1))

                    plotly_data["call_graph"] = {
                        "data": [
                            # 边
                            {
                                "type": "scatter",
                                "mode": "lines",
                                "x": edge_x,
                                "y": edge_y,
                                "line": {"color": "#9E9E9E", "width": 1},
                                "hoverinfo": "none",
                                "showlegend": False,
                            },
                            # 节点
                            {
                                "type": "scatter",
                                "mode": "markers",
                                "x": node_x,
                                "y": node_y,
                                "text": node_text,
                                "marker": {
                                    "size": node_size,
                                    "color": node_color,
                                    "line": {"width": 1, "color": "#888"},
                                },
                                "hoverinfo": "text",
                                "showlegend": False,
                            },
                        ],
                        "layout": {
                            "title": "函数调用关系图",
                            "showlegend": False,
                            "hovermode": "closest",
                            "margin": {"l": 50, "r": 50, "b": 50, "t": 50},
                            "xaxis": {
                                "showgrid": False,
                                "zeroline": False,
                                "showticklabels": False,
                            },
                            "yaxis": {
                                "showgrid": False,
                                "zeroline": False,
                                "showticklabels": False,
                            },
                            "width": 800,
                            "height": 600,
                        },
                    }

                # 漏洞图转换为Plotly饼图
                if "vulnerability_chart" in visualization:
                    vuln_chart = visualization["vulnerability_chart"]

                    if "summary" in vuln_chart and "data" in vuln_chart["summary"]:
                        plotly_data["vulnerability_chart"] = {
                            "data": [
                                {
                                    "type": "pie",
                                    "labels": [
                                        item["name"] for item in vuln_chart["summary"]["data"]
                                    ],
                                    "values": [
                                        item["value"] for item in vuln_chart["summary"]["data"]
                                    ],
                                    "marker": {
                                        "colors": [
                                            vuln_chart["summary"]["colors"].get(
                                                item["name"], "#CCCCCC"
                                            )
                                            for item in vuln_chart["summary"]["data"]
                                        ]
                                    },
                                }
                            ],
                            "layout": {"title": "按严重性分析漏洞", "height": 500, "width": 700},
                        }

                    # 添加漏洞类型柱状图
                    if "details" in vuln_chart:
                        vuln_types = []
                        critical_values = []
                        high_values = []
                        medium_values = []
                        low_values = []

                        for detail in vuln_chart["details"]:
                            vuln_types.append(detail["type"])

                            # 查找不同严重性的值
                            critical_val = 0
                            high_val = 0
                            medium_val = 0
                            low_val = 0

                            for item in detail["data"]:
                                if item["name"] == "Critical":
                                    critical_val = item["value"]
                                elif item["name"] == "High":
                                    high_val = item["value"]
                                elif item["name"] == "Medium":
                                    medium_val = item["value"]
                                elif item["name"] == "Low":
                                    low_val = item["value"]

                            critical_values.append(critical_val)
                            high_values.append(high_val)
                            medium_values.append(medium_val)
                            low_values.append(low_val)

                        plotly_data["vulnerability_types"] = {
                            "data": [
                                {
                                    "type": "bar",
                                    "x": vuln_types,
                                    "y": critical_values,
                                    "name": "严重",
                                    "marker": {"color": "#C0392B"},
                                },
                                {
                                    "type": "bar",
                                    "x": vuln_types,
                                    "y": high_values,
                                    "name": "高危",
                                    "marker": {"color": "#E74C3C"},
                                },
                                {
                                    "type": "bar",
                                    "x": vuln_types,
                                    "y": medium_values,
                                    "name": "中危",
                                    "marker": {"color": "#F39C12"},
                                },
                                {
                                    "type": "bar",
                                    "x": vuln_types,
                                    "y": low_values,
                                    "name": "低危",
                                    "marker": {"color": "#3498DB"},
                                },
                            ],
                            "layout": {
                                "title": "漏洞类型分布",
                                "barmode": "stack",
                                "xaxis": {"title": "漏洞类型"},
                                "yaxis": {"title": "漏洞数量"},
                            },
                        }

                # 内存热图
                if "memory_map" in visualization:
                    memory_regions = visualization["memory_map"]

                    # 创建热图数据
                    region_text = []
                    region_colors = []
                    region_sizes = []

                    for region in memory_regions:
                        region_text.append(
                            f"地址: {region['address']} - {region['end']}<br>"
                            f"大小: {region['size']} 字节<br>"
                            f"权限: {region['permissions']}<br>"
                            f"类型: {region['type']}"
                        )
                        region_colors.append(region.get("color", "#CCCCCC"))
                        region_sizes.append(region.get("size", 0))

                    # 转换为Plotly热图
                    if region_sizes and region_colors and region_text:
                        size_log = []
                        for size in region_sizes:
                            import math

                            # 使用对数缩放，避免极端值
                            size_log.append(math.log(max(1, size), 10))

                        plotly_data["memory_heatmap"] = {
                            "data": [
                                {
                                    "type": "heatmap",
                                    "z": [size_log],
                                    "text": [region_text],
                                    "colorscale": [],  # 自定义颜色
                                    "showscale": False,
                                    "hoverinfo": "text",
                                }
                            ],
                            "layout": {
                                "title": "内存区域分析",
                                "height": 300,
                                "margin": {"l": 50, "r": 50, "b": 100, "t": 50},
                                "xaxis": {"showticklabels": False},
                                "yaxis": {"showticklabels": False},
                            },
                        }

                # 性能分析
                if "performance_chart" in visualization:
                    perf_chart = visualization["performance_chart"]

                    function_names = [item["name"] for item in perf_chart["data"]]
                    execution_times = [item["value"] for item in perf_chart["data"]]
                    call_counts = [item["calls"] for item in perf_chart["data"]]

                    plotly_data["performance_chart"] = {
                        "data": [
                            {
                                "type": "bar",
                                "x": function_names,
                                "y": execution_times,
                                "name": "执行时间",
                                "marker": {"color": "#2980B9"},
                            }
                        ],
                        "layout": {
                            "title": "函数执行时间分析",
                            "xaxis": {"title": "函数"},
                            "yaxis": {"title": f"执行时间 ({perf_chart.get('units', 'ms')})"},
                        },
                    }

                    # 添加每次调用的平均时间
                    avg_times = [
                        item["value"] / max(1, item["calls"]) for item in perf_chart["data"]
                    ]

                    plotly_data["performance_avg_chart"] = {
                        "data": [
                            {
                                "type": "bar",
                                "x": function_names,
                                "y": avg_times,
                                "name": "平均执行时间",
                                "marker": {"color": "#2ECC71"},
                            }
                        ],
                        "layout": {
                            "title": "函数平均执行时间",
                            "xaxis": {"title": "函数"},
                            "yaxis": {"title": f"平均执行时间 ({perf_chart.get('units', 'ms')})"},
                        },
                    }

                # 安全雷达图
                if "security_radar" in visualization:
                    radar = visualization["security_radar"]

                    axes = [item["axis"] for item in radar["data"]]
                    values = [item["value"] for item in radar["data"]]

                    # 闭合雷达图
                    axes.append(axes[0])
                    values.append(values[0])

                    plotly_data["security_radar"] = {
                        "data": [
                            {
                                "type": "scatterpolar",
                                "r": values,
                                "theta": axes,
                                "fill": "toself",
                                "name": "安全风险",
                            }
                        ],
                        "layout": {
                            "title": "安全风险评估",
                            "polar": {
                                "radialaxis": {"visible": True, "range": [0, radar["max_value"]]}
                            },
                        },
                    }

                return plotly_data

            # 图表库格式
            if self.visualization_format == "echarts":
                # 转换为ECharts兼容的格式
                echarts_data = {}

                # 调用图
                if "call_graph" in visualization:
                    echarts_data["call_graph"] = {
                        "type": "graph",
                        "layout": "force",
                        "data": [
                            {
                                "id": node["id"],
                                "name": node["name"],
                                "symbolSize": node.get("value", 10),
                                "category": node.get("group", 0),
                                "itemStyle": {"color": node.get("color", "#FBBC05")},
                            }
                            for node in visualization["call_graph"]["nodes"]
                        ],
                        "links": [
                            {
                                "source": link["source"],
                                "target": link["target"],
                                "lineStyle": {
                                    "width": link.get("value", 1),
                                    "color": link.get("color", "#9E9E9E"),
                                },
                            }
                            for link in visualization["call_graph"]["links"]
                        ],
                        "categories": [
                            {"name": "函数"},
                            {"name": "库"},
                            {"name": "系统"},
                            {"name": "漏洞"},
                            {"name": "关键路径"},
                        ],
                        "options": {
                            "title": {"text": "函数调用关系图"},
                            "tooltip": {},
                            "legend": [{"data": ["函数", "库", "系统", "漏洞", "关键路径"]}],
                            "series": [],
                        },
                    }

                # 漏洞饼图
                if (
                    "vulnerability_chart" in visualization
                    and "summary" in visualization["vulnerability_chart"]
                ):
                    vuln_chart = visualization["vulnerability_chart"]["summary"]

                    echarts_data["vulnerability_pie"] = {
                        "type": "pie",
                        "data": [
                            {
                                "name": item["name"],
                                "value": item["value"],
                                "itemStyle": {
                                    "color": vuln_chart["colors"].get(item["name"], "#CCCCCC")
                                },
                            }
                            for item in vuln_chart["data"]
                        ],
                        "options": {
                            "title": {"text": "漏洞严重性分布"},
                            "tooltip": {},
                            "series": [],
                        },
                    }

                return echarts_data
            # 默认返回通用JSON格式
            return visualization
        except Exception as e:
            logger.warning(f"Error generating visualization: {e}")
            return {}

    async def cleanup_cache(self, max_age: int = None, max_size_mb: int = None) -> int:
        """
        清理过期的缓存条目并控制缓存大小

        Args:
            max_age: 缓存最大年龄（秒），如果不指定则使用 self.cache_ttl
            max_size_mb: 缓存目录的最大大小（MB），超过此大小将删除最旧的缓存

        Returns:
            删除的缓存条目数量
        """
        if not self.use_cache:
            return 0

        max_age = max_age or self.cache_ttl
        deleted_count = 0
        now = time.time()

        try:
            logger.info("开始清理缓存...")

            # 收集缓存文件信息
            cache_files = []
            total_size = 0

            for root, _, files in os.walk(self.cache_dir):
                for file in files:
                    if file.endswith(".json"):
                        file_path = os.path.join(root, file)
                        file_stat = os.stat(file_path)
                        file_size = file_stat.st_size
                        file_mtime = file_stat.st_mtime

                        cache_files.append(
                            {"path": file_path, "size": file_size, "mtime": file_mtime}
                        )

                        total_size += file_size

            # 删除过期的缓存
            for cache_file in cache_files[:]:
                if now - cache_file["mtime"] > max_age:
                    try:
                        os.remove(cache_file["path"])
                        cache_files.remove(cache_file)
                        deleted_count += 1
                        logger.debug(f"删除过期缓存: {os.path.basename(cache_file['path'])}")
                    except OSError as e:
                        logger.warning(f"无法删除缓存文件 {cache_file['path']}: {e}")

            # 如果指定了最大大小，删除老旧的缓存文件直到达到大小限制
            if max_size_mb is not None:
                max_size_bytes = max_size_mb * 1024 * 1024

                # 重新计算当前大小（排除已删除的过期文件）
                current_size = sum(file["size"] for file in cache_files)

                if current_size > max_size_bytes:
                    # 按最后修改时间排序（最旧的先删除）
                    cache_files.sort(key=lambda x: x["mtime"])

                    # 删除直到低于最大大小
                    for cache_file in cache_files:
                        if current_size <= max_size_bytes:
                            break

                        try:
                            os.remove(cache_file["path"])
                            current_size -= cache_file["size"]
                            deleted_count += 1
                            logger.debug(
                                f"删除旧缓存以控制大小: {os.path.basename(cache_file['path'])}"
                            )
                        except OSError as e:
                            logger.warning(f"无法删除缓存文件 {cache_file['path']}: {e}")

            logger.info(f"缓存清理完成，删除了 {deleted_count} 个缓存文件")
            return deleted_count

        except Exception as e:
            logger.error(f"缓存清理出错: {e}")
            return deleted_count

    async def close(self) -> None:
        """
        关闭适配器并释放资源

        Returns:
            None
        """
        logger.info(f"Closing AutoGDB adapter: {self.session_id}")

        try:
            # 关闭引擎
            if self.engine:
                await self.engine.close()
                self.engine = None

            # 释放所有资源锁
            if self.resource_lock:
                await self.resource_lock.release_all()

            # 清理会话数据
            self._active_sessions.clear()

            # 清理过期缓存
            if self.use_cache:
                # 异步执行缓存清理，不等待完成
                asyncio.create_task(self.cleanup_cache(max_size_mb=500))  # 限制缓存大小为500MB

            logger.info(f"AutoGDB adapter closed: {self.session_id}")
        except Exception as e:
            logger.error(f"Error closing AutoGDB adapter: {e}")
            if self.debug_mode:
                logger.debug(traceback.format_exc())


# 注册适配器 - 如果使用适配器工厂
try:
    from src.core.adapters.adapter_factory import AdapterFactory

    AdapterFactory.register_adapter("dynamic_analysis", "autogdb", AutoGDBAdapter)
except ImportError:
    logger.debug("AdapterFactory not available, skipping adapter registration")
