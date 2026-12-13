#!/usr/bin/env python3

"""
AutoGDB引擎模块 - 提供核心自动化GDB分析功能

此模块实现了AutoGDB引擎的核心功能，整合GDB调试、Android分析和AI增强分析能力，
为APK和二进制文件提供全面的动态安全分析。
"""

import asyncio
import json
import logging
import os
import shutil
import sys
import tempfile
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple, Union

from .ai_analyzer import AIAnalyzer
from .android_debugger import AndroidDebugger

# 导入自定义模块
from .gdb_wrapper import GDBWrapper


logger = logging.getLogger(__name__)


class AutoGDBEngine:
    """AutoGDB引擎，整合GDB调试、Android分析和AI能力"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化AutoGDB引擎

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.engine_id = str(uuid.uuid4())[:8]
        self.temp_dirs = []
        self.temp_files = []
        self.enable_ai = self.config.get("enable_ai_analysis", True)
        self.api_timeout = self.config.get("api_timeout", 30)
        self.debug = self.config.get("debug", False)

        # 日志设置
        if self.debug:
            logging.getLogger(__name__).setLevel(logging.DEBUG)

        logger.info(f"初始化AutoGDB引擎，ID: {self.engine_id}")

    def _get_current_time(self) -> str:
        """获取当前时间字符串

        Returns:
            时间字符串
        """
        return time.strftime("%Y-%m-%d %H:%M:%S")

    async def _create_temp_dir(self) -> str:
        """创建临时目录

        Returns:
            临时目录路径
        """
        temp_dir = tempfile.mkdtemp(prefix="autogdb_")
        self.temp_dirs.append(temp_dir)
        logger.debug(f"创建临时目录: {temp_dir}")
        return temp_dir

    async def _create_temp_file(self, prefix: str = "autogdb_", suffix: str = "") -> str:
        """创建临时文件

        Args:
            prefix: 文件前缀
            suffix: 文件后缀

        Returns:
            临时文件路径
        """
        fd, temp_file = tempfile.mkstemp(prefix=prefix, suffix=suffix)
        os.close(fd)
        self.temp_files.append(temp_file)
        logger.debug(f"创建临时文件: {temp_file}")
        return temp_file

    async def _cleanup_resources(self) -> None:
        """清理资源"""
        # 清理临时文件
        for temp_file in self.temp_files:
            try:
                if os.path.exists(temp_file):
                    os.unlink(temp_file)
                    logger.debug(f"删除临时文件: {temp_file}")
            except Exception as e:
                logger.warning(f"删除临时文件时出错: {e}")

        # 清理临时目录
        for temp_dir in self.temp_dirs:
            try:
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir)
                    logger.debug(f"删除临时目录: {temp_dir}")
            except Exception as e:
                logger.warning(f"删除临时目录时出错: {e}")

        # 重置列表
        self.temp_files = []
        self.temp_dirs = []

    async def analyze_binary(
        self, binary_path: str, options: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """分析二进制文件

        Args:
            binary_path: 二进制文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        if not os.path.exists(binary_path):
            logger.error(f"二进制文件不存在: {binary_path}")
            return {"error": "文件不存在"}

        logger.info(f"开始分析二进制文件: {binary_path}")

        analysis_id = str(uuid.uuid4())[:12]
        start_time = time.time()

        try:
            # 初始化GDB包装器
            gdb = GDBWrapper(
                config={
                    "command_timeout": options.get("command_timeout", 60),
                    "init_commands": options.get("init_commands", []),
                }
            )

            # 启动GDB
            await gdb.start()

            # 加载二进制文件
            if not await gdb.attach(binary_path=binary_path):
                logger.error(f"加载二进制文件失败: {binary_path}")
                await gdb.close()
                return {"error": "加载二进制文件失败"}

            # 收集基本信息
            info_output = await gdb.execute_command("info file")

            # 获取内存映射
            memory_maps = await gdb.get_memory_info()

            # 获取架构信息
            arch_output = await gdb.execute_command("show architecture")
            architecture = "unknown"
            if "currently" in arch_output:
                architecture = arch_output.split("currently")[1].strip().split()[0]

            # 收集函数信息
            functions = []
            functions_output = await gdb.execute_command("info functions")

            # 简单解析函数列表
            import re

            func_pattern = r"^([0-9a-fx]+)\s+([^\s]+)$"
            for line in functions_output.splitlines():
                match = re.search(func_pattern, line)
                if match:
                    addr = match.group(1)
                    name = match.group(2)
                    functions.append({"address": addr, "name": name})

            # 准备结果
            result = {
                "file_path": binary_path,
                "file_type": "binary",
                "architecture": architecture,
                "analysis_time": self._get_current_time(),
                "memory_maps": memory_maps,
                "functions": functions[:100],  # 限制数量
                "analysis_id": analysis_id,
            }

            # 如果启用AI分析，进行增强分析
            if self.enable_ai:
                try:
                    # 初始化AI分析器
                    ai_analyzer = AIAnalyzer(
                        config={
                            "provider": options.get("ai_provider", "openai"),
                            "model": options.get("ai_model", "gpt-4-turbo"),
                            "temperature": options.get("ai_temperature", 0.0),
                            "use_cache": options.get("use_ai_cache", True),
                        }
                    )

                    # 执行AI分析
                    ai_result = await ai_analyzer.analyze_binary(result)

                    # 合并结果
                    result["ai_analysis"] = ai_result
                    logger.info(f"AI分析完成: {ai_result.get('risk_level', '未知')} 风险级别")
                except Exception as e:
                    logger.error(f"AI分析失败: {e}")
                    result["ai_analysis_error"] = str(e)

            # 关闭GDB
            await gdb.close()

            # 添加性能信息
            result["performance"] = {"total_time_ms": int((time.time() - start_time) * 1000)}

            logger.info(f"二进制分析完成，用时: {result['performance']['total_time_ms']}ms")
            return result
        except Exception as e:
            logger.error(f"分析二进制文件时出错: {e}")
            return {"error": str(e), "analysis_id": analysis_id}
        finally:
            # 清理资源
            await self._cleanup_resources()

    async def analyze_memory(
        self, binary_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """分析二进制文件的内存使用情况

        此方法提供了全面的内存分析功能，包括：
        - 堆内存分析：检测堆块、内存泄漏和堆损坏
        - 栈内存分析：分析栈帧和局部变量
        - 敏感数据扫描：在内存中查找潜在的敏感信息
        - 内存安全检查：检测指针问题、缓冲区溢出等

        Args:
            binary_path: 二进制文件路径
            options: 分析选项，可包含以下键：
                - scan_heap: 是否扫描堆内存 (默认为True)
                - scan_stack: 是否扫描栈内存 (默认为True)
                - pattern_search: 是否进行敏感数据模式搜索 (默认为True)
                - analyze_allocations: 是否分析内存分配/释放 (默认为True)
                - security_check: 是否执行安全检查 (默认为True)
                - timeout: 分析超时时间（秒）(默认为120)

        Returns:
            内存分析结果字典
        """
        options = options or {}

        if not os.path.exists(binary_path):
            logger.error(f"二进制文件不存在: {binary_path}")
            return {"error": "文件不存在"}

        logger.info(f"开始内存分析: {binary_path}")

        analysis_id = str(uuid.uuid4())[:12]
        start_time = time.time()

        try:
            # 如果GDB未初始化，先初始化
            if not hasattr(self, "gdb_wrapper") or not self.gdb_wrapper:
                # 初始化GDB包装器
                self.gdb_wrapper = GDBWrapper(
                    config={
                        "command_timeout": options.get("command_timeout", 60),
                        "init_commands": options.get("init_commands", []),
                    }
                )

                # 启动GDB
                await self.gdb_wrapper.start()

            # 如果未加载二进制文件，先加载
            if not self.gdb_wrapper.is_attached:
                if not await self.gdb_wrapper.attach(binary_path=binary_path):
                    logger.error(f"加载二进制文件失败: {binary_path}")
                    return {"error": "加载二进制文件失败", "analysis_id": analysis_id}

            # 导入内存分析器模块
            from .memory_analyzer import MemoryAnalyzer

            # 创建内存分析器实例
            memory_analyzer = MemoryAnalyzer(
                gdb_wrapper=self.gdb_wrapper,
                config={
                    "scan_heap": options.get("scan_heap", True),
                    "scan_stack": options.get("scan_stack", True),
                    "pattern_search": options.get("pattern_search", True),
                    "analyze_allocations": options.get("analyze_allocations", True),
                    "security_check": options.get("security_check", True),
                    "timeout": options.get("timeout", 120),
                },
            )

            # 执行内存分析
            memory_analysis_result = await memory_analyzer.analyze_memory(binary_path)

            # 处理基本结果
            result = {
                "session_id": self.engine_id,
                "binary_path": binary_path,
                "analysis_time": self._get_current_time(),
                "analyzer": "AutoGDBEngine.MemoryAnalyzer",
                "analysis_id": analysis_id,
                "memory_analysis": memory_analysis_result,
            }

            # 如果启用AI分析，进行增强分析
            if self.enable_ai and "ai_service" in locals():
                try:
                    # 初始化AI分析器
                    ai_analyzer = AIAnalyzer(
                        config={
                            "provider": options.get("ai_provider", "openai"),
                            "model": options.get("ai_model", "gpt-4-turbo"),
                            "temperature": options.get("ai_temperature", 0.0),
                            "use_cache": options.get("use_ai_cache", True),
                        }
                    )

                    # 创建内存分析提示
                    memory_prompt = f"""
                    分析以下内存分析结果，提供深入的安全评估和内存使用分析：

                    文件信息:
                    - 文件名: {os.path.basename(binary_path)}

                    安全特性:
                    {json.dumps(memory_analysis_result.get("security_features", {}), indent=2, ensure_ascii=False)}

                    内存问题:
                    {json.dumps(memory_analysis_result.get("memory_issues", []), indent=2, ensure_ascii=False)}

                    敏感数据:
                    {json.dumps(memory_analysis_result.get("sensitive_data", []), indent=2, ensure_ascii=False)}

                    堆分析:
                    {json.dumps(memory_analysis_result.get("heap_analysis", {}).get("statistics", {}), indent=2, ensure_ascii=False)}

                    栈分析:
                    {json.dumps(memory_analysis_result.get("stack_analysis", {}).get("patterns", []), indent=2, ensure_ascii=False)}

                    请提供以下分析结果:
                    1. 内存安全评估：基于内存分析结果的整体安全性评估
                    2. 内存问题分析：对发现的内存问题进行深入分析，包括潜在影响和修复建议
                    3. 资源使用评估：对程序内存资源使用情况的评估和优化建议
                    4. 敏感数据风险：对内存中敏感数据的风险评估
                    5. 整体风险级别：对内存安全的整体评估（低、中、高、严重）

                    以JSON格式返回，包含以下字段：memory_safety_assessment, memory_issues_analysis, resource_usage_assessment, sensitive_data_risk, risk_level, recommendations
                    """

                    # 执行AI分析
                    ai_result = await ai_analyzer.generate_analysis(memory_prompt)

                    # 合并结果
                    result["ai_analysis"] = ai_result
                    logger.info(f"AI内存分析完成: {ai_result.get('risk_level', '未知')} 风险级别")
                except Exception as e:
                    logger.error(f"AI内存分析失败: {e}")
                    result["ai_analysis_error"] = str(e)

            # 添加性能信息
            result["performance"] = {"total_time_ms": int((time.time() - start_time) * 1000)}

            logger.info(f"内存分析完成，用时: {result['performance']['total_time_ms']}ms")
            return result
        except Exception as e:
            logger.error(f"内存分析时出错: {e}")
            return {"error": str(e), "analysis_id": analysis_id}

    async def analyze_apk(self, apk_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """分析APK文件

        Args:
            apk_path: APK文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        if not os.path.exists(apk_path):
            logger.error(f"APK文件不存在: {apk_path}")
            return {"error": "文件不存在"}

        logger.info(f"开始分析APK文件: {apk_path}")

        analysis_id = str(uuid.uuid4())[:12]
        start_time = time.time()
        temp_dir = None

        try:
            # 初始化Android调试器
            android_debugger = AndroidDebugger(
                config={
                    "adb_path": options.get("adb_path"),
                    "apktool_path": options.get("apktool_path"),
                    "remote_port": options.get("remote_port", 8888),
                }
            )

            # 分析APK文件
            apk_info = await android_debugger.analyze_apk(apk_path)

            if not apk_info:
                logger.error(f"分析APK失败: {apk_path}")
                return {"error": "分析APK失败"}

            # 保存临时目录
            temp_dir = apk_info.get("temp_dir")
            if temp_dir:
                self.temp_dirs.append(temp_dir)

            # 准备基本结果
            result = {
                "file_path": apk_path,
                "file_type": "apk",
                "package_name": apk_info.get("package_name"),
                "main_activity": apk_info.get("main_activity"),
                "architecture": apk_info.get("architecture"),
                "analysis_time": self._get_current_time(),
                "manifest": apk_info.get("manifest", {}),
                "analysis_id": analysis_id,
            }

            # 检查是否执行动态分析
            if options.get("dynamic_analysis", False):
                # 检查设备连接
                device_available = await android_debugger.check_device()

                if device_available:
                    logger.info("设备连接正常，开始动态分析")

                    # 启动应用
                    app_started = await android_debugger.start_app()

                    if app_started:
                        # 设置调试环境
                        debug_setup = await android_debugger.setup_debug()

                        if debug_setup:
                            # 连接调试器
                            connected = await android_debugger.connect_debugger()

                            if connected:
                                # 分析运行时
                                runtime_info = await android_debugger.analyze_runtime()
                                result["runtime_analysis"] = runtime_info

                                logger.info("动态分析完成")
                            else:
                                logger.warning("连接调试器失败")
                        else:
                            logger.warning("设置调试环境失败")
                    else:
                        logger.warning("启动应用失败")
                else:
                    logger.warning("设备不可用，跳过动态分析")

            # 如果启用AI分析，进行增强分析
            if self.enable_ai:
                try:
                    # 初始化AI分析器
                    ai_analyzer = AIAnalyzer(
                        config={
                            "provider": options.get("ai_provider", "openai"),
                            "model": options.get("ai_model", "gpt-4-turbo"),
                            "temperature": options.get("ai_temperature", 0.0),
                            "use_cache": options.get("use_ai_cache", True),
                        }
                    )

                    # 执行AI分析
                    ai_result = await ai_analyzer.analyze_apk(result)

                    # 合并结果
                    result["ai_analysis"] = ai_result
                    logger.info(f"AI分析完成: {ai_result.get('risk_level', '未知')} 风险级别")
                except Exception as e:
                    logger.error(f"AI分析失败: {e}")
                    result["ai_analysis_error"] = str(e)

            # 添加性能信息
            result["performance"] = {"total_time_ms": int((time.time() - start_time) * 1000)}

            logger.info(f"APK分析完成，用时: {result['performance']['total_time_ms']}ms")
            return result
        except Exception as e:
            logger.error(f"分析APK文件时出错: {e}")
            return {"error": str(e), "analysis_id": analysis_id}
        finally:
            # 关闭调试器
            if "android_debugger" in locals():
                await android_debugger.close()

            # 清理资源
            await self._cleanup_resources()

    async def analyze_behavior(self, binary_path: str, **kwargs: Any) -> Dict[str, Any]:
        """
        分析二进制文件的行为特征

        监控程序的运行时行为，包括函数调用、系统调用、文件操作和网络通信等。

        Args:
            binary_path: 二进制文件路径
            **kwargs: 附加参数，可选：
                - function_patterns: 要跟踪的函数名模式列表
                - trace_syscalls: 是否跟踪系统调用
                - args: 命令行参数列表
                - env: 环境变量字典
                - execution_timeout: 执行超时时间(秒)

        Returns:
            行为分析结果
        """
        # 获取参数
        function_patterns = kwargs.get("function_patterns")
        trace_syscalls = kwargs.get("trace_syscalls", True)
        args = kwargs.get("args", [])
        env = kwargs.get("env", {})
        timeout = kwargs.get("execution_timeout", 60)

        # 确保GDB包装器已初始化
        if not hasattr(self, "gdb_wrapper") or self.gdb_wrapper is None:
            self.gdb_wrapper = GDBWrapper(config={"timeout": self.api_timeout, "debug": self.debug})

        # 加载二进制文件
        if not await self.gdb_wrapper.load_binary(binary_path):
            return {"error": "Failed to load binary"}

        # 创建行为分析器
        from .behavior_analyzer import BehaviorAnalyzer

        behavior_analyzer = BehaviorAnalyzer(
            gdb_wrapper=self.gdb_wrapper, session_id=self.engine_id
        )

        # 初始化分析器
        initialized = await behavior_analyzer.initialize(binary_path)
        if not initialized:
            return {"error": "Failed to initialize behavior analyzer"}

        # 设置跟踪
        tracing_setup = await behavior_analyzer.setup_tracing(
            function_patterns=function_patterns, trace_syscalls=trace_syscalls
        )

        if not tracing_setup:
            return {"error": "Failed to set up behavior tracing"}

        # 执行行为分析
        behavior_result = await behavior_analyzer.run_analysis(arguments=args, timeout=timeout)

        return behavior_result

    async def analyze(
        self, file_path: str, file_type: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """执行完整分析流程

        Args:
            file_path: 文件路径
            file_type: 文件类型 (binary, apk)
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": "文件不存在"}

        # 检查是否请求特定分析类型
        analysis_type = options.get("analysis_type", "")

        # 处理特定分析类型请求
        if analysis_type == "behavior":
            return await self.analyze_behavior(file_path, **options)

        # 根据文件类型选择分析方法
        if file_type.lower() == "apk":
            return await self.analyze_apk(file_path, options)
        return await self.analyze_binary(file_path, options)

    async def close(self) -> None:
        """关闭引擎并清理资源"""
        await self._cleanup_resources()
        logger.info("AutoGDB引擎已关闭")

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出"""
        await self.close()
