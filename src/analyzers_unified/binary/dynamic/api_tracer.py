#!/usr/bin/env python3

"""
API调用跟踪和分析模块

此模块实现对二进制程序运行时API调用的跟踪和行为分析功能。
可以监控和记录API调用序列、参数和返回值，并基于调用模式识别恶意行为。
与library_loader.py配合使用，通过调用拦截提供详细的运行时行为分析。

作者: Claude
日期: 2025-04-12
"""

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .dynamic_analyzer_base import (
    ApiCall,
    DynamicAnalysisContext,
    DynamicAnalysisResult,
    DynamicApiCall,
    ExecutionMode,
    ExecutionState,
)
from .library_loader import APIHookType, DynamicLinker, Library, LibraryManager


logger = logging.getLogger("binary_analysis.dynamic.api_tracer")


class ApiCategory(Enum):
    """API调用类别枚举"""

    FILE_IO = auto()  # 文件输入输出
    NETWORK = auto()  # 网络操作
    PROCESS = auto()  # 进程管理
    MEMORY = auto()  # 内存操作
    REGISTRY = auto()  # 注册表操作
    CRYPTO = auto()  # 加密相关
    DYNAMIC_LOADING = auto()  # 动态加载
    SYSTEM = auto()  # 系统函数
    ANTI_ANALYSIS = auto()  # 反分析
    UNKNOWN = auto()  # 未知类别


class RiskLevel(Enum):
    """风险级别枚举"""

    SAFE = auto()  # 安全
    LOW = auto()  # 低风险
    MEDIUM = auto()  # 中等风险
    HIGH = auto()  # 高风险
    CRITICAL = auto()  # 严重风险


@dataclass
class ApiSignature:
    """API特征描述"""

    name: str  # API名称
    module: str  # 模块名称
    category: ApiCategory  # API类别
    risk_level: RiskLevel  # 风险级别
    description: str  # 功能描述
    params: List[str] = field(default_factory=list)  # 参数列表
    suspicious_params: Dict[str, List[str]] = field(default_factory=dict)  # 可疑参数值模式
    related_apis: List[str] = field(default_factory=list)  # 相关API


@dataclass
class ApiSequencePattern:
    """API调用序列模式"""

    name: str  # 模式名称
    description: str  # 模式描述
    risk_level: RiskLevel  # 风险级别
    apis: List[str]  # API名称列表
    max_distance: int = 10  # 最大调用距离
    params_constraints: Dict[str, List[str]] = field(default_factory=dict)  # 参数约束
    detection_count: int = 0  # 检测到的次数


@dataclass
class ApiCallContext:
    """API调用上下文"""

    call: "DynamicApiCall"  # API调用记录
    signature: Optional[ApiSignature] = None  # API特征
    risk_level: RiskLevel = RiskLevel.SAFE  # 风险级别
    analysis_notes: List[str] = field(default_factory=list)  # 分析备注
    related_calls: List[int] = field(default_factory=list)  # 相关调用ID


class ApiTracer:
    """API调用跟踪器"""

    def __init__(self, library_manager: LibraryManager) -> None:
        """初始化API跟踪器

        Args:
            library_manager: 库管理器实例
        """
        self.library_manager = library_manager
        self.dynamic_linker = DynamicLinker(library_manager)

        # API调用记录
        self.api_calls: List[ApiCall] = []
        self.api_call_map: Dict[int, ApiCallContext] = {}
        self.call_sequence: List[int] = []  # API调用序列(ID)

        # API特征库
        self.api_signatures: Dict[str, ApiSignature] = {}
        self.sequence_patterns: List[ApiSequencePattern] = []

        # 检测到的行为
        self.detected_behaviors: List[Dict[str, Any]] = []

        # 加载API特征库
        self.load_api_signatures()
        self.load_sequence_patterns()

        # 锁和计数器
        self.lock = threading.RLock()
        self.call_counter = 0

    def load_api_signatures(self, signatures_file: Optional[str] = None) -> None:
        """加载API特征库

        Args:
            signatures_file: 特征库文件路径(可选)
        """
        # 默认特征
        default_signatures = [
            # 文件操作
            ApiSignature(
                name="fopen",
                module="libc",
                category=ApiCategory.FILE_IO,
                risk_level=RiskLevel.LOW,
                description="打开文件",
                params=["path", "mode"],
                suspicious_params={"path": ["/etc/passwd", "/etc/shadow", "/proc/"]},
            ),
            ApiSignature(
                name="CreateFile",
                module="kernel32",
                category=ApiCategory.FILE_IO,
                risk_level=RiskLevel.LOW,
                description="创建或打开文件",
                params=[
                    "lpFileName",
                    "dwDesiredAccess",
                    "dwShareMode",
                    "lpSecurityAttributes",
                    "dwCreationDisposition",
                    "dwFlagsAndAttributes",
                    "hTemplateFile",
                ],
                suspicious_params={"lpFileName": ["C:\\Windows\\", "password", "shadow"]},
            ),
            # 网络操作
            ApiSignature(
                name="socket",
                module="libc",
                category=ApiCategory.NETWORK,
                risk_level=RiskLevel.LOW,
                description="创建网络套接字",
                params=["domain", "type", "protocol"],
            ),
            ApiSignature(
                name="connect",
                module="libc",
                category=ApiCategory.NETWORK,
                risk_level=RiskLevel.MEDIUM,
                description="建立连接",
                params=["sockfd", "addr", "addrlen"],
            ),
            # 进程操作
            ApiSignature(
                name="CreateProcess",
                module="kernel32",
                category=ApiCategory.PROCESS,
                risk_level=RiskLevel.MEDIUM,
                description="创建进程",
                params=[
                    "lpApplicationName",
                    "lpCommandLine",
                    "lpProcessAttributes",
                    "lpThreadAttributes",
                    "bInheritHandles",
                    "dwCreationFlags",
                    "lpEnvironment",
                    "lpCurrentDirectory",
                    "lpStartupInfo",
                    "lpProcessInformation",
                ],
                suspicious_params={"lpCommandLine": ["cmd.exe", "powershell", "bash", "sh"]},
            ),
            ApiSignature(
                name="OpenProcess",
                module="kernel32",
                category=ApiCategory.PROCESS,
                risk_level=RiskLevel.MEDIUM,
                description="打开进程句柄",
                params=["dwDesiredAccess", "bInheritHandle", "dwProcessId"],
            ),
            # 内存操作
            ApiSignature(
                name="VirtualAlloc",
                module="kernel32",
                category=ApiCategory.MEMORY,
                risk_level=RiskLevel.MEDIUM,
                description="分配内存",
                params=["lpAddress", "dwSize", "flAllocationType", "flProtect"],
                suspicious_params={"flProtect": ["PAGE_EXECUTE_READWRITE"]},
            ),
            ApiSignature(
                name="VirtualProtect",
                module="kernel32",
                category=ApiCategory.MEMORY,
                risk_level=RiskLevel.HIGH,
                description="修改内存页属性",
                params=["lpAddress", "dwSize", "flNewProtect", "lpflOldProtect"],
                suspicious_params={"flNewProtect": ["PAGE_EXECUTE_READWRITE"]},
            ),
            # 动态加载
            ApiSignature(
                name="LoadLibrary",
                module="kernel32",
                category=ApiCategory.DYNAMIC_LOADING,
                risk_level=RiskLevel.MEDIUM,
                description="加载动态库",
                params=["lpLibFileName"],
            ),
            ApiSignature(
                name="GetProcAddress",
                module="kernel32",
                category=ApiCategory.DYNAMIC_LOADING,
                risk_level=RiskLevel.MEDIUM,
                description="获取函数地址",
                params=["hModule", "lpProcName"],
            ),
            ApiSignature(
                name="dlopen",
                module="libdl",
                category=ApiCategory.DYNAMIC_LOADING,
                risk_level=RiskLevel.MEDIUM,
                description="加载动态库",
                params=["filename", "flag"],
            ),
            ApiSignature(
                name="dlsym",
                module="libdl",
                category=ApiCategory.DYNAMIC_LOADING,
                risk_level=RiskLevel.MEDIUM,
                description="获取符号地址",
                params=["handle", "symbol"],
            ),
            # 注册表操作
            ApiSignature(
                name="RegOpenKey",
                module="advapi32",
                category=ApiCategory.REGISTRY,
                risk_level=RiskLevel.MEDIUM,
                description="打开注册表键",
                params=["hKey", "lpSubKey", "phkResult"],
                suspicious_params={"lpSubKey": ["Run", "RunOnce", "CurrentVersion"]},
            ),
            ApiSignature(
                name="RegSetValue",
                module="advapi32",
                category=ApiCategory.REGISTRY,
                risk_level=RiskLevel.HIGH,
                description="设置注册表值",
                params=["hKey", "lpSubKey", "dwType", "lpData", "cbData"],
            ),
            # 系统信息
            ApiSignature(
                name="GetSystemInfo",
                module="kernel32",
                category=ApiCategory.SYSTEM,
                risk_level=RiskLevel.LOW,
                description="获取系统信息",
                params=["lpSystemInfo"],
            ),
            # 反分析
            ApiSignature(
                name="IsDebuggerPresent",
                module="kernel32",
                category=ApiCategory.ANTI_ANALYSIS,
                risk_level=RiskLevel.HIGH,
                description="检测调试器",
                params=[],
            ),
            ApiSignature(
                name="CheckRemoteDebuggerPresent",
                module="kernel32",
                category=ApiCategory.ANTI_ANALYSIS,
                risk_level=RiskLevel.HIGH,
                description="检测远程调试器",
                params=["hProcess", "pbDebuggerPresent"],
            ),
            # 加密函数
            ApiSignature(
                name="CryptEncrypt",
                module="advapi32",
                category=ApiCategory.CRYPTO,
                risk_level=RiskLevel.MEDIUM,
                description="加密数据",
                params=["hKey", "hHash", "Final", "dwFlags", "pbData", "pdwDataLen", "dwBufLen"],
            ),
            ApiSignature(
                name="CryptDecrypt",
                module="advapi32",
                category=ApiCategory.CRYPTO,
                risk_level=RiskLevel.MEDIUM,
                description="解密数据",
                params=["hKey", "hHash", "Final", "dwFlags", "pbData", "pdwDataLen"],
            ),
        ]

        # 添加默认特征到特征库
        for signature in default_signatures:
            self.api_signatures[f"{signature.module}.{signature.name}"] = signature

        # 加载自定义特征(如果提供)
        if signatures_file and os.path.exists(signatures_file):
            try:
                with open(signatures_file, encoding="utf-8") as f:
                    custom_signatures = json.load(f)

                for sig_data in custom_signatures:
                    signature = ApiSignature(
                        name=sig_data["name"],
                        module=sig_data["module"],
                        category=ApiCategory[sig_data["category"]],
                        risk_level=RiskLevel[sig_data["risk_level"]],
                        description=sig_data["description"],
                        params=sig_data.get("params", []),
                        suspicious_params=sig_data.get("suspicious_params", {}),
                        related_apis=sig_data.get("related_apis", []),
                    )
                    self.api_signatures[f"{signature.module}.{signature.name}"] = signature

                logger.info(f"从 {signatures_file} 加载了 {len(custom_signatures)} 个自定义API特征")

            except Exception as e:
                logger.error(f"加载自定义API特征文件时出错: {e}")

    def load_sequence_patterns(self, patterns_file: Optional[str] = None) -> None:
        """加载API调用序列模式

        Args:
            patterns_file: 模式文件路径(可选)
        """
        # 默认模式
        default_patterns = [
            # 数据窃取模式
            ApiSequencePattern(
                name="数据窃取",
                description="读取敏感文件后发送网络数据",
                risk_level=RiskLevel.HIGH,
                apis=["fopen", "fread", "socket", "connect", "send"],
                max_distance=15,
            ),
            # 代码注入模式
            ApiSequencePattern(
                name="代码注入",
                description="打开进程并进行内存写入和保护修改",
                risk_level=RiskLevel.CRITICAL,
                apis=[
                    "OpenProcess",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "VirtualProtectEx",
                    "CreateRemoteThread",
                ],
                max_distance=20,
            ),
            # 持久性安装模式
            ApiSequencePattern(
                name="持久性安装",
                description="修改注册表启动项",
                risk_level=RiskLevel.HIGH,
                apis=["RegOpenKey", "RegSetValue"],
                max_distance=10,
                params_constraints={"RegSetValue": ["\\Run", "\\RunOnce"]},
            ),
            # 反调试模式
            ApiSequencePattern(
                name="反调试",
                description="检测调试环境",
                risk_level=RiskLevel.HIGH,
                apis=["IsDebuggerPresent", "GetTickCount"],
                max_distance=5,
            ),
            # 动态加载模式
            ApiSequencePattern(
                name="动态API解析",
                description="动态加载和解析API",
                risk_level=RiskLevel.MEDIUM,
                apis=["LoadLibrary", "GetProcAddress"],
                max_distance=5,
            ),
            # 加密操作模式
            ApiSequencePattern(
                name="数据加密操作",
                description="创建加密上下文并加密数据",
                risk_level=RiskLevel.MEDIUM,
                apis=["CryptAcquireContext", "CryptCreateHash", "CryptHashData", "CryptEncrypt"],
                max_distance=15,
            ),
        ]

        # 添加默认模式
        self.sequence_patterns = default_patterns

        # 加载自定义模式(如果提供)
        if patterns_file and os.path.exists(patterns_file):
            try:
                with open(patterns_file, encoding="utf-8") as f:
                    custom_patterns = json.load(f)

                for pat_data in custom_patterns:
                    pattern = ApiSequencePattern(
                        name=pat_data["name"],
                        description=pat_data["description"],
                        risk_level=RiskLevel[pat_data["risk_level"]],
                        apis=pat_data["apis"],
                        max_distance=pat_data.get("max_distance", 10),
                        params_constraints=pat_data.get("params_constraints", {}),
                    )
                    self.sequence_patterns.append(pattern)

                logger.info(f"从 {patterns_file} 加载了 {len(custom_patterns)} 个自定义API序列模式")

            except Exception as e:
                logger.error(f"加载自定义API序列模式文件时出错: {e}")

    def hook_all_apis(self) -> None:
        """为所有库中的API安装钩子"""
        # 获取所有已加载的库
        libraries = self.library_manager.get_loaded_libraries()

        # 为每个库中的每个函数安装钩子
        for lib_name, library in libraries.items():
            for func_name in library.symbols.keys():
                self.hook_api(lib_name, func_name)

    def hook_api(self, library_name: str, function_name: str) -> bool:
        """为指定API安装钩子

        Args:
            library_name: 库名称
            function_name: 函数名称

        Returns:
            安装成功返回True，否则返回False
        """

        # 创建API调用前钩子
        def pre_call_hook(arguments: Any) -> None:
            # 创建API调用记录
            call = ApiCall(
                name=function_name,
                module=library_name,
                arguments=arguments,
                return_value=None,
                timestamp=time.time(),
            )

            # 记录调用
            with self.lock:
                call_id = self.call_counter
                self.call_counter += 1

                # 保存调用记录
                self.api_calls.append(call)

                # 获取API特征(如果有)
                api_key = f"{library_name}.{function_name}"
                signature = self.api_signatures.get(api_key)

                # 创建调用上下文
                context = ApiCallContext(
                    call=call,
                    signature=signature,
                    risk_level=signature.risk_level if signature else RiskLevel.SAFE,
                )

                # 保存上下文
                self.api_call_map[call_id] = context

                # 添加到调用序列
                self.call_sequence.append(call_id)

                # 分析参数
                if signature:
                    self._analyze_arguments(call_id, context)

                # 检查API调用序列模式
                self._check_sequence_patterns()

            # 钩子必须返回None或修改后的参数字典
            return None

        # 创建API调用后钩子
        def post_call_hook(return_value: Any) -> Any:
            # 获取最后一次调用
            with self.lock:
                if not self.api_calls:
                    return return_value

                # 更新返回值
                last_call = self.api_calls[-1]
                if last_call.name == function_name and last_call.module == library_name:
                    last_call.return_value = return_value

                    # 分析返回值
                    for call_id, context in self.api_call_map.items():
                        if context.call is last_call:
                            self._analyze_return_value(call_id, context, return_value)
                            break

            # 返回原始值或修改后的值
            return return_value

        # 注册钩子
        success = self.library_manager.register_api_hook(
            library_name, function_name, APIHookType.PRE_CALL, pre_call_hook
        )

        if success:
            # 如果前置钩子成功，注册后置钩子
            self.library_manager.register_api_hook(
                library_name, function_name, APIHookType.POST_CALL, post_call_hook
            )

        return success

    def _analyze_arguments(self, call_id: int, context: ApiCallContext) -> None:
        """分析API调用参数

        Args:
            call_id: 调用ID
            context: 调用上下文
        """
        if not context.signature:
            return

        # 获取调用和特征
        call = context.call
        signature = context.signature

        # 检查可疑参数
        if signature.suspicious_params:
            for param_name, suspicious_patterns in signature.suspicious_params.items():
                if param_name in call.arguments:
                    param_value = str(call.arguments[param_name])

                    # 检查参数值是否匹配可疑模式
                    for pattern in suspicious_patterns:
                        if re.search(pattern, param_value, re.IGNORECASE):
                            note = f"可疑参数: {param_name} = {param_value}, 匹配模式: {pattern}"
                            context.analysis_notes.append(note)

                            # 提高风险级别
                            if context.risk_level.value < RiskLevel.MEDIUM.value:
                                context.risk_level = RiskLevel.MEDIUM

                            # 添加检测到的行为
                            self.detected_behaviors.append(
                                {
                                    "type": "SUSPICIOUS_PARAMETER",
                                    "api_name": call.name,
                                    "module": call.module,
                                    "parameter": param_name,
                                    "value": param_value,
                                    "pattern": pattern,
                                    "risk_level": context.risk_level.name,
                                    "call_id": call_id,
                                    "timestamp": call.timestamp,
                                }
                            )

    def _analyze_return_value(
        self, call_id: int, context: ApiCallContext, return_value: Any
    ) -> None:
        """分析API调用返回值

        Args:
            call_id: 调用ID
            context: 调用上下文
            return_value: 返回值
        """
        # 根据API的不同，分析返回值的意义
        call = context.call

        # 文件操作
        if call.name in ["fopen", "CreateFile"]:
            # 检查文件打开是否成功
            if return_value in [None, 0, -1]:
                note = f"文件操作失败: 返回值 = {return_value}"
                context.analysis_notes.append(note)

        # 网络操作
        elif call.name in ["socket", "connect"]:
            # 检查网络操作是否成功
            if return_value in [None, -1]:
                note = f"网络操作失败: 返回值 = {return_value}"
                context.analysis_notes.append(note)

        # 进程操作
        elif call.name in ["CreateProcess", "OpenProcess"]:
            # 检查进程操作是否成功
            if return_value in [None, 0]:
                note = f"进程操作失败: 返回值 = {return_value}"
                context.analysis_notes.append(note)

    def _check_sequence_patterns(self) -> None:
        """检查API调用序列是否匹配已知模式"""
        if len(self.call_sequence) < 2:
            return

        # 对每个模式进行检查
        for pattern in self.sequence_patterns:
            # 获取模式中的API列表
            pattern_apis = pattern.apis

            # 如果调用序列太短，跳过
            if len(self.call_sequence) < len(pattern_apis):
                continue

            # 检查最近的调用是否匹配模式的最后一个API
            last_call_id = self.call_sequence[-1]
            last_call_context = self.api_call_map.get(last_call_id)

            if not last_call_context:
                continue

            last_api = last_call_context.call.name

            # 如果最后一个API与模式的最后一个API不匹配，跳过
            if last_api != pattern_apis[-1]:
                continue

            # 从最后一个调用开始向前查找模式
            found_pattern = True
            matched_calls = [last_call_id]

            # 从倒数第二个API开始检查
            for i in range(len(pattern_apis) - 2, -1, -1):
                pattern_api = pattern_apis[i]

                # 在最近的调用中查找匹配
                found_api = False
                distance = 0

                for j in range(
                    len(self.call_sequence) - 2,
                    max(-1, len(self.call_sequence) - pattern.max_distance - 1),
                    -1,
                ):
                    call_id = self.call_sequence[j]
                    call_context = self.api_call_map.get(call_id)

                    if not call_context:
                        continue

                    if call_context.call.name == pattern_api:
                        matched_calls.insert(0, call_id)
                        found_api = True
                        break

                    distance += 1

                    # 如果超过最大距离，停止搜索
                    if distance >= pattern.max_distance:
                        break

                # 如果未找到匹配的API，模式不匹配
                if not found_api:
                    found_pattern = False
                    break

            # 检查参数约束(如果有)
            if found_pattern and pattern.params_constraints:
                for i, call_id in enumerate(matched_calls):
                    call_context = self.api_call_map.get(call_id)
                    if not call_context:
                        continue

                    api_name = call_context.call.name

                    if api_name in pattern.params_constraints:
                        # 检查参数约束
                        constraints_matched = False
                        for param_name, param_value in call_context.call.arguments.items():
                            param_str = str(param_value)

                            for constraint in pattern.params_constraints[api_name]:
                                if re.search(constraint, param_str, re.IGNORECASE):
                                    constraints_matched = True
                                    break

                            if constraints_matched:
                                break

                        # 如果没有参数匹配约束，模式不匹配
                        if not constraints_matched:
                            found_pattern = False
                            break

            # 如果找到完整模式
            if found_pattern:
                pattern.detection_count += 1

                # 建立调用关系
                for i in range(1, len(matched_calls)):
                    curr_call_id = matched_calls[i]
                    prev_call_id = matched_calls[i - 1]

                    curr_context = self.api_call_map.get(curr_call_id)
                    if curr_context:
                        curr_context.related_calls.append(prev_call_id)

                # 添加检测到的行为
                behavior = {
                    "type": "API_SEQUENCE",
                    "pattern_name": pattern.name,
                    "description": pattern.description,
                    "risk_level": pattern.risk_level.name,
                    "matched_apis": [
                        self.api_call_map[call_id].call.name for call_id in matched_calls
                    ],
                    "matched_calls": matched_calls,
                    "timestamp": time.time(),
                }

                self.detected_behaviors.append(behavior)

                # 记录日志
                logger.warning(
                    f"检测到API调用序列模式: {pattern.name}, "
                    f"风险级别: {pattern.risk_level.name}, "
                    f"调用序列: {[self.api_call_map[call_id].call.name for call_id in matched_calls]}"
                )

                # 更新相关调用上下文的风险级别
                for call_id in matched_calls:
                    context = self.api_call_map.get(call_id)
                    if context and context.risk_level.value < pattern.risk_level.value:
                        context.risk_level = pattern.risk_level
                        context.analysis_notes.append(f"属于序列模式: {pattern.name}")

    def analyze_api_calls(self) -> List[Dict[str, Any]]:
        """分析所有记录的API调用

        Returns:
            分析结果列表
        """
        results = []

        # 分类统计
        category_stats = {}
        for category in ApiCategory:
            category_stats[category.name] = 0

        risk_stats = {}
        for risk in RiskLevel:
            risk_stats[risk.name] = 0

        # 分析每个调用
        for call_id, context in self.api_call_map.items():
            call = context.call

            # 转换为结果字典
            call_result = {
                "id": call_id,
                "name": call.name,
                "module": call.module,
                "timestamp": call.timestamp,
                "arguments": {k: str(v) for k, v in call.arguments.items()},
                "return_value": str(call.return_value) if call.return_value is not None else None,
                "risk_level": context.risk_level.name,
                "category": context.signature.category.name if context.signature else "UNKNOWN",
                "description": context.signature.description if context.signature else None,
                "notes": context.analysis_notes,
                "related_calls": context.related_calls,
            }

            results.append(call_result)

            # 更新统计
            category = context.signature.category if context.signature else ApiCategory.UNKNOWN
            category_stats[category.name] += 1
            risk_stats[context.risk_level.name] += 1

        # 添加统计信息
        overall_result = {
            "calls": results,
            "call_count": len(results),
            "category_stats": category_stats,
            "risk_stats": risk_stats,
            "detected_behaviors": self.detected_behaviors,
            "behavior_count": len(self.detected_behaviors),
        }

        return overall_result

    def to_dynamic_api_calls(self) -> List[DynamicApiCall]:
        """转换为动态分析API调用格式

        Returns:
            动态分析API调用列表
        """
        dynamic_calls = []

        for call in self.api_calls:
            # 创建动态API调用记录
            dynamic_call = DynamicApiCall(
                name=call.name,
                module=call.module,
                arguments=call.arguments,
                return_value=call.return_value,
                timestamp=call.timestamp,
            )

            dynamic_calls.append(dynamic_call)

        return dynamic_calls

    def save_analysis(self, output_path: str) -> None:
        """保存分析结果到文件

        Args:
            output_path: 输出文件路径
        """
        try:
            # 获取分析结果
            analysis = self.analyze_api_calls()

            # 将对象转换为可序列化的字典
            serializable_analysis = {
                "calls": [
                    {
                        "id": call["id"],
                        "name": call["name"],
                        "module": call["module"],
                        "timestamp": call["timestamp"],
                        "arguments": call["arguments"],
                        "return_value": call["return_value"],
                        "risk_level": call["risk_level"],
                        "category": call["category"],
                        "description": call["description"],
                        "notes": call["notes"],
                        "related_calls": call["related_calls"],
                    }
                    for call in analysis["calls"]
                ],
                "call_count": analysis["call_count"],
                "category_stats": analysis["category_stats"],
                "risk_stats": analysis["risk_stats"],
                "detected_behaviors": [
                    {
                        "type": behavior["type"],
                        "pattern_name": behavior.get("pattern_name"),
                        "description": behavior.get("description"),
                        "risk_level": behavior.get("risk_level"),
                        "matched_apis": behavior.get("matched_apis", []),
                        "matched_calls": behavior.get("matched_calls", []),
                        "api_name": behavior.get("api_name"),
                        "module": behavior.get("module"),
                        "parameter": behavior.get("parameter"),
                        "value": behavior.get("value"),
                        "pattern": behavior.get("pattern"),
                        "call_id": behavior.get("call_id"),
                        "timestamp": behavior.get("timestamp"),
                    }
                    for behavior in analysis["detected_behaviors"]
                ],
                "behavior_count": analysis["behavior_count"],
            }

            # 保存到文件
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(serializable_analysis, f, indent=2, ensure_ascii=False)

            logger.info(f"API调用分析结果已保存到: {output_path}")

        except Exception as e:
            logger.error(f"保存分析结果时出错: {e}")

    def clear(self) -> None:
        """清空记录的API调用"""
        with self.lock:
            self.api_calls.clear()
            self.api_call_map.clear()
            self.call_sequence.clear()
            self.detected_behaviors.clear()
            self.call_counter = 0


class ApiTracerContext(DynamicAnalysisContext):
    """API跟踪器分析上下文"""

    def __init__(self, binary_path: str, **kwargs: Any) -> None:
        """初始化API跟踪器上下文

        Args:
            binary_path: 二进制文件路径
            **kwargs: 其他参数传递给父类
        """
        super().__init__(binary_path, **kwargs)

        # 创建库管理器
        self.library_manager = LibraryManager()

        # 创建API跟踪器
        self.api_tracer = ApiTracer(self.library_manager)

        # 跟踪状态
        self.is_tracing = False

    def start_tracing(self) -> bool:
        """开始API跟踪

        Returns:
            成功返回True，否则返回False
        """
        if self.is_tracing:
            return True

        try:
            # 钩住所有API
            self.api_tracer.hook_all_apis()

            # 更新状态
            self.is_tracing = True

            # 触发事件
            self.trigger_event("tracing_start", {})

            return True

        except Exception as e:
            logger.error(f"启动API跟踪时出错: {e}")
            return False

    def stop_tracing(self) -> None:
        """停止API跟踪"""
        if not self.is_tracing:
            return

        # 更新状态
        self.is_tracing = False

        # 触发事件
        self.trigger_event("tracing_stop", {})

    def get_api_calls(self) -> List[DynamicApiCall]:
        """获取记录的API调用

        Returns:
            API调用列表
        """
        return self.api_tracer.to_dynamic_api_calls()

    def get_detected_behaviors(self) -> List[Dict[str, Any]]:
        """获取检测到的行为

        Returns:
            行为列表
        """
        return self.api_tracer.detected_behaviors.copy()

    def analyze_api_behavior(self) -> Dict[str, Any]:
        """分析API行为

        Returns:
            分析结果
        """
        return self.api_tracer.analyze_api_calls()

    def save_analysis(self, output_path: str) -> None:
        """保存分析结果

        Args:
            output_path: 输出文件路径
        """
        self.api_tracer.save_analysis(output_path)

    def cleanup(self) -> None:
        """清理资源"""
        # 停止跟踪
        self.stop_tracing()

        # 清理库管理器资源
        self.library_manager.cleanup()

        # 调用父类清理
        super().cleanup()


# 在调用某个函数时自动跟踪其API调用的上下文管理器
class ApiTraceSession:
    """API跟踪会话"""

    def __init__(
        self, library_manager: LibraryManager, signatures_file: Optional[str] = None
    ) -> None:
        """初始化API跟踪会话

        Args:
            library_manager: 库管理器
            signatures_file: API特征文件路径(可选)
        """
        self.library_manager = library_manager
        self.api_tracer = ApiTracer(library_manager)
        self.signatures_file = signatures_file

        # 如果提供了特征文件，加载它
        if signatures_file:
            self.api_tracer.load_api_signatures(signatures_file)

    def __enter__(self) -> ApiTracer:
        """进入上下文

        Returns:
            API跟踪器实例
        """
        # 开始跟踪
        self.api_tracer.hook_all_apis()
        return self.api_tracer

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """退出上下文"""
        # 清空API调用记录
        self.api_tracer.clear()
