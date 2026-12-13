#!/usr/bin/env python3
"""
IPA分析适配器

为Innora-Sentinel统一分析引擎提供iOS应用分析支持。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import json
import logging
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .analyzers import HybridCodeAnalyzer, ObjectiveCAnalyzer, SwiftAnalyzer
from .dynamic import DeviceConnector, DynamicBehaviorTracker, RuntimeMonitor, SimulatorIntegrator

# 导入提取器和分析器
from .extractors import IPAExtractor, MachOParser, MetadataAnalyzer, ResourceExtractor
from .rules import SecurityRuleEngine
from .utils import ResultIntegrator


# 设置日志
logger = logging.getLogger(__name__)


class IPAAdapter:
    """iOS应用分析适配器，实现对IPA文件的全面安全分析"""

    def __init__(self, config: Optional[Any] = None) -> None:
        """
        初始化IPA分析适配器

        参数:
            config (dict): 适配器配置参数
        """
        self.config = config or {}
        self._setup_components()

    def _setup_components(self) -> None:
        """初始化组件"""
        # 创建临时目录
        self.temp_dir = tempfile.mkdtemp(prefix="ipa_analyzer_")
        logger.debug(f"创建临时目录: {self.temp_dir}")

        # 初始化组件
        self.extractor = IPAExtractor(temp_dir=self.temp_dir)

        # 初始化其他组件（如果存在）
        # 注意：这里我们使用条件检查，因为在项目初期，某些组件可能尚未实现
        self.metadata_analyzer = MetadataAnalyzer() if "MetadataAnalyzer" in globals() else None
        self.macho_parser = MachOParser() if "MachOParser" in globals() else None
        self.resource_extractor = ResourceExtractor() if "ResourceExtractor" in globals() else None
        self.objc_analyzer = ObjectiveCAnalyzer() if "ObjectiveCAnalyzer" in globals() else None
        self.swift_analyzer = SwiftAnalyzer() if "SwiftAnalyzer" in globals() else None

        # 初始化混合代码分析器
        if "HybridCodeAnalyzer" in globals() and self.objc_analyzer and self.swift_analyzer:
            self.hybrid_analyzer = HybridCodeAnalyzer(self.objc_analyzer, self.swift_analyzer)
        else:
            self.hybrid_analyzer = None

        self.rule_engine = SecurityRuleEngine() if "SecurityRuleEngine" in globals() else None

        # 动态分析组件
        self.simulator = SimulatorIntegrator() if "SimulatorIntegrator" in globals() else None
        self.device_connector = DeviceConnector() if "DeviceConnector" in globals() else None
        self.runtime_monitor = RuntimeMonitor() if "RuntimeMonitor" in globals() else None

        # 初始化行为跟踪器
        if "DynamicBehaviorTracker" in globals() and self.runtime_monitor:
            self.behavior_tracker = DynamicBehaviorTracker(self.runtime_monitor)
        else:
            self.behavior_tracker = None

        # 结果处理
        self.result_integrator = ResultIntegrator() if "ResultIntegrator" in globals() else None

    def analyze(self, file_path: Any, options: Optional[Any] = None) -> Any:
        """
        分析IPA文件

        参数:
            file_path (str): IPA文件路径
            options (dict): 分析选项

        返回:
            dict: 分析结果
        """
        # 合并选项
        options = options or {}
        merged_options = {**self.config, **options}

        scan_level = merged_options.get("scan_level", "standard")
        extract_resources = merged_options.get("extract_resources", True)
        dynamic_analysis = merged_options.get("dynamic_analysis", False)

        # 记录开始时间
        start_time = time.time()

        logger.info(f"开始分析IPA文件: {file_path}")
        logger.debug(f"分析级别: {scan_level}")

        try:
            # 1. 提取IPA文件
            extract_result = self.extractor.extract(file_path)
            if not extract_result["success"]:
                raise ValueError(f"IPA文件提取失败: {extract_result['error']}")

            # 保存基本信息
            app_dir = extract_result["app_dir"]
            binary_path = extract_result["binary_path"]
            is_encrypted = extract_result["is_encrypted"]

            # 2. 执行元数据分析
            metadata_result = {}
            if self.metadata_analyzer:
                info_plist_path = os.path.join(app_dir, "Info.plist")
                if os.path.exists(info_plist_path):
                    metadata_result = self.metadata_analyzer.analyze_info_plist(info_plist_path)

                    # 分析授权文件
                    entitlements_path = os.path.join(app_dir, "embedded.mobileprovision")
                    if os.path.exists(entitlements_path):
                        entitlements_result = self.metadata_analyzer.analyze_entitlements(
                            entitlements_path
                        )
                        metadata_result["entitlements"] = entitlements_result

                    # 提取权限
                    permissions = self.metadata_analyzer.extract_app_permissions(metadata_result)
                    metadata_result["permissions"] = permissions

                    # 分析URL Schemes
                    url_schemes = self.metadata_analyzer.analyze_url_schemes(metadata_result)
                    metadata_result["url_schemes"] = url_schemes

            # 3. 执行二进制分析
            binary_result = {}
            if self.macho_parser and os.path.exists(binary_path):
                # 解密二进制文件（如果需要）
                if is_encrypted:
                    try:
                        decrypted_path = self.extractor.decrypt_binary(binary_path)
                        binary_path = decrypted_path
                        is_encrypted = False
                    except Exception as e:
                        logger.warning(f"无法解密二进制文件: {e}")

                # 分析Mach-O文件
                binary_result = self.macho_parser.parse(binary_path)

                # 获取架构信息
                architectures = self.macho_parser.get_architectures(binary_path)
                binary_result["architectures"] = architectures

                # 检查安全特性
                security_features = self.macho_parser.check_security_features(binary_path)
                binary_result["security_features"] = security_features

                # 提取符号表
                symbols = self.macho_parser.extract_symbols(binary_path)
                binary_result["symbols"] = symbols

            # 4. 执行资源分析
            resources_result = {}
            if self.resource_extractor and extract_resources:
                resources_result = self.resource_extractor.extract_resources(app_dir)

                # 分析Asset Catalogs
                assets_result = self.resource_extractor.analyze_asset_catalogs(app_dir)
                resources_result["assets"] = assets_result

                # 查找敏感数据
                sensitive_data = self.resource_extractor.find_sensitive_data(app_dir)
                resources_result["sensitive_data"] = sensitive_data

            # 5. 执行代码分析
            code_result = {}

            # Objective-C分析
            if self.objc_analyzer and os.path.exists(binary_path):
                objc_result = self.objc_analyzer.analyze(binary_path)
                code_result["objective_c"] = objc_result

                # 提取类信息
                class_info = self.objc_analyzer.extract_class_dump(binary_path)
                code_result["objective_c"]["class_info"] = class_info

                # 分析方法实现
                methods = self.objc_analyzer.analyze_method_implementations(binary_path)
                code_result["objective_c"]["methods"] = methods

                # 检查不安全API使用
                unsafe_apis = self.objc_analyzer.check_unsafe_api_usage(class_info)
                code_result["objective_c"]["unsafe_apis"] = unsafe_apis

            # Swift分析
            if self.swift_analyzer and os.path.exists(binary_path):
                swift_result = self.swift_analyzer.analyze(binary_path)
                code_result["swift"] = swift_result

                # 提取Swift类型信息
                swift_types = self.swift_analyzer.extract_swift_types(binary_path)
                code_result["swift"]["types"] = swift_types

                # 分析Swift ABI
                swift_abi = self.swift_analyzer.analyze_swift_abi(binary_path)
                code_result["swift"]["abi"] = swift_abi

                # 检查Swift不安全特性
                unsafe_features = self.swift_analyzer.check_swift_unsafe_features(binary_path)
                code_result["swift"]["unsafe_features"] = unsafe_features

            # 混合代码分析
            if self.hybrid_analyzer and os.path.exists(binary_path):
                hybrid_result = self.hybrid_analyzer.analyze(binary_path)
                code_result["hybrid"] = hybrid_result

                # 分析语言间桥接
                bridging = self.hybrid_analyzer.analyze_bridging(binary_path)
                code_result["hybrid"]["bridging"] = bridging

                # 检查类型安全问题
                type_safety = self.hybrid_analyzer.check_type_safety_issues(binary_path)
                code_result["hybrid"]["type_safety_issues"] = type_safety

            # 6. 应用安全规则
            security_result = {}
            if self.rule_engine:
                # 整合所有数据
                app_data = {
                    "metadata": metadata_result,
                    "binary": binary_result,
                    "resources": resources_result,
                    "code": code_result,
                }

                # 应用安全规则
                security_result = self.rule_engine.apply_rules(app_data)

                # 应用特定安全检查
                if scan_level in ["standard", "deep", "comprehensive"]:
                    # 数据存储安全
                    storage_result = self.rule_engine.check_data_storage_security(app_data)
                    security_result["data_storage"] = storage_result

                    # 网络安全
                    network_result = self.rule_engine.check_network_security(app_data)
                    security_result["network"] = network_result

                    # 加密实现
                    crypto_result = self.rule_engine.check_cryptography_implementation(app_data)
                    security_result["cryptography"] = crypto_result

            # 7. 执行动态分析（如果启用）
            dynamic_result = {}
            if (
                dynamic_analysis
                and self.simulator
                and self.runtime_monitor
                and self.behavior_tracker
            ):
                # 启动模拟器
                device_type = merged_options.get("simulator_device", "iPhone 14")
                os_version = merged_options.get("simulator_os", "latest")
                simulator_id = self.simulator.start_simulator(device_type, os_version)

                # 安装应用
                app_bundle_id = metadata_result.get("CFBundleIdentifier", "")
                install_success = self.simulator.install_app(simulator_id, app_dir)

                if install_success and app_bundle_id:
                    # 启动应用
                    process_id = self.simulator.launch_app(simulator_id, app_bundle_id)

                    # 开始监控
                    session_id = self.runtime_monitor.start_monitoring(process_id)

                    # 监控API调用
                    api_calls = self.runtime_monitor.monitor_api_calls(session_id)
                    dynamic_result["api_calls"] = api_calls

                    # 监控网络活动
                    network_activity = self.runtime_monitor.monitor_network_activity(session_id)
                    dynamic_result["network_activity"] = network_activity

                    # 监控文件访问
                    file_access = self.runtime_monitor.monitor_file_access(session_id)
                    dynamic_result["file_access"] = file_access

                    # 跟踪行为
                    behavior_data = self.behavior_tracker.track_behavior(session_id)

                    # 检测安全问题
                    security_issues = self.behavior_tracker.detect_security_issues(behavior_data)
                    dynamic_result["security_issues"] = security_issues

                    # 分析数据泄漏
                    data_leakage = self.behavior_tracker.analyze_data_leakage(behavior_data)
                    dynamic_result["data_leakage"] = data_leakage

            # 8. 整合结果
            static_results = {
                "metadata": metadata_result,
                "binary": binary_result,
                "resources": resources_result,
                "code": code_result,
                "security": security_result,
            }

            integrated_results = {}
            if self.result_integrator:
                integrated_results = self.result_integrator.integrate_results(
                    static_results, dynamic_result
                )
            else:
                # 如果结果整合器不可用，提供基本整合
                integrated_results = {
                    "static_analysis": static_results,
                    "dynamic_analysis": dynamic_result if dynamic_analysis else {},
                    "is_encrypted": is_encrypted,
                    "analyzed_binary": binary_path,
                }

            # 9. 添加分析元数据
            duration = time.time() - start_time

            result = {
                "success": True,
                "file_path": file_path,
                "scan_level": scan_level,
                "duration": duration,
                "timestamp": datetime.now().isoformat(),
                "results": integrated_results,
            }

            logger.info(f"IPA文件分析完成: {file_path}, 耗时: {duration:.2f}秒")
            return result

        except Exception as e:
            logger.error(f"分析IPA文件时出错: {e}", exc_info=True)
            duration = time.time() - start_time

            return {
                "success": False,
                "file_path": file_path,
                "scan_level": scan_level,
                "duration": duration,
                "timestamp": datetime.now().isoformat(),
                "error": str(e),
            }
        finally:
            # 清理临时文件（如果需要）
            if not merged_options.get("keep_files", False):
                self.cleanup()

    def get_supported_file_types(self) -> Any:
        """
        获取支持的文件类型

        返回:
            list: 支持的文件扩展名列表
        """
        return [".ipa"]

    def get_adapter_info(self) -> Any:
        """
        获取适配器信息

        返回:
            dict: 适配器元数据
        """
        return {
            "name": "IPA Analyzer",
            "version": "0.1.0",
            "description": "iOS应用安全分析适配器",
            "supported_types": self.get_supported_file_types(),
            "capabilities": [
                "静态分析",
                "IPA元数据分析",
                "Mach-O二进制分析",
                "Objective-C代码分析",
                "Swift代码分析",
                "资源分析",
                "安全规则检查",
            ],
        }

    def cleanup(self) -> None:
        """清理临时文件和资源"""
        if hasattr(self, "temp_dir") and os.path.exists(self.temp_dir):
            logger.debug(f"清理临时目录: {self.temp_dir}")
            shutil.rmtree(self.temp_dir, ignore_errors=True)
