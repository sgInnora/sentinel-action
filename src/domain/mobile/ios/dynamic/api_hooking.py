"""
iOS API钩子系统

提供灵活的API钩子配置和管理功能，支持针对不同iOS版本配置不同的钩子集合。
支持ObjC方法、Swift方法和C函数的钩子配置。

作者: An Wu
版本: 1.0
创建日期: 2025-05-03
"""

import json
import logging
import os
from enum import Enum
from typing import Any, Dict, List, Optional, Union


# 日志配置
logger = logging.getLogger(__name__)


class HookType(Enum):
    """钩子类型枚举"""

    OBJC_METHOD = "objc_method"  # Objective-C方法
    SWIFT_METHOD = "swift_method"  # Swift方法
    C_FUNCTION = "c_function"  # C函数
    GROUP = "group"  # 预定义钩子组


class HookConfiguration:
    """
    钩子配置类

    管理一组API钩子配置，支持从文件加载和导出到文件。
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        初始化钩子配置

        Args:
            config_path: 配置文件路径，None表示创建空配置
        """
        # 初始化配置字典
        self.config = {
            "metadata": {"version": "1.0", "description": "iOS API钩子配置"},
            "global_settings": {
                "include_backtrace": True,
                "capture_arguments": True,
                "capture_return_value": True,
                "max_argument_size": 4096,
                "max_string_length": 1024,
                "log_level": "info",
            },
            "hooks": {"ios_14": [], "ios_15": [], "ios_16": [], "ios_17": []},
            "groups": {
                "file_operations": [],
                "network_communication": [],
                "crypto_apis": [],
                "user_interface": [],
                "keychain_access": [],
                "app_lifecycle": [],
                "security_apis": [],
            },
        }

        # 如果提供了配置文件路径，则从文件加载
        if config_path and os.path.exists(config_path):
            self.load_from_file(config_path)
            logger.info(f"已从文件加载钩子配置: {config_path}")
        else:
            logger.info("创建了新的空钩子配置")

    def load_from_file(self, file_path: str) -> bool:
        """
        从文件加载配置

        Args:
            file_path: 配置文件路径

        Returns:
            bool: 是否成功加载
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                loaded_config = json.load(f)

            # 验证配置格式
            if not self._validate_config(loaded_config):
                logger.error(f"配置文件格式无效: {file_path}")
                return False

            # 更新配置
            self.config = loaded_config
            logger.info(f"已成功加载配置文件: {file_path}")
            return True

        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")
            return False

    def _validate_config(self, config: Dict[str, Any]) -> bool:
        """
        验证配置格式

        Args:
            config: 要验证的配置字典

        Returns:
            bool: 配置是否有效
        """
        # 检查必要的顶级键
        required_keys = ["metadata", "global_settings", "hooks", "groups"]
        if not all(key in config for key in required_keys):
            logger.error(f"配置缺少必要的键: {required_keys}")
            return False

        # 检查钩子版本键
        required_ios_versions = ["ios_14", "ios_15", "ios_16", "ios_17"]
        if not all(version in config["hooks"] for version in required_ios_versions):
            logger.error(f"配置缺少iOS版本钩子: {required_ios_versions}")
            return False

        # 检查钩子组键
        required_groups = ["file_operations", "network_communication", "crypto_apis"]
        if not all(group in config["groups"] for group in required_groups):
            logger.warning(f"配置缺少一些预定义的钩子组: {required_groups}")
            # 不返回False，只是警告

        return True

    def save_to_file(self, file_path: str) -> bool:
        """
        保存配置到文件

        Args:
            file_path: 目标文件路径

        Returns:
            bool: 是否成功保存
        """
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(self.config, f, indent=2)

            logger.info(f"已成功保存配置到: {file_path}")
            return True

        except Exception as e:
            logger.error(f"保存配置文件失败: {e}")
            return False

    def add_objc_hook(
        self,
        class_name: str,
        method_name: str,
        is_class_method: bool = False,
        ios_versions: Optional[List[str]] = None,
    ) -> bool:
        """
        添加Objective-C方法钩子

        Args:
            class_name: 类名
            method_name: 方法名
            is_class_method: 是否为类方法
            ios_versions: 适用的iOS版本列表，None表示所有版本

        Returns:
            bool: 是否成功添加
        """
        try:
            # 创建钩子定义
            hook = {
                "type": HookType.OBJC_METHOD.value,
                "class_name": class_name,
                "method_name": method_name,
                "is_class_method": is_class_method,
            }

            # 如果未指定版本，默认添加到所有版本
            if not ios_versions:
                ios_versions = ["ios_14", "ios_15", "ios_16", "ios_17"]

            # 添加到指定的iOS版本
            for version in ios_versions:
                if version in self.config["hooks"]:
                    # 检查是否已存在相同的钩子
                    existing = False
                    for existing_hook in self.config["hooks"][version]:
                        if (
                            existing_hook.get("type") == HookType.OBJC_METHOD.value
                            and existing_hook.get("class_name") == class_name
                            and existing_hook.get("method_name") == method_name
                            and existing_hook.get("is_class_method") == is_class_method
                        ):
                            existing = True
                            break

                    if not existing:
                        self.config["hooks"][version].append(hook)
                        logger.debug(f"已添加ObjC钩子: {class_name} {method_name} 到 {version}")

            return True

        except Exception as e:
            logger.error(f"添加ObjC钩子失败: {e}")
            return False

    def add_swift_hook(
        self,
        module_name: str,
        class_name: str,
        method_name: str,
        ios_versions: Optional[List[str]] = None,
    ) -> bool:
        """
        添加Swift方法钩子

        Args:
            module_name: 模块名
            class_name: 类名
            method_name: 方法名
            ios_versions: 适用的iOS版本列表，None表示所有版本

        Returns:
            bool: 是否成功添加
        """
        try:
            # 创建钩子定义
            hook = {
                "type": HookType.SWIFT_METHOD.value,
                "module_name": module_name,
                "class_name": class_name,
                "method_name": method_name,
            }

            # 如果未指定版本，默认添加到所有版本
            if not ios_versions:
                ios_versions = ["ios_14", "ios_15", "ios_16", "ios_17"]

            # 添加到指定的iOS版本
            for version in ios_versions:
                if version in self.config["hooks"]:
                    # 检查是否已存在相同的钩子
                    existing = False
                    for existing_hook in self.config["hooks"][version]:
                        if (
                            existing_hook.get("type") == HookType.SWIFT_METHOD.value
                            and existing_hook.get("module_name") == module_name
                            and existing_hook.get("class_name") == class_name
                            and existing_hook.get("method_name") == method_name
                        ):
                            existing = True
                            break

                    if not existing:
                        self.config["hooks"][version].append(hook)
                        logger.debug(
                            f"已添加Swift钩子: {module_name}.{class_name}.{method_name} 到 {version}"
                        )

            return True

        except Exception as e:
            logger.error(f"添加Swift钩子失败: {e}")
            return False

    def add_c_function_hook(
        self,
        module_name: str,
        function_name: str,
        args_count: int = 0,
        ios_versions: Optional[List[str]] = None,
    ) -> bool:
        """
        添加C函数钩子

        Args:
            module_name: 模块名
            function_name: 函数名
            args_count: 参数数量
            ios_versions: 适用的iOS版本列表，None表示所有版本

        Returns:
            bool: 是否成功添加
        """
        try:
            # 创建钩子定义
            hook = {
                "type": HookType.C_FUNCTION.value,
                "module_name": module_name,
                "function_name": function_name,
                "args_count": args_count,
            }

            # 如果未指定版本，默认添加到所有版本
            if not ios_versions:
                ios_versions = ["ios_14", "ios_15", "ios_16", "ios_17"]

            # 添加到指定的iOS版本
            for version in ios_versions:
                if version in self.config["hooks"]:
                    # 检查是否已存在相同的钩子
                    existing = False
                    for existing_hook in self.config["hooks"][version]:
                        if (
                            existing_hook.get("type") == HookType.C_FUNCTION.value
                            and existing_hook.get("module_name") == module_name
                            and existing_hook.get("function_name") == function_name
                        ):
                            existing = True
                            break

                    if not existing:
                        self.config["hooks"][version].append(hook)
                        logger.debug(f"已添加C函数钩子: {module_name}!{function_name} 到 {version}")

            return True

        except Exception as e:
            logger.error(f"添加C函数钩子失败: {e}")
            return False

    def add_to_group(self, group_name: str, hook_type: HookType, **hook_params: Any) -> bool:
        """
        将钩子添加到指定组

        Args:
            group_name: 组名
            hook_type: 钩子类型
            **hook_params: 钩子参数

        Returns:
            bool: 是否成功添加
        """
        try:
            # 检查组是否存在
            if group_name not in self.config["groups"]:
                self.config["groups"][group_name] = []

            # 根据钩子类型创建钩子定义
            hook = {"type": hook_type.value}

            if hook_type == HookType.OBJC_METHOD:
                required_params = ["class_name", "method_name"]
                if not all(param in hook_params for param in required_params):
                    logger.error(f"ObjC钩子缺少必要参数: {required_params}")
                    return False

                hook["class_name"] = hook_params["class_name"]
                hook["method_name"] = hook_params["method_name"]
                hook["is_class_method"] = hook_params.get("is_class_method", False)

            elif hook_type == HookType.SWIFT_METHOD:
                required_params = ["module_name", "class_name", "method_name"]
                if not all(param in hook_params for param in required_params):
                    logger.error(f"Swift钩子缺少必要参数: {required_params}")
                    return False

                hook["module_name"] = hook_params["module_name"]
                hook["class_name"] = hook_params["class_name"]
                hook["method_name"] = hook_params["method_name"]

            elif hook_type == HookType.C_FUNCTION:
                required_params = ["module_name", "function_name"]
                if not all(param in hook_params for param in required_params):
                    logger.error(f"C函数钩子缺少必要参数: {required_params}")
                    return False

                hook["module_name"] = hook_params["module_name"]
                hook["function_name"] = hook_params["function_name"]
                hook["args_count"] = hook_params.get("args_count", 0)

            else:
                logger.error(f"不支持的钩子类型: {hook_type}")
                return False

            # 添加到组
            self.config["groups"][group_name].append(hook)
            logger.debug(f"已将钩子添加到组: {group_name}")

            return True

        except Exception as e:
            logger.error(f"添加钩子到组失败: {e}")
            return False

    def enable_group(self, group_name: str, ios_versions: Optional[List[str]] = None) -> bool:
        """
        启用钩子组

        Args:
            group_name: 组名
            ios_versions: 适用的iOS版本列表，None表示所有版本

        Returns:
            bool: 是否成功启用
        """
        try:
            # 检查组是否存在
            if group_name not in self.config["groups"]:
                logger.error(f"钩子组不存在: {group_name}")
                return False

            # 获取组中的钩子
            group_hooks = self.config["groups"][group_name]

            # 如果未指定版本，默认添加到所有版本
            if not ios_versions:
                ios_versions = ["ios_14", "ios_15", "ios_16", "ios_17"]

            # 为每个版本启用组中的钩子
            for version in ios_versions:
                if version in self.config["hooks"]:
                    # 添加组引用
                    group_ref = {"type": HookType.GROUP.value, "group_name": group_name}

                    # 检查是否已存在相同的组引用
                    existing = False
                    for existing_hook in self.config["hooks"][version]:
                        if (
                            existing_hook.get("type") == HookType.GROUP.value
                            and existing_hook.get("group_name") == group_name
                        ):
                            existing = True
                            break

                    if not existing:
                        self.config["hooks"][version].append(group_ref)
                        logger.debug(f"已启用钩子组: {group_name} 在 {version}")

            return True

        except Exception as e:
            logger.error(f"启用钩子组失败: {e}")
            return False

    def get_global_settings(self) -> Dict[str, Any]:
        """
        获取全局设置

        Returns:
            dict: 全局设置字典
        """
        return self.config["global_settings"]

    def set_global_setting(self, key: str, value: Any) -> bool:
        """
        设置全局配置项

        Args:
            key: 配置键
            value: 配置值

        Returns:
            bool: 是否成功设置
        """
        try:
            self.config["global_settings"][key] = value
            logger.debug(f"已设置全局配置: {key} = {value}")
            return True

        except Exception as e:
            logger.error(f"设置全局配置失败: {e}")
            return False

    def get_hooks_for_version(self, ios_version: str) -> List[Dict[str, Any]]:
        """
        获取指定iOS版本的钩子

        Args:
            ios_version: iOS版本，格式为"ios_XX"

        Returns:
            list: 钩子列表
        """
        # 检查版本是否存在
        if ios_version not in self.config["hooks"]:
            logger.warning(f"未找到指定版本的钩子: {ios_version}，返回空列表")
            return []

        hooks = []

        # 收集直接钩子
        for hook in self.config["hooks"][ios_version]:
            # 如果是组引用，展开组中的钩子
            if hook.get("type") == HookType.GROUP.value:
                group_name = hook.get("group_name")
                if group_name in self.config["groups"]:
                    hooks.extend(self.config["groups"][group_name])
            else:
                hooks.append(hook)

        return hooks


class HookManager:
    """
    钩子管理器

    管理多个钩子配置，提供版本兼容性处理和钩子生成功能。
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        初始化钩子管理器

        Args:
            config_path: 配置文件路径，None表示使用默认配置
        """
        self.hook_config = HookConfiguration(config_path)

        # 如果未提供配置文件或加载失败，初始化默认配置
        if not config_path or not os.path.exists(config_path):
            self._initialize_default_hooks()
            logger.info("已初始化默认钩子配置")

    def _initialize_default_hooks(self) -> None:
        """初始化默认钩子配置"""
        # 文件操作钩子组
        self._init_file_operation_hooks()

        # 网络通信钩子组
        self._init_network_hooks()

        # 加密API钩子组
        self._init_crypto_hooks()

        # 用户界面钩子组
        self._init_ui_hooks()

        # 应用生命周期钩子组
        self._init_app_lifecycle_hooks()

        # 钥匙串访问钩子组
        self._init_keychain_hooks()

        # 隐私API钩子组 (iOS 16+)
        self._init_privacy_hooks()

        # 沙盒相关API钩子组
        self._init_sandbox_hooks()

        # 越狱检测钩子组
        self._init_jailbreak_detection_hooks()

        # 越狱特有API钩子组 (仅用于越狱设备)
        self._init_jailbreak_specific_hooks()

        # 启用基本钩子组（对所有iOS版本）
        self.hook_config.enable_group("file_operations")
        self.hook_config.enable_group("network_communication")
        self.hook_config.enable_group("crypto_apis")
        self.hook_config.enable_group("user_interface")
        self.hook_config.enable_group("app_lifecycle")
        self.hook_config.enable_group("keychain_access")

        # 有选择地启用其他钩子组，仅适用于特定iOS版本
        self.hook_config.enable_group("privacy_apis", ["ios_16", "ios_17"])
        self.hook_config.enable_group("sandbox_apis")
        self.hook_config.enable_group("jailbreak_detection_apis")

    def _init_file_operation_hooks(self) -> None:
        """初始化文件操作钩子组"""
        # NSFileManager方法
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="fileExistsAtPath:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="fileExistsAtPath:isDirectory:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="contentsAtPath:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="createFileAtPath:contents:attributes:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="removeItemAtPath:error:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="moveItemAtPath:toPath:error:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="copyItemAtPath:toPath:error:",
            is_class_method=False,
        )

        # C函数文件操作
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="fopen",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="fread",
            args_count=4,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="fwrite",
            args_count=4,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="fclose",
            args_count=1,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="open",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="read",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="write",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="close",
            args_count=1,
        )

        # NSData文件方法
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSData",
            method_name="dataWithContentsOfFile:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSData",
            method_name="writeToFile:atomically:",
            is_class_method=False,
        )

        # NSString文件方法
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSString",
            method_name="stringWithContentsOfFile:encoding:error:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "file_operations",
            HookType.OBJC_METHOD,
            class_name="NSString",
            method_name="writeToFile:atomically:encoding:error:",
            is_class_method=False,
        )

    def _init_network_hooks(self) -> None:
        """初始化网络通信钩子组"""
        # NSURLSession方法
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLSession",
            method_name="dataTaskWithURL:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLSession",
            method_name="dataTaskWithURL:completionHandler:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLSession",
            method_name="dataTaskWithRequest:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLSession",
            method_name="dataTaskWithRequest:completionHandler:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLSession",
            method_name="uploadTaskWithRequest:fromData:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLSession",
            method_name="downloadTaskWithURL:",
            is_class_method=False,
        )

        # NSURLConnection (旧API)
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLConnection",
            method_name="initWithRequest:delegate:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLConnection",
            method_name="sendSynchronousRequest:returningResponse:error:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLConnection",
            method_name="sendAsynchronousRequest:queue:completionHandler:",
            is_class_method=True,
        )

        # NSURLRequest和NSURLResponse
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLRequest",
            method_name="initWithURL:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSURLRequest",
            method_name="valueForHTTPHeaderField:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSMutableURLRequest",
            method_name="setValue:forHTTPHeaderField:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.OBJC_METHOD,
            class_name="NSHTTPURLResponse",
            method_name="statusCode",
            is_class_method=False,
        )

        # 套接字API
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="socket",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="connect",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="bind",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="listen",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="accept",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="send",
            args_count=4,
        )
        self.hook_config.add_to_group(
            "network_communication",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="recv",
            args_count=4,
        )

    def _init_crypto_hooks(self) -> None:
        """初始化加密API钩子组"""
        # CommonCrypto函数
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="libcommonCrypto.dylib",
            function_name="CCCrypt",
            args_count=7,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="libcommonCrypto.dylib",
            function_name="CCKeyDerivationPBKDF",
            args_count=7,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="libcommonCrypto.dylib",
            function_name="CCHmac",
            args_count=6,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="libcommonCrypto.dylib",
            function_name="CC_MD5",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="libcommonCrypto.dylib",
            function_name="CC_SHA1",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="libcommonCrypto.dylib",
            function_name="CC_SHA256",
            args_count=3,
        )

        # Security框架函数
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemAdd",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemCopyMatching",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemUpdate",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemDelete",
            args_count=1,
        )

        # TLS/SSL函数
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecTrustEvaluate",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecTrustSetAnchorCertificates",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SSLSetSessionOption",
            args_count=3,
        )

        # SecKey函数
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecKeyCreateSignature",
            args_count=4,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecKeyVerifySignature",
            args_count=5,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecKeyEncrypt",
            args_count=5,
        )
        self.hook_config.add_to_group(
            "crypto_apis",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecKeyDecrypt",
            args_count=5,
        )

    def _init_ui_hooks(self) -> None:
        """初始化用户界面钩子组"""
        # 视图控制器生命周期
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIViewController",
            method_name="viewDidLoad",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIViewController",
            method_name="viewWillAppear:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIViewController",
            method_name="viewDidAppear:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIViewController",
            method_name="viewWillDisappear:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIViewController",
            method_name="viewDidDisappear:",
            is_class_method=False,
        )

        # 用户交互
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIApplication",
            method_name="sendEvent:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UIControl",
            method_name="sendAction:to:forEvent:",
            is_class_method=False,
        )

        # 文本输入
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UITextField",
            method_name="setText:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UITextView",
            method_name="setText:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UITextField",
            method_name="text",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "user_interface",
            HookType.OBJC_METHOD,
            class_name="UITextView",
            method_name="text",
            is_class_method=False,
        )

    def _init_app_lifecycle_hooks(self) -> None:
        """初始化应用生命周期钩子组"""
        # 应用代理方法
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="application:didFinishLaunchingWithOptions:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="applicationWillResignActive:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="applicationDidEnterBackground:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="applicationWillEnterForeground:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="applicationDidBecomeActive:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="applicationWillTerminate:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "app_lifecycle",
            HookType.OBJC_METHOD,
            class_name="UIApplicationDelegate",
            method_name="application:openURL:options:",
            is_class_method=False,
        )

    def _init_keychain_hooks(self) -> None:
        """初始化钥匙串访问钩子组"""
        # 钥匙串服务API
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemAdd",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemCopyMatching",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemUpdate",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.C_FUNCTION,
            module_name="Security",
            function_name="SecItemDelete",
            args_count=1,
        )

        # 常见钥匙串封装库
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.OBJC_METHOD,
            class_name="KeychainItemWrapper",
            method_name="setObject:forKey:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.OBJC_METHOD,
            class_name="KeychainItemWrapper",
            method_name="objectForKey:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.OBJC_METHOD,
            class_name="SAMKeychain",
            method_name="passwordForService:account:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "keychain_access",
            HookType.OBJC_METHOD,
            class_name="SAMKeychain",
            method_name="setPassword:forService:account:",
            is_class_method=True,
        )

    def _init_privacy_hooks(self) -> None:
        """初始化隐私相关API钩子组 (iOS 16+)"""
        # Privacy API 新增于iOS 15/16
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="NSProcessInfo",
            method_name="isMacCatalystApp",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="NSProcessInfo",
            method_name="isiOSAppOnMac",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="getRelationship:ofDirectory:inDomain:toItemAtURL:error:",
            is_class_method=False,
        )

        # 隐私敏感API - 照片库访问
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="PHPhotoLibrary",
            method_name="authorizationStatusForAccessLevel:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="PHPhotoLibrary",
            method_name="requestAuthorizationForAccessLevel:handler:",
            is_class_method=True,
        )

        # 隐私敏感API - 位置服务
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="CLLocationManager",
            method_name="authorizationStatus",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="CLLocationManager",
            method_name="requestWhenInUseAuthorization",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="CLLocationManager",
            method_name="requestAlwaysAuthorization",
            is_class_method=False,
        )

        # 隐私敏感API - 相机/麦克风
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="AVCaptureDevice",
            method_name="authorizationStatusForMediaType:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="AVCaptureDevice",
            method_name="requestAccessForMediaType:completionHandler:",
            is_class_method=True,
        )

        # 隐私敏感API - 联系人
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="CNContactStore",
            method_name="authorizationStatusForEntityType:",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="CNContactStore",
            method_name="requestAccessForEntityType:completionHandler:",
            is_class_method=False,
        )

        # 隐私敏感API - iOS 16+ 设备状态
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="NSProcessInfo",
            method_name="thermalState",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="NSProcessInfo",
            method_name="isLowPowerModeEnabled",
            is_class_method=False,
        )

        # 隐私敏感API - APP跟踪透明度 (iOS 14.5+)
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="ATTrackingManager",
            method_name="trackingAuthorizationStatus",
            is_class_method=True,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="ATTrackingManager",
            method_name="requestTrackingAuthorizationWithCompletionHandler:",
            is_class_method=True,
        )

        # iOS 16+ 隐私敏感API - 剪贴板访问检测
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="UIPasteboard",
            method_name="changeCount",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="UIPasteboard",
            method_name="string",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="UIPasteboard",
            method_name="URL",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="UIPasteboard",
            method_name="image",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="UIPasteboard",
            method_name="dataForPasteboardType:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "privacy_apis",
            HookType.OBJC_METHOD,
            class_name="UIPasteboard",
            method_name="itemSetWithOptions:",
            is_class_method=False,
        )

    def _init_sandbox_hooks(self) -> None:
        """初始化沙盒相关API钩子组"""
        # 目录路径API
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="containerURLForSecurityApplicationGroupIdentifier:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="URLsForDirectory:inDomains:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="URLForDirectory:inDomain:appropriateForURL:create:error:",
            is_class_method=False,
        )

        # NSBundle路径API
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSBundle",
            method_name="bundlePath",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSBundle",
            method_name="resourcePath",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSBundle",
            method_name="sharedFrameworksPath",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSBundle",
            method_name="privateFrameworksPath",
            is_class_method=False,
        )

        # 应用组共享API
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSUserDefaults",
            method_name="initWithSuiteName:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="containerURLForSecurityApplicationGroupIdentifier:",
            is_class_method=False,
        )

        # 文件保护API
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="createFileAtPath:contents:attributes:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSData",
            method_name="writeToFile:options:error:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSURL",
            method_name="setResourceValue:forKey:error:",
            is_class_method=False,
        )

        # URL访问安全API
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSURL",
            method_name="checkResourceIsReachableAndReturnError:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="isReadableFileAtPath:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="isWritableFileAtPath:",
            is_class_method=False,
        )

        # 系统目录访问
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="opendir",
            args_count=1,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="readdir",
            args_count=1,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="stat",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "sandbox_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="lstat",
            args_count=2,
        )

    def _init_jailbreak_detection_hooks(self) -> None:
        """初始化越狱检测相关的API钩子组"""
        # 文件存在检测 - 通常用于检测越狱文件
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="fileExistsAtPath:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="stat",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="access",
            args_count=2,
        )

        # 进程列表检测 - 检测越狱相关进程
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="system",
            args_count=1,
        )
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="popen",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="fork",
            args_count=0,
        )

        # 动态库检测 - 检测越狱相关动态库
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libdyld.dylib",
            function_name="dlopen",
            args_count=2,
        )
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libdyld.dylib",
            function_name="dlsym",
            args_count=2,
        )

        # URL Scheme检测 - 检测越狱应用的URL Scheme
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.OBJC_METHOD,
            class_name="UIApplication",
            method_name="canOpenURL:",
            is_class_method=False,
        )

        # 沙盒完整性检测
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.OBJC_METHOD,
            class_name="NSFileManager",
            method_name="isWritableFileAtPath:",
            is_class_method=False,
        )
        self.hook_config.add_to_group(
            "jailbreak_detection_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="fopen",
            args_count=2,
        )

    def _init_jailbreak_specific_hooks(self) -> None:
        """初始化越狱设备特有API钩子组"""
        # 这些API只在越狱设备上可用
        # Cydia相关API
        self.hook_config.add_to_group(
            "jailbreak_specific_apis",
            HookType.OBJC_METHOD,
            class_name="Cydia",
            method_name="isInstalled",
            is_class_method=True,
        )

        # Substrate相关API
        self.hook_config.add_to_group(
            "jailbreak_specific_apis",
            HookType.C_FUNCTION,
            module_name="libsubstrate.dylib",
            function_name="MSHookFunction",
            args_count=3,
        )
        self.hook_config.add_to_group(
            "jailbreak_specific_apis",
            HookType.C_FUNCTION,
            module_name="libsubstrate.dylib",
            function_name="MSHookMessageEx",
            args_count=4,
        )

        # 文件系统根目录访问 - 通常在越狱设备上可写
        self.hook_config.add_to_group(
            "jailbreak_specific_apis",
            HookType.C_FUNCTION,
            module_name="libsystem_c.dylib",
            function_name="open",
            args_count=3,
        )

    def get_hooks_for_ios_version(self, ios_version: Any) -> Dict[str, Any]:
        """
        获取指定iOS版本的钩子配置

        Args:
            ios_version: iOS版本枚举值或字符串

        Returns:
            dict: 钩子配置字典
        """
        # 将枚举转换为字符串
        if hasattr(ios_version, "value"):
            version_str = f"ios_{ios_version.value}"
        else:
            version_str = f"ios_{ios_version}"

        # 获取指定版本的钩子
        hooks = self.hook_config.get_hooks_for_version(version_str)

        # 转换为适合返回的格式
        result = {
            "objc_hooks": [],
            "c_function_hooks": [],
            "swift_hooks": [],
            "monitor_file_operations": True,
            "monitor_network_communication": True,
            "monitor_crypto_apis": True,
            "monitor_ui_events": True,
        }

        for hook in hooks:
            hook_type = hook.get("type")

            if hook_type == HookType.OBJC_METHOD.value:
                result["objc_hooks"].append(hook)
            elif hook_type == HookType.C_FUNCTION.value:
                result["c_function_hooks"].append(hook)
            elif hook_type == HookType.SWIFT_METHOD.value:
                result["swift_hooks"].append(hook)

        return result

    def save_configuration(self, file_path: str) -> bool:
        """
        保存当前配置到文件

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否成功保存
        """
        return self.hook_config.save_to_file(file_path)


# 简单的使用示例
if __name__ == "__main__":
    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建钩子管理器
    hook_manager = HookManager()

    # 添加自定义钩子
    hook_manager.hook_config.add_objc_hook("CustomClass", "sensitiveMethod:", False)

    # 获取iOS 16的钩子配置
    hooks_config = hook_manager.get_hooks_for_ios_version("16")
    print(
        f"iOS 16钩子配置: {len(hooks_config['objc_hooks'])}个ObjC钩子, "
        f"{len(hooks_config['c_function_hooks'])}个C函数钩子, "
        f"{len(hooks_config['swift_hooks'])}个Swift钩子"
    )

    # 保存配置到文件
    hook_manager.save_configuration("hooks_config.json")

    print("钩子配置已保存到 hooks_config.json")
