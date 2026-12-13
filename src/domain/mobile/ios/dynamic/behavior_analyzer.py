"""
行为分析器

分析iOS应用的运行时行为，识别潜在的安全问题和异常模式。
支持API调用序列分析、敏感操作检测和行为关联。

作者: An Wu
版本: 1.0
创建日期: 2025-05-03
"""

import json
import logging
import re
import time
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple


# 日志配置
logger = logging.getLogger(__name__)


class ApiCall:
    """API调用信息类"""

    def __init__(self, event: Dict[str, Any]) -> None:
        """
        初始化API调用信息

        Args:
            event: API调用事件字典
        """
        self.event_type = event.get("type", "unknown")
        self.timestamp = event.get("timestamp", 0)

        # 方法/函数信息
        if "method_type" in event:
            self.call_type = event.get("method_type", "unknown")
            self.class_name = event.get("class_name", "")
            self.method_name = event.get("method_name", "")
            self.is_class_method = event.get("is_class_method", False)
        else:
            self.call_type = event.get("function_type", "unknown")
            self.module_name = event.get("module_name", "")
            self.function_name = event.get("function_name", "")

        # 线程信息
        self.thread_id = event.get("thread_id", 0)

        # 参数和返回值
        self.args = event.get("args", [])
        self.return_value = None
        self.duration_ms = 0

        # 堆栈信息
        self.backtrace = event.get("backtrace", "")

        # 对应的退出事件ID
        self.exit_event_id = None

        # 唯一ID
        self.id = f"{self.timestamp}_{self.thread_id}_{self.event_type}"

    def update_with_exit(self, exit_event: Dict[str, Any]) -> None:
        """
        使用退出事件更新调用信息

        Args:
            exit_event: API调用退出事件字典
        """
        self.return_value = exit_event.get("return_value")
        self.duration_ms = exit_event.get("duration_ms", 0)
        self.exit_event_id = exit_event.get("id", "")

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            dict: API调用的字典表示
        """
        result = {
            "id": self.id,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "thread_id": self.thread_id,
            "args": self.args,
            "return_value": self.return_value,
            "duration_ms": self.duration_ms,
            "backtrace": self.backtrace,
            "exit_event_id": self.exit_event_id,
        }

        if hasattr(self, "call_type"):
            result["call_type"] = self.call_type

            if self.call_type == "objc":
                result["class_name"] = self.class_name
                result["method_name"] = self.method_name
                result["is_class_method"] = self.is_class_method
            elif self.call_type == "swift":
                result["class_name"] = self.class_name
                result["method_name"] = self.method_name
            elif self.call_type == "c":
                result["module_name"] = self.module_name
                result["function_name"] = self.function_name

        return result

    def __str__(self) -> str:
        """
        字符串表示

        Returns:
            str: API调用的字符串表示
        """
        if hasattr(self, "call_type"):
            if self.call_type == "objc":
                method_prefix = "+" if self.is_class_method else "-"
                return f"{method_prefix}[{self.class_name} {self.method_name}]"
            if self.call_type == "swift":
                return f"{self.class_name}.{self.method_name}()"
            if self.call_type == "c":
                return f"{self.module_name}!{self.function_name}()"

        return f"Unknown API call: {self.id}"


class Behavior:
    """行为模式类"""

    def __init__(self, api_calls: List[ApiCall], behavior_type: str, description: str) -> None:
        """
        初始化行为模式

        Args:
            api_calls: 相关的API调用列表
            behavior_type: 行为类型
            description: 行为描述
        """
        self.api_calls = api_calls
        self.behavior_type = behavior_type
        self.description = description
        self.timestamp = api_calls[0].timestamp if api_calls else datetime.now().timestamp() * 1000
        self.severity = "info"  # 默认严重性级别
        self.confidence = 0.5  # 默认置信度

        # 唯一ID
        self.id = f"{self.timestamp}_{self.behavior_type}_{len(api_calls)}"

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            dict: 行为的字典表示
        """
        return {
            "id": self.id,
            "behavior_type": self.behavior_type,
            "description": self.description,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "confidence": self.confidence,
            "api_calls": [call.id for call in self.api_calls],
        }


class BehaviorAnalyzer:
    """
    行为分析器

    分析API调用序列，识别应用行为模式和潜在的安全问题。
    """

    def __init__(self, max_events: int = 10000) -> None:
        """
        初始化行为分析器

        Args:
            max_events: 最大保存的事件数量
        """
        self.max_events = max_events

        # 存储所有事件
        self.events = []

        # 按ID存储API调用
        self.api_calls = {}

        # 待处理的入口事件
        self.pending_entries = {}

        # 识别出的行为
        self.behaviors = []

        # 行为模式检测器
        self.behavior_detectors = [
            self._detect_file_access_patterns,
            self._detect_network_patterns,
            self._detect_crypto_patterns,
            self._detect_keychain_access_patterns,
            self._detect_privacy_related_patterns,
            self._detect_jailbreak_detection_patterns,
        ]

        # 特殊API分类
        self.sensitive_apis = self._initialize_sensitive_apis()

        logger.info("行为分析器初始化完成")

    def _initialize_sensitive_apis(self) -> Dict[str, List[str]]:
        """
        初始化敏感API分类

        Returns:
            dict: 敏感API分类字典
        """
        return {
            "file_access": [
                "fileExistsAtPath:",
                "contentsAtPath:",
                "createFileAtPath:",
                "removeItemAtPath:",
                "moveItemAtPath:",
                "copyItemAtPath:",
                "fopen",
                "fread",
                "fwrite",
                "open",
                "read",
                "write",
            ],
            "network": [
                "dataTaskWithURL:",
                "dataTaskWithRequest:",
                "uploadTaskWithRequest:",
                "downloadTaskWithURL:",
                "sendSynchronousRequest:",
                "sendAsynchronousRequest:",
                "socket",
                "connect",
                "bind",
                "listen",
                "accept",
                "send",
                "recv",
            ],
            "crypto": [
                "CCCrypt",
                "CCKeyDerivationPBKDF",
                "CCHmac",
                "CC_MD5",
                "CC_SHA1",
                "CC_SHA256",
                "SecKeyCreateSignature",
                "SecKeyVerifySignature",
                "SecKeyEncrypt",
                "SecKeyDecrypt",
            ],
            "keychain": [
                "SecItemAdd",
                "SecItemCopyMatching",
                "SecItemUpdate",
                "SecItemDelete",
                "setObject:forKey:",
                "objectForKey:",
                "passwordForService:account:",
                "setPassword:forService:account:",
            ],
            "privacy": [
                "startUpdatingLocation",
                "requestWhenInUseAuthorization",
                "requestAlwaysAuthorization",
                "locationManager:didUpdateLocations:",
                "addressBook",
                "ABAddressBookCopyArrayOfAllPeople",
                "requestAccessToEntityType:",
                "CNContactStore",
                "authorizationStatusForEntityType:",
                "PHPhotoLibrary",
            ],
            "jailbreak_detection": [
                "fileExistsAtPath:",
                "canOpenURL:",
                "stat",
                "system",
                "fork",
                "wait",
            ],
            "ui_interaction": [
                "setText:",
                "text",
                "sendAction:to:forEvent:",
                "becomeFirstResponder",
                "viewDidLoad",
                "viewWillAppear:",
                "viewDidAppear:",
            ],
            "app_lifecycle": [
                "application:didFinishLaunchingWithOptions:",
                "applicationWillResignActive:",
                "applicationDidEnterBackground:",
                "applicationWillEnterForeground:",
                "applicationDidBecomeActive:",
                "applicationWillTerminate:",
            ],
        }

    def process_api_call(self, event: Dict[str, Any]) -> None:
        """
        处理API调用入口事件

        Args:
            event: API调用入口事件字典
        """
        try:
            # 创建API调用对象
            api_call = ApiCall(event)

            # 添加到事件列表
            self.events.append(event)
            if len(self.events) > self.max_events:
                self.events.pop(0)

            # 存储待处理的入口事件
            self.pending_entries[api_call.id] = api_call

            # 记录日志
            logger.debug(f"收到API调用入口事件: {api_call}")

        except Exception as e:
            logger.error(f"处理API调用入口事件出错: {e}")

    def process_api_return(self, event: Dict[str, Any]) -> None:
        """
        处理API调用返回事件

        Args:
            event: API调用返回事件字典
        """
        try:
            # 获取相关信息
            thread_id = event.get("thread_id", 0)

            # 确定对应的入口事件
            entry_id = None
            for pending_id, pending_call in list(self.pending_entries.items()):
                # 匹配相同的线程ID和对应的类型
                if pending_call.thread_id == thread_id and pending_call.event_type.replace(
                    "_entry", ""
                ) == event.get("type", "").replace("_exit", ""):
                    # 检查方法/函数名匹配
                    if "method_type" in event and hasattr(pending_call, "method_name"):
                        method_name = event.get("method_name", "")
                        class_name = event.get("class_name", "")

                        if (
                            pending_call.method_name == method_name
                            and pending_call.class_name == class_name
                        ):
                            entry_id = pending_id
                            break
                    elif "function_type" in event and hasattr(pending_call, "function_name"):
                        function_name = event.get("function_name", "")
                        module_name = event.get("module_name", "")

                        if (
                            pending_call.function_name == function_name
                            and pending_call.module_name == module_name
                        ):
                            entry_id = pending_id
                            break

            if entry_id:
                # 更新API调用对象
                api_call = self.pending_entries.pop(entry_id)
                api_call.update_with_exit(event)

                # 保存完整的API调用
                self.api_calls[api_call.id] = api_call

                # 添加到事件列表
                self.events.append(event)
                if len(self.events) > self.max_events:
                    self.events.pop(0)

                # 分析API调用模式
                self._analyze_api_call(api_call)

                logger.debug(f"处理完成API调用: {api_call}, 耗时: {api_call.duration_ms}ms")
            else:
                logger.warning(f"未找到对应的API调用入口事件: {event}")

        except Exception as e:
            logger.error(f"处理API调用返回事件出错: {e}")

    def _analyze_api_call(self, api_call: ApiCall) -> None:
        """
        分析单个API调用

        Args:
            api_call: API调用对象
        """
        try:
            # 运行所有行为检测器
            for detector in self.behavior_detectors:
                detector(api_call)

        except Exception as e:
            logger.error(f"分析API调用出错: {e}")

    def _detect_file_access_patterns(self, api_call: ApiCall) -> None:
        """
        检测文件访问模式

        Args:
            api_call: API调用对象
        """
        # 检查是否为文件访问API
        method_name = getattr(api_call, "method_name", "") or getattr(api_call, "function_name", "")
        if not method_name:
            return

        # 检查API是否在敏感列表中
        if method_name not in self.sensitive_apis["file_access"]:
            return

        # 检查是否访问敏感文件路径
        sensitive_paths = [
            "/private/",
            "/var/mobile/",
            "/etc/hosts",
            "/bin/bash",
            "/usr/bin/ssh",
            "/Applications/",
            "/Library/MobileSubstrate",
            "/jailbreak",
            "Cydia.app",
            "Documents/",
            "Library/Caches/",
            "tmp/",
        ]

        path_arg = None

        # 从参数中提取路径
        for arg in api_call.args:
            if isinstance(arg, dict) and arg.get("type") == "string":
                value = arg.get("value", "")
                if any(path in value for path in sensitive_paths):
                    path_arg = value
                    break

        if path_arg:
            # 创建行为对象
            behavior = Behavior(
                [api_call], "sensitive_file_access", f"应用访问了敏感文件路径: {path_arg}"
            )

            # 设置严重性和置信度
            if any(p in path_arg for p in ["/private/", "/var/mobile/", "/etc/hosts", "/bin/bash"]):
                behavior.severity = "high"
                behavior.confidence = 0.9
            else:
                behavior.severity = "medium"
                behavior.confidence = 0.7

            # 添加到行为列表
            self.behaviors.append(behavior)
            logger.info(f"检测到敏感文件访问: {path_arg}")

    def _detect_network_patterns(self, api_call: ApiCall) -> None:
        """
        检测网络通信模式

        Args:
            api_call: API调用对象
        """
        # 检查是否为网络API
        method_name = getattr(api_call, "method_name", "") or getattr(api_call, "function_name", "")
        if not method_name:
            return

        # 检查API是否在敏感列表中
        if method_name not in self.sensitive_apis["network"]:
            return

        # 检查是否使用不安全的HTTP连接
        insecure_url = False
        url_arg = None

        # 从参数中提取URL
        for arg in api_call.args:
            if isinstance(arg, dict) and arg.get("type") == "string":
                value = arg.get("value", "")
                if value.startswith("http:"):
                    insecure_url = True
                    url_arg = value
                    break
                elif value.startswith("https:"):
                    url_arg = value

        if insecure_url and url_arg:
            # 创建行为对象
            behavior = Behavior(
                [api_call], "insecure_network_connection", f"应用使用了不安全的HTTP连接: {url_arg}"
            )

            # 设置严重性和置信度
            behavior.severity = "high"
            behavior.confidence = 0.9

            # 添加到行为列表
            self.behaviors.append(behavior)
            logger.info(f"检测到不安全的网络连接: {url_arg}")

        # 检查是否发送敏感数据
        # 由于参数处理方式的限制，这里简化为对URL的检查
        sensitive_endpoints = [
            "login",
            "signin",
            "auth",
            "password",
            "credentials",
            "payment",
            "credit",
        ]

        if url_arg and any(endpoint in url_arg.lower() for endpoint in sensitive_endpoints):
            # 创建行为对象
            behavior = Behavior(
                [api_call], "sensitive_data_transmission", f"应用可能正在传输敏感数据: {url_arg}"
            )

            # 设置严重性和置信度
            behavior.severity = "medium"
            behavior.confidence = 0.6  # 基于URL的推断，置信度较低

            # 添加到行为列表
            self.behaviors.append(behavior)
            logger.info(f"检测到可能的敏感数据传输: {url_arg}")

    def _detect_crypto_patterns(self, api_call: ApiCall) -> None:
        """
        检测加密API使用模式

        Args:
            api_call: API调用对象
        """
        # 检查是否为加密API
        method_name = getattr(api_call, "method_name", "") or getattr(api_call, "function_name", "")
        if not method_name:
            return

        # 检查API是否在敏感列表中
        if method_name not in self.sensitive_apis["crypto"]:
            return

        # 特别关注的弱加密函数
        weak_crypto = ["CC_MD5", "CC_SHA1"]

        if method_name in weak_crypto:
            # 创建行为对象
            behavior = Behavior(
                [api_call], "weak_crypto_usage", f"应用使用了弱加密算法: {method_name}"
            )

            # 设置严重性和置信度
            behavior.severity = "high"
            behavior.confidence = 0.9

            # 添加到行为列表
            self.behaviors.append(behavior)
            logger.info(f"检测到弱加密算法使用: {method_name}")

        # 分析加密操作的参数
        # 这里主要关注CCCrypt函数
        if method_name == "CCCrypt":
            # CCCrypt的第一个参数是操作类型 (0=加密, 1=解密)
            # 第二个参数是算法类型 (0=AES128, 1=DES, 2=3DES)
            operation = None
            algorithm = None

            if len(api_call.args) >= 2:
                # 尝试提取操作类型
                if api_call.args[0].get("type") == "number":
                    operation = api_call.args[0].get("value")

                # 尝试提取算法类型
                if api_call.args[1].get("type") == "number":
                    algorithm = api_call.args[1].get("value")

            # 检查是否使用弱加密算法 (DES/3DES)
            if algorithm in [1, 2]:  # DES或3DES
                # 创建行为对象
                behavior = Behavior(
                    [api_call],
                    "weak_crypto_algorithm",
                    f"应用使用了弱加密算法: {'DES' if algorithm == 1 else '3DES'}",
                )

                # 设置严重性和置信度
                behavior.severity = "high"
                behavior.confidence = 0.9

                # 添加到行为列表
                self.behaviors.append(behavior)
                logger.info(f"检测到弱加密算法使用: {'DES' if algorithm == 1 else '3DES'}")

    def _detect_keychain_access_patterns(self, api_call: ApiCall) -> None:
        """
        检测钥匙串访问模式

        Args:
            api_call: API调用对象
        """
        # 检查是否为钥匙串访问API
        method_name = getattr(api_call, "method_name", "") or getattr(api_call, "function_name", "")
        if not method_name:
            return

        # 检查API是否在敏感列表中
        if method_name not in self.sensitive_apis["keychain"]:
            return

        # 记录钥匙串访问，这本身不是问题，但值得注意
        behavior = Behavior([api_call], "keychain_access", f"应用访问了钥匙串: {method_name}")

        # 设置严重性和置信度
        behavior.severity = "info"
        behavior.confidence = 0.9

        # 添加到行为列表
        self.behaviors.append(behavior)
        logger.debug(f"检测到钥匙串访问: {method_name}")

        # 检查是否以不安全方式存储敏感数据
        # 分析SecItemAdd操作的参数
        if method_name == "SecItemAdd" and len(api_call.args) >= 1:
            # 分析参数中的安全属性
            # 由于无法直接访问参数内容，这里使用简化的启发式方法
            security_checked = False

            # 理想情况下，我们希望检查kSecAttrAccessible属性是否设置为安全值
            # 但由于无法直接解析复杂参数，这里只记录访问并在分析完整应用后再判断

            if not security_checked:
                # 创建行为对象
                behavior = Behavior(
                    [api_call],
                    "keychain_security_check",
                    "应用使用钥匙串存储数据，需要进一步分析安全属性设置",
                )

                # 设置严重性和置信度
                behavior.severity = "medium"
                behavior.confidence = 0.5

                # 添加到行为列表
                self.behaviors.append(behavior)
                logger.info("检测到钥匙串数据存储，需要进一步分析安全属性")

    def _detect_privacy_related_patterns(self, api_call: ApiCall) -> None:
        """
        检测隐私相关模式

        Args:
            api_call: API调用对象
        """
        # 检查是否为隐私相关API
        method_name = getattr(api_call, "method_name", "") or getattr(api_call, "function_name", "")
        if not method_name:
            return

        # 检查API是否在敏感列表中
        if method_name not in self.sensitive_apis["privacy"]:
            return

        # 确定隐私数据类型
        privacy_type = "未知"
        if "Location" in method_name:
            privacy_type = "位置信息"
        elif "AddressBook" in method_name or "Contact" in method_name:
            privacy_type = "通讯录"
        elif "Photo" in method_name:
            privacy_type = "照片库"

        # 创建行为对象
        behavior = Behavior(
            [api_call], "privacy_data_access", f"应用访问了隐私数据: {privacy_type}"
        )

        # 设置严重性和置信度
        behavior.severity = "medium"
        behavior.confidence = 0.9

        # 添加到行为列表
        self.behaviors.append(behavior)
        logger.info(f"检测到隐私数据访问: {privacy_type}")

    def _detect_jailbreak_detection_patterns(self, api_call: ApiCall) -> None:
        """
        检测越狱检测模式

        Args:
            api_call: API调用对象
        """
        # 检查是否为可能的越狱检测API
        method_name = getattr(api_call, "method_name", "") or getattr(api_call, "function_name", "")
        if not method_name:
            return

        # 检查API是否在敏感列表中
        if method_name not in self.sensitive_apis["jailbreak_detection"]:
            return

        # 检查是否访问越狱指示器文件或路径
        jailbreak_indicators = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt",
            "/private/var/stash",
            "/usr/libexec/sftp-server",
            "/usr/bin/ssh",
            "cydia://",
            "/var/cache/apt",
            "/var/lib/cydia",
            "/var/log/syslog",
            "/var/tmp/cydia.log",
            "/bin/sh",
        ]

        # 检查文件路径参数
        path_arg = None
        for arg in api_call.args:
            if isinstance(arg, dict) and arg.get("type") == "string":
                value = arg.get("value", "")
                if any(indicator in value for indicator in jailbreak_indicators):
                    path_arg = value
                    break

        if path_arg:
            # 创建行为对象
            behavior = Behavior([api_call], "jailbreak_detection", f"应用检测越狱: {path_arg}")

            # 设置严重性和置信度
            behavior.severity = "info"  # 越狱检测本身不是安全问题
            behavior.confidence = 0.9

            # 添加到行为列表
            self.behaviors.append(behavior)
            logger.info(f"检测到越狱检测行为: {path_arg}")

    def get_events(
        self, event_types: Optional[List[str]] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        获取事件列表

        Args:
            event_types: 要过滤的事件类型列表，None表示所有类型
            limit: 最大返回数量

        Returns:
            list: 事件列表
        """
        if event_types:
            filtered_events = [e for e in self.events if e.get("type") in event_types]
        else:
            filtered_events = self.events

        # 按时间戳排序
        sorted_events = sorted(filtered_events, key=lambda e: e.get("timestamp", 0), reverse=True)

        return sorted_events[:limit]

    def get_api_calls(
        self, class_name: Optional[str] = None, method_name: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        获取API调用列表

        Args:
            class_name: 过滤的类名，None表示所有类
            method_name: 过滤的方法名，None表示所有方法
            limit: 最大返回数量

        Returns:
            list: API调用列表
        """
        filtered_calls = []

        for call in self.api_calls.values():
            match = True

            if class_name:
                call_class = getattr(call, "class_name", "")
                if not call_class or class_name not in call_class:
                    match = False

            if method_name and match:
                call_method = getattr(call, "method_name", "") or getattr(call, "function_name", "")
                if not call_method or method_name not in call_method:
                    match = False

            if match:
                filtered_calls.append(call.to_dict())

        # 按时间戳排序
        sorted_calls = sorted(filtered_calls, key=lambda c: c.get("timestamp", 0), reverse=True)

        return sorted_calls[:limit]

    def get_behaviors(
        self,
        behavior_types: Optional[List[str]] = None,
        min_severity: str = "info",
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        获取行为列表

        Args:
            behavior_types: 过滤的行为类型列表，None表示所有类型
            min_severity: 最低严重性级别
            limit: 最大返回数量

        Returns:
            list: 行为列表
        """
        # 严重性级别映射
        severity_levels = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

        min_level = severity_levels.get(min_severity, 0)

        filtered_behaviors = []
        for behavior in self.behaviors:
            match = True

            # 检查严重性级别
            behavior_level = severity_levels.get(behavior.severity, 0)
            if behavior_level < min_level:
                match = False

            # 检查行为类型
            if behavior_types and behavior.behavior_type not in behavior_types:
                match = False

            if match:
                filtered_behaviors.append(behavior.to_dict())

        # 按时间戳排序
        sorted_behaviors = sorted(
            filtered_behaviors, key=lambda b: b.get("timestamp", 0), reverse=True
        )

        return sorted_behaviors[:limit]

    def get_recent_behaviors(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        获取最近的行为

        Args:
            limit: 最大返回数量

        Returns:
            list: 行为列表
        """
        # 按时间戳排序
        sorted_behaviors = sorted(self.behaviors, key=lambda b: b.timestamp, reverse=True)

        return [b.to_dict() for b in sorted_behaviors[:limit]]

    def get_behavior_summary(self) -> Dict[str, Any]:
        """
        获取行为分析摘要

        Returns:
            dict: 摘要信息
        """
        # 按行为类型和严重性统计
        behavior_counts = defaultdict(int)
        severity_counts = defaultdict(int)

        for behavior in self.behaviors:
            behavior_counts[behavior.behavior_type] += 1
            severity_counts[behavior.severity] += 1

        # 生成摘要
        summary = {
            "total_behaviors": len(self.behaviors),
            "behavior_types": dict(behavior_counts),
            "severity_levels": dict(severity_counts),
            "high_severity_count": severity_counts.get("high", 0)
            + severity_counts.get("critical", 0),
            "recommendation": self._generate_recommendation(),
        }

        return summary

    def _generate_recommendation(self) -> str:
        """
        生成安全建议

        Returns:
            str: 安全建议文本
        """
        recommendations = []

        # 分析已识别的行为生成建议
        behavior_types = set(b.behavior_type for b in self.behaviors)

        if "insecure_network_connection" in behavior_types:
            recommendations.append(
                "应用使用了不安全的HTTP连接，建议升级到HTTPS以保护数据传输安全。"
            )

        if "weak_crypto_usage" in behavior_types or "weak_crypto_algorithm" in behavior_types:
            recommendations.append(
                "应用使用了弱加密算法，建议使用更安全的加密方法，如AES-256和SHA-256。"
            )

        if "sensitive_file_access" in behavior_types:
            recommendations.append(
                "应用访问了敏感文件路径，应确保这些访问是必要的，并实施适当的访问控制。"
            )

        if "privacy_data_access" in behavior_types:
            recommendations.append(
                "应用访问了用户隐私数据，确保遵循最小权限原则，并向用户明确说明数据用途。"
            )

        if "keychain_security_check" in behavior_types:
            recommendations.append(
                "应用使用钥匙串存储数据，确保设置了适当的安全属性，如kSecAttrAccessibleWhenUnlockedThisDeviceOnly。"
            )

        # 如果没有特定建议，提供一般性建议
        if not recommendations:
            if len(self.behaviors) > 0:
                recommendations.append("根据应用行为分析，建议进行更深入的安全评估以识别潜在风险。")
            else:
                recommendations.append("未检测到明显的安全问题，但仍建议进行全面的安全评估。")

        return "\n".join(recommendations)


# 简单的使用示例
if __name__ == "__main__":
    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建行为分析器
    analyzer = BehaviorAnalyzer()

    # 模拟API调用事件
    entry_event = {
        "type": "method_entry",
        "method_type": "objc",
        "class_name": "NSURLSession",
        "method_name": "dataTaskWithURL:",
        "is_class_method": False,
        "thread_id": 1,
        "timestamp": int(time.time() * 1000),
        "args": [
            {
                "type": "objc_object",
                "class_name": "NSURLSession",
                "description": "<NSURLSession: 0x12345678>",
            },
            {"type": "string", "value": "http://example.com/login"},
        ],
        "backtrace": "stack trace here",
    }

    exit_event = {
        "type": "method_exit",
        "method_type": "objc",
        "class_name": "NSURLSession",
        "method_name": "dataTaskWithURL:",
        "is_class_method": False,
        "thread_id": 1,
        "timestamp": int(time.time() * 1000) + 100,  # 100ms后
        "duration_ms": 100,
        "return_value": {
            "type": "objc_object",
            "class_name": "NSURLSessionDataTask",
            "description": "<NSURLSessionDataTask: 0x87654321>",
        },
    }

    # 处理事件
    analyzer.process_api_call(entry_event)
    analyzer.process_api_return(exit_event)

    # 获取检测到的行为
    behaviors = analyzer.get_behaviors()
    print(f"检测到{len(behaviors)}个行为")

    for behavior in behaviors:
        print(f"行为类型: {behavior['behavior_type']}")
        print(f"描述: {behavior['description']}")
        print(f"严重性: {behavior['severity']}")
        print(f"置信度: {behavior['confidence']}")
        print("---")

    # 获取摘要
    summary = analyzer.get_behavior_summary()
    print("行为分析摘要:")
    print(f"总行为数: {summary['total_behaviors']}")
    print(f"高严重性行为数: {summary['high_severity_count']}")
    print("建议:")
    print(summary["recommendation"])
