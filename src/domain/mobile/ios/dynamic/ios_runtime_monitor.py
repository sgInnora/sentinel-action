"""
iOS运行时监控核心模块

提供iOS应用动态监控的核心功能，包括启动、挂载和管理监控会话。
支持多种设备类型和iOS版本，提供兼容不同iOS版本的运行时监控能力。

作者: An Wu
版本: 1.0
创建日期: 2025-05-03
"""

import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from enum import Enum
from typing import Any, Dict, List, Optional, Protocol, Union, runtime_checkable


# --- Hexagonal port (G19): the domain depends on this abstraction, never on
# src.infrastructure directly. The concrete provider (stnel/certus) is injected
# by the composition root via set_frida_provider(); a string-based importlib
# fallback resolves it lazily for backward compatibility — so this module has no
# *static* import of src.infrastructure (enforced by the import-linter contract).
@runtime_checkable
class FridaModuleProvider(Protocol):
    """Provides the dynamic-instrumentation module (stnel/certus)."""

    def __call__(self) -> Any: ...


_frida_provider: Optional[Callable[[], Any]] = None


def set_frida_provider(provider: Optional[Callable[[], Any]]) -> None:
    """Inject the Frida-module provider (hexagonal composition-root hook).

    Pass None to reset (e.g. in tests).
    """
    global _frida_provider
    _frida_provider = provider
    _LazyFridaModule._module = None  # reset cached resolution


class _LazyFridaModule:
    """Lazy proxy: resolves the real module on first attribute access so the
    domain layer imports no infrastructure at module-load time."""

    _module: Any = None

    @classmethod
    def _resolve(cls) -> Any:
        if cls._module is None:
            if _frida_provider is not None:
                cls._module = _frida_provider()
            else:
                import importlib

                mod = importlib.import_module("src.infrastructure.frida.stnel_global")
                cls._module = mod.get_frida_module()
        return cls._module

    def __getattr__(self, name: str) -> Any:
        return getattr(self._resolve(), name)


frida = _LazyFridaModule()

# Innora-Sentinel内部模块导入
from .anomaly_detection import AnomalyDetector
from .api_hooking import HookConfiguration, HookManager
from .behavior_analyzer import BehaviorAnalyzer


# 日志配置
logger = logging.getLogger(__name__)


class DeviceType(Enum):
    """设备类型枚举"""

    SIMULATOR = "simulator"  # iOS模拟器
    PHYSICAL_DEVICE = "physical"  # 物理设备
    JAILBROKEN = "jailbroken"  # 越狱设备


class iOSVersion(Enum):
    """iOS版本枚举"""

    IOS_14 = "14"
    IOS_15 = "15"
    IOS_16 = "16"
    IOS_17 = "17"


class RuntimeMonitor:
    """
    iOS运行时监控器

    提供对iOS应用程序运行时行为的监控功能，包括API调用、网络活动和文件访问等。
    支持不同iOS版本和设备类型，提供统一的监控接口。
    """

    def __init__(
        self,
        app_bundle_id: str,
        device_id: Optional[str] = None,
        device_type: DeviceType = DeviceType.SIMULATOR,
        ios_version: Optional[iOSVersion] = None,
        hook_config_path: Optional[str] = None,
    ):
        """
        初始化iOS运行时监控器

        Args:
            app_bundle_id: 应用程序的Bundle ID
            device_id: 设备ID，None表示使用默认设备
            device_type: 设备类型，默认为模拟器
            ios_version: iOS版本，None表示自动检测
            hook_config_path: 钩子配置文件路径，None表示使用默认配置
        """
        self.app_bundle_id = app_bundle_id
        self.device_id = device_id
        self.device_type = device_type
        self.ios_version = ios_version

        # 初始化Frida相关组件
        self.device = None
        self.session = None
        self.script = None

        # 初始化钩子管理器
        if hook_config_path:
            self.hook_manager = HookManager(hook_config_path)
        else:
            # 使用默认配置
            script_dir = os.path.dirname(os.path.abspath(__file__))
            default_config = os.path.join(script_dir, "config", "default_hooks.json")
            self.hook_manager = HookManager(default_config)

        # 初始化行为分析器和异常检测器
        self.behavior_analyzer = BehaviorAnalyzer()
        self.anomaly_detector = AnomalyDetector()

        # 监控状态
        self.is_running = False
        self.monitor_thread = None
        self.event_queue = []
        self.stop_event = threading.Event()

        # 捕获的文件访问事件 (G13: 替代原 bare pass 的真实收集)
        self.file_access_events: List[Dict[str, Any]] = []

        # 监控会话ID
        self.session_id = str(uuid.uuid4())

        # 缓存目录
        self.cache_dir = tempfile.mkdtemp(prefix="ios_monitor_")

        logger.info(f"iOS运行时监控器初始化完成: {app_bundle_id}, 会话ID: {self.session_id}")

    def start(self) -> bool:
        """
        启动监控会话

        Returns:
            bool: 是否成功启动监控
        """
        if self.is_running:
            logger.warning("监控会话已在运行中")
            return True

        try:
            # 连接设备
            if not self._connect_device():
                return False

            # 加载和配置Frida脚本
            if not self._load_frida_script():
                return False

            # 开始监控线程
            self.stop_event.clear()
            self.monitor_thread = threading.Thread(target=self._monitoring_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

            self.is_running = True
            logger.info(f"iOS运行时监控会话已启动: {self.app_bundle_id}")
            return True

        except Exception as e:
            logger.error(f"启动监控会话失败: {e}")
            self._cleanup()
            return False

    def stop(self) -> None:
        """停止监控会话"""
        if not self.is_running:
            logger.warning("没有运行中的监控会话")
            return

        logger.info("正在停止iOS运行时监控会话...")
        self.stop_event.set()

        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=5)

        self._cleanup()
        self.is_running = False
        logger.info("iOS运行时监控会话已停止")

    def _connect_device(self) -> bool:
        """
        连接到iOS设备

        Returns:
            bool: 是否成功连接设备
        """
        if not frida:
            logger.error("Frida库未安装，无法连接设备")
            return False

        try:
            if self.device_id:
                # 使用指定的设备ID连接
                self.device = frida.get_device(self.device_id)
            elif self.device_type == DeviceType.SIMULATOR:
                # 连接到模拟器
                simulator_devices = [d for d in frida.enumerate_devices() if "Simulator" in d.name]
                if simulator_devices:
                    self.device = simulator_devices[0]
                else:
                    # 尝试使用默认方式连接
                    self.device = frida.get_local_device()
            elif self.device_type == DeviceType.JAILBROKEN:
                # 连接到越狱设备，尝试使用USB连接
                usb_devices = [d for d in frida.enumerate_devices() if d.type == "tether"]
                if usb_devices:
                    self.device = usb_devices[0]
                else:
                    logger.error("未找到连接的越狱设备")
                    return False
            else:
                # 默认使用USB连接物理设备
                self.device = frida.get_usb_device()

            logger.info(f"已连接到设备: {self.device.name}, ID: {self.device.id}")

            # 如果应用未运行，尝试启动应用
            self._ensure_app_running()

            # 附加到目标应用
            self.session = self.device.attach(self.app_bundle_id)
            logger.info(f"已附加到应用: {self.app_bundle_id}")

            # 自动检测iOS版本(如果未指定)
            if not self.ios_version:
                self._detect_ios_version()

            return True

        except frida.ServerNotRunningError:
            logger.error("Frida服务器未运行，请确保在设备上启动了frida-server")
            return False
        except frida.ProcessNotFoundError:
            logger.error(f"未找到目标应用: {self.app_bundle_id}")
            return False
        except Exception as e:
            logger.error(f"连接设备失败: {e}")
            return False

    def _ensure_app_running(self) -> None:
        """确保目标应用正在运行"""
        try:
            # 检查应用是否已在运行
            processes = self.device.enumerate_processes()
            app_running = any(p.name == self.app_bundle_id for p in processes)

            if not app_running:
                logger.info(f"应用 {self.app_bundle_id} 未运行，尝试启动...")
                pid = self.device.spawn([self.app_bundle_id])
                self.device.resume(pid)
                logger.info(f"已启动应用 {self.app_bundle_id}, PID: {pid}")
                # 等待应用启动
                time.sleep(1)
        except Exception as e:
            logger.warning(f"检查/启动应用时出错: {e}")

    def _detect_ios_version(self) -> None:
        """检测设备的iOS版本"""
        try:
            # 使用系统信息API获取iOS版本
            script = self.session.create_script(
                """
            ObjC.schedule(ObjC.mainQueue, function() {
                var UIDevice = ObjC.classes.UIDevice;
                var currentDevice = UIDevice.currentDevice();
                var systemVersion = currentDevice.systemVersion().toString();
                send({type: 'system_version', version: systemVersion});
            });
            """
            )

            def on_message(message: Any, data: Any) -> None:
                if message["type"] == "send":
                    payload = message["payload"]
                    if payload["type"] == "system_version":
                        version_str = payload["version"]
                        major_version = version_str.split(".")[0]
                        if major_version == "14":
                            self.ios_version = iOSVersion.IOS_14
                        elif major_version == "15":
                            self.ios_version = iOSVersion.IOS_15
                        elif major_version == "16":
                            self.ios_version = iOSVersion.IOS_16
                        elif major_version == "17":
                            self.ios_version = iOSVersion.IOS_17
                        else:
                            logger.warning(f"未知iOS版本: {version_str}，使用最新版本配置")
                            self.ios_version = iOSVersion.IOS_17

                        logger.info(f"检测到iOS版本: {self.ios_version.value}")

            script.on("message", on_message)
            script.load()
            time.sleep(1)  # 等待消息回调
            script.unload()

        except Exception as e:
            logger.warning(f"无法检测iOS版本: {e}，使用最新版本配置")
            self.ios_version = iOSVersion.IOS_17

    def _load_frida_script(self) -> bool:
        """
        加载Frida监控脚本

        Returns:
            bool: 是否成功加载脚本
        """
        try:
            # 获取适合当前iOS版本的钩子配置
            hooks_config = self.hook_manager.get_hooks_for_ios_version(self.ios_version)

            # 生成Frida脚本
            script_content = self._generate_frida_script(hooks_config)

            # 保存脚本到临时文件(用于调试)
            script_path = os.path.join(self.cache_dir, f"frida_script_{self.session_id}.js")
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script_content)

            # 创建并加载脚本
            self.script = self.session.create_script(script_content)

            # 设置消息处理回调
            self.script.on("message", self._on_message)

            # 加载脚本
            self.script.load()
            logger.info("Frida监控脚本已加载")

            return True

        except Exception as e:
            logger.error(f"加载Frida脚本失败: {e}")
            return False

    def _generate_frida_script(self, hooks_config: Dict[str, Any]) -> str:
        """
        根据钩子配置生成Frida脚本

        Args:
            hooks_config: 钩子配置字典

        Returns:
            str: 生成的Frida脚本内容
        """
        # 基础脚本框架
        script_template = """
        (function() {
            'use strict';

            // 全局配置
            const CONFIG = {
                sessionId: '%s',
                iosVersion: '%s',
                logLevel: 'info',  // debug, info, warning, error
                includeBacktrace: true,
                captureArguments: true,
                captureReturnValue: true,
                maxArgumentSize: 4096,
                maxStringLength: 1024
            };

            // 日志工具
            const LOG = {
                debug: function(message) {
                    if (CONFIG.logLevel === 'debug') {
                        console.log('[DEBUG] ' + message);
                    }
                },
                info: function(message) {
                    if (['debug', 'info'].includes(CONFIG.logLevel)) {
                        console.log('[INFO] ' + message);
                    }
                },
                warn: function(message) {
                    if (['debug', 'info', 'warning'].includes(CONFIG.logLevel)) {
                        console.log('[WARN] ' + message);
                    }
                },
                error: function(message) {
                    console.log('[ERROR] ' + message);
                }
            };

            // 获取当前调用堆栈
            function getStackTrace() {
                if (!CONFIG.includeBacktrace) return '';
                return Thread.backtrace(this.context, Backtracer.ACCURATE)
                    .map(DebugSymbol.fromAddress)
                    .join('\\n');
            }

            // 处理和发送参数数据
            function processArgs(args) {
                if (!CONFIG.captureArguments) return null;

                const processedArgs = [];
                for (let i = 0; i < args.length; i++) {
                    try {
                        // 处理不同类型的参数
                        let arg = args[i];
                        let type = typeof arg;

                        if (arg === null) {
                            processedArgs.push({type: 'null', value: null});
                        }
                        else if (type === 'undefined') {
                            processedArgs.push({type: 'undefined', value: undefined});
                        }
                        else if (type === 'number' || type === 'boolean') {
                            processedArgs.push({type: type, value: arg});
                        }
                        else if (type === 'string') {
                            // 限制字符串长度
                            if (arg.length > CONFIG.maxStringLength) {
                                arg = arg.substring(0, CONFIG.maxStringLength) + '...';
                            }
                            processedArgs.push({type: 'string', value: arg});
                        }
                        else if (type === 'object') {
                            // 处理ObjC对象
                            if (ObjC.available && arg.$kind === 'instance') {
                                let className = arg.$className || 'Unknown';
                                let description = '';
                                try {
                                    description = arg.toString();
                                    if (description.length > CONFIG.maxStringLength) {
                                        description = description.substring(0, CONFIG.maxStringLength) + '...';
                                    }
                                } catch (e) {
                                    description = '[Object description failed]';
                                }

                                processedArgs.push({
                                    type: 'objc_object',
                                    class_name: className,
                                    description: description,
                                    address: arg.$handle.toString()
                                });
                            } else {
                                // 其他JavaScript对象
                                try {
                                    let json = JSON.stringify(arg);
                                    if (json.length > CONFIG.maxArgumentSize) {
                                        json = json.substring(0, CONFIG.maxArgumentSize) + '...';
                                    }
                                    processedArgs.push({type: 'object', value: json});
                                } catch (e) {
                                    processedArgs.push({type: 'object', value: '[Complex Object]'});
                                }
                            }
                        }
                        else {
                            processedArgs.push({type: type, value: '[Unknown]'});
                        }
                    } catch (e) {
                        processedArgs.push({type: 'error', value: 'Error processing argument: ' + e.message});
                    }
                }
                return processedArgs;
            }

            // 发送监控事件
            function sendEvent(event) {
                try {
                    send({
                        type: 'monitor_event',
                        session_id: CONFIG.sessionId,
                        timestamp: new Date().getTime(),
                        event: event
                    });
                } catch (e) {
                    LOG.error('发送事件失败: ' + e.message);
                }
            }

            // 钩子实现
            const Hooks = {
                // API监控钩子方法
                interceptObjCMethod: function(className, methodName, isClassMethod) {
                    try {
                        let targetClass = ObjC.classes[className];
                        if (!targetClass) {
                            LOG.warn('类 ' + className + ' 不存在');
                            return;
                        }

                        let method = isClassMethod ? targetClass[methodName] : targetClass.prototype[methodName];
                        if (!method) {
                            LOG.warn('方法 ' + methodName + ' 在类 ' + className + ' 中不存在');
                            return;
                        }

                        Interceptor.attach(method.implementation, {
                            onEnter: function(args) {
                                try {
                                    this.className = className;
                                    this.methodName = methodName;
                                    this.isClassMethod = isClassMethod;
                                    this.startTime = new Date().getTime();
                                    this.args = args;
                                    this.threadId = Thread.getCurrentThreadId();
                                    this.backtrace = getStackTrace();

                                    const processedArgs = processArgs(args);

                                    sendEvent({
                                        type: 'method_entry',
                                        method_type: 'objc',
                                        class_name: className,
                                        method_name: methodName,
                                        is_class_method: isClassMethod,
                                        thread_id: this.threadId,
                                        args: processedArgs,
                                        backtrace: this.backtrace
                                    });
                                } catch (e) {
                                    LOG.error('onEnter 处理失败: ' + e.message);
                                }
                            },
                            onLeave: function(retval) {
                                try {
                                    const endTime = new Date().getTime();
                                    const duration = endTime - this.startTime;

                                    let returnValue = null;
                                    if (CONFIG.captureReturnValue) {
                                        try {
                                            if (retval === null) {
                                                returnValue = {type: 'null', value: null};
                                            } else {
                                                let type = typeof retval;
                                                if (type === 'number' || type === 'boolean') {
                                                    returnValue = {type: type, value: retval};
                                                } else if (type === 'object' && ObjC.available && retval.$kind === 'instance') {
                                                    let className = retval.$className || 'Unknown';
                                                    let description = '';
                                                    try {
                                                        description = retval.toString();
                                                        if (description.length > CONFIG.maxStringLength) {
                                                            description = description.substring(0, CONFIG.maxStringLength) + '...';
                                                        }
                                                    } catch (e) {
                                                        description = '[Object description failed]';
                                                    }

                                                    returnValue = {
                                                        type: 'objc_object',
                                                        class_name: className,
                                                        description: description,
                                                        address: retval.$handle.toString()
                                                    };
                                                } else {
                                                    // 其他类型，尝试转换为字符串
                                                    let value = String(retval);
                                                    if (value.length > CONFIG.maxStringLength) {
                                                        value = value.substring(0, CONFIG.maxStringLength) + '...';
                                                    }
                                                    returnValue = {type: 'string', value: value};
                                                }
                                            }
                                        } catch (e) {
                                            returnValue = {type: 'error', value: 'Error processing return value: ' + e.message};
                                        }
                                    }

                                    sendEvent({
                                        type: 'method_exit',
                                        method_type: 'objc',
                                        class_name: this.className,
                                        method_name: this.methodName,
                                        is_class_method: this.isClassMethod,
                                        thread_id: this.threadId,
                                        duration_ms: duration,
                                        return_value: returnValue
                                    });
                                } catch (e) {
                                    LOG.error('onLeave 处理失败: ' + e.message);
                                }
                            }
                        });

                        LOG.info('已拦截: ' + (isClassMethod ? '+' : '-') + '[' + className + ' ' + methodName + ']');
                        return true;
                    } catch (e) {
                        LOG.error('拦截方法失败: ' + e.message);
                        return false;
                    }
                },

                // C函数拦截
                interceptCFunction: function(moduleName, functionName, argsCount) {
                    try {
                        // 查找模块
                        const module = Process.findModuleByName(moduleName);
                        if (!module) {
                            LOG.warn('模块 ' + moduleName + ' 不存在');
                            return false;
                        }

                        // 解析函数地址
                        const funcPtr = Module.findExportByName(moduleName, functionName);
                        if (!funcPtr) {
                            LOG.warn('函数 ' + functionName + ' 在模块 ' + moduleName + ' 中不存在');
                            return false;
                        }

                        // 附加拦截器
                        Interceptor.attach(funcPtr, {
                            onEnter: function(args) {
                                try {
                                    this.moduleName = moduleName;
                                    this.functionName = functionName;
                                    this.startTime = new Date().getTime();
                                    this.args = args;
                                    this.threadId = Thread.getCurrentThreadId();
                                    this.backtrace = getStackTrace();

                                    // 处理参数
                                    const processedArgs = [];
                                    for (let i = 0; i < argsCount; i++) {
                                        try {
                                            let argValue = args[i];
                                            // 简化处理，将参数转为16进制地址字符串
                                            processedArgs.push({
                                                type: 'pointer',
                                                value: argValue.toString()
                                            });
                                        } catch (e) {
                                            processedArgs.push({
                                                type: 'error',
                                                value: 'Error processing argument: ' + e.message
                                            });
                                        }
                                    }

                                    sendEvent({
                                        type: 'function_entry',
                                        function_type: 'c',
                                        module_name: moduleName,
                                        function_name: functionName,
                                        thread_id: this.threadId,
                                        args: processedArgs,
                                        backtrace: this.backtrace
                                    });
                                } catch (e) {
                                    LOG.error('onEnter 处理失败: ' + e.message);
                                }
                            },
                            onLeave: function(retval) {
                                try {
                                    const endTime = new Date().getTime();
                                    const duration = endTime - this.startTime;

                                    let returnValue = null;
                                    if (CONFIG.captureReturnValue) {
                                        try {
                                            returnValue = {
                                                type: 'pointer',
                                                value: retval.toString()
                                            };
                                        } catch (e) {
                                            returnValue = {
                                                type: 'error',
                                                value: 'Error processing return value: ' + e.message
                                            };
                                        }
                                    }

                                    sendEvent({
                                        type: 'function_exit',
                                        function_type: 'c',
                                        module_name: this.moduleName,
                                        function_name: this.functionName,
                                        thread_id: this.threadId,
                                        duration_ms: duration,
                                        return_value: returnValue
                                    });
                                } catch (e) {
                                    LOG.error('onLeave 处理失败: ' + e.message);
                                }
                            }
                        });

                        LOG.info('已拦截C函数: ' + moduleName + '!' + functionName);
                        return true;
                    } catch (e) {
                        LOG.error('拦截C函数失败: ' + e.message);
                        return false;
                    }
                },

                // Swift方法拦截
                interceptSwiftMethod: function(moduleName, className, methodName) {
                    try {
                        // 查找模块
                        const module = Process.findModuleByName(moduleName);
                        if (!module) {
                            LOG.warn('模块 ' + moduleName + ' 不存在');
                            return false;
                        }

                        // 构造Swift函数名称
                        const swiftSymbolName = '$s' + className.length + className + methodName.length + methodName;

                        // 在模块中查找函数
                        const funcPtr = Module.findExportByName(moduleName, swiftSymbolName);
                        if (!funcPtr) {
                            LOG.warn('Swift方法 ' + methodName + ' 在类 ' + className + ' 中不存在');
                            return false;
                        }

                        // 附加拦截器
                        Interceptor.attach(funcPtr, {
                            onEnter: function(args) {
                                try {
                                    this.moduleName = moduleName;
                                    this.className = className;
                                    this.methodName = methodName;
                                    this.startTime = new Date().getTime();
                                    this.threadId = Thread.getCurrentThreadId();
                                    this.backtrace = getStackTrace();

                                    // Swift参数处理比较复杂，这里简化处理
                                    const processedArgs = [{
                                        type: 'info',
                                        value: 'Swift arguments not fully supported yet'
                                    }];

                                    sendEvent({
                                        type: 'method_entry',
                                        method_type: 'swift',
                                        module_name: moduleName,
                                        class_name: className,
                                        method_name: methodName,
                                        thread_id: this.threadId,
                                        args: processedArgs,
                                        backtrace: this.backtrace
                                    });
                                } catch (e) {
                                    LOG.error('onEnter 处理失败: ' + e.message);
                                }
                            },
                            onLeave: function(retval) {
                                try {
                                    const endTime = new Date().getTime();
                                    const duration = endTime - this.startTime;

                                    // 简化返回值处理
                                    let returnValue = {
                                        type: 'info',
                                        value: 'Swift return values not fully supported yet'
                                    };

                                    sendEvent({
                                        type: 'method_exit',
                                        method_type: 'swift',
                                        module_name: this.moduleName,
                                        class_name: this.className,
                                        method_name: this.methodName,
                                        thread_id: this.threadId,
                                        duration_ms: duration,
                                        return_value: returnValue
                                    });
                                } catch (e) {
                                    LOG.error('onLeave 处理失败: ' + e.message);
                                }
                            }
                        });

                        LOG.info('已拦截Swift方法: ' + className + '.' + methodName);
                        return true;
                    } catch (e) {
                        LOG.error('拦截Swift方法失败: ' + e.message);
                        return false;
                    }
                },

                // 文件操作监控
                monitorFileOperations: function() {
                    try {
                        // 常见的文件操作函数
                        const fileOperations = [
                            {name: 'fopen', module: 'libsystem_c.dylib', argsCount: 2},
                            {name: 'fread', module: 'libsystem_c.dylib', argsCount: 4},
                            {name: 'fwrite', module: 'libsystem_c.dylib', argsCount: 4},
                            {name: 'fclose', module: 'libsystem_c.dylib', argsCount: 1},
                            {name: 'open', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'read', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'write', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'close', module: 'libsystem_c.dylib', argsCount: 1},
                            {name: 'unlink', module: 'libsystem_c.dylib', argsCount: 1},
                            {name: 'rename', module: 'libsystem_c.dylib', argsCount: 2},
                            {name: 'access', module: 'libsystem_c.dylib', argsCount: 2}
                        ];

                        // 拦截所有文件操作函数
                        for (const op of fileOperations) {
                            this.interceptCFunction(op.module, op.name, op.argsCount);
                        }

                        // 拦截ObjC文件操作方法
                        this.interceptObjCMethod('NSFileManager', 'fileExistsAtPath:', false);
                        this.interceptObjCMethod('NSFileManager', 'contentsAtPath:', false);
                        this.interceptObjCMethod('NSFileManager', 'createFileAtPath:contents:attributes:', false);
                        this.interceptObjCMethod('NSFileManager', 'removeItemAtPath:error:', false);
                        this.interceptObjCMethod('NSFileManager', 'moveItemAtPath:toPath:error:', false);
                        this.interceptObjCMethod('NSFileManager', 'copyItemAtPath:toPath:error:', false);
                        this.interceptObjCMethod('NSFileManager', 'attributesOfItemAtPath:error:', false);

                        LOG.info('已配置文件操作监控');
                        return true;
                    } catch (e) {
                        LOG.error('配置文件操作监控失败: ' + e.message);
                        return false;
                    }
                },

                // 网络通信监控
                monitorNetworkCommunication: function() {
                    try {
                        // 网络相关C函数
                        const networkFunctions = [
                            {name: 'socket', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'connect', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'bind', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'listen', module: 'libsystem_c.dylib', argsCount: 2},
                            {name: 'accept', module: 'libsystem_c.dylib', argsCount: 3},
                            {name: 'send', module: 'libsystem_c.dylib', argsCount: 4},
                            {name: 'recv', module: 'libsystem_c.dylib', argsCount: 4},
                            {name: 'sendto', module: 'libsystem_c.dylib', argsCount: 6},
                            {name: 'recvfrom', module: 'libsystem_c.dylib', argsCount: 6},
                            {name: 'setsockopt', module: 'libsystem_c.dylib', argsCount: 5},
                            {name: 'getsockopt', module: 'libsystem_c.dylib', argsCount: 5}
                        ];

                        // 拦截网络函数
                        for (const func of networkFunctions) {
                            this.interceptCFunction(func.module, func.name, func.argsCount);
                        }

                        // URL会话相关方法
                        this.interceptObjCMethod('NSURLSession', 'dataTaskWithURL:', false);
                        this.interceptObjCMethod('NSURLSession', 'dataTaskWithURL:completionHandler:', false);
                        this.interceptObjCMethod('NSURLSession', 'dataTaskWithRequest:', false);
                        this.interceptObjCMethod('NSURLSession', 'dataTaskWithRequest:completionHandler:', false);
                        this.interceptObjCMethod('NSURLSession', 'uploadTaskWithRequest:fromData:', false);
                        this.interceptObjCMethod('NSURLSession', 'downloadTaskWithURL:', false);

                        // NSURLConnection (旧API)
                        this.interceptObjCMethod('NSURLConnection', 'initWithRequest:delegate:', false);
                        this.interceptObjCMethod('NSURLConnection', 'sendSynchronousRequest:returningResponse:error:', true);
                        this.interceptObjCMethod('NSURLConnection', 'sendAsynchronousRequest:queue:completionHandler:', true);

                        // 拦截请求和响应处理方法
                        this.interceptObjCMethod('NSURLRequest', 'initWithURL:', false);
                        this.interceptObjCMethod('NSURLRequest', 'initWithURL:cachePolicy:timeoutInterval:', false);
                        this.interceptObjCMethod('NSURLResponse', 'initWithURL:MIMEType:expectedContentLength:textEncodingName:', false);
                        this.interceptObjCMethod('NSHTTPURLResponse', 'initWithURL:statusCode:HTTPVersion:headerFields:', false);

                        LOG.info('已配置网络通信监控');
                        return true;
                    } catch (e) {
                        LOG.error('配置网络通信监控失败: ' + e.message);
                        return false;
                    }
                },

                // 加密API监控
                monitorCryptoApis: function() {
                    try {
                        // 常见加密函数
                        const cryptoFunctions = [
                            {name: 'CCCrypt', module: 'libcommonCrypto.dylib', argsCount: 7},
                            {name: 'CCKeyDerivationPBKDF', module: 'libcommonCrypto.dylib', argsCount: 7},
                            {name: 'CCHmac', module: 'libcommonCrypto.dylib', argsCount: 6},
                            {name: 'CC_MD5', module: 'libcommonCrypto.dylib', argsCount: 3},
                            {name: 'CC_SHA1', module: 'libcommonCrypto.dylib', argsCount: 3},
                            {name: 'CC_SHA256', module: 'libcommonCrypto.dylib', argsCount: 3}
                        ];

                        // 拦截加密函数
                        for (const func of cryptoFunctions) {
                            this.interceptCFunction(func.module, func.name, func.argsCount);
                        }

                        // 拦截钥匙串相关方法
                        this.interceptCFunction('Security', 'SecItemAdd', 2);
                        this.interceptCFunction('Security', 'SecItemCopyMatching', 2);
                        this.interceptCFunction('Security', 'SecItemUpdate', 2);
                        this.interceptCFunction('Security', 'SecItemDelete', 1);

                        // 拦截证书验证和TLS相关函数
                        this.interceptCFunction('Security', 'SecTrustEvaluate', 2);
                        this.interceptCFunction('Security', 'SecTrustSetAnchorCertificates', 2);
                        this.interceptCFunction('Security', 'SecTrustSetAnchorCertificatesOnly', 2);
                        this.interceptCFunction('Security', 'SSLSetSessionOption', 3);
                        this.interceptCFunction('Security', 'SSLHandshake', 1);

                        LOG.info('已配置加密API监控');
                        return true;
                    } catch (e) {
                        LOG.error('配置加密API监控失败: ' + e.message);
                        return false;
                    }
                },

                // 用户界面事件监控
                monitorUIEvents: function() {
                    try {
                        // 视图控制器生命周期方法
                        this.interceptObjCMethod('UIViewController', 'viewDidLoad', false);
                        this.interceptObjCMethod('UIViewController', 'viewWillAppear:', false);
                        this.interceptObjCMethod('UIViewController', 'viewDidAppear:', false);
                        this.interceptObjCMethod('UIViewController', 'viewWillDisappear:', false);
                        this.interceptObjCMethod('UIViewController', 'viewDidDisappear:', false);

                        // 触摸事件处理
                        this.interceptObjCMethod('UIApplication', 'sendEvent:', false);
                        this.interceptObjCMethod('UIWindow', 'sendEvent:', false);
                        this.interceptObjCMethod('UIControl', 'sendAction:to:forEvent:', false);

                        // 文本输入监控
                        this.interceptObjCMethod('UITextField', 'setText:', false);
                        this.interceptObjCMethod('UITextView', 'setText:', false);

                        // 表格视图交互
                        this.interceptObjCMethod('UITableView', 'selectRowAtIndexPath:animated:scrollPosition:', false);
                        this.interceptObjCMethod('UITableView', 'cellForRowAtIndexPath:', false);

                        LOG.info('已配置用户界面事件监控');
                        return true;
                    } catch (e) {
                        LOG.error('配置用户界面事件监控失败: ' + e.message);
                        return false;
                    }
                }
            };

            // 主函数
            function main() {
                LOG.info('开始初始化监控...');

                if (!ObjC.available) {
                    LOG.error('Objective-C运行时不可用');
                    return;
                }

                try {
                    // 初始化应用监控
                    LOG.info('应用监控启动, 会话ID: ' + CONFIG.sessionId);

                    // 添加应用启动通知
                    sendEvent({
                        type: 'app_launch',
                        app_info: {
                            bundle_id: ObjC.classes.NSBundle.mainBundle().bundleIdentifier().toString(),
                            version: ObjC.classes.NSBundle.mainBundle().infoDictionary().objectForKey_('CFBundleShortVersionString').toString(),
                            build: ObjC.classes.NSBundle.mainBundle().infoDictionary().objectForKey_('CFBundleVersion').toString()
                        }
                    });

                    // 配置要监控的钩子
                    %s

                    LOG.info('所有钩子配置完成');
                } catch (e) {
                    LOG.error('初始化监控失败: ' + e);
                }
            }

            // 启动监控
            main();
        })();
        """

        # 根据钩子配置生成钩子初始化代码
        hooks_init_code = ""

        # 添加预定义的监控组
        if hooks_config.get("monitor_file_operations", True):
            hooks_init_code += "Hooks.monitorFileOperations();\n"

        if hooks_config.get("monitor_network_communication", True):
            hooks_init_code += "Hooks.monitorNetworkCommunication();\n"

        if hooks_config.get("monitor_crypto_apis", True):
            hooks_init_code += "Hooks.monitorCryptoApis();\n"

        if hooks_config.get("monitor_ui_events", True):
            hooks_init_code += "Hooks.monitorUIEvents();\n"

        # 添加ObjC类方法钩子
        for hook in hooks_config.get("objc_hooks", []):
            class_name = hook.get("class_name")
            method_name = hook.get("method_name")
            is_class_method = hook.get("is_class_method", False)

            if class_name and method_name:
                hooks_init_code += f'Hooks.interceptObjCMethod("{class_name}", "{method_name}", {str(is_class_method).lower()});\n'

        # 添加C函数钩子
        for hook in hooks_config.get("c_function_hooks", []):
            module_name = hook.get("module_name")
            function_name = hook.get("function_name")
            args_count = hook.get("args_count", 0)

            if module_name and function_name:
                hooks_init_code += (
                    f'Hooks.interceptCFunction("{module_name}", "{function_name}", {args_count});\n'
                )

        # 添加Swift方法钩子
        for hook in hooks_config.get("swift_hooks", []):
            module_name = hook.get("module_name")
            class_name = hook.get("class_name")
            method_name = hook.get("method_name")

            if module_name and class_name and method_name:
                hooks_init_code += f'Hooks.interceptSwiftMethod("{module_name}", "{class_name}", "{method_name}");\n'

        # 生成最终脚本
        script = script_template % (
            self.session_id,
            self.ios_version.value if self.ios_version else "unknown",
            hooks_init_code,
        )

        return script

    def _on_message(self, message: Any, data: Any) -> None:
        """
        处理Frida脚本发送的消息

        Args:
            message: 消息字典
            data: 二进制数据
        """
        try:
            # 处理不同类型的消息
            if message["type"] == "send":
                payload = message["payload"]

                # 处理监控事件
                if isinstance(payload, dict) and payload.get("type") == "monitor_event":
                    event = payload.get("event", {})
                    event_type = event.get("type")

                    # 添加到事件队列
                    self.event_queue.append(event)

                    # 记录事件日志
                    logger.debug(f"收到事件: {event_type}")

                    # 处理特定事件类型
                    if event_type == "method_entry" or event_type == "function_entry":
                        # 交给行为分析器处理API调用
                        self.behavior_analyzer.process_api_call(event)

                    elif event_type == "method_exit" or event_type == "function_exit":
                        # 记录API调用完成
                        self.behavior_analyzer.process_api_return(event)

                    # 其他事件类型处理...

                # 处理日志消息
                elif isinstance(payload, dict) and payload.get("type") == "log":
                    log_level = payload.get("level", "info")
                    message = payload.get("message", "")

                    if log_level == "error":
                        logger.error(f"Frida脚本: {message}")
                    elif log_level == "warn":
                        logger.warning(f"Frida脚本: {message}")
                    else:
                        logger.info(f"Frida脚本: {message}")

                # 其他类型的消息
                else:
                    logger.debug(f"收到其他消息: {payload}")

            # 处理错误消息
            elif message["type"] == "error":
                logger.error(f"Frida脚本错误: {message['description']}")

            # 处理其他类型的消息
            else:
                logger.debug(f"未知类型的消息: {message}")

        except Exception as e:
            logger.error(f"处理Frida消息时出错: {e}")

    def _monitoring_loop(self) -> None:
        """持续监控的线程函数"""
        try:
            logger.info("监控线程已启动")

            while not self.stop_event.is_set():
                # 处理收集到的事件
                self._process_event_queue()

                # 执行异常检测
                self._detect_anomalies()

                # 防止CPU占用过高
                time.sleep(0.1)

        except Exception as e:
            logger.error(f"监控线程出错: {e}")
        finally:
            logger.info("监控线程已停止")

    def _process_event_queue(self) -> None:
        """处理事件队列"""
        # 如果队列中有足够的事件，批量处理
        if len(self.event_queue) >= 10:
            events_to_process = self.event_queue[:10]
            self.event_queue = self.event_queue[10:]

            # 批量处理事件
            for event in events_to_process:
                # 根据事件类型执行不同的处理
                event_type = event.get("type")

                # 文件访问事件: 分类操作、提取路径、标注敏感访问 (G13)
                if event_type in ["method_entry", "function_entry"]:
                    method_name = event.get("method_name", event.get("function_name", ""))
                    if self._is_file_operation(method_name):
                        self._record_file_access(event, method_name)

    # iOS/POSIX 文件操作方法名特征
    _FILE_METHOD_HINTS = (
        "file",
        "fopen",
        "open",
        "read",
        "write",
        "contents",
        "removeitem",
        "createfile",
        "writetofile",
        "fileexists",
        "fileatpath",
        "fileurl",
        "nsdata",
        "fwrite",
        "fread",
    )
    # 敏感路径/文件特征 (访问即标注)
    _SENSITIVE_PATH_HINTS = (
        "keychain",
        "password",
        "passwd",
        "token",
        "secret",
        "credential",
        "cookies",
        ".db",
        ".sqlite",
        ".plist",
        "/private/",
        "library/caches",
        ".pem",
        ".key",
        "id_rsa",
    )

    @classmethod
    def _is_file_operation(cls, method_name: str) -> bool:
        """判断方法名是否是文件操作。"""
        if not method_name:
            return False
        ml = method_name.lower()
        return any(hint in ml for hint in cls._FILE_METHOD_HINTS)

    @staticmethod
    def _classify_file_op(method_name: str) -> str:
        """把文件操作方法名归类为 read/write/delete/exists/access。"""
        ml = method_name.lower()
        if any(w in ml for w in ("write", "create", "save", "fwrite")):
            return "write"
        if any(w in ml for w in ("remove", "delete", "unlink")):
            return "delete"
        if "exist" in ml:
            return "exists"
        if any(r in ml for r in ("read", "open", "contents", "fread", "fopen")):
            return "read"
        return "access"

    @staticmethod
    def _extract_file_path(event: Dict[str, Any]) -> str:
        """从事件参数中提取文件路径 (尽力解析)。"""
        if event.get("path"):
            return str(event["path"])
        args = event.get("args") or event.get("arguments") or []
        if isinstance(args, dict):
            args = list(args.values())
        for arg in args:
            s = str(arg)
            if "/" in s and len(s) > 1:
                return s
        return ""

    def _record_file_access(self, event: Dict[str, Any], method_name: str) -> Dict[str, Any]:
        """记录一次文件访问事件 (分类 + 路径 + 敏感标注)。"""
        path = self._extract_file_path(event)
        record = {
            "operation": self._classify_file_op(method_name),
            "method": method_name,
            "path": path,
            "timestamp": event.get("timestamp", time.time()),
            "thread_id": event.get("thread_id"),
            "sensitive": bool(path) and any(h in path.lower() for h in self._SENSITIVE_PATH_HINTS),
        }
        self.file_access_events.append(record)
        if record["sensitive"]:
            logger.info(f"敏感文件访问: {record['operation']} {path} (via {method_name})")
        return record

    def get_file_access_events(self) -> List[Dict[str, Any]]:
        """返回已捕获的文件访问事件列表。"""
        return list(self.file_access_events)

    def get_sensitive_file_accesses(self) -> List[Dict[str, Any]]:
        """返回访问了敏感路径的文件事件。"""
        return [e for e in self.file_access_events if e.get("sensitive")]

    def _detect_anomalies(self) -> None:
        """执行异常检测"""
        # 定期运行异常检测
        try:
            # 从行为分析器获取行为序列
            behavior_sequence = self.behavior_analyzer.get_recent_behaviors()

            # 执行异常检测
            if behavior_sequence:
                anomalies = self.anomaly_detector.detect(behavior_sequence)

                # 处理检测到的异常
                for anomaly in anomalies:
                    logger.warning(f"检测到异常行为: {anomaly['type']} - {anomaly['description']}")

        except Exception as e:
            logger.error(f"异常检测出错: {e}")

    def _cleanup(self) -> None:
        """清理资源"""
        logger.info("清理监控资源...")

        try:
            # 卸载Frida脚本
            if self.script:
                self.script.unload()
                self.script = None

            # 分离会话
            if self.session:
                self.session.detach()
                self.session = None

            # 清理设备连接
            self.device = None

            # 清理事件队列
            self.event_queue.clear()

            logger.info("监控资源清理完成")

        except Exception as e:
            logger.error(f"清理资源时出错: {e}")

    def get_events(
        self, event_types: Optional[List[str]] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        获取监控事件

        Args:
            event_types: 要获取的事件类型列表，None表示所有类型
            limit: 最大返回事件数量

        Returns:
            list: 事件列表
        """
        if not self.is_running:
            logger.warning("监控会话未运行，无法获取事件")
            return []

        try:
            # 获取行为分析器中的事件
            events = self.behavior_analyzer.get_events(event_types, limit)
            return events

        except Exception as e:
            logger.error(f"获取事件失败: {e}")
            return []

    def get_api_calls(
        self, class_name: Optional[str] = None, method_name: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        获取API调用记录

        Args:
            class_name: 类名过滤条件
            method_name: 方法名过滤条件
            limit: 最大返回记录数量

        Returns:
            list: API调用记录列表
        """
        if not self.is_running:
            logger.warning("监控会话未运行，无法获取API调用记录")
            return []

        try:
            # 从行为分析器获取API调用记录
            api_calls = self.behavior_analyzer.get_api_calls(class_name, method_name, limit)
            return api_calls

        except Exception as e:
            logger.error(f"获取API调用记录失败: {e}")
            return []

    def get_anomalies(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        获取检测到的异常

        Args:
            limit: 最大返回记录数量

        Returns:
            list: 异常记录列表
        """
        if not self.is_running:
            logger.warning("监控会话未运行，无法获取异常记录")
            return []

        try:
            # 从异常检测器获取记录
            anomalies = self.anomaly_detector.get_anomalies(limit)
            return anomalies

        except Exception as e:
            logger.error(f"获取异常记录失败: {e}")
            return []

    def export_session_data(self, output_path: str) -> bool:
        """
        导出会话数据

        Args:
            output_path: 输出文件路径

        Returns:
            bool: 是否成功导出
        """
        try:
            # 收集会话数据
            session_data = {
                "session_id": self.session_id,
                "app_bundle_id": self.app_bundle_id,
                "device_type": self.device_type.value,
                "ios_version": self.ios_version.value if self.ios_version else "unknown",
                "start_time": time.time(),
                "events": self.behavior_analyzer.get_events(limit=10000),
                "api_calls": self.behavior_analyzer.get_api_calls(limit=10000),
                "anomalies": self.anomaly_detector.get_anomalies(limit=1000),
                "behaviors": self.behavior_analyzer.get_recent_behaviors(500),
            }

            # 写入文件
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(session_data, f, indent=2)

            logger.info(f"会话数据已导出到: {output_path}")
            return True

        except Exception as e:
            logger.error(f"导出会话数据失败: {e}")
            return False


# 简单的使用示例
if __name__ == "__main__":
    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 应用的BundleID
    app_bundle_id = "com.example.testapp"

    # 创建运行时监控器
    monitor = RuntimeMonitor(app_bundle_id, device_type=DeviceType.SIMULATOR)

    try:
        # 启动监控
        if monitor.start():
            print("监控已启动，按Ctrl+C停止...")

            # 运行监控一段时间
            time.sleep(60)

            # 获取API调用记录
            api_calls = monitor.get_api_calls(limit=10)
            print(f"收集到{len(api_calls)}个API调用记录")

            # 获取异常记录
            anomalies = monitor.get_anomalies()
            print(f"检测到{len(anomalies)}个异常")

            # 导出会话数据
            monitor.export_session_data("session_data.json")

    except KeyboardInterrupt:
        print("用户中断，停止监控...")
    finally:
        # 停止监控
        monitor.stop()
