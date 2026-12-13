"""
Hook脚本生成器
==============

提供Frida Hook脚本的智能生成和管理功能。

主要功能:
- 动态Hook脚本生成
- 基于分析目标的智能模板选择
- 自定义Hook规则和过滤器
- 脚本优化和性能调优
- 多平台兼容性支持
- 脚本版本管理和更新
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class HookType(Enum):
    """Hook类型"""

    API_MONITORING = "api_monitoring"
    NETWORK_MONITORING = "network_monitoring"
    CRYPTO_MONITORING = "crypto_monitoring"
    FILE_MONITORING = "file_monitoring"
    MEMORY_MONITORING = "memory_monitoring"
    ANTI_ANALYSIS = "anti_analysis"
    ROOT_DETECTION = "root_detection"
    SSL_PINNING = "ssl_pinning"
    CUSTOM = "custom"


class TargetPlatform(Enum):
    """目标平台"""

    ANDROID = "android"
    IOS = "ios"
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"


@dataclass
class HookConfig:
    """Hook配置"""

    hook_type: HookType
    target_platform: TargetPlatform
    target_apis: List[str] = field(default_factory=list)
    filter_rules: Dict[str, Any] = field(default_factory=dict)
    output_format: str = "json"
    enable_stack_trace: bool = True
    enable_args_capture: bool = True
    enable_return_capture: bool = True
    max_string_length: int = 1000
    performance_mode: bool = False


@dataclass
class GeneratedScript:
    """生成的脚本"""

    script_id: str
    hook_type: HookType
    platform: TargetPlatform
    script_code: str
    config: HookConfig
    generated_at: datetime = field(default_factory=datetime.now)
    version: str = "1.0.0"
    metadata: Dict[str, Any] = field(default_factory=dict)


class HookScriptGenerator:
    """Hook脚本生成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化Hook脚本生成器

        Args:
            config: 生成器配置
        """
        self.config = config or {}

        # 脚本模板
        self.script_templates = self._load_script_templates()

        # API映射表
        self.api_mappings = self._load_api_mappings()

        # 生成历史
        self.generated_scripts: List[GeneratedScript] = []

        # 脚本缓存
        self.script_cache: Dict[str, str] = {}

        logger.info("Hook脚本生成器初始化完成")

    def _load_script_templates(self) -> Dict[str, str]:
        """加载脚本模板"""
        return {
            "api_monitoring": self._get_api_monitoring_template(),
            "network_monitoring": self._get_network_monitoring_template(),
            "crypto_monitoring": self._get_crypto_monitoring_template(),
            "file_monitoring": self._get_file_monitoring_template(),
            "memory_monitoring": self._get_memory_monitoring_template(),
            "anti_analysis": self._get_anti_analysis_template(),
            "root_detection": self._get_root_detection_template(),
            "ssl_pinning": self._get_ssl_pinning_template(),
        }

    def _load_api_mappings(self) -> Dict[str, Dict[str, List[str]]]:
        """加载API映射表"""
        return {
            "android": {
                "crypto": [
                    "javax.crypto.Cipher.doFinal",
                    "javax.crypto.Mac.doFinal",
                    "java.security.MessageDigest.digest",
                    "javax.crypto.KeyGenerator.generateKey",
                ],
                "network": [
                    "java.net.URL.openConnection",
                    "okhttp3.OkHttpClient.newCall",
                    "org.apache.http.impl.client.DefaultHttpClient.execute",
                    "java.net.Socket.connect",
                ],
                "file": [
                    "java.io.FileInputStream.<init>",
                    "java.io.FileOutputStream.<init>",
                    "java.io.File.delete",
                    "java.io.File.mkdir",
                ],
                "system": [
                    "java.lang.Runtime.exec",
                    "java.lang.ProcessBuilder.start",
                    "android.app.ActivityManager.getRunningTasks",
                    "android.telephony.TelephonyManager.getDeviceId",
                ],
            },
            "ios": {
                "crypto": ["CCCrypt", "SecKeyEncrypt", "SecKeyDecrypt", "CCHmac"],
                "network": [
                    "NSURLConnection.sendSynchronousRequest",
                    "NSURLSession.dataTaskWithRequest",
                    "CFNetworkExecuteProxyAutoConfigurationURL",
                ],
                "file": [
                    "NSFileManager.createFileAtPath",
                    "NSFileManager.removeItemAtPath",
                    "fopen",
                    "open",
                ],
            },
        }

    def generate_script(self, hook_config: HookConfig) -> GeneratedScript:
        """
        生成Hook脚本

        Args:
            hook_config: Hook配置

        Returns:
            生成的脚本对象
        """
        try:
            # 生成脚本ID
            script_id = f"script_{hook_config.hook_type.value}_{int(datetime.now().timestamp())}"

            # 检查缓存
            cache_key = self._generate_cache_key(hook_config)
            if cache_key in self.script_cache and not self.config.get("force_regenerate", False):
                logger.debug(f"使用缓存脚本: {cache_key}")
                script_code = self.script_cache[cache_key]
            else:
                # 生成新脚本
                script_code = self._generate_script_code(hook_config)
                self.script_cache[cache_key] = script_code

            # 创建脚本对象
            generated_script = GeneratedScript(
                script_id=script_id,
                hook_type=hook_config.hook_type,
                platform=hook_config.target_platform,
                script_code=script_code,
                config=hook_config,
                metadata={
                    "api_count": len(hook_config.target_apis),
                    "has_filters": bool(hook_config.filter_rules),
                    "performance_optimized": hook_config.performance_mode,
                },
            )

            # 保存生成历史
            self.generated_scripts.append(generated_script)

            logger.info(f"脚本生成成功: {script_id} ({hook_config.hook_type.value})")
            return generated_script

        except Exception as e:
            logger.error(f"脚本生成失败: {e}")
            raise

    def _generate_cache_key(self, hook_config: HookConfig) -> str:
        """生成缓存键"""
        import hashlib

        config_str = json.dumps(
            {
                "hook_type": hook_config.hook_type.value,
                "platform": hook_config.target_platform.value,
                "target_apis": sorted(hook_config.target_apis),
                "filter_rules": hook_config.filter_rules,
                "performance_mode": hook_config.performance_mode,
            },
            sort_keys=True,
        )

        return hashlib.md5(config_str.encode()).hexdigest()  # nosec B324

    def _generate_script_code(self, hook_config: HookConfig) -> str:
        """生成脚本代码"""
        # 获取基础模板
        template = self.script_templates.get(hook_config.hook_type.value, "")
        if not template:
            raise ValueError(f"不支持的Hook类型: {hook_config.hook_type}")

        # 生成API Hook代码
        api_hooks = self._generate_api_hooks(hook_config)

        # 生成过滤器代码
        filter_code = self._generate_filter_code(hook_config.filter_rules)

        # 生成输出代码
        output_code = self._generate_output_code(hook_config)

        # 组装完整脚本
        script_code = template.format(
            api_hooks=api_hooks,
            filter_code=filter_code,
            output_code=output_code,
            max_string_length=hook_config.max_string_length,
            enable_stack_trace=str(hook_config.enable_stack_trace).lower(),
            enable_args_capture=str(hook_config.enable_args_capture).lower(),
            enable_return_capture=str(hook_config.enable_return_capture).lower(),
            performance_mode=str(hook_config.performance_mode).lower(),
        )

        return script_code

    def _generate_api_hooks(self, hook_config: HookConfig) -> str:
        """生成API Hook代码"""
        if not hook_config.target_apis:
            # 如果没有指定API，使用默认映射
            platform_mappings = self.api_mappings.get(hook_config.target_platform.value, {})
            category = self._get_api_category(hook_config.hook_type)
            hook_config.target_apis = platform_mappings.get(category, [])

        hook_code_parts = []

        for api in hook_config.target_apis:
            if hook_config.target_platform == TargetPlatform.ANDROID:
                hook_code = self._generate_android_api_hook(api, hook_config)
            elif hook_config.target_platform == TargetPlatform.IOS:
                hook_code = self._generate_ios_api_hook(api, hook_config)
            else:
                hook_code = self._generate_generic_api_hook(api, hook_config)

            hook_code_parts.append(hook_code)

        return "\\n".join(hook_code_parts)

    def _get_api_category(self, hook_type: HookType) -> str:
        """根据Hook类型获取API类别"""
        mapping = {
            HookType.CRYPTO_MONITORING: "crypto",
            HookType.NETWORK_MONITORING: "network",
            HookType.FILE_MONITORING: "file",
            HookType.API_MONITORING: "system",
        }
        return mapping.get(hook_type, "system")

    def _generate_android_api_hook(self, api: str, hook_config: HookConfig) -> str:
        """生成Android API Hook代码"""
        # 解析API路径
        parts = api.split(".")
        if len(parts) < 2:
            return f"// 无效的API路径: {api}"

        class_name = ".".join(parts[:-1])
        method_name = parts[-1]

        # 处理构造函数
        if method_name == "<init>":
            method_name = "$init"

        hook_template = """
    // Hook {api}
    try {{
        var {class_var} = Java.use("{class_name}");
        {class_var}.{method_name}.overload().implementation = function() {{
            var startTime = Date.now();
            var args = Array.prototype.slice.call(arguments);
            var stackTrace = {enable_stack_trace} ? Java.use("android.util.Log").getStackTraceString(Java.use("java.lang.Exception").$new()) : "";

            // 调用原始方法
            var result = this.{method_name}.apply(this, arguments);

            // 发送数据
            send({{
                type: "api_call",
                api: "{api}",
                class_name: "{class_name}",
                method_name: "{method_name}",
                arguments: {enable_args_capture} ? args.map(function(arg) {{
                    return arg ? arg.toString().substring(0, {max_string_length}) : null;
                }}) : [],
                return_value: {enable_return_capture} && result ? result.toString().substring(0, {max_string_length}) : null,
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                execution_time: Date.now() - startTime,
                stack_trace: {enable_stack_trace} ? stackTrace : "",
                is_native: false
            }});

            return result;
        }};
    }} catch (e) {{
        console.log("Hook {api} 失败: " + e.message);
    }}
        """.format(
            api=api,
            class_name=class_name,
            method_name=method_name,
            class_var=class_name.split(".")[-1].replace("$", "_"),
            enable_stack_trace=str(hook_config.enable_stack_trace).lower(),
            enable_args_capture=str(hook_config.enable_args_capture).lower(),
            enable_return_capture=str(hook_config.enable_return_capture).lower(),
            max_string_length=hook_config.max_string_length,
        )

        return hook_template

    def _generate_ios_api_hook(self, api: str, hook_config: HookConfig) -> str:
        """生成iOS API Hook代码"""
        hook_template = """
    // Hook {api}
    try {{
        var {api_var} = Module.findExportByName(null, "{api}");
        if ({api_var}) {{
            Interceptor.attach({api_var}, {{
                onEnter: function(args) {{
                    this.startTime = Date.now();
                    this.args = {enable_args_capture} ? Array.prototype.slice.call(args) : [];
                    this.stackTrace = {enable_stack_trace} ? Thread.backtrace(this.context, Backtracer.ACCURATE) : [];
                }},
                onLeave: function(retval) {{
                    send({{
                        type: "api_call",
                        api: "{api}",
                        class_name: "",
                        method_name: "{api}",
                        arguments: {enable_args_capture} ? this.args.map(function(arg) {{
                            return arg ? arg.toString().substring(0, {max_string_length}) : null;
                        }}) : [],
                        return_value: {enable_return_capture} && retval ? retval.toString().substring(0, {max_string_length}) : null,
                        timestamp: new Date().toISOString(),
                        thread_id: Process.getCurrentThreadId(),
                        execution_time: Date.now() - this.startTime,
                        stack_trace: {enable_stack_trace} ? this.stackTrace.map(DebugSymbol.fromAddress).join("\\n") : "",
                        is_native: true
                    }});
                }}
            }});
        }}
    }} catch (e) {{
        console.log("Hook {api} 失败: " + e.message);
    }}
        """.format(
            api=api,
            api_var=api.replace(":", "_").replace("-", "_"),
            enable_stack_trace=str(hook_config.enable_stack_trace).lower(),
            enable_args_capture=str(hook_config.enable_args_capture).lower(),
            enable_return_capture=str(hook_config.enable_return_capture).lower(),
            max_string_length=hook_config.max_string_length,
        )

        return hook_template

    def _generate_generic_api_hook(self, api: str, hook_config: HookConfig) -> str:
        """生成通用API Hook代码"""
        return f"// 通用Hook: {api} (平台: {hook_config.target_platform.value})"

    def _generate_filter_code(self, filter_rules: Dict[str, Any]) -> str:
        """生成过滤器代码"""
        if not filter_rules:
            return "return true; // 无过滤规则"

        filter_parts = []

        # 字符串过滤
        if "exclude_strings" in filter_rules:
            exclude_strings = filter_rules["exclude_strings"]
            for exclude_str in exclude_strings:
                filter_parts.append(
                    f'if (JSON.stringify(data).indexOf("{exclude_str}") !== -1) return false;'
                )

        # 频率限制
        if "rate_limit" in filter_rules:
            rate_limit = filter_rules["rate_limit"]
            filter_parts.append(
                f"""
                // 频率限制: {rate_limit} 次/秒
                if (!this.lastCall) this.lastCall = 0;
                if (!this.callCount) this.callCount = 0;
                var now = Date.now();
                if (now - this.lastCall < 1000) {{
                    this.callCount++;
                    if (this.callCount > {rate_limit}) return false;
                }} else {{
                    this.lastCall = now;
                    this.callCount = 1;
                }}
            """
            )

        # 线程过滤
        if "thread_filter" in filter_rules:
            thread_filter = filter_rules["thread_filter"]
            if thread_filter == "main_only":
                filter_parts.append(
                    "if (Process.getCurrentThreadId() !== Process.mainThreadId) return false;"
                )

        return "\\n".join(filter_parts) if filter_parts else "return true;"

    def _generate_output_code(self, hook_config: HookConfig) -> str:
        """生成输出代码"""
        if hook_config.output_format == "json":
            return "send(data);"
        if hook_config.output_format == "console":
            return "console.log(JSON.stringify(data, null, 2));"
        return "send(data);"

    def _get_api_monitoring_template(self) -> str:
        """获取API监控模板"""
        return """
// API监控脚本
// 生成时间: {timestamp}
// 平台: {platform}

Java.perform(function() {{
    console.log("API监控脚本已加载");

    // 数据过滤函数
    function shouldSendData(data) {{
        {filter_code}
    }}

    // Hook APIs
    {api_hooks}

    console.log("API监控Hook设置完成");
}});
        """

    def _get_network_monitoring_template(self) -> str:
        """获取网络监控模板"""
        return """
// 网络监控脚本
Java.perform(function() {{
    console.log("网络监控脚本已加载");

    // HTTP请求监控
    {api_hooks}

    // SSL证书监控
    var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TrustManagerImpl.verifyChain.implementation = function(untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {{
        send({{
            type: "ssl_verification",
            host: host,
            timestamp: new Date().toISOString(),
            chain_length: untrustedChain.length
        }});
        return this.verifyChain(untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData);
    }};

    console.log("网络监控Hook设置完成");
}});
        """

    def _get_crypto_monitoring_template(self) -> str:
        """获取加密监控模板"""
        return """
// 加密操作监控脚本
Java.perform(function() {{
    console.log("加密监控脚本已加载");

    // 加密算法监控
    {api_hooks}

    // 密钥生成监控
    var KeyGenerator = Java.use("javax.crypto.KeyGenerator");
    KeyGenerator.generateKey.implementation = function() {{
        var result = this.generateKey();
        send({{
            type: "crypto_operation",
            operation: "key_generation",
            algorithm: this.getAlgorithm(),
            timestamp: new Date().toISOString(),
            key_info: {{
                algorithm: this.getAlgorithm(),
                length: result.getEncoded ? result.getEncoded().length * 8 : 0,
                is_hardcoded: false
            }}
        }});
        return result;
    }};

    console.log("加密监控Hook设置完成");
}});
        """

    def _get_file_monitoring_template(self) -> str:
        """获取文件监控模板"""
        return """
// 文件操作监控脚本
Java.perform(function() {{
    console.log("文件监控脚本已加载");

    // 文件操作监控
    {api_hooks}

    // 权限检查监控
    var File = Java.use("java.io.File");
    File.canRead.implementation = function() {{
        var result = this.canRead();
        send({{
            type: "file_operation",
            operation: "permission_check",
            file_path: this.getAbsolutePath(),
            result: result,
            timestamp: new Date().toISOString()
        }});
        return result;
    }};

    console.log("文件监控Hook设置完成");
}});
        """

    def _get_memory_monitoring_template(self) -> str:
        """获取内存监控模板"""
        return """
// 内存操作监控脚本
Java.perform(function() {{
    console.log("内存监控脚本已加载");

    // Native内存分配监控
    var mallocPtr = Module.findExportByName("libc.so", "malloc");
    var freePtr = Module.findExportByName("libc.so", "free");

    if (mallocPtr) {{
        Interceptor.attach(mallocPtr, {{
            onEnter: function(args) {{
                this.size = args[0].toInt32();
            }},
            onLeave: function(retval) {{
                if (!retval.isNull()) {{
                    send({{
                        type: "memory_operation",
                        operation: "allocate",
                        address: retval.toString(),
                        size: this.size,
                        timestamp: new Date().toISOString(),
                        thread_id: Process.getCurrentThreadId()
                    }});
                }}
            }}
        }});
    }}

    if (freePtr) {{
        Interceptor.attach(freePtr, {{
            onEnter: function(args) {{
                if (!args[0].isNull()) {{
                    send({{
                        type: "memory_operation",
                        operation: "free",
                        address: args[0].toString(),
                        timestamp: new Date().toISOString(),
                        thread_id: Process.getCurrentThreadId()
                    }});
                }}
            }}
        }});
    }}

    console.log("内存监控Hook设置完成");
}});
        """

    def _get_anti_analysis_template(self) -> str:
        """获取反分析检测模板"""
        return """
// 反分析行为检测脚本
Java.perform(function() {{
    console.log("反分析检测脚本已加载");

    // 调试检测绕过
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {{
        send({{
            type: "anti_analysis",
            operation: "debug_detection",
            timestamp: new Date().toISOString(),
            original_result: this.isDebuggerConnected()
        }});
        return false; // 绕过调试检测
    }};

    // Root检测绕过
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("java.lang.String").implementation = function(command) {{
        if (command.indexOf("su") !== -1 || command.indexOf("busybox") !== -1) {{
            send({{
                type: "anti_analysis",
                operation: "root_detection",
                command: command,
                timestamp: new Date().toISOString()
            }});
            // 返回假的进程以绕过检测
            var ProcessBuilder = Java.use("java.lang.ProcessBuilder");
            return ProcessBuilder.$new(["echo", "command not found"]).start();
        }}
        return this.exec(command);
    }};

    console.log("反分析检测Hook设置完成");
}});
        """

    def _get_root_detection_template(self) -> str:
        """获取Root检测模板"""
        return """
// Root检测绕过脚本
Java.perform(function() {{
    console.log("Root检测绕过脚本已加载");

    // 文件检查绕过
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {{
        var path = this.getAbsolutePath();
        var rootPaths = ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/app/Superuser.apk"];

        if (rootPaths.indexOf(path) !== -1) {{
            send({{
                type: "root_detection",
                operation: "file_check",
                path: path,
                timestamp: new Date().toISOString()
            }});
            return false; // 隐藏Root文件
        }}
        return this.exists();
    }};

    // 包管理器检查绕过
    var PackageManager = Java.use("android.content.pm.PackageManager");
    PackageManager.getPackageInfo.overload("java.lang.String", "int").implementation = function(packageName, flags) {{
        var rootApps = ["com.noshufou.android.su", "com.thirdparty.superuser", "eu.chainfire.supersu"];

        if (rootApps.indexOf(packageName) !== -1) {{
            send({{
                type: "root_detection",
                operation: "package_check",
                package: packageName,
                timestamp: new Date().toISOString()
            }});
            var NameNotFoundException = Java.use("android.content.pm.PackageManager$NameNotFoundException");
            throw NameNotFoundException.$new("Package not found");
        }}
        return this.getPackageInfo(packageName, flags);
    }};

    console.log("Root检测绕过Hook设置完成");
}});
        """

    def _get_ssl_pinning_template(self) -> str:
        """获取SSL Pinning绕过模板"""
        return """
// SSL Pinning绕过脚本
Java.perform(function() {{
    console.log("SSL Pinning绕过脚本已加载");

    // 信任所有证书
    var TrustManager = Java.registerClass({{
        name: 'com.example.TrustManager',
        implements: [Java.use('javax.net.ssl.X509TrustManager')],
        methods: {{
            checkClientTrusted: function(chain, authType) {{
                send({{
                    type: "ssl_pinning",
                    operation: "client_trust_bypass",
                    timestamp: new Date().toISOString()
                }});
            }},
            checkServerTrusted: function(chain, authType) {{
                send({{
                    type: "ssl_pinning",
                    operation: "server_trust_bypass",
                    timestamp: new Date().toISOString()
                }});
            }},
            getAcceptedIssuers: function() {{
                return [];
            }}
        }}
    }});

    // 替换SSL Context
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    SSLContext.init.implementation = function(keyManagers, trustManagers, secureRandom) {{
        send({{
            type: "ssl_pinning",
            operation: "ssl_context_bypass",
            timestamp: new Date().toISOString()
        }});
        var trustManager = TrustManager.$new();
        this.init(keyManagers, [trustManager], secureRandom);
    }};

    console.log("SSL Pinning绕过Hook设置完成");
}});
        """

    def generate_multi_purpose_script(
        self, hook_types: List[HookType], platform: TargetPlatform
    ) -> GeneratedScript:
        """生成多用途脚本"""
        # 创建组合配置
        combined_config = HookConfig(
            hook_type=HookType.CUSTOM,
            target_platform=platform,
            target_apis=[],
            performance_mode=True,
        )

        # 生成每个类型的脚本片段
        script_parts = []
        script_parts.append("// 多用途综合监控脚本")
        script_parts.append(f"// 生成时间: {datetime.now().isoformat()}")
        script_parts.append(f"// 包含功能: {', '.join([ht.value for ht in hook_types])}")
        script_parts.append("")

        for hook_type in hook_types:
            config = HookConfig(hook_type=hook_type, target_platform=platform)
            template = self.script_templates.get(hook_type.value, "")
            if template:
                script_parts.append(f"// === {hook_type.value.upper()} ===")
                script_parts.append(template)
                script_parts.append("")

        # 生成脚本对象
        script_id = f"multi_script_{int(datetime.now().timestamp())}"
        combined_script = GeneratedScript(
            script_id=script_id,
            hook_type=HookType.CUSTOM,
            platform=platform,
            script_code="\\n".join(script_parts),
            config=combined_config,
            metadata={"included_types": [ht.value for ht in hook_types], "is_multi_purpose": True},
        )

        self.generated_scripts.append(combined_script)
        return combined_script

    def get_script_by_id(self, script_id: str) -> Optional[GeneratedScript]:
        """根据ID获取脚本"""
        for script in self.generated_scripts:
            if script.script_id == script_id:
                return script
        return None

    def list_generated_scripts(self) -> List[Dict[str, Any]]:
        """列出已生成的脚本"""
        return [
            {
                "script_id": script.script_id,
                "hook_type": script.hook_type.value,
                "platform": script.platform.value,
                "generated_at": script.generated_at.isoformat(),
                "version": script.version,
                "metadata": script.metadata,
            }
            for script in self.generated_scripts
        ]

    def export_script(self, script_id: str, file_path: str) -> bool:
        """导出脚本到文件"""
        script = self.get_script_by_id(script_id)
        if not script:
            return False

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(f"// Script ID: {script.script_id}\\n")
                f.write(f"// Generated: {script.generated_at.isoformat()}\\n")
                f.write(f"// Platform: {script.platform.value}\\n")
                f.write(f"// Hook Type: {script.hook_type.value}\\n")
                f.write("\\n")
                f.write(script.script_code)

            logger.info(f"脚本导出成功: {file_path}")
            return True

        except Exception as e:
            logger.error(f"脚本导出失败: {e}")
            return False

    def get_generator_stats(self) -> Dict[str, Any]:
        """获取生成器统计信息"""
        hook_type_counts = {}
        platform_counts = {}

        for script in self.generated_scripts:
            hook_type_counts[script.hook_type.value] = (
                hook_type_counts.get(script.hook_type.value, 0) + 1
            )
            platform_counts[script.platform.value] = (
                platform_counts.get(script.platform.value, 0) + 1
            )

        return {
            "total_scripts": len(self.generated_scripts),
            "hook_type_distribution": hook_type_counts,
            "platform_distribution": platform_counts,
            "cache_size": len(self.script_cache),
            "available_templates": len(self.script_templates),
        }
