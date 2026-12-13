"""AI自动Hook发现引擎

基于静态分析结果自动生成Frida Hook脚本的规则引擎。
支持函数签名模式匹配，无需AI模型调用。

主要功能:
- 从静态分析结果提取API列表和敏感函数
- 规则引擎匹配Hook候选
- 自动生成Frida Hook JS脚本
- 支持多平台（Android/iOS）
- Hook优先级排序

作者: Innora-Sentinel Team
版本: 1.0.0
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class HookPriority(Enum):
    """Hook优先级"""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class FunctionSignatureCategory(Enum):
    """函数签名分类"""

    CRYPTO = "crypto"
    NETWORK = "network"
    FILE_IO = "file_io"
    REFLECTION = "reflection"
    NATIVE_CALL = "native_call"
    PERMISSION = "permission"
    ANTI_DEBUG = "anti_debug"
    SSL_PINNING = "ssl_pinning"
    SYSTEM = "system"
    UNKNOWN = "unknown"


@dataclass
class APIFunction:
    """API函数模型"""

    name: str
    class_name: str
    return_type: str
    parameters: List[str] = field(default_factory=list)
    category: FunctionSignatureCategory = FunctionSignatureCategory.UNKNOWN
    source: str = "static"  # static, dynamic, manual
    confidence: float = 1.0  # 0.0-1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class HookSpec:
    """Hook规范"""

    hook_id: str
    target_api: str
    category: FunctionSignatureCategory
    priority: HookPriority
    description: str
    frida_hook_code: str
    reason: str  # 为什么选择这个Hook
    enabled: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DiscoveryResult:
    """发现结果"""

    discovery_id: str
    total_apis_found: int
    total_hooks_generated: int
    hooks: List[HookSpec] = field(default_factory=list)
    critical_hooks: List[HookSpec] = field(default_factory=list)
    medium_hooks: List[HookSpec] = field(default_factory=list)
    low_hooks: List[HookSpec] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)


class HookDiscoveryEngine:
    """AI自动Hook发现引擎

    基于规则引擎从静态分析结果自动生成Hook脚本。
    无需AI调用，使用函数签名模式匹配。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化Hook发现引擎

        Args:
            config: 引擎配置
        """
        self.config = config or {}

        # 规则库：函数签名 -> 分类和优先级
        self.signature_rules = self._load_signature_rules()

        # 敏感函数列表
        self.sensitive_functions = self._load_sensitive_functions()

        # Hook模板库
        self.hook_templates = self._load_hook_templates()

        logger.info("Hook发现引擎初始化完成")

    def _load_signature_rules(self) -> Dict[str, Dict[str, Any]]:
        """加载函数签名规则"""
        return {
            # 加密相关
            "javax.crypto.Cipher.doFinal": {
                "category": FunctionSignatureCategory.CRYPTO,
                "priority": HookPriority.CRITICAL,
                "description": "加密操作 - Cipher.doFinal",
            },
            "javax.crypto.Cipher.init": {
                "category": FunctionSignatureCategory.CRYPTO,
                "priority": HookPriority.HIGH,
                "description": "加密初始化",
            },
            "javax.crypto.Mac.doFinal": {
                "category": FunctionSignatureCategory.CRYPTO,
                "priority": HookPriority.CRITICAL,
                "description": "MAC操作",
            },
            "java.security.MessageDigest.digest": {
                "category": FunctionSignatureCategory.CRYPTO,
                "priority": HookPriority.HIGH,
                "description": "哈希计算",
            },
            "javax.crypto.KeyGenerator.generateKey": {
                "category": FunctionSignatureCategory.CRYPTO,
                "priority": HookPriority.CRITICAL,
                "description": "密钥生成",
            },
            "java.security.KeyStore": {
                "category": FunctionSignatureCategory.CRYPTO,
                "priority": HookPriority.HIGH,
                "description": "密钥存储",
            },
            # 网络相关
            "java.net.URL.openConnection": {
                "category": FunctionSignatureCategory.NETWORK,
                "priority": HookPriority.HIGH,
                "description": "URL连接",
            },
            "okhttp3.OkHttpClient.newCall": {
                "category": FunctionSignatureCategory.NETWORK,
                "priority": HookPriority.HIGH,
                "description": "HTTP请求",
            },
            "java.net.Socket.connect": {
                "category": FunctionSignatureCategory.NETWORK,
                "priority": HookPriority.HIGH,
                "description": "套接字连接",
            },
            "javax.net.ssl.SSLContext": {
                "category": FunctionSignatureCategory.SSL_PINNING,
                "priority": HookPriority.CRITICAL,
                "description": "SSL上下文配置",
            },
            # 文件操作
            "java.io.FileInputStream": {
                "category": FunctionSignatureCategory.FILE_IO,
                "priority": HookPriority.MEDIUM,
                "description": "文件读取",
            },
            "java.io.FileOutputStream": {
                "category": FunctionSignatureCategory.FILE_IO,
                "priority": HookPriority.MEDIUM,
                "description": "文件写入",
            },
            "java.io.File.delete": {
                "category": FunctionSignatureCategory.FILE_IO,
                "priority": HookPriority.MEDIUM,
                "description": "文件删除",
            },
            # 反射相关
            "java.lang.reflect.Method.invoke": {
                "category": FunctionSignatureCategory.REFLECTION,
                "priority": HookPriority.MEDIUM,
                "description": "反射调用",
            },
            "java.lang.Class.forName": {
                "category": FunctionSignatureCategory.REFLECTION,
                "priority": HookPriority.MEDIUM,
                "description": "类加载",
            },
            # 原生调用
            "java.lang.Runtime.exec": {
                "category": FunctionSignatureCategory.SYSTEM,
                "priority": HookPriority.HIGH,
                "description": "系统命令执行",
            },
            # 反调试
            "android.os.Debug.isDebuggerConnected": {
                "category": FunctionSignatureCategory.ANTI_DEBUG,
                "priority": HookPriority.HIGH,
                "description": "调试器检测",
            },
            # 权限相关
            "android.content.Context.checkSelfPermission": {
                "category": FunctionSignatureCategory.PERMISSION,
                "priority": HookPriority.MEDIUM,
                "description": "权限检查",
            },
        }

    def _load_sensitive_functions(self) -> Dict[str, Dict[str, Any]]:
        """加载敏感函数列表"""
        return {
            "encrypt": {
                "keywords": ["encrypt", "cipher", "crypto", "aes", "rsa", "des"],
                "priority": HookPriority.CRITICAL,
                "category": FunctionSignatureCategory.CRYPTO,
            },
            "decrypt": {
                "keywords": ["decrypt", "decipher"],
                "priority": HookPriority.CRITICAL,
                "category": FunctionSignatureCategory.CRYPTO,
            },
            "hash": {
                "keywords": ["hash", "digest", "sha", "md5"],
                "priority": HookPriority.HIGH,
                "category": FunctionSignatureCategory.CRYPTO,
            },
            "network": {
                "keywords": ["http", "socket", "url", "request", "connect", "send"],
                "priority": HookPriority.HIGH,
                "category": FunctionSignatureCategory.NETWORK,
            },
        }

    def _load_hook_templates(self) -> Dict[FunctionSignatureCategory, str]:
        """加载Hook模板"""
        return {
            FunctionSignatureCategory.CRYPTO: self._get_crypto_hook_template(),
            FunctionSignatureCategory.NETWORK: self._get_network_hook_template(),
            FunctionSignatureCategory.FILE_IO: self._get_file_io_hook_template(),
            FunctionSignatureCategory.REFLECTION: self._get_reflection_hook_template(),
            FunctionSignatureCategory.SYSTEM: self._get_system_hook_template(),
            FunctionSignatureCategory.PERMISSION: self._get_permission_hook_template(),
        }

    def discover_hooks(self, static_results: Dict[str, Any]) -> DiscoveryResult:
        """
        从静态分析结果自动发现Hook候选

        Args:
            static_results: 静态分析结果，包含:
                - api_list: API列表
                - sensitive_functions: 敏感函数
                - crypto_calls: 加密调用
                - network_calls: 网络调用
                - file_operations: 文件操作

        Returns:
            DiscoveryResult: 发现结果
        """
        import uuid
        from datetime import datetime

        discovery_id = str(uuid.uuid4())
        hooks = []

        logger.info(f"开始Hook发现 (ID: {discovery_id})")

        # 1. 从API列表发现Hook
        api_list = static_results.get("api_list", [])
        for api in api_list:
            hook = self._generate_hook_from_api(api)
            if hook:
                hooks.append(hook)

        # 2. 从敏感函数发现Hook
        sensitive_functions = static_results.get("sensitive_functions", [])
        for func in sensitive_functions:
            hook = self._generate_hook_from_sensitive_function(func)
            if hook:
                hooks.append(hook)

        # 3. 从加密调用发现Hook
        crypto_calls = static_results.get("crypto_calls", [])
        for call in crypto_calls:
            hook = self._generate_hook_from_crypto_call(call)
            if hook:
                hooks.append(hook)

        # 4. 从网络调用发现Hook
        network_calls = static_results.get("network_calls", [])
        for call in network_calls:
            hook = self._generate_hook_from_network_call(call)
            if hook:
                hooks.append(hook)

        # 5. 去重和优先级排序
        unique_hooks = self._deduplicate_hooks(hooks)
        sorted_hooks = sorted(unique_hooks, key=lambda h: h.priority.value, reverse=True)

        # 6. 分类整理
        critical_hooks = [h for h in sorted_hooks if h.priority == HookPriority.CRITICAL]
        medium_hooks = [h for h in sorted_hooks if h.priority == HookPriority.MEDIUM]
        low_hooks = [h for h in sorted_hooks if h.priority == HookPriority.LOW]

        result = DiscoveryResult(
            discovery_id=discovery_id,
            total_apis_found=len(set(api for api in api_list)),
            total_hooks_generated=len(sorted_hooks),
            hooks=sorted_hooks,
            critical_hooks=critical_hooks,
            medium_hooks=medium_hooks,
            low_hooks=low_hooks,
            metadata={
                "api_sources_count": len(api_list),
                "sensitive_functions_count": len(sensitive_functions),
                "crypto_calls_count": len(crypto_calls),
                "network_calls_count": len(network_calls),
            },
        )

        logger.info(
            f"Hook发现完成: {len(sorted_hooks)}个Hook "
            f"(关键{len(critical_hooks)}, 中等{len(medium_hooks)}, 低{len(low_hooks)})"
        )

        return result

    def _generate_hook_from_api(self, api: str) -> Optional[HookSpec]:
        """从API生成Hook"""
        import uuid

        # 检查是否在规则库中
        if api in self.signature_rules:
            rule = self.signature_rules[api]
            hook_code = self._generate_frida_hook(api, rule["category"])

            return HookSpec(
                hook_id=str(uuid.uuid4()),
                target_api=api,
                category=rule["category"],
                priority=rule["priority"],
                description=rule["description"],
                frida_hook_code=hook_code,
                reason=f"匹配规则库中的API签名: {api}",
                metadata={"source": "api_list", "rule_matched": True},
            )

        return None

    def _generate_hook_from_sensitive_function(self, func: str) -> Optional[HookSpec]:
        """从敏感函数生成Hook"""
        import uuid

        func_lower = func.lower()

        # 检查是否匹配敏感函数
        for name, info in self.sensitive_functions.items():
            for keyword in info["keywords"]:
                if keyword in func_lower:
                    hook_code = self._generate_frida_hook(func, info["category"])

                    return HookSpec(
                        hook_id=str(uuid.uuid4()),
                        target_api=func,
                        category=info["category"],
                        priority=info["priority"],
                        description=f"敏感函数检测: {name}",
                        frida_hook_code=hook_code,
                        reason=f"函数名匹配敏感关键字: {keyword}",
                        metadata={"source": "sensitive_function", "keyword_matched": keyword},
                    )

        return None

    def _generate_hook_from_crypto_call(self, call: Dict[str, Any]) -> Optional[HookSpec]:
        """从加密调用生成Hook"""
        import uuid

        api = call.get("api") or call.get("function")
        if not api:
            return None

        # 检查是否在规则库中
        if api in self.signature_rules:
            rule = self.signature_rules[api]
            hook_code = self._generate_frida_hook(api, rule["category"])

            return HookSpec(
                hook_id=str(uuid.uuid4()),
                target_api=api,
                category=rule["category"],
                priority=rule["priority"],
                description=f"加密操作: {rule['description']}",
                frida_hook_code=hook_code,
                reason=f"静态分析发现的加密调用: {api}",
                metadata={"source": "crypto_calls", "call_info": call},
            )

        return None

    def _generate_hook_from_network_call(self, call: Dict[str, Any]) -> Optional[HookSpec]:
        """从网络调用生成Hook"""
        import uuid

        api = call.get("api") or call.get("function")
        if not api:
            return None

        # 检查是否在规则库中
        if api in self.signature_rules:
            rule = self.signature_rules[api]
            hook_code = self._generate_frida_hook(api, rule["category"])

            return HookSpec(
                hook_id=str(uuid.uuid4()),
                target_api=api,
                category=rule["category"],
                priority=rule["priority"],
                description=f"网络操作: {rule['description']}",
                frida_hook_code=hook_code,
                reason=f"静态分析发现的网络调用: {api}",
                metadata={"source": "network_calls", "call_info": call},
            )

        return None

    def _deduplicate_hooks(self, hooks: List[HookSpec]) -> List[HookSpec]:
        """去重Hook"""
        seen = set()
        unique_hooks = []

        for hook in hooks:
            key = (hook.target_api, hook.category.value)
            if key not in seen:
                seen.add(key)
                unique_hooks.append(hook)

        return unique_hooks

    def _generate_frida_hook(self, api: str, category: FunctionSignatureCategory) -> str:
        """生成Frida Hook代码"""
        template = self.hook_templates.get(category)
        if not template:
            return self._generate_generic_hook(api)

        # 解析API路径
        parts = api.split(".")
        if len(parts) < 2:
            return self._generate_generic_hook(api)

        class_name = ".".join(parts[:-1])
        method_name = parts[-1]

        # 处理构造函数
        if method_name == "<init>":
            method_name = "$init"

        try:
            hook_code = template.format(
                api=api,
                class_name=class_name,
                method_name=method_name,
                class_var=class_name.split(".")[-1].replace("$", "_"),
            )
            return hook_code
        except Exception as e:
            logger.warning(f"生成Hook代码失败: {api}, 错误: {e}")
            return self._generate_generic_hook(api)

    def _generate_generic_hook(self, api: str) -> str:
        """生成通用Hook代码"""
        return f"""
// 通用Hook: {api}
// 警告: 此Hook可能需要手动调整
try {{
    var parts = "{api}".split(".");
    var className = parts.slice(0, -1).join(".");
    var methodName = parts[parts.length - 1];

    var targetClass = Java.use(className);
    targetClass[methodName].overload().implementation = function() {{
        console.log("Hook called: {api}");
        return this[methodName].apply(this, arguments);
    }};
}} catch (e) {{
    console.log("Generic hook for {api} failed: " + e.message);
}}
        """

    def _get_crypto_hook_template(self) -> str:
        """获取加密操作Hook模板"""
        return """
// 加密操作Hook: {api}
try {{
    var {class_var} = Java.use("{class_name}");
    {class_var}.{method_name}.overload().implementation = function() {{
        var args = Array.prototype.slice.call(arguments);
        var startTime = Date.now();

        console.log("[CRYPTO] {api} called");
        console.log("[CRYPTO] Arguments: " + JSON.stringify(args.map(a => a ? a.toString() : null)));

        var result = this.{method_name}.apply(this, arguments);

        send({{
            type: "crypto_operation",
            api: "{api}",
            timestamp: new Date().toISOString(),
            arguments: args.length,
            execution_time: Date.now() - startTime,
            thread_id: Process.getCurrentThreadId()
        }});

        return result;
    }};
}} catch (e) {{
    console.log("[CRYPTO] Hook {api} failed: " + e.message);
}}
        """

    def _get_network_hook_template(self) -> str:
        """获取网络操作Hook模板"""
        return """
// 网络操作Hook: {api}
try {{
    var {class_var} = Java.use("{class_name}");
    {class_var}.{method_name}.overload().implementation = function() {{
        var args = Array.prototype.slice.call(arguments);

        console.log("[NETWORK] {api} called");
        if (args.length > 0) {{
            console.log("[NETWORK] URL/Host: " + args[0].toString());
        }}

        var result = this.{method_name}.apply(this, arguments);

        send({{
            type: "network_operation",
            api: "{api}",
            timestamp: new Date().toISOString(),
            target: args.length > 0 ? args[0].toString() : "unknown",
            thread_id: Process.getCurrentThreadId()
        }});

        return result;
    }};
}} catch (e) {{
    console.log("[NETWORK] Hook {api} failed: " + e.message);
}}
        """

    def _get_file_io_hook_template(self) -> str:
        """获取文件I/O Hook模板"""
        return """
// 文件I/O Hook: {api}
try {{
    var {class_var} = Java.use("{class_name}");
    {class_var}.{method_name}.overload().implementation = function() {{
        var args = Array.prototype.slice.call(arguments);

        console.log("[FILE_IO] {api} called");
        if (args.length > 0) {{
            console.log("[FILE_IO] File path: " + args[0].toString());
        }}

        var result = this.{method_name}.apply(this, arguments);

        send({{
            type: "file_operation",
            api: "{api}",
            timestamp: new Date().toISOString(),
            path: args.length > 0 ? args[0].toString() : "unknown",
            thread_id: Process.getCurrentThreadId()
        }});

        return result;
    }};
}} catch (e) {{
    console.log("[FILE_IO] Hook {api} failed: " + e.message);
}}
        """

    def _get_reflection_hook_template(self) -> str:
        """获取反射Hook模板"""
        return """
// 反射Hook: {api}
try {{
    var {class_var} = Java.use("{class_name}");
    {class_var}.{method_name}.overload().implementation = function() {{
        var args = Array.prototype.slice.call(arguments);

        console.log("[REFLECTION] {api} called");
        console.log("[REFLECTION] Args: " + JSON.stringify(args.map(a => a ? a.toString() : null)));

        var result = this.{method_name}.apply(this, arguments);

        send({{
            type: "reflection_operation",
            api: "{api}",
            timestamp: new Date().toISOString(),
            arguments: args.length,
            thread_id: Process.getCurrentThreadId()
        }});

        return result;
    }};
}} catch (e) {{
    console.log("[REFLECTION] Hook {api} failed: " + e.message);
}}
        """

    def _get_system_hook_template(self) -> str:
        """获取系统调用Hook模板"""
        return """
// 系统调用Hook: {api}
try {{
    var {class_var} = Java.use("{class_name}");
    {class_var}.{method_name}.overload().implementation = function() {{
        var args = Array.prototype.slice.call(arguments);

        console.log("[SYSTEM] {api} called");
        console.log("[SYSTEM] Command: " + JSON.stringify(args.map(a => a ? a.toString() : null)));

        var result = this.{method_name}.apply(this, arguments);

        send({{
            type: "system_call",
            api: "{api}",
            timestamp: new Date().toISOString(),
            command: args.length > 0 ? args[0].toString() : "unknown",
            thread_id: Process.getCurrentThreadId()
        }});

        return result;
    }};
}} catch (e) {{
    console.log("[SYSTEM] Hook {api} failed: " + e.message);
}}
        """

    def _get_permission_hook_template(self) -> str:
        """获取权限检查Hook模板"""
        return """
// 权限检查Hook: {api}
try {{
    var {class_var} = Java.use("{class_name}");
    {class_var}.{method_name}.overload().implementation = function() {{
        var args = Array.prototype.slice.call(arguments);

        console.log("[PERMISSION] {api} called");
        if (args.length > 0) {{
            console.log("[PERMISSION] Permission: " + args[0].toString());
        }}

        var result = this.{method_name}.apply(this, arguments);

        send({{
            type: "permission_check",
            api: "{api}",
            timestamp: new Date().toISOString(),
            permission: args.length > 0 ? args[0].toString() : "unknown",
            result: result,
            thread_id: Process.getCurrentThreadId()
        }});

        return result;
    }};
}} catch (e) {{
    console.log("[PERMISSION] Hook {api} failed: " + e.message);
}}
        """

    def generate_combined_script(self, hooks: List[HookSpec], platform: str = "android") -> str:
        """
        将多个Hook合并为单个Frida脚本

        Args:
            hooks: Hook列表
            platform: 目标平台 (android/ios)

        Returns:
            合并后的Frida脚本
        """
        script_parts = [
            "// 综合Hook脚本",
            f"// 生成时间: {datetime.now().isoformat()}",
            f"// 平台: {platform}",
            f"// 包含Hook数: {len(hooks)}",
            "",
            "Java.perform(function() {",
            '    console.log("综合Hook脚本已加载");',
            "",
        ]

        # 添加每个Hook
        for hook in hooks:
            script_parts.append(f"    // Hook: {hook.description}")
            script_parts.append(f"    // ID: {hook.hook_id}")
            # 缩进Hook代码
            indented_code = "\n".join(["    " + line for line in hook.frida_hook_code.split("\n")])
            script_parts.append(indented_code)
            script_parts.append("")

        script_parts.extend(
            [
                '    console.log("所有Hook设置完成");',
                "});",
            ]
        )

        return "\n".join(script_parts)

    def get_discovery_stats(self, result: DiscoveryResult) -> Dict[str, Any]:
        """获取发现统计信息"""
        return {
            "total_hooks": result.total_hooks_generated,
            "critical_hooks": len(result.critical_hooks),
            "medium_hooks": len(result.medium_hooks),
            "low_hooks": len(result.low_hooks),
            "category_distribution": self._get_category_distribution(result.hooks),
            "timestamp": result.timestamp.isoformat(),
        }

    def _get_category_distribution(self, hooks: List[HookSpec]) -> Dict[str, int]:
        """获取分类分布"""
        distribution = {}
        for hook in hooks:
            category = hook.category.value
            distribution[category] = distribution.get(category, 0) + 1
        return distribution
