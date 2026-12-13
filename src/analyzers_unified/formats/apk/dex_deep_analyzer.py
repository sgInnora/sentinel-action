#!/usr/bin/env python3
"""
DEX深度分析器
===========

提供DEX文件的深度分析能力，包括：
- Smali代码提取和分析
- 方法调用图构建
- 字节码级别修改
- 类和方法重构
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


try:
    from src.analyzers_unified.formats.apk.smali_disassembler import SmaliDisassembler
except ImportError:
    SmaliDisassembler = None

logger = logging.getLogger(__name__)


@dataclass
class DexMethod:
    """DEX方法信息"""

    class_name: str
    method_name: str
    signature: str
    access_flags: List[str]
    registers: int
    parameters: List[str]
    return_type: str
    smali_code: List[str]
    called_methods: Set[str]


@dataclass
class DexClass:
    """DEX类信息"""

    name: str
    super_class: str
    interfaces: List[str]
    access_flags: List[str]
    fields: Dict[str, Dict[str, Any]]
    methods: Dict[str, DexMethod]
    annotations: List[str]


class DexDeepAnalyzer:
    """DEX深度分析器"""

    # 加密API模式 (用于Java源码提取)
    CRYPTO_PATTERNS = [
        (r"javax\.crypto\.\w+", "javax.crypto"),
        (r'Cipher\.getInstance\(["\']([^"\']+)', "cipher_algorithm"),
        (r"SecretKeySpec\(", "secret_key"),
        (r'KeyGenerator\.getInstance\(["\']([^"\']+)', "key_generator"),
        (r'MessageDigest\.getInstance\(["\']([^"\']+)', "message_digest"),
        (r'Mac\.getInstance\(["\']([^"\']+)', "hmac"),
        (r"IvParameterSpec\(", "iv_spec"),
        (r"PBEKeySpec\(", "pbe_key"),
        (r"SecureRandom", "secure_random"),
        (r"com\.tencent\.mmkv", "mmkv"),
        (r"org\.bouncycastle", "bouncy_castle"),
    ]

    # 敏感API模式
    SENSITIVE_API_PATTERNS = [
        (r"getDeviceId\(", "device_id", "high"),
        (r"getSubscriberId\(", "subscriber_id", "high"),
        (r"getMacAddress\(", "mac_address", "high"),
        (r"getLastKnownLocation\(", "location", "high"),
        (r"requestLocationUpdates\(", "location_tracking", "high"),
        (r"SmsManager\.getDefault\(", "sms_send", "critical"),
        (r"DexClassLoader\(", "dynamic_dex_load", "critical"),
        (r"Runtime\.getRuntime\(\)\.exec\(", "command_exec", "critical"),
        (r"Debug\.isDebuggerConnected\(", "anti_debug", "medium"),
        (r'Class\.forName\(["\']([^"\']+)', "reflection", "medium"),
        (r'loadLibrary\(["\']([^"\']+)', "native_lib_load", "medium"),
    ]

    # 网络端点模式
    NETWORK_PATTERNS = [
        (r'https?://[^\s"\'<>\)]+', "url"),
        (r'@(GET|POST|PUT|DELETE|PATCH)\(["\']([^"\']+)', "retrofit"),
        (r"OkHttpClient", "okhttp"),
        (r"Retrofit\.Builder", "retrofit_builder"),
        (r"WebSocket|wss?://", "websocket"),
    ]

    # 硬编码密钥模式
    SECRET_PATTERNS = [
        (r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']([^"\']{8,})', "api_key", "critical"),
        (r'(?:secret|password|passwd)\s*[=:]\s*["\']([^"\']{4,})', "password", "critical"),
        (r'(?:token|auth)\s*[=:]\s*["\']([^"\']{8,})', "token", "high"),
        (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----", "private_key", "critical"),
    ]

    def __init__(self, tools_path: Optional[str] = None, cache_dir: Optional[str] = None) -> None:
        """初始化分析器 (v2.0: 动态路径嗅探 + 原子缓存)

        Args:
            tools_path: 工具路径(fallback)
            cache_dir: 反编译缓存目录
        """
        self.tools_path = tools_path or os.path.expanduser("~/.innora/tools")

        # [TOP1 FIX] 动态路径嗅探替代硬编码
        self.jadx_path = self._resolve_tool_path("jadx")
        self.baksmali_path = self._resolve_tool_path("baksmali", jar_fallback="baksmali.jar")
        self.smali_path = self._resolve_tool_path("smali", jar_fallback="smali.jar")
        self.dex2jar_path = self._resolve_tool_path("d2j-dex2jar", jar_fallback="d2j-dex2jar.sh")

        # 缓存目录
        self.cache_dir = cache_dir or os.path.join(
            tempfile.gettempdir(), "sentinel_decompile_cache"
        )
        os.makedirs(self.cache_dir, mode=0o700, exist_ok=True)

        # jadx版本 (用于缓存键)
        self._jadx_version = self._get_jadx_version()

        # 确保工具存在
        self._verify_tools()

        # 分析结果缓存
        self.classes: Dict[str, DexClass] = {}
        self.method_call_graph: Dict[str, Set[str]] = defaultdict(set)
        self.string_constants: Dict[str, List[str]] = defaultdict(list)

    def _resolve_tool_path(self, tool_name: str, jar_fallback: str = "") -> Optional[str]:
        """动态嗅探工具路径

        查找优先级:
        1. 环境变量 (如 JADX_HOME, JADX_PATH)
        2. shutil.which (系统PATH，含Homebrew)
        3. tools_path 下的相对路径
        4. 常见安装位置

        Args:
            tool_name: 工具名称
            jar_fallback: JAR文件名(用于Java工具)

        Returns:
            工具路径或None
        """
        # 1. 环境变量
        for env_key in [f"{tool_name.upper()}_PATH", f"{tool_name.upper()}_HOME"]:
            env_val = os.environ.get(env_key)
            if env_val:
                # 如果是目录，尝试找bin下的可执行文件
                if os.path.isdir(env_val):
                    bin_path = os.path.join(env_val, "bin", tool_name)
                    if os.path.isfile(bin_path):
                        return bin_path
                elif os.path.isfile(env_val):
                    return env_val

        # 2. 系统PATH (优先，覆盖Homebrew/Linux包管理器安装)
        sys_path = shutil.which(tool_name)
        if sys_path:
            return sys_path

        # 3. tools_path 下查找
        local_bin = os.path.join(self.tools_path, tool_name)
        if os.path.isfile(local_bin) and os.access(local_bin, os.X_OK):
            return local_bin

        # 对JAR工具的特殊处理
        if jar_fallback:
            local_jar = os.path.join(self.tools_path, jar_fallback)
            if os.path.isfile(local_jar):
                return local_jar

        # 4. 常见安装位置
        common_paths = [
            os.path.join(self.tools_path, tool_name, "bin", tool_name),
            f"/opt/homebrew/bin/{tool_name}",
            f"/usr/local/bin/{tool_name}",
            os.path.expanduser(f"~/.local/bin/{tool_name}"),
        ]
        for p in common_paths:
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p

        logger.debug(f"工具 {tool_name} 未找到")
        return None

    def _get_jadx_version(self) -> str:
        """获取jadx版本号(用于缓存键)"""
        if not self.jadx_path:
            return "unknown"
        try:
            result = subprocess.run(
                [self.jadx_path, "--version"], capture_output=True, text=True, timeout=5
            )
            return result.stdout.strip() if result.returncode == 0 else "unknown"
        except Exception:
            return "unknown"

    def _verify_tools(self) -> None:
        """验证必要工具是否存在"""
        tools = {
            "baksmali": self.baksmali_path,
            "smali": self.smali_path,
            "dex2jar": self.dex2jar_path,
            "jadx": self.jadx_path,
        }

        available = []
        missing = []
        for name, path in tools.items():
            if path and os.path.exists(path):
                available.append(f"{name}={path}")
            else:
                missing.append(name)

        if available:
            logger.info(f"可用工具: {', '.join(available)}")
        if missing:
            logger.warning(f"缺少工具: {', '.join(missing)}. 部分功能将不可用")

    # ===== 原子缓存系统 (CONVERGED: Critic要求TOCTOU安全) =====

    def _compute_cache_key(self, file_path: str, options: str = "") -> str:
        """计算缓存键: SHA256(文件内容) + jadx版本 + 选项

        Critic要求: 缓存键必须包含工具版本，防止升级后读取旧格式缓存。

        Args:
            file_path: 要计算hash的文件路径
            options: jadx选项字符串

        Returns:
            缓存键字符串
        """
        sha256 = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
        except OSError as e:
            logger.error(f"无法读取文件计算hash: {e}")
            return ""

        file_hash = sha256.hexdigest()
        version_hash = hashlib.sha256(f"{self._jadx_version}:{options}".encode()).hexdigest()[:8]

        return f"{file_hash}_{version_hash}"

    def _check_cache(self, cache_key: str) -> Optional[str]:
        """检查缓存是否存在且有效

        Args:
            cache_key: 缓存键

        Returns:
            缓存目录路径或None
        """
        if not cache_key:
            return None
        cache_path = os.path.join(self.cache_dir, cache_key)
        if os.path.isdir(cache_path):
            # 验证缓存完整性: 至少包含一个源码文件
            for root, dirs, files in os.walk(cache_path):
                if any(f.endswith((".java", ".smali", ".xml")) for f in files):
                    logger.info(f"命中反编译缓存: {cache_key[:16]}...")
                    return cache_path
            # 缓存损坏，删除
            logger.warning(f"缓存损坏(无源码文件)，删除: {cache_key[:16]}...")
            shutil.rmtree(cache_path, ignore_errors=True)
        return None

    def _atomic_write_cache(self, cache_key: str, source_dir: str) -> Optional[str]:
        """原子写入缓存 (CONVERGED: uuid临时目录 + os.rename防TOCTOU)

        Args:
            cache_key: 缓存键
            source_dir: 源目录(反编译输出)

        Returns:
            缓存目录路径或None
        """
        if not cache_key:
            return None

        target_path = os.path.join(self.cache_dir, cache_key)
        tmp_name = f"tmp_{uuid.uuid4().hex}"
        tmp_path = os.path.join(self.cache_dir, tmp_name)

        try:
            # 复制到临时目录
            shutil.copytree(source_dir, tmp_path)
            # 原子重命名 (POSIX rename是原子操作)
            try:
                os.rename(tmp_path, target_path)
                logger.info(f"缓存写入成功: {cache_key[:16]}...")
                return target_path
            except OSError:
                # 另一个进程已先完成写入，使用它的缓存
                shutil.rmtree(tmp_path, ignore_errors=True)
                if os.path.isdir(target_path):
                    logger.info(f"并发缓存已存在，使用已有缓存: {cache_key[:16]}...")
                    return target_path
                return None
        except Exception as e:
            logger.error(f"缓存写入失败: {e}")
            shutil.rmtree(tmp_path, ignore_errors=True)
            return None

    def analyze_dex(self, dex_path: str, output_dir: Optional[str] = None) -> Dict[str, Any]:
        """分析DEX文件

        Args:
            dex_path: DEX文件路径
            output_dir: 输出目录

        Returns:
            分析结果
        """
        logger.info(f"开始深度分析DEX文件: {dex_path}")

        if not output_dir:
            output_dir = tempfile.mkdtemp(prefix="dex_analysis_")

        result = {
            "dex_path": dex_path,
            "output_dir": output_dir,
            "classes": {},
            "methods": {},
            "strings": [],
            "call_graph": {},
            "security_issues": [],
            "statistics": {},
        }

        try:
            # 1. 使用baksmali反编译为Smali代码
            smali_dir = os.path.join(output_dir, "smali")
            if self._disassemble_dex(dex_path, smali_dir):
                result["smali_dir"] = smali_dir

                # 2. 解析Smali代码
                self._parse_smali_files(smali_dir)

                # 3. 构建方法调用图
                self._build_call_graph()

                # 4. 提取字符串常量
                self._extract_strings()

                # 5. 安全检查
                security_issues = self._security_analysis()
                result["security_issues"] = security_issues

            # 6. 使用dex2jar转换为JAR（可选）
            jar_path = os.path.join(output_dir, "classes.jar")
            if self._dex_to_jar(dex_path, jar_path):
                result["jar_path"] = jar_path

            # 7. 使用jadx反编译为Java代码（可选）
            java_dir = os.path.join(output_dir, "java")
            if self._decompile_to_java(dex_path, java_dir):
                result["java_dir"] = java_dir

            # 8. 生成统计信息
            result["statistics"] = self._generate_statistics()

            # 9. 导出分析结果
            result["classes"] = {
                name: self._class_to_dict(cls) for name, cls in self.classes.items()
            }
            result["methods"] = self._export_methods()
            result["strings"] = self._export_strings()
            result["call_graph"] = dict(self.method_call_graph)

        except Exception as e:
            logger.error(f"DEX分析失败: {e}")
            result["error"] = str(e)

        return result

    def _disassemble_dex(self, dex_path: str, output_dir: str) -> bool:
        """使用baksmali反编译DEX文件

        Args:
            dex_path: DEX文件路径
            output_dir: 输出目录

        Returns:
            是否成功
        """
        # 优先使用 baksmali.jar
        if self.baksmali_path and os.path.exists(self.baksmali_path):
            try:
                cmd = [
                    "java",
                    "-jar",
                    self.baksmali_path,
                    "d",  # disassemble
                    "-o",
                    output_dir,
                    dex_path,
                ]

                result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

                if result.returncode == 0:
                    logger.info(f"成功反编译DEX到: {output_dir}")
                    return True
                else:
                    logger.warning(f"baksmali失败: {result.stderr}，尝试内置反汇编器")

            except Exception as e:
                logger.warning(f"baksmali执行异常: {e}，尝试内置反汇编器")

        # Fallback: 使用内置 SmaliDisassembler
        if SmaliDisassembler is not None:
            try:
                disasm = SmaliDisassembler()
                result = disasm.disassemble_file(dex_path, output_dir)
                if result:
                    logger.info(f"使用内置反汇编器成功，输出 {len(result)} 个类到: {output_dir}")
                    return True
                else:
                    logger.error("内置反汇编器解析失败")
                    return False
            except Exception as e:
                logger.error(f"内置反汇编器失败: {e}")
                return False

        logger.warning("baksmali和内置反汇编器均不可用，跳过Smali分析")
        return False

    def _parse_smali_files(self, smali_dir: str) -> None:
        """解析Smali文件

        Args:
            smali_dir: Smali目录
        """
        logger.info("解析Smali文件...")

        for root, dirs, files in os.walk(smali_dir):
            for file in files:
                if file.endswith(".smali"):
                    smali_path = os.path.join(root, file)
                    self._parse_smali_file(smali_path)

    def _parse_smali_file(self, smali_path: str) -> None:
        """解析单个Smali文件

        Args:
            smali_path: Smali文件路径
        """
        try:
            with open(smali_path, encoding="utf-8") as f:
                lines = f.readlines()

            current_class = None
            current_method = None
            in_method = False

            for line in lines:
                line = line.strip()

                # 解析类定义
                if line.startswith(".class"):
                    parts = line.split()
                    access_flags = []
                    class_name = None

                    for part in parts[1:]:
                        if part.startswith("L") and part.endswith(";"):
                            class_name = part
                        else:
                            access_flags.append(part)

                    if class_name:
                        current_class = DexClass(
                            name=class_name,
                            super_class="",
                            interfaces=[],
                            access_flags=access_flags,
                            fields={},
                            methods={},
                            annotations=[],
                        )
                        self.classes[class_name] = current_class

                # 解析父类
                elif line.startswith(".super") and current_class:
                    current_class.super_class = line.split()[1]

                # 解析接口
                elif line.startswith(".implements") and current_class:
                    current_class.interfaces.append(line.split()[1])

                # 解析字段
                elif line.startswith(".field") and current_class:
                    self._parse_field(line, current_class)

                # 解析方法开始
                elif line.startswith(".method") and current_class:
                    current_method = self._parse_method_signature(line)
                    in_method = True

                # 解析方法结束
                elif line.startswith(".end method") and current_method:
                    current_class.methods[current_method.method_name] = current_method
                    current_method = None
                    in_method = False

                # 解析方法体
                elif in_method and current_method:
                    current_method.smali_code.append(line)

                    # 提取方法调用
                    if "invoke" in line:
                        self._extract_method_call(line, current_method)

                    # 提取字符串常量
                    if "const-string" in line:
                        self._extract_string_constant(line, current_class.name)

        except Exception as e:
            logger.error(f"解析Smali文件失败 {smali_path}: {e}")

    def _parse_field(self, line: str, dex_class: DexClass) -> None:
        """解析字段定义

        Args:
            line: 字段定义行
            dex_class: 所属类
        """
        parts = line.split()
        access_flags = []
        field_name = None
        field_type = None

        for i, part in enumerate(parts[1:]):
            if ":" in part:
                field_parts = part.split(":")
                field_name = field_parts[0]
                field_type = field_parts[1] if len(field_parts) > 1 else ""
                break
            else:
                access_flags.append(part)

        if field_name:
            dex_class.fields[field_name] = {"type": field_type, "access_flags": access_flags}

    def _parse_method_signature(self, line: str) -> DexMethod:
        """解析方法签名

        Args:
            line: 方法定义行

        Returns:
            方法信息
        """
        parts = line.split()
        access_flags = []
        method_name = ""
        signature = ""

        for i, part in enumerate(parts[1:]):
            if "(" in part:
                # 方法名和签名
                method_parts = part.split("(")
                method_name = method_parts[0]
                signature = "(" + "(".join(method_parts[1:])
                break
            else:
                access_flags.append(part)

        # 解析参数和返回类型
        params, return_type = self._parse_method_descriptor(signature)

        return DexMethod(
            class_name="",
            method_name=method_name,
            signature=signature,
            access_flags=access_flags,
            registers=0,
            parameters=params,
            return_type=return_type,
            smali_code=[],
            called_methods=set(),
        )

    def _parse_method_descriptor(self, descriptor: str) -> Tuple[List[str], str]:
        """解析方法描述符

        Args:
            descriptor: 方法描述符，如 (Ljava/lang/String;I)V

        Returns:
            (参数类型列表, 返回类型)
        """
        # 提取参数部分
        param_match = re.search(r"\((.*?)\)", descriptor)
        if not param_match:
            return [], "V"

        param_str = param_match.group(1)
        return_type = descriptor[descriptor.rfind(")") + 1 :]

        # 解析参数类型
        params = []
        i = 0
        while i < len(param_str):
            if param_str[i] == "L":
                # 对象类型
                end = param_str.find(";", i)
                if end != -1:
                    params.append(param_str[i : end + 1])
                    i = end + 1
                else:
                    i += 1
            elif param_str[i] == "[":
                # 数组类型
                array_prefix = "["
                i += 1
                while i < len(param_str) and param_str[i] == "[":
                    array_prefix += "["
                    i += 1
                if i < len(param_str):
                    if param_str[i] == "L":
                        end = param_str.find(";", i)
                        if end != -1:
                            params.append(array_prefix + param_str[i : end + 1])
                            i = end + 1
                    else:
                        params.append(array_prefix + param_str[i])
                        i += 1
            else:
                # 基本类型
                params.append(param_str[i])
                i += 1

        return params, return_type

    def _extract_method_call(self, line: str, method: DexMethod) -> None:
        """提取方法调用

        Args:
            line: Smali代码行
            method: 当前方法
        """
        # 匹配 invoke-* 指令
        invoke_match = re.search(
            r"invoke-\w+(?:/range)?\s+\{[^}]*\},\s*([^;]+;->[^(]+\([^)]*\)[^;]+)", line
        )
        if invoke_match:
            called_method = invoke_match.group(1)
            method.called_methods.add(called_method)

            # 更新调用图
            caller = f"{method.class_name}->{method.method_name}"
            self.method_call_graph[caller].add(called_method)

    def _extract_string_constant(self, line: str, class_name: str) -> None:
        """提取字符串常量

        Args:
            line: Smali代码行
            class_name: 所属类名
        """
        # 匹配 const-string 指令
        string_match = re.search(r'const-string(?:/jumbo)?\s+[vp]\d+,\s*"([^"]*)"', line)
        if string_match:
            string_value = string_match.group(1)
            self.string_constants[class_name].append(string_value)

    def _build_call_graph(self) -> None:
        """构建方法调用图"""
        logger.info("构建方法调用图...")

        # 调用图已在解析过程中构建
        # 这里可以进行额外的分析，如检测循环调用

        # 检测循环调用
        for method, callees in self.method_call_graph.items():
            for callee in callees:
                if callee in self.method_call_graph and method in self.method_call_graph[callee]:
                    logger.warning(f"检测到循环调用: {method} <-> {callee}")

    def _extract_strings(self) -> None:
        """提取所有字符串常量"""
        logger.info("提取字符串常量...")

        # 字符串已在解析过程中提取
        total_strings = sum(len(strings) for strings in self.string_constants.values())
        logger.info(f"共提取 {total_strings} 个字符串常量")

    def _security_analysis(self) -> List[Dict[str, Any]]:
        """安全分析

        Returns:
            安全问题列表
        """
        logger.info("执行安全分析...")

        issues = []

        # 1. 检查硬编码的敏感信息
        sensitive_patterns = [
            (r"api[_-]?key", "API密钥"),
            (r"password", "密码"),
            (r"secret", "密钥"),
            (r"token", "令牌"),
            (r"private[_-]?key", "私钥"),
        ]

        for class_name, strings in self.string_constants.items():
            for string in strings:
                for pattern, desc in sensitive_patterns:
                    if re.search(pattern, string, re.IGNORECASE):
                        issues.append(
                            {
                                "type": "hardcoded_sensitive",
                                "severity": "high",
                                "class": class_name,
                                "value": string,
                                "description": f"可能包含硬编码的{desc}",
                            }
                        )

        # 2. 检查危险的方法调用
        dangerous_methods = {
            "Ljava/lang/Runtime;->exec": "命令执行",
            "Landroid/content/pm/PackageManager;->setComponentEnabledSetting": "组件启用设置",
            "Ldalvik/system/DexClassLoader;-><init>": "动态加载代码",
            "Ljava/net/HttpURLConnection;->setHostnameVerifier": "SSL验证绕过",
        }

        for caller, callees in self.method_call_graph.items():
            for callee in callees:
                for dangerous_method, desc in dangerous_methods.items():
                    if dangerous_method in callee:
                        issues.append(
                            {
                                "type": "dangerous_call",
                                "severity": "medium",
                                "caller": caller,
                                "callee": callee,
                                "description": f"调用危险方法: {desc}",
                            }
                        )

        # 3. 检查加密相关
        crypto_classes = [
            "Ljavax/crypto/Cipher;",
            "Ljava/security/MessageDigest;",
            "Ljavax/crypto/spec/SecretKeySpec;",
        ]

        weak_algorithms = ["DES", "MD5", "SHA1", "RC4"]

        for class_name, strings in self.string_constants.items():
            for string in strings:
                if any(algo in string.upper() for algo in weak_algorithms):
                    issues.append(
                        {
                            "type": "weak_crypto",
                            "severity": "medium",
                            "class": class_name,
                            "value": string,
                            "description": "使用弱加密算法",
                        }
                    )

        return issues

    def _dex_to_jar(self, dex_path: str, jar_path: str) -> bool:
        """使用dex2jar转换DEX为JAR

        Args:
            dex_path: DEX文件路径
            jar_path: 输出JAR路径

        Returns:
            是否成功
        """
        if not self.dex2jar_path or not os.path.exists(self.dex2jar_path):
            logger.warning("dex2jar工具不存在，跳过JAR转换")
            return False

        try:
            cmd = [self.dex2jar_path, dex_path, "-o", jar_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode == 0:
                logger.info(f"成功转换DEX到JAR: {jar_path}")
                return True
            else:
                logger.error(f"dex2jar失败: {result.stderr}")
                return False

        except Exception as e:
            logger.error(f"转换DEX到JAR失败: {e}")
            return False

    def _decompile_to_java(self, dex_path: str, output_dir: str) -> bool:
        """使用jadx反编译为Java代码 (v2.0: JVM内存 + 超时 + 全量资源保留)

        CONVERGED决策:
        - 保留资源反编译(Critic禁止--no-res)
        - JAVA_OPTS=-Xmx4g防止大包OOM
        - timeout=300s防止死锁
        - --show-bad-code保留不完整反编译结果

        Args:
            dex_path: DEX/APK文件路径
            output_dir: 输出目录

        Returns:
            是否成功
        """
        if not self.jadx_path or not os.path.exists(self.jadx_path):
            logger.warning("jadx工具不存在，跳过Java反编译")
            return False

        try:
            cmd = [self.jadx_path, "-d", output_dir, "--deobf", "--show-bad-code", dex_path]

            # CONVERGED: JAVA_OPTS防止大型APK OOM
            env = os.environ.copy()
            env["JAVA_OPTS"] = env.get("JAVA_OPTS", "-Xmx4g")

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)

            if result.returncode == 0:
                logger.info(f"成功反编译到Java: {output_dir}")
                return True
            else:
                # jadx returncode != 0 但可能仍有部分输出
                java_files = list(Path(output_dir).rglob("*.java"))
                if java_files:
                    logger.warning(
                        f"jadx返回非零({result.returncode})但产出{len(java_files)}个Java文件，视为部分成功"
                    )
                    return True
                logger.error(f"jadx失败: {result.stderr[:500]}")
                return False

        except subprocess.TimeoutExpired:
            logger.error(f"jadx反编译超时(300s): {dex_path}")
            # 超时后检查是否有部分输出
            java_files = list(Path(output_dir).rglob("*.java"))
            if java_files:
                logger.warning(f"超时但产出{len(java_files)}个Java文件，视为部分成功")
                return True
            return False
        except Exception as e:
            logger.error(f"反编译到Java失败: {e}")
            return False

    def _generate_statistics(self) -> Dict[str, Any]:
        """生成统计信息

        Returns:
            统计信息
        """
        total_methods = sum(len(cls.methods) for cls in self.classes.values())
        total_fields = sum(len(cls.fields) for cls in self.classes.values())
        total_strings = sum(len(strings) for strings in self.string_constants.values())

        return {
            "classes": len(self.classes),
            "methods": total_methods,
            "fields": total_fields,
            "strings": total_strings,
            "call_edges": sum(len(callees) for callees in self.method_call_graph.values()),
            "interfaces": sum(len(cls.interfaces) for cls in self.classes.values()),
        }

    def _class_to_dict(self, cls: DexClass) -> Dict[str, Any]:
        """将类对象转换为字典

        Args:
            cls: 类对象

        Returns:
            字典表示
        """
        return {
            "name": cls.name,
            "super_class": cls.super_class,
            "interfaces": cls.interfaces,
            "access_flags": cls.access_flags,
            "fields": cls.fields,
            "methods": {
                name: {
                    "signature": method.signature,
                    "access_flags": method.access_flags,
                    "parameters": method.parameters,
                    "return_type": method.return_type,
                    "called_methods": list(method.called_methods),
                }
                for name, method in cls.methods.items()
            },
            "annotations": cls.annotations,
        }

    def _export_methods(self) -> Dict[str, Dict[str, Any]]:
        """导出所有方法信息

        Returns:
            方法信息字典
        """
        methods = {}

        for cls in self.classes.values():
            for method_name, method in cls.methods.items():
                full_name = f"{cls.name}->{method_name}"
                methods[full_name] = {
                    "class": cls.name,
                    "name": method_name,
                    "signature": method.signature,
                    "access_flags": method.access_flags,
                    "parameters": method.parameters,
                    "return_type": method.return_type,
                    "called_methods": list(method.called_methods),
                    "smali_lines": len(method.smali_code),
                }

        return methods

    def _export_strings(self) -> List[Dict[str, Any]]:
        """导出所有字符串常量

        Returns:
            字符串列表
        """
        strings = []

        for class_name, class_strings in self.string_constants.items():
            for string in class_strings:
                strings.append({"class": class_name, "value": string, "length": len(string)})

        return strings

    def modify_smali(self, smali_dir: str, modifications: List[Dict[str, Any]]) -> bool:
        """修改Smali代码

        Args:
            smali_dir: Smali目录
            modifications: 修改列表

        Returns:
            是否成功
        """
        logger.info(f"应用 {len(modifications)} 个修改...")

        success_count = 0

        for mod in modifications:
            try:
                class_name = mod.get("class")
                method_name = mod.get("method")
                mod_type = mod.get("type")

                if mod_type == "replace_string":
                    if self._replace_string(smali_dir, class_name, mod.get("old"), mod.get("new")):
                        success_count += 1

                elif mod_type == "insert_code":
                    if self._insert_code(
                        smali_dir, class_name, method_name, mod.get("position"), mod.get("code")
                    ):
                        success_count += 1

                elif mod_type == "remove_method":
                    if self._remove_method(smali_dir, class_name, method_name):
                        success_count += 1

            except Exception as e:
                logger.error(f"修改失败: {e}")

        logger.info(f"成功应用 {success_count}/{len(modifications)} 个修改")
        return success_count == len(modifications)

    def _replace_string(
        self, smali_dir: str, class_name: str, old_string: str, new_string: str
    ) -> bool:
        """替换字符串常量

        Args:
            smali_dir: Smali目录
            class_name: 类名
            old_string: 原字符串
            new_string: 新字符串

        Returns:
            是否成功
        """
        # 将类名转换为文件路径
        class_path = class_name.replace("L", "").replace(";", "").replace("/", os.sep) + ".smali"
        smali_file = os.path.join(smali_dir, class_path)

        if not os.path.exists(smali_file):
            logger.error(f"Smali文件不存在: {smali_file}")
            return False

        try:
            with open(smali_file, encoding="utf-8") as f:
                content = f.read()

            # 替换字符串
            old_pattern = f'const-string [vp]\\d+, "{re.escape(old_string)}"'
            new_line = f'const-string v0, "{new_string}"'

            modified_content = re.sub(old_pattern, new_line, content)

            if modified_content != content:
                with open(smali_file, "w", encoding="utf-8") as f:
                    f.write(modified_content)
                logger.info(f"成功替换字符串: {old_string} -> {new_string}")
                return True

        except Exception as e:
            logger.error(f"替换字符串失败: {e}")

        return False

    def _insert_code(
        self, smali_dir: str, class_name: str, method_name: str, position: str, code: List[str]
    ) -> bool:
        """插入代码到指定方法

        Args:
            smali_dir: Smali目录
            class_name: 类名 (如 Lcom/example/Foo;)
            method_name: 方法名
            position: 插入位置 ('begin', 'end', 或行号字符串如 '10')
            code: 要插入的Smali代码行

        Returns:
            是否成功
        """
        class_path = class_name.replace("L", "").replace(";", "").replace("/", os.sep) + ".smali"
        smali_file = os.path.join(smali_dir, class_path)

        if not os.path.exists(smali_file):
            logger.error(f"Smali文件不存在: {smali_file}")
            return False

        try:
            with open(smali_file, encoding="utf-8") as f:
                lines = f.readlines()

            # 定位方法
            method_start = None
            method_end = None
            for i, line in enumerate(lines):
                if line.strip().startswith(".method") and method_name in line:
                    method_start = i
                elif method_start is not None and line.strip() == ".end method":
                    method_end = i
                    break

            if method_start is None or method_end is None:
                logger.error(f"未找到方法: {method_name} in {class_name}")
                return False

            code_lines = [f"    {c}\n" for c in code]

            if position == "begin":
                # 插入到 .registers 行之后
                insert_idx = method_start + 1
                for j in range(method_start + 1, method_end):
                    if (
                        lines[j].strip().startswith(".registers")
                        or lines[j].strip().startswith(".locals")
                        or lines[j].strip().startswith(".param")
                    ):
                        insert_idx = j + 1
                    elif lines[j].strip() and not lines[j].strip().startswith("."):
                        break
                lines[insert_idx:insert_idx] = code_lines
            elif position == "end":
                lines[method_end:method_end] = code_lines
            else:
                # 按行号偏移插入
                try:
                    offset = int(position)
                    insert_idx = min(method_start + 1 + offset, method_end)
                    lines[insert_idx:insert_idx] = code_lines
                except ValueError:
                    logger.error(f"无效的插入位置: {position}")
                    return False

            with open(smali_file, "w", encoding="utf-8") as f:
                f.writelines(lines)

            logger.info(
                f"成功在 {class_name}->{method_name} 位置 {position} 插入 {len(code)} 行代码"
            )
            return True

        except Exception as e:
            logger.error(f"插入代码失败: {e}")
            return False

    def _remove_method(self, smali_dir: str, class_name: str, method_name: str) -> bool:
        """删除方法

        Args:
            smali_dir: Smali目录
            class_name: 类名 (如 Lcom/example/Foo;)
            method_name: 方法名

        Returns:
            是否成功
        """
        class_path = class_name.replace("L", "").replace(";", "").replace("/", os.sep) + ".smali"
        smali_file = os.path.join(smali_dir, class_path)

        if not os.path.exists(smali_file):
            logger.error(f"Smali文件不存在: {smali_file}")
            return False

        try:
            with open(smali_file, encoding="utf-8") as f:
                lines = f.readlines()

            method_start = None
            method_end = None
            for i, line in enumerate(lines):
                if line.strip().startswith(".method") and method_name in line:
                    method_start = i
                elif method_start is not None and line.strip() == ".end method":
                    method_end = i
                    break

            if method_start is None or method_end is None:
                logger.error(f"未找到方法: {method_name} in {class_name}")
                return False

            del lines[method_start : method_end + 1]

            with open(smali_file, "w", encoding="utf-8") as f:
                f.writelines(lines)

            logger.info(f"成功删除方法: {class_name}->{method_name}")
            return True

        except Exception as e:
            logger.error(f"删除方法失败: {e}")
            return False

    def rebuild_dex(self, smali_dir: str, output_dex: str) -> bool:
        """重建DEX文件

        Args:
            smali_dir: Smali目录
            output_dex: 输出DEX路径

        Returns:
            是否成功
        """
        if not os.path.exists(self.smali_path):
            logger.warning("smali工具不存在，无法重建DEX")
            return False

        try:
            cmd = [
                "java",
                "-jar",
                self.smali_path,
                "a",  # assemble
                "-o",
                output_dex,
                smali_dir,
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode == 0:
                logger.info(f"成功重建DEX: {output_dex}")
                return True
            else:
                logger.error(f"smali失败: {result.stderr}")
                return False

        except Exception as e:
            logger.error(f"重建DEX失败: {e}")
            return False

    # ===== 特征提取方法 (CONVERGED: 为LangGraph Tool提供结构化数据) =====

    def extract_crypto_code(self, java_dir: str) -> List[Dict[str, Any]]:
        """从反编译Java源码中提取加密相关代码

        Args:
            java_dir: Java源码目录

        Returns:
            加密代码片段列表
        """
        findings = []
        java_path = Path(java_dir)
        if not java_path.is_dir():
            return findings

        for java_file in java_path.rglob("*.java"):
            try:
                content = java_file.read_text(encoding="utf-8", errors="ignore")
                for pattern, label in self.CRYPTO_PATTERNS:
                    matches = re.finditer(pattern, content)
                    for match in matches:
                        # 提取匹配行上下文(前后各2行)
                        lines = content[: match.start()].count("\n")
                        all_lines = content.split("\n")
                        start = max(0, lines - 2)
                        end = min(len(all_lines), lines + 3)
                        context = "\n".join(all_lines[start:end])

                        findings.append(
                            {
                                "file": str(java_file.relative_to(java_path)),
                                "line": lines + 1,
                                "type": label,
                                "match": match.group(0)[:200],
                                "context": context[:500],
                            }
                        )
            except Exception as e:
                logger.debug(f"读取{java_file}失败: {e}")

        return findings

    def extract_sensitive_apis(self, java_dir: str) -> List[Dict[str, Any]]:
        """从反编译Java源码中提取敏感API调用

        Args:
            java_dir: Java源码目录

        Returns:
            敏感API列表
        """
        findings = []
        java_path = Path(java_dir)
        if not java_path.is_dir():
            return findings

        for java_file in java_path.rglob("*.java"):
            try:
                content = java_file.read_text(encoding="utf-8", errors="ignore")
                for pattern, label, severity in self.SENSITIVE_API_PATTERNS:
                    matches = re.finditer(pattern, content)
                    for match in matches:
                        lines = content[: match.start()].count("\n")
                        findings.append(
                            {
                                "file": str(java_file.relative_to(java_path)),
                                "line": lines + 1,
                                "type": label,
                                "severity": severity,
                                "match": match.group(0)[:200],
                            }
                        )
            except Exception as e:
                logger.debug(f"读取{java_file}失败: {e}")

        return findings

    def extract_network_endpoints(self, java_dir: str) -> List[Dict[str, Any]]:
        """从反编译Java源码中提取网络端点

        Args:
            java_dir: Java源码目录

        Returns:
            网络端点列表
        """
        findings = []
        seen_urls = set()
        java_path = Path(java_dir)
        if not java_path.is_dir():
            return findings

        for java_file in java_path.rglob("*.java"):
            try:
                content = java_file.read_text(encoding="utf-8", errors="ignore")
                for pattern, label in self.NETWORK_PATTERNS:
                    matches = re.finditer(pattern, content)
                    for match in matches:
                        url = match.group(0)[:500]
                        if url in seen_urls:
                            continue
                        seen_urls.add(url)
                        lines = content[: match.start()].count("\n")
                        findings.append(
                            {
                                "file": str(java_file.relative_to(java_path)),
                                "line": lines + 1,
                                "type": label,
                                "endpoint": url,
                            }
                        )
            except Exception as e:
                logger.debug(f"读取{java_file}失败: {e}")

        return findings

    def extract_hardcoded_secrets(self, java_dir: str) -> List[Dict[str, Any]]:
        """从反编译Java源码中提取硬编码密钥

        Args:
            java_dir: Java源码目录

        Returns:
            密钥列表
        """
        findings = []
        java_path = Path(java_dir)
        if not java_path.is_dir():
            return findings

        for java_file in java_path.rglob("*.java"):
            try:
                content = java_file.read_text(encoding="utf-8", errors="ignore")
                for pattern, label, severity in self.SECRET_PATTERNS:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        lines = content[: match.start()].count("\n")
                        # 对密钥值做脱敏
                        value = match.group(1) if match.lastindex else match.group(0)
                        masked = value[:4] + "***" + value[-2:] if len(value) > 6 else "***"
                        findings.append(
                            {
                                "file": str(java_file.relative_to(java_path)),
                                "line": lines + 1,
                                "type": label,
                                "severity": severity,
                                "masked_value": masked,
                            }
                        )
            except Exception as e:
                logger.debug(f"读取{java_file}失败: {e}")

        return findings

    # ===== 便捷入口 (CONVERGED: 供LangGraph Tool直接调用) =====

    def decompile_apk(self, apk_path: str, use_cache: bool = True) -> Dict[str, Any]:
        """APK反编译 + 特征提取一站式入口

        整合反编译、缓存、特征提取为单一调用。
        供LangGraph decompile_apk Tool直接调用。

        Args:
            apk_path: APK文件路径
            use_cache: 是否使用缓存

        Returns:
            包含反编译结果和特征数据的字典
        """
        if not os.path.isfile(apk_path):
            return {"success": False, "error": f"文件不存在: {apk_path}"}

        # 文件物理大小 (Critic要求: 放在zipfile之外获取)
        file_size = os.path.getsize(apk_path)

        result = {
            "success": False,
            "apk_path": apk_path,
            "file_size": file_size,
            "cached": False,
            "java_dir": None,
            "crypto_findings": [],
            "sensitive_apis": [],
            "network_endpoints": [],
            "hardcoded_secrets": [],
            "statistics": {},
        }

        # 缓存检查
        jadx_options = "--deobf --show-bad-code"
        cache_key = self._compute_cache_key(apk_path, jadx_options) if use_cache else ""
        cached_dir = self._check_cache(cache_key) if cache_key else None

        if cached_dir:
            java_dir = cached_dir
            result["cached"] = True
        else:
            # 反编译到临时目录
            tmp_dir = tempfile.mkdtemp(prefix="sentinel_jadx_")
            if not self._decompile_to_java(apk_path, tmp_dir):
                # 反编译失败，清理并返回
                shutil.rmtree(tmp_dir, ignore_errors=True)
                result["error"] = "jadx反编译失败"
                return result

            # 原子写入缓存
            if cache_key:
                cached_path = self._atomic_write_cache(cache_key, tmp_dir)
                if cached_path:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    java_dir = cached_path
                else:
                    java_dir = tmp_dir
            else:
                java_dir = tmp_dir

        result["java_dir"] = java_dir

        # 特征提取
        result["crypto_findings"] = self.extract_crypto_code(java_dir)
        result["sensitive_apis"] = self.extract_sensitive_apis(java_dir)
        result["network_endpoints"] = self.extract_network_endpoints(java_dir)
        result["hardcoded_secrets"] = self.extract_hardcoded_secrets(java_dir)

        # 统计
        java_files = list(Path(java_dir).rglob("*.java"))
        xml_files = list(Path(java_dir).rglob("*.xml"))
        result["statistics"] = {
            "java_files": len(java_files),
            "xml_files": len(xml_files),
            "total_crypto": len(result["crypto_findings"]),
            "total_sensitive_apis": len(result["sensitive_apis"]),
            "total_endpoints": len(result["network_endpoints"]),
            "total_secrets": len(result["hardcoded_secrets"]),
        }

        result["success"] = True
        logger.info(
            f"APK反编译完成: {len(java_files)}个Java文件, "
            f"{result['statistics']['total_crypto']}个加密发现, "
            f"{result['statistics']['total_sensitive_apis']}个敏感API"
        )
        return result
