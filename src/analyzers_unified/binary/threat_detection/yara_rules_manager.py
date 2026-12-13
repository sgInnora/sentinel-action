#!/usr/bin/env python3

"""
YARA规则管理模块

此模块实现YARA规则的管理和应用，用于基于模式匹配的恶意代码检测。
支持规则文件加载、规则编译和扫描功能。

作者: Claude
日期: 2025-04-12
"""

import glob
import hashlib
import logging
import os
import re
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 导入YARA库（第三方依赖）
try:
    import yara

    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

logger = logging.getLogger("binary_analysis.threat_detection.yara_rules_manager")


@dataclass
class YaraMatch:
    """YARA规则匹配结果"""

    rule_name: str  # 规则名称
    namespace: str  # 命名空间
    tags: List[str]  # 标签列表
    meta: Optional[Dict[str, Any]] = None  # 元数据
    strings: Dict[str, List[Tuple[int, Any]]] = field(default_factory=dict)  # 匹配的字符串
    match_time: float = field(default_factory=time.time)  # 匹配时间


class YaraRulesManager:
    """YARA规则管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化YARA规则管理器

        Args:
            config: 配置参数
        """
        if not YARA_AVAILABLE:
            logger.error("未找到YARA模块。请安装yara-python: pip install yara-python")
            raise ImportError("YARA模块不可用")

        self.config = config or {}
        self.rules = None  # 编译后的规则对象
        self.rule_sources = {}  # 规则源字典
        self.rule_files = {}  # 规则文件路径字典

        # 配置规则路径
        self.rules_dir = self.config.get("rules_dir")
        self.custom_rules_dir = self.config.get("custom_rules_dir")

        # 设置默认规则目录（如果未配置）
        if not self.rules_dir:
            self.rules_dir = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "../../../rules/yara")
            )

        if not self.custom_rules_dir:
            self.custom_rules_dir = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "../../../custom_rules/yara")
            )

        # 确保目录存在
        os.makedirs(self.rules_dir, exist_ok=True)
        os.makedirs(self.custom_rules_dir, exist_ok=True)

        # 加载规则
        self._load_rules()

    def _load_rules(self) -> None:
        """加载所有YARA规则"""
        # 重置规则集合
        self.rule_sources = {}
        self.rule_files = {}

        # 加载内置规则
        self._load_builtin_rules()

        # 加载目录中的规则文件
        self._load_rules_from_directory(self.rules_dir, namespace="default")
        self._load_rules_from_directory(self.custom_rules_dir, namespace="custom")

        # 编译规则
        self._compile_rules()

        logger.info(f"已加载 {len(self.rule_sources)} 个YARA规则")

    def _load_builtin_rules(self) -> None:
        """加载内置YARA规则"""
        # 基础规则：shellcode检测
        shellcode_rule = """
rule generic_shellcode {
    meta:
        description = "Generic shellcode detection"
        author = "Rever-APK"
        severity = "HIGH"
        threat_type = "CODE_INJECTION"
    strings:
        $s1 = { e8 00 00 00 00 }          // call $+5
        $s2 = { 31 c0 50 68 }             // xor eax, eax; push eax; push ...
        $s3 = { b0 0b cd 80 }             // execve syscall
        $s4 = { ff d0 }                   // call eax
        $s5 = { 99 52 68 }                // cdq; push edx; push ...
        $s6 = { 68 2f 2f 73 68 }          // push '//sh'
        $s7 = { 68 2f 62 69 6e }          // push '/bin'
    condition:
        3 of them
}
"""

        # Android恶意软件规则
        android_malware_rule = r"""
rule android_malware_indicators {
    meta:
        description = "Common Android malware indicators"
        author = "Rever-APK"
        severity = "MEDIUM"
        threat_type = "MALWARE"
    strings:
        $perm1 = "android.permission.SEND_SMS"
        $perm2 = "android.permission.READ_SMS"
        $perm3 = "android.permission.RECEIVE_SMS"
        $perm4 = "android.permission.INTERNET"

        $api1 = "sendTextMessage"
        $api2 = "SmsManager"
        $api3 = "getDeviceId"
        $api4 = "getSubscriberId"
        $api5 = "abortBroadcast"

        $pkg1 = "com.android.vending.billing.InAppBillingService"
        $pkg2 = "getRunningServices"
        $pkg3 = "getInstallerPackageName"

        $url1 = /https?:\/\/[a-z0-9]{6,20}\.[a-z]{2,5}\/[a-z0-9]{3,10}\.php/
        $url2 = "content://sms"
    condition:
        (3 of ($perm*)) and (2 of ($api*)) and (1 of ($pkg*) or 1 of ($url*))
}
"""

        # 加密算法检测规则
        crypto_rule = """
rule crypto_algorithm_detector {
    meta:
        description = "Detects common cryptographic algorithm implementations"
        author = "Rever-APK"
        severity = "INFO"
        threat_type = "SUSPICIOUS_BEHAVIOR"
    strings:
        // AES
        $aes1 = "AES/CBC/PKCS"
        $aes2 = "AESEngine"
        $aes3 = { 63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76 } // AES SBox

        // RSA
        $rsa1 = "RSA/ECB/PKCS"
        $rsa2 = "RSAEngine"

        // SHA
        $sha1 = "SHA-1"
        $sha2 = "SHA-256"
        $sha3 = "SHA256"

        // MD5
        $md5_1 = "MD5"
        $md5_2 = { 67 45 23 01 ef cd ab 89 98 ba dc fe 10 32 54 76 } // MD5 IV
    condition:
        2 of ($aes*) or 2 of ($rsa*) or 2 of ($sha*) or 2 of ($md5*)
}
"""

        # 添加内置规则
        self.add_rule_string("generic_shellcode", shellcode_rule, namespace="builtin")
        self.add_rule_string("android_malware", android_malware_rule, namespace="builtin")
        self.add_rule_string("crypto_detector", crypto_rule, namespace="builtin")

    def _load_rules_from_directory(self, directory: str, namespace: str = "default") -> None:
        """从目录加载规则文件

        Args:
            directory: 规则文件目录
            namespace: 规则命名空间
        """
        if not os.path.exists(directory):
            logger.warning(f"规则目录不存在: {directory}")
            return

        # 查找所有YARA规则文件（递归搜索子目录）
        rule_files = glob.glob(os.path.join(directory, "**", "*.yar"), recursive=True)
        rule_files.extend(glob.glob(os.path.join(directory, "**", "*.yara"), recursive=True))
        # 也包含顶层目录的规则文件
        rule_files.extend(glob.glob(os.path.join(directory, "*.yar")))
        rule_files.extend(glob.glob(os.path.join(directory, "*.yara")))
        # 去重（** 已包含顶层，但确保兼容）
        rule_files = list(dict.fromkeys(rule_files))

        # 加载每个规则文件
        for rule_file in rule_files:
            try:
                # 读取规则文件内容
                with open(rule_file, encoding="utf-8", errors="ignore") as f:
                    rule_content = f.read()

                # 提取规则名称（含目录分类前缀以避免冲突）
                rel_path = os.path.relpath(rule_file, directory)
                rule_name = rel_path.replace(os.sep, "_").rsplit(".", 1)[0]

                # 保存规则
                self.add_rule_string(rule_name, rule_content, namespace, rule_file)

            except Exception as e:
                logger.error(f"加载规则文件失败: {rule_file}, 错误: {e!s}")

    def add_rule_string(
        self, name: str, rule_string: str, namespace: str = "default", file_path: str = None
    ) -> bool:
        """添加规则字符串

        Args:
            name: 规则名称
            rule_string: 规则内容
            namespace: 规则命名空间
            file_path: 规则文件路径

        Returns:
            如果添加成功则返回True，否则返回False
        """
        try:
            # 检查规则语法
            yara.compile(source=rule_string)

            # 保存规则源
            rule_key = f"{namespace}:{name}"
            self.rule_sources[rule_key] = rule_string

            # 如果提供了文件路径，保存文件信息
            if file_path:
                self.rule_files[rule_key] = file_path

            # 重新编译所有规则
            self._compile_rules()

            logger.info(f"添加规则: {rule_key}")
            return True

        except Exception as e:
            logger.error(f"添加规则失败: {name}, 错误: {e!s}")
            return False

    def add_rule_file(self, file_path: str, namespace: str = "default") -> bool:
        """添加规则文件

        Args:
            file_path: 规则文件路径
            namespace: 规则命名空间

        Returns:
            如果添加成功则返回True，否则返回False
        """
        if not os.path.exists(file_path):
            logger.error(f"规则文件不存在: {file_path}")
            return False

        try:
            # 读取规则文件内容
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                rule_content = f.read()

            # 提取规则名称
            rule_name = os.path.basename(file_path).split(".")[0]

            # 添加规则
            return self.add_rule_string(rule_name, rule_content, namespace, file_path)

        except Exception as e:
            logger.error(f"添加规则文件失败: {file_path}, 错误: {e!s}")
            return False

    def remove_rule(self, name: str, namespace: str = "default") -> bool:
        """移除规则

        Args:
            name: 规则名称
            namespace: 规则命名空间

        Returns:
            如果移除成功则返回True，否则返回False
        """
        rule_key = f"{namespace}:{name}"

        if rule_key not in self.rule_sources:
            logger.warning(f"规则不存在: {rule_key}")
            return False

        # 移除规则
        del self.rule_sources[rule_key]

        # 如果有对应的文件路径，也一并移除
        if rule_key in self.rule_files:
            del self.rule_files[rule_key]

        # 重新编译规则
        self._compile_rules()

        logger.info(f"移除规则: {rule_key}")
        return True

    def _compile_rules(self) -> bool:
        """编译所有规则

        Returns:
            如果编译成功则返回True，否则返回False
        """
        if not self.rule_sources:
            self.rules = None
            logger.warning("没有规则可编译")
            return False

        try:
            # 按命名空间组织规则 — sources的值必须是字符串（将同命名空间的规则源码拼接）
            namespaces = {}
            for rule_key, rule_string in self.rule_sources.items():
                namespace, _ = rule_key.split(":", 1)
                if namespace not in namespaces:
                    namespaces[namespace] = ""
                namespaces[namespace] += rule_string + "\n"

            # 编译规则
            if namespaces:
                self.rules = yara.compile(sources=namespaces)
                logger.info(f"成功编译 {len(self.rule_sources)} 个规则")
                return True
            self.rules = None
            logger.warning("没有有效的规则可编译")
            return False

        except Exception as e:
            self.rules = None
            logger.error(f"编译规则失败: {e!s}")
            return False

    def scan_file(self, file_path: str, timeout: int = 60) -> List[YaraMatch]:
        """扫描文件

        Args:
            file_path: 文件路径
            timeout: 超时时间（秒）

        Returns:
            匹配的规则列表
        """
        if not self.rules:
            logger.warning("没有编译的规则可用于扫描")
            return []

        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return []

        try:
            # 扫描文件
            matches = self.rules.match(file_path, timeout=timeout)
            return self._process_matches(matches)

        except yara.TimeoutError:
            logger.warning(f"扫描超时: {file_path}")
            return []
        except Exception as e:
            logger.error(f"扫描文件失败: {file_path}, 错误: {e!s}")
            return []

    def scan_data(self, data: bytes, timeout: int = 60) -> List[YaraMatch]:
        """扫描二进制数据

        Args:
            data: 二进制数据
            timeout: 超时时间（秒）

        Returns:
            匹配的规则列表
        """
        if not self.rules:
            logger.warning("没有编译的规则可用于扫描")
            return []

        try:
            # 扫描数据
            matches = self.rules.match(data=data, timeout=timeout)
            return self._process_matches(matches)

        except yara.TimeoutError:
            logger.warning("扫描数据超时")
            return []
        except Exception as e:
            logger.error(f"扫描数据失败: {e!s}")
            return []

    def _process_matches(self, yara_matches: Any) -> List[YaraMatch]:
        """处理YARA匹配结果

        Args:
            yara_matches: YARA匹配结果

        Returns:
            处理后的匹配列表
        """
        result = []

        for match in yara_matches:
            # 提取匹配的字符串
            strings_dict = {}
            for string_id, string_matches in match.strings:
                # 转换字符串ID为字符串
                str_id = (
                    string_id.decode("utf-8", errors="ignore")
                    if isinstance(string_id, bytes)
                    else string_id
                )

                # 收集匹配项
                if str_id not in strings_dict:
                    strings_dict[str_id] = []

                for offset, matched_data in string_matches:
                    # 处理匹配数据（可能是二进制数据）
                    strings_dict[str_id].append((offset, matched_data))

            # 创建匹配结果对象
            match_result = YaraMatch(
                rule_name=match.rule,
                namespace=match.namespace,
                tags=match.tags,
                meta=match.meta,
                strings=strings_dict,
            )

            result.append(match_result)

        return result

    def save_rule(self, name: str, rule_string: str, namespace: str = "default") -> bool:
        """保存规则到文件

        Args:
            name: 规则名称
            rule_string: 规则内容
            namespace: 规则命名空间

        Returns:
            如果保存成功则返回True，否则返回False
        """
        # 确定保存目录
        if namespace == "custom":
            save_dir = self.custom_rules_dir
        else:
            save_dir = self.rules_dir

        # 确保目录存在
        os.makedirs(save_dir, exist_ok=True)

        # 构建文件路径
        file_path = os.path.join(save_dir, f"{name}.yar")

        try:
            # 保存规则文件
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(rule_string)

            # 添加规则
            self.add_rule_string(name, rule_string, namespace, file_path)

            logger.info(f"保存规则文件: {file_path}")
            return True

        except Exception as e:
            logger.error(f"保存规则失败: {name}, 错误: {e!s}")
            return False

    def get_rule_count(self) -> Dict[str, int]:
        """获取规则数量

        Returns:
            各命名空间的规则数量
        """
        counts = {}

        for rule_key in self.rule_sources:
            namespace, _ = rule_key.split(":", 1)
            counts[namespace] = counts.get(namespace, 0) + 1

        return counts

    def get_rule_by_name(self, name: str, namespace: str = "default") -> Optional[str]:
        """根据名称获取规则

        Args:
            name: 规则名称
            namespace: 规则命名空间

        Returns:
            规则内容，如果不存在则返回None
        """
        rule_key = f"{namespace}:{name}"
        return self.rule_sources.get(rule_key)

    def get_metadata(self) -> Dict[str, Any]:
        """获取规则管理器元数据

        Returns:
            元数据字典
        """
        return {
            "rule_count": len(self.rule_sources),
            "namespaces": list(set(key.split(":", 1)[0] for key in self.rule_sources)),
            "rules_dir": self.rules_dir,
            "custom_rules_dir": self.custom_rules_dir,
            "compiled": self.rules is not None,
        }
