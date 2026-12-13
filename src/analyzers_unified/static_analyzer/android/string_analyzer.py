#!/usr/bin/env python3

"""
原生字符串提取器
从MobSF移植的字符串提取和敏感信息检测功能
"""

import base64
import json
import logging
import math
import re
import subprocess
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union


# 设置日志
logger = logging.getLogger(__name__)


class StringExtractor:
    """字符串提取和分析器"""

    # URL模式
    URL_PATTERN = re.compile(
        r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[\w/](?:[\w.,@?^=%&:/~+#-]*[\w@?^=%&/~+#-])?"
    )

    # Email模式
    EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

    # IP地址模式
    IP_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")

    # Firebase URL模式
    FIREBASE_PATTERNS = [
        re.compile(r"https?://[\w-]+\.firebaseio\.com"),
        re.compile(r"https?://[\w-]+\.firebaseapp\.com"),
        re.compile(r"https?://[\w-]+\.firebase\.com"),
        re.compile(r"[\w-]+\.firebaseio\.com"),
        re.compile(r"[\w-]+\.firebaseapp\.com"),
    ]

    # API密钥模式
    API_KEY_PATTERNS = {
        "google_api": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "firebase": re.compile(r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}"),
        "google_oauth": re.compile(r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"),
        "amazon_aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
        "amazon_aws_secret_key": re.compile(r"[0-9a-zA-Z/+=]{40}"),
        "facebook_access_token": re.compile(r"EAACEdEose0cBA[0-9A-Za-z]+"),
        "facebook_oauth": re.compile(
            r'[f|F][a|A][c|C][e|E][b|B][o|O][o|O][k|K].*[\'|"][0-9a-f]{32}[\'|"]'
        ),
        "github": re.compile(r'[g|G][i|I][t|T][h|H][u|U][b|B].*[\'|"][0-9a-zA-Z]{35,40}[\'|"]'),
        "generic_api_key": re.compile(
            r'[a|A][p|P][i|I][_]?[k|K][e|E][y|Y].*[\'|"][0-9a-zA-Z]{32,45}[\'|"]'
        ),
        "generic_secret": re.compile(
            r'[s|S][e|E][c|C][r|R][e|E][t|T].*[\'|"][0-9a-zA-Z]{32,45}[\'|"]'
        ),
        "google_cloud_platform_api": re.compile(r"[A-Za-z0-9_]{21}--[A-Za-z0-9_]{8}"),
        "google_cloud_platform_oauth": re.compile(
            r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"
        ),
        "google_drive_api": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "google_drive_oauth": re.compile(r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"),
        "google_gmail_api": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "google_gmail_oauth": re.compile(r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"),
        "google_youtube_api": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "google_youtube_oauth": re.compile(
            r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com"
        ),
        "heroku_api": re.compile(
            r"[h|H][e|E][r|R][o|O][k|K][u|U].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"
        ),
        "mailchimp_api": re.compile(r"[0-9a-f]{32}-us[0-9]{1,2}"),
        "mailgun_api": re.compile(r"key-[0-9a-zA-Z]{32}"),
        "paypal_braintree_access_token": re.compile(
            r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"
        ),
        "picatic_api": re.compile(r"sk_live_[0-9a-z]{32}"),
        "slack_token": re.compile(r"xox[baprs]-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24}"),
        "slack_webhook": re.compile(
            r"https://hooks.slack.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}"
        ),
        "stripe_api": re.compile(r"sk_live_[0-9a-zA-Z]{24}"),
        "square_access_token": re.compile(r"sq0atp-[0-9A-Za-z\-_]{22}"),
        "square_oauth_secret": re.compile(r"sq0csp-[0-9A-Za-z\-_]{43}"),
        "telegram_bot_api": re.compile(r"[0-9]+:AA[0-9A-Za-z\-_]{33}"),
        "twilio_api": re.compile(r"SK[0-9a-fA-F]{32}"),
        "twitter_access_token": re.compile(
            r"[t|T][w|W][i|I][t|T][t|T][e|E][r|R].*[1-9][0-9]+-[0-9a-zA-Z]{40}"
        ),
        "twitter_oauth": re.compile(
            r'[t|T][w|W][i|I][t|T][t|T][e|E][r|R].*[\'|"][0-9a-zA-Z]{35,44}[\'|"]'
        ),
    }

    # 私钥模式
    PRIVATE_KEY_PATTERNS = [
        re.compile(r"-----BEGIN RSA PRIVATE KEY-----"),
        re.compile(r"-----BEGIN DSA PRIVATE KEY-----"),
        re.compile(r"-----BEGIN EC PRIVATE KEY-----"),
        re.compile(r"-----BEGIN PRIVATE KEY-----"),
        re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
    ]

    def __init__(self) -> None:
        """初始化提取器"""
        self.string_data = {}
        self.min_string_length = 4
        self.max_string_length = 1000

    def extract_from_apk(self, apk_path: Union[str, Path]) -> Dict[str, Any]:
        """从APK中提取字符串"""
        apk_path = Path(apk_path)

        if not apk_path.exists():
            raise FileNotFoundError(f"APK文件不存在: {apk_path}")

        self.string_data = {
            "strings": [],
            "urls": [],
            "emails": [],
            "ip_addresses": [],
            "firebase_urls": [],
            "api_keys": {},
            "secrets": [],
            "high_entropy_strings": [],
            "interesting_strings": [],
            "statistics": {},
        }

        try:
            # 从APK资源中提取字符串
            self._extract_from_resources(apk_path)

            # 从SO文件中提取字符串
            self._extract_from_native_libs(apk_path)

            # 分析提取的字符串
            self._analyze_strings()

            # 计算统计信息
            self._calculate_statistics()

        except Exception as e:
            logger.error(f"字符串提取失败: {e}")
            self.string_data["error"] = str(e)

        return self.string_data

    def _extract_from_resources(self, apk_path: Path) -> None:
        """从APK资源中提取字符串"""
        try:
            # 检查aapt是否可用
            result = subprocess.run(["which", "aapt"], capture_output=True, text=True)
            if result.returncode == 0:
                self._extract_with_aapt(apk_path)
            else:
                logger.debug("aapt不可用，使用基本提取")
                self._extract_basic(apk_path)
        except Exception as e:
            logger.error(f"资源字符串提取失败: {e}")
            self._extract_basic(apk_path)

    def _extract_with_aapt(self, apk_path: Path) -> None:
        """使用aapt提取资源字符串"""
        try:
            cmd = ["aapt", "dump", "strings", str(apk_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode == 0:
                lines = result.stdout.split("\n")
                for line in lines:
                    line = line.strip()
                    if line and ":" in line:
                        # 提取字符串值
                        parts = line.split(":", 1)
                        if len(parts) == 2:
                            string_value = parts[1].strip()
                            if self._is_valid_string(string_value):
                                self.string_data["strings"].append(string_value)
        except Exception as e:
            logger.error(f"aapt提取失败: {e}")

    def _extract_basic(self, apk_path: Path) -> None:
        """基本的字符串提取"""
        with zipfile.ZipFile(apk_path, "r") as apk:
            # 提取resources.arsc中的字符串
            if "resources.arsc" in apk.namelist():
                try:
                    content = apk.read("resources.arsc")
                    # 简单的字符串提取
                    strings = self._extract_strings_from_binary(content)
                    self.string_data["strings"].extend(strings)
                except Exception as e:
                    logger.error(f"提取resources.arsc失败: {e}")

            # 提取XML文件中的字符串
            for file_name in apk.namelist():
                if file_name.endswith(".xml") and not file_name.startswith("META-INF/"):
                    try:
                        content = apk.read(file_name)
                        strings = self._extract_strings_from_xml(content)
                        self.string_data["strings"].extend(strings)
                    except Exception as e:
                        logger.debug(f"提取{file_name}失败: {e}")

    def _extract_from_native_libs(self, apk_path: Path) -> None:
        """从SO文件中提取字符串"""
        with zipfile.ZipFile(apk_path, "r") as apk:
            for file_name in apk.namelist():
                if file_name.endswith(".so"):
                    try:
                        # 检查strings命令是否可用
                        result = subprocess.run(
                            ["which", "strings"], capture_output=True, text=True
                        )
                        if result.returncode == 0:
                            # 提取SO文件并使用strings命令
                            content = apk.read(file_name)
                            strings = self._extract_with_strings_command(content)
                            self.string_data["strings"].extend(strings)
                        else:
                            # 使用基本方法
                            content = apk.read(file_name)
                            strings = self._extract_strings_from_binary(content)
                            self.string_data["strings"].extend(strings)
                    except Exception as e:
                        logger.debug(f"提取{file_name}失败: {e}")

    def _extract_with_strings_command(self, content: bytes) -> List[str]:
        """使用strings命令提取字符串"""
        import tempfile

        strings = []

        try:
            # 创建临时文件
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp.write(content)
                tmp_path = tmp.name

            # 执行strings命令
            cmd = ["strings", "-n", str(self.min_string_length), tmp_path]
            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode == 0:
                strings = [
                    s.strip()
                    for s in result.stdout.split("\n")
                    if s.strip() and self._is_valid_string(s.strip())
                ]

            # 清理临时文件
            Path(tmp_path).unlink(missing_ok=True)

        except Exception as e:
            logger.error(f"strings命令执行失败: {e}")

        return strings

    def _extract_strings_from_binary(self, content: bytes) -> List[str]:
        """从二进制内容中提取字符串"""
        strings = []
        current_string = []

        # 简单的ASCII字符串提取
        for byte in content:
            if 32 <= byte <= 126:  # 可打印ASCII字符
                current_string.append(chr(byte))
            else:
                if len(current_string) >= self.min_string_length:
                    string = "".join(current_string)
                    if self._is_valid_string(string):
                        strings.append(string)
                current_string = []

        # 处理最后一个字符串
        if len(current_string) >= self.min_string_length:
            string = "".join(current_string)
            if self._is_valid_string(string):
                strings.append(string)

        return strings

    def _extract_strings_from_xml(self, content: bytes) -> List[str]:
        """从XML内容中提取字符串"""
        strings = []

        try:
            # 尝试解码为文本
            text = content.decode("utf-8", errors="ignore")

            # 提取引号中的内容
            quoted_strings = re.findall(r'["\']([^"\'\']+)["\']', text)
            for s in quoted_strings:
                if self._is_valid_string(s):
                    strings.append(s)

        except Exception as e:
            logger.debug(f"XML字符串提取失败: {e}")

        return strings

    def _is_valid_string(self, s: str) -> bool:
        """检查字符串是否有效"""
        if not s or len(s) < self.min_string_length or len(s) > self.max_string_length:
            return False

        # 过滤纯数字或纯空白
        if s.isdigit() or s.isspace():
            return False

        # 过滤一些常见的无意义字符串
        if s in ["true", "false", "null", "undefined", "none"]:
            return False

        # 至少包含一个字母
        if not any(c.isalpha() for c in s):
            return False

        return True

    def _analyze_strings(self) -> None:
        """分析提取的字符串"""
        # 去重
        unique_strings = list(set(self.string_data["strings"]))
        self.string_data["strings"] = unique_strings

        # 提取URL
        for string in unique_strings:
            urls = self.URL_PATTERN.findall(string)
            self.string_data["urls"].extend(urls)

            # 检查Firebase URL
            for pattern in self.FIREBASE_PATTERNS:
                if pattern.search(string):
                    self.string_data["firebase_urls"].append(string)
                    break

        # 提取Email
        for string in unique_strings:
            emails = self.EMAIL_PATTERN.findall(string)
            self.string_data["emails"].extend(emails)

        # 提取IP地址
        for string in unique_strings:
            ips = self.IP_PATTERN.findall(string)
            # 过滤常见的无效IP
            valid_ips = [ip for ip in ips if not ip.startswith("0.0.0") and not ip == "127.0.0.1"]
            self.string_data["ip_addresses"].extend(valid_ips)

        # 检测API密钥
        for string in unique_strings:
            for key_type, pattern in self.API_KEY_PATTERNS.items():
                if pattern.search(string):
                    if key_type not in self.string_data["api_keys"]:
                        self.string_data["api_keys"][key_type] = []
                    self.string_data["api_keys"][key_type].append(string)

        # 检测私钥
        for string in unique_strings:
            for pattern in self.PRIVATE_KEY_PATTERNS:
                if pattern.search(string):
                    self.string_data["secrets"].append(
                        {
                            "type": "private_key",
                            "content": string[:100] + "..." if len(string) > 100 else string,
                            "severity": "critical",
                        }
                    )
                    break

        # 检测高熵值字符串
        for string in unique_strings:
            entropy = self._calculate_entropy(string)
            if entropy > 4.5 and len(string) >= 20:  # 高熵值且足够长
                self.string_data["high_entropy_strings"].append(
                    {
                        "string": string[:50] + "..." if len(string) > 50 else string,
                        "entropy": round(entropy, 2),
                        "length": len(string),
                    }
                )

        # 提取有趣的字符串
        interesting_patterns = [
            ("password", re.compile(r"password", re.IGNORECASE)),
            ("secret", re.compile(r"secret", re.IGNORECASE)),
            ("token", re.compile(r"token", re.IGNORECASE)),
            ("api_key", re.compile(r"api[_\s]?key", re.IGNORECASE)),
            ("private", re.compile(r"private", re.IGNORECASE)),
            ("credential", re.compile(r"credential", re.IGNORECASE)),
            ("admin", re.compile(r"admin", re.IGNORECASE)),
            ("root", re.compile(r"\broot\b", re.IGNORECASE)),
            ("debug", re.compile(r"debug", re.IGNORECASE)),
            ("test", re.compile(r"\btest\b", re.IGNORECASE)),
        ]

        for string in unique_strings:
            for category, pattern in interesting_patterns:
                if pattern.search(string):
                    self.string_data["interesting_strings"].append(
                        {
                            "category": category,
                            "string": string[:100] + "..." if len(string) > 100 else string,
                        }
                    )
                    break

        # 去重
        self.string_data["urls"] = list(set(self.string_data["urls"]))
        self.string_data["emails"] = list(set(self.string_data["emails"]))
        self.string_data["ip_addresses"] = list(set(self.string_data["ip_addresses"]))
        self.string_data["firebase_urls"] = list(set(self.string_data["firebase_urls"]))

    def _calculate_entropy(self, s: str) -> float:
        """计算字符串的信息熵"""
        if not s:
            return 0.0

        # 计算字符频率
        char_counts = {}
        for char in s:
            char_counts[char] = char_counts.get(char, 0) + 1

        # 计算熵
        entropy = 0.0
        length = len(s)

        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _calculate_statistics(self) -> None:
        """计算统计信息"""
        self.string_data["statistics"] = {
            "total_strings": len(self.string_data["strings"]),
            "unique_urls": len(self.string_data["urls"]),
            "unique_emails": len(self.string_data["emails"]),
            "ip_addresses": len(self.string_data["ip_addresses"]),
            "firebase_urls": len(self.string_data["firebase_urls"]),
            "api_keys_found": sum(len(v) for v in self.string_data["api_keys"].values()),
            "secrets_found": len(self.string_data["secrets"]),
            "high_entropy_strings": len(self.string_data["high_entropy_strings"]),
            "interesting_strings": len(self.string_data["interesting_strings"]),
        }

    def get_string_data(self) -> Dict[str, Any]:
        """获取字符串数据"""
        return self.string_data

    def get_sensitive_data(self) -> Dict[str, Any]:
        """获取敏感数据"""
        return {
            "api_keys": self.string_data.get("api_keys", {}),
            "secrets": self.string_data.get("secrets", []),
            "high_entropy_strings": self.string_data.get("high_entropy_strings", []),
            "firebase_urls": self.string_data.get("firebase_urls", []),
        }

    def to_json(self, indent: int = 2) -> str:
        """转换为JSON格式"""
        # 限制字符串数量以避免输出过大
        limited_data = self.string_data.copy()
        if len(limited_data["strings"]) > 100:
            limited_data["strings"] = limited_data["strings"][:100] + ["... and more"]

        return json.dumps(limited_data, indent=indent, ensure_ascii=False)


# 便捷函数
def extract_strings(apk_path: Union[str, Path]) -> Dict[str, Any]:
    """便捷函数：提取APK字符串"""
    extractor = StringExtractor()
    return extractor.extract_from_apk(apk_path)
