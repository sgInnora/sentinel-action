#!/usr/bin/env python3

"""
YARA/IOC自动生成模块 v0.3.8

针对恶意样本自动生成检测规则和IOC指标。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger("binary_analysis.yara_ioc_generator")


class IOCType(Enum):
    """IOC类型"""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_PATH = "file_path"
    REGISTRY = "registry"
    MUTEX = "mutex"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    EMAIL = "email"
    BTC_ADDRESS = "btc_address"


@dataclass
class IOC:
    """IOC指标"""

    type: IOCType
    value: str
    context: str = ""  # 上下文
    confidence: float = 1.0  # 置信度


@dataclass
class YaraRule:
    """YARA规则"""

    name: str
    strings: List[Dict[str, str]] = field(default_factory=list)
    condition: str = "any of them"
    metadata: Dict[str, str] = field(default_factory=dict)


@dataclass
class GenerationResult:
    """生成结果"""

    iocs: List[IOC] = field(default_factory=list)
    yara_rules: List[YaraRule] = field(default_factory=list)
    stix_bundle: Dict[str, Any] = field(default_factory=dict)
    extraction_time_ms: float = 0.0


class YaraIocGenerator:
    """
    YARA/IOC自动生成器

    从恶意样本中自动提取:
    - 网络IOC (IP/域名/URL)
    - 文件IOC (路径/哈希)
    - 注册表IOC
    - 互斥体IOC
    - 生成YARA规则
    """

    # IOC提取模式
    IP_PATTERN = re.compile(
        rb"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        rb"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    )

    DOMAIN_PATTERN = re.compile(
        rb"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        rb"(?:com|net|org|io|info|biz|xyz|cc|ru|cn|tk|ml|ga|gq|cf|pw|top|xyz|loan|click|link|download)"
    )

    URL_PATTERN = re.compile(rb'https?://[^\s<>"{}|\\^`\[\]]+')

    EMAIL_PATTERN = re.compile(rb"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

    MUTEX_PATTERN = re.compile(rb"(?:Global\\|Local\\|)[A-Za-z0-9_\-]+")

    FILE_PATH_PATTERN = re.compile(rb'[A-Za-z]:\\[^:*?"<>|\r\n]+')

    REGISTRY_PATTERN = re.compile(rb"HK(?:LM|U|CU)\\[^\\]+(?:\\[^\\]+)*")

    # 比特币地址模式
    BTC_PATTERN = re.compile(rb"[13][a-km-zA-HJ-NP-Z1-9]{25,34}")

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化生成器"""
        self.config = config or {}
        self.min_confidence = self.config.get("min_confidence", 0.7)
        self.max_iocs = self.config.get("max_iocs", 100)
        self.enable_yara = self.config.get("enable_yara", True)
        self.enable_stix = self.config.get("enable_stix", True)

    def analyze(self, file_path: str) -> GenerationResult:
        """
        分析文件并生成IOC和YARA规则

        Args:
            file_path: 文件路径

        Returns:
            GenerationResult: 生成结果
        """
        import time

        start_time = time.time()

        try:
            # 1. 读取文件
            with open(file_path, "rb") as f:
                data = f.read()

            # 2. 提取IOC
            iocs = self._extract_iocs(data)

            # 3. 生成YARA规则
            yara_rules = []
            if self.enable_yara:
                yara_rules = self._generate_yara_rules(iocs, data)

            # 4. 生成STIX格式
            stix_bundle = {}
            if self.enable_stix:
                stix_bundle = self._generate_stix_bundle(iocs)

            extraction_time = (time.time() - start_time) * 1000

            return GenerationResult(
                iocs=iocs,
                yara_rules=yara_rules,
                stix_bundle=stix_bundle,
                extraction_time_ms=extraction_time,
            )

        except Exception as e:
            logger.error(f"IOC extraction failed: {e}")
            return GenerationResult()

    def _extract_iocs(self, data: bytes) -> List[IOC]:
        """提取IOC"""
        iocs = []

        # IP地址
        for match in self.IP_PATTERN.finditer(data):
            ip = match.group().decode("utf-8", errors="ignore")
            # 排除私有IP和本地IP
            if not self._is_private_ip(ip):
                iocs.append(
                    IOC(
                        type=IOCType.IP,
                        value=ip,
                        context=self._extract_context(data, match.start(), 32),
                        confidence=0.9,
                    )
                )

        # 域名
        for match in self.DOMAIN_PATTERN.finditer(data):
            domain = match.group().decode("utf-8", errors="ignore")
            if self._is_likely_malicious_domain(domain):
                iocs.append(
                    IOC(
                        type=IOCType.DOMAIN,
                        value=domain,
                        context=self._extract_context(data, match.start(), 32),
                        confidence=0.8,
                    )
                )

        # URL
        for match in self.URL_PATTERN.finditer(data):
            url = match.group().decode("utf-8", errors="ignore")
            iocs.append(
                IOC(
                    type=IOCType.URL,
                    value=url,
                    context=self._extract_context(data, match.start(), 32),
                    confidence=0.85,
                )
            )

        # 邮箱
        for match in self.EMAIL_PATTERN.finditer(data):
            email = match.group().decode("utf-8", errors="ignore")
            if not email.endswith(("@example.com", "@test.com")):
                iocs.append(
                    IOC(
                        type=IOCType.EMAIL,
                        value=email,
                        context=self._extract_context(data, match.start(), 32),
                        confidence=0.7,
                    )
                )

        # 互斥体
        for match in self.MUTEX_PATTERN.finditer(data):
            mutex = match.group().decode("utf-8", errors="ignore")
            iocs.append(
                IOC(
                    type=IOCType.MUTEX,
                    value=mutex,
                    context=self._extract_context(data, match.start(), 32),
                    confidence=0.9,
                )
            )

        # 文件路径
        for match in self.FILE_PATH_PATTERN.finditer(data):
            path = match.group().decode("utf-8", errors="ignore")
            if self._is_suspicious_path(path):
                iocs.append(
                    IOC(
                        type=IOCType.FILE_PATH,
                        value=path,
                        context=self._extract_context(data, match.start(), 32),
                        confidence=0.8,
                    )
                )

        # 注册表
        for match in self.REGISTRY_PATTERN.finditer(data):
            registry = match.group().decode("utf-8", errors="ignore")
            iocs.append(
                IOC(
                    type=IOCType.REGISTRY,
                    value=registry,
                    context=self._extract_context(data, match.start(), 32),
                    confidence=0.9,
                )
            )

        # 比特币地址
        for match in self.BTC_PATTERN.finditer(data):
            btc = match.group().decode("utf-8", errors="ignore")
            iocs.append(
                IOC(
                    type=IOCType.BTC_ADDRESS,
                    value=btc,
                    context=self._extract_context(data, match.start(), 32),
                    confidence=0.95,
                )
            )

        # 计算文件哈希
        iocs.extend(self._extract_file_hashes(data))

        # 去重
        iocs = self._deduplicate_iocs(iocs)

        # 限制数量
        return iocs[: self.max_iocs]

    def _is_private_ip(self, ip: str) -> bool:
        """检查是否是私有IP"""
        parts = ip.split(".")
        if len(parts) != 4:
            return True

        first = int(parts[0])
        second = int(parts[1])

        # 10.x.x.x
        if first == 10:
            return True
        # 172.16-31.x.x
        if first == 172 and 16 <= second <= 31:
            return True
        # 192.168.x.x
        if first == 192 and second == 168:
            return True
        # 127.x.x.x
        if first == 127:
            return True

        return False

    def _is_likely_malicious_domain(self, domain: str) -> bool:
        """判断是否可能是恶意域名"""
        # 排除常见合法域名
        common_domains = {
            "google.com",
            "microsoft.com",
            "apple.com",
            "amazon.com",
            "facebook.com",
            "twitter.com",
            "github.com",
            "stackoverflow.com",
        }
        if domain.lower() in common_domains:
            return False

        # 短域名通常是恶意的
        if len(domain) < 8:
            return True

        # 包含数字的域名可能是恶意的
        if any(c.isdigit() for c in domain):
            return True

        return True

    def _is_suspicious_path(self, path: str) -> bool:
        """判断是否是可疑路径"""
        suspicious = [
            "\\AppData\\",
            "\\ProgramData\\",
            "\\System32\\",
            "\\Windows\\Temp\\",
            "\\Users\\Public\\",
        ]
        return any(s in path for s in suspicious)

    def _extract_context(self, data: bytes, pos: int, length: int) -> str:
        """提取上下文"""
        start = max(0, pos - length // 2)
        end = min(len(data), pos + length // 2)
        context = data[start:end]
        # 移除不可打印字符
        context = re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b" ", context)
        return context.decode("utf-8", errors="ignore").strip()

    def _extract_file_hashes(self, data: bytes) -> List[IOC]:
        """提取文件哈希"""
        iocs = []

        # MD5
        md5 = hashlib.md5(data, usedforsecurity=False).hexdigest()
        iocs.append(IOC(type=IOCType.HASH_MD5, value=md5, confidence=1.0))

        # SHA1
        sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest()
        iocs.append(IOC(type=IOCType.HASH_SHA1, value=sha1, confidence=1.0))

        # SHA256
        sha256 = hashlib.sha256(data).hexdigest()
        iocs.append(IOC(type=IOCType.HASH_SHA256, value=sha256, confidence=1.0))

        return iocs

    def _deduplicate_iocs(self, iocs: List[IOC]) -> List[IOC]:
        """IOC去重"""
        seen = set()
        result = []
        for ioc in iocs:
            key = (ioc.type.value, ioc.value)
            if key not in seen:
                seen.add(key)
                result.append(ioc)
        return result

    def _generate_yara_rules(self, iocs: List[IOC], data: bytes) -> List[YaraRule]:
        """生成YARA规则"""
        rules = []

        # 按类型分组
        ip_iocs = [i for i in iocs if i.type == IOCType.IP]
        domain_iocs = [i for i in iocs if i.type == IOCType.DOMAIN]
        url_iocs = [i for i in iocs if i.type == IOCType.URL]
        mutex_iocs = [i for i in iocs if i.type == IOCType.MUTEX]

        # IP规则
        if ip_iocs:
            rule = YaraRule(name="suspicious_ip")
            for ioc in ip_iocs[:10]:
                rule.strings.append({"name": f"$ip{len(rule.strings)}", "value": ioc.value})
            rule.condition = "any of them"
            rule.metadata = {"author": "Innora-Sentinel", "version": "1.0"}
            rules.append(rule)

        # 域名规则
        if domain_iocs:
            rule = YaraRule(name="suspicious_domain")
            for ioc in domain_iocs[:10]:
                rule.strings.append({"name": f"$domain{len(rule.strings)}", "value": ioc.value})
            rule.condition = "any of them"
            rule.metadata = {"author": "Innora-Sentinel", "version": "1.0"}
            rules.append(rule)

        # URL规则
        if url_iocs:
            rule = YaraRule(name="suspicious_url")
            for ioc in url_iocs[:10]:
                rule.strings.append({"name": f"$url{len(rule.strings)}", "value": ioc.value})
            rule.condition = "any of them"
            rule.metadata = {"author": "Innora-Sentinel", "version": "1.0"}
            rules.append(rule)

        # 互斥体规则
        if mutex_iocs:
            rule = YaraRule(name="mutex_indicator")
            for ioc in mutex_iocs[:10]:
                rule.strings.append({"name": f"$mutex{len(rule.strings)}", "value": ioc.value})
            rule.condition = "any of them"
            rule.metadata = {"author": "Innora-Sentinel", "version": "1.0"}
            rules.append(rule)

        return rules

    def _generate_stix_bundle(self, iocs: List[IOC]) -> Dict[str, Any]:
        """生成STIX格式"""
        objects = []

        for ioc in iocs:
            if ioc.type in [IOCType.IP, IOCType.DOMAIN, IOCType.URL]:
                obj = {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{hashlib.sha256(ioc.value.encode()).hexdigest()[:8]}",
                    "pattern": (
                        f"[ipv4-addr:value = '{ioc.value}']"
                        if ioc.type == IOCType.IP
                        else (
                            f"[domain-name:value = '{ioc.value}']"
                            if ioc.type == IOCType.DOMAIN
                            else f"[uri:value = '{ioc.value}']"
                        )
                    ),
                    "pattern_type": "stix",
                    "valid_from": "2026-01-01T00:00:00Z",
                }
                objects.append(obj)

        return {
            "type": "bundle",
            "id": "bundle--" + hashlib.sha256(str(iocs).encode()).hexdigest()[:8],
            "objects": objects,
        }

    def export_yara_rules(self, rules: List[YaraRule]) -> str:
        """导出YARA规则为文本"""
        output = []
        for rule in rules:
            output.append(f"rule {rule.name} {{")
            output.append("    strings:")

            for s in rule.strings:
                # 转义特殊字符
                escaped = s["value"].replace("\\", "\\\\").replace('"', '\\"')
                output.append(f'        ${s["name"]} = "{escaped}"')

            output.append("    condition:")
            output.append(f"        {rule.condition}")
            output.append("    metadata:")

            for k, v in rule.metadata.items():
                output.append(f'        {k}="{v}"')

            output.append("}\n")

        return "\n".join(output)


# 便捷函数
def generate_iocs(file_path: str, config: Optional[Dict[str, Any]] = None) -> GenerationResult:
    """
    生成IOC的便捷函数

    Args:
        file_path: 文件路径
        config: 配置

    Returns:
        GenerationResult: 生成结果
    """
    generator = YaraIocGenerator(config)
    return generator.analyze(file_path)


def export_as_yara(file_path: str, output_path: str) -> int:
    """
    导出YARA规则

    Args:
        file_path: 样本文件路径
        output_path: 输出路径

    Returns:
        int: 生成的规则数量
    """
    result = generate_iocs(file_path)
    generator = YaraIocGenerator()

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(generator.export_yara_rules(result.yara_rules))

    return len(result.yara_rules)
