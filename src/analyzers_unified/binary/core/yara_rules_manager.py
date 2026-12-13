"""
YARA Rules Manager - YARA 规则管理器
=====================================

此模块提供增强的 YARA 规则管理能力：
1. 高级模式匹配
2. 规则自动生成
3. 规则验证和优化
4. 规则版本管理
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


class RuleCategory(Enum):
    """规则类别"""

    MALWARE = "malware"
    PACKER = "packer"
    EXPLOIT = "exploit"
    PERSISTENCE = "persistence"
    NETWORK = "network"
    CRYPTO = "crypto"
    PRIVILEGE = "privilege"


class ConditionType(Enum):
    """条件类型"""

    ANY = "any of them"
    ALL = "all of them"
    OF = "of them"
    FILESIZE = "filesize"
    IMPORT = "import"


@dataclass
class YaraRule:
    """YARA 规则"""

    name: str
    category: RuleCategory
    strings: Dict[str, str] = field(default_factory=dict)
    condition: str = ""
    metadata: Dict[str, str] = field(default_factory=dict)
    description: str = ""
    author: str = "Innora-Sentinel"
    version: str = "1.0"
    enabled: bool = True


@dataclass
class RuleMatch:
    """规则匹配"""

    rule_name: str
    matched_string: str
    offset: int
    context: str = ""


# ============================================================================
# 高级模式匹配
# ============================================================================


class AdvancedPatternMatcher:
    """高级模式匹配器"""

    # 预定义模式库
    PATTERN_LIBRARY = {
        # 恶意软件特征
        "emotet": {
            "patterns": [
                r"GET\s+/[a-zA-Z0-9]{8,}/",
                r"POST\s+/[a-zA-Z0-9]{8,}/",
                r"User-Agent:\s*Mozilla/4\.0",
            ],
            "category": RuleCategory.MALWARE,
        },
        "ransomware": {
            "patterns": [
                r"YOUR\s+FILES\s+ARE\s+ENCRYPTED",
                r"\.(locked|encrypted|ransom)$",
                r"bitcoin|btc",
            ],
            "category": RuleCategory.MALWARE,
        },
        "packer": {
            "patterns": [
                r"^PE\s+Header",
                r"\x60\x9e\x09\x67",  # UPX 特征
                r"UPX0|UPX1|UPX2",
            ],
            "category": RuleCategory.PACKER,
        },
        "shellcode": {
            "patterns": [
                r"\xfc\xe8\x89\x00\x00\x00",
                r"\x64\x8b\x04\x24",
            ],
            "category": RuleCategory.EXPLOIT,
        },
        "persistence": {
            "patterns": [
                r"RegSetValueEx",
                r"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                r"Scheduled Tasks",
            ],
            "category": RuleCategory.PERSISTENCE,
        },
    }

    def __init__(self) -> None:
        self.compiled_patterns: Dict[str, re.Pattern] = {}

    def compile_patterns(self) -> None:
        """编译所有模式"""
        for name, data in self.PATTERN_LIBRARY.items():
            for i, pattern in enumerate(data["patterns"]):
                key = f"{name}_{i}"
                self.compiled_patterns[key] = re.compile(pattern, re.IGNORECASE)

    def scan(self, data: bytes) -> List[RuleMatch]:
        """扫描数据"""
        if not self.compiled_patterns:
            self.compile_patterns()

        matches = []
        text_data = data[:100000].decode("utf-8", errors="ignore")

        for name, data in self.PATTERN_LIBRARY.items():
            for i, pattern in enumerate(data["patterns"]):
                key = f"{name}_{i}"
                pattern = self.compiled_patterns.get(key)
                if not pattern:
                    continue

                for match in pattern.finditer(text_data):
                    matches.append(
                        RuleMatch(
                            rule_name=name,
                            matched_string=match.group(),
                            offset=match.start(),
                            context=text_data[max(0, match.start() - 50) : match.end() + 50],
                        )
                    )

        return matches


# ============================================================================
# 规则生成器
# ============================================================================


class YaraRuleGenerator:
    """YARA 规则生成器"""

    def __init__(self) -> None:
        self.pattern_matcher = AdvancedPatternMatcher()

    def generate_from_iocs(self, iocs: Dict[str, List[str]]) -> List[YaraRule]:
        """从 IOC 生成规则"""
        rules = []

        # IP 规则
        if "ip" in iocs:
            for ip in iocs["ip"]:
                rule = YaraRule(
                    name=f"indicator_ip_{ip.replace('.', '_')}",
                    category=RuleCategory.NETWORK,
                    strings={"$ip": ip},
                    condition=f"$ip in ({ip})",
                    metadata={"type": "ip", "indicator": ip},
                )
                rules.append(rule)

        # 域名规则
        if "domain" in iocs:
            for domain in iocs["domain"]:
                rule = YaraRule(
                    name=f"indicator_domain_{domain.replace('.', '_')}",
                    category=RuleCategory.NETWORK,
                    strings={"$domain": domain},
                    condition="$domain",
                    metadata={"type": "domain", "indicator": domain},
                )
                rules.append(rule)

        # 文件哈希规则
        if "hash" in iocs:
            for hash_val in iocs["hash"]:
                if len(hash_val) == 32:
                    rule = YaraRule(
                        name=f"indicator_md5_{hash_val[:8]}",
                        category=RuleCategory.MALWARE,
                        strings={"$md5": hash_val},
                        condition="$md5",
                        metadata={"type": "md5", "indicator": hash_val},
                    )
                elif len(hash_val) == 64:
                    rule = YaraRule(
                        name=f"indicator_sha256_{hash_val[:8]}",
                        category=RuleCategory.MALWARE,
                        strings={"$sha256": hash_val},
                        condition="$sha256",
                        metadata={"type": "sha256", "indicator": hash_val},
                    )
                rules.append(rule)

        return rules

    def generate_from_strings(self, strings: List[str], min_length: int = 4) -> List[YaraRule]:
        """从提取的字符串生成规则"""
        rules = []
        suspicious_strings = [s for s in strings if len(s) >= min_length]

        # 简化：创建单一规则
        if suspicious_strings:
            rule = YaraRule(
                name="extracted_strings",
                category=RuleCategory.MALWARE,
                strings={f"$s{i}": s for i, s in enumerate(suspicious_strings[:20])},
                condition="any of them",
                metadata={"source": "extracted", "count": str(len(suspicious_strings))},
            )
            rules.append(rule)

        return rules


# ============================================================================
# 规则管理器
# ============================================================================


class YaraRulesManager:
    """YARA 规则管理器"""

    def __init__(self) -> None:
        self.rules: Dict[str, YaraRule] = {}
        self.generator = YaraRuleGenerator()
        self.matcher = AdvancedPatternMatcher()

    def add_rule(self, rule: YaraRule) -> None:
        """添加规则"""
        self.rules[rule.name] = rule

    def add_rules(self, rules: List[YaraRule]) -> None:
        """批量添加规则"""
        for rule in rules:
            self.add_rule(rule)

    def enable_rule(self, name: str) -> None:
        """启用规则"""
        if name in self.rules:
            self.rules[name].enabled = True

    def disable_rule(self, name: str) -> None:
        """禁用规则"""
        if name in self.rules:
            self.rules[name].enabled = False

    def get_rules_by_category(self, category: RuleCategory) -> List[YaraRule]:
        """按类别获取规则"""
        return [r for r in self.rules.values() if r.category == category]

    def compile_rules(self) -> str:
        """编译规则为 YARA 格式"""
        output = []

        for rule in self.rules.values():
            if not rule.enabled:
                continue

            # 规则头
            output.append(f"rule {rule.name}")
            output.append("{")

            # 元数据
            output.append("    meta:")
            for key, value in rule.metadata.items():
                output.append(f'        {key} = "{value}"')
            if rule.description:
                output.append(f'        description = "{rule.description}"')

            # 字符串
            if rule.strings:
                output.append("    strings:")
                for name, value in rule.strings.items():
                    # 根据内容选择修饰符
                    if value.startswith("$"):
                        output.append(f'        {name} = "{value}"')
                    elif re.match(r"^\\x[0-9a-f]{2}", value):
                        output.append(f"        {name} = {value} {hex}")
                    else:
                        output.append(f'        {name} = "{value}"')

            # 条件
            if rule.condition:
                output.append("    condition:")
                output.append(f"        {rule.condition}")

            output.append("}")
            output.append("")

        return "\n".join(output)

    def scan_data(self, data: bytes) -> List[RuleMatch]:
        """扫描数据"""
        return self.matcher.scan(data)

    def load_built_in_rules(self) -> None:
        """加载内置规则"""
        # 添加预定义规则
        patterns = [
            ("emotet", "emotet_c2", RuleCategory.MALWARE),
            ("ransomware", "ransomware_note", RuleCategory.MALWARE),
            ("packer", "upx_packer", RuleCategory.PACKER),
            ("shellcode", "shellcode_pattern", RuleCategory.EXPLOIT),
            ("persistence", "auto_run", RuleCategory.PERSISTENCE),
        ]

        for category, name, cat in patterns:
            rule = YaraRule(
                name=name,
                category=cat,
                strings={"$pattern": category},
                condition="$pattern",
                enabled=True,
            )
            self.add_rule(rule)


# ============================================================================
# 便捷函数
# ============================================================================


def create_rules_manager() -> YaraRulesManager:
    """创建规则管理器"""
    manager = YaraRulesManager()
    manager.load_built_in_rules()
    return manager


def generate_rules_from_iocs(iocs: Dict[str, List[str]]) -> List[YaraRule]:
    """从 IOC 生成规则的便捷函数"""
    generator = YaraRuleGenerator()
    return generator.generate_from_iocs(iocs)
