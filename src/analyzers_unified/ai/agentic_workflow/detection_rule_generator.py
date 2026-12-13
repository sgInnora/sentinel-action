"""
DetectionRuleGenerator — Phase 26.1
YARA/Suricata/Sigma检测规则自动生成

CIC共识(5-LLM 8轮):
- 三类规则Builder模式生成
- IOC指标自动提取
- 规则验证+导出
- 与UnifiedFinding/VulnPrioritizer集成
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


# ============================================================
# 枚举
# ============================================================


class RuleType(StrEnum):
    YARA = "yara"
    SURICATA = "suricata"
    SIGMA = "sigma"


class RuleConfidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RuleSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IOCType(StrEnum):
    FILE_HASH = "file_hash"
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    MUTEX = "mutex"
    BYTE_PATTERN = "byte_pattern"
    NETWORK_PATTERN = "network_pattern"
    REGISTRY = "registry"
    PROCESS = "process"
    EMAIL = "email"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class IOCIndicator:
    ioc_type: IOCType = IOCType.FILE_HASH
    value: str = ""
    description: str = ""
    context: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc_type": self.ioc_type.value,
            "value": self.value,
            "description": self.description,
            "context": self.context,
            "metadata": self.metadata,
        }


@dataclass
class DetectionRule:
    rule_id: str = ""
    name: str = ""
    rule_type: RuleType = RuleType.YARA
    severity: RuleSeverity = RuleSeverity.MEDIUM
    confidence: RuleConfidence = RuleConfidence.MEDIUM
    content: str = ""
    iocs: List[IOCIndicator] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.rule_id:
            self.rule_id = f"RULE-{uuid.uuid4().hex[:8].upper()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "rule_type": self.rule_type.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "content": self.content,
            "iocs": [i.to_dict() for i in self.iocs],
            "tags": self.tags,
            "references": self.references,
            "created_at": self.created_at,
        }

    @property
    def summary(self) -> str:
        return f"[{self.rule_id}] {self.name} ({self.rule_type.value}/{self.severity.value})"


@dataclass
class RuleSet:
    rules: List[DetectionRule] = field(default_factory=list)
    source_finding_id: str = ""
    generated_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def yara_rules(self) -> List[DetectionRule]:
        return [r for r in self.rules if r.rule_type == RuleType.YARA]

    @property
    def suricata_rules(self) -> List[DetectionRule]:
        return [r for r in self.rules if r.rule_type == RuleType.SURICATA]

    @property
    def sigma_rules(self) -> List[DetectionRule]:
        return [r for r in self.rules if r.rule_type == RuleType.SIGMA]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rules": [r.to_dict() for r in self.rules],
            "source_finding_id": self.source_finding_id,
            "generated_at": self.generated_at,
            "rule_count": len(self.rules),
            "by_type": {
                "yara": len(self.yara_rules),
                "suricata": len(self.suricata_rules),
                "sigma": len(self.sigma_rules),
            },
        }

    @property
    def summary(self) -> str:
        return (
            f"RuleSet: {len(self.rules)} rules "
            f"(Y:{len(self.yara_rules)} S:{len(self.suricata_rules)} "
            f"Σ:{len(self.sigma_rules)})"
        )


@dataclass
class RuleValidation:
    rule_id: str = ""
    is_valid: bool = False
    syntax_ok: bool = False
    semantic_ok: bool = False
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "is_valid": self.is_valid,
            "syntax_ok": self.syntax_ok,
            "semantic_ok": self.semantic_ok,
            "errors": self.errors,
            "warnings": self.warnings,
        }


# ============================================================
# IOC提取器
# ============================================================


class IOCExtractor:
    """从Finding的evidence字段提取IOC"""

    # 常见IOC正则
    _IP_RE = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}" r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    )
    _DOMAIN_RE = re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)" r"+[a-zA-Z]{2,}\b"
    )
    _URL_RE = re.compile(r'https?://[^\s<>"\']+')
    _MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
    _SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
    _EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

    def extract(self, evidence: Dict[str, Any]) -> List[IOCIndicator]:
        """从evidence字典中提取所有IOC"""
        iocs: List[IOCIndicator] = []
        text = json.dumps(evidence, default=str)

        for match in self._SHA256_RE.finditer(text):
            iocs.append(
                IOCIndicator(
                    ioc_type=IOCType.FILE_HASH,
                    value=match.group(),
                    description="SHA-256 hash",
                )
            )
        for match in self._MD5_RE.finditer(text):
            if len(match.group()) == 32:
                iocs.append(
                    IOCIndicator(
                        ioc_type=IOCType.FILE_HASH,
                        value=match.group(),
                        description="MD5 hash",
                    )
                )
        for match in self._IP_RE.finditer(text):
            ip = match.group()
            if not ip.startswith(("10.", "192.168.", "127.")):
                iocs.append(
                    IOCIndicator(
                        ioc_type=IOCType.IP,
                        value=ip,
                    )
                )
        for match in self._DOMAIN_RE.finditer(text):
            domain = match.group()
            if domain not in ("example.com", "localhost"):
                iocs.append(
                    IOCIndicator(
                        ioc_type=IOCType.DOMAIN,
                        value=domain,
                    )
                )
        for match in self._URL_RE.finditer(text):
            iocs.append(
                IOCIndicator(
                    ioc_type=IOCType.URL,
                    value=match.group(),
                )
            )
        for match in self._EMAIL_RE.finditer(text):
            iocs.append(
                IOCIndicator(
                    ioc_type=IOCType.EMAIL,
                    value=match.group(),
                )
            )

        return self._deduplicate(iocs)

    def extract_byte_patterns(self, binary_data: bytes, min_len: int = 4) -> List[IOCIndicator]:
        """从二进制数据提取字节模式"""
        iocs: List[IOCIndicator] = []
        hex_str = binary_data.hex()
        if len(hex_str) >= min_len * 2:
            iocs.append(
                IOCIndicator(
                    ioc_type=IOCType.BYTE_PATTERN,
                    value=hex_str[:64],
                    description=f"First {min(32, len(binary_data))} bytes",
                )
            )
        return iocs

    @staticmethod
    def _deduplicate(iocs: List[IOCIndicator]) -> List[IOCIndicator]:
        seen: Set[str] = set()
        unique: List[IOCIndicator] = []
        for ioc in iocs:
            key = f"{ioc.ioc_type.value}:{ioc.value}"
            if key not in seen:
                seen.add(key)
                unique.append(ioc)
        return unique


# ============================================================
# YaraRuleBuilder
# ============================================================


class YaraRuleBuilder:
    """YARA规则构建器(Builder模式)"""

    def __init__(self) -> None:
        self._name: str = "unnamed_rule"
        self._meta: Dict[str, str] = {}
        self._strings: List[Dict[str, str]] = []
        self._condition: str = "any of them"
        self._tags: List[str] = []

    def set_name(self, name: str) -> YaraRuleBuilder:
        self._name = re.sub(r"[^a-zA-Z0-9_]", "_", name)
        return self

    def add_meta(self, key: str, value: str) -> YaraRuleBuilder:
        self._meta[key] = value
        return self

    def add_string_pattern(self, name: str, pattern: str, wide: bool = False) -> YaraRuleBuilder:
        modifier = " wide ascii" if wide else ""
        self._strings.append(
            {
                "name": f"${name}",
                "value": f'"{pattern}"{modifier}',
            }
        )
        return self

    def add_hex_pattern(self, name: str, hex_bytes: str) -> YaraRuleBuilder:
        clean = re.sub(r"[^0-9a-fA-F? ]", "", hex_bytes)
        self._strings.append(
            {
                "name": f"${name}",
                "value": f"{{ {clean} }}",
            }
        )
        return self

    def set_condition(self, condition: str) -> YaraRuleBuilder:
        self._condition = condition
        return self

    def set_tags(self, tags: List[str]) -> YaraRuleBuilder:
        self._tags = tags
        return self

    def build(self) -> DetectionRule:
        """生成YARA规则文本"""
        lines: List[str] = []
        tags_str = " : " + " ".join(self._tags) if self._tags else ""
        lines.append(f"rule {self._name}{tags_str}")
        lines.append("{")

        if self._meta:
            lines.append("    meta:")
            for k, v in self._meta.items():
                lines.append(f'        {k} = "{v}"')

        if self._strings:
            lines.append("    strings:")
            for s in self._strings:
                lines.append(f"        {s['name']} = {s['value']}")

        lines.append("    condition:")
        lines.append(f"        {self._condition}")
        lines.append("}")

        content = "\n".join(lines)
        return DetectionRule(
            name=self._name,
            rule_type=RuleType.YARA,
            content=content,
            tags=self._tags,
        )

    def validate(self, rule: DetectionRule) -> RuleValidation:
        """验证YARA规则语法"""
        validation = RuleValidation(rule_id=rule.rule_id)
        content = rule.content

        if "rule " not in content:
            validation.errors.append("Missing 'rule' keyword")
            return validation
        if "{" not in content or "}" not in content:
            validation.errors.append("Missing braces")
            return validation
        if "condition:" not in content:
            validation.errors.append("Missing 'condition' section")
            return validation

        validation.syntax_ok = True

        try:
            import yara  # type: ignore

            yara.compile(source=content)
            validation.semantic_ok = True
        except ImportError:
            validation.warnings.append("yara-python not available")
            validation.semantic_ok = True
        except Exception as e:
            validation.errors.append(f"YARA compile error: {e}")
            return validation

        validation.is_valid = True
        return validation


# ============================================================
# SuricataRuleBuilder
# ============================================================


class SuricataRuleBuilder:
    """Suricata规则构建器"""

    _SID_COUNTER = 9000000

    def __init__(self) -> None:
        self._action: str = "alert"
        self._proto: str = "http"
        self._src: str = "$HOME_NET"
        self._dst: str = "$EXTERNAL_NET"
        self._src_port: str = "any"
        self._dst_port: str = "any"
        self._options: List[str] = []
        self._sid: int = 0
        self._msg: str = ""

    def set_action(self, action: str) -> SuricataRuleBuilder:
        self._action = action
        return self

    def set_header(
        self, proto: str, src: str = "$HOME_NET", dst: str = "$EXTERNAL_NET"
    ) -> SuricataRuleBuilder:
        self._proto = proto
        self._src = src
        self._dst = dst
        return self

    def set_msg(self, msg: str) -> SuricataRuleBuilder:
        self._msg = msg
        return self

    def add_content(self, content: str, nocase: bool = False) -> SuricataRuleBuilder:
        opt = f'content:"{content}"'
        if nocase:
            opt += "; nocase"
        self._options.append(opt)
        return self

    def add_pcre(self, pattern: str) -> SuricataRuleBuilder:
        self._options.append(f'pcre:"{pattern}"')
        return self

    def set_flow(self, flow: str = "established,to_server") -> SuricataRuleBuilder:
        self._options.append(f"flow:{flow}")
        return self

    def set_sid(self, sid: int) -> SuricataRuleBuilder:
        self._sid = sid
        return self

    def add_reference(self, ref_type: str, ref_value: str) -> SuricataRuleBuilder:
        self._options.append(f"reference:{ref_type},{ref_value}")
        return self

    def build(self) -> DetectionRule:
        """生成Suricata规则"""
        if not self._sid:
            SuricataRuleBuilder._SID_COUNTER += 1
            self._sid = SuricataRuleBuilder._SID_COUNTER

        parts = [f'msg:"{self._msg}"'] if self._msg else []
        parts.extend(self._options)
        parts.append(f"sid:{self._sid}")
        parts.append("rev:1")

        options = "; ".join(parts)
        content = (
            f"{self._action} {self._proto} {self._src} {self._src_port} "
            f"-> {self._dst} {self._dst_port} ({options};)"
        )

        return DetectionRule(
            name=self._msg or f"suricata_{self._sid}",
            rule_type=RuleType.SURICATA,
            content=content,
        )

    def validate(self, rule: DetectionRule) -> RuleValidation:
        """验证Suricata规则基本语法"""
        validation = RuleValidation(rule_id=rule.rule_id)
        content = rule.content

        if not re.match(r"^(alert|pass|drop|reject)", content):
            validation.errors.append("Invalid action")
            return validation
        if "sid:" not in content:
            validation.errors.append("Missing SID")
            return validation
        if "(" not in content or ")" not in content:
            validation.errors.append("Missing options parentheses")
            return validation

        validation.syntax_ok = True
        validation.semantic_ok = True
        validation.is_valid = True
        return validation


# ============================================================
# SigmaRuleBuilder
# ============================================================


class SigmaRuleBuilder:
    """Sigma规则构建器"""

    def __init__(self) -> None:
        self._title: str = ""
        self._description: str = ""
        self._status: str = "experimental"
        self._logsource: Dict[str, str] = {}
        self._detection: Dict[str, Any] = {}
        self._condition: str = "selection"
        self._level: str = "medium"
        self._tags: List[str] = []
        self._references: List[str] = []

    def set_title(self, title: str) -> SigmaRuleBuilder:
        self._title = title
        return self

    def set_description(self, desc: str) -> SigmaRuleBuilder:
        self._description = desc
        return self

    def set_logsource(
        self, product: str = "", service: str = "", category: str = ""
    ) -> SigmaRuleBuilder:
        if product:
            self._logsource["product"] = product
        if service:
            self._logsource["service"] = service
        if category:
            self._logsource["category"] = category
        return self

    def add_selection(self, field_name: str, values: List[str]) -> SigmaRuleBuilder:
        if "selection" not in self._detection:
            self._detection["selection"] = {}
        if len(values) == 1:
            self._detection["selection"][field_name] = values[0]
        else:
            self._detection["selection"][field_name] = values
        return self

    def set_condition(self, condition: str) -> SigmaRuleBuilder:
        self._condition = condition
        return self

    def set_level(self, level: str) -> SigmaRuleBuilder:
        self._level = level
        return self

    def add_tag(self, tag: str) -> SigmaRuleBuilder:
        self._tags.append(tag)
        return self

    def add_reference(self, ref: str) -> SigmaRuleBuilder:
        self._references.append(ref)
        return self

    def build(self) -> DetectionRule:
        """生成Sigma规则(YAML格式)"""
        lines: List[str] = []
        lines.append(f"title: {self._title}")
        if self._description:
            lines.append(f"description: {self._description}")
        lines.append(f"status: {self._status}")

        if self._references:
            lines.append("references:")
            for ref in self._references:
                lines.append(f"    - {ref}")

        if self._tags:
            lines.append("tags:")
            for tag in self._tags:
                lines.append(f"    - {tag}")

        if self._logsource:
            lines.append("logsource:")
            for k, v in self._logsource.items():
                lines.append(f"    {k}: {v}")

        if self._detection:
            lines.append("detection:")
            for sel_name, sel_fields in self._detection.items():
                lines.append(f"    {sel_name}:")
                if isinstance(sel_fields, dict):
                    for fk, fv in sel_fields.items():
                        if isinstance(fv, list):
                            lines.append(f"        {fk}:")
                            for item in fv:
                                lines.append(f"            - '{item}'")
                        else:
                            lines.append(f"        {fk}: '{fv}'")
            lines.append(f"    condition: {self._condition}")

        lines.append(f"level: {self._level}")
        content = "\n".join(lines)

        severity_map = {
            "informational": RuleSeverity.INFO,
            "low": RuleSeverity.LOW,
            "medium": RuleSeverity.MEDIUM,
            "high": RuleSeverity.HIGH,
            "critical": RuleSeverity.CRITICAL,
        }

        return DetectionRule(
            name=self._title,
            rule_type=RuleType.SIGMA,
            content=content,
            severity=severity_map.get(self._level, RuleSeverity.MEDIUM),
            tags=self._tags,
            references=self._references,
        )

    def validate(self, rule: DetectionRule) -> RuleValidation:
        """验证Sigma规则基本结构"""
        validation = RuleValidation(rule_id=rule.rule_id)
        content = rule.content

        if "title:" not in content:
            validation.errors.append("Missing title")
            return validation
        if "logsource:" not in content:
            validation.errors.append("Missing logsource")
            return validation
        if "detection:" not in content:
            validation.errors.append("Missing detection")
            return validation
        if "condition:" not in content:
            validation.errors.append("Missing condition")
            return validation

        validation.syntax_ok = True
        validation.semantic_ok = True
        validation.is_valid = True
        return validation


# ============================================================
# DetectionRuleGenerator (编排器)
# ============================================================


class DetectionRuleGenerator:
    """检测规则生成器: 从Finding/IOC自动生成YARA/Suricata/Sigma"""

    def __init__(self) -> None:
        self.ioc_extractor = IOCExtractor()
        self.yara_builder = YaraRuleBuilder()
        self.suricata_builder = SuricataRuleBuilder()
        self.sigma_builder = SigmaRuleBuilder()

    def generate(
        self,
        finding: Dict[str, Any],
        rule_types: Optional[List[RuleType]] = None,
    ) -> RuleSet:
        """从Finding生成完整RuleSet"""
        if rule_types is None:
            rule_types = [RuleType.YARA, RuleType.SURICATA, RuleType.SIGMA]

        rules: List[DetectionRule] = []
        if RuleType.YARA in rule_types:
            rules.append(self.generate_yara(finding))
        if RuleType.SURICATA in rule_types:
            rules.append(self.generate_suricata(finding))
        if RuleType.SIGMA in rule_types:
            rules.append(self.generate_sigma(finding))

        return RuleSet(
            rules=rules,
            source_finding_id=finding.get("id", ""),
        )

    def generate_yara(self, finding: Dict[str, Any]) -> DetectionRule:
        """生成YARA规则"""
        title = finding.get("title", "unknown")
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", title)[:50]
        severity = finding.get("severity", "MEDIUM")
        cve_id = finding.get("cve_id", "")
        evidence = finding.get("evidence", {})

        builder = YaraRuleBuilder()
        builder.set_name(f"sentinel_{safe_name}")
        builder.add_meta("author", "innora-sentinel")
        builder.add_meta("severity", severity)
        if cve_id:
            builder.add_meta("cve", cve_id)
            builder.set_tags(["malware", cve_id.replace("-", "_")])

        iocs = self.ioc_extractor.extract(evidence)
        for i, ioc in enumerate(iocs[:10]):
            if ioc.ioc_type == IOCType.FILE_HASH:
                builder.add_string_pattern(f"hash_{i}", ioc.value)
            elif ioc.ioc_type in (IOCType.IP, IOCType.DOMAIN, IOCType.URL):
                builder.add_string_pattern(f"net_{i}", ioc.value)
            elif ioc.ioc_type == IOCType.BYTE_PATTERN:
                builder.add_hex_pattern(f"hex_{i}", ioc.value)
            else:
                builder.add_string_pattern(f"ioc_{i}", ioc.value)

        if not iocs:
            desc = finding.get("description", "")
            if desc:
                builder.add_string_pattern("desc_0", desc[:64])

        rule = builder.build()
        rule.severity = self._map_severity(severity)
        rule.iocs = iocs
        return rule

    def generate_suricata(self, finding: Dict[str, Any]) -> DetectionRule:
        """生成Suricata规则"""
        title = finding.get("title", "unknown")
        severity = finding.get("severity", "MEDIUM")
        cve_id = finding.get("cve_id", "")
        evidence = finding.get("evidence", {})

        builder = SuricataRuleBuilder()
        builder.set_action("alert")
        builder.set_header("http")
        builder.set_msg(f"SENTINEL {title}")
        builder.set_flow("established,to_server")

        if cve_id:
            builder.add_reference("cve", cve_id.replace("CVE-", ""))

        iocs = self.ioc_extractor.extract(evidence)
        for ioc in iocs[:5]:
            if ioc.ioc_type in (IOCType.DOMAIN, IOCType.URL):
                builder.add_content(ioc.value, nocase=True)
            elif ioc.ioc_type == IOCType.IP:
                builder.add_content(ioc.value)

        if not iocs:
            desc = finding.get("description", "")
            if desc:
                builder.add_content(desc[:32])

        rule = builder.build()
        rule.severity = self._map_severity(severity)
        rule.iocs = iocs
        return rule

    def generate_sigma(self, finding: Dict[str, Any]) -> DetectionRule:
        """生成Sigma规则"""
        title = finding.get("title", "unknown")
        severity = finding.get("severity", "MEDIUM")
        cve_id = finding.get("cve_id", "")
        mitre = finding.get("mitre_technique", "")
        evidence = finding.get("evidence", {})

        builder = SigmaRuleBuilder()
        builder.set_title(f"Sentinel: {title}")
        builder.set_description(finding.get("description", ""))
        builder.set_logsource(product="windows", category="process_creation")
        builder.set_level(self._severity_to_sigma_level(severity))

        if cve_id:
            builder.add_tag(f"cve.{cve_id.lower()}")
            builder.add_reference(f"https://nvd.nist.gov/vuln/detail/{cve_id}")
        if mitre:
            builder.add_tag(f"attack.{mitre.lower()}")

        iocs = self.ioc_extractor.extract(evidence)
        domains = [i.value for i in iocs if i.ioc_type == IOCType.DOMAIN]
        ips = [i.value for i in iocs if i.ioc_type == IOCType.IP]

        if domains:
            builder.add_selection("DestinationHostname", domains)
        if ips:
            builder.add_selection("DestinationIp", ips)
        if not domains and not ips:
            builder.add_selection("CommandLine", [finding.get("description", "suspicious")[:50]])

        rule = builder.build()
        rule.iocs = iocs
        return rule

    def validate_all(self, ruleset: RuleSet) -> Dict[str, RuleValidation]:
        """验证RuleSet中所有规则"""
        results: Dict[str, RuleValidation] = {}
        for rule in ruleset.rules:
            if rule.rule_type == RuleType.YARA:
                results[rule.rule_id] = YaraRuleBuilder().validate(rule)
            elif rule.rule_type == RuleType.SURICATA:
                results[rule.rule_id] = SuricataRuleBuilder().validate(rule)
            elif rule.rule_type == RuleType.SIGMA:
                results[rule.rule_id] = SigmaRuleBuilder().validate(rule)
        return results

    def export_rules(
        self,
        ruleset: RuleSet,
        output_dir: str,
    ) -> Dict[str, str]:
        """导出规则到文件"""
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        paths: Dict[str, str] = {}

        for rule in ruleset.rules:
            ext = {"yara": ".yar", "suricata": ".rules", "sigma": ".yml"}
            suffix = ext.get(rule.rule_type.value, ".txt")
            fname = f"{rule.rule_id}{suffix}"
            fpath = out / fname
            fpath.write_text(rule.content, encoding="utf-8")
            paths[rule.rule_id] = str(fpath)

        return paths

    def merge_rulesets(self, *rulesets: RuleSet) -> RuleSet:
        """合并多个RuleSet"""
        merged = RuleSet()
        seen_ids: Set[str] = set()
        for rs in rulesets:
            for rule in rs.rules:
                if rule.rule_id not in seen_ids:
                    seen_ids.add(rule.rule_id)
                    merged.rules.append(rule)
        return merged

    def estimate_confidence(self, finding: Dict[str, Any]) -> RuleConfidence:
        """估算规则置信度"""
        evidence = finding.get("evidence", {})
        iocs = self.ioc_extractor.extract(evidence)

        if len(iocs) >= 5:
            return RuleConfidence.HIGH
        if len(iocs) >= 2:
            return RuleConfidence.MEDIUM
        return RuleConfidence.LOW

    @staticmethod
    def _map_severity(severity: str) -> RuleSeverity:
        mapping = {
            "CRITICAL": RuleSeverity.CRITICAL,
            "HIGH": RuleSeverity.HIGH,
            "MEDIUM": RuleSeverity.MEDIUM,
            "LOW": RuleSeverity.LOW,
            "INFO": RuleSeverity.INFO,
        }
        return mapping.get(severity.upper(), RuleSeverity.MEDIUM)

    @staticmethod
    def _severity_to_sigma_level(severity: str) -> str:
        mapping = {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
            "INFO": "informational",
        }
        return mapping.get(severity.upper(), "medium")


# ============================================================
# 便捷函数
# ============================================================


def generate_rules(
    finding: Dict[str, Any],
    rule_types: Optional[List[str]] = None,
) -> RuleSet:
    """从Finding生成检测规则"""
    types = None
    if rule_types:
        types = [RuleType(t.lower()) for t in rule_types]
    return DetectionRuleGenerator().generate(finding, types)


def extract_iocs(evidence: Dict[str, Any]) -> List[IOCIndicator]:
    """从evidence提取IOC"""
    return IOCExtractor().extract(evidence)


def validate_rule(rule: DetectionRule) -> RuleValidation:
    """验证单条规则"""
    gen = DetectionRuleGenerator()
    rs = RuleSet(rules=[rule])
    results = gen.validate_all(rs)
    return results.get(rule.rule_id, RuleValidation(rule_id=rule.rule_id))
