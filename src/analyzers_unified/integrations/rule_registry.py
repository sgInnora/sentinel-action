"""
Rule Registry — 公开规则注册表
==================================

对标: Semgrep Registry (30K+规则)
目标: 建立公开规则注册表，支持社区贡献
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


class RuleCategory(StrEnum):
    SAST = "sast"
    SCA = "sca"
    SECRET = "secret"
    IAC = "iac"
    COMPLIANCE = "compliance"
    MOBILE = "mobile"
    BINARY = "binary"
    CRYPTO = "crypto"
    AI_SECURITY = "ai_security"
    SUPPLY_CHAIN = "supply_chain"


class RuleSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Rule:
    rule_id: str
    name: str
    description: str
    category: RuleCategory
    severity: RuleSeverity
    cwe_id: str = ""
    owasp_category: str = ""
    language: str = ""
    pattern: str = ""
    remediation: str = ""
    author: str = ""
    tags: list[str] = field(default_factory=list)
    enabled: bool = True
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    version: str = "1.0.0"
    license: str = "MIT"

    @property
    def content_hash(self) -> str:
        content = f"{self.rule_id}:{self.pattern}:{self.cwe_id}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]


class RuleRegistry:
    """规则注册表"""

    def __init__(self) -> None:
        self.rules: dict[str, Rule] = {}

    def register(self, rule: Rule) -> bool:
        if rule.rule_id in self.rules:
            logger.warning(f"Rule {rule.rule_id} already exists, updating")
        self.rules[rule.rule_id] = rule
        return True

    def unregister(self, rule_id: str) -> bool:
        if rule_id in self.rules:
            del self.rules[rule_id]
            return True
        return False

    def get(self, rule_id: str) -> Rule | None:
        return self.rules.get(rule_id)

    def list_rules(
        self,
        category: RuleCategory | None = None,
        severity: RuleSeverity | None = None,
        language: str = "",
        cwe_id: str = "",
        tag: str = "",
        enabled_only: bool = False,
    ) -> list[Rule]:
        rules = list(self.rules.values())
        if category:
            rules = [r for r in rules if r.category == category]
        if severity:
            rules = [r for r in rules if r.severity == severity]
        if language:
            rules = [r for r in rules if r.language == language]
        if cwe_id:
            rules = [r for r in rules if r.cwe_id == cwe_id]
        if tag:
            rules = [r for r in rules if tag in r.tags]
        if enabled_only:
            rules = [r for r in rules if r.enabled]
        return rules

    def search(self, query: str) -> list[Rule]:
        query_lower = query.lower()
        results = []
        for rule in self.rules.values():
            if (
                query_lower in rule.name.lower()
                or query_lower in rule.description.lower()
                or query_lower in rule.cwe_id.lower()
                or any(query_lower in t.lower() for t in rule.tags)
            ):
                results.append(rule)
        return results

    def enable(self, rule_id: str) -> bool:
        if rule_id in self.rules:
            self.rules[rule_id].enabled = True
            return True
        return False

    def disable(self, rule_id: str) -> bool:
        if rule_id in self.rules:
            self.rules[rule_id].enabled = False
            return True
        return False

    def export_json(self) -> str:
        return json.dumps(
            [
                {
                    "rule_id": r.rule_id,
                    "name": r.name,
                    "description": r.description,
                    "category": r.category.value,
                    "severity": r.severity.value,
                    "cwe_id": r.cwe_id,
                    "language": r.language,
                    "pattern": r.pattern,
                    "remediation": r.remediation,
                    "author": r.author,
                    "tags": r.tags,
                    "enabled": r.enabled,
                    "version": r.version,
                    "license": r.license,
                    "content_hash": r.content_hash,
                }
                for r in self.rules.values()
            ],
            indent=2,
            ensure_ascii=False,
        )

    def import_json(self, json_str: str) -> int:
        data = json.loads(json_str)
        count = 0
        for item in data:
            rule = Rule(
                rule_id=item["rule_id"],
                name=item["name"],
                description=item["description"],
                category=RuleCategory(item["category"]),
                severity=RuleSeverity(item["severity"]),
                cwe_id=item.get("cwe_id", ""),
                language=item.get("language", ""),
                pattern=item.get("pattern", ""),
                remediation=item.get("remediation", ""),
                author=item.get("author", ""),
                tags=item.get("tags", []),
                enabled=item.get("enabled", True),
                version=item.get("version", "1.0.0"),
                license=item.get("license", "MIT"),
            )
            self.register(rule)
            count += 1
        return count

    def save_to_file(self, file_path: str) -> None:
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        Path(file_path).write_text(self.export_json())

    def load_from_file(self, file_path: str) -> int:
        content = Path(file_path).read_text()
        return self.import_json(content)

    def stats(self) -> dict:
        by_category = {c.value: 0 for c in RuleCategory}
        by_severity = {s.value: 0 for s in RuleSeverity}
        for r in self.rules.values():
            by_category[r.category.value] += 1
            by_severity[r.severity.value] += 1
        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
            "by_category": by_category,
            "by_severity": by_severity,
        }

    @classmethod
    def load_default(cls) -> RuleRegistry:
        """加载默认规则集"""
        registry = cls()
        defaults = [
            Rule(
                "SAST-001",
                "SQL Injection",
                "Detect SQL injection vulnerabilities",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-89",
                language="python",
                pattern=r'execute\s*\(\s*["\'].*\+.*["\']',
                remediation="Use parameterized queries",
            ),
            Rule(
                "SAST-002",
                "XSS",
                "Detect cross-site scripting",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-79",
                language="javascript",
                pattern=r"innerHTML\s*=",
                remediation="Use textContent or escape HTML",
            ),
            Rule(
                "SAST-003",
                "Command Injection",
                "Detect command injection",
                RuleCategory.SAST,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-78",
                language="python",
                pattern=r"os\.system\s*\(",
                remediation="Use subprocess with shell=False",
            ),
            Rule(
                "SAST-004",
                "Path Traversal",
                "Detect path traversal",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-22",
                language="python",
                pattern=r"open\s*\(\s*.*request",
                remediation="Validate and sanitize paths",
            ),
            Rule(
                "SECRET-001",
                "AWS Key",
                "Detect AWS access keys",
                RuleCategory.SECRET,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-798",
                pattern=r"AKIA[0-9A-Z]{16}",
                remediation="Use secrets management",
            ),
            Rule(
                "SECRET-002",
                "Private Key",
                "Detect private keys",
                RuleCategory.SECRET,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-798",
                pattern=r"-----BEGIN.*PRIVATE KEY-----",
                remediation="Use secrets management",
            ),
            Rule(
                "CRYPTO-001",
                "Weak Hash MD5",
                "Detect MD5 usage",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="python",
                pattern=r"\bmd5\s*\(",
                remediation="Use SHA-256 or stronger",
            ),
            Rule(
                "CRYPTO-002",
                "Weak Hash SHA1",
                "Detect SHA1 usage",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="python",
                pattern=r"\bsha1\s*\(",
                remediation="Use SHA-256 or stronger",
            ),
            Rule(
                "MOBILE-001",
                "Hardcoded Credentials",
                "Detect hardcoded credentials in APK",
                RuleCategory.MOBILE,
                RuleSeverity.HIGH,
                cwe_id="CWE-798",
                language="smali",
                pattern=r'const-string.*["\']password["\']',
                remediation="Use secure storage",
            ),
            Rule(
                "MOBILE-002",
                "Cleartext Traffic",
                "Detect cleartext HTTP",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-319",
                language="xml",
                pattern=r'android:usesCleartextTraffic="true"',
                remediation="Use HTTPS",
            ),
            Rule(
                "AI-001",
                "Prompt Injection",
                "Detect prompt injection",
                RuleCategory.AI_SECURITY,
                RuleSeverity.HIGH,
                cwe_id="CWE-1037",
                language="python",
                pattern=r"prompt\s*\+.*request",
                remediation="Sanitize user input",
            ),
            Rule(
                "AI-002",
                "Excessive Agency",
                "Detect excessive AI agency",
                RuleCategory.AI_SECURITY,
                RuleSeverity.HIGH,
                cwe_id="CWE-913",
                language="python",
                pattern=r"subprocess.*request",
                remediation="Add allowlists",
            ),
            Rule(
                "SAST-005",
                "SQL Injection Format",
                "Detect SQLi with format string",
                RuleCategory.SAST,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-89",
                language="python",
                pattern=r"execute.*SELECT.*\+",
                remediation="Use parameterized queries",
            ),
            Rule(
                "SAST-007",
                "File Upload Unrestricted",
                "Detect unrestricted file upload",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-434",
                language="python",
                pattern=r"open.*upload.*wb",
                remediation="Validate file types",
            ),
            Rule(
                "SAST-008",
                "Auth Bypass Token",
                "Detect auth bypass via token",
                RuleCategory.SAST,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-287",
                language="python",
                pattern=r"token.*==.*admin",
                remediation="Use proper authentication",
            ),
            Rule(
                "MOBILE-003",
                "Cleartext Storage",
                "Detect cleartext credential storage",
                RuleCategory.MOBILE,
                RuleSeverity.HIGH,
                cwe_id="CWE-312",
                language="java",
                pattern=r"putString.*password|putString.*secret|writeText.*password",
                remediation="Use encrypted storage",
            ),
            Rule(
                "MOBILE-004",
                "SSL Pinning Missing",
                "Detect missing SSL pinning",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-295",
                language="java",
                pattern=r"trustAll|TrustManager.*\{\}",
                remediation="Implement certificate pinning",
            ),
            Rule(
                "MOBILE-005",
                "Exported Component",
                "Detect exported component without permission",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-749",
                language="xml",
                pattern=r'android:exported="true"',
                remediation="Add permission requirement",
            ),
            Rule(
                "MOBILE-006",
                "Implicit Intent",
                "Detect implicit intent broadcast",
                RuleCategory.MOBILE,
                RuleSeverity.HIGH,
                cwe_id="CWE-927",
                language="java",
                pattern=r"sendBroadcast|setAction.*SEND",
                remediation="Use explicit intents",
            ),
            Rule(
                "MOBILE-007",
                "Log Sensitive Info",
                "Detect sensitive info in logs",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-532",
                language="java",
                pattern=r"Log\.\w+.*password|Log\.\w+.*secret",
                remediation="Remove sensitive logging",
            ),
            Rule(
                "CRYPTO-003",
                "Weak Crypto DES",
                "Detect DES usage",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="java",
                pattern=r"getInstance.*DES|Cipher.*DES",
                remediation="Use AES",
            ),
            Rule(
                "CRYPTO-004",
                "RSA Without OAEP",
                "Detect RSA without OAEP",
                RuleCategory.CRYPTO,
                RuleSeverity.HIGH,
                cwe_id="CWE-780",
                language="java",
                pattern=r"RSA/ECB/PKCS1|RSA.*PKCS1",
                remediation="Use RSA with OAEP",
            ),
            Rule(
                "CRYPTO-005",
                "Weak Random",
                "Detect Math.random for security",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-330",
                language="java",
                pattern=r"Math\.random",
                remediation="Use SecureRandom",
            ),
            Rule(
                "CRYPTO-006",
                "Small RSA Key",
                "Detect small RSA key",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-326",
                language="java",
                pattern=r"RSA.*initialize\(1024|RSA.*1024",
                remediation="Use 2048+ bit keys",
            ),
            Rule(
                "SECRET-003",
                "DB Connection String",
                "Detect DB connection string with credentials",
                RuleCategory.SECRET,
                RuleSeverity.HIGH,
                cwe_id="CWE-798",
                language="python",
                pattern=r"postgresql://.*:.*@|mysql://.*:.*@",
                remediation="Use secrets management",
            ),
            Rule(
                "MOBILE-008",
                "Hardcoded API Key Smali",
                "Detect hardcoded API key in smali",
                RuleCategory.MOBILE,
                RuleSeverity.HIGH,
                cwe_id="CWE-798",
                language="smali",
                pattern=r"const-string.*api_key|const-string.*AKIA",
                remediation="Use secure storage",
            ),
            Rule(
                "MOBILE-009",
                "MD5 Usage Java",
                "Detect MD5 in Java",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="java",
                pattern=r"getInstance.*MD5|MessageDigest.*MD5",
                remediation="Use SHA-256",
            ),
            Rule(
                "MOBILE-010",
                "SHA1 Usage Java",
                "Detect SHA1 in Java",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="java",
                pattern=r"getInstance.*SHA1|MessageDigest.*SHA1|getInstance.*SHA-1",
                remediation="Use SHA-256",
            ),
            Rule(
                "MOBILE-011",
                "Buffer Overflow C",
                "Detect buffer overflow risk in C",
                RuleCategory.BINARY,
                RuleSeverity.HIGH,
                cwe_id="CWE-119",
                language="c",
                pattern=r"strcpy|strcat|gets|sprintf",
                remediation="Use safe alternatives",
            ),
            Rule(
                "MOBILE-012",
                "Root Detection Bypass",
                "Detect root detection bypass",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-927",
                language="java",
                pattern=r"Build\.FINGERPRINT.*generic|Build\.MODEL.*Emulator|ro\.build\.tags.*test-keys",
                remediation="Implement robust root detection",
            ),
            Rule(
                "MOBILE-013",
                "Privacy Location Leak",
                "Detect location data leak",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-359",
                language="java",
                pattern=r"startActivity.*location|startActivity.*request\.params",
                remediation="Validate intent targets",
            ),
            Rule(
                "MOBILE-014",
                "Hardcoded Password Smali",
                "Detect hardcoded password in smali",
                RuleCategory.MOBILE,
                RuleSeverity.HIGH,
                cwe_id="CWE-798",
                language="smali",
                pattern=r"const-string.*password|const-string.*secret",
                remediation="Use secure storage",
            ),
            Rule(
                "CRYPTO-007",
                "MD5 Digest",
                "Detect MD5 digest call",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="java",
                pattern=r'getInstance\("MD5"\)|MD5.*digest',
                remediation="Use SHA-256",
            ),
            Rule(
                "CRYPTO-008",
                "SHA1 Digest",
                "Detect SHA1 digest call",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="java",
                pattern=r'getInstance\("SHA1"\)|getInstance\("SHA-1"\)|SHA1.*digest',
                remediation="Use SHA-256",
            ),
            Rule(
                "SAST-009",
                "CSRF Missing Token",
                "Detect form without CSRF token",
                RuleCategory.SAST,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-352",
                language="html",
                pattern=r"<form[^>]*method=.POST.[^>]*>(?!.*csrf)",
                remediation="Add CSRF token",
            ),
            Rule(
                "SAST-010",
                "Trust Boundary",
                "Detect trust boundary violation",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-501",
                language="python",
                pattern=r"session.*=.*request",
                remediation="Validate trust boundaries",
            ),
            Rule(
                "MOBILE-015",
                "Runtime Exec User Input",
                "Detect Runtime.exec with user input",
                RuleCategory.MOBILE,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-749",
                language="java",
                pattern=r"Runtime.getRuntime.*exec.*request",
                remediation="Validate input",
            ),
            Rule(
                "BINARY-001",
                "Buffer Overflow strcpy",
                "Detect strcpy usage",
                RuleCategory.BINARY,
                RuleSeverity.HIGH,
                cwe_id="CWE-119",
                language="c",
                pattern=r"strcpy|strcat|gets|sprintf",
                remediation="Use safe alternatives",
            ),
            Rule(
                "BINARY-002",
                "Use After Free",
                "Detect use after free",
                RuleCategory.BINARY,
                RuleSeverity.HIGH,
                cwe_id="CWE-416",
                language="c",
                pattern=r"free\(ptr\);.*ptr->",
                remediation="Set pointer to NULL after free",
            ),
            Rule(
                "BINARY-003",
                "Null Pointer Deref",
                "Detect null pointer dereference",
                RuleCategory.BINARY,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-476",
                language="c",
                pattern=r"return \*ptr",
                remediation="Check for NULL before dereference",
            ),
            Rule(
                "BINARY-004",
                "System Call User Input",
                "Detect system() with user input",
                RuleCategory.BINARY,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-78",
                language="c",
                pattern=r"system\(.*input|system\(.*user",
                remediation="Use execve with args",
            ),
            Rule(
                "IAC-001",
                "World Writable",
                "Detect world-writable permissions",
                RuleCategory.IAC,
                RuleSeverity.HIGH,
                cwe_id="CWE-732",
                language="hcl",
                pattern=r"chmod 777",
                remediation="Use least privilege permissions",
            ),
            Rule(
                "IAC-002",
                "Running as Root",
                "Detect running as root",
                RuleCategory.IAC,
                RuleSeverity.HIGH,
                cwe_id="CWE-250",
                language="hcl",
                pattern=r"USER root",
                remediation="Create and use a non-root user",
            ),
            Rule(
                "IAC-003",
                "Hardcoded Secret ENV",
                "Detect hardcoded secret in ENV",
                RuleCategory.IAC,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-798",
                language="hcl",
                pattern=r"ENV PASSWORD=|ENV SECRET=|ENV TOKEN=",
                remediation="Use secrets management",
            ),
            Rule(
                "SC-001",
                "Remote URL ADD",
                "Detect remote URL in ADD",
                RuleCategory.SUPPLY_CHAIN,
                RuleSeverity.LOW,
                cwe_id="CWE-494",
                language="dockerfile",
                pattern=r"ADD https?://",
                remediation="Use COPY instead of ADD",
            ),
            Rule(
                "SC-002",
                "Pipe to Shell",
                "Detect pipe to shell execution",
                RuleCategory.SUPPLY_CHAIN,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-78",
                language="dockerfile",
                pattern=r"curl.*\|.*sh|wget.*\|.*sh",
                remediation="Download, verify, then execute",
            ),
            Rule(
                "BINARY-005",
                "Heap Overflow",
                "Detect heap overflow",
                RuleCategory.BINARY,
                RuleSeverity.HIGH,
                cwe_id="CWE-120",
                language="c",
                pattern=r"malloc.*strcpy|heap.*overflow",
                remediation="Check buffer sizes",
            ),
            Rule(
                "BINARY-006",
                "Integer Overflow",
                "Detect integer overflow",
                RuleCategory.BINARY,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-190",
                language="c",
                pattern=r"int result = a \+ b",
                remediation="Use checked arithmetic",
            ),
            Rule(
                "CRYPTO-009",
                "MD5 in C",
                "Detect MD5 in C code",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-327",
                language="c",
                pattern=r"MD5\(|MD5_Init",
                remediation="Use SHA-256",
            ),
            Rule(
                "SAST-011",
                "XXE Injection",
                "Detect XML external entity processing",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-611",
                language="python",
                pattern=r"parseString.*resolve_entities|etree\.parse.*resolve_entities|XMLParser.*resolve_entities=True",
                remediation="Disable external entity resolution",
            ),
            Rule(
                "SAST-012",
                "SSRF",
                "Detect server-side request forgery",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-918",
                language="python",
                pattern=r"requests\.get\(.*request\.|urllib\.request\.urlopen\(.*request\.",
                remediation="Validate and allowlist outbound URLs",
            ),
            Rule(
                "SAST-013",
                "Open Redirect",
                "Detect open redirect vulnerability",
                RuleCategory.SAST,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-601",
                language="python",
                pattern=r"redirect\(.*request\.|HttpResponseRedirect\(.*request\.",
                remediation="Validate redirect targets against an allowlist",
            ),
            Rule(
                "SAST-014",
                "Insecure Deserialization",
                "Detect insecure deserialization",
                RuleCategory.SAST,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-502",
                language="python",
                pattern=r"pickle\.loads|yaml\.load\(|marshal\.loads",
                remediation="Use safe serialization with integrity checks",
            ),
            Rule(
                "SAST-015",
                "LDAP Injection",
                "Detect LDAP injection",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-90",
                language="python",
                pattern=r"search_s\(.*\+.*request|ldap\.search.*\+",
                remediation="Use parameterized LDAP queries",
            ),
            Rule(
                "SAST-016",
                "XPath Injection",
                "Detect XPath injection",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-643",
                language="python",
                pattern=r"xpath\(.*\+.*request|etree\.XPath\(.*\+",
                remediation="Use parameterized XPath queries",
            ),
            Rule(
                "SAST-017",
                "Hardcoded Password Python",
                "Detect hardcoded password in Python",
                RuleCategory.SAST,
                RuleSeverity.HIGH,
                cwe_id="CWE-798",
                language="python",
                pattern=r'password\s*=\s*["\'][^"\']{4,}["\']',
                remediation="Load credentials from secrets management",
            ),
            Rule(
                "CRYPTO-010",
                "ECB Mode",
                "Detect ECB cipher mode",
                RuleCategory.CRYPTO,
                RuleSeverity.HIGH,
                cwe_id="CWE-327",
                language="python",
                pattern=r'AES\.MODE_ECB|Cipher\.getInstance\("AES/ECB',
                remediation="Use GCM or CBC with random IV",
            ),
            Rule(
                "CRYPTO-011",
                "Hardcoded IV",
                "Detect hardcoded initialization vector",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-329",
                language="python",
                pattern=r'iv\s*=\s*b["\'][0-9a-fA-F]{16}["\']|iv\s*=\s*bytes\(\[0',
                remediation="Use a random IV per encryption",
            ),
            Rule(
                "CRYPTO-012",
                "Weak Random Seed",
                "Detect predictable random seed",
                RuleCategory.CRYPTO,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-330",
                language="python",
                pattern=r"random\.seed\(\d|random\.seed\(0\)",
                remediation="Use secrets module for cryptographic randomness",
            ),
            Rule(
                "MOBILE-016",
                "WebView JS Enabled",
                "Detect JavaScript enabled in WebView",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-749",
                language="java",
                pattern=r"setJavaScriptEnabled\(true\)",
                remediation="Disable JavaScript unless required and validate content",
            ),
            Rule(
                "MOBILE-017",
                "Clipboard Sensitive Data",
                "Detect clipboard copy of sensitive data",
                RuleCategory.MOBILE,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-312",
                language="java",
                pattern=r"ClipData\.newPlainText.*password|clipboard.*setPrimaryClip.*token",
                remediation="Never copy sensitive data to clipboard",
            ),
            Rule(
                "IAC-004",
                "No Resource Limit",
                "Detect missing container resource limits",
                RuleCategory.IAC,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-770",
                language="dockerfile",
                pattern=r"--memory=|--cpus=",
                remediation="Set memory and CPU limits on containers",
            ),
            Rule(
                "IAC-005",
                "Insecure Registry",
                "Detect insecure container registry",
                RuleCategory.IAC,
                RuleSeverity.HIGH,
                cwe_id="CWE-311",
                language="dockerfile",
                pattern=r"FROM .*:latest|FROM http://",
                remediation="Pin image digests and use HTTPS registries",
            ),
            Rule(
                "SC-003",
                "Unpinned Dependency",
                "Detect unpinned package version",
                RuleCategory.SUPPLY_CHAIN,
                RuleSeverity.MEDIUM,
                cwe_id="CWE-494",
                language="dockerfile",
                pattern=r"pip install [a-z0-9_\-]+$|npm install [a-z0-9_\-]+$",
                remediation="Pin package versions and verify checksums",
            ),
            Rule(
                "AI-003",
                "Unvalidated LLM Output",
                "Detect unvalidated LLM output execution",
                RuleCategory.AI_SECURITY,
                RuleSeverity.CRITICAL,
                cwe_id="CWE-94",
                language="python",
                pattern=r"exec\(.*llm_response|eval\(.*completion",
                remediation="Validate and sandbox LLM-generated code",
            ),
        ]
        for rule in defaults:
            registry.register(rule)
        return registry
