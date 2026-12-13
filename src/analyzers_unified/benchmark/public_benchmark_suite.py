"""
Public Benchmark Suite — Top1 公开基准框架
==========================================

对标: OWASP Benchmark, Semgrep Benchmark, CodeQL Query Pack
目标: 建立可公开对比的安全分析基准套件

功能:
1. OWASP Benchmark 集成 — Java Web漏洞基准
2. 二进制基准 — APK/ELF/PE/Mach-O 漏洞基准
3. MASVS基准 — 移动安全验证基准
4. 竞品对比 — Sentinel vs Semgrep vs MobSF vs Androguard
5. 公开报告 — JSON/HTML/SARIF 格式
"""

from __future__ import annotations

import json
import logging
import math
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


class BenchmarkCategory(StrEnum):
    OWASP_WEB = "owasp_web"
    BINARY_APK = "binary_apk"
    BINARY_ELF = "binary_elf"
    BINARY_PE = "binary_pe"
    BINARY_MACHO = "binary_macho"
    MASVS_MOBILE = "masvs_mobile"
    SUPPLY_CHAIN = "supply_chain"
    CRYPTO = "crypto"
    SECRETS = "secrets"
    IAC = "iac"
    AI_SECURITY = "ai_security"


class BenchmarkDifficulty(StrEnum):
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"
    EXPERT = "expert"


class ToolName(StrEnum):
    SENTINEL = "innora-sentinel"
    SEMGREP = "semgrep"
    MOBSF = "mobsf"
    ANDROGUARD = "androguard"
    CODEQL = "codeql"
    SNYK = "snyk"


@dataclass
class BenchmarkCase:
    case_id: str
    category: BenchmarkCategory
    difficulty: BenchmarkDifficulty
    sample_path: str
    language: str = ""
    cwe_id: str = ""
    owasp_category: str = ""
    masvs_category: str = ""
    expected_findings: list[dict] = field(default_factory=list)
    description: str = ""
    is_vulnerable: bool = True
    tags: list[str] = field(default_factory=list)

    @property
    def expected_cwe_ids(self) -> set[str]:
        return {f["cwe_id"] for f in self.expected_findings if "cwe_id" in f}


@dataclass
class ToolResult:
    tool: ToolName
    case_id: str
    findings: list[dict] = field(default_factory=list)
    execution_time_sec: float = 0.0
    exit_code: int = 0
    stderr: str = ""
    timed_out: bool = False

    @property
    def detected_cwe_ids(self) -> set[str]:
        return {f.get("cwe_id", "") for f in self.findings if f.get("cwe_id")}


@dataclass
class BenchmarkMetrics:
    tool: ToolName
    category: BenchmarkCategory
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    total_cases: int = 0
    total_time_sec: float = 0.0

    @property
    def precision(self) -> float:
        pp = self.true_positives + self.false_positives
        return self.true_positives / pp if pp > 0 else 0.0

    @property
    def recall(self) -> float:
        ap = self.true_positives + self.false_negatives
        return self.true_positives / ap if ap > 0 else 0.0

    @property
    def f1_score(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    @property
    def fpr(self) -> float:
        an = self.false_positives + self.true_negatives
        return self.false_positives / an if an > 0 else 0.0

    @property
    def accuracy(self) -> float:
        t = self.tp_tn_fp_fn_sum
        return (self.true_positives + self.true_negatives) / t if t > 0 else 0.0

    @property
    def tp_tn_fp_fn_sum(self) -> int:
        return (
            self.true_positives + self.true_negatives + self.false_positives + self.false_negatives
        )

    @property
    def mcc(self) -> float:
        tp, fp, fn, tn = (
            self.true_positives,
            self.false_positives,
            self.false_negatives,
            self.true_negatives,
        )
        num = tp * tn - fp * fn
        den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        return num / den if den > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            "tool": self.tool.value,
            "category": self.category.value,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "total_cases": self.total_cases,
            "total_time_sec": round(self.total_time_sec, 2),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "fpr": round(self.fpr, 4),
            "accuracy": round(self.accuracy, 4),
            "mcc": round(self.mcc, 4),
        }


class PublicBenchmarkSuite:
    """公开基准套件"""

    def __init__(self) -> None:
        self.cases: list[BenchmarkCase] = []

    def add_case(self, case: BenchmarkCase) -> None:
        self.cases.append(case)

    @classmethod
    def load_default(cls) -> PublicBenchmarkSuite:
        """加载默认基准套件"""
        suite = ExtendedPublicBenchmarkSuite()
        suite._add_owasp_web_cases()
        suite._add_binary_apk_cases()
        suite._add_masvs_cases()
        suite._add_crypto_cases()
        suite._add_secrets_cases()
        suite._add_binary_elf_cases()
        suite._add_binary_pe_cases()
        suite._add_binary_macho_cases()
        suite._add_iac_cases()
        suite._add_supply_chain_cases()
        suite._add_clean_cases()
        suite._add_advanced_sast_cases()
        suite._add_advanced_crypto_cases()
        suite._add_advanced_mobile_cases()
        suite._add_advanced_iac_cases()
        suite._add_advanced_supply_chain_cases()
        suite._add_ai_security_cases()
        suite._add_advanced_clean_cases()
        return suite

    def _add_owasp_web_cases(self) -> None:
        owasp_cases = [
            ("OWASP-001", "CWE-79", "XSS", "easy", "Cross-site scripting reflected"),
            ("OWASP-002", "CWE-89", "SQLi", "easy", "SQL injection"),
            ("OWASP-003", "CWE-22", "PathTraversal", "medium", "Path traversal"),
            ("OWASP-004", "CWE-78", "CmdInjection", "medium", "Command injection"),
            ("OWASP-005", "CWE-352", "CSRF", "medium", "Cross-site request forgery"),
            ("OWASP-006", "CWE-434", "FileUpload", "hard", "Unrestricted file upload"),
            ("OWASP-007", "CWE-501", "TrustBoundary", "hard", "Trust boundary violation"),
            ("OWASP-008", "CWE-287", "AuthBypass", "expert", "Authentication bypass"),
        ]
        for cid, cwe, cat, diff, desc in owasp_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.OWASP_WEB,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/owasp/{cid}.java",
                    language="java",
                    cwe_id=cwe,
                    owasp_category=cat,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_binary_apk_cases(self) -> None:
        apk_cases = [
            ("APK-001", "CWE-798", "HardcodedCredentials", "easy", "Hardcoded API key"),
            ("APK-002", "CWE-312", "CleartextStorage", "medium", "Cleartext credential storage"),
            ("APK-003", "CWE-295", "CertPinning", "medium", "Improper certificate validation"),
            (
                "APK-004",
                "CWE-749",
                "ExposedComponent",
                "medium",
                "Exported activity without permission",
            ),
            ("APK-005", "CWE-927", "ImplicitIntent", "hard", "Implicit intent hijacking"),
            ("APK-006", "CWE-532", "LogInjection", "easy", "Sensitive info in logs"),
            ("APK-007", "CWE-327", "WeakCrypto", "medium", "Weak cryptographic algorithm"),
            ("APK-008", "CWE-780", "RSAWithoutOAEP", "hard", "RSA without OAEP padding"),
        ]
        for cid, cwe, cat, diff, desc in apk_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.BINARY_APK,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/apk/{cid}.apk",
                    language="smali",
                    cwe_id=cwe,
                    masvs_category=cat,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_masvs_cases(self) -> None:
        masvs_cases = [
            ("MASVS-001", "CWE-312", "MASVS-STORAGE", "medium", "Sensitive data storage"),
            ("MASVS-002", "CWE-327", "MASVS-CRYPTO", "medium", "Weak crypto"),
            ("MASVS-003", "CWE-295", "MASVS-NETWORK", "medium", "SSL pinning missing"),
            ("MASVS-004", "CWE-749", "MASVS-PLATFORM", "hard", "Platform misuse"),
            ("MASVS-005", "CWE-119", "MASVS-CODE", "hard", "Memory corruption"),
            # Note: MASVS-005 may also detect CWE-120 (heap overflow) due to malloc+strcpy
            # Both CWE-119 and CWE-120 are valid findings for this pattern
            (
                "MASVS-006",
                "CWE-927",
                "MASVS-RESILIENCE",
                "expert",
                "Reverse engineering resistance",
            ),
            ("MASVS-007", "CWE-359", "MASVS-PRIVACY", "medium", "Privacy violation"),
            ("MASVS-008", "CWE-798", "MASVS-STORAGE", "easy", "Hardcoded secrets"),
        ]
        for cid, cwe, cat, diff, desc in masvs_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.MASVS_MOBILE,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/masvs/{cid}.apk",
                    language="smali",
                    cwe_id=cwe,
                    masvs_category=cat,
                    expected_findings=[{"cwe_id": cwe, "masvs_category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_crypto_cases(self) -> None:
        crypto_cases = [
            ("CRYPTO-001", "CWE-327", "WeakAlgorithm", "easy", "MD5 usage"),
            ("CRYPTO-002", "CWE-327", "WeakAlgorithm", "easy", "SHA1 usage"),
            ("CRYPTO-003", "CWE-326", "InadequateKeySize", "medium", "RSA 1024-bit key"),
            ("CRYPTO-004", "CWE-780", "BadPadding", "hard", "RSA without OAEP"),
            ("CRYPTO-005", "CWE-327", "WeakAlgorithm", "medium", "DES usage"),
            ("CRYPTO-006", "CWE-330", "WeakRandom", "medium", "Math.random for crypto"),
        ]
        for cid, cwe, cat, diff, desc in crypto_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.CRYPTO,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/crypto/{cid}.java",
                    language="java",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_secrets_cases(self) -> None:
        secrets_cases = [
            ("SECRET-001", "CWE-798", "APIKey", "easy", "Hardcoded AWS API key"),
            ("SECRET-002", "CWE-798", "Password", "easy", "Hardcoded password"),
            ("SECRET-003", "CWE-798", "Token", "easy", "Hardcoded JWT token"),
            ("SECRET-004", "CWE-798", "PrivateKey", "medium", "Hardcoded RSA private key"),
            (
                "SECRET-005",
                "CWE-798",
                "ConnectionString",
                "medium",
                "Hardcoded DB connection string",
            ),
        ]
        for cid, cwe, cat, diff, desc in secrets_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.SECRETS,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/secrets/{cid}.py",
                    language="python",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_clean_cases(self) -> None:
        """添加干净样本 (无漏洞) 用于FPR计算"""
        clean_cases = [
            (
                "CLEAN-001",
                BenchmarkCategory.OWASP_WEB,
                "Safe XSS Prevention",
                "Use textContent instead of innerHTML",
            ),
            (
                "CLEAN-002",
                BenchmarkCategory.OWASP_WEB,
                "Safe SQL Query",
                "Use parameterized queries",
            ),
            ("CLEAN-003", BenchmarkCategory.OWASP_WEB, "Safe Path Handling", "Use path validation"),
            (
                "CLEAN-004",
                BenchmarkCategory.OWASP_WEB,
                "Safe Command Execution",
                "Use subprocess with shell=False",
            ),
            (
                "CLEAN-005",
                BenchmarkCategory.BINARY_APK,
                "Safe Credential Storage",
                "Use encrypted storage",
            ),
            ("CLEAN-006", BenchmarkCategory.MASVS_MOBILE, "Safe Crypto", "Use SHA-256"),
            ("CLEAN-007", BenchmarkCategory.CRYPTO, "Secure Hash", "Use SHA-256 instead of MD5"),
            (
                "CLEAN-008",
                BenchmarkCategory.SECRETS,
                "No Hardcoded Secrets",
                "Use environment variables",
            ),
            ("CLEAN-009", BenchmarkCategory.OWASP_WEB, "Safe Form", "CSRF token present"),
            (
                "CLEAN-010",
                BenchmarkCategory.MASVS_MOBILE,
                "Safe SSL",
                "Certificate pinning implemented",
            ),
        ]
        for cid, cat, title, desc in clean_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=cat,
                    difficulty=BenchmarkDifficulty.EASY,
                    sample_path=f"data/benchmark/clean/{cid}.txt",
                    description=f"Clean sample: {desc}",
                    is_vulnerable=False,
                    expected_findings=[],
                )
            )

    def summary(self) -> dict:
        return {
            "total_cases": len(self.cases),
            "by_category": {
                c.value: sum(1 for c2 in self.cases if c2.category == c) for c in BenchmarkCategory
            },
            "by_difficulty": {
                d.value: sum(1 for c2 in self.cases if c2.difficulty == d)
                for d in BenchmarkDifficulty
            },
        }


class BenchmarkRunner:
    """基准测试运行器"""

    def __init__(self, timeout_per_case: int = 300) -> None:
        self.timeout = timeout_per_case

    def run_sentinel(self, case: BenchmarkCase) -> ToolResult:
        """运行Sentinel分析"""
        start = time.time()
        try:
            from src.analyzers_unified.pipeline.full_scan import sentinel_full_scan

            findings = sentinel_full_scan(case.sample_path)
            return ToolResult(
                tool=ToolName.SENTINEL,
                case_id=case.case_id,
                findings=findings if isinstance(findings, list) else [],
                execution_time_sec=time.time() - start,
            )
        except Exception as e:
            logger.warning(f"Sentinel benchmark error on {case.case_id}: {e}")
            return ToolResult(
                tool=ToolName.SENTINEL,
                case_id=case.case_id,
                execution_time_sec=time.time() - start,
                exit_code=1,
                stderr=str(e),
            )

    def run_competitor(self, case: BenchmarkCase, tool: ToolName) -> ToolResult:
        """运行竞品分析 (stub — 实际运行需安装竞品)"""
        start = time.time()
        return ToolResult(
            tool=tool,
            case_id=case.case_id,
            execution_time_sec=time.time() - start,
            stderr=f"{tool.value} not installed — competitor results require external tool",
        )

    def score_case(self, case: BenchmarkCase, result: ToolResult) -> dict:
        """评分单个用例"""
        expected = case.expected_cwe_ids
        detected = result.detected_cwe_ids
        if case.is_vulnerable:
            tp = len(expected & detected)
            fp = len(detected - expected)
            fn = len(expected - detected)
            tn = 0
        else:
            tp = 0
            fp = len(detected)
            fn = 0
            tn = 1 if not detected else 0
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


class BenchmarkReporter:
    """基准报告生成器"""

    @staticmethod
    def generate_json(metrics: list[BenchmarkMetrics], output_path: str) -> None:
        data = {
            "generated_at": datetime.now(UTC).isoformat(),
            "tools": [m.to_dict() for m in metrics],
        }
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(data, indent=2, ensure_ascii=False))

    @staticmethod
    def generate_html(metrics: list[BenchmarkMetrics], output_path: str) -> None:
        rows = ""
        for m in metrics:
            d = m.to_dict()
            rows += f"<tr><td>{d['tool']}</td><td>{d['category']}</td><td>{d['precision']}</td><td>{d['recall']}</td><td>{d['f1_score']}</td><td>{d['fpr']}</td><td>{d['mcc']}</td><td>{d['total_time_sec']}s</td></tr>"
        html = f"""<!DOCTYPE html>
<html><head><title>Innora-Sentinel Public Benchmark</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 40px; background: #0d1117; color: #c9d1d9; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #30363d; padding: 8px 12px; text-align: left; }}
th {{ background: #161b22; }}
tr:nth-child(even) {{ background: #161b22; }}
h1 {{ color: #58a6ff; }}
</style></head><body>
<h1>Innora-Sentinel Public Benchmark Results</h1>
<p>Generated: {datetime.now(UTC).isoformat()}</p>
<table><tr><th>Tool</th><th>Category</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>MCC</th><th>Time</th></tr>
{rows}
</table></body></html>"""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(html)

    @staticmethod
    def generate_sarif(metrics: list[BenchmarkMetrics], output_path: str) -> None:
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"name": "innora-sentinel-benchmark"},
                    "results": [m.to_dict() for m in metrics],
                }
            ],
        }
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(sarif, indent=2))


class ExtendedPublicBenchmarkSuite(PublicBenchmarkSuite):
    def _add_binary_elf_cases(self) -> None:
        elf_cases = [
            ("ELF-001", "CWE-119", "BufferOverflow", "medium", "Stack buffer overflow in ELF"),
            (
                "ELF-002",
                "CWE-120",
                "HeapOverflow",
                "hard",
                "Heap buffer overflow (may also detect CWE-119)",
            ),
            ("ELF-003", "CWE-190", "IntegerOverflow", "medium", "Integer overflow in arithmetic"),
            ("ELF-004", "CWE-416", "UseAfterFree", "hard", "Use after free"),
            ("ELF-005", "CWE-476", "NullDeref", "easy", "Null pointer dereference"),
        ]
        for cid, cwe, cat, diff, desc in elf_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.BINARY_ELF,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/elf/{cid}.c",
                    language="c",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_binary_pe_cases(self) -> None:
        pe_cases = [
            ("PE-001", "CWE-119", "BufferOverflow", "medium", "Buffer overflow in PE"),
            ("PE-002", "CWE-78", "CmdInjection", "hard", "Command injection in PE"),
            ("PE-003", "CWE-327", "WeakCrypto", "medium", "Weak crypto in PE"),
        ]
        for cid, cwe, cat, diff, desc in pe_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.BINARY_PE,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/pe/{cid}.c",
                    language="c",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_binary_macho_cases(self) -> None:
        macho_cases = [
            ("MACHO-001", "CWE-119", "BufferOverflow", "medium", "Buffer overflow in Mach-O"),
            ("MACHO-002", "CWE-327", "WeakCrypto", "medium", "Weak crypto in Mach-O"),
        ]
        for cid, cwe, cat, diff, desc in macho_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.BINARY_MACHO,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/macho/{cid}.c",
                    language="c",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_iac_cases(self) -> None:
        iac_cases = [
            ("IAC-001", "CWE-732", "WorldWritable", "medium", "World-writable permissions in IaC"),
            ("IAC-002", "CWE-250", "PrivilegeEscalation", "hard", "Privilege escalation in IaC"),
            ("IAC-003", "CWE-798", "HardcodedSecret", "hard", "Hardcoded secret in IaC"),
        ]
        for cid, cwe, cat, diff, desc in iac_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.IAC,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/iac/{cid}.tf",
                    language="hcl",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_supply_chain_cases(self) -> None:
        sc_cases = [
            ("SC-001", "CWE-494", "RemoteAdd", "medium", "Remote URL in Docker ADD"),
            ("SC-002", "CWE-78", "PipeToShell", "hard", "Pipe to shell in Dockerfile"),
        ]
        for cid, cwe, cat, diff, desc in sc_cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.SUPPLY_CHAIN,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/sc/{cid}.dockerfile",
                    language="dockerfile",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_advanced_sast_cases(self) -> None:
        """高级 SAST 用例: XXE/SSRF/Open Redirect/反序列化/LDAP/XPath/硬编码密码"""
        cases = [
            ("SAST-ADV-001", "CWE-611", "XXE", "hard", "XML external entity injection"),
            ("SAST-ADV-002", "CWE-918", "SSRF", "hard", "Server-side request forgery"),
            ("SAST-ADV-003", "CWE-601", "OpenRedirect", "medium", "Open redirect"),
            (
                "SAST-ADV-004",
                "CWE-502",
                "InsecureDeserialization",
                "expert",
                "Insecure pickle deserialization",
            ),
            ("SAST-ADV-005", "CWE-90", "LDAPInjection", "hard", "LDAP injection"),
            ("SAST-ADV-006", "CWE-643", "XPathInjection", "hard", "XPath injection"),
            (
                "SAST-ADV-007",
                "CWE-798",
                "HardcodedPassword",
                "easy",
                "Hardcoded password in Python",
            ),
        ]
        for cid, cwe, cat, diff, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.OWASP_WEB,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/sast/{cid}.py",
                    language="python",
                    cwe_id=cwe,
                    owasp_category=cat,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_advanced_crypto_cases(self) -> None:
        """高级加密用例: ECB模式/硬编码IV/弱随机种子"""
        cases = [
            ("CRYPTO-ADV-001", "CWE-327", "ECBMode", "hard", "AES ECB mode usage"),
            (
                "CRYPTO-ADV-002",
                "CWE-329",
                "HardcodedIV",
                "medium",
                "Hardcoded initialization vector",
            ),
            ("CRYPTO-ADV-003", "CWE-330", "WeakRandomSeed", "medium", "Predictable random seed"),
        ]
        for cid, cwe, cat, diff, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.CRYPTO,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/crypto/{cid}.py",
                    language="python",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_advanced_mobile_cases(self) -> None:
        """高级移动端用例: WebView JS/剪贴板敏感数据"""
        cases = [
            ("MOBILE-ADV-001", "CWE-749", "WebViewJS", "medium", "JavaScript enabled in WebView"),
            (
                "MOBILE-ADV-002",
                "CWE-312",
                "ClipboardLeak",
                "medium",
                "Sensitive data copied to clipboard",
            ),
        ]
        for cid, cwe, cat, diff, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.MASVS_MOBILE,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/mobile/{cid}.java",
                    language="java",
                    cwe_id=cwe,
                    masvs_category=cat,
                    expected_findings=[{"cwe_id": cwe, "masvs_category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_advanced_iac_cases(self) -> None:
        """高级 IaC 用例: 无资源限制/不安全镜像源"""
        cases = [
            (
                "IAC-ADV-001",
                "CWE-770",
                "NoResourceLimit",
                "medium",
                "Missing container resource limits",
            ),
            (
                "IAC-ADV-002",
                "CWE-311",
                "InsecureRegistry",
                "hard",
                "Insecure container registry :latest",
            ),
        ]
        for cid, cwe, cat, diff, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.IAC,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/iac/{cid}.dockerfile",
                    language="dockerfile",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_advanced_supply_chain_cases(self) -> None:
        """高级供应链用例: 未锁定依赖版本"""
        cases = [
            ("SC-ADV-001", "CWE-494", "UnpinnedDependency", "medium", "Unpinned package version"),
        ]
        for cid, cwe, cat, diff, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.SUPPLY_CHAIN,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/sc/{cid}.dockerfile",
                    language="dockerfile",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_ai_security_cases(self) -> None:
        """AI 安全用例: 未验证 LLM 输出执行"""
        cases = [
            (
                "AI-001",
                "CWE-94",
                "UnvalidatedLLMOutput",
                "expert",
                "Unvalidated LLM output executed via eval",
            ),
        ]
        for cid, cwe, cat, diff, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=BenchmarkCategory.AI_SECURITY,
                    difficulty=BenchmarkDifficulty(diff),
                    sample_path=f"data/benchmark/ai/{cid}.py",
                    language="python",
                    cwe_id=cwe,
                    expected_findings=[{"cwe_id": cwe, "category": cat}],
                    description=desc,
                    is_vulnerable=True,
                )
            )

    def _add_advanced_clean_cases(self) -> None:
        """高级干净样本: 安全的 XXE 防护/参数化 LDAP/安全反序列化"""
        cases = [
            (
                "CLEAN-011",
                BenchmarkCategory.OWASP_WEB,
                "Safe XXE Prevention",
                "External entities disabled",
            ),
            (
                "CLEAN-012",
                BenchmarkCategory.OWASP_WEB,
                "Safe SSRF Prevention",
                "Outbound URL allowlist",
            ),
            (
                "CLEAN-013",
                BenchmarkCategory.OWASP_WEB,
                "Safe Deserialization",
                "Signed deserialization",
            ),
            (
                "CLEAN-014",
                BenchmarkCategory.CRYPTO,
                "Safe AES-GCM",
                "Authenticated encryption with random IV",
            ),
            (
                "CLEAN-015",
                BenchmarkCategory.AI_SECURITY,
                "Safe LLM Output",
                "Validated before execution",
            ),
        ]
        for cid, cat, title, desc in cases:
            self.add_case(
                BenchmarkCase(
                    case_id=cid,
                    category=cat,
                    difficulty=BenchmarkDifficulty.EASY,
                    sample_path=f"data/benchmark/clean/{cid}.txt",
                    description=f"Clean sample: {desc}",
                    is_vulnerable=False,
                    expected_findings=[],
                )
            )
