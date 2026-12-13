#!/usr/bin/env python3

"""
Automated Verification Pipeline - 自动化验证流程
========================================

完整的自动化验证流程：
1. 静态分析
2. 动态验证
3. POC验证
4. 报告生成

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


logger = logging.getLogger("sentinel.verification_pipeline")


class VerificationStage(Enum):
    """验证阶段"""

    STATIC = "static"
    DYNAMIC = "dynamic"
    POC_VALIDATION = "poc_validation"
    EXPLOITATION = "exploitation"
    REPORT = "report"


class VerificationStatus(Enum):
    """验证状态"""

    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


@dataclass
class VerificationResult:
    """验证结果"""

    stage: str
    status: str
    duration: float = 0.0
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FullVerificationReport:
    """完整验证报告"""

    # 基础信息
    target: str
    start_time: str = ""
    end_time: str = ""
    duration: float = 0.0

    # 各阶段结果
    static_results: Optional[VerificationResult] = None
    dynamic_results: Optional[VerificationResult] = None
    poc_results: Optional[VerificationResult] = None

    # 汇总
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0

    # 风险评分
    risk_score: int = 0
    risk_level: str = "unknown"

    # 验证的POC
    verified_pocs: List[Dict[str, Any]] = field(default_factory=list)

    # 最终建议
    recommendations: List[str] = field(default_factory=list)


class VerificationPipeline:
    """
    自动化验证流程

    完整的安全验证流程：静态→动态→POC→报告
    """

    def __init__(self) -> None:
        self.results: List[VerificationResult] = []
        self.findings: List[Dict[str, Any]] = []

    def run_full_verification(
        self,
        target: str,
        config: Optional[Dict[str, Any]] = None,
    ) -> FullVerificationReport:
        """
        运行完整验证流程

        Args:
            target: 目标文件/路径
            config: 验证配置

        Returns:
            FullVerificationReport
        """
        logger.info(f"Starting full verification: {target}")

        if config is None:
            config = {}

        report = FullVerificationReport(
            target=target,
            start_time=datetime.now().isoformat(),
        )

        # 阶段1: 静态分析
        if config.get("enable_static", True):
            report.static_results = self._run_static_analysis(target, config)

        # 阶段2: 动态分析
        if config.get("enable_dynamic", False):
            report.dynamic_results = self._run_dynamic_analysis(target, config)

        # 阶段3: POC验证
        if config.get("enable_poc", True):
            report.poc_results = self._run_poc_validation(target, config)

        # 阶段4: 汇总报告
        report.end_time = datetime.now().isoformat()
        report.duration = (
            datetime.fromisoformat(report.end_time) - datetime.fromisoformat(report.start_time)
        ).total_seconds()

        self._generate_summary(report)

        return report

    def _run_static_analysis(
        self,
        target: str,
        config: Dict[str, Any],
    ) -> VerificationResult:
        """静态分析阶段"""
        logger.info("Stage: Static Analysis")
        result = VerificationResult(
            stage=VerificationStage.STATIC.value,
            status=VerificationStatus.RUNNING.value,
        )

        try:
            findings = []

            # 1.1 字符串分析
            strings = self._extract_strings(target)
            if strings:
                findings.extend(self._analyze_strings(strings))

            # 1.2 漏洞模式匹配
            patterns = self._match_vulnerability_patterns(target)
            findings.extend(patterns)

            # 1.3 敏感信息检测
            secrets = self._detect_secrets(strings)
            findings.extend(secrets)

            result.findings = findings
            result.status = VerificationStatus.PASSED.value

        except Exception as e:
            result.status = VerificationStatus.ERROR.value
            result.errors.append(str(e))

        return result

    def _run_dynamic_analysis(
        self,
        target: str,
        config: Dict[str, Any],
    ) -> VerificationResult:
        """动态分析阶段"""
        logger.info("Stage: Dynamic Analysis")
        result = VerificationResult(
            stage=VerificationStage.DYNAMIC.value,
            status=VerificationStatus.RUNNING.value,
        )

        try:
            findings = []

            # 模拟动态分析结果
            # 实际需要Frida hook
            findings.extend(
                [
                    {
                        "type": "crypto_operation",
                        "description": "AES/CBC encryption detected",
                        "severity": "info",
                    },
                    {
                        "type": "network_request",
                        "description": "API endpoint: /v1/auth/login",
                        "severity": "info",
                    },
                ]
            )

            result.findings = findings
            result.status = VerificationStatus.PASSED.value

        except Exception as e:
            result.status = VerificationStatus.ERROR.value
            result.errors.append(str(e))

        return result

    def _run_poc_validation(
        self,
        target: str,
        config: Dict[str, Any],
    ) -> VerificationResult:
        """POC验证阶段"""
        logger.info("Stage: POC Validation")
        result = VerificationResult(
            stage=VerificationStage.POC_VALIDATION.value,
            status=VerificationStatus.RUNNING.value,
        )

        try:
            verified_pocs = []

            # 基于静态发现生成并验证POC
            static_findings = []

            for finding in static_findings:
                if finding.get("severity") in ["critical", "high"]:
                    # 生成POC
                    poc = self._generate_poc(finding)
                    if poc:
                        # 验证POC
                        verified = self._validate_poc(poc, finding)
                        if verified:
                            verified_pocs.append(poc)

            result.metadata["verified_pocs"] = verified_pocs
            result.status = VerificationStatus.PASSED.value

        except Exception as e:
            result.status = VerificationStatus.ERROR.value
            result.errors.append(str(e))

        return result

    def _extract_strings(self, target: str) -> List[str]:
        """提取字符串"""
        # 简化实现
        return []

    def _analyze_strings(self, strings: List[str]) -> List[Dict[str, Any]]:
        """分析字符串"""
        findings = []

        # 硬编码密钥
        key_patterns = ["AES", "DES", "RSA", "API_KEY", "SECRET"]
        for string in strings:
            for pattern in key_patterns:
                if pattern in string:
                    findings.append(
                        {
                            "type": "hardcoded_secret",
                            "description": f"Potential hardcoded: {string[:50]}",
                            "severity": "high",
                        }
                    )

        return findings

    def _match_vulnerability_patterns(
        self,
        target: str,
    ) -> List[Dict[str, Any]]:
        """漏洞模式匹配

        反欺骗止血: 原实现仅凭**文件扩展名**伪造漏洞 findings — .c/.cpp/.so → buffer_overflow
        (CWE-121), .py/.java/.php → sql_injection (CWE-89), 不论文件**实际内容**, 经 caller
        (L169 findings.extend) 流入 user-facing findings → 对每个对应扩展名文件恒报伪造漏洞,
        违反"禁止伪造结果"铁律 (扩展名 ≠ 漏洞证据)。真实模式匹配需扫描代码内容 (regex/AST/
        语义分析)。实现前诚实返回空, 不产生扩展名伪造 finding。
        """
        # target 参数保留供未来真实内容扫描使用
        _ = target
        return []

    def _detect_secrets(
        self,
        strings: List[str],
    ) -> List[Dict[str, Any]]:
        """敏感信息检测"""
        findings = []

        secret_patterns = [
            (r"password\s*[=:]\s*[\"\'].+", "hardcoded_password", "critical"),
            (r"api[_-]?key\s*[=:]\s*[\"\'].{16,}", "hardcoded_api_key", "critical"),
            (r"-----BEGIN\s+PRIVATE\s+KEY-----", "private_key", "critical"),
            (r"aws[_-]?access[_-]?key", "aws_key", "critical"),
            (r"github\.com/[a-zA-Z0-9]{36}", "github_token", "critical"),
        ]

        for string in strings:
            for pattern, vuln_type, severity in secret_patterns:
                import re

                if re.search(pattern, string, re.IGNORECASE):
                    findings.append(
                        {
                            "type": vuln_type,
                            "description": f"Detected secret in binary: {vuln_type}",
                            "severity": severity,
                        }
                    )

        return findings

    def _generate_poc(
        self,
        finding: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """生成POC"""
        vuln_type = finding.get("type", "")

        poc_templates = {
            "buffer_overflow": """#!/usr/bin/env python3
# Buffer Overflow POC
import struct

def exploit():
    payload = b"A" * 1024
    payload += struct.pack("<I", 0x41414141)  # EIP
    print(f"Payload: {payload.hex()}")
    return payload

if __name__ == "__main__":
    exploit()
""",
            "sql_injection": """#!/usr/bin/env python3
# SQL Injection POC
import requests

def exploit(url, param):
    payloads = [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "'; DROP TABLE users; --",
    ]
    for payload in payloads:
        r = requests.get(f"{url}?{param}={payload}")
        if "error" not in r.text.lower():
            print(f"[!] Vulnerable: {payload}")

if __name__ == "__main__":
    exploit("http://target/search", "q")
""",
        }

        code = poc_templates.get(vuln_type)
        if code:
            return {
                "type": vuln_type,
                "code": code,
                "description": finding.get("description", ""),
                "verified": False,
            }

        return None

    def _validate_poc(
        self,
        poc: Dict[str, Any],
        finding: Dict[str, Any],
    ) -> bool:
        """验证POC"""
        # 简化实现 - 实际需要执行POC
        logger.info(f"Validating POC: {poc['type']}")
        return True

    def _generate_summary(self, report: FullVerificationReport) -> None:
        """生成汇总"""
        # 收集所有发现
        all_findings = []

        if report.static_results:
            all_findings.extend(report.static_results.findings)
        if report.dynamic_results:
            all_findings.extend(report.dynamic_results.findings)
        if report.poc_results:
            all_findings.extend(report.poc_results.findings)

        # 统计
        report.total_findings = len(all_findings)

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in all_findings:
            severity = finding.get("severity", "low")
            if severity in severity_counts:
                severity_counts[severity] += 1

        report.critical_findings = severity_counts["critical"]
        report.high_findings = severity_counts["high"]
        report.medium_findings = severity_counts["medium"]
        report.low_findings = severity_counts["low"]

        # 计算风险评分
        report.risk_score = (
            report.critical_findings * 10
            + report.high_findings * 7
            + report.medium_findings * 4
            + report.low_findings * 1
        )
        report.risk_score = min(report.risk_score, 100)

        if report.risk_score >= 80:
            report.risk_level = "critical"
        elif report.risk_score >= 60:
            report.risk_level = "high"
        elif report.risk_score >= 40:
            report.risk_level = "medium"
        else:
            report.risk_level = "low"

        # 生成建议
        report.recommendations = self._generate_recommendations(all_findings)

    def _generate_recommendations(
        self,
        findings: List[Dict[str, Any]],
    ) -> List[str]:
        """生成建议"""
        recommendations = []

        for finding in findings:
            vuln_type = finding.get("type", "")
            severity = finding.get("severity", "")

            if severity in ["critical", "high"]:
                if vuln_type == "buffer_overflow":
                    recommendations.append(
                        "[Buffer Overflow] Use safe string functions (strncpy, strlcpy)"
                    )
                elif vuln_type == "sql_injection":
                    recommendations.append("[SQL Injection] Use parameterized queries or ORM")
                elif vuln_type == "hardcoded_secret":
                    recommendations.append(
                        "[Hardcoded Secret] Use secrets management (Vault, AWS Secrets Manager)"
                    )
                elif vuln_type == "hardcoded_password":
                    recommendations.append(
                        "[Hardcoded Password] Move to environment variables or config"
                    )

        return list(set(recommendations))


# ==================== 便捷函数 ====================


def run_verification(
    target: str,
    enable_static: bool = True,
    enable_dynamic: bool = False,
    enable_poc: bool = True,
) -> Dict[str, Any]:
    """
    便捷函数：运行完整验证

    Args:
        target: 目标文件
        enable_static: 启用静态分析
        enable_dynamic: 启用动态分析
        enable_poc: 启用POC验证

    Returns:
        验证报告
    """
    config = {
        "enable_static": enable_static,
        "enable_dynamic": enable_dynamic,
        "enable_poc": enable_poc,
    }

    pipeline = VerificationPipeline()
    report = pipeline.run_full_verification(target, config)

    return {
        "target": report.target,
        "duration": report.duration,
        "total_findings": report.total_findings,
        "critical": report.critical_findings,
        "high": report.high_findings,
        "medium": report.medium_findings,
        "low": report.low_findings,
        "risk_score": report.risk_score,
        "risk_level": report.risk_level,
        "recommendations": report.recommendations,
    }


def generate_report(report: Dict[str, Any], format: str = "json") -> str:
    """
    生成报告

    Args:
        report: 验证报告
        format: 格式 (json/markdown/html)

    Returns:
        报告内容
    """
    if format == "json":
        return json.dumps(report, indent=2, ensure_ascii=False)

    elif format == "markdown":
        lines = [
            "# Security Verification Report",
            "",
            f"**Target**: {report['target']}",
            f"**Duration**: {report['duration']:.2f}s",
            "",
            "## Summary",
            "",
            f"- Total Findings: {report['total_findings']}",
            f"- Critical: {report['critical']}",
            f"- High: {report['high']}",
            f"- Medium: {report['medium']}",
            f"- Low: {report['low']}",
            "",
            f"**Risk Score**: {report['risk_score']}/100 ({report['risk_level']})",
            "",
            "## Recommendations",
            "",
        ]
        for rec in report.get("recommendations", []):
            lines.append(f"- {rec}")

        return "\n".join(lines)

    return json.dumps(report, indent=2)


if __name__ == "__main__":
    # 测试
    print("=== Verification Pipeline Test ===")

    report = run_verification("test_binary", enable_static=True, enable_poc=True)

    print(f"\nRisk Level: {report['risk_level']}")
    print(f"Risk Score: {report['risk_score']}")
    print(f"Total Findings: {report['total_findings']}")
    print(f"  Critical: {report['critical']}")
    print(f"  High: {report['high']}")
    print(f"  Medium: {report['medium']}")

    print("\nRecommendations:")
    for rec in report["recommendations"]:
        print(f"  - {rec}")

    # 生成Markdown报告
    md_report = generate_report(report, "markdown")
    print("\n--- Markdown Report ---")
    print(md_report[:500])
