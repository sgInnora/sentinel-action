"""
Container Image Scanner — 容器镜像扫描增强
============================================

对标: Snyk Container, Trivy, Grype
目标: 增强容器镜像安全扫描
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


logger = logging.getLogger(__name__)


class ContainerSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IssueType(StrEnum):
    VULNERABILITY = "vulnerability"
    MISCONFIGURATION = "misconfiguration"
    SECRET = "secret"
    BAD_PRACTICE = "bad_practice"
    EXPOSED_PORT = "exposed_port"
    PRIVILEGE = "privilege"
    BASE_IMAGE = "base_image"


@dataclass
class ContainerFinding:
    issue_type: IssueType
    severity: ContainerSeverity
    title: str
    description: str
    cve_id: str = ""
    cwe_id: str = ""
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    file: str = ""
    line: int = 0
    remediation: str = ""


class ContainerImageScanner:
    """容器镜像扫描器"""

    DOCKERFILE_PATTERNS = [
        (
            r"FROM\s+\S+:(?:latest|edge|beta|alpha)\b",
            IssueType.BASE_IMAGE,
            ContainerSeverity.HIGH,
            "CWE-1104",
            "Use of mutable tag (latest)",
            "Use specific version tag instead of latest",
        ),
        (
            r"FROM\s+\S+\s*$",
            IssueType.BASE_IMAGE,
            ContainerSeverity.MEDIUM,
            "CWE-1104",
            "Missing image tag",
            "Always specify a version tag",
        ),
        (
            r"USER\s+root\b",
            IssueType.PRIVILEGE,
            ContainerSeverity.HIGH,
            "CWE-250",
            "Running as root user",
            "Create and use a non-root user",
        ),
        (
            r"--privileged\b",
            IssueType.PRIVILEGE,
            ContainerSeverity.CRITICAL,
            "CWE-250",
            "Privileged mode enabled",
            "Avoid --privileged, use specific capabilities",
        ),
        (
            r"EXPOSE\s+22\b",
            IssueType.EXPOSED_PORT,
            ContainerSeverity.MEDIUM,
            "CWE-200",
            "SSH port exposed",
            "Avoid exposing SSH in containers",
        ),
        (
            r"EXPOSE\s+2375\b",
            IssueType.EXPOSED_PORT,
            ContainerSeverity.CRITICAL,
            "CWE-284",
            "Docker daemon port exposed",
            "Never expose Docker daemon port 2375",
        ),
        (
            r"ADD\s+https?://",
            IssueType.BAD_PRACTICE,
            ContainerSeverity.LOW,
            "CWE-494",
            "Remote URL in ADD",
            "Use COPY instead of ADD for local files",
        ),
        (
            r"ENV\s+(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY)\s*=\s*\S+",
            IssueType.SECRET,
            ContainerSeverity.CRITICAL,
            "CWE-798",
            "Hardcoded secret in ENV",
            "Use secrets management (Docker secrets, Vault)",
        ),
        (
            r"ARG\s+(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY)\s*=\s*\S+",
            IssueType.SECRET,
            ContainerSeverity.HIGH,
            "CWE-798",
            "Hardcoded secret in ARG",
            "Use build-time secrets or multi-stage builds",
        ),
        (
            r"COPY\s+\.\s+/",
            IssueType.BAD_PRACTICE,
            ContainerSeverity.MEDIUM,
            "CWE-200",
            "Copy entire context",
            "Use .dockerignore and copy specific files",
        ),
        (
            r"RUN\s+chmod\s+777\b",
            IssueType.MISCONFIGURATION,
            ContainerSeverity.HIGH,
            "CWE-732",
            "World-writable permissions",
            "Use least privilege permissions (e.g., 755)",
        ),
        (
            r"RUN\s+curl\s+.*\|\s*sh",
            IssueType.MISCONFIGURATION,
            ContainerSeverity.CRITICAL,
            "CWE-78",
            "Pipe to shell execution",
            "Download, verify checksum, then execute",
        ),
    ]

    VULNERABLE_PACKAGES = {
        "openssl": {"cves": ["CVE-2023-0286", "CVE-2022-2274"], "fixed": "1.1.1t"},
        "curl": {"cves": ["CVE-2023-38545", "CVE-2023-38546"], "fixed": "8.4.0"},
        "nginx": {"cves": ["CVE-2023-44487"], "fixed": "1.25.3"},
        "python": {"cves": ["CVE-2023-40219"], "fixed": "3.11.7"},
        "bash": {"cves": ["CVE-2023-22491"], "fixed": "5.2.15"},
        "log4j": {"cves": ["CVE-2021-44228"], "fixed": "2.17.1"},
        "spring": {"cves": ["CVE-2022-22965"], "fixed": "5.3.18"},
        "node": {"cves": ["CVE-2023-32002"], "fixed": "20.10.0"},
    }

    SECRET_PATTERNS = [
        (r"(?:AKIA|ASIA)[0-9A-Z]{16}", "AWS Access Key"),
        (r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", "Private Key"),
        (r"ghp_[a-zA-Z0-9]{36}", "GitHub Token"),
        (r"sk-[a-zA-Z0-9]{48}", "OpenAI API Key"),
        (r"xox[baprs]-[a-zA-Z0-9-]+", "Slack Token"),
    ]

    def __init__(self) -> None:
        self.findings: list[ContainerFinding] = []

    def scan_dockerfile(self, file_path: str, content: str) -> list[ContainerFinding]:
        """扫描Dockerfile"""
        self.findings = []
        lines = content.splitlines()

        for pattern, issue_type, severity, cwe, title, remediation in self.DOCKERFILE_PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ContainerFinding(
                        issue_type=issue_type,
                        severity=severity,
                        title=title,
                        description=f"{title}: {line_content[:100]}",
                        cwe_id=cwe,
                        file=file_path,
                        line=line_num,
                        remediation=remediation,
                    )
                )

        for pattern, secret_name in self.SECRET_PATTERNS:
            for match in re.finditer(pattern, content):
                line_num = content[: match.start()].count("\n") + 1
                self.findings.append(
                    ContainerFinding(
                        issue_type=IssueType.SECRET,
                        severity=ContainerSeverity.CRITICAL,
                        title=f"Hardcoded {secret_name}",
                        description=f"Potential {secret_name} found in Dockerfile",
                        cwe_id="CWE-798",
                        file=file_path,
                        line=line_num,
                        remediation=f"Remove {secret_name} and use secrets management",
                    )
                )

        return self.findings

    def scan_package_list(self, packages: list[dict]) -> list[ContainerFinding]:
        """扫描包列表"""
        results = []
        for pkg in packages:
            name = pkg.get("name", "").lower()
            version = pkg.get("version", "")
            if name in self.VULNERABLE_PACKAGES:
                vuln = self.VULNERABLE_PACKAGES[name]
                for cve in vuln["cves"]:
                    results.append(
                        ContainerFinding(
                            issue_type=IssueType.VULNERABILITY,
                            severity=ContainerSeverity.HIGH,
                            title=f"Vulnerable package: {name}",
                            description=f"{name} {version} has known vulnerability {cve}",
                            cve_id=cve,
                            package=name,
                            version=version,
                            fixed_version=vuln["fixed"],
                            remediation=f"Upgrade {name} to {vuln['fixed']} or later",
                        )
                    )
        self.findings.extend(results)
        return results

    def generate_sbom(self, packages: list[dict]) -> dict:
        """生成CycloneDX SBOM"""
        components = []
        for pkg in packages:
            components.append(
                {
                    "type": "library",
                    "name": pkg.get("name", ""),
                    "version": pkg.get("version", ""),
                    "purl": f"pkg:{pkg.get('ecosystem', 'generic')}/{pkg.get('name', '')}@{pkg.get('version', '')}",
                }
            )
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(UTC).isoformat(),
                "tools": [{"vendor": "Innora", "name": "Sentinel", "version": "0.8.0"}],
            },
            "components": components,
        }

    def to_dict_list(self) -> list[dict]:
        return [
            {
                "issue_type": f.issue_type.value,
                "severity": f.severity.value,
                "title": f.title,
                "description": f.description,
                "cve_id": f.cve_id,
                "cwe_id": f.cwe_id,
                "package": f.package,
                "version": f.version,
                "fixed_version": f.fixed_version,
                "file": f.file,
                "line": f.line,
                "remediation": f.remediation,
            }
            for f in self.findings
        ]

    def summary(self) -> dict:
        by_severity = {s.value: 0 for s in ContainerSeverity}
        by_type = {t.value: 0 for t in IssueType}
        for f in self.findings:
            by_severity[f.severity.value] += 1
            by_type[f.issue_type.value] += 1
        return {
            "total_findings": len(self.findings),
            "by_severity": by_severity,
            "by_type": by_type,
            "scanned_at": datetime.now(UTC).isoformat(),
        }
