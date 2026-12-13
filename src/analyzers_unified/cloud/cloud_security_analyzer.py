"""
云原生安全分析引擎
==================

专业级云原生环境安全分析能力。

功能:
- 容器安全分析
- Kubernetes安全审计
- 云配置检测
- 无服务器函数分析
- 供应链安全
"""

import base64
import hashlib
import json
import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


class CloudProvider(Enum):
    """云服务商"""

    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    KUBERNETES = "kubernetes"
    DOCKER = "docker"


@dataclass
class ContainerFinding:
    """容器发现"""

    title: str
    description: str
    severity: Severity
    resource: str
    remediation: str


@dataclass
class K8sFinding:
    """K8s发现"""

    rule: str
    namespace: str
    resource_kind: str
    resource_name: str
    severity: Severity
    details: Dict


class DockerImageAnalyzer:
    """Docker镜像分析器"""

    # 危险指令模式
    DANGEROUS_INSTRUCTIONS = {
        "RUN curl": "Network download in build",
        "RUN wget": "Network download in build",
        "RUN pip install": "Python dependency installation",
        "RUN npm install": "Node dependency installation",
        "ADD .": "Copying all files",
        "COPY .": "Copying all files",
        "USER root": "Running as root",
        "ENTRYPOINT": "Custom entrypoint",
    }

    # 敏感路径
    SENSITIVE_PATHS = [
        "/etc/shadow",
        "/etc/passwd",
        "/root/.ssh",
        "/home/*/.ssh",
        "id_rsa",
        "id_dsa",
        ".env",
        ".aws/credentials",
    ]

    def analyze_dockerfile(self, dockerfile_content: str) -> List[ContainerFinding]:
        """分析Dockerfile"""
        findings = []
        lines = dockerfile_content.split("\\n")

        for line in lines:
            line = line.strip()

            # 检查危险指令
            for pattern, description in self.DANGEROUS_INSTRUCTIONS.items():
                if pattern in line.upper():
                    findings.append(
                        ContainerFinding(
                            title=f"Dangerous instruction: {pattern}",
                            description=description,
                            severity=self._assess_severity(pattern),
                            resource="Dockerfile",
                            remediation=self._get_remediation(pattern),
                        )
                    )

            # 检查敏感路径
            for path in self.SENSITIVE_PATHS:
                if path in line:
                    findings.append(
                        ContainerFinding(
                            title="Sensitive path exposure",
                            description=f"Exposing {path}",
                            severity=Severity.HIGH,
                            resource="Dockerfile",
                            remediation=f"Remove {path} from image",
                        )
                    )

        return findings

    def _assess_severity(self, instruction: str) -> Severity:
        """评估严重性"""
        if instruction in ["USER root", "RUN curl"]:
            return Severity.HIGH
        return Severity.MEDIUM

    def _get_remediation(self, instruction: str) -> str:
        """获取修复建议"""
        remediations = {
            "RUN curl": "Use multi-stage builds to keep images small",
            "USER root": "Create and use non-root user",
            "ADD .": "Use .dockerignore and specific COPY commands",
        }
        return remediations.get(instruction, "Review necessity")


class KubernetesSecurityAnalyzer:
    """Kubernetes安全分析器"""

    # K8s安全规则
    SECURITY_RULES = {
        "privileged_container": {
            "severity": Severity.CRITICAL,
            "description": "Privileged container can access host resources",
            "check": lambda spec: spec.get("securityContext", {}).get("privileged", False),
        },
        "run_as_root": {
            "severity": Severity.HIGH,
            "description": "Container running as root",
            "check": lambda spec: spec.get("securityContext", {}).get("runAsUser", 1) == 0,
        },
        "host_network": {
            "severity": Severity.HIGH,
            "description": "Using host network",
            "check": lambda spec: spec.get("hostNetwork", False),
        },
        "host_pid": {
            "severity": Severity.MEDIUM,
            "description": "Using host PID namespace",
            "check": lambda spec: spec.get("hostPID", False),
        },
        "host_ipc": {
            "severity": Severity.MEDIUM,
            "description": "Using host IPC namespace",
            "check": lambda spec: spec.get("hostIPC", False),
        },
        "capabilities": {
            "severity": Severity.HIGH,
            "description": "Dangerous capabilities added",
            "check": lambda spec: bool(
                spec.get("securityContext", {}).get("capabilities", {}).get("add")
            ),
        },
        "seccomp_unconfined": {
            "severity": Severity.MEDIUM,
            "description": "Seccomp profile unconfined",
            "check": lambda spec: (
                spec.get("securityContext", {}).get("seccompProfile", {}).get("type")
                == "Unconfined"
            ),
        },
        "no_resource_limits": {
            "severity": Severity.LOW,
            "description": "No resource limits set",
            "check": lambda spec: not spec.get("resources"),
        },
    }

    def analyze_manifest(self, manifest: Dict) -> List[K8sFinding]:
        """分析K8s清单"""
        findings = []

        # 获取资源类型
        kind = manifest.get("kind", "")
        metadata = manifest.get("metadata", {})
        spec = manifest.get("spec", {})

        namespace = metadata.get("namespace", "default")
        name = metadata.get("name", "unknown")

        # 检查容器
        containers = spec.get("containers", [])
        init_containers = spec.get("initContainers", [])

        for container in containers + init_containers:
            container_name = container.get("name", "unknown")

            # 应用规则
            for rule_name, rule in self.SECURITY_RULES.items():
                try:
                    if rule["check"](container):
                        findings.append(
                            K8sFinding(
                                rule=rule_name,
                                namespace=namespace,
                                resource_kind=kind,
                                resource_name=f"{name}/{container_name}",
                                severity=rule["severity"],
                                details={
                                    "description": rule["description"],
                                    "container": container_name,
                                },
                            )
                        )
                except Exception:
                    pass

        return findings

    def check_rbac(self, rbac_manifest: Dict) -> List[K8sFinding]:
        """检查RBAC配置"""
        findings = []

        kind = rbac_manifest.get("kind", "")
        metadata = rbac_manifest.get("metadata", {})
        rules = rbac_manifest.get("rules", [])

        # 检查过度权限
        for rule in rules:
            # 检查所有资源访问
            if "*" in rule.get("resources", []):
                findings.append(
                    K8sFinding(
                        rule="wildcard_resources",
                        namespace=metadata.get("namespace", "default"),
                        resource_kind=kind,
                        resource_name=metadata.get("name", "unknown"),
                        severity=Severity.HIGH,
                        details={"description": "Rule allows access to all resources"},
                    )
                )

            # 检查所有动词
            if "*" in rule.get("verbs", []):
                findings.append(
                    K8sFinding(
                        rule="wildcard_verbs",
                        namespace=metadata.get("namespace", "default"),
                        resource_kind=kind,
                        resource_name=metadata.get("name", "unknown"),
                        severity=Severity.HIGH,
                        details={"description": "Rule allows all verbs"},
                    )
                )

        return findings


class CloudConfigAnalyzer:
    """云配置分析器"""

    # AWS安全规则
    AWS_RULES = {
        "s3_public": {
            "severity": Severity.CRITICAL,
            "description": "S3 bucket is publicly accessible",
        },
        "iam_wildcard": {
            "severity": Severity.HIGH,
            "description": "IAM policy with wildcard principal",
        },
        "security_group_open": {
            "severity": Severity.HIGH,
            "description": "Security group allows open access",
        },
        "lambda_public": {
            "severity": Severity.CRITICAL,
            "description": "Lambda function is publicly accessible",
        },
        "encryption_disabled": {"severity": Severity.HIGH, "description": "Encryption is disabled"},
    }

    def analyze_terraform(self, tf_content: str) -> List[ContainerFinding]:
        """分析Terraform配置"""
        findings = []

        # 简单模式匹配
        if 'acl = "public-read"' in tf_content or 'acl = "public"' in tf_content:
            findings.append(
                ContainerFinding(
                    title="S3 Public Access",
                    description="S3 bucket is configured with public access",
                    severity=Severity.CRITICAL,
                    resource="Terraform",
                    remediation="Remove public ACL or use bucket policy",
                )
            )

        if "0.0.0.0/0" in tf_content and "cidr_blocks" in tf_content:
            findings.append(
                ContainerFinding(
                    title="Open Security Group",
                    description="Security group allows access from anywhere",
                    severity=Severity.HIGH,
                    resource="Terraform",
                    remediation="Restrict CIDR blocks to specific IPs",
                )
            )

        if '"*": "*"' in tf_content:
            findings.append(
                ContainerFinding(
                    title="Wildcard IAM Policy",
                    description="IAM policy allows all actions",
                    severity=Severity.CRITICAL,
                    resource="Terraform",
                    remediation="Use least privilege principle",
                )
            )

        return findings

    def analyze_cloudformation(self, cf_template: Dict) -> List[ContainerFinding]:
        """分析CloudFormation模板"""
        findings = []

        resources = cf_template.get("Resources", {})

        for resource_name, resource in resources.items():
            resource_type = resource.get("Type", "")

            # 检查S3桶
            if "AWS::S3::Bucket" in resource_type:
                props = resource.get("Properties", {})
                if props.get("PublicAccessBlockConfiguration", {}).get("BlockPublicAcls") is False:
                    findings.append(
                        ContainerFinding(
                            title="S3 Public Access Not Blocked",
                            description=f"Bucket {resource_name} doesn't block public access",
                            severity=Severity.CRITICAL,
                            resource=resource_name,
                            remediation="Enable public access blocks",
                        )
                    )

        return findings


class ServerlessSecurityAnalyzer:
    """无服务器安全分析器"""

    def analyze_lambda(self, lambda_config: Dict) -> List[ContainerFinding]:
        """分析Lambda函数"""
        findings = []

        # 检查环境变量中的敏感信息
        env = lambda_config.get("Environment", {}).get("Variables", {})

        sensitive_patterns = ["password", "secret", "key", "token", "api_key"]

        for key, value in env.items():
            if any(pattern in key.lower() for pattern in sensitive_patterns):
                findings.append(
                    ContainerFinding(
                        title="Sensitive environment variable",
                        description=f"Environment variable {key} may contain sensitive data",
                        severity=Severity.HIGH,
                        resource=lambda_config.get("FunctionName", "unknown"),
                        remediation="Use AWS Secrets Manager or Parameter Store",
                    )
                )

        # 检查运行角色
        role = lambda_config.get("Role", "")
        if "admin" in role.lower() or "root" in role.lower():
            findings.append(
                ContainerFinding(
                    title="Overprivileged Lambda role",
                    description="Lambda function has admin/root privileges",
                    severity=Severity.CRITICAL,
                    resource=lambda_config.get("FunctionName", "unknown"),
                    remediation="Use least privilege IAM role",
                )
            )

        return findings


class CloudNativeSecurityScanner:
    """云原生安全扫描器"""

    def __init__(self) -> None:
        self.docker_analyzer = DockerImageAnalyzer()
        self.k8s_analyzer = KubernetesSecurityAnalyzer()
        self.cloud_analyzer = CloudConfigAnalyzer()
        self.serverless_analyzer = ServerlessSecurityAnalyzer()

    def scan_dockerfile(self, content: str) -> Dict:
        """扫描Dockerfile"""
        findings = self.docker_analyzer.analyze_dockerfile(content)

        return {
            "scanner": "dockerfile",
            "findings": [
                {
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "remediation": f.remediation,
                }
                for f in findings
            ],
            "risk_score": self._calculate_risk_score(findings),
        }

    def scan_kubernetes(self, manifest: Dict) -> Dict:
        """扫描Kubernetes清单"""
        findings = self.k8s_analyzer.analyze_manifest(manifest)

        return {
            "scanner": "kubernetes",
            "findings": [
                {
                    "rule": f.rule,
                    "namespace": f.namespace,
                    "resource": f"{f.resource_kind}/{f.resource_name}",
                    "severity": f.severity.value,
                    "description": f.details.get("description", ""),
                }
                for f in findings
            ],
            "risk_score": self._calculate_k8s_risk_score(findings),
        }

    def scan_terraform(self, content: str) -> Dict:
        """扫描Terraform"""
        findings = self.cloud_analyzer.analyze_terraform(content)

        return {
            "scanner": "terraform",
            "findings": [
                {
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "remediation": f.remediation,
                }
                for f in findings
            ],
            "risk_score": self._calculate_risk_score(findings),
        }

    def _calculate_risk_score(self, findings: List[ContainerFinding]) -> float:
        """计算风险评分"""
        weights = {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }

        score = sum(weights.get(f.severity, 0) for f in findings)
        return min(100, score)

    def _calculate_k8s_risk_score(self, findings: List[K8sFinding]) -> float:
        """计算K8s风险评分"""
        weights = {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }

        score = sum(weights.get(f.severity, 0) for f in findings)
        return min(100, score)


# 便捷函数
def scan_dockerfile(content: str) -> Dict:
    """便捷函数: 扫描Dockerfile"""
    scanner = CloudNativeSecurityScanner()
    return scanner.scan_dockerfile(content)


def scan_kubernetes_manifest(manifest: Dict) -> Dict:
    """便捷函数: 扫描K8s清单"""
    scanner = CloudNativeSecurityScanner()
    return scanner.scan_kubernetes(manifest)


def scan_terraform(content: str) -> Dict:
    """便捷函数: 扫描Terraform"""
    scanner = CloudNativeSecurityScanner()
    return scanner.scan_terraform(content)


__all__ = [
    "CloudProvider",
    "Severity",
    "ContainerFinding",
    "K8sFinding",
    "DockerImageAnalyzer",
    "KubernetesSecurityAnalyzer",
    "CloudConfigAnalyzer",
    "ServerlessSecurityAnalyzer",
    "CloudNativeSecurityScanner",
    "scan_dockerfile",
    "scan_kubernetes_manifest",
    "scan_terraform",
]
