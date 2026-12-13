"""
云原生安全分析引擎
=================

专业级容器/Kubernetes安全分析能力。

功能:
- 容器镜像安全扫描
- Kubernetes配置审计
- 云元数据API检测
- 供应链安全分析
"""

import base64
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


@dataclass
class Vulnerability:
    """漏洞"""

    id: str
    severity: Severity
    package: str
    version: str
    fixed_version: str
    description: str
    cve: str


@dataclass
class SecurityFinding:
    """安全发现"""

    category: str
    severity: Severity
    title: str
    description: str
    resource: str
    remediation: str


class ContainerImageScanner:
    """容器镜像扫描器"""

    # 已知漏洞数据库（简化）
    KNOWN_VULNERABILITIES = {
        "openssl": {
            "1.0.2": ["CVE-2021-3711", "CVE-2021-3712"],
            "1.1.1": ["CVE-2021-3711"],
            "3.0.0": ["CVE-2022-0778"],
        },
        "curl": {"7.68.0": ["CVE-2021-22897"], "7.74.0": ["CVE-2021-22876"]},
        "nginx": {"1.14": ["CVE-2021-23017"], "1.16": ["CVE-2021-23017"]},
        "python": {
            "3.8": ["CVE-2021-28861"],
            "3.9": ["CVE-2021-28861"],
            "3.10": ["CVE-2021-28861"],
        },
        "node": {"14": ["CVE-2021-22897"], "16": ["CVE-2021-22876"]},
    }

    # 不安全配置模式
    INSECURE_PATTERNS = {
        "root_user": r"USER\s+root",
        "no_healthcheck": r"HEALTHCHECK\s+NONE",
        "privileged": r"--privileged",
        "insecure_registries": r"INSECURE_REGISTRY",
        "latest_tag": r":latest",
        "exposed_ssh": r"-p\s+22:22",
        "cap_add_all": r"--cap-add\s+ALL",
        "empty_password": r"PASSWORD\s*=\s*[\"']?[\"']?",
    }

    def scan_dockerfile(self, dockerfile_content: str) -> List[SecurityFinding]:
        """扫描Dockerfile"""
        findings = []

        # 检查不安全模式
        for pattern_name, pattern in self.INSECURE_PATTERNS.items():
            if re.search(pattern, dockerfile_content, re.IGNORECASE):
                findings.append(
                    SecurityFinding(
                        category="insecure_configuration",
                        severity=self._get_severity(pattern_name),
                        title=f"Insecure pattern: {pattern_name}",
                        description=f"Found insecure pattern: {pattern_name}",
                        resource="Dockerfile",
                        remediation=self._get_remediation(pattern_name),
                    )
                )

        # 检查基础镜像
        base_images = re.findall(r"FROM\s+([^\s]+)", dockerfile_content)
        for img in base_images:
            if ":latest" in img:
                findings.append(
                    SecurityFinding(
                        category="outdated_base",
                        severity=Severity.MEDIUM,
                        title="Using :latest tag",
                        description=f"Base image {img} uses :latest tag",
                        resource=img,
                        remediation="Pin to specific version tag",
                    )
                )

        return findings

    def scan_layers(self, layer_data: List[Dict]) -> List[SecurityFinding]:
        """扫描镜像层"""
        findings = []

        for layer in layer_data:
            # 检查敏感文件
            sensitive_files = ["/etc/shadow", "/etc/passwd", "/.ssh", "/.aws"]

            for sf in sensitive_files:
                if sf in layer.get("files", []):
                    findings.append(
                        SecurityFinding(
                            category="sensitive_data",
                            severity=Severity.HIGH,
                            title=f"Sensitive file in layer: {sf}",
                            description=f"Layer contains sensitive file: {sf}",
                            resource=layer.get("id", "unknown"),
                            remediation=f"Remove {sf} from image",
                        )
                    )

        return findings

    def _get_severity(self, pattern_name: str) -> Severity:
        """获取严重性"""
        critical_patterns = ["privileged", "cap_add_all", "empty_password"]
        high_patterns = ["root_user", "exposed_ssh"]
        medium_patterns = ["no_healthcheck", "latest_tag"]

        if pattern_name in critical_patterns:
            return Severity.CRITICAL
        if pattern_name in high_patterns:
            return Severity.HIGH
        if pattern_name in medium_patterns:
            return Severity.MEDIUM
        return Severity.LOW

    def _get_remediation(self, pattern_name: str) -> str:
        """获取修复建议"""
        remediations = {
            "root_user": "Create and use a non-root user",
            "no_healthcheck": "Add HEALTHCHECK instruction",
            "privileged": "Remove --privileged flag",
            "latest_tag": "Pin to specific version tag",
            "exposed_ssh": "Do not expose SSH port",
            "cap_add_all": "Use specific capabilities only",
            "empty_password": "Set strong passwords",
        }
        return remediations.get(pattern_name, "Review and fix configuration")


class KubernetesAuditor:
    """Kubernetes审计器"""

    # Kubernetes安全策略
    K8S_SECURITY_POLICIES = {
        "pod_security": {
            "privileged": "Disallow privileged containers",
            "allowPrivilegeEscalation": "Disallow privilege escalation",
            "runAsNonRoot": "Require non-root user",
            "readOnlyRootFilesystem": "Require read-only root filesystem",
        },
        "network_policy": {
            "egress": "Define network policies",
            "ingress": "Define ingress policies",
        },
        "rbac": {
            "cluster-admin": "Avoid cluster-admin bindings",
            "default_namespace": "Avoid default namespace usage",
        },
    }

    # 不安全配置
    K8S_VULNERABLE_CONFIGS = {
        "containers[].securityContext.privileged": True,
        "containers[].securityContext.allowPrivilegeEscalation": True,
        "containers[].securityContext.runAsUser": 0,
        "spec.containers[].hostNetwork": True,
        "spec.containers[].hostPID": True,
        "spec.containers[].hostIPC": True,
    }

    def audit_manifest(self, manifest: Dict) -> List[SecurityFinding]:
        """审计Kubernetes清单"""
        findings = []

        # 检查Pod安全上下文
        pod_spec = manifest.get("spec", {})
        security_context = pod_spec.get("securityContext", {})

        if security_context.get("privileged"):
            findings.append(
                SecurityFinding(
                    category="pod_security",
                    severity=Severity.CRITICAL,
                    title="Privileged container",
                    description="Container is running in privileged mode",
                    resource="spec.securityContext.privileged",
                    remediation="Set securityContext.privileged to false",
                )
            )

        if security_context.get("allowPrivilegeEscalation"):
            findings.append(
                SecurityFinding(
                    category="pod_security",
                    severity=Severity.HIGH,
                    title="Privilege escalation allowed",
                    description="Container allows privilege escalation",
                    resource="spec.securityContext.allowPrivilegeEscalation",
                    remediation="Set to false",
                )
            )

        # 检查容器配置
        containers = pod_spec.get("containers", [])
        for i, container in enumerate(containers):
            # 检查主机命名空间
            if container.get("hostNetwork"):
                findings.append(
                    SecurityFinding(
                        category="pod_security",
                        severity=Severity.CRITICAL,
                        title="Host network enabled",
                        description=f"Container {i} uses host network",
                        resource=f"containers[{i}].hostNetwork",
                        remediation="Disable hostNetwork",
                    )
                )

            if container.get("hostPID"):
                findings.append(
                    SecurityFinding(
                        category="pod_security",
                        severity=Severity.HIGH,
                        title="Host PID enabled",
                        description=f"Container {i} shares host PID namespace",
                        resource=f"containers[{i}].hostPID",
                        remediation="Disable hostPID",
                    )
                )

            # 检查容器镜像
            image = container.get("image", "")
            if ":latest" in image or ":" not in image:
                findings.append(
                    SecurityFinding(
                        category="image_security",
                        severity=Severity.MEDIUM,
                        title="Unpinned image tag",
                        description=f"Image {image} uses unpinned tag",
                        resource=f"containers[{i}].image",
                        remediation="Pin to specific SHA or version",
                    )
                )

            # 检查资源限制
            resources = container.get("resources", {})
            if not resources.get("limits"):
                findings.append(
                    SecurityFinding(
                        category="resource_limits",
                        severity=Severity.LOW,
                        title="No resource limits",
                        description=f"Container {i} has no resource limits",
                        resource=f"containers[{i}].resources",
                        remediation="Set CPU and memory limits",
                    )
                )

        return findings

    def check_rbac(self, rbac_manifest: Dict) -> List[SecurityFinding]:
        """检查RBAC配置"""
        findings = []

        # 检查ClusterRoleBinding
        cluster_role_bindings = rbac_manifest.get("clusterRoleBindings", [])

        for binding in cluster_role_bindings:
            role_ref = binding.get("roleRef", {})
            subjects = binding.get("subjects", [])

            # 检查cluster-admin
            if role_ref.get("name") == "cluster-admin":
                for subject in subjects:
                    if subject.get("kind") == "User":
                        findings.append(
                            SecurityFinding(
                                category="rbac",
                                severity=Severity.HIGH,
                                title="cluster-admin binding",
                                description=f"User {subject.get('name')} has cluster-admin",
                                resource=f"ClusterRoleBinding/{binding.get('name')}",
                                remediation="Use least-privilege principle",
                            )
                        )

        return findings


class CloudMetadataDetector:
    """云元数据API检测器"""

    # 云元数据端点
    METADATA_ENDPOINTS = {
        "aws": "169.254.169.254",
        "gcp": "metadata.google.internal",
        "azure": "169.254.169.254",
        "aliyun": "100.100.100.200",
    }

    # SSRF有效载荷
    SSRF_PAYLOADS = [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/metadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
    ]

    def detect_metadata_access(self, requests: List[Dict]) -> List[SecurityFinding]:
        """检测元数据API访问"""
        findings = []

        for req in requests:
            url = req.get("url", "")
            for cloud, endpoint in self.METADATA_ENDPOINTS.items():
                if endpoint in url:
                    findings.append(
                        SecurityFinding(
                            category="cloud_metadata",
                            severity=Severity.CRITICAL,
                            title=f"Cloud metadata access ({cloud})",
                            description=f"Request to cloud metadata endpoint: {url}",
                            resource=req.get("source", "unknown"),
                            remediation="Block metadata endpoint access from containers",
                        )
                    )

        return findings

    def generate_detection_rules(self) -> List[str]:
        """生成检测规则"""
        rules = []

        for cloud, endpoint in self.METADATA_ENDPOINTS.items():
            rules.append(f"# {cloud} metadata endpoint")
            rules.append(f'alert tcp any any -> {endpoint} 80 (msg:"{cloud} metadata access");')

        return rules


class SupplyChainAnalyzer:
    """供应链安全分析器"""

    # 恶意包模式
    MALICIOUS_PATTERNS = {
        "typosquatting": ["python-dateutil", "pythom-dateutil", "requests", "reqests", "requasts"],
        "dependency_confusion": ["@internal/", "@private/"],
        "known_malicious": ["eslint-scope", "event-stream", "flatmap-stream"],
    }

    def analyze_dependencies(self, dependencies: List[Dict]) -> List[SecurityFinding]:
        """分析依赖项"""
        findings = []

        for dep in dependencies:
            name = dep.get("name", "")
            version = dep.get("version", "")

            # 检查typosquatting
            for pattern in self.MALICIOUS_PATTERNS["typosquatting"]:
                if pattern in name:
                    findings.append(
                        SecurityFinding(
                            category="supply_chain",
                            severity=Severity.HIGH,
                            title="Potential typosquatting",
                            description=f"Package {name} may be typosquatting",
                            resource=f"{name}@{version}",
                            remediation="Verify package authenticity",
                        )
                    )

            # 检查依赖混淆
            for pattern in self.MALICIOUS_PATTERNS["dependency_confusion"]:
                if pattern in name:
                    findings.append(
                        SecurityFinding(
                            category="supply_chain",
                            severity=Severity.CRITICAL,
                            title="Dependency confusion",
                            description=f"Package {name} may be dependency confusion",
                            resource=f"{name}@{version}",
                            remediation="Use scoped packages from trusted registries",
                        )
                    )

        return findings


class CloudNativeSecurityAnalyzer:
    """云原生安全分析器"""

    def __init__(self) -> None:
        self.image_scanner = ContainerImageScanner()
        self.k8s_auditor = KubernetesAuditor()
        self.metadata_detector = CloudMetadataDetector()
        self.supply_chain = SupplyChainAnalyzer()

    def analyze_dockerfile(self, dockerfile: str) -> Dict:
        """分析Dockerfile"""
        findings = self.image_scanner.scan_dockerfile(dockerfile)

        return {
            "type": "dockerfile",
            "findings": [self._finding_to_dict(f) for f in findings],
            "risk_score": self._calculate_risk_score(findings),
        }

    def analyze_k8s_manifest(self, manifest: Dict) -> Dict:
        """分析Kubernetes清单"""
        findings = self.k8s_auditor.audit_manifest(manifest)

        return {
            "type": "kubernetes",
            "findings": [self._finding_to_dict(f) for f in findings],
            "risk_score": self._calculate_risk_score(findings),
        }

    def analyze_network_requests(self, requests: List[Dict]) -> Dict:
        """分析网络请求"""
        findings = self.metadata_detector.detect_metadata_access(requests)

        return {
            "type": "cloud_metadata",
            "findings": [self._finding_to_dict(f) for f in findings],
            "risk_score": self._calculate_risk_score(findings),
        }

    def analyze_dependencies(self, dependencies: List[Dict]) -> Dict:
        """分析依赖"""
        findings = self.supply_chain.analyze_dependencies(dependencies)

        return {
            "type": "supply_chain",
            "findings": [self._finding_to_dict(f) for f in findings],
            "risk_score": self._calculate_risk_score(findings),
        }

    def _finding_to_dict(self, finding: SecurityFinding) -> Dict:
        """转换发现为字典"""
        return {
            "category": finding.category,
            "severity": finding.severity.value,
            "title": finding.title,
            "description": finding.description,
            "resource": finding.resource,
            "remediation": finding.remediation,
        }

    def _calculate_risk_score(self, findings: List[SecurityFinding]) -> float:
        """计算风险评分"""
        severity_weights = {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }

        return sum(severity_weights.get(f.severity, 0) for f in findings)


# 便捷函数
def analyze_dockerfile(dockerfile: str) -> Dict:
    """便捷函数: 分析Dockerfile"""
    analyzer = CloudNativeSecurityAnalyzer()
    return analyzer.analyze_dockerfile(dockerfile)


def audit_k8s_manifest(manifest: Dict) -> Dict:
    """便捷函数: 审计Kubernetes清单"""
    analyzer = CloudNativeSecurityAnalyzer()
    return analyzer.analyze_k8s_manifest(manifest)


__all__ = [
    "Severity",
    "Vulnerability",
    "SecurityFinding",
    "ContainerImageScanner",
    "KubernetesAuditor",
    "CloudMetadataDetector",
    "SupplyChainAnalyzer",
    "CloudNativeSecurityAnalyzer",
    "analyze_dockerfile",
    "audit_k8s_manifest",
]
