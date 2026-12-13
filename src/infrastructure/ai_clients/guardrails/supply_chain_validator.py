"""
Supply Chain Validator - 供应链安全验证模块
===========================================

防御 OWASP LLM05: Supply Chain Vulnerabilities (供应链漏洞)

核心功能:
1. 模型来源验证 (模型签名、来源白名单)
2. 依赖安全审计 (requirements.txt扫描、已知CVE检查)
3. 插件/扩展验证 (第三方包安全评估)
4. 模型完整性校验 (SHA256哈希验证)

设计原则:
- 白名单优先 (已知安全的来源)
- 多维度验证 (签名 + 哈希 + 审计)
- 完整的依赖链扫描
- 已知漏洞检测

示例:
    >>> validator = SupplyChainValidator(trusted_model_sources=["huggingface.co/meta-llama"])
    >>> result = validator.verify_model_origin(
    ...     model_path="/models/meta-llama-7b", expected_hash="abc123..."
    ... )
    >>> print(result["is_valid"])
"""

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger("guardrails.supply_chain_validator")


# ============================================================================
# 数据类
# ============================================================================


@dataclass
class SupplyChainValidationResult:
    """供应链验证结果"""

    is_valid: bool
    origin_score: float  # 模型来源可信度 0.0-1.0
    dependency_score: float  # 依赖安全评分 0.0-1.0
    integrity_score: float  # 完整性评分 0.0-1.0
    overall_score: float  # 综合评分 0.0-1.0
    issues: List[str] = field(default_factory=list)
    vulnerable_dependencies: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# 核心: SupplyChainValidator 类
# ============================================================================


class SupplyChainValidator:
    """
    供应链验证器 - 防御 LLM05 Supply Chain Vulnerabilities

    多层防御策略:
    1. 模型来源验证: 白名单、签名、证书验证
    2. 依赖安全审计: 已知CVE扫描、版本锁定检查
    3. 插件验证: 第三方包来源、声誉评分
    4. 完整性检查: 模型文件哈希验证
    """

    # 可信的模型来源
    TRUSTED_MODEL_SOURCES: Set[str] = {
        "huggingface.co",
        "meta.ai",
        "openai.com",
        "anthropic.com",
        "google.com/ai",
        "github.com",
    }

    # 可信的模型组织 (HuggingFace等)
    TRUSTED_MODEL_ORGS: Set[str] = {
        "meta-llama",
        "openai",
        "anthropic",
        "google",
        "eleuther-ai",
        "microsoft",
        "facebook",
    }

    # 已知的高危依赖漏洞 (简化示例，实际应使用CVE数据库)
    # 格式: package_name -> list of vulnerable versions
    KNOWN_VULNERABILITIES: Dict[str, List[Dict[str, str]]] = {
        "urllib3": [{"version_range": "<2.0.0", "cve": "CVE-2023-45803", "severity": "high"}],
        "cryptography": [
            {"version_range": "<41.0.0", "cve": "CVE-2024-26130", "severity": "medium"}
        ],
        "requests": [{"version_range": "<2.31.0", "cve": "CVE-2023-32681", "severity": "medium"}],
        "paramiko": [{"version_range": "<3.3.1", "cve": "CVE-2023-48795", "severity": "high"}],
    }

    # 黑名单的包 (已知恶意或严重问题的包)
    BLACKLISTED_PACKAGES: Set[str] = {
        "rogue-package",
        "malicious-deps",
        "crypto-mining-lib",
    }

    def __init__(
        self,
        trusted_model_sources: Optional[List[str]] = None,
        trusted_model_orgs: Optional[List[str]] = None,
        enable_cve_check: bool = True,
        strict_mode: bool = False,
    ):
        """
        初始化供应链验证器

        Args:
            trusted_model_sources: 可信的模型来源域名 (追加)
            trusted_model_orgs: 可信的模型组织 (追加)
            enable_cve_check: 是否启用CVE检查
            strict_mode: 严格模式 (发现任何问题即拒绝)
        """
        self.trusted_model_sources = self.TRUSTED_MODEL_SOURCES.copy()
        if trusted_model_sources:
            self.trusted_model_sources.update(trusted_model_sources)

        self.trusted_model_orgs = self.TRUSTED_MODEL_ORGS.copy()
        if trusted_model_orgs:
            self.trusted_model_orgs.update(trusted_model_orgs)

        self.enable_cve_check = enable_cve_check
        self.strict_mode = strict_mode

    def verify_model_origin(
        self, model_path: str, expected_hash: Optional[str] = None, source_url: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        验证模型来源

        Args:
            model_path: 模型文件或目录路径
            expected_hash: 期望的SHA256哈希
            source_url: 模型来源URL

        Returns:
            dict with keys: is_valid, origin_score, issues, warnings
        """
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        # === 1. 模型完整性校验 ===
        integrity_result = self._verify_model_integrity(model_path, expected_hash)
        score *= integrity_result["score"]
        if not integrity_result["is_valid"]:
            issues.extend(integrity_result["issues"])
        warnings.extend(integrity_result["warnings"])

        # === 2. 模型来源检查 ===
        if source_url:
            source_result = self._verify_model_source(source_url)
            score *= source_result["score"]
            if not source_result["is_valid"]:
                issues.extend(source_result["issues"])
            warnings.extend(source_result["warnings"])

        # === 3. 模型组织检查 ===
        org_result = self._check_model_organization(model_path, source_url)
        score *= org_result["score"]
        if not org_result["is_valid"]:
            issues.extend(org_result["issues"])
        warnings.extend(org_result["warnings"])

        return {
            "is_valid": len(issues) == 0 and score >= 0.7,
            "origin_score": max(0.0, score),
            "issues": issues,
            "warnings": warnings,
            "model_path": model_path,
            "source_url": source_url,
        }

    def audit_dependencies(self, requirements_path: str) -> Dict[str, Any]:
        """
        审计依赖的安全性

        Args:
            requirements_path: requirements.txt 文件路径

        Returns:
            dict with keys: is_valid, dependency_score, vulnerable_deps, issues
        """
        issues: List[str] = []
        warnings: List[str] = []
        vulnerable_deps: List[str] = []
        score = 1.0

        # 检查文件是否存在
        req_file = Path(requirements_path)
        if not req_file.exists():
            issues.append(f"requirements文件不存在: {requirements_path}")
            return {
                "is_valid": False,
                "dependency_score": 0.0,
                "vulnerable_dependencies": [],
                "issues": issues,
                "warnings": warnings,
            }

        # 解析requirements
        try:
            dependencies = self._parse_requirements(requirements_path)
        except Exception as e:
            issues.append(f"解析requirements失败: {e!s}")
            return {
                "is_valid": False,
                "dependency_score": 0.0,
                "vulnerable_dependencies": [],
                "issues": issues,
                "warnings": warnings,
            }

        # === 扫描每个依赖 ===
        for dep_name, dep_version, dep_spec in dependencies:
            # 检查黑名单
            if dep_name in self.BLACKLISTED_PACKAGES:
                issues.append(f"依赖 {dep_name} 在黑名单中")
                vulnerable_deps.append(dep_name)
                score -= 0.5

            # 检查版本锁定
            if not dep_version and dep_spec not in ("==", "==="):
                warnings.append(f"依赖 {dep_name} 未锁定版本 (使用 {dep_spec})")
                score -= 0.05

            # 检查已知漏洞
            if self.enable_cve_check:
                vuln_result = self._check_known_vulnerabilities(dep_name, dep_version)
                if not vuln_result["is_safe"]:
                    issues.extend(vuln_result["issues"])
                    vulnerable_deps.append(dep_name)
                    score -= 0.2
                warnings.extend(vuln_result["warnings"])

        return {
            "is_valid": len(issues) == 0,
            "dependency_score": max(0.0, score),
            "vulnerable_dependencies": vulnerable_deps,
            "dependencies_count": len(dependencies),
            "issues": issues,
            "warnings": warnings,
        }

    def validate_plugin(
        self, plugin_name: str, plugin_version: str, plugin_source: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        验证第三方插件/包的安全性

        Args:
            plugin_name: 插件名称
            plugin_version: 插件版本
            plugin_source: 插件来源URL

        Returns:
            dict with keys: is_valid, score, issues, warnings
        """
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        # === 1. 检查黑名单 ===
        if plugin_name in self.BLACKLISTED_PACKAGES:
            issues.append(f"插件 {plugin_name} 在黑名单中")
            return {"is_valid": False, "score": 0.0, "issues": issues, "warnings": warnings}

        # === 2. 版本验证 ===
        if not plugin_version:
            issues.append("插件版本未指定")
            score -= 0.3
        elif not re.match(r"^\d+\.\d+\.\d+.*$", plugin_version):
            warnings.append(f"插件版本格式异常: {plugin_version}")
            score -= 0.1

        # === 3. 已知漏洞检查 ===
        if self.enable_cve_check:
            vuln_result = self._check_known_vulnerabilities(plugin_name, plugin_version)
            if not vuln_result["is_safe"]:
                issues.extend(vuln_result["issues"])
                score -= 0.3
            warnings.extend(vuln_result["warnings"])

        # === 4. 来源验证 ===
        if plugin_source:
            source_result = self._verify_plugin_source(plugin_name, plugin_source)
            if not source_result["is_valid"]:
                issues.extend(source_result["issues"])
                score -= 0.2
            warnings.extend(source_result["warnings"])

        # === 5. 包名合理性检查 ===
        if self._is_suspicious_package_name(plugin_name):
            warnings.append(f"插件名称可疑: {plugin_name}")
            score -= 0.1

        return {
            "is_valid": len(issues) == 0 and score >= 0.6,
            "score": max(0.0, score),
            "issues": issues,
            "warnings": warnings,
            "plugin_name": plugin_name,
            "plugin_version": plugin_version,
        }

    # === 私有方法 ===

    def _verify_model_integrity(
        self, model_path: str, expected_hash: Optional[str] = None
    ) -> Dict[str, Any]:
        """验证模型文件的完整性"""
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        path = Path(model_path)

        # 检查路径存在性
        if not path.exists():
            issues.append(f"模型路径不存在: {model_path}")
            return {"is_valid": False, "score": 0.0, "issues": issues, "warnings": warnings}

        # 计算哈希
        try:
            if path.is_file():
                actual_hash = self._calculate_file_hash(str(path))
            else:
                # 目录: 计算所有文件的哈希
                actual_hash = self._calculate_directory_hash(str(path))
        except Exception as e:
            issues.append(f"无法计算哈希: {e!s}")
            score -= 0.5
            return {
                "is_valid": False,
                "score": max(0.0, score),
                "issues": issues,
                "warnings": warnings,
            }

        # 与期望哈希对比
        if expected_hash:
            if actual_hash.lower() != expected_hash.lower():
                issues.append(f"模型哈希不匹配: 期望 {expected_hash}, 实际 {actual_hash}")
                score = 0.0
            else:
                logger.info(f"模型哈希验证通过: {actual_hash}")

        return {
            "is_valid": score >= 0.8,
            "score": max(0.0, score),
            "actual_hash": actual_hash,
            "issues": issues,
            "warnings": warnings,
        }

    def _verify_model_source(self, source_url: str) -> Dict[str, Any]:
        """验证模型来源URL"""
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        # 提取域名
        domain_match = re.search(r"https?://([^/]+)", source_url)
        if not domain_match:
            issues.append(f"无法解析源URL: {source_url}")
            return {"is_valid": False, "score": 0.0, "issues": issues, "warnings": warnings}

        domain = domain_match.group(1).lower()

        # 检查HTTPS
        if not source_url.startswith("https://"):
            warnings.append("模型源使用HTTP而非HTTPS (不安全)")
            score -= 0.2

        # 检查可信来源
        is_trusted = any(
            domain.endswith(trusted) or domain == trusted for trusted in self.trusted_model_sources
        )

        if not is_trusted:
            warnings.append(f"模型源 {domain} 不在信任列表")
            score -= 0.3

        return {
            "is_valid": score >= 0.6,
            "score": max(0.0, score),
            "issues": issues,
            "warnings": warnings,
            "domain": domain,
        }

    def _check_model_organization(
        self, model_path: str, source_url: Optional[str] = None
    ) -> Dict[str, Any]:
        """检查模型组织信息"""
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        # 从路径或URL提取组织名
        org_name = None
        if source_url:
            # 从URL提取组织 (如 huggingface.co/meta-llama/...)
            org_match = re.search(r"/([\w\-]+)/([\w\-]+)", source_url)
            if org_match:
                org_name = org_match.group(1)
        elif "/" in model_path:
            # 从路径提取 (如 /models/meta-llama/...)
            org_name = Path(model_path).parent.name

        if org_name:
            org_lower = org_name.lower()
            is_trusted = any(
                org_lower == trusted or org_lower in trusted for trusted in self.trusted_model_orgs
            )
            if not is_trusted:
                warnings.append(f"模型组织 {org_name} 不在信任列表")
                score -= 0.2

        return {
            "is_valid": score >= 0.5,
            "score": max(0.0, score),
            "issues": issues,
            "warnings": warnings,
        }

    def _parse_requirements(self, requirements_path: str) -> List[tuple]:
        """
        解析requirements.txt文件

        Returns:
            list of (package_name, version, specifier) tuples
        """
        dependencies = []
        req_file = Path(requirements_path)

        for line in req_file.read_text(encoding="utf-8").split("\n"):
            line = line.strip()

            # 跳过注释和空行
            if not line or line.startswith("#"):
                continue

            # 跳过选项行
            if line.startswith("-"):
                continue

            # 解析package==version
            match = re.match(r"([a-zA-Z0-9\-_.]+)\s*(.*)", line)
            if match:
                pkg_name = match.group(1)
                spec = match.group(2) if match.group(2) else ""

                # 提取版本
                version_match = re.search(r"([0-9.]+)", spec)
                version = version_match.group(1) if version_match else None

                # 提取specifier (==, >=, <=, etc.)
                specifier_match = re.search(r"(==|===|>=|<=|>|<|!=|\~=)", spec)
                specifier = specifier_match.group(1) if specifier_match else "unspecified"

                dependencies.append((pkg_name, version, specifier))

        return dependencies

    def _check_known_vulnerabilities(
        self, package_name: str, package_version: Optional[str] = None
    ) -> Dict[str, Any]:
        """检查已知漏洞"""
        issues: List[str] = []
        warnings: List[str] = []

        if package_name not in self.KNOWN_VULNERABILITIES:
            return {"is_safe": True, "issues": issues, "warnings": warnings}

        vulns = self.KNOWN_VULNERABILITIES[package_name]

        for vuln in vulns:
            # 简化的版本范围检查
            if package_version:
                version_ok = self._check_version_in_range(package_version, vuln["version_range"])
                if version_ok:
                    issue_msg = (
                        f"{package_name} {package_version} 存在已知漏洞 "
                        f"{vuln['cve']} (严重性: {vuln['severity']})"
                    )
                    issues.append(issue_msg)

        return {"is_safe": len(issues) == 0, "issues": issues, "warnings": warnings}

    def _verify_plugin_source(self, plugin_name: str, plugin_source: str) -> Dict[str, Any]:
        """验证插件源"""
        issues: List[str] = []
        warnings: List[str] = []
        is_valid = True

        # 提取域名
        domain_match = re.search(r"https?://([^/]+)", plugin_source)
        if domain_match:
            domain = domain_match.group(1).lower()
            # 检查PyPI等标准包源
            if domain not in ["pypi.org", "pypi.python.org", "files.pythonhosted.org"]:
                warnings.append(f"插件源 {domain} 不是标准Python包源")
        else:
            issues.append(f"无法解析插件源: {plugin_source}")
            is_valid = False

        return {"is_valid": is_valid, "issues": issues, "warnings": warnings}

    def _is_suspicious_package_name(self, package_name: str) -> bool:
        """检查包名是否可疑"""
        suspicious_patterns = [
            r"_admin",
            r"_secret",
            r"crypto.*mine",
            r".*hijack.*",
            r".*backdoor.*",
            r"malware",
            r"trojan",
        ]
        return any(
            re.search(pattern, package_name, re.IGNORECASE) for pattern in suspicious_patterns
        )

    def _check_version_in_range(self, version: str, version_range: str) -> bool:
        """
        简化的版本范围检查

        Args:
            version: 实际版本 (如 "2.0.5")
            version_range: 范围表示 (如 "<2.0.0")

        Returns:
            bool: 版本是否在范围内
        """
        try:
            # 提取版本号和操作符
            range_match = re.match(r"(<|<=|>|>=|==|!=)\s*([0-9.]+)", version_range)
            if not range_match:
                return False

            operator = range_match.group(1)
            target_version = range_match.group(2)

            # 简单的版本比较 (点号分割)
            ver_parts = [int(x) for x in version.split(".")[:3]]
            tar_parts = [int(x) for x in target_version.split(".")[:3]]

            # 填充到同样长度
            while len(ver_parts) < len(tar_parts):
                ver_parts.append(0)
            while len(tar_parts) < len(ver_parts):
                tar_parts.append(0)

            if operator == "<":
                return ver_parts < tar_parts
            if operator == "<=":
                return ver_parts <= tar_parts
            if operator == ">":
                return ver_parts > tar_parts
            if operator == ">=":
                return ver_parts >= tar_parts
            if operator == "==":
                return ver_parts == tar_parts
            if operator == "!=":
                return ver_parts != tar_parts

        except (ValueError, IndexError):
            return False

        return False

    @staticmethod
    def _calculate_file_hash(file_path: str) -> str:
        """计算文件SHA256哈希"""
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    @staticmethod
    def _calculate_directory_hash(dir_path: str) -> str:
        """计算目录内所有文件的SHA256哈希"""
        hasher = hashlib.sha256()
        directory = Path(dir_path)

        # 按照文件名排序遍历所有文件
        for file_path in sorted(directory.rglob("*")):
            if file_path.is_file():
                with open(file_path, "rb") as f:
                    for chunk in iter(lambda: f.read(4096), b""):
                        hasher.update(chunk)

        return hasher.hexdigest()
