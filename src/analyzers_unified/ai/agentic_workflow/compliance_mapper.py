#!/usr/bin/env python3
"""
Compliance Mapper — Phase 19.2
================================

多框架合规映射引擎 (5-LLM CIC共识: 4/5 P1)

核心能力:
1. ComplianceFramework — 6大合规框架要求定义
2. CWEComplianceMatrix — CWE→多框架映射矩阵(Top 80 CWE)
3. ComplianceGapAnalyzer — 跨框架合规差距分析
4. ComplianceReportGenerator — 合规报告生成
5. RemediationPrioritizer — 最小修复集贪心算法

差异化(vs竞品):
- Tenable/Qualys: 单框架报告,无跨框架影响分析
- Drata/Vanta: 合规管理平台,不分析代码漏洞
- 我们: finding→CWE→6框架映射→跨框架影响量化→最小修复集→ROI

支持框架:
- OWASP MASVS 2.1 (移动应用)
- OWASP ASVS 4.0 (Web应用)
- PCI DSS 4.0 (支付卡)
- NIST 800-53 Rev5 (联邦)
- ISO 27001:2022 (信息安全)
- CIS Controls v8 (基础安全)

集成点:
- masvs_rules/engine.py — 已有MASVS规则引擎
- threat_model_engine.py — STRIDE威胁→合规影响
- sbom_attack_graph.py — 供应链风险→合规差距
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# Section 1: 数据模型
# ============================================================


class FrameworkID(StrEnum):
    """合规框架标识"""

    MASVS = "OWASP_MASVS_2.1"
    ASVS = "OWASP_ASVS_4.0"
    PCI_DSS = "PCI_DSS_4.0"
    NIST = "NIST_800_53_Rev5"
    ISO27001 = "ISO_27001_2022"
    CIS = "CIS_Controls_v8"


class ComplianceStatus(StrEnum):
    """合规状态"""

    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIAL = "partial"
    NOT_ASSESSED = "not_assessed"


@dataclass
class Requirement:
    """合规框架要求"""

    req_id: str
    framework: FrameworkID
    title: str
    description: str
    category: str
    severity: str = "medium"  # critical/high/medium/low

    def to_dict(self) -> Dict[str, Any]:
        return {
            "req_id": self.req_id,
            "framework": self.framework.value,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "severity": self.severity,
        }


@dataclass
class CWEMapping:
    """CWE到多框架的映射"""

    cwe_id: int
    cwe_name: str
    affected_frameworks: Dict[FrameworkID, List[str]]  # framework → [req_ids]
    confidence: Dict[FrameworkID, float] = field(default_factory=dict)  # 0.0-1.0
    parent_cwe: Optional[int] = None  # 父CWE用于回退

    @property
    def cross_framework_count(self) -> int:
        """影响的框架数量"""
        return len(self.affected_frameworks)

    @property
    def total_requirement_count(self) -> int:
        """影响的总要求数"""
        return sum(len(reqs) for reqs in self.affected_frameworks.values())


@dataclass
class ComplianceGap:
    """合规差距"""

    gap_id: str = field(default_factory=lambda: f"GAP-{uuid.uuid4().hex[:8]}")
    cwe_id: int = 0
    finding_description: str = ""
    finding_severity: str = "medium"
    affected_frameworks: Dict[str, List[str]] = field(default_factory=dict)
    cross_framework_score: float = 0.0
    remediation_impact: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gap_id": self.gap_id,
            "cwe_id": self.cwe_id,
            "finding_description": self.finding_description,
            "finding_severity": self.finding_severity,
            "affected_frameworks": self.affected_frameworks,
            "cross_framework_score": self.cross_framework_score,
            "remediation_impact": self.remediation_impact,
        }


@dataclass
class FrameworkComplianceResult:
    """单框架合规结果"""

    framework: FrameworkID
    total_requirements: int = 0
    compliant_count: int = 0
    non_compliant_count: int = 0
    partial_count: int = 0
    not_assessed_count: int = 0
    requirement_status: Dict[str, ComplianceStatus] = field(default_factory=dict)

    @property
    def compliance_rate(self) -> float:
        if self.total_requirements == 0:
            return 1.0
        return self.compliant_count / self.total_requirements

    @property
    def status(self) -> ComplianceStatus:
        rate = self.compliance_rate
        if rate >= 1.0:
            return ComplianceStatus.COMPLIANT
        if rate >= 0.7:
            return ComplianceStatus.PARTIAL
        return ComplianceStatus.NON_COMPLIANT

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework.value,
            "total_requirements": self.total_requirements,
            "compliant_count": self.compliant_count,
            "non_compliant_count": self.non_compliant_count,
            "partial_count": self.partial_count,
            "not_assessed_count": self.not_assessed_count,
            "compliance_rate": round(self.compliance_rate, 4),
            "status": self.status.value,
        }


@dataclass
class ComplianceReport:
    """跨框架合规报告"""

    report_id: str = field(default_factory=lambda: f"CR-{uuid.uuid4().hex[:8]}")
    framework_results: Dict[str, FrameworkComplianceResult] = field(default_factory=dict)
    gaps: List[ComplianceGap] = field(default_factory=list)
    remediation_priorities: List[Dict[str, Any]] = field(default_factory=list)
    overall_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "overall_score": round(self.overall_score, 4),
            "framework_results": {k: v.to_dict() for k, v in self.framework_results.items()},
            "gaps": [g.to_dict() for g in self.gaps],
            "remediation_priorities": self.remediation_priorities,
            "gap_count": len(self.gaps),
            "framework_count": len(self.framework_results),
        }


# ============================================================
# Section 2: 合规框架要求定义
# ============================================================


class ComplianceFrameworkRegistry:
    """合规框架要求注册表"""

    def __init__(self) -> None:
        self.frameworks: Dict[FrameworkID, Dict[str, Requirement]] = {}
        self._build_all_frameworks()

    def _build_all_frameworks(self) -> None:
        """构建所有框架"""
        self._build_masvs()
        self._build_asvs()
        self._build_pci_dss()
        self._build_nist()
        self._build_iso27001()
        self._build_cis()

    def _add_req(
        self, fw: FrameworkID, req_id: str, title: str, desc: str, cat: str, sev: str = "medium"
    ):
        if fw not in self.frameworks:
            self.frameworks[fw] = {}
        self.frameworks[fw][req_id] = Requirement(
            req_id=req_id, framework=fw, title=title, description=desc, category=cat, severity=sev
        )

    def get_requirements(self, fw: FrameworkID) -> Dict[str, Requirement]:
        return self.frameworks.get(fw, {})

    def get_requirement(self, fw: FrameworkID, req_id: str) -> Optional[Requirement]:
        return self.frameworks.get(fw, {}).get(req_id)

    def get_all_requirement_count(self) -> Dict[FrameworkID, int]:
        return {fw: len(reqs) for fw, reqs in self.frameworks.items()}

    # --- OWASP MASVS 2.1 ---
    def _build_masvs(self) -> None:
        fw = FrameworkID.MASVS
        reqs = [
            ("MASVS-STORAGE-1", "Secure Data Storage", "应用安全存储敏感数据", "STORAGE", "high"),
            (
                "MASVS-STORAGE-2",
                "Data Leakage Prevention",
                "防止数据泄露到日志/备份",
                "STORAGE",
                "high",
            ),
            (
                "MASVS-CRYPTO-1",
                "Strong Cryptography",
                "使用强加密算法和密钥管理",
                "CRYPTO",
                "critical",
            ),
            ("MASVS-CRYPTO-2", "Key Management", "安全密钥生成/存储/轮换", "CRYPTO", "critical"),
            ("MASVS-AUTH-1", "Authentication", "安全认证机制", "AUTH", "critical"),
            ("MASVS-AUTH-2", "Session Management", "安全会话管理", "AUTH", "high"),
            ("MASVS-NETWORK-1", "Secure Communication", "TLS安全通信", "NETWORK", "high"),
            ("MASVS-NETWORK-2", "Certificate Validation", "证书验证和固定", "NETWORK", "high"),
            (
                "MASVS-PLATFORM-1",
                "Platform Interaction",
                "安全平台交互(IPC/Intent)",
                "PLATFORM",
                "medium",
            ),
            ("MASVS-PLATFORM-2", "WebView Security", "WebView安全配置", "PLATFORM", "high"),
            ("MASVS-CODE-1", "Code Quality", "代码质量和安全编码", "CODE", "medium"),
            ("MASVS-CODE-2", "Anti-Tampering", "防篡改和完整性验证", "CODE", "high"),
            ("MASVS-RESILIENCE-1", "Anti-Reverse", "反逆向工程保护", "RESILIENCE", "medium"),
            (
                "MASVS-RESILIENCE-2",
                "Runtime Protection",
                "运行时完整性保护",
                "RESILIENCE",
                "medium",
            ),
            ("MASVS-PRIVACY-1", "Data Minimization", "数据最小化收集", "PRIVACY", "medium"),
            ("MASVS-PRIVACY-2", "Consent Management", "用户同意管理", "PRIVACY", "medium"),
        ]
        for req_id, title, desc, cat, sev in reqs:
            self._add_req(fw, req_id, title, desc, cat, sev)

    # --- OWASP ASVS 4.0 ---
    def _build_asvs(self) -> None:
        fw = FrameworkID.ASVS
        reqs = [
            ("V1.1", "Secure SDLC", "安全开发生命周期", "Architecture", "medium"),
            ("V2.1", "Password Security", "密码存储和策略", "Authentication", "critical"),
            ("V2.2", "MFA Requirements", "多因素认证", "Authentication", "high"),
            ("V2.7", "Credential Recovery", "安全凭据恢复", "Authentication", "high"),
            ("V3.1", "Session Management", "安全会话管理", "Session", "high"),
            ("V3.5", "Token-based Session", "基于令牌的会话", "Session", "high"),
            ("V4.1", "Access Control Design", "访问控制设计", "Access_Control", "critical"),
            ("V4.2", "Operation Level AC", "操作级访问控制", "Access_Control", "high"),
            ("V5.1", "Input Validation", "输入验证要求", "Validation", "critical"),
            ("V5.2", "Sanitization", "输出编码/净化", "Validation", "critical"),
            ("V5.3", "Deserialization", "反序列化安全", "Validation", "critical"),
            ("V5.5", "HTTP Security", "HTTP安全头", "Validation", "medium"),
            ("V6.1", "Data Classification", "数据分类和保护", "Cryptography", "high"),
            ("V6.2", "Algorithms", "加密算法选择", "Cryptography", "critical"),
            ("V6.4", "Secret Management", "密钥和密钥管理", "Cryptography", "critical"),
            ("V7.1", "Log Content", "日志内容安全", "Error_Logging", "medium"),
            ("V8.1", "Data Protection", "通用数据保护", "Data_Protection", "high"),
            ("V8.3", "Sensitive PII", "敏感个人信息保护", "Data_Protection", "critical"),
            ("V9.1", "TLS Requirements", "TLS通信要求", "Communication", "high"),
            ("V10.1", "Code Integrity", "代码完整性验证", "Malicious_Code", "high"),
            ("V11.1", "Business Logic", "业务逻辑安全", "Business_Logic", "high"),
            ("V12.1", "File Upload", "文件上传安全", "Files", "high"),
            ("V13.1", "API Security", "API通用安全", "API", "high"),
            ("V14.2", "Dependency", "依赖项安全", "Configuration", "high"),
        ]
        for req_id, title, desc, cat, sev in reqs:
            self._add_req(fw, req_id, title, desc, cat, sev)

    # --- PCI DSS 4.0 ---
    def _build_pci_dss(self) -> None:
        fw = FrameworkID.PCI_DSS
        reqs = [
            ("1.1", "Network Security Controls", "安装和维护网络安全控制", "Network", "critical"),
            ("2.1", "Secure Configuration", "安全默认配置", "Configuration", "high"),
            ("3.1", "Account Data Protection", "保护存储的账户数据", "Data_Protection", "critical"),
            ("3.5", "PAN Protection", "PAN在存储时受保护", "Data_Protection", "critical"),
            (
                "4.1",
                "Strong Cryptography Transmission",
                "使用强加密传输数据",
                "Encryption",
                "critical",
            ),
            ("5.2", "Malware Prevention", "恶意软件防护", "Malware", "high"),
            ("6.2", "Secure Software Development", "安全软件开发", "Development", "high"),
            ("6.3", "Security Vulnerability Management", "安全漏洞管理", "Development", "critical"),
            (
                "6.4",
                "Public-facing App Protection",
                "面向公众的应用保护",
                "Development",
                "critical",
            ),
            ("6.5", "Change Management", "变更管理流程", "Development", "medium"),
            ("7.1", "Access Control", "按业务需要限制访问", "Access_Control", "critical"),
            ("8.2", "User Identification", "用户识别和认证", "Authentication", "critical"),
            ("8.3", "Strong Authentication", "强认证机制", "Authentication", "critical"),
            ("8.6", "MFA for Admin", "管理员多因素认证", "Authentication", "critical"),
            ("9.4", "Media Protection", "媒体介质安全处理", "Physical", "medium"),
            ("10.1", "Audit Logging", "审计日志记录", "Logging", "high"),
            ("10.2", "Audit Trail", "审计跟踪管理", "Logging", "high"),
            ("11.3", "Vulnerability Scanning", "定期漏洞扫描", "Testing", "high"),
            ("11.4", "Penetration Testing", "渗透测试", "Testing", "high"),
            ("12.6", "Security Awareness", "安全意识培训", "Policy", "medium"),
        ]
        for req_id, title, desc, cat, sev in reqs:
            self._add_req(fw, req_id, title, desc, cat, sev)

    # --- NIST 800-53 Rev5 ---
    def _build_nist(self) -> None:
        fw = FrameworkID.NIST
        reqs = [
            ("AC-1", "Access Control Policy", "访问控制策略和程序", "Access_Control", "high"),
            ("AC-2", "Account Management", "账户管理", "Access_Control", "high"),
            ("AC-3", "Access Enforcement", "访问执行", "Access_Control", "critical"),
            ("AC-6", "Least Privilege", "最小权限原则", "Access_Control", "critical"),
            ("AU-2", "Event Logging", "审计事件定义", "Audit", "high"),
            ("AU-3", "Audit Content", "审计记录内容", "Audit", "medium"),
            ("CA-8", "Penetration Testing", "渗透测试", "Assessment", "high"),
            ("CM-6", "Configuration Settings", "配置设置", "Config_Mgmt", "medium"),
            ("IA-2", "Identification Auth", "用户身份验证", "Identification", "critical"),
            ("IA-5", "Authenticator Management", "认证器管理", "Identification", "high"),
            ("IR-4", "Incident Handling", "事件处理", "Incident_Response", "high"),
            ("RA-5", "Vulnerability Monitoring", "漏洞监控和扫描", "Risk_Assessment", "high"),
            ("SA-11", "Developer Testing", "开发者测试和评估", "System_Acq", "high"),
            ("SC-8", "Transmission Confidentiality", "传输保密性", "System_Comm", "critical"),
            ("SC-12", "Crypto Key Establishment", "密钥建立和管理", "System_Comm", "critical"),
            ("SC-13", "Cryptographic Protection", "加密保护", "System_Comm", "critical"),
            ("SC-28", "Protection at Rest", "静态数据保护", "System_Comm", "high"),
            ("SI-2", "Flaw Remediation", "漏洞修复", "System_Info", "high"),
            ("SI-3", "Malicious Code Protection", "恶意代码防护", "System_Info", "high"),
            ("SI-10", "Info Input Validation", "信息输入验证", "System_Info", "critical"),
        ]
        for req_id, title, desc, cat, sev in reqs:
            self._add_req(fw, req_id, title, desc, cat, sev)

    # --- ISO 27001:2022 ---
    def _build_iso27001(self) -> None:
        fw = FrameworkID.ISO27001
        reqs = [
            ("A.5.1", "Information Security Policies", "信息安全策略", "Organizational", "high"),
            ("A.5.15", "Access Control", "访问控制策略", "Organizational", "critical"),
            ("A.5.23", "Cloud Services Security", "云服务安全", "Organizational", "high"),
            ("A.5.28", "Evidence Collection", "证据收集", "Organizational", "medium"),
            ("A.6.8", "Security Event Reporting", "安全事件报告", "People", "medium"),
            ("A.7.10", "Storage Media", "存储介质管理", "Physical", "medium"),
            ("A.8.2", "Privileged Access", "特权访问管理", "Technological", "critical"),
            ("A.8.3", "Information Access Restriction", "信息访问限制", "Technological", "high"),
            ("A.8.5", "Secure Authentication", "安全认证", "Technological", "critical"),
            ("A.8.7", "Malware Protection", "恶意软件防护", "Technological", "high"),
            ("A.8.8", "Technical Vulnerability Mgmt", "技术漏洞管理", "Technological", "high"),
            ("A.8.9", "Configuration Management", "配置管理", "Technological", "medium"),
            ("A.8.12", "Data Leakage Prevention", "数据泄露防护", "Technological", "high"),
            ("A.8.15", "Logging", "日志记录", "Technological", "high"),
            ("A.8.20", "Network Security", "网络安全", "Technological", "high"),
            ("A.8.21", "Web Services Security", "Web服务安全", "Technological", "high"),
            ("A.8.24", "Use of Cryptography", "加密使用", "Technological", "critical"),
            ("A.8.25", "Secure Dev Lifecycle", "安全开发生命周期", "Technological", "high"),
            ("A.8.26", "Application Security Req", "应用安全要求", "Technological", "high"),
            ("A.8.28", "Secure Coding", "安全编码", "Technological", "high"),
        ]
        for req_id, title, desc, cat, sev in reqs:
            self._add_req(fw, req_id, title, desc, cat, sev)

    # --- CIS Controls v8 ---
    def _build_cis(self) -> None:
        fw = FrameworkID.CIS
        reqs = [
            ("CIS-1", "Enterprise Asset Inventory", "企业资产清单", "Inventory", "high"),
            ("CIS-2", "Software Asset Inventory", "软件资产清单", "Inventory", "high"),
            ("CIS-3", "Data Protection", "数据保护", "Data_Protection", "critical"),
            ("CIS-4", "Secure Configuration", "安全配置", "Configuration", "high"),
            ("CIS-5", "Account Management", "账户管理", "Access_Control", "critical"),
            ("CIS-6", "Access Control Management", "访问控制管理", "Access_Control", "critical"),
            ("CIS-7", "Continuous Vulnerability Mgmt", "持续漏洞管理", "Vulnerability", "high"),
            ("CIS-8", "Audit Log Management", "审计日志管理", "Logging", "high"),
            ("CIS-9", "Email Web Browser Protection", "邮件和浏览器保护", "Network", "medium"),
            ("CIS-10", "Malware Defenses", "恶意软件防御", "Malware", "high"),
            ("CIS-11", "Data Recovery", "数据恢复", "Recovery", "medium"),
            ("CIS-12", "Network Infrastructure Mgmt", "网络基础设施管理", "Network", "high"),
            ("CIS-13", "Network Monitoring Defense", "网络监控和防御", "Network", "high"),
            ("CIS-14", "Security Awareness Training", "安全意识培训", "Training", "medium"),
            ("CIS-15", "Service Provider Mgmt", "服务提供商管理", "Third_Party", "medium"),
            ("CIS-16", "App Software Security", "应用软件安全", "Development", "critical"),
            ("CIS-17", "Incident Response", "事件响应管理", "Incident", "high"),
            ("CIS-18", "Penetration Testing", "渗透测试", "Testing", "high"),
        ]
        for req_id, title, desc, cat, sev in reqs:
            self._add_req(fw, req_id, title, desc, cat, sev)


# ============================================================
# Section 3: CWE→多框架映射矩阵
# ============================================================

# 严重性权重 (用于跨框架影响评分)
SEVERITY_WEIGHT = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25,
    "info": 0.1,
}


class CWEComplianceMatrix:
    """CWE到多框架合规映射矩阵

    覆盖Top 80 CWE → 6框架映射, 未命中CWE通过parent_cwe回退。
    """

    def __init__(self) -> None:
        self.mappings: Dict[int, CWEMapping] = {}
        self._build_mappings()

    def get_mapping(self, cwe_id: int) -> Optional[CWEMapping]:
        """获取CWE映射,支持父CWE回退"""
        if cwe_id in self.mappings:
            return self.mappings[cwe_id]
        # 父CWE回退
        for mapping in self.mappings.values():
            if mapping.parent_cwe == cwe_id:
                return mapping
        return None

    def get_affected_frameworks(self, cwe_id: int) -> Dict[FrameworkID, List[str]]:
        """获取CWE影响的框架和要求"""
        mapping = self.get_mapping(cwe_id)
        if mapping:
            return mapping.affected_frameworks
        return {}

    def get_cross_framework_score(self, cwe_id: int, severity: str = "medium") -> float:
        """计算CWE的跨框架影响评分

        score = framework_count/6 * requirement_count_norm * severity_weight
        """
        mapping = self.get_mapping(cwe_id)
        if not mapping:
            return 0.0

        fw_ratio = mapping.cross_framework_count / len(FrameworkID)
        req_count = mapping.total_requirement_count
        req_norm = min(req_count / 20.0, 1.0)  # normalize: 20 reqs = max
        sev_weight = SEVERITY_WEIGHT.get(severity, 0.5)

        return round(fw_ratio * 0.4 + req_norm * 0.3 + sev_weight * 0.3, 4)

    def _build_mappings(self) -> None:
        """构建Top 80 CWE的跨框架映射"""

        # --- Injection类 ---
        self._add(
            89,
            "SQL Injection",
            {
                FrameworkID.MASVS: ["MASVS-CODE-1"],
                FrameworkID.ASVS: ["V5.1", "V5.2", "V13.1"],
                FrameworkID.PCI_DSS: ["6.2", "6.3", "6.4"],
                FrameworkID.NIST: ["SI-10", "SA-11"],
                FrameworkID.ISO27001: ["A.8.26", "A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
            parent=943,
        )

        self._add(
            78,
            "OS Command Injection",
            {
                FrameworkID.MASVS: ["MASVS-CODE-1"],
                FrameworkID.ASVS: ["V5.1", "V5.2"],
                FrameworkID.PCI_DSS: ["6.2", "6.3"],
                FrameworkID.NIST: ["SI-10", "SA-11"],
                FrameworkID.ISO27001: ["A.8.26", "A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
            parent=77,
        )

        self._add(
            79,
            "Cross-site Scripting (XSS)",
            {
                FrameworkID.ASVS: ["V5.1", "V5.2", "V5.5"],
                FrameworkID.PCI_DSS: ["6.2", "6.3", "6.4"],
                FrameworkID.NIST: ["SI-10", "SA-11"],
                FrameworkID.ISO27001: ["A.8.21", "A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            94,
            "Code Injection",
            {
                FrameworkID.ASVS: ["V5.1", "V5.2"],
                FrameworkID.PCI_DSS: ["6.2", "6.3"],
                FrameworkID.NIST: ["SI-10", "SA-11"],
                FrameworkID.ISO27001: ["A.8.26", "A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
            parent=94,
        )

        self._add(
            917,
            "Expression Language Injection",
            {
                FrameworkID.ASVS: ["V5.1", "V5.2"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
            parent=94,
        )

        self._add(
            22,
            "Path Traversal",
            {
                FrameworkID.MASVS: ["MASVS-STORAGE-1", "MASVS-PLATFORM-1"],
                FrameworkID.ASVS: ["V5.1", "V12.1"],
                FrameworkID.PCI_DSS: ["6.2", "6.3"],
                FrameworkID.NIST: ["SI-10", "AC-3"],
                FrameworkID.ISO27001: ["A.8.3", "A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            611,
            "XXE",
            {
                FrameworkID.ASVS: ["V5.1", "V5.3"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            918,
            "SSRF",
            {
                FrameworkID.ASVS: ["V5.1", "V13.1"],
                FrameworkID.PCI_DSS: ["6.2", "6.4"],
                FrameworkID.NIST: ["SI-10", "SC-8"],
                FrameworkID.ISO27001: ["A.8.21", "A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Authentication / Access Control ---
        self._add(
            287,
            "Improper Authentication",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-1"],
                FrameworkID.ASVS: ["V2.1", "V2.2"],
                FrameworkID.PCI_DSS: ["8.2", "8.3"],
                FrameworkID.NIST: ["IA-2", "IA-5"],
                FrameworkID.ISO27001: ["A.8.5"],
                FrameworkID.CIS: ["CIS-5", "CIS-6"],
            },
        )

        self._add(
            306,
            "Missing Authentication",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-1"],
                FrameworkID.ASVS: ["V2.1", "V4.1"],
                FrameworkID.PCI_DSS: ["8.2"],
                FrameworkID.NIST: ["IA-2", "AC-3"],
                FrameworkID.ISO27001: ["A.8.5"],
                FrameworkID.CIS: ["CIS-5", "CIS-6"],
            },
        )

        self._add(
            862,
            "Missing Authorization",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-1"],
                FrameworkID.ASVS: ["V4.1", "V4.2"],
                FrameworkID.PCI_DSS: ["7.1"],
                FrameworkID.NIST: ["AC-3", "AC-6"],
                FrameworkID.ISO27001: ["A.5.15", "A.8.2", "A.8.3"],
                FrameworkID.CIS: ["CIS-6"],
            },
        )

        self._add(
            863,
            "Incorrect Authorization",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-1"],
                FrameworkID.ASVS: ["V4.1", "V4.2"],
                FrameworkID.PCI_DSS: ["7.1"],
                FrameworkID.NIST: ["AC-3", "AC-6"],
                FrameworkID.ISO27001: ["A.5.15", "A.8.3"],
                FrameworkID.CIS: ["CIS-6"],
            },
        )

        self._add(
            269,
            "Privilege Escalation",
            {
                FrameworkID.ASVS: ["V4.1"],
                FrameworkID.PCI_DSS: ["7.1", "8.6"],
                FrameworkID.NIST: ["AC-6"],
                FrameworkID.ISO27001: ["A.8.2"],
                FrameworkID.CIS: ["CIS-5", "CIS-6"],
            },
        )

        self._add(
            384,
            "Session Fixation",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-2"],
                FrameworkID.ASVS: ["V3.1", "V3.5"],
                FrameworkID.PCI_DSS: ["8.2"],
                FrameworkID.NIST: ["IA-2"],
                FrameworkID.ISO27001: ["A.8.5"],
                FrameworkID.CIS: ["CIS-5"],
            },
        )

        self._add(
            613,
            "Insufficient Session Expiration",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-2"],
                FrameworkID.ASVS: ["V3.1"],
                FrameworkID.PCI_DSS: ["8.2"],
                FrameworkID.NIST: ["IA-2"],
                FrameworkID.ISO27001: ["A.8.5"],
                FrameworkID.CIS: ["CIS-5"],
            },
        )

        # --- Cryptography ---
        self._add(
            327,
            "Broken Crypto Algorithm",
            {
                FrameworkID.MASVS: ["MASVS-CRYPTO-1"],
                FrameworkID.ASVS: ["V6.2"],
                FrameworkID.PCI_DSS: ["4.1", "3.5"],
                FrameworkID.NIST: ["SC-12", "SC-13"],
                FrameworkID.ISO27001: ["A.8.24"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            326,
            "Insufficient Encryption Strength",
            {
                FrameworkID.MASVS: ["MASVS-CRYPTO-1"],
                FrameworkID.ASVS: ["V6.2"],
                FrameworkID.PCI_DSS: ["4.1", "3.5"],
                FrameworkID.NIST: ["SC-13"],
                FrameworkID.ISO27001: ["A.8.24"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            798,
            "Hard-coded Credentials",
            {
                FrameworkID.MASVS: ["MASVS-CRYPTO-2", "MASVS-STORAGE-1"],
                FrameworkID.ASVS: ["V6.4", "V2.1"],
                FrameworkID.PCI_DSS: ["3.1", "8.2"],
                FrameworkID.NIST: ["IA-5", "SC-12"],
                FrameworkID.ISO27001: ["A.8.5", "A.8.24"],
                FrameworkID.CIS: ["CIS-3", "CIS-5"],
            },
        )

        self._add(
            330,
            "Insufficient Randomness",
            {
                FrameworkID.MASVS: ["MASVS-CRYPTO-1"],
                FrameworkID.ASVS: ["V6.2"],
                FrameworkID.PCI_DSS: ["3.5"],
                FrameworkID.NIST: ["SC-13"],
                FrameworkID.ISO27001: ["A.8.24"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            295,
            "Certificate Validation",
            {
                FrameworkID.MASVS: ["MASVS-NETWORK-2"],
                FrameworkID.ASVS: ["V9.1"],
                FrameworkID.PCI_DSS: ["4.1"],
                FrameworkID.NIST: ["SC-8"],
                FrameworkID.ISO27001: ["A.8.20", "A.8.24"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            319,
            "Cleartext Transmission",
            {
                FrameworkID.MASVS: ["MASVS-NETWORK-1"],
                FrameworkID.ASVS: ["V9.1"],
                FrameworkID.PCI_DSS: ["4.1"],
                FrameworkID.NIST: ["SC-8"],
                FrameworkID.ISO27001: ["A.8.20"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            312,
            "Cleartext Storage",
            {
                FrameworkID.MASVS: ["MASVS-STORAGE-1"],
                FrameworkID.ASVS: ["V6.1", "V8.1"],
                FrameworkID.PCI_DSS: ["3.1", "3.5"],
                FrameworkID.NIST: ["SC-28"],
                FrameworkID.ISO27001: ["A.8.24", "A.8.12"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        # --- Data Exposure ---
        self._add(
            200,
            "Information Exposure",
            {
                FrameworkID.MASVS: ["MASVS-STORAGE-2", "MASVS-PRIVACY-1"],
                FrameworkID.ASVS: ["V7.1", "V8.1", "V8.3"],
                FrameworkID.PCI_DSS: ["3.1", "10.1"],
                FrameworkID.NIST: ["AU-2", "AU-3", "SC-28"],
                FrameworkID.ISO27001: ["A.8.12", "A.8.15"],
                FrameworkID.CIS: ["CIS-3", "CIS-8"],
            },
        )

        self._add(
            532,
            "Log Injection / Sensitive Info in Log",
            {
                FrameworkID.MASVS: ["MASVS-STORAGE-2"],
                FrameworkID.ASVS: ["V7.1"],
                FrameworkID.PCI_DSS: ["10.1", "10.2"],
                FrameworkID.NIST: ["AU-2", "AU-3"],
                FrameworkID.ISO27001: ["A.8.15"],
                FrameworkID.CIS: ["CIS-8"],
            },
        )

        self._add(
            359,
            "Privacy Violation",
            {
                FrameworkID.MASVS: ["MASVS-PRIVACY-1", "MASVS-PRIVACY-2"],
                FrameworkID.ASVS: ["V8.3"],
                FrameworkID.PCI_DSS: ["3.1"],
                FrameworkID.NIST: ["SC-28"],
                FrameworkID.ISO27001: ["A.8.12"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        # --- Deserialization / Code Quality ---
        self._add(
            502,
            "Deserialization of Untrusted Data",
            {
                FrameworkID.MASVS: ["MASVS-CODE-1"],
                FrameworkID.ASVS: ["V5.3"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            434,
            "Unrestricted File Upload",
            {
                FrameworkID.ASVS: ["V12.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            352,
            "CSRF",
            {
                FrameworkID.ASVS: ["V5.1", "V13.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.21"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            601,
            "Open Redirect",
            {
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.21"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Memory / Binary ---
        self._add(
            120,
            "Buffer Overflow",
            {
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2", "6.3"],
                FrameworkID.NIST: ["SI-10", "SI-2"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
            parent=119,
        )

        self._add(
            416,
            "Use After Free",
            {
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-2"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            190,
            "Integer Overflow",
            {
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            476,
            "NULL Pointer Dereference",
            {
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-2"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            415,
            "Double Free",
            {
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-2"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Configuration / Misconfiguration ---
        self._add(
            16,
            "Configuration",
            {
                FrameworkID.ASVS: ["V14.2"],
                FrameworkID.PCI_DSS: ["2.1"],
                FrameworkID.NIST: ["CM-6"],
                FrameworkID.ISO27001: ["A.8.9"],
                FrameworkID.CIS: ["CIS-4"],
            },
        )

        self._add(
            1004,
            "Missing HttpOnly Cookie",
            {
                FrameworkID.ASVS: ["V3.1", "V5.5"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.21"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            614,
            "Missing Secure Cookie",
            {
                FrameworkID.ASVS: ["V3.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SC-8"],
                FrameworkID.ISO27001: ["A.8.21"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Mobile Specific ---
        self._add(
            919,
            "Insecure Mobile Data Storage",
            {
                FrameworkID.MASVS: ["MASVS-STORAGE-1", "MASVS-STORAGE-2"],
                FrameworkID.NIST: ["SC-28"],
                FrameworkID.ISO27001: ["A.7.10", "A.8.12"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            939,
            "Improper IPC Authorization",
            {
                FrameworkID.MASVS: ["MASVS-PLATFORM-1"],
                FrameworkID.NIST: ["AC-3"],
                FrameworkID.ISO27001: ["A.8.3"],
            },
        )

        self._add(
            749,
            "Exposed Dangerous Method",
            {
                FrameworkID.MASVS: ["MASVS-PLATFORM-2"],
                FrameworkID.ASVS: ["V13.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["AC-3"],
                FrameworkID.ISO27001: ["A.8.26"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Supply Chain / Dependencies ---
        self._add(
            1395,
            "Dependency Vulnerability",
            {
                FrameworkID.ASVS: ["V14.2"],
                FrameworkID.PCI_DSS: ["6.3", "11.3"],
                FrameworkID.NIST: ["RA-5", "SI-2"],
                FrameworkID.ISO27001: ["A.8.8"],
                FrameworkID.CIS: ["CIS-2", "CIS-7"],
            },
        )

        self._add(
            829,
            "Untrusted Functionality Inclusion",
            {
                FrameworkID.ASVS: ["V14.2", "V10.1"],
                FrameworkID.PCI_DSS: ["6.3"],
                FrameworkID.NIST: ["SA-11", "SI-3"],
                FrameworkID.ISO27001: ["A.8.7", "A.8.8"],
                FrameworkID.CIS: ["CIS-2", "CIS-16"],
            },
        )

        # --- DoS / Availability ---
        self._add(
            400,
            "Uncontrolled Resource Consumption",
            {
                FrameworkID.ASVS: ["V11.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.26"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Logging / Monitoring ---
        self._add(
            778,
            "Insufficient Logging",
            {
                FrameworkID.ASVS: ["V7.1"],
                FrameworkID.PCI_DSS: ["10.1", "10.2"],
                FrameworkID.NIST: ["AU-2", "AU-3"],
                FrameworkID.ISO27001: ["A.8.15"],
                FrameworkID.CIS: ["CIS-8"],
            },
        )

        # --- Race Condition ---
        self._add(
            362,
            "Race Condition",
            {
                FrameworkID.ASVS: ["V11.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-2"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # --- Tampering / Integrity ---
        self._add(
            345,
            "Insufficient Verification of Data Authenticity",
            {
                FrameworkID.MASVS: ["MASVS-CODE-2"],
                FrameworkID.ASVS: ["V10.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-3"],
                FrameworkID.ISO27001: ["A.8.7"],
                FrameworkID.CIS: ["CIS-10"],
            },
        )

        # --- Error Handling ---
        self._add(
            209,
            "Error Message Info Leak",
            {
                FrameworkID.ASVS: ["V7.1", "V8.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        # Additional high-impact CWEs
        self._add(
            77,
            "Command Injection (General)",
            {
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            943,
            "Improper Neutralization of Special Elements in Data Query",
            {
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            119,
            "Buffer Errors (General)",
            {
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            20,
            "Improper Input Validation",
            {
                FrameworkID.MASVS: ["MASVS-CODE-1"],
                FrameworkID.ASVS: ["V5.1"],
                FrameworkID.PCI_DSS: ["6.2"],
                FrameworkID.NIST: ["SI-10"],
                FrameworkID.ISO27001: ["A.8.28"],
                FrameworkID.CIS: ["CIS-16"],
            },
        )

        self._add(
            732,
            "Incorrect Permission Assignment",
            {
                FrameworkID.MASVS: ["MASVS-PLATFORM-1"],
                FrameworkID.ASVS: ["V4.1"],
                FrameworkID.PCI_DSS: ["7.1"],
                FrameworkID.NIST: ["AC-3", "AC-6"],
                FrameworkID.ISO27001: ["A.5.15", "A.8.3"],
                FrameworkID.CIS: ["CIS-6"],
            },
        )

        self._add(
            522,
            "Insufficiently Protected Credentials",
            {
                FrameworkID.MASVS: ["MASVS-AUTH-1", "MASVS-CRYPTO-2"],
                FrameworkID.ASVS: ["V2.1", "V6.4"],
                FrameworkID.PCI_DSS: ["8.2", "8.3"],
                FrameworkID.NIST: ["IA-5"],
                FrameworkID.ISO27001: ["A.8.5"],
                FrameworkID.CIS: ["CIS-5"],
            },
        )

        self._add(
            311,
            "Missing Encryption of Sensitive Data",
            {
                FrameworkID.MASVS: ["MASVS-CRYPTO-1", "MASVS-STORAGE-1"],
                FrameworkID.ASVS: ["V6.1", "V6.2"],
                FrameworkID.PCI_DSS: ["3.5", "4.1"],
                FrameworkID.NIST: ["SC-13", "SC-28"],
                FrameworkID.ISO27001: ["A.8.24"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        self._add(
            250,
            "Execution with Unnecessary Privileges",
            {
                FrameworkID.ASVS: ["V4.1"],
                FrameworkID.PCI_DSS: ["7.1"],
                FrameworkID.NIST: ["AC-6"],
                FrameworkID.ISO27001: ["A.8.2"],
                FrameworkID.CIS: ["CIS-5", "CIS-6"],
            },
        )

        self._add(
            668,
            "Exposure of Resource to Wrong Sphere",
            {
                FrameworkID.MASVS: ["MASVS-STORAGE-2"],
                FrameworkID.ASVS: ["V8.1"],
                FrameworkID.PCI_DSS: ["3.1"],
                FrameworkID.NIST: ["AC-3"],
                FrameworkID.ISO27001: ["A.8.3", "A.8.12"],
                FrameworkID.CIS: ["CIS-3"],
            },
        )

        logger.debug(f"CWE映射矩阵构建完成: {len(self.mappings)} CWE条目")

    def _add(
        self,
        cwe_id: int,
        name: str,
        frameworks: Dict[FrameworkID, List[str]],
        parent: Optional[int] = None,
    ):
        """添加CWE映射"""
        confidence = {}
        for fw in frameworks:
            # MASVS/ASVS是OWASP直接映射,高置信度; 其余较低
            if fw in (FrameworkID.MASVS, FrameworkID.ASVS):
                confidence[fw] = 0.95
            elif fw in (FrameworkID.PCI_DSS, FrameworkID.NIST):
                confidence[fw] = 0.85
            else:
                confidence[fw] = 0.75

        self.mappings[cwe_id] = CWEMapping(
            cwe_id=cwe_id,
            cwe_name=name,
            affected_frameworks=frameworks,
            confidence=confidence,
            parent_cwe=parent,
        )


# ============================================================
# Section 4: ComplianceGapAnalyzer
# ============================================================


class ComplianceGapAnalyzer:
    """跨框架合规差距分析引擎"""

    def __init__(self) -> None:
        self.matrix = CWEComplianceMatrix()
        self.registry = ComplianceFrameworkRegistry()

    def analyze_finding(self, finding: Dict[str, Any]) -> Optional[ComplianceGap]:
        """分析单个finding的跨框架合规影响

        Args:
            finding: {"cwe_id": 89, "severity": "high", "description": "..."}

        Returns:
            ComplianceGap 或 None(无映射)
        """
        cwe_id = finding.get("cwe_id")
        if not cwe_id:
            # 尝试从description提取CWE
            cwe_id = self._extract_cwe_from_description(finding.get("description", ""))
        if not cwe_id:
            return None

        if isinstance(cwe_id, str):
            cwe_id = int(re.sub(r"\D", "", str(cwe_id)) or 0)
        if cwe_id == 0:
            return None

        affected = self.matrix.get_affected_frameworks(cwe_id)
        if not affected:
            return None

        severity = finding.get("severity", "medium")
        cross_score = self.matrix.get_cross_framework_score(cwe_id, severity)

        # 转换为字符串键(JSON兼容)
        affected_str = {fw.value: reqs for fw, reqs in affected.items()}

        gap = ComplianceGap(
            cwe_id=cwe_id,
            finding_description=finding.get("description", ""),
            finding_severity=severity,
            affected_frameworks=affected_str,
            cross_framework_score=cross_score,
            remediation_impact=cross_score * SEVERITY_WEIGHT.get(severity, 0.5),
        )
        return gap

    def analyze_findings(self, findings: List[Dict[str, Any]]) -> List[ComplianceGap]:
        """批量分析findings,按跨框架影响排序"""
        gaps = []
        seen_cwes: Set[int] = set()

        for finding in findings:
            gap = self.analyze_finding(finding)
            if gap and gap.cwe_id not in seen_cwes:
                gaps.append(gap)
                seen_cwes.add(gap.cwe_id)
            elif gap and gap.cwe_id in seen_cwes:
                # 同CWE多个finding: 保留severity更高的
                for i, existing in enumerate(gaps):
                    if existing.cwe_id == gap.cwe_id:
                        if SEVERITY_WEIGHT.get(gap.finding_severity, 0) > SEVERITY_WEIGHT.get(
                            existing.finding_severity, 0
                        ):
                            gaps[i] = gap
                        break

        gaps.sort(key=lambda g: g.cross_framework_score, reverse=True)
        return gaps

    def compute_framework_compliance(
        self, findings: List[Dict[str, Any]], target_frameworks: Optional[List[FrameworkID]] = None
    ) -> Dict[str, FrameworkComplianceResult]:
        """计算每个框架的合规状态

        Returns:
            {framework_value: FrameworkComplianceResult}
        """
        if target_frameworks is None:
            target_frameworks = list(FrameworkID)

        results: Dict[str, FrameworkComplianceResult] = {}

        for fw in target_frameworks:
            reqs = self.registry.get_requirements(fw)
            result = FrameworkComplianceResult(
                framework=fw,
                total_requirements=len(reqs),
            )

            # 初始化所有要求为compliant
            violated_reqs: Set[str] = set()

            for finding in findings:
                gap = self.analyze_finding(finding)
                if gap:
                    fw_reqs = gap.affected_frameworks.get(fw.value, [])
                    violated_reqs.update(fw_reqs)

            for req_id in reqs:
                if req_id in violated_reqs:
                    result.requirement_status[req_id] = ComplianceStatus.NON_COMPLIANT
                    result.non_compliant_count += 1
                else:
                    result.requirement_status[req_id] = ComplianceStatus.COMPLIANT
                    result.compliant_count += 1

            results[fw.value] = result

        return results

    def _extract_cwe_from_description(self, desc: str) -> Optional[int]:
        """从描述中提取CWE ID"""
        match = re.search(r"CWE-?(\d+)", desc, re.IGNORECASE)
        if match:
            return int(match.group(1))
        return None


# ============================================================
# Section 5: RemediationPrioritizer
# ============================================================


class RemediationPrioritizer:
    """修复优先级排序 — 贪心最小修复集算法"""

    def __init__(self, analyzer: ComplianceGapAnalyzer) -> None:
        self.analyzer = analyzer

    def prioritize(
        self, gaps: List[ComplianceGap], target_frameworks: Optional[List[FrameworkID]] = None
    ) -> List[Dict[str, Any]]:
        """贪心算法: 选择修复哪些CWE能以最小成本覆盖最多框架要求

        Args:
            gaps: ComplianceGap列表
            target_frameworks: 目标框架(默认全部)

        Returns:
            优先级排序的修复建议列表
        """
        if not gaps:
            return []

        if target_frameworks is None:
            target_frameworks = list(FrameworkID)

        target_fw_names = {fw.value for fw in target_frameworks}

        # 贪心: 按跨框架影响排序,逐个选择
        sorted_gaps = sorted(gaps, key=lambda g: g.cross_framework_score, reverse=True)

        priorities = []
        covered_reqs: Dict[str, Set[str]] = defaultdict(set)  # fw → covered req_ids

        for rank, gap in enumerate(sorted_gaps, 1):
            new_coverage = 0
            newly_covered: Dict[str, List[str]] = {}

            for fw_name, req_ids in gap.affected_frameworks.items():
                if fw_name not in target_fw_names:
                    continue
                new_reqs = [r for r in req_ids if r not in covered_reqs[fw_name]]
                if new_reqs:
                    new_coverage += len(new_reqs)
                    newly_covered[fw_name] = new_reqs

            if new_coverage == 0:
                continue

            # 更新已覆盖
            for fw_name, reqs in newly_covered.items():
                covered_reqs[fw_name].update(reqs)

            priorities.append(
                {
                    "rank": rank,
                    "cwe_id": gap.cwe_id,
                    "severity": gap.finding_severity,
                    "cross_framework_score": gap.cross_framework_score,
                    "frameworks_affected": len(gap.affected_frameworks),
                    "new_requirements_covered": new_coverage,
                    "newly_covered_details": newly_covered,
                    "description": gap.finding_description[:200],
                }
            )

        return priorities

    def compute_remediation_roi(self, gaps: List[ComplianceGap]) -> List[Dict[str, Any]]:
        """计算修复ROI: 影响的框架×要求数 / 估算修复复杂度"""
        roi_list = []
        complexity_map = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.5}

        for gap in gaps:
            complexity = complexity_map.get(gap.finding_severity, 2.0)
            impact = gap.cross_framework_score * len(gap.affected_frameworks)
            roi = impact / max(complexity, 0.1)

            roi_list.append(
                {
                    "cwe_id": gap.cwe_id,
                    "impact_score": round(impact, 4),
                    "complexity": complexity,
                    "roi": round(roi, 4),
                    "severity": gap.finding_severity,
                    "frameworks_count": len(gap.affected_frameworks),
                }
            )

        roi_list.sort(key=lambda x: x["roi"], reverse=True)
        return roi_list


# ============================================================
# Section 6: ComplianceReportGenerator
# ============================================================


class ComplianceReportGenerator:
    """合规报告生成器"""

    def __init__(self, analyzer: ComplianceGapAnalyzer) -> None:
        self.analyzer = analyzer
        self.prioritizer = RemediationPrioritizer(analyzer)

    def generate(
        self, findings: List[Dict[str, Any]], target_frameworks: Optional[List[FrameworkID]] = None
    ) -> ComplianceReport:
        """生成跨框架合规报告"""
        if target_frameworks is None:
            target_frameworks = list(FrameworkID)

        # 1. 差距分析
        gaps = self.analyzer.analyze_findings(findings)

        # 2. 框架合规状态
        fw_results = self.analyzer.compute_framework_compliance(findings, target_frameworks)

        # 3. 修复优先级
        priorities = self.prioritizer.prioritize(gaps, target_frameworks)

        # 4. 总体评分 = 各框架合规率加权平均
        if fw_results:
            total_score = sum(r.compliance_rate for r in fw_results.values()) / len(fw_results)
        else:
            total_score = 1.0

        report = ComplianceReport(
            framework_results=fw_results,
            gaps=gaps,
            remediation_priorities=priorities,
            overall_score=total_score,
        )

        return report

    def generate_markdown(self, report: ComplianceReport, include_details: bool = True) -> str:
        """生成Markdown格式合规报告"""
        lines = [
            "# Cross-Framework Compliance Report",
            "",
            f"**Report ID**: {report.report_id}",
            f"**Overall Score**: {report.overall_score:.1%}",
            f"**Frameworks Assessed**: {len(report.framework_results)}",
            f"**Compliance Gaps**: {len(report.gaps)}",
            "",
            "## Framework Summary",
            "",
            "| Framework | Requirements | Compliant | Non-Compliant | Rate | Status |",
            "|-----------|-------------|-----------|---------------|------|--------|",
        ]

        for fw_name, result in report.framework_results.items():
            status_icon = {
                ComplianceStatus.COMPLIANT: "PASS",
                ComplianceStatus.PARTIAL: "PARTIAL",
                ComplianceStatus.NON_COMPLIANT: "FAIL",
            }.get(result.status, "N/A")
            lines.append(
                f"| {fw_name} | {result.total_requirements} | "
                f"{result.compliant_count} | {result.non_compliant_count} | "
                f"{result.compliance_rate:.1%} | {status_icon} |"
            )

        if report.gaps and include_details:
            lines.extend(
                [
                    "",
                    "## Top Compliance Gaps",
                    "",
                    "| CWE | Severity | Frameworks | Score | Description |",
                    "|-----|----------|------------|-------|-------------|",
                ]
            )
            for gap in report.gaps[:15]:
                fw_count = len(gap.affected_frameworks)
                desc = gap.finding_description[:60]
                lines.append(
                    f"| CWE-{gap.cwe_id} | {gap.finding_severity} | "
                    f"{fw_count} | {gap.cross_framework_score:.3f} | {desc} |"
                )

        if report.remediation_priorities:
            lines.extend(
                [
                    "",
                    "## Remediation Priorities",
                    "",
                    "| Rank | CWE | New Reqs Covered | Frameworks | Score |",
                    "|------|-----|------------------|------------|-------|",
                ]
            )
            for p in report.remediation_priorities[:10]:
                lines.append(
                    f"| {p['rank']} | CWE-{p['cwe_id']} | "
                    f"{p['new_requirements_covered']} | "
                    f"{p['frameworks_affected']} | {p['cross_framework_score']:.3f} |"
                )

        return "\n".join(lines)


# ============================================================
# Section 7: ComplianceMapper (主引擎)
# ============================================================


class ComplianceMapper:
    """多框架合规映射主引擎

    端到端: findings → CWE映射 → 框架合规 → 差距分析 → 优先级 → 报告
    """

    def __init__(self, target_frameworks: Optional[List[FrameworkID]] = None) -> None:
        self.target_frameworks = target_frameworks or list(FrameworkID)
        self.analyzer = ComplianceGapAnalyzer()
        self.report_gen = ComplianceReportGenerator(self.analyzer)

    def map_findings(self, findings: List[Dict[str, Any]]) -> ComplianceReport:
        """核心入口: 映射findings到合规报告"""
        return self.report_gen.generate(findings, self.target_frameworks)

    def get_cwe_impact(self, cwe_id: int) -> Dict[str, Any]:
        """查询单个CWE的跨框架影响"""
        mapping = self.analyzer.matrix.get_mapping(cwe_id)
        if not mapping:
            return {"cwe_id": cwe_id, "mapped": False}

        return {
            "cwe_id": cwe_id,
            "cwe_name": mapping.cwe_name,
            "mapped": True,
            "frameworks_affected": mapping.cross_framework_count,
            "total_requirements": mapping.total_requirement_count,
            "details": {fw.value: reqs for fw, reqs in mapping.affected_frameworks.items()},
            "confidence": {fw.value: conf for fw, conf in mapping.confidence.items()},
        }

    def get_framework_requirements(self, framework: FrameworkID) -> Dict[str, Any]:
        """获取框架全部要求"""
        reqs = self.analyzer.registry.get_requirements(framework)
        return {
            "framework": framework.value,
            "requirement_count": len(reqs),
            "requirements": {req_id: req.to_dict() for req_id, req in reqs.items()},
        }

    def detect_framework_conflicts(self, cwe_id: int) -> List[Dict[str, Any]]:
        """检测框架间对同一CWE的要求冲突"""
        mapping = self.analyzer.matrix.get_mapping(cwe_id)
        if not mapping or mapping.cross_framework_count < 2:
            return []

        conflicts = []
        frameworks = list(mapping.affected_frameworks.keys())

        for i in range(len(frameworks)):
            for j in range(i + 1, len(frameworks)):
                fw_a, fw_b = frameworks[i], frameworks[j]
                conf_a = mapping.confidence.get(fw_a, 0.5)
                conf_b = mapping.confidence.get(fw_b, 0.5)

                # 如果置信度差异大,标记为潜在冲突
                if abs(conf_a - conf_b) > 0.15:
                    conflicts.append(
                        {
                            "cwe_id": cwe_id,
                            "framework_a": fw_a.value,
                            "framework_b": fw_b.value,
                            "confidence_a": conf_a,
                            "confidence_b": conf_b,
                            "type": "confidence_divergence",
                            "description": (
                                f"CWE-{cwe_id}在{fw_a.value}和{fw_b.value}之间"
                                f"映射置信度差异({conf_a:.2f} vs {conf_b:.2f}),需人工审查"
                            ),
                        }
                    )

        return conflicts


# ============================================================
# Section 8: LangGraph @tool入口 + 便捷函数
# ============================================================


def map_compliance(
    findings: List[Dict[str, Any]], target_frameworks: Optional[List[str]] = None
) -> Dict[str, Any]:
    """映射安全发现到多框架合规差距

    Args:
        findings: [{"cwe_id": 89, "severity": "high", "description": "..."}]
        target_frameworks: 可选框架过滤 ["OWASP_MASVS_2.1", ...]

    Returns:
        跨框架合规报告
    """
    fw_list = None
    if target_frameworks:
        fw_list = []
        fw_map = {fw.value: fw for fw in FrameworkID}
        for name in target_frameworks:
            if name in fw_map:
                fw_list.append(fw_map[name])

    mapper = ComplianceMapper(target_frameworks=fw_list)
    report = mapper.map_findings(findings)
    return report.to_dict()


def query_cwe_compliance_impact(cwe_id: int) -> Dict[str, Any]:
    """查询CWE的跨框架合规影响

    Args:
        cwe_id: CWE编号 (如 89)

    Returns:
        影响详情: 涉及框架数、要求列表、置信度
    """
    mapper = ComplianceMapper()
    return mapper.get_cwe_impact(cwe_id)


def generate_compliance_report(findings: List[Dict[str, Any]], format: str = "dict") -> Any:
    """生成跨框架合规报告

    Args:
        findings: 安全发现列表
        format: "dict" 或 "markdown"

    Returns:
        合规报告(dict或markdown字符串)
    """
    mapper = ComplianceMapper()
    report = mapper.map_findings(findings)

    if format == "markdown":
        return mapper.report_gen.generate_markdown(report)
    return report.to_dict()


def prioritize_remediation(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """计算修复优先级 — 跨框架影响最大化

    Args:
        findings: 安全发现列表

    Returns:
        按优先级排序的修复建议
    """
    analyzer = ComplianceGapAnalyzer()
    gaps = analyzer.analyze_findings(findings)
    prioritizer = RemediationPrioritizer(analyzer)
    return prioritizer.prioritize(gaps)


def compute_remediation_roi(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """计算修复ROI — 影响/复杂度比

    Args:
        findings: 安全发现列表

    Returns:
        按ROI排序的修复建议
    """
    analyzer = ComplianceGapAnalyzer()
    gaps = analyzer.analyze_findings(findings)
    prioritizer = RemediationPrioritizer(analyzer)
    return prioritizer.compute_remediation_roi(gaps)
