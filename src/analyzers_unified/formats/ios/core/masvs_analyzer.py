#!/usr/bin/env python3
"""
MASVS标准合规分析器

实现OWASP Mobile Application Security Verification Standard (MASVS)
标准的合规性检查，提供全面的移动应用安全验证。

MASVS标准包括:
- V1: 架构、设计和威胁建模要求
- V2: 数据存储和隐私要求
- V3: 加密要求
- V4: 认证和会话管理要求
- V5: 网络通信要求
- V6: 平台交互要求
- V7: 代码质量和构建设置要求
- V8: 弹性要求

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

import json
import logging
import os
import plistlib
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class MASVSLevel(Enum):
    """MASVS验证级别"""

    L1 = "L1"  # 标准安全
    L2 = "L2"  # 深度防御
    R = "R"  # 抵御逆向工程


class ComplianceStatus(Enum):
    """合规状态"""

    PASS = "pass"
    FAIL = "fail"
    WARNING = "warning"
    NOT_APPLICABLE = "not_applicable"
    NOT_TESTED = "not_tested"


@dataclass
class MASVSRequirement:
    """MASVS要求定义"""

    id: str
    category: str
    title: str
    description: str
    level: MASVSLevel
    test_cases: List[str]
    automated: bool = True


@dataclass
class ComplianceResult:
    """合规检查结果"""

    requirement_id: str
    status: ComplianceStatus
    score: float
    details: str
    evidence: List[str]
    recommendations: List[str]


class MASVSAnalyzer:
    """
    MASVS标准合规分析器

    根据OWASP MASVS标准对iOS应用进行全面的安全合规性检查
    """

    def __init__(self, level: MASVSLevel = MASVSLevel.L1) -> None:
        """
        初始化MASVS分析器

        Args:
            level: MASVS验证级别
        """
        self.level = level
        self.requirements = self._load_masvs_requirements()

        logger.info(f"MASVS分析器初始化完成，验证级别: {level.value}")

    def analyze(
        self, extraction_result: Dict[str, Any], context: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """
        执行MASVS合规分析

        Args:
            extraction_result: IPA提取结果
            context: 分析上下文

        Returns:
            Dict[str, Any]: MASVS合规分析结果
        """
        try:
            logger.info(f"开始MASVS {self.level.value} 级别合规分析")

            results = []
            total_score = 0.0
            applicable_count = 0

            # 对每个要求进行检查
            for requirement in self.requirements:
                if self._is_requirement_applicable(requirement):
                    result = self._check_requirement(requirement, extraction_result, context)
                    results.append(result)

                    if result.status != ComplianceStatus.NOT_APPLICABLE:
                        total_score += result.score
                        applicable_count += 1

            # 计算总体合规分数
            overall_score = (total_score / applicable_count) if applicable_count > 0 else 0.0

            # 生成摘要
            summary = self._generate_compliance_summary(results, overall_score)

            return {
                "masvs_level": self.level.value,
                "overall_score": overall_score,
                "total_requirements": len(results),
                "applicable_requirements": applicable_count,
                "summary": summary,
                "detailed_results": [self._result_to_dict(r) for r in results],
                "recommendations": self._generate_recommendations(results),
            }

        except Exception as e:
            logger.error(f"MASVS分析失败: {e}")
            return {"error": str(e)}

    def _load_masvs_requirements(self) -> List[MASVSRequirement]:
        """加载MASVS要求定义"""
        requirements = []

        # V1: 架构、设计和威胁建模要求
        requirements.extend(
            [
                MASVSRequirement(
                    id="MSTG-ARCH-1",
                    category="V1-Architecture",
                    title="应用组件安全设计",
                    description="应用的所有组件都已识别并已知其必要性",
                    level=MASVSLevel.L1,
                    test_cases=["检查Info.plist中的URL schemes", "分析应用权限使用"],
                ),
                MASVSRequirement(
                    id="MSTG-ARCH-2",
                    category="V1-Architecture",
                    title="安全控制措施",
                    description="安全控制措施从未仅在客户端强制执行",
                    level=MASVSLevel.L1,
                    test_cases=["检查客户端验证", "分析服务器端验证"],
                ),
            ]
        )

        # V2: 数据存储和隐私要求
        requirements.extend(
            [
                MASVSRequirement(
                    id="MSTG-STORAGE-1",
                    category="V2-DataStorage",
                    title="系统凭据存储",
                    description="系统凭据存储功能已适当使用以存储敏感数据",
                    level=MASVSLevel.L1,
                    test_cases=["检查Keychain使用", "分析敏感数据存储"],
                ),
                MASVSRequirement(
                    id="MSTG-STORAGE-2",
                    category="V2-DataStorage",
                    title="第三方键盘敏感数据",
                    description="敏感数据不得与第三方键盘共享",
                    level=MASVSLevel.L1,
                    test_cases=["检查textContentType设置", "分析输入字段安全性"],
                ),
                MASVSRequirement(
                    id="MSTG-STORAGE-12",
                    category="V2-DataStorage",
                    title="个人身份信息处理",
                    description="应用处理个人身份信息时符合隐私最佳实践",
                    level=MASVSLevel.L1,
                    test_cases=["检查隐私清单", "分析数据收集实践"],
                ),
            ]
        )

        # V3: 加密要求
        requirements.extend(
            [
                MASVSRequirement(
                    id="MSTG-CRYPTO-1",
                    category="V3-Cryptography",
                    title="加密密钥管理",
                    description="应用不依赖于对称加密，其密钥直接硬编码在代码中",
                    level=MASVSLevel.L1,
                    test_cases=["扫描硬编码密钥", "检查密钥生成机制"],
                ),
                MASVSRequirement(
                    id="MSTG-CRYPTO-2",
                    category="V3-Cryptography",
                    title="加密算法标准",
                    description="应用使用经过验证的加密原语实现",
                    level=MASVSLevel.L1,
                    test_cases=["检查CommonCrypto使用", "分析加密算法选择"],
                ),
            ]
        )

        # V4: 认证和会话管理要求
        requirements.extend(
            [
                MASVSRequirement(
                    id="MSTG-AUTH-1",
                    category="V4-Authentication",
                    title="远程服务认证",
                    description="如果应用向用户提供对远程服务的访问，则在远程端点上执行某种形式的身份验证",
                    level=MASVSLevel.L1,
                    test_cases=["检查API认证", "分析会话管理"],
                ),
                MASVSRequirement(
                    id="MSTG-AUTH-8",
                    category="V4-Authentication",
                    title="生物识别认证",
                    description="生物识别身份验证（如果有）不受事件绑定",
                    level=MASVSLevel.L2,
                    test_cases=["检查Touch ID/Face ID实现", "分析生物识别安全性"],
                ),
            ]
        )

        # V5: 网络通信要求
        requirements.extend(
            [
                MASVSRequirement(
                    id="MSTG-NETWORK-1",
                    category="V5-Network",
                    title="TLS安全通信",
                    description="数据在网络上使用TLS加密传输",
                    level=MASVSLevel.L1,
                    test_cases=["检查ATS配置", "分析网络安全设置"],
                ),
                MASVSRequirement(
                    id="MSTG-NETWORK-2",
                    category="V5-Network",
                    title="TLS配置验证",
                    description="TLS设置符合当前最佳实践",
                    level=MASVSLevel.L1,
                    test_cases=["检查TLS版本", "分析加密套件"],
                ),
            ]
        )

        # V6: 平台交互要求
        requirements.extend(
            [
                MASVSRequirement(
                    id="MSTG-PLATFORM-1",
                    category="V6-Platform",
                    title="权限最小化原则",
                    description="应用仅请求必需的权限",
                    level=MASVSLevel.L1,
                    test_cases=["分析权限声明", "检查权限使用合理性"],
                ),
                MASVSRequirement(
                    id="MSTG-PLATFORM-2",
                    category="V6-Platform",
                    title="外部源输入验证",
                    description="来自外部源和用户的所有输入都已验证，并在必要时进行清理",
                    level=MASVSLevel.L1,
                    test_cases=["检查输入验证", "分析URL scheme处理"],
                ),
            ]
        )

        # V8: 弹性要求 (仅L2和R级别)
        if self.level in [MASVSLevel.L2, MASVSLevel.R]:
            requirements.extend(
                [
                    MASVSRequirement(
                        id="MSTG-RESILIENCE-1",
                        category="V8-Resilience",
                        title="反调试检测",
                        description="应用检测并响应已知调试工具和技术的存在",
                        level=MASVSLevel.R,
                        test_cases=["检查反调试代码", "分析调试器检测"],
                    ),
                    MASVSRequirement(
                        id="MSTG-RESILIENCE-3",
                        category="V8-Resilience",
                        title="反篡改检测",
                        description="应用检测并响应其自身沙盒中可执行文件和关键数据的篡改",
                        level=MASVSLevel.R,
                        test_cases=["检查完整性验证", "分析反篡改机制"],
                    ),
                ]
            )

        return requirements

    def _is_requirement_applicable(self, requirement: MASVSRequirement) -> bool:
        """判断要求是否适用于当前验证级别"""
        if self.level == MASVSLevel.L1:
            return requirement.level == MASVSLevel.L1
        if self.level == MASVSLevel.L2:
            return requirement.level in [MASVSLevel.L1, MASVSLevel.L2]
        if self.level == MASVSLevel.R:
            return True  # R级别包含所有要求
        return False

    def _check_requirement(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """检查单个MASVS要求"""
        try:
            # 根据要求ID调用相应的检查方法。要求ID用连字符(MSTG-NETWORK-1),
            # 方法名用下划线(_check_mstg_network_1) — 必须转换, 否则 getattr 恒 None
            # 导致所有已实现检查静默 NOT_TESTED。
            method_id = requirement.id.lower().replace("-", "_")
            check_method = getattr(self, f"_check_{method_id}", None)
            if check_method:
                return check_method(requirement, extraction_result, context)
            return self._default_check(requirement, extraction_result, context)

        except Exception as e:
            logger.error(f"要求检查失败 {requirement.id}: {e}")
            return ComplianceResult(
                requirement_id=requirement.id,
                status=ComplianceStatus.NOT_TESTED,
                score=0.0,
                details=f"检查执行失败: {e!s}",
                evidence=[],
                recommendations=["手动验证此要求"],
            )

    def _check_mstg_storage_1(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """检查系统凭据存储使用"""
        evidence = []
        recommendations = []
        score = 0.0
        status = ComplianceStatus.FAIL

        # 检查是否使用Keychain
        app_info = extraction_result.get("app_info", {})
        bundle_info = app_info.get("bundle_info", {})

        # 检查Keychain相关权限
        if "keychain-access-groups" in bundle_info:
            evidence.append("发现Keychain访问组配置")
            score += 0.5

        # 这里应该添加更多Keychain使用检查
        # 如扫描代码中的SecItemAdd, SecItemCopyMatching等API调用

        if score >= 0.5:
            status = ComplianceStatus.PASS
            details = "应用正确使用系统凭据存储"
        else:
            details = "未检测到系统凭据存储的使用"
            recommendations.append("使用iOS Keychain存储敏感数据如密码、令牌等")

        return ComplianceResult(
            requirement_id=requirement.id,
            status=status,
            score=score,
            details=details,
            evidence=evidence,
            recommendations=recommendations,
        )

    def _check_mstg_network_1(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """检查TLS安全通信"""
        evidence = []
        recommendations = []
        score = 0.0
        status = ComplianceStatus.FAIL

        app_info = extraction_result.get("app_info", {})
        bundle_info = app_info.get("bundle_info", {})

        # 检查App Transport Security (ATS)设置
        ats_settings = bundle_info.get("NSAppTransportSecurity", {})

        if ats_settings:
            evidence.append("发现App Transport Security配置")

            # 检查是否禁用了ATS
            if ats_settings.get("NSAllowsArbitraryLoads", False):
                evidence.append("警告: 发现NSAllowsArbitraryLoads=true，ATS被全局禁用")
                recommendations.append("避免全局禁用ATS，使用域名例外配置")
                score += 0.2
            else:
                evidence.append("ATS未被全局禁用")
                score += 0.8

            # 检查域名例外配置
            exceptions = ats_settings.get("NSExceptionDomains", {})
            if exceptions:
                evidence.append(f"发现{len(exceptions)}个域名例外配置")
                for domain, config in exceptions.items():
                    if config.get("NSExceptionAllowsInsecureHTTPLoads", False):
                        evidence.append(f"警告: 域名{domain}允许HTTP连接")
                        recommendations.append(f"为域名{domain}启用HTTPS连接")
        else:
            evidence.append("未发现App Transport Security配置")
            score += 1.0  # 默认启用ATS

        if score >= 0.7:
            status = ComplianceStatus.PASS
            details = "网络通信安全配置良好"
        elif score >= 0.4:
            status = ComplianceStatus.WARNING
            details = "网络通信安全配置存在问题"
        else:
            details = "网络通信安全配置严重不足"

        return ComplianceResult(
            requirement_id=requirement.id,
            status=status,
            score=score,
            details=details,
            evidence=evidence,
            recommendations=recommendations,
        )

    def _check_mstg_platform_1(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """检查权限最小化原则"""
        evidence = []
        recommendations = []
        score = 1.0  # 默认满分，发现不合理权限时扣分
        status = ComplianceStatus.PASS

        app_info = extraction_result.get("app_info", {})
        bundle_info = app_info.get("bundle_info", {})

        # 定义权限风险等级
        high_risk_permissions = [
            "NSContactsUsageDescription",  # 通讯录
            "NSLocationAlwaysUsageDescription",  # 始终定位
            "NSHealthShareUsageDescription",  # 健康数据
        ]

        medium_risk_permissions = [
            "NSCameraUsageDescription",  # 相机
            "NSMicrophoneUsageDescription",  # 麦克风
            "NSPhotoLibraryUsageDescription",  # 相册
            "NSLocationWhenInUseUsageDescription",  # 使用时定位
        ]

        # 检查权限声明
        declared_permissions = []
        for key in bundle_info.keys():
            if "UsageDescription" in key:
                declared_permissions.append(key)

        evidence.append(f"应用声明了{len(declared_permissions)}个权限")

        # 评估权限合理性
        for permission in declared_permissions:
            if permission in high_risk_permissions:
                evidence.append(f"高风险权限: {permission}")
                score -= 0.3
                recommendations.append(f"仔细评估{permission}权限的必要性")
            elif permission in medium_risk_permissions:
                evidence.append(f"中等风险权限: {permission}")
                score -= 0.1

        # 权限过多检查
        if len(declared_permissions) > 10:
            evidence.append(f"权限数量较多({len(declared_permissions)}个)")
            score -= 0.2
            recommendations.append("考虑减少不必要的权限请求")

        score = max(0.0, score)  # 确保分数不为负

        if score >= 0.8:
            status = ComplianceStatus.PASS
            details = "权限声明遵循最小化原则"
        elif score >= 0.5:
            status = ComplianceStatus.WARNING
            details = "权限声明基本合理，但有改进空间"
        else:
            status = ComplianceStatus.FAIL
            details = "权限声明过于宽泛，不符合最小化原则"

        return ComplianceResult(
            requirement_id=requirement.id,
            status=status,
            score=score,
            details=details,
            evidence=evidence,
            recommendations=recommendations,
        )

    @staticmethod
    def _bundle_info(extraction_result: Dict[str, Any]) -> Dict[str, Any]:
        bi = extraction_result.get("app_info", {}).get("bundle_info", {})
        return bi if isinstance(bi, dict) else {}

    @staticmethod
    def _url_schemes(bundle_info: Dict[str, Any]) -> List[str]:
        url_types = bundle_info.get("CFBundleURLTypes", [])
        if not isinstance(url_types, list):
            return []
        return [
            s for t in url_types if isinstance(t, dict) for s in (t.get("CFBundleURLSchemes") or [])
        ]

    def _check_mstg_network_2(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """TLS 配置验证 — 检测 ATS 例外域中过时的最低 TLS 版本。"""
        evidence: List[str] = []
        recommendations: List[str] = []
        bundle_info = self._bundle_info(extraction_result)
        ats = bundle_info.get("NSAppTransportSecurity", {})
        exceptions = ats.get("NSExceptionDomains", {}) if isinstance(ats, dict) else {}
        weak = []
        if isinstance(exceptions, dict):
            for domain, cfg in exceptions.items():
                if isinstance(cfg, dict):
                    tls = cfg.get("NSExceptionMinimumTLSVersion")
                    if tls in ("TLSv1.0", "TLSv1.1"):
                        weak.append(f"{domain}: {tls}")
        if weak:
            evidence.append(f"发现 {len(weak)} 个域名允许过时 TLS: {', '.join(weak[:10])}")
            recommendations.append("将 NSExceptionMinimumTLSVersion 提升至 TLSv1.2 及以上")
            return ComplianceResult(
                requirement.id,
                ComplianceStatus.FAIL,
                0.2,
                "存在弱 TLS 版本配置",
                evidence,
                recommendations,
            )
        evidence.append("未发现降级 TLS 版本的域名例外")
        return ComplianceResult(
            requirement.id,
            ComplianceStatus.PASS,
            1.0,
            "TLS 版本配置符合最佳实践",
            evidence,
            recommendations,
        )

    def _check_mstg_platform_2(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """外部源输入验证 — 自定义 URL Scheme 是外部输入入口, 需校验。"""
        evidence: List[str] = []
        recommendations: List[str] = []
        schemes = self._url_schemes(self._bundle_info(extraction_result))
        if schemes:
            evidence.append(
                f"注册 {len(schemes)} 个自定义 URL Scheme (外部输入入口): {', '.join(schemes[:10])}"
            )
            recommendations.append(
                "对 URL Scheme 处理器所有入参严格校验/清理, 优先 Universal Links"
            )
            return ComplianceResult(
                requirement.id,
                ComplianceStatus.WARNING,
                0.5,
                "存在自定义 URL Scheme 输入面, 需确认输入验证",
                evidence,
                recommendations,
            )
        evidence.append("未注册自定义 URL Scheme")
        return ComplianceResult(
            requirement.id,
            ComplianceStatus.PASS,
            1.0,
            "无自定义 URL Scheme 外部输入面",
            evidence,
            recommendations,
        )

    def _check_mstg_arch_1(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """应用组件安全设计 — 静态识别暴露组件 (URL Scheme/权限/后台模式)。"""
        evidence: List[str] = []
        recommendations: List[str] = []
        bundle_info = self._bundle_info(extraction_result)
        schemes = self._url_schemes(bundle_info)
        perms = sorted(k for k in bundle_info if k.endswith("UsageDescription"))
        bg_modes = bundle_info.get("UIBackgroundModes", [])
        bg_count = len(bg_modes) if isinstance(bg_modes, list) else 0
        evidence.append(
            f"识别组件: {len(schemes)} URL Scheme / {len(perms)} 敏感权限 / {bg_count} 后台模式"
        )
        surface = len(schemes) + len(perms) + bg_count
        if surface > 10:
            recommendations.append("暴露面较大, 复核每个 URL Scheme/权限/后台模式的必要性")
            return ComplianceResult(
                requirement.id,
                ComplianceStatus.WARNING,
                0.6,
                "暴露组件较多, 需确认必要性",
                evidence,
                recommendations,
            )
        return ComplianceResult(
            requirement.id,
            ComplianceStatus.PASS,
            1.0,
            "已识别应用暴露组件, 数量在合理范围",
            evidence,
            recommendations,
        )

    def _default_check(
        self,
        requirement: MASVSRequirement,
        extraction_result: Dict[str, Any],
        context: Optional[Dict] = None,
    ) -> ComplianceResult:
        """默认的要求检查方法"""
        return ComplianceResult(
            requirement_id=requirement.id,
            status=ComplianceStatus.NOT_TESTED,
            score=0.0,
            details=f"要求 {requirement.id} 需要手动验证",
            evidence=[f"自动检查方法未实现: {requirement.title}"],
            recommendations=["请手动验证此要求的合规性"],
        )

    def _generate_compliance_summary(
        self, results: List[ComplianceResult], overall_score: float
    ) -> Dict[str, Any]:
        """生成合规摘要"""
        summary = {
            "overall_score": overall_score,
            "grade": self._get_compliance_grade(overall_score),
            "status_counts": {
                "pass": 0,
                "fail": 0,
                "warning": 0,
                "not_applicable": 0,
                "not_tested": 0,
            },
            "category_scores": {},
        }

        # 统计各状态数量
        for result in results:
            summary["status_counts"][result.status.value] += 1

        # 计算各类别分数
        categories = {}
        for result in results:
            req = next((r for r in self.requirements if r.id == result.requirement_id), None)
            if req:
                category = req.category
                if category not in categories:
                    categories[category] = []
                categories[category].append(result.score)

        for category, scores in categories.items():
            summary["category_scores"][category] = sum(scores) / len(scores) if scores else 0.0

        return summary

    def _get_compliance_grade(self, score: float) -> str:
        """根据分数获取合规等级"""
        if score >= 0.9:
            return "A"
        if score >= 0.8:
            return "B"
        if score >= 0.7:
            return "C"
        if score >= 0.6:
            return "D"
        return "F"

    def _generate_recommendations(self, results: List[ComplianceResult]) -> List[str]:
        """生成改进建议"""
        recommendations = []

        # 收集所有建议
        for result in results:
            recommendations.extend(result.recommendations)

        # 去重并排序
        unique_recommendations = list(set(recommendations))
        unique_recommendations.sort()

        return unique_recommendations

    def _result_to_dict(self, result: ComplianceResult) -> Dict[str, Any]:
        """将结果对象转换为字典"""
        return {
            "requirement_id": result.requirement_id,
            "status": result.status.value,
            "score": result.score,
            "details": result.details,
            "evidence": result.evidence,
            "recommendations": result.recommendations,
        }
