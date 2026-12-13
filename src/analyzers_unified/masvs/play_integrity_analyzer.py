#!/usr/bin/env python3
"""
Play Integrity API 安全分析器
Innora-Sentinel P0-T3

实现Google Play Integrity API的静态检测和绕过评估
替代已废弃的SafetyNet Attestation API

参考来源:
- https://developer.android.com/google/play/integrity
- https://developer.android.com/google/play/integrity/verdicts
- https://android-developers.googleblog.com/2024/12/making-play-integrity-api-faster-resilient-private.html
- https://github.com/user1342/DISintegrity
- https://github.com/osm0sis/PlayIntegrityFork
"""

import logging
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class IntegrityVerdict(Enum):
    """Play Integrity判定结果"""

    MEETS_STRONG_INTEGRITY = "MEETS_STRONG_INTEGRITY"  # 强完整性（设备已通过最新安全更新）
    MEETS_DEVICE_INTEGRITY = "MEETS_DEVICE_INTEGRITY"  # 设备完整性（真实设备，bootloader锁定）
    MEETS_BASIC_INTEGRITY = "MEETS_BASIC_INTEGRITY"  # 基础完整性（可能root但未篡改）
    MEETS_VIRTUAL_INTEGRITY = "MEETS_VIRTUAL_INTEGRITY"  # 虚拟完整性（模拟器）
    NO_INTEGRITY = "NO_INTEGRITY"  # 无完整性
    UNKNOWN = "UNKNOWN"  # 未知


class ImplementationQuality(Enum):
    """实现质量评估"""

    EXCELLENT = "excellent"  # 优秀（服务端验证+多verdict处理+响应策略）
    GOOD = "good"  # 良好（服务端验证+verdict处理）
    FAIR = "fair"  # 一般（基础实现）
    POOR = "poor"  # 较差（仅客户端验证）
    NONE = "none"  # 无实现


class BypassRisk(Enum):
    """绕过风险等级"""

    CRITICAL = "critical"  # 极高风险（公开工具可绕过）
    HIGH = "high"  # 高风险（常见技术可绕过）
    MEDIUM = "medium"  # 中等风险（需要专业知识）
    LOW = "low"  # 低风险（难以绕过）
    MINIMAL = "minimal"  # 极低风险（需要硬件攻击）


class IntegrityFeature(Enum):
    """Play Integrity特性"""

    TOKEN_REQUEST = "token_request"  # Token请求
    SERVER_VERIFICATION = "server_verification"  # 服务端验证
    NONCE_GENERATION = "nonce_generation"  # Nonce生成
    VERDICT_PARSING = "verdict_parsing"  # Verdict解析
    DEVICE_VERDICT = "device_verdict"  # 设备完整性
    APP_VERDICT = "app_verdict"  # 应用完整性
    ACCOUNT_VERDICT = "account_verdict"  # 账户详情
    ENVIRONMENT_VERDICT = "environment_verdict"  # 环境详情
    TIERED_RESPONSE = "tiered_response"  # 分层响应
    ERROR_HANDLING = "error_handling"  # 错误处理
    WARMUP = "warmup"  # 预热调用


@dataclass
class IntegrityFinding:
    """Play Integrity检测发现"""

    feature: IntegrityFeature  # 相关特性
    title: str  # 发现标题
    description: str  # 详细描述
    quality: ImplementationQuality  # 实现质量
    bypass_risk: BypassRisk  # 绕过风险
    file_path: Optional[str] = None  # 相关文件
    line_number: Optional[int] = None  # 代码行号
    code_snippet: Optional[str] = None  # 代码片段
    evidence: List[str] = field(default_factory=list)  # 证据
    recommendations: List[str] = field(default_factory=list)  # 建议
    confidence: float = 0.8  # 置信度

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "feature": self.feature.value,
            "title": self.title,
            "description": self.description,
            "quality": self.quality.value,
            "bypass_risk": self.bypass_risk.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "evidence": self.evidence,
            "recommendations": self.recommendations,
            "confidence": self.confidence,
        }


@dataclass
class BypassTechnique:
    """绕过技术描述"""

    name: str  # 技术名称
    description: str  # 描述
    difficulty: str  # 难度（easy/medium/hard）
    tools: List[str] = field(default_factory=list)  # 使用工具
    detection_method: str = ""  # 检测方法
    mitigation: str = ""  # 缓解措施
    public_available: bool = True  # 是否公开可用


@dataclass
class PlayIntegrityAnalysisResult:
    """Play Integrity分析结果"""

    has_play_integrity: bool = False  # 是否使用Play Integrity
    has_safetynet: bool = False  # 是否使用SafetyNet（已废弃）
    implementation_quality: ImplementationQuality = ImplementationQuality.NONE
    overall_bypass_risk: BypassRisk = BypassRisk.CRITICAL
    features_detected: List[IntegrityFeature] = field(default_factory=list)
    findings: List[IntegrityFinding] = field(default_factory=list)
    bypass_techniques: List[BypassTechnique] = field(default_factory=list)
    score: float = 0.0  # 0-100分
    verdict_handling: Dict[str, bool] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    analyzed_at: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "has_play_integrity": self.has_play_integrity,
            "has_safetynet": self.has_safetynet,
            "implementation_quality": self.implementation_quality.value,
            "overall_bypass_risk": self.overall_bypass_risk.value,
            "features_detected": [f.value for f in self.features_detected],
            "findings": [f.to_dict() for f in self.findings],
            "bypass_techniques": [vars(t) for t in self.bypass_techniques],
            "score": self.score,
            "verdict_handling": self.verdict_handling,
            "recommendations": self.recommendations,
            "analyzed_at": self.analyzed_at,
        }


class PlayIntegrityAnalyzer:
    """
    Play Integrity API 安全分析器

    功能：
    1. 静态检测Play Integrity API使用
    2. 评估实现质量和安全性
    3. 识别绕过风险和技术
    4. 提供安全改进建议
    """

    # Play Integrity API检测模式
    PLAY_INTEGRITY_PATTERNS = {
        "core_api": {
            "patterns": [
                r"com\.google\.android\.play\.core\.integrity",
                r"IntegrityManager",
                r"IntegrityTokenProvider",
                r"IntegrityTokenRequest",
                r"IntegrityTokenResponse",
                r"StandardIntegrityManager",
            ],
            "description": "Play Integrity核心API",
            "feature": IntegrityFeature.TOKEN_REQUEST,
        },
        "token_request": {
            "patterns": [
                r"requestIntegrityToken",
                r"prepareIntegrityToken",
                r"StandardIntegrityTokenProvider",
            ],
            "description": "Token请求方法",
            "feature": IntegrityFeature.TOKEN_REQUEST,
        },
        "nonce": {
            "patterns": [
                r"setNonce\s*\(",
                r"generateNonce",
                r"SecureRandom.*nonce",
                r"UUID\.randomUUID\(\).*nonce",
            ],
            "description": "Nonce生成",
            "feature": IntegrityFeature.NONCE_GENERATION,
        },
        "verdict_device": {
            "patterns": [
                r"deviceIntegrity",
                r"deviceRecognitionVerdict",
                r"MEETS_DEVICE_INTEGRITY",
                r"MEETS_STRONG_INTEGRITY",
                r"MEETS_BASIC_INTEGRITY",
                r"MEETS_VIRTUAL_INTEGRITY",
            ],
            "description": "设备完整性判定",
            "feature": IntegrityFeature.DEVICE_VERDICT,
        },
        "verdict_app": {
            "patterns": [
                r"appIntegrity",
                r"appRecognitionVerdict",
                r"PLAY_RECOGNIZED",
                r"UNRECOGNIZED_VERSION",
                r"UNEVALUATED",
            ],
            "description": "应用完整性判定",
            "feature": IntegrityFeature.APP_VERDICT,
        },
        "verdict_account": {
            "patterns": [
                r"accountDetails",
                r"appLicensingVerdict",
                r"LICENSED",
                r"UNLICENSED",
            ],
            "description": "账户详情判定",
            "feature": IntegrityFeature.ACCOUNT_VERDICT,
        },
        "verdict_environment": {
            "patterns": [
                r"environmentDetails",
                r"playProtectVerdict",
                r"appAccessRiskVerdict",
            ],
            "description": "环境详情判定",
            "feature": IntegrityFeature.ENVIRONMENT_VERDICT,
        },
        "server_verification": {
            "patterns": [
                r"decryptAndVerifyIntegrityToken",
                r"google\.auth\.GoogleCredentials",
                r"playintegrity\.googleapis\.com",
                r"/v1:decodeIntegrityToken",
            ],
            "description": "服务端验证",
            "feature": IntegrityFeature.SERVER_VERIFICATION,
        },
        "warmup": {
            "patterns": [
                r"warmUpIntegrityToken",
                r"prepareIntegrityToken",
            ],
            "description": "预热调用",
            "feature": IntegrityFeature.WARMUP,
        },
        "error_handling": {
            "patterns": [
                r"IntegrityServiceException",
                r"IntegrityErrorCode",
                r"API_NOT_AVAILABLE",
                r"PLAY_STORE_NOT_FOUND",
                r"NETWORK_ERROR",
                r"CLOUD_PROJECT_NUMBER_IS_INVALID",
            ],
            "description": "错误处理",
            "feature": IntegrityFeature.ERROR_HANDLING,
        },
    }

    # SafetyNet检测模式（已废弃）
    SAFETYNET_PATTERNS = {
        "core_api": {
            "patterns": [
                r"com\.google\.android\.gms\.safetynet",
                r"SafetyNetClient",
                r"SafetyNetApi",
                r"AttestationResponse",
            ],
            "description": "SafetyNet核心API（已废弃）",
        },
        "attest": {
            "patterns": [
                r"\.attest\s*\(",
                r"SafetyNet\.getClient.*attest",
            ],
            "description": "SafetyNet attestation调用",
        },
    }

    # 常见绕过技术
    BYPASS_TECHNIQUES = [
        BypassTechnique(
            name="Magisk + Play Integrity Fix",
            description="使用Magisk模块替换keybox.xml和设备指纹来绕过设备完整性检测",
            difficulty="easy",
            tools=["Magisk", "Play Integrity Fix", "Shamiko"],
            detection_method="检测Magisk相关路径和su二进制文件",
            mitigation="使用服务端验证并定期更新设备指纹黑名单",
            public_available=True,
        ),
        BypassTechnique(
            name="Zygisk + LSPosed",
            description="通过Zygisk注入框架和LSPosed模块hook Play Integrity API",
            difficulty="easy",
            tools=["Zygisk", "LSPosed", "Hide My Applist"],
            detection_method="检测Xposed/LSPosed框架特征",
            mitigation="实现多层检测并结合服务端验证",
            public_available=True,
        ),
        BypassTechnique(
            name="Frida Hook",
            description="使用Frida脚本hook IntegrityManager返回伪造verdict",
            difficulty="medium",
            tools=["Frida", "Objection"],
            detection_method="检测Frida服务和注入特征",
            mitigation="使用Play Integrity API而非客户端验证",
            public_available=True,
        ),
        BypassTechnique(
            name="KeyBox替换",
            description="使用泄露的真实设备keybox.xml通过硬件认证",
            difficulty="medium",
            tools=["Magisk", "PlayIntegrityFork"],
            detection_method="Google服务端检测已知keybox",
            mitigation="依赖Google定期更新keybox黑名单",
            public_available=True,
        ),
        BypassTechnique(
            name="设备指纹欺骗",
            description="修改Build.FINGERPRINT等系统属性欺骗设备认证",
            difficulty="easy",
            tools=["MagiskHide Props Config", "Shamiko"],
            detection_method="服务端维护设备指纹数据库",
            mitigation="使用MEETS_STRONG_INTEGRITY配合服务端验证",
            public_available=True,
        ),
        BypassTechnique(
            name="网络层中间人",
            description="拦截Play Integrity API请求并替换响应",
            difficulty="hard",
            tools=["mitmproxy", "Burp Suite"],
            detection_method="证书固定和请求签名",
            mitigation="使用服务端验证，token仅可在服务端解密",
            public_available=True,
        ),
        BypassTechnique(
            name="模拟器虚拟化",
            description="使用高级模拟器隐藏技术模拟真实设备",
            difficulty="hard",
            tools=["高级Android模拟器", "自定义ROM"],
            detection_method="硬件认证和传感器检测",
            mitigation="强制MEETS_DEVICE_INTEGRITY，拒绝MEETS_VIRTUAL_INTEGRITY",
            public_available=False,
        ),
    ]

    # 客户端验证检测模式（不安全）
    CLIENT_SIDE_PATTERNS = [
        r"if\s*\(\s*deviceIntegrity.*contains",
        r"if\s*\(\s*appIntegrity.*==",
        r"SharedPreferences.*integrity",
        r"localVerify.*token",
        r"parseIntegrityToken.*client",
    ]

    def __init__(self, enable_cache: bool = True) -> None:
        """初始化分析器"""
        self.enable_cache = enable_cache
        self._cache: Dict[str, Any] = {}
        self._stats = {
            "total_analyses": 0,
            "play_integrity_detected": 0,
            "safetynet_detected": 0,
        }

    async def analyze_apk(
        self, apk_path: str, deep_scan: bool = True
    ) -> PlayIntegrityAnalysisResult:
        """
        分析APK中的Play Integrity实现

        Args:
            apk_path: APK文件路径
            deep_scan: 是否进行深度扫描

        Returns:
            PlayIntegrityAnalysisResult: 分析结果
        """
        logger.info(f"开始Play Integrity分析: {apk_path}")
        self._stats["total_analyses"] += 1

        result = PlayIntegrityAnalysisResult()

        try:
            # 提取APK内容进行分析
            smali_content, dex_strings = await self._extract_apk_content(apk_path)

            # 检测Play Integrity API使用
            result.has_play_integrity = self._detect_play_integrity(
                smali_content, dex_strings, result
            )

            # 检测SafetyNet使用（已废弃）
            result.has_safetynet = self._detect_safetynet(smali_content, dex_strings, result)

            if result.has_play_integrity:
                self._stats["play_integrity_detected"] += 1

                # 评估实现质量
                result.implementation_quality = self._assess_implementation_quality(result)

                # 评估绕过风险
                result.overall_bypass_risk = self._assess_bypass_risk(result)

                # 分析verdict处理
                result.verdict_handling = self._analyze_verdict_handling(smali_content, dex_strings)

                # 检测客户端验证（不安全）
                self._detect_client_side_verification(smali_content, result)

            elif result.has_safetynet:
                self._stats["safetynet_detected"] += 1
                # SafetyNet已废弃，添加迁移建议
                result.findings.append(
                    IntegrityFinding(
                        feature=IntegrityFeature.TOKEN_REQUEST,
                        title="使用已废弃的SafetyNet API",
                        description="SafetyNet Attestation API已于2024年废弃，应迁移到Play Integrity API",
                        quality=ImplementationQuality.POOR,
                        bypass_risk=BypassRisk.HIGH,
                        recommendations=[
                            "立即迁移到Play Integrity API",
                            "参考: https://developer.android.com/google/play/integrity/migrate",
                            "SafetyNet将在2025年完全停止服务",
                        ],
                    )
                )
                result.implementation_quality = ImplementationQuality.POOR
                result.overall_bypass_risk = BypassRisk.HIGH
            else:
                # 无完整性检测
                result.findings.append(
                    IntegrityFinding(
                        feature=IntegrityFeature.TOKEN_REQUEST,
                        title="未检测到设备完整性验证",
                        description="应用未使用Play Integrity API或SafetyNet进行设备完整性验证",
                        quality=ImplementationQuality.NONE,
                        bypass_risk=BypassRisk.CRITICAL,
                        recommendations=[
                            "建议集成Play Integrity API",
                            "实现服务端token验证",
                            "使用分层响应策略",
                        ],
                    )
                )

            # 添加适用的绕过技术
            result.bypass_techniques = self._get_applicable_bypass_techniques(result)

            # 计算综合评分
            result.score = self._calculate_score(result)

            # 生成改进建议
            result.recommendations = self._generate_recommendations(result)

        except Exception as e:
            logger.error(f"Play Integrity分析失败: {e}")
            result.findings.append(
                IntegrityFinding(
                    feature=IntegrityFeature.TOKEN_REQUEST,
                    title="分析失败",
                    description=str(e),
                    quality=ImplementationQuality.NONE,
                    bypass_risk=BypassRisk.CRITICAL,
                )
            )

        return result

    async def _extract_apk_content(self, apk_path: str) -> Tuple[str, Set[str]]:
        """提取APK内容用于分析"""
        smali_content = ""
        dex_strings: Set[str] = set()

        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                # 尝试读取smali文件（如果已反编译）
                for name in zf.namelist():
                    if name.endswith(".smali"):
                        try:
                            content = zf.read(name).decode("utf-8", errors="ignore")
                            smali_content += content + "\n"
                        except Exception:
                            pass

                # 读取DEX文件中的字符串
                for name in zf.namelist():
                    if name.endswith(".dex"):
                        try:
                            dex_data = zf.read(name)
                            # 提取DEX中的可读字符串
                            strings = self._extract_dex_strings(dex_data)
                            dex_strings.update(strings)
                        except Exception:
                            pass

        except Exception as e:
            logger.warning(f"APK内容提取失败: {e}")

        return smali_content, dex_strings

    def _extract_dex_strings(self, dex_data: bytes) -> Set[str]:
        """从DEX数据中提取字符串"""
        strings = set()
        # 简化实现：提取ASCII可读字符串
        try:
            text = dex_data.decode("utf-8", errors="ignore")
            # 提取看起来像类名或方法名的字符串
            pattern = r"[a-zA-Z][a-zA-Z0-9_./]{5,100}"
            matches = re.findall(pattern, text)
            strings.update(matches)
        except Exception:
            pass
        return strings

    def _detect_play_integrity(
        self, smali_content: str, dex_strings: Set[str], result: PlayIntegrityAnalysisResult
    ) -> bool:
        """检测Play Integrity API使用"""
        combined_content = smali_content + " " + " ".join(dex_strings)
        detected = False

        for category, config in self.PLAY_INTEGRITY_PATTERNS.items():
            for pattern in config["patterns"]:
                if re.search(pattern, combined_content, re.IGNORECASE):
                    detected = True
                    feature = config.get("feature", IntegrityFeature.TOKEN_REQUEST)

                    if feature not in result.features_detected:
                        result.features_detected.append(feature)
                        result.findings.append(
                            IntegrityFinding(
                                feature=feature,
                                title=f"检测到{config['description']}",
                                description=f"在代码中发现Play Integrity API使用: {pattern}",
                                quality=ImplementationQuality.FAIR,
                                bypass_risk=BypassRisk.MEDIUM,
                                evidence=[f"匹配模式: {pattern}"],
                            )
                        )
                    break

        return detected

    def _detect_safetynet(
        self, smali_content: str, dex_strings: Set[str], result: PlayIntegrityAnalysisResult
    ) -> bool:
        """检测SafetyNet使用（已废弃）"""
        combined_content = smali_content + " " + " ".join(dex_strings)

        for category, config in self.SAFETYNET_PATTERNS.items():
            for pattern in config["patterns"]:
                if re.search(pattern, combined_content, re.IGNORECASE):
                    return True

        return False

    def _assess_implementation_quality(
        self, result: PlayIntegrityAnalysisResult
    ) -> ImplementationQuality:
        """评估实现质量"""
        features = result.features_detected

        # 检查服务端验证
        has_server_verification = IntegrityFeature.SERVER_VERIFICATION in features

        # 检查verdict处理
        has_device_verdict = IntegrityFeature.DEVICE_VERDICT in features
        has_app_verdict = IntegrityFeature.APP_VERDICT in features
        has_environment_verdict = IntegrityFeature.ENVIRONMENT_VERDICT in features

        # 检查错误处理
        has_error_handling = IntegrityFeature.ERROR_HANDLING in features

        # 检查预热
        has_warmup = IntegrityFeature.WARMUP in features

        # 综合评估
        if (
            has_server_verification
            and has_device_verdict
            and has_app_verdict
            and has_error_handling
        ):
            if has_environment_verdict and has_warmup:
                return ImplementationQuality.EXCELLENT
            return ImplementationQuality.GOOD
        if has_device_verdict or has_app_verdict:
            return ImplementationQuality.FAIR
        return ImplementationQuality.POOR

    def _assess_bypass_risk(self, result: PlayIntegrityAnalysisResult) -> BypassRisk:
        """评估绕过风险"""
        features = result.features_detected

        # 服务端验证大幅降低风险
        has_server_verification = IntegrityFeature.SERVER_VERIFICATION in features

        # 多verdict检查降低风险
        verdict_count = sum(
            [
                IntegrityFeature.DEVICE_VERDICT in features,
                IntegrityFeature.APP_VERDICT in features,
                IntegrityFeature.ACCOUNT_VERDICT in features,
                IntegrityFeature.ENVIRONMENT_VERDICT in features,
            ]
        )

        if has_server_verification:
            if verdict_count >= 3:
                return BypassRisk.LOW
            if verdict_count >= 2:
                return BypassRisk.MEDIUM
            return BypassRisk.MEDIUM
        if verdict_count >= 2:
            return BypassRisk.HIGH
        return BypassRisk.CRITICAL

    def _analyze_verdict_handling(
        self, smali_content: str, dex_strings: Set[str]
    ) -> Dict[str, bool]:
        """分析verdict处理逻辑"""
        combined = smali_content + " " + " ".join(dex_strings)

        verdicts = {
            "MEETS_STRONG_INTEGRITY": False,
            "MEETS_DEVICE_INTEGRITY": False,
            "MEETS_BASIC_INTEGRITY": False,
            "MEETS_VIRTUAL_INTEGRITY": False,
            "PLAY_RECOGNIZED": False,
            "LICENSED": False,
        }

        for verdict in verdicts:
            if verdict in combined:
                verdicts[verdict] = True

        return verdicts

    def _detect_client_side_verification(
        self, smali_content: str, result: PlayIntegrityAnalysisResult
    ) -> None:
        """检测不安全的客户端验证"""
        for pattern in self.CLIENT_SIDE_PATTERNS:
            if re.search(pattern, smali_content, re.IGNORECASE):
                result.findings.append(
                    IntegrityFinding(
                        feature=IntegrityFeature.SERVER_VERIFICATION,
                        title="检测到客户端验证（不安全）",
                        description="Play Integrity token在客户端验证是不安全的，攻击者可以通过hook轻松绕过",
                        quality=ImplementationQuality.POOR,
                        bypass_risk=BypassRisk.CRITICAL,
                        evidence=[f"匹配模式: {pattern}"],
                        recommendations=[
                            "必须在服务端验证token",
                            "使用Google Cloud API解密token",
                            "永远不要信任客户端验证结果",
                        ],
                    )
                )
                break

    def _get_applicable_bypass_techniques(
        self, result: PlayIntegrityAnalysisResult
    ) -> List[BypassTechnique]:
        """获取适用的绕过技术"""
        techniques = []

        has_server = IntegrityFeature.SERVER_VERIFICATION in result.features_detected

        for tech in self.BYPASS_TECHNIQUES:
            # 根据实现情况过滤绕过技术
            if has_server and tech.name == "网络层中间人":
                # 服务端验证使网络层攻击无效
                continue
            if has_server and tech.difficulty == "easy":
                # 服务端验证增加了easy攻击的难度
                modified_tech = BypassTechnique(
                    name=tech.name,
                    description=tech.description + "（服务端验证增加难度）",
                    difficulty="medium",
                    tools=tech.tools,
                    detection_method=tech.detection_method,
                    mitigation=tech.mitigation,
                    public_available=tech.public_available,
                )
                techniques.append(modified_tech)
            else:
                techniques.append(tech)

        return techniques

    def _calculate_score(self, result: PlayIntegrityAnalysisResult) -> float:
        """计算综合评分（0-100）"""
        if not result.has_play_integrity and not result.has_safetynet:
            return 0.0

        score = 0.0

        # 基础分（使用Play Integrity）
        if result.has_play_integrity:
            score += 30
        elif result.has_safetynet:
            score += 10  # SafetyNet已废弃，分数较低

        # 实现质量分
        quality_scores = {
            ImplementationQuality.EXCELLENT: 30,
            ImplementationQuality.GOOD: 25,
            ImplementationQuality.FAIR: 15,
            ImplementationQuality.POOR: 5,
            ImplementationQuality.NONE: 0,
        }
        score += quality_scores.get(result.implementation_quality, 0)

        # 特性分（每个特性5分，最多30分）
        feature_score = min(len(result.features_detected) * 5, 30)
        score += feature_score

        # 绕过风险扣分
        risk_penalties = {
            BypassRisk.CRITICAL: -20,
            BypassRisk.HIGH: -10,
            BypassRisk.MEDIUM: -5,
            BypassRisk.LOW: 0,
            BypassRisk.MINIMAL: 5,
        }
        score += risk_penalties.get(result.overall_bypass_risk, 0)

        # Verdict处理加分
        if result.verdict_handling:
            handled_count = sum(result.verdict_handling.values())
            score += min(handled_count * 2, 10)

        return max(0, min(100, score))

    def _generate_recommendations(self, result: PlayIntegrityAnalysisResult) -> List[str]:
        """生成改进建议"""
        recommendations = []

        if not result.has_play_integrity:
            if result.has_safetynet:
                recommendations.append(
                    "【高优先级】迁移SafetyNet到Play Integrity API - SafetyNet已废弃"
                )
            else:
                recommendations.append("【高优先级】集成Play Integrity API进行设备完整性验证")
            return recommendations

        features = result.features_detected

        # 服务端验证
        if IntegrityFeature.SERVER_VERIFICATION not in features:
            recommendations.append("【关键】实现服务端token验证 - 客户端验证可被轻易绕过")

        # Verdict处理
        if IntegrityFeature.DEVICE_VERDICT not in features:
            recommendations.append("处理deviceIntegrity verdict检查设备完整性")
        if IntegrityFeature.APP_VERDICT not in features:
            recommendations.append("处理appIntegrity verdict验证应用未被篡改")
        if IntegrityFeature.ENVIRONMENT_VERDICT not in features:
            recommendations.append("【推荐】处理environmentDetails获取Play Protect状态")

        # 分层响应
        verdicts = result.verdict_handling
        if verdicts and not verdicts.get("MEETS_STRONG_INTEGRITY"):
            recommendations.append("【推荐】实现分层响应策略 - 根据不同verdict采取不同措施")

        # 预热
        if IntegrityFeature.WARMUP not in features:
            recommendations.append("使用warmUpIntegrityToken预热以减少延迟")

        # 错误处理
        if IntegrityFeature.ERROR_HANDLING not in features:
            recommendations.append("实现完整的错误处理 - 处理API_NOT_AVAILABLE等错误")

        # Nonce生成
        if IntegrityFeature.NONCE_GENERATION not in features:
            recommendations.append("确保使用安全随机nonce防止重放攻击")

        return recommendations

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self._stats,
            "cache_enabled": self.enable_cache,
            "play_integrity_patterns": len(self.PLAY_INTEGRITY_PATTERNS),
            "safetynet_patterns": len(self.SAFETYNET_PATTERNS),
            "bypass_techniques": len(self.BYPASS_TECHNIQUES),
        }

    async def get_bypass_assessment(self, result: PlayIntegrityAnalysisResult) -> Dict[str, Any]:
        """
        获取详细的绕过评估报告

        Args:
            result: Play Integrity分析结果

        Returns:
            详细的绕过评估报告
        """
        assessment = {
            "summary": {
                "overall_risk": result.overall_bypass_risk.value,
                "implementation_quality": result.implementation_quality.value,
                "score": result.score,
            },
            "bypass_techniques": [],
            "mitigation_strategies": [],
            "effort_estimation": "",
        }

        # 绕过技术详情
        for tech in result.bypass_techniques:
            assessment["bypass_techniques"].append(
                {
                    "name": tech.name,
                    "difficulty": tech.difficulty,
                    "tools": tech.tools,
                    "public_available": tech.public_available,
                    "mitigation": tech.mitigation,
                }
            )

        # 缓解策略
        has_server = IntegrityFeature.SERVER_VERIFICATION in result.features_detected

        if not has_server:
            assessment["mitigation_strategies"].append(
                {
                    "priority": "CRITICAL",
                    "strategy": "实现服务端验证",
                    "description": "将token发送到服务端，使用Google Cloud API解密验证",
                    "effort": "2-3天",
                }
            )

        assessment["mitigation_strategies"].extend(
            [
                {
                    "priority": "HIGH",
                    "strategy": "实现分层响应",
                    "description": "根据verdict结果采取不同措施（完全拒绝/限制功能/要求验证）",
                    "effort": "1-2天",
                },
                {
                    "priority": "MEDIUM",
                    "strategy": "结合多种检测",
                    "description": "Play Integrity + Root检测 + 模拟器检测 + Frida检测",
                    "effort": "3-5天",
                },
                {
                    "priority": "LOW",
                    "strategy": "监控和响应",
                    "description": "记录异常verdict模式，实现服务端行为分析",
                    "effort": "5-7天",
                },
            ]
        )

        # 工作量估算
        if result.overall_bypass_risk == BypassRisk.CRITICAL:
            assessment["effort_estimation"] = "需要5-10天进行全面安全加固"
        elif result.overall_bypass_risk == BypassRisk.HIGH:
            assessment["effort_estimation"] = "需要3-5天进行重点加固"
        elif result.overall_bypass_risk == BypassRisk.MEDIUM:
            assessment["effort_estimation"] = "需要1-3天进行优化"
        else:
            assessment["effort_estimation"] = "当前实现较为完善，持续监控即可"

        return assessment
