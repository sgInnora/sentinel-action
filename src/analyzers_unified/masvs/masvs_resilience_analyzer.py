#!/usr/bin/env python3
"""
MASVS 2.1 RESILIENCE 抵御能力分析器
Innora-Sentinel P0-T2.2

实现OWASP MASVS 2.1中MASVS-RESILIENCE类别的安全检测
涵盖逆向工程防护、篡改检测和运行时保护验证

参考来源:
- https://mas.owasp.org/MASVS/
- OWASP Mobile Application Security Testing Guide (MASTG)
- MASVS 2.1 RESILIENCE Requirements
"""

import hashlib
import logging
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class ResilienceLevel(Enum):
    """抵御能力等级"""

    STRONG = "strong"  # 强防护（难以绕过）
    MODERATE = "moderate"  # 中等防护（需要专业技能绕过）
    WEAK = "weak"  # 弱防护（容易绕过）
    NONE = "none"  # 无防护
    UNKNOWN = "unknown"  # 未知


class ResilienceCategory(Enum):
    """MASVS-RESILIENCE子类别"""

    ROOT_JAILBREAK = "root-jailbreak"  # Root/越狱检测
    DEBUGGER = "debugger"  # 调试器检测
    TAMPERING = "tampering"  # 篡改检测
    REVERSE_TOOLS = "reverse-tools"  # 逆向工具检测
    EMULATOR = "emulator"  # 模拟器检测
    MEMORY = "memory"  # 内存保护
    CODE_INTEGRITY = "code-integrity"  # 代码完整性
    RUNTIME_PROTECTION = "runtime-protection"  # 运行时保护


class BypassDifficulty(Enum):
    """绕过难度评估"""

    TRIVIAL = "trivial"  # 轻松绕过（公开脚本可用）
    EASY = "easy"  # 容易绕过（基础Frida脚本）
    MEDIUM = "medium"  # 中等难度（需要定制脚本）
    HARD = "hard"  # 困难（需要多种技术组合）
    VERY_HARD = "very_hard"  # 非常困难（需要深入逆向）


@dataclass
class ResilienceRequirement:
    """MASVS-RESILIENCE要求定义"""

    id: str  # 要求ID
    category: ResilienceCategory  # 所属类别
    title: str  # 要求标题
    description: str  # 详细描述
    detection_patterns: List[str] = field(default_factory=list)  # 检测模式
    bypass_techniques: List[str] = field(default_factory=list)  # 常见绕过技术
    best_practices: List[str] = field(default_factory=list)  # 最佳实践
    verification_notes: str = ""  # 验证说明


@dataclass
class ResilienceFinding:
    """抵御能力检测发现"""

    requirement_id: str  # 相关要求ID
    category: ResilienceCategory  # 发现类别
    level: ResilienceLevel  # 防护等级
    title: str  # 发现标题
    description: str  # 详细描述
    detected_techniques: List[str] = field(default_factory=list)  # 检测到的技术
    bypass_difficulty: BypassDifficulty = BypassDifficulty.TRIVIAL  # 绕过难度
    file_path: Optional[str] = None  # 相关文件
    line_number: Optional[int] = None  # 代码行号
    evidence: List[str] = field(default_factory=list)  # 证据
    recommendations: List[str] = field(default_factory=list)  # 改进建议
    confidence: float = 0.8  # 置信度

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "requirement_id": self.requirement_id,
            "category": self.category.value,
            "level": self.level.value,
            "title": self.title,
            "description": self.description,
            "detected_techniques": self.detected_techniques,
            "bypass_difficulty": self.bypass_difficulty.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "recommendations": self.recommendations,
            "confidence": self.confidence,
        }


class MASVSResilienceAnalyzer:
    """
    MASVS 2.1 RESILIENCE抵御能力分析器

    功能特性:
    - 8类抵御能力检测
    - 自动化APK分析
    - 绕过难度评估
    - 防护等级评分
    - 改进建议生成

    使用示例:
        analyzer = MASVSResilienceAnalyzer()
        result = await analyzer.analyze_apk("sample.apk")
        print(f"抵御等级: {result['overall_level']}")
    """

    # Root/越狱检测模式
    ROOT_DETECTION_PATTERNS = {
        "su_binary": {
            "patterns": [
                r"/system/bin/su",
                r"/system/xbin/su",
                r"/sbin/su",
                r"/system/su",
                r"/data/local/su",
                r"which\s+su",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "基础SU二进制检测",
        },
        "root_packages": {
            "patterns": [
                r"com\.koushikdutta\.superuser",
                r"eu\.chainfire\.supersu",
                r"com\.noshufou\.android\.su",
                r"com\.thirdparty\.superuser",
                r"com\.yellowes\.su",
                r"com\.topjohnwu\.magisk",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "Root应用包检测",
        },
        "build_tags": {
            "patterns": [
                r"test-keys",
                r"ro\.build\.tags",
                r"android\.os\.Build\.TAGS",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "构建标签检测",
        },
        "safetynet": {
            "patterns": [
                r"SafetyNet",
                r"safetynet\.googleapis\.com",
                r"SafetyNetClient",
                r"AttestationResponse",
                r"com\.google\.android\.gms\.safetynet",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "Google SafetyNet API检测",
        },
        "play_integrity": {
            "patterns": [
                r"PlayIntegrity",
                r"IntegrityTokenProvider",
                r"IntegrityManager",
                r"com\.google\.android\.play\.core\.integrity",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "Play Integrity API检测",
        },
        "rootbeer": {
            "patterns": [
                r"com\.scottyab\.rootbeer",
                r"RootBeer",
                r"isRooted\(\)",
                r"detectRootManagementApps",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "RootBeer库检测",
        },
    }

    # 调试器检测模式
    DEBUGGER_DETECTION_PATTERNS = {
        "debug_connected": {
            "patterns": [
                r"Debug\.isDebuggerConnected",
                r"isDebuggerConnected\(\)",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "基础调试器连接检测",
        },
        "debug_flag": {
            "patterns": [
                r"FLAG_DEBUGGABLE",
                r"ApplicationInfo\.FLAG_DEBUGGABLE",
                r"android:debuggable",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "调试标志检测",
        },
        "timing_check": {
            "patterns": [
                r"System\.currentTimeMillis",
                r"System\.nanoTime",
                r"uptimeMillis",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "时间差检测（反单步调试）",
        },
        "ptrace": {
            "patterns": [
                r"ptrace",
                r"PTRACE_TRACEME",
                r"anti_debug",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "Ptrace自跟踪检测",
        },
        "tracerpid": {
            "patterns": [
                r"TracerPid",
                r"/proc/self/status",
                r"proc/\d+/status",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "TracerPid检测",
        },
    }

    # 篡改检测模式
    TAMPER_DETECTION_PATTERNS = {
        "signature_check": {
            "patterns": [
                r"PackageManager\.GET_SIGNATURES",
                r"GET_SIGNING_CERTIFICATES",
                r"signatures\[0\]",
                r"MessageDigest\.getInstance",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "APK签名验证",
        },
        "checksum": {
            "patterns": [
                r"classes\.dex",
                r"CRC32",
                r"Adler32",
                r"checksum",
                r"integrity",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "文件校验和验证",
        },
        "installer_check": {
            "patterns": [
                r"getInstallerPackageName",
                r"com\.android\.vending",
                r"getInstallSourceInfo",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "安装来源检测",
        },
        "certificate_pinning": {
            "patterns": [
                r"CertificatePinner",
                r"TrustManager",
                r"X509TrustManager",
                r"checkServerTrusted",
                r"NetworkSecurityConfig",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "证书固定",
        },
    }

    # 逆向工具检测模式
    REVERSE_TOOL_PATTERNS = {
        "frida": {
            "patterns": [
                r"frida",
                r"LIBFRIDA",
                r"gum-js-loop",
                r"frida-gadget",
                r"27047",  # Frida默认端口
                r"frida-server",
                r"/data/local/tmp/frida",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "Frida框架检测",
        },
        "xposed": {
            "patterns": [
                r"de\.robv\.android\.xposed",
                r"XposedBridge",
                r"XposedHelpers",
                r"XC_MethodHook",
                r"findAndHookMethod",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "Xposed框架检测",
        },
        "substrate": {
            "patterns": [
                r"com\.saurik\.substrate",
                r"MSHookFunction",
                r"cydia",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "Substrate/Cydia检测",
        },
        "magisk": {
            "patterns": [
                r"magisk",
                r"MagiskHide",
                r"resetprop",
                r"su\.d",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "Magisk检测",
        },
        "objection": {
            "patterns": [
                r"objection",
                r"agent\.js",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "Objection工具检测",
        },
    }

    # 模拟器检测模式
    EMULATOR_DETECTION_PATTERNS = {
        "qemu": {
            "patterns": [
                r"goldfish",
                r"ranchu",
                r"/dev/qemu_pipe",
                r"/dev/socket/qemud",
                r"qemu",
                r"ro\.kernel\.qemu",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "QEMU模拟器检测",
        },
        "genymotion": {
            "patterns": [
                r"genymotion",
                r"vbox",
                r"Genymotion",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "Genymotion检测",
        },
        "bluestacks": {
            "patterns": [
                r"bluestacks",
                r"BlueStacks",
                r"bst\.exe",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "BlueStacks检测",
        },
        "nox": {
            "patterns": [
                r"nox",
                r"Nox",
                r"bignox",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "Nox模拟器检测",
        },
        "hardware_info": {
            "patterns": [
                r"Build\.FINGERPRINT",
                r"Build\.MODEL",
                r"Build\.MANUFACTURER",
                r"Build\.BRAND",
                r"Build\.DEVICE",
                r"Build\.PRODUCT",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "硬件信息检测",
        },
        "sensors": {
            "patterns": [
                r"SensorManager",
                r"Sensor\.TYPE_ACCELEROMETER",
                r"getSensorList",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "传感器检测",
        },
        "phone_number": {
            "patterns": [
                r"getLine1Number",
                r"15555215554",  # 模拟器默认号码
                r"TelephonyManager",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "电话号码检测",
        },
    }

    # 内存保护模式
    MEMORY_PROTECTION_PATTERNS = {
        "anti_hook": {
            "patterns": [
                r"PLT",
                r"GOT",
                r"inline_hook",
                r"symbol_lookup",
                r"dlsym",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "Anti-Hook检测",
        },
        "memory_scan": {
            "patterns": [
                r"/proc/self/maps",
                r"/proc/self/mem",
                r"mprotect",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "内存映射扫描",
        },
    }

    # 代码保护模式
    CODE_PROTECTION_PATTERNS = {
        "proguard": {
            "patterns": [
                r"-keep\s+class",
                r"-obfuscationdictionary",
                r"proguard",
            ],
            "strength": ResilienceLevel.WEAK,
            "description": "ProGuard混淆",
        },
        "dexguard": {
            "patterns": [
                r"DexGuard",
                r"guardsquare",
                r"dexguard",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "DexGuard保护",
        },
        "arxan": {
            "patterns": [
                r"Arxan",
                r"arxan",
            ],
            "strength": ResilienceLevel.STRONG,
            "description": "Arxan保护",
        },
        "bangcle": {
            "patterns": [
                r"bangcle",
                r"secneo",
                r"梆梆",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "梆梆加固",
        },
        "qihoo360": {
            "patterns": [
                r"jiagu",
                r"360加固",
                r"qihoo",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "360加固",
        },
        "tencent": {
            "patterns": [
                r"legu",
                r"乐固",
                r"tencent\.legu",
            ],
            "strength": ResilienceLevel.MODERATE,
            "description": "腾讯乐固",
        },
    }

    def __init__(self, enable_cache: bool = True) -> None:
        """初始化RESILIENCE分析器"""
        self.enable_cache = enable_cache
        self._cache: Dict[str, Any] = {}
        self._stats = {"total_analyses": 0, "findings_count": 0, "cache_hits": 0}

        # 初始化RESILIENCE要求
        self.requirements = self._init_requirements()

    def _init_requirements(self) -> Dict[str, ResilienceRequirement]:
        """初始化RESILIENCE要求定义"""
        return {
            "RESILIENCE-1": ResilienceRequirement(
                id="RESILIENCE-1",
                category=ResilienceCategory.ROOT_JAILBREAK,
                title="Root/越狱检测",
                description="应用必须检测设备是否已被root或越狱，并采取适当响应措施",
                detection_patterns=list(self.ROOT_DETECTION_PATTERNS.keys()),
                bypass_techniques=["Magisk Hide", "Frida脚本", "Xposed模块"],
                best_practices=[
                    "使用Play Integrity API替代SafetyNet",
                    "多种检测方法组合",
                    "服务端二次验证",
                    "响应策略要合理（不要简单崩溃）",
                ],
            ),
            "RESILIENCE-2": ResilienceRequirement(
                id="RESILIENCE-2",
                category=ResilienceCategory.DEBUGGER,
                title="调试器检测",
                description="应用必须检测调试器的存在并阻止调试分析",
                detection_patterns=list(self.DEBUGGER_DETECTION_PATTERNS.keys()),
                bypass_techniques=["Frida绕过", "GDB patch", "LLDB"],
                best_practices=[
                    "多种检测时机（启动、运行时）",
                    "使用native层检测",
                    "时间差检测配合",
                    "异步检测",
                ],
            ),
            "RESILIENCE-3": ResilienceRequirement(
                id="RESILIENCE-3",
                category=ResilienceCategory.TAMPERING,
                title="篡改检测",
                description="应用必须检测自身代码和资源是否被篡改",
                detection_patterns=list(self.TAMPER_DETECTION_PATTERNS.keys()),
                bypass_techniques=["重签名", "校验值patch", "Hook验证函数"],
                best_practices=[
                    "多重签名验证",
                    "服务端签名验证",
                    "代码完整性校验",
                    "资源完整性校验",
                ],
            ),
            "RESILIENCE-4": ResilienceRequirement(
                id="RESILIENCE-4",
                category=ResilienceCategory.REVERSE_TOOLS,
                title="逆向工具检测",
                description="应用必须检测常见的逆向分析工具和框架",
                detection_patterns=list(self.REVERSE_TOOL_PATTERNS.keys()),
                bypass_techniques=["重命名文件", "修改特征", "内存patch"],
                best_practices=[
                    "检测Frida/Xposed/Magisk",
                    "检测调试端口",
                    "内存特征扫描",
                    "文件系统检测",
                ],
            ),
            "RESILIENCE-5": ResilienceRequirement(
                id="RESILIENCE-5",
                category=ResilienceCategory.EMULATOR,
                title="模拟器检测",
                description="应用必须检测是否运行在模拟器环境中",
                detection_patterns=list(self.EMULATOR_DETECTION_PATTERNS.keys()),
                bypass_techniques=["修改build.prop", "Magisk Hide", "真机刷模拟器特征"],
                best_practices=["多维度检测（硬件、传感器、电话）", "服务端配合验证", "行为分析"],
            ),
            "RESILIENCE-6": ResilienceRequirement(
                id="RESILIENCE-6",
                category=ResilienceCategory.MEMORY,
                title="内存保护",
                description="应用必须保护内存中的敏感数据和代码",
                detection_patterns=list(self.MEMORY_PROTECTION_PATTERNS.keys()),
                bypass_techniques=["内存dump", "Hook API", "动态注入"],
                best_practices=[
                    "敏感数据使用后清零",
                    "anti-hook检测",
                    "代码段完整性验证",
                    "使用白盒加密",
                ],
            ),
            "RESILIENCE-7": ResilienceRequirement(
                id="RESILIENCE-7",
                category=ResilienceCategory.CODE_INTEGRITY,
                title="代码保护",
                description="应用必须使用代码混淆和加固技术保护核心逻辑",
                detection_patterns=list(self.CODE_PROTECTION_PATTERNS.keys()),
                bypass_techniques=["脱壳", "反混淆", "动态调试"],
                best_practices=["使用商业加固方案", "关键逻辑native化", "控制流混淆", "字符串加密"],
            ),
            "RESILIENCE-8": ResilienceRequirement(
                id="RESILIENCE-8",
                category=ResilienceCategory.RUNTIME_PROTECTION,
                title="运行时保护(RASP)",
                description="应用应实现运行时自我保护机制",
                detection_patterns=[],
                bypass_techniques=["内核级绕过", "早期注入"],
                best_practices=["使用RASP SDK", "动态代码验证", "异常行为检测", "自修复机制"],
            ),
        }

    async def analyze_apk(
        self, apk_path: str, include_decompiled: bool = True, deep_scan: bool = False
    ) -> Dict[str, Any]:
        """
        分析APK的抵御能力

        Args:
            apk_path: APK文件路径
            include_decompiled: 是否分析反编译代码
            deep_scan: 是否深度扫描

        Returns:
            分析结果字典
        """
        self._stats["total_analyses"] += 1

        # 检查缓存
        cache_key = f"resilience_{hashlib.md5(apk_path.encode()).hexdigest()}"  # nosec B324
        if self.enable_cache and cache_key in self._cache:
            self._stats["cache_hits"] += 1
            return self._cache[cache_key]

        findings: List[ResilienceFinding] = []

        try:
            # 解析APK
            apk = self._parse_apk(apk_path)
            if not apk:
                return {"status": "error", "error": "无法解析APK文件", "findings": []}

            # 执行各类检测
            findings.extend(await self._detect_root_protection(apk))
            findings.extend(await self._detect_debugger_protection(apk))
            findings.extend(await self._detect_tamper_protection(apk))
            findings.extend(await self._detect_reverse_tool_protection(apk))
            findings.extend(await self._detect_emulator_protection(apk))
            findings.extend(await self._detect_memory_protection(apk))
            findings.extend(await self._detect_code_protection(apk))

            if deep_scan:
                findings.extend(await self._deep_native_scan(apk))

        except Exception as e:
            logger.error(f"RESILIENCE分析失败: {e}")
            return {"status": "error", "error": str(e), "findings": []}

        # 计算总体评分
        overall_assessment = self._calculate_overall_level(findings)

        result = {
            "status": "completed",
            "apk_path": apk_path,
            "analysis_time": datetime.now().isoformat(),
            "findings": [f.to_dict() for f in findings],
            "summary": {
                "total_findings": len(findings),
                "by_category": self._count_by_category(findings),
                "by_level": self._count_by_level(findings),
            },
            "overall_level": overall_assessment["level"].value,
            "overall_score": overall_assessment["score"],
            "bypass_difficulty": overall_assessment["bypass_difficulty"].value,
            "recommendations": self._generate_recommendations(findings),
        }

        # 缓存结果
        if self.enable_cache:
            self._cache[cache_key] = result

        self._stats["findings_count"] += len(findings)
        return result

    def _parse_apk(self, apk_path: str) -> Optional[Any]:
        """解析APK文件"""
        try:
            from androguard.misc import AnalyzeAPK

            a, d, dx = AnalyzeAPK(apk_path)
            return {"apk": a, "dex": d, "analysis": dx}
        except ImportError:
            logger.warning("androguard未安装，使用基础ZIP解析")
            try:
                return {"zip": zipfile.ZipFile(apk_path, "r")}
            except Exception as e:
                logger.error(f"APK解析失败: {e}")
                return None
        except Exception as e:
            logger.error(f"APK解析失败: {e}")
            return None

    async def _detect_root_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测Root/越狱防护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        # 获取代码内容
        code_content = self._get_code_content(apk)

        for pattern_name, pattern_info in self.ROOT_DETECTION_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-1",
                    category=ResilienceCategory.ROOT_JAILBREAK,
                    level=max_strength,
                    title="Root检测已实现",
                    description=f"检测到{len(detected_patterns)}种Root检测技术",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    recommendations=self._get_improvement_recommendations(
                        "root", max_strength, detected_patterns
                    ),
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-1",
                    category=ResilienceCategory.ROOT_JAILBREAK,
                    level=ResilienceLevel.NONE,
                    title="未检测到Root防护",
                    description="应用未实现Root/越狱检测",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=[
                        "建议集成Play Integrity API",
                        "使用RootBeer库进行基础检测",
                        "实现多重检测机制",
                    ],
                    confidence=0.85,
                )
            )

        return findings

    async def _detect_debugger_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测调试器防护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        code_content = self._get_code_content(apk)

        for pattern_name, pattern_info in self.DEBUGGER_DETECTION_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-2",
                    category=ResilienceCategory.DEBUGGER,
                    level=max_strength,
                    title="调试器检测已实现",
                    description=f"检测到{len(detected_patterns)}种调试器检测技术",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    recommendations=self._get_improvement_recommendations(
                        "debugger", max_strength, detected_patterns
                    ),
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-2",
                    category=ResilienceCategory.DEBUGGER,
                    level=ResilienceLevel.NONE,
                    title="未检测到调试器防护",
                    description="应用未实现调试器检测",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=[
                        "实现Debug.isDebuggerConnected()检测",
                        "添加时间差检测",
                        "使用native层ptrace检测",
                    ],
                    confidence=0.85,
                )
            )

        return findings

    async def _detect_tamper_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测篡改防护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        code_content = self._get_code_content(apk)

        for pattern_name, pattern_info in self.TAMPER_DETECTION_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-3",
                    category=ResilienceCategory.TAMPERING,
                    level=max_strength,
                    title="篡改检测已实现",
                    description=f"检测到{len(detected_patterns)}种篡改检测技术",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    recommendations=self._get_improvement_recommendations(
                        "tamper", max_strength, detected_patterns
                    ),
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-3",
                    category=ResilienceCategory.TAMPERING,
                    level=ResilienceLevel.NONE,
                    title="未检测到篡改防护",
                    description="应用未实现篡改检测",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=["实现APK签名验证", "添加代码完整性校验", "使用服务端验证签名"],
                    confidence=0.85,
                )
            )

        return findings

    async def _detect_reverse_tool_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测逆向工具防护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        code_content = self._get_code_content(apk)

        for pattern_name, pattern_info in self.REVERSE_TOOL_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-4",
                    category=ResilienceCategory.REVERSE_TOOLS,
                    level=max_strength,
                    title="逆向工具检测已实现",
                    description=f"检测到{len(detected_patterns)}种逆向工具检测",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    recommendations=self._get_improvement_recommendations(
                        "reverse", max_strength, detected_patterns
                    ),
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-4",
                    category=ResilienceCategory.REVERSE_TOOLS,
                    level=ResilienceLevel.NONE,
                    title="未检测到逆向工具防护",
                    description="应用未检测Frida/Xposed等工具",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=[
                        "添加Frida检测（端口、文件、内存特征）",
                        "添加Xposed框架检测",
                        "实现Magisk检测",
                    ],
                    confidence=0.85,
                )
            )

        return findings

    async def _detect_emulator_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测模拟器防护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        code_content = self._get_code_content(apk)

        for pattern_name, pattern_info in self.EMULATOR_DETECTION_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-5",
                    category=ResilienceCategory.EMULATOR,
                    level=max_strength,
                    title="模拟器检测已实现",
                    description=f"检测到{len(detected_patterns)}种模拟器检测技术",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    recommendations=self._get_improvement_recommendations(
                        "emulator", max_strength, detected_patterns
                    ),
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-5",
                    category=ResilienceCategory.EMULATOR,
                    level=ResilienceLevel.NONE,
                    title="未检测到模拟器防护",
                    description="应用未实现模拟器检测",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=[
                        "检测QEMU/Genymotion特征",
                        "验证传感器数据",
                        "检查硬件信息真实性",
                    ],
                    confidence=0.85,
                )
            )

        return findings

    async def _detect_memory_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测内存防护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        code_content = self._get_code_content(apk)

        for pattern_name, pattern_info in self.MEMORY_PROTECTION_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-6",
                    category=ResilienceCategory.MEMORY,
                    level=max_strength,
                    title="内存保护已实现",
                    description=f"检测到{len(detected_patterns)}种内存保护技术",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    confidence=0.85,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-6",
                    category=ResilienceCategory.MEMORY,
                    level=ResilienceLevel.NONE,
                    title="未检测到内存保护",
                    description="应用未实现内存保护措施",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=["敏感数据使用后清零", "实现anti-hook检测", "使用内存加密"],
                    confidence=0.8,
                )
            )

        return findings

    async def _detect_code_protection(self, apk: Dict) -> List[ResilienceFinding]:
        """检测代码保护"""
        findings = []
        detected_patterns = []
        max_strength = ResilienceLevel.NONE

        code_content = self._get_code_content(apk)

        # 检测加固/混淆
        for pattern_name, pattern_info in self.CODE_PROTECTION_PATTERNS.items():
            for pattern in pattern_info["patterns"]:
                if re.search(pattern, code_content, re.IGNORECASE):
                    detected_patterns.append(pattern_name)
                    if self._compare_strength(pattern_info["strength"], max_strength) > 0:
                        max_strength = pattern_info["strength"]
                    break

        # 检测字符串加密
        if self._detect_string_encryption(apk):
            detected_patterns.append("string_encryption")
            if max_strength in [ResilienceLevel.NONE, ResilienceLevel.WEAK]:
                max_strength = ResilienceLevel.MODERATE

        if detected_patterns:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-7",
                    category=ResilienceCategory.CODE_INTEGRITY,
                    level=max_strength,
                    title="代码保护已实现",
                    description=f"检测到{len(detected_patterns)}种代码保护技术",
                    detected_techniques=detected_patterns,
                    bypass_difficulty=self._estimate_bypass_difficulty(
                        max_strength, len(detected_patterns)
                    ),
                    evidence=[f"检测到: {p}" for p in detected_patterns],
                    confidence=0.9,
                )
            )
        else:
            findings.append(
                ResilienceFinding(
                    requirement_id="RESILIENCE-7",
                    category=ResilienceCategory.CODE_INTEGRITY,
                    level=ResilienceLevel.NONE,
                    title="未检测到代码保护",
                    description="应用未使用代码混淆或加固",
                    bypass_difficulty=BypassDifficulty.TRIVIAL,
                    recommendations=[
                        "启用ProGuard/R8混淆",
                        "考虑使用商业加固方案",
                        "关键代码native化",
                    ],
                    confidence=0.85,
                )
            )

        return findings

    async def _deep_native_scan(self, apk: Dict) -> List[ResilienceFinding]:
        """深度Native层扫描"""
        findings = []
        # 预留Native层深度分析
        return findings

    def _get_code_content(self, apk: Dict) -> str:
        """获取APK代码内容（用于模式匹配）"""
        content_parts = []

        try:
            if "apk" in apk:
                # androguard解析
                a = apk["apk"]
                # 获取字符串常量
                for dex in apk.get("dex", []):
                    if dex:
                        for string in dex.get_strings():
                            content_parts.append(string)
                # 获取类名
                content_parts.extend(a.get_classes())

            elif "zip" in apk:
                # 基础ZIP解析
                z = apk["zip"]
                for name in z.namelist():
                    if name.endswith(".xml") or name.endswith(".smali"):
                        try:
                            content_parts.append(z.read(name).decode("utf-8", errors="ignore"))
                        except Exception:
                            pass

        except Exception as e:
            logger.error(f"获取代码内容失败: {e}")

        return "\n".join(content_parts)

    def _detect_string_encryption(self, apk: Dict) -> bool:
        """检测字符串加密"""
        try:
            if "dex" in apk:
                for dex in apk["dex"]:
                    if dex:
                        # 检查是否有大量随机字符串（可能是加密的）
                        encrypted_count = 0
                        for string in dex.get_strings():
                            if len(string) > 10 and self._looks_encrypted(string):
                                encrypted_count += 1
                        if encrypted_count > 50:
                            return True
        except Exception:
            pass
        return False

    def _looks_encrypted(self, s: str) -> bool:
        """判断字符串是否像是加密的"""
        if not s or len(s) < 10:
            return False
        # 检查熵值或随机性
        unique = len(set(s))
        if unique / len(s) > 0.7 and not s.isalnum():
            return True
        return False

    def _compare_strength(self, level1: ResilienceLevel, level2: ResilienceLevel) -> int:
        """比较两个防护等级"""
        order = {
            ResilienceLevel.NONE: 0,
            ResilienceLevel.UNKNOWN: 1,
            ResilienceLevel.WEAK: 2,
            ResilienceLevel.MODERATE: 3,
            ResilienceLevel.STRONG: 4,
        }
        return order.get(level1, 0) - order.get(level2, 0)

    def _estimate_bypass_difficulty(
        self, level: ResilienceLevel, technique_count: int
    ) -> BypassDifficulty:
        """估计绕过难度"""
        if level == ResilienceLevel.NONE:
            return BypassDifficulty.TRIVIAL
        if level == ResilienceLevel.WEAK:
            return BypassDifficulty.EASY
        if level == ResilienceLevel.MODERATE:
            if technique_count >= 3:
                return BypassDifficulty.MEDIUM
            return BypassDifficulty.EASY
        if level == ResilienceLevel.STRONG:
            if technique_count >= 4:
                return BypassDifficulty.VERY_HARD
            return BypassDifficulty.HARD
        return BypassDifficulty.TRIVIAL

    def _get_improvement_recommendations(
        self, category: str, current_level: ResilienceLevel, detected: List[str]
    ) -> List[str]:
        """获取改进建议"""
        recommendations = []

        if category == "root":
            if "safetynet" not in detected and "play_integrity" not in detected:
                recommendations.append("建议集成Play Integrity API进行服务端验证")
            if "rootbeer" not in detected:
                recommendations.append("考虑使用RootBeer库增强检测")
            if current_level != ResilienceLevel.STRONG:
                recommendations.append("建议增加多重检测机制，提高检测准确率")

        elif category == "debugger":
            if "ptrace" not in detected:
                recommendations.append("建议添加Native层ptrace反调试")
            if "timing_check" not in detected:
                recommendations.append("建议添加时间差检测")

        elif category == "tamper":
            if "certificate_pinning" not in detected:
                recommendations.append("建议实现证书固定")
            recommendations.append("建议添加服务端签名验证")

        elif category == "reverse":
            if "frida" not in detected:
                recommendations.append("建议添加Frida检测")
            if "xposed" not in detected:
                recommendations.append("建议添加Xposed检测")

        elif category == "emulator":
            if "sensors" not in detected:
                recommendations.append("建议添加传感器数据验证")
            recommendations.append("建议添加行为分析检测")

        return recommendations

    def _calculate_overall_level(self, findings: List[ResilienceFinding]) -> Dict[str, Any]:
        """计算总体防护等级"""
        if not findings:
            return {
                "level": ResilienceLevel.NONE,
                "score": 0,
                "bypass_difficulty": BypassDifficulty.TRIVIAL,
            }

        # 按类别统计
        category_levels = {}
        for finding in findings:
            cat = finding.category.value
            if cat not in category_levels:
                category_levels[cat] = ResilienceLevel.NONE
            if self._compare_strength(finding.level, category_levels[cat]) > 0:
                category_levels[cat] = finding.level

        # 计算分数
        level_scores = {
            ResilienceLevel.NONE: 0,
            ResilienceLevel.WEAK: 25,
            ResilienceLevel.MODERATE: 50,
            ResilienceLevel.STRONG: 100,
        }

        scores = [level_scores.get(level, 0) for level in category_levels.values()]
        avg_score = sum(scores) / len(scores) if scores else 0

        # 确定总体等级
        if avg_score >= 75:
            overall_level = ResilienceLevel.STRONG
            bypass_diff = BypassDifficulty.HARD
        elif avg_score >= 50:
            overall_level = ResilienceLevel.MODERATE
            bypass_diff = BypassDifficulty.MEDIUM
        elif avg_score >= 25:
            overall_level = ResilienceLevel.WEAK
            bypass_diff = BypassDifficulty.EASY
        else:
            overall_level = ResilienceLevel.NONE
            bypass_diff = BypassDifficulty.TRIVIAL

        return {
            "level": overall_level,
            "score": round(avg_score, 1),
            "bypass_difficulty": bypass_diff,
        }

    def _count_by_category(self, findings: List[ResilienceFinding]) -> Dict[str, int]:
        """按类别统计发现"""
        counts = {}
        for f in findings:
            cat = f.category.value
            counts[cat] = counts.get(cat, 0) + 1
        return counts

    def _count_by_level(self, findings: List[ResilienceFinding]) -> Dict[str, int]:
        """按等级统计发现"""
        counts = {}
        for f in findings:
            level = f.level.value
            counts[level] = counts.get(level, 0) + 1
        return counts

    def _generate_recommendations(self, findings: List[ResilienceFinding]) -> List[str]:
        """生成总体建议"""
        all_recommendations = []

        # 收集所有建议
        for f in findings:
            all_recommendations.extend(f.recommendations)

        # 去重并限制数量
        unique_recommendations = list(dict.fromkeys(all_recommendations))
        return unique_recommendations[:10]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self._stats,
            "requirements_defined": len(self.requirements),
            "root_patterns": len(self.ROOT_DETECTION_PATTERNS),
            "debugger_patterns": len(self.DEBUGGER_DETECTION_PATTERNS),
            "tamper_patterns": len(self.TAMPER_DETECTION_PATTERNS),
            "reverse_tool_patterns": len(self.REVERSE_TOOL_PATTERNS),
            "emulator_patterns": len(self.EMULATOR_DETECTION_PATTERNS),
            "code_protection_patterns": len(self.CODE_PROTECTION_PATTERNS),
        }


# 便捷函数
def create_resilience_analyzer(**kwargs: Any) -> MASVSResilienceAnalyzer:
    """创建RESILIENCE分析器实例"""
    return MASVSResilienceAnalyzer(**kwargs)


# 测试入口
if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)

    async def main() -> None:
        analyzer = MASVSResilienceAnalyzer()

        print("=== MASVS-RESILIENCE 分析器测试 ===")
        print(f"要求数量: {len(analyzer.requirements)}")
        print(f"检测模式: {analyzer.get_stats()}")

        if len(sys.argv) > 1:
            apk_path = sys.argv[1]
            print(f"\n分析APK: {apk_path}")
            result = await analyzer.analyze_apk(apk_path)
            print(f"总体等级: {result['overall_level']}")
            print(f"总体评分: {result['overall_score']}/100")
            print(f"绕过难度: {result['bypass_difficulty']}")
        else:
            print("\n用法: python masvs_resilience_analyzer.py <apk_path>")

    import asyncio

    asyncio.run(main())
