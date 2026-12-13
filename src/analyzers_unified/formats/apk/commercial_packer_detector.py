#!/usr/bin/env python3

"""
Commercial Packer Detector - 商业壳检测器

检测并分析：
1. 腾讯私有壳 (微信/QQ/TIM等)
2. 爱加密 (Ijiemi)
3. 梆梆安全 (BangBang)
4. 360加固 (360 Shield)
5. 腾讯御安全 (Tencent Protect)
6. VVM虚拟化保护
7. 其他主流商业壳

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger("sentinel.commercial_packer")


class PackerType(Enum):
    """壳类型"""

    # 国内商业壳
    TENCENT_PRIVATE = "tencent_private"  # 腾讯私有壳
    AIJIAMI = "aijiami"  # 爱加密
    BANGBANG = "bangbang"  # 梆梆安全
    QIHOO_360 = "qihoo_360"  # 360加固
    TENCENT_PROTECT = "tencent_protect"  # 腾讯御安全
    BAIDU_PROTECT = "baidu_protect"  # 百度加固
    ALIYUN_SHIELD = "aliyun_shield"  # 阿里云加固
    NEXUS_PROTECT = "nexus_protect"  # 努努壳

    # 虚拟化保护
    VVM_PROTECTION = "vvm_protection"  # VVM虚拟化
    ANDROID_VM = "android_vm"  # Android VM

    # 国外商业壳
    IMPREVA = "impreva"  # GuardSquare
    DEXGUARD = "dexguard"  # DexGuard
    PROGUARD = "proguard"  # ProGuard (免费)
    SHAPING = "shapingsdk"  # 数美科技
    PAIRIP = "pairip"  # c32 C-A1: Google Play Pairip app integrity (APKiD v3.2.0 对标)

    # 未知/自定义
    UNKNOWN = "unknown"
    NO_PACKER = "no_packer"


class ProtectionLevel(Enum):
    """保护级别"""

    NONE = "none"
    BASIC = "basic"  # ProGuard/混淆
    MEDIUM = "medium"  # 基础商业壳
    HIGH = "high"  # 强壳(爱加密/梆梆)
    EXTREME = "extreme"  # 腾讯私有壳/VVM


@dataclass
class PackerInfo:
    """壳信息"""

    packer_type: PackerType
    name: str
    version: Optional[str] = None
    confidence: float = 0.0  # 0-1
    protection_level: ProtectionLevel = ProtectionLevel.NONE

    # 检测特征
    signatures: List[str] = field(default_factory=list)
    file_patterns: List[str] = field(default_factory=list)
    class_patterns: List[str] = field(default_factory=list)
    string_patterns: List[str] = field(default_factory=list)

    # 建议的破解方法
    bypass_suggestions: List[str] = field(default_factory=list)


@dataclass
class PackerAnalysisResult:
    """壳分析结果"""

    file_path: str

    # 检测到的壳
    detected_packers: List[PackerInfo] = field(default_factory=list)

    # 主壳
    primary_packer: Optional[PackerInfo] = None

    # 保护级别
    protection_level: ProtectionLevel = ProtectionLevel.NONE

    # 壳层数 (多壳)
    layer_count: int = 0

    # DEX状态
    dex_extractable: bool = False
    dex_status: str = "unknown"

    # 建议的解密方案
    recommended_bypass: List[str] = field(default_factory=list)

    # 风险评分
    risk_score: float = 0.0
    difficulty: int = 1  # 1-10


# ============================================================================
# 壳特征库
# ============================================================================

# 腾讯私有壳特征
TENCENT_SIGNATURES = {
    "classes": [
        "com/tencent/mm/ca",
        "com/tencent/pb",
        "com/tencent/qqsec",
        "com/tencent/secure",
        "tencent/auth",
        "wx_",
    ],
    "strings": [
        "tencent protect",
        "wx2.dex",
        "wechat.dex",
        "tencentlib",
        "libshell.so",
        "libDexHelper.so",
        "libSecShell.so",
    ],
    "files": [
        "lib/armeabi-v7a/libshell.so",
        "lib/arm64-v8a/libshell.so",
        "assets/wxapk_conten.dat",
        "assets/wx2.dat",
    ],
}

# 爱加密特征
AIJIAMI_SIGNATURES = {
    "classes": [
        "com/ijiami",
        "com/shell",
        "cn/a",
        "cn/b/a",
    ],
    "strings": [
        "ijiami",
        "jiagu",
        "aegis",
        "lib/armeabi-v7a/libjiagu.so",
        "lib/arm64-v8a/libjiagu.so",
        "jiagu.log",
    ],
    "files": [
        "assets/ijiami.dat",
        "libjiagu.so",
    ],
}

# 梆梆/SecNeo特征 (完整版)
BANGBANG_SIGNATURES = {
    "classes": [
        "com/bangbang",
        "com/secshell",
        "com/secneo",
        "com/secneo/apkwrapper",
        "com/secneo/apkwrapper/AW",
        "com/secneo/apkwrapper/H",
        "com/secneo/apkwrapper/AP",
        "com/secneo/apkwrapper/CP",
        "com/bangcle/sign",
        "com/bangcle/protect",
        "SecShell",
        "SecAppWrapper",
        "com/secshell/shellwrapper",
    ],
    "strings": [
        "bangbang",
        "bangcle",
        "SecShell",
        "secneo",
        "apkwrapper",
        "libDexHelper.so",
        "libDexHelper-x86.so",
        "libsecexe.so",
        "libsecmain.so",
        "libSecShell.so",
        "libdexjni.so",
        "DexHelper",
        "DexHelper-x86",
        "DexFileLoader",
        "ORI_AW_NAME",
    ],
    "files": [
        "assets/shell.db",
        "assets/meta-data/manifest.mf",
        "assets/meta-data/rsa.pub",
        "assets/meta-data/rsa.sig",
        "libDexHelper.so",
        "libDexHelper-x86.so",
        "libdexjni.so",
        "libsecexe.so",
    ],
    "native_symbols": [
        "DexFileLoader",
        "prepare_vmdex",
        "base64_decode",
        "catchMethod",
        "commonExpCheck",
        "safejni",
    ],
    "application_class": [
        "com.secneo.apkwrapper.AW",
    ],
}

# 360加固特征
QIHOO_SIGNATURES = {
    "classes": [
        "com/qihoo",
        "com/safe",
        "360",
    ],
    "strings": [
        "qihoo360",
        "360jiagu",
        "libprotectClass.so",
        "libjiagu.so",
    ],
    "files": [
        "lib/armeabi-v7a/lib360jiagu.so",
        "lib/arm64-v8a/lib360jiagu.so",
    ],
}

# VVM虚拟化特征
VVM_SIGNATURES = {
    "classes": [
        "com/virbox",
        "virbox",
        "vmp",
        "vmprotect",
        "android/vm",
    ],
    "strings": [
        "virbox",
        "VMP",
        "virtual machine",
        "art/vm",
        "libvmp.so",
        "libDexVM.so",
    ],
    "files": [
        "libvmp.so",
        "libDexVM.so",
        "libVMProtect.so",
    ],
}


# c32 C-A1: Pairip (Google Play app integrity) 特征
# APKiD v3.2.0 (2026-10) 新增检测; Sentinel 此前完全空白。
# 特征来源: Pairip SDK 公开结构——com.pairip.* 包 + VM 混淆执行器
# + license/integrity check + pairip VM 字节码字符串。
PAIRIP_SIGNATURES = {
    "classes": [
        "com/pairip",
        "com/pairip/vm",
        "com/pairip/license",
        "com/pairip/integrity",
    ],
    "strings": [
        "pairip",
        "com.pairip.license",
        "com.pairip.integrity",
        "pairip.vm",
        "VMExecute",
        "license_check",
        "pairipbytes",
    ],
    "files": [
        "assets/pairip/",
        "assets/pairip.license",
    ],
}


class CommercialPackerDetector:
    """
    商业壳检测器
    """

    def __init__(self) -> None:
        self.signature_db = self._build_signature_db()

    def _build_signature_db(self) -> Dict[PackerType, Dict]:
        """构建特征数据库"""
        return {
            PackerType.TENCENT_PRIVATE: TENCENT_SIGNATURES,
            PackerType.AIJIAMI: AIJIAMI_SIGNATURES,
            PackerType.BANGBANG: BANGBANG_SIGNATURES,
            PackerType.QIHOO_360: QIHOO_SIGNATURES,
            PackerType.VVM_PROTECTION: VVM_SIGNATURES,
            PackerType.PAIRIP: PAIRIP_SIGNATURES,
        }

    def analyze(
        self,
        file_path: str,
        apk_info: Optional[Dict] = None,
        dex_content: Optional[bytes] = None,
        so_files: Optional[List[Dict]] = None,
        strings: Optional[List[str]] = None,
        classes: Optional[List[str]] = None,
    ) -> PackerAnalysisResult:
        """
        分析APK的壳

        Args:
            file_path: APK路径
            apk_info: APK基本信息
            dex_content: DEX文件内容
            so_files: SO库列表 [{name, path, content}]
            strings: 字符串列表
            classes: 类名列表

        Returns:
            PackerAnalysisResult 分析结果
        """
        result = PackerAnalysisResult(file_path=file_path)

        # 自动提取APK特征 (如果未传入strings/classes/so_files)
        if not strings and not classes and not so_files and not apk_info:
            try:
                import re as _re
                import zipfile

                with zipfile.ZipFile(file_path) as z:
                    all_files_list = z.namelist()
                    apk_info = {"files": all_files_list}
                    # 提取dex字符串
                    strings = strings or []
                    for name in all_files_list:
                        if name.endswith(".dex"):
                            try:
                                data = z.read(name)
                                found = _re.findall(rb"[\x20-\x7e]{6,}", data)
                                strings.extend([f.decode("utf-8", "ignore") for f in found[:5000]])
                            except (
                                zipfile.BadZipFile,
                                OSError,
                                KeyError,
                                RuntimeError,
                                UnicodeDecodeError,
                            ) as e:
                                logger.debug(f"dex字符串提取失败 ({name}): {type(e).__name__}: {e}")
                        # 检查.so文件名
                    so_files = [{"name": f, "path": f} for f in all_files_list if f.endswith(".so")]
            except Exception as e:
                logger.warning(f"自动提取APK特征失败: {e}")

        # 收集所有特征
        all_strings = strings or []
        all_classes = classes or []
        all_files = []

        if apk_info:
            all_files.extend(apk_info.get("files", []))
        if so_files:
            all_files.extend([so.get("name", "") for so in so_files])

        # 检测每个壳
        for packer_type, sigs in self.signature_db.items():
            match_count = 0
            matched_sigs = []

            # 检查类名
            if "classes" in sigs and all_classes:
                for cls in sigs["classes"]:
                    if any(cls in c for c in all_classes):
                        match_count += 1
                        matched_sigs.append(f"class:{cls}")

            # 检查字符串
            if "strings" in sigs and all_strings:
                for s in sigs["strings"]:
                    if any(s.lower() in ls.lower() for ls in all_strings):
                        match_count += 1
                        matched_sigs.append(f"string:{s}")

            # 检查文件
            if "files" in sigs and all_files:
                for f in sigs["files"]:
                    if any(f in af for af in all_files):
                        match_count += 1
                        matched_sigs.append(f"file:{f}")

            # 计算置信度
            total_sigs = (
                len(sigs.get("classes", []))
                + len(sigs.get("strings", []))
                + len(sigs.get("files", []))
            )

            confidence = match_count / total_sigs if total_sigs > 0 else 0

            if match_count > 0:
                packer_info = PackerInfo(
                    packer_type=packer_type,
                    name=self._get_packer_name(packer_type),
                    confidence=confidence,
                    signatures=matched_sigs,
                    protection_level=self._get_protection_level(packer_type),
                    bypass_suggestions=self._get_bypass_suggestions(packer_type),
                )
                result.detected_packers.append(packer_info)

        # 设置主壳
        if result.detected_packers:
            result.detected_packers.sort(key=lambda x: x.confidence, reverse=True)
            result.primary_packer = result.detected_packers[0]
            result.protection_level = result.primary_packer.protection_level
            result.difficulty = self._calculate_difficulty(result.protection_level)

        # 判断DEX是否可提取
        result.dex_extractable = self._can_extract_dex(result.protection_level)
        result.dex_status = "extractable" if result.dex_extractable else "encrypted"

        # 生成绕过建议
        result.recommended_bypass = self._generate_bypass_plan(result)

        # 计算风险评分
        result.risk_score = self._calculate_risk(result)

        return result

    def _get_packer_name(self, packer_type: PackerType) -> str:
        """获取壳名称"""
        names = {
            PackerType.TENCENT_PRIVATE: "腾讯私有壳",
            PackerType.AIJIAMI: "爱加密",
            PackerType.BANGBANG: "梆梆安全",
            PackerType.QIHOO_360: "360加固",
            PackerType.VVM_PROTECTION: "VVM虚拟化保护",
            PackerType.TENCENT_PROTECT: "腾讯御安全",
            PackerType.BAIDU_PROTECT: "百度加固",
            PackerType.ALIYUN_SHIELD: "阿里云加固",
            PackerType.IMPREVA: "GuardSquare",
            PackerType.DEXGUARD: "DexGuard",
            PackerType.PROGUARD: "ProGuard",
            PackerType.NO_PACKER: "无壳",
            PackerType.UNKNOWN: "未知壳",
        }
        return names.get(packer_type, packer_type.value)

    def _get_protection_level(self, packer_type: PackerType) -> ProtectionLevel:
        """获取保护级别"""
        levels = {
            PackerType.TENCENT_PRIVATE: ProtectionLevel.EXTREME,
            PackerType.VVM_PROTECTION: ProtectionLevel.EXTREME,
            PackerType.AIJIAMI: ProtectionLevel.HIGH,
            PackerType.BANGBANG: ProtectionLevel.HIGH,
            PackerType.QIHOO_360: ProtectionLevel.HIGH,
            PackerType.TENCENT_PROTECT: ProtectionLevel.HIGH,
            PackerType.DEXGUARD: ProtectionLevel.HIGH,
            PackerType.ALIYUN_SHIELD: ProtectionLevel.MEDIUM,
            PackerType.BAIDU_PROTECT: ProtectionLevel.MEDIUM,
            PackerType.IMPREVA: ProtectionLevel.MEDIUM,
            # c32 C-A1: Pairip VM 混淆 + license/integrity check → HIGH
            PackerType.PAIRIP: ProtectionLevel.HIGH,
            PackerType.PROGUARD: ProtectionLevel.BASIC,
            PackerType.NO_PACKER: ProtectionLevel.NONE,
        }
        return levels.get(packer_type, ProtectionLevel.NONE)

    def _get_bypass_suggestions(self, packer_type: PackerType) -> List[str]:
        """获取绕过建议"""
        suggestions = {
            # c32 C-A1: Pairip 绕过路径（遵守 stnel-only 铁律）
            PackerType.PAIRIP: [
                "1. 定位 com.pairip.vm.VMExecute 的 native 桥（JNI 注册表）",
                "2. Hook VM 解释器入口 dump 解密后的真实字节码",
                "3. license_check/integrity check 结果篡改（返回通过）",
                "4. 对比 Play 商店版与旁路版差异定位 VM 化方法",
            ],
            PackerType.TENCENT_PRIVATE: [
                "1. 使用专用脱壳工具 (如: frankenfart)",
                "2. Hook libart.so 的加载方法",
                "3. 使用模拟器运行并dump内存",
                "4. 尝试Frida自动化脱壳",
                "5. 腾讯系APP可能需要降级版本分析",
            ],
            PackerType.AIJIAMI: [
                "1. 使用frida-auxlib进行hook",
                "2. 尝试主动调用壳的入口类",
                "3. 使用模拟执行框架",
                "4. 分析libjiagu.so的解密逻辑",
            ],
            PackerType.BANGBANG: [
                "1. 使用BangedexExtractor工具",
                "2. Hook SecShell相关方法",
                "3. 利用frida进行内存dump",
            ],
            PackerType.QIHOO_360: [
                "1. 使用360官方脱壳工具",
                "2. Hook lib360jiagu.so",
                "3. 分析360的VMP保护",
            ],
            PackerType.VVM_PROTECTION: [
                "1. 这是虚拟化保护，难度极高",
                "2. 需要分析虚拟CPU指令",
                "3. 可能需要定制ROM",
                "4. 考虑使用硬件模拟",
            ],
        }
        return suggestions.get(packer_type, ["需要手动分析"])

    def _can_extract_dex(self, level: ProtectionLevel) -> bool:
        """判断DEX是否可提取"""
        return level in [
            ProtectionLevel.NONE,
            ProtectionLevel.BASIC,
            ProtectionLevel.MEDIUM,
        ]

    def _calculate_difficulty(self, level: ProtectionLevel) -> int:
        """计算破解难度 1-10"""
        mapping = {
            ProtectionLevel.NONE: 1,
            ProtectionLevel.BASIC: 2,
            ProtectionLevel.MEDIUM: 5,
            ProtectionLevel.HIGH: 8,
            ProtectionLevel.EXTREME: 10,
        }
        return mapping.get(level, 5)

    def _generate_bypass_plan(self, result: PackerAnalysisResult) -> List[str]:
        """生成绕过方案"""
        plan = []
        level = result.protection_level

        if level == ProtectionLevel.EXTREME:
            plan = [
                "[P0] 腾讯私有壳/VVM - 需要专业工具",
                "  - 使用frida自动化脱壳脚本",
                "  - 尝试内存dump",
                "  - 可能需要降级到旧版本分析",
            ]
        elif level == ProtectionLevel.HIGH:
            plan = [
                "[P1] 强壳 - 需要针对性工具",
                "  - 使用对应壳的专用脱壳工具",
                "  - Hook关键SO文件",
                "  - 动态调试分析",
            ]
        elif level == ProtectionLevel.MEDIUM:
            plan = [
                "[P2] 中等保护 - 可尝试通用方法",
                "  - 使用frida进行内存dump",
                "  - 尝试主动调用",
            ]
        else:
            plan = ["[P3] 基础保护 - 直接反编译即可"]

        return plan

    def _calculate_risk(self, result: PackerAnalysisResult) -> float:
        """计算风险评分"""
        base_score = result.difficulty * 10
        if result.layer_count > 1:
            base_score += result.layer_count * 5
        return min(base_score, 100.0)


# 便捷函数
def detect_commercial_packer(
    file_path: str,
    apk_info: Optional[Dict] = None,
    so_files: Optional[List[Dict]] = None,
    strings: Optional[List[str]] = None,
    classes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    便捷函数：检测商业壳

    Returns:
        分析结果字典
    """
    detector = CommercialPackerDetector()
    result = detector.analyze(
        file_path=file_path, apk_info=apk_info, so_files=so_files, strings=strings, classes=classes
    )

    return {
        "file_path": result.file_path,
        "detected_packers": [
            {
                "type": p.packer_type.value,
                "name": p.name,
                "confidence": round(p.confidence, 2),
                "protection_level": p.protection_level.value,
            }
            for p in result.detected_packers
        ],
        "primary_packer": result.primary_packer.name if result.primary_packer else None,
        "protection_level": result.protection_level.value,
        "difficulty": result.difficulty,
        "dex_extractable": result.dex_extractable,
        "dex_status": result.dex_status,
        "recommended_bypass": result.recommended_bypass,
        "risk_score": result.risk_score,
    }


if __name__ == "__main__":
    # 示例使用
    result = detect_commercial_packer(
        file_path="sample.apk",
        strings=[
            "tencent protect",
            "libshell.so",
            "wechat.dex",
        ],
        classes=[
            "com/tencent/mm/ca",
            "com/tencent/pb",
        ],
        so_files=[
            {"name": "libshell.so", "path": "lib/armeabi-v7a/libshell.so"},
        ],
    )

    import json

    print(json.dumps(result, indent=2, ensure_ascii=False))
