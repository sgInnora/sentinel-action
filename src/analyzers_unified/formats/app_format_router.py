#!/usr/bin/env python3

"""
APP格式路由器 v0.3.9

检测APP格式并路由到对应分析器。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import List, Optional


logger = logging.getLogger("formats.router")


class AppFormat(Enum):
    """APP格式"""

    APK = "apk"
    AAB = "aab"
    IPA = "ipa"
    FLUTTER = "flutter"
    REACT_NATIVE = "react_native"
    UNKNOWN = "unknown"


@dataclass
class FormatDetectionResult:
    """格式检测结果"""

    format: AppFormat
    confidence: float
    detected_features: List[str]
    recommended_analyzer: str


class AppFormatRouter:
    """
    APP格式路由器

    检测APP格式并路由到对应分析器。
    """

    # Flutter特征
    FLUTTER_INDICATORS = {
        "libflutter.so": "Flutter引擎",
        "assets/flutter_assets": "Flutter资源",
        "assets/app.flx": "Flutter编译包",
        "flutter_assets": "Flutter资源目录",
    }

    # React Native特征
    REACT_NATIVE_INDICATORS = {
        "assets/index.android.bundle": "React Native JS包",
        "libreactnative.so": "React Native引擎",
        "assets/index.js": "React Native JS入口",
    }

    # APK特征
    APK_INDICATORS = {
        "AndroidManifest.xml": "Android清单",
        "classes.dex": "DEX文件",
    }

    # AAB特征
    AAB_INDICATORS = {
        "base/rootfolder": "AAB基础目录",
    }

    # iOS IPA特征
    IPA_INDICATORS = {
        "Info.plist": "iOS清单",
        "Payload/": "iOS载荷目录",
        ".app/": "iOS应用目录",
    }

    def __init__(self) -> None:
        """初始化路由器"""
        self._format_analyzer_map = {
            AppFormat.APK: "ApkAnalyzer",
            AppFormat.AAB: "AabAnalyzer",
            AppFormat.IPA: "IpaAnalyzer",
            AppFormat.FLUTTER: "FlutterAnalyzer",
            AppFormat.REACT_NATIVE: "ReactNativeAnalyzer",
        }
        logger.info("AppFormatRouter initialized")

    def detect_format(self, file_path: str) -> FormatDetectionResult:
        """
        检测APP格式

        Args:
            file_path: APP文件路径

        Returns:
            格式检测结果
        """
        path = Path(file_path)

        if not path.exists():
            logger.warning(f"File not found: {file_path}")
            return FormatDetectionResult(
                format=AppFormat.UNKNOWN,
                confidence=0.0,
                detected_features=[],
                recommended_analyzer="",
            )

        # 尝试作为ZIP文件打开
        try:
            with zipfile.ZipFile(path, "r") as zf:
                file_list = zf.namelist()
                return self._detect_from_zip(file_list)
        except zipfile.BadZipFile:
            logger.warning(f"Not a valid ZIP file: {file_path}")
            return FormatDetectionResult(
                format=AppFormat.UNKNOWN,
                confidence=0.0,
                detected_features=[],
                recommended_analyzer="",
            )

    def _detect_from_zip(self, file_list: List[str]) -> FormatDetectionResult:
        """从ZIP文件列表检测格式"""
        # 转换为集合便于快速查找
        files_set = set(file_list)

        detected_features: List[str] = []
        format_scores = {}

        # 检测Flutter
        flutter_score = 0
        for indicator, feature in self.FLUTTER_INDICATORS.items():
            if any(indicator in f for f in file_list):
                flutter_score += 1
                detected_features.append(feature)
        if flutter_score > 0:
            format_scores[AppFormat.FLUTTER] = flutter_score / len(self.FLUTTER_INDICATORS)

        # 检测React Native
        rn_score = 0
        for indicator, feature in self.REACT_NATIVE_INDICATORS.items():
            if any(indicator in f for f in file_list):
                rn_score += 1
                detected_features.append(feature)
        if rn_score > 0:
            format_scores[AppFormat.REACT_NATIVE] = rn_score / len(self.REACT_NATIVE_INDICATORS)

        # 检测APK
        apk_score = 0
        for indicator, feature in self.APK_INDICATORS.items():
            if any(indicator in f for f in file_list):
                apk_score += 1
                detected_features.append(feature)
        if apk_score > 0:
            format_scores[AppFormat.APK] = apk_score / len(self.APK_INDICATORS)

        # 检测AAB
        aab_score = 0
        for indicator, feature in self.AAB_INDICATORS.items():
            if any(indicator in f for f in file_list):
                aab_score += 1
                detected_features.append(feature)
        if aab_score > 0:
            format_scores[AppFormat.AAB] = aab_score / len(self.AAB_INDICATORS)

        # 检测iOS IPA
        ipa_score = 0
        for indicator, feature in self.IPA_INDICATORS.items():
            if any(indicator in f for f in file_list):
                ipa_score += 1
                detected_features.append(feature)
        if ipa_score > 0:
            format_scores[AppFormat.IPA] = ipa_score / len(self.IPA_INDICATORS)

        # 选择得分最高的格式
        if not format_scores:
            return FormatDetectionResult(
                format=AppFormat.UNKNOWN,
                confidence=0.0,
                detected_features=detected_features,
                recommended_analyzer="",
            )

        best_format = max(format_scores.items(), key=lambda x: x[1])
        detected_format = best_format[0]
        confidence = best_format[1]

        return FormatDetectionResult(
            format=detected_format,
            confidence=confidence,
            detected_features=detected_features,
            recommended_analyzer=self._format_analyzer_map.get(detected_format, ""),
        )

    def route(self, file_path: str) -> str:
        """
        路由到对应分析器

        Args:
            file_path: APP文件路径

        Returns:
            分析器名称
        """
        result = self.detect_format(file_path)
        logger.info(
            f"Routed {file_path} to {result.recommended_analyzer} "
            f"(confidence: {result.confidence:.2f})"
        )
        return result.recommended_analyzer


def detect_format(file_path: str) -> FormatDetectionResult:
    """检测APP格式"""
    router = AppFormatRouter()
    return router.detect_format(file_path)


def route_to_analyzer(file_path: str) -> str:
    """路由到分析器"""
    router = AppFormatRouter()
    return router.route(file_path)
