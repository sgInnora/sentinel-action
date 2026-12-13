#!/usr/bin/env python3

"""
Flutter应用分析器 v0.3.9

分析Flutter应用的代码结构、API调用和安全特征。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger("formats.flutter_analyzer")


@dataclass
class FlutterComponent:
    """Flutter组件"""

    name: str
    type: str  # widget, screen, service, channel
    file_path: str
    methods: List[str] = field(default_factory=list)


@dataclass
class FlutterAnalysisResult:
    """Flutter分析结果"""

    is_flutter_app: bool
    version: Optional[str] = None
    components: List[FlutterComponent] = field(default_factory=list)
    platform_channels: List[str] = field(default_factory=list)
    crypto_usages: List[str] = field(default_factory=list)
    network_endpoints: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    security_findings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class FlutterAnalyzer:
    """
    Flutter应用分析器

    提取Flutter应用的组件、API使用和安全特征。
    """

    # Flutter特有标识
    FLUTTER_ENGINE_SO = "libflutter.so"
    FLUTTER_ASSETS = "assets/flutter_assets"

    # Platform Channel关键词
    PLATFORM_CHANNEL_PATTERNS = [
        r"MethodChannel",
        r"EventChannel",
        r"BasicMessageChannel",
        r"Platform\.invokeMethod",
    ]

    # 加密相关关键词
    CRYPTO_PATTERNS = [
        r"encrypt",
        r"decrypt",
        r"crypto",
        r"aes",
        r"rsa",
        r"hmac",
        r"sha\d+",
    ]

    # 网络相关关键词
    NETWORK_PATTERNS = [
        r"http\.get",
        r"http\.post",
        r"dio",
        r"socket",
        r"WebSocket",
    ]

    # 安全相关关键词
    SECURITY_PATTERNS = [
        r"shared_preferences",
        r"flutter_secure_storage",
        r"local_auth",
        r"biometric",
        r"ssl_pinning",
        r"certificate",
    ]

    def __init__(self) -> None:
        """初始化分析器"""
        self.analysis_result: Optional[FlutterAnalysisResult] = None
        logger.info("FlutterAnalyzer initialized")

    def analyze(self, file_path: str) -> FlutterAnalysisResult:
        """
        分析Flutter应用

        Args:
            file_path: APK/AAB文件路径

        Returns:
            分析结果
        """
        path = Path(file_path)

        # 初始化结果
        result = FlutterAnalysisResult(
            is_flutter_app=False,
        )

        if not path.exists():
            logger.warning(f"File not found: {file_path}")
            return result

        try:
            with zipfile.ZipFile(path, "r") as zf:
                file_list = zf.namelist()

                # 检测是否为Flutter应用
                result.is_flutter_app = self._detect_flutter(zf, file_list)

                if not result.is_flutter_app:
                    logger.info(f"Not a Flutter app: {file_path}")
                    return result

                # 提取Flutter资源
                self._extract_flutter_assets(zf, file_list, result)

                # 提取Dart代码
                self._extract_dart_code(zf, file_list, result)

                # 提取Platform Channels
                self._extract_platform_channels(zf, result)

                # 提取网络端点
                self._extract_network_endpoints(zf, result)

                # 安全分析
                self._analyze_security(zf, result)

                result.metadata["total_files"] = len(file_list)
                logger.info(
                    f"Flutter analysis complete: {len(result.components)} components, "
                    f"{len(result.platform_channels)} channels"
                )

        except zipfile.BadZipFile:
            logger.error(f"Not a valid ZIP file: {file_path}")
        except Exception as e:
            logger.error(f"Error analyzing Flutter app: {e}")

        self.analysis_result = result
        return result

    def _detect_flutter(self, zf: zipfile.ZipFile, file_list: List[str]) -> bool:
        """检测是否为Flutter应用"""
        for f in file_list:
            if self.FLUTTER_ENGINE_SO in f:
                return True
            if self.FLUTTER_ASSETS in f:
                return True

        return False

    def _extract_flutter_assets(
        self, zf: zipfile.ZipFile, file_list: List[str], result: FlutterAnalysisResult
    ):
        """提取Flutter资源"""
        for f in file_list:
            if "flutter_assets" in f and f.endswith(".json"):
                # 读取Flutter配置
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")
                    # 尝试解析版本信息
                    version_match = re.search(r'"version"\s*:\s*"([^"]+)"', content)
                    if version_match:
                        result.version = version_match.group(1)
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

    def _extract_dart_code(
        self, zf: zipfile.ZipFile, file_list: List[str], result: FlutterAnalysisResult
    ):
        """提取Dart代码"""
        dart_files = [f for f in file_list if f.endswith(".dart")]

        # 编译后的Dart代码在 assets/flutter_assets 中
        flutter_assets = [
            f
            for f in file_list
            if "flutter_assets" in f and (f.endswith(".bin") or f.endswith(".snapshot"))
        ]

        if flutter_assets:
            result.metadata["compiled_dart_count"] = len(flutter_assets)

        # 提取资源清单中的Dart入口
        for f in file_list:
            if "flutter_assets" in f and f.endswith(".json"):
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    # 提取主入口
                    entry_match = re.search(r'"entrypoint"\s*:\s*"([^"]+)"', content)
                    if entry_match:
                        result.components.append(
                            FlutterComponent(
                                name=entry_match.group(1),
                                type="entrypoint",
                                file_path=f,
                            )
                        )

                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

    def _extract_platform_channels(
        self, zf: zipfile.ZipFile, result: FlutterAnalysisResult
    ) -> None:
        """提取Platform Channels"""
        # 搜索包含Platform Channel的Dart文件
        for f in zf.namelist():
            if "flutter_assets" in f:
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    for pattern in self.PLATFORM_CHANNEL_PATTERNS:
                        matches = re.findall(pattern, content)
                        for match in matches:
                            if match not in result.platform_channels:
                                result.platform_channels.append(match)

                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

    def _extract_network_endpoints(
        self, zf: zipfile.ZipFile, result: FlutterAnalysisResult
    ) -> None:
        """提取网络端点"""
        for f in zf.namelist():
            if "flutter_assets" in f:
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    # 提取URL
                    url_pattern = r"https?://[^\s\"'<>]+"
                    urls = re.findall(url_pattern, content)
                    for url in urls:
                        # 提取域名
                        domain_match = re.search(r"https?://([^/]+)", url)
                        if domain_match and domain_match.group(1) not in result.network_endpoints:
                            result.network_endpoints.append(domain_match.group(1))

                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

    def _analyze_security(self, zf: zipfile.ZipFile, result: FlutterAnalysisResult) -> None:
        """安全分析"""
        # 提取AndroidManifest.xml中的权限
        manifest_files = [f for f in zf.namelist() if "AndroidManifest.xml" in f]
        for manifest_file in manifest_files:
            try:
                content = zf.read(manifest_file).decode("utf-8", errors="ignore")

                # 提取权限
                perm_pattern = r"android\.permission\.([A-Z_]+)"
                perms = re.findall(perm_pattern, content)
                for perm in perms:
                    full_perm = f"android.permission.{perm}"
                    if full_perm not in result.permissions:
                        result.permissions.append(full_perm)

                # 检测安全相关API使用
                for pattern in self.SECURITY_PATTERNS:
                    if re.search(pattern, content, re.IGNORECASE):
                        result.security_findings.append(f"Security feature: {pattern}")

            except Exception as _e:
                logger.debug("Non-critical: %s", _e)

        # 检测加密使用
        for f in zf.namelist():
            if "flutter_assets" in f:
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    for pattern in self.CRYPTO_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            result.crypto_usages.append(pattern)

                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

    def get_analysis_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        if not self.analysis_result:
            return {}

        result = self.analysis_result
        return {
            "is_flutter": result.is_flutter_app,
            "version": result.version,
            "components_count": len(result.components),
            "platform_channels_count": len(result.platform_channels),
            "crypto_usages_count": len(result.crypto_usages),
            "network_endpoints_count": len(result.network_endpoints),
            "permissions_count": len(result.permissions),
            "security_findings_count": len(result.security_findings),
        }


def analyze_flutter(file_path: str) -> FlutterAnalysisResult:
    """分析Flutter应用"""
    analyzer = FlutterAnalyzer()
    return analyzer.analyze(file_path)
