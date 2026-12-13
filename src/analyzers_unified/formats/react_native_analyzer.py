#!/usr/bin/env python3

"""
React Native应用分析器 v0.3.9

分析React Native应用的代码结构、API调用和安全特征。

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


logger = logging.getLogger("formats.react_native_analyzer")


@dataclass
class ReactNativeComponent:
    """React Native组件"""

    name: str
    type: str  # component, screen, hook, navigation
    file_path: str
    props: List[str] = field(default_factory=list)


@dataclass
class ReactNativeAnalysisResult:
    """React Native分析结果"""

    is_react_native: bool
    version: Optional[str] = None
    components: List[ReactNativeComponent] = field(default_factory=list)
    native_modules: List[str] = field(default_factory=list)
    crypto_usages: List[str] = field(default_factory=list)
    network_endpoints: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    security_findings: List[str] = field(default_factory=list)
    js_bundle_info: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


class ReactNativeAnalyzer:
    """
    React Native应用分析器

    提取React Native应用的组件、API使用和安全特征。
    """

    # React Native特征
    REACT_NATIVE_BUNDLE = "assets/index.android.bundle"
    # C-M14 (c60, 对标 MobSF v4.6.6 Hermes bytecode): Hermes VM 字节码魔数
    # 真值: 0x1F1903C103BC1FC6（"Ἑρμῆ" UTF-16BE, facebook/hermes
    # BytecodeFileFormat.h）, LE 字节序 8 字节如下。c60 曾误用 7 字节
    # 截断+第 5-7 字节错误（c4037f）——真实 HBC 文件不会被检出,
    # c71 修正（hermes-dec 0.1.8 HEADER_MAGIC 交叉验证）。
    HBC_MAGIC = bytes.fromhex("c61fbc03c103191f")
    REACT_NATIVE_ENGINE = "libreactnative.so"

    # Native Module关键词
    NATIVE_MODULE_PATTERNS = [
        r"NativeModules\.",
        r"Native\.(.*?)\s*=",
        r"require\(['\"]react-native['\"]\)",
    ]

    # 加密相关关键词
    CRYPTO_PATTERNS = [
        r"crypto",
        r"encrypt",
        r"decrypt",
        r"AES",
        r"RSA",
        r"forge",
        r"react-native-crypto",
        r"react-native-keychain",
    ]

    # 网络相关关键词
    NETWORK_PATTERNS = [
        r"fetch\(",
        r"axios",
        r"XMLHttpRequest",
        r"WebSocket",
        r"react-native-fetch-blob",
        r"react-native-socket",
    ]

    # 本地存储关键词
    STORAGE_PATTERNS = [
        r"AsyncStorage",
        r"react-native-mmkv",
        r"react-native-sqlite",
        r"react-native-fs",
    ]

    # 安全相关关键词
    SECURITY_PATTERNS = [
        r"_ssl",
        r"certificate",
        r"pinning",
        r"biometric",
        r"FaceID",
        r"TouchID",
        r"local_auth",
        r"react-native-keychain",
    ]

    def __init__(self) -> None:
        """初始化分析器"""
        self.analysis_result: Optional[ReactNativeAnalysisResult] = None
        logger.info("ReactNativeAnalyzer initialized")

    def analyze(self, file_path: str) -> ReactNativeAnalysisResult:
        """
        分析React Native应用

        Args:
            file_path: APK/AAB文件路径

        Returns:
            分析结果
        """
        path = Path(file_path)

        # 初始化结果
        result = ReactNativeAnalysisResult(
            is_react_native=False,
        )

        if not path.exists():
            logger.warning(f"File not found: {file_path}")
            return result

        try:
            with zipfile.ZipFile(path, "r") as zf:
                file_list = zf.namelist()

                # 检测是否为React Native应用
                result.is_react_native = self._detect_react_native(zf, file_list)

                if not result.is_react_native:
                    logger.info(f"Not a React Native app: {file_path}")
                    return result

                # 提取JS Bundle信息
                self._extract_js_bundle(zf, file_list, result)

                # 提取Native Modules
                self._extract_native_modules(zf, result)

                # 提取网络端点
                self._extract_network_endpoints(zf, result)

                # 安全分析
                self._analyze_security(zf, result)

                result.metadata["total_files"] = len(file_list)
                logger.info(
                    f"React Native analysis complete: {len(result.components)} components, "
                    f"{len(result.native_modules)} native modules"
                )

        except zipfile.BadZipFile:
            logger.error(f"Not a valid ZIP file: {file_path}")
        except Exception as e:
            logger.error(f"Error analyzing React Native app: {e}")

        self.analysis_result = result
        return result

    def _detect_react_native(self, zf: zipfile.ZipFile, file_list: List[str]) -> bool:
        """检测是否为React Native应用"""
        for f in file_list:
            if "index.android.bundle" in f:
                return True
            if "index.js" in f and "assets" in f:
                return True
            if "libreactnative.so" in f:
                return True

        return False

    def _extract_js_bundle(
        self, zf: zipfile.ZipFile, file_list: List[str], result: ReactNativeAnalysisResult
    ):
        """提取JS Bundle信息"""
        bundle_files = [f for f in file_list if "index.android.bundle" in f or "index.js" in f]

        for bundle_file in bundle_files:
            try:
                info = {
                    "path": bundle_file,
                    "size": zf.getinfo(bundle_file).file_size,
                }
                result.js_bundle_info = info

                # 尝试提取bundle头部的版本信息
                content = zf.read(bundle_file)[:10000]  # 读取前10KB

                # C-M14: Hermes bytecode 检测 — HBC 是二进制格式, 文本解码
                # 与 regex 提取对 HBC 全失效。检测魔数后走字符串表提取
                # (URL/secret/模块名在 HBC 字符串表以明文存储)。
                if content[:8] == self.HBC_MAGIC:
                    info["format"] = "hermes_bytecode"
                    # HBC 头: 8B magic + 4B version (LE, hermes-dec 交叉验证)
                    info["hbc_version"] = (
                        int.from_bytes(content[8:12], "little") if len(content) >= 12 else None
                    )
                    hbc_strings = self._extract_hbc_strings(content)
                    if hbc_strings:
                        info["hbc_string_count"] = len(hbc_strings)
                        info["hbc_urls"] = sorted(
                            s
                            for s in hbc_strings
                            if s.startswith(("http://", "https://", "ws://", "wss://"))
                        )[:50]
                        info["hbc_modules"] = [
                            s
                            for s in hbc_strings
                            if s.startswith("node_modules/") or "react-native" in s
                        ][:50]
                    continue

                content_str = content.decode("utf-8", errors="ignore")

                # 查找版本号
                version_match = re.search(r"React Native (\d+\.\d+\.\d+)", content_str)
                if version_match:
                    result.version = version_match.group(1)

            except Exception as e:
                logger.debug(f"Error reading bundle info: {e}")

    def _extract_hbc_strings(self, content: bytes) -> List[str]:
        """从 Hermes bytecode 头部块提取可打印字符串。

        HBC 字符串表以明文存储（URL/模块名/secret 常量）——头部 10KB
        足以覆盖小 bundle 的关键字符串; 大 bundle 的完整字符串表需
        hermes-dec 级解析（后续迭代）。
        """
        strings: List[str] = []
        current = []
        for byte in content:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= 6:  # 最小长度过滤噪声
                    strings.append("".join(current))
                current = []
        if len(current) >= 6:
            strings.append("".join(current))
        return strings

    def _extract_native_modules(
        self, zf: zipfile.ZipFile, result: ReactNativeAnalysisResult
    ) -> None:
        """提取Native Modules"""
        for f in zf.namelist():
            if "assets" in f and (f.endswith(".bundle") or f.endswith(".js")):
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    for pattern in self.NATIVE_MODULE_PATTERNS:
                        matches = re.findall(pattern, content)
                        for match in matches:
                            if isinstance(match, str) and match not in result.native_modules:
                                result.native_modules.append(match)
                            elif isinstance(match, tuple) and match[0]:
                                if match[0] not in result.native_modules:
                                    result.native_modules.append(match[0])

                except Exception:
                    pass

    def _extract_network_endpoints(
        self, zf: zipfile.ZipFile, result: ReactNativeAnalysisResult
    ) -> None:
        """提取网络端点"""
        for f in zf.namelist():
            if "assets" in f:
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    # 提取URL
                    url_pattern = r"https?://[^\s\"'<>]+"
                    urls = re.findall(url_pattern, content)
                    for url in urls:
                        # 提取域名
                        domain_match = re.search(r"https?://([^/]+)", url)
                        if domain_match:
                            domain = domain_match.group(1)
                            if domain not in result.network_endpoints:
                                result.network_endpoints.append(domain)

                    # 检测fetch/axios使用
                    if re.search(r"fetch\s*\(", content):
                        result.components.append(
                            ReactNativeComponent(
                                name="fetch",
                                type="network",
                                file_path=f,
                            )
                        )

                    if re.search(r"axios", content):
                        result.components.append(
                            ReactNativeComponent(
                                name="axios",
                                type="network",
                                file_path=f,
                            )
                        )

                except Exception:
                    pass

    def _analyze_security(self, zf: zipfile.ZipFile, result: ReactNativeAnalysisResult) -> None:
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

            except Exception:
                pass

        # 检测JS Bundle中的安全问题
        for f in zf.namelist():
            if "assets" in f:
                try:
                    content = zf.read(f).decode("utf-8", errors="ignore")

                    # 加密使用
                    for pattern in self.CRYPTO_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            if pattern not in result.crypto_usages:
                                result.crypto_usages.append(pattern)

                    # 本地存储
                    for pattern in self.STORAGE_PATTERNS:
                        if re.search(pattern, content):
                            result.security_findings.append(f"Local storage: {pattern}")

                    # SSL/证书
                    for pattern in self.SECURITY_PATTERNS:
                        if re.search(pattern, content, re.IGNORECASE):
                            result.security_findings.append(f"Security feature: {pattern}")

                    # 检测eval/Function等危险函数
                    if re.search(r"\beval\s*\(", content):
                        result.security_findings.append("Dangerous: eval() usage")

                    if re.search(r"\bFunction\s*\(", content):
                        result.security_findings.append("Dangerous: Function constructor usage")

                except Exception:
                    pass

    def get_analysis_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        if not self.analysis_result:
            return {}

        result = self.analysis_result
        return {
            "is_react_native": result.is_react_native,
            "version": result.version,
            "components_count": len(result.components),
            "native_modules_count": len(result.native_modules),
            "crypto_usages_count": len(result.crypto_usages),
            "network_endpoints_count": len(result.network_endpoints),
            "permissions_count": len(result.permissions),
            "security_findings_count": len(result.security_findings),
        }


def analyze_react_native(file_path: str) -> ReactNativeAnalysisResult:
    """分析React Native应用"""
    analyzer = ReactNativeAnalyzer()
    return analyzer.analyze(file_path)
