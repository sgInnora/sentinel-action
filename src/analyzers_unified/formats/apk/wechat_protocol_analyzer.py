#!/usr/bin/env python3

"""
微信MMTLS/Mars协议分析器
=======================

专门用于分析微信(WeChat)的私有通信协议：
- MMTLS: 微信自研TLS变体
- Mars: 微信移动网络框架
- 微信CGI接口

功能:
1. Native库特征分析
2. 协议结构推断
3. 加密调用链追踪
4. CGI接口识别

作者: Claude & An Wu
日期: 2026-02-21
版本: 1.0.0
"""

import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger("sentinel.wechat_protocol")

# 微信特有协议特征
WECHAT_PROTOCOL_FEATURES = {
    # Mars框架特征
    "mars": [
        "mars",
        "stn",
        "longlink",
        "shortlink",
        "comm",
        "sdt",
        "xlog",
        "socket",
        "dnscache",
    ],
    # MMTLS特征
    "mmtls": [
        "mmtls",
        "mmtls_",
        "MMTLS",
        "tlv",
        "aes_gcm",
        "ecdh",
        "keyexchange",
    ],
    # 微信网络库特征
    "wechat_network": [
        "wechatnetwork",
        "wechatmm",
        "network",
        "cdn",
        "pull",
        "push",
    ],
    # CGI接口特征
    "cgi": [
        "cgi-bin",
        "micromsg",
        "mmbiz",
        "mmpay",
        "cgi/",
        "/cgi",
    ],
}

# 微信核心Native库
WECHAT_CORE_LIBS = [
    "libwechatnetwork.so",
    "libwechatmm.so",
    "libmarsquic.so",
    "libMMProtocalJni.so",
    "libwechatbase.so",
]


@dataclass
class WeChatProtocolInfo:
    """微信协议信息"""

    protocol_name: str
    library: str
    confidence: float
    features: List[str] = field(default_factory=list)
    encryption: List[str] = field(default_factory=list)
    endpoints: List[str] = field(default_factory=list)


class WeChatProtocolAnalyzer:
    """微信协议分析器"""

    def __init__(self, apk_path: Optional[str] = None) -> None:
        """初始化分析器"""
        self.apk_path = apk_path
        self.native_libs_path: Optional[Path] = None
        self.detected_protocols: List[WeChatProtocolInfo] = []
        self.findings: Dict[str, Any] = {}

    def set_native_libs_path(self, path: str) -> None:
        """设置Native库目录"""
        self.native_libs_path = Path(path)

    def analyze(self) -> Dict[str, Any]:
        """执行完整分析"""
        self.findings = {
            "mmtls": self._analyze_mmtls(),
            "mars": self._analyze_mars(),
            "cgi_endpoints": self._analyze_cgi(),
            "encryption": self._analyze_encryption(),
        }
        return self.findings

    def _find_so_file(self, lib_name: str) -> Optional[Path]:
        """递归搜索.so文件(兼容lib/arm64-v8a/等子目录结构)"""
        if not self.native_libs_path:
            return None
        # 直接路径
        direct = self.native_libs_path / lib_name
        if direct.exists():
            return direct
        # 递归搜索(lib/arm64-v8a/*.so 等)
        for p in self.native_libs_path.rglob(lib_name):
            return p
        return None

    def _analyze_mmtls(self) -> Dict[str, Any]:
        """分析MMTLS协议"""
        result = {
            "detected": False,
            "confidence": 0.0,
            "features": [],
            "libraries": [],
            "encryption": [],
        }

        if not self.native_libs_path:
            return result

        # 搜索微信网络库(递归搜索子目录)
        for lib_name in WECHAT_CORE_LIBS:
            lib_path = self._find_so_file(lib_name)
            if not lib_path:
                continue

            result["libraries"].append(lib_name)

            # 读取strings
            try:
                import subprocess

                strings_output = subprocess.check_output(
                    ["strings", str(lib_path)], stderr=subprocess.DEVNULL, text=True, timeout=30
                )

                # 搜索MMTLS特征
                for feature in WECHAT_PROTOCOL_FEATURES["mmtls"]:
                    if feature.lower() in strings_output.lower():
                        if feature not in result["features"]:
                            result["features"].append(feature)

                # 搜索加密相关特征
                crypto_keywords = ["aes", "gcm", "ecdh", "key", "cipher", "encrypt"]
                for keyword in crypto_keywords:
                    if keyword.lower() in strings_output.lower():
                        if keyword not in result["encryption"]:
                            result["encryption"].append(keyword)

            except Exception as e:
                logger.debug(f"分析{lib_name}失败: {e}")

        # 计算置信度
        if result["features"]:
            result["detected"] = True
            result["confidence"] = min(1.0, len(result["features"]) / 5.0)

        return result

    def _analyze_mars(self) -> Dict[str, Any]:
        """分析Mars框架"""
        result = {
            "detected": False,
            "confidence": 0.0,
            "features": [],
            "libraries": [],
            "components": [],
        }

        if not self.native_libs_path:
            return result

        # 查找Mars相关库(递归搜索子目录)
        mars_libs = [f for f in self.native_libs_path.rglob("*.so") if "mars" in f.name.lower()]

        for lib_path in mars_libs:
            result["libraries"].append(lib_path.name)

            try:
                import subprocess

                strings_output = subprocess.check_output(
                    ["strings", str(lib_path)], stderr=subprocess.DEVNULL, text=True, timeout=30
                )

                # 搜索Mars组件
                for feature in WECHAT_PROTOCOL_FEATURES["mars"]:
                    if feature.lower() in strings_output.lower():
                        if feature not in result["features"]:
                            result["features"].append(feature)

                # 识别Mars组件
                mars_components = ["stn", "longlink", "shortlink", "dnscache", "socket"]
                for comp in mars_components:
                    if comp in strings_output.lower():
                        if comp not in result["components"]:
                            result["components"].append(comp)

            except Exception as e:
                logger.debug(f"分析{lib_path.name}失败: {e}")

        if result["features"]:
            result["detected"] = True
            result["confidence"] = min(1.0, len(result["features"]) / 4.0)

        return result

    def _analyze_cgi(self) -> Dict[str, Any]:
        """分析CGI接口"""
        result = {
            "count": 0,
            "endpoints": [],
            "categories": {},
        }

        if not self.native_libs_path:
            return result

        # 收集所有库中的URL(递归搜索子目录)
        all_urls = set()

        for lib_path in self.native_libs_path.rglob("*.so"):
            try:
                import subprocess

                strings_output = subprocess.check_output(
                    ["strings", str(lib_path)], stderr=subprocess.DEVNULL, text=True, timeout=30
                )

                # 搜索CGI相关字符串
                for line in strings_output.split("\n"):
                    if "cgi-bin" in line.lower() or "micromsg" in line.lower():
                        # 提取URL片段
                        match = re.search(r"/cgi[-/]bin[^\s]*", line)
                        if match:
                            all_urls.add(match.group())

            except Exception as e:
                logger.debug(f"分析{lib_path.name}失败: {e}")

        result["endpoints"] = list(all_urls)[:50]  # 限制数量
        result["count"] = len(result["endpoints"])

        return result

    def _analyze_encryption(self) -> Dict[str, Any]:
        """分析加密实现"""
        result = {
            "algorithms": [],
            "key_exchange": [],
            "libraries": [],
        }

        if not self.native_libs_path:
            return result

        for lib_name in WECHAT_CORE_LIBS:
            lib_path = self._find_so_file(lib_name)
            if not lib_path:
                continue

            result["libraries"].append(lib_name)

            try:
                import subprocess

                strings_output = subprocess.check_output(
                    ["strings", str(lib_path)], stderr=subprocess.DEVNULL, text=True, timeout=30
                )

                # 识别加密算法
                algorithms = ["aes", "rsa", "des", "rc4", "chacha", "sm4"]
                for algo in algorithms:
                    if algo in strings_output.lower():
                        if algo not in result["algorithms"]:
                            result["algorithms"].append(algo)

                # 识别密钥交换
                kex = ["ecdh", "dh", "rsa", "keyexchange"]
                for k in kex:
                    if k in strings_output.lower():
                        if k not in result["key_exchange"]:
                            result["key_exchange"].append(k)

            except Exception as e:
                logger.debug(f"分析{lib_name}失败: {e}")

        return result


def analyze_wechat_protocol(apk_path: str, native_libs_path: str) -> Dict[str, Any]:
    """
    便捷函数：分析微信协议

    Args:
        apk_path: APK/XAPK文件路径
        native_libs_path: Native库目录路径

    Returns:
        协议分析结果
    """
    analyzer = WeChatProtocolAnalyzer(apk_path)
    analyzer.set_native_libs_path(native_libs_path)
    return analyzer.analyze()


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("用法: python -m wechat_protocol_analyzer <apk_path> <native_libs_path>")
        sys.exit(1)

    result = analyze_wechat_protocol(sys.argv[1], sys.argv[2])
    print(json.dumps(result, indent=2, ensure_ascii=False))
