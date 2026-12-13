#!/usr/bin/env python3

"""
统一APK分析器

此模块提供了统一的APK分析接口，整合MobSF与自定义协议分析功能。
作为Android SDK的替代方案，所有APK分析均通过MobSF执行，并增强了协议分析能力。
"""

import json
import logging
import os
import re
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

# 导入原生MobSF分析器 - 已原生集成，不再需要第三方依赖
from src.analyzers_unified.formats.apk.mobsf_analyzer import MobSFAnalyzer


# 配置日志
logger = logging.getLogger("binary_analysis.unified_apk")


class UnifiedAPKAnalyzer:
    """
    统一APK分析器，整合MobSF与自定义协议分析功能
    """

    def __init__(self) -> None:
        """初始化统一APK分析器"""
        self.mobsf = MobSFAnalyzer()
        self.temp_dirs = []  # 跟踪临时目录

    def analyze(self, apk_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        分析APK文件，提供全面的安全和协议分析

        Args:
            apk_path: APK文件路径
            options: 分析选项，包括：
                - analyze_protocols: 是否执行协议分析 (默认: True)
                - remove_temp_files: 是否删除临时文件 (默认: True)
                - deep_analysis: 是否执行深度分析 (默认: False)
                - scan_timeout: MobSF扫描超时时间 (默认: 600秒)

        Returns:
            分析结果字典
        """
        if not os.path.exists(apk_path):
            return {"error": "APK文件不存在"}

        # 使用默认选项
        if options is None:
            options = {}

        # 设置分析选项
        analyze_protocols = options.get("analyze_protocols", True)
        remove_temp_files = options.get("remove_temp_files", True)

        # 创建结果字典
        result = {
            "apk_path": apk_path,
            "apk_name": os.path.basename(apk_path),
            "apk_size": os.path.getsize(apk_path),
            "analysis_timestamp": self._get_timestamp(),
        }

        try:
            # 使用MobSF执行基本分析
            logger.info(f"使用MobSF分析APK: {apk_path}")
            mobsf_results = self.mobsf.analyze(apk_path, options)

            # 合并MobSF结果
            result.update(mobsf_results)

            # 如果启用了协议分析
            if analyze_protocols:
                # 创建临时目录用于解包APK
                temp_dir = tempfile.mkdtemp(prefix="apk_analysis_")
                self.temp_dirs.append(temp_dir)

                # 通过MobSF获取解包文件或直接解包
                decoded_dir = self._get_or_create_decoded_apk(apk_path, temp_dir, mobsf_results)

                if decoded_dir:
                    # 执行协议分析
                    logger.info("执行协议分析...")
                    protocol_results = self._analyze_protocols(decoded_dir, mobsf_results)
                    result["protocol_analysis"] = protocol_results

            # 清理临时文件
            if remove_temp_files:
                self._cleanup_temp_files()

        except Exception as e:
            logger.error(f"APK分析出错: {e!s}")
            result["error"] = str(e)

        return result

    def _get_or_create_decoded_apk(
        self, apk_path: str, output_dir: str, mobsf_results: Dict[str, Any]
    ) -> Optional[str]:
        """
        获取或创建已解码的APK目录

        尝试使用MobSF的解码结果，如果无法访问则使用apktool手动解码

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录
            mobsf_results: MobSF分析结果

        Returns:
            解码后的APK目录路径，如果解码失败则返回None
        """
        # 首先尝试从MobSF结果中获取解码路径
        if "source_directory" in mobsf_results:
            mobsf_source = mobsf_results["source_directory"]
            if os.path.exists(mobsf_source):
                logger.info(f"使用MobSF解码目录: {mobsf_source}")
                return mobsf_source

        # 如果无法通过MobSF获取，则使用apktool
        try:
            logger.info("使用apktool解码APK...")
            decoded_dir = os.path.join(output_dir, "decoded")
            os.makedirs(decoded_dir, exist_ok=True)

            # 执行apktool命令
            result = subprocess.run(
                ["apktool", "d", apk_path, "-o", decoded_dir, "-f"], capture_output=True, text=True
            )

            if result.returncode != 0:
                logger.error(f"APK解码失败: {result.stderr}")
                return None

            logger.info(f"APK成功解码到: {decoded_dir}")
            return decoded_dir

        except Exception as e:
            logger.error(f"解码APK出错: {e!s}")
            return None

    def _analyze_protocols(self, decoded_dir: str, mobsf_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析解码后的APK中的协议信息

        Args:
            decoded_dir: 解码的APK目录
            mobsf_results: MobSF分析结果

        Returns:
            协议分析结果
        """
        logger.info(f"从{decoded_dir}提取协议信息...")

        # 提取端点
        endpoints = self._find_endpoints(decoded_dir, mobsf_results)

        # 检测加密方法
        encryption = self._detect_encryption(decoded_dir, mobsf_results)

        # 提取协议版本
        protocol_version = self._extract_protocol_version(decoded_dir)

        # 创建协议分析结果
        protocol_results = {
            "endpoints": endpoints,
            "encryption": encryption,
            "protocol_version": protocol_version,
            "authentication": self._detect_authentication(decoded_dir, mobsf_results),
        }

        return protocol_results

    def _find_endpoints(
        self, decoded_dir: str, mobsf_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        查找API端点

        结合MobSF的URL分析和自定义搜索

        Args:
            decoded_dir: 解码的APK目录
            mobsf_results: MobSF分析结果

        Returns:
            端点列表
        """
        endpoints = []
        endpoint_urls = set()

        # 首先从MobSF结果中提取URLs
        if "urls" in mobsf_results and isinstance(mobsf_results["urls"], list):
            for url_info in mobsf_results["urls"]:
                if isinstance(url_info, dict) and "url" in url_info:
                    url = url_info["url"]
                    if self._is_api_endpoint(url):
                        endpoint_urls.add(url)
                        endpoints.append(
                            {
                                "url": url,
                                "source": "mobsf",
                                "file": url_info.get("file", "unknown"),
                                "line": url_info.get("line", 0),
                            }
                        )

        # 使用自定义搜索查找其他端点
        custom_endpoints = self._find_custom_endpoints(decoded_dir)
        for url in custom_endpoints:
            if url not in endpoint_urls and self._is_api_endpoint(url):
                endpoint_urls.add(url)
                endpoints.append(
                    {"url": url, "source": "custom_search", "file": "unknown", "line": 0}
                )

        # 解析域名和路径，构建可能的端点
        if not endpoints:
            domains, paths = self._extract_domains_and_paths(decoded_dir)
            for domain in domains:
                for path in paths:
                    url = f"https://{domain}{path}"
                    if url not in endpoint_urls:
                        endpoint_urls.add(url)
                        endpoints.append(
                            {
                                "url": url,
                                "source": "constructed",
                                "confidence": "low",
                                "file": "unknown",
                                "line": 0,
                            }
                        )

        return endpoints

    def _is_api_endpoint(self, url: str) -> bool:
        """
        判断URL是否为API端点

        Args:
            url: URL字符串

        Returns:
            是否为API端点
        """
        # 排除常见的非API域名
        common_non_api = [
            "google.com",
            "facebook.com",
            "apple.com",
            "github.com",
            "youtube.com",
            "twitter.com",
            "instagram.com",
        ]

        if any(domain in url.lower() for domain in common_non_api):
            return False

        # 检查URL是否包含API特征
        api_indicators = [
            "/api/",
            "/v1/",
            "/v2/",
            "/v3/",
            "/rest/",
            "/service/",
            "/endpoint",
            "/graphql",
            "/query",
            "/data",
        ]

        if any(indicator in url.lower() for indicator in api_indicators):
            return True

        # 检查是否为主机名
        url_parts = url.split("/")
        if len(url_parts) <= 3:  # 如 https://api.example.com
            return "api" in url.lower()

        return False

    def _find_custom_endpoints(self, decoded_dir: str) -> Set[str]:
        """
        使用自定义搜索查找端点

        Args:
            decoded_dir: 解码的APK目录

        Returns:
            端点URL集合
        """
        endpoints = set()

        # 查找URL模式
        url_patterns = [
            # 完整URL模式
            re.compile(r'const-string\s+[^,]+,\s+"(https?://[^"]+)"'),
            # 协议相对URL
            re.compile(r'const-string\s+[^,]+,\s+"(//[^"]+)"'),
            # URL构建模式
            re.compile(
                r'const-string\s+[^,]+,\s+"(https?://)"\s+.*\s+const-string\s+[^,]+,\s+"([^"]+)"'
            ),
        ]

        for root, _, files in os.walk(decoded_dir):
            for file in files:
                if file.endswith(".smali"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                            # 搜索完整URL
                            for pattern in url_patterns[:1]:  # 只使用第一个模式
                                for match in pattern.finditer(content):
                                    url = match.group(1)
                                    endpoints.add(url)

                            # 搜索URL构建片段
                            for match in url_patterns[2].finditer(content):
                                if match.group(1) and match.group(2):
                                    url = match.group(1) + match.group(2)
                                    endpoints.add(url)
                    except Exception as e:
                        logger.debug(f"解析文件出错: {file_path}: {e}")

        return endpoints

    def _extract_domains_and_paths(self, decoded_dir: str) -> Tuple[Set[str], Set[str]]:
        """
        提取域名和API路径

        Args:
            decoded_dir: 解码的APK目录

        Returns:
            (域名集合, 路径集合)
        """
        domains = set()
        paths = set()

        domain_pattern = re.compile(
            r'const-string\s+[^,]+,\s+"([a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,})"'
        )
        path_pattern = re.compile(r'const-string\s+[^,]+,\s+"(/[a-zA-Z0-9_/-]+)"')

        for root, _, files in os.walk(decoded_dir):
            for file in files:
                if file.endswith(".smali"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                            # 提取域名
                            for match in domain_pattern.finditer(content):
                                domain = match.group(1)
                                if self._is_likely_api_domain(domain):
                                    domains.add(domain)

                            # 提取路径
                            for match in path_pattern.finditer(content):
                                path = match.group(1)
                                if self._is_likely_api_path(path):
                                    paths.add(path)
                    except Exception:
                        continue

        return domains, paths

    def _is_likely_api_domain(self, domain: str) -> bool:
        """
        判断域名是否可能是API域名

        Args:
            domain: 域名字符串

        Returns:
            是否可能是API域名
        """
        # 排除常见的非API域名
        common_non_api = [
            "google.com",
            "facebook.com",
            "apple.com",
            "github.com",
            "youtube.com",
            "twitter.com",
            "instagram.com",
        ]

        if any(domain.endswith(non_api) for non_api in common_non_api):
            return False

        # 检查是否包含API相关关键词
        api_keywords = ["api", "service", "rest", "data", "endpoint"]

        if any(keyword in domain.lower() for keyword in api_keywords):
            return True

        return True  # 默认包含所有域名

    def _is_likely_api_path(self, path: str) -> bool:
        """
        判断路径是否可能是API路径

        Args:
            path: URL路径

        Returns:
            是否可能是API路径
        """
        # 检查是否包含API相关关键词
        api_keywords = ["api", "v1", "v2", "v3", "rest", "service", "data"]

        if any(keyword in path.lower() for keyword in api_keywords):
            return True

        # 检查其他API特征
        if path.count("/") >= 2:  # 有嵌套路径
            return True

        return False

    def _detect_encryption(self, decoded_dir: str, mobsf_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        检测加密方法

        Args:
            decoded_dir: 解码的APK目录
            mobsf_results: MobSF分析结果

        Returns:
            加密分析结果
        """
        encryption_methods = {}
        found_methods = set()

        # 首先从MobSF结果中提取
        if "code_analysis" in mobsf_results:
            code_analysis = mobsf_results.get("code_analysis", {})
            for category, issues in code_analysis.items():
                if "crypto" in category.lower():
                    for issue in issues:
                        if isinstance(issue, dict):
                            description = issue.get("description", "")
                            if any(
                                keyword in description.lower()
                                for keyword in ["aes", "rsa", "des", "sha", "md5", "encrypt"]
                            ):
                                method = self._extract_encryption_method(description)
                                if method:
                                    found_methods.add(method)

        # 使用自定义搜索查找加密方法
        custom_methods = self._find_encryption_methods(decoded_dir)
        found_methods.update(custom_methods)

        # 准备返回结果
        if not found_methods:
            encryption_methods["methods"] = ["unknown"]
            encryption_methods["description"] = "未检测到明确的加密方法"
        else:
            encryption_methods["methods"] = list(found_methods)
            encryption_methods["description"] = "检测到以下加密方法: " + ", ".join(found_methods)

        # 尝试识别主要加密方案
        if "AES" in found_methods:
            # 检查常见AES模式
            for mode in ["CBC", "GCM", "ECB", "CTR"]:
                if any(
                    f"AES/{mode}" in method or f"AES-{mode}" in method for method in found_methods
                ):
                    encryption_methods["primary"] = f"AES-{mode}"
                    break
            else:
                encryption_methods["primary"] = "AES"
        elif "RSA" in found_methods:
            encryption_methods["primary"] = "RSA"

        return encryption_methods

    def _extract_encryption_method(self, text: str) -> Optional[str]:
        """
        从文本中提取加密方法

        Args:
            text: 文本内容

        Returns:
            加密方法名称，如果未找到则返回None
        """
        # 检查常见加密方法
        common_methods = {
            "AES": r"\bAES[-/]?(\d+)?[-/]?(CBC|GCM|ECB|CTR)?\b",
            "RSA": r"\bRSA\b",
            "DES": r"\bDES\b",
            "3DES": r"\b3DES\b",
            "Blowfish": r"\bBlowfish\b",
            "ChaCha20": r"\bChaCha20\b",
            "SHA-256": r"\bSHA-?256\b",
            "SHA-1": r"\bSHA-?1\b",
            "MD5": r"\bMD5\b",
        }

        for method, pattern in common_methods.items():
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                # 如果有分组，提取完整的规范
                if match.groups():
                    parts = [p for p in match.groups() if p]
                    if parts:
                        return f"{method}-{''.join(parts)}"
                return method

        return None

    def _find_encryption_methods(self, decoded_dir: str) -> Set[str]:
        """
        在解码的APK中查找加密方法

        Args:
            decoded_dir: 解码的APK目录

        Returns:
            加密方法集合
        """
        methods = set()

        # 加密方法关键词和模式
        encryption_patterns = {
            "AES": r"\bAES[-/]?(\d+)?[-/]?(CBC|GCM|ECB|CTR)?\b",
            "RSA": r"\bRSA\b",
            "DES": r"\bDES\b",
            "3DES": r"\b3DES\b",
            "Blowfish": r"\bBlowfish\b",
            "ChaCha20": r"\bChaCha20\b",
            "Twofish": r"\bTwofish\b",
            "ECDH": r"\bECDH\b",
            "ECDSA": r"\bECDSA\b",
            "SHA-256": r"\bSHA-?256\b",
            "SHA-1": r"\bSHA-?1\b",
            "MD5": r"\bMD5\b",
        }

        for root, _, files in os.walk(decoded_dir):
            for file in files:
                if file.endswith(".smali"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                            for method, pattern in encryption_patterns.items():
                                match = re.search(pattern, content, re.IGNORECASE)
                                if match:
                                    # 如果有分组，提取完整的规范
                                    if match.groups():
                                        parts = [p for p in match.groups() if p]
                                        if parts:
                                            methods.add(f"{method}-{''.join(parts)}")
                                        else:
                                            methods.add(method)
                                    else:
                                        methods.add(method)
                    except Exception:
                        continue

        return methods

    def _detect_authentication(
        self, decoded_dir: str, mobsf_results: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        检测认证方法

        Args:
            decoded_dir: 解码的APK目录
            mobsf_results: MobSF分析结果

        Returns:
            认证分析结果
        """
        auth_info = {
            "methods": [],
            "oauth_providers": [],
            "uses_tokens": False,
            "uses_certificates": False,
        }

        # 认证方法关键词
        auth_patterns = {
            "basic_auth": r"\bBasic\s+Authentication\b|\bBasicAuth\b",
            "oauth": r"\bOAuth\b|\bOAuth2\b",
            "jwt": r"\bJWT\b|\bJSON\s+Web\s+Token\b",
            "saml": r"\bSAML\b",
            "openid": r"\bOpenID\b",
            "biometric": r"\bBiometric\b|\bFingerprint\b|\bFaceID\b",
            "token": r"\bbearer\s+token\b|\baccess\s+token\b|\btoken\s+based\b",
        }

        # OAuth提供商
        oauth_providers = {
            "google": r"\bgoogle\b|\bsign\s+in\s+with\s+google\b",
            "facebook": r"\bfacebook\b|\bsign\s+in\s+with\s+facebook\b",
            "twitter": r"\btwitter\b|\bsign\s+in\s+with\s+twitter\b",
            "apple": r"\bapple\b|\bsign\s+in\s+with\s+apple\b",
            "github": r"\bgithub\b",
        }

        # 在解码文件中搜索
        for root, _, files in os.walk(decoded_dir):
            for file in files:
                if file.endswith(".smali") or file.endswith(".xml"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read().lower()

                            # 检查认证方法
                            for method, pattern in auth_patterns.items():
                                if re.search(pattern, content, re.IGNORECASE):
                                    if method not in auth_info["methods"]:
                                        auth_info["methods"].append(method)

                            # 检查OAuth提供商
                            for provider, pattern in oauth_providers.items():
                                if re.search(pattern, content, re.IGNORECASE):
                                    if provider not in auth_info["oauth_providers"]:
                                        auth_info["oauth_providers"].append(provider)
                                        if "oauth" not in auth_info["methods"]:
                                            auth_info["methods"].append("oauth")

                            # 检查是否使用令牌
                            if re.search(
                                r"\btoken\b|\baccess_token\b|\bbearer\b", content, re.IGNORECASE
                            ):
                                auth_info["uses_tokens"] = True

                            # 检查是否使用证书
                            if re.search(
                                r"\.crt\b|\.pem\b|\bcertificate\b|\bkeystore\b",
                                content,
                                re.IGNORECASE,
                            ):
                                auth_info["uses_certificates"] = True
                    except Exception:
                        continue

        # 如果没有找到明确的认证方法，标记为未知
        if not auth_info["methods"]:
            auth_info["methods"].append("unknown")

        return auth_info

    def _extract_protocol_version(self, decoded_dir: str) -> str:
        """
        尝试提取协议版本信息

        Args:
            decoded_dir: 解码的APK目录

        Returns:
            协议版本字符串
        """
        # 在strings.xml中查找
        strings_path = os.path.join(decoded_dir, "res", "values", "strings.xml")
        if os.path.exists(strings_path):
            try:
                with open(strings_path, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                    # 查找版本字符串
                    version_match = re.search(
                        r'<string name="[^"]*api[^"]*version[^"]*">([^<]+)</string>|'
                        r'<string name="[^"]*protocol[^"]*version[^"]*">([^<]+)</string>|'
                        r'<string name="[^"]*version[^"]*">([^<]+)</string>',
                        content,
                        re.IGNORECASE,
                    )

                    if version_match:
                        # 获取匹配的组
                        for group in version_match.groups():
                            if group:
                                return group
            except Exception:
                pass

        # 在smali文件中搜索
        version_patterns = [
            r'const-string\s+[^,]*,\s+"(v\d+\.\d+[^"]*)"',
            r'const-string\s+[^,]*,\s+"(api[_-]?version[_:][^"]+)"',
            r'const-string\s+[^,]*,\s+"(protocol[_-]?version[_:][^"]+)"',
            r'const-string\s+[^,]*,\s+"(version[_:][^"]+)"',
        ]

        for root, _, files in os.walk(decoded_dir):
            for file in files:
                if file.endswith(".smali"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                            for pattern in version_patterns:
                                match = re.search(pattern, content, re.IGNORECASE)
                                if match and match.group(1):
                                    return match.group(1)
                    except Exception:
                        continue

        # 如果找不到任何版本信息，返回默认值
        return "unknown"

    def _get_timestamp(self) -> str:
        """获取当前时间戳"""
        from datetime import datetime

        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _cleanup_temp_files(self) -> None:
        """清理临时文件"""
        for temp_dir in self.temp_dirs:
            try:
                if os.path.exists(temp_dir):
                    import shutil

                    shutil.rmtree(temp_dir)
                    logger.debug(f"已删除临时目录: {temp_dir}")
            except Exception as e:
                logger.warning(f"清理临时目录出错: {e!s}")

        # 清空临时目录列表
        self.temp_dirs = []


# 用于测试
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    analyzer = UnifiedAPKAnalyzer()

    # 检查是否有APK文件
    apk_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "apk"))
    if os.path.exists(apk_dir):
        apk_files = [f for f in os.listdir(apk_dir) if f.endswith(".apk")]
        if apk_files:
            apk_path = os.path.join(apk_dir, apk_files[0])
            print(f"使用APK: {apk_path}")
            try:
                result = analyzer.analyze(apk_path)
                print("分析结果概要:")
                print(f"应用名称: {result.get('app_info', {}).get('name', '未知')}")
                print(f"安全评分: {result.get('security_score', 0)}")
                print(f"发现漏洞: {len(result.get('vulnerabilities', []))}")
                if "protocol_analysis" in result:
                    print(
                        f"协议版本: {result['protocol_analysis'].get('protocol_version', '未知')}"
                    )
                    print(
                        f"加密方法: {', '.join(result['protocol_analysis'].get('encryption', {}).get('methods', ['未知']))}"
                    )
                    print(f"API端点数量: {len(result['protocol_analysis'].get('endpoints', []))}")
            except Exception as e:
                print(f"分析出错: {e!s}")
        else:
            print(f"目录 {apk_dir} 中没有找到APK文件")
    else:
        print(f"APK目录 {apk_dir} 不存在")
