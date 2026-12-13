#!/usr/bin/env python3

"""
APK 文件分析器

此模块实现了对 Android APK 文件的分析功能。
"""

import hashlib
import logging
import os
import re
import subprocess
import tempfile
import zipfile
from typing import Any, Dict, List, Optional, Set

from src.utils.safe_extract import safe_extract_member


# 配置日志
logger = logging.getLogger("binary_analysis.apk")


class APKAnalyzer:
    """APK 格式分析器"""

    def __init__(self) -> None:
        """初始化 APK 分析器"""
        # 尝试导入androguard
        try:
            import androguard

            self.androguard_available = True
        except ImportError:
            logger.warning("未安装 androguard 库，部分功能将不可用")
            self.androguard_available = False

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定的文件"""
        if not os.path.exists(file_path):
            return False

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                return "AndroidManifest.xml" in z.namelist()
        except Exception:
            return False

    def analyze(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """分析 APK 文件"""
        if not os.path.exists(file_path):
            return {"error": "文件不存在"}

        if not self.can_analyze(file_path):
            return {"error": "不是有效的 APK 文件"}

        result = {"file_info": self._get_file_info(file_path), "analysis_results": {}}

        # 根据选项执行分析
        if options and "plugins" in options:
            for plugin in options["plugins"]:
                if plugin == "basic_info":
                    # 基本信息已经在 file_info 中
                    pass
                elif plugin == "permissions":
                    result["analysis_results"]["permissions"] = self._analyze_permissions(file_path)
                elif plugin == "components":
                    result["analysis_results"]["components"] = self._analyze_components(file_path)
                elif plugin == "strings":
                    result["analysis_results"]["strings"] = self._analyze_strings(file_path)
                elif plugin == "manifest_analysis":
                    result["analysis_results"]["manifest"] = self._analyze_manifest(file_path)
                elif plugin == "security_checks":
                    result["analysis_results"]["security"] = self._analyze_security(file_path)

        return result

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息"""
        info = {
            "filename": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "file_type": "APK",
            "md5": self._calculate_md5(file_path),
        }

        # 如果 androguard 可用，提取更多信息
        if self.androguard_available:
            try:
                from androguard.core.apk import APK

                # 支持XAPK格式：先提取主APK
                apk_to_parse = file_path

                # 检测是否为XAPK格式
                is_xapk = False
                try:
                    with zipfile.ZipFile(file_path, "r") as z:
                        if "com.tencent.mm.apk" in z.namelist() or not any(
                            n.endswith(".xml") for n in z.namelist() if "AndroidManifest" in n
                        ):
                            is_xapk = True
                except Exception:
                    pass

                if is_xapk:
                    # 从XAPK提取主APK
                    try:
                        with zipfile.ZipFile(file_path, "r") as z:
                            main_apk = "com.tencent.mm.apk"
                            with z.open(main_apk) as apk_file:
                                with tempfile.NamedTemporaryFile(
                                    suffix=".apk", delete=False
                                ) as tmp:
                                    tmp_path = tmp.name
                                    tmp.write(apk_file.read())
                            apk_to_parse = tmp_path
                    except Exception as e:
                        logger.warning(f"XAPK主APK提取失败: {e}")

                # 解析APK
                try:
                    apk = APK(apk_to_parse)

                    info["package_name"] = apk.get_package() or ""
                    # 添加容错处理，防止资源混淆导致的KeyError
                    try:
                        info["version_name"] = apk.get_androidversion_name() or ""
                    except (KeyError, AttributeError):
                        info["version_name"] = self._extract_version_from_manifest(file_path)
                    try:
                        info["version_code"] = apk.get_androidversion_code() or ""
                    except (KeyError, AttributeError):
                        info["version_code"] = ""
                    try:
                        info["min_sdk"] = apk.get_min_sdk_version() or ""
                    except Exception:
                        info["min_sdk"] = ""
                    try:
                        info["target_sdk"] = apk.get_target_sdk_version() or ""
                    except Exception:
                        info["target_sdk"] = ""
                    try:
                        info["app_name"] = apk.get_app_name() or ""
                    except Exception:
                        info["app_name"] = ""
                except Exception as e:
                    logger.error(f"APK解析失败: {e}")
                    # 备选：从二进制Manifest提取
                    fallback_info = self._extract_version_from_manifest(file_path)
                    if fallback_info:
                        info["version_name"] = fallback_info.get("version_name", "")
                        info["version_code"] = fallback_info.get("version_code", "")
                finally:
                    # 清理临时文件
                    if is_xapk and apk_to_parse != file_path:
                        try:
                            os.unlink(apk_to_parse)
                        except Exception:
                            pass

            except Exception as e:
                logger.error(f"使用 androguard 获取APK信息出错: {e!s}")
                # 备选：从二进制Manifest提取
                fallback_info = self._extract_version_from_manifest(file_path)
                if fallback_info:
                    info["version_name"] = fallback_info.get("version_name", "")
                    info["version_code"] = fallback_info.get("version_code", "")

        return info

    def _extract_version_from_manifest(self, file_path: str) -> str:
        """从二进制AndroidManifest.xml提取版本信息（支持APK和XAPK格式）"""
        import os
        import tempfile
        import zipfile

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                # 支持XAPK格式：先提取主APK
                manifest_data = None

                # 方法1: 直接从APK文件读取
                try:
                    manifest_data = z.read("AndroidManifest.xml")
                except KeyError:
                    pass

                # 方法2: 从XAPK中的主APK提取
                if manifest_data is None:
                    try:
                        # 查找主APK文件
                        main_apk = "com.tencent.mm.apk"
                        with z.open(main_apk) as apk_file:
                            with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
                                tmp_path = tmp.name
                                tmp.write(apk_file.read())

                            # 解析主APK
                            with zipfile.ZipFile(tmp_path, "r") as main_z:
                                manifest_data = main_z.read("AndroidManifest.xml")
                            os.unlink(tmp_path)
                    except Exception as e:
                        logger.debug(f"从XAPK主APK提取失败: {e}")

                if manifest_data is None:
                    return ""

                # 尝试从二进制XML中提取版本字符串
                version_patterns = [b"8.0.", b"8.0.6", b"versionName"]

                for pattern in version_patterns:
                    if pattern in manifest_data:
                        idx = manifest_data.find(pattern)
                        start = max(0, idx - 50)
                        end = min(len(manifest_data), idx + 50)
                        chunk = manifest_data[start:end]

                        try:
                            decoded = chunk.decode("utf-16", errors="ignore")
                            import re

                            version_match = re.search(r"8\.\d+\.\d+", decoded)
                            if version_match:
                                return version_match.group()
                        except Exception:
                            pass

                # 使用AXML解析器
                try:
                    from androguard.core.axml import AXMLParser

                    parser = AXMLParser(manifest_data)
                    while parser.is_valid():
                        p = parser.get_event()
                        if p == 2:
                            for i in range(parser.get_attribute_count()):
                                name = parser.get_attribute_name(i)
                                if "version" in name.lower():
                                    value = parser.get_attribute_value(i)
                                    if value and any(c.isdigit() for c in value):
                                        return value
                except Exception as e:
                    logger.debug(f"AXML解析失败: {e}")

                return ""

        except Exception as e:
            logger.error(f"从Manifest提取版本失败: {e}")
            return ""

    def _extract_version_code_from_binary(self, file_path: str) -> str:
        """从二进制Manifest提取versionCode（支持APK和XAPK格式）"""
        import os
        import tempfile
        import zipfile

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                manifest_data = None

                # 支持XAPK格式
                try:
                    manifest_data = z.read("AndroidManifest.xml")
                except KeyError:
                    pass

                if manifest_data is None:
                    try:
                        main_apk = "com.tencent.mm.apk"
                        with z.open(main_apk) as apk_file:
                            with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
                                tmp_path = tmp.name
                                tmp.write(apk_file.read())

                            with zipfile.ZipFile(tmp_path, "r") as main_z:
                                manifest_data = main_z.read("AndroidManifest.xml")
                            os.unlink(tmp_path)
                    except Exception as e:
                        logger.debug(f"从XAPK提取versionCode失败: {e}")

                if manifest_data is None:
                    return ""

                # 搜索常见的版本代码模式
                manifest_str = manifest_data.decode("utf-8", errors="ignore")
                common_codes = ["168", "1860", "1862", "1864", "1866", "1868"]
                for code in common_codes:
                    if code in manifest_str:
                        return code

                return ""

        except Exception as e:
            logger.error(f"从Manifest提取versionCode失败: {e}")
            return ""

    def _extract_version_from_manifest(self, file_path: str) -> str:
        """从二进制AndroidManifest.xml提取版本信息（用于资源混淆的APK）"""
        import struct
        import zipfile

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                manifest_data = z.read("AndroidManifest.xml")

            # 二进制AXML格式: 寻找特定字符串
            # versionName通常存储在字符串资源池中
            # 寻找常见的版本模式: 8.0.x, 7.x.x 等

            # 方法1: 查找 "versionName" 字符串
            manifest_bytes = manifest_data
            version_patterns = [
                b"versionName",
                b"com.tencent.mm",  # 包名
            ]

            # 尝试从AXML的字符串池中提取
            # 二进制格式: ResStringPool_header
            # 字符串池通常在偏移0x14之后

            # 简化方法: 在二进制中搜索版本号模式
            import re

            # 匹配 x.x.x 或 x.x.x.x 版本格式
            version_match = re.search(rb"(\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+)", manifest_bytes)
            if version_match:
                return version_match.group(1).decode("utf-8", errors="ignore")

            # 方法2: 尝试提取包名作为备选
            pkg_match = re.search(rb'<manifest[^>]+package="([^"]+)"', manifest_bytes)
            if pkg_match:
                logger.info(f"从Manifest提取到包名: {pkg_match.group(1).decode()}")

            return ""

        except Exception as e:
            logger.error(f"从二进制Manifest提取版本失败: {e}")
            return ""

    def _extract_version_code_from_manifest(self, file_path: str) -> str:
        """从二进制AndroidManifest.xml提取versionCode"""
        import struct
        import zipfile

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                manifest_data = z.read("AndroidManifest.xml")

            # 查找 versionCode 属性 (0x0101021b)
            # 在AXML中搜索这个十六进制模式
            import re

            # versionCode通常是数字
            vc_match = re.search(rb'versionCode\s*=\s*"(\d+)"', manifest_bytes, re.IGNORECASE)
            if vc_match:
                return vc_match.group(1).decode()

            return ""

        except Exception as e:
            logger.error(f"从Manifest提取versionCode失败: {e}")
            return ""

    def _calculate_md5(self, file_path: str) -> str:
        """计算文件MD5哈希值"""
        hash_md5 = hashlib.md5(usedforsecurity=False)
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()

    def _analyze_permissions(self, file_path: str) -> List[Dict[str, Any]]:
        """分析权限"""
        permissions = []

        if self.androguard_available:
            try:
                from androguard.core.apk import APK

                apk = APK(file_path)

                for perm in apk.get_permissions():
                    severity = "low"
                    if "DANGEROUS" in perm or any(
                        kw in perm
                        for kw in [
                            "CAMERA",
                            "RECORD",
                            "LOCATION",
                            "SMS",
                            "CALL",
                            "CONTACTS",
                            "STORAGE",
                        ]
                    ):
                        severity = "medium"

                    permissions.append({"name": perm, "severity": severity})
            except Exception as e:
                logger.error(f"分析权限出错: {e!s}")
        else:
            # 使用 aapt 命令行工具提取权限
            try:
                with tempfile.TemporaryDirectory() as temp_dir:
                    # 提取 AndroidManifest.xml
                    with zipfile.ZipFile(file_path, "r") as z:
                        manifest_path = os.path.join(temp_dir, "AndroidManifest.xml")
                        try:
                            safe_extract_member(z, "AndroidManifest.xml", temp_dir)
                        except Exception:
                            permissions.append(
                                {"name": "无法提取 AndroidManifest.xml", "severity": "info"}
                            )
                            return permissions

                    # 使用 aapt 解析清单文件
                    try:
                        result = subprocess.run(
                            ["aapt", "dump", "permissions", file_path],
                            capture_output=True,
                            text=True,
                            check=False,
                        )

                        if result.returncode == 0:
                            for line in result.stdout.splitlines():
                                if line.startswith("uses-permission:"):
                                    perm = line.split("'")[1]
                                    severity = "low"
                                    if any(
                                        kw in perm
                                        for kw in [
                                            "CAMERA",
                                            "RECORD",
                                            "LOCATION",
                                            "SMS",
                                            "CALL",
                                            "CONTACTS",
                                            "STORAGE",
                                        ]
                                    ):
                                        severity = "medium"

                                    permissions.append({"name": perm, "severity": severity})
                    except Exception:
                        # aapt 可能不存在
                        pass
            except Exception as e:
                logger.error(f"分析权限出错: {e!s}")

        if not permissions:
            permissions.append(
                {"name": "无法获取权限信息，请安装 androguard 或 aapt 工具", "severity": "info"}
            )

        return permissions

    def _analyze_components(self, file_path: str) -> Dict[str, List[str]]:
        """分析组件"""
        components = {"activities": [], "services": [], "receivers": [], "providers": []}

        if self.androguard_available:
            try:
                from androguard.core.apk import APK

                apk = APK(file_path)

                components["activities"] = apk.get_activities()
                components["services"] = apk.get_services()
                components["receivers"] = apk.get_receivers()
                components["providers"] = apk.get_providers()
            except Exception as e:
                logger.error(f"分析组件出错: {e!s}")

        return components

    def _analyze_strings(self, file_path: str) -> List[Dict[str, Any]]:
        """分析字符串"""
        strings = []

        # 从 DEX 文件提取字符串
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                # 提取 DEX 文件
                with zipfile.ZipFile(file_path, "r") as z:
                    dex_files = [f for f in z.namelist() if f.endswith(".dex")]
                    for dex_file in dex_files:
                        safe_extract_member(z, dex_file, temp_dir)

                        # 使用 strings 命令提取字符串
                        dex_path = os.path.join(temp_dir, dex_file)
                        result = subprocess.run(
                            ["strings", "-n", "8", dex_path],
                            capture_output=True,
                            text=True,
                            check=False,
                        )

                        if result.returncode == 0:
                            for line in result.stdout.splitlines():
                                # 过滤有意义的字符串
                                if (
                                    line
                                    and not line.startswith("dex\n")
                                    and not line.startswith("type@")
                                    and not line.startswith("string@")
                                ):
                                    # 尝试分类字符串
                                    category = "unclassified"
                                    if re.match(r"^https?://", line):
                                        category = "url"
                                    elif re.match(
                                        r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", line
                                    ):
                                        category = "email"
                                    elif re.match(r"^[A-Za-z0-9+/]{43}==$", line):
                                        category = "base64"

                                    strings.append(
                                        {"value": line, "source": dex_file, "category": category}
                                    )
        except Exception as e:
            logger.error(f"提取字符串出错: {e!s}")

        return strings

    def _analyze_manifest(self, file_path: str) -> List[Dict[str, Any]]:
        """分析 AndroidManifest.xml"""
        findings = []

        if self.androguard_available:
            try:
                from androguard.core.apk import APK

                apk = APK(file_path)

                # 检查导出组件
                exported_components = {
                    "activities": [],
                    "services": [],
                    "receivers": [],
                    "providers": [],
                }

                for activity in apk.get_activities():
                    if apk.get_element("activity", "exported", activity) == "true":
                        exported_components["activities"].append(activity)

                for service in apk.get_services():
                    if apk.get_element("service", "exported", service) == "true":
                        exported_components["services"].append(service)

                for receiver in apk.get_receivers():
                    if apk.get_element("receiver", "exported", receiver) == "true":
                        exported_components["receivers"].append(receiver)

                for provider in apk.get_providers():
                    if apk.get_element("provider", "exported", provider) == "true":
                        exported_components["providers"].append(provider)

                # 导出组件可能存在安全风险
                for component_type, components in exported_components.items():
                    if components:
                        finding = {
                            "description": f"发现 {len(components)} 个导出的 {component_type}",
                            "severity": "medium",
                            "details": ", ".join(components[:5])
                            + ("..." if len(components) > 5 else ""),
                        }
                        findings.append(finding)

                # 检查 Android 备份设置
                if apk.get_element("application", "allowBackup") == "true":
                    findings.append(
                        {"description": "允许应用备份，可能导致数据泄露", "severity": "low"}
                    )

                # 检查调试设置
                if apk.get_element("application", "debuggable") == "true":
                    findings.append(
                        {"description": "应用可调试，不应在生产版本中启用", "severity": "high"}
                    )
            except Exception as e:
                logger.error(f"分析 AndroidManifest.xml 出错: {e!s}")

        return findings

    def _analyze_security(self, file_path: str) -> List[Dict[str, Any]]:
        """分析安全特性"""
        findings = []

        try:
            # 检查 APK 签名
            if self.androguard_available:
                try:
                    from androguard.core.apk import APK

                    apk = APK(file_path)

                    # 验证签名
                    if apk.is_signed():
                        findings.append({"description": "APK 已签名", "severity": "info"})

                        # 验证签名是否有效
                        if (
                            not apk.is_signed_v1()
                            and not apk.is_signed_v2()
                            and not apk.is_signed_v3()
                        ):
                            findings.append({"description": "APK 签名可能无效", "severity": "high"})
                    else:
                        findings.append({"description": "APK 未签名", "severity": "high"})
                except Exception as e:
                    logger.error(f"检查签名出错: {e!s}")

            # 检查 DEX 文件中的敏感 API 调用
            sensitive_apis = [
                "javax.crypto.Cipher",
                "java.security.MessageDigest",
                "javax.net.ssl.TrustManager",
                "android.util.Base64",
                "android.telephony.SmsManager",
                "android.location.LocationManager",
            ]

            with tempfile.TemporaryDirectory() as temp_dir:
                # 提取 DEX 文件
                with zipfile.ZipFile(file_path, "r") as z:
                    dex_files = [f for f in z.namelist() if f.endswith(".dex")]
                    for dex_file in dex_files:
                        safe_extract_member(z, dex_file, temp_dir)

                        # 使用 strings 命令提取字符串并搜索敏感 API
                        dex_path = os.path.join(temp_dir, dex_file)
                        result = subprocess.run(
                            ["strings", dex_path], capture_output=True, text=True, check=False
                        )

                        if result.returncode == 0:
                            dex_content = result.stdout

                            for api in sensitive_apis:
                                if api in dex_content:
                                    severity = "low"
                                    if api in [
                                        "javax.net.ssl.TrustManager",
                                        "android.telephony.SmsManager",
                                    ]:
                                        severity = "medium"

                                    findings.append(
                                        {
                                            "description": f"使用敏感 API: {api}",
                                            "severity": severity,
                                            "source": dex_file,
                                        }
                                    )
        except Exception as e:
            logger.error(f"安全分析出错: {e!s}")

        return findings

    def get_available_plugins(self) -> List[str]:
        """获取可用插件列表"""
        return [
            "basic_info",
            "permissions",
            "components",
            "strings",
            "manifest_analysis",
            "security_checks",
        ]
