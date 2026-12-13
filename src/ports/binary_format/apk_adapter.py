#!/usr/bin/env python3
"""
APK文件适配器模块

此模块提供了APK文件格式的分析适配器。
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple

from src.core.adapters.base_adapter import AdapterCapability
from src.core.adapters.specialized_adapters import BinaryFormatAdapter, BinaryType


logger = logging.getLogger(__name__)


class APKAdapter(BinaryFormatAdapter):
    """APK文件格式适配器，用于分析Android应用包文件"""

    def get_capabilities(self) -> Set[AdapterCapability]:
        """获取适配器支持的能力

        Returns:
            适配器能力集合
        """
        return {
            AdapterCapability.STATIC_ANALYSIS,
            AdapterCapability.BINARY_ANALYSIS,
            AdapterCapability.SECURITY_ANALYSIS,
            AdapterCapability.PERMISSION_ANALYSIS,
            AdapterCapability.RESOURCE_ANALYSIS,
            AdapterCapability.COMPONENT_ANALYSIS,
        }

    def __init__(self, **kwargs: Any) -> None:
        """初始化APK适配器

        Args:
            **kwargs: 额外参数
        """
        super().__init__()
        self._supported_types = {BinaryType.APK, BinaryType.XAPK}

        self.analysis_depth = kwargs.get("analysis_depth", "standard")
        self.use_cache = kwargs.get("use_cache", True)
        self.cache_dir = kwargs.get("cache_dir", "analysis_cache")
        self.dependencies_checked = False

        # 可选的AI服务
        self.ai_service = kwargs.get("ai_service")

        # 确保缓存目录存在
        if self.use_cache:
            os.makedirs(self.cache_dir, exist_ok=True)

    async def initialize(self) -> bool:
        """初始化适配器

        Returns:
            初始化是否成功
        """
        # 检查依赖工具
        if not await self._check_dependencies():
            logger.error("初始化APK适配器失败：缺少必要工具")
            return False

        logger.info("APK适配器初始化完成")
        return True

    async def _check_dependencies(self) -> bool:
        """检查依赖工具

        Returns:
            是否所有依赖工具都可用
        """
        if self.dependencies_checked:
            return True

        # 检查必要的工具
        tools = ["aapt", "unzip", "file"]
        missing = []

        for tool in tools:
            process = await asyncio.create_subprocess_exec(
                "which", tool, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                missing.append(tool)

        if missing:
            logger.error(f"缺少必要工具: {', '.join(missing)}")
            return False

        self.dependencies_checked = True
        return True

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定文件

        Args:
            file_path: 文件路径

        Returns:
            是否可以分析
        """
        # 检查文件扩展名
        if file_path.lower().endswith(".apk") or file_path.lower().endswith(".xapk"):
            return True

        # 检查文件类型
        try:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                return "AndroidManifest.xml" in zip_ref.namelist()
        except Exception as e:
            logger.error(f"检查APK文件时出错: {e}")
            return False

    async def analyze(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """分析APK文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": f"文件不存在: {file_path}"}

        # 检查是否为APK文件
        if not self.can_analyze(file_path):
            logger.error(f"不是APK文件: {file_path}")
            return {"error": f"不是APK文件: {file_path}"}

        # 获取分析深度
        depth = options.get("analysis_depth", self.analysis_depth)

        # 检查缓存
        if self.use_cache and not options.get("skip_cache", False):
            cache_result = await self._get_from_cache(file_path, depth)
            if cache_result:
                logger.info(f"从缓存获取分析结果: {file_path}")
                return cache_result

        try:
            # 基本文件信息
            file_info = await self._get_file_info(file_path)

            # 基础分析流程（当APK分析器不可用或分析失败时）
            logger.info("使用基础分析流程")

            # 基本分析结果
            result = {
                "file_type": "APK",
                "analyzer": "APKAdapter",
                "analysis_time": self._get_timestamp(),
                "file_info": file_info,
            }

            # 提取APK基本信息
            apk_info = await self._get_apk_info(file_path)
            result.update(apk_info)

            # 根据分析深度添加额外信息
            if depth in ("standard", "deep"):
                # 提取权限
                result["permissions"] = await self._extract_permissions(file_path)

                # 提取组件信息
                result["components"] = await self._extract_components(file_path)

                # 提取清单文件信息
                result["manifest"] = await self._extract_manifest_info(file_path)

                # 资源文件分析
                result["resources"] = await self._analyze_resources(file_path)

                # 检查安全配置
                result["security_config"] = await self._analyze_security_config(file_path)

                # 库分析
                result["libraries"] = await self._analyze_libraries(file_path)

            # 深度分析
            if depth == "deep":
                # DEX文件分析
                result["dex_analysis"] = await self._analyze_dex(file_path)

                # 证书分析
                result["certificate"] = await self._analyze_certificate(file_path)

                # 代码安全性分析
                result["code_security"] = await self._analyze_code_security(file_path)

                # 权限安全评估
                result["permission_assessment"] = await self._assess_permissions(
                    result.get("permissions", [])
                )

                # AI增强分析（如果启用且AI服务可用）
                if options.get("ai_enhanced", False) and self.ai_service:
                    ai_analysis = await self._perform_ai_analysis(file_path, result)
                    result["ai_analysis"] = ai_analysis

            # 保存到缓存
            if self.use_cache:
                await self._save_to_cache(file_path, depth, result)

            return result
        except Exception as e:
            import traceback

            logger.error(f"分析APK文件时出错: {file_path} - {e}")
            logger.debug(traceback.format_exc())
            return {"error": str(e)}

    async def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息

        Args:
            file_path: 文件路径

        Returns:
            文件信息
        """
        # 获取文件大小
        size = os.path.getsize(file_path)

        # 计算文件哈希
        md5 = hashlib.md5(usedforsecurity=False)
        sha1 = hashlib.sha1(usedforsecurity=False)
        sha256 = hashlib.sha256()

        with open(file_path, "rb") as f:
            data = f.read()
            md5.update(data)
            sha1.update(data)
            sha256.update(data)

        # 使用file命令获取文件类型
        process = await asyncio.create_subprocess_exec(
            "file", file_path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        file_type = stdout.decode().strip()

        return {
            "name": os.path.basename(file_path),
            "path": os.path.abspath(file_path),
            "size": size,
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
            "file_type": file_type,
            "last_modified": os.path.getmtime(file_path),
        }

    async def _get_apk_info(self, file_path: str) -> Dict[str, Any]:
        """获取APK基本信息

        Args:
            file_path: 文件路径

        Returns:
            APK信息
        """
        # 使用aapt获取APK信息
        process = await asyncio.create_subprocess_exec(
            "aapt",
            "dump",
            "badging",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.warning(f"获取APK信息失败: {stderr.decode()}")
            return {}

        output = stdout.decode()

        # 解析输出
        package_info = {}

        # 提取包名和版本信息
        package_pattern = r"package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'"
        package_match = re.search(package_pattern, output)
        if package_match:
            package_info["package_name"] = package_match.group(1)
            package_info["version_code"] = package_match.group(2)
            package_info["version_name"] = package_match.group(3)

        # 提取应用名称
        application_pattern = r"application-label:'([^']+)'"
        application_match = re.search(application_pattern, output)
        if application_match:
            package_info["application_name"] = application_match.group(1)

        # 提取SDK版本
        sdk_pattern = r"sdkVersion:'([^']+)'"
        sdk_match = re.search(sdk_pattern, output)
        if sdk_match:
            package_info["min_sdk"] = sdk_match.group(1)

        target_sdk_pattern = r"targetSdkVersion:'([^']+)'"
        target_sdk_match = re.search(target_sdk_pattern, output)
        if target_sdk_match:
            package_info["target_sdk"] = target_sdk_match.group(1)

        # 提取屏幕支持
        screens = []
        screen_pattern = r"supports-screens: '([^']+)'"
        for match in re.finditer(screen_pattern, output):
            screens.append(match.group(1))

        if screens:
            package_info["supports_screens"] = screens

        # 提取权限（基本信息）
        permissions = []
        permission_pattern = r"uses-permission: name='([^']+)'"
        for match in re.finditer(permission_pattern, output):
            permissions.append(match.group(1))

        if permissions:
            package_info["permissions_count"] = len(permissions)

        # 提取特性
        features = []
        feature_pattern = r"uses-feature: name='([^']+)'"
        for match in re.finditer(feature_pattern, output):
            features.append(match.group(1))

        if features:
            package_info["features"] = features

        # 提取启动活动
        launchable_pattern = r"launchable-activity: name='([^']+)'"
        launchable_match = re.search(launchable_pattern, output)
        if launchable_match:
            package_info["launchable_activity"] = launchable_match.group(1)

        return {"app_info": package_info}

    async def _extract_permissions(self, file_path: str) -> List[Dict[str, Any]]:
        """提取权限信息

        Args:
            file_path: 文件路径

        Returns:
            权限列表
        """
        # 使用aapt获取权限信息
        process = await asyncio.create_subprocess_exec(
            "aapt",
            "dump",
            "permissions",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.warning(f"提取权限信息失败: {stderr.decode()}")
            return []

        output = stdout.decode()

        # 解析输出
        permissions = []
        current_perm = None

        for line in output.splitlines():
            line = line.strip()

            # 新权限开始
            if line.startswith("permission:"):
                if current_perm:
                    permissions.append(current_perm)

                name_match = re.search(r"permission: ([^ ]+)", line)
                if name_match:
                    current_perm = {"name": name_match.group(1), "type": "declared"}

            # 权限属性
            elif line.startswith("sourcePackage=") and current_perm:
                package_match = re.search(r"sourcePackage=(.*)", line)
                if package_match:
                    current_perm["source_package"] = package_match.group(1)

            elif line.startswith("protectionLevel=") and current_perm:
                level_match = re.search(r"protectionLevel=(.*)", line)
                if level_match:
                    current_perm["protection_level"] = level_match.group(1)

            # 使用的权限
            elif line.startswith("uses-permission:"):
                name_match = re.search(r"uses-permission: name='([^']+)'", line)
                if name_match:
                    perm_name = name_match.group(1)
                    permissions.append({"name": perm_name, "type": "uses"})

        # 添加最后一个权限
        if current_perm:
            permissions.append(current_perm)

        return permissions

    async def _extract_components(self, file_path: str) -> Dict[str, List[Dict[str, Any]]]:
        """提取组件信息

        Args:
            file_path: 文件路径

        Returns:
            组件信息
        """
        # 使用aapt获取清单信息
        process = await asyncio.create_subprocess_exec(
            "aapt",
            "dump",
            "xmltree",
            file_path,
            "AndroidManifest.xml",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.warning(f"提取组件信息失败: {stderr.decode()}")
            return {}

        output = stdout.decode()

        # 提取临时目录中的清单文件
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = os.path.join(temp_dir, "AndroidManifest.xml")

            # 提取AndroidManifest.xml
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                if "AndroidManifest.xml" in zip_ref.namelist():
                    zip_ref.extract("AndroidManifest.xml", temp_dir)

            if not os.path.exists(manifest_path):
                logger.warning("未找到AndroidManifest.xml")
                return {}

            # 尝试解析清单文件（二进制格式需特殊处理）
            try:
                # 使用aapt转储为XML
                dump_process = await asyncio.create_subprocess_exec(
                    "aapt",
                    "dump",
                    "xmlstrings",
                    file_path,
                    "AndroidManifest.xml",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                dump_stdout, dump_stderr = await dump_process.communicate()

                # 解析组件
                activities = []
                services = []
                receivers = []
                providers = []

                # 查找活动
                activity_pattern = r"Activity.*?name=([^\s]+)"
                for match in re.finditer(activity_pattern, output):
                    name = match.group(1).strip('"')

                    # 检查导出状态
                    exported = False
                    if "android:exported=" in output[match.start() : match.start() + 1000]:
                        exported_match = re.search(
                            r"android:exported=\"(true|false)\"",
                            output[match.start() : match.start() + 1000],
                        )
                        if exported_match:
                            exported = exported_match.group(1) == "true"

                    activities.append({"name": name, "exported": exported})

                # 查找服务
                service_pattern = r"Service.*?name=([^\s]+)"
                for match in re.finditer(service_pattern, output):
                    name = match.group(1).strip('"')

                    # 检查导出状态
                    exported = False
                    if "android:exported=" in output[match.start() : match.start() + 1000]:
                        exported_match = re.search(
                            r"android:exported=\"(true|false)\"",
                            output[match.start() : match.start() + 1000],
                        )
                        if exported_match:
                            exported = exported_match.group(1) == "true"

                    services.append({"name": name, "exported": exported})

                # 查找广播接收器
                receiver_pattern = r"Receiver.*?name=([^\s]+)"
                for match in re.finditer(receiver_pattern, output):
                    name = match.group(1).strip('"')

                    # 检查导出状态
                    exported = False
                    if "android:exported=" in output[match.start() : match.start() + 1000]:
                        exported_match = re.search(
                            r"android:exported=\"(true|false)\"",
                            output[match.start() : match.start() + 1000],
                        )
                        if exported_match:
                            exported = exported_match.group(1) == "true"

                    receivers.append({"name": name, "exported": exported})

                # 查找内容提供者
                provider_pattern = r"Provider.*?name=([^\s]+)"
                for match in re.finditer(provider_pattern, output):
                    name = match.group(1).strip('"')

                    # 检查导出状态
                    exported = False
                    if "android:exported=" in output[match.start() : match.start() + 1000]:
                        exported_match = re.search(
                            r"android:exported=\"(true|false)\"",
                            output[match.start() : match.start() + 1000],
                        )
                        if exported_match:
                            exported = exported_match.group(1) == "true"

                    providers.append({"name": name, "exported": exported})

                return {
                    "activities": activities,
                    "services": services,
                    "receivers": receivers,
                    "providers": providers,
                }

            except Exception as e:
                logger.error(f"解析清单文件出错: {e}")
                return {}

    async def _extract_manifest_info(self, file_path: str) -> Dict[str, Any]:
        """提取清单文件信息

        Args:
            file_path: 文件路径

        Returns:
            清单文件信息
        """
        # 使用aapt获取清单信息
        process = await asyncio.create_subprocess_exec(
            "aapt",
            "dump",
            "badging",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.warning(f"提取清单文件信息失败: {stderr.decode()}")
            return {}

        output = stdout.decode()

        # 解析输出
        manifest_info = {}

        # 提取应用信息
        if "application:" in output:
            application_pattern = r"application: label='([^']+)' icon='([^']+)'"
            application_match = re.search(application_pattern, output)
            if application_match:
                manifest_info["label"] = application_match.group(1)
                manifest_info["icon"] = application_match.group(2)

        # 提取调试标志
        with tempfile.TemporaryDirectory() as temp_dir:
            # 提取AndroidManifest.xml
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                zip_ref.extract("AndroidManifest.xml", temp_dir)

            # 使用aapt查看清单中的调试标志
            debuggable_process = await asyncio.create_subprocess_exec(
                "aapt",
                "dump",
                "xmltree",
                file_path,
                "AndroidManifest.xml",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            debuggable_stdout, _ = await debuggable_process.communicate()

            debuggable_output = debuggable_stdout.decode()

            # 检查调试标志
            if "android:debuggable" in debuggable_output:
                pattern = r"android:debuggable\([^)]+\)=\(([^)]+)\)"
                match = re.search(pattern, debuggable_output)
                if match and match.group(1) == "0xffffffff":
                    manifest_info["debuggable"] = True

            # 检查备份标志
            if "android:allowBackup" in debuggable_output:
                pattern = r"android:allowBackup\([^)]+\)=\(([^)]+)\)"
                match = re.search(pattern, debuggable_output)
                if match:
                    value = match.group(1)
                    manifest_info["allow_backup"] = value == "0xffffffff"

        # 提取SDK版本信息
        sdk_pattern = r"sdkVersion:'([^']+)'"
        sdk_match = re.search(sdk_pattern, output)
        if sdk_match:
            manifest_info["min_sdk"] = sdk_match.group(1)

        target_sdk_pattern = r"targetSdkVersion:'([^']+)'"
        target_sdk_match = re.search(target_sdk_pattern, output)
        if target_sdk_match:
            manifest_info["target_sdk"] = target_sdk_match.group(1)

        # 提取特性
        features = []
        feature_pattern = r"uses-feature: name='([^']+)'"
        for match in re.finditer(feature_pattern, output):
            features.append(match.group(1))

        if features:
            manifest_info["features"] = features

        # 提取意图过滤器
        intent_filters = []
        filter_pattern = r"intent-filter:\s*action='([^']+)'"
        for match in re.finditer(filter_pattern, output):
            intent_filters.append(match.group(1))

        if intent_filters:
            manifest_info["intent_filters"] = list(set(intent_filters))

        return manifest_info

    async def _analyze_resources(self, file_path: str) -> Dict[str, Any]:
        """分析资源文件

        Args:
            file_path: 文件路径

        Returns:
            资源文件分析结果
        """
        resources_info = {}

        # 提取资源文件
        with tempfile.TemporaryDirectory() as temp_dir:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                # 仅提取res目录
                for file_info in zip_ref.infolist():
                    if file_info.filename.startswith("res/"):
                        zip_ref.extract(file_info, temp_dir)

            # 统计资源文件类型
            res_dir = os.path.join(temp_dir, "res")
            if os.path.exists(res_dir):
                resource_types = {}

                for root, dirs, files in os.walk(res_dir):
                    # 分析目录类型
                    dir_name = os.path.basename(root)
                    if dir_name.startswith("drawable") or dir_name.startswith("mipmap"):
                        resource_types.setdefault("images", []).extend(
                            [
                                os.path.join(dir_name, f)
                                for f in files
                                if f.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp"))
                            ]
                        )
                    elif dir_name.startswith("layout"):
                        resource_types.setdefault("layouts", []).extend(
                            [os.path.join(dir_name, f) for f in files if f.endswith(".xml")]
                        )
                    elif dir_name.startswith("values"):
                        # 解析values下的XML文件
                        for file in files:
                            if file.endswith(".xml"):
                                file_path = os.path.join(root, file)
                                try:
                                    tree = ET.parse(file_path)
                                    resources = tree.getroot()

                                    # 检查字符串资源
                                    if file == "strings.xml":
                                        strings = []
                                        for string_elem in resources.findall(".//string"):
                                            name = string_elem.get("name")
                                            if name:
                                                strings.append(name)

                                        if strings:
                                            resource_types.setdefault("strings", []).extend(strings)

                                    # 检查其他资源类型
                                    if resources.tag == "resources":
                                        for res_type in ["color", "style", "dimen", "array"]:
                                            items = resources.findall(f".//{res_type}")
                                            if items:
                                                names = [
                                                    item.get("name")
                                                    for item in items
                                                    if item.get("name")
                                                ]
                                                if names:
                                                    resource_types.setdefault(
                                                        f"{res_type}s", []
                                                    ).extend(names)
                                except Exception as e:
                                    logger.debug(f"解析资源文件出错: {file_path} - {e}")

                # 汇总资源统计
                resources_summary = {}
                for res_type, items in resource_types.items():
                    resources_summary[res_type] = len(items)

                resources_info["summary"] = resources_summary

                # 检查敏感资源
                sensitive_resources = []
                sensitive_keywords = ["password", "token", "secret", "key", "auth", "credential"]

                for res_type, items in resource_types.items():
                    if res_type == "strings":
                        # 检查敏感字符串名称
                        for string_name in items:
                            for keyword in sensitive_keywords:
                                if keyword in string_name.lower():
                                    sensitive_resources.append(
                                        {"type": "string", "name": string_name, "keyword": keyword}
                                    )

                if sensitive_resources:
                    resources_info["sensitive_resources"] = sensitive_resources

        return resources_info

    async def _analyze_security_config(self, file_path: str) -> Dict[str, Any]:
        """分析安全配置

        Args:
            file_path: 文件路径

        Returns:
            安全配置分析结果
        """
        security_config = {
            "network_security": None,
            "backup_allowed": None,
            "debuggable": None,
        }

        # 提取网络安全配置
        with tempfile.TemporaryDirectory() as temp_dir:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                network_config_path = None
                backup_allowed = True
                debuggable = False

                # 提取AndroidManifest.xml
                if "AndroidManifest.xml" in zip_ref.namelist():
                    zip_ref.extract("AndroidManifest.xml", temp_dir)

                    # 使用aapt查看清单
                    manifest_process = await asyncio.create_subprocess_exec(
                        "aapt",
                        "dump",
                        "xmltree",
                        file_path,
                        "AndroidManifest.xml",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    manifest_stdout, _ = await manifest_process.communicate()

                    manifest_output = manifest_stdout.decode()

                    # 检查网络安全配置
                    network_pattern = r"networkSecurityConfig\([^)]+\)=\@([^)]+)"
                    network_match = re.search(network_pattern, manifest_output)
                    if network_match:
                        res_id = network_match.group(1)
                        # 提取网络安全配置文件
                        for file_info in zip_ref.infolist():
                            if file_info.filename.startswith(
                                "res/xml/"
                            ) and file_info.filename.endswith(".xml"):
                                # 提取XML文件
                                zip_ref.extract(file_info, temp_dir)

                                # 检查是否为网络安全配置
                                xml_path = os.path.join(temp_dir, file_info.filename)
                                try:
                                    with open(xml_path, encoding="utf-8") as f:
                                        content = f.read()
                                        if "network-security-config" in content:
                                            network_config_path = xml_path
                                            break
                                except Exception:
                                    pass

                    # 检查调试标志
                    debuggable_pattern = r"android:debuggable\([^)]+\)=\(([^)]+)\)"
                    debuggable_match = re.search(debuggable_pattern, manifest_output)
                    if debuggable_match and debuggable_match.group(1) == "0xffffffff":
                        debuggable = True

                    # 检查备份标志
                    backup_pattern = r"android:allowBackup\([^)]+\)=\(([^)]+)\)"
                    backup_match = re.search(backup_pattern, manifest_output)
                    if backup_match and backup_match.group(1) == "0x0":
                        backup_allowed = False

                # 解析网络安全配置
                if network_config_path:
                    try:
                        tree = ET.parse(network_config_path)
                        root = tree.getroot()

                        # 检查明文通信
                        clear_traffic_allowed = None
                        for base_config in root.findall(".//base-config"):
                            clear_traffic = base_config.get("cleartextTrafficPermitted")
                            if clear_traffic:
                                clear_traffic_allowed = clear_traffic == "true"

                        # 检查自定义信任锚
                        custom_trust = False
                        for trust_anchors in root.findall(".//trust-anchors"):
                            if len(trust_anchors) > 0:
                                custom_trust = True

                        security_config["network_security"] = {
                            "clear_traffic_allowed": clear_traffic_allowed,
                            "custom_trust_anchors": custom_trust,
                        }
                    except Exception as e:
                        logger.error(f"解析网络安全配置出错: {e}")

                security_config["backup_allowed"] = backup_allowed
                security_config["debuggable"] = debuggable

        return security_config

    async def _analyze_libraries(self, file_path: str) -> Dict[str, Any]:
        """分析第三方库

        Args:
            file_path: 文件路径

        Returns:
            库分析结果
        """
        libraries = {"native_libs": [], "java_libs": [], "common_libraries": []}

        # 提取分析需要的文件
        with tempfile.TemporaryDirectory() as temp_dir:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                # 提取native库文件
                for file_info in zip_ref.infolist():
                    if file_info.filename.startswith("lib/") and file_info.filename.endswith(".so"):
                        libraries["native_libs"].append(os.path.basename(file_info.filename))

            # 检测常见的第三方库
            common_libraries = [
                {"name": "OkHttp", "pattern": "com/squareup/okhttp", "category": "networking"},
                {"name": "Retrofit", "pattern": "retrofit2/", "category": "networking"},
                {"name": "Firebase", "pattern": "com/google/firebase", "category": "analytics"},
                {"name": "Facebook SDK", "pattern": "com/facebook/", "category": "social"},
                {"name": "Realm", "pattern": "io/realm/", "category": "database"},
                {"name": "Gson", "pattern": "com/google/gson", "category": "json"},
                {"name": "LeakCanary", "pattern": "leakcanary", "category": "debugging"},
                {"name": "Glide", "pattern": "com/bumptech/glide", "category": "imaging"},
                {"name": "Picasso", "pattern": "com/squareup/picasso", "category": "imaging"},
                {"name": "RxJava", "pattern": "io/reactivex", "category": "async"},
                {"name": "Kotlin", "pattern": "kotlin/", "category": "language"},
                {"name": "AndroidX", "pattern": "androidx/", "category": "support"},
                {"name": "Lottie", "pattern": "com/airbnb/lottie", "category": "animation"},
                {"name": "ZXing", "pattern": "com/google/zxing", "category": "barcode"},
                {"name": "Socket.IO", "pattern": "io/socket", "category": "networking"},
                {"name": "Room", "pattern": "androidx/room", "category": "database"},
                {"name": "Fresco", "pattern": "com/facebook/fresco", "category": "imaging"},
            ]

            # 使用aapt列出库
            process = await asyncio.create_subprocess_exec(
                "unzip",
                "-l",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            output = stdout.decode()

            # 检测常见库
            detected_libraries = []
            for lib in common_libraries:
                if lib["pattern"] in output:
                    detected_libraries.append({"name": lib["name"], "category": lib["category"]})

            libraries["common_libraries"] = detected_libraries

        return libraries

    async def _analyze_dex(self, file_path: str) -> Dict[str, Any]:
        """分析DEX文件

        Args:
            file_path: 文件路径

        Returns:
            DEX分析结果
        """
        dex_analysis = {"dex_count": 0, "methods_count": 0}

        # 提取DEX文件
        with tempfile.TemporaryDirectory() as temp_dir:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                dex_files = []
                for file_info in zip_ref.infolist():
                    if file_info.filename.endswith(".dex"):
                        dex_files.append(file_info.filename)
                        zip_ref.extract(file_info, temp_dir)

            dex_analysis["dex_count"] = len(dex_files)

            # 简单分析DEX文件（示例）
            # 在真实情况下，应该使用专门的工具（如dexdump）
            for dex_file in dex_files:
                dex_path = os.path.join(temp_dir, dex_file)

                # 获取方法数量（示例）
                # 这里只是一个模拟，实际应使用合适的工具
                dex_analysis["methods_count"] += 1000  # 示例值

            # 提取常见调用模式（示例）
            # 在真实情况下，应分析DEX内容
            common_patterns = [
                {"name": "加密API", "pattern": "javax.crypto", "found": False},
                {"name": "网络API", "pattern": "java.net", "found": False},
                {"name": "文件API", "pattern": "java.io.File", "found": False},
                {"name": "Shell执行", "pattern": "Runtime.exec", "found": False},
                {"name": "动态加载", "pattern": "DexClassLoader", "found": False},
                {"name": "反射", "pattern": "java.lang.reflect", "found": False},
            ]

            # 在DEX中搜索这些模式（示例）
            for pattern in common_patterns:
                for dex_file in dex_files:
                    dex_path = os.path.join(temp_dir, dex_file)

                    # 使用strings命令搜索关键词（示例）
                    process = await asyncio.create_subprocess_exec(
                        "strings",
                        dex_path,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, stderr = await process.communicate()
                    output = stdout.decode()

                    if pattern["pattern"] in output:
                        pattern["found"] = True

            # 只保留找到的模式
            dex_analysis["common_patterns"] = [p for p in common_patterns if p["found"]]

        return dex_analysis

    async def _analyze_certificate(self, file_path: str) -> Dict[str, Any]:
        """分析证书

        Args:
            file_path: 文件路径

        Returns:
            证书分析结果
        """
        certificate = {"found": False, "details": {}}

        # 提取证书
        with tempfile.TemporaryDirectory() as temp_dir:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                cert_files = []
                for file_info in zip_ref.infolist():
                    if file_info.filename.startswith("META-INF/") and (
                        file_info.filename.endswith(".RSA")
                        or file_info.filename.endswith(".DSA")
                        or file_info.filename.endswith(".EC")
                    ):
                        cert_files.append(file_info.filename)
                        zip_ref.extract(file_info, temp_dir)

            if not cert_files:
                return certificate

            certificate["found"] = True

            # 分析证书
            for cert_file in cert_files:
                cert_path = os.path.join(temp_dir, cert_file)

                # 使用keytool提取证书信息
                process = await asyncio.create_subprocess_exec(
                    "keytool",
                    "-printcert",
                    "-file",
                    cert_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()

                if process.returncode != 0:
                    logger.warning(f"提取证书信息失败: {stderr.decode()}")
                    continue

                output = stdout.decode()

                # 解析证书详情
                details = {}

                # 提取证书所有者
                owner_pattern = r"Owner: (.*)"
                owner_match = re.search(owner_pattern, output)
                if owner_match:
                    details["owner"] = owner_match.group(1)

                # 提取发行者
                issuer_pattern = r"Issuer: (.*)"
                issuer_match = re.search(issuer_pattern, output)
                if issuer_match:
                    details["issuer"] = issuer_match.group(1)

                # 提取序列号
                serial_pattern = r"Serial number: (.*)"
                serial_match = re.search(serial_pattern, output)
                if serial_match:
                    details["serial"] = serial_match.group(1)

                # 提取有效期
                valid_from_pattern = r"Valid from: (.*)"
                valid_from_match = re.search(valid_from_pattern, output)
                if valid_from_match:
                    details["valid_from"] = valid_from_match.group(1)

                valid_until_pattern = r"Valid until: (.*)"
                valid_until_match = re.search(valid_until_pattern, output)
                if valid_until_match:
                    details["valid_until"] = valid_until_match.group(1)

                # 提取签名算法
                signature_pattern = r"Signature algorithm name: (.*)"
                signature_match = re.search(signature_pattern, output)
                if signature_match:
                    details["signature_algorithm"] = signature_match.group(1)

                certificate["details"] = details
                break  # 只分析第一个证书

        return certificate

    async def _analyze_code_security(self, file_path: str) -> Dict[str, Any]:
        """分析代码安全性

        Args:
            file_path: 文件路径

        Returns:
            代码安全性分析结果
        """
        code_security = {"findings": []}

        # 提取分析需要的文件
        with tempfile.TemporaryDirectory() as temp_dir:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                # 提取DEX文件
                dex_files = []
                for file_info in zip_ref.infolist():
                    if file_info.filename.endswith(".dex"):
                        dex_files.append(file_info.filename)
                        zip_ref.extract(file_info, temp_dir)

            # 安全检查模式
            security_patterns = [
                {
                    "name": "WebView JavaScript启用",
                    "pattern": "setJavaScriptEnabled\\(true\\)",
                    "severity": "high",
                    "description": "WebView启用了JavaScript，可能存在XSS风险",
                    "mitigation": "确保WebView安全配置，处理好JavaScript接口，限制加载的内容来源",
                },
                {
                    "name": "命令执行",
                    "pattern": "Runtime\\.getRuntime\\(\\)\\.exec",
                    "severity": "high",
                    "description": "使用Runtime.exec执行命令，可能导致命令注入",
                    "mitigation": "避免执行用户可控的命令，使用参数化方式调用，做好输入验证",
                },
                {
                    "name": "动态加载代码",
                    "pattern": "DexClassLoader|PathClassLoader",
                    "severity": "medium",
                    "description": "动态加载DEX代码，可能导致恶意代码执行",
                    "mitigation": "确保加载的代码来源可信，做好代码签名验证",
                },
                {
                    "name": "明文存储敏感数据",
                    "pattern": "MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE",
                    "severity": "high",
                    "description": "使用全局可读/可写模式存储数据，可能泄露敏感信息",
                    "mitigation": "使用MODE_PRIVATE模式，或使用EncryptedSharedPreferences等加密存储方案",
                },
                {
                    "name": "SQL注入风险",
                    "pattern": "rawQuery\\(.*\\+.*\\,|execSQL\\(.*\\+.*\\)",
                    "severity": "high",
                    "description": "使用字符串拼接构建SQL查询，可能导致SQL注入",
                    "mitigation": "使用参数化查询，避免直接拼接用户输入到SQL语句中",
                },
                {
                    "name": "BASE64编码数据",
                    "pattern": "android\\.util\\.Base64",
                    "severity": "info",
                    "description": "使用Base64编码，可能是在处理敏感数据",
                    "mitigation": "Base64不是加密方法，敏感数据应使用强加密算法保护",
                },
                {
                    "name": "硬编码密钥/盐值",
                    "pattern": 'SecretKeySpec\\(.*".*".*\\)|"salt"',
                    "severity": "high",
                    "description": "可能存在硬编码的密钥或盐值",
                    "mitigation": "避免硬编码密钥和盐值，使用安全的密钥管理方案",
                },
                {
                    "name": "使用不安全的随机数",
                    "pattern": "java\\.util\\.Random",
                    "severity": "medium",
                    "description": "使用不安全的随机数生成器，不适合安全用途",
                    "mitigation": "对于安全场景，使用SecureRandom而非Random类",
                },
            ]

            # 在DEX文件中搜索安全问题
            for dex_file in dex_files:
                dex_path = os.path.join(temp_dir, dex_file)

                # 提取字符串
                strings_process = await asyncio.create_subprocess_exec(
                    "strings",
                    dex_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                strings_stdout, _ = await strings_process.communicate()
                strings_output = strings_stdout.decode()

                # 检查安全模式
                for pattern in security_patterns:
                    if re.search(pattern["pattern"], strings_output):
                        code_security["findings"].append(
                            {
                                "name": pattern["name"],
                                "severity": pattern["severity"],
                                "description": pattern["description"],
                                "mitigation": pattern["mitigation"],
                                "found_in": dex_file,
                            }
                        )

        return code_security

    async def _assess_permissions(self, permissions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """评估权限风险

        Args:
            permissions: 权限列表

        Returns:
            权限评估结果
        """
        # 敏感权限列表
        sensitive_permissions = {
            "android.permission.READ_CONTACTS": {
                "severity": "medium",
                "description": "读取联系人信息，可能泄露用户隐私",
            },
            "android.permission.WRITE_CONTACTS": {
                "severity": "high",
                "description": "写入联系人信息，可能篡改用户通讯录",
            },
            "android.permission.READ_CALL_LOG": {
                "severity": "medium",
                "description": "读取通话记录，可能泄露用户隐私",
            },
            "android.permission.WRITE_CALL_LOG": {
                "severity": "high",
                "description": "写入通话记录，可能篡改用户通话历史",
            },
            "android.permission.PROCESS_OUTGOING_CALLS": {
                "severity": "high",
                "description": "处理拨出电话，可能监听用户拨号行为",
            },
            "android.permission.CAMERA": {
                "severity": "high",
                "description": "使用相机，可能侵犯用户隐私",
            },
            "android.permission.RECORD_AUDIO": {
                "severity": "high",
                "description": "录音，可能监听用户环境声音",
            },
            "android.permission.ACCESS_FINE_LOCATION": {
                "severity": "high",
                "description": "获取精确位置，可能跟踪用户行踪",
            },
            "android.permission.ACCESS_COARSE_LOCATION": {
                "severity": "medium",
                "description": "获取粗略位置，可能了解用户大致区域",
            },
            "android.permission.ACCESS_BACKGROUND_LOCATION": {
                "severity": "critical",
                "description": "在后台获取位置，可持续跟踪用户位置",
            },
            "android.permission.READ_SMS": {
                "severity": "high",
                "description": "读取短信，可能获取验证码等敏感信息",
            },
            "android.permission.SEND_SMS": {
                "severity": "high",
                "description": "发送短信，可能导致费用损失或信息泄露",
            },
            "android.permission.RECEIVE_SMS": {
                "severity": "high",
                "description": "接收短信，可能获取验证码等敏感信息",
            },
            "android.permission.READ_PHONE_STATE": {
                "severity": "medium",
                "description": "读取手机状态，可能获取设备标识符",
            },
            "android.permission.READ_PHONE_NUMBERS": {
                "severity": "high",
                "description": "读取手机号码，直接获取用户联系方式",
            },
            "android.permission.CALL_PHONE": {
                "severity": "medium",
                "description": "拨打电话，可能导致费用损失",
            },
            "android.permission.READ_EXTERNAL_STORAGE": {
                "severity": "medium",
                "description": "读取外部存储，可能访问用户文件",
            },
            "android.permission.WRITE_EXTERNAL_STORAGE": {
                "severity": "medium",
                "description": "写入外部存储，可能修改用户文件",
            },
            "android.permission.SYSTEM_ALERT_WINDOW": {
                "severity": "high",
                "description": "显示系统警告窗口，可能覆盖其他应用界面进行欺骗",
            },
            "android.permission.GET_ACCOUNTS": {
                "severity": "medium",
                "description": "获取账户信息，可能获取用户的电子邮件等",
            },
            "android.permission.READ_CALENDAR": {
                "severity": "medium",
                "description": "读取日历，可能获取用户日程安排",
            },
            "android.permission.WRITE_CALENDAR": {
                "severity": "medium",
                "description": "写入日历，可能修改用户日程安排",
            },
        }

        # 危险权限组
        dangerous_permission_groups = {
            "CALENDAR": ["READ_CALENDAR", "WRITE_CALENDAR"],
            "CAMERA": ["CAMERA"],
            "CONTACTS": ["READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS"],
            "LOCATION": [
                "ACCESS_FINE_LOCATION",
                "ACCESS_COARSE_LOCATION",
                "ACCESS_BACKGROUND_LOCATION",
            ],
            "MICROPHONE": ["RECORD_AUDIO"],
            "PHONE": [
                "READ_PHONE_STATE",
                "READ_PHONE_NUMBERS",
                "CALL_PHONE",
                "ANSWER_PHONE_CALLS",
                "ADD_VOICEMAIL",
                "USE_SIP",
                "PROCESS_OUTGOING_CALLS",
            ],
            "SENSORS": ["BODY_SENSORS", "ACTIVITY_RECOGNITION"],
            "SMS": ["SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_WAP_PUSH", "RECEIVE_MMS"],
            "STORAGE": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "ACCESS_MEDIA_LOCATION"],
        }

        # 风险统计
        risk_stats = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        # 权限组统计
        permission_groups = {}
        for group_name, group_perms in dangerous_permission_groups.items():
            permission_groups[group_name] = {"count": 0, "permissions": []}

        # 评估具体权限
        assessed_permissions = []
        for permission in permissions:
            perm_name = permission.get("name", "")

            # 设置默认评估
            assessment = {
                "name": perm_name,
                "severity": "low",
                "description": "一般权限，影响较小",
                "group": None,
            }

            # 检查是否为敏感权限
            if perm_name in sensitive_permissions:
                assessment["severity"] = sensitive_permissions[perm_name]["severity"]
                assessment["description"] = sensitive_permissions[perm_name]["description"]

            # 检查属于哪个权限组
            for group_name, group_perms in dangerous_permission_groups.items():
                for p in group_perms:
                    if perm_name.endswith(p):
                        assessment["group"] = group_name
                        permission_groups[group_name]["count"] += 1
                        permission_groups[group_name]["permissions"].append(perm_name)
                        break

            # 统计风险等级
            risk_stats[assessment["severity"]] += 1

            assessed_permissions.append(assessment)

        # 生成总体风险评估
        overall_risk = "low"
        if risk_stats["critical"] > 0:
            overall_risk = "critical"
        elif risk_stats["high"] > 0:
            overall_risk = "high"
        elif risk_stats["medium"] > 2:  # 多个中等风险权限可能导致高风险
            overall_risk = "high"
        elif risk_stats["medium"] > 0:
            overall_risk = "medium"

        # 清理空权限组
        for group, stats in list(permission_groups.items()):
            if stats["count"] == 0:
                del permission_groups[group]

        return {
            "assessed_permissions": assessed_permissions,
            "permission_groups": permission_groups,
            "risk_stats": risk_stats,
            "overall_risk": overall_risk,
        }

    async def _perform_ai_analysis(
        self, file_path: str, analysis_result: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用AI服务增强APK分析

        Args:
            file_path: 文件路径
            analysis_result: 当前分析结果

        Returns:
            AI增强的分析结果
        """
        if not self.ai_service:
            logger.warning("AI服务不可用，跳过AI增强分析")
            return {"error": "AI服务不可用"}

        try:
            # 提取AI分析所需的关键信息
            apk_info = {
                "file_name": analysis_result["file_info"]["name"],
                "file_size": analysis_result["file_info"]["size"],
            }

            # 应用信息
            if "app_info" in analysis_result:
                apk_info["app_info"] = analysis_result["app_info"]

            # 权限信息
            if "permissions" in analysis_result:
                # 限制数量，避免提示词过长
                apk_info["permissions"] = analysis_result["permissions"][:20]

            # 安全问题
            if "security_issues" in analysis_result:
                apk_info["security_issues"] = analysis_result["security_issues"]

            # 组件信息
            if "components" in analysis_result:
                components_summary = {}
                for comp_type, comps in analysis_result["components"].items():
                    components_summary[comp_type] = len(comps)

                    # 特别关注导出的组件
                    exported = [c["name"] for c in comps if c.get("exported", False)]
                    if exported:
                        components_summary[f"exported_{comp_type}"] = exported[:5]  # 限制数量

                apk_info["components_summary"] = components_summary

            # 构建AI分析提示词
            prompt = f"""
            分析以下Android应用包(APK)信息，并提供深入的安全评估和功能分析：

            文件信息:
            - 文件名: {apk_info["file_name"]}
            - 文件大小: {apk_info["file_size"]} 字节

            {"应用信息:" if "app_info" in apk_info else ""}
            {json.dumps(apk_info.get("app_info", {}), indent=2, ensure_ascii=False) if "app_info" in apk_info else ""}

            {"权限信息:" if "permissions" in apk_info else ""}
            {json.dumps(apk_info.get("permissions", []), indent=2, ensure_ascii=False) if "permissions" in apk_info else ""}

            {"组件统计:" if "components_summary" in apk_info else ""}
            {json.dumps(apk_info.get("components_summary", {}), indent=2, ensure_ascii=False) if "components_summary" in apk_info else ""}

            {"已发现的安全问题:" if "security_issues" in apk_info else ""}
            {json.dumps(apk_info.get("security_issues", []), indent=2, ensure_ascii=False) if "security_issues" in apk_info else ""}

            请提供以下分析结果:
            1. 应用类型评估：这个应用最可能的类型和功能是什么？
            2. 安全风险评估：根据权限和组件配置，评估应用的潜在安全风险级别。
            3. 隐私影响：应用对用户隐私的潜在影响。
            4. 值得关注的问题：特别需要注意的权限或组件配置。
            5. 安全加固建议：如何提高应用的安全性。

            以JSON格式返回，包含以下字段：app_type, risk_level, privacy_impact, concerns, recommendations
            """

            # 调用AI服务进行分析
            ai_result = await self.ai_service.generate_analysis(prompt)

            # 处理AI结果
            try:
                # 尝试解析JSON结果
                if isinstance(ai_result, dict):
                    parsed_result = ai_result
                else:
                    # 从文本中提取JSON部分
                    json_pattern = r"```json\s*([\s\S]*?)\s*```"
                    match = re.search(json_pattern, ai_result)

                    if match:
                        json_str = match.group(1)
                        parsed_result = json.loads(json_str)
                    else:
                        # 如果没有JSON代码块，尝试直接解析整个字符串
                        parsed_result = json.loads(ai_result)

                # 确保结果包含所有预期的字段
                expected_fields = [
                    "app_type",
                    "risk_level",
                    "privacy_impact",
                    "concerns",
                    "recommendations",
                ]

                for field in expected_fields:
                    if field not in parsed_result:
                        parsed_result[field] = "未提供分析"

                return parsed_result

            except Exception as e:
                logger.warning(f"解析AI分析结果时出错: {e}")

                # 返回原始文本作为结果
                return {
                    "raw_analysis": ai_result,
                    "parsing_error": str(e),
                    "note": "AI分析结果解析失败，返回原始文本",
                }

        except Exception as e:
            logger.error(f"执行AI增强分析时出错: {e}")
            return {"error": str(e)}

    def _get_timestamp(self) -> str:
        """获取当前时间戳

        Returns:
            时间戳字符串
        """
        import datetime

        return datetime.datetime.now().isoformat()

    def _get_cache_key(self, file_path: str, depth: str) -> str:
        """生成缓存键

        Args:
            file_path: 文件路径
            depth: 分析深度

        Returns:
            缓存键
        """
        # 计算文件哈希
        file_hash = hashlib.md5(usedforsecurity=False)
        with open(file_path, "rb") as f:
            file_hash.update(f.read())

        # 使用哈希值和深度作为键
        return f"{file_hash.hexdigest()}_{depth}"

    async def _get_from_cache(self, file_path: str, depth: str) -> Optional[Dict[str, Any]]:
        """从缓存获取分析结果

        Args:
            file_path: 文件路径
            depth: 分析深度

        Returns:
            缓存的分析结果，如果不存在则返回None
        """
        if not self.use_cache:
            return None

        # 生成缓存键
        cache_key = self._get_cache_key(file_path, depth)
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        # 检查缓存是否存在
        if not os.path.exists(cache_file):
            return None

        # 读取缓存
        try:
            with open(cache_file, encoding="utf-8") as f:
                result = json.load(f)
            return result
        except Exception as e:
            logger.warning(f"读取缓存时出错: {e}")
            return None

    async def _save_to_cache(self, file_path: str, depth: str, result: Dict[str, Any]) -> bool:
        """保存分析结果到缓存

        Args:
            file_path: 文件路径
            depth: 分析深度
            result: 分析结果

        Returns:
            是否成功保存
        """
        if not self.use_cache:
            return False

        # 生成缓存键
        cache_key = self._get_cache_key(file_path, depth)
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        # 保存缓存
        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            return True
        except Exception as e:
            logger.warning(f"保存缓存时出错: {e}")
            return False

    async def close(self) -> None:
        """关闭适配器并释放资源

        Returns:
            None
        """
        logger.info("关闭APK适配器")
        # 在这里执行任何需要的清理操作
