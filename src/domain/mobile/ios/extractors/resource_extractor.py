#!/usr/bin/env python3
"""
资源提取器

负责提取和分析应用资源文件，寻找潜在的敏感信息。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import glob
import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class ResourceExtractor:
    """资源提取器，分析应用资源文件和资产"""

    def __init__(self) -> None:
        """初始化资源提取器"""
        # 敏感文件模式
        self.sensitive_patterns = [
            r".*\.key$",  # 密钥文件
            r".*\.pem$",  # PEM证书
            r".*\.p12$",  # P12证书
            r".*\.cer$",  # 证书
            r".*password.*\.txt$",  # 包含password的文本文件
            r".*secret.*\.txt$",  # 包含secret的文本文件
            r".*\.sqlite$",  # SQLite数据库
            r".*\.db$",  # 数据库
            r".*\.realm$",  # Realm数据库
            r".*\.log$",  # 日志文件
            r".*\.conf$",  # 配置文件
            r".*config.*\.json$",  # 包含config的JSON
            r".*config.*\.plist$",  # 包含config的plist
            r".*api.*\.json$",  # 包含api的JSON
            r".*token.*\.json$",  # 包含token的JSON
            r".*credentials.*",  # 包含credentials的文件
            r".*\.xcconfig$",  # Xcode配置文件
        ]

        # 敏感内容模式
        self.sensitive_content_patterns = [
            r"api[_\-\s]?key",
            r"secret[_\-\s]?key",
            r"access[_\-\s]?token",
            r"auth[_\-\s]?token",
            r"bearer[_\-\s]?token",
            r"password",
            r"passwd",
            r"pwd",
            r"username",
            r"credential",
            r"private[_\-\s]?key",
            r"aws[_\-\s]?(secret|key)",
            r"firebase",
            r"oauth",
            r"http[s]?://[a-zA-Z0-9\.\-]+/api/",
            r"visa|mastercard|amex|jcb",
        ]

    def extract_resources(self, app_dir: Any) -> Any:
        """
        提取应用资源

        参数:
            app_dir (str): 应用目录路径

        返回:
            dict: 资源提取结果
        """
        if not os.path.exists(app_dir):
            logger.warning(f"应用目录不存在: {app_dir}")
            return {}

        logger.info(f"提取应用资源: {app_dir}")

        try:
            # 收集资源文件
            resource_files = self._collect_resource_files(app_dir)

            # 分析嵌入式数据文件
            embedded_files = self._analyze_embedded_files(app_dir)

            # 分析资源目录
            resources_dir = os.path.join(app_dir, "Resources")
            resources_analysis = (
                self._analyze_directory(resources_dir) if os.path.exists(resources_dir) else {}
            )

            # 分析资产目录
            assets_car = os.path.join(app_dir, "Assets.car")
            assets_analysis = self.analyze_asset_catalogs(app_dir)

            # 分析本地化资源
            localizations = self._analyze_localizations(app_dir)

            # 整合结果
            result = {
                "resource_files": resource_files,
                "embedded_files": embedded_files,
                "resources_directory": resources_analysis,
                "assets": assets_analysis,
                "localizations": localizations,
            }

            return result

        except Exception as e:
            logger.error(f"提取应用资源时出错: {e}")
            return {"error": str(e)}

    def _collect_resource_files(self, app_dir: Any) -> Any:
        """收集资源文件"""
        result = {
            "images": [],
            "nib_files": [],
            "storyboards": [],
            "json_files": [],
            "plist_files": [],
            "sqlite_files": [],
            "other_files": [],
        }

        try:
            # 收集图像文件
            for ext in ["png", "jpg", "jpeg", "gif", "webp", "tiff", "ico"]:
                pattern = os.path.join(app_dir, f"**/*.{ext}")
                found_files = glob.glob(pattern, recursive=True)
                result["images"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 收集NIB文件
            pattern = os.path.join(app_dir, "**/*.nib")
            found_files = glob.glob(pattern, recursive=True)
            result["nib_files"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 收集Storyboard文件
            pattern = os.path.join(app_dir, "**/*.storyboard*")
            found_files = glob.glob(pattern, recursive=True)
            result["storyboards"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 收集JSON文件
            pattern = os.path.join(app_dir, "**/*.json")
            found_files = glob.glob(pattern, recursive=True)
            result["json_files"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 收集Plist文件
            pattern = os.path.join(app_dir, "**/*.plist")
            found_files = glob.glob(pattern, recursive=True)
            result["plist_files"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 收集SQLite文件
            for ext in ["sqlite", "db", "realm"]:
                pattern = os.path.join(app_dir, f"**/*.{ext}")
                found_files = glob.glob(pattern, recursive=True)
                result["sqlite_files"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 收集其他有价值的文件
            for ext in ["txt", "xml", "conf", "ini", "yml", "yaml"]:
                pattern = os.path.join(app_dir, f"**/*.{ext}")
                found_files = glob.glob(pattern, recursive=True)
                result["other_files"].extend([os.path.relpath(f, app_dir) for f in found_files])

            # 计算统计信息
            result["stats"] = {
                "images_count": len(result["images"]),
                "nib_files_count": len(result["nib_files"]),
                "storyboards_count": len(result["storyboards"]),
                "json_files_count": len(result["json_files"]),
                "plist_files_count": len(result["plist_files"]),
                "sqlite_files_count": len(result["sqlite_files"]),
                "other_files_count": len(result["other_files"]),
                "total_count": sum(len(result[key]) for key in result if key != "stats"),
            }

            return result

        except Exception as e:
            logger.warning(f"收集资源文件时出错: {e}")
            return {}

    def _analyze_embedded_files(self, app_dir: Any) -> Any:
        """分析嵌入式数据文件"""
        embedded_files = []

        try:
            # 查找常见嵌入式数据文件
            common_embedded_files = [
                "embedded.mobileprovision",
                "CodeResources",
                "_CodeSignature/CodeResources",
                "PkgInfo",
            ]

            for file_path in common_embedded_files:
                full_path = os.path.join(app_dir, file_path)
                if os.path.exists(full_path):
                    file_size = os.path.getsize(full_path)
                    embedded_files.append({"path": file_path, "size": file_size})

            return embedded_files

        except Exception as e:
            logger.warning(f"分析嵌入式数据文件时出错: {e}")
            return []

    def _analyze_directory(self, directory: Any) -> Any:
        """分析目录内容"""
        if not os.path.exists(directory):
            return {}

        result = {"files": [], "subdirectories": []}

        try:
            for item in os.listdir(directory):
                item_path = os.path.join(directory, item)

                if os.path.isfile(item_path):
                    file_size = os.path.getsize(item_path)
                    result["files"].append({"name": item, "size": file_size})
                elif os.path.isdir(item_path):
                    result["subdirectories"].append(item)

            # 添加统计信息
            result["stats"] = {
                "file_count": len(result["files"]),
                "subdirectory_count": len(result["subdirectories"]),
                "total_size": sum(f["size"] for f in result["files"]),
            }

            return result

        except Exception as e:
            logger.warning(f"分析目录内容时出错: {e}")
            return {}

    def analyze_asset_catalogs(self, app_dir: Any) -> Any:
        """
        分析Asset Catalogs

        参数:
            app_dir (str): 应用目录路径

        返回:
            dict: 分析结果
        """
        if not os.path.exists(app_dir):
            logger.warning(f"应用目录不存在: {app_dir}")
            return {}

        logger.info(f"分析Asset Catalogs: {app_dir}")

        result = {"has_assets_car": False, "assets_car_size": 0, "extracted_assets": {}}

        try:
            # 查找Assets.car文件
            assets_car = os.path.join(app_dir, "Assets.car")
            if os.path.exists(assets_car):
                result["has_assets_car"] = True
                result["assets_car_size"] = os.path.getsize(assets_car)

                # 尝试使用assetutil提取信息
                try:
                    cmd = ["assetutil", "--info", assets_car]
                    output = subprocess.check_output(cmd).decode("utf-8")
                    assets_info = json.loads(output)

                    # 处理提取的资产信息
                    image_count = sum(
                        1 for asset in assets_info if asset.get("AssetType") == "Image"
                    )
                    result["extracted_assets"] = {
                        "total_count": len(assets_info),
                        "image_count": image_count,
                        "other_count": len(assets_info) - image_count,
                    }

                except Exception as e:
                    logger.warning(f"提取Assets.car信息时出错: {e}")

            # 查找Asset Catalogs目录
            asset_catalogs = []
            for pattern in ["*.xcassets", "*.xcstickers"]:
                pattern_path = os.path.join(app_dir, "**", pattern)
                found_dirs = glob.glob(pattern_path, recursive=True)
                asset_catalogs.extend(found_dirs)

            if asset_catalogs:
                result["asset_catalogs"] = [os.path.relpath(d, app_dir) for d in asset_catalogs]
                result["asset_catalogs_count"] = len(asset_catalogs)

            return result

        except Exception as e:
            logger.error(f"分析Asset Catalogs时出错: {e}")
            return {"error": str(e)}

    def _analyze_localizations(self, app_dir: Any) -> Any:
        """分析本地化资源"""
        localizations = {}

        try:
            # 查找.lproj目录
            pattern = os.path.join(app_dir, "*.lproj")
            lproj_dirs = glob.glob(pattern)

            for lproj_dir in lproj_dirs:
                locale = os.path.basename(lproj_dir).replace(".lproj", "")

                # 查找本地化文件
                strings_files = glob.glob(os.path.join(lproj_dir, "*.strings"))
                storyboards = glob.glob(os.path.join(lproj_dir, "*.storyboard"))
                xibs = glob.glob(os.path.join(lproj_dir, "*.xib"))

                localizations[locale] = {
                    "strings_files": [os.path.basename(f) for f in strings_files],
                    "storyboards": [os.path.basename(f) for f in storyboards],
                    "xibs": [os.path.basename(f) for f in xibs],
                    "strings_count": len(strings_files),
                    "storyboards_count": len(storyboards),
                    "xibs_count": len(xibs),
                }

            return localizations

        except Exception as e:
            logger.warning(f"分析本地化资源时出错: {e}")
            return {}

    def find_sensitive_data(self, app_dir: Any) -> Any:
        """
        在资源文件中查找敏感数据

        参数:
            app_dir (str): 应用目录路径

        返回:
            dict: 敏感数据发现结果
        """
        if not os.path.exists(app_dir):
            logger.warning(f"应用目录不存在: {app_dir}")
            return {}

        logger.info(f"查找敏感数据: {app_dir}")

        result = {"sensitive_files": [], "potential_sensitive_content": []}

        try:
            # 1. 查找敏感文件
            for pattern in self.sensitive_patterns:
                pattern_compiled = re.compile(pattern)
                for root, dirs, files in os.walk(app_dir):
                    for file in files:
                        if pattern_compiled.match(file):
                            file_path = os.path.join(root, file)
                            rel_path = os.path.relpath(file_path, app_dir)

                            result["sensitive_files"].append(
                                {
                                    "path": rel_path,
                                    "type": self._get_file_type_by_pattern(pattern),
                                    "size": os.path.getsize(file_path),
                                }
                            )

            # 2. 在文本文件中查找敏感内容
            text_extensions = [
                ".txt",
                ".json",
                ".plist",
                ".xml",
                ".strings",
                ".conf",
                ".ini",
                ".yml",
            ]
            text_files = []
            for ext in text_extensions:
                pattern = os.path.join(app_dir, f"**/*{ext}")
                text_files.extend(glob.glob(pattern, recursive=True))

            # 限制文件数量，避免处理时间过长
            if len(text_files) > 100:
                logger.info(f"文本文件数量过多 ({len(text_files)})，限制为前100个文件")
                text_files = text_files[:100]

            # 编译敏感内容模式
            sensitive_patterns_compiled = [
                re.compile(pattern, re.IGNORECASE) for pattern in self.sensitive_content_patterns
            ]

            # 搜索文本文件
            for file_path in text_files:
                try:
                    with open(file_path, encoding="utf-8", errors="ignore") as f:
                        content = f.read()

                        for pattern in sensitive_patterns_compiled:
                            matches = pattern.findall(content)
                            if matches:
                                # 取周围上下文，避免返回太多内容
                                contexts = self._extract_contexts(content, matches[0], 20)

                                result["potential_sensitive_content"].append(
                                    {
                                        "path": os.path.relpath(file_path, app_dir),
                                        "pattern": pattern.pattern,
                                        "matches_count": len(matches),
                                        "context": (
                                            contexts[:3] if len(contexts) > 3 else contexts
                                        ),  # 限制上下文数量
                                    }
                                )
                except Exception as e:
                    logger.debug(f"读取文件 {file_path} 时出错: {e}")
                    continue

            # 3. 在plist文件中查找敏感键
            plist_files = glob.glob(os.path.join(app_dir, "**/*.plist"), recursive=True)
            for plist_file in plist_files[:20]:  # 限制处理文件数量
                try:
                    # 使用plistlib替代plutil subprocess
                    import plistlib as _plistlib

                    with open(plist_file, "rb") as _pf:
                        _plist_data = _plistlib.load(_pf)
                    output = str(_plist_data)

                    # 搜索敏感内容
                    for pattern in sensitive_patterns_compiled:
                        matches = pattern.findall(output)
                        if matches:
                            result["potential_sensitive_content"].append(
                                {
                                    "path": os.path.relpath(plist_file, app_dir),
                                    "type": "plist",
                                    "pattern": pattern.pattern,
                                    "matches_count": len(matches),
                                }
                            )
                except Exception as e:
                    logger.debug(f"分析plist文件 {plist_file} 时出错: {e}")
                    continue

            # 添加统计信息
            result["stats"] = {
                "sensitive_files_count": len(result["sensitive_files"]),
                "potential_sensitive_content_count": len(result["potential_sensitive_content"]),
            }

            return result

        except Exception as e:
            logger.error(f"查找敏感数据时出错: {e}")
            return {"error": str(e)}

    def _get_file_type_by_pattern(self, pattern: Any) -> str:
        """根据模式确定文件类型"""
        if "key" in pattern or "pem" in pattern or "p12" in pattern or "cer" in pattern:
            return "certificate"
        if "password" in pattern or "secret" in pattern:
            return "credentials"
        if "sqlite" in pattern or "db" in pattern or "realm" in pattern:
            return "database"
        if "log" in pattern:
            return "log"
        if "conf" in pattern or "config" in pattern or "ini" in pattern or "yml" in pattern:
            return "configuration"
        if "api" in pattern or "token" in pattern:
            return "api_related"
        return "other_sensitive"

    def _extract_contexts(self, content: Any, match: Any, context_size: int = 20) -> Any:
        """提取匹配项周围的上下文"""
        contexts = []
        start_pos = 0

        while True:
            pos = content.find(match, start_pos)
            if pos == -1:
                break

            start = max(0, pos - context_size)
            end = min(len(content), pos + len(match) + context_size)

            context = content[start:end]
            # 净化上下文，替换换行符
            context = context.replace("\n", " ").replace("\r", "")
            contexts.append(f"...{context}...")

            start_pos = pos + len(match)

            # 限制上下文数量
            if len(contexts) >= 3:
                break

        return contexts
