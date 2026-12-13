#!/usr/bin/env python3
"""
IPA文件提取器

负责解压和提取IPA文件内容，包括处理加密的IPA文件。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Optional

from src.utils.safe_extract import ZipBombError, safe_extract_zip


# 配置日志
logger = logging.getLogger(__name__)


class IPAExtractor:
    """IPA文件提取器，负责解压和处理IPA文件内容"""

    def __init__(self, temp_dir: Optional[Any] = None) -> None:
        """
        初始化IPA提取器

        参数:
            temp_dir (str): 临时目录路径，如果为None则使用系统临时目录
        """
        self.temp_dir = temp_dir or tempfile.mkdtemp(prefix="ios_analyzer_")
        logger.debug(f"使用临时目录: {self.temp_dir}")

    def extract(self, ipa_path: Any, output_dir: Optional[Any] = None) -> Any:
        """
        提取IPA文件内容

        参数:
            ipa_path (str): IPA文件路径
            output_dir (str): 输出目录，如果为None则使用临时目录

        返回:
            dict: 提取结果，包含应用结构信息
        """
        if not os.path.exists(ipa_path):
            raise FileNotFoundError(f"IPA文件不存在: {ipa_path}")

        # 确定输出目录
        if output_dir is None:
            extract_dir = os.path.join(self.temp_dir, os.path.basename(ipa_path).split(".")[0])
        else:
            extract_dir = output_dir

        # 确保输出目录存在
        os.makedirs(extract_dir, exist_ok=True)

        logger.info(f"正在提取IPA文件: {ipa_path} -> {extract_dir}")

        try:
            # 解压IPA文件（本质是ZIP文件）
            safe_extract_zip(ipa_path, extract_dir)

            # 查找Payload目录
            payload_dir = os.path.join(extract_dir, "Payload")
            if not os.path.exists(payload_dir):
                raise ValueError(f"找不到Payload目录，可能不是有效的IPA文件: {ipa_path}")

            # 查找.app目录（应用包）
            app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
            if not app_dirs:
                raise ValueError(f"找不到.app目录，可能不是有效的IPA文件: {ipa_path}")

            app_dir = os.path.join(payload_dir, app_dirs[0])
            logger.debug(f"找到应用目录: {app_dir}")

            # 查找主执行文件（通常与.app同名，不带扩展名）
            app_name = os.path.basename(app_dir).split(".")[0]
            binary_path = os.path.join(app_dir, app_name)

            # 如果主执行文件不存在，尝试在Info.plist中查找CFBundleExecutable
            if not os.path.exists(binary_path):
                info_plist_path = os.path.join(app_dir, "Info.plist")
                if os.path.exists(info_plist_path):
                    try:
                        # 使用plistlib替代plutil subprocess
                        import plistlib as _plistlib

                        with open(info_plist_path, "rb") as _pf:
                            _plist = _plistlib.load(_pf)
                        executable_name = _plist.get("CFBundleExecutable")
                        if executable_name:
                            app_name = executable_name
                            binary_path = os.path.join(app_dir, app_name)
                    except Exception as e:
                        logger.warning(f"无法读取Info.plist: {e}")

            # 检查二进制文件是否存在
            if not os.path.exists(binary_path):
                logger.warning(f"无法找到主执行文件: {binary_path}")
                # 尝试列出所有可执行文件
                from glob import glob

                potential_binaries = glob(os.path.join(app_dir, "*"))
                executable_binaries = [
                    b for b in potential_binaries if os.path.isfile(b) and os.access(b, os.X_OK)
                ]
                if executable_binaries:
                    binary_path = executable_binaries[0]
                    logger.debug(f"使用替代执行文件: {binary_path}")
                else:
                    logger.warning("找不到任何可执行文件")

            # 检查二进制文件是否加密
            is_encrypted = self.is_encrypted(binary_path)

            # 返回提取结果
            return {
                "success": True,
                "ipa_path": ipa_path,
                "extract_dir": extract_dir,
                "payload_dir": payload_dir,
                "app_dir": app_dir,
                "app_name": app_name,
                "binary_path": binary_path,
                "is_encrypted": is_encrypted,
            }

        except Exception as e:
            logger.error(f"提取IPA文件时出错: {e}")
            return {"success": False, "ipa_path": ipa_path, "error": str(e)}

    def is_encrypted(self, binary_path: Any) -> bool:
        """
        检查二进制文件是否加密

        参数:
            binary_path (str): 二进制文件路径

        返回:
            boolean: 是否加密
        """
        if not os.path.exists(binary_path):
            logger.warning(f"二进制文件不存在: {binary_path}")
            return False

        try:
            # 使用otool检查LC_ENCRYPTION_INFO加载命令
            cmd = ["otool", "-l", binary_path]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 检查是否存在LC_ENCRYPTION_INFO或LC_ENCRYPTION_INFO_64
            if "LC_ENCRYPTION_INFO" in output:
                # 检查cryptid字段，如果为1则表示加密
                if "cryptid 1" in output:
                    logger.info(f"二进制文件已加密: {binary_path}")
                    return True

            logger.debug(f"二进制文件未加密: {binary_path}")
            return False

        except Exception as e:
            logger.warning(f"检查加密状态时出错: {e}")
            # 由于无法确定，默认返回False
            return False

    def decrypt_binary(self, binary_path: Any, output_path: Optional[Any] = None) -> Any:
        """
        尝试解密二进制文件

        参数:
            binary_path (str): 加密的二进制文件路径
            output_path (str): 输出路径，如果为None则使用临时文件

        返回:
            str: 解密后的二进制文件路径
        """
        if not self.is_encrypted(binary_path):
            logger.debug(f"二进制文件未加密，无需解密: {binary_path}")
            return binary_path

        if output_path is None:
            output_path = os.path.join(self.temp_dir, f"{os.path.basename(binary_path)}_decrypted")

        logger.info(f"尝试解密二进制文件: {binary_path} -> {output_path}")

        try:
            # 尝试使用常见的解密工具
            # 注意：解密通常需要在越狱设备上进行，这里只提供基本框架
            logger.warning("二进制文件解密通常需要越狱设备或特殊工具支持")
            logger.warning("当前仅提供解密接口，实际解密过程需要根据具体环境实现")

            # 创建一个简单的副本作为示例
            shutil.copy2(binary_path, output_path)

            return output_path

        except Exception as e:
            logger.error(f"解密二进制文件时出错: {e}")
            raise

    def cleanup(self) -> None:
        """清理临时文件"""
        if os.path.exists(self.temp_dir):
            logger.debug(f"清理临时目录: {self.temp_dir}")
            shutil.rmtree(self.temp_dir, ignore_errors=True)
