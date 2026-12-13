#!/usr/bin/env python3
"""
PE文件路径分析插件

该插件用于分析PE文件中的各种路径、URL和网络资源，检测可能的下载行为、
保存路径、安装位置和内嵌资源，以及运行后可能下载的内容。
"""

import logging
import os
import re
from typing import Any, Dict, List, Optional, Tuple

import pefile

from src.analyzers_unified.binary.plugins import BinaryAnalysisPlugin


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("path_analysis")

# 路径相关的正则表达式模式
PATH_PATTERNS = {
    "download_paths": [
        r"(?i)C:\\Users\\[^\\]+\\Downloads",
        r"(?i)/home/[^/]+/Downloads",
        r"(?i)/Users/[^/]+/Downloads",
        r"(?i)://download\..*?/",
        r"(?i)\.downloadPath\s*=\s*[\"']([^\"']+)[\"']",
        r"(?i)\.setDownloadPath\([\"']([^\"']+)[\"']\)",
    ],
    "save_paths": [
        r"(?i)C:\\Users\\[^\\]+\\Documents",
        r"(?i)/home/[^/]+/Documents",
        r"(?i)/Users/[^/]+/Documents",
        r"(?i)\.savePath\s*=\s*[\"']([^\"']+)[\"']",
        r"(?i)\.saveFileTo\([\"']([^\"']+)[\"']\)",
        r"(?i)saveAs\([\"']([^\"']+)[\"']\)",
    ],
    "install_paths": [
        r"(?i)C:\\Program Files",
        r"(?i)C:\\Program Files \(x86\)",
        r"(?i)/usr/local/bin",
        r"(?i)/opt/",
        r"(?i)/Applications/",
        r"(?i)\.installPath\s*=\s*[\"']([^\"']+)[\"']",
        r"(?i)\.install\([\"']([^\"']+)[\"']\)",
    ],
    "temp_paths": [
        r"(?i)C:\\Users\\[^\\]+\\AppData\\Local\\Temp",
        r"(?i)/tmp/",
        r"(?i)/var/tmp/",
        r"(?i)System.getProperty\([\"']java.io.tmpdir[\"']\)",
    ],
    "config_paths": [
        r"(?i)C:\\Users\\[^\\]+\\AppData\\Roaming",
        r"(?i)C:\\Users\\[^\\]+\\AppData\\Local",
        r"(?i)/home/[^/]+/.config",
        r"(?i)/Users/[^/]+/Library/Application Support",
        r"(?i)/etc/",
    ],
    "resource_paths": [
        r"(?i)res/raw/",
        r"(?i)assets/",
        r"(?i)resources/",
        r"(?i)META-INF/",
    ],
}

# URL和IP地址模式
NETWORK_PATTERNS = {
    "urls": [
        r"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"ftp://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"sftp://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"ws://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"wss://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
    ],
    "ip_addresses": [
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",  # IPv4
        r"\b([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}\b",  # IPv6 完整格式
        r"\b([0-9a-fA-F]{1,4}:){1,7}:\b",  # IPv6 压缩格式1
        r"\b([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b",  # IPv6 压缩格式2
    ],
    "domains": [
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
    ],
}

# 文件扩展名相关模式
FILE_EXTENSION_PATTERNS = {
    "executable": [
        r"\.exe$",
        r"\.dll$",
        r"\.sys$",
        r"\.bin$",
        r"\.apk$",
        r"\.app$",
        r"\.dmg$",
        r"\.so$",
    ],
    "script": [
        r"\.ps1$",
        r"\.bat$",
        r"\.cmd$",
        r"\.sh$",
        r"\.py$",
        r"\.js$",
        r"\.vbs$",
        r"\.php$",
        r"\.pl$",
    ],
    "document": [
        r"\.pdf$",
        r"\.doc$",
        r"\.docx$",
        r"\.xls$",
        r"\.xlsx$",
        r"\.ppt$",
        r"\.pptx$",
        r"\.txt$",
        r"\.rtf$",
    ],
    "archive": [
        r"\.zip$",
        r"\.rar$",
        r"\.7z$",
        r"\.tar$",
        r"\.gz$",
        r"\.bz2$",
        r"\.xz$",
        r"\.iso$",
    ],
    "image": [
        r"\.jpg$",
        r"\.jpeg$",
        r"\.png$",
        r"\.gif$",
        r"\.bmp$",
        r"\.ico$",
        r"\.svg$",
        r"\.webp$",
    ],
    "media": [
        r"\.mp3$",
        r"\.mp4$",
        r"\.avi$",
        r"\.mkv$",
        r"\.wav$",
        r"\.flac$",
        r"\.mov$",
        r"\.wmv$",
    ],
}

# 可疑的API调用
SUSPICIOUS_APIS = {
    "download": [
        "URLDownloadToFile",
        "URLDownloadToCache",
        "InternetOpenUrl",
        "InternetReadFile",
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpSendRequest",
    ],
    "execution": [
        "CreateProcess",
        "WinExec",
        "ShellExecute",
        "ShellExecuteEx",
        "system",
        "popen",
        "exec",
        "LoadLibrary",
    ],
    "file_operations": [
        "CreateFile",
        "WriteFile",
        "CopyFile",
        "MoveFile",
        "DeleteFile",
        "SetFileAttributes",
    ],
    "registry_operations": ["RegCreateKey", "RegSetValue", "RegDeleteKey", "RegDeleteValue"],
    "network": [
        "socket",
        "connect",
        "bind",
        "send",
        "recv",
        "WSAStartup",
        "WSAConnect",
        "WSASend",
        "WSARecv",
    ],
}


class PathAnalysisPlugin(BinaryAnalysisPlugin):
    """PE文件路径和资源分析插件"""

    def __init__(self) -> None:
        """初始化插件"""
        super().__init__()
        self.name = "Path Analysis Plugin"
        self.description = "分析PE文件中的路径、URL、网络资源和可疑API调用"
        self.version = "1.0.0"
        self.supported_formats = [".exe", ".dll", ".sys"]

    def analyze(self, file_path: str) -> List[Dict[str, Any]]:
        """
        分析PE文件中的路径和资源信息

        Args:
            file_path: PE文件路径

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 加载PE文件
            pe = pefile.PE(file_path)

            # 提取文件内容
            with open(file_path, "rb") as f:
                content = f.read()

            # 尝试将内容解码为文本
            try:
                text_content = content.decode("utf-8", errors="ignore")
            except Exception:
                text_content = content.decode("latin-1", errors="ignore")

            # 分析路径和URL
            path_findings = self._analyze_paths_and_urls(text_content)
            findings.extend(path_findings)

            # 分析PE资源
            resource_findings = self._analyze_pe_resources(pe)
            findings.extend(resource_findings)

            # 分析导入表
            import_findings = self._analyze_imports(pe)
            findings.extend(import_findings)

            # 分析字符串资源
            string_findings = self._analyze_string_resources(pe)
            findings.extend(string_findings)

        except Exception as e:
            logger.error(f"分析PE文件路径和资源时出错: {e!s}")
            findings.append(
                {
                    "type": "error",
                    "severity": "info",
                    "description": f"分析PE文件路径和资源时出错: {e!s}",
                }
            )

        return findings

    def _analyze_paths_and_urls(self, text_content: str) -> List[Dict[str, Any]]:
        """
        分析文本内容中的路径和URL

        Args:
            text_content: 文件的文本内容

        Returns:
            包含发现问题的列表
        """
        findings = []

        # 分析路径
        for path_type, patterns in PATH_PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, text_content)
                for match in matches:
                    if isinstance(match, tuple) and len(match) > 0:
                        match = match[0]

                    # 确定问题的严重级别
                    severity = "info"
                    if path_type == "download_paths":
                        severity = "medium"
                        description = f"发现可能的下载路径: {match}"
                    elif path_type == "install_paths":
                        severity = "medium"
                        description = f"发现可能的安装路径: {match}"
                    elif path_type == "temp_paths":
                        severity = "low"
                        description = f"发现临时文件路径: {match}"
                    else:
                        description = f"发现路径引用: {match}"

                    findings.append(
                        {
                            "type": f"{path_type}_reference",
                            "severity": severity,
                            "description": description,
                            "details": f"路径类型: {path_type}, 路径: {match}",
                        }
                    )

        # 分析URL和IP
        for network_type, patterns in NETWORK_PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, text_content)
                for match in matches:
                    if isinstance(match, tuple) and len(match) > 0:
                        match = match[0]

                    severity = "medium" if network_type == "urls" else "high"

                    if network_type == "urls":
                        description = f"发现URL引用: {match}"
                    elif network_type == "ip_addresses":
                        description = f"发现硬编码IP地址: {match}"
                    else:
                        description = f"发现域名引用: {match}"

                    findings.append(
                        {
                            "type": f"{network_type}_reference",
                            "severity": severity,
                            "description": description,
                            "details": f"类型: {network_type}, 值: {match}",
                        }
                    )

        # 分析文件扩展名引用
        for file_type, patterns in FILE_EXTENSION_PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, text_content, re.IGNORECASE)
                for match in matches:
                    severity = "low"
                    if file_type == "executable":
                        severity = "high"
                        description = f"发现可执行文件引用: {match}"
                    elif file_type == "script":
                        severity = "medium"
                        description = f"发现脚本文件引用: {match}"
                    else:
                        description = f"发现{file_type}文件引用: {match}"

                    findings.append(
                        {
                            "type": f"{file_type}_file_reference",
                            "severity": severity,
                            "description": description,
                            "details": f"文件类型: {file_type}, 扩展名: {match}",
                        }
                    )

        return findings

    def _analyze_pe_resources(self, pe: pefile.PE) -> List[Dict[str, Any]]:
        """
        分析PE文件的资源段

        Args:
            pe: pefile.PE对象

        Returns:
            包含资源问题的列表
        """
        findings = []

        try:
            if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                return []

            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                resource_type_name = str(resource_type.id)

                # 尝试将资源ID转换为可读名称
                if resource_type.id in pefile.RESOURCE_TYPE:
                    resource_type_name = pefile.RESOURCE_TYPE[resource_type.id]

                for resource_id in resource_type.directory.entries:
                    resource_name = str(resource_id.id)

                    # 检查图标、版本信息、清单等常见资源
                    if resource_type.id == pefile.RESOURCE_TYPE["RT_ICON"]:
                        findings.append(
                            {
                                "type": "resource_icon",
                                "severity": "info",
                                "description": "PE文件包含图标资源",
                                "details": f"资源类型: {resource_type_name}, ID: {resource_name}",
                            }
                        )
                    elif resource_type.id == pefile.RESOURCE_TYPE["RT_VERSION"]:
                        findings.append(
                            {
                                "type": "resource_version",
                                "severity": "info",
                                "description": "PE文件包含版本信息资源",
                                "details": f"资源类型: {resource_type_name}, ID: {resource_name}",
                            }
                        )
                    elif resource_type.id == pefile.RESOURCE_TYPE["RT_MANIFEST"]:
                        findings.append(
                            {
                                "type": "resource_manifest",
                                "severity": "info",
                                "description": "PE文件包含清单资源",
                                "details": f"资源类型: {resource_type_name}, ID: {resource_name}",
                            }
                        )
                    # 检查可能的内嵌可执行文件
                    elif resource_type.id == pefile.RESOURCE_TYPE["RT_RCDATA"]:
                        # 为每个资源条目创建条目
                        for resource_lang in resource_id.directory.entries:
                            resource_data = pe.get_data(
                                resource_lang.data.struct.OffsetToData,
                                resource_lang.data.struct.Size,
                            )

                            # 检查资源数据中的MZ和PE头，可能是内嵌的可执行文件
                            if resource_data and len(resource_data) > 64:
                                if resource_data[:2] == b"MZ" or b"PE\0\0" in resource_data[:64]:
                                    findings.append(
                                        {
                                            "type": "embedded_executable",
                                            "severity": "high",
                                            "description": "PE文件包含内嵌的可执行文件",
                                            "details": f"资源类型: {resource_type_name}, ID: {resource_name}, 大小: {len(resource_data)} 字节",
                                        }
                                    )
                                # 检查ZIP, RAR等压缩文件头
                                elif (
                                    resource_data[:4] == b"PK\x03\x04"
                                    or resource_data[:7] == b"Rar!\x1a\x07\x00"
                                ):
                                    findings.append(
                                        {
                                            "type": "embedded_archive",
                                            "severity": "medium",
                                            "description": "PE文件包含内嵌的压缩文件",
                                            "details": f"资源类型: {resource_type_name}, ID: {resource_name}, 大小: {len(resource_data)} 字节",
                                        }
                                    )
        except Exception as e:
            logger.error(f"分析PE资源时出错: {e!s}")

        return findings

    def _analyze_imports(self, pe: pefile.PE) -> List[Dict[str, Any]]:
        """
        分析PE文件的导入表，检测可疑API调用

        Args:
            pe: pefile.PE对象

        Returns:
            包含可疑导入问题的列表
        """
        findings = []

        try:
            if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                return []

            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                try:
                    dll_name = entry.dll.decode("utf-8", errors="ignore").lower()

                    # 检查可疑DLL
                    suspicious_dlls = {
                        "urlmon.dll": "网络下载功能",
                        "wininet.dll": "Internet访问功能",
                        "shfolder.dll": "Shell文件夹操作",
                        "advapi32.dll": "高级Windows API (包含注册表操作)",
                        "shell32.dll": "Shell函数",
                        "winsock.dll": "网络通信",
                        "ws2_32.dll": "Windows套接字2",
                    }

                    if dll_name in suspicious_dlls:
                        findings.append(
                            {
                                "type": "suspicious_dll",
                                "severity": "medium",
                                "description": f"PE文件导入可疑DLL: {dll_name}",
                                "details": f"该DLL通常用于{suspicious_dlls[dll_name]}",
                            }
                        )

                    # 检查各导入函数
                    for imp in entry.imports:
                        if not imp.name:
                            continue

                        func_name = imp.name.decode("utf-8", errors="ignore")

                        # 检查所有可疑API分类
                        for api_category, api_list in SUSPICIOUS_APIS.items():
                            if any(api in func_name for api in api_list):
                                severity = "low"
                                if api_category in ["download", "execution"]:
                                    severity = "high"
                                elif api_category in ["network", "registry_operations"]:
                                    severity = "medium"

                                findings.append(
                                    {
                                        "type": f"suspicious_api_{api_category}",
                                        "severity": severity,
                                        "description": f"发现可疑API调用: {func_name}",
                                        "details": f"DLL: {dll_name}, 功能分类: {api_category}",
                                    }
                                )
                                break
                except Exception as e:
                    logger.error(f"分析导入项时出错: {e!s}")
                    continue

        except Exception as e:
            logger.error(f"分析PE导入表时出错: {e!s}")

        return findings

    def _analyze_string_resources(self, pe: pefile.PE) -> List[Dict[str, Any]]:
        """
        分析PE文件的字符串资源

        Args:
            pe: pefile.PE对象

        Returns:
            包含字符串资源问题的列表
        """
        findings = []

        try:
            # 获取所有可见字符串
            all_strings = []

            # 从各个部分提取字符串
            sections_data = []
            for section in pe.sections:
                section_data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)
                sections_data.append(section_data)

                # 提取可见ASCII字符串 (至少4个字符)
                ascii_strings = re.findall(b"[\x20-\x7e]{4,}", section_data)
                for s in ascii_strings:
                    try:
                        decoded = s.decode("ascii")
                        all_strings.append(decoded)
                    except Exception:
                        pass

                # 提取UTF-16字符串 (奇数位置为0的模式)
                for i in range(len(section_data) - 8):
                    if all(section_data[i + j * 2 + 1] == 0 for j in range(4)):
                        try:
                            s = section_data[i : i + 8].decode("utf-16le")
                            if all(0x20 <= ord(c) <= 0x7E for c in s):
                                all_strings.append(s)
                        except Exception:
                            pass

            # 分析提取的字符串
            for string in all_strings:
                # 检查URL
                url_match = re.search(
                    r"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"\']*)?", string
                )
                if url_match:
                    findings.append(
                        {
                            "type": "embedded_url",
                            "severity": "medium",
                            "description": f"PE文件字符串中发现URL: {url_match.group(0)}",
                            "details": f"完整字符串: {string[:100]}{'...' if len(string) > 100 else ''}",
                        }
                    )

                # 检查IP地址
                ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", string)
                if ip_match:
                    findings.append(
                        {
                            "type": "embedded_ip",
                            "severity": "high",
                            "description": f"PE文件字符串中发现IP地址: {ip_match.group(0)}",
                            "details": f"完整字符串: {string[:100]}{'...' if len(string) > 100 else ''}",
                        }
                    )

                # 检查文件路径
                path_match = re.search(r"([A-Z]:\\|/)([\w\s\.-]+/)*[\w\s\.-]+", string)
                if path_match:
                    findings.append(
                        {
                            "type": "embedded_path",
                            "severity": "medium",
                            "description": f"PE文件字符串中发现文件路径: {path_match.group(0)}",
                            "details": f"完整字符串: {string[:100]}{'...' if len(string) > 100 else ''}",
                        }
                    )

                # 检查邮箱地址
                email_match = re.search(
                    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", string
                )
                if email_match:
                    findings.append(
                        {
                            "type": "embedded_email",
                            "severity": "low",
                            "description": f"PE文件字符串中发现邮箱地址: {email_match.group(0)}",
                            "details": f"完整字符串: {string[:100]}{'...' if len(string) > 100 else ''}",
                        }
                    )

                # 检查命令行
                cmd_match = re.search(
                    r"(cmd\.exe|powershell\.exe|bash|sh)\s+(/[a-z]\s+|--?[a-z]+\s+|-[a-z]+\s+)",
                    string,
                    re.IGNORECASE,
                )
                if cmd_match:
                    findings.append(
                        {
                            "type": "embedded_command",
                            "severity": "high",
                            "description": f"PE文件字符串中发现命令行: {cmd_match.group(0)}",
                            "details": f"完整字符串: {string[:100]}{'...' if len(string) > 100 else ''}",
                        }
                    )

        except Exception as e:
            logger.error(f"分析PE字符串资源时出错: {e!s}")

        return findings
