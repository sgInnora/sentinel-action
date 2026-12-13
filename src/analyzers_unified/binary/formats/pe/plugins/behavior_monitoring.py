#!/usr/bin/env python3
"""
行为监控插件 (behavior_monitoring)

检测PE文件中的恶意行为模式，专注于高级威胁如勒索软件的行为特征。
结合各类行为指标进行综合判断，提供更准确的威胁检测和家族识别。
可作为pecompare_simple.py的插件使用，提供恶意软件家族归类。
"""

import datetime
import logging
import math
import os
import re
from typing import Any, Dict, List, Set

import pefile


logger = logging.getLogger("behavior_monitoring")


class BehaviorMonitor:
    """高级恶意行为模式分析"""

    # 勒索软件家族特征
    RANSOMWARE_FAMILIES = {
        "WannaCry": {
            "file_markers": [
                "tasksche.exe",
                "taskdl.exe",
                "taskhsvc.exe",
                "@WanaDecryptor@",
                "msg/m_bulgarian.wnry",
            ],
            "registry_keys": [
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\WanaCrypt0r",
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\WanaCrypt0r",
            ],
            "mutex": ["MsWinZonesCacheCounterMutexA"],
            "extensions": [".wncry", ".wcry", ".wncryt", ".wnry", ".wncrypt"],
            "payment_markers": [
                "bitcoin",
                "BTC",
                "115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn",
                "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw",
                "13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94",
            ],
            "encryption_markers": ["RSA", "AES", "3DES", "MS17-010", "EternalBlue"],
        },
        "Ryuk": {
            "file_markers": ["RyukReadMe.txt", "RyukReadMe.html", "UNIQUE_ID_DO_NOT_REMOVE"],
            "registry_keys": [
                "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\svchos"
            ],
            "mutex": ["Global\\MUTEX_RYUK"],
            "extensions": [".RYK", ".RYUK", "._ryuk"],
            "payment_markers": ["bitcoin", "BTC", "No system is safe"],
            "encryption_markers": ["RSA", "AES", "Hermes"],
        },
        "Petya/NotPetya": {
            "file_markers": ["perfc.dat", "dllhost.dat", "\\Windows\\perfc", "\\WINDOWS\\"],
            "registry_keys": [],
            "mutex": ["Global\\MsWinZonesCacheCounterMutexA", "Global\\MutexVax"],
            "extensions": [".encrypted"],
            "payment_markers": ["bitcoin", "BTC", "1Mz7153HMuxXTuR2R1t78mGSdzaAtNbBWX"],
            "encryption_markers": ["MBR", "disk", "NTFS", "AES", "Salsa20"],
        },
        "Locky": {
            "file_markers": [
                "_Locky_recover_instructions.txt",
                "_Locky_recover_instructions.bmp",
                "_Locky_recover_instructions.html",
            ],
            "registry_keys": ["HKEY_CURRENT_USER\\Software\\Locky"],
            "mutex": ["Global\\Locky"],
            "extensions": [".locky", ".zepto", ".odin", ".aesir", ".thor", ".osiris"],
            "payment_markers": ["bitcoin", "BTC", ".onion", "Darknet"],
            "encryption_markers": ["RSA", "AES"],
        },
        "Cerber": {
            "file_markers": [
                "# DECRYPT MY FILES #.txt",
                "# DECRYPT MY FILES #.html",
                "# DECRYPT MY FILES #.vbs",
            ],
            "registry_keys": ["HKEY_CURRENT_USER\\Software\\Cerber"],
            "mutex": ["VghOqagT1g"],
            "extensions": [".cerber", ".cerber2", ".cerber3"],
            "payment_markers": ["bitcoin", "BTC", ".onion", "Darknet", "payment"],
            "encryption_markers": ["RSA", "AES", "RC4"],
        },
    }

    # 恶意软件类型特征
    MALWARE_TYPES = {
        "Ransomware": {
            "behaviors": ["file_encryption", "ransom_note", "bitcoin_address", "extension_change"],
            "apis": [
                "CryptEncrypt",
                "FindFirstFile",
                "GetTempPath",
                "CreateFile",
                "WriteFile",
                "ShellExecute",
            ],
            "file_ops": ["read_files", "write_encrypted", "create_note"],
        },
        "Backdoor": {
            "behaviors": ["persistent_connection", "data_exfiltration", "command_execution"],
            "apis": [
                "socket",
                "connect",
                "recv",
                "send",
                "CreateProcess",
                "WinExec",
                "ShellExecute",
            ],
            "file_ops": ["read_sensitive", "hidden_files", "registry_autorun"],
        },
        "Trojan": {
            "behaviors": ["stealth_execution", "process_injection", "credential_theft"],
            "apis": [
                "CreateRemoteThread",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "LookupAccountName",
            ],
            "file_ops": ["copy_system_files", "create_hidden_files"],
        },
        "Worm": {
            "behaviors": ["self_propagation", "network_scanning", "exploitation"],
            "apis": ["socket", "connect", "bind", "listen", "WNetEnumResource", "GetAdaptersInfo"],
            "file_ops": ["copy_to_network", "create_autorun"],
        },
        "Cryptominer": {
            "behaviors": ["cpu_intensive", "network_connection", "stealth_execution"],
            "apis": ["CreateProcess", "socket", "connect", "SetThreadPriority"],
            "file_ops": ["create_config", "hidden_process"],
        },
    }

    # 行为评分阈值
    BEHAVIOR_THRESHOLDS = {"highly_suspicious": 0.8, "suspicious": 0.6, "potentially_unwanted": 0.4}

    def __init__(self) -> None:
        """初始化行为监控器"""
        self.findings = []
        self.behavior_scores = {}
        self.family_scores = {}
        self.file_type_scores = {}
        self.observed_behaviors = set()

    def analyze(self, pe_file: str) -> List[Dict[str, Any]]:
        """分析PE文件中的恶意行为模式

        Args:
            pe_file: PE文件路径

        Returns:
            发现的行为模式列表
        """
        try:
            pe = pefile.PE(pe_file)
            file_name = os.path.basename(pe_file)

            # 清空之前的发现和分数
            self.findings = []
            self.behavior_scores = {}
            self.family_scores = {family: 0.0 for family in self.RANSOMWARE_FAMILIES}
            self.file_type_scores = {malware_type: 0.0 for malware_type in self.MALWARE_TYPES}
            self.observed_behaviors = set()

            # 执行各种行为分析
            self._analyze_compilation_time(pe)
            self._analyze_imported_functions(pe)
            self._analyze_file_and_family_markers(pe, file_name)
            self._analyze_strings(pe)
            self._analyze_section_characteristics(pe)
            self._analyze_resources(pe)
            self._analyze_embedded_artifacts(pe)

            # 整合各种分析结果，生成最终判断
            self._integrate_findings()

            # 返回发现的行为模式
            return self.findings
        except Exception as e:
            logger.error(f"行为分析出错: {e!s}")
            return [
                {
                    "type": "error",
                    "severity": "info",
                    "description": f"行为分析时发生错误: {e!s}",
                }
            ]

    def _analyze_compilation_time(self, pe: pefile.PE) -> None:
        """分析编译时间，检测异常或伪造的时间戳"""
        try:
            timestamp = pe.FILE_HEADER.TimeDateStamp
            compilation_time = datetime.datetime.fromtimestamp(timestamp)
            current_time = datetime.datetime.now()

            # 检查未来时间
            if compilation_time > current_time:
                self.findings.append(
                    {
                        "type": "suspicious_compilation_time",
                        "severity": "medium",
                        "description": "检测到未来编译时间",
                        "details": f"编译时间({compilation_time})在当前时间之后，可能是伪造的时间戳",
                        "timestamp": timestamp,
                    }
                )
                self.observed_behaviors.add("timestamp_manipulation")

            # 检查非常老的时间
            if compilation_time.year < 2000:
                self.findings.append(
                    {
                        "type": "suspicious_compilation_time",
                        "severity": "low",
                        "description": "检测到非常早期的编译时间",
                        "details": f"编译时间({compilation_time})早于2000年，可能是伪造的时间戳",
                        "timestamp": timestamp,
                    }
                )
                self.observed_behaviors.add("timestamp_manipulation")

            # 检查与已知勒索软件相符的时间范围
            wannacry_time_range = (
                datetime.datetime(2017, 5, 1),  # WannaCry开始传播的大致时间
                datetime.datetime(2017, 6, 30),  # 结束范围
            )

            if wannacry_time_range[0] <= compilation_time <= wannacry_time_range[1]:
                self.findings.append(
                    {
                        "type": "wannacry_timeframe",
                        "severity": "info",
                        "description": "编译时间与WannaCry传播时间相符",
                        "details": f"编译时间({compilation_time})在WannaCry攻击活跃期间",
                        "timestamp": timestamp,
                    }
                )
                self.family_scores["WannaCry"] += 0.3  # 增加对WannaCry家族的匹配分数
        except Exception as e:
            logger.error(f"分析编译时间出错: {e!s}")

    def _analyze_imported_functions(self, pe: pefile.PE) -> None:
        """分析导入函数，检测恶意行为模式"""
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        # 按行为分类的API
        api_behavior_mapping = {
            "encryption": [
                "CryptEncrypt",
                "CryptDecrypt",
                "CryptCreateHash",
                "CryptHashData",
                "CryptDeriveKey",
                "CryptGenKey",
                "CryptImportKey",
                "CryptExportKey",
            ],
            "file_manipulation": [
                "FindFirstFile",
                "FindNextFile",
                "CreateFile",
                "ReadFile",
                "WriteFile",
                "CopyFile",
                "MoveFile",
                "DeleteFile",
                "SetFilePointer",
            ],
            "system_manipulation": [
                "CreateProcess",
                "CreateThread",
                "CreateRemoteThread",
                "VirtualAlloc",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "LoadLibrary",
                "GetProcAddress",
            ],
            "network_communication": [
                "socket",
                "connect",
                "bind",
                "listen",
                "send",
                "recv",
                "InternetOpen",
                "InternetConnect",
                "HttpOpenRequest",
                "HttpSendRequest",
                "WSAStartup",
            ],
            "registry_manipulation": [
                "RegOpenKey",
                "RegCreateKey",
                "RegSetValue",
                "RegSetValueEx",
                "RegDeleteKey",
                "RegDeleteValue",
                "RegQueryValue",
            ],
            "anti_analysis": [
                "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "GetTickCount",
                "OutputDebugString",
                "QueryPerformanceCounter",
                "Sleep",
                "NtDelayExecution",
            ],
            "privilege_escalation": [
                "AdjustTokenPrivileges",
                "LookupPrivilegeValue",
                "OpenProcessToken",
                "GetTokenInformation",
                "SetTokenInformation",
            ],
        }

        # 收集导入函数
        imported_apis = {}
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode().lower()
            imported_apis[dll_name] = []

            for imp in entry.imports:
                if imp.name:
                    api_name = imp.name.decode()
                    imported_apis[dll_name].append(api_name)

        # 分析每个行为类别
        behavior_matches = {}
        for behavior, apis in api_behavior_mapping.items():
            behavior_matches[behavior] = []

            for dll, api_list in imported_apis.items():
                for api in api_list:
                    if any(target_api in api for target_api in apis):
                        behavior_matches[behavior].append(f"{dll}.{api}")

        # 为每个行为类别添加发现
        for behavior, matches in behavior_matches.items():
            if matches:
                # 确定严重性和类型
                severity = "medium"
                if behavior in ["encryption", "system_manipulation"]:
                    severity = "high"
                elif behavior in ["anti_analysis", "privilege_escalation"]:
                    severity = "medium"
                else:
                    severity = "low"

                # 添加发现
                self.findings.append(
                    {
                        "type": f"{behavior}_apis",
                        "severity": severity,
                        "description": f"检测到{behavior.replace('_', ' ')}相关API调用",
                        "details": f"发现{len(matches)}个与{behavior.replace('_', ' ')}相关的API: {', '.join(matches[:5])}{'...' if len(matches) > 5 else ''}",
                        "apis": matches,
                    }
                )

                # 记录观察到的行为
                self.observed_behaviors.add(behavior)

                # 更新文件类型得分
                for malware_type, characteristics in self.MALWARE_TYPES.items():
                    if behavior in [b.lower() for b in characteristics.get("behaviors", [])]:
                        self.file_type_scores[malware_type] += 0.2

                    # 检查特定的API是否匹配
                    for api_match in matches:
                        api_name = api_match.split(".")[-1]
                        if any(
                            target_api in api_name for target_api in characteristics.get("apis", [])
                        ):
                            self.file_type_scores[malware_type] += 0.1

        # 特别关注加密API与文件操作API的结合（勒索软件特征）
        if behavior_matches["encryption"] and behavior_matches["file_manipulation"]:
            self.findings.append(
                {
                    "type": "ransomware_api_pattern",
                    "severity": "high",
                    "description": "检测到勒索软件典型的API组合模式",
                    "details": "文件同时使用加密API和文件操作API，这是勒索软件的典型特征",
                    "encryption_apis": behavior_matches["encryption"][:5],
                    "file_apis": behavior_matches["file_manipulation"][:5],
                }
            )
            self.observed_behaviors.add("ransomware_behavior")
            self.file_type_scores["Ransomware"] += 0.4

            # 增加WannaCry得分
            if any("crypt" in api.lower() for api in behavior_matches["encryption"]):
                self.family_scores["WannaCry"] += 0.2

    def _analyze_file_and_family_markers(self, pe: pefile.PE, file_name: str) -> None:
        """分析文件名和家族标记"""
        # 检查文件名是否匹配已知的恶意软件家族
        for family, markers in self.RANSOMWARE_FAMILIES.items():
            file_markers = markers.get("file_markers", [])
            if any(marker.lower() in file_name.lower() for marker in file_markers):
                self.findings.append(
                    {
                        "type": "known_malware_filename",
                        "severity": "high",
                        "description": f"文件名与已知的{family}勒索软件匹配",
                        "details": f"文件名 '{file_name}' 与{family}勒索软件使用的文件名模式匹配",
                        "family": family,
                    }
                )
                self.observed_behaviors.add("known_malware_name")
                self.family_scores[family] += 0.7
                self.file_type_scores["Ransomware"] += 0.5
                break

        # 检查是否存在可疑文件名模式
        suspicious_filename_patterns = [
            (r"task.*\.exe$", "类似系统任务的可疑执行文件"),
            (r"ms[a-z]+\.exe$", "伪装成Microsoft组件的可疑文件"),
            (r"svc.*\.exe$", "伪装成系统服务的可疑文件"),
            (r"[a-zA-Z0-9]{8}\.exe$", "随机字母数字命名的可疑文件"),
            (r"[a-zA-Z]{3}\.exe$", "短文件名可疑执行文件"),
        ]

        for pattern, description in suspicious_filename_patterns:
            if re.match(pattern, file_name, re.IGNORECASE):
                self.findings.append(
                    {
                        "type": "suspicious_filename",
                        "severity": "medium",
                        "description": "检测到可疑的文件命名模式",
                        "details": f"文件名 '{file_name}' 匹配可疑模式: {description}",
                        "pattern": pattern,
                    }
                )
                self.observed_behaviors.add("deceptive_filename")
                break

    def _analyze_strings(self, pe: pefile.PE) -> None:
        """分析字符串内容，查找恶意指标"""
        strings = self._extract_strings(pe)

        # 按家族检查指标
        for family, markers in self.RANSOMWARE_FAMILIES.items():
            # 检查加密标记
            encryption_markers = markers.get("encryption_markers", [])
            encryption_matches = []
            for string in strings:
                for marker in encryption_markers:
                    if marker.lower() in string.lower():
                        encryption_matches.append((marker, string))
                        break

            if encryption_matches:
                self.findings.append(
                    {
                        "type": "encryption_markers",
                        "severity": "medium",
                        "description": f"检测到与{family}相关的加密标记",
                        "details": f"发现{len(encryption_matches)}个加密相关标记，可能与{family}勒索软件相关",
                        "markers": [match[0] for match in encryption_matches[:5]],
                        "family": family,
                    }
                )
                self.observed_behaviors.add("encryption_references")
                self.family_scores[family] += 0.3

            # 检查支付标记
            payment_markers = markers.get("payment_markers", [])
            payment_matches = []
            for string in strings:
                for marker in payment_markers:
                    if marker.lower() in string.lower():
                        payment_matches.append((marker, string))
                        break

            if payment_matches:
                self.findings.append(
                    {
                        "type": "payment_markers",
                        "severity": "high",
                        "description": "检测到勒索支付相关标记",
                        "details": f"发现与{family}相关的支付信息标记",
                        "markers": [match[0] for match in payment_matches[:5]],
                        "family": family,
                    }
                )
                self.observed_behaviors.add("ransom_payment")
                self.family_scores[family] += 0.4
                self.file_type_scores["Ransomware"] += 0.3

            # 检查文件扩展名标记
            extension_markers = markers.get("extensions", [])
            extension_matches = []
            for string in strings:
                for marker in extension_markers:
                    if marker in string:
                        extension_matches.append((marker, string))
                        break

            if extension_matches:
                self.findings.append(
                    {
                        "type": "extension_markers",
                        "severity": "high",
                        "description": f"检测到{family}加密文件扩展名",
                        "details": f"发现{family}勒索软件使用的文件扩展名标记",
                        "extensions": [match[0] for match in extension_matches],
                        "family": family,
                    }
                )
                self.observed_behaviors.add("file_extension_change")
                self.family_scores[family] += 0.5
                self.file_type_scores["Ransomware"] += 0.4

        # 检查网络指标
        network_indicators = {
            "ip_address": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            "domain": r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
            "url": r"\bhttps?://(?:[-A-Za-z0-9+&@#/%?=~_|!:,.;]*[-A-Za-z0-9+&@#/%=~_|])?",
            "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            "bitcoin": r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
        }

        for indicator_type, pattern in network_indicators.items():
            matches = set()
            for string in strings:
                for match in re.finditer(pattern, string):
                    matches.add(match.group())

            if matches:
                severity = "medium"
                if indicator_type == "bitcoin":
                    severity = "high"
                    self.file_type_scores["Ransomware"] += 0.4

                self.findings.append(
                    {
                        "type": f"{indicator_type}_indicator",
                        "severity": severity,
                        "description": f"检测到{indicator_type.replace('_', ' ')}指标",
                        "details": f"发现{len(matches)}个{indicator_type.replace('_', ' ')}指标",
                        "indicators": list(matches)[:10],
                    }
                )
                self.observed_behaviors.add(f"{indicator_type}_reference")

        # 检查勒索信息相关字符串
        ransom_keywords = [
            "your files",
            "your important files",
            "encrypted",
            "decryption",
            "bitcoin",
            "payment",
            "timer",
            "deadline",
            "recover",
            "key",
            "decrypt",
            "pay",
            "restore",
            "files are locked",
            "all your data",
            "恢复",
            "加密",
            "比特币",
            "支付",
            "解密",
            "密钥",
            "赎金",
            "限时",
        ]

        ransom_note_matches = []
        for string in strings:
            keyword_count = sum(
                1 for keyword in ransom_keywords if keyword.lower() in string.lower()
            )
            if keyword_count >= 3 and len(string) > 30:
                ransom_note_matches.append((keyword_count, string))

        if ransom_note_matches:
            # 按关键词匹配数排序
            ransom_note_matches.sort(reverse=True, key=lambda x: x[0])

            self.findings.append(
                {
                    "type": "ransom_note",
                    "severity": "critical",
                    "description": "检测到勒索信息内容",
                    "details": "发现包含多个勒索关键词的文本内容，很可能是勒索信息",
                    "matches": [
                        match[1][:200] + "..." if len(match[1]) > 200 else match[1]
                        for match in ransom_note_matches[:3]
                    ],
                }
            )
            self.observed_behaviors.add("ransom_note")
            self.file_type_scores["Ransomware"] += 0.7

            # 为所有勒索家族增加得分，但稍后会基于其他证据来进一步区分
            for family in self.RANSOMWARE_FAMILIES:
                self.family_scores[family] += 0.2

    def _analyze_section_characteristics(self, pe: pefile.PE) -> None:
        """分析节特性，检测异常或恶意特征"""
        # 检查可执行的数据段（常见的混淆和恶意代码技术）
        for section in pe.sections:
            section_name = section.Name.decode().rstrip("\x00")
            characteristics = section.Characteristics

            # 数据段可执行
            if section_name in [".data", ".rdata", ".rsrc"] and (characteristics & 0x20000000):
                self.findings.append(
                    {
                        "type": "executable_data_section",
                        "severity": "medium",
                        "description": "检测到可执行权限的数据段",
                        "details": f"节 {section_name} 被标记为可执行，这通常不应该用于数据段，可能是恶意代码执行技术",
                        "section": section_name,
                    }
                )
                self.observed_behaviors.add("unusual_section_permissions")

            # 高熵代码段
            if section_name in [".text", ".code", "CODE"] and section.get_entropy() > 7.0:
                self.findings.append(
                    {
                        "type": "high_entropy_code",
                        "severity": "medium",
                        "description": "检测到高熵值代码段",
                        "details": f"代码段 {section_name} 具有异常高的熵值 ({section.get_entropy():.2f})，表明可能存在加密或混淆代码",
                        "entropy": section.get_entropy(),
                        "section": section_name,
                    }
                )
                self.observed_behaviors.add("code_obfuscation")

            # 可写的代码段
            if section_name in [".text", ".code", "CODE"] and (characteristics & 0x80000000):
                self.findings.append(
                    {
                        "type": "writable_code_section",
                        "severity": "high",
                        "description": "检测到可写的代码段",
                        "details": f"代码段 {section_name} 被标记为可写，这是自修改代码的特征，通常用于恶意软件",
                        "section": section_name,
                    }
                )
                self.observed_behaviors.add("self_modifying_code")

    def _analyze_resources(self, pe: pefile.PE) -> None:
        """分析资源段内容，检测潜在的恶意资源"""
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return

        # 检查高熵资源
        high_entropy_resources = []
        for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if resource_type.id is None:
                continue

            # 获取资源类型名称
            try:
                resource_type_name = pefile.RESOURCE_TYPE.get(resource_type.id, "Unknown")
            except Exception:
                resource_type_name = f"Type {resource_type.id}"

            for resource_id in resource_type.directory.entries:
                if resource_id.directory is None or resource_id.directory.entries is None:
                    continue

                for resource_lang in resource_id.directory.entries:
                    try:
                        # 获取资源数据
                        offset = resource_lang.data.struct.OffsetToData
                        size = resource_lang.data.struct.Size
                        data = pe.get_data(offset, size)

                        # 计算熵值
                        entropy = self._calculate_entropy(data)

                        # 检查高熵值资源
                        if entropy > 7.0 and size > 1024:
                            high_entropy_resources.append(
                                {
                                    "type": resource_type_name,
                                    "id": resource_id.id,
                                    "size": size,
                                    "entropy": entropy,
                                }
                            )
                    except Exception:
                        continue

        if high_entropy_resources:
            self.findings.append(
                {
                    "type": "high_entropy_resources",
                    "severity": "medium",
                    "description": "检测到高熵值资源",
                    "details": f"发现{len(high_entropy_resources)}个高熵值资源，可能包含加密的有效载荷或隐藏代码",
                    "resources": high_entropy_resources,
                }
            )
            self.observed_behaviors.add("encrypted_resources")

        # 检查是否存在勒索信息相关资源类型
        ransom_resource_types = [
            pefile.RESOURCE_TYPE["RT_RCDATA"],
            pefile.RESOURCE_TYPE["RT_BITMAP"],
            pefile.RESOURCE_TYPE["RT_ICON"],
        ]
        for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if resource_type.id in ransom_resource_types:
                # 这些类型的资源通常用于存储勒索信息内容
                resource_type_name = pefile.RESOURCE_TYPE.get(
                    resource_type.id, f"Type {resource_type.id}"
                )
                self.findings.append(
                    {
                        "type": "potential_ransom_resources",
                        "severity": "low",
                        "description": "检测到潜在的勒索信息相关资源",
                        "details": f"发现 {resource_type_name} 类型的资源，此类型常被勒索软件用于存储勒索信息",
                        "resource_type": resource_type_name,
                    }
                )
                self.file_type_scores["Ransomware"] += 0.1

    def _analyze_embedded_artifacts(self, pe: pefile.PE) -> None:
        """分析嵌入的工件和文件特征"""
        # 检查是否有PDB路径信息
        if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            for debug_entry in pe.DIRECTORY_ENTRY_DEBUG:
                if (
                    hasattr(debug_entry.struct, "Type") and debug_entry.struct.Type == 2
                ):  # IMAGE_DEBUG_TYPE_CODEVIEW
                    try:
                        # 尝试提取PDB路径
                        debug_data = pe.get_data(
                            debug_entry.struct.AddressOfRawData, debug_entry.struct.SizeOfData
                        )
                        if debug_data and len(debug_data) > 24:
                            pdb_info = debug_data[24:].split(b"\x00")[0].decode()

                            # 检查PDB路径中的可疑字符串
                            suspicious_pdb_strings = [
                                "hack",
                                "mal",
                                "crypt",
                                "ransom",
                                "evil",
                                "virus",
                                "trojan",
                            ]
                            for sus_str in suspicious_pdb_strings:
                                if sus_str in pdb_info.lower():
                                    self.findings.append(
                                        {
                                            "type": "suspicious_pdb_path",
                                            "severity": "high",
                                            "description": "检测到可疑的PDB调试信息",
                                            "details": f"PDB路径包含可疑字符串: {pdb_info}",
                                            "pdb_path": pdb_info,
                                        }
                                    )
                                    self.observed_behaviors.add("suspicious_compiler_artifacts")
                                    break
                    except Exception:
                        pass

        # 检查编译器特征
        compiler_patterns = {
            "Microsoft Visual C++": r"Microsoft.*Visual.*\+\+",
            "MinGW": r"MinGW",
            "Borland": r"Borland",
            "Delphi": r"Delphi",
            "Go": r"Go build",
        }

        strings = self._extract_strings(pe)
        detected_compilers = set()

        for compiler, pattern in compiler_patterns.items():
            for string in strings:
                if re.search(pattern, string, re.IGNORECASE):
                    detected_compilers.add(compiler)
                    break

        if detected_compilers:
            self.findings.append(
                {
                    "type": "compiler_identification",
                    "severity": "info",
                    "description": "识别出编译器信息",
                    "details": f"文件可能使用以下编译器编译: {', '.join(detected_compilers)}",
                    "compilers": list(detected_compilers),
                }
            )

            # Microsoft Visual C++ 6.0 是WannaCry使用的编译器
            if "Microsoft Visual C++" in detected_compilers:
                for string in strings:
                    if "Microsoft Visual C++ 6.0" in string:
                        self.findings.append(
                            {
                                "type": "wannacry_compiler",
                                "severity": "info",
                                "description": "检测到WannaCry使用的编译器特征",
                                "details": "文件使用Microsoft Visual C++ 6.0编译，与WannaCry相符",
                                "compiler": "Microsoft Visual C++ 6.0",
                            }
                        )
                        self.family_scores["WannaCry"] += 0.2
                        break

    def _integrate_findings(self) -> None:
        """整合各种分析结果，生成最终判断"""
        # 归一化家族得分为0-1范围
        max_family_score = max(self.family_scores.values()) if self.family_scores else 0
        if max_family_score > 0:
            for family in self.family_scores:
                self.family_scores[family] /= max(1.0, max_family_score)
                self.family_scores[family] = min(1.0, self.family_scores[family])

        # 归一化文件类型得分
        max_type_score = max(self.file_type_scores.values()) if self.file_type_scores else 0
        if max_type_score > 0:
            for file_type in self.file_type_scores:
                self.file_type_scores[file_type] /= max(1.0, max_type_score)
                self.file_type_scores[file_type] = min(1.0, self.file_type_scores[file_type])

        # 根据得分找出最可能的恶意软件家族
        most_likely_family = None
        highest_family_score = 0

        for family, score in self.family_scores.items():
            if score > highest_family_score:
                highest_family_score = score
                most_likely_family = family

        # 确定最可能的恶意软件类型
        most_likely_type = None
        highest_type_score = 0

        for file_type, score in self.file_type_scores.items():
            if score > highest_type_score:
                highest_type_score = score
                most_likely_type = file_type

        # 添加家族识别结果（如果超过阈值）
        if most_likely_family and highest_family_score >= self.BEHAVIOR_THRESHOLDS["suspicious"]:
            confidence = (
                "高"
                if highest_family_score >= self.BEHAVIOR_THRESHOLDS["highly_suspicious"]
                else "中"
            )

            self.findings.append(
                {
                    "type": "malware_family_identification",
                    "severity": (
                        "critical"
                        if highest_family_score >= self.BEHAVIOR_THRESHOLDS["highly_suspicious"]
                        else "high"
                    ),
                    "description": f"识别出{most_likely_family}恶意软件家族",
                    "details": f"基于行为特征分析，该文件与{most_likely_family}匹配，置信度{confidence}({highest_family_score:.2f})",
                    "family": most_likely_family,
                    "confidence": confidence,
                    "score": highest_family_score,
                    "family_scores": {k: round(v, 2) for k, v in self.family_scores.items()},
                }
            )

            # 将所有支持此判断的行为列出来
            supporting_behaviors = list(self.observed_behaviors)
            if supporting_behaviors:
                self.findings.append(
                    {
                        "type": "supporting_behaviors",
                        "severity": "info",
                        "description": "支持恶意软件家族识别的行为证据",
                        "details": f"以下{len(supporting_behaviors)}种行为特征支持{most_likely_family}的识别",
                        "behaviors": supporting_behaviors,
                    }
                )

        # 添加恶意软件类型识别结果
        if most_likely_type and highest_type_score >= self.BEHAVIOR_THRESHOLDS["suspicious"]:
            confidence = (
                "高"
                if highest_type_score >= self.BEHAVIOR_THRESHOLDS["highly_suspicious"]
                else "中"
            )

            self.findings.append(
                {
                    "type": "malware_type_identification",
                    "severity": "high",
                    "description": f"识别出{most_likely_type}恶意软件类型",
                    "details": f"该文件很可能是{most_likely_type}类型的恶意软件，置信度{confidence}({highest_type_score:.2f})",
                    "malware_type": most_likely_type,
                    "confidence": confidence,
                    "score": highest_type_score,
                    "type_scores": {k: round(v, 2) for k, v in self.file_type_scores.items()},
                }
            )

    def _extract_strings(self, pe: pefile.PE) -> List[str]:
        """从PE文件提取字符串"""
        strings = []

        for section in pe.sections:
            try:
                data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

                # ASCII字符串
                ascii_strings = re.findall(b"[\x20-\x7e]{4,}", data)
                for s in ascii_strings:
                    strings.append(s.decode(errors="ignore"))

                # UNICODE字符串
                unicode_strings = re.findall(b"(?:[\x20-\x7e]\x00){4,}", data)
                for s in unicode_strings:
                    strings.append(s.decode("utf-16le", errors="ignore"))
            except Exception:
                continue

        return strings

    def _calculate_entropy(self, data: bytes) -> float:
        """计算数据的熵值"""
        if not data:
            return 0.0

        byte_count = len(data)
        frequency = {}

        # 计算每个字节的频率
        for byte in data:
            if byte in frequency:
                frequency[byte] += 1
            else:
                frequency[byte] = 1

        # 计算熵值
        entropy = 0.0
        for count in frequency.values():
            probability = count / byte_count
            entropy -= probability * math.log2(probability)

        return entropy


# 集成到主分析工具的函数
def enhance_pe_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强PE文件分析的入口点函数"""
    monitor = BehaviorMonitor()
    return monitor.analyze(file_path)


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("使用方法: python behavior_monitoring.py <PE文件路径>")
        sys.exit(1)

    monitor = BehaviorMonitor()
    results = monitor.analyze(sys.argv[1])

    print(json.dumps(results, ensure_ascii=False, indent=2))
