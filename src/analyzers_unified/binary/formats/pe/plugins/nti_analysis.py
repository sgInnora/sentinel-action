#!/usr/bin/env python3
"""
反分析技术检测插件 (nti_analysis)

用于检测PE文件中的反调试、反虚拟机和其他逃避分析的技术。
可作为pecompare_simple.py的插件使用，增强其基础分析能力。
"""

import logging
import re
import struct
from typing import Any, Dict, List, Tuple

import pefile


logger = logging.getLogger("nti_analysis")


class AntiAnalysisDetector:
    """检测PE文件中的反分析技术"""

    # 反调试API调用列表
    ANTI_DEBUG_APIS = [
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "OutputDebugString",
        "FindWindow",
        "GetWindowText",
        "QueryPerformanceCounter",
        "GetTickCount",
        "timeGetTime",
        "ZwQueryInformationProcess",
        "GetProcessHeap",
        "RtlGetNtGlobalFlags",
        "CloseHandle",
    ]

    # 进程/窗口名检测
    DEBUGGER_PROCESS_NAMES = [
        "ollydbg",
        "ida",
        "ida64",
        "idag",
        "idag64",
        "idaw",
        "idaw64",
        "dbg",
        "windbg",
        "x32dbg",
        "x64dbg",
        "immunity",
        "radare",
        "r2",
        "ghidra",
        "cheatengine",
    ]

    # 虚拟机检测特征字符串
    VM_DETECTION_STRINGS = [
        "vmware",
        "virtualbox",
        "vbox",
        "qemu",
        "xen",
        "hyper-v",
        "parallels",
        "virtual",
        "vmtools",
        "guestmount",
        "vmhgfs",
        "vmci",
        "vmmouse",
        "hgfs",
        "vmscsi",
        "sandbox",
    ]

    # 与计时相关的API（可能用于延迟执行）
    TIMING_APIS = [
        "Sleep",
        "SleepEx",
        "WaitForSingleObject",
        "WaitForSingleObjectEx",
        "WaitForMultipleObjects",
        "WaitForMultipleObjectsEx",
        "NtDelayExecution",
        "GetLocalTime",
        "GetSystemTime",
    ]

    def __init__(self) -> None:
        self.findings = []

    def analyze(self, pe_file: str) -> List[Dict[str, Any]]:
        """分析PE文件中的反分析技术"""
        try:
            pe = pefile.PE(pe_file)

            # 清空之前的发现
            self.findings = []

            # 执行各类检测
            self._check_anti_debug_apis(pe)
            self._check_vm_detection(pe)
            self._check_timing_tricks(pe)
            self._check_peb_access(pe)
            self._check_hardware_id_detection(pe)
            self._check_indirect_jumps(pe)
            self._check_process_environment_checks(pe)

            return self.findings

        except Exception as e:
            logger.error(f"分析错误: {e!s}")
            return [{"type": "error", "severity": "info", "description": f"分析时发生错误: {e!s}"}]

    def _check_anti_debug_apis(self, pe: pefile.PE) -> None:
        """检测反调试API调用"""
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode().lower()

            for imp in entry.imports:
                if not imp.name:
                    continue

                api_name = imp.name.decode()

                # 检查是否为已知的反调试API
                if api_name in self.ANTI_DEBUG_APIS:
                    self.findings.append(
                        {
                            "type": "anti_debugging",
                            "severity": "medium",
                            "description": f"发现反调试API调用: {dll_name}.{api_name}",
                            "location": f"导入表 - {dll_name}",
                            "details": "此API常用于检测调试器存在，可能表明程序具有反分析功能",
                        }
                    )

    def _check_vm_detection(self, pe: pefile.PE) -> None:
        """检测虚拟机检测技术"""
        # 从字符串表检测虚拟机检测特征
        strings = self._extract_strings(pe)

        for vm_string in self.VM_DETECTION_STRINGS:
            for string in strings:
                if vm_string in string.lower():
                    self.findings.append(
                        {
                            "type": "vm_detection",
                            "severity": "medium",
                            "description": f"发现可能的虚拟机检测字符串: {string}",
                            "details": "程序可能通过检测虚拟机环境来逃避分析",
                        }
                    )
                    break

    def _check_timing_tricks(self, pe: pefile.PE) -> None:
        """检测延迟执行和计时技巧"""
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        timing_apis_found = []

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode().lower()

            for imp in entry.imports:
                if not imp.name:
                    continue

                api_name = imp.name.decode()

                if api_name in self.TIMING_APIS:
                    timing_apis_found.append(f"{dll_name}.{api_name}")

        if timing_apis_found:
            self.findings.append(
                {
                    "type": "timing_detection",
                    "severity": "low",
                    "description": "发现可能的延迟执行技术",
                    "details": f"使用的API: {', '.join(timing_apis_found)}。这些API可能用于实现延迟执行，降低自动分析的有效性",
                }
            )

    def _check_peb_access(self, pe: pefile.PE) -> None:
        """检测直接访问PEB结构的特征"""
        # 从代码段搜索可能的PEB访问模式
        for section in pe.sections:
            if section.Name.startswith(b".text") or section.Name.startswith(b"CODE"):
                try:
                    # 查找常见的PEB访问指令序列
                    # 如: 64 A1 30 00 00 00 (mov eax, fs:[30h])
                    data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

                    if b"\x64\xa1\x30\x00\x00\x00" in data or b"\x65\xa1\x30\x00\x00\x00" in data:
                        self.findings.append(
                            {
                                "type": "peb_access",
                                "severity": "medium",
                                "description": "发现直接访问PEB结构的代码",
                                "details": "程序直接访问进程环境块(PEB)结构，这通常用于检测调试器。PEB+2偏移处包含BeingDebugged标志",
                            }
                        )
                        break
                except Exception:
                    pass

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

    def _check_hardware_id_detection(self, pe: pefile.PE) -> None:
        """检测硬件ID检测技术"""
        strings = self._extract_strings(pe)

        # 检查常见的虚拟机硬件ID相关字符串
        vm_hardware_patterns = [
            "vmware",
            "virtualbox",
            "qemu",
            "bochs",
            "parallels",
            "vbox",
            "vmscsi",
            "vmmouse",
            "vmhgfs",
            "hgfs",
            "00:0C:29",
            "00:1C:14",
            "00:50:56",
            "00:05:69",  # VMware MAC地址前缀
            "08:00:27",  # VirtualBox MAC地址前缀
            "VBOX",
            "VMWARE",
            "VIRTUAL",
            "QEMU",
            "VEN_15AD",  # VMware PCI供应商ID
            "VEN_80EE",  # VirtualBox PCI供应商ID
        ]

        # CPUID指令检测
        cpuid_patterns = ["cpuid", "CPUID", "hypervisor", "Hypervisor"]

        for pattern in vm_hardware_patterns:
            for string in strings:
                if pattern.lower() in string.lower():
                    self.findings.append(
                        {
                            "type": "hardware_id_check",
                            "severity": "medium",
                            "description": "发现虚拟机硬件ID检测",
                            "details": f"程序可能检测虚拟机特有的硬件标识符：'{string}'",
                        }
                    )
                    break

        for pattern in cpuid_patterns:
            for string in strings:
                if pattern in string:
                    self.findings.append(
                        {
                            "type": "cpuid_check",
                            "severity": "medium",
                            "description": "发现CPUID指令检测",
                            "details": "程序可能使用CPUID指令检测虚拟化环境",
                        }
                    )
                    break

    def _check_indirect_jumps(self, pe: pefile.PE) -> None:
        """检测混淆的间接跳转"""
        for section in pe.sections:
            if section.Name.startswith(b".text") or section.Name.startswith(b"CODE"):
                try:
                    data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

                    # 检查一些常见的间接跳转模式
                    # 如FF 25 (jmp [addr])和FF 15 (call [addr])指令
                    jmp_count = data.count(b"\xff\x25") + data.count(b"\xff\x24")
                    call_count = data.count(b"\xff\x15") + data.count(b"\xff\x14")

                    # 设置一个合理的阈值
                    if jmp_count + call_count > 50:
                        self.findings.append(
                            {
                                "type": "obfuscated_flow",
                                "severity": "low",
                                "description": "发现大量间接跳转和调用",
                                "details": f"检测到{jmp_count}个间接跳转和{call_count}个间接调用，这可能表明代码使用了反分析混淆技术",
                            }
                        )
                except Exception:
                    pass

    def _check_process_environment_checks(self, pe: pefile.PE) -> None:
        """检测进程环境检查"""
        strings = self._extract_strings(pe)

        # 检查是否存在调试器进程名检测
        for debugger_name in self.DEBUGGER_PROCESS_NAMES:
            for string in strings:
                if debugger_name.lower() in string.lower():
                    self.findings.append(
                        {
                            "type": "process_check",
                            "severity": "medium",
                            "description": "发现调试器进程名检测",
                            "details": f"程序可能检测'{debugger_name}'进程存在，这是反调试技术的常见特征",
                        }
                    )
                    break


# 集成到主分析工具的函数
def enhance_pe_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强PE文件分析的入口点函数"""
    detector = AntiAnalysisDetector()
    return detector.analyze(file_path)


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("使用方法: python nti_analysis.py <PE文件路径>")
        sys.exit(1)

    detector = AntiAnalysisDetector()
    results = detector.analyze(sys.argv[1])

    print(json.dumps(results, ensure_ascii=False, indent=2))
