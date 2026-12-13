#!/usr/bin/env python3
"""
ELF 行为分析插件

此插件分析 ELF 二进制文件的行为特征，检测潜在的可疑或恶意行为，包括：
- 反分析技术检测
- 可疑系统调用模式
- 网络、文件系统和进程操作行为分析
- 特权升级尝试
- 持久化机制
"""

import logging
import os
import re
import subprocess
from typing import Any, Dict, List


# 设置日志
logger = logging.getLogger("binary_analysis.elf.behavior_analyzer")

# 定义可疑系统调用
SUSPICIOUS_SYSCALLS = {
    # 反调试/反分析技术
    "ptrace": {
        "severity": "medium",
        "description": "可能用于反调试或进程注入",
        "details": "ptrace 可用于检测调试器存在或注入代码到其他进程",
    },
    "kill": {
        "severity": "low",
        "description": "可能用于终止其他进程",
        "details": "kill 系统调用可用于终止特定进程，可能用于反分析或干扰系统",
    },
    # 网络行为
    "socket": {
        "severity": "low",
        "description": "创建网络套接字",
        "details": "程序创建网络套接字，可能用于网络通信",
    },
    "connect": {
        "severity": "medium",
        "description": "尝试建立网络连接",
        "details": "程序尝试建立网络连接，可能用于数据泄露或远程控制",
    },
    "bind": {
        "severity": "low",
        "description": "绑定网络端口",
        "details": "程序尝试绑定网络端口，可能用于监听连接",
    },
    # 文件系统操作
    "unlink": {
        "severity": "low",
        "description": "删除文件",
        "details": "程序尝试删除文件，可能用于隐藏痕迹",
    },
    "rename": {
        "severity": "low",
        "description": "重命名文件",
        "details": "程序尝试重命名文件，可能用于隐藏或替换文件",
    },
    "mkdir": {
        "severity": "low",
        "description": "创建目录",
        "details": "程序尝试创建目录，可能用于持久化",
    },
    # 进程操作
    "fork": {
        "severity": "low",
        "description": "创建子进程",
        "details": "程序创建子进程，可能用于复制自身或执行其他操作",
    },
    "execve": {
        "severity": "medium",
        "description": "执行其他程序",
        "details": "程序尝试执行其他程序，可能用于加载恶意代码",
    },
    # 权限和特权操作
    "setuid": {
        "severity": "high",
        "description": "修改用户ID",
        "details": "程序尝试修改用户ID，可能用于特权升级",
    },
    "setgid": {
        "severity": "high",
        "description": "修改组ID",
        "details": "程序尝试修改组ID，可能用于特权升级",
    },
    "setresuid": {
        "severity": "high",
        "description": "修改实际、有效和保存的用户ID",
        "details": "程序尝试修改用户ID，可能用于特权升级",
    },
    "chroot": {
        "severity": "medium",
        "description": "改变根目录",
        "details": "程序尝试改变根目录，可能用于沙箱逃逸或权限提升",
    },
}

# 特殊的模式匹配
SUSPICIOUS_PATTERNS = [
    {
        "pattern": r"\/dev\/mem",
        "severity": "high",
        "description": "访问系统内存设备",
        "details": "程序尝试直接访问系统内存，可能用于隐藏或修改系统行为",
    },
    {
        "pattern": r"\/etc\/shadow",
        "severity": "high",
        "description": "访问密码哈希文件",
        "details": "程序尝试访问系统密码哈希文件，可能进行凭据窃取",
    },
    {
        "pattern": r"\/etc\/passwd",
        "severity": "medium",
        "description": "访问用户账户信息",
        "details": "程序尝试访问系统用户账户信息，可能用于信息收集",
    },
    {
        "pattern": r"\/proc\/self\/maps",
        "severity": "medium",
        "description": "检查进程内存映射",
        "details": "程序尝试检查自身的内存映射，可能用于反分析或躲避检测",
    },
    {
        "pattern": r"\/tmp\/|\/var\/tmp\/",
        "severity": "low",
        "description": "使用临时目录",
        "details": "程序使用临时目录，可能用于存储临时文件或载荷",
    },
    {
        "pattern": r"\/etc\/cron",
        "severity": "medium",
        "description": "访问定时任务配置",
        "details": "程序尝试访问系统定时任务配置，可能用于持久化",
    },
    {
        "pattern": r"\.bash_history|\.zsh_history",
        "severity": "medium",
        "description": "访问命令历史文件",
        "details": "程序尝试访问命令历史文件，可能用于信息收集",
    },
]


def detect_anti_analysis(file_path: str) -> List[Dict[str, Any]]:
    """检测反分析技术

    Args:
        file_path: ELF 文件路径

    Returns:
        反分析技术检测结果列表
    """
    findings = []

    try:
        # 使用 objdump 获取反汇编
        objdump_path = "objdump"  # 假设在 PATH 中可用
        cmd_result = subprocess.run(
            [objdump_path, "-d", file_path], capture_output=True, text=True, check=False
        )

        if cmd_result.returncode != 0:
            logger.error(f"运行 objdump 命令出错: {cmd_result.stderr}")
            return []

        disassembly = cmd_result.stdout

        # 检查是否有对 RDTSC 指令的使用（常用于检测计时分析）
        if re.search(r"\srdtsc\s", disassembly, re.IGNORECASE):
            findings.append(
                {
                    "type": "anti_analysis",
                    "severity": "medium",
                    "description": "检测到可能的反分析指令: RDTSC",
                    "details": "RDTSC 指令可用于计时检测，识别调试器或仿真器",
                }
            )

        # 检查是否有对 INT 3 指令的使用（常用于处理断点）
        if re.search(r"\sint3\s", disassembly, re.IGNORECASE):
            findings.append(
                {
                    "type": "anti_analysis",
                    "severity": "medium",
                    "description": "检测到可能的反分析指令: INT3",
                    "details": "INT3 指令可用于自己处理断点或检测调试器",
                }
            )

        # 检查是否有对 SIDT 指令的使用（可用于检测虚拟机）
        if re.search(r"\ssidt\s", disassembly, re.IGNORECASE):
            findings.append(
                {
                    "type": "anti_analysis",
                    "severity": "medium",
                    "description": "检测到可能的反分析指令: SIDT",
                    "details": "SIDT 指令可用于检测程序是否在虚拟机中运行",
                }
            )

        # 检查字符串中是否有对调试器的引用
        strings_cmd = subprocess.run(
            ["strings", "-a", file_path], capture_output=True, text=True, check=False
        )

        if strings_cmd.returncode == 0:
            strings_output = strings_cmd.stdout

            # 检查常见调试器相关字符串
            debugger_strings = [
                "gdb",
                "strace",
                "ltrace",
                "valgrind",
                "wireshark",
                "tcpdump",
                "debugger",
                "tracer",
            ]

            for dbg_str in debugger_strings:
                if re.search(rf"\b{dbg_str}\b", strings_output, re.IGNORECASE):
                    findings.append(
                        {
                            "type": "anti_analysis",
                            "severity": "medium",
                            "description": f"检测到对分析工具的引用: {dbg_str}",
                            "details": f"程序中包含对分析工具 '{dbg_str}' 的引用，可能用于检测或规避分析",
                        }
                    )

    except Exception as e:
        logger.error(f"检测反分析技术时出错: {e!s}")

    return findings


def detect_system_calls(file_path: str) -> List[Dict[str, Any]]:
    """检测可疑系统调用

    Args:
        file_path: ELF 文件路径

    Returns:
        可疑系统调用检测结果列表
    """
    findings = []

    try:
        # 使用 objdump 获取反汇编
        objdump_path = "objdump"
        cmd_result = subprocess.run(
            [objdump_path, "-d", file_path], capture_output=True, text=True, check=False
        )

        if cmd_result.returncode != 0:
            # 尝试 readelf 获取符号表
            readelf_cmd = subprocess.run(
                ["readelf", "-s", file_path], capture_output=True, text=True, check=False
            )

            if readelf_cmd.returncode != 0:
                logger.error("无法获取系统调用信息")
                return []

            output = readelf_cmd.stdout
        else:
            output = cmd_result.stdout

        # 检查符号表中的系统调用
        for syscall, info in SUSPICIOUS_SYSCALLS.items():
            # 检查系统调用名称
            if re.search(rf"\b{syscall}\b", output, re.IGNORECASE):
                findings.append(
                    {
                        "type": "suspicious_syscall",
                        "severity": info["severity"],
                        "description": f"可疑系统调用: {syscall} - {info['description']}",
                        "details": info["details"],
                    }
                )

        # 使用 strings 命令获取字符串
        strings_cmd = subprocess.run(
            ["strings", "-a", file_path], capture_output=True, text=True, check=False
        )

        if strings_cmd.returncode == 0:
            strings_output = strings_cmd.stdout

            # 检查字符串中的可疑模式
            for pattern_info in SUSPICIOUS_PATTERNS:
                pattern = pattern_info["pattern"]
                if re.search(pattern, strings_output):
                    findings.append(
                        {
                            "type": "suspicious_string",
                            "severity": pattern_info["severity"],
                            "description": pattern_info["description"],
                            "details": pattern_info["details"],
                        }
                    )

    except Exception as e:
        logger.error(f"检测系统调用时出错: {e!s}")

    return findings


def enhance_elf_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强 ELF 文件分析，检测可疑行为

    Args:
        file_path: ELF 文件路径

    Returns:
        行为分析结果列表
    """
    findings = []

    # 检测反分析技术
    findings.extend(detect_anti_analysis(file_path))

    # 检测可疑系统调用
    findings.extend(detect_system_calls(file_path))

    return findings


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print(f"用法: {sys.argv[0]} <elf_file>")
        sys.exit(1)

    results = enhance_elf_analysis(sys.argv[1])
    print(json.dumps(results, indent=2, ensure_ascii=False))
