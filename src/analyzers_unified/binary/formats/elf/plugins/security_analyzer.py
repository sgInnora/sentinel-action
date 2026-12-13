#!/usr/bin/env python3
"""
ELF 安全分析插件

此插件分析 ELF 二进制文件的安全特性和潜在的安全问题，包括:
- 安全机制检测 (NX, PIE, RELRO 等)
- 危险功能识别
- 安全缺陷检测
- 恶意代码模式检测
"""

import logging
import os
import re
import subprocess
from typing import Any, Dict, List


# 设置日志
logger = logging.getLogger("binary_analysis.elf.security_analyzer")

# 定义危险函数列表
DANGEROUS_FUNCTIONS = [
    # 内存不安全函数
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "scanf",
    "fscanf",
    "vsprintf",
    "memcpy",
    "memmove",
    "bcopy",
    "strncat",
    "strncpy",
    "stpcpy",
    "stpncpy",
    # 格式化字符串函数
    "printf",
    "snprintf",
    "vprintf",
    "vsnprintf",
    "fprintf",
    "vfprintf",
    # 命令执行函数
    "system",
    "popen",
    "execl",
    "execlp",
    "execle",
    "execv",
    "execvp",
    "execvpe",
    # 权限相关函数
    "setuid",
    "setgid",
    "seteuid",
    "setegid",
    "setreuid",
    "setregid",
    # 文件操作函数
    "mktemp",
    "tmpnam",
    "tempnam",
    "fopen",
    "open",
    "chmod",
    "chown",
    # 其他危险函数
    "alloca",
    "mallopt",
    "pthread_mutex_init",
    "malloc_trim",
]

# 定义安全特性检查项
SECURITY_CHECKS = {
    "nx": {
        "name": "NX (不可执行栈)",
        "description": "NX 防止栈中的代码被执行，有助于防止缓冲区溢出攻击",
        "missing_severity": "high",
    },
    "pie": {
        "name": "PIE (位置无关可执行文件)",
        "description": "PIE 使可执行文件在加载时可放置在随机地址，增加利用难度",
        "missing_severity": "medium",
    },
    "stack_canary": {
        "name": "栈保护 (Stack Canary)",
        "description": "栈保护通过添加金丝雀值检测栈溢出，防止返回地址被覆盖",
        "missing_severity": "high",
    },
    "relro": {
        "name": "RELRO (重定位只读)",
        "description": "RELRO 保护GOT表不被覆盖，防止重定位表攻击",
        "partial_severity": "low",
        "missing_severity": "medium",
    },
    "fortify_source": {
        "name": "FORTIFY_SOURCE",
        "description": "FORTIFY_SOURCE 为常见函数提供额外的安全检查",
        "missing_severity": "low",
    },
}


def get_readelf_path() -> str:
    """查找 readelf 工具的路径

    Returns:
        readelf 工具的路径
    """
    # 常见的 readelf 路径
    common_paths = [
        "/usr/bin/readelf",
        "/usr/local/bin/readelf",
        "/opt/homebrew/bin/readelf",
        "/opt/homebrew/opt/binutils/bin/readelf",
    ]

    for path in common_paths:
        if os.path.exists(path):
            return path

    # 尝试使用 which 命令查找
    try:
        result = subprocess.run(["which", "readelf"], capture_output=True, text=True, check=False)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except Exception:
        pass

    # 默认返回命令名，依赖 PATH
    return "readelf"


def check_dangerous_functions(file_path: str) -> List[Dict[str, Any]]:
    """检查 ELF 文件中使用的危险函数

    Args:
        file_path: ELF 文件路径

    Returns:
        发现的危险函数列表
    """
    findings = []

    try:
        # 使用 objdump 获取符号表信息
        objdump_path = "objdump"  # 假设在 PATH 中可用
        cmd_result = subprocess.run(
            [objdump_path, "-T", file_path], capture_output=True, text=True, check=False
        )

        if cmd_result.returncode != 0:
            logger.error(f"运行 objdump 命令出错: {cmd_result.stderr}")
            return []

        output = cmd_result.stdout

        # 对于每个危险函数，检查是否在符号表中
        for func in DANGEROUS_FUNCTIONS:
            if re.search(rf"\b{func}\b", output):
                severity = "medium" if func in ["strcpy", "strcat", "gets", "system"] else "low"

                findings.append(
                    {
                        "type": "dangerous_function",
                        "severity": severity,
                        "description": f"检测到危险函数: {func}",
                        "details": f"函数 '{func}' 可能存在安全风险，建议使用更安全的替代函数。",
                    }
                )

    except Exception as e:
        logger.error(f"检查危险函数时出错: {e!s}")

    return findings


def check_security_features(file_path: str) -> List[Dict[str, Any]]:
    """检查 ELF 文件的安全特性配置

    Args:
        file_path: ELF 文件路径

    Returns:
        安全配置检查结果列表
    """
    findings = []
    readelf_path = get_readelf_path()

    try:
        # 运行 readelf 命令获取 ELF 信息
        readelf_cmd = subprocess.run(
            [readelf_path, "-l", "-d", "-s", file_path], capture_output=True, text=True, check=False
        )

        if readelf_cmd.returncode != 0:
            logger.error(f"运行 readelf 命令出错: {readelf_cmd.stderr}")
            return []

        output = readelf_cmd.stdout

        # 检查 NX
        nx_enabled = False
        if "GNU_STACK" in output:
            stack_flags_match = re.search(
                r"GNU_STACK\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(.W.)$", output, re.MULTILINE
            )
            if stack_flags_match:
                stack_flags = stack_flags_match.group(1)
                nx_enabled = "E" not in stack_flags

        if not nx_enabled:
            findings.append(
                {
                    "type": "missing_security_feature",
                    "severity": SECURITY_CHECKS["nx"]["missing_severity"],
                    "description": f"缺少安全特性: {SECURITY_CHECKS['nx']['name']}",
                    "details": SECURITY_CHECKS["nx"]["description"],
                }
            )

        # 检查 PIE
        pie_enabled = False
        if "Type:" in output:
            type_match = re.search(r"Type:\s+DYN", output)
            if type_match and "[Requesting program interpreter:" in output:
                pie_enabled = True

        if not pie_enabled:
            findings.append(
                {
                    "type": "missing_security_feature",
                    "severity": SECURITY_CHECKS["pie"]["missing_severity"],
                    "description": f"缺少安全特性: {SECURITY_CHECKS['pie']['name']}",
                    "details": SECURITY_CHECKS["pie"]["description"],
                }
            )

        # 检查栈保护
        canary_enabled = "__stack_chk_fail" in output

        if not canary_enabled:
            findings.append(
                {
                    "type": "missing_security_feature",
                    "severity": SECURITY_CHECKS["stack_canary"]["missing_severity"],
                    "description": f"缺少安全特性: {SECURITY_CHECKS['stack_canary']['name']}",
                    "details": SECURITY_CHECKS["stack_canary"]["description"],
                }
            )

        # 检查 RELRO
        full_relro = "BIND_NOW" in output
        partial_relro = "GNU_RELRO" in output

        if not full_relro and not partial_relro:
            findings.append(
                {
                    "type": "missing_security_feature",
                    "severity": SECURITY_CHECKS["relro"]["missing_severity"],
                    "description": f"缺少安全特性: {SECURITY_CHECKS['relro']['name']}",
                    "details": SECURITY_CHECKS["relro"]["description"],
                }
            )
        elif not full_relro and partial_relro:
            findings.append(
                {
                    "type": "partial_security_feature",
                    "severity": SECURITY_CHECKS["relro"]["partial_severity"],
                    "description": f"部分安全特性: {SECURITY_CHECKS['relro']['name']} (部分 RELRO)",
                    "details": f"{SECURITY_CHECKS['relro']['description']}。建议启用完全 RELRO。",
                }
            )

        # 检查 FORTIFY_SOURCE
        fortify_enabled = "__" in output and "_chk" in output

        if not fortify_enabled:
            findings.append(
                {
                    "type": "missing_security_feature",
                    "severity": SECURITY_CHECKS["fortify_source"]["missing_severity"],
                    "description": f"缺少安全特性: {SECURITY_CHECKS['fortify_source']['name']}",
                    "details": SECURITY_CHECKS["fortify_source"]["description"],
                }
            )

    except Exception as e:
        logger.error(f"检查安全特性时出错: {e!s}")

    return findings


def check_insecure_permissions(file_path: str) -> List[Dict[str, Any]]:
    """检查 ELF 文件的权限设置

    Args:
        file_path: ELF 文件路径

    Returns:
        权限问题检查结果列表
    """
    findings = []

    try:
        # 获取文件权限
        file_perms = os.stat(file_path).st_mode

        # 检查是否设置了 setuid 或 setgid 位
        is_setuid = bool(file_perms & 0o4000)
        is_setgid = bool(file_perms & 0o2000)
        is_world_writable = bool(file_perms & 0o0002)

        if is_setuid:
            findings.append(
                {
                    "type": "insecure_permission",
                    "severity": "high",
                    "description": "检测到 setuid 位",
                    "details": "此二进制文件设置了 setuid 位，这可能允许以提升的权限执行。如非必要，请移除此权限。",
                }
            )

        if is_setgid:
            findings.append(
                {
                    "type": "insecure_permission",
                    "severity": "medium",
                    "description": "检测到 setgid 位",
                    "details": "此二进制文件设置了 setgid 位，这可能允许以提升的组权限执行。如非必要，请移除此权限。",
                }
            )

        if is_world_writable:
            findings.append(
                {
                    "type": "insecure_permission",
                    "severity": "critical",
                    "description": "文件对所有用户可写",
                    "details": "此二进制文件对所有用户可写，这是一个严重的安全风险。请修改文件权限。",
                }
            )

    except Exception as e:
        logger.error(f"检查文件权限时出错: {e!s}")

    return findings


def enhance_elf_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强 ELF 文件分析，提供安全评估

    Args:
        file_path: ELF 文件路径

    Returns:
        安全分析结果列表
    """
    findings = []

    # 检查安全特性
    findings.extend(check_security_features(file_path))

    # 检查危险函数
    findings.extend(check_dangerous_functions(file_path))

    # 检查不安全的权限
    findings.extend(check_insecure_permissions(file_path))

    return findings


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print(f"用法: {sys.argv[0]} <elf_file>")
        sys.exit(1)

    results = enhance_elf_analysis(sys.argv[1])
    print(json.dumps(results, indent=2, ensure_ascii=False))
