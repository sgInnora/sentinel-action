#!/usr/bin/env python3

"""
威胁检测公共类型定义

此模块定义威胁检测相关的公共枚举类型，供其他模块导入使用，
避免循环导入问题。

作者: Claude
日期: 2025-04-12
"""

from enum import Enum, auto


class ThreatType(Enum):
    """威胁类型枚举"""

    # 通用威胁类型
    UNKNOWN = auto()  # 未知威胁
    MALWARE = auto()  # 恶意软件
    CODE_INJECTION = auto()  # 代码注入
    INFORMATION_THEFT = auto()  # 信息窃取
    PRIVILEGE_ESCALATION = auto()  # 权限提升
    ANTI_ANALYSIS = auto()  # 反分析技术
    VULNERABILITY = auto()  # 漏洞
    SUSPICIOUS_BEHAVIOR = auto()  # 可疑行为
    OBFUSCATION = auto()  # 混淆技术
    BACKDOOR = auto()  # 后门
    PACKER = auto()  # 壳或加密器
    ROOTKIT = auto()  # Rootkit技术
    KEYLOGGER = auto()  # 键盘记录器
    CRYPTOMINER = auto()  # 加密货币挖矿
    RANSOMWARE = auto()  # 勒索软件
    SPYWARE = auto()  # 间谍软件
    ADWARE = auto()  # 广告软件
    NETWORK_ATTACK = auto()  # 网络攻击

    # PE (Windows) 特定威胁类型
    DLL_INJECTION = auto()  # DLL注入 (MITRE T1055.001)
    PROCESS_INJECTION = auto()  # 进程注入 (MITRE T1055)
    PROCESS_HOLLOWING = auto()  # 进程镂空 (MITRE T1055.012)
    APC_INJECTION = auto()  # APC注入 (MITRE T1055.004)
    REGISTRY_PERSISTENCE = auto()  # 注册表持久化 (MITRE T1547)
    COM_HIJACKING = auto()  # COM劫持 (MITRE T1546.015)
    TOKEN_MANIPULATION = auto()  # 令牌操纵 (MITRE T1134)
    CREDENTIAL_THEFT = auto()  # 凭据窃取 (MITRE T1003)
    DROPPER = auto()  # 下载器/投放器

    # Mach-O (macOS/iOS) 特定威胁类型
    DYLIB_INJECTION = auto()  # Dylib注入 (MITRE T1055.001)
    ENTITLEMENT_ABUSE = auto()  # 权限滥用
    GATEKEEPER_BYPASS = auto()  # Gatekeeper绕过
    KEYCHAIN_ACCESS = auto()  # 钥匙串访问
    PROVISIONING_ABUSE = auto()  # 描述文件滥用

    # ELF (Linux/Android) 特定威胁类型
    GOT_HIJACKING = auto()  # GOT劫持
    PLT_HOOKING = auto()  # PLT挂钩
    LD_PRELOAD_ABUSE = auto()  # LD_PRELOAD滥用 (MITRE T1574.006)
    ELF_INJECTION = auto()  # ELF注入
    SYMBOL_OBFUSCATION = auto()  # 符号混淆


class ThreatSeverity(Enum):
    """威胁严重性枚举"""

    INFO = auto()  # 信息级别
    LOW = auto()  # 低风险
    MEDIUM = auto()  # 中等风险
    HIGH = auto()  # 高风险
    CRITICAL = auto()  # 严重风险


# MITRE ATT&CK 映射字典
THREAT_TYPE_TO_MITRE: dict[ThreatType, tuple[str, str]] = {
    # 通用威胁类型映射
    ThreatType.CODE_INJECTION: ("T1055", "Process Injection"),
    ThreatType.PRIVILEGE_ESCALATION: ("T1068", "Exploitation for Privilege Escalation"),
    ThreatType.ANTI_ANALYSIS: ("T1027", "Obfuscated Files or Information"),
    ThreatType.BACKDOOR: ("T1578", "Modify Cloud Compute Infrastructure"),
    ThreatType.PACKER: ("T1027.002", "Software Packing"),
    ThreatType.ROOTKIT: ("T1014", "Rootkit"),
    ThreatType.KEYLOGGER: ("T1056", "Input Capture"),
    ThreatType.RANSOMWARE: ("T1486", "Data Encrypted for Impact"),
    ThreatType.NETWORK_ATTACK: ("T1071", "Application Layer Protocol"),
    # PE (Windows) 特定映射
    ThreatType.DLL_INJECTION: ("T1055.001", "DLL Injection"),
    ThreatType.PROCESS_INJECTION: ("T1055", "Process Injection"),
    ThreatType.PROCESS_HOLLOWING: ("T1055.012", "Process Hollowing"),
    ThreatType.APC_INJECTION: ("T1055.004", "Asynchronous Procedure Call"),
    ThreatType.REGISTRY_PERSISTENCE: ("T1547", "Boot or Logon Autostart Execution"),
    ThreatType.COM_HIJACKING: ("T1546.015", "Component Object Model Hijacking"),
    ThreatType.TOKEN_MANIPULATION: ("T1134", "Access Token Manipulation"),
    ThreatType.CREDENTIAL_THEFT: ("T1003", "OS Credential Dumping"),
    # Mach-O (macOS/iOS) 特定映射
    ThreatType.DYLIB_INJECTION: ("T1055.001", "DLL Injection"),
    ThreatType.KEYCHAIN_ACCESS: ("T1555.001", "Keychain"),
    # ELF (Linux/Android) 特定映射
    ThreatType.LD_PRELOAD_ABUSE: ("T1574.006", "Dynamic Linker Hijacking"),
}


def get_mitre_mapping(threat_type: ThreatType) -> tuple[str, str] | None:
    """获取威胁类型对应的MITRE ATT&CK映射。

    Args:
        threat_type: 威胁类型枚举值

    Returns:
        (MITRE ID, MITRE Name) 元组，如果无映射则返回None
    """
    return THREAT_TYPE_TO_MITRE.get(threat_type)
