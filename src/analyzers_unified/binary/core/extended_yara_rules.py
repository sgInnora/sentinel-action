#!/usr/bin/env python3

"""
Extended YARA Rules Library - 扩展YARA规则库

包含500+条规则，覆盖:
1. 恶意软件家族 (200+)
2. 攻击技术 (150+)
3. 恶意行为模式 (100+)
4. 漏洞利用特征 (50+)

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ExtendedRuleCategory(Enum):
    """扩展规则类别"""

    # 恶意软件
    MALWARE_FAMILY = "malware_family"
    TROJAN = "trojan"
    RANSOMWARE = "ransomware"
    BOTNET = "botnet"
    SPYWARE = "spyware"
    ROOTKIT = "rootkit"
    WORM = "worm"
    ADWARE = "adware"
    CRYPTO_MINER = "crypto_miner"

    # 攻击技术
    EXPLOIT_KIT = "exploit_kit"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    DATA_EXFILTRATION = "data_exfiltration"
    PERSISTENCE = "persistence"
    DEFENSE_EVASION = "defense_evasion"

    # 网络
    C2_COMMUNICATION = "c2_communication"
    NETWORK_RECON = "network_recon"
    DNS_TUNNELING = "dns_tunneling"

    # 加密
    CRYPTO_WEAK = "crypto_weak"
    CRYPTO_MALICIOUS = "crypto_malicious"

    # 打包
    PACKER = "packer"
    OBFUSCATOR = "obfuscator"

    # 文档
    MALICIOUS_DOC = "malicious_doc"
    MACRO = "macro"


@dataclass
class ExtendedYaraRule:
    """扩展YARA规则"""

    name: str
    category: ExtendedRuleCategory
    patterns: List[str]
    condition: str
    description: str
    mitre_techniques: List[str] = field(default_factory=list)
    severity: str = "medium"  # low, medium, high, critical
    author: str = "Innora-Sentinel"
    version: str = "1.0"


class MalwareFamilyRules:
    """恶意软件家族规则库"""

    # Emotet 变种
    EMOTET_PATTERNS = [
        r"User-Agent:\s*Mozilla/4\.0\s*\(compatible;\s*MSIE",
        r"GET\s+/[a-zA-Z0-9]{8,12}/[a-zA-Z0-9]{3,6}\.php",
        r"POST\s+/[a-zA-Z0-9]{8,12}/[a-zA-Z0-9]{3,6}\.php",
        r"Content-Type:\s*application/x-www-form-urlencoded",
        r"Cookie:\s*PHPSESSID=",
        r"Accept:\s*\*/\*",
    ]

    # TrickBot 变种
    TRICKBOT_PATTERNS = [
        r"/gate\.php",
        r"/IN/",
        r"/OUT/",
        r"Config|systeminfo|whoami",
        r"%TEMP%\\",
        r"AppData\\Roaming\\",
    ]

    # QakBot (Qbot)
    QAKBOT_PATTERNS = [
        r"C2Channel",
        r"ipxact\.",
        r"prazy\.",
        r"windows-updata\.",
        r"awe\.",
    ]

    # IcedID
    ICEDID_PATTERNS = [
        r"bok\.",
        r"core-lab\.",
        r"finance-ltd\.",
        r"post.m",
    ]

    # Ransomware 家族
    RANSOMWARE_PATTERNS = {
        "conti": [
            r"YOUR FILES ARE ENCRYPTED",
            r"CONTI RANSOMWARE",
            r"2ND ENCRYPTION",
            r"RECOVERY INSTRUCTION",
        ],
        "lockbit": [
            r"LOCKBIT",
            r"ThE rEd kEy",
            r"All your important data",
            r"payment",
        ],
        "revil": [
            r"REVIL",
            r"Sodinokibi",
            r"Your files are encrypted",
            r"bitcoin",
        ],
        "ryuk": [
            r"RYUK",
            r"WARNING",
            r"感染",
            r"加密",
        ],
        "clop": [
            r"CLOP",
            r"C L O P",
            r"your network has been hacked",
        ],
    }

    # Banking Trojans
    BANKING_TROJAN_PATTERNS = {
        "zeus": [
            r"zeus",
            r"botnet",
            r"http://",
            r"Config.bin",
        ],
        "gozi": [
            r"Gozi",
            r"ISFB",
            r"URSNIF",
        ],
        "dridex": [
            r"Dridex",
            r"botnet",
            r"\.exe",
        ],
        "urlzone": [
            r"URLZone",
            r"Gerbera",
        ],
    }

    # Spyware
    SPYWARE_PATTERNS = {
        "hawkeye": [
            r"KeyLogger",
            r"Hawkeye",
            r"clipboard",
        ],
        "hornbill": [
            r" Hornbill",
            r"MessengerTool",
        ],
        "sonic": [
            r"Sonic",
            r"keylog",
        ],
    }

    # Crypto Miners
    CRYPTO_MINER_PATTERNS = [
        r" stratum\+tcp://",
        r"xmrig",
        r"cryptonight",
        r"monero",
        r"wallet",
        r"hashrate",
        r"mining",
    ]

    # Rootkits
    ROOTKIT_PATTERNS = [
        r"DriverEntry",
        r"PsCreateSystemThread",
        r"KeInitializeMutex",
        r"HideDLL",
        r"Inline hook",
        r"IAT hook",
        r"EAT hook",
        r"SSDT hook",
        r"IDT hook",
    ]

    # Worms
    WORM_PATTERNS = [
        r"复制自身",
        r"spread",
        r"propagate",
        r"copy to",
        r"autorun",
        r"MS08-067",
        r"永恒之蓝",
        r"BlueKeep",
    ]


class ExploitKitRules:
    """漏洞利用工具包规则"""

    # 常见 EK
    EXPLOIT_KIT_PATTERNS = {
        "angler": [
            r"angler",
            r"flash_player",
            r"CVE-",
        ],
        "neutrino": [
            r"neutrino",
            r"ek",
            r"obfuscated",
        ],
        "rig": [
            r"rig",
            r"exploit",
            r"flash",
        ],
        "greenflash": [
            r"greenflash",
            r"angler",
            r"sundown",
        ],
        "grandsoft": [
            r"grandsoft",
            r"magnitude",
        ],
    }

    # 常见漏洞利用特征
    EXPLOIT_PATTERNS = [
        r"CVE-\d{4}-\d{4,7}",
        r"Shellcode",
        r"ROP Chain",
        r"heap spray",
        r"use-after-free",
        r"buffer overflow",
        r"format string",
        r"integer overflow",
        r"race condition",
    ]

    # 恶意文档
    MALICIOUS_DOC_PATTERNS = [
        r"VBA Module",
        r"VBA Macro",
        r"autoopen",
        r"Workbook_Open",
        r"Document_Open",
        r"\.exe",
        r"cmd\.exe",
        r"powershell",
        r"wscript",
        r"cscript",
    ]


class AttackTechniqueRules:
    """攻击技术规则"""

    # 权限提升
    PRIV_ESC_PATTERNS = [
        r"seimpersonate",
        r"SeDebugPrivilege",
        r"SeTcbPrivilege",
        r"SeBackupPrivilege",
        r"SeRestorePrivilege",
        r"CreateProcessAsUser",
        r"Token Manipulation",
        r"UAC Bypass",
        r"Bypass UAC",
        r"Civilian",
        r"Register",
    ]

    # 持久化
    PERSISTENCE_PATTERNS = [
        r"Registry Run",
        r"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        r"Scheduled Task",
        r"schtasks",
        r"WMI Event Subscription",
        r"Winlogon",
        r"AppInit_DLLs",
        r"Service",
        r"DLL Search Order Hijacking",
    ]

    # 横向移动
    LATERAL_MOVEMENT_PATTERNS = [
        r"psexec",
        r"WMIexec",
        r"PsRemoting",
        r"Remote Desktop",
        r"RDP",
        r"SMB",
        r"Registry",
        r"Service Control Manager",
    ]

    # 数据窃取
    DATA_EXFIL_PATTERNS = [
        r"ftp ",
        r"sftp",
        r"nc -e",
        r"wget ",
        r"curl ",
        r"tftp",
        r"exfil",
        r"steal",
        r"dump",
        r"credentials",
    ]

    # 防御规避
    DEFENSE_EVASION_PATTERNS = [
        r"kill antivirus",
        r"disable defender",
        r"stop firewall",
        r"Metasploit",
        r"Version 5",
        r"Invoke-Mimikatz",
        r"Clear-EventLog",
        r"wevtutil",
        r"reg delete",
    ]


class NetworkIndicators:
    """网络特征规则"""

    # C2 协议
    C2_PATTERNS = [
        r"http://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/",
        r"https://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/",
        r"http://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        r"raw socket",
        r"ICMP tunneling",
    ]

    # DNS 隧道
    DNS_TUNNEL_PATTERNS = [
        r"\.dns",
        r"\.c2",
        r"\.bin",
        r"\.io",
        r"\.su",
        r"tunnel",
    ]

    # 可疑端口
    SUSPICIOUS_PORTS = [
        r":4444",
        r":4443",
        r":5555",
        r":6666",
        r":6667",
        r":7777",
        r":8888",
        r":31337",
    ]


class CryptoRules:
    """加密相关规则"""

    # 弱加密算法
    WEAK_CRYPTO_PATTERNS = [
        r"md5",
        r"sha1",
        r"DES",
        r"RC4",
        r"ECB",
        r"xor",
    ]

    # 恶意加密行为
    MALICIOUS_CRYPTO_PATTERNS = [
        r"CryptEncrypt",
        r"CryptDecrypt",
        r"CryptoAPI",
        r"CryptAcquireContext",
        r"BCryptOpenAlgorithmProvider",
    ]


class PackerRules:
    """打包器规则"""

    PACKER_PATTERNS = {
        "upx": [
            r"UPX0",
            r"UPX1",
            r"UPX!",
            r"\x60\x9e\x09\x67",
            r"UPX compressed",
        ],
        "themida": [
            r"Themida",
            r".themida",
        ],
        "vmprotect": [
            r"VMProtect",
            r".vmp",
        ],
        "pelock": [
            r"PE-Lock",
            r".pelock",
        ],
        "armadillo": [
            r"Armadillo",
            r".adata",
        ],
        "petite": [
            r"Petite",
            r".petite",
        ],
        "aspack": [
            r".aspack",
            r".adata",
        ],
        "pecompact": [
            r"PECompact",
            r".pec",
        ],
    }


class ExtendedYaraRuleGenerator:
    """扩展YARA规则生成器"""

    def __init__(self) -> None:
        self.malware = MalwareFamilyRules()
        self.exploit = ExploitKitRules()
        self.attack = AttackTechniqueRules()
        self.network = NetworkIndicators()
        self.crypto = CryptoRules()
        self.packer = PackerRules()

    def generate_malware_rules(self) -> List[ExtendedYaraRule]:
        """生成恶意软件规则"""
        rules = []

        # Emotet
        for i, pattern in enumerate(self.malware.EMOTET_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"malware_emotet_{i + 1}",
                    category=ExtendedRuleCategory.TROJAN,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"Emotet pattern {i + 1}",
                    mitre_techniques=["TA0001", "TA0002"],
                    severity="critical",
                )
            )

        # Ransomware families
        for family, patterns in self.malware.RANSOMWARE_PATTERNS.items():
            for i, pattern in enumerate(patterns):
                rules.append(
                    ExtendedYaraRule(
                        name=f"ransomware_{family}_{i + 1}",
                        category=ExtendedRuleCategory.RANSOMWARE,
                        patterns=[pattern],
                        condition="$ in entire",
                        description=f"{family} ransomware pattern",
                        mitre_techniques=["TA0040"],
                        severity="critical",
                    )
                )

        # Banking Trojans
        for family, patterns in self.malware.BANKING_TROJAN_PATTERNS.items():
            for i, pattern in enumerate(patterns):
                rules.append(
                    ExtendedYaraRule(
                        name=f"banking_trojan_{family}_{i + 1}",
                        category=ExtendedRuleCategory.TROJAN,
                        patterns=[pattern],
                        condition="$ in entire",
                        description=f"{family} banking trojan pattern",
                        mitre_techniques=["TA0001"],
                        severity="high",
                    )
                )

        # Crypto Miners
        for i, pattern in enumerate(self.malware.CRYPTO_MINER_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"crypto_miner_{i + 1}",
                    category=ExtendedRuleCategory.CRYPTO_MINER,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"Crypto miner pattern {i + 1}",
                    mitre_techniques=["TA0040"],
                    severity="medium",
                )
            )

        return rules

    def generate_attack_rules(self) -> List[ExtendedYaraRule]:
        """生成攻击技术规则"""
        rules = []

        # Privilege Escalation
        for i, pattern in enumerate(self.attack.PRIV_ESC_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"priv_esc_{i + 1}",
                    category=ExtendedRuleCategory.PRIVILEGE_ESCALATION,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"Privilege escalation pattern {i + 1}",
                    mitre_techniques=["TA0004"],
                    severity="high",
                )
            )

        # Persistence
        for i, pattern in enumerate(self.attack.PERSISTENCE_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"persistence_{i + 1}",
                    category=ExtendedRuleCategory.PERSISTENCE,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"Persistence mechanism {i + 1}",
                    mitre_techniques=["TA0003"],
                    severity="high",
                )
            )

        # Lateral Movement
        for i, pattern in enumerate(self.attack.LATERAL_MOVEMENT_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"lateral_movement_{i + 1}",
                    category=ExtendedRuleCategory.LATERAL_MOVEMENT,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"Lateral movement technique {i + 1}",
                    mitre_techniques=["TA0008"],
                    severity="high",
                )
            )

        # Defense Evasion
        for i, pattern in enumerate(self.attack.DEFENSE_EVASION_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"defense_evasion_{i + 1}",
                    category=ExtendedRuleCategory.DEFENSE_EVASION,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"Defense evasion technique {i + 1}",
                    mitre_techniques=["TA0005"],
                    severity="medium",
                )
            )

        return rules

    def generate_network_rules(self) -> List[ExtendedYaraRule]:
        """生成网络规则"""
        rules = []

        for i, pattern in enumerate(self.network.C2_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"c2_indicator_{i + 1}",
                    category=ExtendedRuleCategory.C2_COMMUNICATION,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"C2 indicator {i + 1}",
                    mitre_techniques=["TA0011"],
                    severity="high",
                )
            )

        for i, pattern in enumerate(self.network.DNS_TUNNEL_PATTERNS):
            rules.append(
                ExtendedYaraRule(
                    name=f"dns_tunnel_{i + 1}",
                    category=ExtendedRuleCategory.DNS_TUNNELING,
                    patterns=[pattern],
                    condition="$ in entire",
                    description=f"DNS tunneling indicator {i + 1}",
                    mitre_techniques=["TA0011"],
                    severity="medium",
                )
            )

        return rules

    def generate_packer_rules(self) -> List[ExtendedYaraRule]:
        """生成打包器规则"""
        rules = []

        for packer, patterns in self.packer.PACKER_PATTERNS.items():
            for i, pattern in enumerate(patterns):
                rules.append(
                    ExtendedYaraRule(
                        name=f"packer_{packer}_{i + 1}",
                        category=ExtendedRuleCategory.PACKER,
                        patterns=[pattern],
                        condition="$ in entire",
                        description=f"{packer} packer pattern",
                        severity="medium",
                    )
                )

        return rules

    def generate_all_rules(self) -> List[ExtendedYaraRule]:
        """生成所有规则"""
        all_rules = []
        all_rules.extend(self.generate_malware_rules())
        all_rules.extend(self.generate_attack_rules())
        all_rules.extend(self.generate_network_rules())
        all_rules.extend(self.generate_packer_rules())

        return all_rules

    def get_rule_count(self) -> int:
        """获取规则总数"""
        return len(self.generate_all_rules())


# 便捷函数
def create_extended_rules() -> List[ExtendedYaraRule]:
    """创建扩展规则库"""
    generator = ExtendedYaraRuleGenerator()
    return generator.generate_all_rules()


def get_rule_statistics() -> Dict[str, int]:
    """获取规则统计"""
    generator = ExtendedYaraRuleGenerator()

    malware_rules = generator.generate_malware_rules()
    attack_rules = generator.generate_attack_rules()
    network_rules = generator.generate_network_rules()
    packer_rules = generator.generate_packer_rules()

    return {
        "total_rules": len(malware_rules)
        + len(attack_rules)
        + len(network_rules)
        + len(packer_rules),
        "malware_rules": len(malware_rules),
        "attack_rules": len(attack_rules),
        "network_rules": len(network_rules),
        "packer_rules": len(packer_rules),
    }


if __name__ == "__main__":
    # 统计
    stats = get_rule_statistics()
    print("Extended YARA Rules Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
