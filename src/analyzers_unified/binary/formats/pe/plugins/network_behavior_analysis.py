#!/usr/bin/env python3
"""
网络行为分析插件 (network_behavior_analysis)

用于检测PE文件中的网络通信特征，如命令控制服务器地址、域名和网络通信模式。
特别关注.onion域名、硬编码IP地址、网络通信协议等。
可作为pecompare_simple.py的插件使用，增强其基础分析能力。
"""

import ipaddress
import logging
import re
import socket
from typing import Any, Dict, List, Optional, Set, Tuple

import pefile


logger = logging.getLogger("network_behavior_analysis")


class NetworkBehaviorAnalyzer:
    """检测PE文件中的网络通信特征"""

    # IP地址正则表达式模式
    IP_PATTERN = r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"

    # URL正则表达式模式
    URL_PATTERN = (
        r"\b(?:https?|ftp|file|tor|onion)://[-A-Za-z0-9+&@#/%?=~_|!:,.;]*[-A-Za-z0-9+&@#/%=~_|]"
    )

    # 域名正则表达式模式
    DOMAIN_PATTERN = r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}\b"

    # .onion域名正则表达式模式
    ONION_DOMAIN_PATTERN = r"\b[a-zA-Z0-9]{16,56}\.onion\b"

    # 邮箱地址正则表达式模式
    EMAIL_PATTERN = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"

    # 网络相关API
    NETWORK_APIS = [
        # Socket APIs
        "socket",
        "bind",
        "listen",
        "accept",
        "connect",
        "send",
        "recv",
        "sendto",
        "recvfrom",
        "WSAStartup",
        "WSASocket",
        "WSAConnect",
        # HTTP/HTTPS APIs
        "InternetOpen",
        "InternetConnect",
        "HttpOpenRequest",
        "HttpSendRequest",
        "InternetReadFile",
        "WinHttpOpen",
        "WinHttpConnect",
        "WinHttpOpenRequest",
        "WinHttpSendRequest",
        "WinHttpReadData",
        # FTP APIs
        "FtpOpenFile",
        "FtpGetFile",
        "FtpPutFile",
        # URL APIs
        "URLDownloadToFile",
        "URLDownloadToCacheFile",
        # DNS APIs
        "gethostbyname",
        "getaddrinfo",
        "DnsQuery",
        # Raw IP/ICMP APIs
        "IcmpCreateFile",
        "IcmpSendEcho",
    ]

    # 已知的C2框架特征
    C2_FRAMEWORKS = {
        "Cobalt Strike": [
            "beacon.dll",
            "beacon.exe",
            "/c2/",
            "cobaltstrike",
            "stage.dll",
            "payload.dll",
            "spawnto",
        ],
        "Metasploit": [
            "meterpreter",
            "metasploit",
            "msgrpc",
            "reverse_tcp",
            "reverse_http",
            "bind_tcp",
        ],
        "Empire": ["empire", "EmPyre", "powershell/code_execution", "stager/launcher"],
        "PoshC2": ["poshc2", "posh.py", "Invoke-PSRemoting"],
        "Covenant": ["covenant", "GruntHTTP", "GruntSMB", "ExecuteStager"],
    }

    # 网络协议字符串
    PROTOCOL_STRINGS = [
        "http://",
        "https://",
        "ftp://",
        "ftps://",
        "sftp://",
        "ssh://",
        "telnet://",
        "smtp://",
        "pop3://",
        "imap://",
        "tcp://",
        "udp://",
        "icmp://",
        "dns://",
        "onion://",
        "GET ",
        "POST ",
        "HTTP/1.",
        "Host:",
        "User-Agent:",
        "Content-Type:",
        "Content-Length:",
        "Authorization:",
        "SOCKSv",
        "proxy",
        "proxies",
    ]

    # 已知的终止开关域名
    KNOWN_KILLSWITCH_DOMAINS = [
        "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com",  # WannaCry
        "ifferfsodp9ifjaposdfjhgosurijfaewrwergwea.com",  # WannaCry变种
        "ayylmaotjhsstasdfasdfasdfasdfasdfasdfasdf.com",  # NotPetya
    ]

    # 已知的端口扫描相关字符串
    PORT_SCAN_STRINGS = [
        "21",
        "22",
        "23",
        "25",
        "53",
        "80",
        "110",
        "115",
        "135",
        "139",
        "143",
        "389",
        "443",
        "445",
        "1433",
        "3306",
        "3389",
        "5900",
        "SCAN",
        "scan",
        "nmap",
        "telnet",
        "ftp",
        "ssh",
    ]

    def __init__(self) -> None:
        self.findings = []
        self.ips = set()
        self.domains = set()
        self.onion_domains = set()
        self.urls = set()
        self.emails = set()

    def analyze(self, pe_file: str) -> List[Dict[str, Any]]:
        """分析PE文件中的网络通信特征"""
        try:
            pe = pefile.PE(pe_file)

            # 清空之前的发现
            self.findings = []
            self.ips = set()
            self.domains = set()
            self.onion_domains = set()
            self.urls = set()
            self.emails = set()

            # 执行各类检测
            self._extract_network_indicators(pe)
            self._check_network_apis(pe)
            self._check_c2_framework_strings(pe)
            self._check_protocol_strings(pe)
            self._analyze_network_indicators()
            self._check_port_scanning(pe)
            self._check_lateral_movement(pe)
            self._check_killswitch_domains()

            return self.findings

        except Exception as e:
            logger.error(f"分析错误: {e!s}")
            return [
                {
                    "type": "error",
                    "severity": "info",
                    "description": f"网络行为分析时发生错误: {e!s}",
                }
            ]

    def _extract_network_indicators(self, pe: pefile.PE) -> None:
        """提取网络指标如IP、域名、URL等"""
        strings = self._extract_strings(pe)

        for string in strings:
            # 提取IP地址
            ip_matches = re.findall(self.IP_PATTERN, string)
            for ip in ip_matches:
                try:
                    # 验证是否是有效IP并且不是保留IP
                    ip_obj = ipaddress.ip_address(ip)
                    if not ip_obj.is_private and not ip_obj.is_loopback:
                        self.ips.add(ip)
                except ValueError:
                    continue

            # 提取.onion域名
            onion_matches = re.findall(self.ONION_DOMAIN_PATTERN, string)
            for onion in onion_matches:
                self.onion_domains.add(onion)

            # 提取常规域名(排除已找到的.onion域名)
            domain_matches = re.findall(self.DOMAIN_PATTERN, string)
            for domain in domain_matches:
                if not domain.endswith(".onion"):
                    self.domains.add(domain)

            # 提取URL
            url_matches = re.findall(self.URL_PATTERN, string)
            for url in url_matches:
                self.urls.add(url)

            # 提取邮箱
            email_matches = re.findall(self.EMAIL_PATTERN, string)
            for email in email_matches:
                self.emails.add(email)

    def _check_network_apis(self, pe: pefile.PE) -> None:
        """检测网络相关API调用"""
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        network_api_calls = []

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode().lower()

            for imp in entry.imports:
                if not imp.name:
                    continue

                api_name = imp.name.decode()

                # 检查是否为已知的网络API
                if api_name in self.NETWORK_APIS:
                    network_api_calls.append(f"{dll_name}.{api_name}")

        # 如果发现网络API调用
        if network_api_calls:
            self.findings.append(
                {
                    "type": "network_api_usage",
                    "severity": "medium",
                    "description": "检测到网络通信API调用",
                    "details": f"程序使用以下网络相关API: {', '.join(network_api_calls)}",
                    "api_calls": network_api_calls,
                }
            )

    def _check_c2_framework_strings(self, pe: pefile.PE) -> None:
        """检查是否有已知C2框架特征"""
        strings = self._extract_strings(pe)

        for framework, indicators in self.C2_FRAMEWORKS.items():
            for string in strings:
                for indicator in indicators:
                    if indicator.lower() in string.lower():
                        self.findings.append(
                            {
                                "type": "c2_framework",
                                "severity": "high",
                                "description": f"检测到可能的{framework}命令控制框架",
                                "details": f"发现与{framework}相关的字符串: '{string[:100]}'",
                                "framework": framework,
                                "indicator": indicator,
                            }
                        )
                        break

    def _check_protocol_strings(self, pe: pefile.PE) -> None:
        """检查网络协议相关字符串"""
        strings = self._extract_strings(pe)

        protocol_matches = []
        for string in strings:
            for protocol in self.PROTOCOL_STRINGS:
                if protocol in string:
                    protocol_matches.append((protocol, string))
                    break

        if protocol_matches:
            self.findings.append(
                {
                    "type": "protocol_strings",
                    "severity": "low",
                    "description": "检测到网络协议相关字符串",
                    "details": f"发现{len(protocol_matches)}个网络协议相关字符串",
                    "protocols": [match[0] for match in protocol_matches],
                }
            )

    def _analyze_network_indicators(self) -> None:
        """分析提取的网络指标"""
        # 分析IP地址
        if self.ips:
            self.findings.append(
                {
                    "type": "hardcoded_ips",
                    "severity": "medium",
                    "description": "检测到硬编码IP地址",
                    "details": f"发现{len(self.ips)}个硬编码IP地址: {', '.join(list(self.ips)[:10])}{'...' if len(self.ips) > 10 else ''}",
                    "ips": list(self.ips),
                }
            )

        # 分析.onion域名(Tor网络)
        if self.onion_domains:
            self.findings.append(
                {
                    "type": "tor_onion_domains",
                    "severity": "high",
                    "description": "检测到Tor隐藏服务(.onion)域名",
                    "details": f"发现{len(self.onion_domains)}个.onion域名，这表明程序可能使用Tor网络进行通信: {', '.join(self.onion_domains)}",
                    "domains": list(self.onion_domains),
                }
            )

        # 分析常规域名
        if self.domains:
            self.findings.append(
                {
                    "type": "domains",
                    "severity": "medium",
                    "description": "检测到硬编码域名",
                    "details": f"发现{len(self.domains)}个域名: {', '.join(list(self.domains)[:10])}{'...' if len(self.domains) > 10 else ''}",
                    "domains": list(self.domains),
                }
            )

        # 分析URL
        if self.urls:
            self.findings.append(
                {
                    "type": "urls",
                    "severity": "medium",
                    "description": "检测到硬编码URL",
                    "details": f"发现{len(self.urls)}个URL: {', '.join(list(self.urls)[:10])}{'...' if len(self.urls) > 10 else ''}",
                    "urls": list(self.urls),
                }
            )

        # 分析邮箱
        if self.emails:
            self.findings.append(
                {
                    "type": "emails",
                    "severity": "low",
                    "description": "检测到硬编码邮箱地址",
                    "details": f"发现{len(self.emails)}个邮箱地址: {', '.join(list(self.emails)[:10])}{'...' if len(self.emails) > 10 else ''}",
                    "emails": list(self.emails),
                }
            )

    def _check_port_scanning(self, pe: pefile.PE) -> None:
        """检测端口扫描活动"""
        strings = self._extract_strings(pe)

        # 检查字符串中是否包含端口扫描特征
        port_scan_indicators = []
        consecutive_ports = 0
        last_port = None

        for string in strings:
            for indicator in self.PORT_SCAN_STRINGS:
                if indicator in string:
                    port_scan_indicators.append(string)
                    break

            # 检查连续端口号(可能表示端口扫描)
            try:
                if string.isdigit() and 1 <= int(string) <= 65535:
                    current_port = int(string)
                    if last_port is not None and (
                        current_port == last_port + 1 or current_port == last_port - 1
                    ):
                        consecutive_ports += 1
                    last_port = current_port
            except Exception:
                pass

        if consecutive_ports > 5:
            self.findings.append(
                {
                    "type": "port_scanning",
                    "severity": "high",
                    "description": "检测到可能的端口扫描行为",
                    "details": "发现连续的端口号序列，暗示可能存在端口扫描功能",
                    "consecutive_ports": consecutive_ports,
                }
            )

        if len(port_scan_indicators) > 3:
            self.findings.append(
                {
                    "type": "port_scanning",
                    "severity": "medium",
                    "description": "检测到可能的端口扫描指标",
                    "details": "发现多个与端口扫描相关的字符串",
                    "indicators": port_scan_indicators[:10],
                }
            )

    def _check_lateral_movement(self, pe: pefile.PE) -> None:
        """检测横向移动功能，如MS17-010（EternalBlue）利用代码"""
        strings = self._extract_strings(pe)

        # EternalBlue特征
        eternalblue_indicators = [
            "SMB",
            "ms17-010",
            "MS17-010",
            "EternalBlue",
            "DoublePulsar",
            "\\\\PIPE\\",
            "\\PIPE\\",
            "445",
            "IPC$",
            "tree connect",
            "trans2",
            "TRANS2",
            "transaction2",
        ]

        # 其他常见漏洞利用特征
        exploit_indicators = {
            "EternalRomance": ["MS17-010", "EternalRomance", "SMB", "transaction"],
            "BlueKeep": ["RDP", "MS19-016", "3389", "BlueKeep"],
            "WebExec": ["WebExec", "WinRM", "5985", "wmiexec"],
            "ZeroLogon": ["Netlogon", "MS20-144", "CVE-2020-1472"],
            "PrintNightmare": ["Print Spooler", "MS21-115", "CVE-2021-34527"],
        }

        # 检查EternalBlue特征
        eternalblue_matches = []
        for string in strings:
            for indicator in eternalblue_indicators:
                if indicator in string:
                    eternalblue_matches.append(string)
                    break

        if len(eternalblue_matches) >= 3:
            self.findings.append(
                {
                    "type": "eternalblue_exploit",
                    "severity": "critical",
                    "description": "检测到可能的MS17-010(EternalBlue)漏洞利用代码",
                    "details": "发现多个与EternalBlue漏洞利用相关的字符串，这是WannaCry勒索软件用于传播的漏洞",
                    "indicators": eternalblue_matches[:10],
                }
            )

        # 检查其他漏洞利用特征
        for exploit_name, indicators in exploit_indicators.items():
            exploit_matches = []
            for string in strings:
                for indicator in indicators:
                    if indicator in string:
                        exploit_matches.append(string)
                        break

            if len(exploit_matches) >= 2:
                self.findings.append(
                    {
                        "type": "exploit_code",
                        "severity": "high",
                        "description": f"检测到可能的{exploit_name}漏洞利用代码",
                        "details": f"发现与{exploit_name}漏洞利用相关的字符串",
                        "exploit": exploit_name,
                        "indicators": exploit_matches[:10],
                    }
                )

    def _check_killswitch_domains(self) -> None:
        """检查已知的终止开关域名"""
        for domain in self.domains:
            for killswitch_domain in self.KNOWN_KILLSWITCH_DOMAINS:
                if domain == killswitch_domain:
                    self.findings.append(
                        {
                            "type": "killswitch_domain",
                            "severity": "info",
                            "description": "检测到已知的终止开关域名",
                            "details": f"发现域名'{domain}'，这是WannaCry等勒索软件使用的终止开关域名",
                            "domain": domain,
                        }
                    )
                    break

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


# 集成到主分析工具的函数
def enhance_pe_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强PE文件分析的入口点函数"""
    analyzer = NetworkBehaviorAnalyzer()
    return analyzer.analyze(file_path)


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("使用方法: python network_behavior_analysis.py <PE文件路径>")
        sys.exit(1)

    analyzer = NetworkBehaviorAnalyzer()
    results = analyzer.analyze(sys.argv[1])

    print(json.dumps(results, ensure_ascii=False, indent=2))
