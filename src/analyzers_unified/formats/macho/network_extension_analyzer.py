#!/usr/bin/env python3
"""
Network Extension Analyzer (M49: D14 网络扩展分析NEProvider)

纯Python实现的macOS/iOS网络扩展安全审计引擎。
分析Mach-O二进制中的NEProvider网络扩展。

支持:
- NEProvider类型检测(VPN/DNS/ContentFilter)
- 网络流量拦截能力评估
- 隧道配置安全检查
- 证书固定检测
- 数据泄露风险评估
- 权限escalation风险
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class NetworkExtensionRisk(Enum):
    """网络扩展风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ProviderType(Enum):
    """NEProvider类型。"""

    VPN = "vpn"
    DNS_PROXY = "dns_proxy"
    CONTENT_FILTER = "content_filter"
    PACKET_TUNNEL = "packet_tunnel"
    APP_PROXY = "app_proxy"
    TRANSPARENT_PROXY = "transparent_proxy"
    UNKNOWN = "unknown"


class TunnelProtocol(Enum):
    """隧道协议。"""

    WIREGUARD = "wireguard"
    IPSEC = "ipsec"
    IKEV2 = "ikev2"
    OPENVPN = "openvpn"
    CUSTOM = "custom"
    UNKNOWN = "unknown"


class EncryptionStrength(Enum):
    """加密强度。"""

    STRONG = "strong"
    WEAK = "weak"
    NONE = "none"
    UNKNOWN = "unknown"


class DataLeakType(Enum):
    """数据泄露类型。"""

    DNS_LEAK = "dns_leak"
    IP_LEAK = "ip_leak"
    WEBRTC_LEAK = "webrtc_leak"
    METADATA_LEAK = "metadata_leak"
    PROXY_BYPASS = "proxy_bypass"


# ---------------------------------------------------------------------------
# NEProvider Constants
# ---------------------------------------------------------------------------

NEPROVIDER_CLASSES = {
    "NEVPNProtocol": ProviderType.VPN,
    "NEDNSProxyProvider": ProviderType.DNS_PROXY,
    "NEContentFilterProvider": ProviderType.CONTENT_FILTER,
    "NEPacketTunnelProvider": ProviderType.PACKET_TUNNEL,
    "NEAppProxyProvider": ProviderType.APP_PROXY,
    "NETransparentProxyProvider": ProviderType.TRANSPARENT_PROXY,
}

# ---------------------------------------------------------------------------
# Dangerous Network Capabilities
# ---------------------------------------------------------------------------

DANGEROUS_CAPABILITIES = {
    "network-extension": NetworkExtensionRisk.HIGH,
    "packet-tunnel": NetworkExtensionRisk.CRITICAL,
    "dns-proxy": NetworkExtensionRisk.HIGH,
    "content-filter": NetworkExtensionRisk.HIGH,
    "app-proxy": NetworkExtensionRisk.MEDIUM,
    "transparent-proxy": NetworkExtensionRisk.CRITICAL,
}

# ---------------------------------------------------------------------------
# Weak Encryption Algorithms
# ---------------------------------------------------------------------------

WEAK_ENCRYPTION = {
    "MD5": EncryptionStrength.WEAK,
    "SHA1": EncryptionStrength.WEAK,
    "DES": EncryptionStrength.WEAK,
    "3DES": EncryptionStrength.WEAK,
    "RC4": EncryptionStrength.WEAK,
    "NULL": EncryptionStrength.NONE,
}

STRONG_ENCRYPTION = {
    "AES-256-GCM": EncryptionStrength.STRONG,
    "AES-128-GCM": EncryptionStrength.STRONG,
    "ChaCha20-Poly1305": EncryptionStrength.STRONG,
}

# ---------------------------------------------------------------------------
# VPN/Proxy Detection Patterns
# ---------------------------------------------------------------------------

PROXY_PATTERNS = [
    "kSecAttrProtocolSocks",
    "kSecAttrProtocolHTTPS",
    "kSecAttrProtocolHTTP",
    "CONNECT",
    "proxyForURL",
    "PAC",
]

VPN_PATTERNS = [
    "kSecAttrProtocolPPP",
    "kSecAttrProtocolL2TP",
    "kSecAttrProtocolIPSec",
    "kSecAttrProtocolIKEv2",
    "NEVPNConfiguration",
    "setupVPNTunnel",
]

# ---------------------------------------------------------------------------
# DNS Interception Patterns
# ---------------------------------------------------------------------------

DNS_INTERCEPTION_PATTERNS = [
    "setDNSSettings",
    "DNSProxySettings",
    "dnsServers",
    "dnsSearchDomains",
    "matchDomains",
]

# ---------------------------------------------------------------------------
# Certificate and Pinning Patterns
# ---------------------------------------------------------------------------

CERTIFICATE_PATTERNS = [
    "SecCertificateRef",
    "SecTrustRef",
    "SecKeyRef",
    "kSecAttrCertificateType",
    "validateServerTrust",
]

PINNING_PATTERNS = [
    "pinning",
    "certificate_hash",
    "public_key_hash",
    "ct_cert_scts",
]

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class NEProvider:
    """NEProvider定义。"""

    class_name: str
    provider_type: ProviderType = ProviderType.UNKNOWN
    bundle_id: str = ""
    entitlements: List[str] = field(default_factory=list)
    risk: NetworkExtensionRisk = NetworkExtensionRisk.LOW
    can_monitor_traffic: bool = False
    can_filter_content: bool = False
    can_intercept_dns: bool = False
    requires_user_approval: bool = True
    mitre_techniques: List[str] = field(default_factory=list)


@dataclass
class TunnelConfiguration:
    """隧道配置。"""

    protocol: TunnelProtocol = TunnelProtocol.UNKNOWN
    encryption: EncryptionStrength = EncryptionStrength.UNKNOWN
    server_address: str = ""
    server_port: int = 0
    cipher_suites: List[str] = field(default_factory=list)
    is_split_tunnel: bool = False
    kill_switch_enabled: bool = False
    risk: NetworkExtensionRisk = NetworkExtensionRisk.MEDIUM


@dataclass
class CertificateValidation:
    """证书验证配置。"""

    certificate_pinning: bool = False
    pinned_hashes: List[str] = field(default_factory=list)
    certificate_validation: bool = True
    hostname_verification: bool = True
    trusted_ca_count: int = 0
    custom_cas: List[str] = field(default_factory=list)
    risk: NetworkExtensionRisk = NetworkExtensionRisk.LOW


@dataclass
class TrafficInterception:
    """流量拦截能力。"""

    dns_hijacking_capable: bool = False
    ip_level_interception: bool = False
    app_level_filtering: bool = False
    packet_inspection_capable: bool = False
    can_modify_traffic: bool = False
    can_drop_traffic: bool = False
    risk: NetworkExtensionRisk = NetworkExtensionRisk.HIGH


@dataclass
class DataLeakRisk:
    """数据泄露风险。"""

    leak_type: DataLeakType
    description: str = ""
    severity: NetworkExtensionRisk = NetworkExtensionRisk.HIGH
    affected_data: str = ""
    mitigation: str = ""


@dataclass
class ElevationRisk:
    """权限提升风险。"""

    risk_type: str = ""
    description: str = ""
    requires_user_interaction: bool = True
    impact: NetworkExtensionRisk = NetworkExtensionRisk.MEDIUM
    mitre_id: str = "T1548"


@dataclass
class NetworkExtensionAnalysisResult:
    """网络扩展分析结果。"""

    providers: List[NEProvider] = field(default_factory=list)
    tunnel_configs: List[TunnelConfiguration] = field(default_factory=list)
    certificate_validations: List[CertificateValidation] = field(default_factory=list)
    traffic_interceptions: List[TrafficInterception] = field(default_factory=list)
    data_leak_risks: List[DataLeakRisk] = field(default_factory=list)
    elevation_risks: List[ElevationRisk] = field(default_factory=list)
    has_vpn_capability: bool = False
    has_dns_proxy_capability: bool = False
    has_content_filter_capability: bool = False
    has_packet_tunnel_capability: bool = False
    can_monitor_all_traffic: bool = False
    weak_encryption_detected: List[str] = field(default_factory=list)
    missing_split_tunnel: bool = False
    missing_kill_switch: bool = False
    dns_interception_capable: bool = False
    risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Network Extension Analyzer
# ---------------------------------------------------------------------------


class NetworkExtensionAnalyzer:
    """macOS/iOS网络扩展安全审计引擎。"""

    def analyze(
        self,
        strings: Optional[List[str]] = None,
        entitlements: Optional[Dict[str, Any]] = None,
        imports: Optional[Dict[str, List[str]]] = None,
    ) -> NetworkExtensionAnalysisResult:
        """分析网络扩展。

        Args:
            strings: 字符串列表
            entitlements: 权限字典
            imports: 导入表 {dll_name: [func_names]}

        Returns:
            分析结果
        """
        result = NetworkExtensionAnalysisResult()

        # 1. Detect NEProvider classes
        if strings:
            self._detect_providers(strings, result)

        # 2. Check entitlements
        if entitlements:
            self._check_entitlements(entitlements, result)

        # 3. Analyze tunnel configuration
        if strings:
            self._analyze_tunnel_config(strings, result)

        # 4. Check certificate handling
        if strings:
            self._check_certificate_validation(strings, result)

        # 5. Detect traffic interception
        if strings:
            self._detect_traffic_interception(strings, result)

        # 6. Identify data leak risks
        if strings:
            self._identify_data_leak_risks(strings, result)

        # 7. Check elevation risks
        if strings:
            self._check_elevation_risks(strings, result)

        # 8. Detect weak encryption
        if strings:
            self._detect_weak_encryption(strings, result)

        # 9. Calculate risk
        self._calculate_risk(result)

        return result

    def analyze_from_data(
        self,
        data: bytes,
    ) -> NetworkExtensionAnalysisResult:
        """从Mach-O二进制数据分析网络扩展。"""
        strings = self._extract_strings(data)
        return self.analyze(strings=strings)

    def get_summary(self, result: NetworkExtensionAnalysisResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "providers_found": len(result.providers),
            "tunnel_configs": len(result.tunnel_configs),
            "has_vpn": result.has_vpn_capability,
            "has_dns_proxy": result.has_dns_proxy_capability,
            "has_content_filter": result.has_content_filter_capability,
            "has_packet_tunnel": result.has_packet_tunnel_capability,
            "can_monitor_all_traffic": result.can_monitor_all_traffic,
            "weak_encryption": result.weak_encryption_detected,
            "data_leak_risks": len(result.data_leak_risks),
            "elevation_risks": len(result.elevation_risks),
            "dns_interception_capable": result.dns_interception_capable,
            "risk_score": round(result.risk_score, 1),
            "risk_level": result.risk_level,
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Provider Detection
    # -----------------------------------------------------------------------

    def _detect_providers(self, strings: List[str], result: NetworkExtensionAnalysisResult) -> None:
        """检测NEProvider类。"""
        combined = " ".join(strings)

        for class_name, provider_type in NEPROVIDER_CLASSES.items():
            if class_name in combined:
                provider = NEProvider(class_name=class_name, provider_type=provider_type)
                result.providers.append(provider)

                # Set capabilities based on type
                if provider_type == ProviderType.VPN:
                    result.has_vpn_capability = True
                    provider.can_monitor_traffic = True
                    provider.risk = NetworkExtensionRisk.HIGH
                elif provider_type == ProviderType.DNS_PROXY:
                    result.has_dns_proxy_capability = True
                    provider.can_intercept_dns = True
                    result.dns_interception_capable = True
                    provider.risk = NetworkExtensionRisk.HIGH
                elif provider_type == ProviderType.CONTENT_FILTER:
                    result.has_content_filter_capability = True
                    provider.can_monitor_traffic = True
                    provider.can_filter_content = True
                    provider.risk = NetworkExtensionRisk.HIGH
                elif provider_type == ProviderType.PACKET_TUNNEL:
                    result.has_packet_tunnel_capability = True
                    result.can_monitor_all_traffic = True
                    provider.risk = NetworkExtensionRisk.CRITICAL

    # -----------------------------------------------------------------------
    # Internal: Entitlements Checking
    # -----------------------------------------------------------------------

    def _check_entitlements(
        self, entitlements: Dict[str, Any], result: NetworkExtensionAnalysisResult
    ) -> None:
        """检查网络扩展权限。"""
        for key, value in entitlements.items():
            for cap, risk in DANGEROUS_CAPABILITIES.items():
                if cap in str(key).lower() or cap in str(value).lower():
                    result.warnings.append(f"Dangerous capability detected: {cap}")
                    result.mitre_techniques["T1547.016"] = "Network extension loading"

    # -----------------------------------------------------------------------
    # Internal: Tunnel Configuration Analysis
    # -----------------------------------------------------------------------

    def _analyze_tunnel_config(
        self, strings: List[str], result: NetworkExtensionAnalysisResult
    ) -> None:
        """分析隧道配置。"""
        combined = " ".join(strings)

        # Detect tunnel protocols
        protocol_map = {
            "WireGuard": TunnelProtocol.WIREGUARD,
            "IPSec": TunnelProtocol.IPSEC,
            "IKEv2": TunnelProtocol.IKEV2,
            "OpenVPN": TunnelProtocol.OPENVPN,
        }

        for proto_str, proto_enum in protocol_map.items():
            if proto_str in combined:
                tunnel = TunnelConfiguration(protocol=proto_enum)
                result.tunnel_configs.append(tunnel)

        # Check for split tunneling
        if "splitTunnel" in combined or "split_tunnel" in combined:
            for tunnel in result.tunnel_configs:
                tunnel.is_split_tunnel = True

        # Check for kill switch
        if "killSwitch" in combined or "kill_switch" in combined:
            for tunnel in result.tunnel_configs:
                tunnel.kill_switch_enabled = True
        else:
            result.missing_kill_switch = True
            result.warnings.append("Kill switch not detected")

    # -----------------------------------------------------------------------
    # Internal: Certificate Validation
    # -----------------------------------------------------------------------

    def _check_certificate_validation(
        self, strings: List[str], result: NetworkExtensionAnalysisResult
    ) -> None:
        """检查证书验证。"""
        combined = " ".join(strings)

        cert_val = CertificateValidation()

        # Check for pinning
        for pattern in PINNING_PATTERNS:
            if pattern in combined:
                cert_val.certificate_pinning = True
                break

        # Check for certificate validation
        for pattern in CERTIFICATE_PATTERNS:
            if pattern in combined:
                cert_val.certificate_validation = True
                break

        result.certificate_validations.append(cert_val)

    # -----------------------------------------------------------------------
    # Internal: Traffic Interception Detection
    # -----------------------------------------------------------------------

    def _detect_traffic_interception(
        self, strings: List[str], result: NetworkExtensionAnalysisResult
    ) -> None:
        """检测流量拦截能力。"""
        combined = " ".join(strings)

        interception = TrafficInterception()

        # DNS hijacking
        for pattern in DNS_INTERCEPTION_PATTERNS:
            if pattern in combined:
                interception.dns_hijacking_capable = True
                result.warnings.append(f"DNS hijacking pattern detected: {pattern}")
                break

        # Traffic modification
        if "modifyPacket" in combined or "modify_packet" in combined:
            interception.can_modify_traffic = True
        if "dropPacket" in combined or "drop_packet" in combined:
            interception.can_drop_traffic = True

        # Packet inspection
        if "packetTunnel" in combined or "packet_tunnel" in combined:
            interception.packet_inspection_capable = True

        result.traffic_interceptions.append(interception)

    # -----------------------------------------------------------------------
    # Internal: Data Leak Risk Identification
    # -----------------------------------------------------------------------

    def _identify_data_leak_risks(
        self, strings: List[str], result: NetworkExtensionAnalysisResult
    ) -> None:
        """识别数据泄露风险。"""
        combined = " ".join(strings)

        # DNS leak detection
        if not result.dns_interception_capable:
            leak = DataLeakRisk(
                leak_type=DataLeakType.DNS_LEAK,
                description="DNS queries not intercepted by extension",
                severity=NetworkExtensionRisk.HIGH,
                affected_data="DNS queries",
            )
            result.data_leak_risks.append(leak)

        # Check for IPv6 leaks
        if "IPv6" in combined or "ipv6" in combined:
            if not result.dns_interception_capable:
                leak = DataLeakRisk(
                    leak_type=DataLeakType.IP_LEAK,
                    description="IPv6 traffic may leak",
                    severity=NetworkExtensionRisk.MEDIUM,
                    affected_data="IPv6 addresses",
                )
                result.data_leak_risks.append(leak)

    # -----------------------------------------------------------------------
    # Internal: Elevation Risk Assessment
    # -----------------------------------------------------------------------

    def _check_elevation_risks(
        self, strings: List[str], result: NetworkExtensionAnalysisResult
    ) -> None:
        """检查权限提升风险。"""
        combined = " ".join(strings)

        # Network extension can be abused for privilege escalation
        if result.has_packet_tunnel_capability:
            elevation = ElevationRisk(
                risk_type="Network Extension Escalation",
                description="Packet tunnel provider can escalate privileges",
                requires_user_interaction=True,
                impact=NetworkExtensionRisk.HIGH,
                mitre_id="T1548.004",
            )
            result.elevation_risks.append(elevation)
            result.mitre_techniques["T1548.004"] = "Abuse Elevation Control Mechanism"

    # -----------------------------------------------------------------------
    # Internal: Weak Encryption Detection
    # -----------------------------------------------------------------------

    def _detect_weak_encryption(
        self, strings: List[str], result: NetworkExtensionAnalysisResult
    ) -> None:
        """检测弱加密算法。"""
        combined = " ".join(strings)

        for weak_algo in WEAK_ENCRYPTION:
            if weak_algo in combined:
                result.weak_encryption_detected.append(weak_algo)
                result.warnings.append(f"Weak encryption algorithm detected: {weak_algo}")

    # -----------------------------------------------------------------------
    # Internal: Risk Calculation
    # -----------------------------------------------------------------------

    def _calculate_risk(self, result: NetworkExtensionAnalysisResult) -> None:
        """计算总体风险分数。"""
        score = 0.0

        # Provider type risk
        for provider in result.providers:
            if provider.risk == NetworkExtensionRisk.CRITICAL:
                score += 3.0
            elif provider.risk == NetworkExtensionRisk.HIGH:
                score += 2.0

        # VPN capability
        if result.has_vpn_capability:
            score += 1.5

        # DNS interception
        if result.dns_interception_capable:
            score += 1.5

        # Can monitor all traffic
        if result.can_monitor_all_traffic:
            score += 2.0

        # Data leak risks
        score += len(result.data_leak_risks) * 1.0

        # Elevation risks
        score += len(result.elevation_risks) * 1.5

        # Weak encryption
        score += len(result.weak_encryption_detected) * 1.0

        result.risk_score = min(score, 10.0)

        if result.risk_score >= 7.0:
            result.risk_level = "critical"
        elif result.risk_score >= 5.0:
            result.risk_level = "high"
        elif result.risk_score >= 3.0:
            result.risk_level = "medium"
        elif result.risk_score >= 1.0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

    # -----------------------------------------------------------------------
    # Internal: Utilities
    # -----------------------------------------------------------------------

    def _extract_strings(self, data: bytes, min_length: int = 6) -> List[str]:
        """从二进制数据提取字符串。"""
        strings = []

        # ASCII strings
        current = []
        for byte in data:
            if 0x20 <= byte < 0x7F:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []
        if len(current) >= min_length:
            strings.append("".join(current))

        # UTF-16LE strings
        i = 0
        current_chars = []
        while i + 1 < len(data):
            lo, hi = data[i], data[i + 1]
            if hi == 0 and 0x20 <= lo < 0x7F:
                current_chars.append(chr(lo))
            else:
                if len(current_chars) >= min_length:
                    strings.append("".join(current_chars))
                current_chars = []
            i += 2
        if len(current_chars) >= min_length:
            strings.append("".join(current_chars))

        return strings
