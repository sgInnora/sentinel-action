"""固件分析工具 facade — 4619 行拆分为 6 个 ≤1500 行子模块（T2，Cycle 2）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - firmware_extract_fs.py      — 固件提取 + 文件系统分析 + 凭据扫描 + 二进制清单
  - firmware_config_router.py   — 配置审计 + 熵图 + 路由器配置解析
  - firmware_iot_protocol.py   — IoT 协议动态测试
  - firmware_deep_audit.py    — 深度审计（危险函数/CVE匹配/内核安全/攻击面/加密/解密管线）
  - firmware_saml_exploit.py  — SAML/SSLVPN 审计 + 大二进制分析 + 漏洞利用 CI

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from .firmware_config_router import (  # noqa: F401
    ConfigAuditInput,
    EntropyMapInput,
    RouterConfigInput,
    _block_entropy,
    _check_credentials,
    _check_security_patterns,
    _check_snmp,
    _check_wifi_security,
    _detect_config_vendor,
    _extract_network_info,
    _parse_mikrotik_rsc,
    _parse_netgear_cfg,
    _parse_openwrt_uci,
    _parse_tplink_bin,
    firmware_config_audit,
    firmware_entropy_map,
    parse_router_config_backup,
)
from .firmware_deep_audit import (  # noqa: F401
    FirmwareAttackSurfaceMapInput,
    FirmwareComponentCveMatchInput,
    FirmwareCryptoAuditInput,
    FirmwareDangerousFunctionAuditInput,
    FirmwareDecryptPipelineInput,
    FirmwareKernelSecurityAuditInput,
    FirmwareLargeBinaryAnalyzerInput,
    FirmwareSamlSslvpnAuditInput,
    firmware_attack_surface_map,
    firmware_component_cve_match,
    firmware_crypto_audit,
    firmware_dangerous_function_audit,
    firmware_decrypt_pipeline,
    firmware_kernel_security_audit,
)

# ---- re-export（向后兼容） ----
from .firmware_extract_fs import (  # noqa: F401
    BinaryInventoryInput,
    CredScanInput,
    FirmwareExtractInput,
    FirmwareFsAnalyzeInput,
    _binwalk_cli_extract,
    _check_elf_protections,
    _detect_elf_arch,
    _scan_binary_creds,
    _shannon_entropy,
    firmware_binary_inventory,
    firmware_credential_scan,
    firmware_extract,
    firmware_fs_analyze,
)
from .firmware_iot_protocol import (  # noqa: F401
    IoTProtocolTestInput,
    _test_coap,
    _test_http,
    _test_mqtt,
    _test_ssh,
    _test_telnet,
    _test_tr069,
    _test_upnp,
    iot_protocol_dynamic_test,
)
from .firmware_saml_exploit import (  # noqa: F401
    QemuIoTEmulateInput,
    UClibcFingerprintInput,
    VulnExploitCIInput,
    _generate_github_actions_workflow,
    _generate_gitlab_workflow,
    _generate_woodpecker_workflow,
    firmware_large_binary_analyzer,
    firmware_saml_sslvpn_audit,
    qemu_iot_emulate_config,
    uclibc_fingerprint_correct,
    vuln_to_exploit_ci,
)


__all__ = [
    "FirmwareExtractInput",
    "FirmwareFsAnalyzeInput",
    "CredScanInput",
    "BinaryInventoryInput",
    "ConfigAuditInput",
    "EntropyMapInput",
    "RouterConfigInput",
    "IoTProtocolTestInput",
    "FirmwareDangerousFunctionAuditInput",
    "FirmwareComponentCveMatchInput",
    "FirmwareKernelSecurityAuditInput",
    "FirmwareAttackSurfaceMapInput",
    "FirmwareCryptoAuditInput",
    "FirmwareDecryptPipelineInput",
    "FirmwareSamlSslvpnAuditInput",
    "FirmwareLargeBinaryAnalyzerInput",
    "UClibcFingerprintInput",
    "QemuIoTEmulateInput",
    "VulnExploitCIInput",
    "firmware_extract",
    "firmware_fs_analyze",
    "firmware_credential_scan",
    "firmware_binary_inventory",
    "firmware_config_audit",
    "firmware_entropy_map",
    "parse_router_config_backup",
    "iot_protocol_dynamic_test",
    "firmware_dangerous_function_audit",
    "firmware_component_cve_match",
    "firmware_kernel_security_audit",
    "firmware_attack_surface_map",
    "firmware_crypto_audit",
    "firmware_decrypt_pipeline",
    "firmware_saml_sslvpn_audit",
    "firmware_large_binary_analyzer",
    "uclibc_fingerprint_correct",
    "qemu_iot_emulate_config",
    "vuln_to_exploit_ci",
]
