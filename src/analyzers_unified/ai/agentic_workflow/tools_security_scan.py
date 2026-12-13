"""安全扫描工具 facade — 4120 行拆分为 6 个 ≤1500 行子模块（T5，Cycle 5）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - sec_input_schemas.py      — 共享输入 schema
  - sec_malware_behavior.py   — 恶意行为检测 + Android RAT 风险
  - sec_api_trace.py          — API 调用追踪 + 加密分析 + 微信协议 + 账号安全 + 解密协议 + API 端点发现
  - sec_threat_intel.py       — 威胁情报 + 第三方 CVE 扫描
  - sec_webview_dataleak.py   — WebView 审计 + 数据泄露检测
  - sec_cloud_baas.py         — 云/BaaS 安全 + 供应链签名对比

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from .sec_api_trace import (  # noqa: F401
    _scan_dex_protocol_hints,
    analyze_account_security,
    analyze_decryption_protocol,
    analyze_encryption,
    detect_wechat_protocol,
    discover_api_endpoints,
)
from .sec_cloud_baas import (  # noqa: F401
    CloudBaaSInput,
    SupplyChainInput,
    _assess_cloud_risk,
    _match_cloud_patterns,
    _parse_aws_config,
    _parse_firebase_config,
    _scan_config_files,
    _scan_dex_strings,
    _scan_string_resources,
    _verify_cloud_endpoints,
    compare_supply_chain_signatures,
    detect_cloud_baas_security,
)


# ---- CTI stream processor（回归守卫: H6b——正确类名 ThreatIntelStreamProcessor） ----
try:
    from src.analyzers_unified.external.cti_stream_processor import (  # noqa: F401
        ThreatIntelStreamProcessor,
    )

    _HAS_CTI_STREAM_PROCESSOR = True
except ImportError:
    _HAS_CTI_STREAM_PROCESSOR = False

# ---- re-export（向后兼容） ----
from .sec_input_schemas import (  # noqa: F401
    AccountSecurityInput,
    APIEndpointInput,
    DecryptionProtocolInput,
    EncryptionAnalysisInput,
    WeChatProtocolInput,
)
from .sec_malware_behavior import (  # noqa: F401
    DetectMalwareBehaviorInput,
    TraceApiCallsInput,
    _calculate_android_rat_risk,
    detect_malware_behavior,
    trace_api_calls,
)
from .sec_threat_intel import (  # noqa: F401
    ThirdPartyCVEInput,
    ThreatIntelInput,
    _check_cve_reachability,
    _extract_third_party_libs,
    _query_cve_apis,
    check_threat_intel,
    scan_third_party_cve,
)
from .sec_webview_dataleak import (  # noqa: F401
    _LEAKAGE_PATTERNS,
    DataLeakageInput,
    WebViewAuditInput,
    audit_webview_security,
    detect_data_leakage,
)


__all__ = [
    "EncryptionAnalysisInput",
    "WeChatProtocolInput",
    "AccountSecurityInput",
    "DecryptionProtocolInput",
    "APIEndpointInput",
    "DetectMalwareBehaviorInput",
    "TraceApiCallsInput",
    "ThreatIntelInput",
    "ThirdPartyCVEInput",
    "WebViewAuditInput",
    "DataLeakageInput",
    "CloudBaaSInput",
    "SupplyChainInput",
    "detect_malware_behavior",
    "trace_api_calls",
    "analyze_encryption",
    "detect_wechat_protocol",
    "analyze_account_security",
    "analyze_decryption_protocol",
    "discover_api_endpoints",
    "check_threat_intel",
    "scan_third_party_cve",
    "audit_webview_security",
    "detect_data_leakage",
    "_LEAKAGE_PATTERNS",
    "detect_cloud_baas_security",
    "compare_supply_chain_signatures",
]
