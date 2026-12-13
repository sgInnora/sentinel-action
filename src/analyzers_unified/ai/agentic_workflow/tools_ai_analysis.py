"""AI 分析工具 facade — 4450 行拆分为 6 个 ≤1500 行子模块（T3，Cycle 3）。

本文件保留为向后兼容的 re-export 入口。
实际实现分布在:
  - ai_protocol_detect.py       — 应用协议检测 + 字符串解密
  - ai_arxan_dataflow.py        — Arxan 保护检测 + 敏感数据流追踪
  - ai_mitm_intercept.py        — MitM 网络流量拦截
  - ai_crypto_hunter.py         — 加密协议猎手
  - ai_protobuf_obfuscation.py  — Protobuf schema 逆向 + 混淆分类

行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from .ai_arxan_dataflow import (  # noqa: F401
    ArxanProtectionInput,
    DataflowInput,
    _calculate_entropy,
    _classify_encrypted_string,
    detect_arxan_protection,
    trace_sensitive_dataflow,
)
from .ai_crypto_hunter import (  # noqa: F401
    CryptoProtocolHunterInput,
    _generate_crypto_hunter_frida,
    crypto_protocol_hunter,
)
from .ai_mitm_intercept import (  # noqa: F401
    MitMInterceptInput,
    _check_adb_device,
    _check_frida_server,
    _check_mitmproxy,
    _deep_analyze_network_traffic,
    _execute_mitm_capture,
    _generate_mitm_execution_plan,
    _generate_ssl_bypass_script,
    _parse_mitm_flow,
    intercept_network_traffic,
)
from .ai_protobuf_obfuscation import (  # noqa: F401
    ObfuscationClassifyInput,
    ReverseProtobufSchemaInput,
    _flatten_protobuf_typedef,
    _proto_java_to_type,
    _sanitize_protobuf_values,
    classify_obfuscation_level,
    reverse_protobuf_schema,
)

# ---- re-export（向后兼容） ----
from .ai_protocol_detect import (  # noqa: F401
    AppProtocolInput,
    StringDecryptInput,
    decrypt_obfuscated_strings,
    detect_app_protocol,
)


__all__ = [
    "AppProtocolInput",
    "StringDecryptInput",
    "ArxanProtectionInput",
    "DataflowInput",
    "MitMInterceptInput",
    "CryptoProtocolHunterInput",
    "ReverseProtobufSchemaInput",
    "ObfuscationClassifyInput",
    "detect_app_protocol",
    "decrypt_obfuscated_strings",
    "detect_arxan_protection",
    "trace_sensitive_dataflow",
    "intercept_network_traffic",
    "crypto_protocol_hunter",
    "reverse_protobuf_schema",
    "classify_obfuscation_level",
]
