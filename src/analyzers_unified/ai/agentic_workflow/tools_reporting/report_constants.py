"""报告生成模块级常量 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

from __future__ import annotations

from typing import Dict, List


# MASVS_CATEGORIES 已迁至 tools_report_helpers (供 _classify_masvs 共用), 从该模块导入

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# G-84: 多合规框架映射矩阵
# MASVS类别 → 其他合规框架的对应条款
COMPLIANCE_MAPPING: Dict[str, Dict[str, List[str]]] = {
    "MASVS-STORAGE": {
        "MASTG": ["MASTG-TEST-0001", "MASTG-TEST-0002", "MASTG-TEST-0011"],
        "GDPR": ["Art.5(1)(f) 完整性与保密性", "Art.32 处理安全"],
        "CCPA": ["§1798.150 数据泄露私人诉讼权"],
        "等保2.0": ["8.1.4.2 数据保密性", "8.1.4.7 剩余信息保护"],
    },
    "MASVS-CRYPTO": {
        "MASTG": ["MASTG-TEST-0013", "MASTG-TEST-0014", "MASTG-TEST-0015"],
        "GDPR": ["Art.32(1)(a) 加密"],
        "CCPA": ["§1798.81.5 合理安全措施"],
        "等保2.0": ["8.1.4.3 数据完整性", "8.1.3.1 身份鉴别(密码策略)"],
    },
    "MASVS-AUTH": {
        "MASTG": ["MASTG-TEST-0016", "MASTG-TEST-0017"],
        "GDPR": ["Art.32(1)(b) 可用性与弹性"],
        "CCPA": [],
        "等保2.0": ["8.1.3.1 身份鉴别", "8.1.3.2 访问控制"],
    },
    "MASVS-NETWORK": {
        "MASTG": ["MASTG-TEST-0019", "MASTG-TEST-0020", "MASTG-TEST-0021"],
        "GDPR": ["Art.32(1)(a) 传输加密"],
        "CCPA": ["§1798.81.5 传输安全"],
        "等保2.0": ["8.1.2.3 通信完整性", "8.1.2.4 通信保密性"],
    },
    "MASVS-PLATFORM": {
        "MASTG": ["MASTG-TEST-0023", "MASTG-TEST-0024", "MASTG-TEST-0028"],
        "GDPR": [],
        "CCPA": [],
        "等保2.0": ["8.1.3.2 访问控制(组件导出)"],
    },
    "MASVS-CODE": {
        "MASTG": ["MASTG-TEST-0038", "MASTG-TEST-0039"],
        "GDPR": [],
        "CCPA": [],
        "等保2.0": ["8.1.5.1 恶意代码防范"],
    },
    "MASVS-RESILIENCE": {
        "MASTG": ["MASTG-TEST-0040", "MASTG-TEST-0041", "MASTG-TEST-0043"],
        "GDPR": [],
        "CCPA": [],
        "等保2.0": ["8.1.5.2 软件容错"],
    },
    "MASVS-PRIVACY": {
        "MASTG": ["MASTG-TEST-0054", "MASTG-TEST-0055"],
        "GDPR": ["Art.5(1)(b) 目的限制", "Art.5(1)(c) 数据最小化", "Art.6 合法性", "Art.7 同意"],
        "CCPA": ["§1798.100 知情权", "§1798.120 拒绝出售权", "§1798.135 Opt-Out链接"],
        "等保2.0": ["8.1.4.9 个人信息保护"],
    },
}
