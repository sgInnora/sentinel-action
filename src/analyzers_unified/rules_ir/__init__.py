"""统一规则 IR — W1-B9 (R7 裁决) + N4 四件套升级

单一规则表示层: engine 标签 + match.body 原 DSL + 统一元数据层。
多引擎加载器 (apkleaks/nuclei/semgrep/quark/yara) + 52 项映射 + 消费方接入。
"""

from .schema import (
    ABSORPTION_MAP,
    PACKS_DIR,
    RuleEngine,
    RuleIR,
    RuleMaps,
    RuleMatch,
    RuleSource,
    RuleStatus,
    RuleSuppress,
    get_rules_for_engine,
    load_apkleaks_style,
    load_nuclei_style,
    load_pack,
    load_quark_style,
    load_semgrep_style,
    load_yara_style,
    register_rules,
    registry_stats,
)


__all__ = [
    "ABSORPTION_MAP",
    "PACKS_DIR",
    "RuleEngine",
    "RuleIR",
    "RuleMaps",
    "RuleMatch",
    "RuleSource",
    "RuleStatus",
    "RuleSuppress",
    "get_rules_for_engine",
    "load_apkleaks_style",
    "load_nuclei_style",
    "load_pack",
    "load_quark_style",
    "load_semgrep_style",
    "load_yara_style",
    "register_rules",
    "registry_stats",
]
