"""反向工程作战手册（Reverse Playbook）——从 dxvip 实战蒸馏出的可执行知识层。

设计目标
--------
把「一次成功的企业加固 App 逆向」拆成可被产品调用、可被 agent 消费的结构化资产：

1. `playbook`   —— 阶段状态机（triage → shell → dex → native → verify → deliver），
                   每阶段带「入口判据 / 必做动作 / 完成证据 / 常见假成功」。
2. `hardening`  —— 加固自检清单 S1–S11，规则即数据，可对目标工程/ApK 做静态体检。
3. `sdk_baseline` —— 原生 SDK 供应链基线（.so 逐库定性）的采集与判定。

调用方
------
- Innora-Sentinel 分析流水线（APK/ELF 分析后追加「加固视角」结论）
- CLI：`python -m src.analyzers_unified.reverse_playbook <subcommand>`
- 外部 coding agent：通过 `skills/*/SKILL.md` 消费同一套知识（单一事实源）
"""

from .hardening import HARDENING_RULES, HardeningReport, HardeningRule, audit_hardening
from .playbook import PHASES, Evidence, Phase, PhaseStatus, Playbook
from .sdk_baseline import (
    EXPORT_COUNT_MODES,
    LivenessVerdict,
    SdkBaseline,
    SdkRecord,
    apply_liveness,
    judge_liveness,
    parse_baseline_tsv,
    replace_plan,
)


__all__ = [
    "PHASES",
    "Phase",
    "Evidence",
    "Playbook",
    "PhaseStatus",
    "HARDENING_RULES",
    "HardeningRule",
    "HardeningReport",
    "audit_hardening",
    "SdkRecord",
    "SdkBaseline",
    "LivenessVerdict",
    "EXPORT_COUNT_MODES",
    "parse_baseline_tsv",
    "judge_liveness",
    "apply_liveness",
    "replace_plan",
]

__version__ = "1.0.0"
