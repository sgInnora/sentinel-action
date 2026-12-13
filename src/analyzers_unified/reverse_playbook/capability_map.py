"""把 skills/ 里的流程知识与 1007 个工具接起来：哪一步该调谁。

问题
----
`skills/*/SKILL.md` 是给人/agent 读的流程（六阶段、S1–S11 规则），`reverse_playbook` 是阶段与规则的
机读形式，但两边都不知道仓库里到底哪个工具实现了哪一条。于是：

* 新工具落地后，流程文档不会提到它，分析人员仍按老办法手工做；
* 流程里写着要做的事，没有工具时也照样写着，看起来像「已经支持」；
* 同一个动作在多个工具里重复（如包检测有 `detect_packer` / `analyze_protection_stack` /
  `detect_arxan_protection`），没有一张表说明谁是权威口径。

这一层就是那张表：**每个阶段、每条规则 → 实现它的工具名，或者明确写 `advisory`**。

诚实规则
--------
* 工具名会被校验：调用方传入当前 registry 的可用名集合，不存在的名字进 `missing_tools`，
  而不是假装覆盖到了。
* `advisory=True` 表示「结论仍需人/agent 判断」。它可以同时带支撑工具（如 verify 阶段有
  elf_export_census 读计数，但「这三条要不要标 VERIFIED」是判断）；不允许的是：没有工具却
  标成 `advisory=False` 冒充已覆盖。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Sequence


SKILL_BY_PHASE = {
    "triage": "android-hardening-reverse",
    "shell": "android-hardening-reverse",
    "dex": "android-hardening-reverse",
    "native": "native-decryptor-recovery",
    "verify": "re-deliverable-protocol",
    "deliver": "re-deliverable-protocol",
}


@dataclass(frozen=True)
class Capability:
    """一步的落地方式。"""

    subject: str  # 阶段 key 或规则编号
    title: str
    tools: Sequence[str]  # 实现它的工具（registry 名）
    advisory: bool = False  # True = 结论仍需人/agent 判断（可以带支撑工具）
    authority: str = ""  # 多个工具重叠时，谁是权威口径
    note: str = ""
    skill: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "subject": self.subject,
            "title": self.title,
            "tools": list(self.tools),
            "advisory": self.advisory,
            "authority": self.authority,
            "note": self.note,
            "skill": self.skill,
        }


# 阶段 → 工具。刻意写得细：triage 阶段真正的第一步是 identify/parse，而不是「先跑个检测器」。
PHASE_CAPABILITIES: Dict[str, Capability] = {
    "triage": Capability(
        subject="triage",
        title="样本身份与加固形态判定",
        tools=(
            "analyze_protection_stack",
            "detect_packer",
            "enumerate_protections",
            "identify_binary_protection",
        ),
        authority="analyze_protection_stack",
        note=(
            "权威口径是 analyze_protection_stack：它给分层结果（PACKER/RASP/CLOUD_SDK/RUNTIME）与命中标记；"
            "detect_packer 是旧签名表，同一 APK 上报「无已知壳」并不等于没壳。"
        ),
        skill=SKILL_BY_PHASE["triage"],
    ),
    "shell": Capability(
        subject="shell",
        title="壳层调用序与字符串解密器",
        tools=(
            "analyze_protection_stack",
            "analyze_dex_deep",
            "deobfuscate_dexguard",
            "analyze_dex",
        ),
        note=(
            '易盾 c(str)=XOR(Base64, "NetEase") 的解密器在 protection_stack.decrypt_yidun_strings 里；'
            "`yidun_strings()` 会把 decode_rate 一起报出来（372 解 369 是正常，3 条是明文常量）。"
        ),
        skill=SKILL_BY_PHASE["shell"],
    ),
    "dex": Capability(
        subject="dex",
        title="payload dex 解密链",
        tools=(
            "carve_dex_from_dump",
            "trace_dynamic_dex_loading",
            "build_dex_method_index",
            "dex_taint_flows",
        ),
        authority="carve_dex_from_dump",
        note=(
            "内存解密的 dex 头 4 字节被擦，必须按 map_list 重建而不是直接 patch 回去；"
            "重建后 ART 仍可能因对齐与 outs_size 拒载，静态审计要用 build_dex_method_index。"
        ),
        skill=SKILL_BY_PHASE["dex"],
    ),
    "native": Capability(
        subject="native",
        title="native 库解密与检测面还原",
        tools=(
            "elf_header_rebuild",
            "elf_export_census",
            "elf_relocation_census",
            "parse_elf_binary",
            "analyze_elf_security",
            "inspect_lua_blob",
            "extract_unity_lua",
            "dump_il2cpp_metadata",
        ),
        authority="elf_export_census",
        note=(
            "导出计数必须走 elf_export_census（三种口径同时给出）；JNI 表在磁盘上可以全 0，"
            "靠 RELA 在加载期填充，用 elf_relocation_census 看。被抹头的 .so 先用 elf_header_rebuild 试 donor。"
        ),
        skill=SKILL_BY_PHASE["native"],
    ),
    "verify": Capability(
        subject="verify",
        title="三态核对与交叉核验",
        tools=(
            "analyze_protection_stack",
            "elf_export_census",
            "elf_relocation_census",
            "verify_apk_signature",
        ),
        advisory=True,
        note=(
            "工具只能给「这一条读到了什么」，三态标注与交叉核验仍是判断工作；"
            "CARVE_DEX_VERIFIED 这类状态必须由证据三元组支撑，见 re-deliverable-protocol。"
        ),
        skill=SKILL_BY_PHASE["verify"],
    ),
    "deliver": Capability(
        subject="deliver",
        title="交付与账本",
        tools=(),
        advisory=True,
        note="交付物（证据三元组、纠错台账、禁收敛判据）没有工具可代劳，只有 skills/re-deliverable-protocol 的检查表。",
        skill=SKILL_BY_PHASE["deliver"],
    ),
}

# 规则 → 能验证它的工具。S1–S11 里有几条根本没有实现（如实标注）。
RULE_CAPABILITIES: Dict[str, Capability] = {
    "S1": Capability(
        "S1",
        "签名证书校验",
        ("verify_apk_signature", "detect_apk_signature_schemes", "audit_apk_signature_scheme"),
        authority="verify_apk_signature",
        note="`CheckByNative` 一类 native 校验要做「改包后 must fail」的正例，工具只负责读签名。",
        skill="android-hardening-reverse",
    ),
    "S2": Capability(
        "S2",
        "安装来源校验",
        ("analyze_play_integrity", "detect_play_integrity_bypass"),
        note='前缀匹配（`startsWith("com.android.vending")`）会在 `com.android.vending.evil` 上放行——工具能读出 installer 判据，但判据缺陷要人看。',
        skill="android-hardening-reverse",
    ),
    "S3": Capability(
        "S3",
        "反调试 / 反注入",
        (
            "detect_frida_evidence",
            "analyze_anti_frida_timing",
            "detect_runtime_hook_framework",
            "probe_certus_early_attach",
        ),
        authority="detect_frida_evidence",
        note="只有 certus 真注入命中才算正例；拿改过名的 frida 通过不能证明「该 SDK 无效」。",
        skill="rasp-native-audit",
    ),
    "S4": Capability(
        "S4",
        "反模拟器",
        ("detect_emulator_evidence", "check_emulation_backend"),
        note="必须双向：AVD detected=true、真机 detected=false。单向测试等于没测。",
        skill="rasp-native-audit",
    ),
    "S5": Capability(
        "S5",
        "TLS Pinning",
        (
            "verify_cert_pinning",
            "audit_tls_certificate_security",
            "detect_custom_tls_protocol",
            "parse_tls_records",
        ),
        authority="verify_cert_pinning",
        skill="android-hardening-reverse",
    ),
    "S6": Capability(
        "S6",
        "dex 加密与运行期加载",
        ("carve_dex_from_dump", "trace_dynamic_dex_loading", "audit_external_dex_dynamic_loading"),
        note="解密后必须验 HMAC/校验和，否则篡改导致崩溃而非拒绝——这是 S6 与 S7 的分界。",
        skill="android-hardening-reverse",
    ),
    "S7": Capability(
        "S7",
        "完整性自校验",
        ("audit_code_tamper_integrity", "verify_code_signature"),
        note="正例：改 1 字节 → 校验失败；反例：不改 → 通过。只打印校验结果不断言等于没实现。",
        skill="rasp-native-audit",
    ),
    "S8": Capability(
        "S8",
        "native 关键路径",
        ("analyze_jni_hooks", "elf_export_census", "discover_hook_targets"),
        note="导出名带语义（`Java_com_app_verifySign`）反而说明下沉没做彻底。",
        skill="native-decryptor-recovery",
    ),
    "S9": Capability(
        "S9",
        "环境综合判定（多信号打分）",
        ("score_rasp_effectiveness", "detect_uncertainty_in_graph", "adaptive_rasp_bypass"),
        note="信号之间若无加权，一个误报就整体拒绝服务；score_rasp_effectiveness 只给单条有效性。",
        skill="rasp-native-audit",
    ),
    "S10": Capability(
        "S10",
        "字符串不再明文",
        ("analyze_protection_stack", "extract_apk_strings_deep", "scan_hardcoded_secrets"),
        authority="analyze_protection_stack",
        note="base64 不算加密；yidun_strings 的 decode_rate 就是这条规则的量化判据。",
        skill="android-hardening-reverse",
    ),
    "S11": Capability(
        "S11",
        "日志与异常收敛",
        (),
        advisory=True,
        note="没有工具能从 release 包判断日志是否泄露敏感字段——只能真机 logcat 采样。",
        skill="re-deliverable-protocol",
    ),
}

# Flutter(AOT) / Unity(IL2CPP) 混合栈：这两个引擎的"脱壳"不是壳，是运行时快照与元数据恢复，
# 工具与 S1–S11 完全不同，所以单列一条而不是塞进 native。
AOT_CAPABILITY = Capability(
    subject="aot-unpack",
    title="Flutter AOT / Unity IL2CPP 混合栈",
    tools=(
        "analyze_protection_stack",
        "dump_il2cpp_metadata",
        "dump_il2cpp_metadata_h1cross",
        "inspect_lua_blob",
        "extract_unity_lua",
    ),
    authority="analyze_protection_stack",
    note=(
        "先用 analyze_protection_stack 判 flutter_dart / unity_il2cpp / xlua_hotfix 三类标记，"
        "再进对应链路：IL2CPP 的 metadata 头魔数是 0xFAB11BAF（不符要么加密、要么不是 metadata）；"
        "xLua 默认后端是 LuaJIT（魔数 \\x1bLJ），不是标准 Lua 字节码，别去找运行时密钥。"
    ),
    skill="aot-runtime-unpack",
)

# 供应链那本账（sdk_supplychain 与 audit_supply_chain_sdk 的关系）
INVENTORY_CAPABILITY = Capability(
    subject="sdk-inventory",
    title="第三方 SDK 供应链清单",
    tools=(
        "audit_supply_chain_sdk",
        "detect_third_party_sdk_trackers",
        "analyze_risk_sdk_fingerprint",
    ),
    authority="audit_supply_chain_sdk",
    note="`judge_liveness` 的三实验（静态引用/登记表/dlopen 日志）缺一不可，不能只看静态引用为 0。",
    skill="sdk-supplychain-inventory",
)

ALL_CAPABILITIES: Dict[str, Capability] = {
    **PHASE_CAPABILITIES,
    **RULE_CAPABILITIES,
    AOT_CAPABILITY.subject: AOT_CAPABILITY,
    INVENTORY_CAPABILITY.subject: INVENTORY_CAPABILITY,
}


def build_map(available: Iterable[str] | None = None) -> Dict[str, object]:
    """整张表 + 当前环境下哪些工具真的存在。"""
    names = set(available) if available is not None else None
    entries: List[Dict[str, object]] = []
    missing: List[str] = []
    for capability in ALL_CAPABILITIES.values():
        entry = capability.as_dict()
        if names is not None:
            present = [tool for tool in capability.tools if tool in names]
            absent = [tool for tool in capability.tools if tool not in names]
            entry["tools_present"] = present
            entry["tools_absent"] = absent
            entry["runnable"] = bool(present)
            if absent:
                missing.extend(absent)
        else:
            entry["runnable"] = None
        entries.append(entry)
    return {
        "schema": "sentinel.reverse_capability/v1",
        "phases": [PHASE_CAPABILITIES[key].subject for key in PHASE_CAPABILITIES],
        "rules": list(RULE_CAPABILITIES),
        "advisory": [item.subject for item in ALL_CAPABILITIES.values() if item.advisory],
        "entries": entries,
        "missing_tools": sorted(set(missing)),
        "checked_against_registry": names is not None,
    }


def describe(subject: str, available: Iterable[str] | None = None) -> Dict[str, object]:
    """单条查询：某个阶段/规则/清单由谁实现。"""
    capability = ALL_CAPABILITIES.get(subject)
    if capability is None:
        known = ", ".join(sorted(ALL_CAPABILITIES))
        raise KeyError(f"unknown subject {subject!r}; known: {known}")
    entry = capability.as_dict()
    if available is not None:
        names = set(available)
        entry["tools_present"] = [tool for tool in capability.tools if tool in names]
        entry["tools_absent"] = [tool for tool in capability.tools if tool not in names]
        entry["runnable"] = bool(entry["tools_present"])
    return entry


def advisory_gaps() -> List[str]:
    """哪些步骤目前只有文字流程、没有工具支撑。"""
    return [item.subject for item in ALL_CAPABILITIES.values() if item.advisory]


def render_table(available: Iterable[str] | None = None) -> str:
    """Markdown 表，给 docs 与 CLI 共用。"""
    names = set(available) if available is not None else None
    lines = [
        "| 环节 | 做什么 | 工具 | 权威口径 | 备注 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for capability in ALL_CAPABILITIES.values():
        tools = "—" if not capability.tools else "`" + "`, `".join(capability.tools) + "`"
        if names is not None and capability.tools:
            absent = [tool for tool in capability.tools if tool not in names]
            if absent:
                tools += " （缺：" + ", ".join(absent) + "）"
        note = capability.note or ("只能人/agent 判断" if capability.advisory else "")
        lines.append(
            f"| {capability.subject} · {capability.title} | "
            f"{'流程' if capability.advisory else '工具'} | {tools} | "
            f"{('`' + capability.authority + '`') if capability.authority else '—'} | {note} |"
        )
    return "\n".join(lines)


def phases_without_tools() -> List[str]:
    return [key for key, item in PHASE_CAPABILITIES.items() if not item.tools]
