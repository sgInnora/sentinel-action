"""阶段状态机：把加固逆向拆成可核验的阶段。

每个阶段固定回答四件事：
  entrance  —— 什么条件下才该进入这个阶段（避免乱序返工）
  actions   —— 必做动作（可执行）
  evidence  —— 完成所需证据（三元组：位置 / 命令 / 产物哈希）
  traps     —— 本项目踩过并会让结论失真的「假成功」

状态只有三种，与 `re-deliverable-protocol` skill 对齐：
  VERIFIED / INFERRED / UNVERIFIED
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class PhaseStatus(enum.StrEnum):
    """证据强度三态。禁止用「完成/未完成」二值表达。"""

    UNVERIFIED = "unverified"
    INFERRED = "inferred"
    VERIFIED = "verified"

    @property
    def symbol(self) -> str:
        return {"verified": "✅", "inferred": "🟡", "unverified": "❌"}[self.value]


@dataclass(frozen=True)
class Evidence:
    """证据三元组。任一项为空则不计为已验证。"""

    location: str  # 地址 / 文件偏移 / dex 索引
    command: str  # 可复现的命令或脚本路径
    artifact: str  # md5 / sha256 / 计数 / 打印值

    def is_complete(self) -> bool:
        return bool(self.location.strip() and self.command.strip() and self.artifact.strip())


@dataclass(frozen=True)
class Phase:
    key: str
    title: str
    entrance: str
    actions: List[str]
    evidence: List[str]
    traps: List[str]

    def as_dict(self) -> Dict[str, object]:
        return {
            "key": self.key,
            "title": self.title,
            "entrance": self.entrance,
            "actions": list(self.actions),
            "evidence": list(self.evidence),
            "traps": list(self.traps),
        }


PHASES: List[Phase] = [
    Phase(
        key="triage",
        title="样本身份与加固形态判定",
        entrance="拿到 APK/IPA/固件，尚未做任何反编译",
        actions=[
            "md5 classes.dex 并与设备现装 dex 比对，钉死版本（多版本时按用户指定只做一个）",
            "unzip -l 看体积分布；列出 lib/<abi>/*.so 与 md5/大小",
            "统计明文 dex 类数；统计 native 方法数",
            "对每个 .so 取 readelf -d 的 SONAME，比对文件名",
        ],
        evidence=[
            "classes.dex md5 + 字节数",
            "每个 .so 的 md5/大小/SONAME/.text 大小",
            "明文 dex 类数 + native 方法数（两个口径分开写）",
        ],
        traps=[
            "把「文件名带 protect」当加固证据",
            "忽略 lib/arm64-v8a 里塞着 x86-64 库的跨 ABI 回退",
            "拿旧版本文档的数字当当前版本结论",
        ],
    ),
    Phase(
        key="shell",
        title="壳层（Java 侧）调用序与字符串解密器",
        entrance="明文 dex 类数异常少，或存在大量 native 声明",
        actions=[
            "apktool d 出 smali，grep ' native ' 统计",
            "dexdump -d 拿 attachBaseContext 的 invoke 序列（地址级）",
            "复现字符串解密器：const-string 总数 → 唯一明文数 → 指纹",
            "确认 shell 类的职责分工（门面类 / 工具类 / 解码类）",
        ],
        evidence=[
            "attachBaseContext 逐条 invoke 偏移",
            "唯一明文表 + sha256 指纹",
            "壳类清单（类名 / 方法数 / native 数 / 字段数）",
        ],
        traps=[
            "dexdump 对截断/拼接 dex 报 file_size 不匹配 ⇒ 必须先改 header 再重算 adler32",
            "把「出现次数」与「唯一明文数」混为一谈",
            "把某方法名当语义（如 detect_cache_raw 实际是恒返回常量的空壳）",
        ],
    ),
    Phase(
        key="dex",
        title="payload dex 解密链",
        entrance="确认存在加密 dex 容器",
        actions=[
            "定位容器：高熵区 + dex 魔数扫描 + 首块密文前 8 字节是否恒定",
            "定密钥：.bss 运行期注入 / .data 明文常量 / per-package 数据 三选一",
            "先试标准算法（RC4 / AES-CBC / ChaCha20 / 简单 XOR），再考虑自研",
            "解出后做结构自校验（adler32 + SHA-1 + 所有 *_off < file_size）",
            "修畸形 code_item 与非 4 对齐的 map 偏移；写回顺序 signature → checksum",
            "可加载性：dex2oat verify + 逐类加载计数（DexFile 优于 InMemoryDexClassLoader）",
        ],
        evidence=[
            "容器 offset/size/class_defs/md5（逐容器）",
            "密钥来源证据（磁盘搜不到时必须给动态 dump）",
            "类加载计数 x/y（x=成功数，y=总数）",
        ],
        traps=[
            "自校验通过就宣布明文正确（只证明与写入时一致）",
            "dex2oat verify EXIT=0 当字节码有效（ART 把 flow-through 当 W 级）",
            "用 InMemoryDexClassLoader 当唯一加载路径（会少加载一部分类）",
        ],
    ),
    Phase(
        key="native",
        title="native 库解密与检测面还原",
        entrance=".so 的 .text 极小，或磁盘态代码明显缺失",
        actions=[
            "挂 mprotect 找 RWX→R+X 那一对，长度即载荷长度",
            "Thread.backtrace 回溯调用者，定位 mini-loader",
            "读 loader 的描述符表（个数/数组/步长），逐项 dump",
            "在 stage-1 读点挂 MemoryAccessMonitor（传数组）取输入样本",
            "取「运行态密文 + 明文真值」→ 转 native-decryptor-recovery 流程",
            "检测面：逐原语按七问读（输入/判据/返回语义/失败分支/副作用/门控）",
        ],
        evidence=[
            "mprotect 事件（addr/len/prot）",
            "描述符表逐项（type/flags/off/vaddr/filesz）",
            "解码器零差异输出（两段不同长度 + 哈希）",
        ],
        traps=[
            "把 vaddr 当 file offset（加壳 .so 常见 file = vaddr ± 常数）",
            "capstone 批量 disasm 静默停止却以为区间没代码",
            "在 onLeave 里立刻读刚 mprotect 的页（竞态读到全 0）",
            "把 .bss 静态态（NOBITS 全零）当「不存在该数据」",
        ],
    ),
    Phase(
        key="verify",
        title="三态核对与交叉核验",
        entrance="任一阶段产出了准备写进交付文档的结论",
        actions=[
            "每条结论凑齐证据三元组，落三态",
            "对每条关键结论做一次反例实验（篡改 1 字节 / 换长度 / 断开门控）",
            "交另一个模型族独立审，只采纳带地址反证的意见",
            "用第二条独立路径复算关键数字（不同工具/不同实现）",
        ],
        evidence=[
            "正例输出 + 反例输出（成对）",
            "交叉核验记录（模型名 + 结论 + 采纳/驳回理由）",
            "双路复算结果一致性",
        ],
        traps=[
            "把子代理/车道的结论当已验证",
            "交叉核验只贴「一致」不贴反证",
            "用同一实现自证（自己写解析器又用自己验）",
        ],
    ),
    Phase(
        key="deliver",
        title="交付与账本",
        entrance="判据逐条有文档号与产物哈希",
        actions=[
            "按 docs/NN-主题-轮次-日期.md 一篇一主题",
            "README 总索引每篇一句，附录按轮次分段",
            "旧文档不删只加 ⚠️ 纠错横幅并指向新文档",
            "账本：LEDGER-R<N> / BACKLOG / CONVERGENCE 三件套",
        ],
        evidence=[
            "文档号 ↔ 判据编号 映射表",
            "纠错台账（原结论 → 现结论 → 根因 → 影响面）",
            "CONVERGENCE 里无 ❌ 项，🟡 项有书面理由",
        ],
        traps=[
            "把「文档篇数」当覆盖度",
            "「已知限制」当收敛理由（必须证明是客观事实并给等价替代验证）",
            "改旧文档正文导致历史证据丢失",
        ],
    ),
]

_PHASE_BY_KEY = {p.key: p for p in PHASES}


@dataclass
class Playbook:
    """一次逆向任务的阶段状态与证据账本。"""

    target: str
    phases: Dict[str, PhaseStatus] = field(default_factory=dict)
    evidence: Dict[str, List[Evidence]] = field(default_factory=dict)
    notes: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for p in PHASES:
            self.phases.setdefault(p.key, PhaseStatus.UNVERIFIED)
            self.evidence.setdefault(p.key, [])

    # ---- 状态推进 -------------------------------------------------------
    def mark(self, phase_key: str, status: PhaseStatus, note: str = "") -> None:
        if phase_key not in _PHASE_BY_KEY:
            raise KeyError(f"unknown phase: {phase_key}; expected one of {list(_PHASE_BY_KEY)}")
        self.phases[phase_key] = status
        if note:
            self.notes[phase_key] = note

    def add_evidence(self, phase_key: str, ev: Evidence) -> None:
        if not ev.is_complete():
            raise ValueError("evidence incomplete: location/command/artifact all required")
        self.evidence[phase_key].append(ev)

    # ---- 判定 -----------------------------------------------------------
    def blockers(self) -> List[Phase]:
        """返回「未验证」且缺证据的阶段（这些阶段不允许写结论）。"""
        return [
            _PHASE_BY_KEY[k]
            for k, st in self.phases.items()
            if st is PhaseStatus.UNVERIFIED and not self.evidence.get(k)
        ]

    def verified_phases(self) -> List[str]:
        return [k for k, st in self.phases.items() if st is PhaseStatus.VERIFIED]

    def can_claim_complete(self) -> bool:
        """全部阶段至少 INFERRED，且 VERIFIED 阶段都有完整证据。"""
        for k, st in self.phases.items():
            if st is PhaseStatus.UNVERIFIED:
                return False
            if st is PhaseStatus.VERIFIED:
                evs = self.evidence.get(k, [])
                if not evs or not all(e.is_complete() for e in evs):
                    return False
        return True

    # ---- 输出 -----------------------------------------------------------
    def render(self) -> str:
        lines = [f"# Reverse Playbook — {self.target}", ""]
        for p in PHASES:
            st = self.phases[p.key]
            evs = self.evidence.get(p.key, [])
            note = self.notes.get(p.key, "")
            lines.append(
                f"{st.symbol} **{p.key}** · {p.title}  ({len(evs)} 条证据){' — ' + note if note else ''}"
            )
        lines.append("")
        if self.blockers():
            lines.append("阻塞阶段：" + ", ".join(p.key for p in self.blockers()))
        else:
            lines.append("无阻塞阶段")
        completed = "可宣称完成" if self.can_claim_complete() else "不可宣称完成（见阻塞项）"
        lines.append(f"收敛判定：{completed}")
        return "\n".join(lines)

    def next_actions(self) -> List[str]:
        for p in PHASES:
            if self.phases[p.key] is not PhaseStatus.VERIFIED:
                return list(p.actions)
        return []


def phase_catalog() -> str:
    """人读目录：给 agent/人看每个阶段的入口、动作、证据、陷阱。"""
    out: List[str] = []
    for p in PHASES:
        out.append(f"## {p.key} · {p.title}")
        out.append(f"- 进入条件：{p.entrance}")
        out.append("- 必做：")
        out.extend(f"  - {a}" for a in p.actions)
        out.append("- 证据：")
        out.extend(f"  - {e}" for e in p.evidence)
        out.append("- 陷阱：")
        out.extend(f"  - {t}" for t in p.traps)
        out.append("")
    return "\n".join(out)
