"""原生 SDK 供应链基线：采集 -> 判定 -> 报告。

背景：一次中型 App 逆向里 56 个 .so，其中相当比例是「从不加载」的死重。
判定死代码必须三实验齐全（静态引用 / 运行期 dlopen / 登记表为空），
单靠任何一条都会误判（字符串可被混淆、触发条件可能未满足）。

本模块只做**数据层**：解析基线表、按三实验证据给判定、输出报告；
采集与动态实验由 Sentinel 的 binary/dynamic 分析器产出后回填。
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence


# 导出计数口径：口径混用会让后续全表数字互相矛盾，必须显式标注
EXPORT_COUNT_MODES: Dict[str, str] = {
    "fnobj": "dynsym 中 num!=0 且 Type∈{FUNC,OBJECT} 且 Bind∈{GLOBAL,WEAK} 且 Ndx!=UND（排除 .dynsym[0] 与 STT_SECTION）",
    "nm_lines": "llvm-nm -D --defined-only 的行数（含 ABS，偏大）",
    "nm_split": "同上但按 \\r \\x0b \\x0c \\x1c-\\x1e \\x85 再切分（畸形符号名会让计数虚高）",
}


class LivenessVerdict(enum.StrEnum):
    ACTIVE = "active"  # 有加载证据
    CONDITIONAL = "conditional"  # 有引用但未观测到加载（可能条件触发）
    DEAD = "dead"  # 三实验齐全且全为否
    UNKNOWN = "unknown"  # 证据不足


@dataclass
class SdkRecord:
    """一行基线。字段命名与 Sentinel 的 ELF 分析器输出对齐。"""

    filename: str
    md5: str
    size: int
    abi: str = ""
    soname: str = ""
    text_size: int = 0
    exports: int = 0
    export_mode: str = "fnobj"
    java_symbols: int = 0  # Java_* 导出数
    has_jni_onload: bool = False
    has_register_natives: bool = False
    vendor: str = ""
    capability: str = ""
    touchpoint: str = ""  # java-jni / register-natives / dart-ffi / unity / c-export
    # 三实验证据
    static_refs: Optional[int] = None  # dex/smali 里对该 SDK 的引用数（None=未测）
    dlopen_seen: Optional[bool] = None  # 运行期是否观测到加载
    registry_entries: Optional[int] = None  # 强制 dlopen 后登记表条目数
    verdict: LivenessVerdict = LivenessVerdict.UNKNOWN
    notes: str = ""

    def is_packed(self) -> bool:
        """加壳特征：.text 极小但体积不小，或 SONAME 与文件名不一致。"""
        name_stem = self.filename.rsplit(".so", 1)[0]
        soname_stem = (self.soname or "").rsplit(".so", 1)[0]
        soname_mismatch = bool(soname_stem) and soname_stem != name_stem
        tiny_text = 0 < self.text_size < 4096
        return soname_mismatch or tiny_text

    def as_dict(self) -> Dict[str, object]:
        d = dict(self.__dict__)
        d["verdict"] = self.verdict.value
        d["packed"] = self.is_packed()
        return d


def judge_liveness(rec: SdkRecord) -> LivenessVerdict:
    """三实验判定。缺任一条就降级为 CONDITIONAL/UNKNOWN，不许直接判 DEAD。"""
    if rec.dlopen_seen is True:
        return LivenessVerdict.ACTIVE
    static_zero = rec.static_refs == 0
    registry_empty = rec.registry_entries == 0
    dlopen_no = rec.dlopen_seen is False

    if rec.dlopen_seen is False:
        # 三实验全否才判死；只否一两项时先给 CONDITIONAL，逼着补齐
        if static_zero and registry_empty:
            return LivenessVerdict.DEAD
        return LivenessVerdict.CONDITIONAL
    if rec.dlopen_seen is None:
        # 未做动态实验：静态/登记表任一为零也只能算待验证
        if static_zero and registry_empty:
            return LivenessVerdict.CONDITIONAL
        return LivenessVerdict.UNKNOWN
    return LivenessVerdict.UNKNOWN


@dataclass
class SdkBaseline:
    records: List[SdkRecord] = field(default_factory=list)
    source: str = ""

    # ---- 统计 -----------------------------------------------------------
    def total_size(self) -> int:
        return sum(r.size for r in self.records)

    def by_verdict(self) -> Dict[str, List[SdkRecord]]:
        out: Dict[str, List[SdkRecord]] = {}
        for r in self.records:
            out.setdefault(r.verdict.value, []).append(r)
        return out

    def packed(self) -> List[SdkRecord]:
        return [r for r in self.records if r.is_packed()]

    def dead_size_ratio(self) -> float:
        if not self.records:
            return 0.0
        dead = sum(r.size for r in self.records if r.verdict is LivenessVerdict.DEAD)
        return round(dead / max(self.total_size(), 1), 4)

    def mixed_export_modes(self) -> bool:
        return len({r.export_mode for r in self.records}) > 1

    # ---- 报告 -----------------------------------------------------------
    def render(self) -> str:
        lines = [
            f"# SDK 供应链基线 — {self.source or '(unnamed)'}",
            f"库数: {len(self.records)}  总体积: {self.total_size() / 1024 / 1024:.1f}MB  "
            f"死代码体积占比: {self.dead_size_ratio():.1%}",
            "",
            "| 文件 | 大小 | SONAME | 导出 | Java_* | JNI_OnLoad | 厂商 | 触点 | 判定 |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for r in sorted(self.records, key=lambda x: -x.size):
            lines.append(
                f"| {r.filename} | {r.size / 1024:.0f}K | {r.soname or '-'} | {r.exports}({r.export_mode}) "
                f"| {r.java_symbols} | {'Y' if r.has_jni_onload else '-'} | {r.vendor or '-'} "
                f"| {r.touchpoint or '-'} | {r.verdict.value} |"
            )
        if self.mixed_export_modes():
            lines.append("")
            lines.append("⚠️ 表中混用了多种导出计数口径，横向比较前需统一：")
            for mode in {r.export_mode for r in self.records}:
                lines.append(f"  - {mode}: {EXPORT_COUNT_MODES.get(mode, '未定义')}")
        dead = self.by_verdict().get("dead", [])
        if dead:
            lines.append("")
            lines.append(
                f"## 可删除候选（{len(dead)} 个，{sum(r.size for r in dead) / 1024 / 1024:.1f}MB）"
            )
            for r in dead:
                lines.append(
                    f"- {r.filename} — 三实验证据齐全{('，' + r.notes) if r.notes else ''}"
                )
        return "\n".join(lines)


def parse_baseline_tsv(text: str, source: str = "") -> SdkBaseline:
    """解析基线 TSV。

    必需列（顺序固定）: filename md5 size exports
    可选列（存在则填）  : abi soname text_size java_symbols has_jni_onload export_mode
    以 `#` 开头的行忽略。
    """
    records: List[SdkRecord] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        filename, md5, size, exports = parts[0], parts[1], parts[2], parts[3]
        rec = SdkRecord(
            filename=filename,
            md5=md5,
            size=int(size or 0),
            exports=int(exports or 0),
        )
        if len(parts) > 4 and parts[4]:
            rec.abi = parts[4]
        if len(parts) > 5 and parts[5]:
            rec.soname = parts[5]
        if len(parts) > 6 and parts[6]:
            rec.text_size = int(parts[6])
        if len(parts) > 7 and parts[7]:
            rec.java_symbols = int(parts[7])
        if len(parts) > 8 and parts[8]:
            rec.has_jni_onload = parts[8].lower() in {"1", "true", "y", "yes"}
        if len(parts) > 9 and parts[9]:
            rec.export_mode = parts[9]
        records.append(rec)
    return SdkBaseline(records=records, source=source)


def apply_liveness(baseline: SdkBaseline, evidence: Dict[str, Dict[str, object]]) -> SdkBaseline:
    """回填三实验证据并重算判定。

    evidence 形如 {"libfoo.so": {"static_refs": 0, "dlopen_seen": False, "registry_entries": 0}}
    """
    for rec in baseline.records:
        ev = evidence.get(rec.filename)
        if not ev:
            continue
        if "static_refs" in ev:
            rec.static_refs = int(ev["static_refs"])  # type: ignore[arg-type]
        if "dlopen_seen" in ev:
            rec.dlopen_seen = bool(ev["dlopen_seen"])
        if "registry_entries" in ev:
            rec.registry_entries = int(ev["registry_entries"])  # type: ignore[arg-type]
        rec.verdict = judge_liveness(rec)
    return baseline


def replace_plan(baseline: SdkBaseline) -> str:
    """给出三档替换/处置建议。"""
    groups = baseline.by_verdict()
    out = ["# 处置建议", ""]
    if groups.get("dead"):
        out.append("## 可直接移除（死代码）")
        out += [
            f"- {r.filename}（{r.size / 1024:.0f}K，{r.vendor or '未知厂商'}）"
            for r in groups["dead"]
        ]
        out.append("")
    if groups.get("conditional"):
        out.append("## 需进一步验证（有引用但未观测加载）")
        out += [
            f"- {r.filename}：补运行时 dlopen 全覆盖或触发条件分析" for r in groups["conditional"]
        ]
        out.append("")
    if groups.get("active"):
        out.append("## 保留（活跃）")
        out += [f"- {r.filename}：{r.capability or '功能面待补'}" for r in groups["active"]]
    return "\n".join(out)
