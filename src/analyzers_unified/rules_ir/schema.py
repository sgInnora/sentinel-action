"""统一规则 IR (Intermediate Representation) — W1-B9 / R7 裁决 / N4 升级

单一规则表示层: engine 标签 + match.body 保留原 DSL + 统一元数据层
(maps/confidence/suppress), 供 FP 融合管道与金标准 harness 消费。

N4 四件套升级 (round_N4_batches.md):
1. 版本谱系: schema_version + source.upstream_version + imported_at
2. 多引擎加载器: regex/apkleaks/nuclei/semgrep/quark/yara/stix
3. 52 项映射: ABSORPTION_MAP (ledger ID → 加载器)
4. 消费方接入: get_rules_for_engine() 供分析管线消费

设计裁决 (round_07.md):
- IR 是目录层 + 归一谓词层, 不强制归一为单一 DSL
- match.engine 标记执行引擎; match.body 保留原格式
- 元数据 (maps/confidence/suppress) 是统一层

Ref: .planning/competitor_absorption_20261026/round_07.md + round_N4_batches.md
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional


class RuleEngine(StrEnum):
    """规则执行引擎标签 (match.body 的解释器)。"""

    SEMGREP = "semgrep"  # Semgrep YAML (AST + 元变量)
    NUCLEI = "nuclei"  # Nuclei YAML (matcher DSL)
    QUARK = "quark"  # Quark JSON (API 行为链)
    YARA = "yara"  # YARA (字节模式)
    REGEX = "regex"  # 纯正则 (APKLeaks 式扁平规则)


class RuleStatus(StrEnum):
    """规则生命周期状态 (金标准验证门控)。"""

    DRAFT = "draft"  # 导入未验证
    VALIDATED = "validated"  # 金标准通过, 可启用
    DEPRECATED = "deprecated"  # 已弃用


@dataclass
class RuleSource:
    """规则来源溯源 (许可审计 + 上游同步 + 版本谱系)。"""

    format: str  # 来源格式 (semgrep_yaml/nuclei_yaml/quark_json/yara/apkleaks_json/stix)
    uri: str  # 上游 URI (repo/file)
    hash: str = ""  # 上游内容 hash (变更检测)
    license: str = ""  # 许可 (Apache-2.0/MIT/GPL/...)
    imported_at: str = ""  # ISO 时间戳 (版本谱系)
    upstream_version: str = ""  # 上游版本 tag/commit (版本谱系)
    absorption_id: str = ""  # absorption_ledger.md 中的项 ID (52 项映射)


@dataclass
class RuleMatch:
    """匹配逻辑 — engine 标签 + 原 DSL 保留 (R7 混合架构)。"""

    engine: RuleEngine
    body: str  # 原 DSL 文本 (保留语义, 不强制归一)
    metavars: List[str] = field(default_factory=list)  # 可选归一谓词 (元变量名)


@dataclass
class RuleMaps:
    """合规映射 — FP 融合与报告引擎的统一消费层。"""

    cwe: List[str] = field(default_factory=list)  # ["CWE-79", ...]
    masvs: List[str] = field(default_factory=list)  # ["MASVS-STORAGE-1", ...]
    attack: List[str] = field(default_factory=list)  # ["T1404", ...] ATT&CK 技术 ID


@dataclass
class RuleSuppress:
    """误报抑制条目 (R7 FP 融合管道的规则级输入)。"""

    kind: str  # metavariable | versioned | whitelist
    pattern: str  # 抑制模式 (元变量条件/版本区间/类签名)
    scope: str = "rule"  # rule | finding
    expires: str = ""  # 版本化抑制的过期 (ISO 日期)


@dataclass
class RuleIR:
    """统一规则 IR — 单一规则表示 (R7 裁决的 canonical schema)。

    Usage::

        rule = RuleIR(
            id="APKLEAKS-001",
            match=RuleMatch(engine=RuleEngine.REGEX, body=r"sk_live_[0-9a-zA-Z]{24}"),
            maps=RuleMaps(cwe=["CWE-798"]),
            confidence=0.9,
        )
        rule.content_hash  # 内容寻址 (R13 统一版本管理)
    """

    id: str  # 规范化 ID (如 APKLEAKS-001)
    version: str = "1.0.0"  # semver
    name: str = ""  # 人类可读名
    description: str = ""
    status: RuleStatus = RuleStatus.DRAFT
    source: Optional[RuleSource] = None
    match: Optional[RuleMatch] = None
    maps: RuleMaps = field(default_factory=RuleMaps)
    confidence: float = 0.5  # 0-1 (金标准调准后更新)
    suppress: List[RuleSuppress] = field(default_factory=list)
    severity: str = "medium"  # info|low|medium|high|critical
    tags: List[str] = field(default_factory=list)

    # ------------------------------------------------------------------
    # 内容寻址 (R13: hook 资产/LLM 缓存/规则 IR 共用统一版本管理)
    # ------------------------------------------------------------------

    @property
    def content_hash(self) -> str:
        """内容寻址 hash — 规则语义变更检测 (版本管理的唯一依据)。"""
        payload = json.dumps(
            {
                "id": self.id,
                "match": asdict(self.match) if self.match else None,
                "maps": asdict(self.maps),
                "suppress": [asdict(s) for s in self.suppress],
                "severity": self.severity,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        """序列化 (manifest/持久化用)。"""
        d = asdict(self)
        d["content_hash"] = self.content_hash
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> RuleIR:
        """反序列化 (round-trip 测试的基础)。"""
        d = dict(d)
        d.pop("content_hash", None)
        if isinstance(d.get("match"), dict):
            m = d["match"]
            m["engine"] = RuleEngine(m["engine"])
            d["match"] = RuleMatch(**m)
        if isinstance(d.get("maps"), dict):
            d["maps"] = RuleMaps(**d["maps"])
        if isinstance(d.get("source"), dict):
            d["source"] = RuleSource(**d["source"])
        if isinstance(d.get("suppress"), list):
            d["suppress"] = [RuleSuppress(**s) if isinstance(s, dict) else s for s in d["suppress"]]
        if isinstance(d.get("status"), str):
            d["status"] = RuleStatus(d["status"])
        return cls(**d)


# ----------------------------------------------------------------------
# 多引擎加载器 (N4 四件套 #2) — 每引擎一个加载入口
# ----------------------------------------------------------------------


def load_apkleaks_style(flat: Dict[str, Any], source_uri: str = "") -> List[RuleIR]:
    """APKLeaks 式扁平规则 (key→regex 或 key→[regex,...]) → List[RuleIR]。

    v2_ext_apkleaks 规格: regexes.json 为扁平 JSON, 无分类/严重度字段。
    Apache-2.0 可直接 vendor (absorption_ledger #6)。
    """
    rules: List[RuleIR] = []
    for name, pattern in flat.items():
        patterns = pattern if isinstance(pattern, list) else [pattern]
        for i, p in enumerate(patterns):
            rules.append(
                RuleIR(
                    id=(
                        f"APKLEAKS-{name.upper().replace(' ', '-')}-{i}"
                        if len(patterns) > 1
                        else f"APKLEAKS-{name.upper().replace(' ', '-')}"
                    ),
                    name=name,
                    match=RuleMatch(engine=RuleEngine.REGEX, body=str(p)),
                    confidence=0.7,  # 上游社区规则, 初始置信度
                    tags=["apkleaks", "secret-detection"],
                    source=RuleSource(
                        format="apkleaks_json",
                        uri=source_uri or "https://github.com/dwisiswant0/apkleaks",
                        license="Apache-2.0",
                        imported_at=datetime.now(UTC).isoformat(),
                        absorption_id="6",
                    ),
                )
            )
    return rules


def load_nuclei_style(rules: List[Dict[str, Any]], source_uri: str = "") -> List[RuleIR]:
    """Nuclei 模板语义 → List[RuleIR] (v2_ext_nuclei 规格: id/info/matchers)。

    仅提取可映射字段 (id/description/severity/tags/matcher 语义摘要);
    完整 matcher DSL 不归一 (R7 混合架构: body 保留原 YAML)。
    """
    result: List[RuleIR] = []
    for t in rules:
        info = t.get("info", {})
        # nuclei schema: matchers 嵌套在 http[].matchers (v2_ext_nuclei 规格)
        http_blocks = t.get("http", [])
        matchers = (
            [m for blk in http_blocks for m in blk.get("matchers", [])]
            if http_blocks
            else t.get("matchers", [])
        )
        body = (
            json.dumps({"matchers": matchers}, ensure_ascii=False)
            if matchers
            else json.dumps(t, ensure_ascii=False)
        )
        result.append(
            RuleIR(
                id=f"NUCLEI-{t.get('id', 'unknown')}",
                name=info.get("name", ""),
                description=info.get("description", ""),
                match=RuleMatch(engine=RuleEngine.NUCLEI, body=body),
                severity=info.get("severity", "medium"),
                tags=info.get("tags", "").split(",") if isinstance(info.get("tags"), str) else [],
                confidence=0.6,
                source=RuleSource(
                    format="nuclei_yaml",
                    uri=source_uri,
                    license="MIT",
                    imported_at=datetime.now(UTC).isoformat(),
                    absorption_id="39",
                ),
            )
        )
    return result


def load_quark_style(rules: List[Dict[str, Any]], source_uri: str = "") -> List[RuleIR]:
    """Quark 行为规则 (crime/action/api) → List[RuleIR] (v2_ext_quark 规格)。"""
    result: List[RuleIR] = []
    for r in rules:
        result.append(
            RuleIR(
                id=f"QUARK-{r.get('crime', 'unknown').upper().replace(' ', '-')}",
                name=r.get("crime", ""),
                match=RuleMatch(engine=RuleEngine.QUARK, body=json.dumps(r, ensure_ascii=False)),
                confidence=0.7,
                tags=["quark", "behavior"],
                source=RuleSource(
                    format="quark_json",
                    uri=source_uri,
                    license="GPL-3.0(clean-room)",
                    imported_at=datetime.now(UTC).isoformat(),
                    absorption_id="24",
                ),
            )
        )
    return result


def load_semgrep_style(rules: List[Dict[str, Any]], source_uri: str = "") -> List[RuleIR]:
    """Semgrep 规则 (pattern/metavariables) → List[RuleIR] (v2_ext_semgrep 规格)。"""
    result: List[RuleIR] = []
    for r in rules:
        rid = r.get("id", "unknown")
        result.append(
            RuleIR(
                id=f"SEMGREP-{rid}",
                name=rid,
                match=RuleMatch(
                    engine=RuleEngine.SEMGREP,
                    body=json.dumps(r, ensure_ascii=False),
                    metavars=list(r.get("metadata", {}).get("metavariables", [])),
                ),
                severity=r.get("severity", "medium"),
                confidence=0.7,
                source=RuleSource(
                    format="semgrep_yaml",
                    uri=source_uri,
                    license="LGPL-2.1(pattern)",
                    imported_at=datetime.now(UTC).isoformat(),
                    absorption_id="35",
                ),
            )
        )
    return result


def load_yara_style(rules: List[Dict[str, Any]], source_uri: str = "") -> List[RuleIR]:
    """YARA 规则 (name/strings/condition) → List[RuleIR] (v2_ext_apkid 分类法)。"""
    result: List[RuleIR] = []
    for r in rules:
        result.append(
            RuleIR(
                id=f"YARA-{r.get('name', 'unknown').upper()}",
                name=r.get("name", ""),
                match=RuleMatch(engine=RuleEngine.YARA, body=json.dumps(r, ensure_ascii=False)),
                confidence=0.7,
                tags=r.get("tags", []),
                source=RuleSource(
                    format="yara",
                    uri=source_uri,
                    license="clean-room",
                    imported_at=datetime.now(UTC).isoformat(),
                    absorption_id="23",
                ),
            )
        )
    return result


PACKS_DIR = Path(__file__).parent / "packs"


def load_pack(pack_name: str) -> List[RuleIR]:
    """加载规则包 (packs/<name>.yaml → List[RuleIR])。

    Wave2 资产导入 (MASTG 用例 / ATT&CK STIX) 的统一入口。
    """
    pack_path = PACKS_DIR / f"{pack_name}.yaml"
    if not pack_path.exists():
        raise FileNotFoundError(f"Rule pack not found: {pack_path}")

    import yaml  # 延迟导入 (PyYAML 为可选依赖)

    raw = yaml.safe_load(pack_path.read_text(encoding="utf-8"))
    rules = raw.get("rules", []) if isinstance(raw, dict) else raw
    return [RuleIR.from_dict(r) for r in rules]


# 52 项映射表 (N4 四件套 #3) — ledger ID → 加载器/消费方
ABSORPTION_MAP: Dict[str, Dict[str, str]] = {
    "1": {"project": "JADX", "loader": "pipeline_integration", "consumer": "apk_pipeline"},
    "2": {
        "project": "angr-management",
        "loader": "pipeline_integration",
        "consumer": "symbolic_engine",
    },
    "3": {"project": "Capstone", "loader": "pipeline_integration", "consumer": "disasm_core"},
    "4": {"project": "Trivy+Syft", "loader": "pipeline_integration", "consumer": "ci_gate"},
    "5": {
        "project": "OWASP ZAP",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "6": {"project": "APKLeaks", "loader": "load_apkleaks_style", "consumer": "rules_ir"},
    "7": {
        "project": "ALEAPP+iLEAPP",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "8": {"project": "Procyon", "loader": "pipeline_integration", "consumer": "java_decompile"},
    "9": {"project": "Fernflower", "loader": "pipeline_integration", "consumer": "deobf_engine"},
    "10": {
        "project": "Jazzer",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "11": {
        "project": "OSS-Fuzz+ClusterFuzz",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "12": {"project": "Domato+Dharma", "loader": "pattern_adoption", "consumer": "fuzz_engine"},
    "13": {"project": "Epic hooking", "loader": "pipeline_integration", "consumer": "dynamic_hook"},
    "14": {"project": "Objection plugins", "loader": "pattern_adoption", "consumer": "plugin_arch"},
    "15": {"project": "Arxan", "loader": "pattern_adoption", "consumer": "pe_analysis"},
    "16": {"project": "网易易盾", "loader": "pattern_adoption", "consumer": "game_analysis"},
    "17": {
        "project": "Falco",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "18": {
        "project": "Tetragon",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "19": {
        "project": "Tracee",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "20": {
        "project": "VulDeePecker+SySeVR",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "21": {
        "project": "AndroGuard",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "22": {
        "project": "Whale hooking",
        "loader": "pipeline_integration",
        "consumer": "dynamic_hook",
    },
    "23": {"project": "APKiD", "loader": "load_yara_style", "consumer": "rules_ir"},
    "24": {"project": "Quark-Engine", "loader": "load_quark_style", "consumer": "rules_ir"},
    "25": {
        "project": "Mariana Trench+Sparta",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "26": {"project": "Apktool", "loader": "pipeline_integration", "consumer": "resource_analysis"},
    "27": {
        "project": "Ghidra(+IDA范式)",
        "loader": "pipeline_integration",
        "consumer": "full_scan",
    },
    "28": {
        "project": "Radare2",
        "loader": "pipeline_integration",
        "consumer": "tool_orchestration",
    },
    "29": {"project": "House Frida", "loader": "pipeline_integration", "consumer": "hook_assets"},
    "30": {"project": "Drozer", "loader": "pipeline_integration", "consumer": "android_deep"},
    "31": {"project": "AppMon", "loader": "pipeline_integration", "consumer": "dynamic_hook"},
    "32": {"project": "LIEF", "loader": "pipeline_integration", "consumer": "format_parser"},
    "33": {"project": "Qiling", "loader": "pattern_adoption", "consumer": "iot_dynamic"},
    "34": {"project": "BAP", "loader": "pipeline_integration", "consumer": "ir_pass"},
    "35": {"project": "Semgrep(+Bearer)", "loader": "load_semgrep_style", "consumer": "rules_ir"},
    "36": {
        "project": "OWASP Dependency-Check",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "37": {
        "project": "OSV-Scanner",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "38": {
        "project": "Grype",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "39": {"project": "Nuclei", "loader": "load_nuclei_style", "consumer": "rules_ir"},
    "40": {
        "project": "httpx",
        "loader": "pipeline_integration",
        "consumer": "pipeline_integration",
    },
    "41": {"project": "YARA", "loader": "load_yara_style", "consumer": "rules_ir"},
    "42": {"project": "Cuckoo", "loader": "pattern_adoption", "consumer": "sandbox_sched"},
    "43": {
        "project": "Dr Memory+Valgrind",
        "loader": "pattern_adoption",
        "consumer": "fp_suppress",
    },
    "44": {"project": "Infer", "loader": "pipeline_integration", "consumer": "ci_gate"},
    "45": {"project": "PMD", "loader": "pipeline_integration", "consumer": "smali_rules"},
    "46": {"project": "APKDeepLens", "loader": "pipeline_integration", "consumer": "apk_report"},
    "47": {"project": "r2frida", "loader": "pipeline_integration", "consumer": "dyn_static_bridge"},
    "48": {"project": "QBDI", "loader": "pipeline_integration", "consumer": "dbi_instrument"},
    "49": {"project": "MASTG", "loader": "load_pack", "consumer": "rules_ir"},
    "50": {"project": "ATT&CK", "loader": "load_pack", "consumer": "rules_ir"},
    "51": {"project": "Fuzz4All", "loader": "pattern_adoption", "consumer": "fuzz_gen"},
    "52": {
        "project": "MVT+PlayIntegrity+Echidna",
        "loader": "pattern_adoption",
        "consumer": "ioc_integrity",
    },
}


# 消费方接入 (N4 四件套 #4) — 分析管线查询入口
def get_rules_for_engine(engine: RuleEngine, status: Optional[RuleStatus] = None) -> List[RuleIR]:
    """按引擎查询已加载规则 (分析管线消费入口)。

    Wave2 资产导入后, full_scan/FP 过滤器经此消费规则。
    当前从内存注册表查询; Wave2 接 manifest 持久化。
    """
    return [
        r
        for r in _REGISTRY
        if r.match and r.match.engine == engine and (status is None or r.status == status)
    ]


_REGISTRY: List[RuleIR] = []


def register_rules(rules: List[RuleIR]) -> int:
    """注册规则到内存注册表 (加载器调用; 返回注册数)。"""
    existing = {r.id for r in _REGISTRY}
    new = [r for r in rules if r.id not in existing]
    _REGISTRY.extend(new)
    return len(new)


def registry_stats() -> Dict[str, int]:
    """注册表统计 (按引擎计数 — 消费方可观测性)。"""
    stats: Dict[str, int] = {}
    for r in _REGISTRY:
        if r.match:
            stats[r.match.engine.value] = stats.get(r.match.engine.value, 0) + 1
    return stats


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
