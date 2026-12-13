"""加固自检清单 S1–S11（规则即数据）。

来源：dxvip 加固方案（doc88）+ 该项目 S1–S11 的真机/AVD 双向实测结果。
用途：对自家 App 工程（源码或反编译产物）做静态体检，输出「已落地 / 缺失 / 不适用」。

设计原则
--------
- 规则是**数据**（`HARDENING_RULES`），检查是**函数**（`audit_hardening`），
  这样 Sentinel 的 API/CLI 都能复用，也能被非 Python 的 agent 直接读表。
- 每条规则给出 `detect`（静态可检的判别依据）与 `evidence_required`（要什么才算落地），
  避免「写了代码 = 加固生效」的自欺。
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Dict, Iterable, List, Optional, Sequence


logger = logging.getLogger(__name__)


class RuleStatus(StrEnum):
    PRESENT = "present"  # 检出实现
    MISSING = "missing"  # 未检出
    NOT_APPLICABLE = "n/a"  # 目标不具备该前提（如无网络层）


@dataclass(frozen=True)
class HardeningRule:
    code: str  # S1..S11
    title: str
    goal: str  # 防什么
    detect: str  # 静态判别依据（给人/agent 读）
    patterns: Sequence[str]  # 正则（对源码/反编译文本）
    evidence_required: str  # 要什么才算真落地
    pitfall: str  # 最常见的形式主义

    def as_dict(self) -> Dict[str, object]:
        return {
            "code": self.code,
            "title": self.title,
            "goal": self.goal,
            "detect": self.detect,
            "patterns": list(self.patterns),
            "evidence_required": self.evidence_required,
            "pitfall": self.pitfall,
        }


HARDENING_RULES: List[HardeningRule] = [
    HardeningRule(
        code="S1",
        title="签名证书校验",
        goal="防重打包/二次签名分发",
        detect="启动早期比对 APK 签名摘要（SHA-256），不一致直接 fail-closed",
        patterns=[
            r"signatures",
            r"GET_SIGNATURES",
            r"SigningInfo",
            r"certificate",
            r"EXPECTED_CERT",
        ],
        evidence_required="真机 logcat 显示 gate ok=true；换签名包显示 fail-closed 原因",
        pitfall="只打印校验结果不断言（日志里有、逻辑里没有）",
    ),
    HardeningRule(
        code="S2",
        title="安装来源校验",
        goal="防侧载调试安装",
        detect="API<30 getInstallerPackageName；API30+ getInstallSourceInfo().getInitiatingPackageName()",
        patterns=[r"getInstallerPackageName", r"getInstallSourceInfo", r"getInitiatingPackageName"],
        evidence_required="git 安装与商店安装两种来源的判定输出",
        pitfall="用 startsWith 比对（com.android.vending.evil 会通过）",
    ),
    HardeningRule(
        code="S3",
        title="反调试 / 反注入",
        goal="防动态插桩（Frida/Xposed/ptrace）",
        detect="逐线程 TracerPid、maps 特征、27042 端口、fd 异常、注入库名",
        patterns=[
            r"TracerPid",
            r"/proc/self/maps",
            r"27042",
            r"frida",
            r"XposedBridge",
            r"debuggerConnected",
        ],
        evidence_required="注入真机后检测命中（正例）；无注入时零误报（负例）",
        pitfall="用改过名的自定义 Frida 当唯一验证（只能证明对该版本无效）",
    ),
    HardeningRule(
        code="S4",
        title="反模拟器",
        goal="防批量自动化",
        detect="ro.kernel.qemu / ro.product.model / 传感器数量 / 特征文件路径",
        patterns=[
            r"ro\.kernel\.qemu",
            r"goldfish",
            r"ranchu",
            r"sdk_gphone",
            r"Build\.FINGERPRINT",
        ],
        evidence_required="AVD 上 detected=true；真机 detected=false（双向）",
        pitfall="只做单向（模拟器上没测过就写「已实现」）",
    ),
    HardeningRule(
        code="S5",
        title="TLS Pinning",
        goal="防中间人抓包",
        detect="OkHttp CertificatePinner / 自签校验；生产域名必须与 pin 绑定",
        patterns=[
            r"CertificatePinner",
            r"pinnedClient",
            r"checkServerTrusted",
            r"sslSocketFactory",
        ],
        evidence_required="生产主机命中 pin；非生产主机 fail-closed 抛异常",
        pitfall="debug 分支裸 OkHttpClient 与生产分支混在一起用同一实例",
    ),
    HardeningRule(
        code="S6",
        title="dex 加密与运行期加载",
        goal="提高静态分析成本",
        detect="assets 下有非明文 dex（加密容器）；运行期解密后用 DexFile/InMemoryDexClassLoader 加载",
        patterns=[r"DexClassLoader", r"InMemoryDexClassLoader", r"DexFile", r"\.dex\.enc"],
        evidence_required="真机加载日志 + 错误密钥 fail-closed；明文类加载计数 100%",
        pitfall="只加密不校验（解密后不验 HMAC，篡改后崩溃而非拒绝）",
    ),
    HardeningRule(
        code="S7",
        title="完整性自校验",
        goal="防补丁/二次打包",
        detect="对关键文件段做摘要并与内置值比对；结果参与后续解密密钥派生",
        patterns=[r"MessageDigest", r"adler32", r"SHA-1", r"integrity", r"checksum"],
        evidence_required="改 1 字节 → 校验失败（正例）；不改 → 通过",
        pitfall="校验结果不参与控制流（算了但没用）",
    ),
    HardeningRule(
        code="S8",
        title="native 关键路径",
        goal="把关键算法下沉，提高逆向成本",
        detect="关键密钥/签名逻辑在 .so 里，Java 侧只有调用壳",
        patterns=[r"System\.loadLibrary", r"external fun", r"native "],
        evidence_required="Java 侧确实无算法实现（反编译确认）+ native 有对应导出",
        pitfall="下沉了但符号名暴露语义（Java_com_app_verifySign）",
    ),
    HardeningRule(
        code="S9",
        title="环境综合判定（多信号打分）",
        goal="避免单点检测被逐条击破",
        detect="多信号合成分数，阈值触发；输出 reasons 列表便于取证",
        patterns=[r"reasons", r"timings", r"gate ok=", r"emulator suspected"],
        evidence_required="模拟器/真机两组 reasons 差异；无注入时零误报",
        pitfall="信号之间相互独立无加权（一个误报就整体拒绝服务）",
    ),
    HardeningRule(
        code="S10",
        title="字符串不再明文",
        goal="防 strings 一把梭",
        detect="敏感常量以密文形式存在，运行期 reveal(index) 还原",
        patterns=[r"CIPHERS", r"reveal\(", r"StringVault", r"devSeed"],
        evidence_required="APK 内 grep 明文 0 命中；运行期打印与实际值一致",
        pitfall="只是 base64（等于没加密）；或种子硬编码在 dex 里",
    ),
    HardeningRule(
        code="S11",
        title="日志与异常收敛",
        goal="防信息泄露",
        detect="release 关闭 verbose；异常不打印栈到用户可见处",
        patterns=[r"Log\.d\(", r"printStackTrace", r"BuildConfig\.DEBUG"],
        evidence_required="release 包 logcat 无敏感字段",
        pitfall="用 BuildConfig.DEBUG 判分支但 AGP8 不再生成 BuildConfig",
    ),
]

_RULE_BY_CODE = {r.code: r for r in HARDENING_RULES}

# 只扫「实现面」，不扫文档：README 里出现 detect_cache_raw 之类字样
# 会让体检给出 100% 的假阳性（本项目实测踩过）。
DEFAULT_TEXT_EXT = {
    ".kt",
    ".java",
    ".smali",
    ".swift",
    ".m",
    ".mm",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".xml",
    ".gradle",
    ".kts",
    ".properties",
    ".pro",
    ".cmake",
}
AUDIT_DOC_EXT = {".md", ".txt", ".rst"}
SKIP_DIRS = {".git", "build", ".gradle", ".dart_tool", "__pycache__", "node_modules", ".idea"}


@dataclass
class RuleFinding:
    rule: HardeningRule
    status: RuleStatus
    hits: List[str] = field(default_factory=list)  # 命中的文件:行
    note: str = ""


@dataclass
class HardeningReport:
    root: str
    findings: List[RuleFinding]

    @property
    def present(self) -> List[HardeningRule]:
        return [f.rule for f in self.findings if f.status is RuleStatus.PRESENT]

    @property
    def missing(self) -> List[HardeningRule]:
        return [f.rule for f in self.findings if f.status is RuleStatus.MISSING]

    def score(self) -> float:
        applicable = [f for f in self.findings if f.status is not RuleStatus.NOT_APPLICABLE]
        if not applicable:
            return 0.0
        return round(
            len([f for f in applicable if f.status is RuleStatus.PRESENT]) / len(applicable), 4
        )

    def render(self) -> str:
        lines = [
            f"# 加固自检 — {self.root}",
            f"覆盖率: {self.score():.1%}（{len(self.present)}/{len(self.present) + len(self.missing)}）",
            "",
        ]
        for f in self.findings:
            mark = {
                RuleStatus.PRESENT: "✅",
                RuleStatus.MISSING: "❌",
                RuleStatus.NOT_APPLICABLE: "—",
            }[f.status]
            lines.append(
                f"{mark} {f.rule.code} {f.rule.title}" + (f"  ← {f.hits[0]}" if f.hits else "")
            )
            if f.status is RuleStatus.MISSING:
                lines.append(f"    需要: {f.rule.evidence_required}")
                lines.append(f"    常见形式主义: {f.rule.pitfall}")
        return "\n".join(lines)


def _iter_text_files(
    root: str, exts: Iterable[str] = DEFAULT_TEXT_EXT, max_files: int = 20000
) -> None:
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
        for name in filenames:
            if os.path.splitext(name)[1].lower() not in exts:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > 4 * 1024 * 1024:
                    continue
            except OSError as exc:
                logger.debug("skip unreadable file %s: %s", path, exc)
                continue
            yield path
            n += 1
            if n >= max_files:
                return


def audit_hardening(
    root: str,
    rules: Optional[Sequence[HardeningRule]] = None,
    exts: Optional[Iterable[str]] = None,
    max_hits_per_rule: int = 5,
) -> HardeningReport:
    """对工程/反编译目录做静态加固体检。

    这是**检出**而非**证明**：命中只说明代码里出现过相关调用，
    每条规则的 `evidence_required` 才是落地判据。
    """
    rules = list(rules or HARDENING_RULES)
    compiled = {r.code: [re.compile(p, re.IGNORECASE) for p in r.patterns] for r in rules}
    hits: Dict[str, List[str]] = {r.code: [] for r in rules}

    for path in _iter_text_files(root, exts or DEFAULT_TEXT_EXT):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, 1):
                    for code, pats in compiled.items():
                        if len(hits[code]) >= max_hits_per_rule:
                            continue
                        if any(p.search(line) for p in pats):
                            hits[code].append(f"{os.path.relpath(path, root)}:{lineno}")
        except OSError as exc:
            logger.warning("could not read %s during audit: %s", path, exc)
            continue

    findings: List[RuleFinding] = []
    for r in rules:
        h = hits[r.code]
        findings.append(
            RuleFinding(rule=r, status=RuleStatus.PRESENT if h else RuleStatus.MISSING, hits=h)
        )
    return HardeningReport(root=root, findings=findings)


def rules_table() -> str:
    """人读规则表（也便于 prompt 注入）。"""
    out = ["| 编号 | 主题 | 防什么 | 落地证据 | 形式主义陷阱 |", "|---|---|---|---|---|"]
    for r in HARDENING_RULES:
        out.append(f"| {r.code} | {r.title} | {r.goal} | {r.evidence_required} | {r.pitfall} |")
    return "\n".join(out)
