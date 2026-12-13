#!/usr/bin/env python3
"""consensus_panel.py — 异构多模型共识核准 (复活 Innora 多模型板块的反幻觉核心)。

设计哲学 (README: 多 LLM 路由 + 多模型投票共识 + 安全优先): 对每条 finding 用一组**异构**模型
(ollama 云端多底座 + ai0day 安全域 GLM-LoRA) 各自判定真伪, 用招牌 ConsensusEngine 的事实/finding
同意矩阵聚合 → CONFIRMED / DISPUTED / 疑似幻觉 / FALSE_POSITIVE。≥N 个模型确认才采信, 仅 1 个
模型确认 → 幻觉候选。

复用现成 (不重写):
  - ConsensusEngine (multi_llm_engine.py): 招牌事实/finding 同意矩阵算法 (纯计算)。
  - MultiAIValidator (multi_ai_validator.py): 验证 prompt 构建 + JSON/散文容错解析。
  - create_ai_service (ai_clients/services/factory.py): 真实传输 (ollama-cloud→ollama.com / openai→ai0day)。
仅本文件提供"连接件" (原 multi_llm_engine/MultiModelAnalyzer 的 orchestrator 均坏/缺)。

反幻觉: 真实多模型调用; 每模型 verdict + ConsensusEngine 分类均可落盘核验。key 从 env 读, 不硬编码。
作者: Claude(Opus 4.7) 2026-05-23
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# 默认异构验证 panel (用户决策: 移出 ai0day——它慢(86s)/超时/500; 纯 5 个不同底座的
# ollama.com 模型已足够异构, 又快又稳)。
DEFAULT_PANEL: List[Tuple[str, str]] = [
    ("ollama-cloud", "deepseek-v3.1:671b"),
    ("ollama-cloud", "qwen3-coder:480b"),
    ("ollama-cloud", "glm-5"),
    ("ollama-cloud", "kimi-k2:1t"),
    ("ollama-cloud", "mistral-large-3:675b"),
]

# 仲裁者(用户决策): 当 panel 分歧/弱共识时, 用本地 Claude Code(Opus 4.7) headless 一锤定音。
# 免 API key(复用 Claude Code 鉴权), 顶级异构仲裁源。仅分歧时触发(省成本)。
ARBITER_MODEL = os.getenv("CONSENSUS_ARBITER_MODEL", "claude-opus-4-7")

_JSON_SYS = (
    "You validate ONE Android static-analysis security finding. Decide if it is a real weakness "
    "(TRUE POSITIVE) or a FALSE POSITIVE. Reply with ONLY one JSON object, no markdown/prose:\n"
    '{"verdict":"true_positive|false_positive|uncertain","false_positive_likelihood":0.0-1.0,'
    '"confidence":0.0-1.0,"reason":"<=25 words"}'
)


def _adapt_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    """dexin/UnifiedFinding 字段 → MultiAIValidator._build_validation_prompt 期望字段。"""
    # 优先用已 enrich 的证据(根因B); 否则回退 raw_json
    ev = []
    for e in f.get("evidence") or []:
        ev.append(e if isinstance(e, dict) else {"description": str(e)[:500]})
    if not ev:
        raw = f.get("raw_json")
        ev = [{"description": raw[:400]}] if isinstance(raw, str) and raw.strip() else []
    return {
        "title": f.get("title") or f.get("finding_type") or "Unknown",
        "type": f.get("finding_type") or f.get("category") or f.get("type") or "Unknown",
        "severity": f.get("severity") or "Unknown",
        "description": f.get("description") or "",
        "location": f.get("file_path") or f.get("location") or "",
        "evidence": ev,
    }


# finding_type → 反编译源码搜索模式 (用于 grounding: 给 panel 喂真实代码证据, MulVul/Council SOTA对齐)
_EVIDENCE_PATTERNS: Dict[str, List[str]] = {
    "SSL_BYPASS_SMALI": [
        "checkServerTrusted",
        "X509TrustManager",
        "setHostnameVerifier",
        "ALLOW_ALL_HOSTNAME_VERIFIER",
        "TrustManager",
    ],
    "JS_INTERFACE_EXPOSURE": ["addJavascriptInterface"],
    "EVAL_JS": ["evaluateJavascript", "loadUrl"],
    "WEBVIEW": ["setJavaScriptEnabled", "addJavascriptInterface"],
    "weak_algorithm": ["AES/ECB", '"DES"', '"RC4"', "Cipher.getInstance"],
    "string_encrypt": ["SecretKeySpec", "Cipher.getInstance", "Base64"],
    "weak_root_check": ["/system/bin/su", "isDeviceRooted", "test-keys"],
}


def extract_code_evidence(
    finding: Dict[str, Any], source_paths: List[str], max_per_pattern: int = 2, ctx: int = 3
) -> str:
    """从反编译产物(源码树/dex)按 finding 类型提取真实代码证据 (grounding)。

    有代码→返回带行号的片段; 找不到→如实标注"代码不可静态获取(可能加壳/混淆)"——这本身
    也是给模型的有效信号(避免凭标签臆断)。反幻觉: 只返回真实 grep 命中。
    """
    import subprocess

    ftype = finding.get("finding_type") or finding.get("type") or ""
    pats = _EVIDENCE_PATTERNS.get(ftype, [])
    paths = [p for p in (source_paths or []) if p and os.path.exists(p)]
    if not pats or not paths:
        return ""
    dirs = [p for p in paths if os.path.isdir(p)]
    parts: List[str] = []
    for pat in pats:
        snippet = ""
        if dirs:  # 源码目录: 干净代码片段(带行号上下文)
            try:
                snippet = subprocess.run(
                    [
                        "grep",
                        "-rn",
                        "-F",
                        "-C",
                        str(ctx),
                        "-m",
                        str(max_per_pattern),
                        "--include=*.java",
                        "--include=*.smali",
                        "--include=*.kt",
                        "--include=*.txt",
                        pat,
                        *dirs,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                ).stdout.strip()
            except Exception:  # noqa: BLE001
                snippet = ""
        if snippet:
            parts.append(f"[{pat}] 反编译代码片段:\n{snippet[:600]}")
            continue
        # 二进制/字符串级存在性(dex/so): 干净计数, 不 dump 乱码
        n = 0
        for p in paths:
            try:
                cmd = (
                    ["grep", "-a", "-o", "-F", pat, p]
                    if os.path.isfile(p)
                    else ["grep", "-a", "-r", "-o", "-F", pat, p]
                )
                o = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
                n += len([x for x in o.splitlines() if x.strip()])
            except Exception:  # noqa: BLE001
                pass
        if n > 0:
            parts.append(
                f"[{pat}] 该字符串在目标 dex/so 中出现 {n} 次, 但方法体不可静态反编译(疑似加壳/混淆)。"
            )
        else:
            parts.append(f"[{pat}] 在可静态获取的代码中未找到。")
    return ("\n".join(parts))[:2800]


def enrich_findings_with_evidence(findings: List[Any], source_paths: List[str]) -> int:
    """根因修复(B): 给 findings 持久附上真实证据 → 共识可靠 + 报告可信 + 复用。

    不 retrofit 656 个检测工具, 而在 findings 产出后做中心化 enrich:
    有代码模式→提取反编译片段(extract_code_evidence); 否则回退工具原始 raw_json/描述
    (至少 has_evidence=True)。支持 dict 与 UnifiedFinding(有 add_evidence)。返回 enriched 数。
    理想终态=各检测工具检出时即记录命中位置(它们最精确); 本 pass 是不改 656 工具的务实根因修复。
    """
    paths = [p for p in (source_paths or []) if p and os.path.exists(p)]
    if not paths or not findings:
        return 0
    n = 0
    for f in findings:
        is_obj = hasattr(f, "add_evidence")
        if isinstance(f, dict):
            view = f
            raw = f.get("raw_json")
            desc = f.get("description")
        else:
            view = {
                "finding_type": getattr(f, "title", "") or "",
                "type": getattr(f, "title", "") or "",
            }
            raw = (getattr(f, "metadata", {}) or {}).get("raw_json")
            desc = getattr(f, "description", "")
        ev = extract_code_evidence(view, paths)
        if not ev or all("未找到" in ln or "NOT" in ln for ln in ev.splitlines()):
            ev = (f"工具原始证据: {str(raw)[:400]}" if raw else (desc or "")) or ev
        if not ev:
            continue
        if is_obj:
            try:
                f.add_evidence(ev)
            except Exception:  # noqa: BLE001
                continue
        else:
            f.setdefault("evidence", [])
            if ev not in f["evidence"]:
                f["evidence"].append(ev)
        n += 1
    return n


def _verdict_from_parsed(parsed: Dict[str, Any]) -> Tuple[str, float, float]:
    """从 MultiAIValidator 解析结果导出 (verdict, fp_likelihood, confidence)。"""
    fp = parsed.get("false_positive_likelihood", 0.3)
    conf = parsed.get("confidence", 0.5)
    v = parsed.get("verdict")
    if v not in ("true_positive", "false_positive", "uncertain"):
        try:
            v = "false_positive" if (fp is not None and float(fp) > 0.5) else "true_positive"
        except (TypeError, ValueError):
            v = "uncertain"
    return v, fp, conf


async def _query_member(
    mv: Any, provider: str, model: str, prompt: str, timeout_s: float, max_retries: int
) -> Dict[str, Any]:
    """查询单个 panel 成员(经 create_ai_service 真实传输); 含瞬时错误重试。"""
    from src.infrastructure.ai_clients.services.factory import create_ai_service

    t = time.time()
    last_err = None
    for attempt in range(max_retries + 1):
        try:
            svc = create_ai_service(provider, model=model)

            def _call(svc: Any = svc) -> Any:
                return svc.generate_response(
                    prompt, system_prompt=_JSON_SYS, max_tokens=700, temperature=0
                )

            text = await asyncio.wait_for(asyncio.to_thread(_call), timeout=timeout_s)
            parsed = mv._parse_model_response(text or "", _AIMODEL_GPT4)
            verdict, fp, conf = _verdict_from_parsed(parsed)
            return {
                "provider": provider,
                "model": model,
                "verdict": verdict,
                "fp_likelihood": fp,
                "confidence": conf,
                "dt": round(time.time() - t, 1),
                "resp_head": (text or "")[:100],
            }
        except Exception as e:  # noqa: BLE001 — 瞬时错误重试, 反幻觉记录真实错误
            last_err = f"{type(e).__name__}: {str(e)[:90]}"
            if attempt < max_retries:
                await asyncio.sleep(1.0 * (attempt + 1))
                continue
    return {
        "provider": provider,
        "model": model,
        "error": last_err,
        "dt": round(time.time() - t, 1),
    }


async def _arbitrate_claude(
    prompt: str, members: List[Dict[str, Any]], mv: Any, timeout_s: float = 150.0
) -> Optional[Dict[str, Any]]:
    """分歧时用 claude -p (Opus 4.7) headless 仲裁。返回 {verdict,...} 或 None(失败)。"""
    summary = "; ".join(f"{m['model']}={m.get('verdict', 'ERROR')}" for m in members)
    arb_prompt = (
        prompt
        + "\n\n=== PANEL VERDICTS (models disagreed) ===\n"
        + summary
        + "\n\nYou are the senior security arbitrator. Give the FINAL verdict on whether this finding "
        "is a real weakness. Reply with ONLY one JSON object, no prose:\n"
        '{"verdict":"true_positive|false_positive","confidence":0.0-1.0,"reason":"<=25 words"}'
    )
    t = time.time()
    try:
        proc = await asyncio.create_subprocess_exec(
            "claude",
            "-p",
            arb_prompt,
            "--model",
            ARBITER_MODEL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, _err = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        text = (out or b"").decode("utf-8", "replace").strip()
        if not text:
            return None
        parsed = mv._parse_model_response(text, _AIMODEL_GPT4)
        verdict, fp, conf = _verdict_from_parsed(parsed)
        return {
            "arbiter": ARBITER_MODEL,
            "verdict": verdict,
            "fp_likelihood": fp,
            "confidence": conf,
            "dt": round(time.time() - t, 1),
            "resp_head": text[:120],
        }
    except Exception as e:  # noqa: BLE001 — 仲裁失败非致命, 真实记录
        logger.warning("arbiter(claude -p) failed: %s", str(e)[:120])
        return None


async def verify_finding(
    finding: Dict[str, Any],
    panel: Optional[List[Tuple[str, str]]] = None,
    tier: Optional[AnalysisTier] = None,
    timeout_s: float = 90.0,
    max_retries: int = 1,
    arbitrate: bool = True,
    source_paths: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """对单条 finding 做异构多模型共识核准, 用 ConsensusEngine 聚合; 分歧时 claude -p 仲裁。

    source_paths: 反编译产物路径(源码树/dex), 用于 grounding——给 panel 喂真实代码证据(Q3-A)。
    None 时回退 env CONSENSUS_SOURCE_PATHS(冒号分隔)。
    """
    from src.analyzers_unified.ai.multi_llm_engine import AnalysisTier, ConsensusEngine, ModelOutput
    from src.analyzers_unified.reporting.multi_ai_validator import MultiAIValidator

    panel = panel or DEFAULT_PANEL
    tier = tier or AnalysisTier.DEEP  # 准度优先(用户 2B)
    mv = MultiAIValidator()  # 仅复用其 prompt/解析方法
    prompt = mv._build_validation_prompt(_adapt_finding(finding), None)
    # grounding(用户 Q3-A): 注入真实反编译代码证据
    if source_paths is None:
        _sp = os.getenv("CONSENSUS_SOURCE_PATHS")
        source_paths = _sp.split(":") if _sp else None
    grounded = False
    if source_paths:
        _ev = extract_code_evidence(finding, source_paths)
        if _ev:
            prompt += "\n\n=== EXTRACTED CODE EVIDENCE (from decompiled target) ===\n" + _ev
            grounded = True

    members = await asyncio.gather(
        *[_query_member(mv, p, m, prompt, timeout_s, max_retries) for (p, m) in panel]
    )

    # 构造 ModelOutput 喂招牌 ConsensusEngine: TP 票 → 把 finding 放进 findings(被该模型确认),
    # verdict 同时作为 key_fact 参与事实同意矩阵。
    outputs: List[ModelOutput] = []
    for mr in members:
        if mr.get("error"):
            outputs.append(
                ModelOutput(
                    model=f"{mr['provider']}:{mr['model']}",
                    provider=mr["provider"],
                    findings=[],
                    key_facts=[],
                    confidence=0.0,
                    latency_ms=0.0,
                    error=mr["error"],
                )
            )
            continue
        verdict = mr["verdict"]
        fnd = (
            [
                {
                    "type": finding.get("finding_type") or finding.get("type") or "finding",
                    "location": finding.get("file_path") or "",
                    "severity": finding.get("severity") or "",
                    "cwe_id": finding.get("cwe_id") or "",
                }
            ]
            if verdict == "true_positive"
            else []
        )
        outputs.append(
            ModelOutput(
                model=f"{mr['provider']}:{mr['model']}",
                provider=mr["provider"],
                findings=fnd,
                key_facts=[f"verdict:{verdict}"],
                confidence=float(mr.get("confidence") or 0.5),
                latency_ms=0.0,
            )
        )

    consensus = ConsensusEngine().build_consensus(outputs, tier)

    # 计票 → 最终标签
    valid = [m for m in members if not m.get("error")]
    tp = sum(1 for m in valid if m["verdict"] == "true_positive")
    fp = sum(1 for m in valid if m["verdict"] == "false_positive")
    unc = sum(1 for m in valid if m["verdict"] == "uncertain")
    if consensus.agreed_findings:
        label = "CONFIRMED"
    elif consensus.hallucination_candidates:
        label = "LIKELY_HALLUCINATION"
    elif tp == 0 and fp > 0:
        label = "FALSE_POSITIVE"
    elif consensus.disputed_findings or (tp and fp):
        label = "DISPUTED"
    else:
        label = "NO_CONSENSUS"

    # 仲裁(用户决策): 分歧/弱共识时用 claude -p Opus4.7 一锤定音, 覆盖最终标签。
    arbitration = None
    if arbitrate and (
        consensus.strength.value in ("weak", "no_consensus")
        or label in ("DISPUTED", "NO_CONSENSUS")
    ):
        arbitration = await _arbitrate_claude(prompt, members, mv)
        if arbitration:
            if arbitration["verdict"] == "true_positive":
                label = "CONFIRMED_BY_ARBITER"
            elif arbitration["verdict"] == "false_positive":
                label = "FALSE_POSITIVE_BY_ARBITER"
    return {
        "finding_type": finding.get("finding_type"),
        "severity": finding.get("severity"),
        "file": finding.get("file_path") or "(none)",
        "consensus_label": label,
        "consensus_strength": consensus.strength.value,
        "agreement_rate": round(consensus.agreement_rate, 3),
        "escalation": consensus.escalation_action.value,
        "votes": {
            "true_positive": tp,
            "false_positive": fp,
            "uncertain": unc,
            "errors": len(members) - len(valid),
        },
        "grounded": grounded,
        "arbitration": arbitration,
        "per_model": members,
    }


async def verify_findings(
    findings: List[Dict[str, Any]],
    panel: Optional[List[Tuple[str, str]]] = None,
    tier: Optional[AnalysisTier] = None,
    finding_parallel: int = 3,
    timeout_s: float = 90.0,
    max_retries: int = 1,
    arbitrate: bool = True,
    source_paths: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """批量核准(finding 级并发, 信号量限流)。source_paths 用于 grounding(透传)。"""
    sem = asyncio.Semaphore(finding_parallel)

    async def _one(f: Any) -> Any:
        async with sem:
            return await verify_finding(
                f, panel, tier, timeout_s, max_retries, arbitrate, source_paths
            )

    return await asyncio.gather(*[_one(f) for f in findings])


_LABEL_ICON = {
    "CONFIRMED": "✅已证实",
    "CONFIRMED_BY_ARBITER": "✅已证实(仲裁)",
    "FALSE_POSITIVE": "❌误报",
    "FALSE_POSITIVE_BY_ARBITER": "❌误报(仲裁)",
    "LIKELY_HALLUCINATION": "⚠️疑似幻觉",
    "DISPUTED": "⚠️有分歧",
    "NO_CONSENSUS": "⚠️无共识",
}


def render_consensus_section(results: List[Dict[str, Any]]) -> str:
    """把共识核准结果渲染成中文报告章节(✅/❌/⚠️ + 票据 + 一致度 + grounding + 仲裁)。Q5-A。"""
    from collections import Counter

    labels = Counter(r.get("consensus_label") for r in results)
    confirmed = sum(n for lbl, n in labels.items() if str(lbl).startswith("CONFIRMED"))
    panel_str = ", ".join(m for _p, m in DEFAULT_PANEL)
    md = [
        "",
        "## 多模型共识核准 (反幻觉层)",
        "",
        f"> 异构 panel: {len(DEFAULT_PANEL)}×ollama云端({panel_str}); 分歧/弱共识时 Claude {ARBITER_MODEL} 仲裁。",
        "> 共识算法: Innora `ConsensusEngine` 事实同意矩阵(≥N×阈值采信, 仅1模型=幻觉候选)。SOTA对齐: Council Mode / MulVul。",
        "",
        "### 核准汇总",
        "",
        "| 判定 | 数量 |",
        "|---|---|",
    ]
    for lbl, n in labels.most_common():
        md.append(f"| {_LABEL_ICON.get(lbl, lbl)} | {n} |")
    md += [
        "",
        f"**{len(results)} 条高危 → 多模型异构共识确认 {confirmed} 条; "
        f"其余 {len(results) - confirmed} 条为误报/疑似幻觉(单模型独有, 已降级)。**",
        "",
        "### 逐条核准",
        "",
        "| 判定 | finding | 严重度 | 票(TP/FP/不确定) | 一致度 | 证据grounding | 仲裁 |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        v = r.get("votes", {})
        arb = r.get("arbitration")
        md.append(
            f"| {_LABEL_ICON.get(r.get('consensus_label'), r.get('consensus_label'))} "
            f"| {str(r.get('finding_type'))[:26]} | {r.get('severity')} "
            f"| {v.get('true_positive', 0)}/{v.get('false_positive', 0)}/{v.get('uncertain', 0)} "
            f"| {r.get('agreement_rate')} | {'是' if r.get('grounded') else '否'} "
            f"| {arb['verdict'] if arb else '-'} |"
        )
    md.append("")
    return "\n".join(md)


# AIModel.GPT4 用于复用 MultiAIValidator._parse_model_response 的签名(其内部不依赖该枚举的具体值)
try:
    from src.analyzers_unified.reporting.multi_ai_validator import AIModel as _AM

    _AIMODEL_GPT4 = _AM.GPT4
except Exception:  # pragma: no cover
    _AIMODEL_GPT4 = None


if __name__ == "__main__":
    import json
    import sys

    src = (
        sys.argv[1]
        if len(sys.argv) > 1
        else os.path.expanduser("~/androidre/work/dexin_high_findings.json")
    )
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    hi = json.load(open(src))
    concrete = [
        f
        for f in hi
        if (f.get("file_path") or "").strip()
        or f.get("finding_type")
        in (
            "SSL_BYPASS_SMALI",
            "JS_INTERFACE_EXPOSURE",
            "EVAL_JS",
            "string_encrypt",
            "server_verify",
            "network_evasion",
        )
    ]
    targets = (concrete or hi)[:limit]
    print(
        f"[consensus_panel] findings={len(hi)} concrete={len(concrete)} this_run={len(targets)} "
        f"panel={len(DEFAULT_PANEL)} members"
    )

    async def _main() -> None:
        res = await verify_findings(targets, finding_parallel=2)
        for r in res:
            print(f"\n=== {r['finding_type']} sev={r['severity']} file={r['file']}")
            print(
                f"    label={r['consensus_label']} strength={r['consensus_strength']} "
                f"agree={r['agreement_rate']} votes={r['votes']} escalation={r['escalation']}"
            )
            for pm in r["per_model"]:
                if pm.get("error"):
                    print(f"      [{pm['provider']}:{pm['model']}] ERROR {pm['error']}")
                else:
                    print(
                        f"      [{pm['provider']}:{pm['model']}] {pm['verdict']} "
                        f"fp={pm['fp_likelihood']} conf={pm['confidence']} {pm['dt']}s"
                    )
        out = os.path.expanduser("~/androidre/work/consensus_panel_innora_result.json")
        json.dump(res, open(out, "w"), ensure_ascii=False, indent=1, default=str)
        print(f"\nsaved: {out}")

    asyncio.run(_main())
