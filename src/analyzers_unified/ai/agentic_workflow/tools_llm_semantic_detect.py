"""tools_llm_semantic_detect — LLM 语义凭据检测通道（c119）。

动机（c118 结论）：模式枚举器对全新一代 token 前缀泛化=0。本通道用
LLM 语义判定「这段文本是否是凭据」，不依赖前缀模式——真正的泛化检测面。

设计：
- 候选提取（启发式，非模式）：键值对（key=value/json 字段）、长高熵
  字符串（≥20 chars，字母数字混合）、base64/hex 形态长串
- LLM 批量判定（ai0day 无限 token）：每批 ≤40 候选，LLM 返回
  {index, is_credential, kind, confidence, reason}
- 降级：gateway 不可达 → status=unavailable（不冒充结果，反欺骗铁律）
- 输出：与 detect_data_leakage 同构的 findings（category=LLM_SEMANTIC_CREDENTIAL）
"""

from __future__ import annotations

import json
import math
import os
import re
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path

from langchain_core.tools import tool


GATEWAY_URL = os.environ.get("AI0DAY_GATEWAY", "http://127.0.0.1:8765/v1/chat/completions")
DECISION_MODEL = os.environ.get("SEMANTIC_DETECT_MODEL", "ai0day")
MAX_CANDIDATES = 120
BATCH_SIZE = 40
MIN_LEN = 16
MAX_LEN = 200

# 键名启发（弱信号，只用于候选提取，不做判定）
_KEY_HINT = re.compile(
    rb"(?:key|token|secret|password|passwd|pwd|credential|auth|api)[\w]{0,12}\s*[=:]\s*",
    re.IGNORECASE,
)
# 长字母数字混合串
_TOKENISH = re.compile(rb"[A-Za-z0-9_\-]{%d,%d}" % (MIN_LEN, MAX_LEN))
# c126: URL 完整形态（webhook 等，v6 终判 miss 根因——斜杠分段）
_URLISH = re.compile(rb"https?://[^\s\"'<>]{%d,%d}" % (MIN_LEN + 8, MAX_LEN * 2))
# c126: base64 形态长串（aws secret 等，含 +/= 被分段）
_B64ISH = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
# c132: 点号/波浪号分隔形态（dt0c01.ABC/sha256~xxx/pk.eyJ JWT）
_DOTISH = re.compile(rb"[A-Za-z0-9_~][A-Za-z0-9_.~-]{15,}")
# c132: 空格前缀形态（"Splunk xxx" 服务名前缀凭据）
_PREFIXED = re.compile(rb"[A-Za-z][A-Za-z0-9_-]{2,15} [A-Za-z0-9+/_=-]{20,}")
_SCAN_EXTS = (
    ".txt",
    ".xml",
    ".json",
    ".properties",
    ".yml",
    ".yaml",
    ".ini",
    ".conf",
    ".pem",
    ".key",
    ".env",
    ".md",
)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_candidates(apk_path: str) -> list[dict]:
    """从 APK 文本资产提取疑似凭据候选（启发式，非模式判定）。"""
    candidates: list[dict] = []
    seen: set[bytes] = set()
    with zipfile.ZipFile(apk_path) as zf:
        for name in zf.namelist():
            if not name.endswith(_SCAN_EXTS):
                continue
            content = zf.read(name)[:65536]
            # 1) 键值对
            for m in _KEY_HINT.finditer(content):
                tail = content[m.end() : m.end() + MAX_LEN]
                val = tail.split(b"\n")[0].split(b'"')[0].strip()[:MAX_LEN]
                if MIN_LEN <= len(val) and val not in seen:
                    seen.add(val)
                    candidates.append(
                        {
                            "file": name,
                            "text": val.decode("utf-8", "replace"),
                            "signal": "key_value",
                        }
                    )
            # 2) 高熵长串
            for m in _TOKENISH.finditer(content):
                tok = m.group(0)
                if (
                    len(tok) >= MIN_LEN + 4
                    and tok not in seen
                    and _entropy(tok) > 3.2
                    and re.search(rb"[A-Za-z]", tok)
                    and re.search(rb"[0-9]", tok)
                ):
                    seen.add(tok)
                    candidates.append(
                        {
                            "file": name,
                            "text": tok.decode("utf-8", "replace"),
                            "signal": "high_entropy",
                        }
                    )
            # 2b) c126: URL 完整形态（webhook；排除纯文档域名——需含路径段）
            for m in _URLISH.finditer(content):
                url = m.group(0)
                if url not in seen and url.count(b"/") >= 3:
                    seen.add(url)
                    candidates.append(
                        {"file": name, "text": url.decode("utf-8", "replace"), "signal": "url_form"}
                    )
            # 2d) c132: 点号/波浪号分隔形态（JWT/dynatrace/openshift 类）
            for m in _DOTISH.finditer(content):
                tok = m.group(0)
                if (
                    len(tok) >= 16
                    and tok not in seen
                    and tok.count(b".") + tok.count(b"~") >= 1
                    and re.search(rb"[A-Za-z]", tok)
                    and re.search(rb"[0-9]", tok)
                    and _entropy(tok) > 3.0
                ):
                    seen.add(tok)
                    candidates.append(
                        {"file": name, "text": tok.decode("utf-8", "replace"), "signal": "dot_form"}
                    )
            # 2e) c132: 空格前缀形态（服务名 + 凭据）
            for m in _PREFIXED.finditer(content):
                tok = m.group(0)
                if tok not in seen:
                    seen.add(tok)
                    candidates.append(
                        {
                            "file": name,
                            "text": tok.decode("utf-8", "replace"),
                            "signal": "prefixed_form",
                        }
                    )
            # 2c) c126: base64 形态（aws secret 类；排除纯 hex/纯字母词）
            for m in _B64ISH.finditer(content):
                tok = m.group(0)
                if (
                    len(tok) >= 24
                    and tok not in seen
                    and _entropy(tok) > 3.5
                    and re.search(rb"[A-Za-z]", tok)
                    and re.search(rb"[0-9]", tok)
                    and (
                        b"+" in tok
                        or b"/" in tok
                        or b"=" in tok
                        or re.search(rb"[A-Z]", tok)
                        and re.search(rb"[a-z]", tok)
                    )
                ):
                    seen.add(tok)
                    candidates.append(
                        {
                            "file": name,
                            "text": tok.decode("utf-8", "replace"),
                            "signal": "base64_form",
                        }
                    )
            if len(candidates) >= MAX_CANDIDATES:
                break
    return candidates[:MAX_CANDIDATES]


def _llm_batch(batch: list[dict]) -> list[dict] | None:
    """LLM 批量判定；失败返回 None（降级标记，不冒充）。"""
    lines = "\n".join(f"{i}|{c['file']}|{c['text'][:120]}" for i, c in enumerate(batch))
    prompt = (
        "你是凭据检测器。下面每行是 `序号|文件|文本片段`。判定每个片段是否是"
        "凭据/密钥/API key/token/密码/私钥（真实凭据，不是普通配置值或文档）。\n"
        f"{lines}\n"
        '只输出 JSON 数组: [{"i": 序号, "is_credential": true/false, '
        '"kind": "类型（如 api_key/password/private_key/conn_string）", '
        '"confidence": 0.0-1.0}]'
    )
    body = json.dumps(
        {
            "model": DECISION_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 3000,
            "temperature": 0.1,
        }
    ).encode()
    req = urllib.request.Request(
        GATEWAY_URL, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            d = json.loads(r.read())
        msg = (d.get("choices") or [{}])[0].get("message", {})
        text = msg.get("content") or msg.get("reasoning_content") or ""
        m = re.search(r"\[[\s\S]*\]", text)
        if not m:
            return None
        out = json.loads(m.group(0))
        return out if isinstance(out, list) else None
    except Exception:  # noqa: BLE001 - LLM 失败必须降级而非冒充
        return None


@tool
def detect_data_leakage_llm(apk_path: str) -> str:
    """LLM 语义凭据检测（泛化通道，不依赖前缀模式）。

    对模式枚举器 miss 的全新一代 token（云厂商/支付/SaaS 等）有效。
    gateway 不可达时返回 status=unavailable（不冒充结果）。

    Args:
        apk_path: APK 文件路径

    Returns:
        JSON：findings（category=LLM_SEMANTIC_CREDENTIAL）+ 候选统计
    """
    p = Path(apk_path)
    if not p.exists():
        return json.dumps({"success": False, "error": f"target not found: {apk_path}"})

    candidates = extract_candidates(apk_path)
    if not candidates:
        return json.dumps(
            {"success": True, "status": "ok", "candidates": 0, "findings": [], "note": "无候选片段"}
        )

    findings: list[dict] = []
    llm_ok = True
    for i in range(0, len(candidates), BATCH_SIZE):
        batch = candidates[i : i + BATCH_SIZE]
        verdicts = _llm_batch(batch)
        if verdicts is None:
            llm_ok = False
            break
        for v in verdicts:
            try:
                idx = int(v.get("i", -1))
            except (TypeError, ValueError):
                continue
            if not (0 <= idx < len(batch)):
                continue
            if v.get("is_credential") and float(v.get("confidence", 0)) >= 0.6:
                c = batch[idx]
                findings.append(
                    {
                        "category": "LLM_SEMANTIC_CREDENTIAL",
                        "severity": "high" if float(v.get("confidence", 0)) >= 0.85 else "medium",
                        "file": c["file"],
                        "evidence": c["text"][:100],
                        "llm_kind": v.get("kind"),
                        "confidence": v.get("confidence"),
                        "signal": c["signal"],
                    }
                )

    if not llm_ok:
        return json.dumps(
            {
                "success": True,
                "status": "unavailable",
                "candidates": len(candidates),
                "findings": [],
                "note": "决策 LLM 不可达，语义通道降级（不冒充结果）",
            }
        )

    return json.dumps(
        {
            "success": True,
            "status": "ok",
            "candidates": len(candidates),
            "total_findings": len(findings),
            "findings": findings,
        },
        ensure_ascii=False,
        default=str,
    )


def _unwrap(fn: Callable) -> Callable:
    return getattr(fn, "func", fn)
