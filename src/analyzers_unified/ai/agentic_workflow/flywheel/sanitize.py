"""flywheel.sanitize — post-training 语料脱敏（方案 26，c160）。

导出前对语料做合规脱敏（不改变决策信号）：
- 文件路径（绝对/相对）→ `<PATH>`
- 样本文件名（*.apk/*.dex/*.so/*.bin 等）→ `<SAMPLE>`
- 十六进制哈希（md5 32 位 / sha1 40 位 / sha256 64 位）→ `<HASH>`
- 邮箱 / IPv4 → `<EMAIL>` / `<IP>`

脱敏只作用于 user 消息（目标描述）；assistant 决策（工具选择）不含
敏感值，保持原样以保留训练信号。
"""

from __future__ import annotations

import re
from pathlib import Path


# 规则顺序：先长模式（路径含文件名）后短模式
_RE_PATH = re.compile(r"(?:[A-Za-z]:)?(?:/[\w.\-]+){2,}")
_RE_SAMPLE = re.compile(
    r"\b[\w.\-]+\.(?:apk|dex|so|bin|ipa|elf|exe|img|rsc|cfg|zip|jar)\b", re.IGNORECASE
)
_RE_HASH = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
_RE_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

TOKEN_PATH = "<PATH>"
TOKEN_SAMPLE = "<SAMPLE>"
TOKEN_HASH = "<HASH>"
TOKEN_EMAIL = "<EMAIL>"
TOKEN_IP = "<IP>"


def sanitize_text(text: str) -> str:
    """对单段文本脱敏（幂等：已替换 token 不会被再次匹配）。"""
    if not text:
        return text
    out = _RE_EMAIL.sub(TOKEN_EMAIL, text)
    out = _RE_IPV4.sub(TOKEN_IP, out)
    out = _RE_HASH.sub(TOKEN_HASH, out)
    out = _RE_PATH.sub(TOKEN_PATH, out)
    out = _RE_SAMPLE.sub(TOKEN_SAMPLE, out)
    return out


def sanitize_sft_sample(sample: dict) -> dict:
    """SFT 样本脱敏：user 消息内容替换（messages 结构不变）。"""
    messages = sample.get("messages")
    if not isinstance(messages, list):
        return sample
    new_messages = []
    for m in messages:
        if isinstance(m, dict) and m.get("role") == "user" and isinstance(m.get("content"), str):
            new_messages.append({**m, "content": sanitize_text(m["content"])})
        else:
            new_messages.append(m)
    out = dict(sample)
    out["messages"] = new_messages
    return out


def sanitize_dpo_pair(pair: dict) -> dict:
    """DPO 对脱敏：prompt 中的 user 消息替换。"""
    prompt = pair.get("prompt")
    if not isinstance(prompt, list):
        return pair
    sanitized = sanitize_sft_sample({"messages": prompt})["messages"]
    out = dict(pair)
    out["prompt"] = sanitized
    return out


def sanitize_corpus_file(src: str | Path, dst: str | Path) -> dict:
    """整文件脱敏（JSONL，SFT 或 DPO 行均可：按是否含 messages 分派）。"""
    import json

    n_total = n_changed = 0
    with open(src, encoding="utf-8") as f, open(dst, "w", encoding="utf-8") as w:
        for line in f:
            line = line.strip()
            if not line:
                continue
            n_total += 1
            obj = json.loads(line)
            if isinstance(obj.get("messages"), list):
                new = sanitize_sft_sample(obj)
            elif isinstance(obj.get("prompt"), list):
                new = sanitize_dpo_pair(obj)
            else:
                new = obj
            if new != obj:
                n_changed += 1
            w.write(json.dumps(new, ensure_ascii=False, default=str) + "\n")
    return {"total": n_total, "changed": n_changed, "out": str(dst)}
