"""Span 属性必须过同一套脱敏。

为什么单独一个模块：日志的脱敏在 `src/core/log_redaction.py` 里，走的是 structlog processor；
而 span 属性是另一条出口（OTLP collector、Jaeger UI、第三方 APM）。同一条 token 从日志里被
抹掉、却从 trace 里出现在别人的 UI 上，是完全可能的——两个出口必须用同一份规则。
"""

from __future__ import annotations

from typing import Any


# 允许直接上 span 的属性：低基数、无载荷、无自由文本。不在表里的一律丢弃。
SAFE_ATTRIBUTE_KEYS = frozenset(
    {
        "request_id",
        "tenant_id",
        "route",
        "method",
        "status_code",
        "tool",
        "code",
        "stage",
        "backend",
        "outcome",
    }
)


def redacted_attributes(mapping: dict[str, Any]) -> dict[str, Any]:
    """把任意映射压成可以安全放进 span 的属性表。

    白名单，不是黑名单：只放已知的低基数标识符，其它键整条丢弃。

    一开始我写的是「未知键交给 redact()，脱敏后有变化就丢」。实测立刻漏掉自由文本——
    `{"note": "user pw is hunter2"}` 不匹配任何 key=value 规则，原样进了 span。黑名单要穷举
    所有写密码的方式，白名单不用。新属性想上 trace，就在 SAFE_ATTRIBUTE_KEYS 里显式加一行。
    """
    safe: dict[str, Any] = {}
    for key, value in mapping.items():
        if key not in SAFE_ATTRIBUTE_KEYS or value is None:
            continue
        if isinstance(value, (str, int, float, bool)):
            safe[key] = value
        else:
            safe[key] = str(value)[:200]
    return safe
