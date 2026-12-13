"""flywheel.privacy_redaction — 隐私脱敏与数据合规管道（TOP30 方案 26，P1）。

设计：
- 内容级 PII 模式检测（regex）：PII 可出现在自由文本值里（title/
  description/evidence），不只靠 key 名
- 递归脱敏（dict/list/str 全类型）
- 数据敏感度分级（public/internal/confidential/restricted）
- 合规检查（无未脱敏 PII 才通过）

与现有层的关系：
- trajectory.py::_sanitize_findings: key 名脱敏（现有基础层）
- privacy_redaction.py（本模块）: 内容级 PII 模式检测 + 递归脱敏 +
  敏感度分级 + 合规检查（增强层）
"""

from __future__ import annotations

import json
import re
from typing import Any


# ---------------------------------------------------------------------------
# PII 模式库（regex）
# ---------------------------------------------------------------------------

# (pattern, pii_type) — 按检测优先级排序
PII_PATTERNS: list[tuple[str, str]] = [
    # AWS Access Key ID
    (r"(?:AKIA|ASIA)[0-9A-Z]{16}", "aws_key"),
    # AWS Secret Access Key (40 char base64-ish)
    (r"(?i)aws.{0,20}secret.{0,20}access.{0,20}key[\"'\s:=]+([A-Za-z0-9/+=]{40})", "aws_secret"),
    # JWT token
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "jwt"),
    # GitHub token
    (r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}", "github_token"),
    # Slack token
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "slack_token"),
    # Google API key
    (r"AIza[0-9A-Za-z_-]{35}", "google_api_key"),
    # Stripe key
    (r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}", "stripe_key"),
    # OpenAI API key
    (r"sk-[A-Za-z0-9]{20,}", "openai_key"),
    # Email
    (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "email"),
    # Phone (international format)
    (r"\+\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}", "phone"),
    # SSN (US)
    (r"\b\d{3}-\d{2}-\d{4}\b", "ssn"),
    # Credit card (16 digits, with optional separators)
    (r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "credit_card"),
    # IP address (IPv4)
    (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "ip_address"),
    # Chinese ID card
    (r"\b\d{17}[\dXx]\b", "cn_id_card"),
    # Chinese phone
    (r"\b1[3-9]\d{9}\b", "cn_phone"),
]

# 敏感 key 名（补充 trajectory.py 的 sensitive_keys）
SENSITIVE_KEYS = {
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "passwd",
    "access_key",
    "secret_key",
    "auth_header",
    "authorization",
    "cookie",
    "session_id",
    "refresh_token",
}


def detect_pii(text: str) -> list[dict]:
    """检测文本中的 PII 模式。

    Args:
        text: 待检测文本

    Returns:
        PII 检测结果列表（每项: pii_type / matched / position）
    """
    if not text or not isinstance(text, str):
        return []
    results = []
    for pattern, pii_type in PII_PATTERNS:
        for m in re.finditer(pattern, text):
            results.append(
                {
                    "pii_type": pii_type,
                    "matched": m.group(0),
                    "position": m.start(),
                }
            )
    return results


def redact_text(text: str) -> str:
    """脱敏文本中的 PII（替换为 [REDACTED:type]）。"""
    if not text or not isinstance(text, str):
        return text
    for pattern, pii_type in PII_PATTERNS:
        text = re.sub(pattern, f"[REDACTED:{pii_type}]", text)
    return text


def redact_dict(data: Any) -> Any:
    """递归脱敏 dict/list/str 中的 PII。

    规则:
    - dict: 敏感 key 名 → 值整体替换; 其他 key → 递归处理值
    - list: 逐项递归
    - str: 内容级 PII 模式检测 + 替换
    - 其他类型: 原样返回
    """
    if isinstance(data, dict):
        result = {}
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_KEYS:
                result[k] = "<REDACTED>"
            else:
                result[k] = redact_dict(v)
        return result
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, str):
        return redact_text(data)
    return data


def redact_findings(findings: list[dict]) -> list[dict]:
    """脱敏 findings 列表中的 PII（内容级 + key 名级）。"""
    return [redact_dict(f) for f in findings]


def classify_sensitivity(data: Any) -> str:
    """分类数据敏感度级别。

    级别:
    - public: 无 PII, 无敏感 key
    - internal: 有 IP 地址/内部主机名（低敏感）
    - confidential: 有 email/phone（中敏感）
    - restricted: 有凭据类 PII（aws_key/jwt/github_token/stripe_key/
      openai_key/aws_secret）或敏感 key 名（高敏感）
    """
    if isinstance(data, dict):
        has_sensitive_key = any(str(k).lower() in SENSITIVE_KEYS for k in data.keys())
        if has_sensitive_key:
            return "restricted"
        # 递归检查值
        levels = [classify_sensitivity(v) for v in data.values()]
        return _max_level(levels)
    if isinstance(data, list):
        levels = [classify_sensitivity(item) for item in data]
        return _max_level(levels)
    if isinstance(data, str):
        pii_types = {p["pii_type"] for p in detect_pii(data)}
        credential_types = {
            "aws_key",
            "aws_secret",
            "jwt",
            "github_token",
            "slack_token",
            "google_api_key",
            "stripe_key",
            "openai_key",
        }
        if pii_types & credential_types:
            return "restricted"
        if pii_types & {"email", "phone", "cn_phone", "ssn", "credit_card", "cn_id_card"}:
            return "confidential"
        if "ip_address" in pii_types:
            return "internal"
        return "public"
    return "public"


_LEVEL_ORDER = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}


def _max_level(levels: list[str]) -> str:
    """取最高敏感度级别。"""
    if not levels:
        return "public"
    return max(levels, key=lambda l: _LEVEL_ORDER.get(l, 0))


def compliance_check(data: Any) -> dict:
    """合规检查（数据通过 = 无未脱敏 PII）。

    Returns:
        检查结果 dict: passed / pii_found / sensitivity_level
    """
    pii_found = _find_pii_recursive(data)
    sensitivity = classify_sensitivity(data)
    return {
        "passed": len(pii_found) == 0,
        "pii_found": pii_found,
        "pii_count": len(pii_found),
        "sensitivity_level": sensitivity,
    }


def _find_pii_recursive(data: Any, path: str = "") -> list[dict]:
    """递归查找未脱敏 PII。"""
    results = []
    if isinstance(data, dict):
        for k, v in data.items():
            child_path = f"{path}.{k}" if path else str(k)
            if str(k).lower() in SENSITIVE_KEYS and v not in (None, "", "<REDACTED>"):
                results.append(
                    {"path": child_path, "pii_type": "sensitive_key", "matched": str(v)[:50]}
                )
            else:
                results.extend(_find_pii_recursive(v, child_path))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            results.extend(_find_pii_recursive(item, f"{path}[{i}]"))
    elif isinstance(data, str):
        for p in detect_pii(data):
            results.append({"path": path, "pii_type": p["pii_type"], "matched": p["matched"][:50]})
    return results


# ---------------------------------------------------------------------------
# 正向控制自检（c232, 修复 c230 3LLM 校验发现的 E2E 验证设计缺陷）
# ---------------------------------------------------------------------------


def verify_redaction_pipeline() -> dict:
    """脱敏管道正向控制自检。

    c230 3LLM 校验发现的缺陷: c226 的 E2E 验证用双 False
    （raw_aws_key_in_findings=False AND
    redacted_marker_in_findings=False）判定脱敏生效——但双 False
    无法区分「脱敏生效」与「findings 本不含 raw key」。

    本函数是正向控制: 构造一个必然含 raw AWS key 的合成 finding,
    过脱敏管道, 验证输出中出现 [REDACTED:aws_key] 标记——
    只有这样才能证明脱敏管道实际生效。

    Returns:
        自检结果 dict: passed / test_cases（每项: input_snippet /
        output_snippet / redacted_marker_found）
    """
    test_cases = [
        {
            "name": "aws_key_in_description",
            "finding": {
                "title": "hardcoded credential",
                "description": "AWS key AKIAIOSFODNN7EXAMPLE found in config",
                "severity": "high",
            },
            "expected_marker": "[REDACTED:aws_key]",
        },
        {
            "name": "email_in_evidence",
            "finding": {
                "title": "info leak",
                "description": "contact admin@example.com for details",
                "evidence": "config file line 10: email=admin@example.com",
                "severity": "medium",
            },
            "expected_marker": "[REDACTED:email]",
        },
        {
            "name": "sensitive_key_name",
            "finding": {
                "title": "credential exposure",
                "description": "credential stored in plaintext",
                "password": "hunter2",
                "severity": "high",
            },
            "expected_marker": "<REDACTED>",
        },
    ]

    results = []
    all_passed = True
    for tc in test_cases:
        redacted = redact_findings([dict(tc["finding"])])
        output_str = json.dumps(redacted, ensure_ascii=False)
        marker_found = tc["expected_marker"] in output_str
        # 反向验证: 原始 key 不应出现在输出里
        raw_key_leaked = False
        if tc["name"] == "aws_key_in_description":
            raw_key_leaked = "AKIAIOSFODNN7EXAMPLE" in output_str
        elif tc["name"] == "email_in_evidence":
            raw_key_leaked = "admin@example.com" in output_str
        elif tc["name"] == "sensitive_key_name":
            raw_key_leaked = "hunter2" in output_str

        passed = marker_found and not raw_key_leaked
        if not passed:
            all_passed = False
        results.append(
            {
                "name": tc["name"],
                "input_snippet": json.dumps(tc["finding"], ensure_ascii=False)[:120],
                "output_snippet": output_str[:120],
                "redacted_marker_found": marker_found,
                "raw_key_leaked": raw_key_leaked,
                "passed": passed,
            }
        )

    return {
        "passed": all_passed,
        "test_cases": results,
        "total_cases": len(results),
        "passed_cases": sum(1 for r in results if r["passed"]),
    }
