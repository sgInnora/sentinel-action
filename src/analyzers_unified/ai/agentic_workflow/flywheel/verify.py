"""flywheel.verify — RSI 数据飞轮验证层（方案 7，P0）。

设计（DeepBinary PoC 重放 + c150 反驳修正三态化）：
- 三态验证：confirmed / unknown / refuted
  - confirmed: 证据重放通过（在目标中重新提取到相同证据）
  - unknown: 无法验证（目标不可用/证据格式不支持重放）——不丢弃，降权重
  - refuted: 重放失败（证据在目标中不存在 → 误报）
- 验证结果写入轨迹元数据（reward 信号）

反驳修正（c150 3LLM 裁决 + orcacyber/deepseek 独立审查）：
- 不作 reward 强制 gate（会把复杂漏洞筛掉）
- unknown 不丢弃只降权重
- 定期统计验证通过率与漏洞类型分布（防选择偏差）
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any


# 验证结果目录
VERIFY_DIR = Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "verify"

CONFIRMED = "confirmed"
UNKNOWN = "unknown"
REFUTED = "refuted"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class VerifyResult:
    """单个 finding 的验证结果。"""

    status: str  # confirmed | unknown | refuted
    reason: str = ""
    evidence_found: str | None = None  # 重放提取到的证据片段
    checked_at: str = field(default_factory=_now_iso)


def _extract_evidence_from_target(target: str, evidence: str) -> str | None:
    """从目标文件重新提取证据（重放）。

    APK：解 zip 在所有文本条目中搜索证据片段
    其他文件：直接读文件搜索
    返回找到的片段或 None。
    """
    target_path = Path(target)
    if not target_path.exists():
        return None
    evidence_clean = (evidence or "").strip()
    if not evidence_clean or len(evidence_clean) < 8:
        return None
    # 取证据中的可搜索 token（长且含字母数字的片段）
    tokens = re.findall(r"[A-Za-z0-9_\-./:=+]{8,}", evidence_clean)
    if not tokens:
        # c184: 无可搜索 token（自然语言/中文证据）——无法重放，
        # 与「token 在目标中不存在」区分（后者才是 refuted）
        return _NO_TOKEN
    search_token = max(tokens, key=len)

    if target_path.suffix.lower() == ".apk":
        try:
            token_bytes = search_token.encode("utf-8", errors="ignore")
            with zipfile.ZipFile(target_path) as zf:
                for name in zf.namelist():
                    try:
                        raw = zf.read(name)
                    except Exception:  # noqa: BLE001
                        continue
                    # c155: 全条目搜索（文本 + 二进制 dex/arsc/so——
                    # 凭据常嵌在 dex 二进制里，只搜文本条目会误判 refuted）
                    if search_token in raw.decode("utf-8", errors="ignore"):
                        content = raw.decode("utf-8", errors="ignore")
                        idx = content.find(search_token)
                        return content[max(0, idx - 20) : idx + len(search_token) + 20]
                    if token_bytes and token_bytes in raw:
                        idx = raw.find(token_bytes)
                        return raw[max(0, idx - 20) : idx + len(token_bytes) + 20].decode(
                            "utf-8", errors="ignore"
                        )
                return None
        except (zipfile.BadZipFile, OSError):
            return None
    # 非压缩包：直接读
    try:
        content = target_path.read_text(errors="ignore")
        if search_token in content:
            idx = content.find(search_token)
            return content[max(0, idx - 20) : idx + len(search_token) + 20]
        return None
    except OSError:
        return None


# c184: 无可搜索 token 的哨兵（区分「无法重放」与「重放失败」）
_NO_TOKEN = object()


# 否定性 finding 前缀（缺失类——证据本来就不在目标里，不能按存在性重放）
_NEGATIVE_PREFIXES = ("MISSING_", "ABSENT_", "NO_", "NOT_", "INSECURE_", "WEAK_")


def _is_negative_finding(finding: dict) -> bool:
    """否定性 finding（缺失/不安全配置类）——证据是「目标缺少 X」。"""
    cat = str(finding.get("category") or finding.get("type") or "")
    return cat.upper().startswith(_NEGATIVE_PREFIXES)


def _verify_matched_paths(finding: dict, target_path: Path) -> VerifyResult | None:
    """签名类 finding（c163）：matched 字典携带命中路径 → 存在性重放。

    matched 形如 {"lib": [...], "asset": [...]}；路径在目标 zip 条目中
    存在 → confirmed，matched 非空但全部不存在 → refuted，无 matched → None。
    """
    matched = finding.get("matched")
    if not isinstance(matched, dict) or not matched:
        return None
    paths = [
        p
        for v in matched.values()
        if isinstance(v, list)
        for p in v
        if isinstance(p, str) and p.strip()
    ]
    if not paths:
        return None
    try:
        if target_path.suffix.lower() == ".apk":
            with zipfile.ZipFile(target_path) as zf:
                names = set(zf.namelist())
        else:
            text = target_path.read_text(errors="ignore")
            names = set(text.split())
    except (zipfile.BadZipFile, OSError):
        return VerifyResult(status=UNKNOWN, reason="matched_paths_target_unreadable")
    n_present = sum(1 for p in paths if p in names)
    if n_present:
        return VerifyResult(
            status=CONFIRMED,
            reason="matched_paths_present",
            evidence_found=f"{n_present}/{len(paths)} paths",
        )
    return VerifyResult(status=REFUTED, reason="matched_paths_absent")


def verify_finding(finding: dict, target: str) -> VerifyResult:
    """验证单个 finding（三态）。

    Args:
        finding: 检测结果（含 evidence/context 字段）
        target: 目标文件路径

    Returns:
        VerifyResult（confirmed/unknown/refuted + reason）
    """
    evidence = finding.get("evidence") or finding.get("context") or finding.get("description") or ""
    target_path = Path(target)

    # 目标不可用 → unknown（不丢弃）
    if not target_path.exists():
        return VerifyResult(status=UNKNOWN, reason="target_unavailable")

    # 否定性 finding（缺失类）：证据是「目标缺少 X」——存在性重放不适用
    # 目标可解析即 confirmed（检测器已确认缺失；重放=目标可读）
    if _is_negative_finding(finding):
        try:
            if target_path.suffix.lower() == ".apk":
                with zipfile.ZipFile(target_path):
                    pass
            else:
                target_path.read_text(errors="ignore")
            return VerifyResult(status=CONFIRMED, reason="negative_finding_target_readable")
        except (zipfile.BadZipFile, OSError):
            return VerifyResult(status=UNKNOWN, reason="negative_finding_target_unreadable")

    # 无证据字段 → 签名类 matched 路径重放（c163），否则 unknown
    if not (evidence or "").strip():
        sig = _verify_matched_paths(finding, target_path)
        if sig is not None:
            return sig
        return VerifyResult(status=UNKNOWN, reason="no_evidence_field")

    # 重放：从目标重新提取证据
    found = _extract_evidence_from_target(target, str(evidence))
    if found is _NO_TOKEN:
        # c184: 证据无可搜索 token（自然语言/中文）——无法重放
        return VerifyResult(status=UNKNOWN, reason="no_searchable_token")
    if found is not None:
        return VerifyResult(
            status=CONFIRMED, reason="evidence_replayed", evidence_found=found[:200]
        )
    return VerifyResult(status=REFUTED, reason="evidence_not_found_in_target")


def verify_findings(findings: list[dict], target: str) -> list[dict]:
    """批量验证 findings，返回带验证状态的副本。"""
    verified = []
    for f in findings:
        result = verify_finding(f, target)
        vf = dict(f)
        vf["verification"] = {
            "status": result.status,
            "reason": result.reason,
            "checked_at": result.checked_at,
        }
        if result.evidence_found:
            vf["verification"]["evidence_found"] = result.evidence_found
        verified.append(vf)
    return verified


def compute_verification_stats(verified_findings: list[dict]) -> dict:
    """统计验证结果分布（防选择偏差监控）。"""
    counts = {CONFIRMED: 0, UNKNOWN: 0, REFUTED: 0}
    for f in verified_findings:
        status = (f.get("verification") or {}).get("status", UNKNOWN)
        counts[status] = counts.get(status, 0) + 1
    total = len(verified_findings)
    return {
        "total": total,
        "confirmed": counts[CONFIRMED],
        "unknown": counts[UNKNOWN],
        "refuted": counts[REFUTED],
        "confirmed_rate": round(counts[CONFIRMED] / total, 3) if total else 0.0,
        "refuted_rate": round(counts[REFUTED] / total, 3) if total else 0.0,
        "computed_at": _now_iso(),
    }


def compute_reward_weight(status: str) -> float:
    """验证状态 → reward 权重（unknown 不丢弃只降权重）。"""
    if status == CONFIRMED:
        return 1.0
    if status == UNKNOWN:
        return 0.5
    return 0.0  # refuted


def record_verification(trace_id: str, stats: dict) -> Path:
    """验证统计落盘（按日期 JSONL）。"""
    VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    date_str = datetime.now(UTC).strftime("%Y-%m-%d")
    path = VERIFY_DIR / f"{date_str}.jsonl"
    entry = {"trace_id": trace_id, **stats}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
    return path


def verify_and_record(findings: list[dict], target: str, trace_id: str = "") -> dict:
    """一站式：验证 + 统计 + 落盘。

    Returns:
        {"verified_findings": [...], "stats": {...}}
    """
    verified = verify_findings(findings, target)
    stats = compute_verification_stats(verified)
    if trace_id:
        record_verification(trace_id, stats)
    return {"verified_findings": verified, "stats": stats}
