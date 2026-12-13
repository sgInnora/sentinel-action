"""flywheel.target_profile — RSI 数据飞轮 World Model 演化层（方案 4，P0）。

设计（Dream-RSI 式目标画像）：
- 每个分析目标维护持久化画像（keyed by file hash，目标内容变化自动开新画像）
- 画像内容：
  - known_findings：已验证发现（按 rule+location 去重，含 verify 三态）
  - tool_history：工具历史表现（per tool: calls/findings/ok/error）
  - intents_run：已执行意图集合
  - uncovered_regions：未覆盖区域（哪些意图还没跑过）
- 增量更新：每次分析后 update_from_trajectory
- context 注入：下次分析前 build_target_context（注入决策 prompt）

防画像污染（TOP30_ROI_PLAN 方案 4 风险修正）：
- 置信度衰减：known_findings 按 last_seen_at 衰减（>30 天 → stale）
- 定期重验证：analysis_count 每 +5 次标记 needs_reverify
- 画像只作 context 注入（建议性），不作硬 gate
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


# 画像持久化目录
PROFILE_DIR = Path(
    os.environ.get(
        "FLYWHEEL_PROFILE_DIR",
        Path(__file__).resolve().parents[5] / ".planning" / "flywheel" / "profiles",
    )
)

# 置信度衰减阈值（天）
STALE_DAYS = 30
# 重验证间隔（分析次数）
REVERIFY_INTERVAL = 5

# 全部意图（与 tools_autonomous.INTENT_TOOL_MAP 同步）
ALL_INTENTS = (
    "secret_extraction",
    "malware_analysis",
    "vulnerability_inventory",
    "hardening_identification",
    "rce_chain",
    "supply_chain",
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _file_hash(target: str) -> str | None:
    """目标文件 SHA256（前 16 位作画像 key；文件不存在返回 None）。"""
    try:
        h = hashlib.sha256()
        with open(target, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return None


def _finding_key(f: dict) -> str:
    """finding 去重键（rule/category + location）。"""
    rule = f.get("rule") or f.get("category") or f.get("type") or "unknown"
    loc = f.get("location") or f.get("file") or ""
    return f"{rule}@{loc}"


@dataclass
class TargetProfile:
    """单个分析目标的持久化画像（World Model）。"""

    target_key: str  # file hash 前 16 位
    target_name: str  # 文件名（脱敏展示用）
    file_hash: str  # 完整 SHA256 前 16 位（= target_key）
    analysis_count: int = 0
    first_analyzed_at: str = ""
    last_analyzed_at: str = ""
    known_findings: dict[str, dict] = field(default_factory=dict)  # key → finding
    tool_history: dict[str, dict] = field(default_factory=dict)  # tool → stats
    intents_run: list[str] = field(default_factory=list)

    @property
    def needs_reverify(self) -> bool:
        """是否需要重验证（每 REVERIFY_INTERVAL 次分析）。"""
        return self.analysis_count > 0 and self.analysis_count % REVERIFY_INTERVAL == 0

    def uncovered_intents(self) -> list[str]:
        """未覆盖的意图（还没跑过的）。"""
        return [i for i in ALL_INTENTS if i not in self.intents_run]

    def stale_findings(self) -> list[str]:
        """过期发现（> STALE_DAYS 天未再见到）。"""
        cutoff = datetime.now(UTC) - timedelta(days=STALE_DAYS)
        stale = []
        for key, f in self.known_findings.items():
            last = f.get("last_seen_at", "")
            try:
                dt = datetime.fromisoformat(last)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                if dt < cutoff:
                    stale.append(key)
            except ValueError:
                continue
        return stale


def profile_path(target_key: str) -> Path:
    return PROFILE_DIR / f"{target_key}.json"


def load_profile(target: str) -> TargetProfile | None:
    """加载目标画像（按 file hash 键控；文件不存在/不可读返回 None）。"""
    fh = _file_hash(target)
    if not fh:
        return None
    path = profile_path(fh)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return TargetProfile(**data)
    except (json.JSONDecodeError, TypeError, KeyError):
        return None


def save_profile(profile: TargetProfile) -> None:
    """持久化画像（失败不阻塞分析）。"""
    try:
        PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        path = profile_path(profile.target_key)
        path.write_text(json.dumps(asdict(profile), ensure_ascii=False, indent=1), encoding="utf-8")
    except OSError:
        pass


def update_from_trajectory(target: str, trajectory: dict) -> TargetProfile | None:
    """分析后增量更新画像（从轨迹提取工具表现 + findings）。

    Args:
        target: 原始目标路径（完整路径，用于 file hash 键控；
            trajectory.target 是脱敏后的文件名，不能用于 hash）
        trajectory: TrajectoryRecorder.finish 输出的轨迹 dict

    Returns:
        更新后的画像；目标不可读（无 hash）返回 None。
    """
    fh = _file_hash(target)
    if not fh:
        return None
    profile = load_profile(target) or TargetProfile(
        target_key=fh, target_name=os.path.basename(target), file_hash=fh
    )

    now = _now_iso()
    if not profile.first_analyzed_at:
        profile.first_analyzed_at = now
    profile.last_analyzed_at = now
    profile.analysis_count += 1

    intent = trajectory.get("intent", "")
    if intent and intent not in profile.intents_run:
        profile.intents_run.append(intent)

    # 工具历史表现
    for rnd in trajectory.get("rounds", []):
        for tc in rnd.get("tool_calls", []):
            tool = tc.get("tool", "")
            if not tool:
                continue
            stats = profile.tool_history.setdefault(
                tool, {"calls": 0, "findings": 0, "ok": 0, "error": 0}
            )
            stats["calls"] += 1
            stats["findings"] += tc.get("findings_count", 0)
            if tc.get("status") == "ok":
                stats["ok"] += 1
            else:
                stats["error"] += 1

    # 已知发现（去重合并）
    for f in trajectory.get("final", {}).get("findings", []):
        key = _finding_key(f)
        existing = profile.known_findings.get(key)
        if existing:
            existing["times_seen"] = existing.get("times_seen", 1) + 1
            existing["last_seen_at"] = now
        else:
            profile.known_findings[key] = {
                "rule": f.get("rule") or f.get("category") or f.get("type"),
                "location": f.get("location") or f.get("file"),
                "severity": f.get("severity"),
                "first_seen_at": now,
                "last_seen_at": now,
                "times_seen": 1,
            }

    save_profile(profile)
    return profile


def build_target_context(target: str) -> str:
    """构建目标画像 context 注入（供下次分析决策 prompt 使用）。

    画像只作建议性 context（防画像污染硬 gate）：
    - 已知发现摘要（供 LLM 跳过重复发现/深挖）
    - 工具历史表现（哪些工具在该目标上有效）
    - 未覆盖意图（引导探索未跑过的分析维度）
    """
    profile = load_profile(target)
    if not profile or profile.analysis_count == 0:
        return ""

    lines = [f"目标画像（World Model, 已分析 {profile.analysis_count} 次）:"]
    # 已知发现摘要
    if profile.known_findings:
        top = sorted(profile.known_findings.values(), key=lambda x: -(x.get("times_seen", 1)))[:5]
        summary = ", ".join(
            f"{f.get('rule')}@{f.get('location') or '?'}(x{f.get('times_seen', 1)})" for f in top
        )
        lines.append(f"  已知发现: {summary}")
    # 工具历史表现
    effective = {t: s for t, s in profile.tool_history.items() if s.get("findings", 0) > 0}
    if effective:
        top_tools = sorted(effective.items(), key=lambda x: -x[1]["findings"])[:5]
        lines.append(
            "  该目标有效工具: " + ", ".join(f"{t}(findings={s['findings']})" for t, s in top_tools)
        )
    # 未覆盖意图
    uncovered = profile.uncovered_intents()
    if uncovered:
        lines.append(f"  未覆盖分析维度: {', '.join(uncovered)}")
    # 重验证提示
    if profile.needs_reverify:
        lines.append("  [提示] 该目标已多次分析, 建议重验证已知发现（防画像过期）")

    return "\n".join(lines) if len(lines) > 1 else ""
