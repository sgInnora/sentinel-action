"""攻击面优先级排序（TOP30 方案 22，P2，c239）。

入口点可达性 + 输入可控性 + 历史漏洞密度排序，引导分析资源聚焦
高价值攻击面，减少低价值分析浪费。

评分模型（三因子加权）:
- reachability（可达性, 权重 0.4）: 入口点从外部可达的程度
  （exported activity/receiver/service/provider = 1.0;
   非 exported = 0.3; native lib = 0.6）
- controllability（可控性, 权重 0.3）: 攻击者对入口点输入的
  控制程度（intent extra 完全可控 = 1.0; 文件路径 = 0.7;
   只读配置 = 0.4）
- historical_density（历史漏洞密度, 权重 0.3）: 该类型入口点
  的历史漏洞密度（基于 CWE 统计的先验值）
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field


logger = logging.getLogger(__name__)

# 三因子权重（和为 1.0）
WEIGHT_REACHABILITY = 0.4
WEIGHT_CONTROLLABILITY = 0.3
WEIGHT_HISTORICAL_DENSITY = 0.3

# 入口类型 → 历史漏洞密度先验（基于公开 CVE 统计的经验值）
ENTRY_TYPE_HISTORICAL_DENSITY = {
    "exported_activity": 0.8,  # exported activity: 历史漏洞多
    "exported_receiver": 0.7,  # exported receiver: 历史漏洞较多
    "exported_service": 0.6,  # exported service: 历史漏洞中等
    "content_provider": 0.9,  # content provider: SQL 注入/路径遍历高发
    "deeplink": 0.7,  # deeplink: 未验证 intent 高发
    "webview": 0.8,  # webview: JS bridge 漏洞高发
    "native_lib": 0.6,  # native lib: 内存安全漏洞中等
    "file_input": 0.5,  # 文件输入: 解析漏洞中等
    "network_input": 0.7,  # 网络输入: 协议漏洞较高
    "internal_api": 0.3,  # 内部 API: 历史漏洞少
}


@dataclass
class AttackSurfaceEntry:
    """单个攻击面入口。"""

    entry_point: str  # 入口点标识（如 activity 类名）
    entry_type: str  # 入口类型（如 exported_activity）
    reachability: float = 0.5  # 可达性（0-1）
    controllability: float = 0.5  # 可控性（0-1）
    metadata: dict = field(default_factory=dict)

    @property
    def historical_density(self) -> float:
        """历史漏洞密度（基于入口类型的先验值）。"""
        return ENTRY_TYPE_HISTORICAL_DENSITY.get(self.entry_type, 0.5)

    @property
    def priority_score(self) -> float:
        """综合优先级评分（三因子加权）。"""
        return (
            WEIGHT_REACHABILITY * self.reachability
            + WEIGHT_CONTROLLABILITY * self.controllability
            + WEIGHT_HISTORICAL_DENSITY * self.historical_density
        )

    def to_dict(self) -> dict:
        return {
            "entry_point": self.entry_point,
            "entry_type": self.entry_type,
            "reachability": self.reachability,
            "controllability": self.controllability,
            "historical_density": self.historical_density,
            "priority_score": round(self.priority_score, 4),
            "metadata": self.metadata,
        }


def rank_attack_surfaces(
    entries: list[AttackSurfaceEntry],
) -> list[AttackSurfaceEntry]:
    """按综合优先级评分排序攻击面入口。

    Args:
        entries: 攻击面入口列表

    Returns:
        按优先级降序排序的入口列表
    """
    return sorted(entries, key=lambda e: e.priority_score, reverse=True)


def generate_priority_list(
    entries: list[AttackSurfaceEntry],
    top_n: int | None = None,
) -> dict:
    """生成攻击面优先级列表。

    Args:
        entries: 攻击面入口列表
        top_n: 只返回前 N 个（None = 全部）

    Returns:
        dict: 优先级列表报告
    """
    ranked = rank_attack_surfaces(entries)
    if top_n is not None:
        ranked = ranked[:top_n]

    return {
        "total_entries": len(entries),
        "returned_entries": len(ranked),
        "priority_list": [e.to_dict() for e in ranked],
        "top_entry": ranked[0].to_dict() if ranked else None,
        "score_distribution": {
            "max": max((e.priority_score for e in ranked), default=0.0),
            "min": min((e.priority_score for e in ranked), default=0.0),
            "mean": (sum(e.priority_score for e in ranked) / len(ranked) if ranked else 0.0),
        },
    }


def rank_from_manifest(
    manifest_data: dict,
    top_n: int | None = None,
) -> dict:
    """从 AndroidManifest 数据提取并排序攻击面。

    Args:
        manifest_data: manifest 解析数据（含 activities/receivers/
                       services/providers 列表）
        top_n: 只返回前 N 个

    Returns:
        dict: 优先级列表报告
    """
    entries: list[AttackSurfaceEntry] = []

    # exported activities
    for act in manifest_data.get("activities", []):
        exported = act.get("exported", False)
        has_intent_filters = bool(act.get("intent_filters"))
        entries.append(
            AttackSurfaceEntry(
                entry_point=act.get("name", "unknown_activity"),
                entry_type="exported_activity" if exported else "internal_api",
                reachability=1.0 if exported else 0.3,
                controllability=1.0 if has_intent_filters else 0.5,
                metadata={"exported": exported, "has_intent_filters": has_intent_filters},
            )
        )

    # exported receivers
    for recv in manifest_data.get("receivers", []):
        exported = recv.get("exported", False)
        entries.append(
            AttackSurfaceEntry(
                entry_point=recv.get("name", "unknown_receiver"),
                entry_type="exported_receiver" if exported else "internal_api",
                reachability=1.0 if exported else 0.3,
                controllability=1.0,
                metadata={"exported": exported},
            )
        )

    # exported services
    for svc in manifest_data.get("services", []):
        exported = svc.get("exported", False)
        entries.append(
            AttackSurfaceEntry(
                entry_point=svc.get("name", "unknown_service"),
                entry_type="exported_service" if exported else "internal_api",
                reachability=1.0 if exported else 0.3,
                controllability=0.8,
                metadata={"exported": exported},
            )
        )

    # content providers
    for prov in manifest_data.get("providers", []):
        exported = prov.get("exported", False)
        grant_uri_permissions = prov.get("grant_uri_permissions", False)
        entries.append(
            AttackSurfaceEntry(
                entry_point=prov.get("name", "unknown_provider"),
                entry_type="content_provider",
                reachability=1.0 if exported else 0.3,
                controllability=1.0 if grant_uri_permissions else 0.7,
                metadata={"exported": exported, "grant_uri_permissions": grant_uri_permissions},
            )
        )

    return generate_priority_list(entries, top_n)


def verify_ranking_pipeline() -> dict:
    """攻击面排序管道正向触发自检。

    构造必然产生优先级差异的攻击面入口集，过排序管道，验证:
    - 排序生效（高优先级入口排在前）
    - 评分正确（三因子加权计算正确）
    - 优先级列表生成（含 score_distribution）

    Returns:
        自检结果 dict: passed / details
    """
    # 构造合成攻击面入口（必然产生优先级差异）
    entries = [
        # 高优先级: exported content provider（可达 1.0 + 可控 1.0 + 密度 0.9）
        AttackSurfaceEntry(
            entry_point="com.test.HighPriorityProvider",
            entry_type="content_provider",
            reachability=1.0,
            controllability=1.0,
        ),
        # 中优先级: exported activity（可达 1.0 + 可控 1.0 + 密度 0.8）
        AttackSurfaceEntry(
            entry_point="com.test.MediumPriorityActivity",
            entry_type="exported_activity",
            reachability=1.0,
            controllability=1.0,
        ),
        # 低优先级: internal API（可达 0.3 + 可控 0.5 + 密度 0.3）
        AttackSurfaceEntry(
            entry_point="com.test.LowPriorityInternal",
            entry_type="internal_api",
            reachability=0.3,
            controllability=0.5,
        ),
    ]

    # 1. 排序验证
    ranked = rank_attack_surfaces(entries)
    ranking_correct = (
        ranked[0].entry_point == "com.test.HighPriorityProvider"
        and ranked[1].entry_point == "com.test.MediumPriorityActivity"
        and ranked[2].entry_point == "com.test.LowPriorityInternal"
    )

    # 2. 评分正确性验证（手工计算对照）
    # 高优先级: 0.4×1.0 + 0.3×1.0 + 0.3×0.9 = 0.4+0.3+0.27 = 0.97
    expected_high = 0.4 * 1.0 + 0.3 * 1.0 + 0.3 * 0.9
    score_correct = abs(ranked[0].priority_score - expected_high) < 1e-6

    # 3. 优先级列表生成验证
    report = generate_priority_list(entries, top_n=2)
    list_generated = (
        report["total_entries"] == 3
        and report["returned_entries"] == 2
        and report["top_entry"] is not None
        and "score_distribution" in report
    )

    # 4. manifest 排序验证
    manifest_data = {
        "activities": [
            {"name": "com.test.InternalActivity", "exported": False, "intent_filters": []},
            {
                "name": "com.test.ExportedActivity",
                "exported": True,
                "intent_filters": [{"action": "VIEW"}],
            },
        ],
        "providers": [
            {"name": "com.test.ExportedProvider", "exported": True, "grant_uri_permissions": True},
        ],
    }
    manifest_report = rank_from_manifest(manifest_data)
    manifest_ranking_correct = (
        manifest_report["total_entries"] == 3
        and manifest_report["top_entry"]["entry_type"]
        == "content_provider"  # provider 应排最前（密度 0.9 最高）
    )

    passed = ranking_correct and score_correct and list_generated and manifest_ranking_correct
    return {
        "passed": passed,
        "ranking_correct": ranking_correct,
        "score_correct": score_correct,
        "list_generated": list_generated,
        "manifest_ranking_correct": manifest_ranking_correct,
        "total_entries": len(entries),
        "top_entry": ranked[0].to_dict() if ranked else None,
        "expected_top_score": round(expected_high, 4),
        "actual_top_score": round(ranked[0].priority_score, 4) if ranked else None,
    }


def extract_attack_surface_from_findings(
    findings: list[dict],
) -> list[AttackSurfaceEntry]:
    """从分析 findings 提取攻击面入口。

    把 findings 中的攻击面相关信息（如 exported activity /
    content provider / webview 等入口点提及）转换为
    AttackSurfaceEntry 对象。

    Args:
        findings: 分析 findings 列表

    Returns:
        攻击面入口列表
    """
    entries: list[AttackSurfaceEntry] = []

    # 入口类型关键词映射（finding description/title 中的关键词 → 入口类型）
    keyword_type_map = {
        "exported activity": "exported_activity",
        "exported receiver": "exported_receiver",
        "exported service": "exported_service",
        "content provider": "content_provider",
        "contentprovider": "content_provider",
        "deeplink": "deeplink",
        "deep link": "deeplink",
        "webview": "webview",
        "native lib": "native_lib",
        "native library": "native_lib",
    }

    for f in findings:
        if not isinstance(f, dict):
            continue
        # 拼接可搜索文本
        searchable = " ".join(
            [
                str(f.get("title", "")),
                str(f.get("description", "")),
                str(f.get("context", "")),
            ]
        ).lower()

        for keyword, entry_type in keyword_type_map.items():
            if keyword in searchable:
                entries.append(
                    AttackSurfaceEntry(
                        entry_point=f.get("file", "unknown") or f.get("title", "unknown"),
                        entry_type=entry_type,
                        reachability=0.8,  # findings 中提及的入口默认高可达
                        controllability=0.6,  # 默认中等可控
                        metadata={
                            "source_finding": f.get("title", ""),
                            "severity": f.get("severity", ""),
                            "category": f.get("category", ""),
                        },
                    )
                )
                break  # 每个 finding 只映射一个入口类型

    return entries


def rank_attack_surfaces_from_analysis(
    findings: list[dict],
    top_n: int | None = None,
) -> dict:
    """从分析 findings 提取并排序攻击面。

    Args:
        findings: 分析 findings 列表
        top_n: 只返回前 N 个

    Returns:
        dict: 优先级列表报告
    """
    entries = extract_attack_surface_from_findings(findings)
    return generate_priority_list(entries, top_n)
