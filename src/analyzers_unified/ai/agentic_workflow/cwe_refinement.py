"""agentic_workflow.cwe_refinement — CWE 精细化映射库（TOP30 方案 23，P1）。

设计：
- 粗粒度 CWE → 精细化 CWE（基于 finding 上下文关键词的模式匹配）
- 映射置信度追踪（随验证层结果回流更新: confirmed → 增, refuted → 减）
- 与 c218 形式化验证层集成（验证结果驱动置信度更新）

与现有层的关系：
- finding_models.py（reporting）: UnifiedFinding 模型（cwe_id 字段）
- formal_verify.py（flywheel/c218）: 三态验证（confirmed/unknown/refuted）
- cwe_refinement.py（本模块）: CWE 精细化映射层
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# 粗粒度 CWE → 精细化 CWE 映射规则
# ---------------------------------------------------------------------------

# 每条规则: 粗 CWE → [(精化 CWE, 上下文关键词模式列表, 精化说明)]
# 匹配逻辑: 按规则顺序, 对 finding 的 title+description+evidence 做
# 关键词模式匹配, 首个命中的精化 CWE 生效; 全部未命中 → 保持原 CWE
CWE_REFINEMENT_MAP: dict[str, list[dict[str, Any]]] = {
    # 内存安全类: CWE-120（Buffer Copy without Checking Size）→ 精细化
    "CWE-120": [
        {
            "refined_cwe": "CWE-121",
            "patterns": [r"\bstack\b", r"栈上", r"栈缓冲"],
            "note": "stack-based buffer overflow",
        },
        {
            "refined_cwe": "CWE-122",
            "patterns": [r"\bheap\b", r"堆上", r"堆缓冲"],
            "note": "heap-based buffer overflow",
        },
        {
            "refined_cwe": "CWE-787",
            "patterns": [r"out[- ]of[- ]bounds\s+write", r"越界写"],
            "note": "out-of-bounds write",
        },
    ],
    # 内存安全类: CWE-119（Improper Restriction of Operations within
    # Bounds of Memory Buffer）→ 精细化
    "CWE-119": [
        {
            "refined_cwe": "CWE-121",
            "patterns": [r"\bstack\b", r"栈上", r"栈缓冲"],
            "note": "stack-based buffer overflow",
        },
        {
            "refined_cwe": "CWE-122",
            "patterns": [r"\bheap\b", r"堆上", r"堆缓冲"],
            "note": "heap-based buffer overflow",
        },
        {
            "refined_cwe": "CWE-787",
            "patterns": [r"out[- ]of[- ]bounds\s+write", r"越界写"],
            "note": "out-of-bounds write",
        },
        {
            "refined_cwe": "CWE-125",
            "patterns": [r"out[- ]of[- ]bounds\s+read", r"越界读"],
            "note": "out-of-bounds read",
        },
    ],
    # 输入验证类: CWE-20（Improper Input Validation）→ 精细化
    "CWE-20": [
        {
            "refined_cwe": "CWE-78",
            "patterns": [
                r"command\s+injection",
                r"命令注入",
                r"os\.system",
                r"subprocess",
                r"\bpopen\b",
            ],
            "note": "OS command injection",
        },
        {
            "refined_cwe": "CWE-89",
            "patterns": [
                r"sql\s+injection",
                r"sql注入",
                r"\bsqlite\b",
                r"\bmysql\b",
                r"\bpostgres",
            ],
            "note": "SQL injection",
        },
        {
            "refined_cwe": "CWE-79",
            "patterns": [r"xss", r"cross[- ]site\s+scripting", r"跨站脚本"],
            "note": "cross-site scripting",
        },
        {
            "refined_cwe": "CWE-22",
            "patterns": [r"path\s+traversal", r"路径遍历", r"\.\./", r"directory\s+traversal"],
            "note": "path traversal",
        },
    ],
    # 密码学类: CWE-327（Use of a Broken or Risky Cryptographic
    # Algorithm）→ 精细化
    "CWE-327": [
        {
            "refined_cwe": "CWE-327",
            "patterns": [r"\bmd5\b", r"\bsha1\b", r"\bdes\b", r"\brc4\b"],
            "note": "broken hash/cipher algorithm (already precise)",
        },
        {
            "refined_cwe": "CWE-328",
            "patterns": [r"weak\s+hash", r"弱哈希", r"reversible\s+hash", r"hash\s+collision"],
            "note": "use of weak hash",
        },
        {
            "refined_cwe": "CWE-330",
            "patterns": [
                r"insufficient\s+randomness",
                r"随机性不足",
                r"\brand\(\b",
                r"\bmt19937\b",
            ],
            "note": "use of insufficiently random values",
        },
    ],
}


@dataclass
class CWEMappingConfidence:
    """单条 CWE 映射的置信度追踪。"""

    coarse_cwe: str
    refined_cwe: str
    confirmed_count: int = 0
    refuted_count: int = 0
    unknown_count: int = 0

    @property
    def confidence(self) -> float:
        """置信度（0-1, Wilson 下界简化版）。"""
        total = self.confirmed_count + self.refuted_count + self.unknown_count
        if total == 0:
            return 0.5  # 无数据 → 中性
        # confirmed 权重 1.0, unknown 0.5, refuted 0.0
        weighted = self.confirmed_count * 1.0 + self.unknown_count * 0.5 + self.refuted_count * 0.0
        return round(weighted / total, 3)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["confidence"] = self.confidence
        return d


# 全局映射置信度注册表（进程内持久, 随验证结果累积更新）
_CONFIDENCE_REGISTRY: dict[tuple[str, str], CWEMappingConfidence] = {}


def reset_confidence_registry() -> None:
    """重置置信度注册表（测试隔离用）。"""
    _CONFIDENCE_REGISTRY.clear()


def _get_confidence(coarse: str, refined: str) -> CWEMappingConfidence:
    """获取或创建映射置信度条目。"""
    key = (coarse, refined)
    if key not in _CONFIDENCE_REGISTRY:
        _CONFIDENCE_REGISTRY[key] = CWEMappingConfidence(coarse_cwe=coarse, refined_cwe=refined)
    return _CONFIDENCE_REGISTRY[key]


def refine_cwe(finding: dict) -> dict:
    """精细化单个 finding 的 CWE 分类。

    Args:
        finding: finding dict（含 cwe/cwe_id + title/description/evidence）

    Returns:
        精细化后的 finding dict（新增 cwe_refinement 字段:
        original_cwe / refined_cwe / note / confidence）
    """
    result = dict(finding)
    original = str(finding.get("cwe_id", finding.get("cwe", "")) or "").strip()
    if not original or original == "unknown":
        return result  # 无 CWE → 不精化

    rules = CWE_REFINEMENT_MAP.get(original)
    if not rules:
        return result  # 无精化规则 → 保持原样

    # 拼接上下文文本（title + description + evidence）
    context = " ".join(
        str(finding.get(k, "") or "") for k in ("title", "description", "evidence", "proof")
    )
    context_lower = context.lower()

    for rule in rules:
        for pattern in rule.get("patterns", []):
            if re.search(pattern, context_lower):
                refined = rule["refined_cwe"]
                conf = _get_confidence(original, refined)
                result["cwe_refinement"] = {
                    "original_cwe": original,
                    "refined_cwe": refined,
                    "note": rule.get("note", ""),
                    "confidence": conf.confidence,
                }
                # 更新原字段（保持下游兼容）
                if "cwe_id" in finding:
                    result["cwe_id"] = refined
                if "cwe" in finding:
                    result["cwe"] = refined
                return result

    # 全部模式未命中 → 保持原 CWE（记录未精化）
    result["cwe_refinement"] = {
        "original_cwe": original,
        "refined_cwe": original,
        "note": "no context pattern matched — kept original",
        "confidence": 0.5,
    }
    return result


def refine_findings_batch(findings: list[dict]) -> list[dict]:
    """批量精细化 findings 的 CWE 分类。"""
    return [refine_cwe(f) for f in findings]


def update_confidence_from_verification(
    findings: list[dict], verification_result: dict | None
) -> dict:
    """根据验证层结果更新映射置信度（c218 形式化验证集成）。

    Args:
        findings: 精细化后的 findings（含 cwe_refinement 字段）
        verification_result: formal_verify 的输出（verified_findings 等）

    Returns:
        更新统计 dict
    """
    stats = {"updated": 0, "confirmed": 0, "refuted": 0, "unknown": 0}
    if not verification_result:
        return stats

    # 提取验证状态（per finding）
    verified = verification_result.get("verified_findings") or []
    verdicts = {}
    for vf in verified:
        key = (vf.get("cwe_id", vf.get("cwe", "")), vf.get("file_path", ""), vf.get("title", ""))
        verdicts[key] = vf.get("verification", {}).get("verdict", "unknown")

    for f in findings:
        refinement = f.get("cwe_refinement")
        if not refinement:
            continue
        coarse = refinement.get("original_cwe", "")
        refined = refinement.get("refined_cwe", "")
        if not coarse or not refined or coarse == refined:
            continue
        key = (f.get("cwe_id", f.get("cwe", "")), f.get("file_path", ""), f.get("title", ""))
        verdict = verdicts.get(key, "unknown")
        conf = _get_confidence(coarse, refined)
        if verdict == "confirmed":
            conf.confirmed_count += 1
            stats["confirmed"] += 1
        elif verdict == "refuted":
            conf.refuted_count += 1
            stats["refuted"] += 1
        else:
            conf.unknown_count += 1
            stats["unknown"] += 1
        stats["updated"] += 1
        # 回写置信度到 finding
        f["cwe_refinement"]["confidence"] = conf.confidence

    return stats


def get_confidence_registry_snapshot() -> dict:
    """获取置信度注册表快照（供可观测性/调试用）。"""
    return {f"{k[0]}->{k[1]}": v.to_dict() for k, v in _CONFIDENCE_REGISTRY.items()}


# ---------------------------------------------------------------------------
# 正向触发自检（c233, 修复 c230 3LLM 校验发现的 E2E 未正向触发问题）
# ---------------------------------------------------------------------------


def verify_cwe_refinement_pipeline() -> dict:
    """CWE 精化管道正向触发自检。

    c230 3LLM 校验发现: c224 的 E2E 显示 0 cwe_refinement
    （mini_test.apk findings 用 category 字段而非 cwe_id——精化
    路径不适用）——无法证明精化管道实际生效。

    本函数是正向触发: 构造必然含 cwe_id + 上下文关键词的合成
    finding, 过精化管道, 验证 cwe_refinement 字段出现在输出里。

    Returns:
        自检结果 dict: passed / test_cases
    """
    test_cases = [
        {
            "name": "cwe120_stack_refines_to_121",
            "finding": {
                "cwe_id": "CWE-120",
                "title": "stack buffer overflow in parser",
                "description": "overflow in stack buffer",
            },
            "expected_refined": "CWE-121",
        },
        {
            "name": "cwe119_oob_write_refines_to_787",
            "finding": {
                "cwe_id": "CWE-119",
                "title": "out-of-bounds write",
                "description": "write past buffer end",
            },
            "expected_refined": "CWE-787",
        },
        {
            "name": "cwe20_sql_injection_refines_to_89",
            "finding": {
                "cwe_id": "CWE-20",
                "title": "SQL injection in query",
                "description": "unsanitized input in SQL query",
            },
            "expected_refined": "CWE-89",
        },
    ]

    results = []
    all_passed = True
    for tc in test_cases:
        refined = refine_cwe(dict(tc["finding"]))
        refinement = refined.get("cwe_refinement")
        marker_found = refinement is not None
        correct_refinement = (
            marker_found and refinement.get("refined_cwe") == tc["expected_refined"]
        )
        passed = marker_found and correct_refinement
        if not passed:
            all_passed = False
        results.append(
            {
                "name": tc["name"],
                "input_cwe": tc["finding"]["cwe_id"],
                "refined_cwe": (refinement.get("refined_cwe") if marker_found else None),
                "expected_refined": tc["expected_refined"],
                "marker_found": marker_found,
                "correct_refinement": correct_refinement,
                "passed": passed,
            }
        )

    return {
        "passed": all_passed,
        "test_cases": results,
        "total_cases": len(results),
        "passed_cases": sum(1 for r in results if r["passed"]),
    }
