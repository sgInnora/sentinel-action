"""跨任务知识蒸馏（TOP30 方案 24，P2，c238）。

定期把飞轮高频成功模式蒸馏成显式规则/SOP，注入系统提示词——
把隐式知识（埋在飞轮数据里）变成显式知识（注入决策 prompt），
直接提升分析质量。

数据源: .planning/flywheel/experience/experience.json
- success_patterns: dict[intent → list[{tools, count}]]
- sop_rules: list[{intent, rule, confidence}]
- tool_success_rates: dict[tool → success_rate]

蒸馏流程:
1. 提取: 从飞轮经验数据提取高频成功模式
2. 蒸馏: 把模式蒸馏成显式规则（可读文本）
3. 注入: 把规则注入决策 prompt
"""

from __future__ import annotations

import json
import logging
from pathlib import Path


logger = logging.getLogger(__name__)

DEFAULT_EXPERIENCE_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent.parent
    / ".planning"
    / "flywheel"
    / "experience"
    / "experience.json"
)

# 蒸馏参数
MIN_PATTERN_COUNT = 5  # 模式最低出现次数（低于此不蒸馏）
MAX_RULES_PER_INTENT = 3  # 每意图最多蒸馏规则数（防 prompt 膨胀）
MAX_TOOLS_PER_RULE = 8  # 每规则最多工具数（防 prompt 膨胀）


def load_experience_data(
    experience_path: Path | str = DEFAULT_EXPERIENCE_PATH,
) -> dict:
    """加载飞轮经验数据。"""
    path = Path(experience_path)
    if not path.exists():
        logger.warning("经验数据文件不存在: %s", path)
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.warning("经验数据加载失败: %s", e)
        return {}


def distill_success_patterns(
    experience_data: dict,
    min_count: int = MIN_PATTERN_COUNT,
    max_rules: int = MAX_RULES_PER_INTENT,
    max_tools: int = MAX_TOOLS_PER_RULE,
) -> dict[str, list[dict]]:
    """从成功模式蒸馏显式规则。

    Args:
        experience_data: 飞轮经验数据
        min_count: 模式最低出现次数
        max_rules: 每意图最多规则数
        max_tools: 每规则最多工具数

    Returns:
        dict[intent → list[rule]]: 每意图的蒸馏规则列表
    """
    success_patterns = experience_data.get("success_patterns", {})
    if not isinstance(success_patterns, dict):
        return {}

    distilled: dict[str, list[dict]] = {}

    for intent, patterns in success_patterns.items():
        if not isinstance(patterns, list):
            continue

        # 按出现次数降序排序, 过滤低频模式
        qualified = [
            p
            for p in patterns
            if isinstance(p, dict)
            and p.get("count", 0) >= min_count
            and isinstance(p.get("tools"), list)
            and len(p["tools"]) > 0
        ]
        qualified.sort(key=lambda p: p.get("count", 0), reverse=True)

        # 取 top-N 模式蒸馏成规则
        rules = []
        for p in qualified[:max_rules]:
            tools = [t for t in p["tools"] if isinstance(t, str)][:max_tools]
            count = p.get("count", 0)
            rule_text = f"意图 {intent} 的高频成功工具组合（出现 {count} 次）: {', '.join(tools)}"
            rules.append(
                {
                    "intent": intent,
                    "rule": rule_text,
                    "tools": tools,
                    "pattern_count": count,
                    "source": "success_pattern",
                }
            )

        if rules:
            distilled[intent] = rules

    return distilled


def distill_sop_rules(
    experience_data: dict,
) -> list[dict]:
    """从 SOP 规则数据蒸馏显式规则。

    Returns:
        list[rule]: SOP 规则列表（格式化后）
    """
    sop_rules = experience_data.get("sop_rules", [])
    if not isinstance(sop_rules, list):
        return []

    distilled = []
    for r in sop_rules:
        if not isinstance(r, dict):
            continue
        intent = r.get("intent", "")
        rule_text = r.get("rule", "")
        confidence = r.get("confidence", 0.0)
        if not intent or not rule_text:
            continue
        distilled.append(
            {
                "intent": intent,
                "rule": rule_text,
                "confidence": confidence,
                "source": "sop_rule",
            }
        )

    return distilled


def generate_distilled_ruleset(
    experience_data: dict,
    min_count: int = MIN_PATTERN_COUNT,
    max_rules: int = MAX_RULES_PER_INTENT,
    max_tools: int = MAX_TOOLS_PER_RULE,
) -> dict:
    """生成完整蒸馏规则集（成功模式 + SOP 规则合并）。

    Returns:
        dict: 蒸馏规则集
            - distilled_success_patterns: dict[intent → list[rule]]
            - distilled_sop_rules: list[rule]
            - total_rules: int
            - intents_covered: list[str]
    """
    success = distill_success_patterns(experience_data, min_count, max_rules, max_tools)
    sop = distill_sop_rules(experience_data)

    total_rules = sum(len(rules) for rules in success.values()) + len(sop)
    intents_covered = sorted(
        set(list(success.keys()) + [r["intent"] for r in sop if r.get("intent")])
    )

    return {
        "distilled_success_patterns": success,
        "distilled_sop_rules": sop,
        "total_rules": total_rules,
        "intents_covered": intents_covered,
    }


def inject_distilled_rules(
    prompt: str,
    ruleset: dict,
    max_chars: int = 2000,
) -> str:
    """把蒸馏规则注入决策 prompt。

    Args:
        prompt: 原始决策 prompt
        ruleset: 蒸馏规则集（generate_distilled_ruleset 输出）
        max_chars: 注入内容最大字符数（防 prompt 膨胀）

    Returns:
        注入后的 prompt
    """
    if not ruleset or ruleset.get("total_rules", 0) == 0:
        return prompt

    lines = ["【飞轮蒸馏规则（历史高频成功模式）】"]

    # SOP 规则优先（置信度最高）
    for r in ruleset.get("distilled_sop_rules", []):
        line = f"- {r['rule']}"
        if len("\n".join(lines + [line])) > max_chars:
            break
        lines.append(line)

    # 成功模式规则
    for intent, rules in ruleset.get("distilled_success_patterns", {}).items():
        for r in rules:
            line = f"- {r['rule']}"
            if len("\n".join(lines + [line])) > max_chars:
                break
            lines.append(line)

    if len(lines) <= 1:
        return prompt  # 无可注入内容

    injected = "\n".join(lines)
    return prompt + "\n" + injected + "\n"


def verify_distillation_pipeline() -> dict:
    """知识蒸馏管道正向触发自检。

    构造必然含高频成功模式的合成经验数据, 过蒸馏管道, 验证:
    - 蒸馏规则生成（total_rules > 0）
    - 规则注入（注入后 prompt 长度增加, 含蒸馏规则标记）
    - 意图覆盖（intents_covered 非空）

    Returns:
        自检结果 dict: passed / details
    """
    # 构造合成经验数据（必然含高频成功模式）
    synthetic_experience = {
        "success_patterns": {
            "secret_extraction": [
                {"tools": ["extract_crypto_materials", "detect_data_leakage"], "count": 42},
                {"tools": ["detect_weak_cryptography_usage"], "count": 20},
                {"tools": ["low_freq_tool"], "count": 2},  # 低频, 应被过滤
            ],
            "malware_analysis": [
                {"tools": ["analyze_native_libs", "classify_strings"], "count": 36},
            ],
        },
        "sop_rules": [
            {
                "intent": "secret_extraction",
                "rule": "分析 secret_extraction 时优先用高成功率工具: "
                "extract_crypto_materials, detect_data_leakage",
                "confidence": 1.0,
            },
            {
                "intent": "malware_analysis",
                "rule": "分析 malware_analysis 时优先用: analyze_native_libs, classify_strings",
                "confidence": 0.9,
            },
        ],
    }

    # 1. 蒸馏规则生成
    ruleset = generate_distilled_ruleset(synthetic_experience)
    rules_generated = ruleset["total_rules"] > 0

    # 2. 低频模式过滤验证
    secret_rules = ruleset["distilled_success_patterns"].get("secret_extraction", [])
    low_freq_filtered = all(r["pattern_count"] >= MIN_PATTERN_COUNT for r in secret_rules)

    # 3. 意图覆盖验证
    intents_covered = len(ruleset["intents_covered"]) > 0

    # 4. 规则注入验证
    base_prompt = "你是安全分析决策器。"
    injected_prompt = inject_distilled_rules(base_prompt, ruleset)
    injection_works = len(injected_prompt) > len(base_prompt) and "飞轮蒸馏规则" in injected_prompt

    passed = rules_generated and low_freq_filtered and intents_covered and injection_works
    return {
        "passed": passed,
        "total_rules": ruleset["total_rules"],
        "intents_covered": ruleset["intents_covered"],
        "rules_generated": rules_generated,
        "low_freq_filtered": low_freq_filtered,
        "intents_covered_ok": intents_covered,
        "injection_works": injection_works,
        "base_prompt_len": len(base_prompt),
        "injected_prompt_len": len(injected_prompt),
    }
