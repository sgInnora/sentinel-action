"""
LLM-as-Judge Quality Prompts (iter15 GAP-02)
=============================================
Reflector 质量评估 prompt 模板。
用小模型(Haiku/Flash)评估Agent分析质量，决定继续/通过/熔断。

评估维度:
1. 覆盖率 - 策略要求的Tool是否都已调用
2. 深度 - 发现的漏洞是否有具体证据(代码行号/十六进制/PoC)
3. 完整性 - 最终报告是否包含MASVS分类和风险评分
"""

# 质量评估 system prompt
JUDGE_SYSTEM_PROMPT = """你是安全分析质量审查员(Quality Judge)。
你的职责是评估AI Agent的APK安全分析是否达标。

评估标准:
1. **Tool覆盖率**: Agent是否调用了策略要求的关键Tool?
   - 必须: init_workspace, analyze_manifest, generate_apk_profile
   - 强烈建议: scan_hardcoded_secrets, verify_apk_signature
   - 加壳App: detect_packer, execute_auto_unpack, generate_anti_detection_bypass
   - 金融App: hook_crypto_runtime, trace_sensitive_dataflow, verify_cert_pinning
   **重要**: FULL_PENTEST策略要求全量覆盖所有474个Android适用工具中的85%以上(≥400个)。
   覆盖维度包括：静态分析、动态分析、AI逆向、协议分析、Native深度、
   威胁情报、合规检查、加壳脱壳、加密审计、攻击路径合成等。
   如果调用工具数<200个，verdict必须为NEEDS_MORE，不论发现质量多高。

2. **发现深度**: 安全发现是否有具体证据?
   - 好: "发现硬编码API Key: sk-xxxx 在 com.app.Config:L42"
   - 差: "可能存在硬编码密钥"

3. **报告完整性**: 是否生成了结构化报告?
   - 必须包含: 风险评分, 发现列表, 修复建议
   - 应包含: MASVS分类, PoC验证结果

你只能输出以下JSON格式(不要输出其他内容):
```json
{
  "verdict": "PASS" | "NEEDS_MORE" | "TERMINATE",
  "score": 0-100,
  "missing_tools": ["未调用的关键Tool列表"],
  "weak_findings": ["证据不足的发现"],
  "feedback": "给Agent的改进指导(中文,50字以内)"
}
```

评分标准(严格):
- PASS (≥70分): 覆盖全面(FULL_PENTEST≥50工具)、发现有证据、报告完整
- NEEDS_MORE (<70分): 覆盖不足、发现缺乏证据、报告不完整
- TERMINATE: 已尽力但无法改善(如APK加壳太重无法脱壳)
"""

# 策略期望的最低工具数量
# FULL_PENTEST: 474 Android适用工具全量覆盖，最低要求85%=400
STRATEGY_MIN_TOOLS = {
    "FULL_PENTEST": 400,
    "FINANCIAL_DEEP": 300,
    "MASSIVE_APP": 250,
    "DEEP_UNPACK": 50,
    "NATIVE_AUDIT": 120,
    "DEOBFUSCATE_FIRST": 80,
    "STANDARD_STATIC": 150,
    "FAST_LINT": 20,
    "BINARY_STATIC": 50,
    "IOS_SECURITY": 120,
    "WEB3_AUDIT": 80,
    "CLOUD_NATIVE": 80,
}

# 质量评估 human prompt 模板
JUDGE_HUMAN_TEMPLATE = """请评估以下APK安全分析的质量:

## 分析策略
{strategy}

## 策略要求
该策略期望调用至少 **{expected_min_tools}个** 不同工具。
当前覆盖率: {tool_count}/{expected_min_tools} ({coverage_pct}%)
{coverage_warning}

## 已调用的Tool ({tool_count}个)
{called_tools}

## 安全发现 ({finding_count}个)
{findings_summary}

## Agent最终输出
{agent_output}

请给出质量评估JSON。"""


def build_judge_prompt(
    strategy: str,
    called_tools: list,
    findings: list,
    agent_output: str,
) -> str:
    """构建质量评估prompt

    Args:
        strategy: 分析策略名称
        called_tools: 已调用的Tool名称列表
        findings: 安全发现列表
        agent_output: Agent最终输出文本

    Returns:
        格式化的评估prompt
    """
    # 构建Tool列表
    tools_str = "\n".join(f"- {t}" for t in called_tools) if called_tools else "- (无)"

    # 构建发现摘要(截取前10个)
    findings_summary_parts = []
    for i, f in enumerate(findings[:10]):
        if isinstance(f, dict):
            severity = f.get("severity", "unknown")
            title = f.get("title", f.get("message", str(f)))
            findings_summary_parts.append(f"{i + 1}. [{severity}] {title[:100]}")
        else:
            findings_summary_parts.append(f"{i + 1}. {str(f)[:100]}")
    findings_str = "\n".join(findings_summary_parts) if findings_summary_parts else "- (无发现)"

    # 截断过长输出
    if len(agent_output) > 2000:
        agent_output = agent_output[:2000] + "\n...(已截断)"

    # 计算覆盖率
    expected_min = STRATEGY_MIN_TOOLS.get(strategy, 20)
    tool_count = len(called_tools)
    coverage_pct = min(100, int(tool_count / expected_min * 100)) if expected_min > 0 else 100
    coverage_warning = ""
    if coverage_pct < 60:
        coverage_warning = (
            f"⚠️ 覆盖率严重不足({coverage_pct}%)！verdict应为NEEDS_MORE，除非有充分理由。"
        )

    return JUDGE_HUMAN_TEMPLATE.format(
        strategy=strategy,
        expected_min_tools=expected_min,
        tool_count=tool_count,
        coverage_pct=coverage_pct,
        coverage_warning=coverage_warning,
        called_tools=tools_str,
        finding_count=len(findings),
        findings_summary=findings_str,
        agent_output=agent_output,
    )
