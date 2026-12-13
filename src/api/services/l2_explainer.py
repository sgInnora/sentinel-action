"""
L2 AI Explainer — Uses LLM to explain findings and suggest fixes.

For each finding from L1, generates:
1. AI explanation (why this is a security issue)
2. Fix suggestion (code patch or configuration change)
3. Risk context (attack scenario)

Uses AI Gateway (localhost:8767) for LLM routing.
Cost target: <$0.01 per scan (~$0.0003 per finding with GPT-4o-mini equivalent).
"""

import json
import logging
import time
import urllib.request
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# AI Gateway endpoint
AI_GATEWAY_URL = "http://localhost:8767/v1/chat/completions"
# Default model for L2 (cost-optimized)
L2_MODEL = "MiniMax-M2.7-highspeed"
# Fallback model
L2_FALLBACK_MODEL = "gemma3:4b"
# Max findings to explain per scan (cost control)
MAX_FINDINGS_TO_EXPLAIN = 20
# Max tokens per explanation
MAX_TOKENS_PER_FINDING = 500

EXPLAIN_PROMPT = """You are a mobile security expert. Analyze this security finding and provide:
1. **Explanation**: Why this is a security risk (2-3 sentences)
2. **Attack Scenario**: How an attacker could exploit this (1-2 sentences)
3. **Fix**: Specific code or configuration change to fix it
4. **MASVS**: Which OWASP MASVS 2.1 category this falls under

Finding:
- Title: {title}
- Severity: {severity}
- Tool: {tool_name}
- Description: {description}
- File: {file_path}
- CWE: {cwe_id}

Respond in JSON format:
{{"explanation": "...", "attack_scenario": "...", "fix_suggestion": "...", "masvs_category": "MASVS-..."}}"""


def _call_llm(prompt: str, model: str = L2_MODEL) -> Optional[str]:
    """Call AI Gateway with fallback."""
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": MAX_TOKENS_PER_FINDING,
            "temperature": 0.3,
        }
    ).encode()

    req = urllib.request.Request(
        AI_GATEWAY_URL,
        data=body,
        headers={"Content-Type": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.load(resp)
            choices = data.get("choices") or []
            if not choices:
                # 空 choices (如内容过滤命中) → 同 URL 重试 fallback 也徒劳, 直接返回 None
                logger.warning(f"[L2] LLM empty choices ({model}): {str(data)[:120]}")
                return None
            return choices[0]["message"]["content"]
    except Exception as e:
        logger.warning(f"[L2] LLM call failed ({model}): {e}")
        if model != L2_FALLBACK_MODEL:
            return _call_llm(prompt, L2_FALLBACK_MODEL)
        return None


def _strip_thinking(text: str) -> str:
    """Strip <think>...</think> blocks from LLM output."""
    import re

    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def _parse_llm_response(text: str) -> Dict[str, str]:
    """Parse LLM JSON response with fallback."""
    if not text:
        return {}
    text = _strip_thinking(text)
    # Try to extract JSON from response
    try:
        # Find JSON block
        start = text.find("{")
        end = text.rfind("}") + 1
        if start >= 0 and end > start:
            return json.loads(text[start:end])
    except json.JSONDecodeError:
        pass
    # Fallback: use raw text as explanation
    return {"explanation": text[:300], "fix_suggestion": "", "masvs_category": ""}


def explain_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Explain a single finding using LLM."""
    prompt = EXPLAIN_PROMPT.format(
        title=finding.get("title", ""),
        severity=finding.get("severity", "medium"),
        tool_name=finding.get("tool_name", ""),
        description=finding.get("description", "")[:300],
        file_path=finding.get("file_path", ""),
        cwe_id=finding.get("cwe_id", ""),
    )

    raw = _call_llm(prompt)
    parsed = _parse_llm_response(raw or "")

    # Merge AI results into finding
    enhanced = dict(finding)
    enhanced["ai_explanation"] = parsed.get("explanation", "")
    enhanced["fix_suggestion"] = parsed.get("fix_suggestion", "")
    enhanced["attack_scenario"] = parsed.get("attack_scenario", "")
    if parsed.get("masvs_category") and not enhanced.get("masvs_category"):
        enhanced["masvs_category"] = parsed["masvs_category"]

    return enhanced


def execute_l2_pipeline(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Run L2 AI pipeline on L1 findings.

    Args:
        findings: List of L1 findings to explain

    Returns:
        {
            "status": "done",
            "total_findings": int,
            "explained": int,
            "skipped": int,
            "enhanced_findings": List[dict],
            "duration_seconds": float,
        }
    """
    start = time.time()

    if not findings:
        return {
            "status": "done",
            "total_findings": 0,
            "explained": 0,
            "skipped": 0,
            "enhanced_findings": [],
            "duration_seconds": 0,
        }

    # Sort by severity (critical first) and limit
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(
        findings, key=lambda f: severity_order.get(f.get("severity", "medium"), 5)
    )

    to_explain = sorted_findings[:MAX_FINDINGS_TO_EXPLAIN]
    skipped = sorted_findings[MAX_FINDINGS_TO_EXPLAIN:]

    logger.info(
        f"[L2] Explaining {len(to_explain)} findings (skipping {len(skipped)} low-priority)"
    )

    enhanced = []
    explained_count = 0

    for f in to_explain:
        try:
            result = explain_finding(f)
            if result.get("ai_explanation"):
                explained_count += 1
            enhanced.append(result)
        except Exception as e:
            logger.warning(f"[L2] Failed to explain '{f.get('title', '?')}': {e}")
            enhanced.append(f)

    # Add skipped findings without AI explanation
    enhanced.extend(skipped)

    elapsed = time.time() - start
    logger.info(
        f"[L2] Pipeline done: {explained_count}/{len(to_explain)} explained, {elapsed:.1f}s"
    )

    return {
        "status": "done",
        "total_findings": len(findings),
        "explained": explained_count,
        "skipped": len(skipped),
        "enhanced_findings": enhanced,
        "duration_seconds": round(elapsed, 3),
    }
