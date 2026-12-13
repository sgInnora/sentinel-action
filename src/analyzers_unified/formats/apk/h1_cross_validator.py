"""
H1 Cross-Validation Protocol — CIC R6/R8/R14

3-LLM independent assessment of HIGH/CRITICAL findings before H1 submission.
Uses local AI Gateway (OpenAI-compatible) at 127.0.0.1:8767.

Roles:
- Verifier (Claude Sonnet 4.6): Deep technical analysis
- Devil's Advocate (Gemini 3.1 Pro): Skeptical FP detection
- Validator (DeepSeek v3.2): Final arbiter with Signal-aware decision
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import structlog


logger = structlog.get_logger("sentinel.h1_cross_validator")

# --- AI Gateway config ---
_GATEWAY_BASE = "http://127.0.0.1:8767/v1"
_MODELS = {
    "verifier": "claude-sonnet-4-6",
    "devils_advocate": "gemini-3.1-pro-preview",
    "validator": "deepseek-v3.2",
}
_FALLBACK_MODELS = {
    "verifier": ["claude-sonnet-4-6", "codex"],
    "devils_advocate": ["gemini-3.1-pro-preview", "glm-5"],
    "validator": ["deepseek-v3.2", "kimi-k2:1t"],
}


@dataclass
class LLMJudgment:
    role: str
    model: str
    verdict: str
    confidence: float  # 0.0-1.0
    reasoning: str
    fp_probability: float = 0.0  # only for devil's advocate
    objections: List[str] = field(default_factory=list)
    adjusted_severity: Optional[str] = None
    recommendations: List[str] = field(default_factory=list)
    raw_response: str = ""


@dataclass
class CrossValidationResult:
    finding_id: str
    verdict: str  # FAST_TRACK / SUBMIT_WITH_CAUTION / MANUAL_REVIEW / NEEDS_WORK / REJECT
    confidence: float
    verifier: LLMJudgment
    devils_advocate: LLMJudgment
    validator: LLMJudgment
    consensus_method: str
    recommendations: List[str] = field(default_factory=list)
    adjusted_severity: Optional[str] = None
    h1_acceptance_probability: float = 0.0


# --- Prompt templates ---

_VERIFIER_PROMPT = """You are a senior mobile security researcher with 10+ years of HackerOne experience.
Analyze this finding across 4 dimensions:

1. **Technical Validity**: Is the vulnerability real? Is CWE correct? Is this a real secret or public identifier?
2. **Exploitability**: Can this be exploited on a non-rooted device? What prerequisites?
3. **Impact**: What data/functionality affected? How many users impacted?
4. **False Positive Indicators**: Public identifier as secret? Standard config? Incomplete attack chain? CVSS inflation?

Finding:
{finding_json}

Respond in JSON:
{{"verdict": "VALID|INVALID|NEEDS_MORE_INFO", "confidence": 1-10, "analysis": "...", "fp_risk_factors": ["..."], "missing_evidence": ["..."], "severity_assessment": "..."}}"""

_DEVILS_ADVOCATE_PROMPT = """You are a skeptical HackerOne triage analyst. Find reasons to REJECT this finding.

Check each:
1. Public Identifier? (Firebase AIzaSy, Sentry DSN, Mixpanel token, Google Maps key)
2. Standard Config? (allowBackup, SharedPrefs plaintext, basic permissions)
3. Attack Chain Complete? Any missing steps from static finding to actual exploit?
4. Root/Physical Access Required?
5. CVSS Inflated? (Network vector for local attack, High impact without proof)
6. Program Scope Match?
7. SDK-Required Export? (WeChat, Alipay, Facebook, Stripe, Braintree)

Finding:
{finding_json}

Respond in JSON:
{{"fp_probability": 0-100, "objections": ["..."], "missing_proof": ["..."], "recommendation": "REJECT|INVESTIGATE_MORE|PROCEED_WITH_CAUTION"}}"""

_VALIDATOR_PROMPT = """You are the final arbiter for an H1 submission. Two analysts reviewed this finding:

**Verifier**: {verifier_output}
**Devil's Advocate**: {devils_advocate_output}

Original Finding: {finding_json}

Current H1 Signal: -20. Rejected report = -5 Signal. Triaged = +7. We CANNOT afford another rejection.

Respond in JSON:
{{"verdict": "SUBMIT|DO_NOT_SUBMIT|NEEDS_REVISION", "confidence": 1-10, "reasoning": "...", "adjusted_severity": null, "items_to_fix": ["..."], "h1_acceptance_probability": 0-100}}"""


class H1CrossValidator:
    """3-LLM Cross-Validation for H1 submissions — CIC R6"""

    def __init__(
        self,
        gateway_base: str = _GATEWAY_BASE,
        models: Optional[Dict[str, str]] = None,
        mock_mode: bool = False,
    ):
        self.gateway_base = gateway_base
        self.models = models or dict(_MODELS)
        self.mock_mode = mock_mode

    async def validate_finding(
        self,
        finding: Dict[str, Any],
    ) -> CrossValidationResult:
        finding_id = finding.get("id", finding.get("title", "unknown"))
        finding_json = json.dumps(finding, ensure_ascii=False, default=str)

        if self.mock_mode:
            return self._mock_result(finding_id)

        # Phase 1: Verifier + Devil's Advocate in parallel
        import asyncio

        verifier_task = asyncio.create_task(
            self._call_llm("verifier", _VERIFIER_PROMPT.format(finding_json=finding_json))
        )
        devils_task = asyncio.create_task(
            self._call_llm(
                "devils_advocate", _DEVILS_ADVOCATE_PROMPT.format(finding_json=finding_json)
            )
        )
        verifier_raw, devils_raw = await asyncio.gather(verifier_task, devils_task)

        verifier = self._parse_verifier(verifier_raw)
        devils_advocate = self._parse_devils_advocate(devils_raw)

        # Phase 2: Validator receives both outputs
        validator_prompt = _VALIDATOR_PROMPT.format(
            verifier_output=verifier_raw,
            devils_advocate_output=devils_raw,
            finding_json=finding_json,
        )
        validator_raw = await self._call_llm("validator", validator_prompt)
        validator = self._parse_validator(validator_raw)

        # Apply consensus rules
        verdict, consensus_method = self._consensus(verifier, devils_advocate, validator)

        recommendations = []
        recommendations.extend(verifier.recommendations)
        recommendations.extend(devils_advocate.objections)
        recommendations.extend(validator.recommendations)

        return CrossValidationResult(
            finding_id=finding_id,
            verdict=verdict,
            confidence=validator.confidence,
            verifier=verifier,
            devils_advocate=devils_advocate,
            validator=validator,
            consensus_method=consensus_method,
            recommendations=list(dict.fromkeys(recommendations)),  # dedupe preserving order
            adjusted_severity=validator.adjusted_severity,
            h1_acceptance_probability=validator.confidence,
        )

    async def validate_batch(
        self,
        findings: List[Dict[str, Any]],
    ) -> List[CrossValidationResult]:
        import asyncio

        tasks = [self.validate_finding(f) for f in findings]
        return await asyncio.gather(*tasks)

    async def _call_llm(self, role: str, prompt: str) -> str:
        import httpx

        model = self.models.get(role, _MODELS[role])
        fallback_chain = _FALLBACK_MODELS.get(role, [model])

        for attempt_model in [model] + [m for m in fallback_chain if m != model]:
            try:
                async with httpx.AsyncClient(timeout=120.0) as client:
                    resp = await client.post(
                        f"{self.gateway_base}/chat/completions",
                        json={
                            "model": attempt_model,
                            "messages": [{"role": "user", "content": prompt}],
                            "temperature": 0.3,
                            "max_tokens": 2000,
                        },
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    content = data["choices"][0]["message"]["content"]
                    logger.info(
                        "h1_cross_validation_llm_call",
                        role=role,
                        model=attempt_model,
                        status="success",
                        response_length=len(content),
                    )
                    return content
            except Exception as e:
                logger.warning(
                    "h1_cross_validation_llm_fallback",
                    role=role,
                    model=attempt_model,
                    error=str(e),
                )
                continue

        logger.error("h1_cross_validation_all_models_failed", role=role)
        return json.dumps({"error": f"All models failed for {role}", "verdict": "NEEDS_MORE_INFO"})

    def _parse_verifier(self, raw: str) -> LLMJudgment:
        try:
            data = self._extract_json(raw)
            return LLMJudgment(
                role="verifier",
                model=self.models.get("verifier", ""),
                verdict=data.get("verdict", "NEEDS_MORE_INFO"),
                confidence=min(data.get("confidence", 5) / 10.0, 1.0),
                reasoning=data.get("analysis", raw[:500]),
                fp_probability=0.0,
                recommendations=data.get("missing_evidence", []),
                raw_response=raw,
            )
        except Exception:
            return LLMJudgment(
                role="verifier",
                model="",
                verdict="NEEDS_MORE_INFO",
                confidence=0.3,
                reasoning=raw[:500],
                raw_response=raw,
            )

    def _parse_devils_advocate(self, raw: str) -> LLMJudgment:
        try:
            data = self._extract_json(raw)
            return LLMJudgment(
                role="devils_advocate",
                model=self.models.get("devils_advocate", ""),
                verdict=data.get("recommendation", "INVESTIGATE_MORE"),
                confidence=1.0 - (data.get("fp_probability", 50) / 100.0),
                reasoning=str(data.get("objections", [])),
                fp_probability=data.get("fp_probability", 50) / 100.0,
                objections=data.get("objections", []),
                recommendations=data.get("missing_proof", []),
                raw_response=raw,
            )
        except Exception:
            return LLMJudgment(
                role="devils_advocate",
                model="",
                verdict="INVESTIGATE_MORE",
                confidence=0.5,
                reasoning=raw[:500],
                fp_probability=0.5,
                raw_response=raw,
            )

    def _parse_validator(self, raw: str) -> LLMJudgment:
        try:
            data = self._extract_json(raw)
            return LLMJudgment(
                role="validator",
                model=self.models.get("validator", ""),
                verdict=data.get("verdict", "NEEDS_REVISION"),
                confidence=min(data.get("confidence", 5) / 10.0, 1.0),
                reasoning=data.get("reasoning", raw[:500]),
                adjusted_severity=data.get("adjusted_severity"),
                recommendations=data.get("items_to_fix", []),
                raw_response=raw,
            )
        except Exception:
            return LLMJudgment(
                role="validator",
                model="",
                verdict="NEEDS_REVISION",
                confidence=0.3,
                reasoning=raw[:500],
                raw_response=raw,
            )

    def _extract_json(self, text: str) -> Dict[str, Any]:
        """Extract JSON from LLM response (may be wrapped in markdown)."""
        import re

        # Try direct parse
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        # Try extracting from ```json ... ``` block
        match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if match:
            return json.loads(match.group(1))
        # Try finding first { ... }
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        raise ValueError("No JSON found in response")

    def _consensus(
        self,
        verifier: LLMJudgment,
        devils_advocate: LLMJudgment,
        validator: LLMJudgment,
    ) -> tuple[str, str]:
        """Apply consensus rules from protocol."""
        v_valid = verifier.verdict == "VALID"
        v_invalid = verifier.verdict == "INVALID"
        da_fp_low = devils_advocate.fp_probability < 0.3
        da_fp_mid = 0.3 <= devils_advocate.fp_probability <= 0.7
        da_fp_high = devils_advocate.fp_probability > 0.7
        val_submit = validator.verdict == "SUBMIT"
        val_reject = validator.verdict == "DO_NOT_SUBMIT"
        val_revise = validator.verdict == "NEEDS_REVISION"

        if v_valid and da_fp_low and val_submit:
            return "FAST_TRACK", "3/3 agreement: valid + low FP + submit"
        if v_valid and da_fp_mid and val_submit:
            return "SUBMIT_WITH_CAUTION", "2/3 positive but DA has concerns"
        if da_fp_high:
            return "MANUAL_REVIEW", f"DA flagged high FP ({devils_advocate.fp_probability:.0%})"
        if v_invalid:
            return "REJECT", "Verifier determined finding is INVALID"
        if val_reject:
            return "REJECT", "Validator recommends DO_NOT_SUBMIT"
        if val_revise or verifier.verdict == "NEEDS_MORE_INFO":
            return "NEEDS_WORK", "Missing evidence or incomplete analysis"
        if v_valid and val_submit:
            return "SUBMIT_WITH_CAUTION", "Verifier valid + Validator submit"

        return "NEEDS_WORK", "No clear consensus reached"

    def _mock_result(self, finding_id: str) -> CrossValidationResult:
        """Return a mock result for testing without LLM calls."""
        mock_judgment = LLMJudgment(
            role="mock",
            model="mock",
            verdict="VALID",
            confidence=0.5,
            reasoning="Mock mode — no LLM called",
        )
        return CrossValidationResult(
            finding_id=finding_id,
            verdict="NEEDS_WORK",
            confidence=0.5,
            verifier=mock_judgment,
            devils_advocate=LLMJudgment(
                role="mock",
                model="mock",
                verdict="INVESTIGATE_MORE",
                confidence=0.5,
                reasoning="Mock",
                fp_probability=0.5,
            ),
            validator=mock_judgment,
            consensus_method="mock_mode",
            recommendations=["Enable real LLM validation before submission"],
        )


async def apply_cross_validation(
    findings: list, validator: Any, min_quality_score: int = 70
) -> dict:
    """H1 pipeline 接线: 对高质量 finding (quality_score>=阈值) 做 3-LLM 交叉验证 (in-place)。

    CrossValidator 昂贵 (每 finding verifier/devils_advocate/validator 3 次 LLM), 故只验证 FQS
    高分 finding (不全跑)。给 finding 注入 cross_validation_verdict + cross_validation_confidence。
    返回 {validated, fast_track, rejected}。validate_batch 用 asyncio.gather 保序。
    """
    candidates = [f for f in findings if f.get("quality_score", 0) >= min_quality_score]
    if not candidates:
        return {"validated": 0, "fast_track": 0, "rejected": 0}
    results = await validator.validate_batch(candidates)
    fast_track = 0
    rejected = 0
    for f, r in zip(candidates, results):
        f["cross_validation_verdict"] = r.verdict
        f["cross_validation_confidence"] = r.confidence
        if r.verdict == "FAST_TRACK":
            fast_track += 1
        elif r.verdict == "REJECT":
            rejected += 1
    return {"validated": len(candidates), "fast_track": fast_track, "rejected": rejected}


async def apply_cross_validation_to_unified(
    findings: list, validator: Any, min_quality_score: int = 70
) -> dict:
    """H1 pipeline 全 findings 接线: 对 reporting.UnifiedFinding(dataclass) 做 3-LLM 交叉验证。

    apply_cross_validation(dict 版)只接 secret_scan; 本函数接 full_scan.py 的 unified_findings
    (reporting dataclass 列表)。只验 FQS 高分 finding(quality_score>=阈值, 昂贵每 finding 3 LLM),
    setattr 回写 cross_validation_verdict + confidence(dataclass 已加字段)。返回
    {validated, fast_track, rejected}。validate_batch 用 asyncio.gather 保序。

    注: full_scan 静态 finding 证据稀疏(无 poc_code/attack_chain, raw_data 常为 None), FQS 天花板
    结构性偏低, 故默认阈值下候选通常很少 — 这是保守正确行为(仅对最强 finding 花 3-LLM), 非缺陷。
    """
    candidates = [f for f in findings if (getattr(f, "quality_score", 0) or 0) >= min_quality_score]
    if not candidates:
        return {"validated": 0, "fast_track": 0, "rejected": 0}
    results = await validator.validate_batch(candidates)
    fast_track = 0
    rejected = 0
    for f, r in zip(candidates, results):
        f.cross_validation_verdict = r.verdict
        f.cross_validation_confidence = r.confidence
        if r.verdict == "FAST_TRACK":
            fast_track += 1
        elif r.verdict == "REJECT":
            rejected += 1
    return {"validated": len(candidates), "fast_track": fast_track, "rejected": rejected}
