"""
CrossValidationStage - Multi-LLM 交叉验证
============================================

Stage 6: 使用多个 LLM 交叉验证分析发现。
复用 MultiLLMEngine + ModelVoter。
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, List, Optional

from ..context import PipelineContext, VulnerabilityInfo
from .base import BasePipelineStage


try:
    from ...ai.multi_llm_engine import AnalysisTier, BinaryTarget, MultiLLMEngine

    HAS_MULTI_LLM = True
except ImportError:
    MultiLLMEngine = None
    HAS_MULTI_LLM = False

try:
    from ...ai.model_voter import ModelVoter

    HAS_MODEL_VOTER = True
except ImportError:
    ModelVoter = None
    HAS_MODEL_VOTER = False


class CrossValidationStage(BasePipelineStage):
    name = "cross_validation"
    description = "Multi-LLM cross-validation of findings"

    # 类级缓存：findings hash → validation results
    _cache: Dict[str, Dict[str, Any]] = {}

    def _compute_findings_hash(self, context: PipelineContext) -> str:
        """计算 findings 的确定性哈希，用于缓存键。"""
        findings_data = sorted(
            [
                {
                    "id": v.vuln_id,
                    "title": v.title,
                    "severity": v.severity,
                    "cwe": v.cwe_id,
                    "confidence": v.confidence,
                }
                for v in context.vulnerabilities
            ],
            key=lambda x: x["id"],
        )
        content = json.dumps(findings_data, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def _try_load_cache(self, cache_key: str, context: PipelineContext) -> bool:
        """尝试从缓存加载验证结果。返回 True 表示命中。"""
        # 内存缓存
        if cache_key in self._cache:
            cached = self._cache[cache_key]
            context.validation_results = cached
            self.logger.info(f"LLM validation cache hit (key={cache_key})")
            return True

        # 磁盘缓存
        if context.config.output_dir:
            cache_path = os.path.join(
                context.config.output_dir, f"validation_cache_{cache_key}.json"
            )
            if os.path.exists(cache_path):
                try:
                    with open(cache_path, encoding="utf-8") as f:
                        cached = json.load(f)
                    context.validation_results = cached
                    self._cache[cache_key] = cached
                    self.logger.info(f"LLM validation disk cache hit (key={cache_key})")
                    return True
                except Exception:
                    pass
        return False

    def _save_cache(self, cache_key: str, context: PipelineContext) -> None:
        """保存验证结果到缓存。"""
        self._cache[cache_key] = context.validation_results

        if context.config.output_dir:
            os.makedirs(context.config.output_dir, exist_ok=True)
            cache_path = os.path.join(
                context.config.output_dir, f"validation_cache_{cache_key}.json"
            )
            try:
                with open(cache_path, "w", encoding="utf-8") as f:
                    json.dump(context.validation_results, f, indent=2)
            except Exception as e:
                self.logger.warning(f"Failed to save validation cache: {e}")

    async def execute(self, context: PipelineContext) -> PipelineContext:
        if not context.vulnerabilities:
            self.logger.info("No vulnerabilities to validate")
            return context

        # 幂等性检查：相同 findings 不重复调用 LLM
        cache_key = self._compute_findings_hash(context)
        if self._try_load_cache(cache_key, context):
            return context

        if HAS_MULTI_LLM:
            await self._validate_with_multi_llm(context)
        elif HAS_MODEL_VOTER:
            await self._validate_with_voter(context)
        else:
            self.logger.warning("No LLM validation engine available")
            await self._basic_validation(context)

        # 保存到缓存
        self._save_cache(cache_key, context)

        return context

    async def _validate_with_multi_llm(self, context: PipelineContext) -> None:
        """使用 MultiLLMEngine 进行多模型验证。"""
        try:
            engine = MultiLLMEngine()

            # 准备验证请求
            findings_text = self._format_findings_for_llm(context)

            target_type = BinaryTarget.APK
            if context.target_type.value in ("elf", "so"):
                target_type = BinaryTarget.ELF
            elif context.target_type.value == "pe":
                target_type = BinaryTarget.PE
            elif context.target_type.value == "macho":
                target_type = BinaryTarget.MACHO

            result = await engine.analyze(
                task_description=f"Validate the following security findings:\n{findings_text}",
                target_type=target_type,
                tier=AnalysisTier.STANDARD,
            )

            if result:
                context.validation_results = {
                    "engine": "multi_llm",
                    "overall_confidence": getattr(result, "overall_confidence", 0.0),
                    "total_models_used": getattr(result, "total_models_used", 0),
                    "agreement_summary": getattr(result, "agreement_summary", {}),
                }

                # 根据验证结果更新漏洞置信度
                self._update_confidence_from_validation(context, result)

                self.logger.info(
                    f"Multi-LLM validation: {getattr(result, 'total_models_used', 0)} models, "
                    f"confidence: {getattr(result, 'overall_confidence', 0):.2f}"
                )
        except Exception as e:
            self.logger.error(f"Multi-LLM validation failed: {e}")

    async def _validate_with_voter(self, context: PipelineContext) -> None:
        """使用 ModelVoter 进行投票验证。"""
        try:
            voter = ModelVoter()
            findings = [v.to_dict() for v in context.vulnerabilities]
            result = voter.vote(findings)
            if isinstance(result, dict):
                context.validation_results = {
                    "engine": "model_voter",
                    "result": result,
                }
        except Exception as e:
            self.logger.error(f"Model voter validation failed: {e}")

    async def _basic_validation(self, context: PipelineContext) -> None:
        """基本验证：基于规则进行可信度评估。"""
        validated = 0
        for vuln in context.vulnerabilities:
            if vuln.confidence >= 0.8:
                vuln.verified = True
                validated += 1
            elif vuln.confidence >= 0.6 and vuln.severity in ("CRITICAL", "HIGH"):
                vuln.verified = True
                validated += 1

        context.validation_results = {
            "engine": "rule_based",
            "validated_count": validated,
            "total_count": len(context.vulnerabilities),
        }

    def _format_findings_for_llm(self, context: PipelineContext) -> str:
        """将漏洞格式化为 LLM 可读文本。"""
        lines = []
        for i, vuln in enumerate(context.vulnerabilities, 1):
            lines.append(
                f"{i}. [{vuln.severity}] {vuln.title} "
                f"(CWE: {vuln.cwe_id or 'N/A'}, "
                f"Confidence: {vuln.confidence:.0%})"
            )
            if vuln.description:
                lines.append(f"   Description: {vuln.description}")
            if vuln.location:
                lines.append(f"   Location: {vuln.location}")
            lines.append("")
        return "\n".join(lines)

    def _update_confidence_from_validation(self, context: PipelineContext, result: Any) -> None:
        """根据 LLM 验证结果更新漏洞置信度。"""
        merged = getattr(result, "merged_findings", [])
        if not merged:
            return

        for finding in merged:
            if isinstance(finding, dict):
                finding_title = finding.get("title", "")
                for vuln in context.vulnerabilities:
                    if finding_title and finding_title in vuln.title:
                        llm_confidence = finding.get("confidence", vuln.confidence)
                        vuln.confidence = (vuln.confidence + llm_confidence) / 2
                        if vuln.confidence >= 0.7:
                            vuln.verified = True

    def _get_result_summary(self, context: PipelineContext) -> str:
        engine = context.validation_results.get("engine", "none")
        verified = sum(1 for v in context.vulnerabilities if v.verified)
        return f"Engine: {engine}, Verified: {verified}/{len(context.vulnerabilities)}"
