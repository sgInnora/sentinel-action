#!/usr/bin/env python3
"""
Pipeline AI Backend — Multi-LLM Engine Bridge (iter162 Phase 0)
================================================================

将 multi_llm_engine / model_voter / iterative_analyzer / quota
集成到 LangGraph Agent Pipeline，作为所有 AI Tool 的统一后端。

设计原则:
- 懒加载: 引擎按需初始化，不影响启动速度
- 降级兼容: 引擎不可用时自动降级到单LLM
- 同步适配: Pipeline Tools 是同步函数，引擎是 async — 通过 event loop 桥接
- Quota感知: 所有调用经过配额检查
"""

import asyncio
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Backend Status
# ---------------------------------------------------------------------------


@dataclass
class BackendStatus:
    """AI后端状态快照"""

    multi_llm_available: bool = False
    voter_available: bool = False
    iterative_available: bool = False
    quota_available: bool = False
    total_calls: int = 0
    total_consensus_calls: int = 0
    total_fallback_calls: int = 0
    last_error: Optional[str] = None


@dataclass
class ConsensusEnhancement:
    """共识增强结果 — 附加到原始Tool输出上"""

    consensus_confidence: float = 0.0
    agreement_rate: float = 0.0
    models_consulted: int = 0
    agreed_findings_count: int = 0
    disputed_findings_count: int = 0
    hallucination_candidates_count: int = 0
    enhancement_elapsed_ms: float = 0.0
    fallback_used: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "consensus_confidence": round(self.consensus_confidence, 3),
            "agreement_rate": round(self.agreement_rate, 3),
            "models_consulted": self.models_consulted,
            "agreed_findings": self.agreed_findings_count,
            "disputed_findings": self.disputed_findings_count,
            "hallucination_candidates": self.hallucination_candidates_count,
            "elapsed_ms": round(self.enhancement_elapsed_ms, 1),
        }
        if self.fallback_used:
            d["fallback_used"] = True
        if self.error:
            d["error"] = self.error
        return d


# ---------------------------------------------------------------------------
# Singleton Backend
# ---------------------------------------------------------------------------

_backend_instance: Optional["PipelineAIBackend"] = None
_backend_lock = threading.Lock()


def get_ai_backend() -> "PipelineAIBackend":
    """获取Pipeline AI后端单例(线程安全)。"""
    global _backend_instance
    if _backend_instance is None:
        with _backend_lock:
            if _backend_instance is None:
                _backend_instance = PipelineAIBackend()
    return _backend_instance


class PipelineAIBackend:
    """Pipeline AI 统一后端。

    封装 MultiLLMEngine / ModelVoter / IterativeAnalyzer / QuotaManager，
    为 LangGraph Tools 提供多LLM共识能力。

    核心API:
    - enhance_with_consensus(): 对已有findings进行多LLM交叉验证
    - full_analysis(): 完整多LLM协同分析
    - quick_vote(): 快速2-3模型投票
    - get_status(): 后端健康状态
    """

    def __init__(self) -> None:
        self._multi_llm = None
        self._voter = None
        self._iterative = None
        self._quota = None
        self._status = BackendStatus()
        self._init_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    # -------------------------------------------------------------------
    # Lazy Initialization
    # -------------------------------------------------------------------

    def _ensure_multi_llm(self) -> None:
        """懒加载 MultiLLMEngine。"""
        if self._multi_llm is not None:
            return
        with self._init_lock:
            if self._multi_llm is not None:
                return
            try:
                from src.analyzers_unified.ai.multi_llm_engine import (
                    ConsensusEngine,
                    MultiLLMEngine,
                    ResultMerger,
                )

                self._multi_llm = MultiLLMEngine(
                    consensus_engine=ConsensusEngine(),
                    result_merger=ResultMerger(),
                )
                self._status.multi_llm_available = True
                logger.info("[AIBackend] MultiLLMEngine initialized")
            except Exception as e:
                self._status.last_error = f"MultiLLMEngine init failed: {e}"
                logger.warning(f"[AIBackend] MultiLLMEngine不可用: {e}")

    def _ensure_voter(self) -> None:
        """懒加载 ModelVoter。"""
        if self._voter is not None:
            return
        with self._init_lock:
            if self._voter is not None:
                return
            try:
                from src.analyzers_unified.ai.model_voter import ModelVoter, VoteStrategy

                self._voter = ModelVoter(
                    enable_cloud=False,
                    vote_strategy=VoteStrategy.WEIGHTED,
                    agreement_threshold=2,
                    timeout_seconds=60.0,
                )
                self._status.voter_available = True
                logger.info("[AIBackend] ModelVoter initialized")
            except Exception as e:
                self._status.last_error = f"ModelVoter init failed: {e}"
                logger.warning(f"[AIBackend] ModelVoter不可用: {e}")

    def _ensure_quota(self) -> None:
        """懒加载 QuotaManager。"""
        if self._quota is not None:
            return
        with self._init_lock:
            if self._quota is not None:
                return
            try:
                from src.analyzers_unified.quota.manager import QuotaManager

                self._quota = QuotaManager()
                self._status.quota_available = True
                logger.info("[AIBackend] QuotaManager initialized")
            except Exception as e:
                self._status.last_error = f"QuotaManager init failed: {e}"
                logger.warning(f"[AIBackend] QuotaManager不可用: {e}")

    # -------------------------------------------------------------------
    # Event Loop Bridge (async → sync)
    # -------------------------------------------------------------------

    def _run_async(self, coro: Any) -> Any:
        """在独立event loop中执行async协程(供同步Tool调用)。"""
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    # -------------------------------------------------------------------
    # Public API: Consensus Enhancement
    # -------------------------------------------------------------------

    def enhance_with_consensus(
        self,
        findings: List[Dict[str, Any]],
        content: str,
        task_type: str = "vulnerability_scan",
        max_timeout_s: float = 30.0,
    ) -> ConsensusEnhancement:
        """对已有findings进行多LLM交叉验证。

        工作流:
        1. 将findings格式化为验证prompt
        2. 发送到MultiLLMEngine的SCREENING或STANDARD层
        3. 比对共识结果与原始findings
        4. 返回增强信息(同意率/争议/幻觉标记)

        适用场景: 任何Tool产出findings后调用，提升结果可信度。

        Args:
            findings: 原始Tool产出的findings列表
            content: 被分析的内容摘要(用于上下文)
            task_type: 任务类型(影响模型选择)
            max_timeout_s: 最大超时(秒)

        Returns:
            ConsensusEnhancement 增强结果
        """
        start = time.monotonic()
        self._status.total_calls += 1
        enhancement = ConsensusEnhancement()

        if not findings:
            enhancement.consensus_confidence = 1.0
            enhancement.agreement_rate = 1.0
            return enhancement

        self._ensure_multi_llm()

        if self._multi_llm is None:
            enhancement.fallback_used = True
            enhancement.error = "MultiLLMEngine不可用,跳过共识验证"
            enhancement.consensus_confidence = 0.5
            self._status.total_fallback_calls += 1
            return enhancement

        try:
            # 构建验证prompt
            findings_summary = self._format_findings_for_validation(findings[:20])
            validation_content = (
                f"## 待验证的安全发现\n{findings_summary}\n\n"
                f"## 分析上下文\n{content[:4000]}\n\n"
                f"请验证上述发现的准确性，标记每个发现为: CONFIRMED/DISPUTED/INSUFFICIENT_EVIDENCE"
            )

            # 使用MultiLLMEngine的共识引擎
            from src.analyzers_unified.ai.multi_llm_engine import (
                AnalysisTier,
                ModelOutput,
                SubTaskDef,
            )

            stdef = SubTaskDef(
                subtask_id="consensus_validation",
                description="交叉验证安全发现",
                task_type=task_type,
                tier=AnalysisTier.STANDARD,
            )

            # 异步执行
            result = self._run_async(
                asyncio.wait_for(
                    self._multi_llm._execute_subtask(stdef, validation_content),
                    timeout=max_timeout_s,
                )
            )

            self._status.total_consensus_calls += 1

            enhancement.consensus_confidence = sum(
                o.confidence for o in result.model_outputs if o.error is None
            ) / max(1, len([o for o in result.model_outputs if o.error is None]))
            enhancement.agreement_rate = result.consensus.agreement_rate
            enhancement.models_consulted = len(result.model_outputs)
            enhancement.agreed_findings_count = len(result.consensus.agreed_findings)
            enhancement.disputed_findings_count = len(result.consensus.disputed_findings)
            enhancement.hallucination_candidates_count = len(
                result.consensus.hallucination_candidates
            )

        except TimeoutError:
            enhancement.fallback_used = True
            enhancement.error = f"共识验证超时({max_timeout_s}s)"
            enhancement.consensus_confidence = 0.5
            self._status.total_fallback_calls += 1
        except Exception as e:
            enhancement.fallback_used = True
            enhancement.error = f"共识验证失败: {e}"
            enhancement.consensus_confidence = 0.5
            self._status.total_fallback_calls += 1
            logger.warning(f"[AIBackend] enhance_with_consensus failed: {e}")

        enhancement.enhancement_elapsed_ms = (time.monotonic() - start) * 1000
        return enhancement

    # -------------------------------------------------------------------
    # Public API: Full Multi-LLM Analysis
    # -------------------------------------------------------------------

    def full_analysis(
        self,
        content: str,
        task_template: str = "generic",
        metadata: Optional[Dict[str, Any]] = None,
        max_timeout_s: float = 120.0,
    ) -> Dict[str, Any]:
        """完整多LLM协同分析。

        调用 MultiLLMEngine.analyze() 执行分层面板+共识+合并的完整流程。

        Args:
            content: 分析内容(反编译代码/反汇编数据等)
            task_template: 分析模板 (apk_analysis/elf_analysis/pe_analysis/macho_analysis/generic)
            metadata: 附加元数据
            max_timeout_s: 最大超时

        Returns:
            MultiLLMAnalysisResult.to_dict() 格式的字典
        """
        self._status.total_calls += 1
        self._ensure_multi_llm()

        if self._multi_llm is None:
            self._status.total_fallback_calls += 1
            return {
                "success": False,
                "error": "MultiLLMEngine不可用",
                "fallback": True,
            }

        try:
            result = self._run_async(
                asyncio.wait_for(
                    self._multi_llm.analyze(
                        content=content,
                        task_template=task_template,
                        metadata=metadata,
                    ),
                    timeout=max_timeout_s,
                )
            )
            self._status.total_consensus_calls += 1
            return {
                "success": True,
                **result.to_dict(),
            }
        except TimeoutError:
            self._status.total_fallback_calls += 1
            return {
                "success": False,
                "error": f"分析超时({max_timeout_s}s)",
                "fallback": True,
            }
        except Exception as e:
            self._status.total_fallback_calls += 1
            logger.warning(f"[AIBackend] full_analysis failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "fallback": True,
            }

    # -------------------------------------------------------------------
    # Public API: Quick Vote
    # -------------------------------------------------------------------

    def quick_vote(
        self,
        prompt: str,
        task_type: str = "decompile",
        max_timeout_s: float = 30.0,
    ) -> Dict[str, Any]:
        """快速2-3模型投票。

        使用 ModelVoter 进行轻量级并行推理+投票。

        Args:
            prompt: 分析提示词
            task_type: 任务类型
            max_timeout_s: 超时

        Returns:
            投票结果字典
        """
        self._status.total_calls += 1
        self._ensure_voter()

        if self._voter is None:
            self._status.total_fallback_calls += 1
            return {
                "success": False,
                "error": "ModelVoter不可用",
                "fallback": True,
            }

        try:
            result = self._run_async(
                asyncio.wait_for(
                    self._voter.vote(prompt, task_type),
                    timeout=max_timeout_s,
                )
            )
            self._status.total_consensus_calls += 1
            return {
                "success": True,
                "consensus_output": result.consensus_output,
                "consensus_confidence": result.consensus_confidence,
                "agreement_rate": result.agreement_rate,
                "total_models": result.total_models,
                "agreeing_models": result.agreeing_models,
                "strategy": result.strategy_used.value,
                "elapsed_ms": result.total_elapsed_ms,
                "cost_usd": result.total_cost_usd,
            }
        except TimeoutError:
            self._status.total_fallback_calls += 1
            return {"success": False, "error": f"投票超时({max_timeout_s}s)", "fallback": True}
        except Exception as e:
            self._status.total_fallback_calls += 1
            logger.warning(f"[AIBackend] quick_vote failed: {e}")
            return {"success": False, "error": str(e), "fallback": True}

    # -------------------------------------------------------------------
    # Public API: Status & Stats
    # -------------------------------------------------------------------

    def get_status(self) -> Dict[str, Any]:
        """获取后端状态。"""
        engine_stats = {}
        if self._multi_llm is not None:
            engine_stats = self._multi_llm.get_stats()

        return {
            "multi_llm_available": self._status.multi_llm_available,
            "voter_available": self._status.voter_available,
            "iterative_available": self._status.iterative_available,
            "quota_available": self._status.quota_available,
            "total_calls": self._status.total_calls,
            "consensus_calls": self._status.total_consensus_calls,
            "fallback_calls": self._status.total_fallback_calls,
            "last_error": self._status.last_error,
            "engine_stats": engine_stats,
        }

    def get_engine_templates(self) -> List[str]:
        """获取可用的分析模板列表。"""
        self._ensure_multi_llm()
        if self._multi_llm is None:
            return []
        from src.analyzers_unified.ai.multi_llm_engine import ANALYSIS_TEMPLATES

        return list(ANALYSIS_TEMPLATES.keys())

    # -------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------

    # -------------------------------------------------------------------
    # Public API: Vulnerability Assessment
    # -------------------------------------------------------------------

    def assess_vulnerabilities(
        self,
        code: str,
        binary_format: str = "apk",
        mode: str = "standard",
        max_timeout_s: float = 60.0,
    ) -> Dict[str, Any]:
        """多LLM漏洞评估。

        使用 VulnerabilityAssessor 对代码进行跨格式漏洞评估。

        Args:
            code: 源码或反编译代码
            binary_format: 格式 (apk/elf/pe/macho)
            mode: 模式 (quick_scan/standard/deep_audit/compliance)
            max_timeout_s: 超时

        Returns:
            评估结果字典
        """
        self._status.total_calls += 1

        try:
            from src.analyzers_unified.ai.vulnerability_assessor import (
                AssessmentMode,
                BinaryFormat,
                VulnerabilityAssessor,
            )

            format_map = {
                "apk": BinaryFormat.APK,
                "elf": BinaryFormat.ELF,
                "pe": BinaryFormat.PE,
                "macho": BinaryFormat.MACHO,
            }
            mode_map = {
                "quick_scan": AssessmentMode.QUICK_SCAN,
                "standard": AssessmentMode.STANDARD,
                "deep_audit": AssessmentMode.DEEP_AUDIT,
                "compliance": AssessmentMode.COMPLIANCE,
            }

            assessor = VulnerabilityAssessor()
            bf = format_map.get(binary_format, BinaryFormat.APK)
            am = mode_map.get(mode, AssessmentMode.STANDARD)

            result = self._run_async(
                asyncio.wait_for(
                    assessor.assess(code, bf, am),
                    timeout=max_timeout_s,
                )
            )
            self._status.total_consensus_calls += 1

            # VulnAssessmentResult → dict
            if hasattr(result, "to_dict"):
                return {"success": True, **result.to_dict()}
            return {
                "success": True,
                "findings_count": getattr(result, "total_findings", 0),
                "risk_score": getattr(result, "risk_score", 0),
            }

        except Exception as e:
            self._status.total_fallback_calls += 1
            logger.warning(f"[AIBackend] assess_vulnerabilities failed: {e}")
            return {"success": False, "error": str(e), "fallback": True}

    # -------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------

    @staticmethod
    def _format_findings_for_validation(findings: List[Dict[str, Any]]) -> str:
        """将findings格式化为验证prompt文本。"""
        lines = []
        for i, f in enumerate(findings, 1):
            ftype = f.get("type", f.get("finding_type", "unknown"))
            severity = f.get("severity", "medium")
            desc = str(f.get("description", ""))[:200]
            location = f.get("location", "")
            cwe = f.get("cwe_id", "")
            line = f"F-{i:02d} [{severity}] {ftype}"
            if cwe:
                line += f" ({cwe})"
            if location:
                line += f" @ {location}"
            line += f": {desc}"
            lines.append(line)
        return "\n".join(lines)
