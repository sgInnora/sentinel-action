"""
Unified Deobfuscation Engine
-----------------------------
Facade that orchestrates detection (ObfuscationDetector) and
AI-driven restoration (AIDeobfuscator from infrastructure).
"""

import asyncio
import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .detector import ObfuscationDetector, ObfuscationType


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# OLLVM Control-Flow Flattening (CFF) restoration — data model (G10)
# ---------------------------------------------------------------------------
# OLLVM CFF turns a function's CFG into a flat dispatcher loop driven by a
# state variable ("switchVar"): an entry block initializes the state, a
# dispatcher block switches on the state to reach the right handler, and every
# original block (now a handler) ends by writing the *next* state and jumping
# back to the dispatcher. Restoration recovers the original edges by joining
# each handler's state write to the dispatcher's switch table.


@dataclass
class StateAssignment:
    """A write to the CFF state variable (a lifter-extracted fact).

    condition=None means an unconditional successor; a non-None guard name
    marks one arm of a conditional successor (OLLVM emits a select/cmov).
    """

    var: str
    value: int
    condition: Optional[str] = None


@dataclass
class StateComparison:
    """One dispatcher switch arm: when ``var == value`` control jumps to ``target``."""

    var: str
    value: int
    target: str


@dataclass
class CFGBlock:
    """A basic block of a (possibly flattened) CFG.

    ``successors`` are the *flattened* edges actually present in the binary
    (handlers -> dispatcher, dispatcher -> handlers). ``assignments`` and
    ``comparisons`` are the structured state-machine facts a lifter
    (angr/BinaryNinja IL) extracts; ``restore_cff`` uses them — never the
    ground-truth original edges — to reconstruct the original control flow.
    """

    block_id: str
    successors: List[str] = field(default_factory=list)
    assignments: List[StateAssignment] = field(default_factory=list)
    comparisons: List[StateComparison] = field(default_factory=list)


@dataclass
class CffRestorationResult:
    """Result of OLLVM CFF structural restoration."""

    is_flattened: bool = False
    dispatcher_block: Optional[str] = None
    state_variable: Optional[str] = None
    handler_blocks: List[str] = field(default_factory=list)
    recovered_edges: List[Tuple[str, str]] = field(default_factory=list)
    notes: str = ""

    def recovery_rate(self, original_edges: List[Tuple[str, str]]) -> float:
        """Fraction of ground-truth original edges recovered (caller-side metric).

        ``restore_cff`` itself never sees the ground truth; recovery is measured
        externally by comparing ``recovered_edges`` against known originals.
        """
        gt = {tuple(e) for e in original_edges}
        if not gt:
            return 0.0
        rec = {tuple(e) for e in self.recovered_edges}
        return len(gt & rec) / len(gt)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_flattened": self.is_flattened,
            "dispatcher_block": self.dispatcher_block,
            "state_variable": self.state_variable,
            "handler_blocks": self.handler_blocks,
            "recovered_edges": [list(e) for e in self.recovered_edges],
            "notes": self.notes,
        }


class UnifiedDeobfuscationEngine:
    """Single entry point for all deobfuscation tasks."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self._detector = ObfuscationDetector()
        self._ai_deobfuscator = None

    def _get_ai_deobfuscator(self) -> Any:
        """Lazy-load AI deobfuscator from infrastructure layer."""
        if self._ai_deobfuscator is None:
            try:
                from src.infrastructure.ai_clients.llm_code.deobfuscator import AIDeobfuscator

                self._ai_deobfuscator = AIDeobfuscator()
            except ImportError:
                logger.warning("AIDeobfuscator not available - AI restoration disabled")
        return self._ai_deobfuscator

    def restore_cff(self, blocks: List[CFGBlock]) -> CffRestorationResult:
        """Restore original control flow from an OLLVM control-flow-flattened CFG.

        Algorithm (structural — uses only the flattened CFG, never ground truth):
          1. Detect the dispatcher: the block with a switch over a single state
             variable (>= 2 comparison arms), tie-broken by in-degree (every
             handler loops back to the dispatcher, so it has the highest one).
          2. Detect the state variable: the variable the dispatcher switches on,
             confirmed to be written by handler blocks.
          3. Build the dispatch table (state value -> target handler) from the
             dispatcher's switch arms.
          4. Reconstruct each original edge by joining a handler's state write
             (var == state_var, value == K) to dispatch_table[K].

        Args:
            blocks: basic blocks of the (possibly flattened) CFG.

        Returns:
            CffRestorationResult with the recovered original edges. If no
            flattening dispatcher is found, ``is_flattened`` is False.
        """
        result = CffRestorationResult()
        if not blocks:
            result.notes = "empty CFG"
            return result

        # in-degree from the flattened edges (handlers all point back to dispatcher)
        in_degree: Dict[str, int] = defaultdict(int)
        for blk in blocks:
            for succ in blk.successors:
                in_degree[succ] += 1

        # 1. dispatcher = strongest switch block (most arms on one var), tie-break in-degree
        dispatcher: Optional[CFGBlock] = None
        dispatch_var: Optional[str] = None
        best_score: Optional[Tuple[int, int]] = None
        for blk in blocks:
            if len(blk.comparisons) < 2:
                continue
            var_counts = Counter(c.var for c in blk.comparisons)
            top_var, top_n = var_counts.most_common(1)[0]
            score = (top_n, in_degree[blk.block_id])
            if best_score is None or score > best_score:
                best_score = score
                dispatcher = blk
                dispatch_var = top_var

        if dispatcher is None or dispatch_var is None:
            result.notes = "no dispatcher switch pattern found; CFG is not flattened"
            return result

        # 2. confirm the state variable is written by handler blocks
        state_writers = [
            blk
            for blk in blocks
            if blk.block_id != dispatcher.block_id
            and any(a.var == dispatch_var for a in blk.assignments)
        ]
        if not state_writers:
            result.notes = "dispatcher found but no handler writes the state variable; not CFF"
            return result

        result.is_flattened = True
        result.dispatcher_block = dispatcher.block_id
        result.state_variable = dispatch_var

        # 3. dispatch table: state value -> target handler
        dispatch_table: Dict[int, str] = {}
        for cmp_ in dispatcher.comparisons:
            if cmp_.var == dispatch_var:
                dispatch_table[cmp_.value] = cmp_.target
        result.handler_blocks = sorted(set(dispatch_table.values()))

        # 4. reconstruct original edges (handler --state=K--> dispatch_table[K])
        recovered: List[Tuple[str, str]] = []
        seen: set = set()
        for blk in blocks:
            if blk.block_id == dispatcher.block_id:
                continue
            for assign in blk.assignments:
                if assign.var != dispatch_var:
                    continue
                target = dispatch_table.get(assign.value)
                if target is None:
                    continue  # e.g. terminal/return state not in the switch
                edge = (blk.block_id, target)
                if edge not in seen:
                    seen.add(edge)
                    recovered.append(edge)
        result.recovered_edges = recovered
        return result

    def detect(self, file_path: str, **kwargs: Any) -> Dict[str, Any]:
        """Run pattern-based obfuscation detection (sync wrapper).

        Delegates to ObfuscationDetector.analyze_binary() which is async.
        Returns dict with detection results.
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            # Already in async context — schedule as task
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor() as pool:
                result = pool.submit(asyncio.run, self._detector.analyze_binary(file_path)).result(
                    timeout=60
                )
        else:
            result = asyncio.run(self._detector.analyze_binary(file_path))

        # Convert evidence list to dict summary
        evidence_list = result if isinstance(result, list) else []
        techniques = []
        total_confidence = 0.0
        for ev in evidence_list:
            try:
                tech = getattr(ev, "technique", None) or getattr(ev, "obfuscation_type", None)
                conf = float(getattr(ev, "confidence", 0.5))
                tech_str = (
                    str(tech.value) if tech and hasattr(tech, "value") else str(tech or "unknown")
                )
                techniques.append(
                    {
                        "type": tech_str,
                        "confidence": conf,
                        "description": str(getattr(ev, "description", "")),
                    }
                )
                total_confidence = max(total_confidence, conf)
            except Exception:
                continue

        return {
            "file_path": file_path,
            "obfuscated": len(techniques) > 0,
            "techniques_found": techniques,
            "overall_confidence": total_confidence,
            "evidence_count": len(evidence_list),
        }

    async def detect_async(self, file_path: str, **kwargs: Any) -> Dict[str, Any]:
        """Async version of detect()."""
        evidence_list = await self._detector.analyze_binary(file_path)
        techniques = []
        total_confidence = 0.0
        for ev in evidence_list:
            try:
                tech = getattr(ev, "technique", None) or getattr(ev, "obfuscation_type", None)
                conf = float(getattr(ev, "confidence", 0.5))
                tech_str = (
                    str(tech.value) if tech and hasattr(tech, "value") else str(tech or "unknown")
                )
                techniques.append(
                    {
                        "type": tech_str,
                        "confidence": conf,
                        "description": str(getattr(ev, "description", "")),
                    }
                )
                total_confidence = max(total_confidence, conf)
            except Exception:
                continue

        return {
            "file_path": file_path,
            "obfuscated": len(techniques) > 0,
            "techniques_found": techniques,
            "overall_confidence": total_confidence,
            "evidence_count": len(evidence_list),
        }

    def deobfuscate_strings(
        self,
        encrypted_candidates: List[Any],
    ) -> Dict[str, Any]:
        """Attempt to deobfuscate a list of encrypted/obfuscated string candidates.

        This is a sync convenience method for tool integration.
        Takes encrypted candidates (dicts with 'value'/'string' keys or raw strings)
        and attempts AI-based deobfuscation.

        Args:
            encrypted_candidates: List of encrypted string candidates.
                Each can be a dict with 'value'/'string' key, or a raw string.

        Returns:
            Dict with deobfuscation results.
        """
        if not encrypted_candidates:
            return {"deobfuscated": [], "count": 0}

        # Extract raw strings from candidates
        raw_strings = []
        for candidate in encrypted_candidates:
            if isinstance(candidate, dict):
                s = (
                    candidate.get("value")
                    or candidate.get("string")
                    or candidate.get("content", "")
                )
            else:
                s = str(candidate)
            if s:
                raw_strings.append(s)

        if not raw_strings:
            return {"deobfuscated": [], "count": 0}

        # Try AI deobfuscation
        ai = self._get_ai_deobfuscator()
        results = []

        if ai:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None

            for s in raw_strings[:10]:  # Limit to 10 strings
                try:
                    if loop and loop.is_running():
                        import concurrent.futures

                        with concurrent.futures.ThreadPoolExecutor() as pool:
                            ai_result = pool.submit(
                                asyncio.run,
                                ai.deobfuscate_code(s, language="java"),
                            ).result(timeout=30)
                    else:
                        ai_result = asyncio.run(ai.deobfuscate_code(s, language="java"))

                    deobfuscated = ""
                    if hasattr(ai_result, "deobfuscated_code"):
                        deobfuscated = ai_result.deobfuscated_code
                    elif isinstance(ai_result, dict):
                        deobfuscated = ai_result.get("deobfuscated_code", "")

                    if deobfuscated and deobfuscated != s:
                        results.append(
                            {
                                "original": s[:200],
                                "deobfuscated": deobfuscated[:500],
                                "ai_used": True,
                            }
                        )
                except Exception as e:
                    logger.debug(f"AI deobfuscation failed for string: {e}")
        else:
            # Fallback: basic pattern-based deobfuscation
            import base64

            for s in raw_strings[:10]:
                try:
                    decoded = base64.b64decode(s).decode("utf-8", errors="replace")
                    if decoded and decoded != s and len(decoded) > 2:
                        results.append(
                            {
                                "original": s[:200],
                                "deobfuscated": decoded[:500],
                                "ai_used": False,
                            }
                        )
                except Exception:
                    pass

        return {
            "deobfuscated": results,
            "count": len(results),
            "total_candidates": len(raw_strings),
        }

    async def deobfuscate(
        self, code: str, obfuscation_types: Optional[List[str]] = None, use_ai: bool = True
    ) -> Dict[str, Any]:
        """Detect and restore obfuscated code.

        Args:
            code: Source code or binary path to deobfuscate.
            obfuscation_types: Specific types to target, or None for auto-detect.
            use_ai: Whether to use AI-driven restoration.

        Returns:
            Deobfuscation result with restored code and metadata.
        """
        result = {"original": code, "restored": code, "techniques_found": [], "ai_used": False}

        if use_ai:
            ai = self._get_ai_deobfuscator()
            if ai:
                try:
                    ai_result = await ai.deobfuscate_code(code, language="java")
                    if hasattr(ai_result, "deobfuscated_code"):
                        result["restored"] = ai_result.deobfuscated_code
                    elif isinstance(ai_result, dict):
                        result["restored"] = ai_result.get("deobfuscated_code", code)
                    result["techniques_found"] = (
                        getattr(ai_result, "detected_types", [])
                        if hasattr(ai_result, "detected_types")
                        else (
                            ai_result.get("detected_types", [])
                            if isinstance(ai_result, dict)
                            else []
                        )
                    )
                    result["ai_used"] = True
                    result["confidence"] = (
                        getattr(ai_result, "confidence", 0.0)
                        if hasattr(ai_result, "confidence")
                        else (
                            ai_result.get("confidence", 0.0) if isinstance(ai_result, dict) else 0.0
                        )
                    )
                except Exception as e:
                    logger.error(f"AI deobfuscation failed: {e}")

        return result
