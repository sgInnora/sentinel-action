#!/usr/bin/env python3
"""
Triton Dynamic Symbolic Execution (DSE) engine (G24)
====================================================

Replaces the single-concrete-path core loop of ``unicorn_engine.py``
(UnicornSymbolicEngine.run -> emu_start) with **multi-path** dynamic symbolic
execution backed by the Triton DSE framework: symbolize an input, emulate, and
at every symbolic conditional branch solve the SMT path predicate to derive a
new input that drives the *unexplored* direction — yielding broad path-coverage
instead of one concrete trace.

Triton (the Quarkslab ``triton-library``) ships x86_64/ARM wheels for Linux only
(no arm64-macOS build), so all engine imports are lazy and ``is_available()``
gates usage; on unsupported hosts the engine simply reports unavailable rather
than breaking the import graph.

Algorithm: the canonical Triton code-coverage DSE — a worklist of seeds, each
emulated once; after each run the path constraints are walked, accumulating the
taken-branch prefix and, for every not-taken branch, solving ``prefix AND
flipped_branch`` for a fresh seed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, List, Set


def _triton_available() -> bool:
    try:
        import triton  # noqa: F401

        return True
    except ImportError:
        return False


@dataclass
class DSEResult:
    """Result of a multi-path Triton DSE exploration."""

    paths_explored: int = 0
    covered_addresses: Set[int] = field(default_factory=set)
    seeds: List[int] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    timed_out: bool = False

    @property
    def coverage(self) -> int:
        return len(self.covered_addresses)

    def to_dict(self) -> dict:
        return {
            "paths_explored": self.paths_explored,
            "coverage": self.coverage,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "timed_out": self.timed_out,
            "seed_count": len(self.seeds),
        }


class TritonDSExecutor:
    """Multi-path dynamic symbolic executor (Triton-backed)."""

    _ARCH = {"x86_64": "X86_64", "x86": "X86", "arm64": "AARCH64", "aarch64": "AARCH64"}

    def __init__(self, arch: str = "x86_64") -> None:
        self.arch = arch.lower()
        if self.arch not in self._ARCH:
            raise ValueError(f"unsupported arch: {arch}")

    @staticmethod
    def is_available() -> bool:
        """True if the Triton DSE backend can be imported on this host."""
        return _triton_available()

    def _make_ctx(self, code: bytes, base_addr: int) -> Any:
        from triton import ARCH, MODE, TritonContext

        ctx = TritonContext(getattr(ARCH, self._ARCH[self.arch]))
        ctx.setMode(MODE.ALIGNED_MEMORY, True)
        ctx.setConcreteMemoryAreaValue(base_addr, code)
        return ctx

    def _pc_register(self, ctx: Any) -> Any:
        # program counter register per arch
        return (
            ctx.registers.rip
            if self.arch in ("x86_64",)
            else (ctx.registers.eip if self.arch == "x86" else ctx.registers.pc)
        )

    def _emulate(
        self, code: Any, base_addr: Any, end_addr: Any, sym_reg_name: Any, seed: Any, max_steps: Any
    ) -> Any:
        from triton import Instruction

        ctx = self._make_ctx(code, base_addr)
        sym_reg = getattr(ctx.registers, sym_reg_name)
        # set concrete seed FIRST, then symbolize (symbolize keeps the concrete
        # value as the seed; setting concrete *after* would clear symbolization)
        ctx.setConcreteRegisterValue(sym_reg, seed)
        ctx.symbolizeRegister(sym_reg, sym_reg_name)
        pc_reg = self._pc_register(ctx)
        ctx.setConcreteRegisterValue(pc_reg, base_addr)

        covered: Set[int] = set()
        pc, steps = base_addr, 0
        while base_addr <= pc < end_addr and steps < max_steps:
            steps += 1
            inst = Instruction(pc, ctx.getConcreteMemoryAreaValue(pc, 16))
            ctx.processing(inst)
            covered.add(pc)
            pc = ctx.getConcreteRegisterValue(pc_reg)
        return ctx, covered

    @staticmethod
    def _derive_seeds(ctx: Any) -> List[int]:
        """Canonical Triton DSE seed derivation: flip each not-taken branch."""
        ast = ctx.getAstContext()
        seeds: List[int] = []
        prefix = ast.equal(ast.bvtrue(), ast.bvtrue())
        for pc in ctx.getPathConstraints():
            if pc.isMultipleBranches():
                for branch in pc.getBranchConstraints():
                    if not branch["isTaken"]:
                        model = ctx.getModel(ast.land([prefix, branch["constraint"]]))
                        if model:
                            seeds.append(list(model.values())[0].getValue())
                taken = [b["constraint"] for b in pc.getBranchConstraints() if b["isTaken"]]
                if taken:
                    prefix = ast.land([prefix, taken[0]])
        return seeds

    def explore(
        self,
        code: bytes,
        base_addr: int = 0x1000,
        symbolic_register: str = "rdi",
        initial_seed: int = 0,
        max_paths: int = 128,
        timeout: float = 30.0,
        max_steps: int = 4000,
    ) -> DSEResult:
        """Explore feasible paths of ``code`` via multi-path symbolic execution.

        Args:
            code: raw machine code blob.
            base_addr: address the code is mapped at.
            symbolic_register: register to symbolize as the input.
            initial_seed: starting concrete value for the symbolic register.
            max_paths: cap on explored paths.
            timeout: wall-clock budget in seconds.

        Returns:
            DSEResult with paths_explored + covered_addresses (path coverage).
        """
        if not self.is_available():
            raise RuntimeError(
                "Triton DSE backend unavailable — install triton-library "
                "(Linux x86_64 only; no arm64-macOS wheel)"
            )

        end_addr = base_addr + len(code)
        result = DSEResult()
        worklist: List[int] = [initial_seed]
        seen: Set[int] = set()
        start = time.time()

        while worklist and result.paths_explored < max_paths:
            if time.time() - start > timeout:
                result.timed_out = True
                break
            seed = worklist.pop()
            if seed in seen:
                continue
            seen.add(seed)
            ctx, covered = self._emulate(
                code, base_addr, end_addr, symbolic_register, seed, max_steps
            )
            result.covered_addresses |= covered
            result.paths_explored += 1
            result.seeds.append(seed)
            for ns in self._derive_seeds(ctx):
                if ns not in seen:
                    worklist.append(ns)

        result.elapsed_seconds = time.time() - start
        return result


def unicorn_single_path_coverage(
    code: bytes, base_addr: int = 0x1000, seed: int = 0, arch: str = "x86_64"
) -> Set[int]:
    """Baseline: instruction coverage of ONE concrete unicorn run (for comparison).

    This is what the old UnicornSymbolicEngine core loop achieves — a single
    path — against which Triton DSE's multi-path coverage is measured.
    """
    import unicorn
    from unicorn import UC_HOOK_CODE

    if arch == "x86_64":
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        from unicorn.x86_const import UC_X86_REG_RDI

        seed_reg = UC_X86_REG_RDI
    else:
        raise ValueError(f"unicorn baseline supports x86_64 only, got {arch}")

    page = base_addr & ~0xFFF
    mu.mem_map(page, 0x2000)
    mu.mem_write(base_addr, code)
    covered: Set[int] = set()
    mu.hook_add(UC_HOOK_CODE, lambda u, a, s, d: covered.add(a))
    mu.reg_write(seed_reg, seed)
    try:
        mu.emu_start(base_addr, base_addr + len(code))
    except Exception:
        pass
    return covered


__all__ = ["TritonDSExecutor", "DSEResult", "unicorn_single_path_coverage"]
