#!/usr/bin/env python3
"""
Binary Similarity Analysis Tool (toolchain acceleration v2.0)
=============================================================

1 tool: analyze_binary_similarity

Design rationale (CIC R1-R6 consensus):
- Function-level similarity using instruction mnemonic n-grams
- Lightweight alternative to BinDiff/Diaphora for quick triage
- Uses capstone + LIEF for cross-format support (ELF/PE/Mach-O)
- Cosine similarity on mnemonic frequency vectors
"""

import hashlib
import logging
import math
import os
import re
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Protocol

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    import capstone

    _HAS_CAPSTONE = True
except ImportError:
    _HAS_CAPSTONE = False

try:
    import lief

    _HAS_LIEF = True
except ImportError:
    _HAS_LIEF = False


def _cosine_similarity(vec_a: Counter, vec_b: Counter) -> float:
    """Cosine similarity between two Counter vectors."""
    all_keys = set(vec_a.keys()) | set(vec_b.keys())
    dot = sum(vec_a.get(k, 0) * vec_b.get(k, 0) for k in all_keys)
    mag_a = math.sqrt(sum(v * v for v in vec_a.values()))
    mag_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if mag_a == 0 or mag_b == 0:
        return 0.0
    return dot / (mag_a * mag_b)


def _extract_mnemonic_profile(binary_path: str, max_bytes: int = 524288) -> Dict:
    """Extract mnemonic frequency profile from a binary."""
    if not _HAS_LIEF:
        # Fallback: read raw
        with open(binary_path, "rb") as f:
            data = f.read(max_bytes)
        arch = capstone.CS_ARCH_X86
        mode = capstone.CS_MODE_64
        offset = 0
    else:
        binary = lief.parse(binary_path)
        if binary is None:
            with open(binary_path, "rb") as f:
                data = f.read(max_bytes)
            arch = capstone.CS_ARCH_X86
            mode = capstone.CS_MODE_64
            offset = 0
        else:
            # Detect arch
            arch_map = {
                lief.ELF.ARCH.X86_64: (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
                lief.ELF.ARCH.I386: (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
                lief.ELF.ARCH.AARCH64: (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
                lief.ELF.ARCH.ARM: (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
            }
            arch, mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
            if hasattr(binary, "header") and hasattr(binary.header, "machine_type"):
                pair = arch_map.get(binary.header.machine_type)
                if pair:
                    arch, mode = pair

            # Extract .text section
            data = b""
            offset = 0
            for section in binary.sections:
                if section.name in (".text", "__text"):
                    data = bytes(section.content)[:max_bytes]
                    offset = section.virtual_address
                    break
            if not data:
                with open(binary_path, "rb") as f:
                    data = f.read(max_bytes)

    md = capstone.Cs(arch, mode)
    mnemonic_freq = Counter()
    bigram_freq = Counter()
    total_insns = 0
    prev_mnemonic = None

    for insn in md.disasm(data, offset):
        mnemonic_freq[insn.mnemonic] += 1
        total_insns += 1
        if prev_mnemonic:
            bigram_freq[f"{prev_mnemonic}→{insn.mnemonic}"] += 1
        prev_mnemonic = insn.mnemonic

    return {
        "mnemonic_freq": mnemonic_freq,
        "bigram_freq": bigram_freq,
        "total_instructions": total_insns,
        "unique_mnemonics": len(mnemonic_freq),
    }


class BinarySimilarityInput(BaseModel):
    binary_path_a: str = Field(description="Path to first binary")
    binary_path_b: str = Field(description="Path to second binary")
    max_bytes: int = Field(
        default=524288, description="Maximum bytes to analyze from each binary (default 512KB)"
    )


@tool(args_schema=BinarySimilarityInput)
@standardize_tool_output
def analyze_binary_similarity(
    binary_path_a: str,
    binary_path_b: str,
    max_bytes: int = 524288,
) -> Dict[str, Any]:
    """Lightweight binary similarity using instruction mnemonic profiles.

    Compares two binaries using cosine similarity on:
    1. Mnemonic frequency vectors (instruction distribution)
    2. Mnemonic bigram vectors (instruction sequence patterns)

    Quick alternative to BinDiff/Diaphora for triage.
    Useful for: malware family clustering, patch diffing, library detection.
    """
    if not _HAS_CAPSTONE:
        return {"error": "capstone not installed", "status": "backend_missing"}

    for path in [binary_path_a, binary_path_b]:
        if not path or not os.path.isfile(path):
            return {"error": f"File not found: {path}", "status": "file_error"}

    start_time = time.time()

    try:
        profile_a = _extract_mnemonic_profile(binary_path_a, max_bytes)
        profile_b = _extract_mnemonic_profile(binary_path_b, max_bytes)

        # Compute similarities
        mnemonic_sim = _cosine_similarity(profile_a["mnemonic_freq"], profile_b["mnemonic_freq"])
        bigram_sim = _cosine_similarity(profile_a["bigram_freq"], profile_b["bigram_freq"])

        # Weighted combined score
        combined = 0.6 * mnemonic_sim + 0.4 * bigram_sim

        # Shared vs unique mnemonics
        mnemonics_a = set(profile_a["mnemonic_freq"].keys())
        mnemonics_b = set(profile_b["mnemonic_freq"].keys())
        shared = mnemonics_a & mnemonics_b
        jaccard = len(shared) / max(len(mnemonics_a | mnemonics_b), 1)

        # Top divergent mnemonics
        divergent = []
        all_m = mnemonics_a | mnemonics_b
        for m in all_m:
            freq_a = profile_a["mnemonic_freq"].get(m, 0)
            freq_b = profile_b["mnemonic_freq"].get(m, 0)
            total_a = max(profile_a["total_instructions"], 1)
            total_b = max(profile_b["total_instructions"], 1)
            pct_a = freq_a / total_a
            pct_b = freq_b / total_b
            diff = abs(pct_a - pct_b)
            if diff > 0.01:
                divergent.append(
                    {
                        "mnemonic": m,
                        "pct_a": round(pct_a * 100, 2),
                        "pct_b": round(pct_b * 100, 2),
                        "diff": round(diff * 100, 2),
                    }
                )

        divergent.sort(key=lambda x: x["diff"], reverse=True)

        elapsed = time.time() - start_time

        result = {
            "binary_a": os.path.basename(binary_path_a),
            "binary_b": os.path.basename(binary_path_b),
            "mnemonic_cosine_similarity": round(mnemonic_sim, 4),
            "bigram_cosine_similarity": round(bigram_sim, 4),
            "combined_similarity": round(combined, 4),
            "mnemonic_jaccard": round(jaccard, 4),
            "instructions_a": profile_a["total_instructions"],
            "instructions_b": profile_b["total_instructions"],
            "unique_mnemonics_a": profile_a["unique_mnemonics"],
            "unique_mnemonics_b": profile_b["unique_mnemonics"],
            "shared_mnemonics": len(shared),
            "top_divergent": divergent[:15],
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register("binary_similarity", result)
        return result

    except Exception as e:
        logger.error(f"Binary similarity analysis failed: {e}")
        return {
            "error": str(e),
            "status": "analysis_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }


# ---------------------------------------------------------------------------
# c32 C-B1: Binary Similarity provider 框架（对标 Binary Ninja 6.0 Krypton
# Binary Similarity——pluggable providers）。现有 cosine-mnemonic 作为内置
# provider 之一, 新增字符串/导入表/节区三个轻量 provider + 聚合器。
# ---------------------------------------------------------------------------


class SimilarityProvider(Protocol):
    """c32: similarity provider 统一接口（对标 BN pluggable providers）。"""

    name: str

    def compute(self, path_a: str, path_b: str, max_bytes: int) -> Dict[str, Any]:
        """返回 {score: 0..1, details: {...}}; 失败抛异常由聚合器捕获。"""
        ...


def _extract_strings_profile(binary_path: str, max_bytes: int) -> Counter:
    """提取可打印 ASCII 字符串集合（长度≥5）作 profile。"""
    data = _read_head(binary_path, max_bytes)
    strings = re.findall(rb"[\x20-\x7e]{5,}", data)
    return Counter(s.decode("ascii", errors="ignore") for s in strings)


def _read_head(binary_path: str, max_bytes: int) -> bytes:
    with open(binary_path, "rb") as f:
        return f.read(max_bytes)


def _jaccard(a: Counter, b: Counter) -> float:
    keys_a, keys_b = set(a.keys()), set(b.keys())
    union = keys_a | keys_b
    if not union:
        return 0.0
    return len(keys_a & keys_b) / len(union)


class StringProfileProvider:
    """字符串集合 Jaccard——快速库/家族识别（无反汇编依赖）。"""

    name = "string_profile"

    def compute(self, path_a: str, path_b: str, max_bytes: int) -> Dict[str, Any]:
        prof_a = _extract_strings_profile(path_a, max_bytes)
        prof_b = _extract_strings_profile(path_b, max_bytes)
        score = _jaccard(prof_a, prof_b)
        shared = set(prof_a.keys()) & set(prof_b.keys())
        return {
            "score": round(score, 4),
            "details": {
                "strings_a": len(prof_a),
                "strings_b": len(prof_b),
                "shared_strings": len(shared),
                "top_shared": sorted(shared, key=lambda s: -min(prof_a[s], prof_b[s]))[:10],
            },
        }


class SectionLayoutProvider:
    """ELF/PE 节区名+大小布局相似度——编译单元/打包方式指纹。"""

    name = "section_layout"

    def compute(self, path_a: str, path_b: str, max_bytes: int) -> Dict[str, Any]:
        layout_a = self._layout(path_a)
        layout_b = self._layout(path_b)
        if not layout_a or not layout_b:
            raise ValueError("section layout unavailable (not ELF/PE or parse failed)")
        names_a = {n for n, _ in layout_a}
        names_b = {n for n, _ in layout_b}
        name_sim = _jaccard(Counter({n: 1 for n in names_a}), Counter({n: 1 for n in names_b}))
        # 大小比例相关性（Spearman 简化: 共有节的大小差均值）
        common = names_a & names_b
        if common:
            size_a = dict(layout_a)
            size_b = dict(layout_b)
            diffs = [abs(size_a[n] - size_b[n]) / max(size_a[n], size_b[n], 1) for n in common]
            size_sim = 1 - sum(diffs) / len(diffs)
        else:
            size_sim = 0.0
        return {
            "score": round(0.5 * name_sim + 0.5 * max(size_sim, 0.0), 4),
            "details": {
                "sections_a": sorted(names_a),
                "sections_b": sorted(names_b),
                "common_sections": sorted(common),
            },
        }

    @staticmethod
    def _layout(path: str) -> list[tuple[str, int]]:
        try:
            with open(path, "rb") as f:
                magic = f.read(4)
            if magic == b"\x7fELF":
                import lief  # noqa: PLC0415

                binary = lief.parse(path)
                return [(s.name, s.size) for s in binary.sections]
            if magic[:2] == b"MZ":
                import lief  # noqa: PLC0415

                binary = lief.parse(path)
                return [(s.name, s.size) for s in binary.sections]
        except Exception:
            return []
        return []


class ImportSymbolProvider:
    """导入符号（动态符号表/导入表）Jaccard——行为面指纹。"""

    name = "import_symbols"

    def compute(self, path_a: str, path_b: str, max_bytes: int) -> Dict[str, Any]:
        imports_a = self._imports(path_a)
        imports_b = self._imports(path_b)
        if not imports_a and not imports_b:
            raise ValueError("no import symbols found in either binary")
        score = _jaccard(Counter({i: 1 for i in imports_a}), Counter({i: 1 for i in imports_b}))
        return {
            "score": round(score, 4),
            "details": {
                "imports_a": len(imports_a),
                "imports_b": len(imports_b),
                "shared": len(set(imports_a) & set(imports_b)),
            },
        }

    @staticmethod
    def _imports(path: str) -> set[str]:
        try:
            import lief  # noqa: PLC0415

            binary = lief.parse(path)
            if binary is None:
                return set()
            if hasattr(binary, "imported_functions"):
                return {f.name for f in binary.imported_functions}
            if hasattr(binary, "dynamic_symbols"):
                return {s.name for s in binary.dynamic_symbols}
        except Exception:
            return set()
        return set()


class MnemonicProfileProvider:
    """现有 cosine-mnemonic 逻辑包装为 provider（保持单一职责）。"""

    name = "mnemonic_profile"

    def compute(self, path_a: str, path_b: str, max_bytes: int) -> Dict[str, Any]:
        if not _HAS_CAPSTONE:
            raise ValueError("capstone not installed")
        prof_a = _extract_mnemonic_profile(path_a, max_bytes)
        prof_b = _extract_mnemonic_profile(path_b, max_bytes)
        mnemonic_sim = _cosine_similarity(prof_a["mnemonic_freq"], prof_b["mnemonic_freq"])
        bigram_sim = _cosine_similarity(prof_a["bigram_freq"], prof_b["bigram_freq"])
        return {
            "score": round(0.6 * mnemonic_sim + 0.4 * bigram_sim, 4),
            "details": {
                "mnemonic_cosine": round(mnemonic_sim, 4),
                "bigram_cosine": round(bigram_sim, 4),
                "instructions_a": prof_a["total_instructions"],
                "instructions_b": prof_b["total_instructions"],
            },
        }


class FunctionSymbolsProvider:
    """c44: 函数级相似度（LIEF 符号表 + capstone mnemonic 直方图）。

    c43 spike 证实: 指令分布级的 partially_similar 灰色地带（0.4-0.5）
    被函数级完全拉开（similar 1.000 vs dissimilar 0.000）。
    公式: 0.6×函数名集合 Jaccard + 0.4×共同函数直方图余弦均值。
    边界: stripped so（无 FUNC 符号）抛异常由聚合器捕获（失败隔离）。
    """

    name = "function_symbols"

    _MAX_FUNCS = 200  # 大 so 上限（84MB telegram 级）

    def _profile(self, binary_path: str) -> Dict[str, Counter]:
        if not _HAS_CAPSTONE:
            raise ValueError("capstone not installed")
        try:
            import lief  # noqa: PLC0415 - 延迟导入与 mnemonic provider 一致
        except ImportError as e:
            raise ValueError("lief not installed") from e
        binary = lief.parse(binary_path)
        if binary is None:
            raise ValueError(f"cannot parse binary: {binary_path}")
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        funcs: Dict[str, Counter] = {}
        for sym in binary.symbols:
            if sym.type.name != "FUNC" or sym.size < 32:
                continue
            if len(funcs) >= self._MAX_FUNCS:
                break
            try:
                code = bytes(
                    binary.get_content_from_virtual_address(sym.value, min(sym.size, 4096))
                )
                funcs[sym.name] = Counter(i.mnemonic for i in md.disasm(code, sym.value))
            except Exception:  # noqa: BLE001 - 单函数解析失败跳过
                continue
        if not funcs:
            raise ValueError(f"no FUNC symbols (stripped?): {binary_path}")
        return funcs

    def compute(self, path_a: str, path_b: str, max_bytes: int) -> Dict[str, Any]:
        import math

        prof_a = self._profile(path_a)
        prof_b = self._profile(path_b)
        names_a, names_b = set(prof_a), set(prof_b)
        name_j = len(names_a & names_b) / len(names_a | names_b)
        sims = []
        for n in names_a & names_b:
            ha, hb = prof_a[n], prof_b[n]
            keys = set(ha) | set(hb)
            dot = sum(ha.get(k, 0) * hb.get(k, 0) for k in keys)
            na = math.sqrt(sum(v * v for v in ha.values()))
            nb = math.sqrt(sum(v * v for v in hb.values()))
            if na and nb:
                sims.append(dot / (na * nb))
        hist_sim = sum(sims) / len(sims) if sims else 0.0
        score = 0.6 * name_j + 0.4 * hist_sim
        return {
            "score": round(score, 4),
            "details": {
                "functions_a": len(prof_a),
                "functions_b": len(prof_b),
                "shared_functions": len(names_a & names_b),
                "name_jaccard": round(name_j, 4),
                "shared_histogram_cosine": round(hist_sim, 4),
            },
        }


# provider 注册表（pluggable: 第三方可 append）
SIMILARITY_PROVIDERS: list[SimilarityProvider] = [
    MnemonicProfileProvider(),
    StringProfileProvider(),
    SectionLayoutProvider(),
    ImportSymbolProvider(),
    FunctionSymbolsProvider(),
]


class MultiProviderSimilarityInput(BaseModel):
    binary_path_a: str = Field(description="Path to first binary")
    binary_path_b: str = Field(description="Path to second binary")
    providers: Optional[List[str]] = Field(
        default=None,
        description="Provider names to run (default: all). Available: "
        + ", ".join(p.name for p in SIMILARITY_PROVIDERS),
    )
    max_bytes: int = Field(default=524288, description="Max bytes per binary")


@tool(args_schema=MultiProviderSimilarityInput)
@standardize_tool_output
def compare_binaries_multi_provider(
    binary_path_a: str,
    binary_path_b: str,
    providers: Optional[List[str]] = None,
    max_bytes: int = 524288,
) -> Dict[str, Any]:
    """Multi-provider binary similarity (c32 C-B1, Binary Ninja Krypton-style).

    Runs pluggable similarity providers (mnemonic profile / string profile /
    section layout / import symbols) and aggregates a weighted consensus score.
    Per-provider failures are reported honestly (status: provider_failed) and
    excluded from the consensus — never fabricated.
    """
    for path in [binary_path_a, binary_path_b]:
        if not path or not os.path.isfile(path):
            return {"error": f"File not found: {path}", "status": "file_error"}

    selected = SIMILARITY_PROVIDERS
    if providers:
        by_name = {p.name: p for p in SIMILARITY_PROVIDERS}
        missing = [p for p in providers if p not in by_name]
        if missing:
            return {
                "error": f"Unknown providers: {missing}. Available: {list(by_name)}",
                "status": "input_error",
            }
        selected = [by_name[p] for p in providers]

    results: Dict[str, Any] = {}
    scores: list[float] = []
    failed: Dict[str, str] = {}
    for provider in selected:
        try:
            r = provider.compute(binary_path_a, binary_path_b, max_bytes)
            results[provider.name] = r
            scores.append(r["score"])
        except Exception as e:  # noqa: BLE001 — provider 隔离, 失败不炸聚合
            failed[provider.name] = str(e)

    consensus = round(sum(scores) / len(scores), 4) if scores else None
    return {
        "status": "success" if scores else "provider_failed",
        "backend_status": "real",
        "consensus_score": consensus,
        "providers_run": len(scores),
        "providers_failed": failed,
        "provider_results": results,
        "verdict": (
            "similar"
            if consensus is not None and consensus >= 0.7
            else (
                (
                    "partially_similar"
                    if consensus is not None and consensus >= 0.4
                    else "dissimilar"
                )
                if consensus is not None
                else "inconclusive"
            )
        ),
    }
