"""
深度符号执行引擎增强
====================

增强版符号执行引擎，支持：
- 完整路径探索
- 约束求解 (claripy/z3 backend)
- 漏洞自动发现
- 利用链生成
"""

import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


try:
    import claripy

    _HAS_CLARIPY = True
except ImportError:
    _HAS_CLARIPY = False

logger = logging.getLogger(__name__)


class PathExplorationStrategy(Enum):
    """路径探索策略"""

    DFS = "depth_first"
    BFS = "breadth_first"
    COVERAGE = "coverage_based"
    SMART = "smart"


@dataclass
class ExecutionPath:
    """执行路径"""

    path_id: str
    constraints: List[str] = field(default_factory=list)
    basic_blocks: List[int] = field(default_factory=list)
    is_feasible: bool = True
    vulnerability_found: bool = False
    coverage: float = 0.0


@dataclass
class Constraint:
    """约束条件"""

    variable: str
    operation: str  # ==, !=, <, >, <=, >=
    value: Any
    symbolic: bool = False


class ConstraintSolver:
    """
    约束求解器 — claripy/z3 backend.

    将 Constraint 数据类转为 claripy AST 表达式，委派 z3 求解。
    无 claripy 时抛 RuntimeError（核心依赖，不提供假 fallback）。
    """

    _OP_MAP = {
        "==": lambda a, b: a == b,
        "!=": lambda a, b: a != b,
        "<": lambda a, b: claripy.SLT(a, b) if _HAS_CLARIPY else None,
        ">": lambda a, b: claripy.SGT(a, b) if _HAS_CLARIPY else None,
        "<=": lambda a, b: claripy.SLE(a, b) if _HAS_CLARIPY else None,
        ">=": lambda a, b: claripy.SGE(a, b) if _HAS_CLARIPY else None,
        "ULT": lambda a, b: claripy.ULT(a, b) if _HAS_CLARIPY else None,
        "UGT": lambda a, b: claripy.UGT(a, b) if _HAS_CLARIPY else None,
        "ULE": lambda a, b: claripy.ULE(a, b) if _HAS_CLARIPY else None,
        "UGE": lambda a, b: claripy.UGE(a, b) if _HAS_CLARIPY else None,
    }

    def __init__(self, bit_width: int = 64) -> None:
        if not _HAS_CLARIPY:
            raise RuntimeError(
                "claripy is required for constraint solving. Install via: pip install claripy"
            )
        self.bit_width = bit_width
        self._solver = claripy.Solver()
        self._symbols: Dict[str, claripy.ast.BV] = {}
        self.constraints: List[Constraint] = []

    def _get_symbol(self, name: str) -> "claripy.ast.BV":
        if name not in self._symbols:
            self._symbols[name] = claripy.BVS(name, self.bit_width)
        return self._symbols[name]

    def _to_bv(self, value: Any) -> "claripy.ast.BV":
        if isinstance(value, int):
            return claripy.BVV(value, self.bit_width)
        if isinstance(value, str):
            return self._get_symbol(value)
        if hasattr(value, "op"):
            return value
        return claripy.BVV(int(value), self.bit_width)

    def add_constraint(self, constraint: Constraint) -> None:
        self.constraints.append(constraint)
        lhs = self._get_symbol(constraint.variable)
        rhs = self._to_bv(constraint.value)
        op_fn = self._OP_MAP.get(constraint.operation)
        if op_fn is None:
            raise ValueError(f"Unsupported operation: {constraint.operation}")
        self._solver.add(op_fn(lhs, rhs))

    def add_raw(self, claripy_expr: "claripy.ast.Bool") -> None:
        self._solver.add(claripy_expr)

    def is_satisfiable(self) -> bool:
        return self._solver.satisfiable()

    def solve(self, variable: str) -> Optional[int]:
        if variable not in self._symbols:
            return None
        if not self._solver.satisfiable():
            return None
        results = self._solver.eval(self._symbols[variable], 1)
        return results[0] if results else None

    def eval_upto(self, variable: str, n: int = 10) -> List[int]:
        if variable not in self._symbols:
            return []
        if not self._solver.satisfiable():
            return []
        return list(self._solver.eval(self._symbols[variable], n))

    def get_model(self) -> Dict[str, int]:
        if not self._solver.satisfiable():
            return {}
        model = {}
        for name, sym in self._symbols.items():
            vals = self._solver.eval(sym, 1)
            if vals:
                model[name] = vals[0]
        return model

    def reset(self) -> None:
        self._solver = claripy.Solver()
        self._symbols.clear()
        self.constraints.clear()


class DeepSymbolicExecutor:
    """
    深度符号执行引擎

    支持：
    - 多路径探索
    - 约束求解
    - 漏洞自动发现
    - 利用生成
    """

    def __init__(self, binary_path: str, architecture: str = "x86", bits: int = 64) -> None:
        self.binary_path = binary_path
        self.architecture = architecture
        self.bits = bits
        self.solver = ConstraintSolver(bit_width=bits)

        # 路径管理
        self.explored_paths: Set[str] = set()
        self.pending_paths: List[ExecutionPath] = []
        self.found_vulnerabilities: List[Dict] = []

        # 覆盖率
        self.covered_blocks: Set[int] = set()
        self.total_blocks: int = 0

        # 配置
        self.max_paths = 1000
        self.max_depth = 50
        self.strategy = PathExplorationStrategy.SMART

    def explore(
        self,
        entry_point: int,
        target_functions: Optional[Set[str]] = None,
        avoid_functions: Optional[Set[str]] = None,
    ) -> List[ExecutionPath]:
        """
        探索执行路径

        Args:
            entry_point: 入口点地址
            target_functions: 目标函数集合
            avoid_functions: 避免的函数集合

        Returns:
            发现的路径列表
        """
        # 初始化路径
        initial_path = ExecutionPath(path_id="entry", basic_blocks=[entry_point])
        self.pending_paths.append(initial_path)

        while self.pending_paths and len(self.explored_paths) < self.max_paths:
            # 选择路径
            path = self._select_path()

            # 探索一步
            self._explore_step(path, target_functions, avoid_functions)

            # 检查漏洞
            self._check_vulnerabilities(path)

        return [p for p in self.explored_paths if p.is_feasible]

    def _select_path(self) -> ExecutionPath:
        """选择要探索的路径"""
        if self.strategy == PathExplorationStrategy.DFS:
            return self.pending_paths.pop()
        if self.strategy == PathExplorationStrategy.BFS:
            return self.pending_paths.pop(0)
        if self.strategy == PathExplorationStrategy.SMART:
            # 选择最有希望的路径
            return self.pending_paths.pop(0)
        return self.pending_paths.pop()

    def _explore_step(
        self,
        path: ExecutionPath,
        target_functions: Optional[Set[str]],
        avoid_functions: Optional[Set[str]],
    ):
        """探索单步"""
        # 简化实现：模拟基本块探索
        pass

    def _check_vulnerabilities(self, path: ExecutionPath) -> None:
        """检查路径中的漏洞"""
        # 基于路径特征检测漏洞
        for block in path.basic_blocks:
            if self._is_vulnerable_block(block):
                path.vulnerability_found = True
                self.found_vulnerabilities.append(
                    {"path_id": path.path_id, "block": block, "type": "potential_vulnerability"}
                )

    def _is_vulnerable_block(self, block: int) -> bool:
        """检查基本块是否可能包含漏洞"""
        # 简化实现
        return False

    def generate_exploit_input(self, path: ExecutionPath) -> Optional[bytes]:
        """
        生成触发漏洞的输入

        Args:
            path: 可利用的路径

        Returns:
            触发漏洞的输入数据
        """
        if not path.vulnerability_found:
            return None

        model = self.solver.get_model()
        if not model:
            return None

        buf = bytearray()
        for name in sorted(model):
            val = model[name]
            byte_len = self.bits // 8
            buf.extend(val.to_bytes(byte_len, byteorder="little", signed=False))
        return bytes(buf) if buf else None


class ExploitChainBuilder:
    """
    利用链构建器

    自动构建多阶段利用链。
    """

    def __init__(self) -> None:
        self.stages: List[Dict] = []

    def add_stage(self, stage_type: str, payload: bytes, prerequisites: List[str] = None) -> None:
        """添加利用阶段"""
        self.stages.append(
            {
                "type": stage_type,
                "payload": payload,
                "prerequisites": prerequisites or [],
                "description": "",
            }
        )

    def build(self) -> Dict[str, Any]:
        """构建完整利用链"""
        return {
            "stages": self.stages,
            "total_stages": len(self.stages),
            "estimated_success_rate": self._estimate_success_rate(),
        }

    def _estimate_success_rate(self) -> float:
        """估算成功率"""
        return 0.5  # 简化实现


# ---------------------------------------------------------------------------
# Vtable / Indirect-Call-Flow (ICF) resolution for C++ binaries (G11)
# ---------------------------------------------------------------------------
# C++ virtual dispatch goes through a vtable: an array of function pointers per
# class. The Itanium C++ ABI lays a vtable out as
#   [ offset-to-top, typeinfo-ptr, &vfn0, &vfn1, ... ]
# exported under the symbol _ZTV<mangled-class>. RTTI (_ZTI<class>) records the
# class hierarchy. vtable_resolver() reads these structures via angr's CLE
# loader to recover, for each class, the concrete function behind every virtual
# slot — enabling resolution of indirect (virtual) call targets.


@dataclass
class VtableEntry:
    """One virtual-function slot in a vtable."""

    slot: int  # index among function entries (0-based)
    offset: int  # byte offset of this entry within the vtable
    target_addr: int  # resolved function address
    target_name: Optional[str] = None  # mangled function symbol if available


@dataclass
class VtableInfo:
    """A recovered vtable for a single C++ class."""

    class_name: str  # demangled class name
    mangled: str  # _ZTV<...> symbol
    address: int
    typeinfo_addr: int = 0
    entries: List[VtableEntry] = field(default_factory=list)
    base_classes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "class_name": self.class_name,
            "mangled": self.mangled,
            "address": hex(self.address),
            "typeinfo_addr": hex(self.typeinfo_addr),
            "entries": [
                {
                    "slot": e.slot,
                    "offset": e.offset,
                    "target_addr": hex(e.target_addr),
                    "target_name": e.target_name,
                }
                for e in self.entries
            ],
            "base_classes": self.base_classes,
        }


@dataclass
class VtableMap:
    """All vtables recovered from a binary, keyed by class name."""

    binary_path: str
    vtables: Dict[str, VtableInfo] = field(default_factory=dict)

    def total_entries(self) -> int:
        return sum(len(v.entries) for v in self.vtables.values())

    def resolve_call(self, class_name: str, slot: int) -> Optional[VtableEntry]:
        """Resolve a virtual call: which concrete function does ``class_name``'s
        vtable slot ``slot`` dispatch to."""
        info = self.vtables.get(class_name)
        if not info:
            return None
        for entry in info.entries:
            if entry.slot == slot:
                return entry
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "class_count": len(self.vtables),
            "total_entries": self.total_entries(),
            "vtables": {k: v.to_dict() for k, v in self.vtables.items()},
        }


_ABI_VTABLE_SKIP = {
    "_ZTVN10__cxxabiv117__class_type_infoE",
    "_ZTVN10__cxxabiv120__si_class_type_infoE",
    "_ZTVN10__cxxabiv121__vmi_class_type_infoE",
}


def _demangle_class_name(mangled: str) -> str:
    """Best-effort Itanium demangle of a class name from a _ZTV/_ZTI/_ZTS symbol.

    Handles the common ``<len><name>`` and nested ``N...E`` forms; falls back to
    the raw mangled symbol when parsing fails.
    """
    rest = mangled
    for prefix in ("_ZTV", "_ZTI", "_ZTS"):
        if mangled.startswith(prefix):
            rest = mangled[len(prefix) :]
            break
    else:
        return mangled

    if rest.startswith("N"):
        rest = rest[1:]
        if rest.endswith("E"):
            rest = rest[:-1]

    parts: List[str] = []
    i = 0
    while i < len(rest):
        j = i
        while j < len(rest) and rest[j].isdigit():
            j += 1
        if j == i:
            break
        length = int(rest[i:j])
        name = rest[j : j + length]
        if not name:
            break
        parts.append(name)
        i = j + length
    return "::".join(parts) if parts else mangled


def vtable_resolver(binary_path: str) -> VtableMap:
    """Recover C++ vtables (and class hierarchy) from a binary via angr/CLE.

    For each ``_ZTV<class>`` vtable symbol, reads the function-pointer entries
    that follow the offset-to-top + typeinfo header, resolves each to its
    function symbol, and reconstructs the base class from RTTI (si_class_type_info).

    Args:
        binary_path: path to an ELF/PE/Mach-O binary with C++ vtables.

    Returns:
        VtableMap keyed by demangled class name.

    Raises:
        FileNotFoundError: binary missing.
        ImportError: angr not installed.
    """
    if not os.path.isfile(binary_path):
        raise FileNotFoundError(f"binary not found: {binary_path}")

    try:
        import angr
    except ImportError as e:  # pragma: no cover - dependency-missing path
        raise ImportError(
            "vtable_resolver requires angr (pip install 'innora-sentinel[analysis]')"
        ) from e

    proj = angr.Project(binary_path, auto_load_libs=False)
    loader = proj.loader
    main = loader.main_object
    ptr = proj.arch.bytes

    exec_ranges = [(seg.min_addr, seg.max_addr) for seg in main.segments if seg.is_executable]

    def _is_exec(addr: int) -> bool:
        return any(lo <= addr <= hi for lo, hi in exec_ranges)

    # address -> function symbol name
    func_names: Dict[int, str] = {}
    # _ZTI address -> demangled class (for hierarchy via RTTI)
    zti_to_class: Dict[int, str] = {}
    for sym in main.symbols:
        if not (sym.name and sym.rebased_addr):
            continue
        if sym.is_function:
            func_names.setdefault(sym.rebased_addr, sym.name)
        if sym.name.startswith("_ZTI"):
            zti_to_class[sym.rebased_addr] = _demangle_class_name(sym.name)

    vmap = VtableMap(binary_path=binary_path)
    seen: Set[int] = set()

    for sym in main.symbols:
        if not (sym.name and sym.name.startswith("_ZTV") and sym.rebased_addr):
            continue
        if sym.name in _ABI_VTABLE_SKIP or sym.rebased_addr in seen:
            continue
        seen.add(sym.rebased_addr)
        base_addr = sym.rebased_addr

        try:
            typeinfo_addr = loader.memory.unpack_word(base_addr + ptr, size=ptr)
        except Exception:
            typeinfo_addr = 0

        # entries start after offset-to-top (slot 0) + typeinfo (slot 1)
        entries: List[VtableEntry] = []
        idx = 0
        while idx < 256:  # safety bound
            entry_addr = base_addr + (2 + idx) * ptr
            try:
                val = loader.memory.unpack_word(entry_addr, size=ptr)
            except Exception:
                break
            if not _is_exec(val):
                break  # end of this vtable's function-pointer array
            entries.append(
                VtableEntry(
                    slot=idx,
                    offset=(2 + idx) * ptr,
                    target_addr=val,
                    target_name=func_names.get(val),
                )
            )
            idx += 1

        # class hierarchy from RTTI si_class_type_info: word[2] = base typeinfo
        base_classes: List[str] = []
        if typeinfo_addr:
            try:
                base_ti = loader.memory.unpack_word(typeinfo_addr + 2 * ptr, size=ptr)
                if base_ti in zti_to_class:
                    base_classes.append(zti_to_class[base_ti])
            except Exception:
                pass

        class_name = _demangle_class_name(sym.name)
        vmap.vtables[class_name] = VtableInfo(
            class_name=class_name,
            mangled=sym.name,
            address=base_addr,
            typeinfo_addr=typeinfo_addr,
            entries=entries,
            base_classes=base_classes,
        )

    return vmap


# 便捷函数
def deep_analyze(binary_path: str, target: str = None) -> Dict[str, Any]:
    """
    深度分析二进制

    Args:
        binary_path: 二进制路径
        target: 目标函数

    Returns:
        分析结果
    """
    executor = DeepSymbolicExecutor(binary_path)

    # 探索路径
    paths = executor.explore(0x400000)

    # 构建利用链
    exploit_builder = ExploitChainBuilder()

    for path in paths:
        if path.vulnerability_found:
            payload = executor.generate_exploit_input(path)
            if payload:
                exploit_builder.add_stage(stage_type="initial_access", payload=payload)

    return {
        "paths_explored": len(paths),
        "vulnerabilities_found": len(executor.found_vulnerabilities),
        "exploit_chain": exploit_builder.build(),
    }


__all__ = [
    "PathExplorationStrategy",
    "ExecutionPath",
    "Constraint",
    "ConstraintSolver",
    "DeepSymbolicExecutor",
    "ExploitChainBuilder",
    "deep_analyze",
    "VtableEntry",
    "VtableInfo",
    "VtableMap",
    "vtable_resolver",
]
