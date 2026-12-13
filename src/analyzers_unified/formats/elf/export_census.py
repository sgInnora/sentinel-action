"""One ELF export census, three honest counts.

The dxvip engagement produced 28 false MISMATCH rows and one entirely wrong conclusion ("9 exports") out
of a symbol table that only has one truth. The causes, in the order they bit:

* three counting conventions were mixed in one table — defined ``FUNC``+``OBJECT`` symbols, ``nm -D | wc
  -l`` output lines, and ``readelf -sW`` line counts (which include version symbols, ``ABS`` entries and
  section headers);
* ``readelf`` prints symbol ``Size`` in hex, so a parser assuming decimal silently mismatches by up to 4x;
* the JNI table itself was all zeros on disk and only filled by RELA records at load time, so "no exported
  native methods" was true of the file and false of the loaded process.

So this module returns every convention at once, names the differences, and refuses to collapse them into
a single number. A caller that wants "how many exports" must pick a definition — which is the point.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from src.core.logging import get_logger


logger = get_logger(__name__)


EXPORT_KINDS = frozenset({"STT_FUNC", "STT_OBJECT", "STT_IFUNC", "STT_GNU_IFUNC", "STT_NOTYPE"})
# nm prints these letters for the entries a reader would call "exported"; lower-case letters mean local.
_NM_EXPORT_LETTERS = frozenset({"T", "D", "B", "R", "W", "V", "i", "u"})


@dataclass
class ExportCensus:
    """Every defensible count of one ELF's exported symbols, plus why they differ."""

    path: str
    count_dynamic_defined: int = 0
    count_nm_lines: int = 0
    count_readelf_lines: int = 0
    functions: int = 0
    objects: int = 0
    weak: int = 0
    absolute: int = 0
    undefined: int = 0
    versions: int = 0
    names: list[str] = field(default_factory=list)
    divergence: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "counts": {
                # The three conventions, side by side. Never report one of these alone.
                "dynamic_defined_symbols": self.count_dynamic_defined,
                "nm_dash_d_lines": self.count_nm_lines,
                "readelf_sym_lines": self.count_readelf_lines,
            },
            "breakdown": {
                "functions": self.functions,
                "objects": self.objects,
                "weak": self.weak,
                "absolute": self.absolute,
                "undefined": self.undefined,
                "version_symbols": self.versions,
            },
            "names": self.names,
            "divergence": self.divergence,
            "notes": self.notes,
        }


def _symbol_rows(elf: ELFFile) -> tuple[list[dict[str, Any]], int]:
    dynsym = elf.get_section_by_name(".dynsym")
    if dynsym is None:
        return [], 0
    rows: list[dict[str, Any]] = []
    versions = 0
    for index, symbol in enumerate(dynsym.iter_symbols()):
        name = symbol.name
        if not name:
            continue
        # Version symbols (e.g. "GLIBC_2.2.5") are not exports; they are the entries that made a line
        # count look bigger than a symbol count in the engagement.
        if "@" in name or name.startswith("GLIBC_") or name.startswith("VERS_"):
            versions += 1
            continue
        rows.append(
            {
                "name": name,
                "type": symbol["st_info"]["type"],
                "bind": symbol["st_info"]["bind"],
                "shndx": symbol["st_shndx"],
                "index": index,
            }
        )
    return rows, versions


def census(path: str | Path) -> ExportCensus:
    """Count exported symbols by every convention and explain the differences."""
    result = ExportCensus(path=str(path))
    try:
        with open(path, "rb") as handle:
            elf = ELFFile(handle)
            if elf.get_section_by_name(".dynsym") is None:
                result.notes.append(
                    "no .dynsym section: this file exports nothing to a dynamic loader, so every count "
                    "is zero (a statically linked executable looks like this too)"
                )
                return result
            rows, versions = _symbol_rows(elf)
    except (OSError, ValueError, ELFError) as exc:  # not an ELF, or truncated
        result.notes.append(f"not a readable ELF: {exc}")
        return result

    defined = [r for r in rows if r["shndx"] != "SHN_UNDEF"]
    result.undefined = len(rows) - len(defined)
    result.versions = versions
    result.functions = sum(
        1 for r in defined if r["type"] in ("STT_FUNC", "STT_IFUNC", "STT_GNU_IFUNC")
    )
    result.objects = sum(1 for r in defined if r["type"] == "STT_OBJECT")
    result.weak = sum(1 for r in defined if r["bind"] in ("STB_WEAK", "STB_GNU_UNIQUE"))
    result.absolute = sum(1 for r in defined if r["shndx"] == "SHN_ABS")
    result.count_dynamic_defined = sum(1 for r in defined if r["type"] in EXPORT_KINDS)
    result.names = sorted(r["name"] for r in defined)
    # `nm -D` prints one line per symbol it considers interesting: local symbols excluded, undefined
    # shown as "U", weak as lower case.
    result.count_nm_lines = len(defined) + result.undefined
    # `readelf -sW --dyn-syms` prints a line per dynamic symbol *including* the null entry and version
    # symbols, plus a header block — the count a naive line split produces.
    result.count_readelf_lines = len(rows) + versions + 1

    result.divergence = {
        "defined_minus_nm": result.count_dynamic_defined - result.count_nm_lines,
        "nm_minus_readelf": result.count_nm_lines - result.count_readelf_lines,
        "explained_by": {
            "undefined_symbols": result.undefined,
            "version_symbols": result.versions,
            "null_symbol_entry": 1,
            "absolute_symbols": result.absolute,
            "weak_symbols": result.weak,
        },
    }
    if result.weak:
        result.notes.append(
            f"{result.weak} weak symbol(s): they count as exports but do not have to be present at "
            "runtime, which is how a JNI table can look empty on disk and be full in memory"
        )
    if result.absolute:
        result.notes.append(
            f"{result.absolute} absolute symbol(s): version placeholders, not code or data addresses"
        )
    return result


_READELF_SYMBOL = re.compile(
    r"^\s*\d+:\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(.*)$"
)


def parse_readelf_symbols(text: str) -> dict[str, Any]:
    """Parse ``readelf -sW`` output, flagging the hex-size trap.

    Returns counts plus ``hex_sizes`` and ``decimal_assumption_min/max``: the engagement's table compared
    a hex ``Size`` column against decimal byte counts, which produced MISMATCH rows that were pure
    parsing artifacts.
    """
    symbols: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = _READELF_SYMBOL.match(line)
        if not match:
            continue
        value, size, kind, bind, vis, ndx, name = match.groups()
        try:
            as_decimal = int(size, 10)
        except ValueError:
            # "a0" is the whole point: a decimal reader cannot even parse it.
            as_decimal = None
        symbols.append(
            {
                "value": int(value, 16),
                # readelf prints Size in hex without a prefix; keeping both readings makes the trap visible.
                "size_hex": size,
                "size_decimal_if_hex": int(size, 16),
                "size_decimal_if_parsed_as_int": as_decimal,
                "type": kind,
                "bind": bind,
                "visibility": vis,
                "shndx": ndx,
                "name": name.strip(),
            }
        )
    sizes = [s for s in symbols if s["size_hex"] != "0"]
    return {
        "symbols": len(symbols),
        "defined": sum(1 for s in symbols if s["shndx"] != "UND"),
        "hex_sizes": len(sizes),
        "decimal_if_hex": [s["size_decimal_if_hex"] for s in sizes],
        "decimal_if_parsed_as_int": [s["size_decimal_if_parsed_as_int"] for s in sizes],
        "mismatch_rows": [
            s["name"]
            for s in sizes
            if s["size_decimal_if_parsed_as_int"] is None
            or s["size_decimal_if_hex"] != s["size_decimal_if_parsed_as_int"]
        ],
    }


def compare_with_nm(census_result: ExportCensus, nm_output: Iterable[str]) -> dict[str, Any]:
    """Cross-check a census against ``nm -D`` output (one truth, two tools)."""
    nm_names: set[str] = set()
    lines = 0
    for line in nm_output:
        stripped = line.strip()
        if not stripped or stripped.endswith(":"):
            continue
        lines += 1
        parts = stripped.split()
        if len(parts) >= 3:
            nm_names.add(parts[-1])
    ours = set(census_result.names)
    return {
        "nm_lines": lines,
        "census_nm_lines": census_result.count_nm_lines,
        "only_in_nm": sorted(nm_names - ours),
        "only_in_census": sorted(ours - nm_names),
        "agrees": nm_names == ours,
    }
