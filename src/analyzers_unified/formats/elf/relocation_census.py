"""Explain data tables that are all zeros in the file and full in memory.

dxvip's libyunceng.so has a JNI `RegisterNatives` table that is entirely zeros on disk and is filled from
78 RELA records at load time. Reading the file and concluding "no native methods registered" is wrong, and
the mistake is expensive because it closes the investigation in the wrong direction. This module answers
the question directly: how many slots are written by the loader, and which relocations do it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from src.core.logging import get_logger


logger = get_logger(__name__)


# Names the loader resolves from a symbol; RELATIVE just carries an addend. Anything else is left to the
# dynamic linker or to LD_PRELOAD/IFUNC machinery, which we do not try to classify.
SYMBOL_BASED_TYPES = frozenset({6, 7, 2})  # GLOB_DAT, JUMP_SLOT, (aarch64) JUMP_SLOT
RELATIVE_TYPES = frozenset({8, 1027})  # R_*_RELATIVE on x86-64 and aarch64
PROBE_BYTES = 8


@dataclass
class RelocationCensus:
    """What the loader writes into a binary at load time, and what the file shows before that."""

    total: int = 0
    by_section: dict[str, int] = field(default_factory=dict)
    by_type: dict[str, int] = field(default_factory=dict)
    filled_slots: int = 0  # relocations applied by the loader (all of them, in practice)
    zero_slots_before_load: int = 0  # of those, slots that read as zero in the file
    targets: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_relocations": self.total,
            "by_section": self.by_section,
            "by_type": self.by_type,
            "filled_slots": self.filled_slots,
            "zero_slots_before_load": self.zero_slots_before_load,
            "targets": self.targets,
            "notes": self.notes,
        }


def _type_name(reloc_type: int) -> str:
    if reloc_type in RELATIVE_TYPES:
        return "RELATIVE"
    if reloc_type == 7:
        return "JUMP_SLOT"
    if reloc_type == 6:
        return "GLOB_DAT"
    return f"TYPE_{reloc_type}"


def _slot_bytes(elf: ELFFile) -> bytes:
    """Whole file, so a relocation target can be read without a second open."""
    stream = elf.stream
    position = stream.tell()
    stream.seek(0)
    try:
        return stream.read()
    finally:
        stream.seek(position)


def _address_to_offset(elf: ELFFile, address: int) -> int | None:
    """Map a virtual address to a file offset through PT_LOAD; None means 'not a file-backed address'.

    r_offset is an address, not a file position — reading blob[address] silently looks at the wrong bytes,
    which is the same class of mistake as reading readelf's hex Size as decimal.
    """
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD":
            continue
        start = segment["p_vaddr"]
        if start <= address < start + segment["p_filesz"]:
            return address - start + segment["p_offset"]
    return None


def _slot_is_zero(blob: bytes, elf: ELFFile, address: int, size: int = PROBE_BYTES) -> bool | None:
    """Is the on-disk slot zero? None when the address is not file-backed (e.g. .bss)."""
    offset = _address_to_offset(elf, address)
    if offset is None or offset < 0 or offset + size > len(blob):
        return None
    return blob[offset : offset + size] == b"\x00" * size


def _referenced_symbol(name: str, elf: ELFFile, symbol_index: int) -> str:
    dynsym = elf.get_section_by_name(".dynsym")
    if dynsym is None or symbol_index == 0:
        return ""
    try:
        symbol = dynsym.get_symbol(symbol_index)
    except (IndexError, AttributeError) as exc:  # pragma: no cover - malformed symbol index
        logger.debug(
            "relocation_symbol_unreadable", section=name, index=symbol_index, error=str(exc)
        )
        return ""
    return symbol.name or ""


def _count_undefined(elf: Any) -> int:
    """有多少动态符号的 st_shndx == SHN_UNDEF（需要重定位才能解析）。"""
    try:
        dynsym = elf.get_section_by_name(".dynsym")
    except (AttributeError, OSError, ValueError):  # pragma: no cover - 结构异常交给调用方
        return 0
    if dynsym is None:
        return 0
    count = 0
    for symbol in dynsym.iter_symbols():
        if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name:
            count += 1
    return count


def census(path: str, *, keep_targets: int = 200) -> RelocationCensus:
    """Summarise load-time writes for one ELF, including slots that are zero in the file."""
    result = RelocationCensus()
    try:
        with open(path, "rb") as handle:
            elf = ELFFile(handle)
            blob = _slot_bytes(elf)
            sections = [
                section
                for section in elf.iter_sections()
                if section["sh_type"] in ("SHT_RELA", "SHT_REL")
            ]
            if not sections:
                # 真实样本反例：加固包的 libnesec.so 有 54 个未定义动态符号却一条重定位都没有。
                # 未定义符号必须有重定位才能解析，所以「没有 RELA」在磁盘上不是「什么都没填」，
                # 而是——这张表被壳移走或抹掉了。不能在这里下「文件视图就是真相」的结论。
                undefined = _count_undefined(elf)
                if undefined:
                    result.notes.append(
                        f"{undefined} undefined dynamic symbol(s) but no RELA/REL sections: "
                        "those symbols cannot resolve without relocations, so the relocation "
                        "table is missing or obfuscated here — do not trust the file view, "
                        "dump the loaded image instead"
                    )
                else:
                    result.notes.append(
                        "no RELA/REL sections: nothing is filled at load time, so the file view is the truth"
                    )
                return result
            for section in sections:
                count = section.num_relocations()
                result.by_section[section.name] = count
                result.total += count
                for reloc in section.iter_relocations():
                    address = reloc["r_offset"]
                    reloc_type = reloc["r_info_type"]
                    type_name = _type_name(reloc_type)
                    result.by_type[type_name] = result.by_type.get(type_name, 0) + 1
                    # Every relocation is applied by the loader before user code runs; the interesting
                    # split is how many of those slots read as zero in the file.
                    result.filled_slots += 1
                    zero = _slot_is_zero(blob, elf, address)
                    if zero:
                        result.zero_slots_before_load += 1
                    if len(result.targets) < keep_targets:
                        result.targets.append(
                            {
                                "section": section.name,
                                "offset": hex(address),
                                "type": type_name,
                                "symbol": _referenced_symbol(
                                    section.name, elf, reloc["r_info_sym"]
                                ),
                                "zero_on_disk": zero,
                                "addend": (
                                    reloc["r_addend"] if "r_addend" in reloc.entry.keys() else None
                                ),
                            }
                        )
    except (OSError, ValueError, ELFError) as exc:
        result.notes.append(f"not a readable ELF: {exc}")
        return result

    if result.filled_slots:
        result.notes.append(
            f"{result.filled_slots} slot(s) are written by the loader before user code runs "
            f"({result.zero_slots_before_load} of them read as zero on disk): reading the file alone "
            "under-reports tables such as JNI RegisterNatives or vtable entries"
        )
    return result


def targets_for_address(census_result: RelocationCensus, address: int) -> list[dict[str, Any]]:
    """Relocations that write into one address — the question 'why is this table empty on disk?'."""
    wanted = hex(address)
    return [target for target in census_result.targets if target["offset"] == wanted]


def summarise_lines(census_result: RelocationCensus) -> Iterable[str]:
    """Human-readable lines, for logs and reports; counts first, samples second."""
    yield f"relocations: {census_result.total} total, {census_result.filled_slots} filled by loader"
    yield f"zero-on-disk slots: {census_result.zero_slots_before_load}"
    for name, count in sorted(census_result.by_section.items()):
        yield f"  {name}: {count}"
    for name, count in sorted(census_result.by_type.items()):
        yield f"  {name}: {count}"
    for note in census_result.notes:
        yield f"note: {note}"
