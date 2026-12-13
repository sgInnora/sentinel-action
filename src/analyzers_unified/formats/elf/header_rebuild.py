"""Reassemble an ELF header for a payload whose header was wiped at runtime.

Some packers zero the ELF header of the code they map (seen in the wild: the first four bytes replaced
with `7f b2 b3 0f`, `e_phoff`/`e_phnum` gone) while the payload body — and often its `.dynamic`, which
is located by the linker rather than by the header — survives. Without a header, `readelf` and
`objdump` refuse the file, so a dump cannot be diffed or disassembled even though the code is right
there.

The approach here is the one an analyst actually uses: take a **donor** header (the same library built
unpacked, or a same-ABI stub), keep its program-header table, and shift/clamp the segment ranges onto
the dump. Nothing is invented: every field either comes from the donor, from the caller, or is clamped
to the data that exists, and every adjustment is reported.

Deliberate limits:

* Section headers are **not** synthesized. Program headers are enough for loading and for
  `readelf -l/-d`; a dump without section headers is honest about not having a build-time layout.
* Offsets are only shifted by a single base delta. A payload whose segments were *reordered* by the
  packer needs a per-segment mapping, which is out of scope here and must be done by hand.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from typing import Any


ELF_MAGIC = b"\x7fELF"
EHDR_SIZE_64 = 64
PHDR_SIZE_64 = 56
# Seen replacing the magic in packed payloads: `7f b2 b3 0f` keeps the leading 0x7f byte so naive
# "starts with 0x7f" heuristics still pass.
_WIPED_MAGIC_SAMPLES = (b"\x7f\xb2\xb3\x0f", b"\x00\x00\x00\x00", b"\x7fELF\x00\x00")


class ElfRebuildError(RuntimeError):
    """Raised when a payload cannot be reassembled from the given donor."""


@dataclass
class HeaderRebuild:
    """A reassembled image plus the record of what was adjusted."""

    image: bytes
    entry: int
    machine: int
    elf_type: int
    segments: list[dict[str, int]] = field(default_factory=list)
    adjustments: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "size": len(self.image),
            "entry": f"0x{self.entry:x}",
            "machine": f"0x{self.machine:x}",
            "type": self.elf_type,
            "segment_count": len(self.segments),
            "segments": self.segments,
            "adjustments": self.adjustments,
            "notes": self.notes,
            "sections_recovered": 0,
        }


def looks_like_wiped_elf(data: bytes) -> dict[str, Any]:
    """Say whether a payload looks like an ELF with its header removed, and why."""
    verdict: dict[str, Any] = {
        "wiped": False,
        "reason": "",
        "first_bytes": data[:8].hex() if data else "",
        "size": len(data),
    }
    if not data:
        verdict["reason"] = "empty payload"
        return verdict
    if data[:4] == ELF_MAGIC:
        verdict["reason"] = "header intact (starts with \\x7fELF)"
        return verdict
    for sample in _WIPED_MAGIC_SAMPLES:
        if data.startswith(sample):
            verdict["wiped"] = True
            verdict["reason"] = f"header replaced by {sample.hex()}"
            return verdict
    # A payload that decodes as arm64/x86 code near the start is weak evidence, not proof.
    verdict["reason"] = "does not start with \\x7fELF"
    return verdict


def _read_program_headers(donor: bytes) -> tuple[int, list[dict[str, int]]]:
    if donor[:4] != ELF_MAGIC:
        raise ElfRebuildError("donor is not an ELF file")
    if donor[4] != 2:
        raise ElfRebuildError(f"donor is ELF class {donor[4]}, only 64-bit is supported")
    if donor[5] != 1:
        raise ElfRebuildError("donor is big-endian; only little-endian is supported")
    (e_phoff,) = struct.unpack_from("<Q", donor, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", donor, 0x36)
    if e_phentsize != PHDR_SIZE_64:
        raise ElfRebuildError(f"unexpected program header size {e_phentsize}")
    segments: list[dict[str, int]] = []
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        if offset + PHDR_SIZE_64 > len(donor):
            raise ElfRebuildError("donor program header table is truncated")
        p_type, p_flags = struct.unpack_from("<II", donor, offset)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<QQQQQQ", donor, offset + 8
        )
        segments.append(
            {
                "type": p_type,
                "flags": p_flags,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "paddr": p_paddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "align": p_align,
            }
        )
    return struct.unpack_from("<Q", donor, 0x18)[0], segments


def rebuild_from_donor(
    payload: bytes,
    donor: bytes,
    *,
    base_address: int | None = None,
    entry: int | None = None,
) -> HeaderRebuild:
    """Attach the donor's program-header table to `payload`, shifted onto it.

    `base_address` is where the payload was mapped. When omitted, the donor's first `PT_LOAD`
    virtual address is reused, i.e. the payload is assumed to be an exact image starting at offset 0.
    """
    donor_entry, segments = _read_program_headers(donor)
    if not payload:
        raise ElfRebuildError("payload is empty")

    loads = [segment for segment in segments if segment["type"] == 1]
    if not loads:
        raise ElfRebuildError("donor has no PT_LOAD segment to anchor the payload")
    donor_base = min(segment["vaddr"] - segment["offset"] for segment in loads)
    base = donor_base if base_address is None else base_address
    delta = base - donor_base

    phoff = EHDR_SIZE_64
    header = bytearray(EHDR_SIZE_64 + PHDR_SIZE_64 * len(segments))
    header[0:4] = ELF_MAGIC
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # little-endian
    header[6] = 1  # version
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        header,
        0x10,
        3,  # ET_DYN
        struct.unpack_from("<H", donor, 0x12)[0],  # e_machine from the donor
        1,
        donor_entry + delta if entry is None else entry,
        phoff,
        0,  # e_shoff: no section headers, see the module docstring
        0,
        EHDR_SIZE_64,
        PHDR_SIZE_64,
        len(segments),
        64,  # e_shentsize kept valid even though e_shnum is 0
        0,
        0,
    )

    adjustments: list[str] = []
    written: list[dict[str, int]] = []
    for index, segment in enumerate(segments):
        offset = segment["offset"]
        filesz = segment["filesz"]
        if offset >= len(payload):
            # Segment lives outside the dump: keep the metadata but point at nothing.
            adjustments.append(
                f"segment {index} (type {segment['type']}) offset 0x{offset:x} is past the payload; "
                "filesz set to 0"
            )
            offset, filesz = 0, 0
        elif offset + filesz > len(payload):
            clipped = len(payload) - offset
            adjustments.append(
                f"segment {index} (type {segment['type']}) filesz 0x{filesz:x} clipped to 0x{clipped:x}"
            )
            filesz = clipped
        struct.pack_into(
            "<IIQQQQQQ",
            header,
            phoff + index * PHDR_SIZE_64,
            segment["type"],
            segment["flags"],
            offset,
            segment["vaddr"] + delta if segment["type"] == 1 else segment["vaddr"],
            segment["paddr"] + delta if segment["type"] == 1 else segment["paddr"],
            filesz,
            segment["memsz"] if segment["type"] != 1 else max(segment["memsz"], filesz),
            segment["align"],
        )
        written.append(
            {
                "type": segment["type"],
                "offset": offset,
                "vaddr": segment["vaddr"] + delta if segment["type"] == 1 else segment["vaddr"],
                "filesz": filesz,
                "memsz": segment["memsz"],
            }
        )

    if delta:
        adjustments.append(f"all PT_LOAD addresses shifted by {delta:+#x} to base 0x{base:x}")

    notes = [
        "section headers are not reconstructed; readelf -S will report none",
        "if the packer reordered segments, per-segment remapping is required by hand",
    ]
    if not any(segment["type"] == 2 for segment in segments):
        notes.append("donor has no PT_DYNAMIC: imports/relocations will not be visible")

    return HeaderRebuild(
        image=bytes(header) + payload,
        entry=struct.unpack_from("<Q", header, 0x18)[0],
        machine=struct.unpack_from("<H", header, 0x12)[0],
        elf_type=3,
        segments=written,
        adjustments=adjustments,
        notes=notes,
    )


def verify_rebuild(image: bytes) -> dict[str, Any]:
    """Re-parse the reassembled image; report what the tooling will actually see."""
    report: dict[str, Any] = {
        "parsed": False,
        "magic_ok": image[:4] == ELF_MAGIC,
        "segments": 0,
        "dynamic_present": False,
        "problems": [],
    }
    if not report["magic_ok"]:
        report["problems"].append("magic bytes are not \\x7fELF")
        return report
    try:
        from elftools.common.exceptions import ELFError
        from elftools.elf.elffile import ELFFile

        parse_errors: tuple[type[BaseException], ...] = (ELFError, OSError, ValueError, KeyError)
    except ImportError:  # pragma: no cover - pyelftools is a declared dependency
        report["problems"].append("pyelftools not installed; cannot verify")
        return report
    try:
        with ELFFile(stream=io.BytesIO(image)) as elf:
            report["parsed"] = True
            report["machine"] = elf["e_machine"]
            report["type"] = elf["e_type"]
            report["entry"] = f"0x{elf['e_entry']:x}"
            report["segments"] = elf.num_segments()
            program_headers = list(elf.iter_segments())
            # `.dynamic` is a section and a reassembled image has no section table; the program
            # header is what the loader actually uses, so either one satisfies "dynamic present".
            report["dynamic_present"] = elf.get_section_by_name(".dynamic") is not None or any(
                p["p_type"] == "PT_DYNAMIC" for p in program_headers
            )
            report["pt_dynamic"] = any(p["p_type"] == "PT_DYNAMIC" for p in program_headers)
            report["pt_load"] = sum(1 for p in program_headers if p["p_type"] == "PT_LOAD")
            report["sections"] = elf.num_sections()
    except parse_errors as exc:
        report["problems"].append(f"{type(exc).__name__}: {exc}")
    return report
