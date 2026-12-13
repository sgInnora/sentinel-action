"""Find key-shaped literals in Unity IL2CPP metadata, and never print them in full.

dxvip lesson: the eight AES-128 frame keys were plain C# string literals sitting in the IL2CPP string
pool — no native reversing needed, just the right grep. That is the highest-value first move on a Unity
target, and it is also uniquely easy to get wrong in a report: a tool that dumps the keys into a log has
leaked them to every log collector in the pipeline.

So `find_key_candidates` returns shape, offset-bearing context and a masked preview; the raw literal is
available to a caller that explicitly asks for it (``reveal=True``) and is never logged here.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any, Sequence

from src.core.logging import get_logger


logger = get_logger(__name__)


METADATA_MAGIC = 0xFAB11BAF
# Most keys shipped as literals are one of these shapes. Length alone is weak evidence, so every hit
# also needs the alphabet to match (hex vs base64 vs printable) before it is reported.
HEX_32 = re.compile(r"^[0-9a-fA-F]{32}$")
HEX_64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEX_16 = re.compile(r"^[0-9a-fA-F]{16}$")
B64_24 = re.compile(r"^[A-Za-z0-9+/]{22}==$")  # 16 bytes, base64
B64_44 = re.compile(r"^[A-Za-z0-9+/]{43}=$")  # 32 bytes, base64
ASCII_16 = re.compile(r"^[\x21-\x7e]{16}$")
ASCII_32 = re.compile(r"^[\x21-\x7e]{32}$")
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{4,512}")
_KEY_HINT = re.compile(r"(?i)(key|aes|secret|token|iv|salt|hmac|sign)")


@dataclass
class KeyCandidate:
    """A literal that looks like a key. `preview` is always safe to log."""

    kind: str
    length: int
    preview: str
    offset: int
    hint: str = ""
    value: str = field(default="", repr=False)

    def to_dict(self, *, reveal: bool = False) -> dict[str, Any]:
        payload = {
            "kind": self.kind,
            "length": self.length,
            "preview": self.preview,
            "offset": self.offset,
            "hint": self.hint,
        }
        if reveal:
            payload["value"] = self.value
        return payload


def mask(value: str, *, keep: int = 4) -> str:
    """Keep a few characters so a human can match it, drop the rest so a log cannot leak it."""
    if len(value) <= keep * 2:
        return value[:keep] + "*" * max(len(value) - keep, 0)
    return f"{value[:keep]}{'*' * (len(value) - keep * 2)}{value[-keep:]}"


def metadata_header(data: bytes) -> dict[str, Any]:
    """Read the IL2CPP metadata header. A wrong magic means the file is encrypted or truncated."""
    if len(data) < 8:
        return {"magic_ok": False, "reason": "file too small to hold a metadata header"}
    magic, version = struct.unpack_from("<Ii", data, 0)
    header = {
        "magic_ok": magic == METADATA_MAGIC,
        "magic": hex(magic),
        "version": version,
        "file_size": len(data),
    }
    if not header["magic_ok"]:
        header["reason"] = (
            "magic mismatch (expected 0xfab11baf): metadata is encrypted, or this is not "
            "global-metadata.dat — do not parse it as if it were"
        )
    return header


def extract_literals(data: bytes, *, limit: int = 5000) -> list[tuple[int, str]]:
    """Printable runs from the metadata blob, with their offsets.

    Deliberately not a strict string-literal table parse: the table layout is version-specific, and the
    literals are stored as one contiguous UTF-8 data blob anyway. A run scan finds the same strings on
    every version and cannot silently produce an empty list because a struct field moved.
    """
    out: list[tuple[int, str]] = []
    for match in PRINTABLE_RUN.finditer(data):
        if len(out) >= limit:
            break
        try:
            text = match.group().decode("ascii")
        except UnicodeDecodeError as exc:  # pragma: no cover - ASCII class cannot fail
            logger.debug("il2cpp_literal_not_ascii", error=str(exc))
            continue
        if text.strip():
            out.append((match.start(), text))
    return out


def _classify(text: str) -> str | None:
    if HEX_64.match(text):
        return "hex_32_bytes"
    if HEX_32.match(text):
        return "hex_16_bytes"
    if HEX_16.match(text):
        return "hex_8_bytes"
    if B64_44.match(text):
        return "base64_32_bytes"
    if B64_24.match(text):
        return "base64_16_bytes"
    if ASCII_32.match(text) and not text.isalpha():
        return "ascii_32"
    if ASCII_16.match(text) and not text.isalpha():
        return "ascii_16"
    return None


def find_key_candidates(
    literals: Sequence[tuple[int, str]], *, limit: int = 200
) -> list[KeyCandidate]:
    """Classify literals by key shape; `hint` records nearby key-ish text when there is any."""
    candidates: list[KeyCandidate] = []
    for index, (offset, text) in enumerate(literals):
        kind = _classify(text)
        if kind is None:
            continue
        context = " ".join(t for _, t in literals[max(0, index - 3) : index])
        hint_match = _KEY_HINT.search(context + " " + text)
        candidates.append(
            KeyCandidate(
                kind=kind,
                length=len(text),
                preview=mask(text),
                offset=offset,
                hint=hint_match.group(0).lower() if hint_match else "",
                value=text,
            )
        )
        if len(candidates) >= limit:
            break
    return candidates


def scan_metadata(data: bytes, *, reveal: bool = False, limit: int = 200) -> dict[str, Any]:
    """Header + literal count + key candidates for one global-metadata.dat blob."""
    header = metadata_header(data)
    literals = extract_literals(data)
    candidates = find_key_candidates(literals, limit=limit)
    # Literals that mention keys are useful even when their shape is not a recognised key form: they are
    # where the derivation lives (e.g. a password fed to PBKDF2).
    hinted = [
        {"offset": offset, "preview": mask(text), "value": text if reveal else None}
        for offset, text in literals
        if _KEY_HINT.search(text) and _classify(text) is None
    ][:50]
    return {
        "header": header,
        "literal_count": len(literals),
        "key_candidates": [c.to_dict(reveal=reveal) for c in candidates],
        "key_candidate_count": len(candidates),
        "key_hinted_literals": hinted,
        "revelled": reveal,
    }
