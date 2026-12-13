"""Protection-stack analysis: name the layers an APK actually carries, and decrypt what they hide.

Motivation (dxvip engagement, 2026-11-24): the platform could detect seven legacy Chinese packers and
nothing else, while that target carried three layers nobody named — NetEase Yidun 7.6.2 (30 shell
classes, no business dex), Talsec FreeRASP (4 native libs, 8 detectors) and Aliyun yunceng (26 JNI
methods). A report that says "no known packer" about that APK is wrong in a way that matters.

Two rules this module follows:

1. **Evidence, not scores alone.** Every finding carries the class/library/asset/string that matched, so
   a reader can re-check the claim instead of trusting a confidence number.
2. **Say what the layer does, not just that it exists.** `mechanism` and `next_step` come from the
   engagement's verified notes: Yidun decrypts strings with Base64 XOR "NetEase" and keeps the business
   dex in memory (Java layer, not native); FreeRASP's SHA1 integrity check fails open; yunceng fills its
   JNI table from 78 RELA records at load time. That is what tells an operator what to try next.
"""

from __future__ import annotations

import base64
import binascii
import enum
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from src.core.logging import get_logger


logger = get_logger(__name__)


class ProtectionLayer(enum.StrEnum):
    """Where in the stack a protection lives — they need different evidence to prove."""

    PACKER = "packer"
    RASP = "rasp"
    CLOUD_SDK = "cloud_sdk"
    RUNTIME = "runtime"
    OBFUSCATOR = "obfuscator"


YIDUN_XOR_KEY = b"NetEase"  # byte[]{78,101,116,101,97,115,101}, verified in a/auu/a.c()


def decrypt_yidun_string(value: str) -> str | None:
    """NetEase Yidun shell string: ``UTF8(XOR(Base64Decode(s), "NetEase" repeating))``.

    Returns None when the input is not such a string. Three of the 372 const-strings in the engagement
    were deliberately plain literals ("utf-8", "aes error"); those contain characters that are not valid
    Base64, which is exactly why this returns None instead of inventing an answer.
    """
    if not value or len(value) < 4:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        # Expected for the shell's three plain literals: say so instead of swallowing it.
        logger.debug("yidun_string_not_base64", value=value[:32], error=str(exc))
        return None
    if not raw:
        return None
    decoded = bytes(
        byte ^ YIDUN_XOR_KEY[index % len(YIDUN_XOR_KEY)] for index, byte in enumerate(raw)
    )
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError as exc:
        logger.debug("yidun_string_not_utf8", value=value[:32], error=str(exc))
        return None
    return text if text and text.isprintable() else None


def encrypt_yidun_string(text: str) -> str:
    """Inverse of :func:`decrypt_yidun_string`; used by tests and by fixtures."""
    raw = bytes(
        byte ^ YIDUN_XOR_KEY[index % len(YIDUN_XOR_KEY)]
        for index, byte in enumerate(text.encode("utf-8"))
    )
    return base64.b64encode(raw).decode("ascii")


_BASE64_TOKEN = re.compile(rb"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")
# A decrypted shell string is worth keeping only if it reads like one: printable, mostly ASCII, and not
# a run of random base64 that happened to decode. Shell constants are class names, message texts, paths.
_PLAUSIBLE = re.compile(r"^[\x20-\x7e]{4,200}$")


def decrypt_yidun_strings(values: Iterable[str]) -> dict[str, str]:
    """Decrypt a batch, keeping only plausible results. Order is preserved."""
    out: dict[str, str] = {}
    for value in values:
        text = decrypt_yidun_string(value)
        if text and _PLAUSIBLE.match(text):
            out[value] = text
    return out


_STRING_RUN = re.compile(rb"[\x20-\x7e]{6,}")


def collect_dex_strings(raw: bytes, *, limit: int = 20000) -> list[str]:
    """Printable ASCII runs from DEX bytes.

    This is a superset probe, not a parser: DEX stores strings as length-prefixed UTF-8, so every class
    name, asset path and message appears here as a printable run. Over-collection is fine — the markers
    are anchored regexes, and a class name that is not there simply cannot match.
    """
    out: list[str] = []
    seen: set[str] = set()
    for match in _STRING_RUN.finditer(raw):
        if len(out) >= limit:
            break
        try:
            text = match.group().decode("ascii")
        except UnicodeDecodeError as exc:  # pragma: no cover - ASCII class cannot fail
            logger.debug("dex_string_not_ascii", error=str(exc))
            continue
        if text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


def collect_dex_const_strings(raw: bytes, *, limit: int = 20000) -> list[str]:
    """Pull base64-looking constants out of DEX bytes.

    The engagement found all 372 encrypted constants by walking ``const-string`` in the decompiled shell
    classes. Here we trade exactness for not needing a decompiler: DEX keeps string data as length-prefixed
    UTF-8, so a scan over the buffer with a base64 shape filter finds the same constants. Anything that is
    not a Yidun string simply fails to decrypt, so over-collection is harmless.
    """
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _BASE64_TOKEN.finditer(raw):
        if len(tokens) >= limit:
            break
        try:
            token = match.group().decode("ascii")
        except UnicodeDecodeError as exc:  # pragma: no cover - ASCII class cannot fail
            logger.debug("dex_token_not_ascii", error=str(exc))
            continue
        if token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return tokens


@dataclass(frozen=True)
class Marker:
    """One piece of evidence for a signature."""

    kind: str  # class | lib | asset | string
    pattern: str
    weight: float = 1.0


@dataclass(frozen=True)
class VendorSignature:
    """A named protection layer plus what it does and how to prove it."""

    id: str
    vendor: str
    layer: ProtectionLayer
    markers: tuple[Marker, ...]
    min_score: float
    mechanism: str
    next_step: str


SIGNATURES: tuple[VendorSignature, ...] = (
    VendorSignature(
        id="netease_yidun",
        vendor="NetEase Yidun (易盾)",
        layer=ProtectionLayer.PACKER,
        markers=(
            Marker("class", r"com[./]netease[./]nis[./]wrapper[./]"),
            Marker("class", r"com[./]netease[./]nis[./]nisbridge[./]"),
            Marker("class", r"(^|/)a[./]auu[./]a($|;)"),
            Marker("lib", r"(^|/)libnesec.*\.so$", 1.5),
            Marker("lib", r"(^|/)libclib\.so$", 1.5),
            Marker("string", r"netease", 0.5),
        ),
        min_score=2.0,
        mechanism=(
            "Java layer holds ~30 shell classes and no business dex; strings are "
            'UTF8(XOR(Base64Decode(s), "NetEase")); the real dex is decrypted in memory with its magic '
            "overwritten and is not loadable by ART even after rebuild, so treat it as static-only evidence. "
            "libnesec is anti-debug with obfuscated exports; libclib carries an OpenSSL build."
        ),
        next_step=(
            "Decrypt the shell const-strings first (analyze_protection_stack does this), then dump the "
            "in-memory dex on a device: the payload is plaintext at a fixed offset with full map tables."
        ),
    ),
    VendorSignature(
        id="talsec_freerasp",
        vendor="Talsec FreeRASP",
        layer=ProtectionLayer.RASP,
        markers=(
            Marker("class", r"dev[./]flutter[./]pigeon[./]freerasp[./]"),
            Marker("class", r"com[./]aheaditec[./]talsec_security[./]"),
            Marker("class", r"com[./]aheaditec[./]freerasp[./]"),
            Marker("lib", r"(^|/)libsecurity\.so$", 1.5),
            Marker("lib", r"(^|/)libtmlib\.so$", 1.5),
            Marker("lib", r"(^|/)libpbkdf2_native\.so$", 1.5),
            Marker("asset", r"^assets/talsec/", 1.5),
        ),
        min_score=2.0,
        mechanism=(
            "Runtime self-protection across root/emulator/debug/hook/tamper/malware/certificate checks. "
            "Four native libraries split the work; the tamper check is a SHA1 over classes and several "
            "detectors fail open rather than blocking, so a clean run does not prove the app trusts you."
        ),
        next_step=(
            "Hook the pigeon API to see which detector fires, and check whether the tamper callback is "
            "wired to anything: silent fail-open means bypass is not needed, only observation."
        ),
    ),
    VendorSignature(
        id="aliyun_yunceng",
        vendor="Aliyun Security YunCeng (阿里云云层)",
        layer=ProtectionLayer.CLOUD_SDK,
        markers=(
            Marker("lib", r"(^|/)libyunceng\.so$", 2.0),
            Marker("string", r"yunceng", 1.0),
            Marker("class", r"com[./]aliyun[./]security[./]", 1.0),
        ),
        min_score=1.5,
        mechanism=(
            "RegisterNatives installs roughly ten tables (26 methods): signature MD5 comparison, hook "
            "checks, a native UUID built from srand(sec*13+usec*17), and UDP traceroute. On disk the JNI "
            "table is all zeros and gets filled by RELA records at load time, so a static read of the "
            "table says nothing."
        ),
        next_step=(
            "Dump the loaded library before calling it: the filled table and the current native symbols "
            "only exist in the mapped image. Compare the app signature there to learn what it trusts."
        ),
    ),
    VendorSignature(
        id="unity_il2cpp",
        vendor="Unity IL2CPP",
        layer=ProtectionLayer.RUNTIME,
        markers=(
            Marker("lib", r"(^|/)libil2cpp\.so$", 2.0),
            Marker("lib", r"(^|/)libunity\.so$", 1.0),
            Marker("lib", r"(^|/)libmain\.so$", 1.0),
            Marker("asset", r"global-metadata\.dat$", 2.0),
        ),
        min_score=2.0,
        mechanism=(
            "Managed code is compiled to C++ and shipped as libil2cpp; C# string literals survive in the "
            "metadata string pool, which is where hardcoded keys live (the engagement recovered eight "
            "AES-128 frame keys as plain literals)."
        ),
        next_step=(
            "Run the il2cpp string-literal extractor over global-metadata.dat and grep for key-shaped "
            "literals before attempting any code lifting."
        ),
    ),
    VendorSignature(
        id="xlua_hotfix",
        vendor="xLua / LuaJIT hotfix",
        layer=ProtectionLayer.RUNTIME,
        markers=(
            Marker("lib", r"(^|/)libxlua\.so$"),
            Marker("lib", r"(^|/)libluajit\.so$"),
            Marker("asset", r"\.lua(\.bytes)?$"),
            Marker("asset", r"(^|/)lua/", 0.5),
        ),
        min_score=1.5,
        mechanism=(
            "Game logic ships as Lua bytecode in assets and is decrypted at load; both the bytecode and the "
            "loader are in the APK, so source recovery is an offline key question, not a device question."
        ),
        next_step="Find the loader's key derivation, then batch-decrypt the bundled Lua blobs offline.",
    ),
    VendorSignature(
        id="flutter_dart",
        vendor="Flutter (Dart AOT)",
        layer=ProtectionLayer.RUNTIME,
        markers=(
            Marker("lib", r"(^|/)libflutter\.so$", 2.0),
            Marker("lib", r"(^|/)libapp\.so$", 1.5),
            Marker("asset", r"^assets/flutter_assets/", 1.0),
        ),
        min_score=1.5,
        mechanism=(
            "Business logic is AOT-compiled into libapp.so with a snapshot; symbol names survive in the "
            "snapshot and Dart object layout is recoverable with dedicated tooling."
        ),
        next_step="Run the Dart snapshot analyzer (blutter-class tooling), not a Java decompiler.",
    ),
)


@dataclass
class ProtectionFinding:
    """One detected layer, with the evidence that produced it."""

    signature_id: str
    vendor: str
    layer: str
    score: float
    confidence: float
    matched: dict[str, list[str]] = field(default_factory=dict)
    mechanism: str = ""
    next_step: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "signature_id": self.signature_id,
            "vendor": self.vendor,
            "layer": self.layer,
            "score": round(self.score, 2),
            "confidence": round(self.confidence, 3),
            "matched": self.matched,
            "mechanism": self.mechanism,
            "next_step": self.next_step,
        }


@dataclass
class ProtectionSample:
    """What an APK exposes to a static scan, already extracted."""

    classes: Sequence[str] = ()
    libs: Sequence[str] = ()
    assets: Sequence[str] = ()
    dex_blobs: Sequence[bytes] = ()


def sample_from_apk(apk_path: str | Path, *, read_dex: bool = True) -> ProtectionSample:
    """Collect classes/libs/assets/dex bytes from an APK without aapt or an Android toolchain.

    Classes come from the dex string pool rather than from decoded descriptors: the engagement's packer
    markers ("com.netease.nis.wrapper", the pigeon API) appear there as plain strings, and this keeps the
    probe dependency-free so it runs in CI.
    """
    path = Path(apk_path)
    libs: list[str] = []
    assets: list[str] = []
    dex_blobs: list[bytes] = []
    classes: set[str] = set()
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename
            if name.startswith("lib/"):
                libs.append(name)
            elif name.startswith("assets/"):
                assets.append(name)
            elif read_dex and re.match(r"^classes\d*\.dex$", name):
                dex_blobs.append(archive.read(name))
    for blob in dex_blobs:
        # Plain pool strings (class names, descriptors, paths) ...
        classes.update(collect_dex_strings(blob))
        # ... plus anything the shell encrypted with its Base64 XOR "NetEase" transform.
        classes.update(
            text for text in decrypt_yidun_strings(collect_dex_const_strings(blob)).values()
        )
    return ProtectionSample(
        classes=sorted(classes),
        libs=sorted(libs),
        assets=sorted(assets),
        dex_blobs=list(dex_blobs),
    )


def _match(
    sample: ProtectionSample, signature: VendorSignature
) -> tuple[float, dict[str, list[str]]]:
    pools: dict[str, Sequence[str]] = {
        "class": sample.classes,
        "lib": sample.libs,
        "asset": sample.assets,
        # Strings are matched against everything searchable; a lib name is a string too.
        "string": tuple(sample.classes) + tuple(sample.libs) + tuple(sample.assets),
    }
    score = 0.0
    matched: dict[str, list[str]] = {}
    for marker in signature.markers:
        regex = re.compile(marker.pattern, re.IGNORECASE)
        hits = [item for item in pools[marker.kind] if regex.search(item)]
        if not hits:
            continue
        score += marker.weight
        bucket = matched.setdefault(marker.kind, [])
        for hit in hits:
            if hit not in bucket:
                bucket.append(hit)
    return score, matched


def analyze(sample: ProtectionSample) -> dict[str, Any]:
    """Detect every signature the sample satisfies, strongest first."""
    findings: list[ProtectionFinding] = []
    total_markers = 0
    for signature in SIGNATURES:
        total_markers += len(signature.markers)
        score, matched = _match(sample, signature)
        if score < signature.min_score:
            continue
        coverage = len(matched) / max(
            len({m.kind for m in signature.markers if m.kind in matched}), 1
        )
        findings.append(
            ProtectionFinding(
                signature_id=signature.id,
                vendor=signature.vendor,
                layer=str(signature.layer),
                score=score,
                confidence=min(1.0, score / max(signature.min_score * 2, 1.0))
                * min(1.0, 0.5 + 0.5 * coverage),
                matched=matched,
                mechanism=signature.mechanism,
                next_step=signature.next_step,
            )
        )
    findings.sort(key=lambda f: (f.score, f.layer), reverse=True)
    layers = sorted({finding.layer for finding in findings})
    return {
        "is_protected": bool(findings),
        "layers": layers,
        "layer_count": len(layers),
        "findings": [finding.to_dict() for finding in findings],
        "signatures_evaluated": len(SIGNATURES),
        "markers_evaluated": total_markers,
    }


def scan_dex_const_strings(raw: bytes, *, limit: int = 20000) -> dict[str, Any]:
    """Same scan as `collect_dex_const_strings`, but says whether the cap was hit.

    在真实样本上（390MB 加固 APK）这个扫描会瞬间吃满 20000 的上限：原始字节里 base64 形状的片段
    远多于实际的壳常量。只报 ``candidates: 20000`` 会让人以为「这个 APK 有两万个加密常量」，
    所以把上限是否触顶单独标出来，并给出实际扫过的片段数。
    """
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _BASE64_TOKEN.finditer(raw):
        if len(tokens) >= limit:
            total = len(tokens) + sum(1 for _ in _BASE64_TOKEN.finditer(raw, match.start()))
            return {"tokens": tokens, "truncated": True, "tokens_after_cap": total}
        try:
            token = match.group().decode("ascii")
        except UnicodeDecodeError as exc:  # pragma: no cover - ASCII class cannot fail
            logger.debug("dex_token_not_ascii", error=str(exc))
            continue
        if token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return {"tokens": tokens, "truncated": False, "tokens_after_cap": len(tokens)}


def yidun_strings(sample: ProtectionSample, *, limit: int = 500) -> dict[str, Any]:
    """Decrypt the Yidun shell constants in a sample's dex blobs.

    返回里的 ``decode_rate`` 分母是**实际尝试解密的条数**（``attempted``），不是扫到的片段总数：
    混淆器只把一部分常量加密，把没尝试过的也算进分母会让比例失去意义。
    """
    candidates: list[str] = []
    seen: set[str] = set()
    truncated_blobs = 0
    for blob in sample.dex_blobs:
        scan = scan_dex_const_strings(blob)
        if scan["truncated"]:
            truncated_blobs += 1
        for token in scan["tokens"]:
            if token not in seen:
                seen.add(token)
                candidates.append(token)
    attempted = candidates[:limit]
    decrypted = decrypt_yidun_strings(attempted)
    return {
        "candidates": len(candidates),
        "attempted": len(attempted),
        "truncated": truncated_blobs > 0,
        "truncated_blobs": truncated_blobs,
        "decrypted": len(decrypted),
        "strings": decrypted,
        # Not every constant is encrypted: the engagement found three deliberate plain literals, so a
        # decode rate below 100% is the expected outcome, not a failure.
        "decode_rate": round(len(decrypted) / max(len(attempted), 1), 4),
        "measurement": (
            "shape-only filter: any base64-looking ASCII run in the dex bytes is tried, then kept only "
            "if it decodes to printable UTF-8 under the NetEase key. It does not prove a string came "
            "from a const-string instruction."
        ),
    }


def analyze_apk(apk_path: str | Path) -> dict[str, Any]:
    """One-shot: read an APK and report its protection stack plus any Yidun constants."""
    sample = sample_from_apk(apk_path)
    report = analyze(sample)
    report["apk_path"] = str(apk_path)
    report["yidun_strings"] = (
        yidun_strings(sample)
        if any(finding["signature_id"] == "netease_yidun" for finding in report["findings"])
        else {"candidates": 0, "decrypted": 0, "strings": {}, "decode_rate": 0.0}
    )
    return report
