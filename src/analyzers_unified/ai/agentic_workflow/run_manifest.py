"""A run manifest: what produced this output directory, and can a stranger check it.

A report is only evidence if someone else can tell which code, which tool versions and which
target artifact produced it. Without that, "we scanned it yesterday" is unfalsifiable, and a
hand-edited findings file is indistinguishable from a real scan.

The manifest records:

- the target's sha256/size (already bound into the evidence bundle, repeated here so the manifest
  stands on its own),
- the code revision and interpreter,
- every artifact in the output directory with its sha256 and size, so tampering is detectable,
- the tool execution counters the scan itself reported.

It deliberately does not claim a run was honest — it makes dishonesty checkable.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from typing import Any


MANIFEST_NAME = "run_manifest.json"
MANIFEST_SCHEMA = "sentinel.run_manifest/v1"
# Artifacts that must never be hashed into the manifest: the manifest itself (self-reference) and
# anything large enough that hashing it would dominate the scan (sample downloads, databases).
_SKIP_SUFFIXES = (".db", ".sqlite", ".apk", ".zip", ".7z", ".so", ".dex")
_SKIP_NAMES = {MANIFEST_NAME}


def _hash_file(path: str, chunk_size: int = 1 << 20) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), size


def code_revision_with_source() -> tuple[str, str]:
    """Revision of the code that ran the scan, plus where it came from.

    A build from a tarball or `git archive` has no `.git`, so `git rev-parse` fails; the packaging
    step is then responsible for baking the revision in through `SENTINEL_GIT_COMMIT`. Reporting the
    source distinguishes "we know it was this commit" from "we guessed from the working tree".
    """
    env = os.environ.get("SENTINEL_GIT_COMMIT", "").strip()
    if env:
        return env, "env:SENTINEL_GIT_COMMIT"
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
        if proc.returncode == 0:
            return proc.stdout.strip(), "git:rev-parse"
    except (OSError, subprocess.SubprocessError):
        pass
    return "", "unknown"


# External binaries whose version changes what the scan can find. A manifest that cannot say which
# aapt2/apktool produced the findings is not reproducible on another host.
BACKEND_PROBES: dict[str, list[str]] = {
    "aapt2": ["version"],
    "apktool": ["--version"],
    "apksigner": ["--version"],
    "adb": ["version"],
}


def backend_versions(timeout: float = 10.0) -> dict[str, dict[str, Any]]:
    """Record each backend's availability and version string.

    `available: False` is a real answer — it says this run did not have that backend, which is
    different from "we forgot to check".
    """
    result: dict[str, dict[str, Any]] = {}
    for name, args in BACKEND_PROBES.items():
        path = shutil.which(name)
        if not path:
            result[name] = {"available": False, "version": ""}
            continue
        try:
            proc = subprocess.run(
                [path, *args], capture_output=True, text=True, timeout=timeout, check=False
            )
            output = (proc.stdout or "").strip() or (proc.stderr or "").strip()
            result[name] = {
                "available": True,
                "version": output.splitlines()[0][:120] if output else "",
            }
        except (OSError, subprocess.SubprocessError) as exc:
            result[name] = {"available": True, "version": "", "error": type(exc).__name__}
    return result


def git_dirty() -> bool | None:
    """True when the source tree has uncommitted changes, None when git cannot tell us."""
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=20,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return bool(proc.stdout.strip())


def collect_artifacts(output_dir: str) -> list[dict[str, Any]]:
    """Hash every checkable artifact in `output_dir` (skipping samples, databases, ourselves)."""
    artifacts: list[dict[str, Any]] = []
    if not os.path.isdir(output_dir):
        return artifacts
    for name in sorted(os.listdir(output_dir)):
        path = os.path.join(output_dir, name)
        if not os.path.isfile(path) or name in _SKIP_NAMES:
            continue
        if name.lower().endswith(_SKIP_SUFFIXES):
            continue
        try:
            digest, size = _hash_file(path)
        except OSError:
            continue
        artifacts.append({"name": name, "sha256": digest, "size": size})
    return artifacts


def build_run_manifest(
    output_dir: str,
    *,
    scan_meta: dict[str, Any] | None = None,
    target_sha256: str = "",
    target_size: int = 0,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scan_meta = scan_meta or {}
    revision, revision_source = code_revision_with_source()
    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "target": {
            "path": scan_meta.get("apk_path", ""),
            "sha256": target_sha256,
            "size": target_size,
        },
        "code": {
            "revision": revision,
            "revision_source": revision_source,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "git_dirty": git_dirty(),
        },
        "environment": {"backend_versions": backend_versions()},
        "scan": {
            "duration_seconds": scan_meta.get("duration"),
            "tools_total": scan_meta.get("tools_total"),
            "tools_executed": scan_meta.get("executed"),
            "tools_succeeded": scan_meta.get("succeeded"),
            "tools_failed": scan_meta.get("failed"),
        },
        "evidence_coverage": scan_meta.get("evidence_coverage", {}),
        "details_truncation": scan_meta.get("details_truncation", {}),
        "artifacts": collect_artifacts(output_dir),
    }
    if extra:
        manifest["extra"] = extra
    # A manifest with no target hash cannot prove which artifact was scanned; say so rather than
    # leaving an empty string that reads like "checked and matched".
    if not target_sha256:
        manifest["limitations"] = [
            "target_sha256 not recorded: the scanned artifact cannot be identified"
        ]
    return manifest


def write_run_manifest(output_dir: str, manifest: dict[str, Any]) -> str:
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, MANIFEST_NAME)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)
    return path


def verify_run_manifest(
    manifest_path: str, *, require_clean_tree: bool = False
) -> tuple[bool, list[str]]:
    """Check the artifacts still hash to what the manifest recorded.

    Returns ``(ok, problems)``; a missing artifact and a changed digest are both problems, because
    either one means the directory is no longer the output that was reported.
    """
    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.loads(handle.read())
    problems: list[str] = []
    if manifest.get("schema") != MANIFEST_SCHEMA:
        problems.append(f"schema mismatch: {manifest.get('schema')!r}")
    base = os.path.dirname(os.path.abspath(manifest_path))
    for artifact in manifest.get("artifacts", []):
        path = os.path.join(base, artifact["name"])
        if not os.path.isfile(path):
            problems.append(f"missing artifact: {artifact['name']}")
            continue
        digest, size = _hash_file(path)
        if digest != artifact["sha256"]:
            problems.append(f"digest changed: {artifact['name']}")
        elif size != artifact.get("size"):
            problems.append(f"size changed: {artifact['name']}")
    if manifest.get("limitations"):
        problems.append(f"manifest declares limitations: {manifest['limitations']}")
    if not manifest.get("code", {}).get("revision"):
        # A tarball build with no baked-in revision cannot be tied to any source state; that is a
        # gap in the artifact's identity, not a scan failure.
        problems.append(
            "code revision unknown: no .git and no SENTINEL_GIT_COMMIT baked in at build time"
        )
    if require_clean_tree and manifest.get("code", {}).get("git_dirty") is not False:
        # Only a strict caller cares: on a developer machine the tree is usually dirty, but a
        # release artifact produced from a dirty tree cannot be reproduced from a revision.
        problems.append("source tree was not verified clean when the scan ran")
    return (not problems, problems)
