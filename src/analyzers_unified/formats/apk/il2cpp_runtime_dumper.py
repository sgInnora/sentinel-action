#!/usr/bin/env python3
"""
IL2CPP Runtime Metadata Dumper (G26)
====================================

Recovers a Unity IL2CPP ``global-metadata.dat`` two ways:

1. **static** — extract it straight from the APK (works when the metadata is
   shipped unencrypted, e.g. dx_dexin.apk);
2. **runtime** — for apps that ship an *encrypted/packed* metadata and only
   decrypt it in memory, dump the decrypted bytes from the running process's
   address space on a rooted device (``/proc/<pid>/maps`` + ``/proc/<pid>/mem``
   via ``su``; scans for the IL2CPP magic ``0xFAB11BAF`` for anonymous/decrypted
   mappings, or reads the file-backed ``global-metadata.dat`` mapping directly).

The runtime path relies on the device's existing research stack (root + Certus +
the IASRS Zygisk module); heavy injection is delegated there rather than
reimplemented. ``dump()`` tries static first and falls back to runtime.
Integrates with the static ``dump_il2cpp_metadata`` tool.
"""

from __future__ import annotations

import os
import re
import struct
import subprocess
import zipfile
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# Unity IL2CPP global-metadata.dat sanity magic (little-endian 0xFAB11BAF)
IL2CPP_MAGIC = 0xFAB11BAF


@dataclass
class MetadataDumpResult:
    """Outcome of an IL2CPP metadata dump."""

    source: str = "none"  # static | runtime | none
    output_path: str = ""
    size: int = 0
    magic_valid: bool = False
    version: int = 0
    package: str = ""
    error: str = ""
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "output_path": self.output_path,
            "size": self.size,
            "magic_valid": self.magic_valid,
            "version": self.version,
            "package": self.package,
            "error": self.error,
            "notes": self.notes,
        }


class IL2CPPRuntimeDumper:
    """Static + runtime dumper for Unity IL2CPP ``global-metadata.dat``."""

    def __init__(self, adb_path: str = "adb", device_serial: Optional[str] = None) -> None:
        self.adb_path = adb_path
        self.device_serial = device_serial

    # ------------------------------------------------------------ validation
    @staticmethod
    def validate_metadata(data: bytes) -> Tuple[bool, int]:
        """Return (magic_ok, version) for a global-metadata.dat blob."""
        if len(data) < 8:
            return (False, 0)
        magic, version = struct.unpack_from("<II", data, 0)
        return (magic == IL2CPP_MAGIC, version)

    # ---------------------------------------------------------------- static
    def extract_static(self, apk_path: str, out_dir: Optional[str] = None) -> MetadataDumpResult:
        """Extract global-metadata.dat directly from an APK (unencrypted case)."""
        result = MetadataDumpResult(source="static")
        if not os.path.isfile(apk_path):
            result.error = f"apk not found: {apk_path}"
            return result

        out_dir = out_dir or os.path.join(os.path.dirname(os.path.abspath(apk_path)), "il2cpp_dump")
        os.makedirs(out_dir, exist_ok=True)

        try:
            with zipfile.ZipFile(apk_path) as zf:
                target = next(
                    (n for n in zf.namelist() if n.endswith("global-metadata.dat")),
                    None,
                )
                if target is None:
                    result.error = "global-metadata.dat not found in APK"
                    return result
                data = zf.read(target)
        except (zipfile.BadZipFile, OSError) as e:
            result.error = f"apk read failed: {e}"
            return result

        magic_ok, version = self.validate_metadata(data)
        out_path = os.path.join(out_dir, "global-metadata.dat")
        with open(out_path, "wb") as f:
            f.write(data)

        result.output_path = out_path
        result.size = len(data)
        result.magic_valid = magic_ok
        result.version = version
        if not magic_ok:
            result.notes.append(
                "static blob fails magic check — likely encrypted/packed; "
                "use dump_runtime() against the running process"
            )
        return result

    # --------------------------------------------------------------- runtime
    def _adb(self, *args: str) -> subprocess.CompletedProcess:
        cmd = [self.adb_path]
        if self.device_serial:
            cmd += ["-s", self.device_serial]
        cmd += list(args)
        return subprocess.run(cmd, capture_output=True, text=False, timeout=120)

    def _su(self, shell_cmd: str) -> bytes:
        """Run a root shell command on the device, return stdout bytes."""
        return self._adb("shell", f"su -c '{shell_cmd}'").stdout

    def find_pid(self, package: str) -> Optional[int]:
        out = self._adb("shell", f"pidof {package}").stdout.decode("utf-8", "replace")
        m = re.search(r"\d+", out)
        return int(m.group()) if m else None

    def find_metadata_mapping(self, pid: int) -> Optional[Tuple[int, int, str]]:
        """Find a file-backed global-metadata.dat mapping in /proc/<pid>/maps.

        Returns (start, end, path) or None.
        """
        maps = self._su(f"cat /proc/{pid}/maps").decode("utf-8", "replace")
        for line in maps.splitlines():
            if "global-metadata.dat" in line:
                m = re.match(r"([0-9a-f]+)-([0-9a-f]+)\s+\S+\s+\S+\s+\S+\s+\S+\s+(.*)", line)
                if m:
                    return (int(m.group(1), 16), int(m.group(2), 16), m.group(3).strip())
        return None

    def scan_memory_for_magic(self, pid: int, max_regions: int = 64) -> Optional[bytes]:
        """Scan readable mappings for the IL2CPP magic (decrypted/anon metadata)."""
        maps = self._su(f"cat /proc/{pid}/maps").decode("utf-8", "replace")
        regions: List[Tuple[int, int]] = []
        for line in maps.splitlines():
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+)\s+(r..)", line)
            if m and m.group(3).startswith("r"):
                start, end = int(m.group(1), 16), int(m.group(2), 16)
                if 0 < end - start <= 64 * 1024 * 1024:
                    regions.append((start, end))
        for start, end in regions[:max_regions]:
            head = self._read_mem(pid, start, 8)
            if len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == IL2CPP_MAGIC:
                return self._read_mem(pid, start, end - start)
        return None

    def _read_mem(self, pid: int, addr: int, size: int) -> bytes:
        """Read a region of /proc/<pid>/mem via dd (root)."""
        out = self._su(
            f"dd if=/proc/{pid}/mem bs=4096 skip={addr // 4096} "
            f"count={(size + 4095) // 4096} 2>/dev/null"
        )
        offset = addr % 4096
        return out[offset : offset + size]

    def dump_runtime(
        self, package: str, out_dir: str = "/tmp", pid: Optional[int] = None
    ) -> MetadataDumpResult:
        """Dump decrypted global-metadata.dat from a running process (rooted device)."""
        result = MetadataDumpResult(source="runtime", package=package)
        pid = pid or self.find_pid(package)
        if not pid:
            result.error = f"process not running: {package}"
            return result

        data: Optional[bytes] = None
        mapping = self.find_metadata_mapping(pid)
        if mapping:
            start, end, _path = mapping
            data = self._read_mem(pid, start, end - start)
            result.notes.append("recovered from file-backed mapping")
        if data is None or not self.validate_metadata(data)[0]:
            scanned = self.scan_memory_for_magic(pid)
            if scanned:
                data = scanned
                result.notes.append("recovered by memory magic scan (decrypted)")

        if not data:
            result.error = "global-metadata.dat not located in process memory"
            return result

        magic_ok, version = self.validate_metadata(data)
        os.makedirs(out_dir, exist_ok=True)
        out_path = os.path.join(out_dir, f"{package}_global-metadata.dat")
        with open(out_path, "wb") as f:
            f.write(data)
        result.output_path = out_path
        result.size = len(data)
        result.magic_valid = magic_ok
        result.version = version
        return result

    # --------------------------------------------------------------- combined
    def dump(
        self,
        apk_path: Optional[str] = None,
        package: Optional[str] = None,
        out_dir: Optional[str] = None,
    ) -> MetadataDumpResult:
        """Static-first, runtime-fallback dump.

        Tries the APK (cheap, works for unencrypted metadata); if that yields no
        valid metadata and a package is given, dumps from the running process.
        """
        if apk_path:
            static = self.extract_static(apk_path, out_dir)
            if static.magic_valid:
                return static
            if package:
                runtime = self.dump_runtime(package, out_dir or "/tmp")
                runtime.notes.insert(0, "static metadata invalid/encrypted -> runtime")
                return runtime
            return static
        if package:
            return self.dump_runtime(package, out_dir or "/tmp")
        return MetadataDumpResult(error="need apk_path or package")


__all__ = ["IL2CPPRuntimeDumper", "MetadataDumpResult", "IL2CPP_MAGIC"]
