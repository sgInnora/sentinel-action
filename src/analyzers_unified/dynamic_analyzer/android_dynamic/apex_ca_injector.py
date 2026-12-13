"""Android 14+ APEX Conscrypt system-CA injection (Jupiter V6 / JM-13 enabler).

Automates the manual flow proven on a real Pixel 9 Pro (Android 16) during the
Jupiter engagement: install a MITM CA (e.g. mitmproxy) into the system trust store
so an UNMODIFIED app trusts it — proving the absence of certificate pinning.

On Android 14+ the trust store moved to ``/apex/com.android.conscrypt/cacerts``
(a PRIVATE-propagation mount). A file dropped into ``/system/etc/security/cacerts``
(tmpfs) is therefore NOT visible to apps unless the directory is bind-mounted into
each app process's mount namespace. This module:

1. computes the cert's ``subject_hash_old`` filename (``<hash>.0``),
2. pushes + installs it into the (tmpfs-overlaid) ``/system/etc/security/cacerts``
   relabelled to the SAME SELinux context as the existing trusted CA files
   (``u:object_r:system_security_cacerts_file:s0`` on Android 14+ — DETECTED from the
   device, not assumed, so the injected CA is readable in the app's domain),
3. for a target package, ``nsenter`` bind-mounts the system cacerts dir onto the
   APEX path inside the app process's namespace (retried for the Zygote fork race),
4. verifies the CA is visible from the app namespace, and can ``teardown``.

Empirically grounded on a real Pixel 9 Pro (Android 16, Magisk, *production* build):
``adb root`` is rejected (Magisk ``su`` is used instead); ``cp`` already yields mode
644 so an explicit ``chmod`` is redundant (and intermittently EPERM on the tmpfs
overlay); the existing CA files carry ``system_security_cacerts_file:s0`` (NOT the
generic ``system_file``), which an app needs to read them.

All external commands go through an injectable ``runner`` so the logic is fully
unit-testable without a device. ``inject`` returns an ``execution_proof`` dict so
downstream MITM findings carry runtime evidence (Phase 0 Dynamic Proof Gate).
"""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from typing import Callable, List, Optional


# Injectable command runner: (args, timeout) -> CompletedProcess-like with
# .returncode and .stdout (str). Defaults to subprocess.run.
Runner = Callable[[List[str], int], "subprocess.CompletedProcess[str]"]

# Android 14+ AOSP context for the updatable CA trust store. Used as a fallback when
# the live device context cannot be detected (see _detect_cacerts_context).
_DEFAULT_CACERTS_CTX = "u:object_r:system_security_cacerts_file:s0"
_SYS_CACERTS = "/system/etc/security/cacerts"
_APEX_CACERTS = "/apex/com.android.conscrypt/cacerts"


def _default_runner(args: List[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


@dataclass
class CAInjectResult:
    ok: bool
    ca_hash: str
    android_sdk: Optional[int] = None
    app_sees_ca: Optional[bool] = None
    detail: str = ""

    def execution_proof(self) -> dict:
        """Runtime evidence for the Dynamic Proof Gate (Phase 0)."""
        return {
            "tool": "apex_ca_injector",
            "ok": self.ok,  # success status is part of the proof — never ambiguous
            "ca_hash": self.ca_hash,
            "android_sdk": self.android_sdk,
            "app_sees_ca": self.app_sees_ca,
            "detail": self.detail,
        }


class ApexCAInjectorError(Exception):
    pass


class ApexCAInjector:
    """Inject a MITM CA into the Android 14+ APEX Conscrypt trust store."""

    def __init__(
        self, adb: str = "adb", runner: Optional[Runner] = None, timeout: int = 30
    ) -> None:
        self._adb = adb
        self._run = runner or _default_runner
        self._timeout = timeout

    # ── helpers ─────────────────────────────────────────────────────────────
    def _adb_args(self, serial: str, *rest: str) -> List[str]:
        return [self._adb, "-s", serial, *rest]

    def _su(self, serial: str, cmd: str) -> subprocess.CompletedProcess[str]:
        return self._run(self._adb_args(serial, "shell", "su", "-c", cmd), self._timeout)

    @staticmethod
    def compute_ca_hash(
        ca_pem_path: str, runner: Optional[Runner] = None, timeout: int = 15
    ) -> str:
        """Compute the Android cert filename hash (openssl subject_hash_old)."""
        run = runner or _default_runner
        cp = run(
            [
                "openssl",
                "x509",
                "-inform",
                "PEM",
                "-subject_hash_old",
                "-in",
                ca_pem_path,
                "-noout",
            ],
            timeout,
        )
        out = (cp.stdout or "").strip().splitlines()
        if cp.returncode != 0 or not out or not out[0].strip():
            raise ApexCAInjectorError(f"openssl hash failed for {ca_pem_path}: rc={cp.returncode}")
        return out[0].strip()

    def probe_android_sdk(self, serial: str) -> Optional[int]:
        cp = self._run(
            self._adb_args(serial, "shell", "getprop", "ro.build.version.sdk"), self._timeout
        )
        raw = (cp.stdout or "").strip()
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None

    def _detect_cacerts_context(self, serial: str) -> str:
        """Read the SELinux context of an existing trusted CA file so the injected CA
        matches it (Android 14+ uses ``system_security_cacerts_file``; older builds may
        differ). Falls back to the AOSP default if detection fails."""
        cp = self._su(serial, f"ls -Z {_SYS_CACERTS} | head -1")
        first = (cp.stdout or "").strip().split()
        if cp.returncode == 0 and first and ":" in first[0]:
            return first[0]
        return _DEFAULT_CACERTS_CTX

    def _pid_of(self, serial: str, package: str) -> Optional[int]:
        cp = self._su(serial, f"pidof {shlex.quote(package)}")
        raw = (cp.stdout or "").strip().split()
        if raw:
            try:
                return int(raw[0])
            except ValueError:
                return None
        return None

    # ── inject / verify / teardown ───────────────────────────────────────────
    def inject(
        self,
        serial: str,
        ca_pem_path: str,
        target_package: Optional[str] = None,
        nsenter_retries: int = 5,
    ) -> CAInjectResult:
        ca_hash = self.compute_ca_hash(ca_pem_path, runner=self._run, timeout=self._timeout)
        fname = f"{ca_hash}.0"
        sdk = self.probe_android_sdk(serial)

        # 1. adb root (best-effort; rejected on production builds — Magisk `su` is used
        #    for every privileged op below, so a failure here is expected and ignored)
        self._run(self._adb_args(serial, "root"), self._timeout)
        # 2. push CA to a staging path
        dev_tmp = f"/data/local/tmp/{fname}"
        push = self._run(self._adb_args(serial, "push", ca_pem_path, dev_tmp), self._timeout)
        if push.returncode != 0:
            return CAInjectResult(False, ca_hash, sdk, None, "adb push failed")
        # 3. install into the (tmpfs-overlaid) system cacerts. `cp` already yields mode
        #    644; relabel to the SAME context as the existing CA files so the app can
        #    read it. No `chmod` (redundant + intermittent EPERM on the tmpfs overlay).
        ctx = self._detect_cacerts_context(serial)
        install_cmd = f"cp {dev_tmp} {_SYS_CACERTS}/{fname} && chcon {ctx} {_SYS_CACERTS}/{fname}"
        inst = self._su(serial, install_cmd)
        # Trust the file, not just the rc: some su shells return non-zero even when the
        # file landed correctly, so confirm presence as the source of truth.
        if inst.returncode != 0 and not self._system_has_ca(serial, fname):
            return CAInjectResult(False, ca_hash, sdk, None, "system cacerts install failed")

        app_sees: Optional[bool] = None
        if target_package:
            app_sees = self._nsenter_into_app(serial, target_package, fname, nsenter_retries)

        ok = app_sees is not False  # True (sees) or None (no target) both acceptable
        return CAInjectResult(ok, ca_hash, sdk, app_sees, "injected")

    def _nsenter_into_app(self, serial: str, package: str, fname: str, retries: int) -> bool:
        """Bind-mount system cacerts onto the APEX path in the app's namespace (Zygote race-safe)."""
        for _ in range(max(1, retries)):
            pid = self._pid_of(serial, package)
            if pid is None:
                continue
            self._su(
                serial,
                f"nsenter --mount=/proc/{pid}/ns/mnt -- mount --bind {_SYS_CACERTS} {_APEX_CACERTS}",
            )
            if self._app_sees_ca(serial, pid, fname):
                return True
        return False

    def _app_sees_ca(self, serial: str, pid: int, fname: str) -> bool:
        cp = self._su(
            serial,
            f"nsenter --mount=/proc/{pid}/ns/mnt -- ls {_APEX_CACERTS}/{fname}",
        )
        return cp.returncode == 0 and fname in (cp.stdout or "")

    def _system_has_ca(self, serial: str, fname: str) -> bool:
        cp = self._su(serial, f"ls {_SYS_CACERTS}/{fname}")
        return cp.returncode == 0 and fname in (cp.stdout or "")

    def verify(self, serial: str, ca_hash: str, target_package: Optional[str] = None) -> bool:
        fname = f"{ca_hash}.0"
        if target_package:
            pid = self._pid_of(serial, target_package)
            return bool(pid and self._app_sees_ca(serial, pid, fname))
        return self._system_has_ca(serial, fname)

    def teardown(self, serial: str, ca_hash: str) -> bool:
        fname = f"{ca_hash}.0"
        cp = self._su(serial, f"rm -f {_SYS_CACERTS}/{fname} /data/local/tmp/{fname}")
        return cp.returncode == 0
