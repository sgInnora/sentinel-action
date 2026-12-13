"""P8aCapabilityContract — Pixel 8a (akita) live USB baseline vs P9 docs.

Live default for APK reverse is Pixel 8a ``3C111JEKB12511``.
Scripts/docs that still hardcode Pixel 9 Pro ``48081FDAP0077T`` are P9-only.
ZygiskFrida (lico-n gadget) is never certus.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.infrastructure.frida.stnel_global import STNEL_CONFIG


P8A_SERIAL = "3C111JEKB12511"
P8A_CODENAME = "akita"
P8A_MODEL = "Pixel 8a"
P9_SERIAL = "48081FDAP0077T"

_P8A_CFG = STNEL_CONFIG.get("devices", {}).get(P8A_SERIAL, {})
P8A_HOST_PORT = int(_P8A_CFG.get("local_port", 43830))
P8A_DEVICE_PORT = int(_P8A_CFG.get("remote_port", 43829))
P8A_CERTUS_BIND = f"127.0.0.1:{P8A_DEVICE_PORT}"

# Official gadget module — do not relabel as certus.
ZYGISKFRIDA_MODULE_ID = "zygiskfrida"
SHAMIKO_MODULE_ID = "zygisk_shamiko"


@dataclass
class P8aContractSnapshot:
    serial: str = ""
    model: str = ""
    android_release: str = ""
    magisk_version: str = ""
    certus_pid: Optional[int] = None
    certus_comm: str = ""
    certus_bind: str = ""
    host_forward: str = ""
    modules_enabled: List[str] = field(default_factory=list)
    modules_disabled: List[str] = field(default_factory=list)
    persist_service_d: bool = False
    shamiko_enabled: bool = False
    zygiskfrida_active: bool = False
    zygiskfrida_labelled_certus: bool = False


@dataclass
class P8aContractReport:
    ok: bool
    p0_gaps: List[str]
    p1_gaps: List[str]
    notes: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "p0_gaps": list(self.p0_gaps),
            "p1_gaps": list(self.p1_gaps),
            "notes": list(self.notes),
            "serial": P8A_SERIAL,
            "host_port": P8A_HOST_PORT,
            "device_port": P8A_DEVICE_PORT,
        }


def evaluate_p8a_contract(snap: P8aContractSnapshot) -> P8aContractReport:
    """Pure evaluation. Callers supply a measured snapshot; no adb here."""
    p0: List[str] = []
    p1: List[str] = []
    notes: List[str] = []

    if snap.serial and snap.serial != P8A_SERIAL:
        p0.append(f"serial_mismatch:{snap.serial}")
    if snap.model and snap.model != P8A_MODEL:
        p1.append(f"model_mismatch:{snap.model}")

    if not snap.certus_pid:
        p0.append("certus_not_live")
    if snap.certus_comm and snap.certus_comm not in ("certus-runtime", "certusd"):
        p0.append(f"certus_comm_not_runtime:{snap.certus_comm}")
    if snap.certus_bind and snap.certus_bind != P8A_CERTUS_BIND:
        p1.append(f"certus_bind_not_localhost:{snap.certus_bind}")

    expected_fwd = f"{P8A_HOST_PORT}->{P8A_DEVICE_PORT}"
    if snap.host_forward and snap.host_forward != expected_fwd:
        p0.append(f"host_forward_mismatch:{snap.host_forward}")

    if snap.zygiskfrida_labelled_certus:
        p0.append("zygiskfrida_mislabelled_as_certus")
    if snap.zygiskfrida_active:
        notes.append("zygiskfrida_active_official_gadget_not_certus")

    if snap.shamiko_enabled:
        notes.append("shamiko_enabled_not_authorized_in_this_session")

    if not snap.persist_service_d:
        p1.append("no_magisk_service_d_persist")

    return P8aContractReport(
        ok=not p0,
        p0_gaps=p0,
        p1_gaps=p1,
        notes=notes,
    )
