"""Which `frida` / `frida-ps` binary to shell out to — resolved without importing infrastructure.

Domain code (iOS dynamic checks under `src/domain/`) needs to know the CLI name, but the hexagonal
boundary forbids domain → infrastructure imports. `src/infrastructure/frida/stnel_global.py` owns the
real knowledge (certus is the sanctioned build, plain frida is the fallback), so it *delegates* to
these resolvers rather than the other way round: infrastructure may depend on domain, not vice versa.

Resolution order, same as the infrastructure side:

* `SENTINEL_FRIDA_BIN` / `SENTINEL_FRIDA_PS_BIN` — explicit override, wins over everything.
* `certus` / `certus-ps` — the sanctioned rebrand, if it is on PATH.
* `frida` / `frida-ps` — last resort, for hosts that only have upstream installed.

Returning a name that is not on PATH is deliberate: the caller's failure message should name what it
tried, which a silent `""` would hide.
"""

from __future__ import annotations

import os
import shutil


ENV_FRIDA_BIN = "SENTINEL_FRIDA_BIN"
ENV_FRIDA_PS_BIN = "SENTINEL_FRIDA_PS_BIN"

CERTUS_BIN = "certus"
CERTUS_PS_BIN = "certus-ps"
FRIDA_BIN = "frida"
FRIDA_PS_BIN = "frida-ps"


def _resolve(env_name: str, preferred: str, fallback: str) -> str:
    override = os.environ.get(env_name, "").strip()
    if override:
        return override
    if shutil.which(preferred):
        return preferred
    return fallback


def frida_cli() -> str:
    """Name of the frida CLI to invoke (override → certus → frida)."""
    return _resolve(ENV_FRIDA_BIN, CERTUS_BIN, FRIDA_BIN)


def frida_ps() -> str:
    """Name of the process-listing CLI to invoke (override → certus-ps → frida-ps)."""
    return _resolve(ENV_FRIDA_PS_BIN, CERTUS_PS_BIN, FRIDA_PS_BIN)


def resolve_with_source(env_name: str) -> str:
    """Explain *why* a name was chosen, for diagnostics and readiness payloads."""
    override = os.environ.get(env_name, "").strip()
    if override:
        return "env"
    if shutil.which(CERTUS_BIN if env_name == ENV_FRIDA_BIN else CERTUS_PS_BIN):
        return "certus"
    return "fallback"
