#!/usr/bin/env python3
"""
Static Container Escape Path Analyzer (G35)
===========================================

Statically analyses a container's build/runtime configuration — Dockerfile,
docker-compose / run flags, and seccomp profiles — to enumerate well-known
container-escape and privilege-escalation routes WITHOUT running the container.

Detected routes are grounded in real, documented escape techniques (Docker
socket mount / Docker-in-Docker, --privileged, dangerous Linux capabilities,
running as root, setuid binaries, sensitive host-path mounts, and permissive
seccomp profiles), mapped to CIS Docker Benchmark / MITRE ATT&CK where relevant.
Pure stdlib (re + json) — no container runtime required.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union


# --------------------------------------------------------------------------- #
# Knowledge base of escape-relevant signals (real techniques)                 #
# --------------------------------------------------------------------------- #
# Linux capabilities that enable container escape / host compromise.
_DANGEROUS_CAPS = {
    "SYS_ADMIN": ("critical", "mount/namespace ops enable host escape"),
    "SYS_PTRACE": ("high", "ptrace host/other processes"),
    "SYS_MODULE": ("critical", "load kernel modules -> full host compromise"),
    "DAC_READ_SEARCH": ("high", "open_by_handle_at host-file read (Shocker)"),
    "DAC_OVERRIDE": ("medium", "bypass file permission checks"),
    "SYS_RAWIO": ("high", "raw I/O / direct device access"),
    "NET_ADMIN": ("medium", "network stack manipulation"),
    "SYS_BOOT": ("high", "reboot the host"),
    "BPF": ("high", "load eBPF programs"),
}

# Syscalls whose explicit allow in a seccomp profile widens the escape surface.
_DANGEROUS_SYSCALLS = {
    "mount",
    "umount",
    "umount2",
    "ptrace",
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "kexec_load",
    "kexec_file_load",
    "pivot_root",
    "setns",
    "unshare",
    "clone",
    "keyctl",
    "add_key",
    "request_key",
    "process_vm_writev",
    "open_by_handle_at",
}

# Sensitive host paths that, when mounted, expose the host.
_SENSITIVE_MOUNTS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/",
    "/proc",
    "/sys",
    "/etc",
    "/var/run",
    "/dev",
    "/boot",
    "/root",
    "/var/lib/docker",
)


@dataclass
class EscapeRoute:
    """A single statically-identified escape / privilege-escalation route."""

    route_id: str
    severity: str  # critical | high | medium | low
    title: str
    description: str
    evidence: str = ""
    mitigation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "route_id": self.route_id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "mitigation": self.mitigation,
        }


@dataclass
class ContainerEscapeReport:
    """Aggregated escape-path analysis result."""

    routes: List[EscapeRoute] = field(default_factory=list)
    runs_as_root: bool = True  # default-root unless a USER directive sets otherwise
    dockerfile_findings: int = 0
    seccomp_findings: int = 0

    _SEV_WEIGHT = {"critical": 40, "high": 20, "medium": 10, "low": 3}

    @property
    def risk_score(self) -> int:
        return min(100, sum(self._SEV_WEIGHT.get(r.severity, 0) for r in self.routes))

    def has_critical(self) -> bool:
        return any(r.severity == "critical" for r in self.routes)

    def by_severity(self, severity: str) -> List[EscapeRoute]:
        return [r for r in self.routes if r.severity == severity]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "runs_as_root": self.runs_as_root,
            "route_count": len(self.routes),
            "risk_score": self.risk_score,
            "has_critical": self.has_critical(),
            "dockerfile_findings": self.dockerfile_findings,
            "seccomp_findings": self.seccomp_findings,
            "routes": [r.to_dict() for r in self.routes],
        }


class ContainerEscapeAnalyzer:
    """Static analyzer for container escape / privilege-escalation paths."""

    def analyze_dockerfile(self, content: str) -> ContainerEscapeReport:
        """Analyze a Dockerfile's text for escape-relevant directives."""
        report = ContainerEscapeReport()
        self._scan_dockerfile(content, report)
        report.dockerfile_findings = len(report.routes)
        return report

    def analyze(
        self,
        dockerfile: Optional[str] = None,
        seccomp: Optional[Union[str, Dict[str, Any]]] = None,
        run_flags: Optional[str] = None,
    ) -> ContainerEscapeReport:
        """Full analysis across Dockerfile, run/compose flags, and seccomp."""
        report = ContainerEscapeReport()
        if dockerfile:
            self._scan_dockerfile(dockerfile, report)
        if run_flags:
            self._scan_run_flags(run_flags, report)
        report.dockerfile_findings = len(report.routes)
        if seccomp is not None:
            before = len(report.routes)
            self._scan_seccomp(seccomp, report)
            report.seccomp_findings = len(report.routes) - before
        return report

    # ------------------------------------------------------------------ #
    def _scan_dockerfile(self, content: str, report: ContainerEscapeReport) -> None:
        lines = content.splitlines()

        # USER directive -> determine root status (last USER wins)
        user_vals = re.findall(r"^\s*USER\s+(\S+)", content, flags=re.IGNORECASE | re.MULTILINE)
        if user_vals:
            last = user_vals[-1].strip().strip('"').split(":")[0]
            report.runs_as_root = last in ("root", "0")
        else:
            report.runs_as_root = True  # default user is root

        if report.runs_as_root:
            report.routes.append(
                EscapeRoute(
                    route_id="runs_as_root",
                    severity="high",
                    title="Container runs as root (uid 0)",
                    description="No non-root USER set (or USER root); a root container "
                    "amplifies every other escape primitive.",
                    evidence="USER root" if user_vals else "no USER directive",
                    mitigation="Add a non-root `USER` directive.",
                )
            )

        # docker socket exposure (Docker-in-Docker escape)
        if re.search(r"/var/run/docker\.sock|/run/docker\.sock", content):
            report.routes.append(
                EscapeRoute(
                    route_id="docker_socket_exposure",
                    severity="critical",
                    title="Docker socket referenced (Docker-in-Docker escape)",
                    description="Access to the Docker socket lets a container spawn "
                    "host-privileged containers — full host takeover.",
                    evidence="docker.sock",
                    mitigation="Never mount /var/run/docker.sock into a container.",
                )
            )

        # setuid binary creation
        for m in re.finditer(r"chmod\s+(?:u\+s|[0-7]?[4-7][0-7]{3})\b.*", content):
            report.routes.append(
                EscapeRoute(
                    route_id="setuid_binary",
                    severity="high",
                    title="setuid bit set on a binary",
                    description="A setuid-root binary inside the image is a local "
                    "privilege-escalation primitive.",
                    evidence=m.group(0).strip()[:120],
                    mitigation="Avoid setuid; drop SETUID capability.",
                )
            )

        # privileged / unconfined security opts embedded in RUN or comments
        if re.search(r"--privileged\b", content):
            report.routes.append(
                EscapeRoute(
                    route_id="privileged",
                    severity="critical",
                    title="--privileged container",
                    description="Privileged containers disable most isolation; trivial "
                    "host escape via cgroups/devices.",
                    evidence="--privileged",
                    mitigation="Drop --privileged; grant only required capabilities.",
                )
            )
        if re.search(r"seccomp\s*[=:]\s*unconfined", content, re.IGNORECASE):
            report.routes.append(
                EscapeRoute(
                    route_id="seccomp_unconfined",
                    severity="high",
                    title="seccomp=unconfined",
                    description="Disabling seccomp exposes the full syscall surface.",
                    evidence="seccomp=unconfined",
                    mitigation="Use the default/locked-down seccomp profile.",
                )
            )

        # dangerous capabilities added in build/run context
        for m in re.finditer(r"--cap-add[=\s]+([A-Za-z_]+)", content, re.IGNORECASE):
            cap = m.group(1).upper().replace("CAP_", "")
            if cap in _DANGEROUS_CAPS:
                sev, why = _DANGEROUS_CAPS[cap]
                report.routes.append(
                    EscapeRoute(
                        route_id=f"dangerous_cap_{cap.lower()}",
                        severity=sev,
                        title=f"Dangerous capability: CAP_{cap}",
                        description=f"CAP_{cap}: {why}.",
                        evidence=f"--cap-add={cap}",
                        mitigation=f"Drop CAP_{cap} unless strictly required.",
                    )
                )

        # sensitive host bind mounts referenced in VOLUME / -v
        for line in lines:
            if re.match(r"^\s*VOLUME\b", line, re.IGNORECASE) or "-v " in line:
                for path in _SENSITIVE_MOUNTS:
                    if re.search(rf"(^|[\s:'\"\[]){re.escape(path)}([\s:'\"\],]|$)", line):
                        if path in ("/var/run/docker.sock", "/run/docker.sock"):
                            continue  # already handled as critical above
                        report.routes.append(
                            EscapeRoute(
                                route_id="sensitive_host_mount",
                                severity="high",
                                title=f"Sensitive host path mounted: {path}",
                                description=f"Mounting host {path} exposes host filesystem/"
                                "kernel interfaces to the container.",
                                evidence=line.strip()[:120],
                                mitigation=f"Do not mount {path}; use scoped volumes.",
                            )
                        )
                        break

    def _scan_run_flags(self, flags: str, report: ContainerEscapeReport) -> None:
        # reuse the same patterns for `docker run`/compose flag strings
        self._scan_dockerfile(flags, report)
        # de-dup the implicit root finding the dockerfile scan may have re-added
        seen = set()
        unique = []
        for r in report.routes:
            key = (r.route_id, r.evidence)
            if key not in seen:
                seen.add(key)
                unique.append(r)
        report.routes = unique

    def _scan_seccomp(
        self, seccomp: Union[str, Dict[str, Any]], report: ContainerEscapeReport
    ) -> None:
        if isinstance(seccomp, str):
            try:
                profile = json.loads(seccomp)
            except json.JSONDecodeError:
                if seccomp.strip().lower() == "unconfined":
                    profile = {"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []}
                else:
                    return
        else:
            profile = seccomp

        default_action = str(profile.get("defaultAction", "")).upper()
        if default_action in ("SCMP_ACT_ALLOW", "SCMP_ACT_LOG"):
            report.routes.append(
                EscapeRoute(
                    route_id="seccomp_default_allow",
                    severity="high",
                    title=f"Permissive seccomp defaultAction ({default_action})",
                    description="A permissive default action allows every syscall not "
                    "explicitly denied — the syscall surface is wide open.",
                    evidence=f"defaultAction={default_action}",
                    mitigation="Use defaultAction=SCMP_ACT_ERRNO and allowlist syscalls.",
                )
            )

        # explicitly-allowed dangerous syscalls
        for rule in profile.get("syscalls", []) or []:
            action = str(rule.get("action", "")).upper()
            names = rule.get("names", [])
            if rule.get("name"):
                names = list(names) + [rule["name"]]
            if action in ("SCMP_ACT_ALLOW", "SCMP_ACT_LOG"):
                hits = sorted(set(names) & _DANGEROUS_SYSCALLS)
                if hits:
                    report.routes.append(
                        EscapeRoute(
                            route_id="dangerous_syscall_allowed",
                            severity="high",
                            title=f"Dangerous syscalls allowed: {', '.join(hits)}",
                            description="These syscalls enable namespace/mount/kernel "
                            "manipulation usable for container escape.",
                            evidence=f"{action}: {', '.join(hits)}",
                            mitigation="Remove these from the allowlist unless required.",
                        )
                    )


__all__ = [
    "ContainerEscapeAnalyzer",
    "ContainerEscapeReport",
    "EscapeRoute",
]
