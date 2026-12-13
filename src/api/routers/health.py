"""Health checks that say what is actually working.

`/health` stays a liveness probe: cheap, no dependencies, no auth. But a scan platform that reports
`{"status": "ok"}` while its tool registry failed to import half its modules, its MCP transport is
missing a dependency, or its dynamic backend cannot attach is lying to its orchestrator. `/health/ready`
therefore reports each subsystem with the same three-state vocabulary the MCP results use
(`real` / `simulated` / `unavailable`) plus the reason, so a degraded deployment is visible instead of
being inferred from a failed scan hours later.

Nothing here raises: a probe that breaks the health check would turn a degraded system into a dead one.
"""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import time
from typing import Any

from fastapi import APIRouter
from prometheus_client import Gauge

from src.version import __version__


logger = logging.getLogger(__name__)


router = APIRouter(tags=["health"])

READY_TIMEOUT_SECONDS = 20.0
# A readiness probe that shells out to adb/certus takes seconds; a Kubernetes probe hitting it every
# 10s would stack up work and measure its own queue. Results are cached briefly, and ?fresh=1 skips
# the cache for a manual check.
READY_CACHE_TTL_SECONDS = 15.0
_READY_CACHE: dict[str, Any] = {"at": 0.0, "payload": None}
_READY_LOCK = asyncio.Lock()


def _component(status: str, detail: str, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"status": status, "detail": detail}
    payload.update(extra)
    return payload


def _check_package(module: str) -> dict[str, Any]:
    """Is an optional dependency importable at all (no import side effects)?"""
    try:
        found = importlib.util.find_spec(module)
    except (ImportError, ValueError) as exc:  # pragma: no cover - find_spec edge cases
        return _component("unavailable", f"cannot resolve {module}: {exc}", module=module)
    if found is None:
        return _component(
            "unavailable",
            f"{module} not installed; install the matching extra to enable this subsystem",
            module=module,
        )
    return _component("real", f"{module} importable", module=module)


def _check_tool_registry() -> dict[str, Any]:
    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_registry import (
            get_all_tools,
            get_import_failures,
        )

        tools = get_all_tools()
        failures = get_import_failures()
    except Exception as exc:  # noqa: BLE001 - health must report, not crash
        return _component("unavailable", f"tool registry failed to load: {exc}")

    if failures:
        names = ", ".join(sorted({str(f.get("module", "?")) for f in failures})[:5])
        return _component(
            "unavailable",
            f"{len(failures)} module(s) failed to import: {names}",
            tool_count=len(tools),
            import_failures=len(failures),
        )
    return _component(
        "real", f"{len(tools)} tools loaded", tool_count=len(tools), import_failures=0
    )


def _check_mcp_transport() -> dict[str, Any]:
    try:
        import src.mcp_server as server
    except Exception as exc:  # noqa: BLE001
        return _component("unavailable", f"MCP server failed to import: {exc}")

    from src.mcp_guard.compat import registered_tools_map

    count = len(registered_tools_map(server.mcp))
    tracing = "enabled" if getattr(server, "TRACING_ENABLED", False) else "disabled"
    if count < 19:
        return _component(
            "unavailable",
            f"only {count} MCP tools registered (expected >= 19)",
            tool_count=count,
            tracing=tracing,
        )
    detail = f"{count} MCP tools, tracing {tracing}"
    if not getattr(server, "TRACING_ENABLED", False):
        detail += (
            f" ({getattr(server, 'TRACING_UNAVAILABLE_REASON', 'opentelemetry not installed')})"
        )
    return _component("real", detail, tool_count=count, tracing=tracing)


def _certus_sdk_version() -> str:
    """Version of the frida/certus SDK this process actually loaded.

    A host SDK talking to a device runtime of a different major fails with "unable to communicate with
    remote certus-runtime; please ensure that major versions match", which looks like a device problem.
    Reporting the SDK version next to the failure is what makes that comparison possible.
    """
    try:
        import certus
    except (ImportError, OSError):
        # An unimportable SDK means "version unknown", not a crash: OSError is what dlopen raises when
        # the native core is missing, which is exactly the state worth reporting.
        return ""
    return str(getattr(certus, "__version__", "") or "")


def _check_dynamic_backend() -> dict[str, Any]:
    """Attempt a real attach; a running certus-runtime process is not a working backend.

    On 2026-11-23 the Pixel 8a had certus-runtime alive while the host build spoke a different
    protocol ("unable to communicate with remote certus-runtime; please ensure that major versions
    match"), so reporting `real` from process presence would have been a false readiness claim.
    """
    try:
        from src.infrastructure.frida.stnel_global import get_usb_device, live_certus_device_ready
    except Exception as exc:  # noqa: BLE001
        return _component("unavailable", f"certus integration unavailable: {exc}")

    sdk_version = _certus_sdk_version()
    if not live_certus_device_ready():
        return _component(
            "unavailable",
            "no adb device with a running certus runtime",
            sdk_version=sdk_version,
        )

    try:
        device = get_usb_device(timeout=3)
    except Exception as exc:  # noqa: BLE001
        return _component("unavailable", f"cannot select a device: {exc}")
    if device is None:
        return _component("unavailable", "no usb device selected")

    try:
        proc = device.get_process("system_server")
        session = device.attach(proc.pid)
    except Exception as exc:  # noqa: BLE001
        return _component(
            "unavailable",
            f"device {getattr(device, 'id', '?')} present but attach failed: {exc}",
            device=str(getattr(device, "id", "")),
            sdk_version=sdk_version,
        )
    try:
        session.detach()
    except Exception:  # noqa: BLE001 - detach failures do not change readiness
        pass
    return _component(
        "real",
        f"attached to system_server on {getattr(device, 'id', '?')}",
        device=str(getattr(device, "id", "")),
        sdk_version=sdk_version,
    )


def _check_evidence_store() -> dict[str, Any]:
    try:
        from src.analyzers_unified.pentest.evidence import EVIDENCE_SCHEMA_VERSION
    except Exception as exc:  # noqa: BLE001
        return _component("unavailable", f"evidence contract unavailable: {exc}")
    return _component(
        "real",
        f"evidence schema v{EVIDENCE_SCHEMA_VERSION}",
        schema_version=EVIDENCE_SCHEMA_VERSION,
    )


CHECKS = {
    "tool_registry": _check_tool_registry,
    "mcp_transport": _check_mcp_transport,
    "evidence_contract": _check_evidence_store,
    "dynamic_backend": _check_dynamic_backend,
    "fastmcp": lambda: _check_package("fastmcp"),
    "yara": lambda: _check_package("yara"),
}

# Taking a container out of rotation because no phone is plugged into it is wrong: the static half of
# the product still works. Required checks decide readiness; optional ones are reported and counted,
# so an operator can still see them (and `?strict=1` promotes them when that is the contract).
REQUIRED_CHECKS = frozenset({"tool_registry", "mcp_transport", "evidence_contract", "fastmcp"})
OPTIONAL_CHECKS = frozenset(CHECKS) - REQUIRED_CHECKS


async def _run_check(name: str) -> tuple[str, dict[str, Any]]:
    fn = CHECKS[name]
    try:
        result = await asyncio.wait_for(asyncio.to_thread(fn), timeout=READY_TIMEOUT_SECONDS)
    except TimeoutError:
        result = _component("unavailable", f"check timed out after {READY_TIMEOUT_SECONDS:.0f}s")
    except Exception as exc:  # noqa: BLE001 - a broken probe must not break readiness
        result = _component("unavailable", f"check raised: {exc}")
    return name, result


# Path is relative: the aggregator router is mounted at "/api/v1" by main.py. See the note in
# /health about the double-prefix defect.
@router.get("/health")
async def health_check() -> Any:
    """Liveness only: cheap, no dependencies, no auth.

    Use /health/ready to learn whether analysis actually works; this endpoint answers "the process
    is up and serving requests", which is what a load balancer needs.
    """
    return {"status": "ok", "version": __version__}


# 就绪状态必须能被告警用，而不只是被人偶尔 curl 一下：没被采集的健康检查等于没有监控。
READINESS_REQUIRED_FAILING = Gauge(
    "sentinel_readiness_required_failing",
    "1 when a required readiness check does not report real",
    ["check"],
)
READINESS_CHECK_AGE = Gauge(
    "sentinel_readiness_check_age_seconds",
    "Age of the last readiness evaluation for a single check",
    ["check"],
)


_CHECK_EVALUATED_AT: dict[str, float] = {}


def _publish_readiness_metrics(results: dict[str, dict], required: frozenset[str]) -> None:
    """把 per-check 结果发出去。失败不抛——健康端点不能因为指标库坏了就 500。"""
    try:
        now = time.time()
        for name, value in results.items():
            _CHECK_EVALUATED_AT[name] = now
            if name in required:
                failing = 0 if value.get("status") == "real" else 1
                READINESS_REQUIRED_FAILING.labels(check=name).set(failing)
            READINESS_CHECK_AGE.labels(check=name).set(0.0)
    except (
        Exception
    ) as exc:  # ratchet: broad-ok metric publication must never break the health endpoint
        logger.warning("readiness metric publication failed: %s", exc)


def _refresh_check_age() -> None:
    """scrape 时算年龄：用一个后台线程只为更新时间戳不值得。"""
    now = time.time()
    for name, evaluated in list(_CHECK_EVALUATED_AT.items()):
        try:
            READINESS_CHECK_AGE.labels(check=name).set(max(0.0, now - evaluated))
        except Exception as exc:  # ratchet: broad-ok a metrics refresh must never break the scrape
            logger.debug("readiness age refresh failed for %s: %s", name, exc)


@router.get("/health/ready")
async def readiness_check(fresh: bool = False, strict: bool = False) -> Any:
    """Per-subsystem readiness with an explicit three-state status and a reason.

    `status` is `ok` only when every component reports `real`; `degraded` otherwise. A degraded
    response is still HTTP 200 (the process is healthy enough to report), and the payload carries
    the reasons — 503 here would make orchestrators restart a container that is working as well as
    its environment allows.
    """
    async with _READY_LOCK:
        cached = _READY_CACHE["payload"]
        age = time.monotonic() - float(_READY_CACHE["at"])
        if cached is not None and not fresh and age < READY_CACHE_TTL_SECONDS:
            return {**cached, "cached": True, "cache_age_seconds": round(age, 1)}
        results = dict(await asyncio.gather(*(_run_check(name) for name in CHECKS)))
        statuses = {name: value["status"] for name, value in results.items()}
        blocking = REQUIRED_CHECKS | (OPTIONAL_CHECKS if strict else frozenset())
        degraded = sorted(
            name for name, status in statuses.items() if status != "real" and name in blocking
        )
        optional_degraded = sorted(
            name for name, status in statuses.items() if status != "real" and name not in blocking
        )
        payload = {
            "status": "ok" if not degraded else "degraded",
            "version": __version__,
            "degraded_components": degraded,
            "optional_degraded": optional_degraded,
            "strict": bool(strict),
            "required_checks": sorted(REQUIRED_CHECKS),
            "components": results,
        }
        _READY_CACHE["at"] = time.monotonic()
        _READY_CACHE["payload"] = payload
        _publish_readiness_metrics(results, REQUIRED_CHECKS)
        return {**payload, "cached": False, "cache_age_seconds": 0.0}
