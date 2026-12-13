"""
Prometheus Metrics Endpoints for Innora-Sentinel
Date: 2025-06-06 08:03
Purpose: Expose application-level metrics for enhanced monitoring
Strict compliance with CLAUDE.md rules - real execution date used
"""

import asyncio
import ipaddress
import logging
import os
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    Info,
    generate_latest,
)
from starlette.responses import Response


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# /metrics scrape access control
# ---------------------------------------------------------------------------

# Built-in private/loopback networks that Prometheus scrapers typically run on.
_SCRAPE_BUILTIN_NETWORKS: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.IPv4Network("127.0.0.0/8"),  # loopback
    ipaddress.IPv6Network("::1/128"),  # IPv6 loopback
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC-1918 class A
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC-1918 class B
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC-1918 class C
]


def _parse_allowlist(raw: str) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse a comma-separated list of CIDR/IP strings into network objects.

    Malformed entries are logged and skipped.
    """
    import logging

    _log = logging.getLogger(__name__)
    result: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            # strict=False allows host bits set (e.g. 10.0.0.1/8 → 10.0.0.0/8)
            result.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            _log.warning("METRICS_SCRAPE_ALLOWLIST: invalid entry %r — skipped", token)
    return result


def _build_scrape_allowlist() -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Return the effective allowlist: built-ins + any extras from env var."""
    extra_raw = os.getenv("METRICS_SCRAPE_ALLOWLIST", "")
    extra = _parse_allowlist(extra_raw) if extra_raw.strip() else []
    return _SCRAPE_BUILTIN_NETWORKS + extra


def is_scrape_allowed(ip_str: str) -> bool:
    """Return True if *ip_str* falls within the scrape allowlist.

    Handles IPv4-mapped IPv6 addresses (``::ffff:127.0.0.1``) transparently.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
        # Unwrap IPv4-mapped IPv6 (::ffff:x.x.x.x) to plain IPv4
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
    except ValueError:
        return False

    for net in _build_scrape_allowlist():
        # Compare only same-family networks to avoid TypeError
        if isinstance(addr, ipaddress.IPv4Address) and isinstance(net, ipaddress.IPv4Network):
            if addr in net:
                return True
        elif isinstance(addr, ipaddress.IPv6Address) and isinstance(net, ipaddress.IPv6Network):
            if addr in net:
                return True
    return False


def _get_client_ip(request: Request) -> str:
    """Extract the real client IP, honouring X-Forwarded-For if present."""
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        # X-Forwarded-For: client, proxy1, proxy2 — take leftmost (client)
        return forwarded_for.split(",")[0].strip()
    if request.client:
        return request.client.host
    return ""


async def _require_scrape_access(request: Request) -> None:
    """FastAPI dependency: allow allowlisted IPs freely; others need API key.

    API key is read from the ``X-API-Key`` header and compared against the
    ``METRICS_API_KEY`` environment variable.  If ``METRICS_API_KEY`` is not
    set, non-allowlisted access is denied entirely (fail-closed).
    """
    client_ip = _get_client_ip(request)
    if is_scrape_allowed(client_ip):
        return  # trusted scraper — no key required

    # Non-allowlisted: require API key
    api_key = os.getenv("METRICS_API_KEY", "")
    if not api_key:
        raise HTTPException(
            status_code=403,
            detail=(
                "Metrics scrape access denied: client IP not in allowlist and "
                "METRICS_API_KEY is not configured."
            ),
        )
    provided = request.headers.get("X-API-Key", "")
    if provided != api_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing X-API-Key for metrics access.",
        )


# ---------------------------------------------------------------------------
# Real infrastructure probes (anti-deception rule #9)
#
# metrics_endpoints previously published hardcoded constants (98.11 / 93.91 /
# 85.0 …) to Prometheus and returned them from /health — permanently green,
# fully decoupled from real system state.  These helpers probe the *actual*
# Redis / PostgreSQL instances and return ``None`` (→ honest "unavailable")
# when the source is unreachable.  We NEVER fabricate a number.
# ---------------------------------------------------------------------------


def _get_redis_client() -> None:
    """Best-effort real Redis client. Returns ``None`` if unreachable.

    Uses the same REDIS_URL convention as scan_worker / saas_auth. Short
    timeouts keep /health and /metrics responsive when Redis is down.
    """
    try:
        import redis  # lazy — module must import cleanly without redis installed

        url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        client = redis.from_url(
            url, decode_responses=True, socket_timeout=1, socket_connect_timeout=1
        )
        client.ping()
        return client
    except Exception:
        return None


def _probe_redis_cache_metrics(client: Optional[Any] = None) -> Optional[Dict[str, Any]]:
    """Probe real Redis hit ratio + memory from ``INFO``.

    Returns ``None`` when Redis is unreachable. ``hit_ratio`` is ``None`` when
    Redis is reachable but has served no keyspace traffic yet (never fabricate
    a 0/100 in that case).
    """
    c = client if client is not None else _get_redis_client()
    if c is None:
        return None
    try:
        stats = c.info("stats")
        hits = int(stats.get("keyspace_hits", 0))
        misses = int(stats.get("keyspace_misses", 0))
        total = hits + misses
        hit_ratio = round(hits / total * 100, 2) if total > 0 else None
        mem = c.info("memory")
        used_memory = int(mem.get("used_memory", 0))
        return {
            "hit_ratio": hit_ratio,
            "keyspace_hits": hits,
            "keyspace_misses": misses,
            "used_memory_bytes": used_memory,
        }
    except Exception:
        return None


def _probe_db_cache_ratio(session_factory: Optional[Any] = None) -> Optional[float]:
    """Probe real PostgreSQL buffer-cache hit ratio from ``pg_stat_database``.

    Returns ``None`` when no DB is reachable (honest unavailable). Also doubles
    as a liveness probe — a returned float proves ``SELECT`` executed.
    """
    try:
        from sqlalchemy import text

        if session_factory is not None:
            ctx = session_factory()
        else:
            from src.infrastructure.database.connection import get_db_session

            ctx = get_db_session()
        with ctx as session:
            row = session.execute(
                text(
                    "SELECT sum(blks_hit) AS hit, "
                    "sum(blks_hit + blks_read) AS total FROM pg_stat_database"
                )
            ).fetchone()
        if row is None or not row.total:
            return None
        return round(float(row.hit) / float(row.total) * 100, 2)
    except Exception:
        return None


# Prometheus metrics registry
REGISTRY = CollectorRegistry()

# Application metrics
REQUEST_COUNT = Counter(
    "innora_http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
    registry=REGISTRY,
)

REQUEST_DURATION = Histogram(
    "innora_http_request_duration_seconds",
    "HTTP request duration",
    ["method", "endpoint"],
    registry=REGISTRY,
)

# Database optimization metrics
DATABASE_QUERY_DURATION = Histogram(
    "innora_database_query_duration_seconds",
    "Database query duration",
    ["query_type", "table", "has_cache_hit"],
    registry=REGISTRY,
)

DATABASE_CACHE_HIT_RATIO = Gauge(
    "innora_database_cache_hit_ratio", "Database cache hit ratio percentage", registry=REGISTRY
)

DATABASE_INDEX_USAGE = Counter(
    "innora_database_index_scans_total",
    "Database index scan count",
    ["index_name", "table_name"],
    registry=REGISTRY,
)

# Cache optimization metrics
CACHE_OPERATIONS = Counter(
    "innora_cache_operations_total",
    "Cache operations count",
    ["operation", "result", "cache_type"],
    registry=REGISTRY,
)

CACHE_HIT_RATIO = Gauge(
    "innora_cache_hit_ratio", "Cache hit ratio percentage", ["cache_type"], registry=REGISTRY
)

CACHE_OPERATION_DURATION = Histogram(
    "innora_cache_operation_duration_seconds",
    "Cache operation duration",
    ["operation", "cache_type"],
    registry=REGISTRY,
)

CACHE_MEMORY_USAGE = Gauge(
    "innora_cache_memory_usage_bytes",
    "Cache memory usage in bytes",
    ["cache_type"],
    registry=REGISTRY,
)

# AI service metrics
AI_ANALYSIS_DURATION = Histogram(
    "innora_ai_analysis_duration_seconds",
    "AI analysis duration",
    ["model_provider", "analysis_type", "cache_status"],
    registry=REGISTRY,
)

AI_ANALYSIS_COUNT = Counter(
    "innora_ai_analysis_total",
    "Total AI analysis requests",
    ["model_provider", "analysis_type", "result"],
    registry=REGISTRY,
)

AI_COST_SAVINGS = Counter(
    "innora_ai_cost_savings_total",
    "AI cost savings from caching",
    ["model_provider"],
    registry=REGISTRY,
)

# Analysis performance metrics
ANALYSIS_QUEUE_SIZE = Gauge(
    "innora_analysis_queue_size", "Analysis queue size", ["queue_type"], registry=REGISTRY
)

ANALYSIS_PROCESSING_TIME = Histogram(
    "innora_analysis_processing_seconds",
    "Analysis processing time",
    ["analysis_type", "file_type"],
    registry=REGISTRY,
)

ANALYSIS_RESULTS_COUNT = Counter(
    "innora_analysis_results_total",
    "Analysis results count",
    ["analysis_type", "status", "file_type"],
    registry=REGISTRY,
)

# System resource metrics
SYSTEM_MEMORY_USAGE = Gauge(
    "innora_system_memory_usage_bytes", "System memory usage", ["component"], registry=REGISTRY
)

ACTIVE_CONNECTIONS = Gauge(
    "innora_active_connections", "Active connections count", ["connection_type"], registry=REGISTRY
)

# Business metrics
USER_ACTIVITY = Counter(
    "innora_user_activity_total",
    "User activity events",
    ["activity_type", "user_type"],
    registry=REGISTRY,
)

SECURITY_ALERTS = Counter(
    "innora_security_alerts_total",
    "Security alerts generated",
    ["severity", "alert_type"],
    registry=REGISTRY,
)

# Performance optimization impact metrics
OPTIMIZATION_IMPACT = Gauge(
    "innora_optimization_impact_ratio",
    "Performance optimization impact ratio",
    ["optimization_type"],
    registry=REGISTRY,
)

# ---------------------------------------------------------------------------
# Core runtime state
# ---------------------------------------------------------------------------
# These are the numbers an operator reaches for first when the service misbehaves, and every one of
# them was previously only obtainable by reading code: how many tools the registry really loaded,
# how many background workers are alive (the cap is what stopped the interpreter from dying with
# Bus error), and how many refused to start.

CORE_TOOL_COUNT = Gauge(
    "sentinel_registry_tools",
    "Tools the registry exposes at runtime",
    registry=REGISTRY,
)

CORE_TOOL_IMPORT_FAILURES = Gauge(
    "sentinel_registry_import_failures",
    "Registered modules that failed to import (a tool silently missing is worse than a crash)",
    registry=REGISTRY,
)

CORE_BACKGROUND_WORKERS = Gauge(
    "sentinel_background_workers_live",
    "Live background worker threads (capped by MAX_LIVE_WORKERS)",
    registry=REGISTRY,
)

CORE_BACKGROUND_REFUSED = Gauge(
    "sentinel_background_workers_refused",
    "Workers that were refused because the live cap was reached",
    registry=REGISTRY,
)

CORE_MCP_TOOLS = Gauge(
    "sentinel_mcp_tools",
    "Tools advertised over MCP",
    registry=REGISTRY,
)

COLLECTOR_FAILURES = Counter(
    "sentinel_metrics_collector_failures_total",
    "Collectors that raised during a scrape (the scrape still answers, with this counted)",
    ["collector"],
    registry=REGISTRY,
)


def _collect_core_runtime_metrics() -> Dict[str, Any]:
    """Populate the core gauges, reporting each failure instead of guessing a value.

    A metrics endpoint that raises because one source is missing takes the whole scrape down; one
    that invents a zero looks healthy while nothing is loaded. So each probe is independent and the
    outcome is returned for the caller to log.
    """
    result: Dict[str, Any] = {}
    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_registry import (
            get_all_tools,
            get_import_failures,
        )

        tools = get_all_tools()
        failures = get_import_failures()
        CORE_TOOL_COUNT.set(len(tools))
        CORE_TOOL_IMPORT_FAILURES.set(len(failures))
        result["tools"] = len(tools)
        result["import_failures"] = len(failures)
    except Exception as exc:  # noqa: BLE001  # ratchet: broad-ok - the failure is returned as tools_error
        result["tools_error"] = f"{type(exc).__name__}: {exc}"

    try:
        from src.core.background import live_count, refused_names

        CORE_BACKGROUND_WORKERS.set(live_count())
        CORE_BACKGROUND_REFUSED.set(len(refused_names()))
        result["background_live"] = live_count()
        result["background_refused"] = len(refused_names())
    except Exception as exc:  # noqa: BLE001  # ratchet: broad-ok - the failure is returned as background_error
        result["background_error"] = f"{type(exc).__name__}: {exc}"

    try:
        from src.mcp_server import ENVELOPED_TOOL_COUNT

        CORE_MCP_TOOLS.set(ENVELOPED_TOOL_COUNT)
        result["mcp_tools"] = ENVELOPED_TOOL_COUNT
    except Exception as exc:  # noqa: BLE001 - importing the MCP server is optional here  # ratchet: broad-ok - the import failure is returned as mcp_error
        result["mcp_error"] = f"{type(exc).__name__}: {exc}"

    try:
        # 阶段心跳与外部后端「已在飞多久」都是「现在 - 上次进展」这类读数，在 scrape 时计算，
        # 不需要额外线程：挂住的调用会随时间增长，正常完成的会归零。
        from src.core.stage_heartbeat import publish_all

        publish_all()
        result["heartbeat"] = "published"
    except Exception as exc:  # noqa: BLE001 - a metrics probe must never break the scrape  # ratchet: broad-ok - the failure is returned as heartbeat_error
        result["heartbeat_error"] = f"{type(exc).__name__}: {exc}"

    try:
        # 就绪检查的年龄同样在 scrape 时算：/health/ready 的缓存意味着「多久没人问过」本身
        # 就是一条信息——依赖在上次检查之后坏掉时，年龄越大越不该相信那个 ok。
        from src.api.routers.health import _refresh_check_age

        _refresh_check_age()
        result["readiness_age"] = "refreshed"
    except Exception as exc:  # noqa: BLE001 - a metrics probe must never break the scrape  # ratchet: broad-ok - the failure is returned as readiness_age_error
        result["readiness_age_error"] = f"{type(exc).__name__}: {exc}"

    try:
        # 线程/句柄/RSS：这一轮所有「跑完不退出」的问题在崩溃前唯一的征兆就是线程数在涨。
        from src.core.process_saturation import collect as collect_saturation

        saturation = collect_saturation()
        result["threads"] = saturation.threads
        result["threads_non_daemon"] = saturation.threads_non_daemon
        result["threads_headroom"] = saturation.thread_headroom
    except Exception as exc:  # noqa: BLE001 - a metrics probe must never break the scrape  # ratchet: broad-ok - the failure is returned as saturation_error
        result["saturation_error"] = f"{type(exc).__name__}: {exc}"

    return result


# Initialize router
router = APIRouter(prefix="/metrics", tags=["metrics"])


class MetricsCollector:
    """Metrics collection and aggregation service.

    Stateless: each ``collect_*`` method probes the real Redis / PostgreSQL
    infrastructure on demand (see module-level ``_probe_*`` helpers) and reports
    honest ``available=False`` when the source is unreachable.
    """

    async def collect_database_metrics(self) -> Dict[str, Any]:
        """Collect database cache-hit ratio from a real ``pg_stat_database`` probe.

        Honest semantics (anti-deception rule #9): when no PostgreSQL is
        reachable, report ``available=False`` with null values and do NOT push
        a fabricated number to the gauge.
        """
        ratio = _probe_db_cache_ratio()
        if ratio is None:
            return {"available": False, "cache_hit_ratio": None}
        DATABASE_CACHE_HIT_RATIO.set(ratio)
        return {"available": True, "cache_hit_ratio": ratio}

    async def collect_cache_metrics(self) -> Dict[str, Any]:
        """Collect Redis cache metrics from a real ``INFO`` probe.

        Unreachable Redis → ``available=False`` + null (no fabricated 93.91).
        """
        m = _probe_redis_cache_metrics()
        if m is None:
            return {"available": False, "hit_ratio": None}
        if m.get("hit_ratio") is not None:
            CACHE_HIT_RATIO.labels(cache_type="redis").set(m["hit_ratio"])
        CACHE_MEMORY_USAGE.labels(cache_type="redis").set(m.get("used_memory_bytes", 0))
        return {"available": True, **m}

    async def collect_ai_metrics(self) -> Dict[str, Any]:
        """AI-cache telemetry.

        No live source is wired for AI analysis cache stats. Rather than
        fabricate constants (was 85.0 / 82.5), report unavailable so monitoring
        reflects that this signal is not yet instrumented.
        """
        return {
            "available": False,
            "cache_hit_ratio": None,
            "cost_savings_percentage": None,
        }

    async def collect_optimization_impact(self) -> Dict[str, Any]:
        """Optimization-impact ratios.

        These were historical benchmark constants (3.2x / 372.4x), not live
        measurements — publishing them to live gauges is deceptive. Report
        unavailable until a real before/after measurement source exists.
        """
        return {"available": False}


# Global metrics collector instance (stateless — probes infra on demand)
metrics_collector = MetricsCollector()


@router.get(
    "/",
    response_class=Response,
    responses={200: {"content": {"text/plain": {}}}},
    dependencies=[Depends(_require_scrape_access)],
)
async def get_prometheus_metrics(request: Request) -> Any:
    """
    Prometheus metrics endpoint — returns metrics in Prometheus text format.

    Access control (applied in order):
    1. Client IP in allowlist (loopback / RFC-1918 / METRICS_SCRAPE_ALLOWLIST) → allowed, no key.
    2. Otherwise → X-API-Key header must match METRICS_API_KEY env var.
    3. METRICS_API_KEY not configured → non-allowlist access denied (fail-closed).
    """
    # Each collector is isolated. A scrape that returns 500 because the database probe timed out
    # takes the monitoring down exactly when it is needed; the failure is counted instead, so a gap
    # in the data is visible as `sentinel_metrics_collector_failures_total` rather than as an outage.
    failures: Dict[str, str] = {}
    for name, probe in (
        ("database", metrics_collector.collect_database_metrics),
        ("cache", metrics_collector.collect_cache_metrics),
        ("ai", metrics_collector.collect_ai_metrics),
        ("optimization", metrics_collector.collect_optimization_impact),
    ):
        try:
            await probe()
        except Exception as exc:  # noqa: BLE001  # ratchet: broad-ok - counted in COLLECTOR_FAILURES and logged
            failures[name] = f"{type(exc).__name__}: {exc}"
            COLLECTOR_FAILURES.labels(collector=name).inc()

    core = _collect_core_runtime_metrics()
    for key, value in core.items():
        if key.endswith("_error"):
            failures[key.removesuffix("_error")] = value
            COLLECTOR_FAILURES.labels(collector=key.removesuffix("_error")).inc()
    if failures:
        logger.warning("metrics_scrape_incomplete: %s", failures)

    try:
        data = generate_latest(REGISTRY)
    except Exception as e:  # noqa: BLE001 - this one really is fatal for a scrape
        raise HTTPException(status_code=500, detail=f"Failed to render metrics: {e!s}")
    return Response(content=data, media_type=CONTENT_TYPE_LATEST)


@router.get("/business", response_model=Dict[str, Any])
async def get_business_metrics() -> Any:
    """
    Business metrics endpoint
    Returns business-level KPIs and statistics
    """
    # Business KPIs (throughput, active users, vulns-found …) have no wired
    # real source. Rather than fabricate constants (was 45.2 / 96.8 / 372.4 …),
    # report unavailable — anti-deception rule #9. Wire real DB aggregate
    # queries (COUNT analyses / users / findings) to populate this later.
    return {
        "available": False,
        "note": (
            "Business metrics not yet instrumented — no live data source wired. "
            "Fabricated placeholder KPIs removed (anti-deception)."
        ),
    }


@router.get("/performance", response_model=Dict[str, Any])
async def get_performance_metrics() -> Any:
    """
    Performance metrics endpoint
    Returns detailed performance statistics
    """
    try:
        # Collect performance metrics from our optimizations
        performance_metrics = {
            "database_performance": await metrics_collector.collect_database_metrics(),
            "cache_performance": await metrics_collector.collect_cache_metrics(),
            "ai_performance": await metrics_collector.collect_ai_metrics(),
            "optimization_impact": await metrics_collector.collect_optimization_impact(),
            "timestamp": datetime.now(UTC).isoformat(),
        }

        return performance_metrics

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to collect performance metrics: {e!s}")


@router.get("/health", response_model=Dict[str, Any])
async def get_health_metrics() -> Any:
    """
    Health metrics endpoint
    Returns system health and status
    """
    # Real liveness — probe actual Redis / PostgreSQL, report true state.
    # Previously every component was hardcoded "healthy" with fabricated
    # metrics → permanently green regardless of a dead DB/Redis (rule #9).
    redis_metrics = _probe_redis_cache_metrics()
    db_ratio = _probe_db_cache_ratio()

    db_status = "healthy" if db_ratio is not None else "unavailable"
    cache_status = "healthy" if redis_metrics is not None else "unavailable"

    health_metrics = {
        # AI-service liveness is not instrumented; do not claim "healthy".
        "status": (
            "healthy" if db_status == "healthy" and cache_status == "healthy" else "degraded"
        ),
        "database": {
            "status": db_status,
            "cache_hit_ratio": db_ratio,
        },
        "cache": {
            "status": cache_status,
            "hit_ratio": (redis_metrics or {}).get("hit_ratio"),
            "used_memory_bytes": (redis_metrics or {}).get("used_memory_bytes"),
        },
        "ai_services": {
            "status": "unknown",  # no live probe wired — honest, not "healthy"
            "active_models": None,
        },
        "monitoring": {
            "status": "healthy",  # the metrics endpoint itself is serving
            "metrics_collected": True,
            "last_collection": datetime.now(UTC).isoformat(),
        },
    }

    return health_metrics


# Middleware for automatic request metrics collection
async def track_request_metrics(request: Any, call_next: Any) -> Any:
    """Middleware to track request metrics"""
    start_time = time.time()

    response = await call_next(request)

    duration = time.time() - start_time

    # Update Prometheus metrics
    REQUEST_COUNT.labels(
        method=request.method, endpoint=request.url.path, status=response.status_code
    ).inc()

    REQUEST_DURATION.labels(method=request.method, endpoint=request.url.path).observe(duration)

    return response


# Helper functions for metric collection
def record_database_query(
    query_type: str, table: str, duration: float, cache_hit: bool = False
) -> None:
    """Record database query metrics"""
    DATABASE_QUERY_DURATION.labels(
        query_type=query_type, table=table, has_cache_hit=str(cache_hit)
    ).observe(duration)


def record_cache_operation(
    operation: str, cache_type: str, duration: float, success: bool = True
) -> None:
    """Record cache operation metrics"""
    CACHE_OPERATIONS.labels(
        operation=operation, result="success" if success else "error", cache_type=cache_type
    ).inc()

    CACHE_OPERATION_DURATION.labels(operation=operation, cache_type=cache_type).observe(duration)


def record_ai_analysis(
    provider: str, analysis_type: str, duration: float, cache_hit: bool = False
) -> None:
    """Record AI analysis metrics"""
    AI_ANALYSIS_DURATION.labels(
        model_provider=provider,
        analysis_type=analysis_type,
        cache_status="hit" if cache_hit else "miss",
    ).observe(duration)

    AI_ANALYSIS_COUNT.labels(
        model_provider=provider, analysis_type=analysis_type, result="success"
    ).inc()
