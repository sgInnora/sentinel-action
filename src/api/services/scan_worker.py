"""Scan Worker — Redis BLPOP job processor with tenant isolation.

Job envelope: {scan_id, tenant_id, file_id, file_format, tier, sig}
Worker resolves file_path via ScanRepository (never trusts raw paths from queue).
HMAC signature prevents job tampering.
"""

import hashlib
import hmac
import json
import logging
import os
import pathlib
import signal
import time
from typing import Any


logger = logging.getLogger(__name__)
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
QUEUE_PREFIX = "sentinel:scans"
UPLOAD_ROOT = pathlib.Path(__file__).resolve().parents[2].parent / "data" / "uploads"
_WORKER_SECRET = os.getenv("SENTINEL_WORKER_SECRET", "change-me-in-production")
if _WORKER_SECRET == "change-me-in-production":
    logger.warning("[Worker] SENTINEL_WORKER_SECRET is default — set a real secret in production")
    # Fail-closed in production: refuse to start with default secret
    _env = os.getenv("SENTINEL_ENV", os.getenv("ENVIRONMENT", "development"))
    if _env.lower() in ("production", "prod", "staging"):
        raise RuntimeError(
            "SENTINEL_WORKER_SECRET is default ('change-me-in-production') — "
            "refusing to start in production/staging. Set SENTINEL_WORKER_SECRET env var."
        )
_redis_client = None


def _sign_job(payload: dict) -> str:
    """HMAC-SHA256 signature over canonical job fields."""
    canonical = json.dumps(
        {k: payload[k] for k in sorted(payload) if k != "sig"},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(_WORKER_SECRET.encode(), canonical.encode(), hashlib.sha256).hexdigest()


def _verify_sig(job: dict) -> bool:
    sig = job.get("sig", "")
    if not sig:
        return False
    return hmac.compare_digest(sig, _sign_job(job))


def get_redis() -> Any:
    global _redis_client
    if _redis_client is None:
        try:
            import redis

            _redis_client = redis.from_url(REDIS_URL, decode_responses=True)
        except ImportError:
            pass
    return _redis_client


def enqueue_scan(
    scan_id: str, tenant_id: str, file_id: str, file_format: str, tier: str = "L1"
) -> bool:
    """Enqueue a signed scan job. Callers MUST supply tenant_id and file_id."""
    r = get_redis()
    if not r:
        return False
    try:
        payload = {
            "scan_id": scan_id,
            "tenant_id": tenant_id,
            "file_id": file_id,
            "file_format": file_format,
            "tier": tier,
        }
        payload["sig"] = _sign_job(payload)
        r.rpush(f"{QUEUE_PREFIX}:{tier.lower()}", json.dumps(payload))
        return True
    except Exception as e:
        logger.warning("[Worker] Enqueue failed: %s", e)
        return False


def _resolve_file_path(tenant_id: str, file_id: str, repo: Any) -> str | None:
    """Resolve disk path from DB, then verify it's within UPLOAD_ROOT."""
    fi = repo.get_file(file_id)
    if not fi:
        logger.error("[Worker] file_id %s not found for tenant %s", file_id, tenant_id)
        return None
    disk_path = fi.get("disk_path", "")
    if not disk_path or not os.path.exists(disk_path):
        logger.error("[Worker] disk_path missing or gone: %s", disk_path)
        return None
    resolved = os.path.realpath(disk_path)
    if not resolved.startswith(str(UPLOAD_ROOT.resolve())):
        logger.error("[Worker] Path containment violation: %s", resolved)
        return None
    return resolved


def process_job(job: dict) -> dict[str, Any]:
    """Process a scan job — tenant-scoped, signature-verified."""
    from src.api.services.agent_executor import execute_agent_scan
    from src.api.services.l1_executor import execute_l1_scan
    from src.api.services.l3_executor import execute_l3_scan
    from src.api.services.scan_repository import ScanRepository

    if not _verify_sig(job):
        logger.error("[Worker] SIGNATURE INVALID — dropping job %s", job.get("scan_id"))
        return {"scan_id": job.get("scan_id"), "status": "rejected", "findings": 0}

    sid = job["scan_id"]
    tenant_id = job["tenant_id"]
    file_id = job["file_id"]
    fmt = job.get("file_format", "apk")
    tier = job.get("tier", "L1")

    with ScanRepository(tenant_id=tenant_id) as repo:
        # N4 guard: 原子认领 pending/queued → running。若未赢得认领, 说明该 scan 已被另一
        # worker 认领(重复 enqueue / Redis 重试) → 跳过, 避免重复执行昂贵扫描(L3 675 工具)
        # 及覆写 findings。复用 execute_scan(in-process 路径)同款 claim_scan_for_execution。
        if not repo.claim_scan_for_execution(sid):
            existing = repo.get_scan(sid)
            logger.warning(
                "[Worker] scan %s 已被认领 (status=%s) — 跳过重复 job",
                sid,
                existing.get("status") if existing else "missing",
            )
            return {"scan_id": sid, "status": "skipped_duplicate", "findings": 0}
        fp = _resolve_file_path(tenant_id, file_id, repo)
        if not fp:
            repo.update_scan(sid, {"status": "failed"})
            return {"scan_id": sid, "status": "failed", "findings": 0}

        # tier 分派: L3 → 675 工具 full_scan; AGENT → LLM 自主编排+ai0day; L1/L2 → 30 工具
        if tier == "L3":
            result = execute_l3_scan(fp, fmt)
            findings = result["findings"]
        elif tier == "AGENT":
            result = execute_agent_scan(fp, fmt)
            findings = result["findings"]
        else:
            result = execute_l1_scan(fp, fmt)
            findings = result.get("findings", [])
            if tier == "L2" and findings:
                try:
                    from src.api.services.l2_explainer import execute_l2_pipeline

                    l2 = execute_l2_pipeline(findings)
                    findings = l2.get("enhanced_findings", findings)
                except Exception as e:
                    logger.warning("[Worker] L2 failed: %s", e)
        if repo.get_scan(sid):
            repo.save_findings(sid, findings)
            # Dual-path parity with in-process _run_l3/_run_agent/_run_scan_job:
            # persist stats/report/lifecycle, not only status.
            sts = "done" if result.get("succeeded", 0) > 0 else "failed"
            if result.get("status") in {"done", "failed"}:
                sts = result["status"]
            update = {
                "status": sts,
                "tools_total": result.get("total_tools") or result.get("iterations") or 0,
                "tools_succeeded": result.get("succeeded", 0),
                "duration_seconds": result.get("duration_seconds", 0),
                "final_report": result.get("final_report", ""),
            }
            if "vuln_lifecycle" in result:
                update["vuln_lifecycle"] = result.get("vuln_lifecycle") or {}
            repo.update_scan(sid, update)
    return {"scan_id": sid, "status": "done", "findings": len(findings)}


def worker_loop() -> None:
    r = get_redis()
    if not r:
        logger.error("[Worker] Redis unavailable")
        return
    # agent tier: enqueue_scan:67 推 {QUEUE_PREFIX}:agent (tier.lower()), 原 queues 缺 agent
    # 致 AGENT tier scan 永不被 BLPOP 消费 (积压)
    queues = [f"{QUEUE_PREFIX}:{t}" for t in ("l1", "l2", "l3", "agent")]
    logger.info(f"[Worker] Listening: {queues}")
    running = True

    def stop(s: Any, f: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while running:
        try:
            result = r.blpop(queues, timeout=1)
            if result is None:
                continue
            _, job_json = result
            job = json.loads(job_json)
            logger.info(f"[Worker] Processing {job.get('scan_id')}")
            process_job(job)
        except KeyboardInterrupt:
            break
        except Exception as e:
            logger.error(f"[Worker] Error: {e}")
            time.sleep(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    worker_loop()
