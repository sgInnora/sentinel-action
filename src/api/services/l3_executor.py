"""L3 Agentic executor — 确定性 675 工具 full_scan 深度扫描 (SaaS L3 tier).

对称于 l1_executor.execute_l1_scan (30 工具), 供两条执行路径共享:
- saas_scans._run_scan_job (in-process BackgroundTasks)
- scan_worker.process_job (Redis worker, 持久化, 解决 restart 风险)

同步接口 (内部 asyncio.run 包装 async sentinel_full_scan), 返回 execute_l1_scan 兼容
格式, findings 字段对齐 SaaS Finding schema。
"""

import asyncio
import json
import logging
import os
import shutil
import tempfile
import time
from typing import Any, Dict, List


logger = logging.getLogger(__name__)

# full_scan unified findings confidence(str) → SaaS Finding confidence(float)
_CONF_MAP = {"high": 0.9, "medium": 0.6, "low": 0.3, "info": 0.2}


def _convert_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """full_scan findings_unified.json → SaaS Finding 字段对齐 (纯函数, 可测).

    source_tools(list)→tool_name(str); line_number→line_start; confidence str→float。
    """
    for fnd in findings:
        if "tool_name" not in fnd and fnd.get("source_tools"):
            fnd["tool_name"] = ",".join(fnd["source_tools"][:3])
        if "line_start" not in fnd and "line_number" in fnd:
            fnd["line_start"] = fnd.get("line_number")
        if isinstance(fnd.get("confidence"), str):
            fnd["confidence"] = _CONF_MAP.get(fnd["confidence"], 0.5)
    return findings


def _run_full_scan_sync(file_path: str, output_dir: str, file_format: str) -> Any:
    """同步跑 async sentinel_full_scan (worker 无 loop → asyncio.run; 有 loop → 新 loop)。"""
    from src.analyzers_unified.ai.agentic_workflow.full_scan import sentinel_full_scan

    def _coro() -> Any:
        return sentinel_full_scan(
            file_path,
            output_dir=output_dir,
            file_format=file_format,
        )

    try:
        return asyncio.run(_coro())
    except RuntimeError as e:
        # 仅"已有运行中 event loop"才 fallback 到新 loop; 其他 RuntimeError
        # (如 full_scan 内部 angr/numpy 抛的) 必须 re-raise, 否则 new_event_loop
        # 重跑 _coro() = 双重执行 + 掩盖真实错误。
        if "event loop" not in str(e).lower():
            raise
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_coro())
        finally:
            loop.close()


def execute_l3_scan(file_path: str, file_format: str = "apk") -> Dict[str, Any]:
    """L3: 确定性 675 工具 full_scan → findings(转换) + 统计 (execute_l1_scan 兼容格式).

    注: full_scan 10-60min/APK。返回 {status, findings, succeeded, total_tools, failed,
    duration_seconds}。findings 从 full_scan 落盘 findings_unified.json 读取并字段对齐。
    """
    start = time.time()
    out_dir = tempfile.mkdtemp(prefix="saas_l3_")
    try:
        report = _run_full_scan_sync(file_path, out_dir, file_format)

        findings: List[Dict[str, Any]] = []
        uf_path = os.path.join(out_dir, "findings_unified.json")
        if os.path.exists(uf_path):
            try:
                with open(uf_path, encoding="utf-8") as f:
                    findings = json.load(f).get("findings", [])
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("[L3] findings_unified.json 读取失败: %s", e)
        findings = _convert_findings(findings)

        # full_scan 落盘的自然语言深度报告 (security_report.md) → final_report (供 SaaS 持久化)
        final_report = ""
        md_path = os.path.join(out_dir, "security_report.md")
        if os.path.exists(md_path):
            try:
                with open(md_path, encoding="utf-8") as f:
                    final_report = f.read()
            except OSError as e:
                logger.warning("[L3] security_report.md 读取失败: %s", e)

        # Top1 ASPM: full_scan vuln_lifecycle.json → SaaS L3 结果面 (目录即将 rmtree)
        lifecycle: Dict[str, Any] = {}
        lc_path = os.path.join(out_dir, "vuln_lifecycle.json")
        if os.path.exists(lc_path):
            try:
                with open(lc_path, encoding="utf-8") as f:
                    lifecycle = json.load(f)
                # strip accidental non-serializable leftovers
                lifecycle.pop("manager", None)
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("[L3] vuln_lifecycle.json 读取失败: %s", e)
                lifecycle = {
                    "success": False,
                    "backend_status": "unavailable",
                    "error": str(e)[:200],
                }
        else:
            lifecycle = {
                "success": True,
                "backend_status": "unavailable",
                "created_count": 0,
                "note": "vuln_lifecycle.json not produced (disabled or no findings)",
            }

        succeeded = getattr(report, "succeeded", 0)
        total = getattr(report, "total_tools", 0)
        elapsed = round(time.time() - start, 3)
        logger.info(
            "[L3] full_scan done: %d/%d tools, %d findings, lifecycle=%s, %.1fs",
            succeeded,
            total,
            len(findings),
            lifecycle.get("created_count"),
            elapsed,
        )
        return {
            "status": "done" if succeeded > 0 else "failed",
            "findings": findings,
            "final_report": final_report,
            "vuln_lifecycle": lifecycle,
            "succeeded": succeeded,
            "total_tools": total,
            "failed": max(total - succeeded, 0),
            "duration_seconds": elapsed,
        }
    finally:
        # findings/final_report 已读入内存 → 清理临时目录, 防 /tmp 累积
        # 敏感 APK 分析产物 (md/JSON/SARIF/HTML 每次 10-50MB)。
        shutil.rmtree(out_dir, ignore_errors=True)
