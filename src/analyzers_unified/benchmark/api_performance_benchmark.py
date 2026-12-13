"""API Performance Benchmark — API 性能基准

目标: 实测所有 API 端点的响应时间、P95、吞吐量，建立性能基线
维度: UI/UX/性能/交互体验 (目标: "从ui/us到性能以及交互体验和技术所有指标")
"""

from __future__ import annotations

import json
import logging
import statistics
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)

PERF_TARGETS = {
    "p50_ms": 50,
    "p95_ms": 200,
    "p99_ms": 500,
    "throughput_rps": 100,
    "error_rate": 0.01,
}


@dataclass
class EndpointResult:
    endpoint: str
    method: str
    status_codes: list[int] = field(default_factory=list)
    latencies_ms: list[float] = field(default_factory=list)
    errors: int = 0
    total_requests: int = 0

    @property
    def p50(self) -> float:
        return statistics.median(self.latencies_ms) if self.latencies_ms else 0

    @property
    def p95(self) -> float:
        if not self.latencies_ms:
            return 0
        s = sorted(self.latencies_ms)
        return s[min(int(len(s) * 0.95), len(s) - 1)]

    @property
    def p99(self) -> float:
        if not self.latencies_ms:
            return 0
        s = sorted(self.latencies_ms)
        return s[min(int(len(s) * 0.99), len(s) - 1)]

    @property
    def avg(self) -> float:
        return statistics.mean(self.latencies_ms) if self.latencies_ms else 0

    @property
    def error_rate(self) -> float:
        return self.errors / self.total_requests if self.total_requests else 0

    @property
    def throughput_rps(self) -> float:
        if not self.latencies_ms:
            return 0
        total_sec = sum(self.latencies_ms) / 1000
        return len(self.latencies_ms) / total_sec if total_sec > 0 else 0

    @property
    def meets_target(self) -> bool:
        return (
            self.p95 <= PERF_TARGETS["p95_ms"]
            and self.p99 <= PERF_TARGETS["p99_ms"]
            and self.error_rate <= PERF_TARGETS["error_rate"]
        )

    def to_dict(self) -> dict:
        return {
            "endpoint": self.endpoint,
            "method": self.method,
            "total_requests": self.total_requests,
            "errors": self.errors,
            "avg_ms": round(self.avg, 3),
            "p50_ms": round(self.p50, 3),
            "p95_ms": round(self.p95, 3),
            "p99_ms": round(self.p99, 3),
            "throughput_rps": round(self.throughput_rps, 1),
            "error_rate": round(self.error_rate, 4),
            "meets_target": self.meets_target,
        }


@dataclass
class PerformanceReport:
    results: list[EndpointResult]
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def total_endpoints(self) -> int:
        return len(self.results)

    @property
    def passing_endpoints(self) -> int:
        return sum(1 for r in self.results if r.meets_target)

    @property
    def overall_pass(self) -> bool:
        return self.passing_endpoints == self.total_endpoints and self.total_endpoints > 0

    @property
    def avg_p95(self) -> float:
        return statistics.mean(r.p95 for r in self.results) if self.results else 0

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at,
            "targets": PERF_TARGETS,
            "total_endpoints": self.total_endpoints,
            "passing_endpoints": self.passing_endpoints,
            "overall_pass": self.overall_pass,
            "avg_p95_ms": round(self.avg_p95, 3),
            "results": [r.to_dict() for r in self.results],
        }


class APIPerformanceBenchmark:
    """API 性能基准测试"""

    TEST_ENDPOINTS = [
        ("GET", "/integrations/compliance/readiness"),
        ("GET", "/integrations/rules"),
        ("GET", "/integrations/pricing"),
        ("GET", "/integrations/quota?tenant_id=perf&tier=free"),
        ("GET", "/integrations/funding/pitch-deck"),
        ("GET", "/integrations/funding/investor-summary"),
        ("GET", "/integrations/partners/summary"),
        ("GET", "/integrations/brand/summary"),
        ("GET", "/integrations/gtm/strategy"),
        ("GET", "/integrations/marketplace/listings"),
        ("GET", "/integrations/status"),
        ("GET", "/integrations/regions"),
        ("GET", "/integrations/training/modules"),
        ("GET", "/integrations/whitelabel?partner_id=default"),
    ]

    def __init__(self, requests_per_endpoint: int = 20) -> None:
        self.requests_per_endpoint = requests_per_endpoint

    def run(self) -> PerformanceReport:
        from fastapi.testclient import TestClient

        from src.api.app import app
        from src.api.services.auth import require_principal

        # These endpoints require a principal now; this benchmark measures latency, not
        # authentication, so a fixed principal is injected instead of benchmarking the 401 path.
        # Authentication coverage lives in tests/ci/test_api_auth_coverage.py.
        previous = app.dependency_overrides.get(require_principal)
        app.dependency_overrides[require_principal] = lambda: {
            "kind": "api_key",
            "principal": "tenant:perf",
            "tenant": "perf",
        }
        try:
            return self._run_with_client(TestClient(app))
        finally:
            if previous is None:
                app.dependency_overrides.pop(require_principal, None)
            else:
                app.dependency_overrides[require_principal] = previous

    def _run_with_client(self, client: Any) -> PerformanceReport:
        results: list[EndpointResult] = []
        for method, path in self.TEST_ENDPOINTS:
            result = EndpointResult(endpoint=path, method=method)
            for _ in range(self.requests_per_endpoint):
                t0 = time.perf_counter()
                try:
                    r = client.get(path) if method == "GET" else client.post(path)
                    elapsed = (time.perf_counter() - t0) * 1000
                    result.latencies_ms.append(elapsed)
                    result.status_codes.append(r.status_code)
                    result.total_requests += 1
                    if r.status_code >= 400:
                        result.errors += 1
                except Exception as e:
                    elapsed = (time.perf_counter() - t0) * 1000
                    result.latencies_ms.append(elapsed)
                    result.total_requests += 1
                    result.errors += 1
                    logger.warning(f"Request error {path}: {e}")
            results.append(result)
        return PerformanceReport(results=results)

    @classmethod
    def save_report(cls, report: PerformanceReport, output_path: str) -> None:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        print(f"Performance report saved to: {output_path}")

    @classmethod
    def generate_html_report(cls, report: PerformanceReport, output_path: str) -> None:
        rows = ""
        for r in report.results:
            status = "✅" if r.meets_target else "❌"
            rows += (
                f"<tr><td>{status}</td><td>{r.method}</td><td>{r.endpoint}</td>"
                f"<td>{r.avg:.2f}</td><td>{r.p50:.2f}</td><td>{r.p95:.2f}</td>"
                f"<td>{r.p99:.2f}</td><td>{r.throughput_rps:.0f}</td>"
                f"<td>{r.error_rate:.4f}</td></tr>"
            )
        overall = "PASS ✅" if report.overall_pass else "FAIL ❌"
        html = f"""<!DOCTYPE html>
<html><head><title>API Performance Benchmark</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 40px; background: #0d1117; color: #c9d1d9; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #30363d; padding: 8px; text-align: left; }}
th {{ background: #161b22; color: #58a6ff; }}
h1 {{ color: #58a6ff; }}
.summary {{ display: flex; gap: 20px; margin: 20px 0; }}
.card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }}
.card .value {{ font-size: 1.8rem; font-weight: 700; color: #58a6ff; }}
.card .label {{ color: #8b949e; font-size: 0.85rem; }}
</style></head><body>
<h1>API Performance Benchmark</h1>
<p>Generated: {report.generated_at}</p>
<p>Overall: <strong>{overall}</strong></p>
<div class="summary">
<div class="card"><div class="value">{report.total_endpoints}</div><div class="label">Endpoints</div></div>
<div class="card"><div class="value">{report.passing_endpoints}</div><div class="label">Passing</div></div>
<div class="card"><div class="value">{report.avg_p95:.2f}ms</div><div class="label">Avg P95</div></div>
<div class="card"><div class="value">{PERF_TARGETS["p95_ms"]}ms</div><div class="label">P95 Target</div></div>
</div>
<table><tr><th>Status</th><th>Method</th><th>Endpoint</th><th>Avg(ms)</th><th>P50(ms)</th><th>P95(ms)</th><th>P99(ms)</th><th>RPS</th><th>Error Rate</th></tr>
{rows}
</table></body></html>"""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(html)
        print(f"HTML report saved to: {output_path}")


def main() -> int:
    bench = APIPerformanceBenchmark(requests_per_endpoint=20)
    report = bench.run()
    output_dir = ".planning/top1_global_competitive_20260802/performance_results"
    APIPerformanceBenchmark.save_report(report, f"{output_dir}/api_performance.json")
    APIPerformanceBenchmark.generate_html_report(report, f"{output_dir}/api_performance.html")
    print()
    print("=" * 60)
    print(f"Total endpoints: {report.total_endpoints}")
    print(f"Passing: {report.passing_endpoints}/{report.total_endpoints}")
    print(f"Avg P95: {report.avg_p95:.2f}ms (target: {PERF_TARGETS['p95_ms']}ms)")
    print(f"Overall: {'PASS ✅' if report.overall_pass else 'FAIL ❌'}")
    print("=" * 60)
    return 0 if report.overall_pass else 1


if __name__ == "__main__":
    import sys

    sys.exit(main())
