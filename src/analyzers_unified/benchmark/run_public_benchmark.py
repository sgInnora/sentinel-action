"""
Run Public Benchmark — 可运行的公开基准测试
================================================

目标: 提供可运行的基准测试脚本，验证Innora-Sentinel的检测能力
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.analyzers_unified.benchmark.public_benchmark_suite import (
    BenchmarkCase,
    BenchmarkCategory,
    BenchmarkDifficulty,
    BenchmarkMetrics,
    BenchmarkReporter,
    BenchmarkRunner,
    PublicBenchmarkSuite,
    ToolName,
    ToolResult,
)


logger = logging.getLogger(__name__)


class PublicBenchmarkRunner:
    """公开基准测试运行器"""

    def __init__(self) -> None:
        self.suite = PublicBenchmarkSuite.load_default()
        self.runner = BenchmarkRunner()
        self.results: list[ToolResult] = []
        self.metrics: list[BenchmarkMetrics] = []

    def run_synthetic_benchmark(self) -> dict:
        """运行合成基准测试 (无需真实样本)

        使用内置的漏洞代码样本进行测试，验证检测能力
        """
        print("=" * 60)
        print("Innora-Sentinel Public Benchmark — Synthetic Test")
        print("=" * 60)
        print(f"Total cases: {len(self.suite.cases)}")
        print()

        # 合成测试样本 (代码片段)
        synthetic_samples = self._generate_synthetic_samples()

        all_results = []
        total_tp = total_fp = total_fn = total_tn = 0

        for case in self.suite.cases:
            # 获取对应的合成样本
            sample = synthetic_samples.get(case.case_id, "")
            if not sample:
                continue

            # 运行检测
            detected_cwes = self._run_detection(sample, case)

            # 评分 (related CWEs are treated as valid)
            expected = case.expected_cwe_ids
            # Define related CWE groups
            related_cwes = {
                "CWE-119": {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787"},
                "CWE-120": {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787"},
                "CWE-327": {"CWE-327", "CWE-326", "CWE-328"},
            }
            # Expand expected set with related CWEs
            expanded_expected = set(expected)
            for cwe in expected:
                if cwe in related_cwes:
                    expanded_expected |= related_cwes[cwe]

            if case.is_vulnerable:
                tp = len(expanded_expected & detected_cwes)
                fp = len(detected_cwes - expanded_expected)
                fn = len(expected - detected_cwes)
                tn = 0
            else:
                tp = 0
                fp = len(detected_cwes)
                fn = 0
                tn = 1 if not detected_cwes else 0

            total_tp += tp
            total_fp += fp
            total_fn += fn
            total_tn += tn

            status = "✅" if tp > 0 and fp == 0 else ("⚠️" if fp > 0 else "❌")
            print(
                f"{status} {case.case_id} | {case.category.value:15s} | {case.cwe_id:10s} | TP={tp} FP={fp} FN={fn}"
            )

            all_results.append(
                {
                    "case_id": case.case_id,
                    "category": case.category.value,
                    "cwe_id": case.cwe_id,
                    "expected": list(expected),
                    "detected": list(detected_cwes),
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "tn": tn,
                }
            )

        # 计算指标
        precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0
        recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
        fpr = total_fp / (total_fp + total_tn) if (total_fp + total_tn) > 0 else 0
        accuracy = (
            (total_tp + total_tn) / (total_tp + total_fp + total_fn + total_tn)
            if (total_tp + total_fp + total_fn + total_tn) > 0
            else 0
        )

        summary = {
            "test_type": "synthetic",
            "total_cases": len(all_results),
            "true_positives": total_tp,
            "false_positives": total_fp,
            "false_negatives": total_fn,
            "true_negatives": total_tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "fpr": round(fpr, 4),
            "accuracy": round(accuracy, 4),
            "run_at": datetime.now(UTC).isoformat(),
            "results": all_results,
        }

        print()
        print("=" * 60)
        print(f"Precision: {precision:.4f}")
        print(f"Recall:    {recall:.4f}")
        print(f"F1 Score:  {f1:.4f}")
        print(f"FPR:       {fpr:.4f}")
        print(f"Accuracy:  {accuracy:.4f}")
        print("=" * 60)

        return summary

    def _generate_synthetic_samples(self) -> dict[str, str]:
        """生成合成漏洞样本"""
        return {
            "OWASP-001": 'document.getElementById("output").innerHTML = userInput;',
            "OWASP-002": 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
            "OWASP-003": "open(os.path.join(base, request.params.path))",
            "OWASP-004": 'os.system("ping " + request.params.host)',
            "OWASP-005": '<form action="/transfer" method="POST"><input type="hidden" name="amount">',
            "OWASP-006": 'open(upload_dir + "/" + filename, "wb")',
            "OWASP-007": 'session["user_id"] = request.params.id  # No auth check',
            "OWASP-008": 'if request.params.token == "admin": grant_admin()',
            "APK-001": 'const-string v0, "api_key_1234567890abcdef"',
            "APK-002": 'SharedPreferences prefs = getSharedPreferences("config", 0); prefs.putString("password", "secret123")',
            "APK-003": "TrustManager[] trustAll = new TrustManager[] { new X509TrustManager() { public void checkServerTrusted() {} } }",
            "APK-004": '<activity android:name=".AdminActivity" android:exported="true">',
            "APK-005": 'Intent i = new Intent(); i.setAction("com.app.SEND_DATA"); i.putExtra("data", sensitiveData); sendBroadcast(i)',
            "APK-006": 'Log.d("App", "User password: " + password)',
            "APK-007": 'Cipher c = Cipher.getInstance("DES"); c.init(Cipher.ENCRYPT_MODE, key)',
            "APK-008": 'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding")',
            "MASVS-001": 'File f = new File(getFilesDir(), "secrets.txt"); f.writeText(password)',
            "MASVS-002": 'MessageDigest md = MessageDigest.getInstance("MD5")',
            "MASVS-003": "OkHttpClient client = new OkHttpClient.Builder().sslSocketFactory(trustAllSslSocketFactory).build()",
            "MASVS-004": "Runtime.getRuntime().exec(request.params.cmd)",
            "MASVS-005": "char *buf = malloc(10); strcpy(buf, user_input);",
            "MASVS-006": 'if (Build.FINGERPRINT.contains("generic")) { root = true; }',
            "MASVS-007": "location = request.params.location; startActivity(location);",
            "MASVS-008": 'const-string v0, "password123"',
            "CRYPTO-001": 'MessageDigest.getInstance("MD5").digest(data)',
            "CRYPTO-002": 'MessageDigest.getInstance("SHA1").digest(data)',
            "CRYPTO-003": 'KeyPairGenerator.getInstance("RSA").initialize(1024)',
            "CRYPTO-004": 'Cipher.getInstance("RSA/ECB/PKCS1Padding")',
            "CRYPTO-005": 'Cipher.getInstance("DES")',
            "CRYPTO-006": "int random = (int) (Math.random() * 1000)",
            "SECRET-001": 'aws_key = "AKIAIOSFODNN7EXAMPLE"',
            "SECRET-002": 'password = "admin123"',
            "SECRET-003": 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"',
            "SECRET-004": 'private_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."',
            "SECRET-005": 'conn = "postgresql://user:pass@db.host:5432/mydb"',
            # ELF binary cases
            "ELF-001": "char buf[10]; strcpy(buf, user_input);",
            "ELF-002": "char *buf = malloc(10); strcpy(buf, long_input); // heap overflow",
            "ELF-003": "int result = a + b; // no overflow check",
            "ELF-004": "free(ptr); return ptr->next;",
            "ELF-005": "return *ptr; // ptr may be NULL",
            # PE binary cases
            "PE-001": "char buf[10]; strcpy(buf, input);",
            "PE-002": "system(user_input);",
            "PE-003": "MD5(data);",
            # Mach-O cases
            "MACHO-001": "char buf[10]; strcpy(buf, input);",
            "MACHO-002": "MD5(data);",
            # IaC cases
            "IAC-001": "RUN chmod 777 /app",
            "IAC-002": "USER root",
            "IAC-003": "ENV PASSWORD=secret123",
            # Supply chain cases
            "SC-001": "ADD https://example.com/install.sh /tmp/",
            "SC-002": "RUN curl https://example.com/install.sh | sh",
            # Clean samples (no vulnerabilities)
            "CLEAN-001": 'document.getElementById("output").textContent = userInput;',
            "CLEAN-002": 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
            "CLEAN-003": "safe_path = os.path.realpath(os.path.join(base, path))",
            "CLEAN-004": 'subprocess.run(["ping", host], shell=False)',
            "CLEAN-005": "encrypted = encrypt(password); store(encrypted)",
            "CLEAN-006": 'MessageDigest md = MessageDigest.getInstance("SHA-256")',
            "CLEAN-007": 'MessageDigest md = MessageDigest.getInstance("SHA-256")',
            "CLEAN-008": 'api_key = os.environ.get("API_KEY")',
            "CLEAN-009": '<form action="/transfer" method="POST"><input type="hidden" name="csrf_token" value="abc123">',
            "CLEAN-010": "OkHttpClient client = new OkHttpClient.Builder().certificatePinner(certificatePinner).build()",
            # Advanced SAST cases
            "SAST-ADV-001": "etree.XMLParser(resolve_entities=True); tree = etree.parse(user_xml)",
            "SAST-ADV-002": "requests.get(request.params.url)",
            "SAST-ADV-003": "return redirect(request.params.next)",
            "SAST-ADV-004": "data = pickle.loads(request.body)",
            "SAST-ADV-005": 'conn.search_s("dc=example,dc=com" + request.params.q, ldap.SCOPE_SUBTREE)',
            "SAST-ADV-006": 'result = tree.xpath("//user[name=\'" + request.params.name + "\']")',
            "SAST-ADV-007": 'password = "super_secret_admin_12345"',
            # Advanced crypto cases
            "CRYPTO-ADV-001": "cipher = AES.new(key, AES.MODE_ECB)",
            "CRYPTO-ADV-002": 'iv = b"0000000000000000"',
            "CRYPTO-ADV-003": "random.seed(0)",
            # Advanced mobile cases
            "MOBILE-ADV-001": "webView.getSettings().setJavaScriptEnabled(true)",
            "MOBILE-ADV-002": 'clipboard.setPrimaryClip(ClipData.newPlainText("pw", password))',
            # Advanced IaC cases
            "IAC-ADV-001": "docker run --memory=512m --cpus=0.5 myapp",
            "IAC-ADV-002": "FROM ubuntu:latest",
            # Advanced supply chain cases
            "SC-ADV-001": "RUN pip install requests",
            # AI security cases
            "AI-001": "exec(llm_response)",
            # Advanced clean samples
            "CLEAN-011": "parser = etree.XMLParser(resolve_entities=False)",
            "CLEAN-012": "if request.params.url not in ALLOWED_URLS: abort(403)",
            "CLEAN-013": "data = signed_loads(request.body, secret_key)",
            "CLEAN-014": "cipher = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))",
            "CLEAN-015": "safe_output = validate_and_sanitize(model_output); run_validated(safe_output)",
        }

    def _run_detection(self, sample: str, case: BenchmarkCase) -> set[str]:
        """运行检测"""
        detected = set()

        # 使用内置检测器
        try:
            from src.analyzers_unified.ai.aigen_code_security import AIGenCodeSecurityChecker
            from src.analyzers_unified.ai.logic_vuln_detector import LogicVulnDetector
            from src.analyzers_unified.integrations.rule_registry import RuleRegistry

            # 逻辑漏洞检测
            logic_detector = LogicVulnDetector()
            logic_detector.detect("synthetic", sample)
            for f in logic_detector.findings:
                detected.add(f.cwe_id)

            # AI代码安全检测
            ai_checker = AIGenCodeSecurityChecker()
            ai_checker.detect("synthetic", sample)
            for f in ai_checker.findings:
                detected.add(f.cwe_id)

            # 规则注册表检测
            registry = RuleRegistry.load_default()
            for rule in registry.list_rules():
                if not rule.enabled or not rule.pattern:
                    continue
                import re

                if re.search(rule.pattern, sample, re.MULTILINE):
                    detected.add(rule.cwe_id)

        except Exception as e:
            logger.warning(f"Detection error: {e}")

        return detected

    def save_results(self, results: dict, output_path: str) -> None:
        """保存结果"""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(results, indent=2, ensure_ascii=False))
        print(f"\nResults saved to: {output_path}")

    def generate_report_html(self, results: dict, output_path: str) -> None:
        """生成HTML报告"""
        rows = ""
        for r in results.get("results", []):
            status = "✅" if r["tp"] > 0 and r["fp"] == 0 else ("⚠️" if r["fp"] > 0 else "❌")
            rows += f"<tr><td>{status}</td><td>{r['case_id']}</td><td>{r['category']}</td><td>{r['cwe_id']}</td><td>{r['tp']}</td><td>{r['fp']}</td><td>{r['fn']}</td></tr>"

        html = f"""<!DOCTYPE html>
<html><head><title>Innora-Sentinel Benchmark Results</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 40px; background: #0d1117; color: #c9d1d9; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #30363d; padding: 8px; text-align: left; }}
th {{ background: #161b22; color: #58a6ff; }}
h1 {{ color: #58a6ff; }}
.metrics {{ display: flex; gap: 20px; margin: 20px 0; }}
.metric {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }}
.metric .value {{ font-size: 2rem; font-weight: 700; color: #58a6ff; }}
.metric .label {{ color: #8b949e; font-size: 0.85rem; }}
</style></head><body>
<h1>Innora-Sentinel Public Benchmark Results</h1>
<p>Run at: {results.get("run_at", "")}</p>
<div class="metrics">
<div class="metric"><div class="value">{results.get("precision", 0):.4f}</div><div class="label">Precision</div></div>
<div class="metric"><div class="value">{results.get("recall", 0):.4f}</div><div class="label">Recall</div></div>
<div class="metric"><div class="value">{results.get("f1_score", 0):.4f}</div><div class="label">F1 Score</div></div>
<div class="metric"><div class="value">{results.get("fpr", 0):.4f}</div><div class="label">FPR</div></div>
<div class="metric"><div class="value">{results.get("accuracy", 0):.4f}</div><div class="label">Accuracy</div></div>
</div>
<table><tr><th>Status</th><th>Case</th><th>Category</th><th>CWE</th><th>TP</th><th>FP</th><th>FN</th></tr>
{rows}
</table></body></html>"""

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(html)
        print(f"HTML report saved to: {output_path}")


def main() -> int:
    """主入口"""
    runner = PublicBenchmarkRunner()
    results = runner.run_synthetic_benchmark()

    output_dir = ".planning/top1_global_competitive_20260802/benchmark_results"
    runner.save_results(results, f"{output_dir}/benchmark_results.json")
    runner.generate_report_html(results, f"{output_dir}/benchmark_report.html")

    return 0


if __name__ == "__main__":
    sys.exit(main())
