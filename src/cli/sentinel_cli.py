#!/usr/bin/env python3
"""
Innora Sentinel 命令行工具
----------------------

提供命令行界面访问 Innora Sentinel 功能。
"""

import argparse
import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple, Union


# 添加项目根目录到路径
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

try:
    from src.infrastructure.ai_clients.pipeline.binary_analysis_pipeline import (
        BinaryAnalysisPipeline,
    )
except ImportError:
    import warnings

    warnings.warn(
        "src.ai 已迁移到 src.infrastructure.ai_clients，BinaryAnalysisPipeline 不可用", stacklevel=2
    )
    BinaryAnalysisPipeline = None
try:
    from src.tools.autogdb.client import AutoGDBClient
    from src.tools.autogdb.intelligence import AIDebugIntelligence
except ImportError:
    AutoGDBClient = None
    AIDebugIntelligence = None
from src.cli.command_processor import CommandProcessor
from src.cli.interactive_shell import InteractiveShell, ProgressSpinner
from src.version import get_version


try:
    from src.cli.natural_language import NLProcessor
except Exception:  # optional NL feature — depends on migrated src.ai modules; degrade gracefully
    NLProcessor = None  # __init__ already guards NLProcessor() with try/except


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join("logs", "sentinel_cli.log"), "a"),
    ],
)

logger = logging.getLogger("sentinel_cli")


class SentinelCLI:
    """Innora Sentinel 命令行界面"""

    def __init__(self) -> None:
        """初始化 CLI"""
        self.command_processor = CommandProcessor()
        # InteractiveShell is only needed for interactive mode; guard its construction so
        # batch subcommands (apk-e2e, fullscan, ...) work even if the shell signature drifts.
        try:
            self.shell = InteractiveShell(
                command_processor=self.command_processor, prompt="innora-sentinel> "
            )
        except Exception as e:
            logger.warning(f"交互式 shell 初始化失败 (仅交互模式受影响): {e}")
            self.shell = None

        # 尝试初始化 NL 处理器
        try:
            self.nl_processor = NLProcessor() if NLProcessor else None
            if self.nl_processor and self.shell:
                self.shell.nl_processor = self.nl_processor
        except Exception as e:
            logger.warning(f"无法初始化自然语言处理器: {e}")
            self.nl_processor = None

        # 初始化分析管道
        self.pipeline = None
        try:
            self.pipeline = BinaryAnalysisPipeline(
                cache_dir="cache", models_dir="models", prompts_dir="prompts", temp_dir="temp"
            )
        except Exception as e:
            logger.warning(f"无法初始化分析管道: {e}")

        # 初始化 AutoGDB 客户端
        self.autogdb_client = None
        try:
            self.autogdb_client = AutoGDBClient()
        except Exception as e:
            logger.warning(f"无法初始化 AutoGDB 客户端: {e}")

        # 注册命令
        self._register_commands()

    def run(self, args: Optional[List[str]] = None) -> int:
        """
        运行 CLI

        Args:
            args: 命令行参数

        Returns:
            退出码
        """
        if args:
            # 批处理模式
            return self._run_batch(args)
        # 交互式模式
        return self._run_interactive()

    def _run_interactive(self) -> int:
        """
        运行交互式模式

        Returns:
            退出码
        """
        try:
            self.shell.start()
            return 0
        except Exception as e:
            logger.error(f"交互式模式运行失败: {e}")
            return 1

    def _run_batch(self, args: List[str]) -> int:
        """
        运行批处理模式

        Args:
            args: 命令行参数

        Returns:
            退出码
        """
        try:
            # 解析参数
            parser = argparse.ArgumentParser(description="Innora Sentinel 二进制安全分析工具")

            # 添加子命令解析器
            subparsers = parser.add_subparsers(dest="command", help="子命令")

            # 分析命令
            analyze_parser = subparsers.add_parser("analyze", help="分析二进制文件")
            analyze_parser.add_argument("file", help="要分析的文件路径")
            analyze_parser.add_argument(
                "-t",
                "--type",
                choices=["security", "vulnerability", "malware"],
                default="security",
                help="分析类型",
            )
            analyze_parser.add_argument("-o", "--output", help="输出文件路径")
            analyze_parser.add_argument("-m", "--model", default="gpt-4", help="使用的 AI 模型")
            analyze_parser.add_argument("-v", "--verbose", action="store_true", help="显示详细信息")

            # 调试命令
            debug_parser = subparsers.add_parser("debug", help="调试二进制文件")
            debug_parser.add_argument("file", help="要调试的文件路径")
            debug_parser.add_argument("-f", "--function", help="要调试的函数")
            debug_parser.add_argument("-o", "--output", help="输出文件路径")
            debug_parser.add_argument("--ai", action="store_true", help="使用 AI 辅助调试")

            # 版本命令
            version_parser = subparsers.add_parser("version", help="显示版本信息")

            fullscan_parser = subparsers.add_parser("fullscan", help="确定性全量APK扫描")
            fullscan_parser.add_argument("apk_path", help="APK文件路径")
            fullscan_parser.add_argument("-o", "--output", help="结果输出目录")
            fullscan_parser.add_argument("--timeout", type=int, default=60, help="单工具超时秒")
            fullscan_parser.add_argument("--serial", action="store_true", help="串行执行")
            fullscan_parser.add_argument(
                "--verify", action="store_true", help="扫描后自动验证top findings"
            )

            # 端到端 APK 分析 (profile 驱动, P2-4)
            apk_e2e_parser = subparsers.add_parser(
                "apk-e2e", help="一键端到端 APK 分析 (profile 驱动)"
            )
            apk_e2e_parser.add_argument("apk", help="APK 文件路径")
            apk_e2e_parser.add_argument(
                "-p",
                "--profile",
                choices=["generic", "wallet", "defi", "web3"],
                default="generic",
                help="目标 profile (wallet/defi/web3 启用 web3 探测)",
            )
            apk_e2e_parser.add_argument(
                "-m",
                "--mode",
                choices=["quick", "standard", "deep", "security"],
                default="standard",
                help="分析模式 (default: standard)",
            )
            apk_e2e_parser.add_argument("-o", "--output", default="", help="报告输出目录")
            apk_e2e_parser.add_argument(
                "--dynamic", action="store_true", help="启用 Frida 动态分析 (需设备)"
            )
            apk_e2e_parser.add_argument(
                "--device-serial", default="", help="adb 设备序列号 (动态 + MITM CA)"
            )
            apk_e2e_parser.add_argument(
                "--mitm-ca", default="", help="MITM CA PEM 路径 (Layer1.5 条件注入)"
            )
            apk_e2e_parser.add_argument(
                "--package-name", default="", help="Android 包名 (Frida attach)"
            )
            apk_e2e_parser.add_argument("--timeout", type=int, default=600, help="单阶段超时秒")
            apk_e2e_parser.add_argument("-v", "--verbose", action="store_true")
            apk_e2e_parser.add_argument("-q", "--quiet", action="store_true")

            # 图谱查询命令
            graph_parser = subparsers.add_parser("graph", help="查询知识图谱")
            graph_sub = graph_parser.add_subparsers(dest="graph_cmd")
            search_p = graph_sub.add_parser("search", help="搜索图谱节点")
            search_p.add_argument("query", help="搜索关键词")
            stats_p = graph_sub.add_parser("stats", help="图谱统计")
            ingest_p = graph_sub.add_parser("ingest", help="从fullscan报告构建图谱")
            ingest_p.add_argument("report_path", help="fullscan_report.json路径")

            # run - 全链路: scan + verify + pentest
            run_parser = subparsers.add_parser("run", help="全链路扫描+验证+渗透")
            run_parser.add_argument("apk_path", help="APK文件路径")
            run_parser.add_argument(
                "--policy",
                choices=["strict", "balanced", "skip"],
                default="balanced",
                help="渗透策略",
            )
            run_parser.add_argument("-o", "--output", help="结果输出目录")
            run_parser.add_argument("--top", type=int, default=5, help="验证top N findings")

            # pentest - 渗透测试
            pentest_parser = subparsers.add_parser("pentest", help="渗透测试/漏洞验证")
            pentest_parser.add_argument("apk_path", nargs="?", help="APK文件路径")
            pentest_parser.add_argument("--evidence", help="Evidence JSON文件(来自fullscan)")
            pentest_parser.add_argument("--top", type=int, default=5, help="验证top N高危findings")
            pentest_parser.add_argument("-o", "--output", help="结果输出目录")

            # history - 扫描历史
            hist_parser = subparsers.add_parser("history", help="查看扫描历史")
            hist_parser.add_argument("--apk", help="按APK名过滤")
            hist_parser.add_argument("--trend", help="显示趋势(findings_count/risk_score)")
            hist_parser.add_argument("-n", "--limit", type=int, default=20, help="显示条数")

            # config - 查看/设置配置
            config_parser = subparsers.add_parser("config", help="查看当前配置")

            # integrations - 集成管理 (Top1 competitive modules)
            from src.cli.integrations_cli import add_integrations_subparser

            add_integrations_subparser(subparsers)

            # cache - 缓存管理
            cache_parser = subparsers.add_parser("cache", help="缓存管理")
            cache_sub = cache_parser.add_subparsers(dest="cache_cmd")
            cache_sub.add_parser("clean", help="清理所有缓存")
            cache_sub.add_parser("stats", help="缓存统计")

            # batch - 批量扫描
            batch_parser = subparsers.add_parser("batch", help="批量扫描APK目录")
            batch_parser.add_argument("apk_dir", help="APK文件目录")
            batch_parser.add_argument(
                "-o", "--output", help="结果输出目录", default="batch_results"
            )
            batch_parser.add_argument("--timeout", type=int, default=60, help="单工具超时秒")

            # diff - 扫描结果对比
            diff_parser = subparsers.add_parser("diff", help="对比两次扫描结果")
            diff_parser.add_argument("old_path", help="旧扫描结果目录或findings_unified.json")
            diff_parser.add_argument("new_path", help="新扫描结果目录或findings_unified.json")
            diff_parser.add_argument("-o", "--output", help="输出diff报告路径")

            # 解析参数
            parsed_args = parser.parse_args(args)

            # 处理命令
            if not parsed_args.command:
                parser.print_help()
                return 1

            if parsed_args.command == "analyze":
                return self._cmd_analyze_batch(parsed_args)
            if parsed_args.command == "debug":
                return self._cmd_debug_batch(parsed_args)
            if parsed_args.command == "version":
                print(f"Innora Sentinel v{get_version()}")
                return 0
            if parsed_args.command == "graph":
                return self._cmd_graph(parsed_args)
            if parsed_args.command == "fullscan":
                return self._cmd_fullscan(parsed_args)
            if parsed_args.command == "apk-e2e":
                return self._cmd_apk_e2e(parsed_args)
            if parsed_args.command == "run":
                return self._cmd_run(parsed_args)
            if parsed_args.command == "pentest":
                return self._cmd_pentest(parsed_args)
            if parsed_args.command == "history":
                return self._cmd_history(parsed_args)
            if parsed_args.command == "config":
                return self._cmd_config()
            if parsed_args.command == "cache":
                return self._cmd_cache(parsed_args)
            if parsed_args.command == "batch":
                return self._cmd_batch(parsed_args)
            if parsed_args.command == "diff":
                return self._cmd_diff(parsed_args)
            if parsed_args.command == "integrations":
                from src.cli.integrations_cli import handle_integrations_command

                return handle_integrations_command(parsed_args)
            parser.print_help()
            return 1

        except Exception as e:
            logger.error(f"批处理模式运行失败: {e}")
            print(f"错误: {e}")
            return 1

    def _cmd_apk_e2e(self, args: Any) -> int:
        """端到端 APK 分析 (P2-4) — 委托 src.cli.apk_e2e."""
        import asyncio

        from src.cli.apk_e2e import run_apk_e2e

        return asyncio.run(run_apk_e2e(args))

    def _cmd_graph(self, args: Any) -> int:
        if args.graph_cmd == "ingest":
            from src.knowledge.scan_to_graph import ScanToGraphEngine

            engine = ScanToGraphEngine()
            stats = engine.ingest(args.report_path)
            print(f"图谱构建完成: {stats}")
            return 0
        elif args.graph_cmd == "stats":
            from src.knowledge.knowledge_graph_system import KnowledgeGraphSystem

            kg = KnowledgeGraphSystem()
            print(
                f"图谱统计: nodes={kg.graph_store.store.graph.number_of_nodes() if hasattr(kg.graph_store, 'store') else '?'}"
            )
            return 0
        elif args.graph_cmd == "search":
            print(
                f"搜索: {args.query} (使用API: /api/v1/knowledge-graph/search-graph?query={args.query})"
            )
            return 0
        return 1

    def _cmd_run(self, args: Any) -> int:
        """Full pipeline: fullscan → evidence → verify → report."""
        import asyncio
        import os

        apk_path = os.path.abspath(args.apk_path)
        output_dir = args.output or f"sentinel_run_{os.path.basename(apk_path).replace('.apk', '')}"
        os.makedirs(output_dir, exist_ok=True)

        print(f"=== Sentinel Full Pipeline: {os.path.basename(apk_path)} ===")
        print(f"Policy: {args.policy} | Output: {output_dir}")

        # Step 1: Fullscan
        print("\n[1/3] Running fullscan...")
        try:
            from src.analyzers_unified.ai.agentic_workflow.full_scan import sentinel_full_scan

            report = asyncio.run(
                sentinel_full_scan(
                    apk_path,
                    output_dir,
                    verify_mode=(args.policy != "skip"),
                    verify_top=args.top,
                )
            )
            pct = (report.succeeded / max(report.executed, 1)) * 100
            print(f"  Scan: {report.succeeded}/{report.executed} tools ({pct:.0f}%)")
            print(f"  Findings: {sum(report.findings_summary.values())}")
        except Exception as e:
            print(f"  Fullscan failed: {e}")
            return 1

        # Step 2: Verify (if not skip)
        if args.policy != "skip":
            print("\n[2/3] Verifying exploitability...")
            evidence_path = os.path.join(output_dir, "evidence_bundle.json")
            if os.path.exists(evidence_path):
                from src.analyzers_unified.pentest.evidence import EvidenceBundle

                bundle = EvidenceBundle.load(evidence_path)
                verified = sum(1 for r in bundle.exploit_results if r.success)
                print(f"  Verified: {verified}/{len(bundle.exploit_results)} exploitable")
            else:
                print("  No evidence bundle (verify may have been skipped)")
        else:
            print("\n[2/3] Verify: skipped (policy=skip)")

        # Step 3: Report summary
        print("\n[3/3] Reports generated:")
        for f in sorted(os.listdir(output_dir)):
            if f.endswith((".json", ".md", ".html", ".sarif")):
                size = os.path.getsize(os.path.join(output_dir, f))
                print(f"  {f} ({size / 1024:.1f} KB)")

        lc_path = os.path.join(output_dir, "vuln_lifecycle.json")
        if os.path.exists(lc_path):
            try:
                import json as _json

                with open(lc_path, encoding="utf-8") as _lf:
                    _lc = _json.load(_lf)
                print(
                    f"  vuln lifecycle: created={_lc.get('created_count', 0)} "
                    f"auto_confirmed={_lc.get('auto_confirmed', 0)}"
                )
            except Exception:
                pass

        print(f"\n=== Complete. Results: {output_dir} ===")
        return 0

    def _cmd_pentest(self, args: Any) -> int:
        import os

        from src.analyzers_unified.pentest.evidence import EvidenceBundle

        if args.evidence:
            bundle = EvidenceBundle.load(args.evidence)
            print(f"Loaded {len(bundle.evidence_items)} evidence items from {args.evidence}")
        elif args.apk_path:
            # Run fullscan first to get findings, then verify
            print(f"Running fullscan + verify on {args.apk_path}...")
            output_dir = (
                args.output or f"pentest_{os.path.basename(args.apk_path).replace('.apk', '')}"
            )
            os.makedirs(output_dir, exist_ok=True)
            # Load existing findings if available
            findings_path = os.path.join(output_dir, "findings_unified.json")
            if os.path.exists(findings_path):
                import json

                with open(findings_path) as f:
                    data = json.load(f)
                findings = data.get("findings", [])
                bundle = EvidenceBundle.from_findings(findings, apk_path=args.apk_path)
            else:
                print("No findings found. Run 'sentinel fullscan' first.")
                return 1
        else:
            print("Usage: sentinel pentest <apk_path> or sentinel pentest --evidence <file>")
            return 1

        # Show top priority evidence
        top = bundle.get_top_priority(args.top)
        print(f"\nTop {len(top)} findings for verification:")
        print(f"{'#':>3} {'Severity':<10} {'CWE':<10} {'CVSS':>5} {'Title'}")
        print("-" * 70)
        for i, e in enumerate(top, 1):
            cvss = f"{e.cvss_score:.1f}" if e.cvss_score else "  -"
            print(f"{i:>3} {e.severity:<10} {e.cwe_id:<10} {cvss:>5} {e.title[:40]}")

        # Save evidence bundle
        if args.output:
            os.makedirs(args.output, exist_ok=True)
            bundle.save(os.path.join(args.output, "evidence_bundle.json"))
            print(f"\nEvidence bundle saved: {args.output}/evidence_bundle.json")

        # Run verification via SDK Orchestrator
        from src.analyzers_unified.pentest.adapters import register_all_adapters
        from src.analyzers_unified.pentest.exploit_sdk import (
            ExploitOrchestrator,
            ExploitToolRegistry,
        )

        registry = ExploitToolRegistry()
        register_all_adapters(registry)
        print(f"\nVerifying with {registry.enabled_count} exploit tools...")
        orchestrator = ExploitOrchestrator(registry)
        results = orchestrator.verify_batch(top)
        bundle.exploit_results.extend(results)

        verified = sum(1 for r in results if r.success)
        print(f"\n{'#':>3} {'Status':<10} {'Difficulty':<12} {'Tool':<20} Evidence")
        print("-" * 70)
        for i, r in enumerate(results, 1):
            status = "VERIFIED" if r.success else ("FAIL" if r.error else "PENDING")
            print(
                f"{i:>3} {status:<10} {r.difficulty.value:<12} {r.tool_used[:20]:<20} {r.evidence_id}"
            )
            if r.poc_code:
                print(f"    PoC: {r.poc_code[:60]}...")

        print(f"\nResult: {verified}/{len(results)} exploitable | Tools: {registry.enabled_count}")

        if args.output:
            bundle.save(os.path.join(args.output, "evidence_bundle.json"))
        return 0

    def _cmd_history(self, args: Any) -> int:
        from src.analyzers_unified.reporting.scan_history import ScanHistoryStore

        store = ScanHistoryStore()
        if args.trend:
            trend = store.get_trend(args.apk or "", args.trend)
            if not trend:
                print("No trend data")
                return 0
            for t in trend[-args.limit :]:
                print(f"  {t['timestamp']}: {t['value']}")
            return 0
        history = store.get_history(apk_name=args.apk, limit=args.limit)
        if not history:
            print("No scan history")
            return 0
        print(
            f"{'APK':<30} {'Findings':>8} {'Crit':>5} {'High':>5} {'Risk':>5} {'Time':>8} {'Date'}"
        )
        print("-" * 95)
        for r in history:
            print(
                f"{r.apk_name:<30} {r.findings_count:>8} {r.critical_count:>5} {r.high_count:>5} {r.risk_score:>5} {r.duration_seconds:>7.1f}s {r.timestamp[:10]}"
            )
        s = store.get_summary()
        print(
            f"\nTotal: {s['total_scans']} scans, {s['unique_apks']} APKs, avg risk: {s['avg_risk_score']}"
        )
        return 0

    def _cmd_config(self) -> int:
        import os

        print(f"Innora Sentinel v{get_version()}")
        print(f"  Webhook URL: {os.environ.get('SENTINEL_WEBHOOK_URL', '(not set)')}")
        print(f"  NVD API Key: {'***' if os.environ.get('NVD_API_KEY') else '(not set)'}")
        print(f"  Working Dir: {os.getcwd()}")
        return 0

    def _cmd_cache(self, args: Any) -> int:
        import shutil
        from pathlib import Path

        cache_dir = Path.home() / ".cache" / "sentinel"
        if args.cache_cmd == "clean":
            if cache_dir.exists():
                count = sum(1 for _ in cache_dir.rglob("*") if _.is_file())
                shutil.rmtree(cache_dir)
                cache_dir.mkdir(parents=True, exist_ok=True)
                print(f"Cleaned {count} cached files from {cache_dir}")
            else:
                print("No cache to clean")
            return 0
        elif args.cache_cmd == "stats":
            if cache_dir.exists():
                files = list(cache_dir.rglob("*"))
                file_count = sum(1 for f in files if f.is_file())
                total_size = sum(f.stat().st_size for f in files if f.is_file())
                print(f"Cache dir: {cache_dir}")
                print(f"  Files: {file_count}")
                print(f"  Size: {total_size / 1024:.1f} KB")
            else:
                print("No cache directory")
            return 0
        return 1

    def _cmd_batch(self, args: Any) -> int:
        from src.analyzers_unified.reporting.batch_scan import BatchScanner

        scanner = BatchScanner(args.output, tool_timeout=args.timeout)
        results = scanner.scan_directory(args.apk_dir)
        if not results:
            print("No APK files found")
            return 1
        md = scanner.generate_summary_markdown(results)
        print(md)
        s = scanner.generate_summary(results)["batch_summary"]
        print(f"Results saved: {args.output}/batch_summary.json")
        return 0

    def _cmd_diff(self, args: Any) -> int:
        from src.analyzers_unified.reporting.scan_diff import (
            diff_scans,
            diff_to_markdown,
            load_findings,
        )

        old_f = load_findings(args.old_path)
        new_f = load_findings(args.new_path)
        diff = diff_scans(old_f, new_f)
        md = diff_to_markdown(diff)
        if args.output:
            with open(args.output, "w") as f:
                f.write(md)
            print(f"Diff report saved: {args.output}")
        else:
            print(md)
        s = diff["summary"]
        print(
            f"New: {s['new_count']} | Fixed: {s['fixed_count']} | Persistent: {s['persistent_count']} | Changed: {s['severity_changed_count']}"
        )
        return 0

    def _cmd_fullscan(self, args: Any) -> int:
        import asyncio

        try:
            from src.analyzers_unified.ai.agentic_workflow.full_scan import sentinel_full_scan
        except ImportError:
            print("错误: full_scan模块不可用")
            return 1
        apk_path = args.apk_path
        if not os.path.isfile(apk_path):
            print(f"错误: APK不存在: {apk_path}")
            return 1
        output_dir = args.output or os.path.join(os.path.dirname(apk_path), "fullscan_results")

        def progress(executed: Any, total: Any, name: Any) -> None:
            print(f"  [{executed}/{total}] {name}", flush=True)

        print("=== Innora-Sentinel Fullscan ===")
        print(f"APK: {apk_path}")
        report = asyncio.run(
            sentinel_full_scan(
                apk_path,
                output_dir,
                progress_callback=progress,
                tool_timeout=args.timeout,
                serial_mode=args.serial,
            )
        )
        pct = (report.succeeded / max(report.executed, 1)) * 100
        print(
            f"\n成功: {report.succeeded}/{report.executed} ({pct:.1f}%) | 耗时: {report.end_time - report.start_time:.1f}s"
        )
        print(f"报告: {output_dir}/fullscan_report.json")
        # Top1 ASPM: surface lifecycle artifact if produced
        lc_path = os.path.join(output_dir, "vuln_lifecycle.json")
        if os.path.exists(lc_path):
            try:
                import json as _json

                with open(lc_path, encoding="utf-8") as _lf:
                    _lc = _json.load(_lf)
                print(
                    f"漏洞生命周期: created={_lc.get('created_count', 0)} "
                    f"auto_confirmed={_lc.get('auto_confirmed', 0)} "
                    f"skipped_fp={_lc.get('skipped_false_positive', 0)} "
                    f"-> {lc_path}"
                )
            except Exception as e:
                print(f"漏洞生命周期: 读取失败 ({e})")
        return 0

    def _register_commands(self) -> None:
        """注册命令"""
        # 分析命令
        self.command_processor.register_command(
            "analyze",
            self._cmd_analyze,
            "分析二进制文件。用法: analyze <文件路径> [类型]",
            aliases=["scan"],
            category="analysis",
        )

        # 调试命令
        self.command_processor.register_command(
            "debug",
            self._cmd_debug,
            "调试二进制文件。用法: debug <文件路径> [函数名]",
            category="analysis",
        )

        # 查找命令
        self.command_processor.register_command(
            "find",
            self._cmd_find,
            "查找漏洞或函数。用法: find <模式> <文件路径>",
            aliases=["search"],
            category="analysis",
        )

        # 报告命令
        self.command_processor.register_command(
            "report",
            self._cmd_report,
            "生成分析报告。用法: report <会话ID> [输出文件]",
            category="report",
        )

        # 版本命令
        self.command_processor.register_command(
            "version",
            self._cmd_version,
            "显示版本信息。用法: version",
            aliases=["ver"],
            category="system",
        )

    # 命令处理函数

    def _cmd_analyze(self, args: List[str]) -> Tuple[bool, str]:
        """分析命令处理"""
        if not args:
            return False, "用法错误: analyze <文件路径> [类型]"

        file_path = args[0]
        analysis_type = args[1] if len(args) > 1 else "security"

        # 检查文件存在
        if not os.path.exists(file_path):
            return False, f"文件不存在: {file_path}"

        # 检查分析管道
        if not self.pipeline:
            return False, "分析管道未初始化"

        # 显示进度
        spinner = ProgressSpinner(f"正在分析 {os.path.basename(file_path)}")
        spinner.start()

        try:
            # 执行分析
            result = self.pipeline.analyze_binary(
                binary_path=file_path, analysis_type=analysis_type
            )

            # 停止进度显示
            spinner.stop()

            # 检查结果
            if result.status == "success":
                # 格式化输出
                output = f"分析完成: {os.path.basename(file_path)}\n\n"

                if "summary" in result.result:
                    output += f"摘要: {result.result['summary']}\n\n"

                if "findings" in result.result:
                    output += f"发现问题: {len(result.result['findings'])}\n"
                    for i, finding in enumerate(result.result["findings"], 1):
                        output += f"{i}. [{finding.get('severity', 'info')}] {finding.get('description', '')}\n"

                # 保存报告
                timestamp = result.created_at.replace(":", "-").replace(".", "-")
                report_file = os.path.join(
                    "results", f"{os.path.basename(file_path)}_{analysis_type}_{timestamp}.json"
                )

                os.makedirs(os.path.dirname(report_file), exist_ok=True)

                with open(report_file, "w", encoding="utf-8") as f:
                    json.dump(result.result, f, ensure_ascii=False, indent=2)

                output += f"\n报告已保存到: {report_file}"

                return True, output
            # 分析失败
            return False, f"分析失败: {result.result.get('error', '未知错误')}"
        except Exception as e:
            # 停止进度显示
            spinner.stop()

            logger.error(f"分析命令失败: {e}")
            return False, f"分析错误: {e!s}"

    def _cmd_debug(self, args: List[str]) -> Tuple[bool, str]:
        """调试命令处理"""
        if not args:
            return False, "用法错误: debug <文件路径> [函数名]"

        file_path = args[0]
        function_name = args[1] if len(args) > 1 else "main"

        # 检查文件存在
        if not os.path.exists(file_path):
            return False, f"文件不存在: {file_path}"

        # 检查 AutoGDB 客户端
        if not self.autogdb_client:
            return False, "AutoGDB 客户端未初始化"

        # 显示进度
        spinner = ProgressSpinner(f"正在调试 {os.path.basename(file_path)}")
        spinner.start()

        try:
            # 上传二进制文件
            session = self.autogdb_client.upload_binary(file_path, [function_name])

            if not session:
                spinner.stop()
                return False, "创建调试会话失败"

            # 分析函数
            result = session.analyze_function(function_name)

            # 停止进度显示
            spinner.stop()

            # 格式化输出
            output = f"调试会话已创建: {session.session_id}\n\n"
            output += f"二进制文件: {os.path.basename(file_path)}\n"
            output += f"分析函数: {function_name}\n\n"

            if "error" in result:
                output += f"错误: {result['error']}\n"
            elif "output" in result:
                output += f"输出: {result['output']}\n"

            # 获取漏洞信息
            vulnerabilities = session.scan_vulnerabilities()

            if vulnerabilities:
                output += f"\n发现漏洞: {len(vulnerabilities)}\n"
                for i, vuln in enumerate(vulnerabilities, 1):
                    output += (
                        f"{i}. [{vuln.get('severity', 'info')}] {vuln.get('description', '')}\n"
                    )

            # 生成报告
            report_file = session.generate_report()
            if report_file:
                output += f"\n报告已生成: {report_file}"

            return True, output
        except Exception as e:
            # 停止进度显示
            spinner.stop()

            logger.error(f"调试命令失败: {e}")
            return False, f"调试错误: {e!s}"

    def _cmd_find(self, args: List[str]) -> Tuple[bool, str]:
        """查找命令处理"""
        if len(args) < 2:
            return False, "用法错误: find <模式> <文件路径>"

        pattern = args[0]
        file_path = args[1]

        # 检查文件存在
        if not os.path.exists(file_path):
            return False, f"文件不存在: {file_path}"

        # 显示进度
        spinner = ProgressSpinner(f"正在搜索 {pattern}")
        spinner.start()

        try:
            # 执行简单的搜索
            import subprocess

            strings_proc = subprocess.Popen(
                ["strings", file_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            result = subprocess.run(
                ["grep", "-i", pattern], stdin=strings_proc.stdout, capture_output=True, text=True
            )
            strings_proc.stdout.close()
            strings_proc.wait()

            # 停止进度显示
            spinner.stop()

            # 格式化输出
            if result.stdout:
                # 限制输出行数
                lines = result.stdout.splitlines()
                if len(lines) > 20:
                    output = f"找到 {len(lines)} 个匹配项，显示前 20 个:\n\n"
                    lines = lines[:20]
                else:
                    output = f"找到 {len(lines)} 个匹配项:\n\n"

                for line in lines:
                    output += f"{line}\n"

                return True, output
            return True, f"在 {os.path.basename(file_path)} 中未找到匹配项"
        except Exception as e:
            # 停止进度显示
            spinner.stop()

            logger.error(f"查找命令失败: {e}")
            return False, f"查找错误: {e!s}"

    def _cmd_report(self, args: List[str]) -> Tuple[bool, str]:
        """报告命令处理"""
        if not args:
            return False, "用法错误: report <会话ID> [输出文件]"

        session_id = args[0]
        output_file = args[1] if len(args) > 1 else None

        # 检查 AutoGDB 客户端
        if not self.autogdb_client:
            return False, "AutoGDB 客户端未初始化"

        # 获取会话
        session = self.autogdb_client.get_session(session_id)

        if not session:
            return False, f"找不到会话: {session_id}"

        # 生成报告
        report_file = session.generate_report()

        if not report_file:
            return False, "生成报告失败"

        # 如果指定了输出文件，复制报告
        if output_file:
            import shutil

            try:
                shutil.copy(report_file, output_file)
                return True, f"报告已保存到: {output_file}"
            except Exception as e:
                logger.error(f"复制报告失败: {e}")
                return False, f"保存报告失败: {e!s}"

        return True, f"报告已生成: {report_file}"

    def _cmd_version(self, args: List[str]) -> Tuple[bool, str]:
        """版本命令处理"""
        return True, f"Innora Sentinel v{get_version()}"

    # 批处理模式命令

    def _cmd_analyze_batch(self, args: Any) -> int:
        """批处理模式分析命令"""
        try:
            # 检查文件存在
            if not os.path.exists(args.file):
                print(f"错误: 文件不存在: {args.file}")
                return 1

            # 检查分析管道
            if not self.pipeline:
                print("错误: 分析管道未初始化")
                return 1

            # 显示分析信息
            print(f"分析文件: {args.file}")
            print(f"分析类型: {args.type}")
            print(f"使用模型: {args.model}")
            print("正在分析，请稍候...")

            # 执行分析
            result = self.pipeline.analyze_binary(
                binary_path=args.file, analysis_type=args.type, model=args.model
            )

            # 检查结果
            if result.status == "success":
                # 输出结果
                print("\n=== 分析完成 ===\n")

                if "summary" in result.result:
                    print(f"摘要:\n{result.result['summary']}\n")

                if "findings" in result.result:
                    print(f"发现问题: {len(result.result['findings'])}")
                    for i, finding in enumerate(result.result["findings"], 1):
                        print(
                            f"{i}. [{finding.get('severity', 'info')}] {finding.get('description', '')}"
                        )

                # 保存报告
                output_file = args.output
                if not output_file:
                    # 创建默认输出文件
                    timestamp = result.created_at.replace(":", "-").replace(".", "-")
                    output_file = os.path.join(
                        "results", f"{os.path.basename(args.file)}_{args.type}_{timestamp}.json"
                    )

                os.makedirs(os.path.dirname(output_file), exist_ok=True)

                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(result.result, f, ensure_ascii=False, indent=2)

                print(f"\n报告已保存到: {output_file}")

                return 0
            # 分析失败
            print(f"\n错误: 分析失败: {result.result.get('error', '未知错误')}")
            return 1
        except Exception as e:
            logger.error(f"批处理分析失败: {e}")
            print(f"错误: {e}")
            return 1

    def _cmd_debug_batch(self, args: Any) -> int:
        """批处理模式调试命令"""
        try:
            # 检查文件存在
            if not os.path.exists(args.file):
                print(f"错误: 文件不存在: {args.file}")
                return 1

            # 检查 AutoGDB 客户端
            if not self.autogdb_client:
                print("错误: AutoGDB 客户端未初始化")
                return 1

            # 显示调试信息
            print(f"调试文件: {args.file}")
            if args.function:
                print(f"函数: {args.function}")
            print("使用 AI: " + ("是" if args.ai else "否"))
            print("正在调试，请稍候...")

            # 上传二进制文件
            functions = [args.function] if args.function else ["main"]
            session = self.autogdb_client.upload_binary(args.file, functions)

            if not session:
                print("错误: 创建调试会话失败")
                return 1

            print(f"会话ID: {session.session_id}")

            # 分析函数
            function_name = args.function or "main"
            result = session.analyze_function(function_name)

            # 输出结果
            print("\n=== 分析完成 ===\n")

            if "error" in result:
                print(f"错误: {result['error']}")
            elif "output" in result:
                print(f"输出: {result['output']}")

            # 获取漏洞信息
            vulnerabilities = session.scan_vulnerabilities()

            if vulnerabilities:
                print(f"\n发现漏洞: {len(vulnerabilities)}")
                for i, vuln in enumerate(vulnerabilities, 1):
                    print(f"{i}. [{vuln.get('severity', 'info')}] {vuln.get('description', '')}")

            # 生成报告
            report_file = session.generate_report()

            if report_file:
                # 如果指定了输出文件，复制报告
                if args.output:
                    import shutil

                    shutil.copy(report_file, args.output)
                    print(f"\n报告已保存到: {args.output}")
                else:
                    print(f"\n报告已生成: {report_file}")

            return 0
        except Exception as e:
            logger.error(f"批处理调试失败: {e}")
            print(f"错误: {e}")
            return 1


def main() -> Any:
    """主函数"""
    # 创建 CLI
    cli = SentinelCLI()

    # 运行 CLI
    if len(sys.argv) > 1:
        # 批处理模式
        return cli.run(sys.argv[1:])
    # 交互式模式
    return cli.run()


if __name__ == "__main__":
    sys.exit(main())
