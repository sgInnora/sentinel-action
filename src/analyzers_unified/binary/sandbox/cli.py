"""
Sandbox CLI Integration - 沙箱 CLI 集成
====================================

此模块提供命令行接口的沙箱分析功能：
1. CLI 命令封装
2. 快速分析入口
3. 结果展示格式化
"""

import argparse
import logging
import sys
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================================
# CLI 命令
# ============================================================================


def cmd_analyze(args: Any) -> int:
    """分析命令"""
    from .behavior_monitor import create_behavior_monitor
    from .cape_adapter import create_cape_adapter
    from .cape_report_parser import CapeReportParser

    # 创建适配器
    adapter = create_cape_adapter(
        base_url=args.url or "http://localhost:8090",
        api_key=args.api_key or "",
    )

    # 检查可用性
    if not adapter.is_available():
        print("❌ CAPE Sandbox is not available")
        return 1

    print(f"📤 Submitting {args.file} to CAPE Sandbox...")

    # 提交分析
    task_id = adapter.submit_sample(
        args.file, options={"timeout": args.timeout, "platform": args.platform}
    )

    print(f"✅ Task submitted: {task_id}")

    # 等待完成
    if args.wait:
        print("⏳ Waiting for analysis to complete...")
        report = adapter.wait_for_completion(task_id)

        if report:
            print("\n" + "=" * 50)
            print("📊 ANALYSIS RESULTS")
            print("=" * 50)

            print(f"\n🔍 Verdict: {report.verdict.value.upper()}")
            print(f"📈 Score: {report.score:.2f}/10")
            print(f"⏱️  Duration: {report.duration}s")

            if report.malware_family:
                print(f"🦠 Family: {report.malware_family}")

            print(f"\n📝 Signatures: {len(report.signatures)}")
            for sig in report.signatures[:5]:
                print(f"  - {sig.name}")

            print(f"\n🎯 MITRE ATT&CK: {len(report.mitre_techniques)} techniques")
            for tech in list(report.mitre_techniques)[:5]:
                print(f"  - {tech}")

            print(f"\n⚠️  Evasion Indicators: {len(report.evasion_indicators)}")
            for ev in report.evasion_indicators[:3]:
                print(f"  - {ev.description}")

            print(f"\n🔗 IOC: {len(report.iocs)}")
            for ioc in report.iocs[:5]:
                print(f"  - [{ioc.type}] {ioc.value}")

            # 增强分析
            monitor = create_behavior_monitor()
            enhanced = monitor.analyze(report)

            if enhanced["summary"]["total_injections"] > 0:
                print(f"\n💉 Process Injections: {enhanced['summary']['total_injections']}")

            if enhanced["summary"]["total_anomalies"] > 0:
                print(f"⚡ Anomalies: {enhanced['summary']['total_anomalies']}")

            print("\n" + "=" * 50)
        else:
            print("❌ Analysis failed")
            return 1

    return 0


def cmd_status(args: Any) -> int:
    """状态命令"""
    from .cape_adapter import create_cape_adapter

    adapter = create_cape_adapter(
        base_url=args.url or "http://localhost:8090",
    )

    if not adapter.is_available():
        print("❌ CAPE Sandbox is not available")
        return 1

    # 获取机器列表
    machines = adapter.get_available_machines()
    print(f"\n📊 Available Machines: {len(machines)}")

    for machine in machines:
        status = "🟢" if machine.get("status") == "online" else "🔴"
        print(f"  {status} {machine.get('name')} ({machine.get('platform')})")

    return 0


def cmd_batch(args: Any) -> int:
    """批量分析命令"""
    from .automation_engine import TaskPriority, create_automation_engine
    from .cape_adapter import create_cape_adapter

    print(f"📂 Loading files from {args.directory}...")

    import os

    files = []
    for root, _, filenames in os.walk(args.directory):
        for f in filenames:
            if f.endswith((".exe", ".dll", ".pdf", ".doc", ".docx", ".apk")):
                files.append(os.path.join(root, f))

    print(f"📋 Found {len(files)} files to analyze")

    # 创建引擎
    engine = create_automation_engine(max_concurrent=args.concurrent)
    adapter = create_cape_adapter(base_url=args.url or "http://localhost:8090")

    # 提交
    for f in files:
        engine.submit_file(f, priority=TaskPriority.BATCH)

    print(f"✅ Submitted {len(files)} files")

    # 简单处理（不实际等待）
    print("📝 Use 'sentinel-sandbox status' to monitor progress")

    return 0


# ============================================================================
# 主入口
# ============================================================================


def main() -> int:
    """主入口"""
    parser = argparse.ArgumentParser(
        description="Innora-Sentinel Sandbox CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # analyze 命令
    analyze_parser = subparsers.add_parser("analyze", help="Analyze a file")
    analyze_parser.add_argument("file", help="File to analyze")
    analyze_parser.add_argument("--url", help="CAPE API URL")
    analyze_parser.add_argument("--api-key", help="API Key")
    analyze_parser.add_argument("--platform", default="windows", help="Platform")
    analyze_parser.add_argument("--timeout", type=int, default=120, help="Timeout")
    analyze_parser.add_argument("--wait", action="store_true", help="Wait for completion")
    analyze_parser.set_defaults(func=cmd_analyze)

    # status 命令
    status_parser = subparsers.add_parser("status", help="Check sandbox status")
    status_parser.add_argument("--url", help="CAPE API URL")
    status_parser.set_defaults(func=cmd_status)

    # batch 命令
    batch_parser = subparsers.add_parser("batch", help="Batch analyze")
    batch_parser.add_argument("directory", help="Directory to scan")
    batch_parser.add_argument("--url", help="CAPE API URL")
    batch_parser.add_argument("--concurrent", type=int, default=3, help="Concurrent tasks")
    batch_parser.set_defaults(func=cmd_batch)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
