"""
sentinel-analyze CLI - 端到端分析命令行
=========================================

使用方式:
    sentinel-analyze /path/to/target.apk
    sentinel-analyze /path/to/binary --mode deep
    sentinel-analyze /path/to/target.apk --mode security --output ./report/
    sentinel-analyze --resume ./report/pipeline_checkpoint.json
    sentinel-analyze --list-stages
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from typing import Any, Optional

from .context import AnalysisMode, PipelineConfig
from .pipeline import AnalysisPipeline


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-analyze",
        description="Innora-Sentinel: End-to-end binary analysis pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sentinel-analyze /path/to/app.apk                    # Standard analysis
  sentinel-analyze /path/to/app.apk -m deep            # Deep analysis (all stages)
  sentinel-analyze /path/to/app.apk -m security        # Security audit mode
  sentinel-analyze /path/to/binary -m quick             # Quick scan
  sentinel-analyze /path/to/app.apk --dynamic           # Enable Frida dynamic analysis
  sentinel-analyze /path/to/app.apk -o ./report/        # Custom output directory
  sentinel-analyze --resume ./report/pipeline_checkpoint.json
  sentinel-analyze --list-stages                         # Show available stages
""",
    )

    parser.add_argument(
        "target",
        nargs="?",
        help="Path to target file (APK/ELF/PE/Mach-O)",
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=["quick", "standard", "deep", "security"],
        default="standard",
        help="Analysis mode (default: standard)",
    )
    parser.add_argument(
        "-p",
        "--profile",
        choices=["generic", "wallet", "defi", "web3"],
        default="generic",
        help="Target profile — wallet/defi/web3 enable secret_scan + web3 probe (default: generic)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="",
        help="Output directory for reports",
    )
    parser.add_argument(
        "--dynamic",
        action="store_true",
        help="Enable dynamic analysis (requires Frida + device)",
    )
    parser.add_argument(
        "--llm-models",
        type=int,
        default=3,
        help="Number of LLM models for cross-validation (default: 3)",
    )
    parser.add_argument(
        "--consensus",
        type=float,
        default=0.67,
        help="Consensus threshold for validation (default: 0.67)",
    )
    parser.add_argument(
        "--skip",
        nargs="*",
        default=[],
        help="Stages to skip (e.g., --skip protocol_analysis cross_validation)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Per-stage timeout in seconds (default: 600)",
    )
    parser.add_argument(
        "--resume",
        metavar="CHECKPOINT",
        help="Resume from checkpoint file",
    )
    parser.add_argument(
        "--list-stages",
        action="store_true",
        help="List available pipeline stages",
    )
    parser.add_argument(
        "--package-name",
        default="",
        help="Android package name (for Frida dynamic analysis)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress all output except errors",
    )

    return parser


def setup_logging(verbose: bool = False, quiet: bool = False) -> None:
    level = logging.WARNING if quiet else (logging.DEBUG if verbose else logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )


async def run_pipeline(args: argparse.Namespace) -> int:
    """执行分析 Pipeline。"""

    if args.list_stages:
        stages = AnalysisPipeline.list_stages()
        print("Available pipeline stages:")
        print()
        for s in stages:
            print(f"  {s['name']:20s} {s['description']}")
        return 0

    if args.resume:
        if not os.path.exists(args.resume):
            print(f"Error: Checkpoint file not found: {args.resume}", file=sys.stderr)
            return 1
        config = PipelineConfig(
            mode=AnalysisMode(args.mode),
            output_dir=os.path.dirname(args.resume),
        )
        pipeline = AnalysisPipeline(config)
        context = await pipeline.resume(args.resume)
        _print_summary(context)
        return 0

    if not args.target:
        print("Error: target file is required", file=sys.stderr)
        return 1

    if not os.path.exists(args.target):
        print(f"Error: Target not found: {args.target}", file=sys.stderr)
        return 1

    output_dir = args.output
    if not output_dir:
        target_name = os.path.splitext(os.path.basename(args.target))[0]
        output_dir = os.path.join(os.path.dirname(args.target), f"{target_name}_report")

    extra_options = {}
    if args.package_name:
        extra_options["package_name"] = args.package_name

    config = PipelineConfig(
        mode=AnalysisMode(args.mode),
        output_dir=output_dir,
        max_stage_timeout=args.timeout,
        enable_dynamic=args.dynamic,
        llm_models_count=args.llm_models,
        consensus_threshold=args.consensus,
        target_profile=getattr(args, "profile", "generic"),
        skip_stages=args.skip or [],
        extra_options=extra_options,
    )

    pipeline = AnalysisPipeline(config)

    print("Innora-Sentinel Analysis Pipeline v0.3.7-beta")
    print(f"Target: {args.target}")
    print(f"Mode: {args.mode}")
    print(f"Output: {output_dir}")
    print()

    start = time.time()
    context = await pipeline.run(args.target)
    elapsed = time.time() - start

    _print_summary(context)
    print(f"\nTotal time: {elapsed:.1f}s")
    print(f"Reports saved to: {output_dir}")

    return 0


def _print_summary(context: Any) -> None:
    """打印分析摘要。"""
    summary = context.summary()

    print("=" * 60)
    print("ANALYSIS SUMMARY")
    print("=" * 60)
    print(f"Target type:     {summary['target_type']}")
    print(f"Binary files:    {summary['binary_files_count']}")
    print(f"Functions:       {summary['functions_count']}")
    print(f"High-value:      {summary['high_value_targets']}")
    print(f"JNI methods:     {summary['jni_methods_count']}")
    print(f"Vulnerabilities: {summary['vulnerabilities_count']}")
    print()

    # 漏洞按严重度统计
    severity_counts = {}
    for vuln in context.vulnerabilities:
        severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1
    if severity_counts:
        print("Vulnerability Distribution:")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = severity_counts.get(sev, 0)
            if count > 0:
                bar = "#" * min(count, 40)
                print(f"  {sev:10s} {count:3d} {bar}")
        print()

    # Stage 执行状态
    print("Pipeline Stages:")
    for stage_data in summary.get("stages", []):
        status_icon = {
            "completed": "+",
            "failed": "X",
            "skipped": "-",
            "running": "~",
            "pending": ".",
        }.get(stage_data["status"], "?")
        print(
            f"  [{status_icon}] {stage_data['name']:20s} "
            f"{stage_data['status']:10s} {stage_data['duration_seconds']}s"
        )


def main() -> None:
    parser = create_parser()
    args = parser.parse_args()
    setup_logging(verbose=args.verbose, quiet=args.quiet)

    try:
        exit_code = asyncio.run(run_pipeline(args))
    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user")
        exit_code = 130
    except Exception as e:
        logging.exception(f"Pipeline failed: {e}")
        exit_code = 1

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
