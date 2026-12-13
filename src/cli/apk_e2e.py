"""sentinel apk-e2e — one-command end-to-end APK analysis (P2-4).

Wires the full pipeline (unpack → static → secret_scan → web3 probe → report) behind a
single profile-driven command. The ``--profile`` selects the analysis posture:

    sentinel apk-e2e app.apk --profile wallet     # MWA/wallet web3 audit + secret scan
    sentinel apk-e2e app.apk --profile generic    # generic APK analysis
    sentinel apk-e2e app.apk --profile wallet --dynamic --device-serial <s> --mitm-ca ca.pem

A wallet/defi/web3 profile enables ``secret_scan`` + the web3 probe even without a
device (static), and conditionally injects a MITM CA (Layer 1.5) when a device serial +
``--mitm-ca`` are supplied. Findings are gated by backend_status (G3 anti-deception):
only ``real`` findings are reported; ``simulated`` ones are rejected.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from typing import List, Optional

from src.analyzers_unified.pipeline.cli import _print_summary, setup_logging
from src.analyzers_unified.pipeline.context import AnalysisMode, PipelineConfig
from src.analyzers_unified.pipeline.pipeline import AnalysisPipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel apk-e2e",
        description="One-command end-to-end APK analysis (profile-driven)",
    )
    parser.add_argument("apk", help="Path to the .apk to analyze")
    parser.add_argument(
        "-p",
        "--profile",
        choices=["generic", "wallet", "defi", "web3"],
        default="generic",
        help="Target profile (wallet/defi/web3 enable secret_scan + web3 probe)",
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=["quick", "standard", "deep", "security"],
        default="standard",
        help="Analysis mode (default: standard)",
    )
    parser.add_argument("-o", "--output", default="", help="Output directory for reports")
    parser.add_argument(
        "--dynamic", action="store_true", help="Enable Frida dynamic analysis (needs device)"
    )
    parser.add_argument(
        "--device-serial", default="", help="adb device serial (for dynamic + MITM CA)"
    )
    parser.add_argument(
        "--mitm-ca", default="", help="Path to a MITM CA PEM (Layer 1.5 conditional injection)"
    )
    parser.add_argument(
        "--package-name", default="", help="Android package name (for Frida attach)"
    )
    parser.add_argument(
        "--timeout", type=int, default=600, help="Per-stage timeout seconds (default: 600)"
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    return parser


def _build_config(args: argparse.Namespace, output_dir: str) -> PipelineConfig:
    extra_options = {}
    if args.device_serial:
        extra_options["device_serial"] = args.device_serial
    if args.mitm_ca:
        extra_options["mitm_ca_path"] = args.mitm_ca
    if args.package_name:
        extra_options["package_name"] = args.package_name
    return PipelineConfig(
        mode=AnalysisMode(args.mode),
        output_dir=output_dir,
        max_stage_timeout=args.timeout,
        enable_dynamic=args.dynamic,
        target_profile=args.profile,
        extra_options=extra_options,
    )


async def run_apk_e2e(args: argparse.Namespace) -> int:
    apk = args.apk
    if not os.path.exists(apk):
        print(f"Error: APK not found: {apk}", file=sys.stderr)
        return 1
    if not apk.lower().endswith(".apk"):
        print(f"Warning: {apk} does not have a .apk extension; proceeding anyway", file=sys.stderr)

    output_dir = args.output
    if not output_dir:
        name = os.path.splitext(os.path.basename(apk))[0]
        output_dir = os.path.join(os.path.dirname(os.path.abspath(apk)), f"{name}_e2e_report")

    config = _build_config(args, output_dir)
    pipeline = AnalysisPipeline(config)

    if not args.quiet:
        print("Innora-Sentinel APK E2E")
        print(f"Target:  {apk}")
        print(f"Profile: {args.profile}  |  Mode: {args.mode}  |  Dynamic: {args.dynamic}")
        print(f"Output:  {output_dir}")
        print(f"Stages:  {', '.join(config.stages_for_mode())}")
        print()

    start = time.time()
    context = await pipeline.run(apk)
    elapsed = time.time() - start

    if not args.quiet:
        _print_summary(context)
        # G3 transparency: surface rejected (simulated) findings count
        rejected = len(context.rejected_findings)
        if rejected:
            print(f"\n[anti-deception] {rejected} simulated finding(s) rejected from counts")
        print(f"\nTotal time: {elapsed:.1f}s")
        print(f"Reports saved to: {output_dir}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(verbose=args.verbose, quiet=args.quiet)
    try:
        return asyncio.run(run_apk_e2e(args))
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        return 130
    except Exception as e:  # noqa: BLE001 — top-level CLI guard
        import logging

        logging.exception(f"apk-e2e failed: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
