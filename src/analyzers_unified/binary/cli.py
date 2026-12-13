#!/usr/bin/env python3

"""
Command Line Interface for AI Binary Analyzer

This module provides a command-line interface for using the AI Binary Analyzer
to analyze binary files with integrated static analysis, fuzzing, and AI-powered insights.
"""

import argparse
import asyncio
import logging
import os
import sys
from typing import Any, Dict, Optional


# Add parent directory to path to allow importing when run directly
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# Local imports
from src.analyzers_unified.binary.integrations.ai_binary_analyzer import AIBinaryAnalyzer


logger = logging.getLogger(__name__)


def setup_logging(verbose: bool = False) -> None:
    """
    Set up logging configuration.

    Args:
        verbose: Whether to enable verbose logging
    """
    log_level = logging.DEBUG if verbose else logging.INFO
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    logging.basicConfig(level=log_level, format=log_format)

    # Reduce verbosity of some noisy libraries
    if not verbose:
        logging.getLogger("openai").setLevel(logging.WARNING)


async def run_analysis(args: argparse.Namespace) -> Dict[str, Any]:
    """
    Run the binary analysis with the provided arguments.

    Args:
        args: Command line arguments

    Returns:
        Analysis results
    """
    # Initialize analyzer
    analyzer = AIBinaryAnalyzer(
        openai_api_key=args.api_key,
        radare2_path=args.radare2_path,
        afl_path=args.afl_path,
        output_dir=args.output_dir,
    )

    try:
        # Verify environment
        env_check = await analyzer.verify_environment()
        logger.info(f"Environment check: {env_check}")

        # Check required tools
        required_tools = ["radare2", "afl"]
        if args.require_ai:
            required_tools.append("openai")

        missing_tools = [tool for tool in required_tools if not env_check.get(tool, False)]

        if missing_tools:
            logger.error(f"Required tools not available: {', '.join(missing_tools)}")
            logger.error("Please install the missing tools and try again.")
            return {"error": f"Missing required tools: {', '.join(missing_tools)}"}

        # Run analysis
        results = await analyzer.analyze_binary(
            binary_path=args.binary,
            input_corpus=args.input_corpus,
            fuzzing_duration=args.fuzzing_duration,
        )

        if results["analysis_successful"]:
            logger.info("Analysis completed successfully.")
            logger.info(f"Report path: {results.get('report_path')}")

            if args.open_report and results.get("report_path"):
                try:
                    import webbrowser

                    report_path = results["report_path"]
                    report_url = f"file://{os.path.abspath(report_path)}"
                    webbrowser.open(report_url)
                    logger.info(f"Opened report in default browser: {report_url}")
                except Exception as e:
                    logger.error(f"Failed to open report in browser: {e}")

        return results

    except Exception as e:
        logger.error(f"Error during analysis: {e}", exc_info=True)
        return {"error": str(e)}

    finally:
        # Always clean up
        try:
            await analyzer.cleanup()
        except Exception as e:
            logger.error(f"Error during cleanup: {e}")


def main() -> None:
    """Main entry point for the CLI tool."""
    parser = argparse.ArgumentParser(
        description="AI-powered binary security analysis with static analysis, "
        "fuzzing, and AI-powered insights.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    # Required arguments
    parser.add_argument("binary", help="Path to the binary file to analyze")

    # OpenAI options
    openai_group = parser.add_argument_group("OpenAI Configuration")
    openai_group.add_argument(
        "--api-key", help="OpenAI API key (defaults to OPENAI_API_KEY environment variable)"
    )
    openai_group.add_argument(
        "--require-ai",
        action="store_true",
        help="Require OpenAI integration (fail if API key is not available)",
    )

    # Analysis options
    analysis_group = parser.add_argument_group("Analysis Configuration")
    analysis_group.add_argument("--input-corpus", help="Path to input corpus directory for fuzzing")
    analysis_group.add_argument(
        "--fuzzing-duration", type=int, default=300, help="Duration to run fuzzing in seconds"
    )
    analysis_group.add_argument(
        "--output-dir", default="ai_analysis_output", help="Output directory for analysis results"
    )

    # Tool paths
    tools_group = parser.add_argument_group("Tool Configuration")
    tools_group.add_argument("--radare2-path", default="r2", help="Path to Radare2 executable")
    tools_group.add_argument(
        "--afl-path", default="afl-fuzz", help="Path to AFL++ fuzzer executable"
    )

    # Output options
    output_group = parser.add_argument_group("Output Configuration")
    output_group.add_argument("--verbose", "-v", action="store_true", help="Enable verbose logging")
    output_group.add_argument(
        "--open-report",
        action="store_true",
        help="Open the generated report in the default browser",
    )

    args = parser.parse_args()

    # Set up logging
    setup_logging(args.verbose)

    # Run analysis
    try:
        asyncio.run(run_analysis(args))
    except KeyboardInterrupt:
        logger.info("Analysis interrupted by user.")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Unhandled error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
