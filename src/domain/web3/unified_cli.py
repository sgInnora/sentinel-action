#!/usr/bin/env python3
"""
Unified Web3 Security Analysis CLI

Provides a unified command-line interface for Web3 smart contract security analysis,
supporting multiple blockchains, analysis methods, and customization options.

Author: Claude
Date: 2025-04-15
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

from .core.report_generator import ReportGenerator
from .models import ContractLanguage
from .orchestrator import Web3SecurityOrchestrator


# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("web3_security_cli")


class Web3SecurityCLI:
    """Unified Web3 Security Analysis CLI"""

    def __init__(self) -> None:
        """Initialize CLI"""
        self.orchestrator = None
        self.report_generator = ReportGenerator()

    async def initialize(self, config: Dict[str, Any]) -> bool:
        """
        Initialize CLI components

        Args:
            config: Configuration dictionary

        Returns:
            True if initialization successful, False otherwise
        """
        try:
            # Initialize orchestrator
            self.orchestrator = Web3SecurityOrchestrator(config)
            initialized = await self.orchestrator.initialize()

            return initialized
        except Exception as e:
            logger.error(f"Failed to initialize Web3 security CLI: {e}")
            return False

    async def analyze_contract(self, args: argparse.Namespace) -> int:
        """
        Analyze smart contract

        Args:
            args: Command-line arguments

        Returns:
            Exit code (0 for success, non-zero for failure)
        """
        # Prepare configuration from args
        config = self._prepare_config(args)

        # Initialize components
        initialized = await self.initialize(config)
        if not initialized:
            logger.error("Failed to initialize, exiting.")
            return 1

        try:
            # Prepare options for analysis
            options = self._prepare_analyze_options(args, config)

            # Run analysis
            if os.path.isdir(args.contract) and args.batch:
                # Batch mode: analyze all sol files in directory
                contract_files = self._find_contract_files(args.contract, args.pattern)
                if not contract_files:
                    logger.error(
                        f"No contract files found in {args.contract} with pattern {args.pattern}"
                    )
                    return 1

                logger.info(f"Found {len(contract_files)} contract files, starting batch analysis")
                result = await self.orchestrator.batch_analyze_contracts(contract_files, options)

                # Get overall success
                success = result.get("success", False)
                if not success:
                    logger.error(f"Batch analysis failed: {result.get('error', 'Unknown error')}")
                    return 1

                # Save batch results
                if args.output:
                    self._save_batch_results(result, args.output, args.format)

                # Print summary
                self._print_batch_summary(result)

                return 0
            # Single contract analysis
            result = await self.orchestrator.analyze_contract(args.contract, options)

            # Get success
            success = result.get("success", False)
            if not success:
                logger.error(f"Analysis failed: {result.get('error', 'Unknown error')}")
                return 1

            # Save results
            if args.output:
                self._save_analysis_results(result, args.output, args.format)

            # Print summary
            self._print_analysis_summary(result)

            return 0

        except Exception as e:
            logger.error(f"Analysis failed with exception: {e}")
            import traceback

            logger.debug(traceback.format_exc())
            return 1

    def _prepare_config(self, args: argparse.Namespace) -> Dict[str, Any]:
        """
        Prepare configuration from command-line arguments

        Args:
            args: Command-line arguments

        Returns:
            Configuration dictionary
        """
        config = {}

        # Add AI configuration
        config["use_ai"] = not args.disable_ai
        config["ai_config"] = {
            "use_dual_model": args.use_dual_model,
            "primary_model": args.primary_model,
            "secondary_model": args.secondary_model,
        }

        # Set API keys if provided
        if args.openai_api_key:
            config["ai_config"]["openai_api_key"] = args.openai_api_key
        if args.anthropic_api_key:
            config["ai_config"]["anthropic_api_key"] = args.anthropic_api_key

        # Add knowledge graph configuration
        config["enable_knowledge_graph"] = args.enable_knowledge_graph
        if args.enable_knowledge_graph:
            config["knowledge_graph_config"] = {"graph_store": {"type": args.kg_store_type}}

            if args.kg_store_path:
                config["knowledge_graph_config"]["graph_store"]["db_path"] = args.kg_store_path

        return config

    def _prepare_analyze_options(
        self, args: argparse.Namespace, config: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Prepare options for contract analysis

        Args:
            args: Command-line arguments
            config: Configuration from prepare_config

        Returns:
            Analysis options dictionary
        """
        options = {}

        # Add basic options
        if args.language:
            options["language"] = args.language

        if args.tools:
            options["tools"] = args.tools

        options["target_chain"] = args.target_chain
        options["output"] = args.output
        options["format"] = args.format

        # Add tool-specific configurations
        if args.slither_path:
            options["slither_config"] = {"slither_path": args.slither_path}

        if args.mythril_path:
            options["mythril_config"] = {"mythril_path": args.mythril_path}

        if args.forge_path:
            options["foundry_config"] = {"forge_path": args.forge_path}

        if args.certora_path or args.certora_key:
            options["certora_config"] = {}
            if args.certora_path:
                options["certora_config"]["certora_path"] = args.certora_path
            if args.certora_key:
                options["certora_config"]["certora_key"] = args.certora_key

        # Add verification options
        options["verify_findings"] = args.verify_findings
        if args.verify_findings:
            options["transaction_simulator_config"] = {"engine": args.sim_engine}

            if args.anvil_path:
                options["transaction_simulator_config"]["anvil_path"] = args.anvil_path
            if args.cast_path:
                options["transaction_simulator_config"]["cast_path"] = args.cast_path
            if args.ganache_path:
                options["transaction_simulator_config"]["ganache_path"] = args.ganache_path
            if args.fork_url:
                options["transaction_simulator_config"]["fork_url"] = args.fork_url
            if args.block_number:
                options["transaction_simulator_config"]["block_number"] = args.block_number

        # Add DeFi scanner options
        if not options.get("tools") or "defi_scanner" in options.get("tools", []):
            options["defi_scanner_config"] = {}
            if args.defi_categories:
                options["defi_scanner_config"]["categories"] = args.defi_categories
            if args.force_defi_scan:
                options["defi_scanner_config"]["force_scan"] = True

        # Add multi-chain options
        if not options.get("tools") or "multi_chain" in options.get("tools", []):
            options["multi_chain_config"] = {
                "target_chain": args.target_chain,
                "enabled_chains": [args.target_chain],
            }

        # Add deep analysis options
        options["perform_deep_analysis"] = args.perform_deep_analysis
        options["depth_level"] = args.depth_level
        options["include_poc"] = args.include_poc

        # Add knowledge graph options
        options["enable_knowledge_graph"] = args.enable_knowledge_graph
        if args.enable_knowledge_graph:
            options["enrich_context"] = args.enrich_context

        # Add batch analysis options
        if args.batch:
            options["max_concurrency"] = args.concurrency

        # Add other options from config
        options.update(config)

        return options

    def _find_contract_files(self, directory: str, pattern: str) -> List[str]:
        """
        Find contract files in directory

        Args:
            directory: Directory to search
            pattern: File pattern (glob)

        Returns:
            List of contract file paths
        """
        import glob

        directory_path = Path(directory)
        pattern_path = directory_path / pattern
        return glob.glob(str(pattern_path))

    def _save_analysis_results(self, result: Dict[str, Any], output_path: str, format: str) -> None:
        """
        Save analysis results to file

        Args:
            result: Analysis result dictionary
            output_path: Output file path
            format: Output format
        """
        try:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            if format == "json":
                # Save as JSON
                with open(output_path, "w", encoding="utf-8") as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
            else:
                # Generate report
                aggregated_result = result["aggregated_result"]
                contract_model = result["contract_model"]

                report_content = self.report_generator.generate_report(
                    aggregated_result, contract_model, format
                )

                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(report_content)

            logger.info(f"Analysis results saved to {output_path}")
        except Exception as e:
            logger.error(f"Failed to save analysis results: {e}")

    def _save_batch_results(self, result: Dict[str, Any], output_path: str, format: str) -> None:
        """
        Save batch analysis results to file

        Args:
            result: Batch analysis result dictionary
            output_path: Output file path
            format: Output format
        """
        try:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            if format == "json":
                # Save as JSON
                with open(output_path, "w", encoding="utf-8") as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
            else:
                # Generate batch report (HTML or Markdown)
                report_content = self._generate_batch_report(result, format)

                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(report_content)

            logger.info(f"Batch analysis results saved to {output_path}")
        except Exception as e:
            logger.error(f"Failed to save batch analysis results: {e}")

    def _generate_batch_report(self, result: Dict[str, Any], format: str) -> str:
        """
        Generate batch analysis report

        Args:
            result: Batch analysis result dictionary
            format: Output format

        Returns:
            Report content
        """
        # For simplicity, we'll create a basic report that lists all contracts and their findings
        batch_results = result.get("batch_results", {})
        statistics = result.get("statistics", {})

        if format == "html":
            # Generate HTML report
            html_parts = [
                "<!DOCTYPE html>",
                "<html>",
                "<head>",
                "    <title>Web3 Security Batch Analysis Report</title>",
                "    <style>",
                "        body { font-family: Arial, sans-serif; margin: 20px; }",
                "        h1, h2, h3 { color: #333; }",
                "        .summary { background-color: #f5f5f5; padding: 15px; border-radius: 5px; margin-bottom: 20px; }",
                "        .contract { background-color: #fff; padding: 15px; border: 1px solid #ddd; margin-bottom: 15px; border-radius: 5px; }",
                "        .critical { color: #d9534f; }",
                "        .high { color: #f0ad4e; }",
                "        .medium { color: #5bc0de; }",
                "        .low { color: #5cb85c; }",
                "        .info { color: #5bc0de; }",
                "        table { border-collapse: collapse; width: 100%; }",
                "        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }",
                "        th { background-color: #f2f2f2; }",
                "    </style>",
                "</head>",
                "<body>",
                "    <h1>Web3 Security Batch Analysis Report</h1>",
                "    <div class='summary'>",
                "        <h2>Summary</h2>",
                f"        <p>Total Contracts: {statistics.get('total_contracts', 0)}</p>",
                f"        <p>Successful: {statistics.get('successful', 0)}</p>",
                f"        <p>Failed: {statistics.get('failed', 0)}</p>",
                "    </div>",
            ]

            # Add contract sections
            html_parts.append("    <h2>Contract Analysis Results</h2>")

            for contract_path, contract_result in batch_results.items():
                if contract_result.get("success", False):
                    aggregated_result = contract_result.get("aggregated_result", {})
                    findings = aggregated_result.get("findings", [])
                    summary = aggregated_result.get("summary", {})

                    html_parts.append("    <div class='contract'>")
                    html_parts.append(f"        <h3>{os.path.basename(contract_path)}</h3>")
                    html_parts.append(f"        <p>Path: {contract_path}</p>")

                    # Severity counts
                    statistics = aggregated_result.get("statistics", {})
                    severity_counts = statistics.get("severity_counts", {})

                    html_parts.append("        <table>")
                    html_parts.append("            <tr><th>Severity</th><th>Count</th></tr>")
                    html_parts.append(
                        f"            <tr><td class='critical'>Critical</td><td>{severity_counts.get('critical', 0)}</td></tr>"
                    )
                    html_parts.append(
                        f"            <tr><td class='high'>High</td><td>{severity_counts.get('high', 0)}</td></tr>"
                    )
                    html_parts.append(
                        f"            <tr><td class='medium'>Medium</td><td>{severity_counts.get('medium', 0)}</td></tr>"
                    )
                    html_parts.append(
                        f"            <tr><td class='low'>Low</td><td>{severity_counts.get('low', 0)}</td></tr>"
                    )
                    html_parts.append(
                        f"            <tr><td class='info'>Info</td><td>{severity_counts.get('info', 0)}</td></tr>"
                    )
                    html_parts.append("        </table>")

                    html_parts.append("    </div>")
                else:
                    html_parts.append("    <div class='contract'>")
                    html_parts.append(f"        <h3>{os.path.basename(contract_path)}</h3>")
                    html_parts.append(f"        <p>Path: {contract_path}</p>")
                    html_parts.append(
                        f"        <p>Error: {contract_result.get('error', 'Unknown error')}</p>"
                    )
                    html_parts.append("    </div>")

            html_parts.append("</body>")
            html_parts.append("</html>")

            return "\n".join(html_parts)

        # Generate Markdown report
        md_parts = [
            "# Web3 Security Batch Analysis Report",
            "",
            "## Summary",
            f"- Total Contracts: {statistics.get('total_contracts', 0)}",
            f"- Successful: {statistics.get('successful', 0)}",
            f"- Failed: {statistics.get('failed', 0)}",
            "",
        ]

        # Add contract sections
        md_parts.append("## Contract Analysis Results")
        md_parts.append("")

        for contract_path, contract_result in batch_results.items():
            md_parts.append(f"### {os.path.basename(contract_path)}")
            md_parts.append(f"- Path: {contract_path}")

            if contract_result.get("success", False):
                aggregated_result = contract_result.get("aggregated_result", {})
                findings = aggregated_result.get("findings", [])
                summary = aggregated_result.get("summary", {})

                # Severity counts
                statistics = aggregated_result.get("statistics", {})
                severity_counts = statistics.get("severity_counts", {})

                md_parts.append("")
                md_parts.append("| Severity | Count |")
                md_parts.append("|----------|-------|")
                md_parts.append(f"| Critical | {severity_counts.get('critical', 0)} |")
                md_parts.append(f"| High     | {severity_counts.get('high', 0)} |")
                md_parts.append(f"| Medium   | {severity_counts.get('medium', 0)} |")
                md_parts.append(f"| Low      | {severity_counts.get('low', 0)} |")
                md_parts.append(f"| Info     | {severity_counts.get('info', 0)} |")
            else:
                md_parts.append(f"- Error: {contract_result.get('error', 'Unknown error')}")

            md_parts.append("")

        return "\n".join(md_parts)

    def _print_analysis_summary(self, result: Dict[str, Any]) -> None:
        """
        Print analysis summary to console

        Args:
            result: Analysis result dictionary
        """
        if not result.get("success", False):
            print(f"\n[ERROR] Analysis failed: {result.get('error', 'Unknown error')}")
            return

        # Get aggregated result
        aggregated_result = result.get("aggregated_result", {})
        findings = aggregated_result.get("findings", [])

        # Count by severity
        severity_counts = aggregated_result.get("statistics", {}).get("severity_counts", {})

        # Print summary
        print("\n===== Analysis Results Summary =====")

        # Contract info
        contract_model = result.get("contract_model", {})
        print(f"Contract: {contract_model.get('name', 'Unknown')}")
        print(f"Language: {contract_model.get('language', 'Unknown')}")
        print(f"Contract Type: {contract_model.get('contract_type', 'Unknown')}")

        # Tools used
        print(f"\nTools Used: {', '.join(result.get('adapters_used', []))}")

        # Findings summary
        print(f"\nTotal Findings: {len(findings)}")
        print(f"  Critical: {severity_counts.get('critical', 0)}")
        print(f"  High:     {severity_counts.get('high', 0)}")
        print(f"  Medium:   {severity_counts.get('medium', 0)}")
        print(f"  Low:      {severity_counts.get('low', 0)}")
        print(f"  Info:     {severity_counts.get('info', 0)}")

        # Verification info
        if "verification_status" in aggregated_result.get("summary", {}):
            verified_count = aggregated_result.get("summary", {}).get("verified_findings", 0)
            false_positives = aggregated_result.get("summary", {}).get("false_positives", 0)
            print(f"\nVerified Findings: {verified_count}")
            print(f"False Positives: {false_positives}")

        # AI assessment
        ai_assessment = aggregated_result.get("summary", {}).get("ai_assessment", {})
        if ai_assessment:
            print("\nAI Assessment:")
            print(f"  Overall Rating: {ai_assessment.get('overall_rating', 'Unknown')}")
            print(f"  Risk Score: {ai_assessment.get('risk_score', 0)}")

        print("\nDetailed results are available in the output file.")

    def _print_batch_summary(self, result: Dict[str, Any]) -> None:
        """
        Print batch analysis summary to console

        Args:
            result: Batch analysis result dictionary
        """
        if not result.get("success", False):
            print(f"\n[ERROR] Batch analysis failed: {result.get('error', 'Unknown error')}")
            return

        # Get statistics
        statistics = result.get("statistics", {})
        batch_results = result.get("batch_results", {})

        # Print summary
        print("\n===== Batch Analysis Results Summary =====")
        print(f"Total Contracts: {statistics.get('total_contracts', 0)}")
        print(f"Successful: {statistics.get('successful', 0)}")
        print(f"Failed: {statistics.get('failed', 0)}")

        # Count total findings by severity
        critical = 0
        high = 0
        medium = 0
        low = 0
        info = 0

        for contract_path, contract_result in batch_results.items():
            if contract_result.get("success", False):
                aggregated_result = contract_result.get("aggregated_result", {})
                severity_counts = aggregated_result.get("statistics", {}).get("severity_counts", {})

                critical += severity_counts.get("critical", 0)
                high += severity_counts.get("high", 0)
                medium += severity_counts.get("medium", 0)
                low += severity_counts.get("low", 0)
                info += severity_counts.get("info", 0)

        # Print findings summary
        print("\nTotal Findings Across All Contracts:")
        print(f"  Critical: {critical}")
        print(f"  High:     {high}")
        print(f"  Medium:   {medium}")
        print(f"  Low:      {low}")
        print(f"  Info:     {info}")

        print("\nDetailed results are available in the output file.")


async def main() -> Any:
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Unified Web3 Smart Contract Security Analysis Tool"
    )

    # Contract analysis options
    parser.add_argument("contract", help="Smart contract file or directory path")
    parser.add_argument("--output", "-o", help="Output file path")
    parser.add_argument(
        "--format",
        "-f",
        choices=["html", "markdown", "json"],
        default="html",
        help="Output format (default: html)",
    )
    parser.add_argument("--language", "-l", choices=["solidity", "vyper"], help="Contract language")
    parser.add_argument(
        "--tools",
        "-t",
        nargs="+",
        help="Analysis tools to use (default: auto-select based on chain and contract type)",
    )

    # Blockchain options
    parser.add_argument(
        "--target-chain",
        choices=["ethereum", "optimism", "arbitrum", "base", "polygon", "zksync", "all"],
        default="ethereum",
        help="Target blockchain (default: ethereum)",
    )

    # Batch analysis options
    parser.add_argument(
        "--batch", "-b", action="store_true", help="Batch analyze all contracts in directory"
    )
    parser.add_argument(
        "--pattern", default="**/*.sol", help="File pattern for batch analysis (default: **/*.sol)"
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=3,
        help="Maximum number of concurrent analyses (default: 3)",
    )

    # Tool paths
    parser.add_argument("--slither-path", help="Slither executable path")
    parser.add_argument("--mythril-path", help="Mythril executable path")
    parser.add_argument("--forge-path", help="Foundry forge executable path")
    parser.add_argument("--certora-path", help="Certora executable path")
    parser.add_argument("--certora-key", help="Certora API key")

    # DeFi scanner options
    parser.add_argument(
        "--defi-categories",
        nargs="+",
        choices=[
            "price_manipulation",
            "flashloan",
            "reentrancy",
            "mev",
            "access_control",
            "stablecoin",
            "liquidity",
            "governance",
        ],
        help="DeFi scanner vulnerability categories to check",
    )
    parser.add_argument(
        "--force-defi-scan", action="store_true", help="Force DeFi scan even for non-DeFi contracts"
    )

    # Verification options
    parser.add_argument(
        "--verify-findings", action="store_true", help="Verify findings with transaction simulation"
    )
    parser.add_argument(
        "--sim-engine",
        choices=["anvil", "ganache"],
        default="anvil",
        help="Transaction simulation engine (default: anvil)",
    )
    parser.add_argument("--anvil-path", help="Anvil executable path")
    parser.add_argument("--cast-path", help="Cast executable path")
    parser.add_argument("--ganache-path", help="Ganache executable path")
    parser.add_argument("--fork-url", help="Fork URL for simulation")
    parser.add_argument("--block-number", type=int, help="Block number for forking")

    # AI options
    parser.add_argument("--disable-ai", action="store_true", help="Disable AI-enhanced analysis")
    parser.add_argument(
        "--use-dual-model",
        action="store_true",
        default=True,
        help="Use dual-model analysis (GPT-4.1 + Claude 3.7)",
    )
    parser.add_argument(
        "--primary-model", default="gpt-4.1-turbo", help="Primary AI model (default: gpt-4.1-turbo)"
    )
    parser.add_argument(
        "--secondary-model",
        default="claude-3-7-sonnet",
        help="Secondary AI model (default: claude-3-7-sonnet)",
    )
    parser.add_argument("--openai-api-key", help="OpenAI API key")
    parser.add_argument("--anthropic-api-key", help="Anthropic API key")

    # Deep analysis options
    parser.add_argument(
        "--perform-deep-analysis",
        action="store_true",
        default=True,
        help="Perform deep analysis (default: enabled)",
    )
    parser.add_argument(
        "--depth-level",
        choices=["basic", "standard", "maximum"],
        default="maximum",
        help="Deep analysis depth level (default: maximum)",
    )
    parser.add_argument(
        "--include-poc",
        action="store_true",
        default=True,
        help="Include proof of concept code (default: enabled)",
    )

    # Knowledge graph options
    parser.add_argument(
        "--enable-knowledge-graph", action="store_true", help="Enable knowledge graph integration"
    )
    parser.add_argument(
        "--enrich-context", action="store_true", help="Enrich analysis with knowledge graph context"
    )
    parser.add_argument(
        "--kg-store-type",
        choices=["sqlite", "neo4j"],
        default="sqlite",
        help="Knowledge graph storage type (default: sqlite)",
    )
    parser.add_argument("--kg-store-path", help="Knowledge graph storage path")

    # Logging options
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose logging")

    args = parser.parse_args()

    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Create CLI
    cli = Web3SecurityCLI()

    # Run analysis
    exit_code = await cli.analyze_contract(args)

    return exit_code


if __name__ == "__main__":
    # On Windows, we need to use a different event loop policy
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    sys.exit(asyncio.run(main()))
