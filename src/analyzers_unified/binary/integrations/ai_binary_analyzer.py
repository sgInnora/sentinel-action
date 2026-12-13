#!/usr/bin/env python3

"""
AI Binary Analyzer Module for Rever-APK

This module implements an AI-powered binary analysis workflow that integrates OpenAI
with static analysis tools (Radare2) and dynamic fuzzing tools (AFL++) to provide
comprehensive security analysis of binary files.
"""

import asyncio
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

# OpenAI integration
import openai

from ..analyzers.radare2_analyzer import Radare2Analyzer

# Local imports from Rever-APK
from ..fuzzing.fuzzer import AFLRunner, FuzzerType, FuzzingSession, FuzzingStrategy


logger = logging.getLogger(__name__)


class AIBinaryAnalyzer:
    """
    AI-powered binary analysis integrating OpenAI with static and dynamic analysis tools.
    """

    def __init__(
        self,
        openai_api_key: Optional[str] = None,
        radare2_path: str = "r2",
        afl_path: str = "afl-fuzz",
        output_dir: str = "ai_analysis_output",
    ):
        """
        Initialize AI Binary Analyzer.

        Args:
            openai_api_key: OpenAI API key for AI analysis
            radare2_path: Path to Radare2 executable
            afl_path: Path to AFL++ fuzzer executable
            output_dir: Directory to store analysis results
        """
        # Configure OpenAI
        self.openai_api_key = openai_api_key or os.environ.get("OPENAI_API_KEY")
        if not self.openai_api_key:
            logger.warning("No OpenAI API key provided. AI analysis will not be available.")
        else:
            openai.api_key = self.openai_api_key

        # Store paths to tools
        self.radare2_path = radare2_path
        self.afl_path = afl_path

        # Initialize analyzers
        self.r2_analyzer = Radare2Analyzer(self.radare2_path)
        self.afl_runner = AFLRunner(self.afl_path)

        # Set up output directory
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

        # Track active sessions
        self.active_sessions = {}

    async def verify_environment(self) -> Dict[str, bool]:
        """
        Verify that all required tools are available.

        Returns:
            Dictionary with verification results for each tool
        """
        results = {}

        # Verify Radare2
        try:
            r2_output = subprocess.check_output(
                [self.radare2_path, "-v"], stderr=subprocess.STDOUT
            ).decode()
            results["radare2"] = "radare2" in r2_output.lower()
        except Exception:
            results["radare2"] = False

        # Verify AFL++
        afl_verified = await self.afl_runner.verify_installation()
        results["afl"] = afl_verified

        # Verify OpenAI API
        if self.openai_api_key:
            try:
                # Simple API test with minimal token usage
                response = openai.ChatCompletion.create(
                    model="gpt-4-turbo",
                    messages=[
                        {"role": "system", "content": "Verify API access."},
                        {"role": "user", "content": "Test"},
                    ],
                    max_tokens=5,
                )
                results["openai"] = "id" in response
            except Exception as e:
                logger.error(f"OpenAI API verification error: {e}")
                results["openai"] = False
        else:
            results["openai"] = False

        return results

    async def ai_analyze(self, prompt: str, system_role: Optional[str] = None) -> str:
        """
        Analyze data using OpenAI.

        Args:
            prompt: The prompt to send to the AI
            system_role: Optional system role message

        Returns:
            AI analysis response text
        """
        if not self.openai_api_key:
            return "OpenAI API key not configured. Unable to perform AI analysis."

        try:
            system_content = (
                system_role
                or "You are an experienced binary security analyst specializing in vulnerability detection, fuzzing, and reverse engineering."
            )

            response = openai.ChatCompletion.create(
                model="gpt-4-turbo",
                messages=[
                    {"role": "system", "content": system_content},
                    {"role": "user", "content": prompt},
                ],
            )

            return response["choices"][0]["message"]["content"]
        except Exception as e:
            logger.error(f"Error in AI analysis: {e}")
            return f"AI analysis error: {e!s}"

    async def static_analysis(self, binary_path: str) -> Dict[str, Any]:
        """
        Perform static analysis on a binary file.

        Args:
            binary_path: Path to the binary file

        Returns:
            Dictionary with static analysis results
        """
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary file not found: {binary_path}")

        logger.info(f"Starting static analysis of {binary_path}")

        # Initialize results dictionary
        static_results = {
            "binary_path": binary_path,
            "functions": [],
            "strings": [],
            "imports": [],
            "security_issues": [],
        }

        # Analyze functions
        try:
            # Get functions using Radare2
            r2_cmd = [self.radare2_path, "-A", "-q", "-c", "aflj", binary_path]
            r2_output = subprocess.check_output(r2_cmd).decode()

            try:
                functions_data = json.loads(r2_output)
                # Limit to first 20 functions to avoid excessive token usage with OpenAI
                static_results["functions"] = functions_data[:20]
            except json.JSONDecodeError:
                logger.error("Failed to parse Radare2 function output")
                static_results["functions"] = []
        except Exception as e:
            logger.error(f"Error analyzing functions: {e}")

        # Analyze strings
        try:
            # Get strings using Radare2
            r2_cmd = [self.radare2_path, "-A", "-q", "-c", "izj", binary_path]
            r2_output = subprocess.check_output(r2_cmd).decode()

            try:
                strings_data = json.loads(r2_output)
                # Limit to first 30 strings to avoid excessive token usage with OpenAI
                static_results["strings"] = strings_data[:30]
            except json.JSONDecodeError:
                logger.error("Failed to parse Radare2 strings output")
                static_results["strings"] = []
        except Exception as e:
            logger.error(f"Error analyzing strings: {e}")

        # Analyze imports
        try:
            # Get imports using Radare2
            r2_cmd = [self.radare2_path, "-A", "-q", "-c", "iij", binary_path]
            r2_output = subprocess.check_output(r2_cmd).decode()

            try:
                imports_data = json.loads(r2_output)
                # Limit to first 30 imports to avoid excessive token usage with OpenAI
                static_results["imports"] = imports_data[:30]
            except json.JSONDecodeError:
                logger.error("Failed to parse Radare2 imports output")
                static_results["imports"] = []
        except Exception as e:
            logger.error(f"Error analyzing imports: {e}")

        # AI Analysis of static results
        try:
            if self.openai_api_key:
                # Prepare prompt with the most relevant information
                prompt = f"""
                Analyze the static binary data below and identify potential security risks or vulnerabilities:

                Functions (top {len(static_results["functions"])}):
                {json.dumps(static_results["functions"], indent=2)}

                Imports (top {len(static_results["imports"])}):
                {json.dumps(static_results["imports"], indent=2)}

                Significant strings (filtered top {len(static_results["strings"])}):
                {json.dumps(static_results["strings"], indent=2)}

                Based on this static analysis, identify:
                1. Potential security vulnerabilities (e.g. buffer overflow risks, format string vulnerabilities)
                2. Sensitive functionality (crypto, network, file access)
                3. Interesting code patterns or API usage
                4. Recommended areas for deeper analysis
                """

                ai_analysis = await self.ai_analyze(prompt)
                static_results["ai_analysis"] = ai_analysis
        except Exception as e:
            logger.error(f"Error performing AI analysis of static results: {e}")
            static_results["ai_analysis"] = f"AI analysis error: {e!s}"

        # Save results
        output_path = os.path.join(
            self.output_dir, f"{os.path.basename(binary_path)}_static_analysis.json"
        )
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(static_results, f, indent=2)

        logger.info(f"Static analysis results saved to {output_path}")
        return static_results

    async def dynamic_analysis(
        self, binary_path: str, input_corpus: Optional[str] = None, duration_seconds: int = 300
    ) -> Dict[str, Any]:
        """
        Perform dynamic analysis using AFL++ fuzzer.

        Args:
            binary_path: Path to the binary file
            input_corpus: Path to input corpus directory
            duration_seconds: Duration to run fuzzing in seconds

        Returns:
            Dictionary with dynamic analysis results
        """
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary file not found: {binary_path}")

        logger.info(f"Starting dynamic analysis of {binary_path}")

        # Initialize results dictionary
        dynamic_results = {
            "binary_path": binary_path,
            "input_corpus": input_corpus,
            "duration_seconds": duration_seconds,
            "crashes": [],
            "execution_stats": {},
        }

        # Create a fuzzing session
        session_name = (
            f"ai_session_{os.path.basename(binary_path)}_{int(os.path.getmtime(binary_path))}"
        )
        output_dir = os.path.join(self.output_dir, f"afl_{session_name}")

        # Set up minimal arguments for target
        target_args = ["@@"]  # AFL++ input file placeholder

        # Create and configure fuzzing session
        session = await self.afl_runner.create_session(
            session_name=session_name,
            target=binary_path,
            target_args=target_args,
            input_dir=input_corpus,
            output_dir=output_dir,
            timeout=1000,  # 1 second timeout per execution
            memory_limit=200,
            qemu_mode=True,  # Use QEMU mode for black-box fuzzing
        )

        # Add a master campaign
        await session.add_campaign(
            campaign_name="master", fuzzer_type=FuzzerType.MASTER, strategy=FuzzingStrategy.DEFAULT
        )

        # Add a slave campaign with exploration strategy
        await session.add_campaign(
            campaign_name="explorer", fuzzer_type=FuzzerType.SLAVE, strategy=FuzzingStrategy.EXPLORE
        )

        # Start all campaigns
        start_results = await session.start_all_campaigns()

        # Store session for later
        self.active_sessions[session_name] = session

        # Wait for the specified duration
        try:
            logger.info(f"Fuzzing {binary_path} for {duration_seconds} seconds")
            await asyncio.sleep(duration_seconds)
        except asyncio.CancelledError:
            logger.info("Fuzzing canceled")
        finally:
            # Stop all campaigns
            await session.stop_all_campaigns()

        # Collect results
        session_stats = await session.get_session_stats()
        dynamic_results["execution_stats"] = session_stats

        # Collect crashes
        crashes = await session.collect_crashes()
        all_crashes = []
        for campaign_name, crash_list in crashes.items():
            for crash in crash_list:
                all_crashes.append({"campaign": campaign_name, **crash})

        dynamic_results["crashes"] = all_crashes

        # AI Analysis of crashes
        if all_crashes and self.openai_api_key:
            try:
                # Limit to first 5 crashes for AI analysis
                selected_crashes = all_crashes[:5]

                crash_data = json.dumps(selected_crashes, indent=2)

                prompt = f"""
                Analyze the following crashes found during fuzzing:

                {crash_data}

                For each crash:
                1. What type of vulnerability is likely being triggered?
                2. What part of the program is failing?
                3. How severe is this issue?
                4. What would be the next steps to confirm and exploit this vulnerability?

                Provide a summary of all identified issues and their security implications.
                """

                ai_analysis = await self.ai_analyze(prompt)
                dynamic_results["ai_crash_analysis"] = ai_analysis
            except Exception as e:
                logger.error(f"Error performing AI analysis of crashes: {e}")
                dynamic_results["ai_crash_analysis"] = f"AI analysis error: {e!s}"

        # Save results
        output_path = os.path.join(
            self.output_dir, f"{os.path.basename(binary_path)}_dynamic_analysis.json"
        )
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(dynamic_results, f, indent=2)

        logger.info(f"Dynamic analysis results saved to {output_path}")
        return dynamic_results

    async def generate_comprehensive_report(
        self, binary_path: str, static_results: Dict[str, Any], dynamic_results: Dict[str, Any]
    ) -> str:
        """
        Generate a comprehensive security report using AI fusion.

        Args:
            binary_path: Path to the binary file
            static_results: Results from static analysis
            dynamic_results: Results from dynamic analysis

        Returns:
            Path to the generated report file
        """
        if not self.openai_api_key:
            logger.warning("OpenAI API key not configured. Unable to generate AI report.")
            report_content = "AI analysis not available - API key not configured."
        else:
            try:
                # Extract the most important information to keep token count manageable
                static_summary = {
                    "function_count": len(static_results.get("functions", [])),
                    "imports": static_results.get("imports", [])[:10],
                    "security_strings": [
                        s
                        for s in static_results.get("strings", [])[:20]
                        if isinstance(s, dict) and "string" in s
                    ],
                    "ai_analysis": static_results.get("ai_analysis", "Not available"),
                }

                dynamic_summary = {
                    "execution_stats": {
                        "total_execs": dynamic_results.get("execution_stats", {}).get(
                            "total_execs", 0
                        ),
                        "total_crashes": dynamic_results.get("execution_stats", {}).get(
                            "total_crashes", 0
                        ),
                        "avg_execs_per_sec": dynamic_results.get("execution_stats", {}).get(
                            "avg_execs_per_sec", 0
                        ),
                    },
                    "crashes": dynamic_results.get("crashes", [])[:5],
                    "ai_crash_analysis": dynamic_results.get("ai_crash_analysis", "Not available"),
                }

                prompt = f"""
                Generate a comprehensive security analysis report for the binary file: {os.path.basename(binary_path)}

                Combine insights from both static and dynamic analysis:

                STATIC ANALYSIS SUMMARY:
                {json.dumps(static_summary, indent=2)}

                DYNAMIC ANALYSIS SUMMARY:
                {json.dumps(dynamic_summary, indent=2)}

                The report should include:

                1. Executive Summary
                2. Methodology
                3. Key Findings
                   - Vulnerabilities discovered
                   - Security risks identified
                   - Potential exploitation vectors
                4. Technical Analysis
                   - Static analysis insights
                   - Dynamic fuzzing results
                   - Crash analysis and root causes
                5. Recommendations
                   - Mitigation strategies
                   - Further analysis suggestions
                6. Conclusion

                Format the report in Markdown.
                """

                report_content = await self.ai_analyze(
                    prompt,
                    system_role="You are an expert binary security analyst creating detailed security reports.",
                )
            except Exception as e:
                logger.error(f"Error generating comprehensive report: {e}")
                report_content = f"Error generating report: {e!s}"

        # Save report
        report_path = os.path.join(
            self.output_dir, f"{os.path.basename(binary_path)}_analysis_report.md"
        )
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_content)

        logger.info(f"Comprehensive analysis report saved to {report_path}")
        return report_path

    async def analyze_binary(
        self, binary_path: str, input_corpus: Optional[str] = None, fuzzing_duration: int = 300
    ) -> Dict[str, Any]:
        """
        Perform complete analysis workflow on a binary file.

        Args:
            binary_path: Path to the binary file
            input_corpus: Path to input corpus directory
            fuzzing_duration: Duration to run fuzzing in seconds

        Returns:
            Dictionary with analysis results and report path
        """
        results = {
            "binary_path": binary_path,
            "timestamp": int(os.path.getmtime(binary_path)),
            "analysis_successful": False,
        }

        try:
            # Step 1: Static Analysis
            logger.info("Step 1: Starting static analysis")
            static_results = await self.static_analysis(binary_path)
            results["static_analysis"] = static_results

            # Step 2: Dynamic Analysis
            logger.info("Step 2: Starting dynamic analysis")
            dynamic_results = await self.dynamic_analysis(
                binary_path=binary_path,
                input_corpus=input_corpus,
                duration_seconds=fuzzing_duration,
            )
            results["dynamic_analysis"] = dynamic_results

            # Step 3: Generate Comprehensive Report
            logger.info("Step 3: Generating comprehensive report")
            report_path = await self.generate_comprehensive_report(
                binary_path=binary_path,
                static_results=static_results,
                dynamic_results=dynamic_results,
            )
            results["report_path"] = report_path

            results["analysis_successful"] = True
            logger.info(f"Analysis of {binary_path} completed successfully")
        except Exception as e:
            logger.error(f"Error analyzing binary {binary_path}: {e}")
            results["error"] = str(e)

        # Save final results summary
        summary_path = os.path.join(
            self.output_dir, f"{os.path.basename(binary_path)}_summary.json"
        )
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        return results

    async def cleanup(self) -> None:
        """Clean up resources and active sessions."""
        # Stop all active sessions
        for session_name, session in self.active_sessions.items():
            try:
                logger.info(f"Stopping session {session_name}")
                await session.stop_all_campaigns()
                await session.cleanup()
            except Exception as e:
                logger.error(f"Error cleaning up session {session_name}: {e}")

        # Clear active sessions
        self.active_sessions = {}

        # Close AFL runner
        await self.afl_runner.close()

        logger.info("Cleanup completed")


async def main() -> None:
    """Example usage of AIBinaryAnalyzer."""
    import argparse

    parser = argparse.ArgumentParser(description="AI-powered binary analysis")
    parser.add_argument("binary", help="Path to the binary file to analyze")
    parser.add_argument("--input-corpus", help="Path to input corpus directory")
    parser.add_argument("--output-dir", default="ai_analysis_output", help="Output directory")
    parser.add_argument(
        "--fuzzing-duration", type=int, default=300, help="Fuzzing duration in seconds"
    )
    args = parser.parse_args()

    # Configure logging
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # Initialize analyzer
    analyzer = AIBinaryAnalyzer(output_dir=args.output_dir)

    # Verify environment
    env_check = await analyzer.verify_environment()
    logger.info(f"Environment check: {env_check}")

    if not all([env_check.get("radare2", False), env_check.get("afl", False)]):
        logger.error("Required tools not available. Please install Radare2 and AFL++.")
        return

    # Analyze binary
    results = await analyzer.analyze_binary(
        binary_path=args.binary,
        input_corpus=args.input_corpus,
        fuzzing_duration=args.fuzzing_duration,
    )

    if results["analysis_successful"]:
        logger.info(f"Analysis completed successfully. Report: {results.get('report_path')}")
    else:
        logger.error(f"Analysis failed: {results.get('error')}")

    # Cleanup
    await analyzer.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
