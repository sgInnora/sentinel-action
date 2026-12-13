#!/usr/bin/env python3
"""
APK Analyzer Adapter
------------------

Integrates AI services with APK analysis workflow.
"""

import asyncio
import json
import logging
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.infrastructure.ai_clients.core.base import AIService
from src.infrastructure.ai_clients.models.security import AnalysisResult, SecurityIssue, Severity


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AIEnhancedAPKAnalyzer:
    """
    AI-enhanced APK analyzer adapter

    Provides integration between AI services and APK analysis.
    """

    def __init__(self, ai_service: AIService, knowledge_db_path: Optional[str] = None) -> None:
        """
        Initialize the AI-enhanced APK analyzer

        Args:
            ai_service: The AI service to use
            knowledge_db_path: Path to security knowledge database
        """
        self.ai_service = ai_service
        logger.info(
            f"AI-enhanced APK analyzer initialized with model: {ai_service.get_model_name()}"
        )

        # Initialize knowledge database
        self.knowledge_db_path = knowledge_db_path
        self.security_knowledge = self._load_knowledge_db()

        # Setup output directories
        self.verification_code_dir = Path(os.path.dirname(__file__)) / "../../verification_code"
        self.verification_code_dir.mkdir(parents=True, exist_ok=True)

        self.results_dir = Path(os.path.dirname(__file__)) / "../../analysis_results"
        self.results_dir.mkdir(parents=True, exist_ok=True)

    def _load_knowledge_db(self) -> Dict[str, Any]:
        """Load security knowledge database"""
        try:
            if self.knowledge_db_path and os.path.exists(self.knowledge_db_path):
                with open(self.knowledge_db_path, encoding="utf-8") as f:
                    knowledge = json.load(f)
                logger.info(f"Loaded security knowledge DB: {self.knowledge_db_path}")
                return knowledge
            # Use default knowledge base
            default_knowledge = {
                "vulnerability_patterns": {},
                "learning_history": [],
                "last_updated": datetime.now().isoformat(),
            }
            logger.info("Using default security knowledge base")
            return default_knowledge
        except Exception as e:
            logger.error(f"Error loading security knowledge DB: {e!s}")
            return {
                "vulnerability_patterns": {},
                "learning_history": [],
                "last_updated": datetime.now().isoformat(),
            }

    def _extract_code_blocks(self, text: str, language: str) -> str:
        """Extract code blocks of a specific language from text"""
        # Look for ```language ... ``` blocks
        pattern = rf"```{language}(.*?)```"
        matches = re.findall(pattern, text, re.DOTALL)

        if not matches and language != "java":
            # Try looking for any code blocks
            pattern = r"```(?![\w]+)(.*?)```"
            matches = re.findall(pattern, text, re.DOTALL)

        if matches:
            return "\n\n".join(match.strip() for match in matches)

        return ""

    async def analyze_apk(self, apk_path: str) -> Dict[str, Any]:
        """
        Analyze an APK file

        Args:
            apk_path: Path to the APK file

        Returns:
            Analysis results
        """
        if not os.path.exists(apk_path):
            error_msg = f"APK file doesn't exist: {apk_path}"
            logger.error(error_msg)
            return {"error": error_msg}

        apk_file = Path(apk_path)
        apk_name = apk_file.stem

        # Create results directory
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        result_dir = self.results_dir / f"{apk_name}_{timestamp}"
        result_dir.mkdir(parents=True, exist_ok=True)

        try:
            # Decompile APK
            decompiled_dir = result_dir / "decompiled"
            logger.info(f"Decompiling APK: {apk_path}")
            if not await self._decompile_apk(apk_path, decompiled_dir):
                return {"error": "APK decompilation failed"}
            logger.info(f"APK decompiled to: {decompiled_dir}")

            # Analyze code, manifest, and resources
            logger.info("Analyzing decompiled code")
            code_analysis = await self._analyze_code(decompiled_dir)

            logger.info("Analyzing AndroidManifest.xml")
            manifest_analysis = await self._analyze_manifest(decompiled_dir)

            logger.info("Analyzing resources")
            resource_analysis = await self._analyze_resources(decompiled_dir)

            # Identify security issues
            logger.info("Identifying security issues")
            security_issues = await self._identify_security_issues(
                code_analysis, manifest_analysis, resource_analysis
            )

            # Generate verification code
            logger.info("Generating verification code")
            verification_results = await self._generate_verification_code(security_issues, apk_path)

            # Update knowledge base
            self._update_knowledge_db(security_issues, verification_results)

            # Save results
            result = {
                "apk_name": apk_name,
                "timestamp": timestamp,
                "code_analysis": code_analysis,
                "manifest_analysis": manifest_analysis,
                "resource_analysis": resource_analysis,
                "security_issues": security_issues,
                "verification_results": verification_results,
            }

            with open(result_dir / "analysis_result.json", "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            logger.info(f"APK analysis completed, results saved to: {result_dir}")
            return result

        except Exception as e:
            logger.error(f"Error during APK analysis: {e!s}", exc_info=True)
            return {"error": f"APK analysis failed: {e!s}"}

    async def _decompile_apk(self, apk_path: str, output_dir: Path) -> bool:
        """
        Decompile an APK file

        Args:
            apk_path: Path to the APK file
            output_dir: Output directory

        Returns:
            True if successful, False otherwise
        """
        try:
            # Create output directory
            output_dir.mkdir(parents=True, exist_ok=True)

            # Use apktool to decompile
            process = await asyncio.create_subprocess_exec(
                "apktool",
                "d",
                apk_path,
                "-o",
                str(output_dir),
                "-f",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.error(f"APK decompilation failed: {stderr.decode()}")
                return False

            logger.info(f"APK decompilation successful: {stdout.decode()}")
            return True
        except Exception as e:
            logger.error(f"Error during APK decompilation: {e!s}")
            return False

    async def _analyze_code(self, decompiled_dir: Path) -> Dict[str, Any]:
        """
        Analyze decompiled code

        Args:
            decompiled_dir: Decompiled APK directory

        Returns:
            Code analysis results
        """
        smali_dir = decompiled_dir / "smali"

        if not smali_dir.exists():
            logger.warning(f"Smali directory not found: {smali_dir}")
            return {"error": "Smali code directory not found"}

        # Find all smali files
        smali_files = list(smali_dir.glob("**/*.smali"))

        if len(smali_files) == 0:
            logger.warning("No smali files found")
            return {"error": "No smali files found"}

        logger.info(f"Found {len(smali_files)} smali files")

        # Select security-relevant files
        security_patterns = [
            "crypto",
            "security",
            "password",
            "login",
            "auth",
            "ssl",
            "tls",
            "cipher",
            "encrypt",
            "decrypt",
            "hash",
            "sign",
            "verify",
            "key",
            "cert",
            "x509",
            "trust",
            "random",
            "pin",
            "biometric",
            "fingerprint",
            "network",
            "http",
            "https",
            "socket",
            "connect",
            "database",
            "sql",
            "webview",
            "javascript",
            "storage",
            "shared",
            "preference",
            "file",
        ]

        # Find security-related files
        security_related_files = []
        for file in smali_files:
            try:
                with open(file, encoding="utf-8", errors="ignore") as f:
                    file_content = f.read()

                if any(pattern in file_content.lower() for pattern in security_patterns):
                    security_related_files.append(file)

                # Limit number of files to analyze
                if len(security_related_files) >= 10:
                    break
            except Exception as e:
                logger.warning(f"Error reading file: {file}, {e!s}")

        logger.info(f"Selected {len(security_related_files)} security-related files for analysis")

        # Analyze selected files
        file_analyses = {}
        for file in security_related_files:
            try:
                with open(file, encoding="utf-8", errors="ignore") as f:
                    file_content = f.read()

                # Use relative path
                relative_path = file.relative_to(decompiled_dir)

                # Use AI to analyze file
                prompt = f"""
                Please analyze this Android app smali code fragment and identify all potential security issues:

                File path: {relative_path}

                ```smali
                {file_content[:10000]}  # Limit size
                ```

                Focus on:
                1. Cryptographic implementation issues
                2. Hardcoded keys, credentials, or sensitive information
                3. Insecure random number generation
                4. Insecure communications (HTTP vs HTTPS)
                5. Insecure data storage
                6. SQL injection or other injection vulnerabilities
                7. Sensitive information in logs
                8. Missing permission checks
                9. Insecure component exports
                10. Improper WebView security configuration

                Return your analysis in JSON format with security issues found.
                """

                file_analysis = self.ai_service.generate_response(prompt)

                # Try to parse JSON result
                try:
                    file_analyses[str(relative_path)] = json.loads(file_analysis)
                except json.JSONDecodeError:
                    file_analyses[str(relative_path)] = {"text_analysis": file_analysis}

            except Exception as e:
                logger.error(f"Error analyzing file: {file}, {e!s}")
                file_analyses[str(file.relative_to(decompiled_dir))] = {
                    "error": f"Analysis failed: {e!s}"
                }

        return {
            "security_related_files_count": len(security_related_files),
            "total_files_count": len(smali_files),
            "file_analyses": file_analyses,
        }

    async def _analyze_manifest(self, decompiled_dir: Path) -> Dict[str, Any]:
        """
        Analyze AndroidManifest.xml

        Args:
            decompiled_dir: Decompiled APK directory

        Returns:
            Manifest analysis results
        """
        manifest_path = decompiled_dir / "AndroidManifest.xml"

        if not manifest_path.exists():
            logger.warning(f"AndroidManifest.xml not found: {manifest_path}")
            return {"error": "AndroidManifest.xml not found"}

        try:
            with open(manifest_path, encoding="utf-8") as f:
                manifest_content = f.read()

            # Use AI to analyze manifest
            prompt = f"""
            Please analyze this Android app's AndroidManifest.xml and identify all security issues:

            ```xml
            {manifest_content}
            ```

            Check for:
            1. Permission settings, especially dangerous permissions
            2. Exported component settings (Activities, Services, BroadcastReceivers)
            3. Sensitive attributes like allowBackup, debuggable
            4. Protection level of exported components
            5. Intent filter configurations
            6. Content Provider permission settings
            7. SSL/TLS configuration
            8. Target and minimum SDK version settings

            Return your analysis in JSON format with security issues found.
            """

            manifest_analysis = self.ai_service.generate_response(prompt)

            # Try to parse JSON result
            try:
                return json.loads(manifest_analysis)
            except json.JSONDecodeError:
                return {"text_analysis": manifest_analysis}

        except Exception as e:
            logger.error(f"Error analyzing AndroidManifest.xml: {e!s}")
            return {"error": f"Manifest analysis failed: {e!s}"}

    async def _analyze_resources(self, decompiled_dir: Path) -> Dict[str, Any]:
        """
        Analyze resource files

        Args:
            decompiled_dir: Decompiled APK directory

        Returns:
            Resource analysis results
        """
        res_dir = decompiled_dir / "res"

        if not res_dir.exists():
            logger.warning(f"Resources directory not found: {res_dir}")
            return {"error": "Resources directory not found"}

        try:
            # Focus on XML files that might contain sensitive info
            xml_files = list(res_dir.glob("**/*.xml"))

            # Select potentially sensitive files
            sensitive_patterns = [
                "strings",
                "config",
                "settings",
                "preferences",
                "urls",
                "network",
                "api",
            ]
            sensitive_files = []

            for file in xml_files:
                if any(pattern in file.name.lower() for pattern in sensitive_patterns):
                    sensitive_files.append(file)

            logger.info(f"Found {len(sensitive_files)} potentially sensitive resource files")

            # Analyze sensitive files
            resource_analyses = {}
            for file in sensitive_files[:5]:  # Limit to 5 files
                try:
                    with open(file, encoding="utf-8") as f:
                        file_content = f.read()

                    # Use relative path
                    relative_path = file.relative_to(decompiled_dir)

                    # Use AI to analyze file
                    prompt = f"""
                    Please analyze this Android app resource file and identify any sensitive information:

                    File path: {relative_path}

                    ```xml
                    {file_content}
                    ```

                    Check for:
                    1. Hardcoded API keys or tokens
                    2. Hardcoded server URLs or endpoints
                    3. Default or test credentials
                    4. Sensitive configuration information
                    5. Debug flags or development mode settings

                    Return your analysis in JSON format with security issues found.
                    """

                    file_analysis = self.ai_service.generate_response(prompt)

                    # Try to parse JSON result
                    try:
                        resource_analyses[str(relative_path)] = json.loads(file_analysis)
                    except json.JSONDecodeError:
                        resource_analyses[str(relative_path)] = {"text_analysis": file_analysis}

                except Exception as e:
                    logger.error(f"Error analyzing resource file: {file}, {e!s}")
                    resource_analyses[str(file.relative_to(decompiled_dir))] = {
                        "error": f"Analysis failed: {e!s}"
                    }

            return {
                "sensitive_files_count": len(sensitive_files),
                "total_files_count": len(xml_files),
                "file_analyses": resource_analyses,
            }

        except Exception as e:
            logger.error(f"Error analyzing resources: {e!s}")
            return {"error": f"Resource analysis failed: {e!s}"}

    async def _identify_security_issues(
        self, code_analysis: Dict, manifest_analysis: Dict, resource_analysis: Dict
    ) -> List[Dict]:
        """
        Identify security issues from analysis results

        Args:
            code_analysis: Code analysis results
            manifest_analysis: Manifest analysis results
            resource_analysis: Resource analysis results

        Returns:
            List of security issues
        """
        # Consolidate all analysis results
        consolidated_analysis = {
            "code": code_analysis,
            "manifest": manifest_analysis,
            "resources": resource_analysis,
        }

        # Use AI to identify security issues
        prompt = f"""
        I've analyzed an Android app and need help identifying all security issues.
        Here are the analysis results:

        ```json
        {json.dumps(consolidated_analysis, indent=2)}
        ```

        Please identify all security issues, ordered by severity, with the following information for each:
        1. Issue ID and name
        2. Category (injection, cryptographic weakness, authentication, etc.)
        3. Severity level (critical, high, medium, low)
        4. Detailed description including impact
        5. Affected components or files
        6. Relevant CWE ID (if applicable)
        7. Fix recommendation with code examples
        8. Verification method

        Return in JSON format with each issue having a unique ID and complete information.
        """

        try:
            security_issues_text = self.ai_service.generate_response(prompt)

            # Try to parse JSON result
            try:
                security_issues = json.loads(security_issues_text)
                # Ensure result is a list
                if isinstance(security_issues, dict) and "issues" in security_issues:
                    return security_issues["issues"]
                if not isinstance(security_issues, list):
                    return [security_issues]
                return security_issues
            except json.JSONDecodeError:
                logger.warning(
                    "AI response for security issues is not valid JSON, attempting to extract structured info"
                )
                return [{"issue_id": "parsing_error", "description": security_issues_text}]

        except Exception as e:
            logger.error(f"Error identifying security issues: {e!s}")
            return [
                {
                    "issue_id": "error",
                    "description": f"Failed to identify security issues: {e!s}",
                }
            ]

    async def _generate_verification_code(
        self, security_issues: List[Dict], apk_path: str
    ) -> Dict[str, Any]:
        """
        Generate verification code for security issues

        Args:
            security_issues: List of security issues
            apk_path: Path to the APK file

        Returns:
            Verification results
        """
        verification_results = {}

        for issue in security_issues:
            issue_id = issue.get("issue_id", "unknown")

            try:
                # Generate verification script
                logger.info(f"Generating verification code for issue {issue_id}")

                verification_script = self.ai_service.generate_verification_code(issue)
                verification_file_path = self.verification_code_dir / f"{issue_id}_verification.py"

                # Extract Python code
                script_code = self._extract_code_blocks(verification_script, "python")
                if not script_code:
                    script_code = verification_script

                # Add necessary imports and structure
                script_with_imports = f"""#!/usr/bin/env python3
# -*- coding: utf-8 -*-
\"\"\"
Verification Script - {issue_id}
Issue: {issue.get("name", "Unknown issue")}
Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
\"\"\"

import os
import sys
import subprocess
import re
import json
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

{script_code}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python {{Path(__file__).name}} <apk_path>")
        sys.exit(1)

    apk_path = sys.argv[1]
    main(apk_path)
"""

                # Save verification script
                with open(verification_file_path, "w", encoding="utf-8") as f:
                    f.write(script_with_imports)

                logger.info(f"Verification script saved: {verification_file_path}")

                # Run verification script
                logger.info(f"Running verification script: {verification_file_path}")
                verification_result = await self._run_verification_script(
                    verification_file_path, apk_path
                )

                verification_results[issue_id] = {
                    "script_path": str(verification_file_path),
                    "result": verification_result,
                }

            except Exception as e:
                logger.error(
                    f"Error generating/running verification code (issue {issue_id}): {e!s}"
                )
                verification_results[issue_id] = {"error": f"Verification failed: {e!s}"}

        return verification_results

    async def _run_verification_script(self, script_path: Path, apk_path: str) -> Dict:
        """
        Run verification script

        Args:
            script_path: Path to the verification script
            apk_path: Path to the APK file

        Returns:
            Verification results
        """
        try:
            # Run verification script
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                str(script_path),
                apk_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            # Parse output
            try:
                output = stdout.decode().strip()
                # Try to parse JSON output
                result = json.loads(output)
                return result
            except json.JSONDecodeError:
                # If not JSON, return raw output
                return {
                    "status": "completed" if process.returncode == 0 else "failed",
                    "stdout": stdout.decode(),
                    "stderr": stderr.decode(),
                    "returncode": process.returncode,
                }

        except Exception as e:
            logger.error(f"Error running verification script: {e!s}")
            return {"status": "error", "message": f"Failed to run verification script: {e!s}"}

    def _update_knowledge_db(
        self, security_issues: List[Dict], verification_results: Dict[str, Any]
    ) -> bool:
        """
        Update security knowledge database

        Args:
            security_issues: List of security issues
            verification_results: Verification results

        Returns:
            True if successful, False otherwise
        """
        try:
            # Add to learning history
            learning_entry = {
                "timestamp": datetime.now().isoformat(),
                "issues_count": len(security_issues),
                "verified_count": len(
                    [
                        i
                        for i in verification_results.values()
                        if i.get("result", {}).get("status") == "completed"
                    ]
                ),
            }
            self.security_knowledge["learning_history"].append(learning_entry)

            # Update vulnerability patterns
            for issue in security_issues:
                category = issue.get("category", "other")
                if category not in self.security_knowledge["vulnerability_patterns"]:
                    self.security_knowledge["vulnerability_patterns"][category] = []

                # Check if similar issue exists
                issue_desc = issue.get("description", "")
                similar_exists = any(
                    existing.get("description", "") == issue_desc
                    for existing in self.security_knowledge["vulnerability_patterns"][category]
                )

                if not similar_exists:
                    # Add new pattern
                    pattern = {
                        "id": issue.get("issue_id", ""),
                        "description": issue_desc,
                        "severity": issue.get("severity", ""),
                        "detection_pattern": issue.get("detection_pattern", ""),
                        "verified": issue.get("issue_id", "") in verification_results,
                    }
                    self.security_knowledge["vulnerability_patterns"][category].append(pattern)

            # Update timestamp
            self.security_knowledge["last_updated"] = datetime.now().isoformat()

            # Save to file (if path specified)
            if self.knowledge_db_path:
                with open(self.knowledge_db_path, "w", encoding="utf-8") as f:
                    json.dump(self.security_knowledge, f, indent=2)
                logger.info(f"Security knowledge DB updated: {self.knowledge_db_path}")

            return True
        except Exception as e:
            logger.error(f"Error updating security knowledge DB: {e!s}")
            return False

    def generate_security_report(self, analysis_result: Dict[str, Any]) -> str:
        """
        Generate security report

        Args:
            analysis_result: Analysis results

        Returns:
            Security report in Markdown format
        """
        return self.ai_service.generate_security_report(analysis_result)

    def change_ai_service(self, new_ai_service: AIService) -> bool:
        """
        Change AI service

        Args:
            new_ai_service: New AI service

        Returns:
            True if successful, False otherwise
        """
        try:
            self.ai_service = new_ai_service
            logger.info(f"AI service changed to: {self.ai_service.get_model_name()}")
            return True
        except Exception as e:
            logger.error(f"Error changing AI service: {e!s}")
            return False
