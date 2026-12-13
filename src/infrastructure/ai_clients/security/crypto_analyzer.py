import os
import sys

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../")))
"""
Cryptographic Analysis Module
Provides AI-assisted analysis of cryptographic algorithms and implementations
"""

import logging
from datetime import UTC
from typing import Any, Dict, List, Optional, Tuple


# Import the new implementation
try:
    from inference.crypto_analyzer import CryptoAnalyzerImpl

    USE_NEW_IMPLEMENTATION = True
except ImportError:
    USE_NEW_IMPLEMENTATION = False
    logging.warning("Using legacy CryptoAnalyzer implementation")

# Configure logging
logger = logging.getLogger(__name__)

# If using the new implementation, create an instance
if USE_NEW_IMPLEMENTATION:
    crypto_analyzer = CryptoAnalyzerImpl()
else:
    # Import required modules for legacy implementation
    import json
    import re

    #     import config
    # LLM client import removed during migration
    # System prompt for crypto analysis
    CRYPTO_ANALYSIS_SYSTEM_PROMPT = """
    You are an expert in cryptography and security analysis. Your task is to analyze code snippets
    or binary patterns to identify cryptographic algorithms, their configurations, and potential
    security weaknesses.

    Provide detailed analysis focusing on:
    1. Algorithm identification (AES, RSA, ECC, etc.)
    2. Mode of operation (ECB, CBC, GCM, etc.)
    3. Key management practices
    4. Potential security weaknesses
    5. Severity of identified issues
    6. Concrete recommendations for improvement

    Be precise, technical, and thorough in your analysis. Cite specific security standards
    (NIST, FIPS, etc.) when applicable. Provide code examples for secure alternatives.
    """

    class CryptoAnalyzer:
        """
        Analyzes cryptographic implementations for security issues

        Capabilities:
        - Identify cryptographic algorithms and their configurations
        - Evaluate key management practices
        - Assess security weaknesses and vulnerabilities
        - Provide detailed recommendations
        """

        def __init__(self) -> None:
            """Initialize the crypto analyzer"""
            self.pattern_cache = {}

        def analyze_code(
            self, code: str, language: str = "unknown", context: Optional[Dict[str, Any]] = None
        ) -> Dict[str, Any]:
            """
            Analyze code for cryptographic implementations

            Args:
                code: Code snippet to analyze
                language: Programming language of the code
                context: Additional context about the code

            Returns:
                Analysis results including findings and recommendations
            """
            logger.info(f"Analyzing cryptographic code in {language}")

            # First do pattern matching to quickly identify known algorithms
            pattern_results = self._pattern_match_algorithms(code)

            # Prepare the prompt for the LLM
            prompt = self._create_analysis_prompt(
                code=code, language=language, pattern_results=pattern_results, context=context
            )

            # Get LLM analysis
            try:
                # llm_response = llm_client.generate(
                #     prompt=prompt,
                #     system_prompt=CRYPTO_ANALYSIS_SYSTEM_PROMPT,
                #     model=config.DEFAULT_MODEL,
                #     temperature=0.3,  # Lower temperature for more deterministic responses
                #     max_tokens=4000
                # )
                # Placeholder response
                llm_response = {
                    "status": "placeholder",
                    "analysis": "LLM analysis not available during migration",
                }

                # Parse the response to extract structured data
                analysis_results = self._parse_llm_response(llm_response, pattern_results)

                # Add metadata
                analysis_results["metadata"] = {
                    "language": language,
                    "timestamp": self._get_timestamp(),
                    "model_used": config.DEFAULT_MODEL,
                    "version": "1.0.0",
                }

                return analysis_results

            except Exception as e:
                logger.error(f"Error during LLM analysis: {e!s}")
                # Fall back to pattern matching results only
                return {
                    "findings": self._convert_patterns_to_findings(pattern_results),
                    "analysis_summary": "Analysis based on pattern matching only. LLM analysis failed.",
                    "metadata": {
                        "language": language,
                        "timestamp": self._get_timestamp(),
                        "pattern_match_only": True,
                        "error": str(e),
                    },
                }

        def analyze_binary(
            self, binary_info: Dict[str, Any], context: Optional[Dict[str, Any]] = None
        ) -> Dict[str, Any]:
            """
            Analyze binary file for cryptographic implementations

            Args:
                binary_info: Information about the binary file, including extracted strings,
                             function names, constants, etc.
                context: Additional context about the binary

            Returns:
                Analysis results including findings and recommendations
            """
            logger.info("Analyzing cryptographic patterns in binary file")

            # Extract relevant information from binary_info
            strings = binary_info.get("strings", [])
            functions = binary_info.get("functions", [])
            constants = binary_info.get("constants", [])

            # Join strings for pattern matching
            joined_text = "\n".join(strings) + "\n" + "\n".join(functions)

            # Perform pattern matching
            pattern_results = self._pattern_match_algorithms(joined_text)

            # Check constants for crypto constants
            crypto_constants = self._identify_crypto_constants(constants)

            # Prepare the prompt for the LLM
            prompt = self._create_binary_analysis_prompt(
                binary_info=binary_info,
                pattern_results=pattern_results,
                crypto_constants=crypto_constants,
                context=context,
            )

            # Get LLM analysis
            try:
                # llm_response = llm_client.generate(
                #     prompt=prompt,
                #     system_prompt=CRYPTO_ANALYSIS_SYSTEM_PROMPT,
                #     model=config.DEFAULT_MODEL,
                #     temperature=0.3,
                #     max_tokens=4000
                # )
                # Placeholder response
                llm_response = {
                    "status": "placeholder",
                    "analysis": "LLM analysis not available during migration",
                }

                # Parse the response
                analysis_results = self._parse_llm_response(llm_response, pattern_results)

                # Add crypto constants if not already included
                if crypto_constants and "crypto_constants" not in analysis_results:
                    analysis_results["crypto_constants"] = crypto_constants

                # Add metadata
                analysis_results["metadata"] = {
                    "binary_type": binary_info.get("file_type", "unknown"),
                    "timestamp": self._get_timestamp(),
                    "model_used": config.DEFAULT_MODEL,
                    "version": "1.0.0",
                }

                return analysis_results

            except Exception as e:
                logger.error(f"Error during LLM analysis of binary: {e!s}")
                # Fall back to pattern matching results only
                return {
                    "findings": self._convert_patterns_to_findings(pattern_results),
                    "crypto_constants": crypto_constants,
                    "analysis_summary": "Analysis based on pattern matching only. LLM analysis failed.",
                    "metadata": {
                        "binary_type": binary_info.get("file_type", "unknown"),
                        "timestamp": self._get_timestamp(),
                        "pattern_match_only": True,
                        "error": str(e),
                    },
                }

        def _pattern_match_algorithms(self, text: str) -> Dict[str, List[str]]:
            """
            Match patterns for common crypto algorithms in text

            Args:
                text: Text to search for patterns

            Returns:
                Dictionary mapping algorithm names to list of matched patterns
            """
            # Define patterns for different algorithms if not cached
            if not self.pattern_cache:
                self.pattern_cache = {
                    "AES": [
                        r"AES[_\.\-](?:encrypt|decrypt)",
                        r"Cipher\.getInstance\([\"']AES",
                        r"new SecretKeySpec\([^,]+,\s*[\"']AES[\"']",
                        r"CryptoJS\.AES",
                        r"(?:CBC|ECB|GCM|CTR)(?:Mode)?(?:\.encrypt|\.decrypt)",
                        r"aes(?:_|\.)(?:set_|)(?:en|de)crypt",
                    ],
                    "DES": [
                        r"DES[_\.\-](?:encrypt|decrypt)",
                        r"Cipher\.getInstance\([\"']DES",
                        r"new SecretKeySpec\([^,]+,\s*[\"']DES[\"']",
                        r"CryptoJS\.DES",
                        r"TripleDES",
                        r"3DES",
                        r"des(?:_|\.)(?:set_|)(?:en|de)crypt",
                    ],
                    "RSA": [
                        r"RSA[_\.\-](?:encrypt|decrypt|sign|verify)",
                        r"Cipher\.getInstance\([\"']RSA",
                        r"KeyPairGenerator\.getInstance\([\"']RSA[\"']",
                        r"createSign\([\"']RSA",
                        r"RSAPrivateKey",
                        r"RSAPublicKey",
                        r"rsa(?:_|\.)(?:public|private)_(?:en|de)crypt",
                    ],
                    "Base64": [
                        r"Base64\.(?:en|de)code",
                        r"base64_(?:en|de)code",
                        r"\.encodeBase64",
                        r"\.decodeBase64",
                        r"btoa\(",
                        r"atob\(",
                    ],
                    "XOR": [
                        r"(?:^|\W)xor(?:\s|\()",
                        r"(?:[^=!<>])\^(?:[^=])",
                        r"XORCipher",
                        r"\.xor\(",
                        r"\^=",
                    ],
                    "MD5": [
                        r"MD5\.(?:digest|hash)",
                        r"createHash\([\"']md5[\"']",
                        r"MessageDigest\.getInstance\([\"']MD5[\"']",
                        r"CryptoJS\.MD5",
                        r"md5\(",
                    ],
                    "SHA": [
                        r"SHA(?:1|256|384|512)[_\.\-](?:digest|hash)",
                        r"createHash\([\"']sha(?:1|256|384|512)[\"']",
                        r"MessageDigest\.getInstance\([\"']SHA-?(?:1|256|384|512)[\"']",
                        r"CryptoJS\.SHA(?:1|256|384|512)",
                        r"sha(?:1|256|384|512)\(",
                    ],
                    "PBKDF2": [
                        r"PBKDF2",
                        r"pbkdf2",
                        r"deriveKey[s]?",
                        r"PasswordBasedKeyDerivationFunction",
                        r"SecretKeyFactory\.getInstance\([\"']PBKDF2",
                    ],
                    "HMAC": [
                        r"HMAC[_\.\-](?:SHA|MD5)",
                        r"createHmac",
                        r"Mac\.getInstance\([\"']HmacSHA",
                        r"CryptoJS\.HmacSHA",
                        r"hmac\(",
                    ],
                    "Blowfish": [
                        r"Blowfish[_\.\-](?:encrypt|decrypt)",
                        r"Cipher\.getInstance\([\"']Blowfish",
                        r"bf_(?:encrypt|decrypt)",
                    ],
                    "ECC": [
                        r"EC(?:DSA|DH|IES)[_\.\-](?:sign|verify|derive)",
                        r"KeyPairGenerator\.getInstance\([\"']EC",
                        r"ECParameterSpec",
                        r"ECPublicKey",
                        r"ECPrivateKey",
                        r"EllipticCurve",
                    ],
                }

            # Match patterns
            results = {}
            for algo, patterns in self.pattern_cache.items():
                matches = []
                for pattern in patterns:
                    found = re.findall(pattern, text, re.IGNORECASE)
                    if found:
                        matches.extend(found)

                if matches:
                    results[algo] = matches

            return results

        def _identify_crypto_constants(self, constants: List[str]) -> List[Dict[str, Any]]:
            """
            Identify cryptographic constants in binary data

            Args:
                constants: List of potential constants extracted from binary

            Returns:
                List of identified cryptographic constants with metadata
            """
            # Known cryptographic constants
            crypto_constants_patterns = {
                "AES_SBOX": [
                    "637c777bf26b6fc53001672bfed7ab76",
                    "7c7c777b7b6a6f6d3a3001101712722b",
                ],
                "AES_ROUND_CONST": ["01020408102040801b36", "01020408102040801b3672"],
                "DES_SBOX": ["e4d12fb83a6c5907", "8ca64de9c1b123a7"],
                "SHA1_IV": ["67452301efcdab8998badcfe10325476c3d2e1f0"],
                "SHA256_IV": ["6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"],
                "MD5_IV": ["67452301efcdab8998badcfe10325476"],
            }

            identified_constants = []

            for constant in constants:
                const_hex = constant.lower()

                for const_name, patterns in crypto_constants_patterns.items():
                    for pattern in patterns:
                        if pattern in const_hex:
                            identified_constants.append(
                                {
                                    "name": const_name,
                                    "value": constant,
                                    "algorithm": const_name.split("_")[0],
                                    "type": "crypto_constant",
                                }
                            )
                            break

            return identified_constants

        def _create_analysis_prompt(
            self,
            code: str,
            language: str,
            pattern_results: Dict[str, List[str]],
            context: Optional[Dict[str, Any]] = None,
        ) -> str:
            """Create prompt for LLM analysis of code"""
            # Format pattern matching results
            pattern_results_str = ""
            if pattern_results:
                pattern_results_str = "Initial pattern matching detected these algorithms:\n"
                for algo, matches in pattern_results.items():
                    match_summary = ", ".join(matches[:3])
                    if len(matches) > 3:
                        match_summary += f", ... ({len(matches) - 3} more)"
                    pattern_results_str += f"- {algo}: {match_summary}\n"

            # Format context information
            context_str = ""
            if context:
                context_str = "Additional context:\n"
                for key, value in context.items():
                    context_str += f"- {key}: {value}\n"

            # Create the prompt
            prompt = f"""
    Please analyze the following code written in {language} for cryptographic implementations, security issues, and best practices.

    {context_str}

    {pattern_results_str}

    CODE TO ANALYZE:
    ```{language}
    {code}
    ```

    Please provide a detailed analysis covering:
    1. Identified cryptographic algorithms and their configurations
    2. Security assessment of each identified algorithm and implementation
    3. Key management practices and potential issues
    4. Overall security evaluation with risk levels (Critical, High, Medium, Low)
    5. Specific recommendations for improvement with code examples

    Format your response as follows:
    1. First provide a JSON object with your findings
    2. Then provide a detailed explanation of your analysis

    The JSON should have this structure:
    ```json
    {{
      "findings": [
        {{
          "algorithm": "algorithm_name",
          "implementation": "description of how it's implemented",
          "risk_level": "critical|high|medium|low",
          "issues": ["issue1", "issue2", ...],
          "recommendation": "specific recommendation"
        }}
      ],
      "analysis_summary": "brief summary of the overall analysis",
      "recommendations": ["recommendation1", "recommendation2", ...]
    }}
    ```
    """
            return prompt

        def _create_binary_analysis_prompt(
            self,
            binary_info: Dict[str, Any],
            pattern_results: Dict[str, List[str]],
            crypto_constants: List[Dict[str, Any]],
            context: Optional[Dict[str, Any]] = None,
        ) -> str:
            """Create prompt for LLM analysis of binary"""
            # Format binary information
            binary_type = binary_info.get("file_type", "unknown")

            # Format strings (limit to first 100 for prompt size)
            strings = binary_info.get("strings", [])
            strings_sample = strings[:100]
            strings_str = "\n".join([f"- {s}" for s in strings_sample])
            if len(strings) > 100:
                strings_str += f"\n... and {len(strings) - 100} more strings"

            # Format functions (limit to first 50)
            functions = binary_info.get("functions", [])
            functions_sample = functions[:50]
            functions_str = "\n".join([f"- {f}" for f in functions_sample])
            if len(functions) > 50:
                functions_str += f"\n... and {len(functions) - 50} more functions"

            # Format pattern matching results
            pattern_results_str = ""
            if pattern_results:
                pattern_results_str = "Initial pattern matching detected these algorithms:\n"
                for algo, matches in pattern_results.items():
                    match_summary = ", ".join(matches[:3])
                    if len(matches) > 3:
                        match_summary += f", ... ({len(matches) - 3} more)"
                    pattern_results_str += f"- {algo}: {match_summary}\n"

            # Format crypto constants
            constants_str = ""
            if crypto_constants:
                constants_str = "Identified cryptographic constants:\n"
                for const in crypto_constants:
                    constants_str += (
                        f"- {const['name']} for {const['algorithm']}: {const['value'][:20]}...\n"
                    )

            # Format context information
            context_str = ""
            if context:
                context_str = "Additional context:\n"
                for key, value in context.items():
                    context_str += f"- {key}: {value}\n"

            # Create the prompt
            prompt = f"""
    Please analyze the following binary file information for cryptographic implementations, security issues, and best practices.

    Binary type: {binary_type}
    {context_str}

    {pattern_results_str}

    {constants_str}

    EXTRACTED STRINGS:
    {strings_str}

    EXTRACTED FUNCTIONS:
    {functions_str}

    Please provide a detailed analysis covering:
    1. Identified cryptographic algorithms and their likely implementations
    2. Security assessment of each identified algorithm
    3. Key management practices and potential issues based on the information available
    4. Overall security evaluation with risk levels (Critical, High, Medium, Low)
    5. Specific recommendations for improvement

    Format your response as follows:
    1. First provide a JSON object with your findings
    2. Then provide a detailed explanation of your analysis

    The JSON should have this structure:
    ```json
    {{
      "findings": [
        {{
          "algorithm": "algorithm_name",
          "implementation": "description of how it's likely implemented",
          "risk_level": "critical|high|medium|low",
          "issues": ["issue1", "issue2", ...],
          "recommendation": "specific recommendation"
        }}
      ],
      "analysis_summary": "brief summary of the overall analysis",
      "recommendations": ["recommendation1", "recommendation2", ...]
    }}
    ```
    """
            return prompt

        def _parse_llm_response(
            self, response: str, pattern_results: Dict[str, List[str]]
        ) -> Dict[str, Any]:
            """
            Parse the LLM response to extract structured data

            Args:
                response: Raw LLM response
                pattern_results: Results from pattern matching

            Returns:
                Structured analysis results
            """
            # Try to extract JSON from the response
            try:
                # Look for JSON block
                json_match = re.search(r"```json\s+([\s\S]+?)\s+```", response)
                if json_match:
                    json_str = json_match.group(1)
                    analysis = json.loads(json_str)

                    # Add the explanation text
                    explanation_text = response.split("```", 2)[-1].strip()
                    analysis["detailed_explanation"] = explanation_text

                    return analysis

                # Try to find any JSON-like structure
                json_match = re.search(r'({[\s\S]*"findings"[\s\S]*})', response)
                if json_match:
                    json_str = json_match.group(1)
                    analysis = json.loads(json_str)

                    # Add the explanation text
                    text_parts = response.split(json_str)
                    if len(text_parts) > 1:
                        analysis["detailed_explanation"] = text_parts[1].strip()

                    return analysis

                # If no JSON found, create a basic structure
                return {
                    "findings": self._extract_findings_from_text(response),
                    "analysis_summary": self._extract_summary(response),
                    "detailed_explanation": response,
                }

            except json.JSONDecodeError:
                logger.warning("Failed to parse JSON from LLM response")

                # Fall back to extracting information from text
                return {
                    "findings": self._extract_findings_from_text(response),
                    "analysis_summary": self._extract_summary(response),
                    "detailed_explanation": response,
                }

        def _extract_findings_from_text(self, text: str) -> List[Dict[str, Any]]:
            """Extract findings from text when JSON parsing fails"""
            findings = []

            # Look for algorithm mentions
            algorithms = [
                "AES",
                "DES",
                "3DES",
                "RSA",
                "ECC",
                "ECDSA",
                "ECDH",
                "MD5",
                "SHA1",
                "SHA256",
                "SHA384",
                "SHA512",
                "HMAC",
                "PBKDF2",
                "Blowfish",
                "Base64",
                "XOR",
            ]

            # Look for risk levels
            risk_patterns = {
                "critical": [
                    "critical risk",
                    "critical vulnerability",
                    "critically vulnerable",
                    "severe vulnerability",
                ],
                "high": [
                    "high risk",
                    "highly vulnerable",
                    "significant vulnerability",
                    "major issue",
                ],
                "medium": ["medium risk", "moderate vulnerability", "moderate issue"],
                "low": ["low risk", "minor vulnerability", "minor issue"],
            }

            for algo in algorithms:
                # Check if algorithm is mentioned
                if re.search(r"\b" + re.escape(algo) + r"\b", text, re.IGNORECASE):
                    # Find surrounding context
                    algo_pattern = (
                        r"(?:(?:[^\n]+\n){0,3})(?:[^\n]*\b"
                        + re.escape(algo)
                        + r"\b[^\n]*)(?:\n[^\n]+){0,3}"
                    )
                    algo_contexts = re.findall(algo_pattern, text, re.IGNORECASE)

                    if algo_contexts:
                        context = max(algo_contexts, key=len)

                        # Determine risk level
                        risk_level = "unknown"
                        for level, patterns in risk_patterns.items():
                            if any(
                                re.search(
                                    r"\b" + re.escape(pattern) + r"\b", context, re.IGNORECASE
                                )
                                for pattern in patterns
                            ):
                                risk_level = level
                                break

                        # Extract issues
                        issues_match = re.search(
                            r"(?:issues?|vulnerabilit(?:y|ies)|problems?|weaknesses?):\s*(.+?)(?:\n\n|\Z)",
                            context,
                            re.IGNORECASE | re.DOTALL,
                        )
                        issues = []
                        if issues_match:
                            issues_text = issues_match.group(1)
                            # Try to extract bullet points
                            bullet_points = re.findall(r"[-*]\s*([^\n]+)", issues_text)
                            if bullet_points:
                                issues = bullet_points
                            else:
                                issues = [
                                    sentence.strip()
                                    for sentence in issues_text.split(".")
                                    if sentence.strip()
                                ]

                        # Extract recommendation
                        rec_match = re.search(
                            r"(?:recommendation|suggest|should|could|improve)(?:s|ed|ing)?:\s*(.+?)(?:\n\n|\Z)",
                            context,
                            re.IGNORECASE | re.DOTALL,
                        )
                        recommendation = ""
                        if rec_match:
                            recommendation = rec_match.group(1).strip()

                        findings.append(
                            {
                                "algorithm": algo,
                                "implementation": self._extract_implementation_details(
                                    context, algo
                                ),
                                "risk_level": risk_level,
                                "issues": issues,
                                "recommendation": recommendation,
                            }
                        )

            return findings

        def _extract_implementation_details(self, context: str, algorithm: str) -> str:
            """Extract implementation details from context"""
            # Look for implementation information
            impl_patterns = [
                r""
                + re.escape(algorithm)
                + r"[^.!?]*(?:implemented|used|utilized|configured)[^.!?]*",
                r"(?:implemented|used|utilized|configured)[^.!?]*"
                + re.escape(algorithm)
                + r"[^.!?]*",
                r"" + re.escape(algorithm) + r"[^.!?]*(?:mode|configuration|setup)[^.!?]*",
            ]

            for pattern in impl_patterns:
                impl_match = re.search(pattern, context, re.IGNORECASE)
                if impl_match:
                    return impl_match.group(0).strip()

            # If no implementation details found, return generic statement
            return f"{algorithm} is used in the code"

        def _extract_summary(self, text: str) -> str:
            """Extract summary from text"""
            # Look for a summary statement
            summary_patterns = [
                r"(?:summary|conclusion|overview):\s*([^.!?]+\.)",
                r"(?:in\s+summary|to\s+summarize|overall)[,:]?\s*([^.!?]+\.)",
            ]

            for pattern in summary_patterns:
                summary_match = re.search(pattern, text, re.IGNORECASE)
                if summary_match:
                    return summary_match.group(1).strip()

            # If no summary found, take the first sentence
            first_sentence = re.search(r"^([^.!?]+[.!?])", text)
            if first_sentence:
                return first_sentence.group(1).strip()

            return "Analysis completed."

        def _convert_patterns_to_findings(
            self, pattern_results: Dict[str, List[str]]
        ) -> List[Dict[str, Any]]:
            """Convert pattern matching results to findings format"""
            findings = []

            risk_levels = {
                "MD5": "critical",
                "SHA1": "high",
                "DES": "high",
                "XOR": "high",
                "Base64": "low",
                "AES": "medium",  # Depends on mode
                "RSA": "medium",  # Depends on key size and padding
                "HMAC": "low",
                "Blowfish": "medium",
                "ECC": "low",
                "SHA": "low",
                "PBKDF2": "low",
            }

            for algo, matches in pattern_results.items():
                risk_level = risk_levels.get(algo, "medium")

                # Basic issues based on algorithm
                issues = []
                recommendation = ""

                if algo == "MD5":
                    issues = [
                        "MD5 is cryptographically broken and unsuitable for security applications"
                    ]
                    recommendation = "Replace with SHA-256 or SHA-3"
                elif algo == "SHA1":
                    issues = ["SHA-1 is vulnerable to collision attacks"]
                    recommendation = "Replace with SHA-256 or SHA-3"
                elif algo == "DES":
                    issues = ["DES uses small key size (56 bits) that is easily brute-forced"]
                    recommendation = "Replace with AES-256"
                elif algo == "XOR":
                    issues = ["Simple XOR encryption is trivial to break"]
                    recommendation = "Use a standard encryption algorithm like AES"
                elif algo == "Base64":
                    issues = ["Base64 is encoding, not encryption"]
                    recommendation = "Do not rely on Base64 for security"
                elif algo == "AES":
                    issues = ["Potentially insecure mode (check for ECB)"]
                    recommendation = "Use AES with GCM mode and appropriate key size"
                elif algo == "RSA":
                    issues = ["Potential issues with key size or padding"]
                    recommendation = "Use RSA with at least 2048-bit keys and OAEP padding"

                findings.append(
                    {
                        "algorithm": algo,
                        "implementation": f"Pattern matches: {', '.join(matches[:3])}",
                        "risk_level": risk_level,
                        "issues": issues,
                        "recommendation": recommendation,
                        "pattern_match_only": True,
                    }
                )

            return findings

        def _get_timestamp(self) -> str:
            """Get current timestamp in ISO format"""
            from datetime import datetime

            return datetime.now(UTC).isoformat() + "Z"

    # Create singleton instance
    crypto_analyzer = CryptoAnalyzer()
