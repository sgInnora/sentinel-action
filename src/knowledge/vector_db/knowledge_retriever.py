#!/usr/bin/env python3
"""
Knowledge Retriever
-----------------

This module provides a service for retrieving knowledge from the vector database.
It includes query enhancement, context building, and specialized retrieval methods.
"""

import logging
import re
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from src.knowledge.vector_db.vector_db_service import KnowledgeEntry, VectorDatabaseService


# Configure logging
logger = logging.getLogger(__name__)


class KnowledgeRetriever:
    """
    Service for retrieving knowledge from the vector database

    This service provides methods for:
    - Retrieving knowledge relevant to a query
    - Enhancing queries for better search results
    - Building context for different types of analysis
    - Specialized retrieval for code, binary, and security knowledge
    """

    def __init__(
        self,
        vector_db: VectorDatabaseService,
        default_limit: int = 5,
        min_confidence: float = 0.5,
        max_age_days: Optional[int] = None,
        enable_query_enhancement: bool = True,
    ):
        """
        Initialize knowledge retriever

        Args:
            vector_db: Vector database service
            default_limit: Default number of results to return
            min_confidence: Minimum confidence threshold for results
            max_age_days: Maximum age of results in days (None for no limit)
            enable_query_enhancement: Whether to enhance queries for better results
        """
        self.vector_db = vector_db
        self.default_limit = default_limit
        self.min_confidence = min_confidence
        self.max_age_days = max_age_days
        self.enable_query_enhancement = enable_query_enhancement

        # Initialize lock for thread safety
        self._lock = threading.RLock()

    def retrieve(
        self,
        query: str,
        collection_name: Optional[str] = None,
        limit: Optional[int] = None,
        where: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve knowledge relevant to a query

        Args:
            query: Query string to search for
            collection_name: Collection to search in. If None, searches all collections.
            limit: Maximum number of results to return
            where: Filter conditions for metadata

        Returns:
            List of knowledge entries as dictionaries
        """
        # Use default limit if not specified
        limit = limit or self.default_limit

        # Apply age filter if specified
        if self.max_age_days is not None:
            max_age_timestamp = time.time() - (self.max_age_days * 24 * 60 * 60)
            if where is None:
                where = {}
            where["timestamp"] = {"$gte": max_age_timestamp}

        # Enhance query if enabled
        if self.enable_query_enhancement:
            enhanced_query = self._enhance_query(query)
        else:
            enhanced_query = query

        # Search vector database
        entries = self.vector_db.search(
            query=enhanced_query,
            collection_name=collection_name,
            n_results=limit * 2,  # Get more results than needed for filtering
            where=where,
            include_metadata=True,
        )

        # Filter by confidence
        entries = [entry for entry in entries if entry.confidence >= self.min_confidence]

        # Convert to dictionaries and limit results
        return [self._format_entry(entry) for entry in entries[:limit]]

    def _enhance_query(self, query: str) -> str:
        """
        Enhance query for better search results

        Args:
            query: Original query string

        Returns:
            Enhanced query string
        """
        # Remove common stop words
        stop_words = {
            "the",
            "a",
            "an",
            "and",
            "or",
            "but",
            "is",
            "are",
            "on",
            "in",
            "at",
            "to",
            "for",
            "with",
        }
        words = query.split()
        filtered_words = [word for word in words if word.lower() not in stop_words]

        # If too few words left, use original query
        if len(filtered_words) < 2 and len(words) > 2:
            filtered_words = words

        # Add domain-specific keywords based on query content
        enhanced_query = " ".join(filtered_words)

        # Detect query type and enhance accordingly
        if re.search(r"\b(code|function|class|method|api|sdk)\b", query, re.I):
            # Code-related query
            if "vulnerability" in query.lower() or "security" in query.lower():
                enhanced_query += " security vulnerability code analysis"
            else:
                enhanced_query += " code implementation"

        elif re.search(r"\b(binary|elf|pe|executable|lib|dll|so|dylib)\b", query, re.I):
            # Binary-related query
            enhanced_query += " binary analysis"

        elif re.search(r"\b(security|vulnerability|exploit|attack|threat|risk)\b", query, re.I):
            # Security-related query
            enhanced_query += " security analysis"

        return enhanced_query

    def _format_entry(self, entry: KnowledgeEntry) -> Dict[str, Any]:
        """
        Format a knowledge entry for response

        Args:
            entry: Knowledge entry to format

        Returns:
            Dictionary with formatted entry
        """
        # Create base response
        response = {"content": entry.content, "source": entry.source}

        # Add distance if available
        if "distance" in entry.metadata:
            response["relevance_score"] = 1.0 - min(entry.metadata["distance"], 1.0)

        # Add collection if available
        if "collection" in entry.metadata:
            response["collection"] = entry.metadata["collection"]

        # Add type, category, language if available
        if entry.type:
            response["type"] = entry.type
        if entry.category:
            response["category"] = entry.category
        if entry.language:
            response["language"] = entry.language

        # Add timestamp if available
        if entry.timestamp:
            response["timestamp"] = entry.timestamp
            response["age_days"] = (time.time() - entry.timestamp) / (24 * 60 * 60)

        return response

    def retrieve_for_code_analysis(
        self,
        code: str,
        language: Optional[str] = None,
        filename: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve knowledge relevant for code analysis

        Args:
            code: Code snippet to analyze
            language: Programming language
            filename: Filename for context
            limit: Maximum number of results to return

        Returns:
            List of knowledge entries as dictionaries
        """
        # Use default limit if not specified
        limit = limit or self.default_limit

        # Extract keywords and patterns from code
        keywords = self._extract_code_keywords(code, language)

        # Create query from keywords and context
        language_str = f" {language}" if language else ""
        filename_str = f" from {filename}" if filename else ""
        query = f"Code analysis{language_str}{filename_str} with keywords: {' '.join(keywords)}"

        # Set up metadata filter
        where = {}
        if language:
            where["language"] = language

        # Retrieve from code collection first
        code_entries = self.vector_db.search(
            query=query, collection_name="code", n_results=limit, where=where, include_metadata=True
        )

        # Also retrieve from security collection for security insights
        security_entries = self.vector_db.search(
            query=f"security vulnerabilities in {language or 'code'} with keywords: {' '.join(keywords)}",
            collection_name="security",
            n_results=limit // 2,
            include_metadata=True,
        )

        # Combine results
        all_entries = code_entries + security_entries

        # Filter by confidence and sort by relevance
        all_entries = [entry for entry in all_entries if entry.confidence >= self.min_confidence]
        if all_entries and all("distance" in entry.metadata for entry in all_entries):
            all_entries.sort(key=lambda x: x.metadata["distance"])

        # Convert to dictionaries and limit results
        return [self._format_entry(entry) for entry in all_entries[:limit]]

    def _extract_code_keywords(self, code: str, language: Optional[str] = None) -> List[str]:
        """
        Extract keywords from code for better search

        Args:
            code: Code snippet
            language: Programming language

        Returns:
            List of extracted keywords
        """
        keywords = set()

        # Extract potential function and class names
        # For most languages, functions are identified by 'name(' or 'def name' patterns
        func_pattern = r"\b(def\s+|function\s+|\s+)([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
        for match in re.finditer(func_pattern, code):
            name = match.group(2).strip()
            if name and len(name) > 2 and name.lower() not in {"if", "for", "while", "switch"}:
                keywords.add(name)

        # Extract class names
        class_pattern = r"\b(class|struct|interface|impl)\s+([a-zA-Z_][a-zA-Z0-9_<>]*)"
        for match in re.finditer(class_pattern, code):
            name = match.group(2).strip()
            if name and len(name) > 2:
                keywords.add(name)

        # Extract common security-related patterns
        security_patterns = [
            r"\b(sql|query)\s*=",  # Potential SQL query
            r"exec\s*\(",  # Potential command execution
            r"eval\s*\(",  # Potential code evaluation
            r"password",  # Password handling
            r"authenticate",  # Authentication
            r"encrypt",  # Encryption
            r"decrypt",  # Decryption
            r"hash",  # Hashing
            r"token",  # Tokens
            r"auth",  # Authorization
            r"permission",  # Permissions
            r"sanitize",  # Input sanitization
            r"validate",  # Input validation
            r"request\.",  # HTTP requests
            r"response\.",  # HTTP responses
            r"http",  # HTTP
            r"GET",  # HTTP GET
            r"POST",  # HTTP POST
            r"api",  # API
            r"json",  # JSON
            r"xml",  # XML
            r"file\.",  # File operations
            r"open\(",  # File opening
            r"read\(",  # File reading
            r"write\(",  # File writing
        ]

        for pattern in security_patterns:
            if re.search(pattern, code, re.I):
                match = re.search(pattern, code, re.I)
                if match:
                    keywords.add(match.group(0).strip())

        # Add language-specific keywords if language is specified
        if language:
            keywords.add(language.lower())

        # Limit number of keywords
        return list(keywords)[:10]

    def retrieve_for_binary_analysis(
        self, binary_info: Dict[str, Any], limit: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieve knowledge relevant for binary analysis

        Args:
            binary_info: Binary information dictionary
            limit: Maximum number of results to return

        Returns:
            List of knowledge entries as dictionaries
        """
        # Use default limit if not specified
        limit = limit or self.default_limit

        # Extract key information from binary_info
        file_type = binary_info.get("file_type", "unknown")
        architecture = binary_info.get("architecture", "unknown")

        # Extract strings, functions, imports
        strings = binary_info.get("strings", [])
        functions = binary_info.get("functions", [])
        imports = binary_info.get("imports", [])

        # Build query components
        query_components = [f"binary analysis {file_type} {architecture}"]

        # Add function names (limited to avoid too long queries)
        func_names = [f.get("name", "") for f in functions[:5] if f.get("name")]
        if func_names:
            query_components.append(f"functions: {' '.join(func_names)}")

        # Add import names
        import_names = [i.get("name", "") for i in imports[:5] if i.get("name")]
        if import_names:
            query_components.append(f"imports: {' '.join(import_names)}")

        # Add interesting strings
        interesting_strings = []
        for s in strings:
            if isinstance(s, str) and (len(s) > 3) and (not s.isdigit()):
                # Filter out common noise
                if not re.match(r"^[A-Za-z0-9_]+$", s) or len(s) > 10:
                    interesting_strings.append(s)

            if len(interesting_strings) >= 5:
                break

        if interesting_strings:
            query_components.append(f"strings: {' '.join(interesting_strings)}")

        # Combine query components
        query = " ".join(query_components)

        # Retrieve from binary_analysis collection
        binary_entries = self.vector_db.search(
            query=query, collection_name="binary_analysis", n_results=limit, include_metadata=True
        )

        # Also retrieve from security collection for security insights
        security_entries = self.vector_db.search(
            query=f"security vulnerabilities in {file_type} {architecture}",
            collection_name="security",
            n_results=limit // 2,
            include_metadata=True,
        )

        # Combine results
        all_entries = binary_entries + security_entries

        # Filter by confidence and sort by relevance
        all_entries = [entry for entry in all_entries if entry.confidence >= self.min_confidence]
        if all_entries and all("distance" in entry.metadata for entry in all_entries):
            all_entries.sort(key=lambda x: x.metadata["distance"])

        # Convert to dictionaries and limit results
        return [self._format_entry(entry) for entry in all_entries[:limit]]

    def retrieve_for_security_analysis(
        self, security_info: Dict[str, Any], limit: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieve knowledge relevant for security analysis

        Args:
            security_info: Security information dictionary
            limit: Maximum number of results to return

        Returns:
            List of knowledge entries as dictionaries
        """
        # Use default limit if not specified
        limit = limit or self.default_limit

        # Extract key information from security_info
        issue_type = security_info.get("type", "unknown")
        cve_id = security_info.get("cve_id", "")

        # Build query components
        query_components = [f"security vulnerability {issue_type}"]

        if cve_id:
            query_components.append(f"CVE: {cve_id}")

        # Add description if available
        description = security_info.get("description", "")
        if description:
            # Truncate description if too long
            if len(description) > 200:
                description = description[:200]
            query_components.append(description)

        # Add affected components if available
        affected = security_info.get("affected_components", [])
        if affected:
            if isinstance(affected, list):
                affected_str = " ".join(affected[:5])
            else:
                affected_str = str(affected)
            query_components.append(f"affected: {affected_str}")

        # Combine query components
        query = " ".join(query_components)

        # Retrieve from security collection
        entries = self.vector_db.search(
            query=query, collection_name="security", n_results=limit, include_metadata=True
        )

        # Filter by confidence and sort by relevance
        entries = [entry for entry in entries if entry.confidence >= self.min_confidence]
        if entries and all("distance" in entry.metadata for entry in entries):
            entries.sort(key=lambda x: x.metadata["distance"])

        # Convert to dictionaries and limit results
        return [self._format_entry(entry) for entry in entries[:limit]]

    def generate_seeds(self) -> List[KnowledgeEntry]:
        """
        Generate seed entries for initial vector database population

        Returns:
            List of seed knowledge entries
        """
        seeds = []

        # General knowledge seeds
        general_seeds = [
            KnowledgeEntry(
                content="Binary analysis is the process of examining binary files to understand their behavior without access to source code. It includes static and dynamic analysis techniques to identify functions, control flow, and potential vulnerabilities.",
                source="Innora Knowledge Base",
                type="general",
                category="binary_analysis",
                tags=["binary", "analysis", "reverse_engineering"],
                language="en",
                confidence=1.0,
            ),
            KnowledgeEntry(
                content="Static analysis examines code without executing it, identifying patterns and potential issues through techniques like syntax analysis, control flow analysis, and data flow analysis.",
                source="Innora Knowledge Base",
                type="general",
                category="static_analysis",
                tags=["static", "analysis", "code_review"],
                language="en",
                confidence=1.0,
            ),
            KnowledgeEntry(
                content="Dynamic analysis observes program behavior during execution, monitoring memory usage, API calls, and runtime behavior to identify security issues and understand program functionality.",
                source="Innora Knowledge Base",
                type="general",
                category="dynamic_analysis",
                tags=["dynamic", "analysis", "runtime"],
                language="en",
                confidence=1.0,
            ),
        ]
        seeds.extend(general_seeds)

        # Code-related seeds
        code_seeds = [
            KnowledgeEntry(
                content="""SQL injection occurs when unsanitized user input is directly incorporated into SQL queries.
Example vulnerable code:
```python
def get_user(username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return db.execute(query)
```
Fix by using parameterized queries:
```python
def get_user(username):
    query = "SELECT * FROM users WHERE username = %s"
    return db.execute(query, (username,))
```""",
                source="Innora Security Guide",
                type="code",
                category="security_vulnerability",
                tags=["sql_injection", "vulnerability", "input_validation"],
                language="python",
                confidence=1.0,
            ),
            KnowledgeEntry(
                content="""Command injection occurs when user input is passed to system commands.
Example vulnerable code:
```python
def ping_host(host):
    os.system(f"ping -c 1 {host}")
```
Fix by using safer alternatives:
```python
import subprocess
def ping_host(host):
    subprocess.run(["ping", "-c", "1", host], check=True)
```""",
                source="Innora Security Guide",
                type="code",
                category="security_vulnerability",
                tags=["command_injection", "vulnerability", "input_validation"],
                language="python",
                confidence=1.0,
            ),
        ]
        seeds.extend(code_seeds)

        # Binary analysis seeds
        binary_seeds = [
            KnowledgeEntry(
                content="""ELF (Executable and Linkable Format) is a common file format for executables, object code, shared libraries, and core dumps on Unix-like systems.
Key ELF components include:
- ELF Header: Contains machine architecture, entry point, and section tables
- Program Header Table: Defines segments for the loader
- Section Header Table: Defines sections with detailed information
- .text: Contains executable code
- .data: Contains initialized data
- .bss: Contains uninitialized data
- .rodata: Contains read-only data
- .symtab/.strtab: Symbol tables""",
                source="Innora Binary Analysis Guide",
                type="binary_analysis",
                category="file_format",
                tags=["elf", "file_format", "binary_analysis"],
                language="en",
                confidence=1.0,
            ),
            KnowledgeEntry(
                content="""PE (Portable Executable) is the file format for executables, object code, and DLLs on Windows systems.
Key PE components include:
- DOS Header: For backward compatibility
- PE Header: Defines machine type and characteristics
- Optional Header: Contains important information for the loader
- Section Headers: Define layout and properties of sections
- .text: Contains executable code
- .data: Contains initialized data
- .rdata: Contains read-only data
- .idata: Contains import information
- .edata: Contains export information""",
                source="Innora Binary Analysis Guide",
                type="binary_analysis",
                category="file_format",
                tags=["pe", "file_format", "binary_analysis", "windows"],
                language="en",
                confidence=1.0,
            ),
        ]
        seeds.extend(binary_seeds)

        # Security seeds
        security_seeds = [
            KnowledgeEntry(
                content="""Buffer overflow vulnerabilities occur when a program writes data beyond the allocated buffer boundaries, potentially allowing code execution or system crashes.
Common indicators:
- Unchecked buffer lengths in C/C++ code
- Use of unsafe functions like strcpy, strcat, sprintf
- Missing bounds checks in loops or array accesses
Prevention:
- Use safer languages or memory-safe functions
- Implement bounds checking
- Enable compiler protections like ASLR, DEP, and stack canaries""",
                source="Innora Security Guide",
                type="security",
                category="vulnerability",
                tags=["buffer_overflow", "vulnerability", "memory_safety"],
                language="en",
                confidence=1.0,
            ),
            KnowledgeEntry(
                content="""Format string vulnerabilities occur when user input is directly used as the format string in functions like printf.
Example vulnerable code:
```c
void print_user_input(char *input) {
    printf(input);  // Vulnerable
}
```
Fix:
```c
void print_user_input(char *input) {
    printf("%s", input);  // Safe
}
```
Impact: Information disclosure, memory corruption, code execution""",
                source="Innora Security Guide",
                type="security",
                category="vulnerability",
                tags=["format_string", "vulnerability", "input_validation"],
                language="c",
                confidence=1.0,
            ),
        ]
        seeds.extend(security_seeds)

        return seeds

    def populate_with_seeds(self) -> int:
        """
        Populate the vector database with seed entries

        Returns:
            Number of seed entries added
        """
        # Generate seed entries
        seeds = self.generate_seeds()

        # Add seeds to vector database
        return self.vector_db.add_entries(seeds)
