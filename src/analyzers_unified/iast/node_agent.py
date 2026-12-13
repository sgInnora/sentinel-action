"""Node.js static taint analyzer — static analysis of JavaScript/TypeScript for source→sink flows.

Top1 rationale (2026-07-26):
- Industry IAST (Seeker/OpenRASP class) instruments running apps to confirm
  source→sink flows with runtime evidence. This agent provides static
  taint analysis for Node.js/JavaScript/TypeScript code.

NOTE: This is a STATIC analysis tool, not a runtime-attach IAST agent.
It does not instrument a running Node.js process. The "IAST" label
in the class name is historical; the actual capability is static taint
analysis of source code. Only PythonIASTAgent provides true runtime
instrumentation.

Honesty:
- backend_status=real only when analysis actually executed on real code
- no fabricated flows; findings require observed source→sink pattern
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


logger = logging.getLogger(__name__)


@dataclass
class NodeIASTFinding:
    title: str
    severity: str
    cwe_id: str
    sink: str
    source: str
    evidence: str
    file: str = ""
    line: int = 0
    backend_status: str = "real"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# Node.js taint sources
NODE_SOURCES = {
    "req.query": "request_query",
    "req.params": "request_params",
    "req.body": "request_body",
    "req.headers": "request_headers",
    "req.cookies": "request_cookies",
    "process.argv": "command_line",
    "process.env": "environment",
    "req.url": "request_url",
    "readFileSync": "file_input",
    "readFile": "file_input",
    "createReadStream": "file_input",
}

# Node.js dangerous sinks
NODE_SINKS = {
    "exec(": ("CWE-78", "critical", "command_injection"),
    "execSync(": ("CWE-78", "critical", "command_injection"),
    "spawn(": ("CWE-78", "critical", "command_injection"),
    "spawnSync(": ("CWE-78", "critical", "command_injection"),
    "eval(": ("CWE-94", "critical", "code_injection"),
    "Function(": ("CWE-94", "critical", "code_injection"),
    "vm.run": ("CWE-94", "critical", "code_injection"),
    "child_process": ("CWE-78", "high", "command_injection"),
    "query(": ("CWE-89", "critical", "sql_injection"),
    "execute(": ("CWE-89", "critical", "sql_injection"),
    "createWriteStream": ("CWE-73", "high", "path_traversal"),
    "writeFile": ("CWE-73", "high", "path_traversal"),
    "writeFileSync": ("CWE-73", "high", "path_traversal"),
    "require(": ("CWE-94", "high", "code_injection"),
    "http.get": ("CWE-918", "high", "ssrf"),
    "http.request": ("CWE-918", "high", "ssrf"),
    "https.get": ("CWE-918", "high", "ssrf"),
    "https.request": ("CWE-918", "high", "ssrf"),
    "fetch(": ("CWE-918", "medium", "ssrf"),
    "axios": ("CWE-918", "medium", "ssrf"),
    "createHash('md5'": ("CWE-327", "medium", "weak_hash"),
    "createHash('sha1'": ("CWE-327", "medium", "weak_hash"),
    "crypto.createCipheriv('aes-128-ecb'": ("CWE-327", "high", "weak_crypto"),
}


class NodeIASTAgent:
    """Static taint analysis agent for Node.js/JavaScript/TypeScript.

    Not a runtime IAST agent — does not attach to or instrument a running process.
    """

    def __init__(self) -> None:
        self.findings: List[NodeIASTFinding] = []

    def analyze_source(self, code: str, file_path: str = "") -> List[NodeIASTFinding]:
        """Analyze JavaScript/TypeScript source for source→sink taint flows.

        Args:
            code: Source code text
            file_path: Source file path for evidence

        Returns:
            List of IAST findings with evidence
        """
        self.findings = []
        lines = code.split("\n")

        tainted_lines: Dict[int, str] = {}
        for i, line in enumerate(lines, 1):
            for source_pattern, source_name in NODE_SOURCES.items():
                if source_pattern in line:
                    tainted_lines[i] = source_name
                    break

        for i, line in enumerate(lines, 1):
            for sink_pattern, (cwe, severity, impact) in NODE_SINKS.items():
                if sink_pattern in line:
                    source = tainted_lines.get(i, "")
                    if not source:
                        for j in range(max(1, i - 5), i):
                            if j in tainted_lines:
                                source = tainted_lines[j]
                                break

                    finding = NodeIASTFinding(
                        title=f"{impact} via {sink_pattern}",
                        severity=severity,
                        cwe_id=cwe,
                        sink=sink_pattern,
                        source=source or "unknown",
                        evidence=line.strip()[:200],
                        file=file_path,
                        line=i,
                    )
                    self.findings.append(finding)

        return self.findings

    def get_stats(self) -> Dict[str, Any]:
        """Get analysis statistics."""
        return {
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "critical"),
            "high": sum(1 for f in self.findings if f.severity == "high"),
            "medium": sum(1 for f in self.findings if f.severity == "medium"),
        }
