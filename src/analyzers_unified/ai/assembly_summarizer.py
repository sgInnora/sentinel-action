"""
Assembly Code LLM Summarizer
=============================

跨格式汇编代码智能摘要引擎。支持 x86/x64/ARM/AArch64/MIPS 架构，
将大型汇编代码块分块后交给 ≥3 LLM 并行摘要并交叉验证。

覆盖技能点:
- APK A72: DEX代码智能摘要
- ELF E86: 汇编代码LLM摘要
- PE  P76: PE代码LLM摘要
- Mach-O M86: ObjC/Swift代码LLM摘要

来源: LLM4Decompile + TraceRAG + Bitdefender LLM malware analysis
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Architecture(Enum):
    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    AARCH64 = "aarch64"
    MIPS = "mips"
    RISCV = "riscv"
    DALVIK = "dalvik"
    MSIL = "msil"
    UNKNOWN = "unknown"


class BinaryFormat(Enum):
    APK = "apk"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    RAW = "raw"


class SummaryDepth(Enum):
    BRIEF = "brief"  # 1-2行概述
    STANDARD = "standard"  # 段落级别
    DETAILED = "detailed"  # 逐块分析
    FORENSIC = "forensic"  # 取证级别(含IoC)


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class AssemblyChunk:
    """汇编代码块"""

    chunk_id: str
    code: str
    start_offset: int = 0
    end_offset: int = 0
    function_name: Optional[str] = None
    architecture: Architecture = Architecture.UNKNOWN
    line_count: int = 0

    def __post_init__(self) -> None:
        self.line_count = len(self.code.strip().splitlines())


@dataclass
class ChunkSummary:
    """单个代码块的摘要"""

    chunk_id: str
    summary: str
    key_operations: List[str] = field(default_factory=list)
    api_calls: List[str] = field(default_factory=list)
    crypto_indicators: List[str] = field(default_factory=list)
    suspicious_behaviors: List[str] = field(default_factory=list)
    confidence: float = 0.0
    model_name: str = ""


@dataclass
class AssemblySummaryResult:
    """完整的汇编摘要结果"""

    binary_format: BinaryFormat
    architecture: Architecture
    total_chunks: int = 0
    total_lines: int = 0
    chunk_summaries: List[ChunkSummary] = field(default_factory=list)
    overall_summary: str = ""
    key_findings: List[str] = field(default_factory=list)
    detected_functions: List[str] = field(default_factory=list)
    security_indicators: List[Dict[str, str]] = field(default_factory=list)
    ioc_candidates: List[Dict[str, str]] = field(default_factory=list)
    models_used: List[str] = field(default_factory=list)
    agreement_rate: float = 0.0
    elapsed_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "binary_format": self.binary_format.value,
            "architecture": self.architecture.value,
            "total_chunks": self.total_chunks,
            "total_lines": self.total_lines,
            "overall_summary": self.overall_summary,
            "key_findings": self.key_findings,
            "detected_functions": self.detected_functions,
            "security_indicators": self.security_indicators,
            "ioc_candidates": self.ioc_candidates,
            "models_used": self.models_used,
            "agreement_rate": self.agreement_rate,
            "elapsed_ms": self.elapsed_ms,
            "chunk_count": len(self.chunk_summaries),
        }


# ---------------------------------------------------------------------------
# Architecture Detection Patterns
# ---------------------------------------------------------------------------

ARCH_PATTERNS: Dict[Architecture, List[str]] = {
    Architecture.X86: [
        r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b",
        r"\b(push|pop|mov|call|ret|jmp|je|jne|jz|jnz)\b",
        r"\b(int\s+0x80|sysenter)\b",
    ],
    Architecture.X86_64: [
        r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|r8|r9|r1[0-5])\b",
        r"\b(syscall|endbr64)\b",
    ],
    Architecture.ARM: [
        r"\b(r0|r1|r2|r3|r4|r5|r6|r7|r8|r9|r10|r11|r12|sp|lr|pc)\b",
        r"\b(ldr|str|bx|blx|stmfd|ldmfd)\b",
        r"\b(svc\s+#?0|swi)\b",
    ],
    Architecture.AARCH64: [
        r"\b(x0|x1|x2|x[12]?[0-9]|x30|sp|lr)\b",
        r"\b(stp|ldp|adrp|bl\s|ret)\b",
    ],
    Architecture.MIPS: [
        r"\b(\$zero|\$at|\$v[01]|\$a[0-3]|\$t[0-9]|\$s[0-7]|\$gp|\$sp|\$fp|\$ra)\b",
        r"\b(addiu|lw|sw|beq|bne|jr\s+\$ra)\b",
    ],
    Architecture.DALVIK: [
        r"\b(invoke-(virtual|direct|static|interface|super))\b",
        r"\b(iget|iput|sget|sput|const-string|new-instance)\b",
        r"\b(move-result|return-void|if-eqz|if-nez)\b",
    ],
    Architecture.MSIL: [
        r"\b(ldarg|starg|ldloc|stloc|ldfld|stfld)\b",
        r"\b(callvirt|newobj|castclass|isinst)\b",
        r"\b(IL_[0-9a-fA-F]+:)\b",
    ],
}

# Suspicious API/behavior patterns (cross-architecture)
SUSPICIOUS_PATTERNS: Dict[str, List[str]] = {
    "crypto": [
        r"(?i)(aes|des|rsa|sha[12]?56|md5|hmac|pbkdf2|argon2)",
        r"(?i)(encrypt|decrypt|cipher|hash|digest|sign|verify)",
        r"(?i)(SecretKeySpec|Cipher\.getInstance|MessageDigest)",
        r"(?i)(CCCrypt|SecKeyEncrypt|CommonCrypto)",
    ],
    "network": [
        r"(?i)(socket|connect|send|recv|bind|listen|accept)",
        r"(?i)(http|https|ftp|mqtt|websocket|dns)",
        r"(?i)(OkHttp|URLConnection|HttpClient|NSURLSession)",
        r"(?i)(getaddrinfo|gethostbyname|inet_aton)",
    ],
    "file_io": [
        r"(?i)(open|read|write|close|unlink|rename|chmod|stat)",
        r"(?i)(fopen|fread|fwrite|fclose|CreateFile|ReadFile)",
        r"(?i)(SharedPreferences|ContentResolver|NSFileManager)",
    ],
    "process": [
        r"(?i)(exec|system|popen|fork|clone|CreateProcess)",
        r"(?i)(Runtime\.exec|ProcessBuilder|NSTask)",
        r"(?i)(ptrace|kill|waitpid|signal)",
    ],
    "anti_debug": [
        r"(?i)(IsDebuggerPresent|CheckRemoteDebugger)",
        r"(?i)(ptrace.*TRACEME|/proc/self/status)",
        r"(?i)(sysctl.*P_TRACED|AmIBeingDebugged)",
    ],
    "persistence": [
        r"(?i)(crontab|launchd|systemd|registry|RunOnce)",
        r"(?i)(AlarmManager|JobScheduler|WorkManager)",
        r"(?i)(LSSharedFileList|LoginItems|LaunchAgent)",
    ],
}

# IOC extraction patterns
IOC_PATTERNS: Dict[str, str] = {
    "ipv4": r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b",
    "url": r'(https?://[^\s"\'<>]+)',
    "domain": r"\b([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)\b",
    "email": r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b",
    "md5": r"\b([a-fA-F0-9]{32})\b",
    "sha256": r"\b([a-fA-F0-9]{64})\b",
    "bitcoin": r"\b([13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    "ethereum": r"\b(0x[a-fA-F0-9]{40})\b",
}


# ---------------------------------------------------------------------------
# Prompt Templates
# ---------------------------------------------------------------------------

SUMMARY_PROMPTS: Dict[SummaryDepth, str] = {
    SummaryDepth.BRIEF: (
        "Summarize this {arch} assembly code in 1-2 sentences. "
        "Focus on: what the function does, key API calls, "
        "and any security-relevant operations.\n\n```\n{code}\n```"
    ),
    SummaryDepth.STANDARD: (
        "Analyze this {arch} assembly code and provide:\n"
        "1. Function purpose (1 paragraph)\n"
        "2. Key operations (bullet list)\n"
        "3. API calls detected\n"
        "4. Security-relevant behaviors\n"
        "5. Crypto indicators (if any)\n\n"
        "Code:\n```\n{code}\n```"
    ),
    SummaryDepth.DETAILED: (
        "Perform detailed reverse engineering analysis of this {arch} "
        "assembly code:\n"
        "1. Function purpose and algorithm reconstruction\n"
        "2. Data flow analysis (inputs → processing → outputs)\n"
        "3. Control flow description\n"
        "4. All API/syscall invocations with parameters\n"
        "5. Crypto operations and key material\n"
        "6. Network communication patterns\n"
        "7. Anti-analysis / anti-debug techniques\n"
        "8. Potential vulnerabilities\n"
        "9. MITRE ATT&CK technique mapping\n\n"
        "Code:\n```\n{code}\n```"
    ),
    SummaryDepth.FORENSIC: (
        "Perform forensic-grade analysis of this {arch} assembly:\n"
        "1. Complete behavioral reconstruction\n"
        "2. All IOCs (IPs, domains, URLs, hashes, C2 endpoints)\n"
        "3. Encryption algorithms and key material\n"
        "4. Persistence mechanisms\n"
        "5. Data exfiltration channels\n"
        "6. Evasion techniques\n"
        "7. MITRE ATT&CK mapping with confidence\n"
        "8. Malware family indicators\n"
        "9. Vulnerability analysis (CWE classification)\n"
        "10. Recommended YARA rule patterns\n\n"
        "Code:\n```\n{code}\n```"
    ),
}

MERGE_PROMPT = (
    "You are a binary analysis expert. Below are summaries of different "
    "code sections from the same {format} binary ({arch} architecture). "
    "Synthesize them into a coherent overall analysis:\n\n"
    "{chunk_summaries}\n\n"
    "Produce:\n"
    "1. Overall purpose of the binary/function\n"
    "2. Key findings (security-relevant)\n"
    "3. Complete list of detected functions\n"
    "4. Security indicators with severity\n"
    "5. IOC candidates\n"
    "6. MITRE ATT&CK techniques"
)


# ---------------------------------------------------------------------------
# Assembly Summarizer Engine
# ---------------------------------------------------------------------------


class AssemblySummarizer:
    """
    跨格式汇编代码LLM摘要引擎。

    支持 APK/ELF/PE/Mach-O 四种格式的汇编/字节码，
    使用 ≥3 LLM 交叉验证摘要结果。
    """

    DEFAULT_CHUNK_SIZE = 400  # 行
    MAX_CHUNK_SIZE = 800
    MIN_CHUNK_SIZE = 50

    def __init__(
        self,
        triplecheck_orchestrator: Any = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ):
        self._orchestrator = triplecheck_orchestrator
        self._chunk_size = min(max(chunk_size, self.MIN_CHUNK_SIZE), self.MAX_CHUNK_SIZE)

    # -- public API --

    async def summarize(
        self,
        assembly_code: str,
        binary_format: BinaryFormat = BinaryFormat.RAW,
        architecture: Optional[Architecture] = None,
        depth: SummaryDepth = SummaryDepth.STANDARD,
        function_name: Optional[str] = None,
    ) -> AssemblySummaryResult:
        """
        汇编代码智能摘要。

        Parameters
        ----------
        assembly_code : str
            原始汇编/字节码文本
        binary_format : BinaryFormat
            二进制格式 (APK/ELF/PE/Mach-O)
        architecture : Architecture, optional
            CPU架构, None则自动检测
        depth : SummaryDepth
            摘要深度
        function_name : str, optional
            函数名(如已知)

        Returns
        -------
        AssemblySummaryResult
        """
        start = time.monotonic()

        if not assembly_code or not assembly_code.strip():
            return AssemblySummaryResult(
                binary_format=binary_format,
                architecture=architecture or Architecture.UNKNOWN,
            )

        # Step 1: 架构自动检测
        if architecture is None:
            architecture = self.detect_architecture(assembly_code)

        # Step 2: 分块
        chunks = self._chunk_code(assembly_code, architecture, function_name)

        # Step 3: 静态特征提取 (无需LLM)
        static_findings = self._extract_static_features(assembly_code)

        # Step 4: LLM摘要
        chunk_summaries = await self._summarize_chunks(chunks, architecture, depth)

        # Step 5: 合并摘要
        result = await self._merge_summaries(
            chunk_summaries,
            static_findings,
            binary_format,
            architecture,
            depth,
        )

        result.total_chunks = len(chunks)
        result.total_lines = sum(c.line_count for c in chunks)
        result.elapsed_ms = int((time.monotonic() - start) * 1000)

        return result

    # -- architecture detection --

    @staticmethod
    def detect_architecture(code: str) -> Architecture:
        """基于正则模式自动检测CPU架构。"""
        scores: Dict[Architecture, int] = {}

        for arch, patterns in ARCH_PATTERNS.items():
            score = 0
            for pattern in patterns:
                matches = re.findall(pattern, code[:5000], re.IGNORECASE)
                score += len(matches)
            if score > 0:
                scores[arch] = score

        if not scores:
            return Architecture.UNKNOWN

        # x86_64 patterns are a superset of x86; prefer x86_64 if both match
        if (
            Architecture.X86 in scores
            and Architecture.X86_64 in scores
            and scores[Architecture.X86_64] >= scores[Architecture.X86] // 3
        ):
            return Architecture.X86_64

        return max(scores, key=scores.get)  # type: ignore[arg-type]

    # -- chunking --

    def _chunk_code(
        self,
        code: str,
        architecture: Architecture,
        function_name: Optional[str] = None,
    ) -> List[AssemblyChunk]:
        """将汇编代码按函数边界或固定行数分块。"""
        lines = code.strip().splitlines()

        if len(lines) <= self._chunk_size:
            chunk_id = hashlib.md5(  # nosec B324
                code.encode("utf-8", errors="replace")
            ).hexdigest()[:8]
            return [
                AssemblyChunk(
                    chunk_id=chunk_id,
                    code=code,
                    function_name=function_name,
                    architecture=architecture,
                )
            ]

        # Try to split at function boundaries
        chunks: List[AssemblyChunk] = []
        func_patterns = [
            r"^[a-zA-Z_]\w*:$",  # label:
            r"^\s*\.(?:globl|global|type)\s+",  # ELF directives
            r"^;\s*function:|^;\s*{",  # Ghidra/IDA comments
            r"^(sub_|loc_|fcn\.|sym\.)[0-9a-fA-F]+",  # r2 labels
        ]
        combined_func_re = re.compile("|".join(func_patterns), re.MULTILINE)

        # Collect function boundary line numbers
        boundaries = [0]
        for i, line in enumerate(lines):
            if combined_func_re.match(line.strip()):
                if i > 0 and i != boundaries[-1]:
                    boundaries.append(i)

        # If no function boundaries found, fall back to fixed-size chunks
        if len(boundaries) <= 1:
            return self._fixed_size_chunks(lines, architecture)

        boundaries.append(len(lines))

        for idx in range(len(boundaries) - 1):
            start = boundaries[idx]
            end = boundaries[idx + 1]
            block = "\n".join(lines[start:end])

            # Sub-chunk if too large
            if (end - start) > self._chunk_size:
                sub_chunks = self._fixed_size_chunks(lines[start:end], architecture, offset=start)
                chunks.extend(sub_chunks)
            else:
                fname = lines[start].strip().rstrip(":")
                chunk_id = hashlib.md5(  # nosec B324
                    block.encode("utf-8", errors="replace")
                ).hexdigest()[:8]
                chunks.append(
                    AssemblyChunk(
                        chunk_id=chunk_id,
                        code=block,
                        start_offset=start,
                        end_offset=end,
                        function_name=fname if len(fname) < 80 else None,
                        architecture=architecture,
                    )
                )

        return chunks or self._fixed_size_chunks(lines, architecture)

    def _fixed_size_chunks(
        self,
        lines: List[str],
        architecture: Architecture,
        offset: int = 0,
    ) -> List[AssemblyChunk]:
        """固定行数分块(后备方案)。"""
        chunks: List[AssemblyChunk] = []
        for i in range(0, len(lines), self._chunk_size):
            block_lines = lines[i : i + self._chunk_size]
            block = "\n".join(block_lines)
            chunk_id = hashlib.md5(  # nosec B324
                block.encode("utf-8", errors="replace")
            ).hexdigest()[:8]
            chunks.append(
                AssemblyChunk(
                    chunk_id=chunk_id,
                    code=block,
                    start_offset=offset + i,
                    end_offset=offset + i + len(block_lines),
                    architecture=architecture,
                )
            )
        return chunks

    # -- static feature extraction (no LLM needed) --

    def _extract_static_features(self, code: str) -> Dict[str, List[Dict[str, str]]]:
        """从汇编代码中提取静态特征(API调用、IOC、可疑行为)。"""
        features: Dict[str, List[Dict[str, str]]] = {
            "suspicious_behaviors": [],
            "ioc_candidates": [],
            "api_calls": [],
        }

        # Suspicious behavior detection
        for category, patterns in SUSPICIOUS_PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, code)
                for match in matches:
                    features["suspicious_behaviors"].append(
                        {
                            "category": category,
                            "match": match if isinstance(match, str) else match[0],
                            "pattern": pattern,
                        }
                    )

        # IOC extraction
        for ioc_type, pattern in IOC_PATTERNS.items():
            matches = re.findall(pattern, code)
            # Deduplicate and filter false positives
            seen = set()
            for match in matches:
                val = match if isinstance(match, str) else match[0]
                if val not in seen and not self._is_false_positive_ioc(ioc_type, val):
                    seen.add(val)
                    features["ioc_candidates"].append(
                        {
                            "type": ioc_type,
                            "value": val,
                        }
                    )

        return features

    @staticmethod
    def _is_false_positive_ioc(ioc_type: str, value: str) -> bool:
        """过滤明显的IOC误报。"""
        if ioc_type == "ipv4":
            # Filter out common non-IOC IPs
            octets = value.split(".")
            if any(int(o) > 255 for o in octets if o.isdigit()):
                return True
            if value.startswith(("0.", "127.", "255.")):
                return True
            if value in ("0.0.0.0", "255.255.255.255"):
                return True
        elif ioc_type == "domain":
            # Filter common non-IOC domains
            if value in (
                "example.com",
                "localhost.localdomain",
                "android.intent",
                "java.lang",
                "javax.crypto",
            ):
                return True
            if value.endswith((".class", ".method", ".field")):
                return True
        elif ioc_type == "md5":
            # All zeros / all same char
            if len(set(value)) <= 2:
                return True
        return False

    # -- LLM summarization --

    async def _summarize_chunks(
        self,
        chunks: List[AssemblyChunk],
        architecture: Architecture,
        depth: SummaryDepth,
    ) -> List[ChunkSummary]:
        """对每个代码块进行LLM摘要。"""
        summaries: List[ChunkSummary] = []

        prompt_template = SUMMARY_PROMPTS.get(depth, SUMMARY_PROMPTS[SummaryDepth.STANDARD])

        for chunk in chunks:
            prompt = prompt_template.format(
                arch=architecture.value,
                code=chunk.code[:8000],  # Token limit guard
            )

            if self._orchestrator is not None:
                # Use TripleCheck multi-LLM
                try:
                    tc_result = await self._orchestrator.triplecheck(
                        prompt=prompt,
                        task_type="assembly_summary",
                    )
                    summary_text = self._extract_summary_from_tc(tc_result)
                    models = [r.model_name for r in tc_result.model_results]
                    confidence = tc_result.cross_validation.agreement_rate
                except Exception:
                    summary_text = self._fallback_summary(chunk)
                    models = ["fallback"]
                    confidence = 0.5
            else:
                # Fallback: static analysis only
                summary_text = self._fallback_summary(chunk)
                models = ["static_analysis"]
                confidence = 0.6

            summaries.append(
                ChunkSummary(
                    chunk_id=chunk.chunk_id,
                    summary=summary_text,
                    key_operations=self._extract_operations(chunk.code),
                    api_calls=self._extract_api_calls(chunk.code),
                    crypto_indicators=self._extract_crypto(chunk.code),
                    suspicious_behaviors=self._extract_suspicious(chunk.code),
                    confidence=confidence,
                    model_name=", ".join(models),
                )
            )

        return summaries

    @staticmethod
    def _extract_summary_from_tc(tc_result: Any) -> str:
        """从TripleCheck结果中提取最佳摘要。"""
        if not tc_result.model_results:
            return "No summary available"
        best = max(tc_result.model_results, key=lambda r: r.confidence)
        # Extract text content from findings
        if best.findings:
            return " ".join(str(f) for f in best.findings[:5])
        return f"Analysis by {best.model_name} (confidence: {best.confidence:.2f})"

    @staticmethod
    def _fallback_summary(chunk: AssemblyChunk) -> str:
        """无LLM时的静态摘要后备方案。"""
        lines = chunk.code.strip().splitlines()
        instructions = []
        calls = []

        for line in lines:
            stripped = line.strip().lower()
            if "call" in stripped or "bl " in stripped or "invoke" in stripped:
                calls.append(stripped)
            elif any(kw in stripped for kw in ("mov", "str", "ldr", "push", "pop", "add", "sub")):
                instructions.append(stripped)

        parts = []
        if chunk.function_name:
            parts.append(f"Function: {chunk.function_name}")
        parts.append(f"{chunk.line_count} instructions")
        if calls:
            parts.append(f"{len(calls)} call(s)")
        return ". ".join(parts)

    # -- pattern extractors --

    @staticmethod
    def _extract_operations(code: str) -> List[str]:
        ops = set()
        for line in code.splitlines()[:200]:
            stripped = line.strip()
            if stripped and not stripped.startswith(("#", ";", "//")):
                parts = stripped.split()
                if parts:
                    mnemonic = parts[0].lower().rstrip(":")
                    if len(mnemonic) <= 12 and mnemonic.isalpha():
                        ops.add(mnemonic)
        return sorted(ops)[:30]

    @staticmethod
    def _extract_api_calls(code: str) -> List[str]:
        apis = set()
        patterns = [
            r"call\s+(\w+)",
            r"bl\s+(\w+)",
            r"invoke-\w+\s+\{[^}]*\},\s*(\S+)",
            r"callvirt\s+\S+\s+(\S+)",
        ]
        for pat in patterns:
            for match in re.findall(pat, code, re.IGNORECASE):
                if len(match) > 2:
                    apis.add(match)
        return sorted(apis)[:50]

    @staticmethod
    def _extract_crypto(code: str) -> List[str]:
        indicators = set()
        for pattern in SUSPICIOUS_PATTERNS.get("crypto", []):
            for match in re.findall(pattern, code):
                val = match if isinstance(match, str) else match[0]
                indicators.add(val.lower())
        return sorted(indicators)

    @staticmethod
    def _extract_suspicious(code: str) -> List[str]:
        behaviors = set()
        for category in ("anti_debug", "persistence", "process"):
            for pattern in SUSPICIOUS_PATTERNS.get(category, []):
                for match in re.findall(pattern, code):
                    val = match if isinstance(match, str) else match[0]
                    behaviors.add(f"{category}: {val}")
        return sorted(behaviors)[:20]

    # -- merge --

    async def _merge_summaries(
        self,
        chunk_summaries: List[ChunkSummary],
        static_findings: Dict[str, List[Dict[str, str]]],
        binary_format: BinaryFormat,
        architecture: Architecture,
        depth: SummaryDepth,
    ) -> AssemblySummaryResult:
        """合并多个代码块摘要为完整分析结果。"""
        result = AssemblySummaryResult(
            binary_format=binary_format,
            architecture=architecture,
            chunk_summaries=chunk_summaries,
        )

        # Collect all findings
        all_models = set()
        all_apis: List[str] = []
        all_crypto: List[str] = []
        all_suspicious: List[str] = []
        confidences: List[float] = []

        for cs in chunk_summaries:
            all_models.update(cs.model_name.split(", "))
            all_apis.extend(cs.api_calls)
            all_crypto.extend(cs.crypto_indicators)
            all_suspicious.extend(cs.suspicious_behaviors)
            confidences.append(cs.confidence)

        result.models_used = sorted(all_models - {""})
        result.agreement_rate = sum(confidences) / len(confidences) if confidences else 0.0

        # Detected functions
        result.detected_functions = [
            cs.chunk_id + (f" ({cs.summary[:60]})" if cs.summary else "")
            for cs in chunk_summaries
            if cs.summary
        ][:50]

        # Security indicators
        seen_categories: set = set()
        for item in static_findings.get("suspicious_behaviors", []):
            cat = item["category"]
            if cat not in seen_categories:
                seen_categories.add(cat)
                result.security_indicators.append(
                    {
                        "category": cat,
                        "indicator": item["match"],
                        "severity": self._severity_for_category(cat),
                    }
                )

        # IOC candidates
        result.ioc_candidates = static_findings.get("ioc_candidates", [])[:30]

        # Key findings
        findings = []
        if all_crypto:
            findings.append(f"Crypto operations detected: {', '.join(sorted(set(all_crypto))[:5])}")
        if result.ioc_candidates:
            findings.append(f"{len(result.ioc_candidates)} IOC candidate(s) extracted")
        if all_suspicious:
            findings.append(f"Suspicious behaviors: {', '.join(sorted(set(all_suspicious))[:5])}")
        unique_apis = sorted(set(all_apis))
        if unique_apis:
            findings.append(f"{len(unique_apis)} unique API calls detected")
        result.key_findings = findings

        # Overall summary (merge chunk summaries)
        if self._orchestrator is not None and len(chunk_summaries) > 1:
            try:
                summaries_text = "\n\n".join(
                    f"[Chunk {cs.chunk_id}]: {cs.summary}" for cs in chunk_summaries
                )
                merge_prompt = MERGE_PROMPT.format(
                    format=binary_format.value,
                    arch=architecture.value,
                    chunk_summaries=summaries_text[:6000],
                )
                tc_result = await self._orchestrator.triplecheck(
                    prompt=merge_prompt,
                    task_type="assembly_merge",
                )
                result.overall_summary = self._extract_summary_from_tc(tc_result)
            except Exception:
                result.overall_summary = self._build_static_overall(chunk_summaries, findings)
        else:
            result.overall_summary = self._build_static_overall(chunk_summaries, findings)

        return result

    @staticmethod
    def _build_static_overall(chunks: List[ChunkSummary], findings: List[str]) -> str:
        parts = [cs.summary for cs in chunks if cs.summary][:5]
        if findings:
            parts.append("Key findings: " + "; ".join(findings))
        return " | ".join(parts)

    @staticmethod
    def _severity_for_category(category: str) -> str:
        severity_map = {
            "crypto": "medium",
            "network": "medium",
            "file_io": "low",
            "process": "high",
            "anti_debug": "high",
            "persistence": "high",
        }
        return severity_map.get(category, "info")

    # -- stats --

    def get_stats(self) -> Dict[str, Any]:
        return {
            "chunk_size": self._chunk_size,
            "supported_architectures": [a.value for a in Architecture],
            "supported_formats": [f.value for f in BinaryFormat],
            "summary_depths": [d.value for d in SummaryDepth],
            "suspicious_categories": list(SUSPICIOUS_PATTERNS.keys()),
            "ioc_types": list(IOC_PATTERNS.keys()),
            "has_orchestrator": self._orchestrator is not None,
        }

    def get_supported_architectures(self) -> Dict[str, int]:
        return {arch.value: len(patterns) for arch, patterns in ARCH_PATTERNS.items()}
