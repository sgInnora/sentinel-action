"""
LLM-Enhanced Decompilation Engine
====================================

多格式LLM增强反编译引擎。对 Ghidra/r2 反编译输出进行 LLM 优化，
实现变量重命名、类型推断、代码注释、安全漏洞标注。

覆盖技能点:
- APK A31: LLM辅助反编译
- ELF E22: LLM增强反编译
- PE  P77: .NET IL代码LLM分析
- Mach-O M24: LLM辅助ObjC反编译

来源: LLM4Decompile-9b-v2 + SK²Decompile + Ghidra-AI
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class DecompilerBackend(Enum):
    GHIDRA = "ghidra"
    RADARE2 = "radare2"
    JADX = "jadx"
    IDA = "ida"
    MANUAL = "manual"  # 用户提供的反编译输出


class SourceLanguage(Enum):
    C = "c"
    CPP = "cpp"
    JAVA = "java"
    KOTLIN = "kotlin"
    OBJC = "objc"
    SWIFT = "swift"
    CSHARP = "csharp"
    SMALI = "smali"
    PSEUDO = "pseudo"  # 伪代码


class RefinementLevel(Enum):
    LIGHT = "light"  # 仅变量重命名
    STANDARD = "standard"  # 重命名 + 类型推断 + 注释
    DEEP = "deep"  # 完整语义重建 + 漏洞标注
    SECURITY = "security"  # 安全审计专用


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class DecompiledFunction:
    """反编译后的函数"""

    function_id: str
    name: str
    original_code: str
    address: int = 0
    size: int = 0
    backend: DecompilerBackend = DecompilerBackend.MANUAL
    language: SourceLanguage = SourceLanguage.PSEUDO
    calling_convention: str = ""
    parameters: List[str] = field(default_factory=list)
    return_type: str = "void"
    local_variables: List[str] = field(default_factory=list)


@dataclass
class RefinedFunction:
    """LLM优化后的函数"""

    function_id: str
    original_name: str
    suggested_name: str
    refined_code: str
    annotations: List[str] = field(default_factory=list)
    type_inferences: Dict[str, str] = field(default_factory=dict)
    variable_renames: Dict[str, str] = field(default_factory=dict)
    security_findings: List[Dict[str, str]] = field(default_factory=list)
    quality_score: float = 0.0
    confidence: float = 0.0
    model_name: str = ""


@dataclass
class DecompilationResult:
    """完整反编译结果"""

    functions: List[RefinedFunction] = field(default_factory=list)
    total_functions: int = 0
    refined_count: int = 0
    average_quality: float = 0.0
    security_findings_count: int = 0
    models_used: List[str] = field(default_factory=list)
    agreement_rate: float = 0.0
    elapsed_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_functions": self.total_functions,
            "refined_count": self.refined_count,
            "average_quality": round(self.average_quality, 2),
            "security_findings_count": self.security_findings_count,
            "models_used": self.models_used,
            "agreement_rate": round(self.agreement_rate, 2),
            "elapsed_ms": self.elapsed_ms,
            "functions": [
                {
                    "id": f.function_id,
                    "original_name": f.original_name,
                    "suggested_name": f.suggested_name,
                    "quality_score": round(f.quality_score, 2),
                    "security_findings": len(f.security_findings),
                    "variable_renames": len(f.variable_renames),
                }
                for f in self.functions
            ],
        }


# ---------------------------------------------------------------------------
# Naming Patterns & Heuristics
# ---------------------------------------------------------------------------

# Generic/obfuscated variable patterns
GENERIC_VAR_PATTERNS = [
    re.compile(r"^(var|v|local|param|arg|tmp|temp)_?\d+$", re.IGNORECASE),
    re.compile(r"^[a-z]{1,2}\d*$"),  # a0, b1, etc.
    re.compile(r"^(iVar|uVar|lVar|dVar|fVar|bVar|cVar|sVar)\d+$"),
    re.compile(r"^(DAT|PTR|FUN|LAB|UNK)_[0-9a-fA-F]+$"),
    re.compile(r"^_*[A-Z]_\d+$"),  # _A_1, _B_2
]

# Generic function name patterns
GENERIC_FUNC_PATTERNS = [
    re.compile(r"^(sub|fcn|FUN|func)_[0-9a-fA-F]+$"),
    re.compile(r"^_?[a-z]{1,3}\d*$"),
    re.compile(r"^entry\d*$"),
]

# Security-sensitive API patterns
SECURITY_APIS: Dict[str, Dict[str, str]] = {
    # Dangerous C functions
    "strcpy": {"risk": "high", "cwe": "CWE-120", "suggestion": "Use strncpy or strlcpy"},
    "strcat": {"risk": "high", "cwe": "CWE-120", "suggestion": "Use strncat or strlcat"},
    "sprintf": {"risk": "high", "cwe": "CWE-134", "suggestion": "Use snprintf"},
    "gets": {"risk": "critical", "cwe": "CWE-120", "suggestion": "Use fgets"},
    "scanf": {"risk": "medium", "cwe": "CWE-120", "suggestion": "Validate input length"},
    "system": {"risk": "high", "cwe": "CWE-78", "suggestion": "Use execve with sanitized args"},
    "exec": {"risk": "high", "cwe": "CWE-78", "suggestion": "Sanitize arguments"},
    "malloc": {"risk": "info", "cwe": "CWE-122", "suggestion": "Check for NULL return"},
    "free": {"risk": "info", "cwe": "CWE-416", "suggestion": "Set pointer to NULL after free"},
    # Crypto concerns
    "rand": {"risk": "medium", "cwe": "CWE-330", "suggestion": "Use cryptographic PRNG"},
    "srand": {
        "risk": "medium",
        "cwe": "CWE-330",
        "suggestion": "Use /dev/urandom or BCryptGenRandom",
    },
    "MD5": {"risk": "medium", "cwe": "CWE-328", "suggestion": "Use SHA-256 or stronger"},
    "DES": {"risk": "high", "cwe": "CWE-327", "suggestion": "Use AES-256"},
    "RC4": {"risk": "high", "cwe": "CWE-327", "suggestion": "Use AES-GCM"},
}

# Type inference heuristics
TYPE_HINTS: Dict[str, str] = {
    "size": "size_t",
    "len": "size_t",
    "length": "size_t",
    "count": "int",
    "index": "int",
    "idx": "int",
    "ptr": "void*",
    "buf": "char*",
    "buffer": "char*",
    "str": "char*",
    "string": "char*",
    "path": "const char*",
    "filename": "const char*",
    "fd": "int",
    "sock": "int",
    "socket": "int",
    "port": "uint16_t",
    "addr": "struct sockaddr*",
    "key": "uint8_t*",
    "iv": "uint8_t*",
    "hash": "uint8_t*",
    "flag": "bool",
    "flags": "uint32_t",
    "err": "int",
    "error": "int",
    "ret": "int",
    "result": "int",
}


# ---------------------------------------------------------------------------
# Prompt Templates
# ---------------------------------------------------------------------------

REFINE_PROMPTS: Dict[RefinementLevel, str] = {
    RefinementLevel.LIGHT: (
        "Improve the following decompiled {lang} code by:\n"
        "1. Renaming generic variables (var1, v2, etc.) to meaningful names\n"
        "2. Renaming the function if it has a generic name\n\n"
        "Original:\n```{lang}\n{code}\n```\n\n"
        "Output ONLY the improved code, no explanations."
    ),
    RefinementLevel.STANDARD: (
        "You are a reverse engineering expert. Improve this decompiled "
        "{lang} code:\n\n"
        "1. Rename all generic variables to meaningful names\n"
        "2. Infer correct types for variables\n"
        "3. Add brief inline comments for complex logic\n"
        "4. Suggest a meaningful function name\n"
        "5. Identify the function's purpose\n\n"
        "Original:\n```{lang}\n{code}\n```\n\n"
        "Format:\n"
        "FUNCTION_NAME: <suggested_name>\n"
        "PURPOSE: <1 sentence>\n"
        "```{lang}\n<improved_code>\n```"
    ),
    RefinementLevel.DEEP: (
        "Perform deep semantic analysis of this decompiled {lang} code:\n\n"
        "1. Reconstruct the complete algorithm\n"
        "2. Rename all variables with semantic names\n"
        "3. Infer all types (including structs)\n"
        "4. Add detailed comments explaining logic\n"
        "5. Identify design patterns used\n"
        "6. Reconstruct data structures\n"
        "7. Map to known library implementations\n\n"
        "Original:\n```{lang}\n{code}\n```\n\n"
        "Format:\n"
        "FUNCTION_NAME: <name>\n"
        "PURPOSE: <description>\n"
        "ALGORITHM: <algorithm name if recognized>\n"
        "VARIABLES:\n<var_old> -> <var_new> : <type> # <reason>\n"
        "```{lang}\n<improved_code>\n```"
    ),
    RefinementLevel.SECURITY: (
        "You are a security auditor. Analyze this decompiled {lang} code "
        "for vulnerabilities:\n\n"
        "1. Identify all security-sensitive operations\n"
        "2. Flag dangerous function calls (CWE classification)\n"
        "3. Check for buffer overflows, format strings, injection\n"
        "4. Analyze crypto usage (weak algorithms, hardcoded keys)\n"
        "5. Check for authentication/authorization issues\n"
        "6. Identify data validation gaps\n"
        "7. Suggest remediation for each finding\n\n"
        "Code:\n```{lang}\n{code}\n```\n\n"
        "Format:\n"
        "FINDINGS:\n"
        "- [SEVERITY] CWE-XXX: <description> (line ~N)\n"
        "  REMEDIATION: <fix>\n"
        "IMPROVED_CODE:\n```{lang}\n<code_with_annotations>\n```"
    ),
}


# ---------------------------------------------------------------------------
# Decompilation Engine
# ---------------------------------------------------------------------------


class DecompilationEngine:
    """
    LLM增强反编译引擎。

    接受 Ghidra/r2/JADX 的原始反编译输出，
    使用 ≥3 LLM 交叉验证进行语义增强。
    """

    def __init__(
        self,
        triplecheck_orchestrator: Any = None,
    ):
        self._orchestrator = triplecheck_orchestrator

    # -- public API --

    async def refine(
        self,
        functions: List[DecompiledFunction],
        level: RefinementLevel = RefinementLevel.STANDARD,
    ) -> DecompilationResult:
        """
        批量优化反编译函数。

        Parameters
        ----------
        functions : List[DecompiledFunction]
            反编译函数列表
        level : RefinementLevel
            优化级别

        Returns
        -------
        DecompilationResult
        """
        start = time.monotonic()
        refined: List[RefinedFunction] = []
        all_models: set = set()
        total_security = 0

        for func in functions:
            rf = await self._refine_function(func, level)
            refined.append(rf)
            all_models.update(rf.model_name.split(", "))
            total_security += len(rf.security_findings)

        qualities = [rf.quality_score for rf in refined]
        confidences = [rf.confidence for rf in refined]

        return DecompilationResult(
            functions=refined,
            total_functions=len(functions),
            refined_count=len(refined),
            average_quality=(sum(qualities) / len(qualities) if qualities else 0.0),
            security_findings_count=total_security,
            models_used=sorted(all_models - {""}),
            agreement_rate=(sum(confidences) / len(confidences) if confidences else 0.0),
            elapsed_ms=int((time.monotonic() - start) * 1000),
        )

    async def refine_single(
        self,
        code: str,
        language: SourceLanguage = SourceLanguage.C,
        level: RefinementLevel = RefinementLevel.STANDARD,
        function_name: str = "unknown",
    ) -> RefinedFunction:
        """单函数快速优化接口。"""
        func = DecompiledFunction(
            function_id="single",
            name=function_name,
            original_code=code,
            language=language,
        )
        return await self._refine_function(func, level)

    # -- internal --

    async def _refine_function(
        self,
        func: DecompiledFunction,
        level: RefinementLevel,
    ) -> RefinedFunction:
        """优化单个反编译函数。"""
        # Step 1: 静态分析 (无需LLM)
        static_renames = self._suggest_variable_renames(func.original_code)
        static_types = self._infer_types(func.original_code)
        security_findings = self._detect_security_issues(func.original_code)
        is_generic = self._is_generic_name(func.name)

        # Step 2: LLM优化
        if self._orchestrator is not None:
            try:
                llm_result = await self._llm_refine(func, level)
            except Exception:
                llm_result = None
        else:
            llm_result = None

        # Step 3: 合并静态+LLM结果
        if llm_result is not None:
            refined_code = llm_result.get("code", func.original_code)
            suggested_name = llm_result.get(
                "function_name",
                self._suggest_function_name(func) if is_generic else func.name,
            )
            annotations = llm_result.get("annotations", [])
            llm_renames = llm_result.get("variable_renames", {})
            llm_types = llm_result.get("type_inferences", {})
            llm_security = llm_result.get("security_findings", [])
            models = llm_result.get("models", ["unknown"])
            confidence = llm_result.get("confidence", 0.7)

            # Merge renames and types
            merged_renames = {**static_renames, **llm_renames}
            merged_types = {**static_types, **llm_types}
            merged_security = security_findings + llm_security
        else:
            # Static-only refinement
            refined_code = self._apply_static_renames(func.original_code, static_renames)
            suggested_name = self._suggest_function_name(func) if is_generic else func.name
            annotations = []
            merged_renames = static_renames
            merged_types = static_types
            merged_security = security_findings
            models = ["static_analysis"]
            confidence = 0.5

        # Quality score
        quality = self._calculate_quality(
            func.original_code, refined_code, merged_renames, merged_security
        )

        return RefinedFunction(
            function_id=func.function_id,
            original_name=func.name,
            suggested_name=suggested_name,
            refined_code=refined_code,
            annotations=annotations,
            type_inferences=merged_types,
            variable_renames=merged_renames,
            security_findings=merged_security,
            quality_score=quality,
            confidence=confidence,
            model_name=", ".join(models),
        )

    # -- LLM integration --

    async def _llm_refine(
        self,
        func: DecompiledFunction,
        level: RefinementLevel,
    ) -> Optional[Dict[str, Any]]:
        """调用Multi-LLM进行代码优化。"""
        lang = func.language.value
        prompt_template = REFINE_PROMPTS.get(level, REFINE_PROMPTS[RefinementLevel.STANDARD])
        prompt = prompt_template.format(
            lang=lang,
            code=func.original_code[:6000],
        )

        tc_result = await self._orchestrator.triplecheck(
            prompt=prompt,
            task_type="decompilation_refinement",
        )

        # Parse LLM output
        best = max(tc_result.model_results, key=lambda r: r.confidence)
        output = " ".join(str(f) for f in best.findings) if best.findings else ""

        result: Dict[str, Any] = {
            "models": [r.model_name for r in tc_result.model_results],
            "confidence": tc_result.cross_validation.agreement_rate,
        }

        # Extract function name
        name_match = re.search(r"FUNCTION_NAME:\s*(.+)", output)
        if name_match:
            result["function_name"] = name_match.group(1).strip()

        # Extract code block
        code_match = re.search(r"```\w*\n(.*?)```", output, re.DOTALL)
        if code_match:
            result["code"] = code_match.group(1).strip()

        # Extract security findings
        findings = []
        for match in re.finditer(
            r"\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\s*(CWE-\d+):\s*(.+?)(?:\n|$)",
            output,
        ):
            findings.append(
                {
                    "severity": match.group(1).lower(),
                    "cwe": match.group(2),
                    "description": match.group(3).strip(),
                }
            )
        if findings:
            result["security_findings"] = findings

        # Extract variable renames
        renames = {}
        for match in re.finditer(r"(\w+)\s*->\s*(\w+)\s*:", output):
            old, new = match.group(1), match.group(2)
            if old != new:
                renames[old] = new
        if renames:
            result["variable_renames"] = renames

        return (
            result
            if any(k in result for k in ("code", "function_name", "security_findings"))
            else None
        )

    # -- static analysis helpers --

    @staticmethod
    def _is_generic_name(name: str) -> bool:
        """判断函数名是否是通用/混淆名称。"""
        return any(p.match(name) for p in GENERIC_FUNC_PATTERNS)

    @staticmethod
    def _suggest_variable_renames(code: str) -> Dict[str, str]:
        """基于启发式建议变量重命名。"""
        renames: Dict[str, str] = {}
        # Find all identifiers
        identifiers = set(re.findall(r"\b([a-zA-Z_]\w*)\b", code))

        for ident in identifiers:
            if any(p.match(ident) for p in GENERIC_VAR_PATTERNS):
                # Try to infer from context
                suggested = _infer_name_from_context(ident, code)
                if suggested and suggested != ident:
                    renames[ident] = suggested

        return renames

    @staticmethod
    def _infer_types(code: str) -> Dict[str, str]:
        """基于变量名和使用模式推断类型。"""
        types: Dict[str, str] = {}
        identifiers = set(re.findall(r"\b([a-zA-Z_]\w*)\b", code))

        for ident in identifiers:
            lower = ident.lower()
            for hint_key, hint_type in TYPE_HINTS.items():
                if hint_key in lower:
                    types[ident] = hint_type
                    break

        return types

    @staticmethod
    def _detect_security_issues(code: str) -> List[Dict[str, str]]:
        """检测反编译代码中的安全问题。"""
        findings: List[Dict[str, str]] = []
        seen_apis: set = set()

        for api, info in SECURITY_APIS.items():
            pattern = rf"\b{re.escape(api)}\s*\("
            if re.search(pattern, code) and api not in seen_apis:
                seen_apis.add(api)
                findings.append(
                    {
                        "type": "dangerous_api",
                        "api": api,
                        "risk": info["risk"],
                        "cwe": info["cwe"],
                        "suggestion": info["suggestion"],
                    }
                )

        # Hardcoded strings that look like secrets
        secret_patterns = [
            (r'["\']([a-zA-Z0-9+/]{20,}={0,2})["\']', "base64_string"),
            (r'["\']([0-9a-fA-F]{32,})["\']', "hex_string"),
            (r"(?i)(password|passwd|secret|token|api_key)\s*=\s*[\"']", "hardcoded_secret"),
        ]
        for pattern, finding_type in secret_patterns:
            if re.search(pattern, code):
                findings.append(
                    {
                        "type": finding_type,
                        "risk": "high",
                        "cwe": "CWE-798",
                        "suggestion": "Use secure credential storage",
                    }
                )

        return findings

    @staticmethod
    def _apply_static_renames(code: str, renames: Dict[str, str]) -> str:
        """应用静态变量重命名。"""
        result = code
        # Sort by length (longest first) to avoid partial replacements
        for old, new in sorted(renames.items(), key=lambda x: len(x[0]), reverse=True):
            result = re.sub(rf"\b{re.escape(old)}\b", new, result)
        return result

    @staticmethod
    def _suggest_function_name(func: DecompiledFunction) -> str:
        """根据函数内容推测函数名。"""
        code_lower = func.original_code.lower()

        # Check for common patterns
        name_hints = [
            ("malloc", "allocate_"),
            ("free", "deallocate_"),
            ("strcmp", "compare_"),
            ("strcpy", "copy_"),
            ("printf", "print_"),
            ("fopen", "open_file_"),
            ("socket", "network_"),
            ("connect", "connect_"),
            ("send", "send_data_"),
            ("recv", "receive_data_"),
            ("encrypt", "encrypt_"),
            ("decrypt", "decrypt_"),
            ("hash", "compute_hash_"),
            ("auth", "authenticate_"),
            ("login", "login_"),
            ("init", "initialize_"),
            ("parse", "parse_"),
            ("read", "read_"),
            ("write", "write_"),
        ]

        for keyword, prefix in name_hints:
            if keyword in code_lower:
                addr = f"{func.address:x}" if func.address else "unknown"
                return f"{prefix}{addr}"

        return func.name

    @staticmethod
    def _calculate_quality(
        original: str,
        refined: str,
        renames: Dict[str, str],
        security: List[Dict[str, str]],
    ) -> float:
        """计算代码优化质量评分 (0-1)。"""
        score = 0.5  # Base score

        # Variable renaming improvement
        if renames:
            rename_score = min(len(renames) * 0.05, 0.2)
            score += rename_score

        # Code length difference (refined should be similar or slightly longer)
        if refined != original:
            score += 0.1

        # Comment addition
        comment_count = len(re.findall(r"//|/\*|\*/|#", refined))
        orig_comments = len(re.findall(r"//|/\*|\*/|#", original))
        if comment_count > orig_comments:
            score += 0.1

        # Security findings detected
        if security:
            score += min(len(security) * 0.02, 0.1)

        return min(score, 1.0)

    # -- stats --

    def get_stats(self) -> Dict[str, Any]:
        return {
            "supported_backends": [b.value for b in DecompilerBackend],
            "supported_languages": [l.value for l in SourceLanguage],
            "refinement_levels": [r.value for r in RefinementLevel],
            "security_apis_tracked": len(SECURITY_APIS),
            "type_hints": len(TYPE_HINTS),
            "has_orchestrator": self._orchestrator is not None,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _infer_name_from_context(var_name: str, code: str) -> Optional[str]:
    """根据代码上下文推测变量含义。"""
    # Find usage context around the variable
    patterns = [
        (rf"{re.escape(var_name)}\s*=\s*malloc\s*\(", "buffer"),
        (rf"{re.escape(var_name)}\s*=\s*fopen\s*\(", "file_handle"),
        (rf"{re.escape(var_name)}\s*=\s*socket\s*\(", "sock_fd"),
        (rf"{re.escape(var_name)}\s*=\s*strlen\s*\(", "str_length"),
        (rf"fwrite\s*\([^,]*{re.escape(var_name)}", "output_data"),
        (rf"fread\s*\([^,]*{re.escape(var_name)}", "input_data"),
        (rf"send\s*\([^,]*,\s*{re.escape(var_name)}", "send_buffer"),
        (rf"recv\s*\([^,]*,\s*{re.escape(var_name)}", "recv_buffer"),
        (rf"strcmp\s*\({re.escape(var_name)}", "compare_str"),
        (rf"if\s*\(\s*{re.escape(var_name)}\s*[<>=!]", "condition_var"),
        (rf"for\s*\([^;]*{re.escape(var_name)}\s*=", "loop_counter"),
        (rf"while\s*\(\s*{re.escape(var_name)}", "loop_guard"),
    ]

    for pattern, suggested in patterns:
        if re.search(pattern, code):
            return suggested

    return None
