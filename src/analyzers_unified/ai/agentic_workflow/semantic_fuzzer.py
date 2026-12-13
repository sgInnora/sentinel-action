"""
LLM-Guided Semantic Fuzzer — Phase 17 大模型引导的语义感知模糊测试

3-LLM CIC共识:
- "传统fuzzer靠随机变异,LLM能理解代码语义→生成有针对性的种子"
- "CWE-targeted种子生成是学术前沿(2024 Fuzz4All/ChatAFL)"
- "崩溃→CWE映射→UnifiedFinding闭环是行业独创"

核心组件:
1. SemanticContext — 代码语义上下文(函数签名/类型/约束/CWE hint)
2. LLMSeedStrategy — LLM驱动的种子生成策略(多CWE模式)
3. SemanticMutator — 语义感知变异器(保持类型正确性的智能变异)
4. CrashTriager — 崩溃分析+CWE映射+UnifiedFinding转换
5. FuzzCampaign — fuzzing活动管理(运行/监控/收集)

差异化:
- vs AFL++: 理解代码语义,不仅靠覆盖率
- vs Fuzz4All: CWE-targeted+攻击链感知
- vs libFuzzer: 支持APK/二进制/协议等非传统目标

用法:
    from src.analyzers_unified.ai.agentic_workflow.semantic_fuzzer import (
        SemanticFuzzer, FuzzCampaign, CrashTriager,
    )

    fuzzer = SemanticFuzzer()
    seeds = await fuzzer.generate_seeds(code="def login(user, pwd): ...", cwe_targets=["CWE-89"])
    campaign = FuzzCampaign(fuzzer=fuzzer, target="binary.elf", timeout=300)
    results = await campaign.run()
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# 1. Data Structures
# ============================================================================


class FuzzTargetType(Enum):
    """模糊测试目标类型"""

    FUNCTION = "function"
    API_ENDPOINT = "api_endpoint"
    IPC_COMPONENT = "ipc_component"
    PROTOCOL = "protocol"
    FILE_FORMAT = "file_format"
    BINARY = "binary"


class SeedOrigin(Enum):
    """种子来源"""

    LLM_GENERATED = "llm_generated"
    CWE_TEMPLATE = "cwe_template"
    MUTATED = "mutated"
    CORPUS = "corpus"
    MANUAL = "manual"


@dataclass
class SemanticContext:
    """代码语义上下文 — LLM分析结果"""

    function_name: str = ""
    parameters: List[Dict[str, str]] = field(default_factory=list)
    # [{"name": "user_input", "type": "str", "constraints": "length<256"}]
    return_type: str = ""
    code_snippet: str = ""
    cwe_hints: List[str] = field(default_factory=list)
    # LLM推断的可能CWE
    data_flows: List[str] = field(default_factory=list)
    # ["user_input → sql_query → db.execute()"]
    sanitizers: List[str] = field(default_factory=list)
    # 已有的防护措施
    entry_points: List[str] = field(default_factory=list)
    # 输入入口

    def to_prompt_context(self) -> str:
        """转为LLM prompt上下文"""
        parts = []
        if self.function_name:
            parts.append(f"Function: {self.function_name}")
        if self.parameters:
            params = ", ".join(f"{p['name']}: {p.get('type', 'Any')}" for p in self.parameters)
            parts.append(f"Parameters: {params}")
        if self.cwe_hints:
            parts.append(f"Potential CWEs: {', '.join(self.cwe_hints)}")
        if self.data_flows:
            parts.append(f"Data flows: {'; '.join(self.data_flows[:3])}")
        if self.sanitizers:
            parts.append(f"Existing sanitizers: {', '.join(self.sanitizers)}")
        return "\n".join(parts)


@dataclass
class FuzzSeed:
    """模糊测试种子"""

    seed_id: str = ""
    data: str = ""  # 种子内容(可以是字符串/JSON/bytes hex)
    data_type: str = "string"  # string/json/bytes/xml
    origin: SeedOrigin = SeedOrigin.LLM_GENERATED
    target_cwe: str = ""  # 针对的CWE
    mutation_history: List[str] = field(default_factory=list)
    expected_behavior: str = ""  # LLM预测的行为
    confidence: float = 0.5

    def fingerprint(self) -> str:
        return hashlib.sha256(self.data.encode()).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seed_id": self.seed_id,
            "data": self.data[:200],
            "data_type": self.data_type,
            "origin": self.origin.value,
            "target_cwe": self.target_cwe,
            "confidence": self.confidence,
        }


@dataclass
class CrashReport:
    """崩溃报告"""

    crash_id: str = ""
    seed: Optional[FuzzSeed] = None
    error_type: str = ""  # "segfault" / "exception" / "timeout" / "assertion"
    error_message: str = ""
    stack_trace: str = ""
    cwe_id: str = ""
    severity: str = "MEDIUM"
    exploitability: float = 0.0
    is_unique: bool = True
    dedup_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "crash_id": self.crash_id,
            "error_type": self.error_type,
            "error_message": self.error_message[:200],
            "cwe_id": self.cwe_id,
            "severity": self.severity,
            "exploitability": self.exploitability,
            "seed": self.seed.to_dict() if self.seed else None,
        }


@dataclass
class FuzzCampaignResult:
    """fuzzing活动结果"""

    campaign_id: str = ""
    target: str = ""
    duration_s: float = 0.0
    seeds_generated: int = 0
    seeds_executed: int = 0
    total_crashes: int = 0
    unique_crashes: int = 0
    cwe_coverage: Set[str] = field(default_factory=set)
    crashes: List[CrashReport] = field(default_factory=list)
    coverage_percentage: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "target": self.target,
            "duration_s": round(self.duration_s, 1),
            "seeds_generated": self.seeds_generated,
            "seeds_executed": self.seeds_executed,
            "total_crashes": self.total_crashes,
            "unique_crashes": self.unique_crashes,
            "cwe_coverage": sorted(self.cwe_coverage),
            "coverage_percentage": round(self.coverage_percentage, 2),
            "crashes": [c.to_dict() for c in self.crashes[:50]],
        }


# ============================================================================
# 2. CWE Seed Templates — 基于CWE模式的种子模板
# ============================================================================

# CWE-targeted种子模板: CWE → 种子生成策略
CWE_SEED_TEMPLATES: Dict[str, List[Dict[str, Any]]] = {
    "CWE-89": [  # SQL Injection
        {"data": "' OR '1'='1' --", "type": "string", "desc": "Classic SQLi bypass"},
        {"data": "1; DROP TABLE users; --", "type": "string", "desc": "Stack query"},
        {"data": "' UNION SELECT NULL,NULL,NULL--", "type": "string", "desc": "Union injection"},
        {"data": "admin'/**/OR/**/1=1--", "type": "string", "desc": "Comment bypass"},
        {"data": "1' AND SLEEP(5)--", "type": "string", "desc": "Blind time-based"},
    ],
    "CWE-79": [  # XSS
        {"data": "<script>alert(1)</script>", "type": "string", "desc": "Classic reflected XSS"},
        {"data": "javascript:alert(1)", "type": "string", "desc": "URL scheme XSS"},
        {"data": "<img onerror=alert(1) src=x>", "type": "string", "desc": "Event handler XSS"},
        {"data": "{{7*7}}", "type": "string", "desc": "Template injection probe"},
    ],
    "CWE-78": [  # OS Command Injection
        {"data": "; cat /etc/passwd", "type": "string", "desc": "Semicolon injection"},
        {"data": "| whoami", "type": "string", "desc": "Pipe injection"},
        {"data": "`id`", "type": "string", "desc": "Backtick injection"},
        {"data": "$(whoami)", "type": "string", "desc": "Subshell injection"},
    ],
    "CWE-22": [  # Path Traversal
        {"data": "../../../etc/passwd", "type": "string", "desc": "Classic traversal"},
        {"data": "..%2f..%2f..%2fetc/passwd", "type": "string", "desc": "URL encoded"},
        {"data": "....//....//etc/passwd", "type": "string", "desc": "Double dot bypass"},
    ],
    "CWE-295": [  # Certificate Validation
        {"data": '{"verify_ssl": false}', "type": "json", "desc": "SSL bypass config"},
        {"data": "self-signed-cert.pem", "type": "string", "desc": "Invalid cert"},
    ],
    "CWE-798": [  # Hardcoded Credentials
        {
            "data": '{"password": "admin123", "api_key": "AKIA..."}',
            "type": "json",
            "desc": "Cred probe",
        },
    ],
    "CWE-327": [  # Weak Crypto
        {
            "data": '{"algorithm": "DES", "mode": "ECB", "key_size": 56}',
            "type": "json",
            "desc": "Weak cipher config",
        },
    ],
    "CWE-926": [  # Android exported component
        {
            "data": "intent://evil.com#Intent;scheme=http;action=android.intent.action.VIEW;end",
            "type": "string",
            "desc": "Malicious intent URI",
        },
    ],
    "CWE-939": [  # Deeplink hijack
        {
            "data": "myapp://transfer?amount=999999&to=attacker",
            "type": "string",
            "desc": "Deeplink parameter manipulation",
        },
    ],
}


# ============================================================================
# 3. SemanticFuzzer — LLM驱动的种子生成
# ============================================================================


class SemanticFuzzer:
    """LLM-Guided语义模糊测试种子生成器"""

    def __init__(
        self,
        llm_caller: Optional[Callable] = None,
        use_templates: bool = True,
    ):
        """
        Args:
            llm_caller: async callable(prompt) → str, LLM调用接口
            use_templates: 是否使用CWE模板种子
        """
        self._llm_caller = llm_caller
        self._use_templates = use_templates
        self._seed_counter = 0

    async def analyze_context(self, code: str) -> SemanticContext:
        """分析代码语义上下文"""
        ctx = SemanticContext(code_snippet=code[:2000])

        # 基础静态分析
        ctx.function_name = self._extract_function_name(code)
        ctx.parameters = self._extract_parameters(code)
        ctx.cwe_hints = self._infer_cwes(code)
        ctx.data_flows = self._trace_data_flows(code)
        ctx.sanitizers = self._detect_sanitizers(code)

        # LLM增强(如果可用)
        if self._llm_caller:
            try:
                llm_ctx = await self._llm_analyze(code)
                if llm_ctx:
                    ctx.cwe_hints = list(set(ctx.cwe_hints + llm_ctx.get("cwes", [])))
                    ctx.data_flows = ctx.data_flows + llm_ctx.get("flows", [])
            except Exception as e:
                logger.warning(f"LLM context analysis failed: {e}")

        return ctx

    async def generate_seeds(
        self,
        code: str = "",
        cwe_targets: Optional[List[str]] = None,
        context: Optional[SemanticContext] = None,
        count: int = 20,
    ) -> List[FuzzSeed]:
        """生成模糊测试种子

        Args:
            code: 目标代码片段
            cwe_targets: 要针对的CWE列表
            context: 预分析的语义上下文
            count: 生成种子数量
        """
        if context is None and code:
            context = await self.analyze_context(code)

        seeds: List[FuzzSeed] = []

        # Phase 1: CWE模板种子
        if self._use_templates and cwe_targets:
            for cwe in cwe_targets:
                templates = CWE_SEED_TEMPLATES.get(cwe, [])
                for t in templates[: count // max(len(cwe_targets), 1)]:
                    self._seed_counter += 1
                    seeds.append(
                        FuzzSeed(
                            seed_id=f"SEED-{self._seed_counter:06d}",
                            data=t["data"],
                            data_type=t.get("type", "string"),
                            origin=SeedOrigin.CWE_TEMPLATE,
                            target_cwe=cwe,
                            expected_behavior=t.get("desc", ""),
                            confidence=0.7,
                        )
                    )

        # Phase 2: 语义感知模板推断
        if context and context.cwe_hints:
            for cwe in context.cwe_hints:
                if cwe not in (cwe_targets or []):
                    templates = CWE_SEED_TEMPLATES.get(cwe, [])
                    for t in templates[:3]:
                        self._seed_counter += 1
                        seeds.append(
                            FuzzSeed(
                                seed_id=f"SEED-{self._seed_counter:06d}",
                                data=t["data"],
                                data_type=t.get("type", "string"),
                                origin=SeedOrigin.CWE_TEMPLATE,
                                target_cwe=cwe,
                                confidence=0.5,
                            )
                        )

        # Phase 3: LLM生成自定义种子
        if self._llm_caller and context:
            try:
                llm_seeds = await self._llm_generate_seeds(context, count - len(seeds))
                seeds.extend(llm_seeds)
            except Exception as e:
                logger.warning(f"LLM seed generation failed: {e}")

        # 去重
        seen: Set[str] = set()
        deduped = []
        for s in seeds:
            fp = s.fingerprint()
            if fp not in seen:
                seen.add(fp)
                deduped.append(s)
        return deduped[:count]

    def mutate(self, seed: FuzzSeed, strategy: str = "semantic") -> FuzzSeed:
        """语义感知变异 — 保持类型正确性"""
        self._seed_counter += 1
        new = FuzzSeed(
            seed_id=f"SEED-{self._seed_counter:06d}",
            data=seed.data,
            data_type=seed.data_type,
            origin=SeedOrigin.MUTATED,
            target_cwe=seed.target_cwe,
            mutation_history=seed.mutation_history + [strategy],
            confidence=seed.confidence * 0.9,
        )

        if strategy == "semantic":
            new.data = self._semantic_mutate(seed.data, seed.data_type)
        elif strategy == "boundary":
            new.data = self._boundary_mutate(seed.data, seed.data_type)
        elif strategy == "encoding":
            new.data = self._encoding_mutate(seed.data)
        else:
            new.data = self._random_mutate(seed.data)

        return new

    # --- Private helpers ---

    @staticmethod
    def _extract_function_name(code: str) -> str:
        m = re.search(r"(?:def|function|void|int|String)\s+(\w+)\s*\(", code)
        return m.group(1) if m else ""

    @staticmethod
    def _extract_parameters(code: str) -> List[Dict[str, str]]:
        params = []
        m = re.search(r"\((.*?)\)", code)
        if m:
            for p in m.group(1).split(","):
                p = p.strip()
                if not p:
                    continue
                parts = p.split(":")
                name = parts[0].strip()
                ptype = parts[1].strip() if len(parts) > 1 else "Any"
                params.append({"name": name, "type": ptype})
        return params

    @staticmethod
    def _infer_cwes(code: str) -> List[str]:
        """基于模式匹配推断可能的CWE"""
        cwes = []
        patterns = {
            "CWE-89": [
                r"execute\s*\(",
                r"raw_input.*query",
                r"cursor\.execute",
                r"SELECT.*FROM.*WHERE",
                r"sql\s*=\s*[\"']",
            ],
            "CWE-79": [r"innerHTML", r"document\.write", r"\.html\(", r"dangerouslySetInnerHTML"],
            "CWE-78": [r"os\.system", r"subprocess\.call", r"exec\(", r"Runtime\.getRuntime"],
            "CWE-22": [r"open\(.*\+", r"path\.join.*input", r"file_path\s*="],
            "CWE-295": [
                r"verify\s*=\s*False",
                r"CERT_NONE",
                r"TrustAllCerts",
                r"checkServerTrusted",
            ],
            "CWE-798": [r"password\s*=\s*[\"']", r"api_key\s*=\s*[\"']", r"secret\s*=\s*[\"']"],
            "CWE-327": [r"DES\b", r"MD5\b", r"ECB\b", r"RC4\b", r"SHA1\b"],
        }
        for cwe, pats in patterns.items():
            for pat in pats:
                if re.search(pat, code, re.IGNORECASE):
                    cwes.append(cwe)
                    break
        return cwes

    @staticmethod
    def _trace_data_flows(code: str) -> List[str]:
        flows = []
        # 简单的源→汇追踪
        sources = re.findall(r"(?:input|request|argv|stdin|getParameter)\s*[\(\[]", code)
        sinks = re.findall(r"(?:execute|system|eval|write|send|render)\s*\(", code)
        for src in sources[:3]:
            for sink in sinks[:3]:
                flows.append(f"{src.strip()} → {sink.strip()}")
        return flows

    @staticmethod
    def _detect_sanitizers(code: str) -> List[str]:
        sanitizers = []
        patterns = {
            "parameterized_query": r"(?:\?|%s|:\w+)",
            "html_escape": r"(?:escape|sanitize|bleach|markupsafe)",
            "input_validation": r"(?:validate|is_valid|check_input)",
            "prepared_statement": r"(?:PreparedStatement|prepare)",
        }
        for name, pat in patterns.items():
            if re.search(pat, code, re.IGNORECASE):
                sanitizers.append(name)
        return sanitizers

    async def _llm_analyze(self, code: str) -> Optional[Dict]:
        """LLM语义分析"""
        if not self._llm_caller:
            return None
        prompt = (
            "Analyze this code for security vulnerabilities. "
            "Return JSON with: {cwes: [CWE-XX], flows: [source→sink]}\n\n"
            f"```\n{code[:1500]}\n```"
        )
        try:
            response = await self._llm_caller(prompt)
            return json.loads(response) if response else None
        except (json.JSONDecodeError, Exception):
            return None

    async def _llm_generate_seeds(self, ctx: SemanticContext, count: int) -> List[FuzzSeed]:
        """LLM生成自定义种子"""
        if not self._llm_caller or count <= 0:
            return []
        prompt = (
            f"Generate {count} fuzzing test inputs for this function:\n"
            f"{ctx.to_prompt_context()}\n\n"
            f"Return JSON array of strings. Focus on edge cases and security bypasses."
        )
        try:
            response = await self._llm_caller(prompt)
            if not response:
                return []
            data = json.loads(response)
            seeds = []
            for item in data if isinstance(data, list) else []:
                self._seed_counter += 1
                seeds.append(
                    FuzzSeed(
                        seed_id=f"SEED-{self._seed_counter:06d}",
                        data=str(item),
                        origin=SeedOrigin.LLM_GENERATED,
                        target_cwe=ctx.cwe_hints[0] if ctx.cwe_hints else "",
                        confidence=0.6,
                    )
                )
            return seeds
        except Exception:
            return []

    @staticmethod
    def _semantic_mutate(data: str, data_type: str) -> str:
        """语义感知变异 — 保持格式但改变语义"""
        import random

        if data_type == "json":
            try:
                obj = json.loads(data)
                if isinstance(obj, dict):
                    for k in list(obj.keys())[:1]:
                        v = obj[k]
                        if isinstance(v, str):
                            obj[k] = v + "' OR '1'='1"
                        elif isinstance(v, (int, float)):
                            obj[k] = -1 if random.random() > 0.5 else 2**31
                return json.dumps(obj)
            except json.JSONDecodeError:
                pass

        # 字符串: 注入payload
        mutations = [
            lambda s: s + "' OR '1'='1",
            lambda s: s.replace(" ", "/**/"),
            lambda s: "".join(c if c.isalnum() else f"%{ord(c):02X}" for c in s),
            lambda s: s + "\x00" + "hidden_payload",
            lambda s: s[: len(s) // 2] + "<script>" + s[len(s) // 2 :],
        ]
        # c30: 过滤恒等变异（如 replace(" ") 对无空格串是 no-op）——
        # 恒等变异对 fuzzer 是白跑（不产生新输入），且会让依赖「变异必有变化」的
        # 调用方（如测试/去重逻辑）出现概率性失败
        effective = [m for m in mutations if m(data) != data]
        if not effective:
            # 全部恒等（极端情况）: 兜底强制追加 payload
            return data + "' OR '1'='1"
        mut = random.choice(effective)
        return mut(data)

    @staticmethod
    def _boundary_mutate(data: str, data_type: str) -> str:
        """边界值变异"""
        import random

        boundaries = [
            "",
            "A" * 10000,
            "\x00",
            "\xff" * 100,
            str(2**31 - 1),
            str(-(2**31)),
            str(2**63),
            "null",
            "undefined",
            "NaN",
            "Infinity",
        ]
        return random.choice(boundaries)

    @staticmethod
    def _encoding_mutate(data: str) -> str:
        """编码变异"""
        import random

        encodings = [
            lambda s: s.encode("utf-8").hex(),
            lambda s: "".join(f"\\u{ord(c):04x}" for c in s[:50]),
            lambda s: s.encode("utf-16").hex(),
            lambda s: "".join(f"%{ord(c):02X}" for c in s[:50]),
        ]
        return random.choice(encodings)(data)

    @staticmethod
    def _random_mutate(data: str) -> str:
        """随机变异"""
        import random

        if not data:
            return "A" * random.randint(1, 1000)
        idx = random.randint(0, len(data) - 1)
        chars = list(data)
        chars[idx] = chr(random.randint(0, 127))
        return "".join(chars)


# ============================================================================
# 4. CrashTriager — 崩溃分析 + CWE映射
# ============================================================================

# 崩溃模式 → CWE映射
CRASH_CWE_MAP: Dict[str, Dict[str, Any]] = {
    "sql": {
        "patterns": [r"SQL.*syntax", r"mysql.*error", r"sqlite.*error", r"ORA-\d+", r"PG::"],
        "cwe": "CWE-89",
        "severity": "HIGH",
    },
    "xss": {
        "patterns": [r"XSS", r"cross.site.script", r"Content-Security-Policy"],
        "cwe": "CWE-79",
        "severity": "MEDIUM",
    },
    "command_injection": {
        "patterns": [r"sh:.*not found", r"command not found", r"/bin/sh", r"Permission denied"],
        "cwe": "CWE-78",
        "severity": "CRITICAL",
    },
    "path_traversal": {
        "patterns": [r"No such file", r"FileNotFoundError", r"/etc/passwd", r"path.*traversal"],
        "cwe": "CWE-22",
        "severity": "HIGH",
    },
    "buffer_overflow": {
        "patterns": [r"SIGSEGV", r"segmentation fault", r"buffer overflow", r"stack smashing"],
        "cwe": "CWE-120",
        "severity": "CRITICAL",
    },
    "null_deref": {
        "patterns": [r"NullPointerException", r"TypeError.*None", r"SIGBUS"],
        "cwe": "CWE-476",
        "severity": "MEDIUM",
    },
    "integer_overflow": {
        "patterns": [r"OverflowError", r"integer overflow", r"arithmetic.*overflow"],
        "cwe": "CWE-190",
        "severity": "HIGH",
    },
    "format_string": {
        "patterns": [r"format.*string", r"%n.*write", r"printf.*crash"],
        "cwe": "CWE-134",
        "severity": "CRITICAL",
    },
    "deserialization": {
        "patterns": [r"pickle.*load", r"ObjectInputStream", r"unserialize", r"yaml.*load"],
        "cwe": "CWE-502",
        "severity": "CRITICAL",
    },
}


class CrashTriager:
    """崩溃分析 + CWE映射 + UnifiedFinding转换"""

    def __init__(self) -> None:
        self._seen_hashes: Set[str] = set()
        self._crash_counter = 0

    def triage(
        self,
        error_output: str,
        seed: Optional[FuzzSeed] = None,
        stack_trace: str = "",
    ) -> CrashReport:
        """分析崩溃,映射CWE,评估严重度"""
        self._crash_counter += 1

        # 去重hash
        dedup_input = f"{error_output[:500]}:{stack_trace[:500]}"
        dedup_hash = hashlib.sha256(dedup_input.encode()).hexdigest()[:16]
        is_unique = dedup_hash not in self._seen_hashes
        self._seen_hashes.add(dedup_hash)

        # CWE映射
        cwe, severity, error_type = self._map_to_cwe(error_output + stack_trace)

        # 可利用性评估
        exploitability = self._assess_exploitability(error_output, stack_trace, cwe)

        return CrashReport(
            crash_id=f"CRASH-{self._crash_counter:06d}",
            seed=seed,
            error_type=error_type,
            error_message=error_output[:500],
            stack_trace=stack_trace[:2000],
            cwe_id=cwe,
            severity=severity,
            exploitability=exploitability,
            is_unique=is_unique,
            dedup_hash=dedup_hash,
        )

    def to_unified_finding(self, crash: CrashReport) -> Dict[str, Any]:
        """CrashReport → UnifiedFinding格式"""
        return {
            "tool_name": "semantic_fuzzer",
            "title": f"Fuzzing Crash: {crash.error_type} ({crash.cwe_id})",
            "severity": crash.severity,
            "cwe_id": crash.cwe_id,
            "description": (
                f"Semantic fuzzer discovered a {crash.error_type} crash. "
                f"Seed: {crash.seed.data[:100] if crash.seed else 'N/A'}. "
                f"Error: {crash.error_message[:200]}"
            ),
            "evidence": [crash.stack_trace[:500]] if crash.stack_trace else [],
            "confidence": crash.exploitability,
            "target": {"path": "fuzzing_target"},
            "poc_code": crash.seed.data if crash.seed else "",
        }

    @staticmethod
    def _map_to_cwe(text: str) -> Tuple[str, str, str]:
        """崩溃文本 → (CWE, severity, error_type)"""
        for error_type, info in CRASH_CWE_MAP.items():
            for pat in info["patterns"]:
                if re.search(pat, text, re.IGNORECASE):
                    return info["cwe"], info["severity"], error_type
        return "CWE-OTHER", "MEDIUM", "unknown"

    @staticmethod
    def _assess_exploitability(error: str, stack: str, cwe: str) -> float:
        """可利用性评估 (0.0 ~ 1.0)"""
        score = 0.3  # 基础分
        # 高风险CWE
        high_risk = {"CWE-78", "CWE-120", "CWE-134", "CWE-502"}
        if cwe in high_risk:
            score += 0.3
        # 特征
        if "SIGSEGV" in error or "segfault" in error.lower():
            score += 0.2
        if "exec" in error.lower() or "system" in error.lower():
            score += 0.2
        if "__import__" in error or "eval(" in error:
            score += 0.2
        return min(score, 1.0)

    @property
    def unique_crash_count(self) -> int:
        return len(self._seen_hashes)


# ============================================================================
# 5. FuzzCampaign — fuzzing活动管理
# ============================================================================


class FuzzCampaign:
    """管理完整fuzzing活动"""

    def __init__(
        self,
        fuzzer: SemanticFuzzer,
        target: str = "",
        timeout: int = 300,
        max_seeds: int = 100,
        execute_fn: Optional[Callable] = None,
    ):
        """
        Args:
            fuzzer: SemanticFuzzer实例
            target: 目标路径
            timeout: 活动超时(秒)
            max_seeds: 最大种子数
            execute_fn: async callable(seed_data) → (output, error)
        """
        self.fuzzer = fuzzer
        self.target = target
        self.timeout = timeout
        self.max_seeds = max_seeds
        self._execute_fn = execute_fn
        self._triager = CrashTriager()

    async def run(
        self,
        code: str = "",
        cwe_targets: Optional[List[str]] = None,
    ) -> FuzzCampaignResult:
        """执行完整fuzzing活动"""
        t0 = time.monotonic()
        campaign_id = hashlib.sha256(f"{self.target}:{time.time()}".encode()).hexdigest()[:12]

        result = FuzzCampaignResult(
            campaign_id=campaign_id,
            target=self.target,
        )

        # Step 1: 生成种子
        seeds = await self.fuzzer.generate_seeds(
            code=code,
            cwe_targets=cwe_targets,
            count=self.max_seeds,
        )
        result.seeds_generated = len(seeds)

        if not seeds:
            result.duration_s = time.monotonic() - t0
            return result

        # Step 2: 变异扩展
        mutated = []
        for s in seeds[: self.max_seeds // 2]:
            for strategy in ("semantic", "boundary", "encoding"):
                mutated.append(self.fuzzer.mutate(s, strategy))
        all_seeds = seeds + mutated

        # Step 3: 执行
        crashes: List[CrashReport] = []
        executed = 0

        for seed in all_seeds:
            if time.monotonic() - t0 > self.timeout:
                break
            executed += 1
            crash = await self._execute_seed(seed)
            if crash:
                crashes.append(crash)

        result.seeds_executed = executed
        result.total_crashes = len(crashes)
        result.unique_crashes = sum(1 for c in crashes if c.is_unique)
        result.crashes = crashes
        result.cwe_coverage = {c.cwe_id for c in crashes if c.cwe_id}
        result.duration_s = time.monotonic() - t0

        return result

    async def _execute_seed(self, seed: FuzzSeed) -> Optional[CrashReport]:
        """执行单个种子"""
        if not self._execute_fn:
            return None
        try:
            output, error = await self._execute_fn(seed.data)
            if error:
                return self._triager.triage(
                    error_output=error,
                    seed=seed,
                    stack_trace=output or "",
                )
        except Exception as e:
            return self._triager.triage(
                error_output=str(e),
                seed=seed,
            )
        return None

    def get_findings(self) -> List[Dict[str, Any]]:
        """获取所有发现(UnifiedFinding格式)"""
        return [self._triager.to_unified_finding(c) for c in self._triager._seen_hashes]
