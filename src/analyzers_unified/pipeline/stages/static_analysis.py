"""
StaticAnalysisStage - Radare2 静态分析
========================================

Stage 2: 使用 Radare2 对每个二进制文件执行静态分析。
复用 adapters/radare2/adapter.py 的 Radare2Adapter。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from ..context import FunctionInfo, PipelineContext, TargetType, VulnerabilityInfo
from .base import BasePipelineStage


# 可选依赖 — R2Pool connection pooling (2341x reuse speedup)
try:
    from src.analyzers_unified.adapters.radare2.pool import get_pooled_r2

    HAS_R2PIPE = True
except ImportError:
    get_pooled_r2 = None
    HAS_R2PIPE = False

# 高价值函数关键词
CRYPTO_KEYWORDS = {
    "encrypt",
    "decrypt",
    "aes",
    "rsa",
    "des",
    "sign",
    "verify",
    "cipher",
    "hash",
    "hmac",
    "md5",
    "sha",
    "ssl",
    "tls",
    "handshake",
    "key",
    "seal",
    "unseal",
    "pack",
    "unpack",
}
NETWORK_KEYWORDS = {
    "send",
    "recv",
    "connect",
    "socket",
    "http",
    "url",
    "dns",
    "bind",
    "listen",
    "accept",
}
DANGEROUS_FUNCTIONS = {
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "scanf",
    "vsprintf",
    "system",
    "popen",
    "exec",
    "execve",
    "execvp",
    "printf",
    "fprintf",
    "syslog",
    "malloc",
    "free",
    "realloc",
}
JNI_PATTERN = re.compile(r"^Java_[\w_]+$")


class StaticAnalysisStage(BasePipelineStage):
    name = "static_analysis"
    description = "Static analysis using Radare2"
    required = True

    async def execute(self, context: PipelineContext) -> PipelineContext:
        if not context.binary_files:
            self.logger.warning("No binary files to analyze")
            return context

        if not HAS_R2PIPE:
            self.logger.warning("r2pipe not available, using fallback analysis")
            return await self._fallback_analysis(context)

        for binary_path in context.binary_files:
            self.logger.info(f"Analyzing: {binary_path}")
            try:
                await self._analyze_binary(context, binary_path)
            except Exception as e:
                self.logger.error(f"Failed to analyze {binary_path}: {e}")

        return context

    async def _analyze_binary(self, context: PipelineContext, binary_path: str) -> None:
        """使用 r2pipe 分析单个二进制文件。"""
        with get_pooled_r2(binary_path) as r2:
            # 提取函数列表
            funcs_json = r2.cmdj("aflj") or []
            for func in funcs_json:
                name = func.get("name", "")
                addr = func.get("offset", 0)
                size = func.get("size", 0)

                tags = self._tag_function(name)
                fi = FunctionInfo(
                    name=name,
                    address=addr,
                    size=size,
                    tags=tags,
                    is_imported=name.startswith("sym.imp."),
                    is_exported=name.startswith("sym.") and not name.startswith("sym.imp."),
                )
                context.functions.append(fi)

            # 提取字符串
            strings_json = r2.cmdj("izj") or []
            for s in strings_json:
                val = s.get("string", "")
                if len(val) >= 4:
                    context.strings.append(val)

            # 提取导入
            imports_json = r2.cmdj("iij") or []
            for imp in imports_json:
                imp_name = imp.get("name", "")
                if imp_name:
                    context.imports.append(imp_name)

            # 提取导出
            exports_json = r2.cmdj("iEj") or []
            for exp in exports_json:
                exp_name = exp.get("name", "")
                if exp_name:
                    context.exports.append(exp_name)

            # 提取段信息
            sections_json = r2.cmdj("iSj") or []
            for sec in sections_json:
                context.sections.append(
                    {
                        "name": sec.get("name", ""),
                        "size": sec.get("size", 0),
                        "vsize": sec.get("vsize", 0),
                        "paddr": sec.get("paddr", 0),
                        "vaddr": sec.get("vaddr", 0),
                        "perm": sec.get("perm", ""),
                    }
                )

            # 安全特性检查
            info_json = r2.cmdj("ij") or {}
            bin_info = info_json.get("bin", {})
            context.security_features = {
                "canary": bin_info.get("canary", False),
                "nx": bin_info.get("nx", False),
                "pic": bin_info.get("pic", False),
                "relro": bin_info.get("relro", "none") != "none",
                "stripped": bin_info.get("stripped", False),
            }

            # 检测危险函数使用
            self._detect_vulnerabilities(context, binary_path)

    def _tag_function(self, name: str) -> Set[str]:
        """为函数打标签。"""
        tags: Set[str] = set()
        name_lower = name.lower()

        if any(kw in name_lower for kw in CRYPTO_KEYWORDS):
            tags.add("crypto")
        if any(kw in name_lower for kw in NETWORK_KEYWORDS):
            tags.add("network")
        if JNI_PATTERN.match(name):
            tags.add("jni")
        if any(kw in name_lower for kw in ("protocol", "mmtls", "mmpack", "tlv")):
            tags.add("protocol")
        if any(kw in name_lower for kw in ("auth", "login", "token", "session")):
            tags.add("auth")
        if any(kw in name_lower for kw in ("pay", "wallet", "transaction", "order")):
            tags.add("payment")

        return tags

    def _detect_vulnerabilities(self, context: PipelineContext, binary_path: str) -> None:
        """基于导入/函数名检测潜在漏洞。"""
        dangerous_imports = set(context.imports) & DANGEROUS_FUNCTIONS
        for func_name in dangerous_imports:
            vuln = VulnerabilityInfo(
                vuln_id=f"STATIC-{func_name.upper()}-001",
                title=f"Dangerous function usage: {func_name}",
                severity="MEDIUM",
                description=f"Binary imports dangerous function '{func_name}'",
                location=binary_path,
                stage_source="static_analysis",
                confidence=0.6,
            )
            if func_name in ("strcpy", "strcat", "sprintf", "gets"):
                vuln.cwe_id = "CWE-120"
                vuln.severity = "HIGH"
            elif func_name in ("system", "popen", "exec"):
                vuln.cwe_id = "CWE-78"
                vuln.severity = "HIGH"
            elif func_name in ("printf", "fprintf"):
                vuln.cwe_id = "CWE-134"
            context.add_vulnerability(vuln)

        # NX 未启用
        if not context.security_features.get("nx", True):
            context.add_vulnerability(
                VulnerabilityInfo(
                    vuln_id="STATIC-NX-001",
                    title="Executable stack (NX disabled)",
                    severity="MEDIUM",
                    cwe_id="CWE-119",
                    location=binary_path,
                    stage_source="static_analysis",
                    confidence=0.9,
                )
            )

        # Stack canary 未启用
        if not context.security_features.get("canary", True):
            context.add_vulnerability(
                VulnerabilityInfo(
                    vuln_id="STATIC-CANARY-001",
                    title="Stack canary not enabled",
                    severity="MEDIUM",
                    cwe_id="CWE-121",
                    location=binary_path,
                    stage_source="static_analysis",
                    confidence=0.9,
                )
            )

    async def _fallback_analysis(self, context: PipelineContext) -> PipelineContext:
        """不使用 r2pipe 的降级分析。"""
        import subprocess

        for binary_path in context.binary_files:
            try:
                result = subprocess.run(
                    ["strings", binary_path],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if result.returncode == 0:
                    for line in result.stdout.splitlines():
                        if len(line) >= 4:
                            context.strings.append(line)
            except (subprocess.SubprocessError, FileNotFoundError):
                pass

        return context

    def _get_result_summary(self, context: PipelineContext) -> str:
        high_value = len(context.get_high_value_targets())
        return (
            f"Functions: {len(context.functions)}, "
            f"Strings: {len(context.strings)}, "
            f"High-value targets: {high_value}, "
            f"Vulns: {len(context.vulnerabilities)}"
        )
