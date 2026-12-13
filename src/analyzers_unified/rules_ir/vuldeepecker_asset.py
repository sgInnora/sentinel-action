"""absorption #20: VulDeePecker+SySeVR 切片模式吸收 (B 口径)

VulDeePecker (直取) — 基于深度学习的漏洞检测
模式吸收: SyVC (Syntactically Vulnerable Code) 识别 + 代码切片 + gadget 匹配
消费方: detect_vulnerabilities() 供代码审计管线消费
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class SyVC:
    """Syntactically Vulnerable Code (语法级可疑代码)"""

    pattern_id: str  # 模式 ID
    category: str  # 漏洞类别 (API misuse / buffer / integer / crypto)
    regex: re.Pattern  # 语法匹配模式
    description: str
    cwe: str = ""
    slice_depth: int = 3  # 切片深度 (向前/向后追踪)


@dataclass
class CodeSlice:
    """代码切片 (围绕 SyVC 的上下文)"""

    syvc: SyVC
    line_number: int
    matched_text: str
    context_before: List[str]  # 前文 (数据流来源)
    context_after: List[str]  # 后文 (数据流去向)
    slice_score: float = 0.0  # 切片可疑度评分


@dataclass
class VulnerabilityCandidate:
    """漏洞候选 (切片+评分后)"""

    slice: CodeSlice
    confidence: float  # 0.0-1.0
    verdict: str  # "likely_vulnerable" | "needs_review" | "likely_benign"
    reasoning: str


# 内置 SyVC 模式集 (常见漏洞语法特征)
BUILTIN_SYVC_PATTERNS: List[SyVC] = [
    # API 误用类
    SyVC(
        pattern_id="SYVC-API-001",
        category="api_misuse",
        regex=re.compile(r"strcpy\s*\(|strcat\s*\(|sprintf\s*\(|gets\s*\("),
        description="Dangerous C string function (no bounds check)",
        cwe="CWE-120",
        slice_depth=4,
    ),
    SyVC(
        pattern_id="SYVC-API-002",
        category="api_misuse",
        regex=re.compile(r"memcpy\s*\(\s*[^,]+,\s*[^,]+,\s*(?:strlen|sizeof)\s*\("),
        description="memcpy with potentially wrong size",
        cwe="CWE-120",
    ),
    # 整数类
    SyVC(
        pattern_id="SYVC-INT-001",
        category="integer",
        regex=re.compile(r"\(int\)\s*\w+\s*[+\-]|\+\+\s*\w+\s*;.*malloc"),
        description="Integer overflow before allocation",
        cwe="CWE-190",
        slice_depth=5,
    ),
    SyVC(
        pattern_id="SYVC-INT-002",
        category="integer",
        regex=re.compile(r"int\s+\w+\s*=\s*atoi\s*\(|int\s+\w+\s*=\s*atoi\s*\("),
        description="atoi without range validation",
        cwe="CWE-20",
    ),
    # 加密类
    SyVC(
        pattern_id="SYVC-CRYPTO-001",
        category="crypto",
        regex=re.compile(
            r"DESKeySpec|Cipher\.getInstance\s*\(\s*[\"']DES|MessageDigest\.getInstance\s*\(\s*[\"']MD5"
        ),
        description="Weak cryptographic algorithm",
        cwe="CWE-327",
    ),
    SyVC(
        pattern_id="SYVC-CRYPTO-002",
        category="crypto",
        regex=re.compile(r"new\s+Random\s*\(|Math\.random\s*\("),
        description="Non-cryptographic random for security purpose",
        cwe="CWE-338",
    ),
    # 内存类
    SyVC(
        pattern_id="SYVC-MEM-001",
        category="memory",
        regex=re.compile(r"malloc\s*\(\s*\w+\s*\)\s*;(?!\s*if\s*\(\s*\w+\s*\))"),
        description="malloc without NULL check",
        cwe="CWE-476",
        slice_depth=3,
    ),
    # 释放类
    SyVC(
        pattern_id="SYVC-FREE-001",
        category="memory",
        regex=re.compile(r"free\s*\(\s*\w+\s*\)\s*;.*free\s*\(\s*\w+\s*\)\s*;"),
        description="Potential double free",
        cwe="CWE-415",
        slice_depth=6,
    ),
]


class VulDeePeckerAnalyzer:
    """VulDeePecker 模式分析器 (SyVC 切片+评分 — clean-room 实现)。

    模式吸收要点:
    1. SyVC 识别: 语法级可疑代码模式匹配
    2. 代码切片: 围绕 SyVC 提取上下文 (数据流)
    3. 切片评分: 上下文增强/减弱可疑度
    4. 候选分类: likely_vulnerable / needs_review / likely_benign
    """

    def __init__(self, patterns: Optional[List[SyVC]] = None) -> None:
        self.patterns = patterns or BUILTIN_SYVC_PATTERNS

    def find_syvcs(self, code: str) -> List[Tuple[SyVC, int, str]]:
        """识别代码中的 SyVC。

        Returns:
            [(SyVC, line_number, matched_text)]
        """
        lines = code.split("\n")
        results = []
        for i, line in enumerate(lines, 1):
            for pattern in self.patterns:
                match = pattern.regex.search(line)
                if match:
                    results.append((pattern, i, match.group(0)))
        return results

    def slice_code(self, code: str, syvc: SyVC, line_number: int) -> CodeSlice:
        """围绕 SyVC 切片 (提取上下文)。"""
        lines = code.split("\n")
        depth = syvc.slice_depth

        before = lines[max(0, line_number - 1 - depth) : line_number - 1]
        after = lines[line_number : line_number + depth]

        return CodeSlice(
            syvc=syvc,
            line_number=line_number,
            matched_text=lines[line_number - 1] if line_number <= len(lines) else "",
            context_before=before,
            context_after=after,
        )

    def score_slice(self, code_slice: CodeSlice) -> VulnerabilityCandidate:
        """切片评分 (上下文增强/减弱)。"""
        score = 0.5  # 基础分
        reasoning_parts = []

        # 增强: 上下文有用户输入
        all_context = " ".join(code_slice.context_before + code_slice.context_after)
        if re.search(r"scanf|read\(|recv|getchar|argv|request|input", all_context, re.I):
            score += 0.2
            reasoning_parts.append("user input in context (+0.2)")

        # 增强: 无边界检查
        if code_slice.syvc.category == "api_misuse":
            if not re.search(r"strlen|sizeof|bounds|limit|MAX", all_context, re.I):
                score += 0.15
                reasoning_parts.append("no bounds check (+0.15)")

        # 减弱: 有验证
        if re.search(
            r"if\s*\(.*(?:NULL|null|0)\s*\)|assert|validate|check|sanitize", all_context, re.I
        ):
            score -= 0.2
            reasoning_parts.append("validation present (-0.2)")

        # 减弱: 测试代码
        if re.search(r"test|mock|fixture|example", all_context, re.I):
            score -= 0.15
            reasoning_parts.append("test context (-0.15)")

        # 分类
        if score >= 0.7:
            verdict = "likely_vulnerable"
        elif score >= 0.4:
            verdict = "needs_review"
        else:
            verdict = "likely_benign"

        return VulnerabilityCandidate(
            slice=code_slice,
            confidence=round(max(0.0, min(1.0, score)), 2),
            verdict=verdict,
            reasoning="; ".join(reasoning_parts) if reasoning_parts else "base score",
        )

    def detect_vulnerabilities(self, code: str) -> List[VulnerabilityCandidate]:
        """完整检测管线: SyVC → 切片 → 评分。"""
        syvcs = self.find_syvcs(code)
        candidates = []
        for syvc, line_num, _ in syvcs:
            code_slice = self.slice_code(code, syvc, line_num)
            candidates.append(self.score_slice(code_slice))
        return candidates


__all__ = [
    "SyVC",
    "CodeSlice",
    "VulnerabilityCandidate",
    "BUILTIN_SYVC_PATTERNS",
    "VulDeePeckerAnalyzer",
]
