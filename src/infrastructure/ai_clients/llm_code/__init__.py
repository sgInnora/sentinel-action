#!/usr/bin/env python3

"""
LLM代码分析模块
================

基于大语言模型的代码分析能力，提供：
- AI驱动的漏洞检测
- 智能代码反混淆
- 代码相似性分析
- 自动化逆向工程
- 漏洞利用代码生成

集成CodeBERT、CodeT5、GraphCodeBERT等先进模型。
"""

from .auto_reverse_engineer import AutoReverseEngineer
from .code_llm_manager import CodeLLMManager
from .code_similarity import CodeSimilarityAnalyzer
from .deobfuscator import AIDeobfuscator
from .exploit_generator import ExploitCodeGenerator
from .vulnerability_detector import AIVulnerability, AIVulnerabilityDetector


__all__ = [
    "CodeLLMManager",
    "AIVulnerabilityDetector",
    "AIVulnerability",
    "AIDeobfuscator",
    "CodeSimilarityAnalyzer",
    "AutoReverseEngineer",
    "ExploitCodeGenerator",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel AI Team"
