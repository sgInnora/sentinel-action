#!/usr/bin/env python3

"""
威胁检测规则包

提供格式特定的威胁规则，与统一规则引擎集成。

作者: Claude
日期: 2026-02-13
"""

from typing import Any

from .elf_rules import ANTI_DEBUG_PATTERNS as ELF_ANTI_DEBUG_PATTERNS
from .elf_rules import DANGEROUS_IMPORTS as ELF_DANGEROUS_IMPORTS
from .elf_rules import ELF_COMBINED_BEHAVIORS, GOT_PLT_HOOK_PATTERNS, ELFRule, get_elf_rules
from .elf_rules import SUSPICIOUS_STRING_PATTERNS as ELF_STRING_PATTERNS
from .macho_rules import ANTI_DEBUG_PATTERNS as MACHO_ANTI_DEBUG_PATTERNS
from .macho_rules import DANGEROUS_IMPORTS as MACHO_DANGEROUS_IMPORTS
from .macho_rules import JAILBREAK_PATTERNS, MACHO_COMBINED_BEHAVIORS, MachORule, get_macho_rules
from .macho_rules import SUSPICIOUS_STRING_PATTERNS as MACHO_STRING_PATTERNS
from .pe_rules import (
    DANGEROUS_PE_IMPORTS,
    PE_ANTI_DEBUG_PATTERNS,
    PE_COMBINED_BEHAVIORS,
    PE_SANDBOX_PATTERNS,
    PE_STRING_PATTERNS,
    SUSPICIOUS_DLLS,
    PERule,
    get_pe_rules,
)


__all__ = [
    # PE规则
    "DANGEROUS_PE_IMPORTS",
    "SUSPICIOUS_DLLS",
    "PE_ANTI_DEBUG_PATTERNS",
    "PE_SANDBOX_PATTERNS",
    "PE_STRING_PATTERNS",
    "PE_COMBINED_BEHAVIORS",
    "PERule",
    "get_pe_rules",
    # ELF规则
    "ELF_DANGEROUS_IMPORTS",
    "ELF_ANTI_DEBUG_PATTERNS",
    "GOT_PLT_HOOK_PATTERNS",
    "ELF_COMBINED_BEHAVIORS",
    "ELF_STRING_PATTERNS",
    "ELFRule",
    "get_elf_rules",
    # Mach-O规则
    "MACHO_DANGEROUS_IMPORTS",
    "MACHO_ANTI_DEBUG_PATTERNS",
    "JAILBREAK_PATTERNS",
    "MACHO_COMBINED_BEHAVIORS",
    "MACHO_STRING_PATTERNS",
    "MachORule",
    "get_macho_rules",
]


def get_all_rules() -> Any:
    """获取所有格式的规则列表"""
    return {
        "pe": get_pe_rules(),
        "elf": get_elf_rules(),
        "macho": get_macho_rules(),
    }


def get_rule_count() -> Any:
    """获取规则统计"""
    return {
        "pe": {
            "dangerous_imports": len(DANGEROUS_PE_IMPORTS),
            "suspicious_dlls": len(SUSPICIOUS_DLLS),
            "anti_debug_patterns": len(PE_ANTI_DEBUG_PATTERNS),
            "sandbox_patterns": len(PE_SANDBOX_PATTERNS),
            "string_patterns": len(PE_STRING_PATTERNS),
            "combined_behaviors": len(PE_COMBINED_BEHAVIORS),
        },
        "elf": {
            "dangerous_imports": len(ELF_DANGEROUS_IMPORTS),
            "anti_debug_patterns": len(ELF_ANTI_DEBUG_PATTERNS),
            "got_plt_patterns": len(GOT_PLT_HOOK_PATTERNS),
            "combined_behaviors": len(ELF_COMBINED_BEHAVIORS),
            "string_patterns": len(ELF_STRING_PATTERNS),
        },
        "macho": {
            "dangerous_imports": len(MACHO_DANGEROUS_IMPORTS),
            "anti_debug_patterns": len(MACHO_ANTI_DEBUG_PATTERNS),
            "jailbreak_patterns": len(JAILBREAK_PATTERNS),
            "combined_behaviors": len(MACHO_COMBINED_BEHAVIORS),
            "string_patterns": len(MACHO_STRING_PATTERNS),
        },
    }
