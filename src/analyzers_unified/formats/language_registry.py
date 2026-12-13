"""
Language Registry — 统一语言注册表
======================================

将所有语言分析器整合到统一入口
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class Language(StrEnum):
    PYTHON = "python"
    JAVA = "java"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    RUST = "rust"
    GO = "go"
    KOTLIN = "kotlin"
    SWIFT = "swift"
    CPP = "cpp"
    PHP = "php"
    RUBY = "ruby"
    CSHARP = "csharp"
    SCALA = "scala"
    PERL = "perl"
    LUA = "lua"
    OBJECTIVE_C = "objective_c"
    SHELL = "shell"
    HASKELL = "haskell"
    ERLANG = "erlang"
    ELIXIR = "elixir"
    R = "r"
    DART = "dart"
    JULIA = "julia"
    GROOVY = "groovy"
    CLOJURE = "clojure"


@dataclass
class LanguageInfo:
    language: Language
    name: str
    analyzer_class: str
    module_path: str
    file_extensions: list[str]
    vuln_types_count: int


class LanguageRegistry:
    """统一语言注册表"""

    LANGUAGES = {
        Language.PYTHON: LanguageInfo(
            Language.PYTHON,
            "Python",
            "AIGenCodeSecurityChecker",
            "src.analyzers_unified.ai.aigen_code_security",
            [".py"],
            8,
        ),
        Language.JAVA: LanguageInfo(
            Language.JAVA,
            "Java",
            "LogicVulnDetector",
            "src.analyzers_unified.ai.logic_vuln_detector",
            [".java"],
            5,
        ),
        Language.JAVASCRIPT: LanguageInfo(
            Language.JAVASCRIPT,
            "JavaScript",
            "AIDASTCrawler",
            "src.analyzers_unified.dynamic_analyzer.ai_dast_crawler",
            [".js", ".mjs"],
            15,
        ),
        Language.TYPESCRIPT: LanguageInfo(
            Language.TYPESCRIPT,
            "TypeScript",
            "TypeScriptAnalyzer",
            "src.analyzers_unified.formats.typescript.ts_analyzer",
            [".ts", ".tsx"],
            10,
        ),
        Language.RUST: LanguageInfo(
            Language.RUST,
            "Rust",
            "RustAnalyzer",
            "src.analyzers_unified.formats.rust.rust_analyzer",
            [".rs"],
            19,
        ),
        Language.GO: LanguageInfo(
            Language.GO,
            "Go",
            "GoAnalyzer",
            "src.analyzers_unified.formats.go.go_analyzer",
            [".go"],
            8,
        ),
        Language.KOTLIN: LanguageInfo(
            Language.KOTLIN,
            "Kotlin",
            "KotlinAnalyzer",
            "src.analyzers_unified.formats.kotlin.kotlin_analyzer",
            [".kt", ".kts"],
            9,
        ),
        Language.SWIFT: LanguageInfo(
            Language.SWIFT,
            "Swift",
            "SwiftAnalyzer",
            "src.analyzers_unified.formats.swift.swift_analyzer",
            [".swift"],
            9,
        ),
        Language.CPP: LanguageInfo(
            Language.CPP,
            "C/C++",
            "CPPAnalyzer",
            "src.analyzers_unified.formats.cpp.cpp_analyzer",
            [".c", ".cpp", ".h", ".hpp"],
            8,
        ),
        Language.PHP: LanguageInfo(
            Language.PHP,
            "PHP",
            "PHPAnalyzer",
            "src.analyzers_unified.formats.php.php_analyzer",
            [".php"],
            9,
        ),
        Language.RUBY: LanguageInfo(
            Language.RUBY,
            "Ruby",
            "RubyAnalyzer",
            "src.analyzers_unified.formats.ruby.ruby_analyzer",
            [".rb"],
            9,
        ),
        Language.CSHARP: LanguageInfo(
            Language.CSHARP,
            "C#",
            "CSharpAnalyzer",
            "src.analyzers_unified.formats.csharp.csharp_analyzer",
            [".cs"],
            9,
        ),
        Language.SCALA: LanguageInfo(
            Language.SCALA,
            "Scala",
            "ScalaAnalyzer",
            "src.analyzers_unified.formats.scala.scala_analyzer",
            [".scala"],
            9,
        ),
        Language.PERL: LanguageInfo(
            Language.PERL,
            "Perl",
            "PerlAnalyzer",
            "src.analyzers_unified.formats.perl.perl_analyzer",
            [".pl", ".pm"],
            9,
        ),
        Language.LUA: LanguageInfo(
            Language.LUA,
            "Lua",
            "LuaAnalyzer",
            "src.analyzers_unified.formats.lua.lua_analyzer",
            [".lua"],
            8,
        ),
        Language.OBJECTIVE_C: LanguageInfo(
            Language.OBJECTIVE_C,
            "Objective-C",
            "ObjCAnalyzer",
            "src.analyzers_unified.formats.objc.objc_analyzer",
            [".m", ".mm"],
            8,
        ),
        Language.SHELL: LanguageInfo(
            Language.SHELL,
            "Shell/Bash",
            "ShellAnalyzer",
            "src.analyzers_unified.formats.shell.shell_analyzer",
            [".sh", ".bash"],
            7,
        ),
        Language.HASKELL: LanguageInfo(
            Language.HASKELL,
            "Haskell",
            "HaskellAnalyzer",
            "src.analyzers_unified.formats.haskell.haskell_analyzer",
            [".hs", ".lhs"],
            7,
        ),
        Language.ERLANG: LanguageInfo(
            Language.ERLANG,
            "Erlang",
            "ErlangAnalyzer",
            "src.analyzers_unified.formats.erlang.erlang_analyzer",
            [".erl", ".hrl"],
            6,
        ),
        Language.ELIXIR: LanguageInfo(
            Language.ELIXIR,
            "Elixir",
            "ElixirAnalyzer",
            "src.analyzers_unified.formats.elixir.elixir_analyzer",
            [".ex", ".exs"],
            8,
        ),
        Language.R: LanguageInfo(
            Language.R,
            "R",
            "RAnalyzer",
            "src.analyzers_unified.formats.r.r_analyzer",
            [".r", ".R"],
            7,
        ),
        Language.DART: LanguageInfo(
            Language.DART,
            "Dart",
            "DartAnalyzer",
            "src.analyzers_unified.formats.dart.dart_analyzer",
            [".dart"],
            7,
        ),
        Language.JULIA: LanguageInfo(
            Language.JULIA,
            "Julia",
            "JuliaAnalyzer",
            "src.analyzers_unified.formats.julia.julia_analyzer",
            [".jl"],
            7,
        ),
        Language.GROOVY: LanguageInfo(
            Language.GROOVY,
            "Groovy",
            "GroovyAnalyzer",
            "src.analyzers_unified.formats.groovy.groovy_analyzer",
            [".groovy", ".gradle"],
            7,
        ),
        Language.CLOJURE: LanguageInfo(
            Language.CLOJURE,
            "Clojure",
            "ClojureAnalyzer",
            "src.analyzers_unified.formats.clojure.clojure_analyzer",
            [".clj", ".cljs", ".cljc", ".edn"],
            7,
        ),
    }

    @classmethod
    def get_language(cls, language: Language) -> LanguageInfo | None:
        return cls.LANGUAGES.get(language)

    @classmethod
    def list_languages(cls) -> list[LanguageInfo]:
        return list(cls.LANGUAGES.values())

    @classmethod
    def get_language_by_extension(cls, extension: str) -> Language | None:
        ext = extension.lower()
        if not ext.startswith("."):
            ext = "." + ext
        for lang, info in cls.LANGUAGES.items():
            if ext in info.file_extensions:
                return lang
        return None

    @classmethod
    def get_total_vuln_types(cls) -> int:
        return sum(info.vuln_types_count for info in cls.LANGUAGES.values())

    @classmethod
    def get_stats(cls) -> dict:
        return {
            "total_languages": len(cls.LANGUAGES),
            "total_vuln_types": cls.get_total_vuln_types(),
            "languages": [
                {
                    "language": info.language.value,
                    "name": info.name,
                    "extensions": info.file_extensions,
                    "vuln_types": info.vuln_types_count,
                }
                for info in cls.LANGUAGES.values()
            ],
        }

    @classmethod
    def get_analyzer(cls, language: Language) -> Any | None:
        """获取分析器实例"""
        info = cls.get_language(language)
        if not info:
            return None
        try:
            module = __import__(info.module_path, fromlist=[info.analyzer_class])
            analyzer_class = getattr(module, info.analyzer_class)
            return analyzer_class()
        except Exception as e:
            logger.warning(f"Failed to load analyzer for {language.value}: {e}")
            return None
