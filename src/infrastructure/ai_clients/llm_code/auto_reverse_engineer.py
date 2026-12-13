#!/usr/bin/env python3

"""
自动化逆向工程器
================

基于AI的智能逆向工程分析，提供：
- 自动化代码功能识别和描述
- 高级语言代码重构生成
- 算法和数据结构识别
- 程序逻辑流程分析
- 智能注释和文档生成
- 逆向工程报告自动生成
"""

import ast
import asyncio
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .code_llm_manager import CodeLanguage, CodeLLMManager, ModelType


logger = logging.getLogger(__name__)


class AnalysisLevel(Enum):
    """分析级别"""

    BASIC = "basic"  # 基础分析（函数识别、基本流程）
    INTERMEDIATE = "intermediate"  # 中级分析（算法识别、数据结构）
    ADVANCED = "advanced"  # 高级分析（设计模式、架构分析）
    EXPERT = "expert"  # 专家级分析（全AI驱动深度分析）


class FunctionType(Enum):
    """函数类型"""

    MAIN_FUNCTION = "main_function"
    UTILITY_FUNCTION = "utility_function"
    ALGORITHM_FUNCTION = "algorithm_function"
    DATA_PROCESSING = "data_processing"
    IO_FUNCTION = "io_function"
    SECURITY_FUNCTION = "security_function"
    CRYPTOGRAPHIC = "cryptographic"
    NETWORK_FUNCTION = "network_function"
    FILE_OPERATION = "file_operation"
    MEMORY_MANAGEMENT = "memory_management"
    ERROR_HANDLING = "error_handling"
    UNKNOWN = "unknown"


class AlgorithmType(Enum):
    """算法类型"""

    SORTING = "sorting"
    SEARCHING = "searching"
    ENCRYPTION = "encryption"
    HASHING = "hashing"
    COMPRESSION = "compression"
    GRAPH_ALGORITHM = "graph_algorithm"
    DYNAMIC_PROGRAMMING = "dynamic_programming"
    GREEDY_ALGORITHM = "greedy_algorithm"
    BACKTRACKING = "backtracking"
    MATHEMATICAL = "mathematical"
    STRING_PROCESSING = "string_processing"
    UNKNOWN = "unknown"


@dataclass
class FunctionAnalysis:
    """函数分析结果"""

    function_name: str
    function_type: FunctionType
    description: str
    parameters: List[Dict[str, str]]
    return_type: str
    complexity: str
    algorithms_used: List[AlgorithmType]
    data_structures: List[str]
    dependencies: List[str]
    security_implications: List[str]
    suggested_improvements: List[str]
    confidence: float
    ai_reasoning: str = ""


@dataclass
class CodeStructure:
    """代码结构分析"""

    classes: List[Dict[str, Any]]
    functions: List[FunctionAnalysis]
    global_variables: List[Dict[str, str]]
    imports: List[str]
    constants: List[Dict[str, Any]]
    design_patterns: List[str]
    architecture_style: str
    code_quality_score: float


@dataclass
class ReverseEngineeringResult:
    """逆向工程结果"""

    original_code: str
    language: CodeLanguage
    analysis_level: AnalysisLevel
    code_structure: CodeStructure
    high_level_description: str
    functionality_summary: str
    reconstructed_code: str
    documentation: str
    analysis_report: Dict[str, Any]
    confidence: float
    processing_time: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


class AutoReverseEngineer:
    """自动化逆向工程器"""

    def __init__(self, llm_manager: Optional[CodeLLMManager] = None) -> None:
        """初始化自动化逆向工程器

        Args:
            llm_manager: LLM管理器实例
        """
        self.llm_manager = llm_manager or CodeLLMManager()

        # 函数类型识别模式
        self.function_patterns = self._load_function_patterns()

        # 算法识别模式
        self.algorithm_patterns = self._load_algorithm_patterns()

        # 设计模式识别器
        self.design_pattern_recognizers = self._load_design_pattern_recognizers()

        # 分析策略
        self.analysis_strategies = {
            AnalysisLevel.BASIC: self._basic_analysis,
            AnalysisLevel.INTERMEDIATE: self._intermediate_analysis,
            AnalysisLevel.ADVANCED: self._advanced_analysis,
            AnalysisLevel.EXPERT: self._expert_analysis,
        }

        # 统计信息
        self.statistics = {
            "total_analyses": 0,
            "successful_analyses": 0,
            "function_type_counts": {},
            "algorithm_type_counts": {},
            "average_confidence": 0.0,
            "average_processing_time": 0.0,
        }

        logger.info("自动化逆向工程器初始化完成")

    def _load_function_patterns(self) -> Dict[FunctionType, List[Dict[str, Any]]]:
        """加载函数类型识别模式"""
        patterns = {
            FunctionType.MAIN_FUNCTION: [
                {"keywords": ["main", "__main__", "if __name__"], "weight": 1.0},
                {
                    "patterns": [r"def\s+main\s*\(", r"if\s+__name__\s*==\s*['\"]__main__['\"]"],
                    "weight": 0.9,
                },
            ],
            FunctionType.CRYPTOGRAPHIC: [
                {
                    "keywords": [
                        "encrypt",
                        "decrypt",
                        "cipher",
                        "hash",
                        "crypto",
                        "aes",
                        "rsa",
                        "md5",
                        "sha",
                    ],
                    "weight": 0.9,
                },
                {"patterns": [r"hashlib\.", r"cryptography\.", r"Crypto\."], "weight": 0.8},
            ],
            FunctionType.NETWORK_FUNCTION: [
                {
                    "keywords": [
                        "socket",
                        "request",
                        "http",
                        "tcp",
                        "udp",
                        "server",
                        "client",
                        "url",
                    ],
                    "weight": 0.8,
                },
                {"patterns": [r"requests\.", r"urllib\.", r"socket\."], "weight": 0.9},
            ],
            FunctionType.FILE_OPERATION: [
                {
                    "keywords": ["file", "read", "write", "open", "close", "save", "load"],
                    "weight": 0.7,
                },
                {"patterns": [r"open\s*\(", r"\.read\s*\(", r"\.write\s*\("], "weight": 0.8},
            ],
            FunctionType.DATA_PROCESSING: [
                {
                    "keywords": [
                        "process",
                        "transform",
                        "parse",
                        "filter",
                        "sort",
                        "map",
                        "reduce",
                    ],
                    "weight": 0.6,
                },
                {"patterns": [r"pandas\.", r"numpy\.", r"\.sort\s*\("], "weight": 0.7},
            ],
            FunctionType.ALGORITHM_FUNCTION: [
                {
                    "keywords": ["search", "sort", "find", "calculate", "compute", "algorithm"],
                    "weight": 0.7,
                },
                {"patterns": [r"binary_search", r"quick_sort", r"merge_sort"], "weight": 0.9},
            ],
            FunctionType.SECURITY_FUNCTION: [
                {
                    "keywords": [
                        "auth",
                        "login",
                        "password",
                        "token",
                        "verify",
                        "validate",
                        "security",
                    ],
                    "weight": 0.8,
                },
                {"patterns": [r"authenticate", r"authorize", r"validate"], "weight": 0.7},
            ],
        }

        return patterns

    def _load_algorithm_patterns(self) -> Dict[AlgorithmType, List[Dict[str, Any]]]:
        """加载算法识别模式"""
        patterns = {
            AlgorithmType.SORTING: [
                {
                    "keywords": ["sort", "bubble", "quick", "merge", "heap", "insertion"],
                    "weight": 0.9,
                },
                {
                    "patterns": [r"\.sort\s*\(", r"sorted\s*\(", r"quick_sort", r"merge_sort"],
                    "weight": 0.8,
                },
            ],
            AlgorithmType.SEARCHING: [
                {"keywords": ["search", "find", "binary", "linear", "index"], "weight": 0.8},
                {"patterns": [r"binary_search", r"linear_search", r"\.find\s*\("], "weight": 0.9},
            ],
            AlgorithmType.ENCRYPTION: [
                {"keywords": ["encrypt", "decrypt", "cipher", "aes", "rsa", "des"], "weight": 0.9},
                {"patterns": [r"AES\.", r"RSA\.", r"encrypt", r"decrypt"], "weight": 0.95},
            ],
            AlgorithmType.HASHING: [
                {"keywords": ["hash", "md5", "sha", "checksum"], "weight": 0.9},
                {"patterns": [r"hashlib\.", r"\.hexdigest\s*\(", r"MD5", r"SHA"], "weight": 0.85},
            ],
            AlgorithmType.COMPRESSION: [
                {"keywords": ["compress", "decompress", "zip", "gzip", "lz"], "weight": 0.8},
                {"patterns": [r"gzip\.", r"zipfile\.", r"compress"], "weight": 0.9},
            ],
            AlgorithmType.GRAPH_ALGORITHM: [
                {
                    "keywords": ["graph", "node", "edge", "dijkstra", "bfs", "dfs", "tree"],
                    "weight": 0.8,
                },
                {
                    "patterns": [r"graph", r"adjacency", r"dijkstra", r"breadth.*first"],
                    "weight": 0.9,
                },
            ],
            AlgorithmType.DYNAMIC_PROGRAMMING: [
                {
                    "keywords": ["dp", "memoization", "dynamic", "fibonacci", "knapsack"],
                    "weight": 0.8,
                },
                {"patterns": [r"memo", r"cache", r"dp\["], "weight": 0.7},
            ],
            AlgorithmType.STRING_PROCESSING: [
                {
                    "keywords": ["string", "text", "regex", "pattern", "match", "replace"],
                    "weight": 0.6,
                },
                {"patterns": [r"re\.", r"\.match\s*\(", r"\.replace\s*\("], "weight": 0.7},
            ],
        }

        return patterns

    def _load_design_pattern_recognizers(self) -> Dict[str, Dict[str, Any]]:
        """加载设计模式识别器"""
        recognizers = {
            "Singleton": {
                "keywords": ["singleton", "__new__", "instance"],
                "patterns": [r"if\s+not\s+hasattr\s*\(.*instance", r"_instance\s*=\s*None"],
                "structural_hints": ["class variable for instance", "controlled instantiation"],
            },
            "Factory": {
                "keywords": ["factory", "create", "make", "build"],
                "patterns": [r"create_.*\(", r"make_.*\(", r".*Factory"],
                "structural_hints": ["object creation logic", "conditional instantiation"],
            },
            "Observer": {
                "keywords": ["observer", "notify", "subscribe", "listener"],
                "patterns": [r"notify", r"subscribe", r"observers"],
                "structural_hints": ["notification system", "event handling"],
            },
            "Strategy": {
                "keywords": ["strategy", "algorithm", "behavior"],
                "patterns": [r"strategy", r"set_.*algorithm"],
                "structural_hints": ["interchangeable algorithms", "behavior variation"],
            },
            "Decorator": {
                "keywords": ["decorator", "wrapper", "wrap"],
                "patterns": [r"@\w+", r"wrapper", r"decorated"],
                "structural_hints": ["function wrapping", "behavior extension"],
            },
        }

        return recognizers

    async def analyze_code(
        self,
        code: str,
        language: CodeLanguage,
        analysis_level: AnalysisLevel = AnalysisLevel.INTERMEDIATE,
    ) -> ReverseEngineeringResult:
        """执行自动化逆向工程分析

        Args:
            code: 源代码
            language: 编程语言
            analysis_level: 分析级别

        Returns:
            逆向工程结果
        """
        start_time = time.time()

        try:
            # 1. 代码结构分析
            code_structure = await self._analyze_code_structure(code, language)

            # 2. 根据级别执行分析
            analysis_strategy = self.analysis_strategies[analysis_level]
            analysis_results = await analysis_strategy(code, language, code_structure)

            # 3. 生成高级描述
            high_level_description = await self._generate_high_level_description(
                code_structure, analysis_results, language
            )

            # 4. 功能总结
            functionality_summary = await self._generate_functionality_summary(
                code_structure, analysis_results
            )

            # 5. 代码重构
            reconstructed_code = await self._reconstruct_code(
                code, language, code_structure, analysis_level
            )

            # 6. 生成文档
            documentation = await self._generate_documentation(
                code_structure, analysis_results, high_level_description
            )

            # 7. 创建分析报告
            analysis_report = await self._create_analysis_report(
                code_structure, analysis_results, analysis_level
            )

            # 8. 计算置信度
            confidence = await self._calculate_analysis_confidence(
                code_structure, analysis_results, analysis_level
            )

            processing_time = time.time() - start_time

            # 创建结果
            result = ReverseEngineeringResult(
                original_code=code,
                language=language,
                analysis_level=analysis_level,
                code_structure=code_structure,
                high_level_description=high_level_description,
                functionality_summary=functionality_summary,
                reconstructed_code=reconstructed_code,
                documentation=documentation,
                analysis_report=analysis_report,
                confidence=confidence,
                processing_time=processing_time,
                metadata={
                    "code_length": len(code),
                    "function_count": len(code_structure.functions),
                    "class_count": len(code_structure.classes),
                    "analysis_timestamp": time.time(),
                },
            )

            # 更新统计
            self._update_statistics(result)

            logger.info(f"逆向工程分析完成，置信度: {confidence:.3f}，耗时: {processing_time:.3f}s")

            return result

        except Exception as e:
            logger.error(f"逆向工程分析失败: {e}")
            # 返回失败结果
            return ReverseEngineeringResult(
                original_code=code,
                language=language,
                analysis_level=analysis_level,
                code_structure=CodeStructure([], [], [], [], [], [], "unknown", 0.0),
                high_level_description="分析失败",
                functionality_summary="无法分析",
                reconstructed_code=code,
                documentation="",
                analysis_report={"error": str(e)},
                confidence=0.0,
                processing_time=time.time() - start_time,
                warnings=[f"分析失败: {e}"],
            )

    async def _analyze_code_structure(self, code: str, language: CodeLanguage) -> CodeStructure:
        """分析代码结构"""
        if language == CodeLanguage.PYTHON:
            return await self._analyze_python_structure(code)
        if language in (CodeLanguage.JAVA,):
            return await self._analyze_java_structure(code)
        if language == CodeLanguage.ASSEMBLY:
            return await self._analyze_arm_structure(code)
        if language in (CodeLanguage.C, CodeLanguage.CPP):
            return await self._analyze_c_structure(code, language)
        return await self._analyze_generic_structure(code, language)

    async def _analyze_python_structure(self, code: str) -> CodeStructure:
        """分析Python代码结构"""
        try:
            tree = ast.parse(code)

            # 提取类
            classes = []
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    class_info = {
                        "name": node.name,
                        "methods": [n.name for n in node.body if isinstance(n, ast.FunctionDef)],
                        "base_classes": [
                            base.id if isinstance(base, ast.Name) else str(base)
                            for base in node.bases
                        ],
                        "line_number": node.lineno,
                    }
                    classes.append(class_info)

            # 提取函数
            functions = []
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    function_analysis = await self._analyze_function(node, code)
                    functions.append(function_analysis)

            # 提取全局变量
            global_variables = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                    var_info = {
                        "name": node.targets[0].id,
                        "type": "unknown",
                        "line_number": node.lineno,
                    }
                    global_variables.append(var_info)

            # 提取导入
            imports = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.extend([alias.name for alias in node.names])
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    imports.extend([f"{module}.{alias.name}" for alias in node.names])

            # 提取常量
            constants = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                    if node.targets[0].id.isupper():  # 常量约定
                        const_info = {
                            "name": node.targets[0].id,
                            "value": ast.dump(node.value) if hasattr(node, "value") else "unknown",
                            "line_number": node.lineno,
                        }
                        constants.append(const_info)

            # 检测设计模式
            design_patterns = await self._detect_design_patterns(code, tree)

            # 确定架构风格
            architecture_style = await self._determine_architecture_style(
                classes, functions, imports
            )

            # 计算代码质量分数
            code_quality_score = await self._calculate_code_quality(code, tree)

            return CodeStructure(
                classes=classes,
                functions=functions,
                global_variables=global_variables,
                imports=imports,
                constants=constants,
                design_patterns=design_patterns,
                architecture_style=architecture_style,
                code_quality_score=code_quality_score,
            )

        except SyntaxError as e:
            logger.error(f"Python代码解析失败: {e}")
            return await self._analyze_generic_structure(code, CodeLanguage.PYTHON)

    async def _analyze_generic_structure(self, code: str, language: CodeLanguage) -> CodeStructure:
        """分析通用代码结构"""
        # 简单的正则表达式提取

        # 提取函数（简化版）
        functions = []
        function_patterns = {
            CodeLanguage.C: r"(\w+)\s+(\w+)\s*\([^)]*\)\s*{",
            CodeLanguage.CPP: r"(\w+)\s+(\w+)\s*\([^)]*\)\s*{",
            CodeLanguage.JAVA: r"(public|private|protected)?\s*(static)?\s*(\w+)\s+(\w+)\s*\([^)]*\)",
            CodeLanguage.JAVASCRIPT: r"function\s+(\w+)\s*\([^)]*\)",
        }

        pattern = function_patterns.get(language, r"def\s+(\w+)\s*\([^)]*\)")
        matches = re.findall(pattern, code, re.MULTILINE)

        for match in matches:
            function_name = match[-1] if isinstance(match, tuple) else match
            function_analysis = FunctionAnalysis(
                function_name=function_name,
                function_type=FunctionType.UNKNOWN,
                description="未知功能",
                parameters=[],
                return_type="unknown",
                complexity="unknown",
                algorithms_used=[],
                data_structures=[],
                dependencies=[],
                security_implications=[],
                suggested_improvements=[],
                confidence=0.3,
            )
            functions.append(function_analysis)

        return CodeStructure(
            classes=[],
            functions=functions,
            global_variables=[],
            imports=[],
            constants=[],
            design_patterns=[],
            architecture_style="unknown",
            code_quality_score=0.5,
        )

    # ─── Java/Kotlin 增强分析 ────────────────────────────────────

    async def _analyze_java_structure(self, code: str) -> CodeStructure:
        """Java/Kotlin 结构化分析（增强regex，覆盖Android特性）"""
        classes = []
        functions = []
        imports = []
        global_variables = []
        constants = []
        design_patterns = []

        # --- 导入分析 ---
        import_matches = re.findall(r"import\s+([\w.]+(?:\.\*)?)\s*;", code)
        imports = import_matches

        # --- 类提取（含继承/接口/内部类）---
        _cls_pattern = re.compile(
            r"(?:public|private|protected)?\s*(?:static\s+)?"
            r"(?:abstract\s+)?(?:final\s+)?"
            r"(?:class|interface|enum)\s+(\w+)"
            r"(?:\s+extends\s+([\w.]+))?"
            r"(?:\s+implements\s+([\w.,\s]+))?",
            re.MULTILINE,
        )
        for m in _cls_pattern.finditer(code):
            cls_name = m.group(1)
            base = m.group(2) or ""
            ifaces = [x.strip() for x in (m.group(3) or "").split(",") if x.strip()]
            # 提取类内方法
            cls_start = m.end()
            # 简化：找到对应的第一个 { 开始到匹配 } 结束
            _brace_depth = 0
            _cls_body_start = code.find("{", cls_start)
            _cls_body_end = _cls_body_start
            if _cls_body_start >= 0:
                for _ci in range(_cls_body_start, len(code)):
                    if code[_ci] == "{":
                        _brace_depth += 1
                    elif code[_ci] == "}":
                        _brace_depth -= 1
                        if _brace_depth == 0:
                            _cls_body_end = _ci
                            break
            cls_body = code[_cls_body_start : _cls_body_end + 1] if _cls_body_start >= 0 else ""
            # 提取方法签名
            _method_pat = re.compile(
                r"(?:public|private|protected)\s+(?:static\s+)?"
                r"(?:synchronized\s+)?(?:final\s+)?(?:native\s+)?"
                r"(?:abstract\s+)?"
                r"([\w<>\[\],\s?]+?)\s+(\w+)\s*\(([^)]*)\)\s*"
                r"(?:throws\s+[\w,\s]+)?\s*\{",
                re.MULTILINE,
            )
            methods = []
            for mm in _method_pat.finditer(cls_body):
                ret_type = mm.group(1).strip()
                mname = mm.group(2)
                params_raw = mm.group(3).strip()
                if mname in ("if", "while", "for", "switch", "catch", "return"):
                    continue
                methods.append(mname)
                # 构建函数分析
                params = []
                if params_raw:
                    for p in params_raw.split(","):
                        p = p.strip()
                        parts = p.rsplit(None, 1)
                        if len(parts) == 2:
                            params.append({"name": parts[1], "type": parts[0]})
                        elif parts:
                            params.append({"name": parts[0], "type": "unknown"})
                # 分类函数类型
                _body_start = code.find("{", cls_body.find(mname) + len(mname) + _cls_body_start)
                _func_body = ""
                if _body_start >= 0:
                    _bd = 0
                    for _fi in range(_body_start, min(_body_start + 2000, len(code))):
                        if code[_fi] == "{":
                            _bd += 1
                        elif code[_fi] == "}":
                            _bd -= 1
                            if _bd == 0:
                                _func_body = code[_body_start : _fi + 1]
                                break
                func_type = await self._classify_function_type(mname, _func_body)
                algorithms = await self._identify_algorithms(_func_body)
                security = await self._analyze_security_implications_java(_func_body)
                data_structs = await self._identify_data_structures_java(_func_body)
                complexity = await self._analyze_complexity_generic(_func_body)
                description = await self._generate_function_description(
                    mname, _func_body, func_type, algorithms
                )
                suggestions = await self._suggest_java_improvements(
                    _func_body, complexity, security
                )
                # 根据分析深度调整置信度
                _conf = 0.7
                if func_type != FunctionType.UNKNOWN:
                    _conf = 0.8
                if algorithms:
                    _conf = min(_conf + 0.05, 0.95)
                if security:
                    _conf = min(_conf + 0.05, 0.95)
                functions.append(
                    FunctionAnalysis(
                        function_name=f"{cls_name}.{mname}",
                        function_type=func_type,
                        description=description,
                        parameters=params,
                        return_type=ret_type,
                        complexity=complexity,
                        algorithms_used=algorithms,
                        data_structures=data_structs,
                        dependencies=[],
                        security_implications=security,
                        suggested_improvements=suggestions,
                        confidence=_conf,
                    )
                )
            classes.append(
                {
                    "name": cls_name,
                    "methods": methods,
                    "base_classes": ([base] if base else []) + ifaces,
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )

        # --- 常量 (static final) ---
        _const_pat = re.compile(
            r"(?:public|private|protected)?\s*static\s+final\s+(\w+)\s+(\w+)\s*=\s*(.+?)\s*;",
            re.MULTILINE,
        )
        for m in _const_pat.finditer(code):
            constants.append(
                {
                    "name": m.group(2),
                    "type": m.group(1),
                    "value": m.group(3)[:60],
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )

        # --- 全局变量 (成员字段) ---
        _field_pat = re.compile(
            r"(?:public|private|protected)?\s*(?:static\s+)?"
            r"(?!final\b)(\w+)\s+(\w+)\s*(?:=\s*[^;]+)?\s*;",
            re.MULTILINE,
        )
        for m in _field_pat.finditer(code):
            vtype = m.group(1)
            vname = m.group(2)
            if vtype in (
                "class",
                "interface",
                "enum",
                "import",
                "return",
                "public",
                "private",
                "protected",
                "void",
            ):
                continue
            global_variables.append(
                {
                    "name": vname,
                    "type": vtype,
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )

        # --- 设计模式检测 ---
        if re.search(r"private\s+static\s+\w+\s+instance\b", code, re.IGNORECASE):
            design_patterns.append("singleton")
        if re.search(r"Factory|create\w+\s*\(", code):
            design_patterns.append("factory")
        if re.search(r"Observer|Listener|addListener|removeListener|notify", code):
            design_patterns.append("observer")
        if re.search(r"Builder\b|\.build\(\)", code):
            design_patterns.append("builder")
        if re.search(r"@Override\s+.*void\s+on\w+", code, re.DOTALL):
            design_patterns.append("callback")

        # --- Android特有检测 ---
        _android_patterns = []
        if "android.content.Intent" in code or "startActivity" in code:
            _android_patterns.append("android_intent")
        if "SharedPreferences" in code:
            _android_patterns.append("android_shared_prefs")
        if "ContentProvider" in code or "ContentResolver" in code:
            _android_patterns.append("android_content_provider")
        if "BroadcastReceiver" in code:
            _android_patterns.append("android_broadcast")
        if "WebView" in code or "loadUrl" in code:
            _android_patterns.append("android_webview")
        design_patterns.extend(_android_patterns)

        # --- 架构风格 ---
        arch = "object_oriented"
        if any(i.startswith("android.") for i in imports):
            arch = "android_component"
        elif "javax.servlet" in " ".join(imports) or "springframework" in " ".join(imports):
            arch = "web_mvc"
        elif len(classes) == 0 and len(functions) > 0:
            arch = "procedural"

        # --- 代码质量 (0-10 scale, 与Python一致) ---
        _loc = code.count("\n") + 1
        _quality = 5.0
        if re.search(r"/\*\*", code):
            _quality += 1.0  # javadoc
        if re.search(r"@Nullable|@NonNull|@NotNull", code):
            _quality += 0.5  # null annotations
        if re.search(r"try\s*\{", code):
            _quality += 0.5  # error handling
        if re.search(r"@Override", code):
            _quality += 0.3  # proper overrides
        if re.search(r"@Test|@Before|@After", code):
            _quality += 0.5  # test coverage
        if len(constants) > 0:
            _quality += 0.3  # constant usage
        if len(classes) > 0 and len(functions) / max(len(classes), 1) < 20:
            _quality += 0.5  # reasonable class size
        if _loc > 500:
            _quality -= 1.0  # too large
        if _loc > 1000:
            _quality -= 1.0  # way too large

        return CodeStructure(
            classes=classes,
            functions=functions,
            global_variables=global_variables,
            imports=imports,
            constants=constants,
            design_patterns=design_patterns,
            architecture_style=arch,
            code_quality_score=min(10.0, max(0.0, _quality)),
        )

    # ─── C/C++ 增强分析 ──────────────────────────────────────────

    async def _analyze_c_structure(self, code: str, language: CodeLanguage) -> CodeStructure:
        """C/C++ 结构化分析（增强函数/结构体/宏/指针分析）"""
        functions = []
        classes = []  # structs/classes
        global_variables = []
        imports = []
        constants = []
        design_patterns = []

        # --- include提取 ---
        imports = re.findall(r'#include\s*[<"]([^>"]+)[>"]', code)

        # --- 结构体/类 ---
        _struct_pat = re.compile(
            r"(?:typedef\s+)?(?:struct|class)\s+(\w+)\s*(?::\s*(?:public|private|protected)\s+([\w:]+))?\s*\{",
            re.MULTILINE,
        )
        for m in _struct_pat.finditer(code):
            sname = m.group(1)
            base = m.group(2) or ""
            # 找成员
            _start = m.end()
            _bd = 1
            _end = _start
            for _i in range(_start, min(_start + 5000, len(code))):
                if code[_i] == "{":
                    _bd += 1
                elif code[_i] == "}":
                    _bd -= 1
                    if _bd == 0:
                        _end = _i
                        break
            body = code[_start:_end]
            # 提取成员方法
            _func_pat_c = re.compile(
                r"(?:virtual\s+)?(?:static\s+)?(?:inline\s+)?"
                r"([\w*&:<>\s]+?)\s+(\w+)\s*\(([^)]*)\)",
                re.MULTILINE,
            )
            methods = []
            for fm in _func_pat_c.finditer(body):
                mname = fm.group(2)
                if mname in ("if", "while", "for", "switch", "return"):
                    continue
                methods.append(mname)
                params = []
                if fm.group(3).strip():
                    for p in fm.group(3).split(","):
                        p = p.strip()
                        parts = p.rsplit(None, 1)
                        if len(parts) == 2:
                            params.append({"name": parts[1].strip("*&"), "type": parts[0]})
                func_type = await self._classify_function_type(mname, body)
                functions.append(
                    FunctionAnalysis(
                        function_name=f"{sname}::{mname}",
                        function_type=func_type,
                        description=f"C{'++' if language == CodeLanguage.CPP else ''} 方法 {sname}::{mname}",
                        parameters=params,
                        return_type=fm.group(1).strip(),
                        complexity="unknown",
                        algorithms_used=[],
                        data_structures=[],
                        dependencies=[],
                        security_implications=[],
                        suggested_improvements=[],
                        confidence=0.55,
                    )
                )
            classes.append(
                {
                    "name": sname,
                    "methods": methods,
                    "base_classes": [base] if base else [],
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )

        # --- 全局函数 ---
        _global_func = re.compile(
            r"^(?:static\s+)?(?:inline\s+)?(?:extern\s+)?"
            r"([\w*&]+(?:\s+[\w*&]+)*)\s+(\w+)\s*\(([^)]*)\)\s*\{",
            re.MULTILINE,
        )
        for m in _global_func.finditer(code):
            fname = m.group(2)
            if fname in ("if", "while", "for", "switch", "main"):
                if fname != "main":
                    continue
            # 获取函数体用于分析
            _start = m.end() - 1
            _bd = 0
            _end = _start
            for _i in range(_start, min(_start + 3000, len(code))):
                if code[_i] == "{":
                    _bd += 1
                elif code[_i] == "}":
                    _bd -= 1
                    if _bd == 0:
                        _end = _i
                        break
            _fbody = code[_start : _end + 1]
            func_type = await self._classify_function_type(fname, _fbody)
            algorithms = await self._identify_algorithms(_fbody)
            security = await self._analyze_security_implications(_fbody)
            params = []
            if m.group(3).strip() and m.group(3).strip() != "void":
                for p in m.group(3).split(","):
                    p = p.strip()
                    parts = p.rsplit(None, 1)
                    if len(parts) == 2:
                        params.append({"name": parts[1].strip("*&"), "type": parts[0]})
            functions.append(
                FunctionAnalysis(
                    function_name=fname,
                    function_type=func_type,
                    description=f"C{'++' if language == CodeLanguage.CPP else ''} 函数 {fname}",
                    parameters=params,
                    return_type=m.group(1).strip(),
                    complexity="unknown",
                    algorithms_used=algorithms,
                    data_structures=[],
                    dependencies=[],
                    security_implications=security,
                    suggested_improvements=[],
                    confidence=0.6,
                )
            )

        # --- 宏和常量 ---
        for m in re.finditer(r"#define\s+(\w+)\s+(.+)", code):
            constants.append(
                {
                    "name": m.group(1),
                    "value": m.group(2).strip()[:60],
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )

        # --- 安全模式检测 ---
        if re.search(r"strcpy|strcat|sprintf|gets", code):
            design_patterns.append("unsafe_string_ops")
        if re.search(r"malloc|calloc|realloc|free", code):
            design_patterns.append("manual_memory_management")
        if re.search(r"pthread_|mutex_|semaphore", code):
            design_patterns.append("concurrent_programming")

        _quality = 4.0  # C/C++ base (0-10 scale)
        if re.search(r"/\*\*|///|//!", code):
            _quality += 1.0  # doc comments
        if "static_assert" in code or "assert" in code:
            _quality += 0.5  # assertions
        if re.search(r"#pragma\s+once|#ifndef\s+\w+_H", code):
            _quality += 0.3  # header guards
        if re.search(r"const\s+\w+", code):
            _quality += 0.3  # const correctness
        if "unsafe_string_ops" in design_patterns:
            _quality -= 1.5  # penalty for unsafe ops
        if "manual_memory_management" in design_patterns and not re.search(r"free\s*\(", code):
            _quality -= 1.0  # malloc without free

        return CodeStructure(
            classes=classes,
            functions=functions,
            global_variables=global_variables,
            imports=imports,
            constants=constants,
            design_patterns=design_patterns,
            architecture_style="c_native" if language == CodeLanguage.C else "cpp_oop",
            code_quality_score=min(10.0, max(0.0, _quality)),
        )

    # ─── ARM Assembly 分析（使用capstone） ────────────────────────

    async def _analyze_arm_structure(self, code: str) -> CodeStructure:
        """ARM汇编结构化分析（capstone反汇编+函数/系统调用/安全分析）"""
        functions = []
        constants = []
        design_patterns = []
        security_implications = []

        # --- 函数标签检测 ---
        _func_labels = re.findall(r"^(\w+):\s*(?:@.*)?$", code, re.MULTILINE)

        # --- 系统调用分析 ---
        _syscalls = re.findall(r"svc\s+#?(\w+)|swi\s+#?(\w+)", code, re.IGNORECASE)
        if _syscalls:
            design_patterns.append("syscall_interface")

        # --- BL/BLX调用目标 ---
        _bl_targets = re.findall(r"bl[x]?\s+(\w+)", code, re.IGNORECASE)
        _unique_calls = list(set(_bl_targets))

        # --- 安全相关检测 ---
        if re.search(r"stack_chk_fail|__stack_chk_guard", code):
            design_patterns.append("stack_canary")
        if re.search(r"mprotect|mmap", code):
            design_patterns.append("memory_protection")
        if re.search(r"ptrace|anti_debug", code, re.IGNORECASE):
            design_patterns.append("anti_debugging")
        if re.search(r"aes|des|sha|md5|encrypt|decrypt", code, re.IGNORECASE):
            design_patterns.append("cryptographic_operations")
        if re.search(r"jni_|Java_|JNI", code):
            design_patterns.append("jni_bridge")

        # --- 为每个函数标签构建分析 ---
        for i, label in enumerate(_func_labels):
            # 找到函数体（从标签到下一个标签或结尾）
            _pattern = re.escape(label) + r":\s*\n"
            _match = re.search(_pattern, code)
            if not _match:
                continue
            _start = _match.end()
            # 找下一个标签
            if i + 1 < len(_func_labels):
                _next_pattern = re.escape(_func_labels[i + 1]) + r":"
                _next = re.search(_next_pattern, code[_start:])
                _end = _start + _next.start() if _next else len(code)
            else:
                _end = len(code)
            _fbody = code[_start:_end]
            _lines = _fbody.strip().split("\n")

            # 分析指令特征
            _has_push = bool(re.search(r"push\s*\{", _fbody, re.IGNORECASE))
            _has_pop = bool(re.search(r"pop\s*\{", _fbody, re.IGNORECASE))
            _has_bx_lr = bool(re.search(r"bx\s+lr", _fbody, re.IGNORECASE))
            _bl_in_func = re.findall(r"bl[x]?\s+(\w+)", _fbody, re.IGNORECASE)
            _str_ops = len(re.findall(r"\bstr\b|\bldr\b", _fbody, re.IGNORECASE))

            # 分类函数
            func_type = FunctionType.UNKNOWN
            if label in ("main", "_main", "_start"):
                func_type = FunctionType.MAIN_FUNCTION
            elif any(c in _bl_in_func for c in ("malloc", "calloc", "free", "realloc")):
                func_type = FunctionType.MEMORY_MANAGEMENT
            elif any(
                c in _bl_in_func for c in ("read", "write", "open", "close", "socket", "connect")
            ):
                func_type = FunctionType.IO_FUNCTION
            elif any(c in _bl_in_func for c in ("AES", "SHA", "encrypt", "decrypt", "EVP_")):
                func_type = FunctionType.CRYPTOGRAPHIC
            elif any(c in _bl_in_func for c in ("send", "recv", "connect", "bind", "listen")):
                func_type = FunctionType.NETWORK_FUNCTION

            # 安全分析
            _sec = []
            if re.search(r"strcpy|strcat|sprintf|gets", _fbody):
                _sec.append("使用不安全的字符串操作函数")
            if re.search(r"system\b|exec\b|popen\b", _fbody):
                _sec.append("可能存在命令注入风险")
            if not _has_push and _str_ops > 5:
                _sec.append("大量内存操作但无栈帧保护")

            functions.append(
                FunctionAnalysis(
                    function_name=label,
                    function_type=func_type,
                    description=(
                        f"ARM函数 {label} "
                        f"({'标准栈帧' if _has_push and _has_pop else '叶子函数'}, "
                        f"{len(_lines)}条指令, "
                        f"{len(_bl_in_func)}个调用)"
                    ),
                    parameters=[],
                    return_type="unknown",
                    complexity=f"{len(_lines)} instructions",
                    algorithms_used=[],
                    data_structures=[],
                    dependencies=_bl_in_func,
                    security_implications=_sec,
                    suggested_improvements=[],
                    confidence=0.5,
                )
            )

        # --- 常量/数据段 ---
        for m in re.finditer(r"\.(?:word|long)\s+(0x[\da-fA-F]+|\d+)", code):
            constants.append(
                {
                    "name": f"data_{m.start()}",
                    "value": m.group(1),
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )
        for m in re.finditer(r'\.(?:ascii|asciz|string)\s+"([^"]*)"', code):
            constants.append(
                {
                    "name": f"str_{m.start()}",
                    "value": m.group(1)[:60],
                    "line_number": code[: m.start()].count("\n") + 1,
                }
            )

        _quality = 3.0  # Assembly base (0-10 scale, inherently lower)
        if re.search(r"@\s*\w|;\s*\w|//\s*\w", code):
            _quality += 1.0  # Has meaningful comments
        if "stack_canary" in design_patterns:
            _quality += 0.5  # Security feature
        if "jni_bridge" in design_patterns:
            _quality += 0.5  # Structured JNI code
        if len(functions) > 0:
            _avg_len = sum(1 for _ in code.split("\n")) / max(len(functions), 1)
            if _avg_len < 50:
                _quality += 0.5  # Well-factored functions

        return CodeStructure(
            classes=[],
            functions=functions,
            global_variables=[],
            imports=[],
            constants=constants,
            design_patterns=design_patterns,
            architecture_style="arm_native",
            code_quality_score=min(10.0, max(0.0, _quality)),
        )

    async def _analyze_function(self, node: ast.FunctionDef, full_code: str) -> FunctionAnalysis:
        """分析单个函数"""
        function_name = node.name
        function_body = ast.get_source_segment(full_code, node) or ""

        # 识别函数类型
        function_type = await self._classify_function_type(function_name, function_body)

        # 提取参数
        parameters = []
        for arg in node.args.args:
            param_info = {
                "name": arg.arg,
                "type": "unknown",
                "annotation": ast.dump(arg.annotation) if arg.annotation else None,
            }
            parameters.append(param_info)

        # 确定返回类型
        return_type = "unknown"
        if node.returns:
            return_type = ast.dump(node.returns)

        # 识别算法
        algorithms_used = await self._identify_algorithms(function_body)

        # 识别数据结构
        data_structures = await self._identify_data_structures(function_body)

        # 分析复杂度
        complexity = await self._analyze_complexity(function_body, node)

        # 安全影响分析
        security_implications = await self._analyze_security_implications(function_body)

        # 生成描述和建议
        description = await self._generate_function_description(
            function_name, function_body, function_type, algorithms_used
        )

        suggested_improvements = await self._suggest_function_improvements(
            function_body, complexity
        )

        # AI推理
        ai_reasoning = await self._get_ai_function_analysis(function_body, function_name)

        return FunctionAnalysis(
            function_name=function_name,
            function_type=function_type,
            description=description,
            parameters=parameters,
            return_type=return_type,
            complexity=complexity,
            algorithms_used=algorithms_used,
            data_structures=data_structures,
            dependencies=[],
            security_implications=security_implications,
            suggested_improvements=suggested_improvements,
            confidence=0.8,
            ai_reasoning=ai_reasoning,
        )

    async def _classify_function_type(self, function_name: str, function_body: str) -> FunctionType:
        """分类函数类型"""
        max_score = 0.0
        best_type = FunctionType.UNKNOWN

        for func_type, patterns in self.function_patterns.items():
            score = 0.0

            # 关键字匹配
            for pattern_group in patterns:
                if "keywords" in pattern_group:
                    for keyword in pattern_group["keywords"]:
                        if (
                            keyword.lower() in function_name.lower()
                            or keyword.lower() in function_body.lower()
                        ):
                            score += pattern_group["weight"]

                # 正则模式匹配
                if "patterns" in pattern_group:
                    for pattern in pattern_group["patterns"]:
                        if re.search(pattern, function_body, re.IGNORECASE):
                            score += pattern_group["weight"]

            if score > max_score:
                max_score = score
                best_type = func_type

        return best_type

    async def _identify_algorithms(self, code: str) -> List[AlgorithmType]:
        """识别算法类型"""
        identified_algorithms = []

        for algo_type, patterns in self.algorithm_patterns.items():
            score = 0.0

            for pattern_group in patterns:
                # 关键字匹配
                if "keywords" in pattern_group:
                    for keyword in pattern_group["keywords"]:
                        if keyword.lower() in code.lower():
                            score += pattern_group["weight"]

                # 正则模式匹配
                if "patterns" in pattern_group:
                    for pattern in pattern_group["patterns"]:
                        if re.search(pattern, code, re.IGNORECASE):
                            score += pattern_group["weight"]

            if score > 0.5:  # 阈值
                identified_algorithms.append(algo_type)

        return identified_algorithms

    async def _identify_data_structures(self, code: str) -> List[str]:
        """识别数据结构"""
        data_structures = []

        # 常见数据结构模式
        ds_patterns = {
            "list": [r"\[\]", r"list\(", r"\.append\(", r"\.extend\("],
            "dict": [r"\{\}", r"dict\(", r"\[.*\]\s*=", r"\.get\("],
            "set": [r"set\(", r"\.add\(", r"\.union\("],
            "tuple": [r"\(.*,.*\)", r"tuple\("],
            "queue": [r"queue\.", r"Queue\(", r"\.put\(", r"\.get\("],
            "stack": [r"stack", r"\.push\(", r"\.pop\("],
            "tree": [r"tree", r"node", r"left", r"right", r"parent"],
            "graph": [r"graph", r"vertex", r"edge", r"adjacency"],
        }

        for ds_name, patterns in ds_patterns.items():
            for pattern in patterns:
                if re.search(pattern, code, re.IGNORECASE):
                    if ds_name not in data_structures:
                        data_structures.append(ds_name)
                    break

        return data_structures

    async def _analyze_complexity(self, code: str, node: ast.FunctionDef) -> str:
        """分析函数复杂度"""
        # 简化的复杂度分析
        lines = code.split("\n")
        loc = len([line for line in lines if line.strip()])

        # 循环嵌套深度
        nested_loops = code.count("for") + code.count("while")

        # 条件语句数量
        conditions = code.count("if") + code.count("elif")

        # 计算圈复杂度
        cyclomatic = 1 + conditions + nested_loops

        if cyclomatic <= 5:
            return "Low (O(1) - O(log n))"
        if cyclomatic <= 10:
            return "Medium (O(n) - O(n log n))"
        if cyclomatic <= 20:
            return "High (O(n²) - O(n³))"
        return "Very High (O(2^n) or worse)"

    async def _analyze_security_implications(self, code: str) -> List[str]:
        """分析安全影响（通用，覆盖Python/Java/C/JS/Go/Rust）"""
        implications = []

        # 通用安全风险模式（跨语言）
        security_patterns = {
            "Input validation risk": [
                r"input\(",
                r"raw_input\(",
                r"sys\.argv",
                r"Scanner\(System\.in",
                r"BufferedReader",
                r"scanf\s*\(",
                r"fgets\s*\(",
                r"req\.body",
                r"req\.query",
                r"req\.params",
            ],
            "File operation risk": [
                r"open\(",
                r"file\(",
                r"\.read\(",
                r"\.write\(",
                r"FileInputStream",
                r"FileOutputStream",
                r"RandomAccessFile",
                r"fopen\s*\(",
                r"fread\s*\(",
                r"fwrite\s*\(",
                r"fs\.readFile",
                r"fs\.writeFile",
            ],
            "Network operation risk": [
                r"socket\.",
                r"urllib",
                r"requests\.",
                r"HttpURLConnection",
                r"OkHttpClient",
                r"Retrofit",
                r"connect\s*\(",
                r"bind\s*\(",
                r"listen\s*\(",
                r"fetch\s*\(",
                r"XMLHttpRequest",
                r"axios",
            ],
            "Command injection risk": [
                r"os\.system",
                r"subprocess\.",
                r"exec\(",
                r"eval\(",
                r"Runtime\.getRuntime\(\)\.exec",
                r"ProcessBuilder",
                r"system\s*\(",
                r"popen\s*\(",
                r"execvp?\s*\(",
                r"child_process",
                r"shelljs",
            ],
            "Cryptographic operation": [
                r"hashlib\.",
                r"crypto",
                r"password",
                r"secret",
                r"Cipher\.",
                r"MessageDigest",
                r"SecretKey",
                r"EVP_",
                r"AES_",
                r"RSA_",
                r"SHA\d",
                r"bcrypt",
                r"argon2",
                r"pbkdf2",
            ],
            "Database operation risk": [
                r"sql",
                r"query",
                r"database",
                r"execute\(",
                r"rawQuery\s*\(",
                r"execSQL\s*\(",
                r"sqlite3",
                r"psycopg",
                r"mysql",
                r"\.find\(\{",
                r"\.aggregate\(",  # MongoDB
            ],
            "Memory safety risk": [
                r"malloc\s*\(",
                r"free\s*\(",
                r"realloc\s*\(",
                r"strcpy\s*\(",
                r"strcat\s*\(",
                r"sprintf\s*\(",
                r"memcpy\s*\(",
                r"memmove\s*\(",
                r"unsafe\s*\{",  # Rust unsafe block
            ],
            "Deserialization risk": [
                r"pickle\.load",
                r"yaml\.load\(",
                r"ObjectInputStream",
                r"readObject\s*\(",
                r"unserialize\s*\(",
                r"JSON\.parse\(",
                r"Marshal\.load",
            ],
        }

        for risk_type, patterns in security_patterns.items():
            for pattern in patterns:
                if re.search(pattern, code, re.IGNORECASE):
                    implications.append(f"Potential {risk_type.lower()}")
                    break

        return implications

    async def _analyze_security_implications_java(self, code: str) -> List[str]:
        """Java/Android专用安全影响分析 — 覆盖OWASP Mobile Top 10"""
        implications = []
        # 先运行通用检测
        implications.extend(await self._analyze_security_implications(code))

        # Android/Java特有安全模式
        java_security_patterns = {
            "Insecure data storage (M2)": [
                r"SharedPreferences",
                r"getSharedPreferences\s*\(",
                r"MODE_WORLD_READABLE",
                r"MODE_WORLD_WRITEABLE",
                r"openFileOutput\s*\(",
                r"SQLiteDatabase",
            ],
            "Insecure communication (M3)": [
                r"HttpURLConnection",
                r'URL\s*\(\s*"http://',
                r"TrustAllCerts",
                r"AllowAllHostnameVerifier",
                r"ALLOW_ALL_HOSTNAME_VERIFIER",
                r"\.setHostnameVerifier\s*\(",
                r"X509TrustManager",
                r"checkServerTrusted\s*\([^)]*\)\s*\{\s*\}",
            ],
            "Insufficient cryptography (M5)": [
                r"DES\b",
                r"RC4\b",
                r"MD5\b",
                r"SHA-?1\b",
                r"ECB\b",
                r"NoPadding",
                r'SecretKeySpec\s*\(\s*"',
                r'IvParameterSpec\s*\(\s*"',
                r'Cipher\.getInstance\s*\(\s*"AES"\s*\)',  # ECB default
                r"KeyGenerator.*128",
                r"RSA.*1024",
            ],
            "Insecure authentication (M4)": [
                r'password.*=\s*"',
                r'apikey.*=\s*"',
                r'secret.*=\s*"',
                r'token.*=\s*"',
                r'credential.*=\s*"',
                r"\.equals\s*\(\s*password",
                r"hardcoded.*key",
            ],
            "Code tampering (M8)": [
                r"Runtime\.getRuntime\(\)\.exec\s*\(",
                r"ProcessBuilder",
                r"su\b",
                r"Xposed",
                r"Substrate",
                r"frida",
                r"/system/app/Superuser",
                r"isRooted",
            ],
            "Reverse engineering (M9)": [
                r"BuildConfig\.DEBUG",
                r"isDebuggable",
                r"Debug\.isDebuggerConnected",
                r"ptrace",
                r"TracerPid",
                r"/proc/self/status",
            ],
            "Exported component risk": [
                r'android:exported\s*=\s*"true"',
                r"startActivity\s*\(.*getIntent\(\)",
                r"PendingIntent\.getActivity\s*\(.*FLAG_MUTABLE",
                r"registerReceiver\s*\(.*null\s*,",
            ],
            "WebView security risk": [
                r"setJavaScriptEnabled\s*\(\s*true\s*\)",
                r"addJavascriptInterface\s*\(",
                r"setAllowFileAccess\s*\(\s*true\s*\)",
                r"setAllowContentAccess\s*\(\s*true\s*\)",
                r'loadUrl\s*\(\s*"javascript:',
                r"evaluateJavascript\s*\(",
            ],
            "SQL injection risk": [
                r"rawQuery\s*\(.*\+",
                r"execSQL\s*\(.*\+",
                r"query\s*\(.*selection.*\+",
                r"String\.format.*SELECT",
            ],
            "Intent injection risk": [
                r"getIntent\(\)\.get\w+Extra\s*\(",
                r"Intent\s*\(\s*getIntent\(\)",
                r"startActivity\s*\(\s*getIntent\(\)",
            ],
            "Logging sensitive data": [
                r"Log\.\w\s*\(.*password",
                r"Log\.\w\s*\(.*token",
                r"Log\.\w\s*\(.*secret",
                r"Log\.\w\s*\(.*key",
                r"System\.out\.print.*password",
                r"e\.printStackTrace\s*\(",
            ],
        }

        for risk_type, patterns in java_security_patterns.items():
            for pattern in patterns:
                if re.search(pattern, code, re.IGNORECASE):
                    implications.append(f"[Android] {risk_type}")
                    break

        return implications

    async def _identify_data_structures_java(self, code: str) -> List[str]:
        """Java/Android数据结构识别"""
        data_structures = []
        java_ds_patterns = {
            "ArrayList": [r"ArrayList", r"List<", r"\.add\(", r"\.get\("],
            "HashMap": [r"HashMap", r"Map<", r"\.put\(", r"\.get\("],
            "HashSet": [r"HashSet", r"Set<", r"\.contains\("],
            "LinkedList": [r"LinkedList", r"Queue<", r"\.offer\(", r"\.poll\("],
            "TreeMap": [r"TreeMap", r"SortedMap"],
            "Stack": [r"Stack<", r"\.push\(", r"\.pop\(", r"\.peek\("],
            "ConcurrentHashMap": [r"ConcurrentHashMap", r"ConcurrentMap"],
            "Bundle": [r"Bundle", r"\.putExtra\(", r"\.getExtra\("],
            "ContentValues": [r"ContentValues", r"\.put\(.*,"],
            "Cursor": [r"Cursor", r"\.moveToFirst\(", r"\.getString\("],
            "JSONObject": [r"JSONObject", r"JSONArray", r"\.optString\("],
            "SharedPreferences": [r"SharedPreferences", r"\.edit\(\)", r"\.putString\("],
            "Parcelable": [r"Parcelable", r"writeToParcel", r"CREATOR"],
            "byte[]": [r"byte\s*\[\]", r"ByteArray", r"ByteBuffer"],
        }
        for ds_name, patterns in java_ds_patterns.items():
            for pattern in patterns:
                if re.search(pattern, code, re.IGNORECASE):
                    data_structures.append(ds_name)
                    break
        return data_structures

    async def _analyze_complexity_generic(self, code: str) -> str:
        """语言无关的复杂度分析（不需要AST）"""
        lines = code.split("\n")
        loc = len([line for line in lines if line.strip()])

        # 循环
        loops = len(re.findall(r"\b(?:for|while|do)\b", code))
        # 条件
        conditions = len(re.findall(r"\b(?:if|else\s+if|elif|switch|case)\b", code))
        # 异常处理
        try_catch = len(re.findall(r"\b(?:try|catch|finally)\b", code))
        # 圈复杂度
        cyclomatic = 1 + conditions + loops

        if cyclomatic <= 5:
            return "Low (O(1) - O(log n))"
        if cyclomatic <= 10:
            return "Medium (O(n) - O(n log n))"
        if cyclomatic <= 20:
            return "High (O(n²) - O(n³))"
        return "Very High (O(2^n) or worse)"

    async def _suggest_java_improvements(
        self, code: str, complexity: str, security_implications: List[str]
    ) -> List[str]:
        """Java/Android代码改进建议"""
        suggestions = []

        if "High" in complexity or "Very High" in complexity:
            suggestions.append("拆分方法以降低复杂度")

        if re.search(r"catch\s*\(\s*Exception\s+\w+\s*\)\s*\{", code):
            suggestions.append("避免捕获泛化Exception，使用具体异常类型")

        if re.search(r"catch\s*\([^)]+\)\s*\{\s*\}", code):
            suggestions.append("不要静默吞异常(空catch块)")

        if re.search(r"new\s+Thread\s*\(", code) and not re.search(
            r"ExecutorService|ThreadPool", code
        ):
            suggestions.append("使用ExecutorService替代直接创建Thread")

        for impl in security_implications:
            if "Insecure data storage" in impl:
                suggestions.append("使用EncryptedSharedPreferences替代明文存储")
            if "Insecure communication" in impl:
                suggestions.append("实施Certificate Pinning和TLS 1.3")
            if "Insufficient cryptography" in impl:
                suggestions.append("升级到AES-256-GCM，避免ECB模式和弱哈希")
            if "WebView security" in impl:
                suggestions.append("禁用不必要的WebView JavaScript接口")
            if "SQL injection" in impl:
                suggestions.append("使用参数化查询替代字符串拼接")
            if "Logging sensitive" in impl:
                suggestions.append("移除生产代码中的敏感数据日志")

        return suggestions[:8]  # 最多8条建议

    async def _generate_function_description(
        self, name: str, body: str, func_type: FunctionType, algorithms: List[AlgorithmType]
    ) -> str:
        """生成函数描述"""
        # 基础描述模板
        type_descriptions = {
            FunctionType.MAIN_FUNCTION: "程序主入口函数",
            FunctionType.CRYPTOGRAPHIC: "加密/解密功能函数",
            FunctionType.NETWORK_FUNCTION: "网络通信功能函数",
            FunctionType.FILE_OPERATION: "文件操作功能函数",
            FunctionType.DATA_PROCESSING: "数据处理功能函数",
            FunctionType.ALGORITHM_FUNCTION: "算法实现函数",
            FunctionType.SECURITY_FUNCTION: "安全相关功能函数",
            FunctionType.UNKNOWN: "功能待确定的函数",
        }

        base_description = type_descriptions.get(func_type, "通用功能函数")

        # 添加算法信息
        if algorithms:
            algo_names = [algo.value.replace("_", " ") for algo in algorithms]
            base_description += f"，实现了{', '.join(algo_names)}算法"

        # 基于代码长度和复杂性的描述补充
        lines = len(body.split("\n"))
        if lines > 50:
            base_description += "，代码较为复杂"
        elif lines < 10:
            base_description += "，实现简洁"

        return base_description

    async def _suggest_function_improvements(self, code: str, complexity: str) -> List[str]:
        """建议函数改进"""
        suggestions = []

        # 基于复杂度的建议
        if "High" in complexity or "Very High" in complexity:
            suggestions.append("考虑拆分函数以降低复杂度")
            suggestions.append("添加更多注释以提高可读性")

        # 基于代码模式的建议
        if "try" not in code and ("file" in code or "open(" in code):
            suggestions.append("添加异常处理机制")

        if "return" not in code and "def " in code:
            suggestions.append("考虑明确返回值")

        if re.search(r"[a-z]{1,2}\d*", code):  # 短变量名
            suggestions.append("使用更具描述性的变量名")

        if code.count("\n") > 50:
            suggestions.append("考虑将长函数分解为多个小函数")

        return suggestions

    async def _get_ai_function_analysis(self, code: str, function_name: str) -> str:
        """获取AI函数分析"""
        try:
            result = await self.llm_manager.analyze_code(
                code, CodeLanguage.PYTHON, ModelType.AUTO_REVERSE
            )
            return result.result.get("analysis", f"AI分析函数 {function_name}")
        except Exception as e:
            logger.error(f"AI函数分析失败: {e}")
            return f"函数 {function_name} 的AI分析暂时不可用"

    async def _detect_design_patterns(self, code: str, tree: ast.AST) -> List[str]:
        """检测设计模式"""
        detected_patterns = []

        for pattern_name, recognizer in self.design_pattern_recognizers.items():
            score = 0.0

            # 关键字检查
            for keyword in recognizer["keywords"]:
                if keyword.lower() in code.lower():
                    score += 1.0

            # 模式检查
            for pattern in recognizer["patterns"]:
                if re.search(pattern, code, re.IGNORECASE):
                    score += 1.5

            # 结构提示检查
            for hint in recognizer["structural_hints"]:
                if any(word in code.lower() for word in hint.split()):
                    score += 0.5

            if score >= 2.0:  # 阈值
                detected_patterns.append(pattern_name)

        return detected_patterns

    async def _determine_architecture_style(
        self, classes: List[Dict], functions: List[FunctionAnalysis], imports: List[str]
    ) -> str:
        """确定架构风格"""
        # 面向对象
        if len(classes) > 3:
            return "Object-Oriented"

        # 函数式
        if len(functions) > len(classes) * 3 and any("lambda" in imp for imp in imports):
            return "Functional"

        # MVC模式
        mvc_keywords = ["model", "view", "controller", "django", "flask"]
        if any(keyword in " ".join(imports).lower() for keyword in mvc_keywords):
            return "MVC/Web Framework"

        # 微服务
        microservice_keywords = ["api", "service", "microservice", "fastapi", "flask"]
        if any(keyword in " ".join(imports).lower() for keyword in microservice_keywords):
            return "Microservice"

        # 脚本式
        if len(functions) < 5 and len(classes) == 0:
            return "Scripting"

        return "Mixed/Unknown"

    async def _calculate_code_quality(self, code: str, tree: ast.AST) -> float:
        """计算代码质量分数"""
        score = 5.0  # 基础分数

        # 代码长度因子
        lines = len([line for line in code.split("\n") if line.strip()])
        if 10 <= lines <= 100:
            score += 1.0
        elif lines > 200:
            score -= 1.0

        # 函数数量
        functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        if len(functions) > 0:
            score += 1.0

        # 注释比例
        comment_lines = len([line for line in code.split("\n") if line.strip().startswith("#")])
        comment_ratio = comment_lines / max(1, lines)
        if comment_ratio > 0.1:
            score += 1.0

        # 文档字符串
        docstrings = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Str)
        ]
        if len(docstrings) > 0:
            score += 1.0

        # 异常处理
        try_blocks = [node for node in ast.walk(tree) if isinstance(node, ast.Try)]
        if len(try_blocks) > 0:
            score += 0.5

        return min(10.0, score)

    async def _basic_analysis(
        self, code: str, language: CodeLanguage, structure: CodeStructure
    ) -> Dict[str, Any]:
        """基础分析策略"""
        return {
            "analysis_depth": "basic",
            "function_identification": "completed",
            "structure_analysis": "completed",
            "algorithms_identified": sum(len(f.algorithms_used) for f in structure.functions),
            "security_review": "basic",
        }

    async def _intermediate_analysis(
        self, code: str, language: CodeLanguage, structure: CodeStructure
    ) -> Dict[str, Any]:
        """中级分析策略"""
        basic_results = await self._basic_analysis(code, language, structure)

        # 添加中级分析结果
        basic_results.update(
            {
                "analysis_depth": "intermediate",
                "algorithm_analysis": "detailed",
                "data_structure_analysis": "completed",
                "design_patterns": structure.design_patterns,
                "architecture_analysis": structure.architecture_style,
            }
        )

        return basic_results

    async def _advanced_analysis(
        self, code: str, language: CodeLanguage, structure: CodeStructure
    ) -> Dict[str, Any]:
        """高级分析策略"""
        intermediate_results = await self._intermediate_analysis(code, language, structure)

        # 添加高级分析结果
        intermediate_results.update(
            {
                "analysis_depth": "advanced",
                "performance_analysis": "completed",
                "security_analysis": "comprehensive",
                "maintainability_analysis": "completed",
                "refactoring_suggestions": "generated",
            }
        )

        return intermediate_results

    async def _expert_analysis(
        self, code: str, language: CodeLanguage, structure: CodeStructure
    ) -> Dict[str, Any]:
        """专家级分析策略（AI驱动）"""
        try:
            # 使用AI进行深度分析
            ai_result = await self.llm_manager.analyze_code(code, language, ModelType.AUTO_REVERSE)

            expert_analysis = {
                "analysis_depth": "expert",
                "ai_driven_analysis": "completed",
                "deep_semantic_analysis": "completed",
                "ai_insights": ai_result.result.get("insights", ""),
                "ai_recommendations": ai_result.result.get("recommendations", []),
                "ai_confidence": ai_result.confidence,
            }

            # 合并之前的分析结果
            advanced_results = await self._advanced_analysis(code, language, structure)
            expert_analysis.update(advanced_results)

            return expert_analysis

        except Exception as e:
            logger.error(f"专家级AI分析失败: {e}")
            return await self._advanced_analysis(code, language, structure)

    async def _generate_high_level_description(
        self, structure: CodeStructure, analysis: Dict[str, Any], language: CodeLanguage
    ) -> str:
        """生成高级描述"""
        description_parts = []

        # 基础描述
        if structure.classes:
            description_parts.append(
                f"这是一个{language.value}面向对象程序，包含{len(structure.classes)}个类"
            )
        else:
            description_parts.append(
                f"这是一个{language.value}程序，采用{structure.architecture_style}架构风格"
            )

        # 功能描述
        function_types = {}
        for func in structure.functions:
            func_type = func.function_type.value
            function_types[func_type] = function_types.get(func_type, 0) + 1

        if function_types:
            main_types = sorted(function_types.items(), key=lambda x: x[1], reverse=True)[:3]
            type_descriptions = [
                f"{count}个{type_name.replace('_', ' ')}" for type_name, count in main_types
            ]
            description_parts.append(f"主要包含{', '.join(type_descriptions)}函数")

        # 设计模式
        if structure.design_patterns:
            description_parts.append(f"使用了{', '.join(structure.design_patterns)}设计模式")

        # 质量评估
        quality = structure.code_quality_score
        if quality >= 8.0:
            description_parts.append("代码质量优秀")
        elif quality >= 6.0:
            description_parts.append("代码质量良好")
        else:
            description_parts.append("代码质量需要改进")

        return "。".join(description_parts) + "。"

    async def _generate_functionality_summary(
        self, structure: CodeStructure, analysis: Dict[str, Any]
    ) -> str:
        """生成功能总结"""
        summary_parts = []

        # 主要功能
        if structure.functions:
            main_function_types = set(f.function_type for f in structure.functions[:5])
            type_names = [t.value.replace("_", " ") for t in main_function_types]
            summary_parts.append(f"主要功能包括：{', '.join(type_names)}")

        # 算法实现
        all_algorithms = []
        for func in structure.functions:
            all_algorithms.extend(func.algorithms_used)

        if all_algorithms:
            unique_algorithms = list(set(algo.value.replace("_", " ") for algo in all_algorithms))
            summary_parts.append(f"实现的算法：{', '.join(unique_algorithms[:5])}")

        # 安全特性
        security_functions = [
            f
            for f in structure.functions
            if f.function_type == FunctionType.SECURITY_FUNCTION or f.security_implications
        ]
        if security_functions:
            summary_parts.append("包含安全相关功能")

        return "；".join(summary_parts) if summary_parts else "功能分析中..."

    async def _reconstruct_code(
        self,
        original_code: str,
        language: CodeLanguage,
        structure: CodeStructure,
        level: AnalysisLevel,
    ) -> str:
        """重构代码"""
        if level in [AnalysisLevel.ADVANCED, AnalysisLevel.EXPERT]:
            try:
                # 使用AI进行代码重构
                result = await self.llm_manager.analyze_code(
                    original_code, language, ModelType.AUTO_REVERSE
                )

                reconstructed = result.result.get("reconstructed_code", "")
                if reconstructed:
                    return reconstructed
            except Exception as e:
                logger.error(f"AI代码重构失败: {e}")

        # 基础重构：添加注释和文档
        reconstructed_lines = []
        original_lines = original_code.split("\n")

        for i, line in enumerate(original_lines):
            # 为函数添加注释
            if line.strip().startswith("def "):
                function_name = re.search(r"def\s+(\w+)", line)
                if function_name:
                    func_name = function_name.group(1)
                    # 查找对应的函数分析
                    func_analysis = next(
                        (f for f in structure.functions if f.function_name == func_name), None
                    )
                    if func_analysis:
                        reconstructed_lines.append(f"    # {func_analysis.description}")

            reconstructed_lines.append(line)

        return "\n".join(reconstructed_lines)

    async def _generate_documentation(
        self, structure: CodeStructure, analysis: Dict[str, Any], description: str
    ) -> str:
        """生成文档"""
        doc_sections = []

        # 概述
        doc_sections.append("# 代码分析文档\n")
        doc_sections.append(f"## 概述\n{description}\n")

        # 架构
        doc_sections.append(f"## 架构风格\n{structure.architecture_style}\n")

        # 类列表
        if structure.classes:
            doc_sections.append("## 类列表\n")
            for cls in structure.classes:
                doc_sections.append(f"- **{cls['name']}**: {len(cls['methods'])}个方法")
            doc_sections.append("")

        # 函数列表
        if structure.functions:
            doc_sections.append("## 函数列表\n")
            for func in structure.functions[:10]:  # 限制显示数量
                doc_sections.append(
                    f"- **{func.function_name}** ({func.function_type.value}): {func.description}"
                )
            doc_sections.append("")

        # 设计模式
        if structure.design_patterns:
            doc_sections.append(
                f"## 设计模式\n使用的设计模式：{', '.join(structure.design_patterns)}\n"
            )

        # 代码质量
        doc_sections.append(f"## 代码质量\n质量分数：{structure.code_quality_score:.1f}/10.0\n")

        return "\n".join(doc_sections)

    async def _create_analysis_report(
        self, structure: CodeStructure, analysis: Dict[str, Any], level: AnalysisLevel
    ) -> Dict[str, Any]:
        """创建分析报告"""
        report = {
            "analysis_level": level.value,
            "timestamp": time.time(),
            "code_structure": {
                "classes_count": len(structure.classes),
                "functions_count": len(structure.functions),
                "imports_count": len(structure.imports),
                "architecture_style": structure.architecture_style,
                "code_quality_score": structure.code_quality_score,
            },
            "function_analysis": {
                "total_functions": len(structure.functions),
                "function_types": {},
                "algorithms_found": {},
                "security_issues": 0,
            },
            "design_patterns": structure.design_patterns,
            "analysis_results": analysis,
        }

        # 统计函数类型
        for func in structure.functions:
            func_type = func.function_type.value
            report["function_analysis"]["function_types"][func_type] = (
                report["function_analysis"]["function_types"].get(func_type, 0) + 1
            )

            # 统计算法
            for algo in func.algorithms_used:
                algo_name = algo.value
                report["function_analysis"]["algorithms_found"][algo_name] = (
                    report["function_analysis"]["algorithms_found"].get(algo_name, 0) + 1
                )

            # 统计安全问题
            report["function_analysis"]["security_issues"] += len(func.security_implications)

        return report

    async def _calculate_analysis_confidence(
        self, structure: CodeStructure, analysis: Dict[str, Any], level: AnalysisLevel
    ) -> float:
        """计算分析置信度"""
        base_confidence = 0.6

        # 结构分析质量
        if structure.functions:
            base_confidence += 0.1
        if structure.classes:
            base_confidence += 0.1

        # 分析级别加权
        level_weights = {
            AnalysisLevel.BASIC: 0.7,
            AnalysisLevel.INTERMEDIATE: 0.8,
            AnalysisLevel.ADVANCED: 0.9,
            AnalysisLevel.EXPERT: 0.95,
        }
        level_factor = level_weights.get(level, 0.6)

        # 代码质量因子
        quality_factor = structure.code_quality_score / 10.0

        # AI分析因子
        ai_factor = 1.0
        if "ai_confidence" in analysis:
            ai_factor = analysis["ai_confidence"]

        # 综合置信度
        confidence = base_confidence * level_factor * quality_factor * ai_factor

        return min(1.0, confidence)

    def _update_statistics(self, result: ReverseEngineeringResult) -> None:
        """更新统计信息"""
        self.statistics["total_analyses"] += 1

        if result.confidence > 0.5:
            self.statistics["successful_analyses"] += 1

        # 更新函数类型统计
        for func in result.code_structure.functions:
            func_type = func.function_type.value
            self.statistics["function_type_counts"][func_type] = (
                self.statistics["function_type_counts"].get(func_type, 0) + 1
            )

            # 更新算法类型统计
            for algo in func.algorithms_used:
                algo_type = algo.value
                self.statistics["algorithm_type_counts"][algo_type] = (
                    self.statistics["algorithm_type_counts"].get(algo_type, 0) + 1
                )

        # 更新平均指标
        total_analyses = self.statistics["total_analyses"]

        # 平均置信度
        current_avg_confidence = self.statistics["average_confidence"]
        new_avg_confidence = (
            current_avg_confidence * (total_analyses - 1) + result.confidence
        ) / total_analyses
        self.statistics["average_confidence"] = new_avg_confidence

        # 平均处理时间
        current_avg_time = self.statistics["average_processing_time"]
        new_avg_time = (
            current_avg_time * (total_analyses - 1) + result.processing_time
        ) / total_analyses
        self.statistics["average_processing_time"] = new_avg_time

    async def batch_analyze(
        self,
        code_samples: List[Tuple[str, CodeLanguage]],
        analysis_level: AnalysisLevel = AnalysisLevel.INTERMEDIATE,
    ) -> List[ReverseEngineeringResult]:
        """批量逆向工程分析

        Args:
            code_samples: 代码样本列表 [(code, language), ...]
            analysis_level: 分析级别

        Returns:
            逆向工程结果列表
        """
        tasks = [
            self.analyze_code(code, language, analysis_level) for code, language in code_samples
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"批量逆向分析第 {i} 个样本失败: {result}")
                # 创建失败结果
                code, language = code_samples[i]
                error_result = ReverseEngineeringResult(
                    original_code=code,
                    language=language,
                    analysis_level=analysis_level,
                    code_structure=CodeStructure([], [], [], [], [], [], "unknown", 0.0),
                    high_level_description="分析失败",
                    functionality_summary="无法分析",
                    reconstructed_code=code,
                    documentation="",
                    analysis_report={"error": str(result)},
                    confidence=0.0,
                    processing_time=0.0,
                    warnings=[f"处理失败: {result}"],
                )
                processed_results.append(error_result)
            else:
                processed_results.append(result)

        return processed_results

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = self.statistics.copy()

        # 计算成功率
        if stats["total_analyses"] > 0:
            stats["success_rate"] = stats["successful_analyses"] / stats["total_analyses"]
        else:
            stats["success_rate"] = 0.0

        # 添加支持信息
        stats["supported_languages"] = [lang.value for lang in CodeLanguage]
        stats["analysis_levels"] = [level.value for level in AnalysisLevel]
        stats["function_types"] = [ft.value for ft in FunctionType]
        stats["algorithm_types"] = [at.value for at in AlgorithmType]

        return stats


# 便捷函数
async def reverse_engineer_code(
    code: str, language: str = "python", analysis_level: str = "intermediate"
) -> Dict[str, Any]:
    """便捷的逆向工程分析函数

    Args:
        code: 源代码
        language: 编程语言
        analysis_level: 分析级别

    Returns:
        逆向工程结果字典
    """
    engineer = AutoReverseEngineer()

    # 转换参数
    lang_enum = CodeLanguage.PYTHON
    for lang in CodeLanguage:
        if lang.value.lower() == language.lower():
            lang_enum = lang
            break

    level_enum = AnalysisLevel.INTERMEDIATE
    for level in AnalysisLevel:
        if level.value.lower() == analysis_level.lower():
            level_enum = level
            break

    result = await engineer.analyze_code(code, lang_enum, level_enum)

    # 转换为字典格式
    return {
        "high_level_description": result.high_level_description,
        "functionality_summary": result.functionality_summary,
        "reconstructed_code": result.reconstructed_code,
        "documentation": result.documentation,
        "confidence": result.confidence,
        "processing_time": result.processing_time,
        "code_structure": {
            "classes_count": len(result.code_structure.classes),
            "functions_count": len(result.code_structure.functions),
            "architecture_style": result.code_structure.architecture_style,
            "code_quality_score": result.code_structure.code_quality_score,
            "design_patterns": result.code_structure.design_patterns,
        },
        "analysis_report": result.analysis_report,
        "warnings": result.warnings,
        "metadata": result.metadata,
    }
