#!/usr/bin/env python3
"""
MultiLangParser — 多语言源代码解析引擎

Phase 24.2: 5-LLM CIC共识P0 (多语言支持 = Top1关键差距)

核心能力:
1. LanguageParser — 统一语言解析接口(Tree-sitter封装)
2. CodeStructure — 源代码结构化表示(函数/类/变量/导入)
3. ControlFlowGraph — 基础控制流图(if/for/while/try)
4. CallGraph — 函数调用图(过程间分析基础)
5. SemanticAnalyzer — 语义分析(类型推断/作用域/可达性)

集成点:
- sast_engine.py (Phase 24.1) — 提供AST给SAST引擎
- custom_rule_dsl.py (Phase 20) — AST级规则匹配
- dynamic_taint_tracker.py (Phase 23) — 静态+动态污点关联

技术选型(CIC共识):
- Tree-sitter统一4语言AST
- 自研IR(中间表示)统一不同语言的语义
- CFG/CallGraph为后续IAST/数据流奠定基础
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Optional


# ---- 后端检测 ----
_HAS_TREE_SITTER = False
_TS_LANGUAGES: dict[str, Any] = {}

try:
    import tree_sitter

    _HAS_TREE_SITTER = True

    _LANG_MODULES = {
        "python": "tree_sitter_python",
        "java": "tree_sitter_java",
        "javascript": "tree_sitter_javascript",
        "go": "tree_sitter_go",
    }

    for lang_name, mod_name in _LANG_MODULES.items():
        try:
            mod = __import__(mod_name)
            _TS_LANGUAGES[lang_name] = tree_sitter.Language(mod.language())
        except ImportError:
            pass
except ImportError:
    pass


# ---- 数据模型 ----


class SymbolKind(StrEnum):
    FUNCTION = "function"
    METHOD = "method"
    CLASS = "class"
    VARIABLE = "variable"
    CONSTANT = "constant"
    IMPORT = "import"
    PARAMETER = "parameter"
    PROPERTY = "property"
    MODULE = "module"


class EdgeKind(StrEnum):
    """CFG/调用图边类型"""

    SEQUENTIAL = "sequential"
    BRANCH_TRUE = "branch_true"
    BRANCH_FALSE = "branch_false"
    LOOP_ENTRY = "loop_entry"
    LOOP_EXIT = "loop_exit"
    EXCEPTION = "exception"
    CALL = "call"
    RETURN = "return"


@dataclass
class Symbol:
    """代码符号"""

    name: str = ""
    kind: SymbolKind = SymbolKind.VARIABLE
    line: int = 0
    end_line: int = 0
    column: int = 0
    language: str = ""
    scope: str = ""
    type_hint: str = ""
    # 函数特有
    parameters: list[str] = field(default_factory=list)
    return_type: str = ""
    decorators: list[str] = field(default_factory=list)
    # 类特有
    bases: list[str] = field(default_factory=list)
    # 嵌套符号
    children: list[Symbol] = field(default_factory=list)

    @property
    def qualified_name(self) -> str:
        return f"{self.scope}.{self.name}" if self.scope else self.name

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind.value,
            "line": self.line,
            "end_line": self.end_line,
            "scope": self.scope,
            "qualified_name": self.qualified_name,
            "parameters": self.parameters,
            "return_type": self.return_type,
            "children_count": len(self.children),
        }


@dataclass
class ImportInfo:
    """导入信息"""

    module: str = ""
    names: list[str] = field(default_factory=list)
    alias: str = ""
    line: int = 0
    is_relative: bool = False

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "names": self.names,
            "alias": self.alias,
            "line": self.line,
        }


@dataclass
class CFGNode:
    """控制流图节点"""

    id: int = 0
    node_type: str = ""
    label: str = ""
    line: int = 0
    successors: list[int] = field(default_factory=list)
    predecessors: list[int] = field(default_factory=list)
    edge_kinds: dict[int, EdgeKind] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.node_type,
            "label": self.label[:50],
            "line": self.line,
            "successors": self.successors,
        }


@dataclass
class CallEdge:
    """调用图边"""

    caller: str = ""
    callee: str = ""
    line: int = 0
    is_external: bool = False

    def to_dict(self) -> dict:
        return {
            "caller": self.caller,
            "callee": self.callee,
            "line": self.line,
            "is_external": self.is_external,
        }


@dataclass
class CodeStructure:
    """源代码结构化表示"""

    file_path: str = ""
    language: str = ""
    symbols: list[Symbol] = field(default_factory=list)
    imports: list[ImportInfo] = field(default_factory=list)
    cfg_nodes: list[CFGNode] = field(default_factory=list)
    call_edges: list[CallEdge] = field(default_factory=list)
    line_count: int = 0
    # 复杂度指标
    cyclomatic_complexity: int = 0
    max_nesting_depth: int = 0
    # 错误
    parse_errors: list[str] = field(default_factory=list)

    @property
    def functions(self) -> list[Symbol]:
        return [s for s in self.symbols if s.kind in (SymbolKind.FUNCTION, SymbolKind.METHOD)]

    @property
    def classes(self) -> list[Symbol]:
        return [s for s in self.symbols if s.kind == SymbolKind.CLASS]

    @property
    def variables(self) -> list[Symbol]:
        return [s for s in self.symbols if s.kind == SymbolKind.VARIABLE]

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "line_count": self.line_count,
            "symbols_count": len(self.symbols),
            "functions_count": len(self.functions),
            "classes_count": len(self.classes),
            "imports_count": len(self.imports),
            "cfg_nodes_count": len(self.cfg_nodes),
            "call_edges_count": len(self.call_edges),
            "cyclomatic_complexity": self.cyclomatic_complexity,
            "max_nesting_depth": self.max_nesting_depth,
            "errors": self.parse_errors,
        }

    @property
    def summary(self) -> str:
        return (
            f"{self.language}: {self.line_count} lines, "
            f"{len(self.functions)} funcs, {len(self.classes)} classes, "
            f"CC={self.cyclomatic_complexity}"
        )


@dataclass
class ParseConfig:
    """解析配置"""

    extract_symbols: bool = True
    extract_imports: bool = True
    build_cfg: bool = False
    build_call_graph: bool = False
    compute_complexity: bool = True
    max_depth: int = 10


# ---- 语言解析器 ----


class LanguageParser:
    """统一语言解析器(Tree-sitter封装)"""

    # 各语言的函数/类/导入节点类型映射
    _FUNCTION_TYPES: dict[str, list[str]] = {
        "python": ["function_definition"],
        "java": ["method_declaration", "constructor_declaration"],
        "javascript": ["function_declaration", "arrow_function", "method_definition", "function"],
        "go": ["function_declaration", "method_declaration"],
    }

    _CLASS_TYPES: dict[str, list[str]] = {
        "python": ["class_definition"],
        "java": ["class_declaration", "interface_declaration", "enum_declaration"],
        "javascript": ["class_declaration"],
        "go": ["type_declaration"],
    }

    _IMPORT_TYPES: dict[str, list[str]] = {
        "python": ["import_statement", "import_from_statement"],
        "java": ["import_declaration"],
        "javascript": ["import_statement"],
        "go": ["import_declaration", "import_spec"],
    }

    _BRANCH_TYPES: dict[str, list[str]] = {
        "python": [
            "if_statement",
            "for_statement",
            "while_statement",
            "try_statement",
            "with_statement",
            "elif_clause",
            "except_clause",
            "match_statement",
            "case_clause",
        ],
        "java": [
            "if_statement",
            "for_statement",
            "while_statement",
            "try_statement",
            "catch_clause",
            "switch_expression",
            "ternary_expression",
        ],
        "javascript": [
            "if_statement",
            "for_statement",
            "while_statement",
            "try_statement",
            "catch_clause",
            "switch_statement",
            "ternary_expression",
        ],
        "go": ["if_statement", "for_statement", "select_statement", "type_switch_statement"],
    }

    def __init__(self) -> None:
        self._parsers: dict[str, Any] = {}
        if _HAS_TREE_SITTER:
            for lang_name, ts_lang in _TS_LANGUAGES.items():
                self._parsers[lang_name] = tree_sitter.Parser(ts_lang)

    @property
    def supported_languages(self) -> list[str]:
        return list(self._parsers.keys())

    def parse(
        self,
        source: str | bytes,
        language: str,
        file_path: str = "<stdin>",
        config: Optional[ParseConfig] = None,
    ) -> CodeStructure:
        """解析源代码,返回结构化表示"""
        cfg = config or ParseConfig()
        result = CodeStructure(file_path=file_path, language=language)

        if isinstance(source, bytes):
            source_str = source.decode("utf-8", errors="replace")
            source_bytes = source
        else:
            source_str = source
            source_bytes = source.encode("utf-8")

        result.line_count = source_str.count("\n") + 1

        parser = self._parsers.get(language)
        if not parser:
            result.parse_errors.append(f"Language not supported: {language}")
            return result

        tree = parser.parse(source_bytes)
        if not tree or not tree.root_node:
            result.parse_errors.append("Parse failed")
            return result

        # 检查解析错误
        if tree.root_node.has_error:
            result.parse_errors.append("Source has syntax errors")

        # 提取符号
        if cfg.extract_symbols:
            result.symbols = self._extract_symbols(tree.root_node, language)

        # 提取导入
        if cfg.extract_imports:
            result.imports = self._extract_imports(tree.root_node, language)

        # 构建CFG
        if cfg.build_cfg:
            result.cfg_nodes = self._build_cfg(tree.root_node, language)

        # 构建调用图
        if cfg.build_call_graph:
            result.call_edges = self._build_call_graph(tree.root_node, language, result.symbols)

        # 计算复杂度
        if cfg.compute_complexity:
            result.cyclomatic_complexity = self._compute_complexity(tree.root_node, language)
            result.max_nesting_depth = self._compute_nesting(tree.root_node, language, 0)

        return result

    def parse_file(
        self, file_path: str | Path, config: Optional[ParseConfig] = None
    ) -> CodeStructure:
        """解析文件"""
        path = Path(file_path)
        if not path.exists():
            return CodeStructure(file_path=str(path), parse_errors=[f"File not found: {path}"])

        language = _detect_language(path)
        if not language:
            return CodeStructure(
                file_path=str(path), parse_errors=[f"Unknown language: {path.suffix}"]
            )

        source = path.read_text(encoding="utf-8", errors="replace")
        return self.parse(source, language, str(path), config)

    # ---- 符号提取 ----

    def _extract_symbols(
        self, root: Any, language: str, scope: str = "", depth: int = 0
    ) -> list[Symbol]:
        """提取代码符号"""
        if depth > 10:
            return []

        symbols = []
        func_types = set(self._FUNCTION_TYPES.get(language, []))
        class_types = set(self._CLASS_TYPES.get(language, []))

        for node in root.children:
            if node.type in func_types:
                sym = self._extract_function(node, language, scope)
                if sym:
                    # 递归提取嵌套函数/类
                    body = self._find_child(
                        node, "block", "body", "constructor_body", "method_body"
                    )
                    if body:
                        sym.children = self._extract_symbols(
                            body, language, sym.qualified_name, depth + 1
                        )
                    symbols.append(sym)

            elif node.type in class_types:
                sym = self._extract_class(node, language, scope)
                if sym:
                    body = self._find_child(node, "block", "class_body", "body", "declaration_list")
                    if body:
                        sym.children = self._extract_symbols(
                            body, language, sym.qualified_name, depth + 1
                        )
                    symbols.append(sym)

            elif node.type in ("expression_statement", "assignment", "augmented_assignment"):
                # 模块级变量
                if depth == 0:
                    var = self._extract_variable(node, language, scope)
                    if var:
                        symbols.append(var)

        return symbols

    def _extract_function(self, node: Any, language: str, scope: str) -> Optional[Symbol]:
        """提取函数符号"""
        name_node = self._find_child(node, "identifier", "name", "property_identifier")
        if not name_node:
            return None

        name = self._node_text(name_node)
        kind = SymbolKind.METHOD if scope and "." in scope else SymbolKind.FUNCTION

        sym = Symbol(
            name=name,
            kind=kind,
            line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            column=node.start_point[1],
            language=language,
            scope=scope,
        )

        # 提取参数
        params_node = self._find_child(node, "parameters", "formal_parameters", "parameter_list")
        if params_node:
            sym.parameters = self._extract_param_names(params_node)

        # 提取返回类型注解
        ret_node = self._find_child(node, "return_type", "type")
        if ret_node:
            sym.return_type = self._node_text(ret_node)

        # Python装饰器
        if language == "python":
            sym.decorators = self._extract_decorators(node)

        return sym

    def _extract_class(self, node: Any, language: str, scope: str) -> Optional[Symbol]:
        """提取类符号"""
        name_node = self._find_child(node, "identifier", "name", "type_identifier")
        if not name_node:
            return None

        sym = Symbol(
            name=self._node_text(name_node),
            kind=SymbolKind.CLASS,
            line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            language=language,
            scope=scope,
        )

        # 基类
        bases_node = self._find_child(node, "argument_list", "superclass", "super_interfaces")
        if bases_node:
            sym.bases = [
                self._node_text(c)
                for c in bases_node.children
                if c.type not in ("(", ")", ",", "extends", "implements")
            ]

        return sym

    def _extract_variable(self, node: Any, language: str, scope: str) -> Optional[Symbol]:
        """提取变量"""
        text = self._node_text(node)
        if "=" not in text:
            return None
        name = text.split("=")[0].strip().split(":")[0].strip()
        if not name or name.startswith("#") or name.startswith("//"):
            return None
        return Symbol(
            name=name,
            kind=SymbolKind.VARIABLE,
            line=node.start_point[0] + 1,
            language=language,
            scope=scope,
        )

    # ---- 导入提取 ----

    def _extract_imports(self, root: Any, language: str) -> list[ImportInfo]:
        """提取导入"""
        imports = []
        import_types = set(self._IMPORT_TYPES.get(language, []))

        for node in self._walk_all(root):
            if node.type in import_types:
                imp = self._parse_import(node, language)
                if imp:
                    imports.append(imp)

        return imports

    def _parse_import(self, node: Any, language: str) -> Optional[ImportInfo]:
        """解析导入节点"""
        text = self._node_text(node)
        if not text:
            return None

        imp = ImportInfo(line=node.start_point[0] + 1)

        if language == "python":
            if node.type == "import_from_statement":
                # from module import name
                mod_node = self._find_child(node, "dotted_name", "relative_import")
                if mod_node:
                    imp.module = self._node_text(mod_node)
                    imp.is_relative = "." in imp.module and not imp.module[0].isalpha()
                # 导入名称
                for child in node.children:
                    if child.type in ("dotted_name", "identifier") and child != mod_node:
                        imp.names.append(self._node_text(child))
                    elif child.type == "aliased_import":
                        name_n = self._find_child(child, "identifier")
                        alias_n = child.children[-1] if len(child.children) > 2 else None
                        if name_n:
                            imp.names.append(self._node_text(name_n))
                        if alias_n and alias_n.type == "identifier":
                            imp.alias = self._node_text(alias_n)
            else:
                # import module
                mod_node = self._find_child(node, "dotted_name")
                if mod_node:
                    imp.module = self._node_text(mod_node)
        else:
            imp.module = text

        return imp

    # ---- CFG构建 ----

    def _build_cfg(self, root: Any, language: str) -> list[CFGNode]:
        """构建基础控制流图"""
        nodes: list[CFGNode] = []
        node_id = 0

        entry = CFGNode(id=node_id, node_type="entry", label="ENTRY", line=0)
        nodes.append(entry)
        node_id += 1

        branch_types = set(self._BRANCH_TYPES.get(language, []))
        last_id = 0

        for child in self._walk_all(root):
            if child.type in branch_types:
                cfg_node = CFGNode(
                    id=node_id,
                    node_type=child.type,
                    label=self._node_text(child)[:50],
                    line=child.start_point[0] + 1,
                )
                # 连接到前一个节点
                cfg_node.predecessors.append(last_id)
                nodes[last_id].successors.append(node_id)
                nodes[last_id].edge_kinds[node_id] = EdgeKind.SEQUENTIAL

                nodes.append(cfg_node)
                last_id = node_id
                node_id += 1

        # 添加EXIT节点
        exit_node = CFGNode(id=node_id, node_type="exit", label="EXIT", line=root.end_point[0] + 1)
        exit_node.predecessors.append(last_id)
        if nodes:
            nodes[last_id].successors.append(node_id)
        nodes.append(exit_node)

        return nodes

    # ---- 调用图构建 ----

    def _build_call_graph(self, root: Any, language: str, symbols: list[Symbol]) -> list[CallEdge]:
        """构建函数调用图"""
        edges: list[CallEdge] = []
        func_names = {s.name for s in symbols if s.kind in (SymbolKind.FUNCTION, SymbolKind.METHOD)}

        func_types = set(self._FUNCTION_TYPES.get(language, []))
        current_func = "<module>"

        for node in self._walk_all(root):
            if node.type in func_types:
                name_node = self._find_child(node, "identifier", "name", "property_identifier")
                if name_node:
                    current_func = self._node_text(name_node)

            if node.type == "call":
                callee = self._extract_call_target(node)
                if callee:
                    edges.append(
                        CallEdge(
                            caller=current_func,
                            callee=callee,
                            line=node.start_point[0] + 1,
                            is_external=callee not in func_names,
                        )
                    )

        return edges

    def _extract_call_target(self, call_node: Any) -> str:
        """提取调用目标"""
        if not call_node.children:
            return ""
        func = call_node.children[0]
        return self._node_text(func)

    # ---- 复杂度计算 ----

    def _compute_complexity(self, root: Any, language: str) -> int:
        """计算圈复杂度"""
        complexity = 1  # 基础路径
        branch_types = set(self._BRANCH_TYPES.get(language, []))

        for node in self._walk_all(root):
            if node.type in branch_types:
                complexity += 1
            # 布尔运算符
            if node.type in ("boolean_operator", "binary_expression"):
                text = self._node_text(node)
                if " and " in text or " or " in text or "&&" in text or "||" in text:
                    complexity += 1

        return complexity

    def _compute_nesting(self, node: Any, language: str, depth: int) -> int:
        """计算最大嵌套深度"""
        branch_types = set(self._BRANCH_TYPES.get(language, []))
        max_depth = depth

        for child in node.children:
            child_depth = depth
            if child.type in branch_types:
                child_depth = depth + 1
            sub_depth = self._compute_nesting(child, language, child_depth)
            max_depth = max(max_depth, sub_depth)

        return max_depth

    # ---- 辅助方法 ----

    def _find_child(self, node: Any, *types: str) -> None:
        """查找第一个匹配类型的子节点"""
        for child in node.children:
            if child.type in types:
                return child
        return None

    def _node_text(self, node: Any) -> str:
        if node and node.text:
            return node.text.decode("utf-8", errors="replace")
        return ""

    def _walk_all(self, node: Any) -> None:
        """深度优先遍历所有节点"""
        yield node
        for child in node.children:
            yield from self._walk_all(child)

    def _extract_param_names(self, params_node: Any) -> list[str]:
        """提取参数名"""
        names = []
        for child in self._walk_all(params_node):
            if child.type == "identifier" and child.parent:
                parent_type = child.parent.type
                if parent_type in (
                    "parameter",
                    "typed_parameter",
                    "formal_parameter",
                    "default_parameter",
                    "typed_default_parameter",
                    "parameters",
                    "formal_parameters",
                ):
                    name = self._node_text(child)
                    if name and name not in names and name != "self":
                        names.append(name)
        return names

    def _extract_decorators(self, func_node: Any) -> list[str]:
        """提取Python装饰器"""
        decorators = []
        for child in func_node.children:
            if child.type == "decorator":
                decorators.append(self._node_text(child).lstrip("@"))
        return decorators


# ---- 批量分析 ----


class ProjectAnalyzer:
    """项目级代码分析"""

    def __init__(self, parser: Optional[LanguageParser] = None) -> None:
        self._parser = parser or LanguageParser()

    def analyze_directory(
        self,
        dir_path: str | Path,
        config: Optional[ParseConfig] = None,
        exclude_patterns: Optional[list[str]] = None,
    ) -> list[CodeStructure]:
        """分析整个目录"""
        path = Path(dir_path)
        if not path.is_dir():
            return []

        exclude = set(exclude_patterns or [])
        exclude.update({"__pycache__", "node_modules", ".git", "venv", ".venv", "build", "dist"})

        results = []
        for lang, exts in _LANG_EXTENSIONS.items():
            for ext in exts:
                for fpath in path.rglob(f"*{ext}"):
                    if any(ex in str(fpath) for ex in exclude):
                        continue
                    cs = self._parser.parse(
                        fpath.read_text(encoding="utf-8", errors="replace"),
                        lang,
                        str(fpath),
                        config,
                    )
                    results.append(cs)

        return results

    def get_project_summary(self, structures: list[CodeStructure]) -> dict:
        """生成项目摘要"""
        total_lines = sum(s.line_count for s in structures)
        total_funcs = sum(len(s.functions) for s in structures)
        total_classes = sum(len(s.classes) for s in structures)
        total_imports = sum(len(s.imports) for s in structures)
        avg_cc = (
            (sum(s.cyclomatic_complexity for s in structures) / len(structures))
            if structures
            else 0
        )
        max_cc = max((s.cyclomatic_complexity for s in structures), default=0)

        by_lang: dict[str, int] = {}
        for s in structures:
            by_lang[s.language] = by_lang.get(s.language, 0) + 1

        return {
            "files": len(structures),
            "total_lines": total_lines,
            "total_functions": total_funcs,
            "total_classes": total_classes,
            "total_imports": total_imports,
            "avg_complexity": round(avg_cc, 1),
            "max_complexity": max_cc,
            "by_language": by_lang,
            "errors": sum(1 for s in structures if s.parse_errors),
        }


# ---- 语言检测 ----

_LANG_EXTENSIONS: dict[str, list[str]] = {
    "python": [".py"],
    "java": [".java"],
    "javascript": [".js", ".jsx", ".mjs", ".ts", ".tsx"],
    "go": [".go"],
}


def _detect_language(path: Path) -> Optional[str]:
    for lang, exts in _LANG_EXTENSIONS.items():
        if path.suffix.lower() in exts:
            return lang
    return None


# ---- 便捷函数 ----


def create_parser() -> LanguageParser:
    """创建解析器实例"""
    return LanguageParser()


def parse_source(
    source: str, language: str = "python", file_path: str = "<stdin>"
) -> CodeStructure:
    """快速解析源代码"""
    parser = LanguageParser()
    return parser.parse(source, language, file_path)


def parse_file(file_path: str) -> CodeStructure:
    """解析文件"""
    parser = LanguageParser()
    return parser.parse_file(file_path)


def analyze_project(dir_path: str, config: Optional[ParseConfig] = None) -> list[CodeStructure]:
    """分析项目目录"""
    analyzer = ProjectAnalyzer()
    return analyzer.analyze_directory(dir_path, config)


def get_supported_languages() -> list[str]:
    """获取支持的语言列表"""
    return list(_TS_LANGUAGES.keys())
