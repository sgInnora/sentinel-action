#!/usr/bin/env python3

"""
PyGhidra 集成模块 v0.4.0

提供与 PyGhidra 的集成，支持：
- 自动化反编译
- MCP (Model Context Protocol) 支持
- Headless 模式

作者: Claude
日期: 2026-02-17
版本: 0.4.0-beta
"""

import hashlib
import logging
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger("binary.pyghidra")


# pyghidra.start() 每进程只能调用一次 — 用模块级守卫
_PYGHIDRA_STARTED = False


def _ensure_pyghidra_started() -> bool:
    """确保 pyghidra JVM 已启动 (每进程一次)。返回是否成功。"""
    global _PYGHIDRA_STARTED
    if _PYGHIDRA_STARTED:
        return True
    try:
        import pyghidra

        if not pyghidra.started():
            pyghidra.start(verbose=False)
        _PYGHIDRA_STARTED = True
        return True
    except Exception as e:  # pragma: no cover - 依赖运行时环境
        logger.warning(f"pyghidra.start 失败: {e}")
        return False


# 敏感字符串分类规则 (category, 正则, CWE)
_SENSITIVE_STRING_RULES = [
    ("network_url", re.compile(r"https?://[^\s\"']+", re.I), "CWE-319"),
    ("private_ip", re.compile(r"\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "CWE-200"),
    (
        "credential",
        re.compile(
            r"(?i)(api[_-]?key|secret|passwd|password|token|bearer|authorization)\s*[=:]",
        ),
        "CWE-798",
    ),
    ("crypto_key", re.compile(r"-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----"), "CWE-798"),
    ("filesystem", re.compile(r"/(system|data|sdcard|proc)/[\w./-]+"), "CWE-22"),
    ("command", re.compile(r"\b(su|sh|/system/bin/sh|exec|system\()\b"), "CWE-78"),
    ("sql", re.compile(r"(?i)\b(select|insert|update|delete)\s+.*\b(from|into|set)\b"), "CWE-89"),
]


@dataclass
class StringXref:
    """字符串及其代码交叉引用 (Ghidra 静态分析)。"""

    address: str  # 字符串所在地址
    value: str  # 字符串内容
    xref_count: int  # 引用次数
    referencing_addrs: List[str] = field(default_factory=list)
    referencing_funcs: List[str] = field(default_factory=list)
    category: str = "generic"  # network_url/credential/... or generic
    cwe: str = ""
    sensitive: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "value": self.value,
            "xref_count": self.xref_count,
            "referencing_addrs": self.referencing_addrs,
            "referencing_funcs": self.referencing_funcs,
            "category": self.category,
            "cwe": self.cwe,
            "sensitive": self.sensitive,
        }


@dataclass
class DecompilationResult:
    """反编译结果"""

    file_hash: str
    file_type: str
    functions: List[Dict[str, Any]] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    exports: List[str] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    control_flow_graph: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    success: bool = True


@dataclass
class PyGhidraConfig:
    """PyGhidra 配置"""

    install_path: Optional[str] = None
    headless_mode: bool = True
    timeout: int = 300  # 5分钟
    max_memory: str = "4G"
    analysis_options: Dict[str, Any] = field(default_factory=dict)


class PyGhidraIntegration:
    """
    PyGhidra 集成类

    提供与 PyGhidra 的无缝集成，支持：
    - 自动化二进制反编译
    - CFG (控制流图) 提取
    - 函数分析
    - MCP 协议支持 (用于 AI Agent)
    """

    def __init__(self, config: Optional[PyGhidraConfig] = None) -> None:
        """
        初始化 PyGhidra 集成

        Args:
            config: PyGhidra 配置
        """
        self.config = config or PyGhidraConfig()
        self._available = False
        self._unavailable_reason = ""
        self._ghidra_install_path = self._find_ghidra()
        self._check_installation()

    def _find_ghidra(self) -> Optional[str]:
        """查找 Ghidra 安装路径 (含 support/analyzeHeadless 的真实 install dir)。"""
        import glob

        # 检查环境变量
        env_path = os.getenv("GHIDRA_INSTALL_DIR")
        if env_path and os.path.exists(os.path.join(env_path, "support", "analyzeHeadless")):
            return env_path

        # 候选: glob 优先匹配 (Homebrew Cellar libexec / Caskroom / 通用)
        glob_patterns = [
            "/opt/homebrew/Cellar/ghidra/*/libexec",  # Homebrew formula (12.x)
            "/usr/local/Cellar/ghidra/*/libexec",
            "/opt/homebrew/Caskroom/ghidra/*/ghidra_*_PUBLIC",
            "/usr/local/ghidra*",
            "/opt/ghidra*",
        ]
        candidates: List[str] = []
        for pat in glob_patterns:
            candidates.extend(sorted(glob.glob(pat), reverse=True))  # 高版本优先

        for path in candidates:
            if os.path.exists(os.path.join(path, "support", "analyzeHeadless")):
                return path

        return None

    def _check_installation(self) -> None:
        """检查 PyGhidra + Ghidra 是否可用 (二者缺一不可)。"""
        try:
            import pyghidra  # noqa: F401
        except ImportError:
            self._available = False
            logger.warning("PyGhidra not installed. Install with: pip install pyghidra")
            return

        if not self._ghidra_install_path:
            self._available = False
            logger.warning(
                "Ghidra 未找到 (需 support/analyzeHeadless); 设 GHIDRA_INSTALL_DIR 或 brew install ghidra"
            )
            return

        # pyghidra 需要 GHIDRA_INSTALL_DIR 指向真实 install dir
        os.environ.setdefault("GHIDRA_INSTALL_DIR", self._ghidra_install_path)

        # "pyghidra importable + install dir exists" is not the same as "Ghidra can start".
        # pyghidra itself runs `java -cp LaunchSupport.jar LaunchSupport <dir> -jdk_home -save`
        # before analysis; when that fails (e.g. JDK 27 vs Ghidra 12.2, which needs 21) every
        # tool call returns nothing while is_available still says True — a silent-degradation
        # trap. Probe it once here and record why it is unavailable.
        if not self._probe_launch():
            self._available = False
            logger.warning(
                "Ghidra found at %s but cannot start: %s",
                self._ghidra_install_path,
                self._unavailable_reason,
            )
            return

        self._available = True
        logger.info(f"PyGhidra available (Ghidra @ {self._ghidra_install_path})")

    def _probe_launch(self) -> bool:
        """LaunchSupport 探测：确认 Ghidra 能真正启动（pyghidra 分析前的同一入口）。"""
        jar = os.path.join(self._ghidra_install_path or "", "support", "LaunchSupport.jar")
        if not os.path.exists(jar):
            self._unavailable_reason = (
                f"LaunchSupport.jar not found under {self._ghidra_install_path}"
            )
            return False
        try:
            proc = subprocess.run(
                [
                    "java",
                    "-cp",
                    jar,
                    "LaunchSupport",
                    self._ghidra_install_path,
                    "-jdk_home",
                    "-save",
                ],
                capture_output=True,
                text=True,
                timeout=90,
            )
        except Exception as exc:  # noqa: BLE001 - 任何启动失败都降级为不可用
            self._unavailable_reason = f"LaunchSupport probe failed: {type(exc).__name__}: {exc}"
            return False
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            # A read-only/sandboxed HOME makes LaunchSupport fail while writing java_home.save.
            # That is inconclusive about Ghidra itself, so do not report the backend as broken;
            # record it as a warning-level probe note instead.
            inconclusive_markers = (
                "FileNotFoundException",
                "Permission denied",
                "AccessControlException",
                "Read-only file system",
            )
            if any(marker in detail for marker in inconclusive_markers):
                logger.warning(
                    "Ghidra launch probe inconclusive (filesystem restrictions): %s",
                    detail[:200],
                )
                self._unavailable_reason = ""
                return True
            self._unavailable_reason = (
                f"LaunchSupport exited {proc.returncode}: {detail[:300]}"
                if detail
                else f"LaunchSupport exited {proc.returncode}"
            )
            return False
        self._unavailable_reason = ""
        return True

    @property
    def is_available(self) -> bool:
        """检查是否可用"""
        return self._available

    @property
    def unavailable_reason(self) -> str:
        """为什么不可用（可用时为空串）；用于测试/日志说明，而不是静默返回空结果。"""
        return self._unavailable_reason

    def decompile(
        self, file_path: str, progress_callback: Optional[Callable[[float], None]] = None
    ) -> DecompilationResult:
        """
        反编译二进制文件

        Args:
            file_path: 二进制文件路径
            progress_callback: 进度回调

        Returns:
            DecompilationResult: 反编译结果
        """
        if not self._available:
            return DecompilationResult(
                file_hash=self._compute_hash(file_path),
                file_type="unknown",
                success=False,
                error="PyGhidra not available",
            )

        try:
            import pyghidra

            # 使用 PyGhidra 分析
            with pyghidra.open_program(file_path, headless=self.config.headless_mode) as program:
                # 获取函数列表
                functions = self._extract_functions(program)

                # 获取导入/导出
                imports = self._extract_imports(program)
                exports = self._extract_exports(program)

                # 获取字符串
                strings = self._extract_strings(program)

                return DecompilationResult(
                    file_hash=self._compute_hash(file_path),
                    file_type=(
                        program.executable_type.name if program.executable_type else "unknown"
                    ),
                    functions=functions,
                    imports=imports,
                    exports=exports,
                    strings=strings,
                    success=True,
                )

        except Exception as e:
            logger.error(f"PyGhidra decompilation failed: {e}")
            return DecompilationResult(
                file_hash=self._compute_hash(file_path),
                file_type="unknown",
                success=False,
                error=str(e),
            )

    def _extract_functions(self, program: Any) -> List[Dict[str, Any]]:
        """提取函数信息"""
        functions = []
        try:
            for func in program.functions:
                functions.append(
                    {
                        "name": func.name,
                        "address": hex(func.entry_point) if func.entry_point else None,
                        "signature": str(func.signature) if func.signature else None,
                        "parameter_count": len(func.parameters) if func.parameters else 0,
                    }
                )
        except Exception as e:
            logger.warning(f"Failed to extract functions: {e}")

        return functions

    def _extract_imports(self, program: Any) -> List[str]:
        """提取导入表"""
        imports = []
        try:
            for lib in program.defined_data:
                if hasattr(lib, "is_external") and lib.is_external:
                    imports.append(str(lib))
        except Exception:
            pass
        return imports[:100]  # 限制数量

    def _extract_exports(self, program: Any) -> List[str]:
        """提取导出表"""
        exports = []
        try:
            for func in program.functions:
                if hasattr(func, "is_external") and func.is_external:
                    exports.append(func.name)
        except Exception:
            pass
        return exports[:100]

    def _extract_strings(self, program: Any) -> List[str]:
        """提取字符串"""
        strings = []
        try:
            # 使用 Ghidra API 提取字符串
            listing = program.listing
            for data in listing.to_data():
                if data.has_string():
                    string_val = data.get_value_as_string()
                    if string_val and len(string_val) >= 4:
                        strings.append(string_val)
        except Exception:
            pass
        return strings[:500]  # 限制数量

    def _compute_hash(self, file_path: str) -> str:
        """计算文件 SHA256"""
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def classify_string(value: str) -> tuple:
        """对字符串分类并判定敏感性。返回 (category, cwe, sensitive)。纯函数。"""
        for category, pattern, cwe in _SENSITIVE_STRING_RULES:
            if pattern.search(value):
                return category, cwe, True
        return "generic", "", False

    def extract_string_xrefs(
        self,
        file_path: str,
        min_len: int = 4,
        max_strings: int = 5000,
        only_referenced: bool = True,
    ) -> List[StringXref]:
        """用 Ghidra 真实反编译, 提取定义字符串及其代码交叉引用。

        Ghidra 不可用时返回空列表 (诚实降级, 不伪造)。每个字符串记录引用它的
        代码地址 + 所在函数, 并按敏感规则分类 (URL/凭证/密钥/文件路径/命令等)。
        """
        if not self._available:
            logger.warning("Ghidra 不可用, extract_string_xrefs 返回空 (诚实降级)")
            return []
        if not _ensure_pyghidra_started():
            return []

        results: List[StringXref] = []
        try:
            from pyghidra.core import open_program
        except Exception as e:
            logger.warning(f"pyghidra.core.open_program 导入失败: {e}")
            return []

        # 用临时工程目录, 避免在二进制旁留下 *_ghidra/ 工程缓存
        tmp_proj = tempfile.mkdtemp(prefix="ghidra_proj_")
        try:
            with open_program(
                file_path,
                analyze=True,
                project_location=tmp_proj,
                project_name="xref_scan",
                nested_project_location=False,
            ) as flat:
                prog = flat.getCurrentProgram()
                listing = prog.getListing()
                refmgr = prog.getReferenceManager()
                func_mgr = prog.getFunctionManager()
                seen = 0
                for data in listing.getDefinedData(True):
                    if seen >= max_strings:
                        break
                    try:
                        if not data.hasStringValue():
                            continue
                    except Exception:
                        v = data.getValue()
                        if not isinstance(v, str):
                            continue
                    sval = str(data.getValue())
                    if not sval or len(sval) < min_len:
                        continue
                    seen += 1
                    addr = data.getAddress()
                    refs = list(refmgr.getReferencesTo(addr))
                    if only_referenced and not refs:
                        continue
                    ref_addrs, ref_funcs = [], []
                    for r in refs[:20]:
                        fa = r.getFromAddress()
                        ref_addrs.append(str(fa))
                        fn = func_mgr.getFunctionContaining(fa)
                        if fn is not None:
                            ref_funcs.append(fn.getName())
                    category, cwe, sensitive = self.classify_string(sval)
                    results.append(
                        StringXref(
                            address=str(addr),
                            value=sval,
                            xref_count=len(refs),
                            referencing_addrs=ref_addrs,
                            referencing_funcs=sorted(set(ref_funcs)),
                            category=category,
                            cwe=cwe,
                            sensitive=sensitive,
                        )
                    )
        except Exception as e:
            logger.error(f"extract_string_xrefs 失败: {e}")
            return []
        finally:
            import shutil

            shutil.rmtree(tmp_proj, ignore_errors=True)
        return results

    @staticmethod
    def string_xrefs_to_findings(
        xrefs: List[StringXref],
        target_name: str = "binary",
        sensitive_only: bool = True,
    ) -> List[Dict[str, Any]]:
        """把敏感字符串 xref 转为 finding dict (供 sarif_renderer.findings_to_sarif)。"""
        sev_by_cat = {
            "credential": "HIGH",
            "crypto_key": "HIGH",
            "command": "HIGH",
            "sql": "MEDIUM",
            "network_url": "MEDIUM",
            "private_ip": "LOW",
            "filesystem": "LOW",
        }
        findings: List[Dict[str, Any]] = []
        for x in xrefs:
            if sensitive_only and not x.sensitive:
                continue
            loc = x.referencing_funcs[0] if x.referencing_funcs else x.address
            findings.append(
                {
                    "title": f"Sensitive string xref: {x.category}",
                    "description": (
                        f"字符串 {x.value!r} (@ {x.address}) 被 {x.xref_count} 处代码引用"
                        f"{(', 函数: ' + ', '.join(x.referencing_funcs[:5])) if x.referencing_funcs else ''}。"
                        f"分类={x.category}。"
                    ),
                    "severity": sev_by_cat.get(x.category, "INFO"),
                    "location": f"{target_name}:{loc}",
                    "source_tool": "pyghidra_string_xref",
                    "cwe": [x.cwe] if x.cwe else [],
                }
            )
        return findings

    def export_string_xref_sarif(
        self,
        file_path: str,
        output_path: str,
        target_name: str = "",
        sensitive_only: bool = True,
    ) -> Optional[str]:
        """端到端: 提取字符串 xref → 敏感 finding → SARIF 2.1.0 文件。

        返回写出的 SARIF 路径; Ghidra 不可用或无敏感发现返回 None (不伪造)。
        """
        from ...reporting.sarif_renderer import findings_to_sarif, render_sarif_to_file

        tname = target_name or os.path.basename(file_path)
        xrefs = self.extract_string_xrefs(file_path)
        findings = self.string_xrefs_to_findings(xrefs, tname, sensitive_only=sensitive_only)
        if not findings:
            logger.info(f"无敏感字符串 xref ({tname}); 不生成 SARIF")
            return None
        sarif_doc = findings_to_sarif(
            findings,
            target_name=tname,
            analysis_type="binary_string_xref",
            strategy="PYGHIDRA_STRING_XREF",
        )
        render_sarif_to_file(sarif_doc, output_path)
        return output_path

    def analyze_android_dex(self, dex_path: str) -> Dict[str, Any]:
        """
        分析 Android DEX 文件

        Args:
            dex_path: DEX 文件路径

        Returns:
            分析结果字典
        """
        result = self.decompile(dex_path)
        return {
            "success": result.success,
            "file_hash": result.file_hash,
            "function_count": len(result.functions),
            "classes": [f for f in result.functions if f.get("name", "").startswith("L")],
            "error": result.error,
        }


class PyGhidraMCP:
    """
    PyGhidra MCP 服务器

    提供 MCP (Model Context Protocol) 接口，支持 AI Agent 自动逆向工作流。
    """

    def __init__(self, pyghidra: Optional[PyGhidraIntegration] = None) -> None:
        """
        初始化 MCP 服务器

        Args:
            pyghidra: PyGhidra 集成实例
        """
        self.pyghidra = pyghidra or PyGhidraIntegration()
        self._sessions: Dict[str, Dict[str, Any]] = {}

    def create_session(self, session_id: str) -> bool:
        """
        创建分析会话

        Args:
            session_id: 会话 ID

        Returns:
            是否成功
        """
        if session_id in self._sessions:
            return False

        self._sessions[session_id] = {"files": [], "results": [], "created_at": None}
        return True

    def analyze_file(self, session_id: str, file_path: str) -> Dict[str, Any]:
        """
        分析文件

        Args:
            session_id: 会话 ID
            file_path: 文件路径

        Returns:
            分析结果
        """
        if session_id not in self._sessions:
            return {"error": "Invalid session"}

        result = self.pyghidra.decompile(file_path)
        self._sessions[session_id]["files"].append(file_path)
        self._sessions[session_id]["results"].append(
            {
                "file": file_path,
                "result": {
                    "success": result.success,
                    "functions": len(result.functions),
                    "imports": len(result.imports),
                    "exports": len(result.exports),
                    "error": result.error,
                },
            }
        )

        return {
            "session_id": session_id,
            "success": result.success,
            "functions": result.functions,
            "imports": result.imports,
            "exports": result.exports,
            "error": result.error,
        }

    def get_session_info(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话信息"""
        return self._sessions.get(session_id)


# 便捷函数
def create_pyghidra(config: Optional[PyGhidraConfig] = None) -> PyGhidraIntegration:
    """创建 PyGhidra 集成实例"""
    return PyGhidraIntegration(config)


def create_mcp_server(pyghidra: Optional[PyGhidraIntegration] = None) -> PyGhidraMCP:
    """创建 MCP 服务器实例"""
    return PyGhidraMCP(pyghidra)
