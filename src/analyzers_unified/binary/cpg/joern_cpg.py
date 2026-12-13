"""Joern-backed Code Property Graph (CPG) analyzer.

封装 Joern CLI (``joern-parse`` + ``joern``), 提供:

- :meth:`JoernCPGAnalyzer.generate_cpg` — 由 C/C++ 源码生成 CPG (``cpg.bin``)
- :meth:`JoernCPGAnalyzer.query` — 对 CPG 执行任意 Joern-QL (Scala) 查询
- :meth:`JoernCPGAnalyzer.find_calls` — 便捷: 按名称正则查找调用点
- :meth:`JoernCPGAnalyzer.find_taint_flows` — 便捷: source→sink 过程间/跨文件污点流

Joern 是 JVM 工具，需本地安装 ``joern-cli``。未安装时所有入口
**graceful fallback**: 返回 ``backend_status="unavailable"`` 的结果对象而非抛异常
(遵循项目规则 #12 backend_status 标记)。

实测 Joern 调用契约 (2026-06-15 验证):

- ``joern-parse <src_or_dir> -o <cpg.bin>`` 生成 CPG
- ``joern --script <file.sc>`` 执行查询；脚本内 ``importCpg("<abs>")`` 载入图，
  结果 ``println`` 到 stdout (JVM warning 走 stderr)
- ``reachableByFlows`` 支持跨函数/跨文件过程间数据流
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence


# 输出标记 — 用于从 joern stdout (混杂 banner/日志) 中切出查询结果
_RESULT_BEGIN = "===SENTINEL_JOERN_BEGIN==="
_RESULT_END = "===SENTINEL_JOERN_END==="
_FLOW_PREFIX = "SENTINEL_FLOW\t"

# 默认 joern-cli 安装位置候选 (按优先级)
_DEFAULT_JOERN_HOMES = (
    os.environ.get("SENTINEL_JOERN_HOME", ""),
    os.path.expanduser("~/Documents/code/tools/joern/joern-cli"),
    os.path.expanduser("~/bin/joern/joern-cli"),
    "/opt/joern/joern-cli",
)


@dataclass
class CPGResult:
    """:meth:`JoernCPGAnalyzer.generate_cpg` 的结果。"""

    success: bool
    backend_status: str  # "real" | "unavailable"
    cpg_path: Optional[str] = None
    stdout: str = ""
    error: Optional[str] = None
    duration_sec: float = 0.0


@dataclass
class QueryResult:
    """:meth:`JoernCPGAnalyzer.query` 的结果。"""

    success: bool
    backend_status: str  # "real" | "unavailable"
    lines: List[str] = field(default_factory=list)
    raw_stdout: str = ""
    error: Optional[str] = None
    duration_sec: float = 0.0


@dataclass
class TaintFlow:
    """一条 source→sink 污点数据流路径。"""

    source_code: str
    sink_code: str
    path: List[str] = field(default_factory=list)

    @property
    def length(self) -> int:
        return len(self.path)


class JoernCPGAnalyzer:
    """基于 Joern 的 CPG 语义查询引擎。

    Args:
        joern_home: ``joern-cli`` 目录 (含 ``joern`` / ``joern-parse`` 可执行)。
            None 时按 :data:`_DEFAULT_JOERN_HOMES` + ``PATH`` 自动探测。
        timeout: 单次 joern 子进程超时 (秒)。
        max_heap: JVM 最大堆，如 ``"64g"``。None 时用 joern 默认值。
            大型代码库建议 ``"64g"`` (见 feature_list G27 note)。
    """

    def __init__(
        self,
        joern_home: Optional[str] = None,
        timeout: int = 300,
        max_heap: Optional[str] = None,
    ) -> None:
        self.timeout = timeout
        self.max_heap = max_heap
        self.joern_home = self._resolve_home(joern_home)
        self.joern_bin: Optional[str] = None
        self.joern_parse_bin: Optional[str] = None
        if self.joern_home:
            self.joern_bin = self._find_exe(self.joern_home, "joern")
            self.joern_parse_bin = self._find_exe(self.joern_home, "joern-parse")

    # ── 探测 ────────────────────────────────────────────────────────────

    @staticmethod
    def _resolve_home(joern_home: Optional[str]) -> Optional[str]:
        candidates = ([joern_home] if joern_home else []) + list(_DEFAULT_JOERN_HOMES)
        for cand in candidates:
            if cand and Path(cand).is_dir():
                return str(Path(cand))
        # 退回 PATH 探测: joern 在 PATH 时, 其父目录即 home
        on_path = shutil.which("joern")
        if on_path:
            return str(Path(on_path).resolve().parent)
        return None

    @staticmethod
    def _find_exe(home: str, name: str) -> Optional[str]:
        # joern-cli 内直接可执行；也兼容 PATH
        local = Path(home) / name
        if local.is_file() and os.access(local, os.X_OK):
            return str(local)
        on_path = shutil.which(name)
        return on_path

    def is_available(self) -> bool:
        """Joern 是否可用 (joern + joern-parse 均找到)。"""
        return bool(self.joern_bin and self.joern_parse_bin)

    def _heap_flags(self) -> List[str]:
        return [f"-J-Xmx{self.max_heap}"] if self.max_heap else []

    # ── CPG 生成 ─────────────────────────────────────────────────────────

    def generate_cpg(
        self,
        source_path: str,
        output_path: Optional[str] = None,
    ) -> CPGResult:
        """由源码 (文件或目录) 生成 CPG。

        Args:
            source_path: C/C++ 源文件或源码目录。
            output_path: 输出 ``cpg.bin`` 路径。None 时在临时目录生成。

        Returns:
            CPGResult；Joern 未安装时 ``backend_status="unavailable"``。
        """
        if not self.is_available():
            return CPGResult(
                success=False,
                backend_status="unavailable",
                error="Joern not installed (joern-cli not found)",
            )

        src = Path(source_path)
        if not src.exists():
            return CPGResult(
                success=False,
                backend_status="real",
                error=f"source_path does not exist: {source_path}",
            )

        if output_path is None:
            tmp_dir = tempfile.mkdtemp(prefix="sentinel_cpg_")
            output_path = str(Path(tmp_dir) / "cpg.bin")
        else:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        cmd = [
            self.joern_parse_bin,
            *self._heap_flags(),
            str(src),
            "-o",
            output_path,
        ]
        start = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return CPGResult(
                success=False,
                backend_status="real",
                error=f"joern-parse timed out after {self.timeout}s",
                duration_sec=time.monotonic() - start,
            )
        duration = time.monotonic() - start

        produced = Path(output_path).is_file()
        if proc.returncode == 0 and produced:
            return CPGResult(
                success=True,
                backend_status="real",
                cpg_path=output_path,
                stdout=proc.stdout,
                duration_sec=duration,
            )
        return CPGResult(
            success=False,
            backend_status="real",
            cpg_path=output_path if produced else None,
            stdout=proc.stdout,
            error=(proc.stderr or proc.stdout or "joern-parse failed").strip()[-2000:],
            duration_sec=duration,
        )

    # ── 查询 ────────────────────────────────────────────────────────────

    def query(self, cpg_path: str, query_body: str) -> QueryResult:
        """对已生成的 CPG 执行 Joern-QL (Scala) 查询。

        ``query_body`` 为 Scala 语句，应将结果 ``println`` 输出。本方法负责
        ``importCpg`` 载入图并用标记切出 ``query_body`` 产生的输出行。

        Args:
            cpg_path: ``generate_cpg`` 产出的 ``cpg.bin`` 路径。
            query_body: Scala 查询语句 (可访问 ``cpg`` 变量)。

        Returns:
            QueryResult；``lines`` 为标记之间的非空输出行。
        """
        if not self.is_available():
            return QueryResult(
                success=False,
                backend_status="unavailable",
                error="Joern not installed (joern-cli not found)",
            )
        if not Path(cpg_path).is_file():
            return QueryResult(
                success=False,
                backend_status="real",
                error=f"cpg_path does not exist: {cpg_path}",
            )

        abs_cpg = str(Path(cpg_path).resolve())
        script = (
            f'importCpg("{abs_cpg}")\n'
            f'println("{_RESULT_BEGIN}")\n'
            f"{query_body}\n"
            f'println("{_RESULT_END}")\n'
        )
        script_file = tempfile.NamedTemporaryFile(
            mode="w", suffix=".sc", prefix="sentinel_q_", delete=False
        )
        try:
            script_file.write(script)
            script_file.close()
            cmd = [self.joern_bin, *self._heap_flags(), "--script", script_file.name]
            start = time.monotonic()
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return QueryResult(
                    success=False,
                    backend_status="real",
                    error=f"joern query timed out after {self.timeout}s",
                    duration_sec=time.monotonic() - start,
                )
            duration = time.monotonic() - start
            lines = self._extract_result(proc.stdout)
            if proc.returncode != 0 and lines is None:
                return QueryResult(
                    success=False,
                    backend_status="real",
                    raw_stdout=proc.stdout,
                    error=(proc.stderr or "joern query failed").strip()[-2000:],
                    duration_sec=duration,
                )
            return QueryResult(
                success=True,
                backend_status="real",
                lines=lines or [],
                raw_stdout=proc.stdout,
                duration_sec=duration,
            )
        finally:
            try:
                os.unlink(script_file.name)
            except OSError:
                pass

    @staticmethod
    def _extract_result(stdout: str) -> Optional[List[str]]:
        """从 joern stdout 切出标记之间的非空行。无标记返回 None。"""
        if _RESULT_BEGIN not in stdout or _RESULT_END not in stdout:
            return None
        body = stdout.split(_RESULT_BEGIN, 1)[1].split(_RESULT_END, 1)[0]
        return [ln.strip() for ln in body.splitlines() if ln.strip()]

    # ── 便捷查询 ─────────────────────────────────────────────────────────

    def find_calls(self, cpg_path: str, name_regex: str) -> List[str]:
        """查找名称匹配 ``name_regex`` 的调用点，返回其源码片段列表。

        Args:
            cpg_path: CPG 路径。
            name_regex: 被调函数名正则 (Joern 语义，如 ``"strcpy"`` 或 ``"str(cpy|cat)"``)。
        """
        body = f'cpg.call.name("{name_regex}").code.foreach(println)'
        result = self.query(cpg_path, body)
        return result.lines if result.success else []

    def find_taint_flows(
        self,
        cpg_path: str,
        sources: Sequence[str],
        sinks: Sequence[str],
        sink_arg: int = 1,
    ) -> List[TaintFlow]:
        """过程间/跨文件污点流: source 调用的返回/参数能否到达 sink 的参数。

        Args:
            cpg_path: CPG 路径。
            sources: 污点源函数名 (正则), 如 ``["gets", "scanf", "recv"]``。
            sinks: 污点汇函数名 (正则), 如 ``["strcpy", "system", "memcpy"]``。
            sink_arg: 检查 sink 的第几个实参 (Joern 1-based, 1=第一实参)。

        Returns:
            TaintFlow 列表 (每条含 source/sink 代码与路径)。空列表表示无可达流。
        """
        src_re = "|".join(sources)
        sink_re = "|".join(sinks)
        # 每条 flow 以单行 println 输出: SENTINEL_FLOW\t<src>\t<sink>\t<p0 -> p1 -> ...>
        body = (
            f'val src = cpg.call.name("{src_re}").argument\n'
            f'val sink = cpg.call.name("{sink_re}").argument({sink_arg})\n'
            f"sink.reachableByFlows(src).foreach {{ flow =>\n"
            f"  val nodes = flow.elements.map(_.code)\n"
            f'  val srcCode = nodes.headOption.getOrElse("")\n'
            f'  val sinkCode = nodes.lastOption.getOrElse("")\n'
            f'  println("{_FLOW_PREFIX}" + srcCode + "\\t" + sinkCode + "\\t" + nodes.mkString(" -> "))\n'
            f"}}"
        )
        result = self.query(cpg_path, body)
        flows: List[TaintFlow] = []
        if not result.success:
            return flows
        for line in result.lines:
            if not line.startswith(_FLOW_PREFIX):
                continue
            parts = line[len(_FLOW_PREFIX) :].split("\t")
            if len(parts) != 3:
                continue
            src_code, sink_code, path_str = parts
            path = [p.strip() for p in path_str.split(" -> ") if p.strip()]
            flows.append(TaintFlow(source_code=src_code, sink_code=sink_code, path=path))
        return flows
