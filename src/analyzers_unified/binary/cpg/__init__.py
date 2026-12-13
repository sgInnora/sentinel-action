"""Code Property Graph (CPG) analysis package.

基于 Joern 的 CPG 语义漏洞查询。Joern 是 JVM 工具，需本地安装
(``joern-cli``)；未安装时所有入口 graceful fallback，返回
``backend_status="unavailable"`` 而非抛异常。

主入口: :class:`JoernCPGAnalyzer`。
"""

from .joern_cpg import CPGResult, JoernCPGAnalyzer, QueryResult, TaintFlow


__all__ = [
    "CPGResult",
    "JoernCPGAnalyzer",
    "QueryResult",
    "TaintFlow",
]
