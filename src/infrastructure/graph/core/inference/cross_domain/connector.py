"""跨领域连接器 — 4199 行拆分为 7 个 ≤1500 行子模块（mixin pattern，T4，Cycle 4）。

本文件保留 CrossDomainConnector 组合类（向后兼容：类名/接口/MRO 不变）。
实际实现分布在:
  - connector_base.py        — 基础（init/config）
  - connector_discovery.py   — 连接发现 + 搜索/查询处理
  - connector_analysis.py    — 关系分析 + 语义增强
  - connector_graph.py       — 传递/图分析
  - connector_domains.py     — 领域管理
  - connector_transfer.py    — 知识迁移 + 统计/缓存

行为等价: 所有方法经 MRO 仍可用；self 属性访问跨 mixin 生效（同一实例）。
"""

from __future__ import annotations

from .connector_analysis import ConnectorAnalysisMixin
from .connector_base import ConnectorBase
from .connector_discovery import ConnectorDiscoveryMixin
from .connector_domains import ConnectorDomainsMixin
from .connector_graph import ConnectorGraphMixin
from .connector_transfer import ConnectorTransferMixin


class CrossDomainConnector(
    ConnectorDiscoveryMixin,
    ConnectorAnalysisMixin,
    ConnectorGraphMixin,
    ConnectorDomainsMixin,
    ConnectorTransferMixin,
    ConnectorBase,
):
    """
    跨领域连接器

    提供知识图谱中跨领域知识连接功能，支持不同领域间的知识关联和迁移。
    （组合类——实现分布在 6 个 mixin 模块中）
    """

    pass
