#!/usr/bin/env python3
"""
函数相似度可视化工具

提供函数相似度分析结果的可视化功能，支持生成静态和交互式的比较视图。
"""

import json
import logging
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from ..visualization.code_flow_visualizer import (
    CodeFlowLayout,
    CodeFlowVisualizer,
    EdgeType,
    NodeType,
)

# 导入可视化组件
from ..visualization.visualization_engine import (
    VisualizationEngine,
    VisualizationTheme,
    VisualizationType,
)

# 导入相似度分析组件
from .function_similarity_analyzer import (
    FeatureType,
    FunctionInfo,
    FunctionSimilarityAnalyzer,
    FunctionSimilarityResult,
    SimilarityAlgorithm,
)


# 配置日志
logger = logging.getLogger("binary_analyzer.similarity_visualization")


class SimilarityVisualizationUtil:
    """函数相似度可视化工具类"""

    def __init__(
        self,
        output_dir: str = "similarity_visualization",
        template_dir: Optional[str] = None,
        default_theme: VisualizationTheme = VisualizationTheme.DARK,
    ):
        """
        初始化函数相似度可视化工具

        Args:
            output_dir: 输出目录
            template_dir: 模板目录
            default_theme: 默认主题
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.default_theme = default_theme

        # 初始化基础可视化引擎
        self.viz_engine = VisualizationEngine(
            output_dir=str(self.output_dir), default_theme=default_theme
        )

        # 初始化代码流程可视化工具
        self.flow_visualizer = CodeFlowVisualizer(output_dir=str(self.output_dir / "flow_graphs"))

        logger.info("函数相似度可视化工具初始化完成")

    def create_similarity_heatmap(
        self,
        similarity_results: List[FunctionSimilarityResult],
        output_path: Optional[str] = None,
        theme: Optional[VisualizationTheme] = None,
        include_details: bool = True,
        title: Optional[str] = None,
    ) -> str:
        """
        创建相似度热力图

        Args:
            similarity_results: 相似度结果列表
            output_path: 输出路径
            theme: 主题
            include_details: 是否包含详细信息
            title: 标题

        Returns:
            输出文件路径
        """
        theme = theme or self.default_theme

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            output_path = str(self.output_dir / f"similarity_heatmap_{timestamp}.html")

        # 创建热力图数据
        functions1 = []
        functions2 = []
        scores = []

        # 提取唯一函数列表和它们之间的相似度
        for result in similarity_results:
            func1_name = (
                f"{result.function1.name} ({os.path.basename(result.function1.binary_path)})"
            )
            func2_name = (
                f"{result.function2.name} ({os.path.basename(result.function2.binary_path)})"
            )

            functions1.append(func1_name)
            functions2.append(func2_name)
            scores.append(result.composite_score)

        # 创建可视化数据
        visualization_data = {
            "title": title or "函数相似度热力图",
            "functions1": functions1,
            "functions2": functions2,
            "scores": scores,
        }

        if include_details:
            # 添加详细相似度信息
            details = []
            for result in similarity_results:
                # 提取主要相似度分数
                similarity_details = {}
                for key, score in result.similarities.items():
                    try:
                        feature_type, algorithm = key.split("_", 1)
                        if feature_type not in similarity_details:
                            similarity_details[feature_type] = {}
                        similarity_details[feature_type][algorithm] = score
                    except Exception:
                        similarity_details[key] = score

                details.append(
                    {
                        "function1": {
                            "name": result.function1.name,
                            "binary": os.path.basename(result.function1.binary_path),
                            "address": result.function1.address,
                        },
                        "function2": {
                            "name": result.function2.name,
                            "binary": os.path.basename(result.function2.binary_path),
                            "address": result.function2.address,
                        },
                        "composite_score": result.composite_score,
                        "similarities": similarity_details,
                    }
                )

            visualization_data["details"] = details

        # 创建可视化
        output_file = self.viz_engine.create_visualization(
            visualization_data, VisualizationType.HEATMAP, output_path, theme
        )

        logger.info(f"相似度热力图已生成: {output_file}")

        return output_file

    def create_similarity_matrix(
        self,
        similarity_results: List[FunctionSimilarityResult],
        output_path: Optional[str] = None,
        theme: Optional[VisualizationTheme] = None,
        title: Optional[str] = None,
    ) -> str:
        """
        创建相似度矩阵可视化

        Args:
            similarity_results: 相似度结果列表
            output_path: 输出路径
            theme: 主题
            title: 标题

        Returns:
            输出文件路径
        """
        theme = theme or self.default_theme

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            output_path = str(self.output_dir / f"similarity_matrix_{timestamp}.html")

        # 提取唯一函数列表
        unique_functions = set()
        for result in similarity_results:
            func1_key = f"{result.function1.name}|{result.function1.binary_path}"
            func2_key = f"{result.function2.name}|{result.function2.binary_path}"
            unique_functions.add(func1_key)
            unique_functions.add(func2_key)

        unique_functions = list(unique_functions)
        unique_functions.sort()

        # 创建矩阵
        matrix_size = len(unique_functions)
        matrix = np.zeros((matrix_size, matrix_size))

        # 索引映射
        function_to_index = {func: i for i, func in enumerate(unique_functions)}

        # 填充矩阵
        for result in similarity_results:
            func1_key = f"{result.function1.name}|{result.function1.binary_path}"
            func2_key = f"{result.function2.name}|{result.function2.binary_path}"

            i = function_to_index[func1_key]
            j = function_to_index[func2_key]

            matrix[i, j] = result.composite_score
            matrix[j, i] = result.composite_score  # 对称矩阵

        # 确保对角线为1（自身相似度为1）
        np.fill_diagonal(matrix, 1.0)

        # 准备标签
        labels = []
        for func_key in unique_functions:
            name, binary_path = func_key.split("|", 1)
            labels.append(f"{name} ({os.path.basename(binary_path)})")

        # 创建可视化数据
        visualization_data = {
            "title": title or "函数相似度矩阵",
            "matrix": matrix.tolist(),
            "labels": labels,
        }

        # 创建可视化
        output_file = self.viz_engine.create_visualization(
            visualization_data, VisualizationType.MATRIX, output_path, theme
        )

        logger.info(f"相似度矩阵已生成: {output_file}")

        return output_file

    def create_similarity_graph(
        self,
        similarity_results: List[FunctionSimilarityResult],
        output_path: Optional[str] = None,
        theme: Optional[VisualizationTheme] = None,
        min_similarity: float = 0.5,
        max_nodes: int = 100,
        title: Optional[str] = None,
    ) -> str:
        """
        创建相似度图可视化

        Args:
            similarity_results: 相似度结果列表
            output_path: 输出路径
            theme: 主题
            min_similarity: 最小相似度阈值
            max_nodes: 最大节点数
            title: 标题

        Returns:
            输出文件路径
        """
        theme = theme or self.default_theme

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            output_path = str(self.output_dir / f"similarity_graph_{timestamp}.html")

        # 创建节点和边
        nodes = {}
        edges = []

        # 处理相似度结果
        for result in similarity_results:
            # 跳过低于阈值的相似度
            if result.composite_score < min_similarity:
                continue

            # 为每个函数创建节点
            func1_id = f"{result.function1.name}_{result.function1.binary_path}"
            if func1_id not in nodes:
                nodes[func1_id] = {
                    "id": func1_id,
                    "label": result.function1.name,
                    "group": os.path.basename(result.function1.binary_path),
                    "binary": os.path.basename(result.function1.binary_path),
                    "address": result.function1.address,
                }

            func2_id = f"{result.function2.name}_{result.function2.binary_path}"
            if func2_id not in nodes:
                nodes[func2_id] = {
                    "id": func2_id,
                    "label": result.function2.name,
                    "group": os.path.basename(result.function2.binary_path),
                    "binary": os.path.basename(result.function2.binary_path),
                    "address": result.function2.address,
                }

            # 创建边
            edges.append(
                {
                    "source": func1_id,
                    "target": func2_id,
                    "value": result.composite_score,
                    "label": f"{result.composite_score:.2f}",
                }
            )

            # 限制节点数
            if len(nodes) >= max_nodes:
                break

        # 创建可视化数据
        visualization_data = {
            "title": title or "函数相似度图",
            "nodes": list(nodes.values()),
            "links": edges,
        }

        # 创建可视化
        output_file = self.viz_engine.create_visualization(
            visualization_data, VisualizationType.FORCE_DIRECTED_GRAPH, output_path, theme
        )

        logger.info(f"相似度图已生成: {output_file}")

        return output_file

    def create_comparative_view(
        self,
        similarity_result: FunctionSimilarityResult,
        output_path: Optional[str] = None,
        theme: Optional[VisualizationTheme] = None,
    ) -> str:
        """
        创建函数比较视图

        Args:
            similarity_result: 相似度结果
            output_path: 输出路径
            theme: 主题

        Returns:
            输出文件路径
        """
        theme = theme or self.default_theme

        # 确定输出路径
        if not output_path:
            func1_name = similarity_result.function1.name
            func2_name = similarity_result.function2.name
            timestamp = int(time.time())
            output_path = str(
                self.output_dir / f"comparative_{func1_name}_vs_{func2_name}_{timestamp}.html"
            )

        # 创建可视化数据
        visualization_data = {
            "title": f"函数比较: {similarity_result.function1.name} vs {similarity_result.function2.name}",
            "composite_score": similarity_result.composite_score,
            "function1": {
                "name": similarity_result.function1.name,
                "binary": os.path.basename(similarity_result.function1.binary_path),
                "address": similarity_result.function1.address,
                "code": similarity_result.function1.code,
                "disassembly": similarity_result.function1.disassembly,
            },
            "function2": {
                "name": similarity_result.function2.name,
                "binary": os.path.basename(similarity_result.function2.binary_path),
                "address": similarity_result.function2.address,
                "code": similarity_result.function2.code,
                "disassembly": similarity_result.function2.disassembly,
            },
            "similarities": {},
        }

        # 添加各种相似度分数
        for key, score in similarity_result.similarities.items():
            try:
                feature_type, algorithm = key.split("_", 1)
                if feature_type not in visualization_data["similarities"]:
                    visualization_data["similarities"][feature_type] = {}
                visualization_data["similarities"][feature_type][algorithm] = score
            except Exception:
                visualization_data["similarities"][key] = score

        # 创建可视化
        output_file = self.viz_engine.create_visualization(
            visualization_data, VisualizationType.FUNCTION_COMPARISON, output_path, theme
        )

        logger.info(f"函数比较视图已生成: {output_file}")

        return output_file

    def create_function_diff_view(
        self,
        similarity_result: FunctionSimilarityResult,
        output_path: Optional[str] = None,
        theme: Optional[VisualizationTheme] = None,
        diff_type: str = "code",  # "code" or "disassembly"
    ) -> str:
        """
        创建函数差异视图

        Args:
            similarity_result: 相似度结果
            output_path: 输出路径
            theme: 主题
            diff_type: 差异类型（"code"或"disassembly"）

        Returns:
            输出文件路径
        """
        theme = theme or self.default_theme

        # 确定输出路径
        if not output_path:
            func1_name = similarity_result.function1.name
            func2_name = similarity_result.function2.name
            timestamp = int(time.time())
            output_path = str(
                self.output_dir / f"diff_{diff_type}_{func1_name}_vs_{func2_name}_{timestamp}.html"
            )

        # 基于diff_type选择内容
        if diff_type == "code":
            content1 = similarity_result.function1.code or ""
            content2 = similarity_result.function2.code or ""
            title_suffix = "源代码"
        else:  # disassembly
            content1 = similarity_result.function1.disassembly or ""
            content2 = similarity_result.function2.disassembly or ""
            title_suffix = "汇编代码"

        # 创建可视化数据
        visualization_data = {
            "title": f"函数差异 ({title_suffix}): {similarity_result.function1.name} vs {similarity_result.function2.name}",
            "composite_score": similarity_result.composite_score,
            "function1": {
                "name": similarity_result.function1.name,
                "binary": os.path.basename(similarity_result.function1.binary_path),
                "address": similarity_result.function1.address,
                "content": content1,
            },
            "function2": {
                "name": similarity_result.function2.name,
                "binary": os.path.basename(similarity_result.function2.binary_path),
                "address": similarity_result.function2.address,
                "content": content2,
            },
            "diff_type": diff_type,
        }

        # 创建可视化
        output_file = self.viz_engine.create_visualization(
            visualization_data, VisualizationType.DIFF_VIEW, output_path, theme
        )

        logger.info(f"函数差异视图已生成: {output_file}")

        return output_file

    def create_report(
        self,
        similarity_results: List[FunctionSimilarityResult],
        output_path: Optional[str] = None,
        theme: Optional[VisualizationTheme] = None,
        title: Optional[str] = None,
        description: Optional[str] = None,
    ) -> str:
        """
        创建相似度分析报告

        Args:
            similarity_results: 相似度结果列表
            output_path: 输出路径
            theme: 主题
            title: 标题
            description: 描述

        Returns:
            输出文件路径
        """
        theme = theme or self.default_theme

        # 确定输出路径
        if not output_path:
            timestamp = int(time.time())
            output_path = str(self.output_dir / f"similarity_report_{timestamp}.html")

        # 创建报告目录
        report_dir = Path(output_path).parent / f"report_assets_{int(time.time())}"
        report_dir.mkdir(parents=True, exist_ok=True)

        # 生成各种可视化
        heatmap_path = self.create_similarity_heatmap(
            similarity_results, str(report_dir / "heatmap.html"), theme
        )

        graph_path = self.create_similarity_graph(
            similarity_results, str(report_dir / "graph.html"), theme
        )

        # 对前三个结果生成详细比较
        detail_views = []
        for i, result in enumerate(
            sorted(similarity_results, key=lambda x: x.composite_score, reverse=True)[:3]
        ):
            comp_view = self.create_comparative_view(
                result, str(report_dir / f"comp_view_{i}.html"), theme
            )
            detail_views.append(
                {
                    "path": os.path.basename(comp_view),
                    "function1": result.function1.name,
                    "function2": result.function2.name,
                    "score": result.composite_score,
                }
            )

        # 计算统计信息
        stats = self._calculate_statistics(similarity_results)

        # 创建报告数据
        report_data = {
            "title": title or "函数相似度分析报告",
            "description": description or "此报告展示了二进制函数相似度分析的结果。",
            "timestamp": time.time(),
            "stats": stats,
            "visualizations": {
                "heatmap": os.path.basename(heatmap_path),
                "graph": os.path.basename(graph_path),
            },
            "detail_views": detail_views,
            "results": [
                {
                    "function1": {
                        "name": result.function1.name,
                        "binary": os.path.basename(result.function1.binary_path),
                    },
                    "function2": {
                        "name": result.function2.name,
                        "binary": os.path.basename(result.function2.binary_path),
                    },
                    "score": result.composite_score,
                }
                for result in sorted(
                    similarity_results, key=lambda x: x.composite_score, reverse=True
                )
            ],
        }

        # 创建报告
        output_file = self.viz_engine.create_visualization(
            report_data, VisualizationType.REPORT, output_path, theme
        )

        logger.info(f"相似度分析报告已生成: {output_file}")

        return output_file

    def _calculate_statistics(
        self, similarity_results: List[FunctionSimilarityResult]
    ) -> Dict[str, Any]:
        """计算相似度结果的统计信息"""
        if not similarity_results:
            return {"count": 0, "avg_score": 0, "min_score": 0, "max_score": 0, "median_score": 0}

        scores = [result.composite_score for result in similarity_results]

        return {
            "count": len(scores),
            "avg_score": sum(scores) / len(scores),
            "min_score": min(scores),
            "max_score": max(scores),
            "median_score": sorted(scores)[len(scores) // 2],
        }


# 导出
__all__ = ["SimilarityVisualizationUtil"]
