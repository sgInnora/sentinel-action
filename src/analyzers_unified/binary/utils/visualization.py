#!/usr/bin/env python3
# Binary Analysis Visualization Utilities for Innora-Sentinel
# Copyright (C) 2025 Innora Security

import base64
import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
from jinja2 import Environment, FileSystemLoader, select_autoescape


class VisualizationGenerator:
    """Base class for visualization generators"""

    def __init__(self, output_dir: Optional[str] = None) -> None:
        self.output_dir = output_dir or "visualizations"
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

        # Set up templates
        templates_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "templates",
        )
        self.jinja_env = Environment(
            loader=FileSystemLoader(templates_dir), autoescape=select_autoescape()
        )

    def _ensure_dir_exists(self, file_path: str) -> None:
        """Ensure directory exists for a given file path"""
        directory = os.path.dirname(file_path)
        if directory and not os.path.exists(directory):
            os.makedirs(directory)

    def _figure_to_base64(self, fig: Any) -> str:
        """Convert matplotlib figure to base64 for embedding in HTML"""
        import io

        buf = io.BytesIO()
        fig.savefig(buf, format="png", bbox_inches="tight")
        buf.seek(0)
        img_str = base64.b64encode(buf.read()).decode("utf-8")
        plt.close(fig)
        return img_str

    def save_visualization(
        self, output_path: str, template_name: str, context: Dict[str, Any]
    ) -> None:
        """Save visualization using the specified template and context"""
        self._ensure_dir_exists(output_path)
        template = self.jinja_env.get_template(template_name)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(template.render(**context))
        logging.info(f"Saved visualization to {output_path}")


class FusionVisualizer(VisualizationGenerator):
    """Class for generating visualizations of analysis fusion results"""

    def __init__(self, output_dir: Optional[str] = None) -> None:
        super().__init__(output_dir)

    def generate_coverage_chart(self, coverage_data: Dict[str, float]) -> str:
        """Generate a bar chart for coverage metrics"""
        fig, ax = plt.subplots(figsize=(10, 6))

        # Extract data
        labels = []
        values = []
        for key, value in coverage_data.items():
            if "coverage" in key:
                labels.append(key.replace("_coverage", "").capitalize())
                values.append(value)

        # Create chart
        ax.bar(labels, values, color="darkblue", alpha=0.7)
        ax.set_ylim(0, 100)
        ax.set_ylabel("Coverage (%)")
        ax.set_title("Binary Analysis Coverage")

        # Add value labels on bars
        for i, v in enumerate(values):
            ax.text(i, v + 2, f"{v:.1f}%", ha="center", fontweight="bold")

        # Add a horizontal line at 80% for a visual reference
        ax.axhline(y=80, color="r", linestyle="--", alpha=0.5)
        ax.text(len(labels) - 1, 82, "80% Target", color="r", ha="right")

        plt.tight_layout()
        return self._figure_to_base64(fig)

    def generate_analysis_comparison(self, fused_result: Dict[str, Any]) -> str:
        """Generate a comparison chart between static and dynamic analysis"""
        # Extract insights by source
        static_insights = [
            i for i in fused_result.get("insights", []) if i.get("source") == "static"
        ]
        dynamic_insights = [
            i for i in fused_result.get("insights", []) if i.get("source") == "dynamic"
        ]
        validated_insights = [
            i for i in fused_result.get("insights", []) if i.get("validated", False)
        ]

        # Extract functions executed vs analyzed
        functions = fused_result.get("functions", {})
        total_functions = len(functions)
        static_analyzed = sum(1 for f in functions.values() if f.get("analyzed", False))
        dynamic_executed = sum(1 for f in functions.values() if f.get("executed", False))
        both_analyzed = sum(
            1 for f in functions.values() if f.get("analyzed", False) and f.get("executed", False)
        )

        # Create the comparison chart
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))

        # Insights comparison
        insight_labels = ["Static", "Dynamic", "Cross-validated"]
        insight_values = [len(static_insights), len(dynamic_insights), len(validated_insights)]
        ax1.bar(insight_labels, insight_values, color=["#3498db", "#e74c3c", "#2ecc71"])
        ax1.set_title("Insights by Analysis Type")
        ax1.set_ylabel("Number of Insights")

        # Add value labels
        for i, v in enumerate(insight_values):
            ax1.text(i, v + 0.5, str(v), ha="center")

        # Function coverage comparison
        func_labels = ["Total", "Static Analyzed", "Dynamic Executed", "Both"]
        func_values = [total_functions, static_analyzed, dynamic_executed, both_analyzed]
        ax2.bar(func_labels, func_values, color=["#95a5a6", "#3498db", "#e74c3c", "#2ecc71"])
        ax2.set_title("Function Analysis Coverage")
        ax2.set_ylabel("Number of Functions")

        # Add value labels and percentages
        for i, v in enumerate(func_values):
            percentage = (v / total_functions * 100) if total_functions > 0 else 0
            ax2.text(i, v + 0.5, f"{v}\n({percentage:.1f}%)", ha="center")

        plt.tight_layout()
        return self._figure_to_base64(fig)

    def generate_cross_validation_network(self, fused_result: Dict[str, Any]) -> str:
        """Generate a network graph visualizing cross-validation relationships"""
        # Create a graph
        G = nx.DiGraph()

        # Extract insights and validations
        insights = fused_result.get("insights", [])
        validations = fused_result.get("cross_validation", [])

        # Add nodes for insights
        for i, insight in enumerate(insights):
            source = insight.get("source", "unknown")
            confidence = insight.get("confidence", 0.5)
            color = (
                "#3498db" if source == "static" else "#e74c3c"
            )  # Blue for static, red for dynamic
            G.add_node(
                f"insight_{i}",
                label=insight.get("description", f"Insight {i}"),
                type="insight",
                source=source,
                confidence=confidence,
                color=color,
                size=300 + (confidence * 300),
            )  # Size based on confidence

        # Add nodes and edges for validations
        for i, validation in enumerate(validations):
            G.add_node(
                f"validation_{i}",
                label=validation.get("description", f"Validation {i}"),
                type="validation",
                color="#2ecc71",  # Green for validations
                size=400,
            )

            # Connect validations to the insights they validate
            for target in validation.get("validates", []):
                if isinstance(target, int) and 0 <= target < len(insights):
                    G.add_edge(f"validation_{i}", f"insight_{target}", weight=2)

        # Generate the visualization
        fig, ax = plt.subplots(figsize=(12, 10))

        # Use spring layout for node positioning
        pos = nx.spring_layout(G, k=0.15, iterations=50)

        # Draw nodes
        node_colors = [G.nodes[n]["color"] for n in G.nodes()]
        node_sizes = [G.nodes[n]["size"] for n in G.nodes()]
        nx.draw_networkx_nodes(
            G, pos, node_color=node_colors, node_size=node_sizes, alpha=0.8, ax=ax
        )

        # Draw edges
        nx.draw_networkx_edges(
            G, pos, width=1.5, alpha=0.7, edge_color="gray", arrows=True, arrowsize=15, ax=ax
        )

        # Draw labels (shortened for clarity)
        labels = {}
        for node in G.nodes():
            full_label = G.nodes[node]["label"]
            # Truncate long labels
            if len(full_label) > 30:
                labels[node] = full_label[:27] + "..."
            else:
                labels[node] = full_label

        nx.draw_networkx_labels(G, pos, labels=labels, font_size=9, font_family="sans-serif", ax=ax)

        # Create legend
        from matplotlib.patches import Patch

        legend_elements = [
            Patch(facecolor="#3498db", label="Static Analysis Insight"),
            Patch(facecolor="#e74c3c", label="Dynamic Analysis Insight"),
            Patch(facecolor="#2ecc71", label="Cross-Validation"),
        ]
        ax.legend(handles=legend_elements, loc="upper right")

        ax.set_title("Cross-Validation Network")
        ax.axis("off")
        plt.tight_layout()

        return self._figure_to_base64(fig)

    def create_visualization(self, fused_result: Dict[str, Any], output_path: str) -> None:
        """Create a complete visualization of fusion results"""
        # Generate charts
        coverage_chart = self.generate_coverage_chart(fused_result.get("coverage", {}))
        comparison_chart = self.generate_analysis_comparison(fused_result)
        validation_network = self.generate_cross_validation_network(fused_result)

        # Prepare insight highlights
        insights = fused_result.get("insights", [])
        top_insights = sorted(insights, key=lambda x: x.get("confidence", 0), reverse=True)[:10]

        # Prepare suspicious functions
        functions = fused_result.get("functions", {})
        suspicious_functions = {}
        for addr, func_data in functions.items():
            if func_data.get("suspicious", False):
                suspicious_functions[addr] = func_data

        # Sort suspicious functions by confidence
        sorted_suspicious = sorted(
            suspicious_functions.items(), key=lambda x: x[1].get("suspicion_score", 0), reverse=True
        )[:15]  # Top 15 suspicious functions

        # Prepare template context
        context = {
            "title": f"Analysis Fusion Results - {os.path.basename(fused_result.get('binary_path', 'Unknown'))}",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "binary_info": {
                "name": os.path.basename(fused_result.get("binary_path", "Unknown")),
                "path": fused_result.get("binary_path", "Unknown"),
                "analysis_date": fused_result.get("timestamp", "Unknown"),
            },
            "coverage_chart": coverage_chart,
            "comparison_chart": comparison_chart,
            "validation_network": validation_network,
            "top_insights": top_insights,
            "suspicious_functions": sorted_suspicious,
            "coverage_stats": fused_result.get("coverage", {}),
            "analysis_types": fused_result.get("analysis_types", []),
            "cross_validation_count": len(fused_result.get("cross_validation", [])),
            "function_count": len(functions),
        }

        # Generate HTML
        self.save_visualization(output_path, "fusion_visualization.html", context)


def create_fusion_visualization(fused_result: Dict[str, Any], output_path: str) -> None:
    """Create and save visualization for fusion results"""
    visualizer = FusionVisualizer()
    visualizer.create_visualization(fused_result, output_path)
