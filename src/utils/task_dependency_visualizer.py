#!/usr/bin/env python3
"""
Task Dependency Visualizer - Creates visual dependency graphs for project tasks
"""

import argparse
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import markdown_it
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import networkx as nx
import pandas as pd
from matplotlib.colors import LinearSegmentedColormap


class TaskDependencyVisualizer:
    """Tool for creating task dependency visualizations from project documentation."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """Initialize the task dependency visualizer.

        Args:
            config: Configuration dictionary with optional settings
        """
        self.config = config or {}
        self.default_docs_path = Path(os.getcwd())
        self.output_dir = self.config.get("output_dir", Path(os.getcwd()) / "visualizations")
        self.task_pattern = re.compile(
            r"^\|\s*([A-Za-z0-9-]+)\s*\|(.*?)\|(.*?)\|(.*?)\|(.*?)\|(.*?)\|$", re.MULTILINE
        )
        self.dependency_pattern = re.compile(
            r"depends on|requires|after|prerequisite[s]?:?\s*([A-Za-z0-9-,\s]+)", re.IGNORECASE
        )

        # Ensure output directory exists
        os.makedirs(self.output_dir, exist_ok=True)

        # Initialize graph data structures
        self.tasks = {}
        self.dependencies = []
        self.all_tasks_graph = nx.DiGraph()

    def parse_markdown_files(self, files: List[str]) -> None:
        """Parse markdown files to extract tasks and their dependencies.

        Args:
            files: List of markdown file paths to parse
        """
        for file_path in files:
            try:
                with open(file_path, encoding="utf-8") as f:
                    content = f.read()

                # Extract tasks from tables
                task_matches = self.task_pattern.findall(content)
                for match in task_matches:
                    task_id = match[0].strip()
                    if not task_id or task_id == "Task ID" or task_id == "-----":
                        continue

                    task_desc = match[1].strip()
                    assignee = match[2].strip()

                    # Try to extract deadline
                    deadline_str = match[3].strip()
                    deadline = None
                    if deadline_str and deadline_str not in ["无固定期限", "待定", "N/A"]:
                        try:
                            deadline = datetime.strptime(deadline_str, "%Y-%m-%d")
                        except ValueError:
                            pass

                    # Try to extract status/priority
                    status = "In Progress"
                    priority = "P2"

                    if "P0" in task_id or "P0" in match[4]:
                        priority = "P0"
                    elif "P1" in task_id or "P1" in match[4]:
                        priority = "P1"
                    elif "P3" in task_id or "P3" in match[4]:
                        priority = "P3"
                    elif "P4" in task_id or "P4" in match[4]:
                        priority = "P4"

                    if "完成" in task_desc or "已完成" in task_desc or "✅" in task_desc:
                        status = "Completed"
                    elif "进行中" in task_desc or "⏳" in task_desc:
                        status = "In Progress"
                    elif "计划" in task_desc or "🔲" in task_desc:
                        status = "Planned"

                    # Look for dependencies in description or notes
                    dependencies = []
                    full_text = f"{task_desc} {match[4]} {match[5]}"
                    dependency_matches = self.dependency_pattern.findall(full_text)

                    if dependency_matches:
                        for dep_match in dependency_matches:
                            deps = [d.strip() for d in dep_match.split(",")]
                            dependencies.extend(deps)

                    # Store the task info
                    self.tasks[task_id] = {
                        "id": task_id,
                        "description": task_desc,
                        "assignee": assignee,
                        "deadline": deadline,
                        "status": status,
                        "priority": priority,
                        "dependencies": dependencies,
                        "source_file": file_path,
                    }

                # Also look for separate dependency declarations in the text
                lines = content.split("\n")
                for i, line in enumerate(lines):
                    if "依赖" in line or "前置条件" in line or "依赖关系" in line:
                        # Look for a task ID pattern followed by dependencies
                        task_id_match = re.search(
                            r"([A-Za-z0-9-]+)\s*(依赖|depends|requires)", line
                        )
                        if task_id_match:
                            task_id = task_id_match.group(1).strip()
                            deps_match = re.search(
                                r"(依赖|depends|requires).*?:?\s*([A-Za-z0-9-,\s]+)", line
                            )
                            if deps_match and task_id in self.tasks:
                                deps = [d.strip() for d in deps_match.group(2).split(",")]
                                self.tasks[task_id]["dependencies"].extend(deps)

            except Exception as e:
                print(f"Error parsing file {file_path}: {e}")

    def build_dependency_graph(self) -> nx.DiGraph:
        """Build a directed graph representing task dependencies.

        Returns:
            A NetworkX directed graph of tasks and their dependencies
        """
        G = nx.DiGraph()

        # Add all tasks as nodes
        for task_id, task_info in self.tasks.items():
            G.add_node(
                task_id,
                description=task_info["description"],
                assignee=task_info["assignee"],
                deadline=task_info["deadline"],
                status=task_info["status"],
                priority=task_info["priority"],
            )

        # Add dependencies as edges
        for task_id, task_info in self.tasks.items():
            for dep in task_info.get("dependencies", []):
                dep = dep.strip()
                if dep and dep in self.tasks:
                    G.add_edge(dep, task_id)

        self.all_tasks_graph = G
        return G

    def find_critical_path(self) -> List[str]:
        """Find the critical path in the task dependency graph.

        Returns:
            List of task IDs in the critical path
        """
        # Ensure we have a graph
        if not self.all_tasks_graph:
            self.build_dependency_graph()

        G = self.all_tasks_graph.copy()

        # Add weights based on estimated task duration or complexity
        for u, v in G.edges():
            # Default weight is 1, but could be customized based on task attributes
            G[u][v]["weight"] = 1

        # Find the longest path (critical path)
        if nx.is_directed_acyclic_graph(G):
            # Create a topological sort
            topological_order = list(nx.topological_sort(G))

            # Initialize distances
            dist = {node: 0 for node in G.nodes()}
            predecessor = {node: None for node in G.nodes()}

            # Dynamic programming to find longest path
            for node in topological_order:
                for successor in G.successors(node):
                    weight = G[node][successor].get("weight", 1)
                    if dist[successor] < dist[node] + weight:
                        dist[successor] = dist[node] + weight
                        predecessor[successor] = node

            # Find the node with maximum distance
            end_node = max(dist, key=dist.get)

            # Reconstruct the critical path
            path = []
            while end_node is not None:
                path.append(end_node)
                end_node = predecessor[end_node]

            return list(reversed(path))
        print("Warning: Graph contains cycles, cannot determine critical path")
        return []

    def visualize_dependency_graph(
        self, output_file: str = "task_dependencies.png", highlight_critical: bool = True
    ) -> str:
        """Create a visualization of the task dependency graph.

        Args:
            output_file: Name of the output image file
            highlight_critical: Whether to highlight the critical path

        Returns:
            Path to the output file
        """
        if not self.all_tasks_graph:
            self.build_dependency_graph()

        G = self.all_tasks_graph

        # Determine node colors based on status and priority
        status_colors = {
            "Completed": "#8BC34A",  # Green
            "In Progress": "#2196F3",  # Blue
            "Planned": "#9E9E9E",  # Gray
        }

        priority_border = {
            "P0": 5,  # Thickest border for highest priority
            "P1": 3,
            "P2": 1.5,
            "P3": 1,
            "P4": 0.5,
        }

        # Create a figure with a larger size for better readability
        plt.figure(figsize=(16, 12))

        # Define node positions using a hierarchical layout
        try:
            pos = nx.nx_agraph.graphviz_layout(G, prog="dot")
        except ImportError:
            # Fall back to networkx layout if graphviz is not available
            pos = nx.spring_layout(G, k=0.5, iterations=50)

        # Get critical path if requested
        critical_path_edges = []
        if highlight_critical:
            critical_path = self.find_critical_path()
            critical_path_edges = [
                (critical_path[i], critical_path[i + 1]) for i in range(len(critical_path) - 1)
            ]

        # Draw the nodes with custom colors and sizes
        node_colors = [status_colors.get(G.nodes[n]["status"], "#9E9E9E") for n in G.nodes()]

        # Visualize dependent tasks relationship with edge arrows
        # Draw edges with different styles for critical path
        regular_edges = [(u, v) for u, v in G.edges() if (u, v) not in critical_path_edges]
        nx.draw_networkx_edges(
            G,
            pos,
            edgelist=regular_edges,
            width=1.0,
            alpha=0.7,
            edge_color="gray",
            style="solid",
            arrows=True,
            arrowsize=15,
        )

        if critical_path_edges:
            nx.draw_networkx_edges(
                G,
                pos,
                edgelist=critical_path_edges,
                width=2.5,
                alpha=1.0,
                edge_color="red",
                style="solid",
                arrows=True,
                arrowsize=20,
            )

        # Draw nodes with priority-based borders
        for node in G.nodes():
            priority = G.nodes[node]["priority"]
            border_width = priority_border.get(priority, 1)
            color = status_colors.get(G.nodes[node]["status"], "#9E9E9E")

            nx.draw_networkx_nodes(
                G,
                pos,
                nodelist=[node],
                node_color=color,
                node_size=1500,
                alpha=0.8,
                linewidths=border_width,
                edgecolors="black",
            )

        # Add task id labels to nodes
        nx.draw_networkx_labels(G, pos, font_size=10, font_weight="bold")

        # Add legend
        status_patches = [
            plt.Line2D(
                [0], [0], marker="o", color="w", markerfacecolor=color, markersize=10, label=status
            )
            for status, color in status_colors.items()
        ]

        priority_patches = [
            plt.Line2D(
                [0],
                [0],
                marker="o",
                color="w",
                markerfacecolor="#9E9E9E",
                markeredgecolor="black",
                markeredgewidth=width,
                markersize=10,
                label=priority,
            )
            for priority, width in priority_border.items()
        ]

        if critical_path_edges:
            critical_patch = [plt.Line2D([0], [0], color="red", lw=2.5, label="Critical Path")]
            plt.legend(
                handles=status_patches + priority_patches + critical_patch,
                loc="upper left",
                bbox_to_anchor=(1, 1),
            )
        else:
            plt.legend(
                handles=status_patches + priority_patches, loc="upper left", bbox_to_anchor=(1, 1)
            )

        # Add title
        plt.title("Task Dependency Graph", fontsize=16)

        # Remove axis
        plt.axis("off")

        # Add task descriptions as annotations
        for node, (x, y) in pos.items():
            description = G.nodes[node]["description"]
            if len(description) > 30:
                description = description[:27] + "..."
            plt.annotate(
                description,
                (x, y - 0.05),
                textcoords="offset points",
                xytext=(0, -25),
                ha="center",
                fontsize=8,
            )

        # Save figure
        output_path = os.path.join(self.output_dir, output_file)
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches="tight")
        plt.close()

        return output_path

    def create_gantt_chart(self, output_file: str = "task_gantt.png") -> str:
        """Create a Gantt chart of tasks with their deadlines.

        Args:
            output_file: Name of the output image file

        Returns:
            Path to the output file
        """
        # Filter tasks with deadlines
        tasks_with_deadlines = {
            task_id: info
            for task_id, info in self.tasks.items()
            if info.get("deadline") is not None
        }

        if not tasks_with_deadlines:
            print("No tasks with deadlines found")
            return ""

        # Create a DataFrame for the Gantt chart
        df = []

        # Calculate all dates needed for the chart
        min_date = min(info["deadline"] for info in tasks_with_deadlines.values())
        max_date = max(info["deadline"] for info in tasks_with_deadlines.values())

        today = datetime.now()

        # Status colors
        status_colors = {
            "Completed": "#8BC34A",  # Green
            "In Progress": "#2196F3",  # Blue
            "Planned": "#9E9E9E",  # Gray
        }

        # Sort tasks by deadline
        sorted_tasks = sorted(tasks_with_deadlines.items(), key=lambda x: (x[1]["deadline"], x[0]))

        # Calculate a start date for each task (simplified version)
        for task_id, info in sorted_tasks:
            end_date = info["deadline"]

            # Calculate a notional start date based on priority and status
            # In a real system, you'd use actual task start dates
            if info["status"] == "Completed":
                days_duration = 7  # Assume completed tasks took 7 days
                start_date = end_date - pd.Timedelta(days=days_duration)
            elif info["status"] == "In Progress":
                # For in-progress tasks, assume they started 5 days ago
                # and will continue until deadline
                start_date = today - pd.Timedelta(days=5)
                if start_date > end_date:
                    start_date = end_date - pd.Timedelta(days=1)
            else:
                # For planned tasks, assume a future start date
                priority_durations = {"P0": 3, "P1": 5, "P2": 7, "P3": 10, "P4": 14}
                days_duration = priority_durations.get(info["priority"], 7)
                start_date = end_date - pd.Timedelta(days=days_duration)
                if start_date < today:
                    start_date = today

            df.append(
                {
                    "Task": (
                        f"{task_id}: {info['description'][:30]}..."
                        if len(info["description"]) > 30
                        else f"{task_id}: {info['description']}"
                    ),
                    "Start": start_date,
                    "Finish": end_date,
                    "Status": info["status"],
                    "Priority": info["priority"],
                    "Assignee": info["assignee"],
                }
            )

        df = pd.DataFrame(df)

        # Create the Gantt chart
        fig, ax = plt.subplots(figsize=(15, 8))

        # Calculate y positions
        y_positions = list(range(len(df)))

        # Add bars for each task
        for i, task in df.iterrows():
            start_date = task["Start"]
            end_date = task["Finish"]
            color = status_colors.get(task["Status"], "#9E9E9E")

            # Add the task bar
            ax.barh(
                y_positions[i],
                (end_date - start_date).days + 1,  # Duration in days
                left=start_date,
                height=0.5,
                color=color,
                alpha=0.8,
                edgecolor="black",
                linewidth=1,
            )

            # Add deadline marker
            ax.plot(end_date, y_positions[i], marker="D", color="black", markersize=8)

            # Add today marker if task is in progress
            if task["Status"] == "In Progress":
                ax.axvline(x=today, color="red", linestyle="--", alpha=0.7)

        # Customize the chart
        ax.set_yticks(y_positions)
        ax.set_yticklabels(df["Task"])

        # Format x-axis as dates
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%Y-%m-%d"))
        ax.xaxis.set_major_locator(mdates.WeekdayLocator(byweekday=mdates.MO))
        fig.autofmt_xdate()

        # Add grid lines
        ax.grid(True, axis="x", alpha=0.3)

        # Add legend
        status_patches = [
            plt.Line2D(
                [0], [0], marker="o", color="w", markerfacecolor=color, markersize=10, label=status
            )
            for status, color in status_colors.items()
        ]

        deadline_patch = plt.Line2D(
            [0], [0], marker="D", color="w", markerfacecolor="black", markersize=8, label="Deadline"
        )

        today_patch = plt.Line2D([0], [0], color="red", linestyle="--", label="Today")

        ax.legend(handles=status_patches + [deadline_patch, today_patch], loc="upper right")

        # Add title and labels
        ax.set_title("Project Task Timeline", fontsize=16)
        ax.set_xlabel("Date", fontsize=12)
        ax.set_ylabel("Tasks", fontsize=12)

        # Save the chart
        output_path = os.path.join(self.output_dir, output_file)
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches="tight")
        plt.close()

        return output_path

    def create_resource_allocation_chart(self, output_file: str = "resource_allocation.png") -> str:
        """Create a chart showing resource allocation across team members.

        Args:
            output_file: Name of the output image file

        Returns:
            Path to the output file
        """
        # Group tasks by assignee
        assignees = {}
        for task_id, info in self.tasks.items():
            assignee = info["assignee"]
            if assignee not in assignees:
                assignees[assignee] = {
                    "tasks": [],
                    "priorities": {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0},
                    "statuses": {"Completed": 0, "In Progress": 0, "Planned": 0},
                }

            assignees[assignee]["tasks"].append(task_id)
            assignees[assignee]["priorities"][info["priority"]] += 1
            assignees[assignee]["statuses"][info["status"]] += 1

        # Remove empty or invalid assignees
        assignees = {k: v for k, v in assignees.items() if k and k.strip()}

        if not assignees:
            print("No valid assignees found")
            return ""

        # Create a figure with subplots
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(18, 10))

        # 1. Create a stacked bar chart of priorities by assignee
        assignee_names = list(assignees.keys())
        priorities = ["P0", "P1", "P2", "P3", "P4"]

        priority_colors = {
            "P0": "#FF5252",  # Red
            "P1": "#FF9800",  # Orange
            "P2": "#FFC107",  # Amber
            "P3": "#4CAF50",  # Green
            "P4": "#2196F3",  # Blue
        }

        priority_data = {
            priority: [assignees[assignee]["priorities"][priority] for assignee in assignee_names]
            for priority in priorities
        }

        bottom = [0] * len(assignee_names)
        for priority in priorities:
            ax1.bar(
                assignee_names,
                priority_data[priority],
                bottom=bottom,
                label=priority,
                color=priority_colors[priority],
            )
            bottom = [b + d for b, d in zip(bottom, priority_data[priority])]

        # Add task count annotations
        for i, assignee in enumerate(assignee_names):
            task_count = len(assignees[assignee]["tasks"])
            ax1.text(
                i,
                bottom[i] + 0.1,
                f"Total: {task_count}",
                ha="center",
                va="bottom",
                fontweight="bold",
            )

        # Customize the chart
        ax1.set_title("Task Priorities by Assignee", fontsize=14)
        ax1.set_xlabel("Assignee", fontsize=12)
        ax1.set_ylabel("Number of Tasks", fontsize=12)
        ax1.legend(title="Priority")
        ax1.grid(axis="y", alpha=0.3)

        # 2. Create a stacked bar chart of statuses by assignee
        statuses = ["Completed", "In Progress", "Planned"]

        status_colors = {
            "Completed": "#8BC34A",  # Green
            "In Progress": "#2196F3",  # Blue
            "Planned": "#9E9E9E",  # Gray
        }

        status_data = {
            status: [assignees[assignee]["statuses"][status] for assignee in assignee_names]
            for status in statuses
        }

        bottom = [0] * len(assignee_names)
        for status in statuses:
            ax2.bar(
                assignee_names,
                status_data[status],
                bottom=bottom,
                label=status,
                color=status_colors[status],
            )
            bottom = [b + d for b, d in zip(bottom, status_data[status])]

        # Add completion rate annotations
        for i, assignee in enumerate(assignee_names):
            completed = assignees[assignee]["statuses"]["Completed"]
            total = sum(assignees[assignee]["statuses"].values())
            if total > 0:
                completion_rate = completed / total * 100
                ax2.text(
                    i,
                    bottom[i] + 0.1,
                    f"{completion_rate:.1f}%",
                    ha="center",
                    va="bottom",
                    fontweight="bold",
                )

        # Customize the chart
        ax2.set_title("Task Status by Assignee", fontsize=14)
        ax2.set_xlabel("Assignee", fontsize=12)
        ax2.set_ylabel("Number of Tasks", fontsize=12)
        ax2.legend(title="Status")
        ax2.grid(axis="y", alpha=0.3)

        # Save the chart
        output_path = os.path.join(self.output_dir, output_file)
        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches="tight")
        plt.close()

        return output_path

    def export_to_json(self, output_file: str = "task_dependencies.json") -> str:
        """Export task dependency data to JSON format.

        Args:
            output_file: Name of the output JSON file

        Returns:
            Path to the output file
        """
        # Convert datetime objects to strings for JSON serialization
        export_tasks = {}
        for task_id, task_info in self.tasks.items():
            export_task = task_info.copy()
            if export_task.get("deadline"):
                export_task["deadline"] = export_task["deadline"].strftime("%Y-%m-%d")
            export_tasks[task_id] = export_task

        # Prepare export data
        export_data = {
            "tasks": export_tasks,
            "critical_path": self.find_critical_path(),
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "task_count": len(self.tasks),
                "files_analyzed": [t["source_file"] for t in self.tasks.values()],
            },
        }

        # Save to file
        output_path = os.path.join(self.output_dir, output_file)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)

        return output_path

    def generate_html_report(self, output_file: str = "task_dependencies.html") -> str:
        """Generate an interactive HTML report of task dependencies.

        Args:
            output_file: Name of the output HTML file

        Returns:
            Path to the output file
        """
        # Create dependency graph visualization
        dependency_img = self.visualize_dependency_graph(output_file="task_dependencies.png")
        gantt_img = self.create_gantt_chart(output_file="task_gantt.png")
        resource_img = self.create_resource_allocation_chart(output_file="resource_allocation.png")

        # Get relative paths for images
        dependency_img_rel = os.path.relpath(dependency_img, self.output_dir)
        gantt_img_rel = os.path.relpath(gantt_img, self.output_dir)
        resource_img_rel = os.path.relpath(resource_img, self.output_dir)

        # Get critical path
        critical_path = self.find_critical_path()

        # Calculate task statistics
        total_tasks = len(self.tasks)
        completed_tasks = sum(1 for t in self.tasks.values() if t["status"] == "Completed")
        in_progress_tasks = sum(1 for t in self.tasks.values() if t["status"] == "In Progress")
        planned_tasks = sum(1 for t in self.tasks.values() if t["status"] == "Planned")

        priority_counts = {
            "P0": sum(1 for t in self.tasks.values() if t["priority"] == "P0"),
            "P1": sum(1 for t in self.tasks.values() if t["priority"] == "P1"),
            "P2": sum(1 for t in self.tasks.values() if t["priority"] == "P2"),
            "P3": sum(1 for t in self.tasks.values() if t["priority"] == "P3"),
            "P4": sum(1 for t in self.tasks.values() if t["priority"] == "P4"),
        }

        # Build the HTML report
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Task Dependency Analysis</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    line-height: 1.6;
                    color: #333;
                    max-width: 1200px;
                    margin: 0 auto;
                    padding: 20px;
                }}
                h1, h2, h3 {{
                    color: #2c3e50;
                }}
                .dashboard {{
                    display: flex;
                    justify-content: space-between;
                    flex-wrap: wrap;
                    margin-bottom: 20px;
                }}
                .dashboard-item {{
                    background-color: #f8f9fa;
                    border-radius: 5px;
                    padding: 15px;
                    margin: 10px 0;
                    box-shadow: 0 1px 3px rgba(0,0,0,0.1);
                    width: 23%;
                }}
                .dashboard-item h3 {{
                    margin-top: 0;
                    font-size: 16px;
                }}
                .dashboard-number {{
                    font-size: 28px;
                    font-weight: bold;
                    color: #3498db;
                }}
                .chart-container {{
                    margin: 30px 0;
                }}
                .chart-container img {{
                    max-width: 100%;
                    height: auto;
                    border: 1px solid #ddd;
                    border-radius: 5px;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                    margin: 20px 0;
                }}
                th, td {{
                    padding: 12px 15px;
                    text-align: left;
                    border-bottom: 1px solid #ddd;
                }}
                th {{
                    background-color: #f5f5f5;
                }}
                .priority-P0 {{ background-color: #ffebee; }}
                .priority-P1 {{ background-color: #fff8e1; }}
                .critical-path {{ font-weight: bold; background-color: #e8f5e9; }}
                .status-completed {{ color: #4caf50; }}
                .status-in-progress {{ color: #2196f3; }}
                .status-planned {{ color: #9e9e9e; }}
                .generated-info {{
                    font-size: 12px;
                    color: #777;
                    text-align: center;
                    margin-top: 40px;
                }}
            </style>
        </head>
        <body>
            <h1>Innora-Sentinel Task Dependency Analysis</h1>
            <p>This report visualizes task dependencies, critical paths, and resource allocation for the project.</p>

            <div class="dashboard">
                <div class="dashboard-item">
                    <h3>Total Tasks</h3>
                    <div class="dashboard-number">{total_tasks}</div>
                </div>
                <div class="dashboard-item">
                    <h3>Completed Tasks</h3>
                    <div class="dashboard-number">{completed_tasks}</div>
                </div>
                <div class="dashboard-item">
                    <h3>In Progress</h3>
                    <div class="dashboard-number">{in_progress_tasks}</div>
                </div>
                <div class="dashboard-item">
                    <h3>Planned</h3>
                    <div class="dashboard-number">{planned_tasks}</div>
                </div>
            </div>

            <h2>Task Dependency Graph</h2>
            <p>The following graph shows task dependencies. The critical path is highlighted in red.</p>
            <div class="chart-container">
                <img src="{dependency_img_rel}" alt="Task Dependency Graph">
            </div>

            <h2>Task Timeline (Gantt Chart)</h2>
            <p>Timeline view of tasks with deadlines. Tasks are colored by status.</p>
            <div class="chart-container">
                <img src="{gantt_img_rel}" alt="Task Gantt Chart">
            </div>

            <h2>Resource Allocation</h2>
            <p>Distribution of tasks across team members by priority and status.</p>
            <div class="chart-container">
                <img src="{resource_img_rel}" alt="Resource Allocation Chart">
            </div>

            <h2>Critical Path</h2>
            <p>The critical path represents the sequence of dependent tasks that determines the minimum time needed to complete the project.</p>
            <ul>
        """

        # Add critical path items
        for task_id in critical_path:
            task = self.tasks.get(task_id, {})
            status_class = f"status-{task.get('status', '').lower().replace(' ', '-')}"
            html_content += (
                f'<li class="{status_class}">{task_id}: {task.get("description", "")}</li>'
            )

        html_content += """
            </ul>

            <h2>All Tasks</h2>
            <table>
                <thead>
                    <tr>
                        <th>Task ID</th>
                        <th>Description</th>
                        <th>Assignee</th>
                        <th>Deadline</th>
                        <th>Status</th>
                        <th>Priority</th>
                        <th>Dependencies</th>
                    </tr>
                </thead>
                <tbody>
        """

        # Add table rows for all tasks
        for task_id, task in sorted(self.tasks.items(), key=lambda x: x[0]):
            priority_class = f"priority-{task['priority']}"
            status_class = f"status-{task['status'].lower().replace(' ', '-')}"
            critical_class = "critical-path" if task_id in critical_path else ""

            deadline_str = task["deadline"].strftime("%Y-%m-%d") if task["deadline"] else "N/A"
            dependencies_str = ", ".join(task.get("dependencies", []))

            html_content += f"""
                <tr class="{priority_class} {critical_class}">
                    <td>{task_id}</td>
                    <td>{task["description"]}</td>
                    <td>{task["assignee"]}</td>
                    <td>{deadline_str}</td>
                    <td class="{status_class}">{task["status"]}</td>
                    <td>{task["priority"]}</td>
                    <td>{dependencies_str}</td>
                </tr>
            """

        html_content += f"""
                </tbody>
            </table>

            <div class="generated-info">
                <p>Generated on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} by Task Dependency Visualizer</p>
            </div>
        </body>
        </html>
        """

        # Save to file
        output_path = os.path.join(self.output_dir, output_file)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_path

    def generate_all(self, output_prefix: str = "task_analysis") -> Dict[str, str]:
        """Generate all visualizations and reports.

        Args:
            output_prefix: Prefix for output files

        Returns:
            Dictionary mapping output types to file paths
        """
        result = {}

        # Build the dependency graph
        self.build_dependency_graph()

        # Generate all outputs
        result["dependency_graph"] = self.visualize_dependency_graph(
            output_file=f"{output_prefix}_dependencies.png"
        )

        result["gantt_chart"] = self.create_gantt_chart(output_file=f"{output_prefix}_gantt.png")

        result["resource_allocation"] = self.create_resource_allocation_chart(
            output_file=f"{output_prefix}_resources.png"
        )

        result["json"] = self.export_to_json(output_file=f"{output_prefix}_data.json")

        result["html_report"] = self.generate_html_report(
            output_file=f"{output_prefix}_report.html"
        )

        return result


def main() -> None:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Generate task dependency visualizations")
    parser.add_argument("--files", nargs="+", help="Markdown files to parse for tasks")
    parser.add_argument("--output-dir", default="visualizations", help="Directory for output files")
    parser.add_argument("--output-prefix", default="task_analysis", help="Prefix for output files")
    parser.add_argument(
        "--format",
        choices=["all", "graph", "gantt", "resources", "json", "html"],
        default="all",
        help="Output format to generate",
    )

    args = parser.parse_args()

    # Default to standard project files if none specified
    if not args.files:
        default_files = [
            "PROJECT_MANAGEMENT_PLAN.md",
            "TASK_DELEGATION_AND_PRIORITIES.md",
            "DAILY_TASK_TRACKER.md",
        ]
        args.files = [f for f in default_files if os.path.exists(f)]

    # Create visualizer
    visualizer = TaskDependencyVisualizer({"output_dir": args.output_dir})

    # Parse files
    visualizer.parse_markdown_files(args.files)

    # Generate outputs based on format
    if args.format == "all":
        outputs = visualizer.generate_all(args.output_prefix)
        print(f"Generated outputs at {args.output_dir}:")
        for output_type, path in outputs.items():
            print(f"  {output_type}: {path}")
    elif args.format == "graph":
        path = visualizer.visualize_dependency_graph(f"{args.output_prefix}_dependencies.png")
        print(f"Generated dependency graph: {path}")
    elif args.format == "gantt":
        path = visualizer.create_gantt_chart(f"{args.output_prefix}_gantt.png")
        print(f"Generated Gantt chart: {path}")
    elif args.format == "resources":
        path = visualizer.create_resource_allocation_chart(f"{args.output_prefix}_resources.png")
        print(f"Generated resource allocation chart: {path}")
    elif args.format == "json":
        path = visualizer.export_to_json(f"{args.output_prefix}_data.json")
        print(f"Generated JSON data: {path}")
    elif args.format == "html":
        path = visualizer.generate_html_report(f"{args.output_prefix}_report.html")
        print(f"Generated HTML report: {path}")


if __name__ == "__main__":
    main()
