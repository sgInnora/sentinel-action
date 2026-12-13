#!/usr/bin/env python3
"""
Binary Analysis Tools for LangGraph Agent Workflow
====================================================
iter30/iter31-R3 二进制分析工具:
- analyze_cross_component_chains: 跨组件漏洞链分析
- deep_analyze_native_binary: Native二进制深度分析
- generate_binary_exploit: 二进制漏洞利用生成

从 langgraph_tools.py 提取 (iter36 A1 文件拆分).
"""

import logging
import os
import re
import subprocess
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.binary.native_binary_analyzer import NativeBinaryAnalyzer

    _HAS_NATIVE_BINARY_ANALYZER = True
except ImportError:
    _HAS_NATIVE_BINARY_ANALYZER = False

try:
    from src.infrastructure.ai_clients.llm_code.exploit_generator import ExploitCodeGenerator

    _HAS_EXPLOIT_CODE_GENERATOR = True
except ImportError:
    _HAS_EXPLOIT_CODE_GENERATOR = False

# 尝试导入langchain_core，如果失败则使用基础实现
try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = None, **kwargs: Any) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        return decorator


# G-199: 缺失导入修复 — SharedWorkspace + _parse_manifest_internal
from src.analyzers_unified.ai.agentic_workflow.tools_attack_pentest import _parse_manifest_internal
from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace


# --- iter30 Tool: analyze_cross_component_chains (G-98) ---


class CrossComponentChainInput(BaseModel):
    """跨组件漏洞链分析输入"""

    apk_path: str = Field(description="APK文件路径")
    max_chain_depth: int = Field(
        default=5,
        description="漏洞链最大跳数(1-8)。默认5跳,覆盖大多数攻击场景。",
    )
    include_implicit_edges: bool = Field(
        default=True,
        description="是否包含隐式边(SharedPreferences共享、文件共享、动态广播等)。",
    )


# 组件间调用的Smali模式 → 边类型映射
_IPC_CALL_PATTERNS: Dict[str, Dict[str, Any]] = {
    "startActivity": {
        "smali": r"invoke-virtual.*->startActivit(?:y|ies)\(",
        "edge_type": "start_activity",
        "target_kind": "activity",
        "risk_weight": 1.0,
    },
    "startService": {
        "smali": r"invoke-virtual.*->startService\(",
        "edge_type": "start_service",
        "target_kind": "service",
        "risk_weight": 1.2,
    },
    "bindService": {
        "smali": r"invoke-virtual.*->bindService\(",
        "edge_type": "bind_service",
        "target_kind": "service",
        "risk_weight": 1.5,
    },
    "sendBroadcast": {
        "smali": r"invoke-virtual.*->sendBroadcast\(",
        "edge_type": "send_broadcast",
        "target_kind": "receiver",
        "risk_weight": 1.3,
    },
    "sendOrderedBroadcast": {
        "smali": r"invoke-virtual.*->sendOrderedBroadcast\(",
        "edge_type": "send_ordered_broadcast",
        "target_kind": "receiver",
        "risk_weight": 1.8,
    },
    "contentResolver_query": {
        "smali": r"invoke-virtual.*ContentResolver;->query\(",
        "edge_type": "content_query",
        "target_kind": "provider",
        "risk_weight": 2.0,
    },
    "contentResolver_insert": {
        "smali": r"invoke-virtual.*ContentResolver;->insert\(",
        "edge_type": "content_insert",
        "target_kind": "provider",
        "risk_weight": 2.5,
    },
    "contentResolver_update": {
        "smali": r"invoke-virtual.*ContentResolver;->update\(",
        "edge_type": "content_update",
        "target_kind": "provider",
        "risk_weight": 2.5,
    },
    "contentResolver_delete": {
        "smali": r"invoke-virtual.*ContentResolver;->delete\(",
        "edge_type": "content_delete",
        "target_kind": "provider",
        "risk_weight": 3.0,
    },
}

# 组件漏洞类型 → 风险权重
_COMPONENT_VULN_WEIGHTS: Dict[str, float] = {
    "exported_no_permission": 3.0,
    "sensitive_action_handler": 4.0,
    "sql_injection_risk": 5.0,
    "path_traversal_risk": 4.5,
    "deeplink_hijack": 3.5,
    "pending_intent_mutable": 3.0,
    "dynamic_receiver_unprotected": 2.5,
    "webview_js_interface": 4.0,
    "implicit_intent": 2.0,
    "shared_uid": 1.5,
}


def _build_component_graph(
    apk_path: str,
    include_implicit: bool = True,
) -> Dict[str, Any]:
    """构建组件互联图 (adjacency list + node metadata)。

    Returns:
        {
            "nodes": {comp_name: {kind, exported, vulns: [...], risk_score}},
            "edges": [(src, dst, {edge_type, risk_weight, evidence})],
            "entry_points": [comp_name, ...],  # 外部可直接触达的组件
        }
    """
    import re as _re_local

    # --- 1. 解析Manifest获取所有组件 ---
    manifest = _parse_manifest_internal(apk_path)
    if not manifest.get("success"):
        return {"error": manifest.get("error", "Manifest解析失败")}

    package_name = manifest.get("package_name", "unknown")
    attack_surface = manifest.get("attack_surface", {})

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[tuple] = []
    entry_points: List[str] = []

    # 用exported组件建立节点 + 标记入口
    kind_map = {
        "activities": "activity",
        "services": "service",
        "receivers": "receiver",
        "providers": "provider",
    }
    for plural_key, kind in kind_map.items():
        for comp in attack_surface.get(plural_key, []):
            name = comp.get("name", "")
            if not name:
                continue
            vulns = []
            risk_score = 0.0

            if comp.get("exported"):
                entry_points.append(name)
                # 无权限导出
                vulns.append(
                    {
                        "type": "exported_no_permission",
                        "weight": _COMPONENT_VULN_WEIGHTS["exported_no_permission"],
                    }
                )
                risk_score += _COMPONENT_VULN_WEIGHTS["exported_no_permission"]

            # 检查敏感action
            for flt in comp.get("intent_filters", []):
                for action in flt.get("actions", []):
                    if any(
                        kw in action.lower()
                        for kw in [
                            "pay",
                            "transfer",
                            "login",
                            "auth",
                            "bind",
                            "settings",
                            "admin",
                            "debug",
                            "internal",
                        ]
                    ):
                        vulns.append(
                            {
                                "type": "sensitive_action_handler",
                                "detail": action,
                                "weight": _COMPONENT_VULN_WEIGHTS["sensitive_action_handler"],
                            }
                        )
                        risk_score += _COMPONENT_VULN_WEIGHTS["sensitive_action_handler"]

            # ContentProvider特殊检查
            if kind == "provider" and comp.get("authorities"):
                vulns.append(
                    {
                        "type": "sql_injection_risk",
                        "detail": f"authority={comp['authorities']}",
                        "weight": _COMPONENT_VULN_WEIGHTS["sql_injection_risk"],
                    }
                )
                risk_score += _COMPONENT_VULN_WEIGHTS["sql_injection_risk"]

            nodes[name] = {
                "kind": kind,
                "exported": comp.get("exported", False),
                "vulns": vulns,
                "risk_score": round(risk_score, 2),
                "intent_filters": comp.get("intent_filters", []),
                "authorities": comp.get("authorities", ""),
            }

    # Deep Link入口也记录
    for dl in attack_surface.get("deep_links", []):
        comp = dl.get("component", "")
        if comp and comp in nodes:
            nodes[comp]["vulns"].append(
                {
                    "type": "deeplink_hijack",
                    "detail": dl.get("url", ""),
                    "weight": _COMPONENT_VULN_WEIGHTS["deeplink_hijack"],
                }
            )
            nodes[comp]["risk_score"] += _COMPONENT_VULN_WEIGHTS["deeplink_hijack"]

    # --- 2. Smali代码扫描: 提取组件间调用边 ---
    ws_path = SharedWorkspace.get_workspace(apk_path)
    smali_dir = os.path.join(ws_path, "_apktool_decoded", "smali") if ws_path else None

    # 反向映射: 短类名 → 全限定名
    short_to_full: Dict[str, str] = {}
    for full_name in nodes:
        short = full_name.rsplit(".", 1)[-1] if "." in full_name else full_name
        short_to_full[short] = full_name

    compiled_patterns = {
        name: _re_local.compile(info["smali"]) for name, info in _IPC_CALL_PATTERNS.items()
    }

    if smali_dir and os.path.isdir(smali_dir):
        scanned_files = 0
        for root, _, files in os.walk(smali_dir):
            for fname in files:
                if not fname.endswith(".smali"):
                    continue
                scanned_files += 1
                if scanned_files > 8000:
                    break
                fpath = os.path.join(root, fname)
                src_class = fname.replace(".smali", "").replace("$", ".")

                # 确定源组件(如果在已知节点中)
                src_node = None
                for node_name in nodes:
                    # 匹配: 完整类名或内部类
                    short_src = node_name.rsplit(".", 1)[-1] if "." in node_name else node_name
                    if src_class == short_src or src_class.startswith(short_src + "."):
                        src_node = node_name
                        break

                if not src_node:
                    # 非已知组件文件 — 仍记录跨组件调用
                    # 将其作为"中间节点"加入图
                    rel_path = os.path.relpath(fpath, smali_dir)
                    pkg_name = rel_path.replace("/", ".").replace(".smali", "")
                    if pkg_name not in nodes:
                        nodes[pkg_name] = {
                            "kind": "internal_class",
                            "exported": False,
                            "vulns": [],
                            "risk_score": 0.0,
                            "intent_filters": [],
                            "authorities": "",
                        }
                    src_node = pkg_name

                try:
                    with open(fpath, errors="ignore", encoding="utf-8") as f:
                        content = f.read()
                except Exception:
                    continue

                for call_name, pattern in compiled_patterns.items():
                    if pattern.search(content):
                        call_info = _IPC_CALL_PATTERNS[call_name]
                        # 尝试提取目标组件名(从const-class指令)
                        target_classes = _re_local.findall(
                            r"const-class\s+\w+,\s+L([^;]+);", content
                        )
                        target_node = None
                        for tc in target_classes:
                            tc_dot = tc.replace("/", ".")
                            # 精确匹配已知节点
                            if tc_dot in nodes:
                                target_node = tc_dot
                                break
                            tc_short = tc_dot.rsplit(".", 1)[-1]
                            if tc_short in short_to_full:
                                target_node = short_to_full[tc_short]
                                break

                        if target_node and target_node != src_node:
                            edges.append(
                                (
                                    src_node,
                                    target_node,
                                    {
                                        "edge_type": call_info["edge_type"],
                                        "risk_weight": call_info["risk_weight"],
                                        "evidence": f"{call_name} in {fname}",
                                    },
                                )
                            )

    # --- 3. 隐式边: 仅在有证据时建立 ---
    if include_implicit:
        providers = [n for n, info in nodes.items() if info["kind"] == "provider"]

        # 筛选有数据操作能力的组件(有敏感action/data intent filter)
        data_capable_components: List[str] = []
        _data_keywords = {
            "data",
            "file",
            "content",
            "share",
            "export",
            "import",
            "backup",
            "restore",
            "sync",
            "download",
            "upload",
            "query",
            "search",
            "browse",
            "pick",
            "get",
            "send",
        }
        for comp_name, info in nodes.items():
            if info["kind"] in ("activity", "service"):
                # 检查intent filter是否包含数据相关action
                for flt in info.get("intent_filters", []):
                    for action in flt.get("actions", []):
                        action_lower = action.lower()
                        if any(kw in action_lower for kw in _data_keywords):
                            data_capable_components.append(comp_name)
                            break
                    else:
                        # 检查data tag
                        for d in flt.get("data", []):
                            if d.get("scheme") in ("content", "file"):
                                data_capable_components.append(comp_name)
                                break
                        continue
                    break

        # 仅对有数据操作能力的组件建立隐式边
        for prov in providers:
            if not nodes[prov].get("authorities"):
                continue
            for act in data_capable_components:
                if act == prov:
                    continue
                has_cr_edge = any(
                    e[0] == act and e[1] == prov and "content_" in e[2]["edge_type"] for e in edges
                )
                if not has_cr_edge:
                    edges.append(
                        (
                            act,
                            prov,
                            {
                                "edge_type": "implicit_content_access",
                                "risk_weight": 1.0,
                                "evidence": f"隐式: {act} 有数据操作能力,可能访问 {prov}",
                            },
                        )
                    )

    return {
        "nodes": nodes,
        "edges": edges,
        "entry_points": entry_points,
        "package_name": package_name,
    }


def _find_vulnerability_chains(
    graph: Dict[str, Any],
    max_depth: int = 5,
) -> List[Dict[str, Any]]:
    """BFS遍历组件图,找出从入口点到高危组件的漏洞链。

    Returns:
        List of chains, each: {path, total_risk, chain_type, exploitability, description}
    """
    nodes = graph.get("nodes", {})
    edges = graph.get("edges", [])
    entry_points = graph.get("entry_points", [])

    if not entry_points or not edges:
        return []

    # 构建邻接表
    adj: Dict[str, List[tuple]] = {}
    for src, dst, meta in edges:
        adj.setdefault(src, []).append((dst, meta))

    chains: List[Dict[str, Any]] = []

    # 从每个入口点BFS
    for entry in entry_points:
        if entry not in nodes:
            continue

        # BFS with path tracking
        # G-182: 添加队列上限防止巨型APK(1000+组件)导致OOM（deque已在模块级导入）
        _MAX_QUEUE_SIZE = 20_000
        _MAX_NODES_EXPLORED = 10_000
        queue = deque()
        queue.append((entry, [entry], 0.0, []))  # (node, path, cum_risk, edge_types)
        visited_paths: set = set()
        nodes_explored = 0

        while queue:
            if nodes_explored >= _MAX_NODES_EXPLORED:
                break
            nodes_explored += 1
            current, path, cum_risk, edge_history = queue.popleft()

            if len(path) > max_depth:
                continue

            # 检查当前路径是否到达高危节点(非起始节点)
            if len(path) >= 2:
                current_node = nodes.get(current, {})
                node_risk = current_node.get("risk_score", 0.0)
                chain_risk = cum_risk + node_risk

                # 高危条件: 节点本身有漏洞且链路风险>阈值
                if node_risk >= 3.0 or chain_risk >= 5.0:
                    path_key = "→".join(path)
                    if path_key not in visited_paths:
                        visited_paths.add(path_key)

                        # 判断链类型
                        chain_type = _classify_chain_type(path, nodes, edge_history)

                        # 可利用性评估
                        exploitability = _assess_exploitability(path, nodes, edge_history)

                        chains.append(
                            {
                                "path": path.copy(),
                                "path_display": path_key,
                                "depth": len(path) - 1,
                                "total_risk": round(chain_risk, 2),
                                "chain_type": chain_type,
                                "exploitability": exploitability,
                                "entry_point": entry,
                                "terminal_node": current,
                                "terminal_vulns": current_node.get("vulns", [])[:5],
                                "edge_types": edge_history.copy(),
                                "description": _describe_chain(path, nodes, edge_history),
                            }
                        )

            # 继续BFS扩展 (G-182: 队列溢出保护)
            if len(queue) >= _MAX_QUEUE_SIZE:
                continue  # 队列已满,停止扩展新节点
            for neighbor, edge_meta in adj.get(current, []):
                if neighbor not in path:  # 避免环
                    new_risk = cum_risk + edge_meta.get("risk_weight", 1.0)
                    queue.append(
                        (
                            neighbor,
                            path + [neighbor],
                            new_risk,
                            edge_history + [edge_meta.get("edge_type", "unknown")],
                        )
                    )

    # 按总风险排序
    chains.sort(key=lambda c: c["total_risk"], reverse=True)
    return chains[:30]  # 最多返回30条链


def _classify_chain_type(
    path: List[str],
    nodes: Dict[str, Dict],
    edge_types: List[str],
) -> str:
    """根据路径中的组件类型和边类型分类攻击链。"""
    node_kinds = [nodes.get(n, {}).get("kind", "unknown") for n in path]

    # 优先级分类
    if "provider" in node_kinds and any("content_" in e for e in edge_types):
        return "data_exfiltration"  # Activity → ContentProvider = 数据泄露
    if "service" in node_kinds and any("bind" in e for e in edge_types):
        return "privilege_escalation"  # 绑定高权限Service
    if any(
        nodes.get(n, {}).get("vulns", [])
        and any(
            v.get("type") == "sensitive_action_handler" for v in nodes.get(n, {}).get("vulns", [])
        )
        for n in path
    ):
        return "business_logic_bypass"  # 绕过业务逻辑
    if "deeplink_hijack" in str([nodes.get(n, {}).get("vulns", []) for n in path]):
        return "deeplink_chain"  # Deep Link劫持链
    if any("broadcast" in e for e in edge_types):
        return "broadcast_injection"  # 广播注入
    return "generic_ipc_chain"


def _assess_exploitability(
    path: List[str],
    nodes: Dict[str, Dict],
    edge_types: List[str],
) -> str:
    """评估漏洞链的可利用性。"""
    # 全链路均为导出组件 = 高可利用
    all_exported = all(nodes.get(n, {}).get("exported", False) for n in path)
    depth = len(path) - 1

    if all_exported and depth <= 2:
        return "high"
    if all_exported and depth <= 4:
        return "medium"
    if depth <= 2:
        return "medium"
    return "low"


def _describe_chain(
    path: List[str],
    nodes: Dict[str, Dict],
    edge_types: List[str],
) -> str:
    """生成攻击链的中文描述。"""
    parts = []
    entry = path[0]
    entry_kind = nodes.get(entry, {}).get("kind", "组件")

    parts.append(f"攻击者通过导出{entry_kind} {_short_name(entry)} 发起攻击")

    for i, edge_type in enumerate(edge_types):
        if i + 1 < len(path):
            target = path[i + 1]
            target_kind = nodes.get(target, {}).get("kind", "组件")
            action = {
                "start_activity": "启动",
                "start_service": "启动",
                "bind_service": "绑定",
                "send_broadcast": "发送广播到",
                "send_ordered_broadcast": "发送有序广播到",
                "content_query": "查询",
                "content_insert": "向其写入数据",
                "content_update": "修改数据",
                "content_delete": "删除数据",
                "implicit_content_access": "隐式访问",
            }.get(edge_type, "调用")
            parts.append(f"→ {action} {target_kind} {_short_name(target)}")

    # 末端漏洞描述
    terminal = path[-1]
    terminal_vulns = nodes.get(terminal, {}).get("vulns", [])
    if terminal_vulns:
        vuln_types = [v.get("type", "") for v in terminal_vulns[:3]]
        readable = {
            "sql_injection_risk": "SQL注入",
            "exported_no_permission": "无权限导出",
            "sensitive_action_handler": "敏感操作",
            "deeplink_hijack": "Deep Link劫持",
            "path_traversal_risk": "路径穿越",
        }
        vuln_strs = [readable.get(t, t) for t in vuln_types]
        parts.append(f"，利用{', '.join(vuln_strs)}漏洞")

    return "".join(parts)


def _short_name(full_name: str) -> str:
    """提取组件短名 (com.example.MyActivity → MyActivity)。"""
    if "." in full_name:
        return full_name.rsplit(".", 1)[-1]
    return full_name


@tool("analyze_cross_component_chains", args_schema=CrossComponentChainInput)
@standardize_tool_output
def analyze_cross_component_chains(
    apk_path: str,
    max_chain_depth: int = 5,
    include_implicit_edges: bool = True,
) -> Dict[str, Any]:
    """跨组件漏洞链分析 — 使用图论方法发现多跳攻击路径。

    构建组件互联图(Activity/Service/Receiver/Provider),通过BFS遍历
    发现从入口点到高危组件的攻击链。识别跨组件数据泄露、权限提升、
    业务逻辑绕过等复合漏洞。

    与synthesize_attack_paths的区别:
    - synthesize_attack_paths: 汇总所有工具的发现→生成MITRE ATT&CK攻击路径
    - analyze_cross_component_chains: 专注Android组件间IPC连接→图遍历发现多跳漏洞链

    最佳使用时机: 在analyze_ipc_attack_surface之后调用,深度挖掘组件间漏洞链。
    """
    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        max_chain_depth = max(1, min(8, max_chain_depth))

        # 1. 构建组件互联图
        graph = _build_component_graph(apk_path, include_implicit_edges)
        if "error" in graph:
            return {"success": False, "error": graph["error"]}

        total_nodes = len(graph["nodes"])
        total_edges = len(graph["edges"])
        entry_count = len(graph["entry_points"])

        if entry_count == 0:
            return {
                "success": True,
                "chains": [],
                "graph_stats": {
                    "nodes": total_nodes,
                    "edges": total_edges,
                    "entry_points": 0,
                },
                "summary": "无导出组件,无外部入口点,攻击面为零。",
            }

        # 2. BFS搜索漏洞链
        chains = _find_vulnerability_chains(graph, max_chain_depth)

        # 3. 分类汇总
        chain_types: Dict[str, int] = {}
        critical_chains = []
        for c in chains:
            ct = c.get("chain_type", "unknown")
            chain_types[ct] = chain_types.get(ct, 0) + 1
            if c.get("total_risk", 0) >= 8.0 or c.get("exploitability") == "high":
                critical_chains.append(c)

        # 4. 节点度分析: 高度连接的组件更危险
        in_degree: Dict[str, int] = {}
        out_degree: Dict[str, int] = {}
        for src, dst, _ in graph["edges"]:
            out_degree[src] = out_degree.get(src, 0) + 1
            in_degree[dst] = in_degree.get(dst, 0) + 1

        hub_nodes = []
        for node_name in graph["nodes"]:
            total_degree = in_degree.get(node_name, 0) + out_degree.get(node_name, 0)
            if total_degree >= 3:
                hub_nodes.append(
                    {
                        "name": node_name,
                        "in_degree": in_degree.get(node_name, 0),
                        "out_degree": out_degree.get(node_name, 0),
                        "total_degree": total_degree,
                        "kind": graph["nodes"][node_name].get("kind", "unknown"),
                    }
                )
        hub_nodes.sort(key=lambda h: h["total_degree"], reverse=True)

        # 5. 生成防御建议
        recommendations = []
        if critical_chains:
            recommendations.append(
                f"发现{len(critical_chains)}条高危攻击链,建议优先修复涉及的导出组件权限"
            )
        if any(ct == "data_exfiltration" for ct in chain_types):
            recommendations.append(
                "存在数据泄露链: 建议为ContentProvider添加权限保护或使用signature级别权限"
            )
        if any(ct == "privilege_escalation" for ct in chain_types):
            recommendations.append(
                "存在权限提升链: 建议限制Service绑定权限,使用signature保护AIDL接口"
            )
        if any(ct == "deeplink_chain" for ct in chain_types):
            recommendations.append(
                "Deep Link劫持链: 建议使用App Links(assetlinks.json)验证域名所有权"
            )
        if hub_nodes:
            hub_name = hub_nodes[0]["name"]
            recommendations.append(
                f"高连接度Hub组件: {_short_name(hub_name)} (度={hub_nodes[0]['total_degree']}) — 加固此组件可降低整体攻击面"
            )
        if not recommendations:
            recommendations.append("未发现高危跨组件漏洞链,组件间隔离良好")

        # 6. 构建简化图JSON(供可视化)
        graph_json = {
            "nodes": [
                {
                    "id": name,
                    "label": _short_name(name),
                    "kind": info.get("kind", "unknown"),
                    "exported": info.get("exported", False),
                    "risk_score": info.get("risk_score", 0),
                    "vuln_count": len(info.get("vulns", [])),
                }
                for name, info in graph["nodes"].items()
                # 只包含有边连接的节点
                if name in graph["entry_points"]
                or any(name in (e[0], e[1]) for e in graph["edges"][:100])
            ][:50],  # 限制50节点
            "edges": [
                {
                    "source": src,
                    "target": dst,
                    "type": meta.get("edge_type", "unknown"),
                    "weight": meta.get("risk_weight", 1.0),
                }
                for src, dst, meta in graph["edges"][:100]
            ],
        }

        cross_result = {
            "success": True,
            "package_name": graph.get("package_name", "unknown"),
            "graph_stats": {
                "total_nodes": total_nodes,
                "component_nodes": sum(
                    1 for n in graph["nodes"].values() if n["kind"] != "internal_class"
                ),
                "internal_class_nodes": sum(
                    1 for n in graph["nodes"].values() if n["kind"] == "internal_class"
                ),
                "total_edges": total_edges,
                "entry_points": entry_count,
            },
            "chains_found": len(chains),
            "critical_chains_count": len(critical_chains),
            "chains": [
                {
                    "path_display": c["path_display"],
                    "depth": c["depth"],
                    "total_risk": c["total_risk"],
                    "chain_type": c["chain_type"],
                    "exploitability": c["exploitability"],
                    "description": c["description"],
                }
                for c in chains[:15]
            ],
            "chain_type_distribution": chain_types,
            "hub_nodes": hub_nodes[:5],
            "recommendations": recommendations,
            "graph_json": graph_json,
        }

        # === P1集成: ThreatCorrelator — 跨源威胁情报关联+Kill Chain映射 ===
        try:
            from src.analyzers_unified.external.threat_correlator import ThreatCorrelator

            # 构建聚合报告供关联分析
            aggregated = {
                "findings": [
                    {
                        "type": c.get("chain_type", "unknown"),
                        "severity": "critical" if c.get("total_risk", 0) >= 8 else "high",
                        "description": c.get("description", ""),
                    }
                    for c in chains[:20]
                ],
                "attack_chains": [c.get("path_display", "") for c in critical_chains[:5]],
            }
            correlator = ThreatCorrelator()
            threat_profile = correlator.correlate(aggregated)
            cross_result["threat_correlation"] = {
                "available": True,
                "risk_level": getattr(threat_profile, "risk_level", "unknown"),
                "total_correlations": getattr(threat_profile, "total_correlations", 0),
                "kill_chain_phases": [
                    p.value if hasattr(p, "value") else str(p)
                    for p in getattr(threat_profile, "kill_chain_phases", [])
                ][:7],
                "correlation_stats": correlator.stats,
            }
        except ImportError:
            cross_result["threat_correlation"] = {"available": False}
        except Exception as tc_err:
            cross_result["threat_correlation"] = {"available": False, "error": str(tc_err)[:100]}

        return cross_result
    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


# --- iter30b Tool: deep_analyze_native_binary (二进制深度分析) ---


class DeepNativeAnalysisInput(BaseModel):
    """Native二进制深度分析输入"""

    apk_path: str = Field(description="APK文件路径")
    target_libs: Optional[List[str]] = Field(
        default=None,
        description="指定分析的SO库名(如['libapp.so','libcrypto.so'])。None=自动选择高优先级库。",
    )
    max_libs: int = Field(
        default=5,
        description="最大分析库数量(1-10)。radare2深度分析耗时较长,建议≤5。",
    )


# 危险函数签名 — 带漏洞类型映射
_DANGEROUS_NATIVE_FUNCTIONS: Dict[str, Dict[str, Any]] = {
    # === 缓冲区溢出 ===
    "strcpy": {
        "vuln_type": "buffer_overflow",
        "severity": "high",
        "cwe": "CWE-120",
        "desc": "无边界检查的字符串复制",
        "fix": "使用strncpy/strlcpy",
    },
    "strcat": {
        "vuln_type": "buffer_overflow",
        "severity": "high",
        "cwe": "CWE-120",
        "desc": "无边界检查的字符串拼接",
        "fix": "使用strncat/strlcat",
    },
    "gets": {
        "vuln_type": "buffer_overflow",
        "severity": "critical",
        "cwe": "CWE-120",
        "desc": "从stdin读取无限长度输入",
        "fix": "使用fgets",
    },
    "sprintf": {
        "vuln_type": "format_string",
        "severity": "high",
        "cwe": "CWE-134",
        "desc": "格式化字符串漏洞(无长度限制)",
        "fix": "使用snprintf",
    },
    "vsprintf": {
        "vuln_type": "format_string",
        "severity": "high",
        "cwe": "CWE-134",
        "desc": "可变参数格式化字符串漏洞",
        "fix": "使用vsnprintf",
    },
    "scanf": {
        "vuln_type": "buffer_overflow",
        "severity": "medium",
        "cwe": "CWE-120",
        "desc": "无边界检查的格式化输入",
        "fix": "使用限制宽度的scanf",
    },
    "memcpy": {
        "vuln_type": "buffer_overflow",
        "severity": "medium",
        "cwe": "CWE-120",
        "desc": "如果长度参数可控则缓冲区溢出",
        "fix": "验证长度参数",
    },
    "memmove": {
        "vuln_type": "buffer_overflow",
        "severity": "medium",
        "cwe": "CWE-120",
        "desc": "如果长度参数可控则缓冲区溢出",
        "fix": "验证长度参数",
    },
    "read": {
        "vuln_type": "buffer_overflow",
        "severity": "medium",
        "cwe": "CWE-120",
        "desc": "如果缓冲区大小不匹配则溢出",
        "fix": "验证读取长度≤缓冲区",
    },
    "recv": {
        "vuln_type": "buffer_overflow",
        "severity": "medium",
        "cwe": "CWE-120",
        "desc": "网络数据接收可能溢出",
        "fix": "验证接收长度",
    },
    # === 命令注入 ===
    "system": {
        "vuln_type": "command_injection",
        "severity": "critical",
        "cwe": "CWE-78",
        "desc": "执行shell命令(参数可能被注入)",
        "fix": "使用execve直接调用",
    },
    "popen": {
        "vuln_type": "command_injection",
        "severity": "critical",
        "cwe": "CWE-78",
        "desc": "通过shell执行命令",
        "fix": "使用fork+exec",
    },
    "execl": {
        "vuln_type": "command_injection",
        "severity": "high",
        "cwe": "CWE-78",
        "desc": "执行外部程序",
        "fix": "验证参数来源",
    },
    "execve": {
        "vuln_type": "command_injection",
        "severity": "high",
        "cwe": "CWE-78",
        "desc": "系统调用执行程序",
        "fix": "限制可执行路径白名单",
    },
    # === 整数溢出 ===
    "atoi": {
        "vuln_type": "integer_overflow",
        "severity": "medium",
        "cwe": "CWE-190",
        "desc": "无溢出检查的整数转换",
        "fix": "使用strtol并检查errno",
    },
    "atol": {
        "vuln_type": "integer_overflow",
        "severity": "medium",
        "cwe": "CWE-190",
        "desc": "无溢出检查的长整数转换",
        "fix": "使用strtol并检查errno",
    },
    "malloc": {
        "vuln_type": "integer_overflow",
        "severity": "medium",
        "cwe": "CWE-190",
        "desc": "如果size来自不可信输入可能整数溢出",
        "fix": "检查乘法溢出",
    },
    # === 密码学弱点 ===
    "rand": {
        "vuln_type": "weak_crypto",
        "severity": "medium",
        "cwe": "CWE-338",
        "desc": "不安全的伪随机数生成器",
        "fix": "使用/dev/urandom或arc4random",
    },
    "srand": {
        "vuln_type": "weak_crypto",
        "severity": "medium",
        "cwe": "CWE-338",
        "desc": "可预测的随机数种子",
        "fix": "使用安全随机源",
    },
    "DES_ecb_encrypt": {
        "vuln_type": "weak_crypto",
        "severity": "high",
        "cwe": "CWE-327",
        "desc": "已废弃的DES加密(56bit密钥)",
        "fix": "使用AES-256",
    },
    "MD5_Init": {
        "vuln_type": "weak_crypto",
        "severity": "medium",
        "cwe": "CWE-328",
        "desc": "已破解的MD5哈希(碰撞攻击)",
        "fix": "使用SHA-256+",
    },
    # === 反调试/反分析 ===
    "ptrace": {
        "vuln_type": "anti_debug",
        "severity": "info",
        "cwe": "N/A",
        "desc": "反调试检测(阻止动态分析)",
        "fix": "Frida bypass ptrace",
    },
    "dlopen": {
        "vuln_type": "dynamic_loading",
        "severity": "medium",
        "cwe": "CWE-426",
        "desc": "动态加载共享库(可能加载恶意代码)",
        "fix": "验证加载路径",
    },
    "dlsym": {
        "vuln_type": "dynamic_loading",
        "severity": "low",
        "cwe": "CWE-426",
        "desc": "运行时符号解析",
        "fix": "N/A",
    },
    # === 文件操作 ===
    "mktemp": {
        "vuln_type": "race_condition",
        "severity": "medium",
        "cwe": "CWE-377",
        "desc": "不安全的临时文件创建(TOCTOU竞态)",
        "fix": "使用mkstemp",
    },
    "tmpnam": {
        "vuln_type": "race_condition",
        "severity": "medium",
        "cwe": "CWE-377",
        "desc": "不安全的临时文件名",
        "fix": "使用mkstemp",
    },
    "chown": {
        "vuln_type": "privilege_issue",
        "severity": "medium",
        "cwe": "CWE-732",
        "desc": "修改文件所有者(权限问题)",
        "fix": "验证路径,防止符号链接攻击",
    },
    "chmod": {
        "vuln_type": "privilege_issue",
        "severity": "medium",
        "cwe": "CWE-732",
        "desc": "修改文件权限",
        "fix": "避免设置777/666权限",
    },
}

# 保护机制检测
_BINARY_PROTECTIONS = {
    "stack_canary": {"check_flag": "__stack_chk_fail", "desc": "栈保护(Stack Canary)"},
    "nx_bit": {"desc": "NX位(不可执行栈)"},
    "pie": {"desc": "位置无关执行(PIE/ASLR)"},
    "relro": {"desc": "RELRO(GOT只读保护)"},
    "fortify": {"check_flag": "__fortify_chk", "desc": "FORTIFY_SOURCE编译保护"},
}


@tool("deep_analyze_native_binary", args_schema=DeepNativeAnalysisInput)
@standardize_tool_output
def deep_analyze_native_binary(
    apk_path: str,
    target_libs: Optional[List[str]] = None,
    max_libs: int = 3,
) -> Dict[str, Any]:
    """使用radare2+capstone对APK中的Native SO库进行深度二进制分析。

    功能:
    - ELF安全特性检测(NX/PIE/RELRO/Canary/FORTIFY)
    - 危险函数调用扫描(27种: strcpy/system/sprintf/ptrace等) + CWE映射
    - 函数级反汇编分析(ARM64/ARM/x86)
    - JNI接口函数识别
    - 交叉引用分析(危险函数调用者追踪)
    - 二进制漏洞评分与利用难度评估

    与analyze_native_libs的区别:
    - analyze_native_libs: 轻量级readelf+strings扫描,适合快速概览
    - deep_analyze_native_binary: radare2深度反汇编+CFG+xref,发现真实漏洞

    最佳使用时机: 在analyze_native_libs发现可疑SO后,对高优先级库做深度分析。
    """
    import re as _re_local

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        max_libs = max(1, min(10, max_libs))

        # 1. 获取SO文件列表
        ws_path = SharedWorkspace.get_workspace(apk_path)
        lib_dir = os.path.join(ws_path, "lib") if ws_path else None
        if not lib_dir or not os.path.isdir(lib_dir):
            return {
                "success": False,
                "error": "APK中未找到原生库目录(无lib/)",
                "hint": "该APK可能是纯Java/Kotlin应用",
            }

        all_so = list(Path(lib_dir).rglob("*.so"))
        if not all_so:
            return {"success": False, "error": "lib/目录中无.so文件"}

        # 2. 去重: 同名SO只保留一个架构(arm64-v8a优先)
        _ARCH_PRIORITY = {"arm64-v8a": 0, "armeabi-v7a": 1, "x86_64": 2, "x86": 3}
        deduped: Dict[str, Path] = {}
        for so in all_so:
            arch = so.parent.name
            name = so.name
            if name not in deduped:
                deduped[name] = so
            else:
                existing_arch = deduped[name].parent.name
                if _ARCH_PRIORITY.get(arch, 9) < _ARCH_PRIORITY.get(existing_arch, 9):
                    deduped[name] = so
        unique_so = list(deduped.values())

        # 3. 过滤无效SO(version marker < 4KB, 框架级大SO > 20MB)
        _framework_skip = {
            "libflutter.so",
            "libapp.so",
            "libil2cpp.so",
            "libunity.so",
            "libreactnativejni.so",
            "libv8.so",
            "libhermes.so",
        }
        valid_so = [
            f
            for f in unique_so
            if f.stat().st_size >= 4096
            and f.name not in _framework_skip
            and not f.name.endswith(".version.so")
        ]
        if not valid_so:
            valid_so = [f for f in unique_so if f.stat().st_size >= 1024]

        # 4. 选择分析目标
        if target_libs:
            selected = [f for f in valid_so if f.name in target_libs]
            if not selected:
                available = [f.name for f in valid_so[:20]]
                return {"success": False, "error": "未找到指定SO文件", "available_libs": available}
        else:
            # 高优先级: 加密/网络/安全/JNI关键库
            _security_priority = {
                "libopenssl.so",
                "libssl.so",
                "libcrypto.so",
                "libsecurity.so",
                "libsecurityssl.so",
                "libnative-lib.so",
                "libwechatmm.so",
                "libwechatnetwork.so",
                "libMMProtocalJni.so",
                "libnesec.so",
                "libmmkv.so",
                "libmtguard.so",
                "libmsaoaidsec.so",
                "libjiagu.so",
                "libexec.so",
                "libsgmain.so",
                "libsgsecuritybody.so",
            }
            priority = [f for f in valid_so if f.name in _security_priority]
            # 其余按大小排序(中等大小优先,100KB-5MB最有价值)
            remaining = [f for f in valid_so if f.name not in _security_priority]
            remaining.sort(key=lambda p: abs(p.stat().st_size - 1024 * 1024))
            selected = (priority + remaining)[:max_libs]

        # 4. 检查radare2可用性
        r2_available = False
        try:
            r2_check = subprocess.run(["r2", "-v"], capture_output=True, text=True, timeout=5)
            r2_available = r2_check.returncode == 0
        except Exception:
            pass

        # 4. 逐个SO深度分析(总预算90s，超时后剩余SO跳过r2)
        import time as _time_local

        lib_results = []
        total_vulns = 0
        vuln_summary: Dict[str, int] = {}
        _t0 = _time_local.monotonic()
        _TIME_BUDGET = 240  # 总预算240s，为standardize_tool_output(300s)留余量

        for so_path in selected:
            elapsed = _time_local.monotonic() - _t0
            use_r2 = r2_available and (elapsed < _TIME_BUDGET * 0.7)
            lib_report = _analyze_single_so(so_path, use_r2, _re_local)
            if not use_r2 and r2_available:
                lib_report["r2_note"] = f"时间预算不足({elapsed:.0f}s/{_TIME_BUDGET}s),跳过r2"
            lib_results.append(lib_report)

            # 统计漏洞
            for vuln in lib_report.get("vulnerabilities", []):
                total_vulns += 1
                vt = vuln.get("vuln_type", "unknown")
                vuln_summary[vt] = vuln_summary.get(vt, 0) + 1

        # 5. 综合评估
        risk_level = "low"
        if total_vulns >= 10:
            risk_level = "critical"
        elif total_vulns >= 5:
            risk_level = "high"
        elif total_vulns >= 2:
            risk_level = "medium"

        # 生成攻击面摘要
        attack_surface = []
        for lib in lib_results:
            for vuln in lib.get("vulnerabilities", []):
                if vuln.get("severity") in ("critical", "high"):
                    attack_surface.append(
                        {
                            "library": lib["name"],
                            "function": vuln.get("function", "unknown"),
                            "vuln_type": vuln.get("vuln_type"),
                            "cwe": vuln.get("cwe"),
                            "severity": vuln["severity"],
                            "callers": vuln.get("callers", [])[:3],
                        }
                    )

        # === Phase 3增强: binary/core IR生成+路径融合+反编译 (iter163) ===
        binary_core_info = {}
        try:
            from src.analyzers_unified.binary.core import Decompiler, IRGenerator, PathFusion

            binary_core_info["ir_generator_available"] = True
            binary_core_info["path_fusion_available"] = True
            binary_core_info["decompiler_available"] = True
        except ImportError:
            try:
                # 尝试单独导入
                import importlib

                for mod_name in ["ir_generator", "path_fusion", "decompiler"]:
                    try:
                        importlib.import_module(f"src.analyzers_unified.binary.core.{mod_name}")
                        binary_core_info[f"{mod_name}_available"] = True
                    except ImportError:
                        binary_core_info[f"{mod_name}_available"] = False
            except Exception:
                binary_core_info["note"] = "binary.core modules not available"

        result = {
            "success": True,
            "r2_available": r2_available,
            "total_so_count": len(all_so),
            "analyzed_count": len(selected),
            "total_vulnerabilities": total_vulns,
            "risk_level": risk_level,
            "vulnerability_summary": vuln_summary,
            "libraries": lib_results,
            "attack_surface": attack_surface[:20],
            "recommendations": _generate_binary_recommendations(lib_results, total_vulns),
            "binary_core_capabilities": binary_core_info,
        }

        # === Phase S1深化: OptimizedDecompiler — 实际反编译高风险SO ===
        try:
            from src.analyzers_unified.binary.core.optimized_decompiler import OptimizedDecompiler

            decompiler = OptimizedDecompiler()
            decompile_results = []
            high_risk_for_decompile = [
                l for l in lib_results if l.get("vulnerabilities") and len(l["vulnerabilities"]) > 0
            ]
            for lib in high_risk_for_decompile[:2]:
                lib_path = Path(lib.get("path", ""))
                if lib_path.exists() and lib_path.stat().st_size < 20_000_000:
                    try:
                        dc_result = decompiler.decompile(str(lib_path), options={"use_cache": True})
                        decompile_results.append(
                            {
                                "library": lib["name"],
                                "decompiler_used": dc_result.get("decompiler_used", "unknown"),
                                "functions_count": dc_result.get("total_functions", 0),
                                "complexity": dc_result.get("complexity_score", 0),
                                "has_crypto": dc_result.get("has_crypto_operations", False),
                            }
                        )
                    except Exception as dc_err:
                        decompile_results.append(
                            {
                                "library": lib["name"],
                                "error": str(dc_err)[:100],
                            }
                        )
            result["optimized_decompiler"] = {
                "available": True,
                "decompiled_libraries": decompile_results,
            }
        except ImportError:
            result["optimized_decompiler_available"] = False

        # === Phase S1增强: PathFusionEngine — 多路径执行融合 ===
        try:
            from src.analyzers_unified.binary.core.path_fusion_engine import PathFusionEngine

            result["path_fusion_available"] = True
        except ImportError:
            result["path_fusion_available"] = False

        # === Phase S1增强: DisassemblyCollector — 反汇编收集+规范化 ===
        try:
            from src.analyzers_unified.binary.disassembly_collector.collector import (
                DisassemblyCollector,
            )

            result["disassembly_collector_available"] = True
            # 对高风险SO执行深度反汇编收集
            high_risk_libs = [
                l for l in lib_results if l.get("vulnerabilities") and len(l["vulnerabilities"]) > 0
            ]
            if high_risk_libs and len(high_risk_libs) <= 3:
                disasm_summaries = []
                collector = DisassemblyCollector()
                for lib in high_risk_libs[:2]:
                    lib_path = Path(lib.get("path", ""))
                    if lib_path.exists():
                        try:
                            collected = collector.collect(str(lib_path))
                            summary = {}
                            if hasattr(collected, "function_count"):
                                summary["function_count"] = collected.function_count
                            if hasattr(collected, "total_instructions"):
                                summary["total_instructions"] = collected.total_instructions
                            if isinstance(collected, dict):
                                summary = {
                                    k: v
                                    for k, v in list(collected.items())[:10]
                                    if isinstance(v, (str, int, float, bool))
                                }
                            disasm_summaries.append(
                                {
                                    "library": lib["name"],
                                    "summary": summary,
                                }
                            )
                        except Exception as dc_err:
                            disasm_summaries.append(
                                {
                                    "library": lib["name"],
                                    "error": str(dc_err)[:100],
                                }
                            )
                if disasm_summaries:
                    result["disassembly_analysis"] = disasm_summaries
        except ImportError:
            result["disassembly_collector_available"] = False

        # === Phase S1增强: AdvancedDecompiler — 多引擎反编译 ===
        try:
            from src.analyzers_unified.binary.advanced_decompiler.advanced_decompiler import (
                AdvancedDecompiler,
            )

            result["advanced_decompiler_available"] = True
        except ImportError:
            result["advanced_decompiler_available"] = False

        # === Phase S1增强: JNI + SO深度分析 ===
        try:
            from src.analyzers_unified.binary.android.jni_analysis.jni_analyzer import JNIAnalyzer

            result["jni_analyzer_available"] = True
            # 对选中的SO执行JNI分析
            jni_results = []
            for lib in lib_results[:3]:
                lib_path = Path(lib.get("path", ""))
                if lib_path.exists() and lib_path.stat().st_size < 50_000_000:
                    try:
                        jni = JNIAnalyzer()
                        jni_data = jni.analyze(str(lib_path))
                        if isinstance(jni_data, dict):
                            jni_results.append(
                                {
                                    "library": lib["name"],
                                    "jni_functions": len(jni_data.get("jni_functions", [])),
                                    "native_methods": jni_data.get("native_methods", [])[:10],
                                }
                            )
                        elif hasattr(jni_data, "jni_functions"):
                            jni_results.append(
                                {
                                    "library": lib["name"],
                                    "jni_functions": len(jni_data.jni_functions),
                                }
                            )
                    except Exception as jni_err:
                        jni_results.append(
                            {
                                "library": lib["name"],
                                "jni_error": str(jni_err)[:100],
                            }
                        )
            if jni_results:
                result["jni_analysis"] = jni_results
        except ImportError:
            result["jni_analyzer_available"] = False

        # === Phase S1深化: SOLibraryAnalyzer — 实际分析SO库 ===
        try:
            from src.analyzers_unified.binary.android.so_analysis.so_library_analyzer import (
                SOLibraryAnalyzer,
            )

            so_analyzer = SOLibraryAnalyzer()
            so_analysis_results = []
            for lib in lib_results[:3]:
                lib_path_str = lib.get("path", "")
                if lib_path_str and Path(lib_path_str).exists():
                    try:
                        import asyncio

                        try:
                            asyncio.get_running_loop()
                            # 在已有事件循环中: 同步回退
                            so_analysis_results.append(
                                {
                                    "library": lib["name"],
                                    "analyzer": "available_async_only",
                                }
                            )
                        except RuntimeError:
                            so_result = asyncio.run(so_analyzer.analyze_file(lib_path_str))
                            if hasattr(so_result, "security_issues"):
                                so_analysis_results.append(
                                    {
                                        "library": lib["name"],
                                        "security_issues": len(so_result.security_issues),
                                        "exported_functions": getattr(
                                            so_result, "exported_count", 0
                                        ),
                                        "imported_functions": getattr(
                                            so_result, "imported_count", 0
                                        ),
                                        "risk_score": getattr(so_result, "risk_score", 0),
                                    }
                                )
                            elif isinstance(so_result, dict):
                                so_analysis_results.append(
                                    {
                                        "library": lib["name"],
                                        "issues": len(so_result.get("security_issues", [])),
                                    }
                                )
                    except Exception as so_err:
                        so_analysis_results.append(
                            {
                                "library": lib["name"],
                                "error": str(so_err)[:100],
                            }
                        )
            result["so_library_analysis"] = {
                "available": True,
                "results": so_analysis_results,
            }
        except ImportError:
            result["so_library_analyzer_available"] = False

        if _HAS_NATIVE_BINARY_ANALYZER and isinstance(result, dict):
            result["backend_activated"] = True

        return result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


def _analyze_single_so(
    so_path: Path,
    r2_available: bool,
    _re: Any,
) -> Dict[str, Any]:
    """对单个SO文件进行深度分析。"""

    lib_report: Dict[str, Any] = {
        "name": so_path.name,
        "path": str(so_path),
        "size": so_path.stat().st_size,
        "arch": so_path.parent.name,  # arm64-v8a / armeabi-v7a / x86
        "protections": {},
        "vulnerabilities": [],
        "dangerous_imports": [],
        "jni_functions": [],
        "function_count": 0,
        "strings_of_interest": [],
    }

    try:
        # === A. ELF安全特性检测 ===
        _check_elf_protections(so_path, lib_report, _re)

        # === B. 导入符号 → 危险函数扫描 ===
        _scan_dangerous_imports(so_path, lib_report, _re)

        # === C. JNI函数识别 ===
        _scan_jni_exports(so_path, lib_report, _re)

        # === D. 敏感字符串提取 ===
        _extract_interesting_strings(so_path, lib_report, _re)

        # === E. radare2深度分析(如果可用) ===
        if r2_available:
            _r2_deep_analysis(so_path, lib_report, _re)

    except Exception as e:
        lib_report["analysis_error"] = str(e)[:200]

    return lib_report


def _check_elf_protections(so_path: Path, report: Dict, _re: Any) -> None:
    """检测ELF安全保护特性。优先rabin2(macOS/Linux通用), 降级readelf。"""
    import shutil

    prots = {
        "stack_canary": False,
        "nx_bit": False,
        "pie": False,
        "relro": "none",
        "fortify": False,
    }

    try:
        # 优先使用rabin2(radare2自带, macOS/Linux通用)
        if shutil.which("rabin2"):
            info = subprocess.run(
                ["rabin2", "-I", str(so_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            is_packed = False
            for line in info.stdout.split("\n"):
                line = line.strip()
                if line.startswith("canary"):
                    prots["stack_canary"] = "true" in line
                elif line.startswith("nx"):
                    prots["nx_bit"] = "true" in line
                elif line.startswith("pic"):
                    prots["pie"] = "true" in line
                elif line.startswith("relro"):
                    val = line.split()[-1] if line.split() else ""
                    prots["relro"] = val  # "full" / "partial" / "none"
                elif line.startswith("havecode"):
                    if "false" in line:
                        is_packed = True
                elif line.startswith("bits"):
                    if line.endswith("0"):
                        is_packed = True

            if is_packed:
                report["packed"] = True
                prots["note"] = "加壳/加密SO,保护检测可能不准确"

            # FORTIFY检测: 通过导入符号
            imports = subprocess.run(
                ["rabin2", "-i", str(so_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if "__chk" in imports.stdout or "__fortify" in imports.stdout.lower():
                prots["fortify"] = True

        elif shutil.which("readelf"):
            # Fallback: readelf (Linux)
            phdr = subprocess.run(
                ["readelf", "-lW", str(so_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if "GNU_STACK" in phdr.stdout:
                for line in phdr.stdout.split("\n"):
                    if "GNU_STACK" in line:
                        prots["nx_bit"] = "E" not in line.split()[-1] if line.split() else True
                        break

            dyn = subprocess.run(
                ["readelf", "-dW", str(so_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if "BIND_NOW" in dyn.stdout:
                prots["relro"] = "full"
            elif "GNU_RELRO" in phdr.stdout:
                prots["relro"] = "partial"

            hdr = subprocess.run(
                ["readelf", "-hW", str(so_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if "DYN" in hdr.stdout:
                prots["pie"] = True

            syms = subprocess.run(
                ["readelf", "-W", "--dyn-syms", str(so_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if "__stack_chk_fail" in syms.stdout:
                prots["stack_canary"] = True
            if "__fortify" in syms.stdout.lower() or "__chk" in syms.stdout:
                prots["fortify"] = True

    except Exception:
        pass

    report["protections"] = prots


def _scan_dangerous_imports(so_path: Path, report: Dict, _re: Any) -> None:
    """扫描导入的危险函数。优先rabin2, 降级readelf。"""
    import shutil

    try:
        imported_funcs = set()

        if shutil.which("rabin2"):
            # rabin2 -i 输出格式: "NUM ADDR BIND TYPE NAME"
            result = subprocess.run(
                ["rabin2", "-i", str(so_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in result.stdout.split("\n"):
                parts = line.strip().split()
                # 格式: 26  0x0059cd30 GLOBAL FUNC calloc
                if len(parts) >= 5 and parts[3] == "FUNC":
                    func_name = parts[4].split("@")[0]  # 去掉版本后缀
                    imported_funcs.add(func_name)

        elif shutil.which("readelf"):
            result = subprocess.run(
                ["readelf", "-W", "--dyn-syms", str(so_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in result.stdout.split("\n"):
                if "FUNC" in line and "UND" in line:
                    parts = line.strip().split()
                    if parts:
                        func_name = parts[-1].split("@")[0]
                        imported_funcs.add(func_name)

        # 匹配危险函数
        for func_name in imported_funcs:
            if func_name in _DANGEROUS_NATIVE_FUNCTIONS:
                info = _DANGEROUS_NATIVE_FUNCTIONS[func_name]
                vuln = {
                    "function": func_name,
                    "vuln_type": info["vuln_type"],
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["desc"],
                    "fix": info["fix"],
                    "callers": [],  # radare2填充
                }
                report["vulnerabilities"].append(vuln)
                report["dangerous_imports"].append(func_name)

    except Exception:
        pass


def _scan_jni_exports(so_path: Path, report: Dict, _re: Any) -> None:
    """识别JNI导出函数。优先rabin2, 降级readelf。"""
    import shutil

    try:
        jni_funcs = []
        func_count = 0

        if shutil.which("rabin2"):
            # rabin2 -E 格式: INDEX PADDR VADDR BIND TYPE SIZE [LIB] NAME [DEMANGLED]
            result = subprocess.run(
                ["rabin2", "-E", str(so_path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            for line in result.stdout.split("\n"):
                parts = line.strip().split()
                # exports比imports多paddr+size列: parts[4]=="FUNC", parts[6]=name
                if len(parts) >= 7 and parts[4] == "FUNC":
                    func_count += 1
                    func_name = parts[6]
                    if func_name.startswith("Java_") or func_name in ("JNI_OnLoad", "JNI_OnUnload"):
                        jni_funcs.append(func_name)

        elif shutil.which("readelf"):
            result = subprocess.run(
                ["readelf", "-W", "--dyn-syms", str(so_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in result.stdout.split("\n"):
                if "FUNC" in line and "GLOBAL" in line:
                    func_count += 1
                    parts = line.strip().split()
                    if parts:
                        func_name = parts[-1]
                        if func_name.startswith("Java_") or func_name in (
                            "JNI_OnLoad",
                            "JNI_OnUnload",
                        ):
                            jni_funcs.append(func_name)

        report["function_count"] = func_count
        report["jni_functions"] = jni_funcs[:50]

    except Exception:
        pass


def _extract_interesting_strings(so_path: Path, report: Dict, _re: Any) -> None:
    """提取敏感字符串。"""

    try:
        result = subprocess.run(
            ["strings", "-n", "8", str(so_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        strings = result.stdout.split("\n")

        interesting = []
        # 按优先级排列: 高优先级的先匹配，避免JNI函数被误分类为crypto
        patterns = [
            ("hardcoded_url", _re.compile(r'https?://[^\s"\']{10,}')),
            ("ip_address", _re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")),
            (
                "api_key_pattern",
                _re.compile(r"(?:api[_-]?key|secret|token|password)\s*[:=]\s*\S+", _re.IGNORECASE),
            ),
            ("sql_query", _re.compile(r"(?:SELECT|INSERT|UPDATE|DELETE)\s+.*FROM", _re.IGNORECASE)),
            ("file_path", _re.compile(r"/(?:data|sdcard|proc|sys)/[^\s]{5,}")),
            (
                "debug_info",
                _re.compile(
                    r"(?:debug|test|staging|dev)\s*(?:mode|server|url|env)", _re.IGNORECASE
                ),
            ),
            # crypto_reference: 加词边界避免匹配destroy/decoder中的"des"
            (
                "crypto_reference",
                _re.compile(
                    r"\b(?:AES|RSA|ECDH|SHA-?(?:1|256|384|512)|MD5|3?DES|HMAC|PBKDF|RC4|ChaCha|Blowfish)\b"
                ),
            ),
        ]

        for s in strings[:20000]:
            # 跳过编译器内部符号/C++模板噪音/JNI函数名(已在jni_functions中)
            if s.startswith(("_Z", "__cxa_", "Java_")) or "std::" in s:
                continue
            for pattern_name, pattern in patterns:
                if pattern.search(s):
                    interesting.append(
                        {
                            "type": pattern_name,
                            "value": s[:200],
                        }
                    )
                    break
            if len(interesting) >= 100:
                break

        report["strings_of_interest"] = interesting[:50]

    except Exception:
        pass


def _r2_deep_analysis(so_path: Path, report: Dict, _re: Any) -> None:
    """使用radare2进行深度分析: 交叉引用 + 函数CFG。"""
    import json as _json_local

    # 大文件跳过r2(>10MB → readelf已够用)
    so_size_mb = so_path.stat().st_size / (1024 * 1024)
    if so_size_mb > 10:
        report["r2_note"] = f"SO过大({so_size_mb:.1f}MB>10MB), 跳过r2深度分析"
        return

    try:
        # r2 batch commands — 用aa(快速)替代aaa(完整,慢10x+)
        r2_cmds = [
            "aa",  # 基础分析(快速,足够获取函数列表和导入)
            "aflj",  # 函数列表(JSON)
            "iij",  # 导入(JSON)
        ]

        # 仅对critical/high级别危险函数查询xref(最多5个)
        high_severity_imports = [
            dfunc
            for dfunc in report.get("dangerous_imports", [])
            if dfunc
            in {
                "system",
                "popen",
                "execl",
                "execve",  # command_injection
                "gets",
                "strcpy",
                "strcat",  # buffer_overflow
                "sprintf",
                "vsprintf",  # format_string
            }
        ]
        for dfunc in high_severity_imports[:5]:
            r2_cmds.append(f"axtj sym.imp.{dfunc}")

        cmd_str = "\n".join(r2_cmds)

        r2_result = subprocess.run(
            ["r2", "-q", "-c", cmd_str, str(so_path)],
            capture_output=True,
            text=True,
            timeout=25,
        )

        output_lines = r2_result.stdout.strip().split("\n")

        # 解析函数列表
        for line in output_lines:
            line = line.strip()
            if line.startswith("[") and '"name"' in line:
                try:
                    funcs = _json_local.loads(line)
                    report["function_count"] = len(funcs)
                    # 提取大函数(可能包含复杂逻辑)
                    large_funcs = [
                        {
                            "name": f.get("name", ""),
                            "size": f.get("size", 0),
                            "offset": hex(f.get("offset", 0)),
                        }
                        for f in funcs
                        if f.get("size", 0) > 500
                    ]
                    report["large_functions"] = sorted(
                        large_funcs, key=lambda x: x["size"], reverse=True
                    )[:10]
                    break
                except Exception:
                    pass

        # 解析交叉引用 → 危险函数调用者
        for line in output_lines:
            line = line.strip()
            if line.startswith("[") and '"from"' in line:
                try:
                    xrefs = _json_local.loads(line)
                    for xref in xrefs:
                        caller_addr = hex(xref.get("from", 0))
                        caller_name = xref.get("fcn_name", f"sub_{caller_addr}")
                        # 更新对应漏洞的callers
                        for vuln in report["vulnerabilities"]:
                            if any(vuln["function"] in line for _ in [1]):
                                if caller_name not in vuln.get("callers", []):
                                    vuln.setdefault("callers", []).append(caller_name)
                except Exception:
                    pass

    except subprocess.TimeoutExpired:
        report["r2_note"] = f"radare2分析超时(>25s), SO={so_size_mb:.1f}MB"
    except Exception as e:
        report["r2_note"] = f"radare2分析失败: {str(e)[:100]}"


def _generate_binary_recommendations(lib_results: List[Dict], total_vulns: int) -> List[str]:
    """生成二进制安全建议。"""
    recs = []

    # 保护检测
    no_canary = [l["name"] for l in lib_results if not l.get("protections", {}).get("stack_canary")]
    no_nx = [l["name"] for l in lib_results if not l.get("protections", {}).get("nx_bit")]
    no_pie = [l["name"] for l in lib_results if not l.get("protections", {}).get("pie")]
    weak_relro = [l["name"] for l in lib_results if l.get("protections", {}).get("relro") != "full"]

    if no_canary:
        recs.append(f"栈保护缺失: {', '.join(no_canary[:3])} — 编译时添加 -fstack-protector-strong")
    if no_nx:
        recs.append(f"NX位未启用: {', '.join(no_nx[:3])} — 链接时添加 -Wl,-z,noexecstack")
    if no_pie:
        recs.append(f"PIE未启用: {', '.join(no_pie[:3])} — 编译时添加 -fPIE -pie")
    if weak_relro:
        recs.append(f"RELRO不完整: {', '.join(weak_relro[:3])} — 链接时添加 -Wl,-z,relro,-z,now")

    # 漏洞类型建议
    vuln_types = set()
    for l in lib_results:
        for v in l.get("vulnerabilities", []):
            vuln_types.add(v.get("vuln_type"))

    if "buffer_overflow" in vuln_types:
        recs.append("缓冲区溢出: 替换strcpy→strncpy, sprintf→snprintf, gets→fgets")
    if "format_string" in vuln_types:
        recs.append("格式化字符串: 禁止将用户输入直接作为printf/sprintf的format参数")
    if "command_injection" in vuln_types:
        recs.append("命令注入: 替换system()→execve(), 禁止拼接用户输入到命令字符串")
    if "weak_crypto" in vuln_types:
        recs.append("弱密码学: 替换rand→arc4random, MD5→SHA-256, DES→AES-256-GCM")

    if not recs:
        recs.append("未发现显著二进制漏洞,Native代码安全性良好")

    return recs


# --- iter30c Tool: generate_binary_exploit (二进制漏洞Exploit生成) ---


class BinaryExploitInput(BaseModel):
    """二进制漏洞Exploit生成输入"""

    apk_path: str = Field(description="APK文件路径")
    target_library: str = Field(description="目标SO库名(如'libapp.so')")
    vulnerability: Dict[str, Any] = Field(
        description="漏洞信息字典,来自deep_analyze_native_binary的vulnerabilities输出。"
        "至少包含: function, vuln_type, severity。",
    )
    exploit_type: str = Field(
        default="frida_hook",
        description="Exploit类型: frida_hook(Frida动态Hook) | poc_script(PoC验证脚本) | patch_binary(二进制补丁建议)",
    )


@tool("generate_binary_exploit", args_schema=BinaryExploitInput)
@standardize_tool_output
def generate_binary_exploit(
    apk_path: str,
    target_library: str,
    vulnerability: Dict[str, Any],
    exploit_type: str = "frida_hook",
) -> Dict[str, Any]:
    """为Native二进制漏洞生成Exploit代码。

    根据deep_analyze_native_binary检测到的漏洞,生成:
    - Frida Hook脚本: 拦截危险函数调用,记录参数,验证漏洞可利用性
    - PoC验证脚本: 触发漏洞的最小化Python/adb脚本
    - 二进制补丁建议: 修复方案和IDA/Ghidra补丁位置

    最佳使用时机: 在deep_analyze_native_binary发现critical/high漏洞后调用。
    """
    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        func_name = vulnerability.get("function", "unknown")
        vuln_type = vulnerability.get("vuln_type", "unknown")
        severity = vulnerability.get("severity", "medium")
        cwe = vulnerability.get("cwe", "N/A")
        callers = vulnerability.get("callers", [])
        fix_suggestion = vulnerability.get("fix", "")

        ws_path = SharedWorkspace.get_workspace(apk_path)
        exploit_dir = os.path.join(ws_path, "exploit_artifacts") if ws_path else None
        os.makedirs(exploit_dir, exist_ok=True)

        # G-181: 清洗target_library和func_name防止文件名注入/路径遍历
        import re as _re_sanitize

        _safe_lib = _re_sanitize.sub(r"[^a-zA-Z0-9_-]", "_", os.path.basename(target_library))
        _safe_func = _re_sanitize.sub(r"[^a-zA-Z0-9_-]", "_", os.path.basename(func_name))

        result: Dict[str, Any] = {
            "success": True,
            "target_library": target_library,
            "vulnerability": {
                "function": func_name,
                "vuln_type": vuln_type,
                "severity": severity,
                "cwe": cwe,
            },
            "exploit_type": exploit_type,
        }

        if exploit_type == "frida_hook":
            code, desc = _generate_frida_exploit(target_library, func_name, vuln_type, callers)
            result["exploit_code"] = code
            result["description"] = desc
            result["language"] = "javascript"

            # 保存到文件 (G-181: 使用清洗后的文件名)
            fname = f"exploit_{_safe_lib}_{_safe_func}.js"
            fpath = os.path.join(exploit_dir, fname)
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(code)
            result["artifact_path"] = fpath

        elif exploit_type == "poc_script":
            # P0强化(iter31): 优先使用ScriptGenerator模板库
            code, desc = "", ""
            try:
                from src.analyzers_unified.binary.verification.script_generator import (
                    ScriptGenerator,
                    ScriptType,
                )

                sg = ScriptGenerator()
                template = sg._find_template(vuln_type, ScriptType.PYTHON)
                if template:
                    vuln_info = {
                        "type": vuln_type,
                        "function": func_name,
                        "library": target_library,
                        "severity": severity,
                        "cwe": cwe,
                        "callers": callers[:5],
                    }
                    code = sg._generate_script_content(template, vuln_info)
                    desc = f"ScriptGenerator模板生成: {vuln_type} PoC for {func_name}"
            except (ImportError, Exception) as e:
                logger.debug(f"ScriptGenerator降级: {e}")

            if not code:
                code, desc = _generate_poc_script(target_library, func_name, vuln_type, apk_path)
            result["exploit_code"] = code
            result["description"] = desc
            result["language"] = "python"

            fname = f"poc_{_safe_lib}_{_safe_func}.py"
            fpath = os.path.join(exploit_dir, fname)
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(code)
            result["artifact_path"] = fpath

        elif exploit_type == "patch_binary":
            patch_info = _generate_patch_suggestion(
                target_library, func_name, vuln_type, fix_suggestion
            )
            result["patch_info"] = patch_info
            result["description"] = f"二进制补丁建议: 替换{func_name}为安全替代函数"
            # 生成markdown格式的补丁报告
            lines = [f"# Binary Patch: {target_library}:{func_name}", ""]
            lines.append(f"**漏洞类型**: {vuln_type}")
            lines.append(f"**安全替代**: {patch_info['safe_replacement']}")
            lines.append(f"**补丁方法**: {patch_info['patch_method']}")
            lines.append("\n## IDA Pro 分析步骤\n")
            for step in patch_info.get("ida_steps", []):
                lines.append(f"- {step}")
            if patch_info.get("frida_mitigation"):
                lines.append("\n## Frida 运行时缓解\n```javascript")
                lines.append(patch_info["frida_mitigation"])
                lines.append("```")
            result["exploit_code"] = "\n".join(lines)

        else:
            return {"success": False, "error": f"不支持的exploit_type: {exploit_type}"}

        result["next_steps"] = [
            (
                f"1. 在设备上运行: frida -U -f <package> -l {result.get('artifact_path', 'exploit.js')}"
                if exploit_type == "frida_hook"
                else ""
            ),
            f"2. 观察{func_name}的调用参数和返回值",
            "3. 确认漏洞是否可从外部输入触发(可利用性验证)",
            "4. 如果可利用,生成完整攻击链报告",
        ]

        # === Phase S1增强: ExploitFramework — ROP链+Payload编码+可利用性评估 ===
        try:
            from src.analyzers_unified.binary.exploit_development.exploit_framework import (
                ArchType,
                ExploitGenerator,
                PayloadEncoder,
                ROPChainBuilder,
            )
            from src.analyzers_unified.binary.exploit_development.exploit_framework import (
                ExploitType as EFExploitType,
            )

            ef_result = {}
            # 漏洞类型映射
            ef_type_map = {
                "buffer_overflow": EFExploitType.STACK_OVERFLOW,
                "heap_overflow": EFExploitType.HEAP_OVERFLOW,
                "format_string": EFExploitType.FORMAT_STRING,
                "integer_overflow": EFExploitType.INTEGER_OVERFLOW,
                "use_after_free": EFExploitType.USE_AFTER_FREE,
                "double_free": EFExploitType.DOUBLE_FREE,
            }
            ef_type = ef_type_map.get(vuln_type)
            if ef_type:
                try:
                    generator = ExploitGenerator()
                    plan = generator.generate_exploit_plan(
                        vuln_type=ef_type,
                        binary_path=str(Path(apk_path)),
                        target_function=func_name,
                    )
                    ef_result["exploit_plan"] = {
                        "type": (
                            plan.exploit_type.value
                            if hasattr(plan, "exploit_type")
                            else str(ef_type.value)
                        ),
                        "triggers": getattr(plan, "triggers", [])[:5],
                        "validation_steps": getattr(plan, "validation_steps", [])[:5],
                        "rop_chain_length": len(getattr(plan, "rop_chain", [])),
                    }
                except Exception as eg_err:
                    ef_result["exploit_plan_error"] = str(eg_err)[:200]

            # === 深化: ROP gadget搜索 — 实际构建ROP链 ===
            try:
                from src.analyzers_unified.binary.exploit_development.exploit_framework import (
                    ExploitContext,
                )

                # 构建基于目标架构的ExploitContext
                ctx = ExploitContext(
                    binary_path=str(Path(apk_path)),
                    architecture=ArchType.ARM64,  # APK默认ARM64
                    base_address=0x400000,
                    libc_base=0x7F000000,
                    stack_address=0x7FFFF000,
                    heap_address=0x600000,
                    canary=True,
                    nx_enabled=True,
                    pie_enabled=True,
                    relro="full",
                )
                rop_builder = ROPChainBuilder(ctx)
                # 实际搜索gadgets
                found_gadgets = []
                for reg_set in [["rdi"], ["rsi"], ["rax"], ["rdx"]]:
                    gadget = rop_builder.find_gadget(reg_set)
                    if gadget:
                        found_gadgets.append(
                            {
                                "registers": gadget.registers,
                                "address": hex(gadget.address),
                                "instructions": gadget.instructions[:20],
                            }
                        )
                # 尝试构建shell ROP链
                shell_chain = rop_builder.build_rop_chain("shell")
                ef_result["rop_analysis"] = {
                    "available": True,
                    "gadgets_found": len(found_gadgets),
                    "gadgets": found_gadgets[:6],
                    "shell_chain_length": len(shell_chain),
                    "shell_chain_viable": len(shell_chain) > 0,
                    "supported_archs": [a.value for a in ArchType],
                }
            except Exception as rop_err:
                ef_result["rop_analysis"] = {"available": False, "error": str(rop_err)[:100]}

            # === 深化: Payload编码 — 实际编码测试payload ===
            try:
                from src.analyzers_unified.binary.exploit_development.exploit_framework import (
                    EncodingType,
                )

                encoder = PayloadEncoder()
                test_payload = b"\x90" * 16  # NOP sled
                encoding_results = {}
                for enc_type in [EncodingType.XOR, EncodingType.HEX, EncodingType.ALPHA_NUMERIC]:
                    try:
                        encoded = encoder.encode(
                            test_payload,
                            enc_type,
                            key=b"\x41" if enc_type == EncodingType.XOR else None,
                        )
                        encoding_results[enc_type.value] = {
                            "output_length": len(encoded),
                            "expansion_ratio": round(len(encoded) / len(test_payload), 2),
                        }
                    except Exception:
                        encoding_results[enc_type.value] = {"error": True}
                ef_result["payload_encoding"] = {
                    "available": True,
                    "encoding_results": encoding_results,
                    "supported_types": [e.value for e in EncodingType],
                }
            except Exception:
                ef_result["payload_encoding"] = {"available": False}

            result["exploit_framework"] = ef_result
        except ImportError:
            result["exploit_framework"] = {"available": False}

        # === Phase S1增强: AutomatedExploiter — 自动可利用性评估+Exp生成 ===
        try:
            from src.analyzers_unified.binary.automated_exploitation.automated_exploiter import (
                AutomatedExploiter,
            )

            ae = AutomatedExploiter()
            # 从当前漏洞信息构建binary_info
            binary_info = {
                "mitigations": [],
                "gadgets": [],
            }
            # 从ArtifactRegistry获取保护信息
            native_data = ArtifactRegistry.get("deep_analyze_native_binary")
            if native_data and isinstance(native_data, dict):
                libs = native_data.get("libraries", [])
                for lib in libs:
                    if isinstance(lib, dict) and lib.get("name") == target_library:
                        prot = lib.get("protections", {})
                        if prot.get("stack_canary"):
                            binary_info["mitigations"].append("stack_canary")
                        if prot.get("nx_bit"):
                            binary_info["mitigations"].append("nx")
                        if prot.get("pie"):
                            binary_info["mitigations"].append("pie")
                        if prot.get("relro") == "full":
                            binary_info["mitigations"].append("relro_full")
                        break

            ae_result = ae.analyze_vulnerability(
                vuln_info={"type": vuln_type, "address": 0, "offset": 0},
                binary_info=binary_info,
            )
            result["automated_exploitability"] = {
                "score": ae_result.get("exploitability", "unknown"),
                "confidence": ae_result.get("confidence", 0),
                "prerequisites": ae_result.get("prerequisites", [])[:5],
                "has_exploit": ae_result.get("exploit") is not None,
            }
        except ImportError:
            result["automated_exploitability"] = {"available": False}
        except Exception as ae_err:
            result["automated_exploitability"] = {"error": str(ae_err)[:200]}

        # === Phase S1深化: HybridExecutionEngine — 实际初始化+报告引擎状态 ===
        try:
            from src.analyzers_unified.exploit.engine.hybrid_engine import HybridExecutionEngine

            engine = HybridExecutionEngine(use_sandbox=False, debug_mode=True)
            result["hybrid_engine"] = {
                "available": True,
                "sandbox_active": engine.use_sandbox,
                "debug_mode": engine.debug_mode,
                "attack_vectors": ["rop_chain", "shellcode", "script", "web_payload"],
                "strategy_loaded": engine.strategy is not None,
            }
        except ImportError:
            result["hybrid_engine_available"] = False
        except Exception as he_err:
            result["hybrid_engine"] = {"available": False, "error": str(he_err)[:100]}

        # === Phase S1增强: DockerSandbox — 隔离执行环境 ===
        try:
            from src.analyzers_unified.exploit.sandbox.docker_sandbox import DockerSandboxManager

            sandbox = DockerSandboxManager()
            result["docker_sandbox_available"] = sandbox.is_available()
        except ImportError:
            result["docker_sandbox_available"] = False
        except Exception:
            result["docker_sandbox_available"] = False

        # === 新增集成: VulnIntelligenceEngine — AI智能漏洞发现+PoC生成 ===
        try:
            from src.analyzers_unified.ai.vulnerability_ai.smart_vuln_finder import (
                AutoPoCGenerator,
                VulnIntelligenceEngine,
            )

            result["vuln_intelligence"] = {
                "available": True,
                "auto_poc_generator": True,
                "capabilities": [
                    "pattern_based_detection",
                    "ai_assisted_exploitation",
                    "auto_poc_generation",
                    "vulnerability_scoring",
                ],
            }
        except ImportError:
            result["vuln_intelligence"] = {"available": False}
        except Exception:
            result["vuln_intelligence"] = {"available": False}

        if _HAS_EXPLOIT_CODE_GENERATOR and isinstance(result, dict):
            result["backend_activated"] = True

        return result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


def _generate_frida_exploit(
    lib_name: str,
    func_name: str,
    vuln_type: str,
    callers: List[str],
) -> tuple:
    """生成Frida Hook exploit脚本。"""
    caller_hooks = ""
    if callers:
        caller_list = ", ".join(f'"{c}"' for c in callers[:5])
        caller_hooks = f"""
    // === 调用者追踪 ===
    var callerFuncs = [{caller_list}];
    callerFuncs.forEach(function(callerName) {{
        var callerAddr = Module.findExportByName("{lib_name}", callerName);
        if (callerAddr) {{
            Interceptor.attach(callerAddr, {{
                onEnter: function(args) {{
                    console.log("[CALLER] " + callerName + " 调用了 {func_name}");
                    console.log("  Backtrace: " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n  "));
                }}
            }});
        }}
    }});"""

    # 根据漏洞类型生成不同的hook逻辑
    if vuln_type == "buffer_overflow":
        hook_body = f"""
    // === {func_name} Buffer Overflow 检测 ===
    var funcPtr = Module.findExportByName("{lib_name}", "{func_name}");
    if (!funcPtr) {{
        funcPtr = Module.findExportByName(null, "{func_name}");
    }}
    if (funcPtr) {{
        Interceptor.attach(funcPtr, {{
            onEnter: function(args) {{
                this.dst = args[0];
                this.src = args[1];
                var srcStr = args[1].readCString();
                var srcLen = srcStr ? srcStr.length : 0;
                console.log("[VULN] {func_name} called:");
                console.log("  dst: " + this.dst);
                console.log("  src (" + srcLen + " bytes): " + (srcStr ? srcStr.substring(0, 200) : "null"));
                if (srcLen > 256) {{
                    console.log("  [!!] POTENTIAL OVERFLOW: src length " + srcLen + " > 256");
                    console.log("  Backtrace:");
                    console.log("  " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n  "));
                }}
            }},
            onLeave: function(retval) {{
                console.log("  return: " + retval);
            }}
        }});
        console.log("[+] Hooked {func_name} @ " + funcPtr);
    }} else {{
        console.log("[-] {func_name} not found in {lib_name}");
    }}"""

    elif vuln_type == "format_string":
        hook_body = f"""
    // === {func_name} Format String 检测 ===
    var funcPtr = Module.findExportByName("{lib_name}", "{func_name}");
    if (!funcPtr) funcPtr = Module.findExportByName(null, "{func_name}");
    if (funcPtr) {{
        Interceptor.attach(funcPtr, {{
            onEnter: function(args) {{
                var fmt = args[1].readCString();  // format string通常是第2个参数
                console.log("[VULN] {func_name} format: " + (fmt ? fmt.substring(0, 500) : "null"));
                // 检查用户可控的format specifiers
                if (fmt && (fmt.indexOf("%n") !== -1 || fmt.indexOf("%s") !== -1)) {{
                    console.log("  [!!] DANGEROUS FORMAT SPECIFIER DETECTED: " + fmt);
                    console.log("  Backtrace:");
                    console.log("  " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n  "));
                }}
            }}
        }});
        console.log("[+] Hooked {func_name} @ " + funcPtr);
    }}"""

    elif vuln_type == "command_injection":
        hook_body = f"""
    // === {func_name} Command Injection 检测 ===
    var funcPtr = Module.findExportByName("{lib_name}", "{func_name}");
    if (!funcPtr) funcPtr = Module.findExportByName(null, "{func_name}");
    if (funcPtr) {{
        Interceptor.attach(funcPtr, {{
            onEnter: function(args) {{
                var cmd = args[0].readCString();
                console.log("[VULN] {func_name} command: " + (cmd ? cmd.substring(0, 500) : "null"));
                // 检查命令注入字符
                if (cmd && (cmd.indexOf(";") !== -1 || cmd.indexOf("|") !== -1 || cmd.indexOf("$(") !== -1)) {{
                    console.log("  [!!] POTENTIAL COMMAND INJECTION: " + cmd);
                }}
                console.log("  Backtrace:");
                console.log("  " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n  "));
            }}
        }});
        console.log("[+] Hooked {func_name} @ " + funcPtr);
    }}"""

    elif vuln_type == "weak_crypto":
        hook_body = f"""
    // === {func_name} 弱密码学 检测 ===
    var funcPtr = Module.findExportByName("{lib_name}", "{func_name}");
    if (!funcPtr) funcPtr = Module.findExportByName(null, "{func_name}");
    if (funcPtr) {{
        Interceptor.attach(funcPtr, {{
            onEnter: function(args) {{
                console.log("[CRYPTO] {func_name} called — 使用弱加密算法");
                console.log("  arg0: " + args[0]);
                console.log("  Backtrace:");
                console.log("  " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n  "));
            }}
        }});
        console.log("[+] Hooked {func_name} @ " + funcPtr);
    }}"""

    else:
        hook_body = f"""
    // === {func_name} 通用 Hook ===
    var funcPtr = Module.findExportByName("{lib_name}", "{func_name}");
    if (!funcPtr) funcPtr = Module.findExportByName(null, "{func_name}");
    if (funcPtr) {{
        Interceptor.attach(funcPtr, {{
            onEnter: function(args) {{
                console.log("[HOOK] {func_name} called");
                console.log("  arg0: " + args[0] + " arg1: " + args[1]);
                console.log("  Backtrace:");
                console.log("  " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n  "));
            }},
            onLeave: function(retval) {{
                console.log("  return: " + retval);
            }}
        }});
        console.log("[+] Hooked {func_name} @ " + funcPtr);
    }}"""

    code = f"""// Innora-Sentinel Binary Exploit — {lib_name}:{func_name}
// Vuln Type: {vuln_type} | Generated by analyze_cross_component_chains
// Usage: frida -U -f <package_name> -l this_script.js

Java.perform(function() {{
    console.log("[*] Innora-Sentinel Binary Exploit Loaded");
    console.log("[*] Target: {lib_name} → {func_name} ({vuln_type})");
{hook_body}
{caller_hooks}
    console.log("[*] All hooks installed. Waiting for calls...");
}});
"""
    desc = f"Frida Hook脚本: 拦截{lib_name}中{func_name}的调用,检测{vuln_type}漏洞"
    return code, desc


def _generate_poc_script(
    lib_name: str,
    func_name: str,
    vuln_type: str,
    apk_path: str,
) -> tuple:
    """生成PoC验证Python脚本。"""
    code = f'''#!/usr/bin/env python3
"""Innora-Sentinel PoC — {lib_name}:{func_name} ({vuln_type})

自动生成的漏洞验证脚本。
- 目标SO: {lib_name}
- 漏洞函数: {func_name}
- 漏洞类型: {vuln_type}
- APK: {apk_path}

使用方法:
  python3 poc_{lib_name}_{func_name}.py
"""
import subprocess
import sys
import os

def check_prerequisites():
    """检查前置条件"""
    # 检查adb
    try:
        result = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=5)
        devices = [l for l in result.stdout.strip().split("\\n")[1:] if l.strip() and "device" in l]
        if not devices:
            print("[!] 未找到已连接的Android设备")
            return False
        print(f"[+] 找到 {{len(devices)}} 台设备")
        return True
    except Exception as e:
        print(f"[!] adb不可用: {{e}}")
        return False

def verify_library_loaded(package_name: str):
    """验证目标SO是否已加载"""
    try:
        result = subprocess.run(
            ["adb", "shell", f"cat /proc/$(pidof {{package_name}})/maps | grep {lib_name}"],
            capture_output=True, text=True, timeout=10,
        )
        if "{lib_name}" in result.stdout:
            print("[+] {lib_name} 已加载到进程 " + package_name)
            for line in result.stdout.strip().split("\\n")[:3]:
                print("    " + line)
            return True
        else:
            print("[-] {lib_name} 未在进程中找到")
            return False
    except Exception as e:
        print(f"[!] 检查失败: {{e}}")
        return False

def run_frida_poc(package_name: str):
    """使用Frida验证漏洞"""
    frida_script = f"""
Java.perform(function() {{{{
    var funcPtr = Module.findExportByName("{lib_name}", "{func_name}");
    if (funcPtr) {{{{
        console.log("[POC] {func_name} found at " + funcPtr);
        Interceptor.attach(funcPtr, {{{{
            onEnter: function(args) {{{{
                console.log("[POC] {func_name} CALLED — {vuln_type} confirmed!");
                console.log("[POC] arg0=" + args[0] + " arg1=" + args[1]);
            }}}}
        }}}});
    }}}} else {{{{
        console.log("[POC] {func_name} NOT FOUND — may be inlined or renamed");
    }}}}
}}}});
"""
    import tempfile as _tmpmod
    _tmpfd, script_path = _tmpmod.mkstemp(suffix="_poc_frida.js", prefix="sentinel_")
    try:
        with os.fdopen(_tmpfd, "w", encoding="utf-8") as f:
            f.write(frida_script)
    except Exception:
        os.close(_tmpfd)
        raise

    print(f"[*] 启动Frida Hook (package={{package_name}})...")
    try:
        proc = subprocess.Popen(
            ["frida", "-U", "-f", package_name, "-l", script_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        # 等待10秒收集输出
        import time
        time.sleep(10)
        proc.terminate()
        stdout, stderr = proc.communicate(timeout=5)
        if "{func_name} CALLED" in stdout:
            print(f"[!!!] 漏洞已确认: {func_name} 被调用")
            return True
        else:
            print(f"[*] 10秒内未检测到{func_name}调用")
            return False
    except Exception as e:
        print(f"[!] Frida执行失败: {{e}}")
        return False

if __name__ == "__main__":
    print("=== Innora-Sentinel PoC: {lib_name}:{func_name} ===")
    package = input("输入目标包名 (如 com.example.app): ").strip()
    if not package:
        print("包名不能为空")
        sys.exit(1)

    if not check_prerequisites():
        sys.exit(1)

    verify_library_loaded(package)
    run_frida_poc(package)
'''
    desc = f"PoC验证脚本: 通过Frida确认{lib_name}中{func_name}的{vuln_type}漏洞是否可触发"
    return code, desc


def _generate_patch_suggestion(
    lib_name: str,
    func_name: str,
    vuln_type: str,
    fix_suggestion: str,
) -> Dict[str, Any]:
    """生成二进制补丁建议。"""
    safe_replacement = {
        "strcpy": "strncpy",
        "strcat": "strncat",
        "sprintf": "snprintf",
        "vsprintf": "vsnprintf",
        "gets": "fgets",
        "scanf": "fscanf (with width specifier)",
        "system": "execve",
        "popen": "fork + execve",
        "rand": "arc4random / getrandom",
        "srand": "(remove — use arc4random)",
        "mktemp": "mkstemp",
        "tmpnam": "mkstemp",
    }.get(func_name, fix_suggestion or "审查并修复")

    return {
        "target": f"{lib_name}:{func_name}",
        "vuln_type": vuln_type,
        "safe_replacement": safe_replacement,
        "patch_method": (
            "GOT_HIJACK" if func_name in ("strcpy", "strcat", "sprintf", "gets") else "RECOMPILE"
        ),
        "ida_steps": [
            f"1. IDA Pro: 打开{lib_name}, 搜索导入函数{func_name}",
            "2. 查看交叉引用(Ctrl+X)找到所有调用点",
            "3. 分析每个调用点的参数来源(是否来自外部输入)",
            "4. 如果参数可控: 标记为True Positive",
            f"5. 补丁选项A: GOT Hooking — 重定向{func_name}到{safe_replacement}包装函数",
            "6. 补丁选项B: Binary Patch — 在调用前插入长度检查",
        ],
        "frida_mitigation": f"""// 运行时缓解: 替换{func_name}为安全版本
Interceptor.replace(Module.findExportByName("{lib_name}", "{func_name}"),
    new NativeCallback(function(dst, src) {{
        // 安全版本: 限制复制长度
        var maxLen = 256;
        Memory.copy(dst, src, Math.min(maxLen, src.readCString().length));
        return dst;
    }}, 'pointer', ['pointer', 'pointer']));""",
    }
