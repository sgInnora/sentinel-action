#!/usr/bin/env python3
"""
SARIF 2.1.0 Renderer for Innora-Sentinel
==========================================
将安全分析findings转换为SARIF (Static Analysis Results Interchange Format) v2.1.0标准格式。

支持:
- GitHub Code Scanning (SARIF upload API)
- GitLab SAST (gl-sast-report.json)
- Azure DevOps (SARIF viewer)
- DefectDojo (通用SARIF导入)

参考: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html

iter37 F1: G-110 SARIF标准输出
"""

import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Innora-Sentinel"
TOOL_INFO_URI = "https://innora.ai/sentinel"

# severity → SARIF level 映射
_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "none": "none",
}

# MASVS → SARIF rule 映射 (CWE关联)
_MASVS_RULES: Dict[str, Dict[str, Any]] = {
    "MASVS-STORAGE": {
        "id": "MASVS-STORAGE",
        "name": "InsecureDataStorage",
        "shortDescription": {"text": "Insecure Data Storage"},
        "fullDescription": {
            "text": "The app stores sensitive data insecurely, risking data exposure."
        },
        "helpUri": "https://mas.owasp.org/MASVS/05-MASVS-STORAGE/",
        "properties": {"tags": ["security", "storage", "mobile"], "cwe": ["CWE-312", "CWE-922"]},
    },
    "MASVS-CRYPTO": {
        "id": "MASVS-CRYPTO",
        "name": "InsecureCryptography",
        "shortDescription": {"text": "Insecure Cryptography"},
        "fullDescription": {
            "text": "The app uses weak or improperly implemented cryptographic algorithms."
        },
        "helpUri": "https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/",
        "properties": {
            "tags": ["security", "cryptography", "mobile"],
            "cwe": ["CWE-327", "CWE-330"],
        },
    },
    "MASVS-AUTH": {
        "id": "MASVS-AUTH",
        "name": "InsecureAuthentication",
        "shortDescription": {"text": "Insecure Authentication"},
        "fullDescription": {"text": "The app has authentication or session management weaknesses."},
        "helpUri": "https://mas.owasp.org/MASVS/07-MASVS-AUTH/",
        "properties": {
            "tags": ["security", "authentication", "mobile"],
            "cwe": ["CWE-287", "CWE-306"],
        },
    },
    "MASVS-NETWORK": {
        "id": "MASVS-NETWORK",
        "name": "InsecureNetworkCommunication",
        "shortDescription": {"text": "Insecure Network Communication"},
        "fullDescription": {"text": "The app does not properly secure network communications."},
        "helpUri": "https://mas.owasp.org/MASVS/08-MASVS-NETWORK/",
        "properties": {"tags": ["security", "network", "mobile"], "cwe": ["CWE-319", "CWE-295"]},
    },
    "MASVS-PLATFORM": {
        "id": "MASVS-PLATFORM",
        "name": "InsecurePlatformInteraction",
        "shortDescription": {"text": "Insecure Platform Interaction"},
        "fullDescription": {
            "text": "The app uses platform features insecurely (IPC, WebView, deep links)."
        },
        "helpUri": "https://mas.owasp.org/MASVS/09-MASVS-PLATFORM/",
        "properties": {"tags": ["security", "platform", "mobile"], "cwe": ["CWE-927", "CWE-926"]},
    },
    "MASVS-CODE": {
        "id": "MASVS-CODE",
        "name": "InsecureCodeQuality",
        "shortDescription": {"text": "Insecure Code Quality"},
        "fullDescription": {
            "text": "The app has code quality issues that may lead to security vulnerabilities."
        },
        "helpUri": "https://mas.owasp.org/MASVS/10-MASVS-CODE/",
        "properties": {
            "tags": ["security", "code-quality", "mobile"],
            "cwe": ["CWE-676", "CWE-119"],
        },
    },
    "MASVS-RESILIENCE": {
        "id": "MASVS-RESILIENCE",
        "name": "InsufficientResilience",
        "shortDescription": {"text": "Insufficient Resilience Against Reverse Engineering"},
        "fullDescription": {
            "text": "The app lacks adequate protection against reverse engineering and tampering."
        },
        "helpUri": "https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/",
        "properties": {"tags": ["security", "resilience", "mobile"], "cwe": ["CWE-693"]},
    },
    "MASVS-PRIVACY": {
        "id": "MASVS-PRIVACY",
        "name": "PrivacyViolation",
        "shortDescription": {"text": "Privacy Violation"},
        "fullDescription": {
            "text": "The app collects or processes personal data without proper consent or protection."
        },
        "helpUri": "https://mas.owasp.org/MASVS/12-MASVS-PRIVACY/",
        "properties": {"tags": ["security", "privacy", "mobile", "gdpr"], "cwe": ["CWE-359"]},
    },
}

# 通用降级规则(未分类findings)
_FALLBACK_RULE = {
    "id": "SENTINEL-GENERIC",
    "name": "GenericSecurityFinding",
    "shortDescription": {"text": "Security Finding"},
    "fullDescription": {"text": "A security issue detected by Innora-Sentinel analysis."},
    "properties": {"tags": ["security"]},
}


def findings_to_sarif(
    findings: List[Dict[str, Any]],
    target_name: str = "unknown",
    analysis_type: str = "security",
    version: str = "0.3.8-beta",
    strategy: str = "",
    workspace_id: str = "",
    attack_paths: Optional[List[Dict]] = None,
    compliance_mapping: Optional[Dict] = None,
) -> Dict[str, Any]:
    """
    将findings列表转换为SARIF 2.1.0文档。

    Args:
        findings: 安全发现列表 (每个finding含title/description/severity/masvs_category等)
        target_name: 分析目标名称 (如 com.tencent.mm)
        analysis_type: 分析类型
        version: 工具版本
        strategy: 使用的分析策略
        workspace_id: 工作空间路径
        attack_paths: 攻击路径数据
        compliance_mapping: 合规映射数据

    Returns:
        SARIF 2.1.0 JSON结构
    """
    # 收集用到的规则
    used_rules: Dict[str, Dict] = {}
    results = []

    for idx, finding in enumerate(findings):
        result, rule = _finding_to_result(finding, idx, target_name)
        results.append(result)
        if rule["id"] not in used_rules:
            used_rules[rule["id"]] = rule

    # 构建SARIF run
    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": version,
                "semanticVersion": version,
                "informationUri": TOOL_INFO_URI,
                "rules": list(used_rules.values()),
            }
        },
        "results": results,
        "invocations": [
            {
                "executionSuccessful": True,
                "startTimeUtc": datetime.now(UTC).isoformat(),
                "properties": {
                    "analysisType": analysis_type,
                    "strategy": strategy or "STANDARD_STATIC",
                    "totalFindings": len(findings),
                },
            }
        ],
    }

    # 添加artifacts (分析文件)
    if workspace_id:
        run["artifacts"] = [
            {
                "location": {"uri": target_name},
                "properties": {"workspaceId": workspace_id},
            }
        ]

    # 攻击路径→SARIF graph扩展
    if attack_paths:
        run["graphs"] = _attack_paths_to_graphs(attack_paths)

    # 合规映射→properties
    if compliance_mapping:
        run["properties"] = run.get("properties", {})
        run["properties"]["complianceMapping"] = compliance_mapping

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }

    return sarif_doc


def _security_severity(severity: str, cvss_score: Any) -> "str | None":
    """GitHub Code Scanning security-severity (rule.properties): 数值字符串 0.0-10.0, 供告警排序。
    优先 CVSS (精确, 符号执行/CVSS 背书), 否则 severity 映射。None=不注入 (info/未知)。"""
    if cvss_score is not None:
        try:
            return f"{float(cvss_score):.1f}"
        except (TypeError, ValueError):
            pass
    return {"critical": "9.0", "high": "7.0", "medium": "4.0", "low": "1.0"}.get(severity)


def _finding_to_result(finding: Dict[str, Any], index: int, target_name: str) -> tuple:
    """将单个finding转换为SARIF result + rule。"""
    severity = finding.get("severity", "info").lower()
    masvs = finding.get("masvs_category", "")
    title = finding.get("title", f"Finding-{index + 1}")
    description = finding.get("description", "")
    source_tool = finding.get("source_tool", finding.get("tool", ""))
    location_str = finding.get("location", finding.get("file", ""))
    remediation = finding.get("remediation", "")
    verification_status = finding.get("verification_status", "")
    cvss_score = finding.get("cvss_score")
    quality_score = finding.get("quality_score")
    submit_decision = finding.get("submit_decision", "") or ""
    cross_validation_verdict = finding.get("cross_validation_verdict", "") or ""

    # 确定rule
    rule = _MASVS_RULES.get(masvs, _FALLBACK_RULE).copy()

    # 生成稳定fingerprint (基于title+description hash)
    fp_input = f"{title}:{description[:200]}:{masvs}"
    fingerprint = hashlib.sha256(fp_input.encode()).hexdigest()[:32]

    # 构建唯一ruleId (MASVS-XXX-NNN)
    rule_id = rule["id"]
    if rule_id != "SENTINEL-GENERIC" and source_tool:
        # 为同一MASVS类别下的不同工具创建子规则
        sub_id = f"{rule_id}/{source_tool}"
        rule = rule.copy()
        rule["id"] = sub_id
        rule_id = sub_id

    # GitHub Code Scanning security-severity (rule.properties): CVSS 优先, 供 GitHub 告警排序
    # (competitive: 符号执行背书的 CI 门控 — 有 CVSS 却不映射则 GitHub 无法按严重度排序)。
    # 新 dict 重绑 (非 mutate): rule 是 _MASVS_RULES 浅拷贝, properties 仍为共享对象。
    _sec_sev = _security_severity(severity, cvss_score)
    if _sec_sev is not None:
        rule["properties"] = {**rule.get("properties", {}), "security-severity": _sec_sev}

    result: Dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": 0,  # 会在后处理中更新
        "level": _SEVERITY_TO_LEVEL.get(severity, "note"),
        "message": {
            "text": f"{title}: {description[:500]}" if description else title,
        },
        "fingerprints": {
            "innoraSentinel/v1": fingerprint,
        },
        "properties": {
            "severity": severity,
            "sourceTool": source_tool,
            "masvs": masvs,
        },
    }

    # 验证闭环 (MOAT) + CVSS 进入 SARIF properties, 供 GitHub/DefectDojo 消费
    if verification_status and verification_status != "unverified":
        result["properties"]["verificationStatus"] = verification_status
    if cvss_score is not None:
        result["properties"]["cvssScore"] = cvss_score
    if quality_score is not None:
        result["properties"]["qualityScore"] = quality_score
    if submit_decision:
        result["properties"]["submitDecision"] = submit_decision
    if cross_validation_verdict:
        result["properties"]["crossValidationVerdict"] = cross_validation_verdict

    # 添加位置信息
    if location_str:
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _normalize_uri(location_str, target_name),
                    },
                }
            }
        ]

    # 添加修复建议
    if remediation:
        result["fixes"] = [
            {
                "description": {
                    "text": (
                        remediation
                        if isinstance(remediation, str)
                        else remediation.get("description", str(remediation))
                    )
                }
            }
        ]

    # CWE关联
    cwes = finding.get("cwe", [])
    if not cwes and "cwe" in rule.get("properties", {}):
        cwes = rule["properties"]["cwe"]
    if cwes:
        if isinstance(cwes, str):
            cwes = [cwes]
        result["taxa"] = [
            {
                "id": cwe.replace("CWE-", ""),
                "index": 0,
                "toolComponent": {"name": "cwe", "index": 0},
            }
            for cwe in cwes[:3]  # 最多3个CWE
        ]

    return result, rule


def _normalize_uri(location: str, target_name: str) -> str:
    """标准化位置URI。"""
    if not location:
        return target_name
    # 移除绝对路径前缀
    loc = location.replace("\\", "/")
    if "/" in loc:
        # 保留最后两级路径
        parts = loc.rstrip("/").split("/")
        loc = "/".join(parts[-2:]) if len(parts) > 2 else loc
    return loc


def _attack_paths_to_graphs(attack_paths: Any) -> List[Dict]:
    """将攻击路径数据转换为SARIF graph扩展。"""
    if not attack_paths:
        return []

    paths = attack_paths if isinstance(attack_paths, list) else attack_paths.get("attack_paths", [])
    graphs = []

    for i, path in enumerate(paths[:5]):  # 最多5条路径
        nodes = []
        edges = []
        path_nodes = path.get("nodes", path.get("steps", []))

        for j, node in enumerate(path_nodes):
            node_id = f"n{j}"
            label = node.get("name", node.get("technique", f"Step-{j + 1}"))
            nodes.append(
                {
                    "id": node_id,
                    "label": {"text": str(label)[:100]},
                }
            )
            if j > 0:
                edges.append(
                    {
                        "sourceNodeId": f"n{j - 1}",
                        "targetNodeId": node_id,
                    }
                )

        if nodes:
            graphs.append(
                {
                    "id": f"attack-path-{i + 1}",
                    "description": {"text": path.get("description", f"Attack Path {i + 1}")[:200]},
                    "nodes": nodes,
                    "edges": edges,
                }
            )

    return graphs


def render_sarif_to_file(
    sarif_doc: Dict[str, Any],
    output_path: str,
) -> str:
    """将SARIF文档写入文件。"""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(sarif_doc, f, indent=2, ensure_ascii=False, default=str)
    logger.info("SARIF report written to %s", out)
    return str(out)


def render_sarif_string(sarif_doc: Dict[str, Any]) -> str:
    """将SARIF文档序列化为JSON字符串。"""
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False, default=str)
