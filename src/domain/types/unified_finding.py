"""
UnifiedFinding — Phase 16 统一漏洞发现模型

3-LLM CIC共识 (Opus 4.6 + Gemini 3.1 Pro + Sonnet 4.6):
- 独立模型，不继承SecurityFinding（字段语义冲突：evidence str→List[str]，severity Enum→Literal）
- 双向转换器FindingConverter实现SecurityFinding ↔ UnifiedFinding无损转换
- DualWriteStore过渡期同时写入legacy和unified存储
- severity使用validator归一化大小写（Sonnet P0审计修正）

核心差异化（行业唯一）:
- verification_status: 验证闭环状态机（unverified→confirmed/false_positive）
- attack_chain: MITRE ATT&CK攻击链证据
- poc_code: AI生成的PoC代码
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


# --- 子模型 ---


class TargetRef(BaseModel):
    """分析目标引用"""

    path: Optional[str] = None
    component: Optional[str] = None  # 类/函数/方法名
    offset: Optional[str] = None  # "L42" 行号 或 "0x1234" 字节偏移

    model_config = {"frozen": False}


class AttackVector(BaseModel):
    """攻击链单步"""

    step_id: int = 0
    technique: str = ""  # MITRE ATT&CK ID (T1234.001)
    tactic: str = ""  # e.g., "initial-access", "execution"
    tool_used: str = ""  # 使用的工具名
    output_artifact: str = ""  # ArtifactRegistry key
    description: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    prerequisite_findings: List[str] = Field(default_factory=list)

    model_config = {"frozen": False}


# --- Severity类型 ---

SEVERITY_VALUES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SeverityLiteral = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# --- 验证状态 ---

VERIFICATION_STATES = (
    "unverified",
    "hypothesis",
    "generating",
    "executing",
    "analyzing",
    "confirmed",
    "false_positive",
)
VerificationStatus = Literal[
    "unverified",
    "hypothesis",
    "generating",
    "executing",
    "analyzing",
    "confirmed",
    "false_positive",
]

# --- 工具类别 ---

TOOL_CATEGORIES = ("recon", "vuln", "exploit", "post", "compliance")
ToolCategory = Literal["recon", "vuln", "exploit", "post", "compliance"]

# --- CVSS 3.1 向量正则 ---

_CVSS31_PATTERN = re.compile(
    r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]" r"/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$"
)

# --- MITRE ATT&CK 技术ID正则 ---

_MITRE_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")

# CWE/CVE格式正则
_CWE_PATTERN = re.compile(r"^(?:CWE-?)?(\d+)$", re.IGNORECASE)
_CVE_PATTERN = re.compile(r"^(?:CVE-?)?(\d{4})-?(\d{4,})$", re.IGNORECASE)


# --- CVSS 3.1 Base Score 计算权重 ---

_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}  # Scope Unchanged
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}  # Scope Changed
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def compute_cvss31_score(vector: str) -> float:
    """根据CVSS 3.1向量计算Base Score"""
    if not _CVSS31_PATTERN.match(vector):
        return 0.0

    parts = {}
    for segment in vector.split("/")[1:]:  # skip "CVSS:3.x"
        k, v = segment.split(":")
        parts[k] = v

    scope_changed = parts["S"] == "C"
    pr_table = _CVSS_PR_C if scope_changed else _CVSS_PR_U

    iss = 1.0 - (
        (1.0 - _CVSS_CIA[parts["C"]])
        * (1.0 - _CVSS_CIA[parts["I"]])
        * (1.0 - _CVSS_CIA[parts["A"]])
    )

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = (
        8.22
        * _CVSS_AV[parts["AV"]]
        * _CVSS_AC[parts["AC"]]
        * pr_table[parts["PR"]]
        * _CVSS_UI[parts["UI"]]
    )

    if impact <= 0:
        return 0.0

    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10.0)
    else:
        raw = min(impact + exploitability, 10.0)

    # Roundup to nearest 0.1
    return round(raw * 10 + 0.04999) / 10


def _severity_from_score(score: float) -> str:
    """CVSS 3.1分数→严重性映射"""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def _severity_rank(severity: str) -> int:
    """severity→数值排名"""
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(severity, 0)


class UnifiedFinding(BaseModel):
    """统一漏洞发现模型 — Phase 16 核心数据结构

    替代SecurityFinding用于LangGraph工具输出标准化。
    支持验证闭环(MOAT)、攻击链追踪、PoC生成。
    """

    # --- 标识 ---
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tool_name: str = ""
    tool_category: ToolCategory = "vuln"
    target: TargetRef = Field(default_factory=TargetRef)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # --- 严重性 ---
    severity: SeverityLiteral = "INFO"
    cvss3_vector: Optional[str] = None
    cvss3_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)

    # --- 分类 ---
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    masvs_category: Optional[str] = None

    # --- 描述 ---
    title: str = ""
    description: str = ""

    # --- 证据链 ---
    evidence: List[str] = Field(default_factory=list)
    attack_chain: List[AttackVector] = Field(default_factory=list)
    raw_output: Any = None

    # --- 可操作输出 ---
    poc_code: Optional[str] = None
    patch_suggestion: Optional[str] = None
    remediation: str = ""

    # --- 验证闭环 (MOAT) ---
    verification_status: VerificationStatus = "unverified"
    validator_tool: Optional[str] = None

    # --- 关联 ---
    chain_id: Optional[str] = None
    related_findings: List[str] = Field(default_factory=list)

    # --- 向后兼容 ---
    legacy_rule_id: Optional[str] = None
    legacy_module: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    model_config = {"frozen": False, "extra": "allow"}

    # --- Validators ---

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> str:
        """归一化severity大小写 (Sonnet P0审计修正)"""
        if isinstance(v, str):
            upper = v.strip().upper()
            if upper in SEVERITY_VALUES:
                return upper
            # 兼容legacy小写
            mapping = {
                "critical": "CRITICAL",
                "high": "HIGH",
                "medium": "MEDIUM",
                "low": "LOW",
                "info": "INFO",
            }
            if v.strip().lower() in mapping:
                return mapping[v.strip().lower()]
        return "INFO"

    @field_validator("cvss3_vector", mode="before")
    @classmethod
    def validate_cvss3_vector(cls, v: Any) -> Optional[str]:
        """验证CVSS 3.1向量格式"""
        if v is None or v == "":
            return None
        if isinstance(v, str) and _CVSS31_PATTERN.match(v):
            return v
        return None  # 无效向量静默忽略

    @field_validator("mitre_technique", mode="before")
    @classmethod
    def validate_mitre_technique(cls, v: Any) -> Optional[str]:
        """验证MITRE ATT&CK技术ID格式"""
        if v is None or v == "":
            return None
        if isinstance(v, str) and _MITRE_PATTERN.match(v):
            return v
        return None

    @field_validator("cwe_id", mode="before")
    @classmethod
    def normalize_cwe_id(cls, v: Any) -> Optional[str]:
        """规范化CWE ID: 89 → CWE-89, CWE89 → CWE-89"""
        if v is None or v == "":
            return None
        s = str(v).strip()
        m = _CWE_PATTERN.match(s)
        return f"CWE-{m.group(1)}" if m else None

    @field_validator("cve_id", mode="before")
    @classmethod
    def normalize_cve_id(cls, v: Any) -> Optional[str]:
        """规范化CVE ID: 2024-1234 → CVE-2024-1234"""
        if v is None or v == "":
            return None
        s = str(v).strip()
        m = _CVE_PATTERN.match(s)
        return f"CVE-{m.group(1)}-{m.group(2)}" if m else None

    @field_validator("remediation", mode="before")
    @classmethod
    def coerce_remediation(cls, v: Any) -> str:
        """将list/其他类型转换为str — 防止工具返回list导致验证失败"""
        if isinstance(v, list):
            return "; ".join(str(item) for item in v) if v else ""
        if v is None:
            return ""
        return str(v)

    @field_validator("confidence", mode="before")
    @classmethod
    def normalize_confidence(cls, v: Any) -> float:
        """归一化置信度到0.0-1.0"""
        if v is None:
            return 0.0
        try:
            val = float(v)
        except (TypeError, ValueError):
            return 0.0
        if val > 1.0 and val <= 100.0:
            val = val / 100.0
        return max(0.0, min(1.0, val))

    # --- Model Validators ---

    @model_validator(mode="after")
    def auto_compute_cvss_score(self) -> UnifiedFinding:
        """如果有CVSS向量但无分数，自动计算；如果有分数但severity是INFO，自动升级"""
        if self.cvss3_vector and self.cvss3_score is None:
            self.cvss3_score = compute_cvss31_score(self.cvss3_vector)
        if self.cvss3_score is not None and self.severity == "INFO":
            self.severity = _severity_from_score(self.cvss3_score)
        return self

    # --- 计算属性 ---

    @property
    def finding_hash(self) -> str:
        """CWE+target路径+组件粒度去重哈希(SHA256前16位)"""
        key = f"{self.cwe_id or 'NONE'}:{self.target.path or ''}:{self.target.component or ''}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @property
    def is_verified(self) -> bool:
        """是否已验证"""
        return self.verification_status in ("confirmed", "false_positive")

    @property
    def is_confirmed(self) -> bool:
        """是否确认为真实漏洞"""
        return self.verification_status == "confirmed"

    @property
    def severity_weight(self) -> int:
        """严重性权重(用于排序和评分)"""
        weights = {
            "CRITICAL": 20,
            "HIGH": 10,
            "MEDIUM": 5,
            "LOW": 1,
            "INFO": 0,
        }
        return weights.get(self.severity, 0)

    @property
    def is_actionable(self) -> bool:
        """是否可操作 (非INFO且非FP)"""
        return self.severity != "INFO" and self.verification_status != "false_positive"

    @property
    def has_evidence(self) -> bool:
        return len(self.evidence) > 0

    @property
    def has_attack_chain(self) -> bool:
        return len(self.attack_chain) > 0

    # --- 方法 ---

    def transition_to(self, new_status: VerificationStatus) -> bool:
        """安全的状态转换 (验证合法性)"""
        allowed: Dict[str, set] = {
            "unverified": {"hypothesis", "confirmed", "false_positive"},
            "hypothesis": {"generating", "false_positive"},
            "generating": {"executing", "false_positive"},
            "executing": {"analyzing", "false_positive"},
            "analyzing": {"confirmed", "false_positive", "hypothesis"},
        }
        if new_status in allowed.get(self.verification_status, set()):
            self.verification_status = new_status
            return True
        return False

    def add_evidence(self, evidence: str) -> None:
        """添加证据"""
        if evidence and evidence not in self.evidence:
            self.evidence.append(evidence)

    def advance_verification(self, new_status: VerificationStatus) -> None:
        """推进验证状态"""
        self.verification_status = new_status

    def link_finding(self, finding_id: str) -> None:
        """关联其他发现"""
        if finding_id not in self.related_findings:
            self.related_findings.append(finding_id)

    def to_compact(self) -> Dict[str, Any]:
        """精简输出 (用于LLM上下文注入，减少token占用)"""
        return {
            "id": self.id[:8],
            "tool": self.tool_name,
            "severity": self.severity,
            "cwe": self.cwe_id,
            "title": self.title[:100],
            "confidence": self.confidence,
            "verified": self.verification_status,
            "target": self.target.path,
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典(序列化友好，兼容FindingsStore.persist_unified)"""
        d = self.model_dump(mode="json", exclude_none=True)
        # 展平target为顶层字段 (兼容SQLite schema)
        if "target" in d and isinstance(d["target"], dict):
            d["target_path"] = d["target"].get("path", "")
            d["target_component"] = d["target"].get("component")
            d["target_offset"] = d["target"].get("offset")
        d["finding_hash"] = self.finding_hash
        return d


# --- 去重引擎 ---


class FindingDeduplicator:
    """基于finding_hash的智能去重

    策略:
    1. 相同CWE+目标路径+组件 → 合并(保留高severity)
    2. 子集证据 → 合并到超集
    3. 同一attack_chain → 关联但不去重
    """

    @staticmethod
    def deduplicate(
        findings: List[UnifiedFinding],
        merge_evidence: bool = True,
    ) -> List[UnifiedFinding]:
        """去重并合并Finding列表"""
        if not findings:
            return []

        seen: Dict[str, UnifiedFinding] = {}

        for finding in findings:
            h = finding.finding_hash
            if h not in seen:
                seen[h] = finding.model_copy(deep=True)
            else:
                existing = seen[h]
                # 保留更高severity
                if _severity_rank(finding.severity) > _severity_rank(existing.severity):
                    existing.severity = finding.severity
                # 保留更高confidence
                if finding.confidence > existing.confidence:
                    existing.confidence = finding.confidence
                # 合并evidence
                if merge_evidence:
                    existing_set = set(existing.evidence)
                    for ev in finding.evidence:
                        if ev not in existing_set:
                            existing.evidence.append(ev)
                # 合并attack_chain
                existing_steps = {av.tool_used for av in existing.attack_chain}
                for av in finding.attack_chain:
                    if av.tool_used not in existing_steps:
                        existing.attack_chain.append(av)
                # 关联
                if finding.id not in existing.related_findings:
                    existing.related_findings.append(finding.id)
                # CVSS: 保留有向量的
                if finding.cvss3_vector and not existing.cvss3_vector:
                    existing.cvss3_vector = finding.cvss3_vector
                    existing.cvss3_score = finding.cvss3_score
                # 验证状态: 已验证优先
                if finding.is_verified and not existing.is_verified:
                    existing.verification_status = finding.verification_status
                    existing.validator_tool = finding.validator_tool

        return list(seen.values())


# --- 统计分析 ---


class FindingStats:
    """Finding集合统计分析"""

    @staticmethod
    def summarize(findings: List[UnifiedFinding]) -> Dict[str, Any]:
        """生成统计摘要"""
        if not findings:
            return {
                "total": 0,
                "by_severity": {},
                "by_verification": {},
                "by_cwe": {},
                "by_tool": {},
                "actionable": 0,
                "verified": 0,
                "fp_rate": 0.0,
            }

        by_severity: Dict[str, int] = {}
        by_verification: Dict[str, int] = {}
        by_cwe: Dict[str, int] = {}
        by_tool: Dict[str, int] = {}
        actionable = 0
        verified = 0
        fp_count = 0

        for f in findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            by_verification[f.verification_status] = (
                by_verification.get(f.verification_status, 0) + 1
            )
            if f.cwe_id:
                by_cwe[f.cwe_id] = by_cwe.get(f.cwe_id, 0) + 1
            by_tool[f.tool_name] = by_tool.get(f.tool_name, 0) + 1
            if f.is_actionable:
                actionable += 1
            if f.is_verified:
                verified += 1
            if f.verification_status == "false_positive":
                fp_count += 1

        total = len(findings)
        return {
            "total": total,
            "by_severity": dict(sorted(by_severity.items())),
            "by_verification": dict(sorted(by_verification.items())),
            "by_cwe": dict(sorted(by_cwe.items(), key=lambda x: x[1], reverse=True)[:20]),
            "by_tool": dict(sorted(by_tool.items(), key=lambda x: x[1], reverse=True)[:20]),
            "actionable": actionable,
            "verified": verified,
            "fp_rate": round(fp_count / total, 4) if total > 0 else 0.0,
        }
