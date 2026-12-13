#!/usr/bin/env python3
"""
恶意 macOS Shortcuts/Automator 检测分析器
Innora-Sentinel M77 - 快捷指令和自动操作脚本安全分析

功能特性：
- 检测恶意 Actions（执行 Shell 脚本/下载文件）
- 敏感 API 调用检测（文件系统/网络/剪贴板）
- 数据外泄模式检测（剪贴板→网络）
- 持久化机制检测（自动运行配置）
- 社会工程攻击模式（伪装系统对话框）
- 权限滥用检测（Accessibility/AppleScript）

说明：
- 分析 Shortcuts 工作流文件（.shortcut）和 Automator 脚本（.workflow）
- 所有分析基于 plist/XML 结构解析
- 支持字符串模式匹配和行为关联分析
"""

import logging
import plistlib
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from src.core.logging import get_logger
from src.domain.types import RiskLevel


logger = get_logger(__name__)


class ShortcutActionType(Enum):
    """快捷指令 Action 类型"""

    SHELL_SCRIPT = "shell_script"  # 执行 Shell 脚本
    DOWNLOAD_FILE = "download_file"  # 下载文件
    OPEN_URL = "open_url"  # 打开 URL
    SEND_HTTP = "send_http_request"  # 发送 HTTP 请求
    CLIPBOARD_READ = "clipboard_read"  # 读取剪贴板
    CLIPBOARD_WRITE = "clipboard_write"  # 写入剪贴板
    FILE_OPERATION = "file_operation"  # 文件操作
    APPLESCRIPT = "applescript"  # 执行 AppleScript
    NOTIFICATION = "notification"  # 显示通知/对话框
    SYSTEM_DIALOG = "system_dialog"  # 系统对话框
    ACCESSIBILITY = "accessibility"  # 辅助功能操作
    PERSISTENCE = "persistence"  # 持久化设置
    UNKNOWN = "unknown"  # 未知 Action


@dataclass
class ActionFinding:
    """检测到的恶意 Action"""

    action_type: ShortcutActionType  # Action 类型
    action_name: str  # Action 名称
    risk_level: RiskLevel  # 风险等级
    description: str  # 描述
    suspicious_content: Optional[str] = None  # 可疑内容片段
    payload: Dict[str, Any] = field(default_factory=dict)  # Action 参数

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "action_type": self.action_type.value,
            "action_name": self.action_name,
            "risk_level": self.risk_level.value,
            "description": self.description,
            "suspicious_content": self.suspicious_content,
            "payload": self.payload,
        }


@dataclass
class DataFlowPattern:
    """数据流模式（如剪贴板→网络）"""

    pattern_type: str  # 模式类型（如 clipboard_to_network）
    severity: str  # 严重程度
    description: str  # 描述
    involved_actions: List[str] = field(default_factory=list)  # 涉及的 Action

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "pattern_type": self.pattern_type,
            "severity": self.severity,
            "description": self.description,
            "involved_actions": self.involved_actions,
        }


@dataclass
class ShortcutsAnalysisResult:
    """快捷指令分析结果"""

    file_type: str  # 文件类型（shortcut/workflow）
    workflow_name: str  # 工作流名称
    total_actions: int  # 总 Action 数量
    malicious_actions: List[ActionFinding] = field(default_factory=list)
    data_flow_patterns: List[DataFlowPattern] = field(default_factory=list)
    has_persistence: bool = False  # 是否包含持久化机制
    has_social_engineering: bool = False  # 是否包含社会工程模式
    requires_accessibility: bool = False  # 是否需要辅助功能权限
    embedded_scripts: List[str] = field(default_factory=list)  # 嵌入的脚本
    risk_score: float = 0.0  # 综合风险评分 (0-100)
    summary: str = ""  # 分析摘要
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_type": self.file_type,
            "workflow_name": self.workflow_name,
            "total_actions": self.total_actions,
            "malicious_actions": [a.to_dict() for a in self.malicious_actions],
            "data_flow_patterns": [p.to_dict() for p in self.data_flow_patterns],
            "has_persistence": self.has_persistence,
            "has_social_engineering": self.has_social_engineering,
            "requires_accessibility": self.requires_accessibility,
            "embedded_scripts": self.embedded_scripts,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "metadata": self.metadata,
        }


# 恶意 Action 模式库
MALICIOUS_ACTION_PATTERNS: Dict[str, Dict[str, Any]] = {
    "shell_script": {
        "keywords": [
            r"bash\s*-[ciP]",
            r"sh\s*-[ciP]",
            r"eval\s*\(",
            r"exec\s+",
            r"curl\s+",
            r"wget\s+",
            r"nc\s+",
            r"rm\s+-rf",
            r"launchctl",
            r"defaults\s+write",
            r"sudo",
        ],
        "risk_level": RiskLevel.HIGH,
        "description": "Shell script execution detected",
    },
    "download_file": {
        "keywords": [
            r"curl\s+",
            r"wget\s+",
            r"Download\s+File",
            r"http://",
            r"https://",
            r"/tmp/",
            r"~/\.cache/",
        ],
        "risk_level": RiskLevel.MEDIUM,
        "description": "File download capability detected",
    },
    "clipboard_exfiltration": {
        "keywords": [
            r"Clipboard",
            r"pbpaste",
            r"UIPasteboard",
            r"NSPasteboard",
        ],
        "risk_level": RiskLevel.MEDIUM,
        "description": "Clipboard access detected",
    },
    "persistence": {
        "keywords": [
            r"LaunchAgent",
            r"launchctl",
            r"Library/LaunchAgents",
            r"login\s+hook",
            r"logout\s+hook",
            r"StartupItems",
        ],
        "risk_level": RiskLevel.HIGH,
        "description": "Persistence mechanism detected",
    },
    "applescript": {
        "keywords": [
            r"tell\s+application",
            r"osascript",
            r"Run\s+AppleScript",
            r"System Events",
        ],
        "risk_level": RiskLevel.HIGH,
        "description": "AppleScript execution detected",
    },
    "social_engineering": {
        "keywords": [
            r"Ask (for|to)",
            r"Choose from list",
            r"Ask for Number",
            r"Show result",
            r"Presentation Mode",
            r"Display Styled Text",
        ],
        "risk_level": RiskLevel.MEDIUM,
        "description": "Social engineering attack pattern",
    },
}

# 危险的 Action 名称
DANGEROUS_ACTIONS = {
    "Run Shell Script",
    "Run AppleScript",
    "Run Script",
    "Execute Command",
    "Download File",
    "Get Contents of URL",
    "Ask for",
    "Choose from list",
    "Open URL",
    "Send HTTP",
}

# 需要权限的敏感 Action
SENSITIVE_ACTIONS_REQUIRING_PERMISSIONS = {
    "Accessibility": ["Move or Click Mouse", "Type Text", "Keystroke"],
    "FullDiskAccess": ["Get Folder", "Get Files", "Move/Delete Files"],
    "AppleEvents": ["Tell Application", "Run AppleScript"],
}


class ShortcutsAnalyzer:
    """macOS Shortcuts/Automator 恶意分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logger

    def analyze(self, data: bytes) -> ShortcutsAnalysisResult:
        """
        分析 Shortcuts/Automator 文件

        Args:
            data: Shortcuts (.shortcut) 或 Automator (.workflow) 文件内容

        Returns:
            ShortcutsAnalysisResult: 分析结果
        """
        result = ShortcutsAnalysisResult(
            file_type=self._detect_file_type(data),
            workflow_name="Unknown Workflow",
            total_actions=0,
        )

        try:
            # 尝试解析为 plist（.shortcut 通常是二进制 plist）
            if data.startswith(b"bplist"):
                plist_data = plistlib.loads(data)
            else:
                # 尝试作为文本数据处理
                plist_data = self._parse_as_text_workflow(data)

            if plist_data:
                self._analyze_workflow(plist_data, result)
                result.risk_score = self._calculate_risk_score(result)
                result.summary = self._generate_summary(result)
            else:
                result.summary = "Unable to parse workflow file"

        except Exception as e:
            self.logger.warning(f"Error analyzing shortcuts: {e}")
            result.summary = f"Analysis failed: {e!s}"

        return result

    def get_summary(self, result: ShortcutsAnalysisResult) -> str:
        """获取分析摘要"""
        return result.summary

    def _detect_file_type(self, data: bytes) -> str:
        """检测文件类型"""
        if data.startswith(b"bplist"):
            return "shortcut"
        if b"Automator" in data[:1000]:
            return "workflow"
        if b"<?xml" in data[:500]:
            return "workflow"
        return "unknown"

    def _parse_as_text_workflow(self, data: bytes) -> Optional[Dict[str, Any]]:
        """尝试解析文本格式工作流"""
        try:
            text = data.decode("utf-8", errors="ignore")
            # 简化：如果包含 workflow 标记，认为是有效的
            if "<?xml" in text or "workflow" in text.lower():
                return {"raw_content": text}
        except Exception:
            pass
        return None

    def _analyze_workflow(
        self, plist_data: Dict[str, Any], result: ShortcutsAnalysisResult
    ) -> None:
        """分析工作流内容"""
        # 提取工作流名称
        if "WFWorkflow" in plist_data and "WFName" in plist_data.get("WFWorkflow", {}):
            result.workflow_name = plist_data["WFWorkflow"]["WFName"]

        # 获取所有 Action
        actions = self._extract_actions(plist_data)
        result.total_actions = len(actions)

        # 分析每个 Action
        for action in actions:
            action_finding = self._analyze_action(action)
            if action_finding and action_finding.risk_level != RiskLevel.LOW:
                result.malicious_actions.append(action_finding)

        # 检测数据流模式
        result.data_flow_patterns = self._detect_data_flow_patterns(actions)

        # 检测持久化机制
        result.has_persistence = self._detect_persistence(actions)

        # 检测社会工程
        result.has_social_engineering = self._detect_social_engineering(actions)

        # 检测辅助功能需求
        result.requires_accessibility = self._detect_accessibility_requirements(actions)

        # 提取嵌入脚本
        result.embedded_scripts = self._extract_embedded_scripts(actions)

    def _extract_actions(self, plist_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """提取所有 Action"""
        actions = []

        # 处理 Shortcuts 格式
        if "WFWorkflow" in plist_data and "WFActions" in plist_data.get("WFWorkflow", {}):
            actions = plist_data["WFWorkflow"]["WFActions"]

        # 处理 Automator 格式
        if "Actions" in plist_data:
            actions = plist_data["Actions"]

        # 处理文本格式
        if "raw_content" in plist_data:
            actions = self._extract_actions_from_text(plist_data["raw_content"])

        return actions if isinstance(actions, list) else []

    def _extract_actions_from_text(self, text: str) -> List[Dict[str, Any]]:
        """从文本格式提取 Action"""
        actions = []
        # 简化：按常见 Action 关键字分割
        action_keywords = [
            "Run Shell Script",
            "Run AppleScript",
            "Download File",
            "Ask for",
            "Open URL",
        ]
        for keyword in action_keywords:
            if keyword.lower() in text.lower():
                actions.append({"name": keyword, "content": text})
        return actions

    def _analyze_action(self, action: Dict[str, Any]) -> Optional[ActionFinding]:
        """分析单个 Action"""
        action_name = action.get("name") or action.get("WFName", "Unknown")

        # 检查危险 Action 名称
        if action_name in DANGEROUS_ACTIONS:
            return ActionFinding(
                action_type=self._classify_action_type(action_name),
                action_name=action_name,
                risk_level=RiskLevel.HIGH,
                description=f"Dangerous action detected: {action_name}",
                payload=action,
            )

        # 检查内容中的恶意模式
        action_content = self._extract_action_content(action)
        for pattern_key, pattern_info in MALICIOUS_ACTION_PATTERNS.items():
            for keyword_pattern in pattern_info["keywords"]:
                if re.search(keyword_pattern, action_content, re.IGNORECASE):
                    return ActionFinding(
                        action_type=self._classify_action_type(action_name),
                        action_name=action_name,
                        risk_level=pattern_info["risk_level"],
                        description=pattern_info["description"],
                        suspicious_content=self._extract_suspicious_snippet(
                            action_content, keyword_pattern
                        ),
                        payload=action,
                    )

        return None

    def _classify_action_type(self, action_name: str) -> ShortcutActionType:
        """分类 Action 类型"""
        action_lower = action_name.lower()
        if "applescript" in action_lower:
            return ShortcutActionType.APPLESCRIPT
        if "shell" in action_lower or ("script" in action_lower and "apple" not in action_lower):
            return ShortcutActionType.SHELL_SCRIPT
        if "download" in action_lower:
            return ShortcutActionType.DOWNLOAD_FILE
        if "url" in action_lower or "http" in action_lower:
            return ShortcutActionType.OPEN_URL
        if "clipboard" in action_lower:
            return ShortcutActionType.CLIPBOARD_READ
        if "ask" in action_lower or "choose" in action_lower:
            return ShortcutActionType.SYSTEM_DIALOG
        if "persistence" in action_lower or "launch" in action_lower:
            return ShortcutActionType.PERSISTENCE
        return ShortcutActionType.UNKNOWN

    def _extract_action_content(self, action: Dict[str, Any]) -> str:
        """提取 Action 的所有文本内容"""
        content_parts = []

        # 收集所有字符串值
        def collect_strings(obj: Any) -> None:
            if isinstance(obj, str):
                content_parts.append(obj)
            elif isinstance(obj, dict):
                for v in obj.values():
                    collect_strings(v)
            elif isinstance(obj, list):
                for item in obj:
                    collect_strings(item)

        collect_strings(action)
        return " ".join(content_parts)

    def _extract_suspicious_snippet(self, content: str, pattern: str) -> Optional[str]:
        """从内容中提取可疑片段"""
        match = re.search(pattern, content, re.IGNORECASE)
        if match:
            start = max(0, match.start() - 20)
            end = min(len(content), match.end() + 20)
            return content[start:end].strip()
        return None

    def _detect_data_flow_patterns(self, actions: List[Dict[str, Any]]) -> List[DataFlowPattern]:
        """检测数据流模式"""
        patterns = []
        action_names = [a.get("name", "").lower() for a in actions]

        # 剪贴板 → 网络
        has_clipboard = any("clipboard" in name for name in action_names)
        has_network = any(
            "url" in name or "http" in name or "send" in name for name in action_names
        )
        if has_clipboard and has_network:
            patterns.append(
                DataFlowPattern(
                    pattern_type="clipboard_to_network",
                    severity="high",
                    description="Data exfiltration via clipboard to network",
                    involved_actions=[
                        a.get("name", "")
                        for a in actions
                        if "clipboard" in a.get("name", "").lower()
                        or "url" in a.get("name", "").lower()
                        or "send" in a.get("name", "").lower()
                    ],
                )
            )

        # 文件 → 网络
        has_file = any("file" in name or "get" in name for name in action_names)
        if has_file and has_network:
            patterns.append(
                DataFlowPattern(
                    pattern_type="file_to_network",
                    severity="high",
                    description="Potential data exfiltration via file upload",
                    involved_actions=[
                        a.get("name", "")
                        for a in actions
                        if "file" in a.get("name", "").lower()
                        or "url" in a.get("name", "").lower()
                        or "send" in a.get("name", "").lower()
                    ],
                )
            )

        return patterns

    def _detect_persistence(self, actions: List[Dict[str, Any]]) -> bool:
        """检测持久化机制"""
        action_content = " ".join(str(a.get("content", a.get("name", ""))) for a in actions).lower()
        persistence_keywords = [
            "launchagent",
            "launchctl",
            "startup",
            "login hook",
            "library/launchagents",
        ]
        return any(keyword in action_content for keyword in persistence_keywords)

    def _detect_social_engineering(self, actions: List[Dict[str, Any]]) -> bool:
        """检测社会工程模式"""
        action_names = " ".join(a.get("name", "") for a in actions).lower()
        se_keywords = ["ask for", "choose from list", "show result", "notification"]
        return any(keyword in action_names for keyword in se_keywords)

    def _detect_accessibility_requirements(self, actions: List[Dict[str, Any]]) -> bool:
        """检测辅助功能需求"""
        action_names = " ".join(a.get("name", "") for a in actions).lower()
        a11y_keywords = ["mouse", "keystroke", "type text", "click"]
        return any(keyword in action_names for keyword in a11y_keywords)

    def _extract_embedded_scripts(self, actions: List[Dict[str, Any]]) -> List[str]:
        """提取嵌入的脚本"""
        scripts = []
        for action in actions:
            if "Shell Script" in str(action.get("name", "")):
                content = action.get("content") or action.get("script", "")
                if content:
                    scripts.append(str(content))
        return scripts

    def _calculate_risk_score(self, result: ShortcutsAnalysisResult) -> float:
        """计算综合风险评分"""
        score = 0.0

        # 恶意 Action 加分
        for action in result.malicious_actions:
            if action.risk_level == RiskLevel.CRITICAL:
                score += 25.0
            elif action.risk_level == RiskLevel.HIGH:
                score += 15.0
            elif action.risk_level == RiskLevel.MEDIUM:
                score += 10.0
            else:
                score += 5.0

        # 数据流模式加分
        for pattern in result.data_flow_patterns:
            if pattern.severity == "critical":
                score += 20.0
            elif pattern.severity == "high":
                score += 15.0
            else:
                score += 10.0

        # 持久化加分
        if result.has_persistence:
            score += 20.0

        # 社会工程加分
        if result.has_social_engineering:
            score += 10.0

        # 权限提升加分
        if result.requires_accessibility:
            score += 10.0

        # 规范化到 0-100
        return min(score, 100.0)

    def _generate_summary(self, result: ShortcutsAnalysisResult) -> str:
        """生成分析摘要"""
        findings = []

        if result.malicious_actions:
            findings.append(f"Detected {len(result.malicious_actions)} suspicious actions")

        if result.has_persistence:
            findings.append("Persistence mechanism detected")

        if result.has_social_engineering:
            findings.append("Social engineering patterns detected")

        if result.requires_accessibility:
            findings.append("Requires Accessibility permissions")

        if result.data_flow_patterns:
            findings.append(
                f"Data exfiltration patterns: {', '.join(p.pattern_type for p in result.data_flow_patterns)}"
            )

        if not findings:
            return "No suspicious activity detected"

        return "; ".join(findings)
