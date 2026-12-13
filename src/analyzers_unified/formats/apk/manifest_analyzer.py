"""
Manifest安全分析器
检测AndroidManifest.xml中的高风险权限
"""

from pathlib import Path
from typing import Any, Dict, List, Union

from .core.manifest_parser import ManifestParser


# 高风险权限：常被恶意软件滥用，需要重点审查
# (permission, description, CWE, severity)
HIGH_RISK_PERMISSIONS = {
    "android.permission.INSTALL_PACKAGES": "允许安装APK，可被用于静默安装恶意应用",
    "android.permission.BIND_DEVICE_ADMIN": "设备管理员权限，可锁定/擦除设备",
    "android.permission.SYSTEM_ALERT_WINDOW": "可在其他应用上方绘制覆盖层，用于钓鱼/点击劫持",
    "android.permission.WRITE_SECURE_SETTINGS": "可修改系统安全设置，极高风险",
    "android.permission.READ_LOGS": "可读取系统日志，可能泄露敏感信息",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "无障碍服务权限，可监控/操控所有UI",
    "android.permission.REQUEST_INSTALL_PACKAGES": "请求安装权限，侧载攻击入口",
    "android.permission.SEND_SMS": "可静默发送SMS，用于订阅欺诈/C2通信",
    "android.permission.RECEIVE_SMS": "可拦截短信，窃取OTP/验证码",
    "android.permission.READ_SMS": "可读取所有短信，敏感信息泄露",
    "android.permission.WRITE_EXTERNAL_STORAGE": "可写外部存储，数据篡改风险",
    "android.permission.CAMERA": "相机权限，可静默拍照监控",
    "android.permission.RECORD_AUDIO": "录音权限，可静默录制环境音频",
}

# 危险系统权限：直接威胁设备安全，恶意软件常见指标
DANGEROUS_SYSTEM_PERMISSIONS = {
    "android.permission.INSTALL_PACKAGES": {
        "description": "允许安装APK，可被用于静默安装恶意应用",
        "cwe": "CWE-269",
        "risk": "静默安装恶意软件、供应链攻击",
    },
    "android.permission.BIND_DEVICE_ADMIN": {
        "description": "设备管理员权限，可锁定/擦除设备",
        "cwe": "CWE-269",
        "risk": "勒索软件锁定设备、远程擦除数据",
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "description": "可在其他应用上方绘制覆盖层，用于钓鱼/点击劫持",
        "cwe": "CWE-1021",
        "risk": "钓鱼攻击、点击劫持、凭据窃取",
    },
    "android.permission.WRITE_SECURE_SETTINGS": {
        "description": "可修改系统安全设置，极高风险",
        "cwe": "CWE-269",
        "risk": "禁用安全机制、篡改系统配置",
    },
    "android.permission.READ_LOGS": {
        "description": "可读取系统日志，可能泄露敏感信息",
        "cwe": "CWE-532",
        "risk": "窃取其他应用日志中的令牌/凭据/PII",
    },
}

# CWE映射 — 权限 → CWE
_PERM_CWE = {
    "android.permission.INSTALL_PACKAGES": "CWE-269",
    "android.permission.BIND_DEVICE_ADMIN": "CWE-269",
    "android.permission.SYSTEM_ALERT_WINDOW": "CWE-1021",
    "android.permission.WRITE_SECURE_SETTINGS": "CWE-269",
    "android.permission.READ_LOGS": "CWE-532",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "CWE-269",
    "android.permission.REQUEST_INSTALL_PACKAGES": "CWE-269",
    "android.permission.SEND_SMS": "CWE-927",
    "android.permission.RECEIVE_SMS": "CWE-927",
    "android.permission.READ_SMS": "CWE-200",
    "android.permission.WRITE_EXTERNAL_STORAGE": "CWE-732",
    "android.permission.CAMERA": "CWE-200",
    "android.permission.RECORD_AUDIO": "CWE-200",
}


class ManifestAnalyzer:
    """AndroidManifest.xml安全分析器，聚焦高风险权限检测"""

    def __init__(self) -> None:
        self._parser = ManifestParser()

    def analyze(self, manifest_path: Union[str, Path]) -> Dict[str, Any]:
        """分析manifest文件，返回解析数据及高风险权限findings"""
        data = self._parser.parse_file(manifest_path)
        perms = data.get("uses_permissions", [])
        data["dangerous_permission_findings"] = self.detect_dangerous_permissions(perms)
        data["dangerous_system_permission_findings"] = self.detect_dangerous_system_permissions(
            perms
        )
        data["findings"] = self._merge_findings(
            data["dangerous_permission_findings"],
            data["dangerous_system_permission_findings"],
        )
        return data

    def analyze_from_string(self, manifest_content: str) -> Dict[str, Any]:
        """从字符串分析manifest"""
        data = self._parser.parse_string(manifest_content)
        perms = data.get("uses_permissions", [])
        data["dangerous_permission_findings"] = self.detect_dangerous_permissions(perms)
        data["dangerous_system_permission_findings"] = self.detect_dangerous_system_permissions(
            perms
        )
        data["findings"] = self._merge_findings(
            data["dangerous_permission_findings"],
            data["dangerous_system_permission_findings"],
        )
        return data

    @staticmethod
    def _merge_findings(
        generic: List[Dict[str, Any]],
        specific: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """合并findings，specific优先，避免同一权限重复"""
        specific_perms = {f["permission"] for f in specific}
        deduplicated = [f for f in generic if f["permission"] not in specific_perms]
        return specific + deduplicated

    def detect_dangerous_permissions(self, permissions: List[str]) -> List[Dict[str, Any]]:
        """检测高风险权限，返回severity=high的findings列表"""
        findings = []
        for perm in permissions:
            if perm in HIGH_RISK_PERMISSIONS:
                perm_short = perm.rsplit(".", 1)[-1]
                findings.append(
                    {
                        "id": f"HIGH_RISK_PERMISSION_{perm_short}",
                        "severity": "high",
                        "category": "permission",
                        "permission": perm,
                        "cwe": _PERM_CWE.get(perm, ""),
                        "description": f"高风险权限 {perm_short}: {HIGH_RISK_PERMISSIONS[perm]}",
                        "recommendation": f"审查 {perm} 的使用必要性，此权限常被恶意软件滥用",
                    }
                )
        return findings

    def detect_dangerous_system_permissions(self, permissions: List[str]) -> List[Dict[str, Any]]:
        """检测系统级危险权限(INSTALL_PACKAGES/BIND_DEVICE_ADMIN/SYSTEM_ALERT_WINDOW/
        WRITE_SECURE_SETTINGS/READ_LOGS)，返回severity=high的findings"""
        findings = []
        for perm in permissions:
            if perm in DANGEROUS_SYSTEM_PERMISSIONS:
                info = DANGEROUS_SYSTEM_PERMISSIONS[perm]
                perm_short = perm.rsplit(".", 1)[-1]
                findings.append(
                    {
                        "id": f"DANGEROUS_PERMISSION_{perm_short}",
                        "severity": "high",
                        "category": "dangerous_permission",
                        "permission": perm,
                        "cwe": info["cwe"],
                        "risk": info["risk"],
                        "description": f"危险系统权限 {perm_short}: {info['description']}",
                        "recommendation": f"此权限({perm})常被恶意软件滥用，"
                        f"风险: {info['risk']}。应严格审查使用必要性。",
                    }
                )
        return findings
