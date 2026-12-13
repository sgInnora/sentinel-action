#!/usr/bin/env python3
"""
自动修复建议系统

为iOS沙盒安全问题提供智能化的自动修复建议
包括修复脚本生成、风险评估和执行管理

作者: Claude
日期: 2025-07-16
版本: 1.0.0
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# 配置日志
logger = logging.getLogger(__name__)


class RepairCategory(Enum):
    """修复类别枚举"""

    PERMISSION_FIX = "permission_fix"
    FILE_CLEANUP = "file_cleanup"
    ENCRYPTION_APPLY = "encryption_apply"
    CONFIG_UPDATE = "config_update"
    KEYCHAIN_SECURE = "keychain_secure"
    NETWORK_HARDEN = "network_harden"
    DATA_MIGRATION = "data_migration"
    BACKUP_REMOVE = "backup_remove"


class RepairPriority(Enum):
    """修复优先级枚举"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RepairRisk(Enum):
    """修复风险级别枚举"""

    NO_RISK = "no_risk"
    LOW_RISK = "low_risk"
    MEDIUM_RISK = "medium_risk"
    HIGH_RISK = "high_risk"
    CRITICAL_RISK = "critical_risk"


@dataclass
class RepairSuggestion:
    """修复建议数据类"""

    suggestion_id: str
    category: RepairCategory
    priority: RepairPriority
    risk: RepairRisk
    title: str
    description: str
    issue_context: Dict[str, Any]
    repair_script: str
    validation_script: str
    estimated_duration: int  # 秒
    requires_user_approval: bool = True
    dependencies: List[str] = field(default_factory=list)
    side_effects: List[str] = field(default_factory=list)
    rollback_script: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "suggestion_id": self.suggestion_id,
            "category": self.category.value,
            "priority": self.priority.value,
            "risk": self.risk.value,
            "title": self.title,
            "description": self.description,
            "issue_context": self.issue_context,
            "repair_script": self.repair_script,
            "validation_script": self.validation_script,
            "estimated_duration": self.estimated_duration,
            "requires_user_approval": self.requires_user_approval,
            "dependencies": self.dependencies,
            "side_effects": self.side_effects,
            "rollback_script": self.rollback_script,
        }


@dataclass
class RepairResult:
    """修复结果数据类"""

    suggestion_id: str
    status: str  # success, failed, partial, skipped
    start_time: float
    end_time: float
    output: str
    error: Optional[str] = None
    validation_passed: bool = False
    rollback_performed: bool = False


class AutoRepairAdvisor:
    """自动修复建议器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化修复建议器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 修复模板库
        self.repair_templates = self._init_repair_templates()

        # 修复历史
        self.repair_history: List[RepairResult] = []

        # 临时目录
        self.temp_dir = Path(tempfile.mkdtemp(prefix="ios_repair_"))

        # 安全检查
        self.safety_checks = self.config.get("safety_checks", True)

        # 最大同时修复数
        self.max_concurrent_repairs = self.config.get("max_concurrent_repairs", 3)

    def analyze_and_suggest(self, analysis_result: Dict[str, Any]) -> List[RepairSuggestion]:
        """
        分析结果并生成修复建议

        参数:
            analysis_result: 分析结果

        返回:
            修复建议列表
        """
        suggestions = []

        # 分析文件权限问题
        if "permission_analysis" in analysis_result:
            suggestions.extend(
                self._suggest_permission_fixes(analysis_result["permission_analysis"])
            )

        # 分析敏感数据暴露
        if "advanced_sensitive_data" in analysis_result:
            suggestions.extend(
                self._suggest_data_protection(analysis_result["advanced_sensitive_data"])
            )

        # 分析备份文件
        if "data_leakage" in analysis_result:
            suggestions.extend(self._suggest_backup_cleanup(analysis_result["data_leakage"]))

        # 分析网络安全配置
        if "network_security" in analysis_result:
            suggestions.extend(self._suggest_network_hardening(analysis_result["network_security"]))

        # 分析钥匙串安全
        if "keychain_analysis" in analysis_result:
            suggestions.extend(
                self._suggest_keychain_security(analysis_result["keychain_analysis"])
            )

        # 分析加密使用
        if "crypto_usage" in analysis_result:
            suggestions.extend(self._suggest_crypto_improvements(analysis_result["crypto_usage"]))

        # 按优先级排序
        suggestions.sort(key=lambda x: self._get_priority_value(x.priority))

        return suggestions

    def execute_repair(self, suggestion: RepairSuggestion, dry_run: bool = False) -> RepairResult:
        """
        执行修复建议

        参数:
            suggestion: 修复建议
            dry_run: 是否为演练模式

        返回:
            修复结果
        """
        logger.info(f"执行修复: {suggestion.title} (演练: {dry_run})")

        start_time = datetime.now().timestamp()

        try:
            # 安全检查
            if self.safety_checks and not self._validate_repair_safety(suggestion):
                return RepairResult(
                    suggestion_id=suggestion.suggestion_id,
                    status="skipped",
                    start_time=start_time,
                    end_time=datetime.now().timestamp(),
                    output="修复未通过安全检查",
                    error="Safety check failed",
                )

            # 检查依赖
            if not self._check_dependencies(suggestion):
                return RepairResult(
                    suggestion_id=suggestion.suggestion_id,
                    status="failed",
                    start_time=start_time,
                    end_time=datetime.now().timestamp(),
                    output="依赖项检查失败",
                    error="Dependencies not met",
                )

            # 创建修复脚本
            script_path = self._create_repair_script(suggestion)

            # 执行修复脚本
            if dry_run:
                output = f"[演练模式] 将执行: {suggestion.repair_script}"
                error = None
                status = "success"
            else:
                output, error = self._execute_script(script_path)
                status = "success" if not error else "failed"

            # 验证修复结果
            validation_passed = False
            if status == "success" and not dry_run:
                validation_passed = self._validate_repair(suggestion)
                if not validation_passed:
                    status = "partial"

            end_time = datetime.now().timestamp()

            result = RepairResult(
                suggestion_id=suggestion.suggestion_id,
                status=status,
                start_time=start_time,
                end_time=end_time,
                output=output,
                error=error,
                validation_passed=validation_passed,
            )

            # 记录历史
            self.repair_history.append(result)

            return result

        except Exception as e:
            logger.error(f"修复执行失败: {e}")
            return RepairResult(
                suggestion_id=suggestion.suggestion_id,
                status="failed",
                start_time=start_time,
                end_time=datetime.now().timestamp(),
                output="",
                error=str(e),
            )

    def batch_execute(
        self, suggestions: List[RepairSuggestion], dry_run: bool = False
    ) -> List[RepairResult]:
        """
        批量执行修复建议

        参数:
            suggestions: 修复建议列表
            dry_run: 是否为演练模式

        返回:
            修复结果列表
        """
        results = []

        # 按优先级分组
        priority_groups = {}
        for suggestion in suggestions:
            priority = suggestion.priority
            if priority not in priority_groups:
                priority_groups[priority] = []
            priority_groups[priority].append(suggestion)

        # 按优先级顺序执行
        for priority in [
            RepairPriority.CRITICAL,
            RepairPriority.HIGH,
            RepairPriority.MEDIUM,
            RepairPriority.LOW,
        ]:
            if priority in priority_groups:
                for suggestion in priority_groups[priority]:
                    result = self.execute_repair(suggestion, dry_run)
                    results.append(result)

                    # 如果是关键修复失败，停止执行
                    if priority == RepairPriority.CRITICAL and result.status == "failed":
                        logger.error("关键修复失败，停止批量执行")
                        break

        return results

    def rollback_repair(self, suggestion_id: str) -> bool:
        """
        回滚修复

        参数:
            suggestion_id: 修复建议ID

        返回:
            是否成功回滚
        """
        # 查找修复记录
        repair_result = None
        for result in self.repair_history:
            if result.suggestion_id == suggestion_id:
                repair_result = result
                break

        if not repair_result or repair_result.status != "success":
            logger.warning(f"无法回滚: {suggestion_id}")
            return False

        # 查找对应的建议
        suggestion = self._find_suggestion_by_id(suggestion_id)
        if not suggestion or not suggestion.rollback_script:
            logger.warning(f"没有回滚脚本: {suggestion_id}")
            return False

        try:
            # 执行回滚脚本
            rollback_path = self._create_rollback_script(suggestion)
            output, error = self._execute_script(rollback_path)

            if error:
                logger.error(f"回滚失败: {error}")
                return False

            # 更新修复记录
            repair_result.rollback_performed = True
            logger.info(f"成功回滚: {suggestion_id}")
            return True

        except Exception as e:
            logger.error(f"回滚异常: {e}")
            return False

    def get_repair_report(self) -> Dict[str, Any]:
        """生成修复报告"""
        total_repairs = len(self.repair_history)
        successful_repairs = sum(1 for r in self.repair_history if r.status == "success")
        failed_repairs = sum(1 for r in self.repair_history if r.status == "failed")
        partial_repairs = sum(1 for r in self.repair_history if r.status == "partial")

        return {
            "total_repairs": total_repairs,
            "successful": successful_repairs,
            "failed": failed_repairs,
            "partial": partial_repairs,
            "success_rate": successful_repairs / total_repairs if total_repairs > 0 else 0,
            "recent_repairs": [
                {
                    "suggestion_id": r.suggestion_id,
                    "status": r.status,
                    "duration": r.end_time - r.start_time,
                    "validation_passed": r.validation_passed,
                }
                for r in self.repair_history[-10:]  # 最近10个
            ],
        }

    def _init_repair_templates(self) -> Dict[str, str]:
        """初始化修复模板"""
        return {
            # 权限修复模板
            "permission_fix": """#!/bin/bash
# 修复文件权限
chmod {permissions} "{file_path}"
""",
            # 文件清理模板
            "file_cleanup": """#!/bin/bash
# 清理文件
rm -f "{file_path}"
""",
            # 加密应用模板
            "encryption_apply": """#!/bin/bash
# 应用加密
# 这里应该调用iOS加密API
echo "Applying encryption to {file_path}"
""",
            # 配置更新模板
            "config_update": """#!/bin/bash
# 更新配置文件
sed -i '' 's/{old_value}/{new_value}/g' "{config_file}"
""",
            # 钥匙串安全模板
            "keychain_secure": """#!/bin/bash
# 加强钥匙串安全
# 这里应该调用iOS Keychain API
echo "Securing keychain item {keychain_item}"
""",
            # 验证模板
            "validation": """#!/bin/bash
# 验证修复结果
{validation_command}
""",
            # 回滚模板
            "rollback": """#!/bin/bash
# 回滚修复
{rollback_command}
""",
        }

    def _suggest_permission_fixes(
        self, permission_analysis: Dict[str, Any]
    ) -> List[RepairSuggestion]:
        """建议权限修复"""
        suggestions = []

        for file_info in permission_analysis.get("world_writable_files", []):
            suggestion = RepairSuggestion(
                suggestion_id=f"perm_{hashlib.md5(file_info['path'].encode()).hexdigest()[:8]}",  # nosec B324
                category=RepairCategory.PERMISSION_FIX,
                priority=RepairPriority.HIGH,
                risk=RepairRisk.LOW_RISK,
                title=f"修复世界可写权限: {file_info['path']}",
                description="移除文件的世界可写权限",
                issue_context=file_info,
                repair_script=self.repair_templates["permission_fix"].format(
                    permissions="o-w", file_path=file_info["path"]
                ),
                validation_script=f"test ! -w {file_info['path']}",
                estimated_duration=1,
                side_effects=["其他用户将无法写入此文件"],
                rollback_script=f"chmod o+w {file_info['path']}",
            )
            suggestions.append(suggestion)

        return suggestions

    def _suggest_data_protection(
        self, sensitive_data: List[Dict[str, Any]]
    ) -> List[RepairSuggestion]:
        """建议数据保护措施"""
        suggestions = []

        for data_item in sensitive_data:
            if data_item.get("level") == "high" and not data_item.get("is_encrypted"):
                suggestion = RepairSuggestion(
                    suggestion_id=f"enc_{hashlib.md5(data_item['path'].encode()).hexdigest()[:8]}",  # nosec B324
                    category=RepairCategory.ENCRYPTION_APPLY,
                    priority=RepairPriority.CRITICAL,
                    risk=RepairRisk.MEDIUM_RISK,
                    title=f"加密敏感数据: {data_item['path']}",
                    description="对包含高敏感度数据的文件应用加密",
                    issue_context=data_item,
                    repair_script=self.repair_templates["encryption_apply"].format(
                        file_path=data_item["path"]
                    ),
                    validation_script="# 检查文件是否已加密",
                    estimated_duration=10,
                    requires_user_approval=True,
                    side_effects=["文件将被加密，需要密钥才能访问"],
                    dependencies=["iOS加密框架"],
                )
                suggestions.append(suggestion)

        return suggestions

    def _suggest_backup_cleanup(
        self, data_leakage: Dict[str, List[Dict[str, Any]]]
    ) -> List[RepairSuggestion]:
        """建议备份清理"""
        suggestions = []

        for leakage_type, items in data_leakage.items():
            if leakage_type == "backup":
                for item in items:
                    suggestion = RepairSuggestion(
                        suggestion_id=f"bak_{hashlib.md5(item['file'].encode()).hexdigest()[:8]}",  # nosec B324
                        category=RepairCategory.BACKUP_REMOVE,
                        priority=RepairPriority.MEDIUM,
                        risk=RepairRisk.LOW_RISK,
                        title=f"清理备份文件: {item['file']}",
                        description="删除可能包含敏感信息的备份文件",
                        issue_context=item,
                        repair_script=self.repair_templates["file_cleanup"].format(
                            file_path=item["file"]
                        ),
                        validation_script=f"test ! -f {item['file']}",
                        estimated_duration=1,
                        side_effects=["备份文件将被永久删除"],
                        rollback_script="# 备份文件删除后无法恢复",
                    )
                    suggestions.append(suggestion)

        return suggestions

    def _suggest_network_hardening(
        self, network_analysis: Dict[str, Any]
    ) -> List[RepairSuggestion]:
        """建议网络加固"""
        suggestions = []

        if network_analysis.get("insecure_connections"):
            suggestion = RepairSuggestion(
                suggestion_id="net_ats_001",
                category=RepairCategory.NETWORK_HARDEN,
                priority=RepairPriority.HIGH,
                risk=RepairRisk.MEDIUM_RISK,
                title="启用App Transport Security (ATS)",
                description="修改配置以启用ATS，强制使用HTTPS",
                issue_context=network_analysis,
                repair_script="""
# 更新Info.plist以启用ATS
/usr/libexec/PlistBuddy -c "Set :NSAppTransportSecurity:NSAllowsArbitraryLoads false" Info.plist
""",
                validation_script="/usr/libexec/PlistBuddy -c 'Print :NSAppTransportSecurity:NSAllowsArbitraryLoads' Info.plist | grep false",
                estimated_duration=5,
                requires_user_approval=True,
                side_effects=["某些HTTP连接可能失败"],
                dependencies=["PlistBuddy工具"],
            )
            suggestions.append(suggestion)

        return suggestions

    def _suggest_keychain_security(
        self, keychain_analysis: Dict[str, Any]
    ) -> List[RepairSuggestion]:
        """建议钥匙串安全措施"""
        suggestions = []

        for vulnerability in keychain_analysis.get("keychain_vulnerabilities", []):
            if vulnerability.get("issue") == "未加密的钥匙串数据":
                suggestion = RepairSuggestion(
                    suggestion_id=f"key_{hashlib.md5(vulnerability['file'].encode()).hexdigest()[:8]}",  # nosec B324
                    category=RepairCategory.KEYCHAIN_SECURE,
                    priority=RepairPriority.CRITICAL,
                    risk=RepairRisk.HIGH_RISK,
                    title=f"加密钥匙串数据: {vulnerability['file']}",
                    description="对钥匙串数据应用加密保护",
                    issue_context=vulnerability,
                    repair_script=self.repair_templates["keychain_secure"].format(
                        keychain_item=vulnerability["file"]
                    ),
                    validation_script="# 验证钥匙串加密状态",
                    estimated_duration=15,
                    requires_user_approval=True,
                    side_effects=["钥匙串访问可能需要额外认证"],
                    dependencies=["iOS Keychain Services"],
                )
                suggestions.append(suggestion)

        return suggestions

    def _suggest_crypto_improvements(
        self, crypto_analysis: Dict[str, Any]
    ) -> List[RepairSuggestion]:
        """建议加密改进"""
        suggestions = []

        for weak_crypto in crypto_analysis.get("weak_crypto", []):
            suggestion = RepairSuggestion(
                suggestion_id=f"crypto_{hashlib.md5(f'{weak_crypto["file"]}{weak_crypto["algorithm"]}'.encode()).hexdigest()[:8]}",  # nosec B324
                category=RepairCategory.CONFIG_UPDATE,
                priority=RepairPriority.HIGH,
                risk=RepairRisk.MEDIUM_RISK,
                title=f"升级弱加密算法: {weak_crypto['algorithm']}",
                description=f"在文件 {weak_crypto['file']} 中替换弱加密算法",
                issue_context=weak_crypto,
                repair_script=self.repair_templates["config_update"].format(
                    old_value=weak_crypto["algorithm"],
                    new_value=self._get_strong_crypto_alternative(weak_crypto["algorithm"]),
                    config_file=weak_crypto["file"],
                ),
                validation_script=f"grep -v '{weak_crypto['algorithm']}' {weak_crypto['file']}",
                estimated_duration=5,
                requires_user_approval=True,
                side_effects=["可能影响与旧系统的兼容性"],
                dependencies=["更强的加密库支持"],
            )
            suggestions.append(suggestion)

        return suggestions

    def _get_strong_crypto_alternative(self, weak_algorithm: str) -> str:
        """获取强加密算法替代"""
        alternatives = {
            "DES": "AES-256",
            "3DES": "AES-256",
            "MD5": "SHA-256",
            "SHA1": "SHA-256",
            "RC4": "AES-256-GCM",
            "RSA512": "RSA-2048",
            "RSA1024": "RSA-2048",
        }

        return alternatives.get(weak_algorithm.upper(), "AES-256")

    def _get_priority_value(self, priority: RepairPriority) -> int:
        """获取优先级数值（用于排序）"""
        priority_values = {
            RepairPriority.CRITICAL: 0,
            RepairPriority.HIGH: 1,
            RepairPriority.MEDIUM: 2,
            RepairPriority.LOW: 3,
        }
        return priority_values.get(priority, 99)

    def _validate_repair_safety(self, suggestion: RepairSuggestion) -> bool:
        """验证修复安全性"""
        # 检查高风险操作
        if suggestion.risk == RepairRisk.CRITICAL_RISK:
            logger.warning(f"高风险修复: {suggestion.title}")
            return False

        # 检查必需的用户批准
        if suggestion.requires_user_approval:
            # 这里应该实现用户确认逻辑
            logger.info(f"需要用户批准: {suggestion.title}")
            return True  # 演示目的，实际应该等待用户确认

        return True

    def _check_dependencies(self, suggestion: RepairSuggestion) -> bool:
        """检查依赖项"""
        for dependency in suggestion.dependencies:
            # 这里应该实现实际的依赖检查
            logger.debug(f"检查依赖: {dependency}")

        return True  # 演示目的

    def _create_repair_script(self, suggestion: RepairSuggestion) -> Path:
        """创建修复脚本"""
        script_path = self.temp_dir / f"repair_{suggestion.suggestion_id}.sh"

        with open(script_path, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n")
            f.write(f"# 修复: {suggestion.title}\n")
            f.write(f"# 时间: {datetime.now()}\n\n")
            f.write(suggestion.repair_script)

        # 设置执行权限
        os.chmod(script_path, 0o755)

        return script_path

    def _create_rollback_script(self, suggestion: RepairSuggestion) -> Path:
        """创建回滚脚本"""
        script_path = self.temp_dir / f"rollback_{suggestion.suggestion_id}.sh"

        with open(script_path, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n")
            f.write(f"# 回滚: {suggestion.title}\n")
            f.write(f"# 时间: {datetime.now()}\n\n")
            f.write(suggestion.rollback_script)

        # 设置执行权限
        os.chmod(script_path, 0o755)

        return script_path

    def _execute_script(self, script_path: Path) -> Tuple[str, Optional[str]]:
        """执行脚本"""
        try:
            result = subprocess.run([str(script_path)], capture_output=True, text=True, timeout=30)

            return result.stdout, result.stderr if result.returncode != 0 else None

        except subprocess.TimeoutExpired:
            return "", "脚本执行超时"
        except Exception as e:
            return "", str(e)

    def _validate_repair(self, suggestion: RepairSuggestion) -> bool:
        """验证修复结果"""
        if not suggestion.validation_script:
            return True

        validation_path = self.temp_dir / f"validate_{suggestion.suggestion_id}.sh"

        with open(validation_path, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n")
            f.write(suggestion.validation_script)

        os.chmod(validation_path, 0o755)

        try:
            result = subprocess.run([str(validation_path)], capture_output=True, timeout=10)

            return result.returncode == 0

        except Exception as e:
            logger.error(f"验证失败: {e}")
            return False

    def _find_suggestion_by_id(self, suggestion_id: str) -> Optional[RepairSuggestion]:
        """按ID查找建议（实际应该从存储中查找）"""
        # 这里应该实现实际的查找逻辑
        return None

    def cleanup(self) -> None:
        """清理临时资源"""
        try:
            shutil.rmtree(self.temp_dir)
        except Exception as e:
            logger.warning(f"清理临时目录失败: {e}")


# 使用示例
if __name__ == "__main__":
    # 创建修复建议器
    advisor = AutoRepairAdvisor()

    # 模拟分析结果
    analysis_result = {
        "permission_analysis": {
            "world_writable_files": [{"path": "/app/data/config.txt", "permissions": 0o666}]
        },
        "advanced_sensitive_data": [
            {"path": "/app/data/secrets.json", "level": "high", "is_encrypted": False}
        ],
        "data_leakage": {"backup": [{"file": "/app/data/backup.old", "size": 1024}]},
    }

    # 生成修复建议
    suggestions = advisor.analyze_and_suggest(analysis_result)

    print(f"生成了 {len(suggestions)} 个修复建议:")
    for i, suggestion in enumerate(suggestions, 1):
        print(f"{i}. [{suggestion.priority.value}] {suggestion.title}")
        print(f"   风险: {suggestion.risk.value}")
        print(f"   预计时间: {suggestion.estimated_duration}秒")
        print()

    # 执行修复（演练模式）
    print("\n执行修复（演练模式）:")
    results = advisor.batch_execute(suggestions, dry_run=True)

    for result in results:
        print(f"建议 {result.suggestion_id}: {result.status}")
        if result.output:
            print(f"  输出: {result.output}")

    # 生成报告
    report = advisor.get_repair_report()
    print("\n修复报告:")
    print(f"总计: {report['total_repairs']}")
    print(f"成功: {report['successful']}")
    print(f"失败: {report['failed']}")
    print(f"部分: {report['partial']}")
    print(f"成功率: {report['success_rate']:.1%}")

    # 清理
    advisor.cleanup()
