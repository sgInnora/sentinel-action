"""
规则推理机制完善模块

提供对现有规则引擎的完善，实现规则模板系统、版本化规则集管理、分布式规则评估
和基于机器学习的规则推荐，为安全分析提供更强大的规则推理能力。
"""

import copy
import json
import logging
import re
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from enum import Enum
from re import Match, Pattern
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from ..graph_query import GraphQuery
from ..relation_manager import RelationManager
from .inference_engine import InferenceResult
from .rule_engine import Rule, RuleEngine
from .rule_engine_enhancement import EnhancedRuleEngine


# 配置日志
logger = logging.getLogger(__name__)


class RuleTemplateType(Enum):
    """规则模板类型"""

    RELATION_PATTERN = "relation_pattern"  # 关系模式
    ENTITY_ATTRIBUTE = "entity_attribute"  # 实体属性
    GRAPH_STRUCTURE = "graph_structure"  # 图结构
    COMPOSITE = "composite"  # 组合规则
    META_RULE = "meta_rule"  # 元规则（规则的规则）
    SECURITY_PATTERN = "security_pattern"  # 安全模式
    TEMPORAL = "temporal"  # 时序规则


class RuleTemplate:
    """规则模板"""

    def __init__(
        self,
        template_id: str,
        template_type: RuleTemplateType,
        name: str,
        description: str,
        parameters: Dict[str, Dict[str, Any]],
        template_code: str,
        example: Optional[Dict[str, Any]] = None,
        tags: List[str] = None,
    ):
        """
        初始化规则模板

        Args:
            template_id: 模板ID
            template_type: 模板类型
            name: 模板名称
            description: 模板描述
            parameters: 参数定义
            template_code: 模板代码
            example: 示例
            tags: 标签
        """
        self.template_id = template_id
        self.template_type = template_type
        self.name = name
        self.description = description
        self.parameters = parameters
        self.template_code = template_code
        self.example = example or {}
        self.tags = tags or []
        self.created_at = datetime.now().isoformat()
        self.updated_at = self.created_at

    def instantiate(self, param_values: Dict[str, Any]) -> Dict[str, Any]:
        """
        实例化模板

        用参数值实例化模板，生成规则定义。

        Args:
            param_values: 参数值

        Returns:
            规则定义
        """
        # 检查必要参数
        missing_params = []
        for param_name, param_def in self.parameters.items():
            if param_def.get("required", False) and param_name not in param_values:
                missing_params.append(param_name)

        if missing_params:
            raise ValueError(f"缺少必要参数: {', '.join(missing_params)}")

        # 使用参数值替换模板中的占位符
        rule_code = self.template_code
        for param_name, param_value in param_values.items():
            # 检查参数是否在定义中
            if param_name not in self.parameters:
                logger.warning(f"未定义的参数: {param_name}")
                continue

            # 参数值的类型检查
            param_def = self.parameters[param_name]
            expected_type = param_def.get("type", "str")

            # 简单类型检查
            if expected_type == "str" and not isinstance(param_value, str):
                raise TypeError(f"参数 {param_name} 应为字符串类型")
            elif expected_type == "int" and not isinstance(param_value, int):
                raise TypeError(f"参数 {param_name} 应为整数类型")
            elif expected_type == "float" and not isinstance(param_value, (int, float)):
                raise TypeError(f"参数 {param_name} 应为浮点数类型")
            elif expected_type == "bool" and not isinstance(param_value, bool):
                raise TypeError(f"参数 {param_name} 应为布尔类型")
            elif expected_type == "list" and not isinstance(param_value, list):
                raise TypeError(f"参数 {param_name} 应为列表类型")
            elif expected_type == "dict" and not isinstance(param_value, dict):
                raise TypeError(f"参数 {param_name} 应为字典类型")

            # 替换占位符
            placeholder = f"${{{param_name}}}"
            if isinstance(param_value, (str, int, float, bool)):
                # 直接替换简单类型
                rule_code = rule_code.replace(placeholder, str(param_value))
            else:
                # JSON序列化复杂类型
                json_value = json.dumps(param_value, ensure_ascii=False)
                rule_code = rule_code.replace(placeholder, json_value)

        try:
            # 解析规则代码
            rule_def = json.loads(rule_code)

            # 添加元信息
            rule_def["_template_id"] = self.template_id
            rule_def["_template_params"] = param_values
            rule_def["_generated_at"] = datetime.now().isoformat()

            return rule_def
        except json.JSONDecodeError as e:
            raise ValueError(f"规则代码解析错误: {e}")

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {
            "template_id": self.template_id,
            "template_type": self.template_type.value,
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "template_code": self.template_code,
            "example": self.example,
            "tags": self.tags,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleTemplate":
        """
        从字典创建

        Args:
            data: 字典数据

        Returns:
            规则模板
        """
        # 转换模板类型
        template_type = RuleTemplateType(data["template_type"])

        template = cls(
            template_id=data["template_id"],
            template_type=template_type,
            name=data["name"],
            description=data["description"],
            parameters=data["parameters"],
            template_code=data["template_code"],
            example=data.get("example"),
            tags=data.get("tags", []),
        )

        # 设置时间戳
        template.created_at = data.get("created_at", template.created_at)
        template.updated_at = data.get("updated_at", template.updated_at)

        return template


class RuleVersion:
    """规则版本"""

    def __init__(
        self,
        rule_id: str,
        version: str,
        rule_def: Dict[str, Any],
        created_at: Optional[str] = None,
        created_by: Optional[str] = None,
        status: str = "active",
        change_notes: Optional[str] = None,
    ):
        """
        初始化规则版本

        Args:
            rule_id: 规则ID
            version: 版本号
            rule_def: 规则定义
            created_at: 创建时间
            created_by: 创建者
            status: 状态
            change_notes: 变更说明
        """
        self.rule_id = rule_id
        self.version = version
        self.rule_def = rule_def
        self.created_at = created_at or datetime.now().isoformat()
        self.created_by = created_by
        self.status = status
        self.change_notes = change_notes

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        return {
            "rule_id": self.rule_id,
            "version": self.version,
            "rule_def": self.rule_def,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "status": self.status,
            "change_notes": self.change_notes,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleVersion":
        """
        从字典创建

        Args:
            data: 字典数据

        Returns:
            规则版本
        """
        return cls(
            rule_id=data["rule_id"],
            version=data["version"],
            rule_def=data["rule_def"],
            created_at=data.get("created_at"),
            created_by=data.get("created_by"),
            status=data.get("status", "active"),
            change_notes=data.get("change_notes"),
        )


class VersionedRuleSet:
    """版本化规则集"""

    def __init__(self, name: str, description: Optional[str] = None) -> None:
        """
        初始化版本化规则集

        Args:
            name: 规则集名称
            description: 规则集描述
        """
        self.name = name
        self.description = description
        self.rules: Dict[str, Dict[str, RuleVersion]] = {}  # {rule_id: {version: rule_version}}
        self.active_versions: Dict[str, str] = {}  # {rule_id: active_version}
        self.created_at = datetime.now().isoformat()
        self.updated_at = self.created_at

    def add_rule_version(self, rule_version: RuleVersion) -> None:
        """
        添加规则版本

        Args:
            rule_version: 规则版本
        """
        rule_id = rule_version.rule_id
        version = rule_version.version

        # 如果规则ID不存在，创建版本字典
        if rule_id not in self.rules:
            self.rules[rule_id] = {}

        # 添加版本
        self.rules[rule_id][version] = rule_version

        # 如果是激活状态，设置为活动版本
        if rule_version.status == "active":
            self.set_active_version(rule_id, version)

        # 更新时间戳
        self.updated_at = datetime.now().isoformat()

        logger.info(f"已添加规则 {rule_id} 的版本 {version}")

    def get_rule_version(
        self, rule_id: str, version: Optional[str] = None
    ) -> Optional[RuleVersion]:
        """
        获取规则版本

        Args:
            rule_id: 规则ID
            version: 版本号，如果为None，则返回活动版本

        Returns:
            规则版本
        """
        # 如果规则ID不存在，返回None
        if rule_id not in self.rules:
            return None

        # 如果未指定版本，使用活动版本
        if version is None:
            version = self.active_versions.get(rule_id)
            if not version:
                return None

        # 返回指定版本
        return self.rules[rule_id].get(version)

    def get_all_rule_versions(self, rule_id: str) -> List[RuleVersion]:
        """
        获取规则的所有版本

        Args:
            rule_id: 规则ID

        Returns:
            版本列表
        """
        if rule_id not in self.rules:
            return []

        return list(self.rules[rule_id].values())

    def get_active_rules(self) -> List[RuleVersion]:
        """
        获取所有活动规则

        Returns:
            活动规则列表
        """
        active_rules = []
        for rule_id, version in self.active_versions.items():
            rule_version = self.get_rule_version(rule_id, version)
            if rule_version:
                active_rules.append(rule_version)

        return active_rules

    def set_active_version(self, rule_id: str, version: str) -> bool:
        """
        设置活动版本

        Args:
            rule_id: 规则ID
            version: 版本号

        Returns:
            是否成功
        """
        # 检查规则和版本是否存在
        if rule_id not in self.rules or version not in self.rules[rule_id]:
            return False

        # 获取要激活的版本
        rule_version = self.rules[rule_id][version]

        # 如果已经是活动版本，不做更改
        if rule_id in self.active_versions and self.active_versions[rule_id] == version:
            return True

        # 如果存在之前的活动版本，将其状态设置为非活动
        if rule_id in self.active_versions:
            old_version = self.active_versions[rule_id]
            if old_version in self.rules[rule_id]:
                self.rules[rule_id][old_version].status = "inactive"

        # 设置新的活动版本
        self.active_versions[rule_id] = version
        rule_version.status = "active"

        # 更新时间戳
        self.updated_at = datetime.now().isoformat()

        logger.info(f"已将规则 {rule_id} 的活动版本设置为 {version}")
        return True

    def delete_rule_version(self, rule_id: str, version: str) -> bool:
        """
        删除规则版本

        Args:
            rule_id: 规则ID
            version: 版本号

        Returns:
            是否成功
        """
        # 检查规则和版本是否存在
        if rule_id not in self.rules or version not in self.rules[rule_id]:
            return False

        # 如果是活动版本，不允许删除
        if rule_id in self.active_versions and self.active_versions[rule_id] == version:
            logger.warning(f"无法删除活动版本: {rule_id} {version}")
            return False

        # 删除版本
        del self.rules[rule_id][version]

        # 如果规则没有版本了，删除规则
        if not self.rules[rule_id]:
            del self.rules[rule_id]
            if rule_id in self.active_versions:
                del self.active_versions[rule_id]

        # 更新时间戳
        self.updated_at = datetime.now().isoformat()

        logger.info(f"已删除规则 {rule_id} 的版本 {version}")
        return True

    def compare_versions(self, rule_id: str, version1: str, version2: str) -> Dict[str, Any]:
        """
        比较两个版本

        Args:
            rule_id: 规则ID
            version1: 版本1
            version2: 版本2

        Returns:
            比较结果
        """
        # 获取两个版本
        rule1 = self.get_rule_version(rule_id, version1)
        rule2 = self.get_rule_version(rule_id, version2)

        # 如果版本不存在，返回错误
        if not rule1 or not rule2:
            return {"error": "版本不存在"}

        # 比较创建时间
        time_diff = datetime.fromisoformat(rule2.created_at) - datetime.fromisoformat(
            rule1.created_at
        )

        # 比较规则定义
        diff = {}
        for key in set(rule1.rule_def.keys()) | set(rule2.rule_def.keys()):
            if key not in rule1.rule_def:
                diff[key] = {"added": rule2.rule_def[key]}
            elif key not in rule2.rule_def:
                diff[key] = {"removed": rule1.rule_def[key]}
            elif rule1.rule_def[key] != rule2.rule_def[key]:
                diff[key] = {"before": rule1.rule_def[key], "after": rule2.rule_def[key]}

        return {
            "rule_id": rule_id,
            "version1": version1,
            "version2": version2,
            "time_diff_seconds": time_diff.total_seconds(),
            "changes": diff,
            "change_count": len(diff),
        }

    def create_new_version(
        self,
        rule_id: str,
        rule_def: Dict[str, Any],
        created_by: Optional[str] = None,
        change_notes: Optional[str] = None,
        activate: bool = True,
    ) -> str:
        """
        创建新版本

        Args:
            rule_id: 规则ID
            rule_def: 规则定义
            created_by: 创建者
            change_notes: 变更说明
            activate: 是否激活

        Returns:
            新版本号
        """
        # 获取当前版本
        current_version = self.active_versions.get(rule_id)

        # 生成新版本号
        if current_version:
            # 解析当前版本号
            try:
                major, minor, patch = map(int, current_version.split("."))
                new_version = f"{major}.{minor}.{patch + 1}"
            except ValueError:
                # 如果版本号格式不正确，使用时间戳
                new_version = datetime.now().strftime("%Y%m%d%H%M%S")
        else:
            # 如果没有当前版本，使用初始版本号
            new_version = "1.0.0"

        # 创建新的规则版本
        status = "active" if activate else "inactive"
        rule_version = RuleVersion(
            rule_id=rule_id,
            version=new_version,
            rule_def=rule_def,
            created_by=created_by,
            status=status,
            change_notes=change_notes,
        )

        # 添加规则版本
        self.add_rule_version(rule_version)

        # 如果需要激活，设置为活动版本
        if activate:
            self.set_active_version(rule_id, new_version)

        return new_version

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            字典表示
        """
        # 转换规则版本
        rules_dict = {}
        for rule_id, versions in self.rules.items():
            rules_dict[rule_id] = {
                version: rule_version.to_dict() for version, rule_version in versions.items()
            }

        return {
            "name": self.name,
            "description": self.description,
            "rules": rules_dict,
            "active_versions": self.active_versions,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VersionedRuleSet":
        """
        从字典创建

        Args:
            data: 字典数据

        Returns:
            版本化规则集
        """
        rule_set = cls(name=data["name"], description=data.get("description"))

        # 设置时间戳
        rule_set.created_at = data.get("created_at", rule_set.created_at)
        rule_set.updated_at = data.get("updated_at", rule_set.updated_at)

        # 加载规则版本
        rules_dict = data.get("rules", {})
        for rule_id, versions in rules_dict.items():
            for version, rule_data in versions.items():
                rule_version = RuleVersion.from_dict(rule_data)
                rule_set.rules.setdefault(rule_id, {})[version] = rule_version

        # 设置活动版本
        rule_set.active_versions = data.get("active_versions", {})

        return rule_set

    def save_to_file(self, file_path: str) -> None:
        """
        保存到文件

        Args:
            file_path: 文件路径
        """
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=2)

        logger.info(f"规则集已保存到 {file_path}")

    @classmethod
    def load_from_file(cls, file_path: str) -> "VersionedRuleSet":
        """
        从文件加载

        Args:
            file_path: 文件路径

        Returns:
            版本化规则集
        """
        with open(file_path, encoding="utf-8") as f:
            data = json.load(f)

        rule_set = cls.from_dict(data)
        logger.info(f"已从 {file_path} 加载规则集")

        return rule_set


class RuleExecutionMonitor:
    """规则执行监控器"""

    def __init__(self) -> None:
        """初始化规则执行监控器"""
        self.execution_stats: Dict[str, Dict[str, Any]] = {}
        self.recent_executions: List[Dict[str, Any]] = []
        self.max_recent_executions = 100

    def record_execution(
        self,
        rule_id: str,
        version: str,
        execution_time: float,
        result: Optional[InferenceResult] = None,
        error: Optional[str] = None,
    ) -> None:
        """
        记录执行

        Args:
            rule_id: 规则ID
            version: 版本号
            execution_time: 执行时间
            result: 执行结果
            error: 错误信息
        """
        # 初始化规则统计信息
        if rule_id not in self.execution_stats:
            self.execution_stats[rule_id] = {
                "executions": 0,
                "successes": 0,
                "failures": 0,
                "total_time": 0.0,
                "avg_time": 0.0,
                "min_time": float("inf"),
                "max_time": 0.0,
                "versions": {},
            }

        # 获取规则统计信息
        stats = self.execution_stats[rule_id]

        # 更新计数
        stats["executions"] += 1
        if error:
            stats["failures"] += 1
        else:
            stats["successes"] += 1

        # 更新时间统计
        stats["total_time"] += execution_time
        stats["avg_time"] = stats["total_time"] / stats["executions"]
        stats["min_time"] = min(stats["min_time"], execution_time)
        stats["max_time"] = max(stats["max_time"], execution_time)

        # 更新版本统计
        if version not in stats["versions"]:
            stats["versions"][version] = {
                "executions": 0,
                "successes": 0,
                "failures": 0,
                "total_time": 0.0,
                "avg_time": 0.0,
            }

        version_stats = stats["versions"][version]
        version_stats["executions"] += 1
        if error:
            version_stats["failures"] += 1
        else:
            version_stats["successes"] += 1
        version_stats["total_time"] += execution_time
        version_stats["avg_time"] = version_stats["total_time"] / version_stats["executions"]

        # 记录最近执行
        execution_record = {
            "rule_id": rule_id,
            "version": version,
            "execution_time": execution_time,
            "success": error is None,
            "error": error,
            "confidence": result.confidence if result else None,
            "timestamp": datetime.now().isoformat(),
        }

        self.recent_executions.append(execution_record)

        # 限制最近执行记录数量
        if len(self.recent_executions) > self.max_recent_executions:
            self.recent_executions = self.recent_executions[-self.max_recent_executions :]

    def get_rule_stats(self, rule_id: str) -> Optional[Dict[str, Any]]:
        """
        获取规则统计信息

        Args:
            rule_id: 规则ID

        Returns:
            统计信息
        """
        return self.execution_stats.get(rule_id)

    def get_all_stats(self) -> Dict[str, Dict[str, Any]]:
        """
        获取所有统计信息

        Returns:
            所有规则的统计信息
        """
        return self.execution_stats

    def get_recent_executions(
        self, limit: int = 10, rule_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        获取最近执行记录

        Args:
            limit: 限制数量
            rule_id: 规则ID

        Returns:
            执行记录列表
        """
        if rule_id:
            # 过滤特定规则的记录
            filtered = [r for r in self.recent_executions if r["rule_id"] == rule_id]
            return filtered[-limit:]
        # 返回所有规则的记录
        return self.recent_executions[-limit:]

    def get_performance_summary(self) -> Dict[str, Any]:
        """
        获取性能摘要

        Returns:
            性能摘要
        """
        if not self.execution_stats:
            return {
                "total_rules": 0,
                "total_executions": 0,
                "success_rate": 0.0,
                "avg_execution_time": 0.0,
            }

        # 计算总执行次数
        total_executions = sum(stats["executions"] for stats in self.execution_stats.values())

        # 计算成功次数
        total_successes = sum(stats["successes"] for stats in self.execution_stats.values())

        # 计算总执行时间
        total_time = sum(stats["total_time"] for stats in self.execution_stats.values())

        # 计算平均执行时间
        avg_time = total_time / total_executions if total_executions > 0 else 0.0

        # 计算成功率
        success_rate = total_successes / total_executions if total_executions > 0 else 0.0

        # 找出执行最多的规则
        most_executed_rule = max(
            self.execution_stats.items(),
            key=lambda x: x[1]["executions"],
            default=(None, {"executions": 0}),
        )

        # 找出最慢的规则
        slowest_rule = max(
            self.execution_stats.items(),
            key=lambda x: x[1]["avg_time"],
            default=(None, {"avg_time": 0.0}),
        )

        return {
            "total_rules": len(self.execution_stats),
            "total_executions": total_executions,
            "total_successes": total_successes,
            "total_failures": total_executions - total_successes,
            "success_rate": success_rate,
            "total_execution_time": total_time,
            "avg_execution_time": avg_time,
            "most_executed_rule": (
                {
                    "rule_id": most_executed_rule[0],
                    "executions": most_executed_rule[1]["executions"],
                }
                if most_executed_rule[0]
                else None
            ),
            "slowest_rule": (
                {"rule_id": slowest_rule[0], "avg_time": slowest_rule[1]["avg_time"]}
                if slowest_rule[0]
                else None
            ),
        }

    def reset_stats(self) -> None:
        """重置统计信息"""
        self.execution_stats.clear()
        self.recent_executions.clear()
        logger.info("已重置规则执行统计信息")


class DistributedRuleEngine:
    """分布式规则引擎"""

    def __init__(
        self, base_engine: EnhancedRuleEngine, worker_count: int = 5, queue_size: int = 100
    ):
        """
        初始化分布式规则引擎

        Args:
            base_engine: 基础规则引擎
            worker_count: 工作线程数量
            queue_size: 队列大小
        """
        self.base_engine = base_engine
        self.worker_count = worker_count
        self.queue_size = queue_size

        # 执行监控
        self.monitor = RuleExecutionMonitor()

        # 任务队列
        import queue

        self.task_queue = queue.Queue(maxsize=queue_size)

        # 结果字典
        self.results: Dict[str, List[InferenceResult]] = {}

        # 工作线程
        self.workers = []
        self._start_workers()

        logger.info(f"分布式规则引擎已初始化，工作线程数: {worker_count}")

    def _start_workers(self) -> None:
        """启动工作线程"""
        import threading

        for i in range(self.worker_count):
            worker = threading.Thread(target=self._worker_loop, name=f"RuleWorker-{i}", daemon=True)
            worker.start()
            self.workers.append(worker)

    def _worker_loop(self) -> None:
        """工作线程循环"""
        while True:
            try:
                # 获取任务
                task = self.task_queue.get()

                # 检查是否是停止信号
                if task is None:
                    break

                # 解包任务
                task_id, rule_version, entity_id, context = task

                # 执行规则
                start_time = time.time()
                try:
                    # 获取规则定义
                    rule_def = rule_version.rule_def

                    # 创建规则对象
                    rule = Rule.from_dict(rule_def)

                    # 执行规则
                    result = self.base_engine.apply_single_rule(
                        rule=rule, entity_id=entity_id, context=context
                    )

                    # 记录执行结果
                    self.monitor.record_execution(
                        rule_id=rule_version.rule_id,
                        version=rule_version.version,
                        execution_time=time.time() - start_time,
                        result=result,
                    )

                    # 保存结果
                    if task_id in self.results:
                        self.results[task_id].append(result)
                    else:
                        self.results[task_id] = [result]

                except Exception as e:
                    # 记录错误
                    logger.error(f"规则执行错误: {e}", exc_info=True)
                    self.monitor.record_execution(
                        rule_id=rule_version.rule_id,
                        version=rule_version.version,
                        execution_time=time.time() - start_time,
                        error=str(e),
                    )

                finally:
                    # 标记任务完成
                    self.task_queue.task_done()

            except Exception as e:
                logger.error(f"工作线程出错: {e}", exc_info=True)

    def apply_rules(
        self, entity_id: str, rule_set: VersionedRuleSet, context: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        应用规则集

        提交规则评估任务，返回任务ID。

        Args:
            entity_id: 实体ID
            rule_set: 规则集
            context: 上下文

        Returns:
            任务ID
        """
        # 生成任务ID
        task_id = f"task-{uuid.uuid4()}"

        # 初始化结果列表
        self.results[task_id] = []

        # 获取活动规则
        active_rules = rule_set.get_active_rules()

        # 提交任务
        for rule_version in active_rules:
            try:
                # 创建任务
                task = (task_id, rule_version, entity_id, context or {})

                # 入队
                self.task_queue.put(task)

            except Exception as e:
                logger.error(f"提交规则任务时出错: {e}", exc_info=True)

        return task_id

    def get_results(self, task_id: str, wait: bool = True) -> List[InferenceResult]:
        """
        获取结果

        Args:
            task_id: 任务ID
            wait: 是否等待全部完成

        Returns:
            推理结果列表
        """
        if wait:
            # 等待所有任务完成
            self.task_queue.join()

        # 返回结果
        return self.results.get(task_id, [])

    def get_monitor_stats(self) -> Dict[str, Any]:
        """
        获取监控统计信息

        Returns:
            统计信息
        """
        return {
            "performance_summary": self.monitor.get_performance_summary(),
            "rule_stats": self.monitor.get_all_stats(),
            "worker_count": self.worker_count,
            "queue_size": self.queue_size,
            "queue_length": self.task_queue.qsize(),
        }

    def close(self) -> None:
        """关闭引擎"""
        # 发送停止信号给所有工作线程
        for _ in self.workers:
            self.task_queue.put(None)

        # 等待所有工作线程结束
        for worker in self.workers:
            worker.join()

        # 清空结果
        self.results.clear()

        logger.info("分布式规则引擎已关闭")


class MLRuleRecommender:
    """基于机器学习的规则推荐器"""

    def __init__(
        self,
        relation_manager: RelationManager,
        rule_engine: EnhancedRuleEngine,
        config: Dict[str, Any] = None,
    ):
        """
        初始化规则推荐器

        Args:
            relation_manager: 关系管理器
            rule_engine: 规则引擎
            config: 配置参数
        """
        self.relation_manager = relation_manager
        self.rule_engine = rule_engine
        self.config = config or {}

        # 规则性能历史
        self.rule_performance: Dict[str, Dict[str, Any]] = {}

        # 实体特征缓存
        self.entity_features_cache: Dict[str, Dict[str, Any]] = {}

        # 规则模板
        self.rule_templates: Dict[str, RuleTemplate] = {}

        logger.info("规则推荐器初始化完成")

    def add_rule_template(self, template: RuleTemplate) -> None:
        """
        添加规则模板

        Args:
            template: 规则模板
        """
        self.rule_templates[template.template_id] = template
        logger.info(f"已添加规则模板: {template.name}")

    def update_rule_performance(
        self, rule_id: str, success_rate: float, precision: float, recall: float, f1_score: float
    ) -> None:
        """
        更新规则性能

        Args:
            rule_id: 规则ID
            success_rate: 成功率
            precision: 精确率
            recall: 召回率
            f1_score: F1分数
        """
        self.rule_performance[rule_id] = {
            "success_rate": success_rate,
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "updated_at": datetime.now().isoformat(),
        }

    def _extract_entity_features(self, entity_id: str) -> Dict[str, Any]:
        """
        提取实体特征

        Args:
            entity_id: 实体ID

        Returns:
            实体特征
        """
        # 检查缓存
        if entity_id in self.entity_features_cache:
            return self.entity_features_cache[entity_id]

        # 获取实体
        entity = self.relation_manager.get_entity(entity_id)
        if not entity:
            return {}

        # 获取实体属性
        attributes = entity.attributes.copy() if hasattr(entity, "attributes") else {}

        # 获取实体关系数量
        relation_counts = {}
        relations = self.relation_manager.get_relations_for_entity(entity_id)
        for relation in relations:
            rel_type = relation.relation_type
            relation_counts[rel_type] = relation_counts.get(rel_type, 0) + 1

        # 组合特征
        features = {
            "entity_type": entity.entity_type,
            "attribute_count": len(attributes),
            "relation_count": len(relations),
            "relation_type_counts": relation_counts,
            **attributes,
        }

        # 缓存特征
        self.entity_features_cache[entity_id] = features

        return features

    def recommend_rules(self, entity_id: str, max_recommendations: int = 5) -> List[Dict[str, Any]]:
        """
        推荐规则

        为实体推荐适用的规则。

        Args:
            entity_id: 实体ID
            max_recommendations: 最大推荐数量

        Returns:
            推荐规则列表
        """
        # 提取实体特征
        features = self._extract_entity_features(entity_id)

        # 如果没有特征，返回空列表
        if not features:
            return []

        # 评估每个模板的适用性
        template_scores = []
        for template_id, template in self.rule_templates.items():
            # 计算模板适用性分数
            score = self._calculate_template_relevance(features, template)

            # 添加到评分列表
            template_scores.append((template_id, score))

        # 按分数排序
        template_scores.sort(key=lambda x: x[1], reverse=True)

        # 选择前N个模板
        top_templates = template_scores[:max_recommendations]

        # 生成推荐
        recommendations = []
        for template_id, score in top_templates:
            template = self.rule_templates[template_id]

            # 为模板生成参数值
            param_values = self._generate_parameter_values(features, template)

            # 创建推荐
            recommendation = {
                "template_id": template_id,
                "template_name": template.name,
                "template_type": template.template_type.value,
                "relevance_score": score,
                "suggested_parameters": param_values,
                "description": template.description,
            }

            recommendations.append(recommendation)

        return recommendations

    def _calculate_template_relevance(
        self, features: Dict[str, Any], template: RuleTemplate
    ) -> float:
        """
        计算模板相关度

        Args:
            features: 实体特征
            template: 规则模板

        Returns:
            相关度分数 (0-1)
        """
        # 针对不同类型的模板计算相关度
        if template.template_type == RuleTemplateType.ENTITY_ATTRIBUTE:
            # 检查实体属性是否匹配
            return self._calculate_attribute_relevance(features, template)

        if template.template_type == RuleTemplateType.RELATION_PATTERN:
            # 检查关系模式是否匹配
            return self._calculate_relation_relevance(features, template)

        if template.template_type == RuleTemplateType.SECURITY_PATTERN:
            # 安全模式相关度
            return self._calculate_security_relevance(features, template)

        # 默认相关度
        return 0.5

    def _calculate_attribute_relevance(
        self, features: Dict[str, Any], template: RuleTemplate
    ) -> float:
        """
        计算属性相关度

        Args:
            features: 实体特征
            template: 规则模板

        Returns:
            相关度分数 (0-1)
        """
        # 检查实体类型
        entity_type_match = False
        if "entity_type" in features:
            # 从模板描述中提取目标实体类型
            type_pattern = r"适用于(\w+)类型的实体"
            match = re.search(type_pattern, template.description)
            if match:
                target_type = match.group(1)
                if features["entity_type"] == target_type:
                    entity_type_match = True

        # 检查必要参数是否存在于实体属性中
        required_params = [
            name for name, param in template.parameters.items() if param.get("required", False)
        ]

        param_match_count = 0
        for param in required_params:
            # 参数可能直接对应属性，也可能需要从属性派生
            if param in features:
                param_match_count += 1
            elif param + "_exists" in template.parameters and param in features.get(
                "relation_type_counts", {}
            ):
                # 特殊情况：检查关系类型是否存在
                param_match_count += 1

        # 如果没有必要参数，返回基本分数
        if not required_params:
            return 0.7 if entity_type_match else 0.3

        # 计算参数匹配比例
        param_match_ratio = param_match_count / len(required_params)

        # 结合实体类型匹配和参数匹配
        base_score = 0.7 if entity_type_match else 0.3
        final_score = base_score * (0.3 + 0.7 * param_match_ratio)

        return final_score

    def _calculate_relation_relevance(
        self, features: Dict[str, Any], template: RuleTemplate
    ) -> float:
        """
        计算关系相关度

        Args:
            features: 实体特征
            template: 规则模板

        Returns:
            相关度分数 (0-1)
        """
        # 检查实体是否有相关关系类型
        relation_counts = features.get("relation_type_counts", {})

        # 从模板代码中提取关系类型
        relation_pattern = r'"relation_type":\s*"(\w+)"'
        matches = re.findall(relation_pattern, template.template_code)

        if not matches:
            return 0.4  # 如果无法提取关系类型，返回基本分数

        # 检查实体是否有模板中提到的关系类型
        matching_relations = [rel_type for rel_type in matches if rel_type in relation_counts]

        # 如果没有匹配的关系类型，返回低分数
        if not matching_relations:
            return 0.2

        # 计算匹配比例
        match_ratio = len(matching_relations) / len(matches)

        # 加权分数
        final_score = 0.3 + 0.7 * match_ratio

        return final_score

    def _calculate_security_relevance(
        self, features: Dict[str, Any], template: RuleTemplate
    ) -> float:
        """
        计算安全相关度

        Args:
            features: 实体特征
            template: 规则模板

        Returns:
            相关度分数 (0-1)
        """
        # 检查实体是否有安全相关的属性或关系
        security_keywords = [
            "vulnerability",
            "risk",
            "exploit",
            "security",
            "threat",
            "permission",
            "access",
            "privilege",
            "authentication",
            "encryption",
            "sensitive",
            "protected",
        ]

        # 在属性中搜索安全关键字
        keyword_matches = 0
        for key, value in features.items():
            if isinstance(value, str):
                for keyword in security_keywords:
                    if keyword in key.lower() or keyword in value.lower():
                        keyword_matches += 1
                        break

        # 在关系类型中搜索安全关键字
        relation_counts = features.get("relation_type_counts", {})
        for rel_type in relation_counts:
            for keyword in security_keywords:
                if keyword in rel_type.lower():
                    keyword_matches += 1
                    break

        # 提取模板标签
        template_tags = template.tags

        # 检查标签中的安全关键字
        tag_matches = 0
        for tag in template_tags:
            for keyword in security_keywords:
                if keyword in tag.lower():
                    tag_matches += 1
                    break

        # 如果实体和模板都有安全关键字，提高相关度
        if keyword_matches > 0 and tag_matches > 0:
            # 归一化分数
            entity_security_score = min(1.0, keyword_matches / 5)
            template_security_score = min(
                1.0, tag_matches / len(template_tags) if template_tags else 0
            )

            # 组合分数
            return 0.5 + 0.5 * (entity_security_score + template_security_score) / 2

        # 如果只有一方有安全关键字，返回中等分数
        if keyword_matches > 0 or tag_matches > 0:
            return 0.6

        # 如果都没有安全关键字，返回低分数
        return 0.3

    def _generate_parameter_values(
        self, features: Dict[str, Any], template: RuleTemplate
    ) -> Dict[str, Any]:
        """
        生成参数值

        根据实体特征为模板生成参数值。

        Args:
            features: 实体特征
            template: 规则模板

        Returns:
            参数值
        """
        param_values = {}

        for param_name, param_def in template.parameters.items():
            # 尝试从实体特征中提取参数值
            if param_name in features:
                param_values[param_name] = features[param_name]

            # 特殊参数处理
            elif (
                param_name.endswith("_threshold")
                and "type" in param_def
                and param_def["type"] == "float"
            ):
                # 阈值参数使用默认值或中值
                default_value = param_def.get("default", 0.5)
                param_values[param_name] = default_value

            elif (
                param_name.endswith("_type") and "type" in param_def and param_def["type"] == "str"
            ):
                # 类型参数使用实体类型
                param_values[param_name] = features.get("entity_type", "")

            elif (
                param_name.endswith("_list") and "type" in param_def and param_def["type"] == "list"
            ):
                # 列表参数，使用空列表或相关值的列表
                related_name = param_name.replace("_list", "")
                if related_name in features and isinstance(features[related_name], list):
                    param_values[param_name] = features[related_name]
                else:
                    param_values[param_name] = []

            # 使用默认值
            elif "default" in param_def:
                param_values[param_name] = param_def["default"]

        return param_values

    def train_recommender(self, training_data: List[Dict[str, Any]], epochs: int = 10) -> None:
        """
        训练推荐器

        使用历史数据训练推荐器。

        Args:
            training_data: 训练数据
            epochs: 训练轮数
        """
        # 这里可以实现机器学习模型训练
        # 简化起见，只更新规则性能
        for item in training_data:
            rule_id = item.get("rule_id")
            if not rule_id:
                continue

            self.update_rule_performance(
                rule_id=rule_id,
                success_rate=item.get("success_rate", 0.0),
                precision=item.get("precision", 0.0),
                recall=item.get("recall", 0.0),
                f1_score=item.get("f1_score", 0.0),
            )

        logger.info(f"已训练规则推荐器，训练数据: {len(training_data)} 条")

    def clear_cache(self) -> None:
        """清除缓存"""
        self.entity_features_cache.clear()
        logger.info("已清除实体特征缓存")


class CompletedRuleEngine(EnhancedRuleEngine):
    """完善的规则引擎"""

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        config: Dict[str, Any] = None,
    ):
        """
        初始化完善的规则引擎

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            config: 配置参数
        """
        super().__init__(relation_manager, graph_query, config)

        # 规则模板管理
        self.templates: Dict[str, RuleTemplate] = {}

        # 版本化规则集
        self.rule_sets: Dict[str, VersionedRuleSet] = {}

        # 规则执行监控
        self.monitor = RuleExecutionMonitor()

        # 分布式规则引擎
        if self.config.get("use_distributed", False):
            self.distributed_engine = DistributedRuleEngine(
                base_engine=self,
                worker_count=self.config.get("worker_count", 5),
                queue_size=self.config.get("queue_size", 100),
            )
        else:
            self.distributed_engine = None

        # 规则推荐器
        self.recommender = MLRuleRecommender(
            relation_manager=self.relation_manager,
            rule_engine=self,
            config=self.config.get("recommender", {}),
        )

        logger.info("完善的规则引擎初始化完成")

    def add_rule_template(self, template: RuleTemplate) -> None:
        """
        添加规则模板

        Args:
            template: 规则模板
        """
        self.templates[template.template_id] = template

        # 也添加到推荐器
        self.recommender.add_rule_template(template)

        logger.info(f"已添加规则模板: {template.name}")

    def get_rule_template(self, template_id: str) -> Optional[RuleTemplate]:
        """
        获取规则模板

        Args:
            template_id: 模板ID

        Returns:
            规则模板
        """
        return self.templates.get(template_id)

    def get_rule_templates(
        self, template_type: Optional[RuleTemplateType] = None
    ) -> List[RuleTemplate]:
        """
        获取规则模板列表

        Args:
            template_type: 模板类型

        Returns:
            模板列表
        """
        if template_type:
            return [t for t in self.templates.values() if t.template_type == template_type]
        return list(self.templates.values())

    def instantiate_template(
        self, template_id: str, param_values: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        实例化模板

        Args:
            template_id: 模板ID
            param_values: 参数值

        Returns:
            规则定义
        """
        template = self.get_rule_template(template_id)
        if not template:
            raise ValueError(f"模板不存在: {template_id}")

        return template.instantiate(param_values)

    def create_rule_set(self, name: str, description: Optional[str] = None) -> VersionedRuleSet:
        """
        创建规则集

        Args:
            name: 规则集名称
            description: 规则集描述

        Returns:
            规则集
        """
        rule_set = VersionedRuleSet(name=name, description=description)
        self.rule_sets[name] = rule_set

        logger.info(f"已创建规则集: {name}")
        return rule_set

    def get_rule_set(self, name: str) -> Optional[VersionedRuleSet]:
        """
        获取规则集

        Args:
            name: 规则集名称

        Returns:
            规则集
        """
        return self.rule_sets.get(name)

    def add_rule_to_set(
        self, rule_set_name: str, rule_id: str, rule_def: Dict[str, Any], activate: bool = True
    ) -> Optional[str]:
        """
        向规则集添加规则

        Args:
            rule_set_name: 规则集名称
            rule_id: 规则ID
            rule_def: 规则定义
            activate: 是否激活

        Returns:
            版本号，如果失败则返回None
        """
        rule_set = self.get_rule_set(rule_set_name)
        if not rule_set:
            logger.error(f"规则集不存在: {rule_set_name}")
            return None

        version = rule_set.create_new_version(rule_id=rule_id, rule_def=rule_def, activate=activate)

        return version

    def apply_rule_set(
        self,
        entity_id: str,
        rule_set_name: str,
        context: Optional[Dict[str, Any]] = None,
        use_distributed: Optional[bool] = None,
    ) -> Union[List[InferenceResult], str]:
        """
        应用规则集

        Args:
            entity_id: 实体ID
            rule_set_name: 规则集名称
            context: 上下文
            use_distributed: 是否使用分布式引擎

        Returns:
            推理结果列表或任务ID（如果使用分布式引擎）
        """
        rule_set = self.get_rule_set(rule_set_name)
        if not rule_set:
            logger.error(f"规则集不存在: {rule_set_name}")
            return []

        # 确定是否使用分布式引擎
        if use_distributed is None:
            use_distributed = self.distributed_engine is not None

        # 使用分布式引擎
        if use_distributed and self.distributed_engine:
            task_id = self.distributed_engine.apply_rules(
                entity_id=entity_id, rule_set=rule_set, context=context
            )
            return task_id

        # 使用本地引擎
        results = []
        active_rules = rule_set.get_active_rules()

        for rule_version in active_rules:
            try:
                # 执行计时
                start_time = time.time()

                # 获取规则定义
                rule_def = rule_version.rule_def

                # 创建规则对象
                rule = Rule.from_dict(rule_def)

                # 执行规则
                result = self.apply_single_rule(
                    rule=rule, entity_id=entity_id, context=context or {}
                )

                # 记录执行
                self.monitor.record_execution(
                    rule_id=rule_version.rule_id,
                    version=rule_version.version,
                    execution_time=time.time() - start_time,
                    result=result,
                )

                # 添加结果
                results.append(result)

            except Exception as e:
                logger.error(f"规则执行错误: {e}", exc_info=True)
                self.monitor.record_execution(
                    rule_id=rule_version.rule_id,
                    version=rule_version.version,
                    execution_time=time.time() - start_time,
                    error=str(e),
                )

        return results

    def get_distributed_results(self, task_id: str, wait: bool = True) -> List[InferenceResult]:
        """
        获取分布式执行结果

        Args:
            task_id: 任务ID
            wait: 是否等待全部完成

        Returns:
            推理结果列表
        """
        if not self.distributed_engine:
            logger.error("分布式引擎未初始化")
            return []

        return self.distributed_engine.get_results(task_id, wait)

    def recommend_rules_for_entity(
        self, entity_id: str, max_recommendations: int = 5
    ) -> List[Dict[str, Any]]:
        """
        为实体推荐规则

        Args:
            entity_id: 实体ID
            max_recommendations: 最大推荐数量

        Returns:
            推荐规则列表
        """
        return self.recommender.recommend_rules(
            entity_id=entity_id, max_recommendations=max_recommendations
        )

    def save_rule_set(self, name: str, file_path: str) -> bool:
        """
        保存规则集

        Args:
            name: 规则集名称
            file_path: 文件路径

        Returns:
            是否成功
        """
        rule_set = self.get_rule_set(name)
        if not rule_set:
            logger.error(f"规则集不存在: {name}")
            return False

        try:
            rule_set.save_to_file(file_path)
            return True
        except Exception as e:
            logger.error(f"保存规则集时出错: {e}", exc_info=True)
            return False

    def load_rule_set(self, file_path: str) -> Optional[str]:
        """
        加载规则集

        Args:
            file_path: 文件路径

        Returns:
            规则集名称，如果失败则返回None
        """
        try:
            rule_set = VersionedRuleSet.load_from_file(file_path)
            self.rule_sets[rule_set.name] = rule_set
            return rule_set.name
        except Exception as e:
            logger.error(f"加载规则集时出错: {e}", exc_info=True)
            return None

    def get_execution_stats(self) -> Dict[str, Any]:
        """
        获取执行统计信息

        Returns:
            统计信息
        """
        # 本地监视器统计
        local_stats = self.monitor.get_performance_summary()

        # 分布式引擎统计
        distributed_stats = {}
        if self.distributed_engine:
            distributed_stats = self.distributed_engine.get_monitor_stats()

        return {"local": local_stats, "distributed": distributed_stats}

    def reset_stats(self) -> None:
        """重置统计信息"""
        self.monitor.reset_stats()

        # 重置分布式引擎统计
        if self.distributed_engine and hasattr(self.distributed_engine, "monitor"):
            self.distributed_engine.monitor.reset_stats()

        logger.info("已重置规则引擎统计信息")

    def close(self) -> None:
        """关闭引擎"""
        # 关闭分布式引擎
        if self.distributed_engine:
            self.distributed_engine.close()

        # 清除缓存
        self.recommender.clear_cache()

        # 调用父类的关闭方法
        super().close()

        logger.info("完善的规则引擎已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器和图查询
    relation_manager = RelationManager()
    graph_query = GraphQuery(relation_manager=relation_manager)

    # 创建完善的规则引擎
    engine = CompletedRuleEngine(relation_manager=relation_manager, graph_query=graph_query)

    # 创建规则模板
    template = RuleTemplate(
        template_id="template1",
        template_type=RuleTemplateType.ENTITY_ATTRIBUTE,
        name="属性检查模板",
        description="检查实体是否具有特定属性值",
        parameters={
            "attribute_name": {"type": "str", "required": True, "description": "属性名称"},
            "attribute_value": {"type": "str", "required": True, "description": "属性值"},
            "min_confidence": {"type": "float", "default": 0.7, "description": "最小置信度"},
        },
        template_code="""
        {
            "id": "rule-${attribute_name}-check",
            "name": "检查 ${attribute_name} 属性",
            "description": "检查实体的 ${attribute_name} 属性是否等于 ${attribute_value}",
            "condition": {
                "type": "attribute_equals",
                "attribute": "${attribute_name}",
                "value": "${attribute_value}"
            },
            "action": {
                "type": "infer_relation",
                "relation_type": "has_property",
                "target_property": "${attribute_name}",
                "confidence": ${min_confidence}
            }
        }
        """,
    )

    # 添加模板
    engine.add_rule_template(template)

    # 创建规则集
    rule_set = engine.create_rule_set("测试规则集", "用于测试的规则集")

    # 实例化模板，创建规则
    rule_def = engine.instantiate_template(
        "template1", {"attribute_name": "version", "attribute_value": "1.0", "min_confidence": 0.8}
    )

    # 添加规则到规则集
    engine.add_rule_to_set("测试规则集", "rule1", rule_def)

    # 应用规则
    results = engine.apply_rule_set("entity1", "测试规则集")

    print(f"规则执行结果: {len(results)} 条")

    # 获取统计信息
    stats = engine.get_execution_stats()
    print(f"执行统计信息: {stats}")

    # 推荐规则
    recommendations = engine.recommend_rules_for_entity("entity1")
    print(f"规则推荐: {len(recommendations)} 条")

    # 关闭引擎
    engine.close()
