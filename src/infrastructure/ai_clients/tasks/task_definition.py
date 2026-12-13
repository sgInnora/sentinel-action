"""
任务定义模块
----------

定义 AI 分析任务的结构和属性。
"""

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class TaskType(Enum):
    """分析任务类型"""

    BINARY_ANALYSIS = "binary_analysis"
    """二进制代码分析"""

    VULNERABILITY_SCAN = "vulnerability_scan"
    """漏洞扫描"""

    FUNCTION_ANALYSIS = "function_analysis"
    """函数分析"""

    DEBUG_ANALYSIS = "debug_analysis"
    """调试信息分析"""

    MEMORY_ANALYSIS = "memory_analysis"
    """内存分析"""

    CODE_AUDIT = "code_audit"
    """代码审计"""

    CRYPTO_ANALYSIS = "crypto_analysis"
    """加密分析"""

    APK_ANALYSIS = "apk_analysis"
    """APK 分析"""

    REPORT_GENERATION = "report_generation"
    """报告生成"""

    CUSTOM = "custom"
    """自定义任务"""


class TaskPriority(Enum):
    """任务优先级"""

    LOW = 0
    """低优先级"""

    MEDIUM = 1
    """中优先级"""

    HIGH = 2
    """高优先级"""

    CRITICAL = 3
    """关键优先级"""


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    """等待执行"""

    SCHEDULED = "scheduled"
    """已调度"""

    RUNNING = "running"
    """正在执行"""

    PAUSED = "paused"
    """已暂停"""

    COMPLETED = "completed"
    """已完成"""

    FAILED = "failed"
    """执行失败"""

    CANCELLED = "cancelled"
    """已取消"""


@dataclass
class TaskParameter:
    """任务参数定义"""

    name: str
    """参数名称"""

    description: str
    """参数描述"""

    type: str = "string"
    """参数类型（string, number, boolean, object, array）"""

    required: bool = True
    """是否必需"""

    default: Any = None
    """默认值"""

    choices: Optional[List[Any]] = None
    """可选值列表"""


@dataclass
class TaskOutput:
    """任务输出定义"""

    name: str
    """输出名称"""

    description: str
    """输出描述"""

    type: str = "string"
    """输出类型（string, number, boolean, object, array）"""

    schema: Optional[Dict[str, Any]] = None
    """输出模式定义（适用于复杂类型）"""


@dataclass
class TaskDefinition:
    """分析任务定义"""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    """任务唯一标识符"""

    type: TaskType = TaskType.CUSTOM
    """任务类型"""

    name: str = ""
    """任务名称"""

    description: str = ""
    """任务描述"""

    parameters: List[TaskParameter] = field(default_factory=list)
    """任务参数列表"""

    outputs: List[TaskOutput] = field(default_factory=list)
    """任务输出列表"""

    priority: TaskPriority = TaskPriority.MEDIUM
    """任务优先级"""

    timeout: int = 3600
    """任务超时时间（秒）"""

    dependencies: Set[str] = field(default_factory=set)
    """依赖的任务ID列表"""

    tags: List[str] = field(default_factory=list)
    """任务标签"""

    template_id: Optional[str] = None
    """关联的提示模板ID"""

    model: Optional[str] = None
    """首选AI模型"""

    fallback_models: List[str] = field(default_factory=list)
    """备选AI模型列表"""

    batch_size: int = 1
    """批处理大小"""

    max_retries: int = 3
    """最大重试次数"""

    version: str = "1.0.0"
    """任务定义版本"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """创建时间"""

    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """更新时间"""

    @classmethod
    def create(
        cls,
        name: str,
        type: Union[TaskType, str],
        description: str = "",
        parameters: Optional[List[TaskParameter]] = None,
        outputs: Optional[List[TaskOutput]] = None,
        **kwargs: Any,
    ) -> "TaskDefinition":
        """
        创建新的任务定义

        Args:
            name: 任务名称
            type: 任务类型
            description: 任务描述
            parameters: 任务参数列表
            outputs: 任务输出列表
            **kwargs: 其他可选参数

        Returns:
            新的任务定义
        """
        # 处理任务类型
        if isinstance(type, str):
            try:
                task_type = TaskType(type)
            except ValueError:
                task_type = TaskType.CUSTOM
        else:
            task_type = type

        # 创建任务定义
        task_def = cls(
            name=name,
            type=task_type,
            description=description,
            parameters=parameters or [],
            outputs=outputs or [],
        )

        # 设置其他属性
        for key, value in kwargs.items():
            if hasattr(task_def, key):
                setattr(task_def, key, value)

        return task_def

    def to_dict(self) -> Dict[str, Any]:
        """
        将任务定义转换为字典

        Returns:
            任务定义字典
        """
        return {
            "id": self.id,
            "type": self.type.value,
            "name": self.name,
            "description": self.description,
            "parameters": [
                {
                    "name": p.name,
                    "description": p.description,
                    "type": p.type,
                    "required": p.required,
                    "default": p.default,
                    "choices": p.choices,
                }
                for p in self.parameters
            ],
            "outputs": [
                {"name": o.name, "description": o.description, "type": o.type, "schema": o.schema}
                for o in self.outputs
            ],
            "priority": self.priority.value,
            "timeout": self.timeout,
            "dependencies": list(self.dependencies),
            "tags": self.tags,
            "template_id": self.template_id,
            "model": self.model,
            "fallback_models": self.fallback_models,
            "batch_size": self.batch_size,
            "max_retries": self.max_retries,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskDefinition":
        """
        从字典创建任务定义

        Args:
            data: 任务定义字典

        Returns:
            任务定义对象
        """
        # 创建基本对象
        task_def = cls(id=data.get("id", str(uuid.uuid4())))

        # 设置任务类型
        type_str = data.get("type", "custom")
        try:
            task_def.type = TaskType(type_str)
        except ValueError:
            task_def.type = TaskType.CUSTOM

        # 设置基本属性
        task_def.name = data.get("name", "")
        task_def.description = data.get("description", "")

        # 设置优先级
        priority_value = data.get("priority", 1)
        if isinstance(priority_value, str) and priority_value.isdigit():
            priority_value = int(priority_value)
        try:
            task_def.priority = TaskPriority(priority_value)
        except ValueError:
            task_def.priority = TaskPriority.MEDIUM

        # 设置其他属性
        task_def.timeout = data.get("timeout", 3600)
        task_def.dependencies = set(data.get("dependencies", []))
        task_def.tags = data.get("tags", [])
        task_def.template_id = data.get("template_id")
        task_def.model = data.get("model")
        task_def.fallback_models = data.get("fallback_models", [])
        task_def.batch_size = data.get("batch_size", 1)
        task_def.max_retries = data.get("max_retries", 3)
        task_def.version = data.get("version", "1.0.0")
        task_def.created_at = data.get("created_at", datetime.now().isoformat())
        task_def.updated_at = data.get("updated_at", datetime.now().isoformat())

        # 处理参数
        task_def.parameters = []
        for param_data in data.get("parameters", []):
            param = TaskParameter(
                name=param_data.get("name", ""),
                description=param_data.get("description", ""),
                type=param_data.get("type", "string"),
                required=param_data.get("required", True),
                default=param_data.get("default"),
                choices=param_data.get("choices"),
            )
            task_def.parameters.append(param)

        # 处理输出
        task_def.outputs = []
        for output_data in data.get("outputs", []):
            output = TaskOutput(
                name=output_data.get("name", ""),
                description=output_data.get("description", ""),
                type=output_data.get("type", "string"),
                schema=output_data.get("schema"),
            )
            task_def.outputs.append(output)

        return task_def

    def validate_parameters(self, params: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        验证参数是否符合任务定义

        Args:
            params: 参数字典

        Returns:
            (是否有效, 错误列表)
        """
        errors = []

        # 检查必填参数
        for param in self.parameters:
            if param.required and param.name not in params:
                errors.append(f"缺少必填参数: {param.name}")

        # 验证参数类型和值
        for param_name, param_value in params.items():
            # 查找参数定义
            param_def = next((p for p in self.parameters if p.name == param_name), None)

            if param_def:
                # 检查类型
                if param_def.type == "string" and not isinstance(param_value, str):
                    errors.append(f"参数 {param_name} 必须是字符串类型")
                elif param_def.type == "number" and not isinstance(param_value, (int, float)):
                    errors.append(f"参数 {param_name} 必须是数字类型")
                elif param_def.type == "boolean" and not isinstance(param_value, bool):
                    errors.append(f"参数 {param_name} 必须是布尔类型")
                elif param_def.type == "object" and not isinstance(param_value, dict):
                    errors.append(f"参数 {param_name} 必须是对象类型")
                elif param_def.type == "array" and not isinstance(param_value, list):
                    errors.append(f"参数 {param_name} 必须是数组类型")

                # 检查可选值
                if param_def.choices and param_value not in param_def.choices:
                    errors.append(f"参数 {param_name} 值必须是以下之一: {param_def.choices}")
            else:
                # 未知参数
                errors.append(f"未知参数: {param_name}")

        return len(errors) == 0, errors


@dataclass
class TaskInstance:
    """任务实例"""

    definition_id: str
    """任务定义ID"""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    """任务实例唯一标识符"""

    status: TaskStatus = TaskStatus.PENDING
    """任务状态"""

    parameters: Dict[str, Any] = field(default_factory=dict)
    """任务参数"""

    results: Dict[str, Any] = field(default_factory=dict)
    """任务结果"""

    error: Optional[str] = None
    """错误信息"""

    priority_override: Optional[TaskPriority] = None
    """优先级覆盖"""

    retry_count: int = 0
    """重试次数"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """创建时间"""

    scheduled_at: Optional[str] = None
    """调度时间"""

    started_at: Optional[str] = None
    """开始时间"""

    completed_at: Optional[str] = None
    """完成时间"""

    @property
    def is_completed(self) -> bool:
        """
        任务是否已完成

        Returns:
            是否已完成
        """
        return self.status in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED)

    @property
    def execution_time(self) -> Optional[float]:
        """
        任务执行时间（秒）

        Returns:
            执行时间，如果未完成则为 None
        """
        if not self.started_at or not self.completed_at:
            return None

        start_time = datetime.fromisoformat(self.started_at)
        end_time = datetime.fromisoformat(self.completed_at)

        return (end_time - start_time).total_seconds()

    def to_dict(self) -> Dict[str, Any]:
        """
        将任务实例转换为字典

        Returns:
            任务实例字典
        """
        result = {
            "id": self.id,
            "definition_id": self.definition_id,
            "status": self.status.value,
            "parameters": self.parameters,
            "results": self.results,
            "retry_count": self.retry_count,
            "created_at": self.created_at,
        }

        if self.error:
            result["error"] = self.error

        if self.priority_override:
            result["priority_override"] = self.priority_override.value

        if self.scheduled_at:
            result["scheduled_at"] = self.scheduled_at

        if self.started_at:
            result["started_at"] = self.started_at

        if self.completed_at:
            result["completed_at"] = self.completed_at

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskInstance":
        """
        从字典创建任务实例

        Args:
            data: 任务实例字典

        Returns:
            任务实例对象
        """
        instance = cls(
            id=data.get("id", str(uuid.uuid4())),
            definition_id=data["definition_id"],
            parameters=data.get("parameters", {}),
            results=data.get("results", {}),
            retry_count=data.get("retry_count", 0),
            created_at=data.get("created_at", datetime.now().isoformat()),
        )

        # 设置状态
        status_str = data.get("status", "pending")
        try:
            instance.status = TaskStatus(status_str)
        except ValueError:
            instance.status = TaskStatus.PENDING

        # 设置其他字段
        instance.error = data.get("error")

        if "priority_override" in data:
            priority_value = data["priority_override"]
            if isinstance(priority_value, str) and priority_value.isdigit():
                priority_value = int(priority_value)
            try:
                instance.priority_override = TaskPriority(priority_value)
            except ValueError:
                pass

        instance.scheduled_at = data.get("scheduled_at")
        instance.started_at = data.get("started_at")
        instance.completed_at = data.get("completed_at")

        return instance
