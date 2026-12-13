"""
任务管理器模块
------------

管理任务定义、依赖关系和任务库。
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import yaml

from .task_definition import TaskDefinition, TaskInstance, TaskPriority, TaskStatus, TaskType


# 配置日志
logger = logging.getLogger(__name__)


class TaskManager:
    """
    任务管理器，用于管理任务定义和依赖关系
    """

    def __init__(
        self,
        tasks_dir: Optional[str] = None,
        custom_tasks_dir: Optional[str] = None,
        auto_load: bool = True,
    ):
        """
        初始化任务管理器

        Args:
            tasks_dir: 内置任务目录
            custom_tasks_dir: 自定义任务目录
            auto_load: 是否自动加载任务定义
        """
        # 设置任务目录
        self.tasks_dir = tasks_dir or str(Path(__file__).parent / "definitions")
        self.custom_tasks_dir = custom_tasks_dir

        # 确保目录存在
        os.makedirs(self.tasks_dir, exist_ok=True)
        if self.custom_tasks_dir:
            os.makedirs(self.custom_tasks_dir, exist_ok=True)

        # 初始化任务定义库
        self.task_definitions: Dict[str, TaskDefinition] = {}

        # 初始化任务实例库
        self.task_instances: Dict[str, TaskInstance] = {}

        # 依赖关系图
        self.dependency_graph: Dict[str, Set[str]] = {}

        # 任务类型索引
        self.task_type_index: Dict[TaskType, List[str]] = {task_type: [] for task_type in TaskType}

        # 标签索引
        self.tag_index: Dict[str, List[str]] = {}

        # 自动加载任务定义
        if auto_load:
            self.load_task_definitions()

    def load_task_definitions(self) -> int:
        """
        加载所有任务定义

        Returns:
            加载的任务定义数量
        """
        count = 0

        # 加载内置任务
        if os.path.exists(self.tasks_dir):
            count += self._load_from_directory(self.tasks_dir, built_in=True)

        # 加载自定义任务
        if self.custom_tasks_dir and os.path.exists(self.custom_tasks_dir):
            count += self._load_from_directory(self.custom_tasks_dir, built_in=False)

        # 构建依赖图
        self._build_dependency_graph()

        logger.info(f"已加载 {count} 个任务定义")
        return count

    def _load_from_directory(self, directory: str, built_in: bool = False) -> int:
        """
        从目录加载任务定义

        Args:
            directory: 目录路径
            built_in: 是否内置任务

        Returns:
            加载的任务定义数量
        """
        count = 0

        # 查找所有 YAML 和 JSON 文件
        for root, _, files in os.walk(directory):
            for filename in files:
                if filename.endswith((".yaml", ".yml", ".json")):
                    filepath = os.path.join(root, filename)

                    try:
                        # 确定文件格式
                        is_yaml = filename.endswith((".yaml", ".yml"))

                        # 读取文件
                        with open(filepath, encoding="utf-8") as f:
                            if is_yaml:
                                tasks_data = yaml.safe_load(f)
                            else:
                                tasks_data = json.load(f)

                        # 处理单个任务或任务列表
                        if isinstance(tasks_data, list):
                            for task_data in tasks_data:
                                if self._add_task_definition(task_data, built_in):
                                    count += 1
                        elif isinstance(tasks_data, dict):
                            if self._add_task_definition(tasks_data, built_in):
                                count += 1

                    except Exception as e:
                        logger.error(f"加载任务定义失败 {filepath}: {e}")

        return count

    def _add_task_definition(self, task_data: Dict[str, Any], built_in: bool = False) -> bool:
        """
        添加任务定义

        Args:
            task_data: 任务定义数据
            built_in: 是否内置任务

        Returns:
            是否成功添加
        """
        try:
            # 创建任务定义对象
            task_def = TaskDefinition.from_dict(task_data)

            # 添加内置标志
            if built_in:
                task_def.tags.append("built_in")

            # 添加到任务库
            self.task_definitions[task_def.id] = task_def

            # 更新类型索引
            self.task_type_index[task_def.type].append(task_def.id)

            # 更新标签索引
            for tag in task_def.tags:
                if tag not in self.tag_index:
                    self.tag_index[tag] = []
                self.tag_index[tag].append(task_def.id)

            return True

        except Exception as e:
            logger.error(f"解析任务定义失败: {e}")
            return False

    def _build_dependency_graph(self) -> None:
        """构建任务依赖关系图"""
        self.dependency_graph = {}

        # 初始化图
        for task_id in self.task_definitions:
            self.dependency_graph[task_id] = set()

        # 添加依赖边
        for task_id, task_def in self.task_definitions.items():
            for dep_id in task_def.dependencies:
                if dep_id in self.task_definitions:
                    self.dependency_graph[task_id].add(dep_id)
                else:
                    logger.warning(f"任务 {task_id} 依赖的任务 {dep_id} 不存在")

        # 检测循环依赖
        self._detect_cycles()

    def _detect_cycles(self) -> bool:
        """检测依赖图中的循环"""
        visited = set()
        temp_visited = set()

        def dfs(node: Any) -> bool:
            if node in temp_visited:
                # 发现循环
                cycle_path = []
                for task_id, deps in self.dependency_graph.items():
                    if node in deps:
                        cycle_path.append(task_id)
                        break

                current = task_id
                while current != node:
                    for next_id, deps in self.dependency_graph.items():
                        if current in deps:
                            cycle_path.append(next_id)
                            current = next_id
                            break

                cycle_path.append(node)
                logger.warning(f"检测到循环依赖: {' -> '.join(cycle_path)}")
                return True

            if node in visited:
                return False

            temp_visited.add(node)

            for neighbor in self.dependency_graph.get(node, set()):
                if dfs(neighbor):
                    return True

            temp_visited.remove(node)
            visited.add(node)
            return False

        for node in self.dependency_graph:
            if node not in visited:
                dfs(node)

    def get_task_definition(self, task_id: str) -> Optional[TaskDefinition]:
        """
        获取任务定义

        Args:
            task_id: 任务定义ID

        Returns:
            任务定义对象，如不存在则返回 None
        """
        return self.task_definitions.get(task_id)

    def get_task_definitions_by_type(self, task_type: Union[TaskType, str]) -> List[TaskDefinition]:
        """
        按类型获取任务定义

        Args:
            task_type: 任务类型

        Returns:
            任务定义列表
        """
        # 处理字符串类型
        if isinstance(task_type, str):
            try:
                task_type = TaskType(task_type)
            except ValueError:
                return []

        # 获取任务ID列表
        task_ids = self.task_type_index.get(task_type, [])

        # 返回任务定义
        return [
            self.task_definitions[task_id]
            for task_id in task_ids
            if task_id in self.task_definitions
        ]

    def get_task_definitions_by_tag(self, tag: str) -> List[TaskDefinition]:
        """
        按标签获取任务定义

        Args:
            tag: 标签

        Returns:
            任务定义列表
        """
        # 获取任务ID列表
        task_ids = self.tag_index.get(tag, [])

        # 返回任务定义
        return [
            self.task_definitions[task_id]
            for task_id in task_ids
            if task_id in self.task_definitions
        ]

    def get_task_instance(self, instance_id: str) -> Optional[TaskInstance]:
        """
        获取任务实例

        Args:
            instance_id: 任务实例ID

        Returns:
            任务实例对象，如不存在则返回 None
        """
        return self.task_instances.get(instance_id)

    def create_task_definition(
        self, name: str, type: Union[TaskType, str], description: str = "", **kwargs: Any
    ) -> Optional[TaskDefinition]:
        """
        创建新的任务定义

        Args:
            name: 任务名称
            type: 任务类型
            description: 任务描述
            **kwargs: 其他参数

        Returns:
            新创建的任务定义，如创建失败则返回 None
        """
        try:
            # 创建任务定义
            task_def = TaskDefinition.create(
                name=name, type=type, description=description, **kwargs
            )

            # 添加到任务库
            self.task_definitions[task_def.id] = task_def

            # 更新索引
            self.task_type_index[task_def.type].append(task_def.id)

            for tag in task_def.tags:
                if tag not in self.tag_index:
                    self.tag_index[tag] = []
                self.tag_index[tag].append(task_def.id)

            # 更新依赖图
            self.dependency_graph[task_def.id] = set(task_def.dependencies)
            self._detect_cycles()

            logger.info(f"已创建任务定义: {task_def.name} (ID: {task_def.id})")
            return task_def

        except Exception as e:
            logger.error(f"创建任务定义失败: {e}")
            return None

    def create_task_instance(
        self,
        definition_id: str,
        parameters: Dict[str, Any],
        priority_override: Optional[TaskPriority] = None,
    ) -> Optional[TaskInstance]:
        """
        创建任务实例

        Args:
            definition_id: 任务定义ID
            parameters: 任务参数
            priority_override: 优先级覆盖

        Returns:
            新创建的任务实例，如创建失败则返回 None
        """
        # 检查任务定义是否存在
        task_def = self.get_task_definition(definition_id)
        if not task_def:
            logger.error(f"创建任务实例失败: 任务定义不存在 {definition_id}")
            return None

        # 验证参数
        valid, errors = task_def.validate_parameters(parameters)
        if not valid:
            logger.error(f"创建任务实例失败: 参数验证错误 - {', '.join(errors)}")
            return None

        # 创建任务实例
        task_instance = TaskInstance(
            definition_id=definition_id, parameters=parameters, priority_override=priority_override
        )

        # 添加到实例库
        self.task_instances[task_instance.id] = task_instance

        logger.info(f"已创建任务实例: {task_instance.id} (任务定义: {definition_id})")
        return task_instance

    def update_task_instance_status(
        self,
        instance_id: str,
        status: TaskStatus,
        results: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> bool:
        """
        更新任务实例状态

        Args:
            instance_id: 任务实例ID
            status: 新状态
            results: 任务结果（可选）
            error: 错误信息（可选）

        Returns:
            是否成功更新
        """
        # 检查任务实例是否存在
        task_instance = self.get_task_instance(instance_id)
        if not task_instance:
            logger.error(f"更新任务状态失败: 任务实例不存在 {instance_id}")
            return False

        # 更新状态
        task_instance.status = status

        # 根据状态设置时间戳
        now = datetime.now().isoformat()

        if status == TaskStatus.SCHEDULED and not task_instance.scheduled_at:
            task_instance.scheduled_at = now

        elif status == TaskStatus.RUNNING and not task_instance.started_at:
            task_instance.started_at = now

        elif (
            status in (TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED)
            and not task_instance.completed_at
        ):
            task_instance.completed_at = now

        # 更新结果
        if results is not None:
            task_instance.results = results

        # 更新错误
        if error is not None:
            task_instance.error = error

        logger.info(f"已更新任务实例状态: {instance_id} -> {status.value}")
        return True

    def get_dependent_tasks(self, task_id: str) -> List[str]:
        """
        获取依赖指定任务的所有任务

        Args:
            task_id: 任务ID

        Returns:
            依赖该任务的任务ID列表
        """
        dependent_tasks = []

        for dep_id, deps in self.dependency_graph.items():
            if task_id in deps:
                dependent_tasks.append(dep_id)

        return dependent_tasks

    def get_dependency_chain(self, task_id: str) -> List[str]:
        """
        获取任务的依赖链

        Args:
            task_id: 任务ID

        Returns:
            依赖链任务ID列表（从依赖到被依赖的顺序）
        """
        if task_id not in self.task_definitions:
            return []

        chain = []
        visited = set()

        def dfs(current_id: Any) -> None:
            if current_id in visited:
                return

            visited.add(current_id)

            for dep_id in self.task_definitions[current_id].dependencies:
                if dep_id in self.task_definitions:
                    dfs(dep_id)

            chain.append(current_id)

        dfs(task_id)

        # 反转顺序，从依赖到被依赖
        return chain[::-1]

    def export_task_definition(self, task_id: str, filepath: str) -> bool:
        """
        导出任务定义到文件

        Args:
            task_id: 任务定义ID
            filepath: 导出文件路径

        Returns:
            是否成功导出
        """
        # 检查任务是否存在
        task_def = self.get_task_definition(task_id)
        if not task_def:
            logger.error(f"导出任务定义失败: 任务定义不存在 {task_id}")
            return False

        try:
            # 确定文件格式
            is_yaml = filepath.endswith((".yaml", ".yml"))

            # 转换为字典
            task_dict = task_def.to_dict()

            # 写入文件
            with open(filepath, "w", encoding="utf-8") as f:
                if is_yaml:
                    yaml.dump(task_dict, f, default_flow_style=False, sort_keys=False)
                else:
                    json.dump(task_dict, f, ensure_ascii=False, indent=2)

            logger.info(f"已导出任务定义: {task_id} -> {filepath}")
            return True

        except Exception as e:
            logger.error(f"导出任务定义失败: {e}")
            return False

    def import_task_definition(self, filepath: str, overwrite: bool = False) -> Optional[str]:
        """
        从文件导入任务定义

        Args:
            filepath: 导入文件路径
            overwrite: 是否覆盖现有定义

        Returns:
            导入的任务定义ID，如导入失败则返回 None
        """
        try:
            # 确定文件格式
            is_yaml = filepath.endswith((".yaml", ".yml"))

            # 读取文件
            with open(filepath, encoding="utf-8") as f:
                if is_yaml:
                    task_data = yaml.safe_load(f)
                else:
                    task_data = json.load(f)

            # 创建任务定义
            task_def = TaskDefinition.from_dict(task_data)

            # 检查是否已存在
            if task_def.id in self.task_definitions and not overwrite:
                logger.warning(f"导入任务定义失败: 任务定义 {task_def.id} 已存在")
                return None

            # 添加到任务库
            self.task_definitions[task_def.id] = task_def

            # 更新索引
            self.task_type_index[task_def.type].append(task_def.id)

            for tag in task_def.tags:
                if tag not in self.tag_index:
                    self.tag_index[tag] = []
                self.tag_index[tag].append(task_def.id)

            # 更新依赖图
            self.dependency_graph[task_def.id] = set(task_def.dependencies)
            self._detect_cycles()

            logger.info(f"已导入任务定义: {task_def.id} <- {filepath}")
            return task_def.id

        except Exception as e:
            logger.error(f"导入任务定义失败: {e}")
            return None

    def delete_task_definition(self, task_id: str, force: bool = False) -> bool:
        """
        删除任务定义

        Args:
            task_id: 任务定义ID
            force: 是否强制删除（即使有依赖）

        Returns:
            是否成功删除
        """
        # 检查任务是否存在
        if task_id not in self.task_definitions:
            logger.error(f"删除任务定义失败: 任务定义不存在 {task_id}")
            return False

        # 检查依赖
        dependent_tasks = self.get_dependent_tasks(task_id)
        if dependent_tasks and not force:
            logger.error(
                f"删除任务定义失败: 任务 {task_id} 被其他任务依赖 - {', '.join(dependent_tasks)}"
            )
            return False

        # 获取任务定义和标签
        task_def = self.task_definitions[task_id]
        tags = task_def.tags

        # 删除任务定义
        del self.task_definitions[task_id]

        # 更新索引
        self.task_type_index[task_def.type].remove(task_id)

        for tag in tags:
            if tag in self.tag_index and task_id in self.tag_index[tag]:
                self.tag_index[tag].remove(task_id)

        # 更新依赖图
        del self.dependency_graph[task_id]

        # 如果强制删除，需要更新其他任务的依赖
        if force and dependent_tasks:
            for dep_id in dependent_tasks:
                if dep_id in self.task_definitions:
                    self.task_definitions[dep_id].dependencies.discard(task_id)

        logger.info(f"已删除任务定义: {task_id}")
        return True

    def get_all_task_definitions(self) -> List[TaskDefinition]:
        """
        获取所有任务定义

        Returns:
            任务定义列表
        """
        return list(self.task_definitions.values())

    def get_pending_task_instances(self) -> List[TaskInstance]:
        """
        获取所有待处理的任务实例

        Returns:
            待处理的任务实例列表
        """
        return [
            instance
            for instance in self.task_instances.values()
            if instance.status == TaskStatus.PENDING
        ]

    def get_running_task_instances(self) -> List[TaskInstance]:
        """
        获取所有正在运行的任务实例

        Returns:
            正在运行的任务实例列表
        """
        return [
            instance
            for instance in self.task_instances.values()
            if instance.status == TaskStatus.RUNNING
        ]

    def get_completed_task_instances(self) -> List[TaskInstance]:
        """
        获取所有已完成的任务实例

        Returns:
            已完成的任务实例列表
        """
        return [
            instance
            for instance in self.task_instances.values()
            if instance.status == TaskStatus.COMPLETED
        ]

    def get_task_instances_by_status(self, status: TaskStatus) -> List[TaskInstance]:
        """
        按状态获取任务实例

        Args:
            status: 任务状态

        Returns:
            指定状态的任务实例列表
        """
        return [instance for instance in self.task_instances.values() if instance.status == status]

    def get_task_instances_by_definition(self, definition_id: str) -> List[TaskInstance]:
        """
        按任务定义获取任务实例

        Args:
            definition_id: 任务定义ID

        Returns:
            该任务定义的所有实例
        """
        return [
            instance
            for instance in self.task_instances.values()
            if instance.definition_id == definition_id
        ]

    def clear_completed_instances(self, older_than_hours: Optional[int] = None) -> int:
        """
        清除已完成的任务实例

        Args:
            older_than_hours: 只清除超过指定小时数的实例（可选）

        Returns:
            清除的实例数量
        """
        to_remove = []

        for instance_id, instance in self.task_instances.items():
            if not instance.is_completed:
                continue

            if older_than_hours is not None:
                # 检查完成时间
                if not instance.completed_at:
                    continue

                completed_time = datetime.fromisoformat(instance.completed_at)
                hours_passed = (datetime.now() - completed_time).total_seconds() / 3600

                if hours_passed < older_than_hours:
                    continue

            to_remove.append(instance_id)

        # 删除实例
        for instance_id in to_remove:
            del self.task_instances[instance_id]

        logger.info(f"已清除 {len(to_remove)} 个已完成的任务实例")
        return len(to_remove)
