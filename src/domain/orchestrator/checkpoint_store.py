"""
CheckpointStore - Checkpoint持久化与会话管理
============================================

文件系统级Checkpoint存储，支持长程分析任务的中断与恢复。

核心功能:
1. CheckpointStore: 文件系统持久化存储
2. AnalysisSession: 分析会话生命周期管理
3. 线程安全的读写操作
4. 自动清理过期checkpoint

设计原则:
- 纯Python标准库实现 (json, pathlib, threading)
- 文件命名: {session_id}_{checkpoint_id}_{timestamp}.json
- 支持按session_id过滤和检索
- 线程安全: 使用threading.Lock保护并发操作

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-07
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4


# ============================================================================
# CheckpointData 简化版本 (避免循环导入)
# ============================================================================


class CheckpointRecord:
    """
    Checkpoint记录 (简化版本)

    注意: 不直接导入 state.CheckpointData 避免循环依赖。
    此类仅用于序列化/反序列化，结构兼容 state.CheckpointData。

    Attributes:
        checkpoint_id: 检查点唯一标识
        session_id: 关联的会话ID
        state_snapshot: 状态快照 (序列化的 GraphState)
        timestamp: 创建时间
        node_name: 触发checkpoint的节点名称
        iteration: 迭代次数
        description: 可选描述
    """

    def __init__(
        self,
        checkpoint_id: str,
        session_id: str,
        state_snapshot: Dict[str, Any],
        timestamp: str,
        node_name: str = "",
        iteration: int = 0,
        description: str = "",
    ):
        self.checkpoint_id = checkpoint_id
        self.session_id = session_id
        self.state_snapshot = state_snapshot
        self.timestamp = timestamp
        self.node_name = node_name
        self.iteration = iteration
        self.description = description

    def to_dict(self) -> Dict[str, Any]:
        """序列化为字典"""
        return {
            "checkpoint_id": self.checkpoint_id,
            "session_id": self.session_id,
            "state_snapshot": self.state_snapshot,
            "timestamp": self.timestamp,
            "node_name": self.node_name,
            "iteration": self.iteration,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CheckpointRecord:
        """从字典反序列化"""
        return cls(
            checkpoint_id=data["checkpoint_id"],
            session_id=data["session_id"],
            state_snapshot=data.get("state_snapshot", {}),
            timestamp=data["timestamp"],
            node_name=data.get("node_name", ""),
            iteration=data.get("iteration", 0),
            description=data.get("description", ""),
        )


# ============================================================================
# CheckpointStore: 文件系统存储
# ============================================================================


class CheckpointStore:
    """
    文件系统级Checkpoint持久化存储

    存储策略:
    - 每个checkpoint一个JSON文件
    - 文件名: {session_id}_{checkpoint_id}_{timestamp_epoch}.json
    - 目录结构: storage_dir/{session_id}/

    线程安全:
    - 使用 threading.Lock 保护并发写入
    - 读操作不加锁 (文件系统原子性保证)
    """

    def __init__(self, storage_dir: str = ".checkpoints") -> None:
        """
        初始化存储目录

        Args:
            storage_dir: 存储根目录路径
        """
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)

        # 线程锁 (保护写操作)
        self._lock = threading.Lock()

        # 索引缓存 (session_id → checkpoint_ids)
        self._index_cache: Dict[str, List[str]] = {}
        self._cache_lock = threading.Lock()

    def save(self, checkpoint: CheckpointRecord) -> str:
        """
        保存checkpoint到文件系统

        Args:
            checkpoint: CheckpointRecord 对象

        Returns:
            checkpoint_id
        """
        with self._lock:
            # 创建会话目录
            session_dir = self.storage_dir / checkpoint.session_id
            session_dir.mkdir(parents=True, exist_ok=True)

            # 生成文件名
            timestamp_epoch = int(datetime.fromisoformat(checkpoint.timestamp).timestamp())
            filename = f"{checkpoint.session_id}_{checkpoint.checkpoint_id}_{timestamp_epoch}.json"
            filepath = session_dir / filename

            # 序列化并写入
            data = checkpoint.to_dict()
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

            # 更新索引缓存
            with self._cache_lock:
                if checkpoint.session_id not in self._index_cache:
                    self._index_cache[checkpoint.session_id] = []
                self._index_cache[checkpoint.session_id].append(checkpoint.checkpoint_id)

            return checkpoint.checkpoint_id

    def load(
        self, checkpoint_id: str, session_id: Optional[str] = None
    ) -> Optional[CheckpointRecord]:
        """
        加载指定的checkpoint

        Args:
            checkpoint_id: Checkpoint唯一标识
            session_id: 可选，会话ID (用于加速查找)

        Returns:
            CheckpointRecord 对象，未找到返回 None
        """
        # 如果指定了session_id，直接搜索该目录
        if session_id:
            session_dir = self.storage_dir / session_id
            if session_dir.exists():
                for filepath in session_dir.glob(f"{session_id}_{checkpoint_id}_*.json"):
                    return self._load_from_file(filepath)

        # 否则遍历所有会话目录
        for session_dir in self.storage_dir.iterdir():
            if not session_dir.is_dir():
                continue

            for filepath in session_dir.glob(f"*_{checkpoint_id}_*.json"):
                return self._load_from_file(filepath)

        return None

    def load_latest(self, session_id: Optional[str] = None) -> Optional[CheckpointRecord]:
        """
        加载最新的checkpoint

        Args:
            session_id: 可选，会话ID (用于过滤)

        Returns:
            最新的 CheckpointRecord，未找到返回 None
        """
        all_checkpoints = self.list_checkpoints(session_id=session_id)

        if not all_checkpoints:
            return None

        # 按时间戳排序，返回最新的
        latest = max(all_checkpoints, key=lambda cp: datetime.fromisoformat(cp.timestamp))

        return latest

    def list_checkpoints(self, session_id: Optional[str] = None) -> List[CheckpointRecord]:
        """
        列出所有checkpoint

        Args:
            session_id: 可选，会话ID (用于过滤)

        Returns:
            CheckpointRecord 列表，按时间戳倒序排列
        """
        checkpoints = []

        # 确定搜索目录
        if session_id:
            search_dirs = [self.storage_dir / session_id]
        else:
            search_dirs = [d for d in self.storage_dir.iterdir() if d.is_dir()]

        # 遍历所有JSON文件
        for session_dir in search_dirs:
            if not session_dir.exists():
                continue

            for filepath in session_dir.glob("*.json"):
                checkpoint = self._load_from_file(filepath)
                if checkpoint:
                    checkpoints.append(checkpoint)

        # 按时间戳倒序排序
        checkpoints.sort(key=lambda cp: datetime.fromisoformat(cp.timestamp), reverse=True)

        return checkpoints

    def delete(self, checkpoint_id: str, session_id: Optional[str] = None) -> bool:
        """
        删除指定checkpoint

        Args:
            checkpoint_id: Checkpoint唯一标识
            session_id: 可选，会话ID (用于加速查找)

        Returns:
            删除成功返回 True，未找到返回 False
        """
        with self._lock:
            # 如果指定了session_id，直接搜索该目录
            if session_id:
                session_dir = self.storage_dir / session_id
                if session_dir.exists():
                    for filepath in session_dir.glob(f"{session_id}_{checkpoint_id}_*.json"):
                        filepath.unlink()
                        self._remove_from_cache(session_id, checkpoint_id)
                        return True

            # 否则遍历所有会话目录
            for session_dir in self.storage_dir.iterdir():
                if not session_dir.is_dir():
                    continue

                for filepath in session_dir.glob(f"*_{checkpoint_id}_*.json"):
                    filepath.unlink()
                    self._remove_from_cache(session_dir.name, checkpoint_id)
                    return True

        return False

    def cleanup(self, max_age_hours: int = 24) -> int:
        """
        清理过期checkpoint

        Args:
            max_age_hours: 最大保留时间 (小时)

        Returns:
            清理的checkpoint数量
        """
        cutoff_time = datetime.now() - timedelta(hours=max_age_hours)
        deleted_count = 0

        with self._lock:
            for session_dir in self.storage_dir.iterdir():
                if not session_dir.is_dir():
                    continue

                for filepath in session_dir.glob("*.json"):
                    checkpoint = self._load_from_file(filepath)
                    if checkpoint:
                        checkpoint_time = datetime.fromisoformat(checkpoint.timestamp)
                        if checkpoint_time < cutoff_time:
                            filepath.unlink()
                            self._remove_from_cache(checkpoint.session_id, checkpoint.checkpoint_id)
                            deleted_count += 1

        return deleted_count

    def _load_from_file(self, filepath: Path) -> Optional[CheckpointRecord]:
        """
        从文件加载checkpoint

        Args:
            filepath: JSON文件路径

        Returns:
            CheckpointRecord 对象，加载失败返回 None
        """
        try:
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            return CheckpointRecord.from_dict(data)
        except (json.JSONDecodeError, KeyError, OSError):
            return None

    def _remove_from_cache(self, session_id: str, checkpoint_id: str) -> None:
        """从索引缓存中移除checkpoint"""
        with self._cache_lock:
            if session_id in self._index_cache:
                self._index_cache[session_id] = [
                    cid for cid in self._index_cache[session_id] if cid != checkpoint_id
                ]


# ============================================================================
# AnalysisSession: 会话管理器
# ============================================================================


class AnalysisSession:
    """
    分析会话管理器 - 跟踪长程分析任务

    职责:
    1. 会话生命周期管理 (start, checkpoint, resume, complete)
    2. 状态快照创建与恢复
    3. 进度跟踪

    状态转换:
    - new → running → completed/failed
    - running → paused (需要人工输入)
    - paused → running (恢复执行)
    """

    def __init__(
        self, session_id: Optional[str] = None, store: Optional[CheckpointStore] = None
    ) -> None:
        """
        创建或恢复分析会话

        Args:
            session_id: 会话ID (None时自动生成)
            store: CheckpointStore 实例 (None时创建默认实例)
        """
        self.session_id = session_id or str(uuid4())
        self.store = store or CheckpointStore()

        # 会话元数据
        self.target_path: str = ""
        self.analysis_type: str = ""
        self.status: str = "new"  # new, running, paused, completed, failed
        self.created_at: datetime = datetime.now()
        self.updated_at: datetime = datetime.now()
        self.checkpoint_count: int = 0
        self.total_nodes: int = 0  # 预期执行的节点总数 (用于进度计算)
        self.completed_nodes: int = 0  # 已完成的节点数

    def start(self, target_path: str, analysis_type: str) -> str:
        """
        开始新分析会话

        Args:
            target_path: 分析目标路径
            analysis_type: 分析类型 (如 "mobile", "binary", "contract")

        Returns:
            会话ID
        """
        self.target_path = target_path
        self.analysis_type = analysis_type
        self.status = "running"
        self.created_at = datetime.now()
        self.updated_at = datetime.now()

        return self.session_id

    def checkpoint(self, state: Dict[str, Any], node_name: str, description: str = "") -> str:
        """
        创建状态检查点

        Args:
            state: 当前状态快照
            node_name: 触发checkpoint的节点名称
            description: 可选描述

        Returns:
            checkpoint_id
        """
        # 更新迭代计数
        iteration = state.get("iteration_count", 0)

        # 创建checkpoint记录
        checkpoint = CheckpointRecord(
            checkpoint_id=str(uuid4()),
            session_id=self.session_id,
            state_snapshot=state,
            timestamp=datetime.now().isoformat(),
            node_name=node_name,
            iteration=iteration,
            description=description,
        )

        # 保存到存储
        checkpoint_id = self.store.save(checkpoint)

        # 更新会话元数据
        self.checkpoint_count += 1
        self.updated_at = datetime.now()

        return checkpoint_id

    def resume(self) -> Optional[Dict[str, Any]]:
        """
        从最新检查点恢复

        Returns:
            状态快照，未找到返回 None
        """
        latest_checkpoint = self.store.load_latest(session_id=self.session_id)

        if not latest_checkpoint:
            return None

        # 更新会话状态
        self.status = "running"
        self.updated_at = datetime.now()

        return latest_checkpoint.state_snapshot

    def complete(self, result: Dict[str, Any]) -> None:
        """
        标记分析完成

        Args:
            result: 最终分析结果
        """
        self.status = "completed"
        self.updated_at = datetime.now()

        # 保存最终状态 (可选)
        self.checkpoint(state=result, node_name="finish", description="分析完成 - 最终状态")

    def fail(self, error: str) -> None:
        """
        标记分析失败

        Args:
            error: 错误信息
        """
        self.status = "failed"
        self.updated_at = datetime.now()

    def pause(self) -> None:
        """暂停分析 (等待人工输入)"""
        self.status = "paused"
        self.updated_at = datetime.now()

    @property
    def is_resumable(self) -> bool:
        """是否可恢复"""
        return self.checkpoint_count > 0 and self.status in ["paused", "running"]

    @property
    def progress(self) -> float:
        """
        当前进度 (0.0-1.0)

        基于 checkpoint_count 估算进度。
        实际进度应从状态中的 iteration_count 计算。
        """
        if self.total_nodes == 0:
            # 如果未设置总节点数，基于checkpoint数估算
            # 假设平均10个checkpoint完成分析
            return min(self.checkpoint_count / 10.0, 1.0)

        return min(self.completed_nodes / self.total_nodes, 1.0)

    def get_checkpoints(self) -> List[CheckpointRecord]:
        """获取该会话的所有checkpoint"""
        return self.store.list_checkpoints(session_id=self.session_id)

    def cleanup_old_checkpoints(self, keep_last_n: int = 5) -> None:
        """
        清理旧checkpoint，仅保留最近的N个

        Args:
            keep_last_n: 保留的checkpoint数量
        """
        checkpoints = self.get_checkpoints()

        if len(checkpoints) <= keep_last_n:
            return

        # 删除旧的checkpoint
        to_delete = checkpoints[keep_last_n:]
        for checkpoint in to_delete:
            self.store.delete(checkpoint.checkpoint_id, session_id=self.session_id)


# ============================================================================
# 工具函数
# ============================================================================


def create_checkpoint_from_state(
    state: Dict[str, Any], node_name: str = "", description: str = ""
) -> CheckpointRecord:
    """
    从 GraphState 创建 CheckpointRecord

    这是一个便捷函数，兼容 state.create_checkpoint() 的输出。

    Args:
        state: GraphState 字典
        node_name: 触发checkpoint的节点名称
        description: 检查点描述

    Returns:
        CheckpointRecord 对象
    """
    session_id = state.get("session_id", str(uuid4()))
    iteration = state.get("iteration_count", 0)

    return CheckpointRecord(
        checkpoint_id=str(uuid4()),
        session_id=session_id,
        state_snapshot=state,
        timestamp=datetime.now().isoformat(),
        node_name=node_name,
        iteration=iteration,
        description=description,
    )


# ============================================================================
# 导出
# ============================================================================

__all__ = [
    "CheckpointRecord",
    "CheckpointStore",
    "AnalysisSession",
    "create_checkpoint_from_state",
]
