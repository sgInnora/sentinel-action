"""
分析结果持久化模块
-------------

实现分析结果的持久化存储和检索功能。
"""

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class ResultStore:
    """分析结果存储管理器"""

    def __init__(self, base_dir: str, db_file: Optional[str] = None) -> None:
        """
        初始化存储管理器

        Args:
            base_dir: 结果存储基础目录
            db_file: 数据库文件路径（可选，默认为base_dir/results.db）
        """
        self.base_dir = os.path.abspath(base_dir)
        self.results_dir = os.path.join(self.base_dir, "results")
        self.db_file = db_file or os.path.join(self.base_dir, "results.db")

        # 确保目录存在
        os.makedirs(self.results_dir, exist_ok=True)

        # 初始化数据库
        self._init_database()

    def _init_database(self) -> None:
        """初始化SQLite数据库"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 创建结果表
            cursor.execute(
                """
            CREATE TABLE IF NOT EXISTS results (
                id TEXT PRIMARY KEY,
                binary_hash TEXT,
                analysis_type TEXT,
                model TEXT,
                created_at TEXT,
                file_path TEXT,
                metadata TEXT
            )
            """
            )

            # 创建标签表
            cursor.execute(
                """
            CREATE TABLE IF NOT EXISTS tags (
                result_id TEXT,
                tag TEXT,
                FOREIGN KEY (result_id) REFERENCES results(id),
                PRIMARY KEY (result_id, tag)
            )
            """
            )

            # 创建索引
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_binary_hash ON results (binary_hash)")
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_analysis_type ON results (analysis_type)"
            )
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_created_at ON results (created_at)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tags ON tags (tag)")

            conn.commit()
            conn.close()

            logger.debug(f"已初始化结果数据库: {self.db_file}")

        except sqlite3.Error as e:
            logger.error(f"初始化数据库失败: {e}")
            raise

    def store_result(
        self,
        result: Dict[str, Any],
        analysis_type: str,
        binary_hash: str,
        model: str,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        存储分析结果

        Args:
            result: 分析结果
            analysis_type: 分析类型
            binary_hash: 二进制文件哈希
            model: 使用的模型
            tags: 结果标签
            metadata: 附加元数据

        Returns:
            结果ID
        """
        # 生成结果ID
        timestamp = int(time.time() * 1000)
        result_id = f"{analysis_type}_{binary_hash[:8]}_{timestamp}"

        # 准备元数据
        metadata = metadata or {}
        metadata["stored_at"] = datetime.now().isoformat()

        # 确保结果目录存在
        result_dir = os.path.join(self.results_dir, result_id)
        os.makedirs(result_dir, exist_ok=True)

        # 存储JSON结果
        result_file = os.path.join(result_dir, "result.json")
        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

        # 存储元数据
        meta_file = os.path.join(result_dir, "metadata.json")
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)

        # 更新数据库
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 插入结果记录
            cursor.execute(
                """
                INSERT INTO results (id, binary_hash, analysis_type, model, created_at, file_path, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result_id,
                    binary_hash,
                    analysis_type,
                    model,
                    datetime.now().isoformat(),
                    result_file,
                    json.dumps(metadata),
                ),
            )

            # 插入标签
            if tags:
                for tag in tags:
                    cursor.execute(
                        "INSERT OR IGNORE INTO tags (result_id, tag) VALUES (?, ?)",
                        (result_id, tag),
                    )

            conn.commit()
            conn.close()

            logger.info(f"已存储分析结果: {result_id}")

            return result_id

        except sqlite3.Error as e:
            logger.error(f"存储结果到数据库失败: {e}")
            raise

    def get_result(self, result_id: str) -> Optional[Dict[str, Any]]:
        """
        获取分析结果

        Args:
            result_id: 结果ID

        Returns:
            分析结果（如果存在）
        """
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 查询结果记录
            cursor.execute("SELECT file_path FROM results WHERE id = ?", (result_id,))

            row = cursor.fetchone()
            conn.close()

            if not row:
                logger.warning(f"未找到结果: {result_id}")
                return None

            file_path = row[0]

            # 读取结果文件
            if not os.path.exists(file_path):
                logger.warning(f"结果文件不存在: {file_path}")
                return None

            with open(file_path, encoding="utf-8") as f:
                result = json.load(f)

            # 获取元数据
            meta_file = os.path.join(os.path.dirname(file_path), "metadata.json")
            if os.path.exists(meta_file):
                with open(meta_file, encoding="utf-8") as f:
                    metadata = json.load(f)
                result["__metadata"] = metadata

            return result

        except sqlite3.Error as e:
            logger.error(f"从数据库获取结果失败: {e}")
            return None
        except (OSError, json.JSONDecodeError) as e:
            logger.error(f"解析结果文件失败: {e}")
            return None

    def search_results(
        self,
        binary_hash: Optional[str] = None,
        analysis_type: Optional[str] = None,
        model: Optional[str] = None,
        tags: Optional[List[str]] = None,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        搜索分析结果

        Args:
            binary_hash: 二进制文件哈希
            analysis_type: 分析类型
            model: 使用的模型
            tags: 结果标签
            since: 最早时间
            limit: 最大结果数

        Returns:
            结果列表
        """
        try:
            conn = sqlite3.connect(self.db_file)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # 构建查询条件
            conditions = []
            params = []

            if binary_hash:
                conditions.append("binary_hash = ?")
                params.append(binary_hash)

            if analysis_type:
                conditions.append("analysis_type = ?")
                params.append(analysis_type)

            if model:
                conditions.append("model = ?")
                params.append(model)

            if since:
                conditions.append("created_at >= ?")
                params.append(since.isoformat())

            if tags:
                tag_placeholders = ",".join(["?" for _ in tags])
                conditions.append(
                    f"id IN (SELECT result_id FROM tags WHERE tag IN ({tag_placeholders}))"
                )
                params.extend(tags)

            # 构建查询语句
            query = "SELECT * FROM results"

            if conditions:
                query += " WHERE " + " AND ".join(conditions)

            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)

            # 执行查询
            cursor.execute(query, params)

            results = []
            for row in cursor.fetchall():
                # 获取标签
                cursor.execute("SELECT tag FROM tags WHERE result_id = ?", (row["id"],))
                tags = [tag[0] for tag in cursor.fetchall()]

                # 构建结果摘要
                result = dict(row)
                try:
                    result["metadata"] = json.loads(result["metadata"])
                except Exception:
                    result["metadata"] = {}

                result["tags"] = tags
                results.append(result)

            conn.close()

            return results

        except sqlite3.Error as e:
            logger.error(f"搜索结果失败: {e}")
            return []

    def get_latest_result(
        self, binary_hash: str, analysis_type: str, max_age: Optional[timedelta] = None
    ) -> Optional[Dict[str, Any]]:
        """
        获取最新的分析结果

        Args:
            binary_hash: 二进制文件哈希
            analysis_type: 分析类型
            max_age: 最大结果年龄

        Returns:
            最新结果（如果存在）
        """
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 构建查询条件
            conditions = ["binary_hash = ?", "analysis_type = ?"]
            params = [binary_hash, analysis_type]

            if max_age:
                since = datetime.now() - max_age
                conditions.append("created_at >= ?")
                params.append(since.isoformat())

            # 查询最新的结果
            query = f"SELECT id FROM results WHERE {' AND '.join(conditions)} ORDER BY created_at DESC LIMIT 1"

            cursor.execute(query, params)

            row = cursor.fetchone()
            conn.close()

            if not row:
                return None

            # 获取完整结果
            return self.get_result(row[0])

        except sqlite3.Error as e:
            logger.error(f"获取最新结果失败: {e}")
            return None

    def add_tags(self, result_id: str, tags: List[str]) -> bool:
        """
        添加结果标签

        Args:
            result_id: 结果ID
            tags: 标签列表

        Returns:
            操作是否成功
        """
        if not tags:
            return True

        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 检查结果是否存在
            cursor.execute("SELECT id FROM results WHERE id = ?", (result_id,))

            if not cursor.fetchone():
                logger.warning(f"未找到结果: {result_id}")
                conn.close()
                return False

            # 添加标签
            for tag in tags:
                cursor.execute(
                    "INSERT OR IGNORE INTO tags (result_id, tag) VALUES (?, ?)", (result_id, tag)
                )

            conn.commit()
            conn.close()

            return True

        except sqlite3.Error as e:
            logger.error(f"添加标签失败: {e}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息字典
        """
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            stats = {}

            # 总结果数
            cursor.execute("SELECT COUNT(*) FROM results")
            stats["total_results"] = cursor.fetchone()[0]

            # 按分析类型统计
            cursor.execute("SELECT analysis_type, COUNT(*) FROM results GROUP BY analysis_type")
            stats["results_by_type"] = {row[0]: row[1] for row in cursor.fetchall()}

            # 按模型统计
            cursor.execute("SELECT model, COUNT(*) FROM results GROUP BY model")
            stats["results_by_model"] = {row[0]: row[1] for row in cursor.fetchall()}

            # 按标签统计
            cursor.execute("SELECT tag, COUNT(*) FROM tags GROUP BY tag")
            stats["results_by_tag"] = {row[0]: row[1] for row in cursor.fetchall()}

            # 存储空间使用
            stats["storage_size"] = self._get_directory_size(self.results_dir)

            conn.close()

            return stats

        except sqlite3.Error as e:
            logger.error(f"获取统计信息失败: {e}")
            return {"error": str(e)}

    def delete_result(self, result_id: str) -> bool:
        """
        删除分析结果

        Args:
            result_id: 结果ID

        Returns:
            操作是否成功
        """
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 获取文件路径
            cursor.execute("SELECT file_path FROM results WHERE id = ?", (result_id,))

            row = cursor.fetchone()

            if not row:
                logger.warning(f"未找到结果: {result_id}")
                conn.close()
                return False

            file_path = row[0]
            result_dir = os.path.dirname(file_path)

            # 删除标签
            cursor.execute("DELETE FROM tags WHERE result_id = ?", (result_id,))

            # 删除结果记录
            cursor.execute("DELETE FROM results WHERE id = ?", (result_id,))

            conn.commit()
            conn.close()

            # 删除结果文件
            if os.path.exists(result_dir):
                shutil.rmtree(result_dir)

            logger.info(f"已删除结果: {result_id}")

            return True

        except sqlite3.Error as e:
            logger.error(f"删除结果记录失败: {e}")
            return False
        except OSError as e:
            logger.error(f"删除结果文件失败: {e}")
            return False

    def purge_old_results(self, retention_days: int = 90) -> int:
        """
        清理旧结果

        Args:
            retention_days: 保留天数

        Returns:
            清理的结果数量
        """
        try:
            cutoff_date = datetime.now() - timedelta(days=retention_days)

            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()

            # 查询要删除的结果
            cursor.execute(
                "SELECT id FROM results WHERE created_at < ?", (cutoff_date.isoformat(),)
            )

            results_to_delete = [row[0] for row in cursor.fetchall()]

            # 删除每个结果
            deleted_count = 0
            for result_id in results_to_delete:
                if self.delete_result(result_id):
                    deleted_count += 1

            logger.info(f"已清理 {deleted_count} 个旧结果")

            return deleted_count

        except sqlite3.Error as e:
            logger.error(f"清理旧结果失败: {e}")
            return 0

    def _get_directory_size(self, path: str) -> int:
        """
        获取目录大小（字节）

        Args:
            path: 目录路径

        Returns:
            目录大小（字节）
        """
        total_size = 0
        for dirpath, _, filenames in os.walk(path):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                if os.path.exists(fp):
                    total_size += os.path.getsize(fp)
        return total_size


def compute_binary_hash(binary_path: str) -> str:
    """
    计算二进制文件哈希

    Args:
        binary_path: 二进制文件路径

    Returns:
        文件哈希
    """
    try:
        hasher = hashlib.sha256()
        with open(binary_path, "rb") as f:
            # 读取前1MB和后1MB
            start_chunk = f.read(1024 * 1024)
            hasher.update(start_chunk)

            # 获取文件大小
            f.seek(0, 2)
            file_size = f.tell()

            # 如果文件大于2MB，再读取末尾
            if file_size > 2 * 1024 * 1024:
                f.seek(-1024 * 1024, 2)
                end_chunk = f.read(1024 * 1024)
                hasher.update(end_chunk)

        # 加入文件大小作为因子
        hasher.update(str(file_size).encode())

        return hasher.hexdigest()
    except OSError as e:
        logger.error(f"计算文件哈希失败: {e}")

        # 如果无法读取文件，返回路径的哈希
        path_hasher = hashlib.sha256()
        path_hasher.update(binary_path.encode())
        return f"path_{path_hasher.hexdigest()}"
