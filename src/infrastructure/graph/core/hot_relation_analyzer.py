"""
热点关系分析器模块

提供热点关系分析和索引优化功能，通过监控查询模式，
识别频繁访问的关系类型和实体对，并为其建立优化索引。
"""

import logging
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class HotRelationAnalyzer:
    """
    热点关系分析器

    通过监控关系查询模式，识别热点关系和实体，提供索引优化建议。
    """

    def __init__(
        self,
        index_optimizer: Optional[Any] = None,
        scan_interval: int = 300,  # 5分钟
        hot_threshold: int = 10,
        enable_auto_indexing: bool = True,
        max_hot_relations: int = 100,
    ):
        """
        初始化热点关系分析器

        Args:
            index_optimizer: 索引优化器
            scan_interval: 扫描间隔（秒）
            hot_threshold: 热点阈值
            enable_auto_indexing: 是否启用自动索引
            max_hot_relations: 最大热点关系数
        """
        self.index_optimizer = index_optimizer
        self.scan_interval = scan_interval
        self.hot_threshold = hot_threshold
        self.enable_auto_indexing = enable_auto_indexing
        self.max_hot_relations = max_hot_relations

        # 计数器
        self.relation_type_counter = Counter()  # 关系类型计数
        self.entity_counter = Counter()  # 实体计数
        self.entity_pair_counter = Counter()  # 实体对计数

        # 热点集合
        self.hot_relation_types = set()  # 热点关系类型
        self.hot_entities = set()  # 热点实体
        self.hot_entity_pairs = set()  # 热点实体对

        # 时间窗口
        self.window_start_time = time.time()
        self.previous_counters = []  # 存储历史计数器

        # 停止标志和锁
        self.stop_flag = False
        self.lock = threading.RLock()

        # 自动索引统计
        self.auto_indexed_relations = 0
        self.auto_index_triggers = 0

        # 启动分析线程
        if enable_auto_indexing:
            self._start_analyzer_thread()

        logger.info(f"初始化热点关系分析器: 扫描间隔={scan_interval}秒, 热点阈值={hot_threshold}")

    def track_relation_query(
        self,
        relation_type: Optional[str] = None,
        source_id: Optional[str] = None,
        target_id: Optional[str] = None,
    ) -> None:
        """
        跟踪关系查询

        记录关系查询模式，用于热点识别。

        Args:
            relation_type: 关系类型
            source_id: 源实体ID
            target_id: 目标实体ID
        """
        with self.lock:
            # 跟踪关系类型
            if relation_type:
                self.relation_type_counter[relation_type] += 1

                # 检查是否达到热点阈值
                if (
                    self.relation_type_counter[relation_type] > self.hot_threshold
                    and relation_type not in self.hot_relation_types
                    and len(self.hot_relation_types) < self.max_hot_relations
                ):
                    self.hot_relation_types.add(relation_type)
                    logger.info(
                        f"关系类型 '{relation_type}' 已成为热点关系类型 (访问次数: {self.relation_type_counter[relation_type]})"
                    )

            # 跟踪实体
            if source_id:
                self.entity_counter[source_id] += 1

                # 检查是否达到热点阈值
                if (
                    self.entity_counter[source_id] > self.hot_threshold
                    and source_id not in self.hot_entities
                    and len(self.hot_entities) < self.max_hot_relations
                ):
                    self.hot_entities.add(source_id)
                    logger.debug(
                        f"实体 '{source_id}' 已成为热点实体 (访问次数: {self.entity_counter[source_id]})"
                    )

            if target_id:
                self.entity_counter[target_id] += 1

                # 检查是否达到热点阈值
                if (
                    self.entity_counter[target_id] > self.hot_threshold
                    and target_id not in self.hot_entities
                    and len(self.hot_entities) < self.max_hot_relations
                ):
                    self.hot_entities.add(target_id)
                    logger.debug(
                        f"实体 '{target_id}' 已成为热点实体 (访问次数: {self.entity_counter[target_id]})"
                    )

            # 跟踪实体对
            if source_id and target_id:
                entity_pair = f"{source_id}:{target_id}"
                self.entity_pair_counter[entity_pair] += 1

                # 检查是否达到热点阈值
                if (
                    self.entity_pair_counter[entity_pair] > self.hot_threshold
                    and entity_pair not in self.hot_entity_pairs
                    and len(self.hot_entity_pairs) < self.max_hot_relations
                ):
                    self.hot_entity_pairs.add(entity_pair)
                    logger.debug(
                        f"实体对 '{entity_pair}' 已成为热点实体对 (访问次数: {self.entity_pair_counter[entity_pair]})"
                    )

    def reset_counters(self) -> Dict[str, Counter]:
        """
        重置计数器并保存历史值

        Returns:
            历史计数器字典
        """
        with self.lock:
            # 创建历史记录
            history = {
                "timestamp": time.time(),
                "relation_type_counter": self.relation_type_counter.copy(),
                "entity_counter": self.entity_counter.copy(),
                "entity_pair_counter": self.entity_pair_counter.copy(),
                "hot_relation_types": self.hot_relation_types.copy(),
                "hot_entities": self.hot_entities.copy(),
                "hot_entity_pairs": self.hot_entity_pairs.copy(),
                "window_duration": time.time() - self.window_start_time,
            }

            # 添加到历史记录
            self.previous_counters.append(history)

            # 限制历史记录大小
            if len(self.previous_counters) > 24:  # 保留24小时的历史记录
                self.previous_counters.pop(0)

            # 重置计数器
            self.relation_type_counter = Counter()
            self.entity_counter = Counter()
            self.entity_pair_counter = Counter()

            # 重置时间窗口
            self.window_start_time = time.time()

            return history

    def analyze_hot_relations(self) -> Dict[str, Any]:
        """
        分析热点关系

        分析当前热点关系模式并生成优化建议。

        Returns:
            分析结果
        """
        with self.lock:
            # 获取热点关系统计
            hot_types_count = len(self.hot_relation_types)
            hot_entities_count = len(self.hot_entities)
            hot_pairs_count = len(self.hot_entity_pairs)

            # 获取TOP-N热点项
            top_relation_types = self.relation_type_counter.most_common(10)
            top_entities = self.entity_counter.most_common(10)
            top_entity_pairs = self.entity_pair_counter.most_common(10)

            # 生成对索引优化的建议
            optimization_suggestions = []

            # 关系类型建议
            for rel_type, count in top_relation_types:
                if count > self.hot_threshold * 2:  # 更严格的阈值
                    optimization_suggestions.append(
                        {
                            "type": "relation_type_index",
                            "value": rel_type,
                            "count": count,
                            "priority": "high" if count > self.hot_threshold * 5 else "medium",
                        }
                    )

            # 实体建议
            for entity_id, count in top_entities:
                if count > self.hot_threshold * 3:  # 更严格的阈值
                    optimization_suggestions.append(
                        {
                            "type": "entity_index",
                            "value": entity_id,
                            "count": count,
                            "priority": "high" if count > self.hot_threshold * 6 else "medium",
                        }
                    )

            # 实体对建议
            for entity_pair, count in top_entity_pairs:
                if count > self.hot_threshold:
                    source_id, target_id = entity_pair.split(":")
                    optimization_suggestions.append(
                        {
                            "type": "entity_pair_index",
                            "value": entity_pair,
                            "source_id": source_id,
                            "target_id": target_id,
                            "count": count,
                            "priority": "medium",
                        }
                    )

            # 生成分析结果
            analysis = {
                "timestamp": time.time(),
                "window_duration": time.time() - self.window_start_time,
                "hot_relation_types_count": hot_types_count,
                "hot_entities_count": hot_entities_count,
                "hot_entity_pairs_count": hot_pairs_count,
                "top_relation_types": [{"type": t, "count": c} for t, c in top_relation_types],
                "top_entities": [{"id": e, "count": c} for e, c in top_entities],
                "top_entity_pairs": [{"pair": p, "count": c} for p, c in top_entity_pairs],
                "optimization_suggestions": optimization_suggestions,
            }

            # 添加自动索引统计
            if self.enable_auto_indexing:
                analysis["auto_indexing"] = {
                    "indexed_relations": self.auto_indexed_relations,
                    "index_triggers": self.auto_index_triggers,
                }

            return analysis

    def _start_analyzer_thread(self) -> None:
        """启动分析线程"""

        def analyzer_worker() -> None:
            """分析工作线程"""
            while not self.stop_flag:
                try:
                    # 睡眠一段时间
                    time.sleep(self.scan_interval)

                    # 如果停止标志已设置，退出
                    if self.stop_flag:
                        break

                    # 分析热点关系
                    analysis = self.analyze_hot_relations()

                    # 应用自动索引优化
                    if self.enable_auto_indexing and self.index_optimizer:
                        self._apply_auto_indexing(analysis)

                    # 重置计数器
                    self.reset_counters()

                except Exception as e:
                    logger.error(f"热点关系分析线程异常: {e}")

        # 启动线程
        threading.Thread(target=analyzer_worker, daemon=True).start()
        logger.info("已启动热点关系分析线程")

    def _apply_auto_indexing(self, analysis: Dict[str, Any]) -> None:
        """
        应用自动索引优化

        根据分析结果自动构建索引。高效索引热点数据，优化查询性能。
        增强版实现提供更好的错误处理、已索引检测、性能指标和日志。

        Args:
            analysis: 分析结果，包含优化建议和统计信息
        """
        start_time = time.time()
        indexed_count = 0
        relation_count = 0
        skipped_count = 0
        failed_count = 0
        indexed_types = set()

        try:
            # 获取优化建议
            suggestions = analysis.get("optimization_suggestions", [])

            if not suggestions:
                logger.debug("无可用的优化建议，跳过自动索引")
                return

            # 按优先级分组建议
            high_priority = [s for s in suggestions if s.get("priority") == "high"]
            medium_priority = [s for s in suggestions if s.get("priority") == "medium"]

            # 优先级计数统计
            priority_counts = {
                "high": len(high_priority),
                "medium": len(medium_priority),
                "total": len(suggestions),
            }

            # 更新触发计数
            with self.lock:
                self.auto_index_triggers += 1

            logger.info(
                f"触发自动索引 #{self.auto_index_triggers}: {priority_counts['high']} 高优先级, "
                f"{priority_counts['medium']} 中优先级, 共 {priority_counts['total']} 条建议"
            )

            # 先处理高优先级建议
            for suggestion in high_priority:
                try:
                    suggestion_type = suggestion.get("type")
                    value = suggestion.get("value")
                    count = suggestion.get("count", 0)

                    # 验证必要字段
                    if not suggestion_type or not value:
                        logger.warning(f"跳过无效建议: 缺少必要字段 - {suggestion}")
                        failed_count += 1
                        continue

                    # 检查已存在索引，避免重复工作
                    if self._is_already_indexed(suggestion_type, value):
                        logger.debug(f"已存在索引: {suggestion_type}={value}, 跳过")
                        skipped_count += 1
                        continue

                    # 建立适当的索引
                    if suggestion_type == "relation_type_index" and self.index_optimizer:
                        indexed, relations = self._apply_relation_type_indexing(value, count)
                        indexed_count += 1 if indexed else 0
                        relation_count += relations
                        if indexed:
                            indexed_types.add(f"relation_type:{value}")

                    elif suggestion_type == "entity_index" and self.index_optimizer:
                        indexed, relations = self._apply_entity_indexing(value, count)
                        indexed_count += 1 if indexed else 0
                        relation_count += relations
                        if indexed:
                            indexed_types.add(f"entity:{value}")

                    elif suggestion_type == "entity_pair_index" and self.index_optimizer:
                        source_id = suggestion.get("source_id")
                        target_id = suggestion.get("target_id")
                        if not source_id or not target_id:
                            logger.warning(f"跳过实体对索引: 缺少源或目标ID - {suggestion}")
                            failed_count += 1
                            continue

                        indexed, relations = self._apply_entity_pair_indexing(
                            source_id, target_id, count
                        )
                        indexed_count += 1 if indexed else 0
                        relation_count += relations
                        if indexed:
                            indexed_types.add(f"entity_pair:{source_id}:{target_id}")
                    else:
                        logger.debug(f"未知的建议类型: {suggestion_type}")
                        failed_count += 1
                except Exception as e:
                    logger.warning(f"处理高优先级建议时出错: {e!s}", exc_info=True)
                    failed_count += 1
                    continue

            # 处理中优先级建议（如果配置了处理中优先级，并且资源允许）
            if hasattr(self, "process_medium_priority") and self.process_medium_priority:
                # 资源使用指标检查（可按需扩展）
                current_memory_usage = self._get_current_memory_usage()
                max_allowed_memory = self._get_max_allowed_memory()

                if current_memory_usage < max_allowed_memory * 0.85:  # 留有15%的余量
                    medium_process_limit = min(5, len(medium_priority))  # 默认最多处理5个
                    logger.debug(f"处理 {medium_process_limit} 个中优先级建议")

                    for suggestion in medium_priority[:medium_process_limit]:
                        try:
                            suggestion_type = suggestion.get("type")
                            value = suggestion.get("value")
                            count = suggestion.get("count", 0)

                            # 验证必要字段
                            if not suggestion_type or not value:
                                continue

                            # 检查已存在索引，避免重复工作
                            if self._is_already_indexed(suggestion_type, value):
                                skipped_count += 1
                                continue

                            # 建立适当的索引
                            if suggestion_type == "relation_type_index" and self.index_optimizer:
                                indexed, relations = self._apply_relation_type_indexing(
                                    value, count
                                )
                                indexed_count += 1 if indexed else 0
                                relation_count += relations
                                if indexed:
                                    indexed_types.add(f"relation_type:{value}")
                            elif suggestion_type == "entity_index" and self.index_optimizer:
                                indexed, relations = self._apply_entity_indexing(value, count)
                                indexed_count += 1 if indexed else 0
                                relation_count += relations
                                if indexed:
                                    indexed_types.add(f"entity:{value}")
                        except Exception as e:
                            logger.warning(f"处理中优先级建议时出错: {e!s}", exc_info=True)
                            failed_count += 1
                            continue
                else:
                    logger.info(
                        f"资源使用率较高 ({current_memory_usage / max_allowed_memory:.1%})，跳过中优先级建议处理"
                    )

            # 记录索引完成情况
            duration = time.time() - start_time
            logger.info(
                f"自动索引完成: {indexed_count} 个索引构建, {skipped_count} 个已存在跳过, "
                f"{failed_count} 个失败, {relation_count} 个关系处理, 耗时: {duration:.3f}秒"
            )

            # 记录索引详情
            if indexed_types:
                logger.debug(f"已构建的索引类型: {', '.join(indexed_types)}")

            # 定期执行缓存整理优化（每5次自动索引后）
            if self.auto_index_triggers % 5 == 0 and hasattr(
                self.index_optimizer.cache, "optimize"
            ):
                logger.info("执行定期缓存整理优化")
                optimize_start = time.time()
                self.index_optimizer.cache.optimize()
                logger.info(f"缓存整理优化完成，耗时: {time.time() - optimize_start:.3f}秒")

        except KeyError as e:
            logger.warning(f"自动索引过程中键错误: {e}", exc_info=True)
        except AttributeError as e:
            logger.warning(f"自动索引过程中属性错误: {e}", exc_info=True)
        except Exception as e:
            logger.error(f"应用自动索引时出错: {e}", exc_info=True)

    def _get_current_memory_usage(self) -> float:
        """获取当前内存使用情况（百分比）"""
        try:
            import psutil

            return psutil.virtual_memory().percent / 100.0
        except ImportError:
            # 如果无法导入psutil，返回默认值
            return 0.5  # 假设50%使用率

    def _get_max_allowed_memory(self) -> float:
        """获取允许使用的最大内存百分比"""
        # 可根据配置调整
        return 0.9  # 默认允许使用90%

    def _is_already_indexed(self, suggestion_type: str, value: str) -> bool:
        """
        检查是否已存在索引

        Args:
            suggestion_type: 建议类型
            value: 索引值

        Returns:
            是否已存在索引
        """
        if not self.index_optimizer or not hasattr(self.index_optimizer, "relation_index"):
            return False

        if suggestion_type == "relation_type_index":
            # 检查关系类型索引
            return len(self.index_optimizer.relation_index.type_index.get(value, [])) > 0

        if suggestion_type == "entity_index":
            # 检查实体索引
            return (
                len(self.index_optimizer.relation_index.source_index.get(value, [])) > 0
                or len(self.index_optimizer.relation_index.target_index.get(value, [])) > 0
            )

        return False

    def _apply_relation_type_indexing(self, relation_type: str, count: int) -> Tuple[bool, int]:
        """
        应用关系类型索引优化

        Args:
            relation_type: 关系类型
            count: 访问次数

        Returns:
            (是否成功索引, 处理的关系数)
        """
        logger.info(f"自动构建关系类型索引: {relation_type} (访问次数: {count})")

        if not hasattr(self.index_optimizer, "relation_index"):
            return False, 0

        try:
            # 从缓存中高效提取此类型的关系
            relations = self._extract_relations_by_type(relation_type)

            if not relations:
                logger.debug(f"未找到类型为 {relation_type} 的关系，无法构建索引")
                return False, 0

            # 将关系添加到索引
            relation_count = 0
            for relation in relations:
                self.index_optimizer.update_index(relation)
                relation_count += 1

            # 为此类型预留更高优先级的缓存
            prioritize_key = f"relation:type_query:{relation_type}"
            self.index_optimizer.cache.hot_keys.add(prioritize_key)

            # 更新计数
            with self.lock:
                self.auto_indexed_relations += 1

            logger.info(f"成功为关系类型 {relation_type} 构建索引，处理 {relation_count} 个关系")
            return True, relation_count

        except Exception as e:
            logger.warning(f"构建关系类型索引出错: {e!s}", exc_info=True)
            return False, 0

    def _apply_entity_indexing(self, entity_id: str, count: int) -> Tuple[bool, int]:
        """
        应用实体索引优化

        Args:
            entity_id: 实体ID
            count: 访问次数

        Returns:
            (是否成功索引, 处理的关系数)
        """
        logger.info(f"自动构建实体索引: {entity_id} (访问次数: {count})")

        if not self.index_optimizer:
            return False, 0

        try:
            relation_count = 0

            # 收集与此实体关联的关系并添加到索引
            # 源关系
            source_key = f"relation:source_query:{entity_id}"
            source_relations = self.index_optimizer.cache.get(source_key)
            if source_relations:
                for relation in source_relations:
                    self.index_optimizer.update_index(relation)
                    relation_count += 1

            # 目标关系
            target_key = f"relation:target_query:{entity_id}"
            target_relations = self.index_optimizer.cache.get(target_key)
            if target_relations:
                for relation in target_relations:
                    self.index_optimizer.update_index(relation)
                    relation_count += 1

            # 如果没有找到任何关系，检查其他缓存级别
            if relation_count == 0:
                additional_relations = self._extract_entity_relations(entity_id)
                for relation in additional_relations:
                    self.index_optimizer.update_index(relation)
                    relation_count += 1

            # 只有在找到关系时才继续
            if relation_count > 0:
                # 提升相关键到L1缓存
                if source_relations:
                    self.index_optimizer.cache.put(source_key, source_relations, "l1")
                if target_relations:
                    self.index_optimizer.cache.put(target_key, target_relations, "l1")

                # 添加到热点键集合
                self.index_optimizer.cache.hot_keys.add(source_key)
                self.index_optimizer.cache.hot_keys.add(target_key)

                # 更新计数
                with self.lock:
                    self.auto_indexed_relations += 1

                logger.info(f"成功为实体 {entity_id} 构建索引，处理 {relation_count} 个关系")
                return True, relation_count
            logger.debug(f"未找到与实体 {entity_id} 相关的关系，无法构建索引")
            return False, 0

        except Exception as e:
            logger.warning(f"构建实体索引出错: {e!s}", exc_info=True)
            return False, 0

    def _apply_entity_pair_indexing(
        self, source_id: str, target_id: str, count: int
    ) -> Tuple[bool, int]:
        """
        应用实体对索引优化

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            count: 访问次数

        Returns:
            (是否成功索引, 处理的关系数)
        """
        logger.info(f"自动构建实体对索引: {source_id} -> {target_id} (访问次数: {count})")

        if not self.index_optimizer:
            return False, 0

        try:
            relation_count = 0

            # 收集此实体对的关系并添加到索引
            pair_key = f"relation:source_target_query:{source_id}_{target_id}"
            pair_relations = self.index_optimizer.cache.get(pair_key)

            if not pair_relations:
                # 尝试查找从source到target的所有关系
                source_relations = self.index_optimizer.cache.get(
                    f"relation:source_query:{source_id}"
                )
                if source_relations:
                    pair_relations = [r for r in source_relations if r.target_id == target_id]

                # 如果仍未找到，深度搜索所有缓存层级
                if not pair_relations:
                    pair_relations = self._extract_entity_pair_relations(source_id, target_id)

            # 更新索引并提升缓存优先级
            if pair_relations:
                for relation in pair_relations:
                    self.index_optimizer.update_index(relation)
                    relation_count += 1

                # 将关系缓存到L1层
                self.index_optimizer.cache.put(pair_key, pair_relations, "l1")

                # 添加到热点键集合
                self.index_optimizer.cache.hot_keys.add(pair_key)

                # 更新计数
                with self.lock:
                    self.auto_indexed_relations += 1

                logger.info(
                    f"成功为实体对 {source_id}->{target_id} 构建索引，处理 {relation_count} 个关系"
                )
                return True, relation_count
            logger.debug(f"未找到实体对 {source_id}->{target_id} 的关系，无法构建索引")
            return False, 0

        except Exception as e:
            logger.warning(f"构建实体对索引出错: {e!s}", exc_info=True)
            return False, 0

    def _extract_relations_by_type(self, relation_type: str) -> List[Any]:
        """
        从缓存中提取指定类型的所有关系

        Args:
            relation_type: 关系类型

        Returns:
            关系列表
        """
        relations = []
        cache_key_pattern = f"relation:type_query:{relation_type}"

        # 从所有缓存层查找匹配的关系
        for cache_level in ["l1_cache", "l2_cache", "l3_cache"]:
            if hasattr(self.index_optimizer.cache, cache_level):
                cache = getattr(self.index_optimizer.cache, cache_level)
                for key, entry in cache.items():
                    if key.startswith(cache_key_pattern):
                        if isinstance(entry.data, list):
                            relations.extend(entry.data)

        # 去重
        seen = set()
        unique_relations = []
        for relation in relations:
            if hasattr(relation, "id"):
                relation_id = relation.id
                if relation_id not in seen:
                    seen.add(relation_id)
                    unique_relations.append(relation)

        return unique_relations

    def _extract_entity_relations(self, entity_id: str) -> List[Any]:
        """
        全面提取与实体相关的所有关系

        Args:
            entity_id: 实体ID

        Returns:
            关系列表
        """
        relations = []
        # 源关系模式
        source_pattern = "relation:source"
        # 目标关系模式
        target_pattern = "relation:target"

        # 从所有缓存层查找
        for cache_level in ["l1_cache", "l2_cache", "l3_cache"]:
            if hasattr(self.index_optimizer.cache, cache_level):
                cache = getattr(self.index_optimizer.cache, cache_level)

                # 检查所有键
                for key, entry in cache.items():
                    # 检查源关系
                    if source_pattern in key and isinstance(entry.data, list):
                        for relation in entry.data:
                            if hasattr(relation, "source_id") and relation.source_id == entity_id:
                                relations.append(relation)

                    # 检查目标关系
                    if target_pattern in key and isinstance(entry.data, list):
                        for relation in entry.data:
                            if hasattr(relation, "target_id") and relation.target_id == entity_id:
                                relations.append(relation)

        # 去重
        seen = set()
        unique_relations = []
        for relation in relations:
            if hasattr(relation, "id"):
                relation_id = relation.id
                if relation_id not in seen:
                    seen.add(relation_id)
                    unique_relations.append(relation)

        return unique_relations

    def _extract_entity_pair_relations(self, source_id: str, target_id: str) -> List[Any]:
        """
        全面提取特定实体对之间的所有关系

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID

        Returns:
            关系列表
        """
        all_relations = self._extract_entity_relations(source_id)
        # 过滤出目标实体匹配的关系
        pair_relations = [
            r for r in all_relations if hasattr(r, "target_id") and r.target_id == target_id
        ]
        return pair_relations

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        with self.lock:
            current_window_duration = time.time() - self.window_start_time

            stats = {
                "hot_relation_types_count": len(self.hot_relation_types),
                "hot_entities_count": len(self.hot_entities),
                "hot_entity_pairs_count": len(self.hot_entity_pairs),
                "current_window_duration": current_window_duration,
                "relation_type_counter_size": len(self.relation_type_counter),
                "entity_counter_size": len(self.entity_counter),
                "entity_pair_counter_size": len(self.entity_pair_counter),
                "previous_windows_count": len(self.previous_counters),
            }

            # 添加自动索引统计
            if self.enable_auto_indexing:
                stats["auto_indexing"] = {
                    "indexed_relations": self.auto_indexed_relations,
                    "index_triggers": self.auto_index_triggers,
                }

            # 添加TOP-5热点项
            stats["top_relation_types"] = [
                {"type": t, "count": c} for t, c in self.relation_type_counter.most_common(5)
            ]

            stats["top_entities"] = [
                {"id": e, "count": c} for e, c in self.entity_counter.most_common(5)
            ]

            return stats

    def stop(self) -> None:
        """停止分析器"""
        with self.lock:
            self.stop_flag = True
            logger.info("热点关系分析器已停止")
