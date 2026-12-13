"""
查询执行Mixin模块

包含所有查询执行相关的方法：
- 优化查询执行
- 批量查询执行
- 单个查询执行
- 缓存键生成
- 缓存清理
- 查询模板管理
- 模板执行
"""

import datetime
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# 尝试导入Neo4j
try:
    from neo4j import GraphDatabase, Query, Result, Session, Transaction
    from neo4j.exceptions import ClientError, DatabaseError, TransientError

    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False


class ExecutionMixin:
    """
    查询执行Mixin类

    提供查询执行、缓存管理、模板执行等功能。
    支持批量执行、并行执行、缓存和性能统计。
    """

    def execute_optimized_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None,
        optimization_level: int = 2,
        timeout: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        执行优化后的查询

        使用优化后的Cypher查询查询Neo4j，支持缓存、超时和性能监控

        Args:
            query: 原始查询
            parameters: 查询参数
            optimization_level: 优化级别 (1=基本, 2=标准, 3=高级)
            timeout: 查询超时时间(秒)

        Returns:
            查询结果列表
        """
        if not self.graph_db:
            logger.error("图数据库驱动未初始化")
            return []

        # 使用提供的超时或默认超时
        timeout = timeout or self.query_timeout

        try:
            # 更新查询统计
            self.perf_metrics["total_queries"] += 1

            # 生成缓存键
            cache_key = self._generate_cache_key(query, parameters)

            # 检查缓存
            if self.enable_cache and cache_key in self.query_cache:
                # 检查缓存是否过期
                if cache_key in self.cache_timestamps:
                    if time.time() - self.cache_timestamps[cache_key] <= self.cache_ttl:
                        if self.verbose_logging:
                            logger.debug(f"使用缓存结果: {cache_key}")

                        # 更新统计信息
                        with self._query_lock:
                            self.perf_metrics["cache_hits"] += 1

                            if cache_key in self.query_stats:
                                self.query_stats[cache_key]["hits"] += 1

                        return self.query_cache[cache_key]

            # 优化查询
            optimized_query = self.optimize_query(query, parameters, optimization_level)

            # 查询执行
            query_result = []

            # 包装查询执行为线程安全函数
            def execute_query() -> Any:
                nonlocal query_result

                with self.graph_db.session() as session:
                    # 添加超时参数 (如果Neo4j版本支持)
                    try:
                        # 尝试使用超时参数
                        start_time = time.time()
                        result = session.run(optimized_query, parameters or {}, timeout=timeout)

                        # 转换结果
                        query_result = [dict(record) for record in result]
                        end_time = time.time()

                        return end_time - start_time
                    except TypeError:
                        # 如果Neo4j不支持超时参数，使用传统方式
                        start_time = time.time()
                        result = session.run(optimized_query, parameters or {})

                        # 转换结果
                        query_result = [dict(record) for record in result]
                        end_time = time.time()

                        return end_time - start_time

            # 执行查询并测量时间
            execution_time = execute_query()

            # 更新性能指标
            with self._query_lock:
                self.perf_metrics["cache_misses"] += 1
                self.perf_metrics["total_execution_time"] += execution_time

                # 更新平均执行时间
                query_count = self.perf_metrics["total_queries"]
                self.perf_metrics["avg_execution_time"] = (
                    self.perf_metrics["total_execution_time"] / query_count
                )

                # 更新最慢和最快查询
                if execution_time > self.perf_metrics["slowest_query"]["time"]:
                    self.perf_metrics["slowest_query"] = {
                        "query": query,
                        "time": execution_time,
                        "timestamp": datetime.datetime.now().isoformat(),
                    }

                if execution_time < self.perf_metrics["fastest_query"]["time"]:
                    self.perf_metrics["fastest_query"] = {
                        "query": query,
                        "time": execution_time,
                        "timestamp": datetime.datetime.now().isoformat(),
                    }

                # 添加到最近查询列表
                self.perf_metrics["recent_queries"].append(
                    {
                        "query": query,
                        "time": execution_time,
                        "timestamp": datetime.datetime.now().isoformat(),
                        "parameters": parameters,
                        "result_count": len(query_result),
                    }
                )

                # 更新查询统计
                if cache_key not in self.query_stats:
                    self.query_stats[cache_key] = {
                        "original_query": query,
                        "optimized_query": optimized_query,
                        "hits": 0,
                        "misses": 1,
                        "avg_execution_time": execution_time,
                    }
                else:
                    stats = self.query_stats[cache_key]
                    stats["misses"] += 1

                    # 更新平均执行时间
                    n = stats["misses"]
                    stats["avg_execution_time"] = (
                        (n - 1) * stats["avg_execution_time"] + execution_time
                    ) / n

            # 如果启用分析，收集性能数据
            if self.enable_profiling:
                # 简化的查询模式
                query_pattern = self._extract_query_pattern(query)

                # 保存执行时间
                self.profile_data[query_pattern].append(
                    {
                        "time": execution_time,
                        "result_count": len(query_result),
                        "timestamp": time.time(),
                    }
                )

            # 缓存结果
            if self.enable_cache:
                with self._query_lock:
                    # 管理缓存大小
                    if len(self.query_cache) >= self.cache_size:
                        # 管理缓存大小 - 混合LRU和TTL策略
                        # 首先检查是否有过期项
                        now = time.time()
                        expired_keys = [
                            k for k, t in self.cache_timestamps.items() if now - t > self.cache_ttl
                        ]

                        # 如果有过期项，删除它们
                        for key in expired_keys:
                            if key in self.query_cache:
                                del self.query_cache[key]
                            if key in self.cache_timestamps:
                                del self.cache_timestamps[key]

                        # 如果仍然需要更多空间，使用LRU策略
                        if len(self.query_cache) >= self.cache_size:
                            # 删除最少访问的项
                            least_used = min(
                                self.query_stats.keys() & self.query_cache.keys(),
                                key=lambda k: (
                                    self.query_stats[k]["hits"] if k in self.query_stats else 0
                                ),
                            )
                            if least_used in self.query_cache:
                                del self.query_cache[least_used]
                            if least_used in self.cache_timestamps:
                                del self.cache_timestamps[least_used]

                    # 添加到缓存
                    self.query_cache[cache_key] = query_result
                    self.cache_timestamps[cache_key] = time.time()

            return query_result

        except Exception as e:
            logger.error(f"执行优化查询时出错: {e}")
            if self.verbose_logging:
                logger.exception("详细错误信息")
            return []

    def execute_batch_queries(
        self, queries: List[Dict[str, Any]], batch_size: int = 10, parallel: bool = True
    ) -> List[List[Dict[str, Any]]]:
        """
        批量执行优化查询

        高效执行多个查询，支持并行执行和批处理

        Args:
            queries: 查询列表，每个查询是包含query和parameters的字典
            batch_size: 批处理大小
            parallel: 是否并行执行

        Returns:
            每个查询的结果列表
        """
        if not self.graph_db:
            logger.error("图数据库驱动未初始化")
            return []

        if not queries:
            return []

        results = []

        # 预先优化所有查询
        optimized_queries = []
        for q_data in queries:
            query = q_data.get("query", "")
            params = q_data.get("parameters", {})
            optimization_level = q_data.get("optimization_level", 2)
            timeout = q_data.get("timeout", self.query_timeout)

            # 检查缓存
            cache_key = self._generate_cache_key(query, params)
            if self.enable_cache and cache_key in self.query_cache:
                # 检查缓存是否过期
                if cache_key in self.cache_timestamps:
                    if time.time() - self.cache_timestamps[cache_key] <= self.cache_ttl:
                        # 使用缓存
                        optimized_queries.append(
                            {"use_cache": True, "cache_key": cache_key, "original_data": q_data}
                        )
                        continue

            # 优化查询
            optimized_query = self.optimize_query(query, params, optimization_level)

            optimized_queries.append(
                {
                    "use_cache": False,
                    "query": optimized_query,
                    "parameters": params,
                    "timeout": timeout,
                    "cache_key": cache_key,
                    "original_data": q_data,
                }
            )

        # 批处理执行
        for i in range(0, len(optimized_queries), batch_size):
            batch = optimized_queries[i : i + batch_size]

            # 根据是否并行处理
            if parallel and len(batch) > 1:
                # 收集缓存结果和需要执行的查询
                cache_results = {}
                execute_tasks = []

                for idx, query_data in enumerate(batch):
                    if query_data.get("use_cache", False):
                        # 使用缓存
                        cache_key = query_data["cache_key"]
                        cache_results[idx] = self.query_cache[cache_key]

                        # 更新统计
                        with self._query_lock:
                            self.perf_metrics["cache_hits"] += 1

                            if cache_key in self.query_stats:
                                self.query_stats[cache_key]["hits"] += 1
                    else:
                        # 需要执行的查询
                        execute_tasks.append((idx, query_data))

                # 并行执行查询
                if execute_tasks:
                    future_to_idx = {}

                    # 提交任务
                    for idx, query_data in execute_tasks:
                        future = self._executor.submit(
                            self._execute_single_query,
                            query_data["query"],
                            query_data["parameters"],
                            query_data["timeout"],
                            query_data["cache_key"],
                        )
                        future_to_idx[future] = idx

                    # 收集结果
                    batch_results = [None] * len(batch)

                    # 添加缓存结果
                    for idx, result in cache_results.items():
                        batch_results[idx] = result

                    # 等待并添加执行结果
                    for future in future_to_idx:
                        idx = future_to_idx[future]
                        try:
                            result = future.result()
                            batch_results[idx] = result
                        except Exception as e:
                            logger.error(f"并行执行查询时出错: {e}")
                            batch_results[idx] = []

                    results.extend(batch_results)
                else:
                    # 仅有缓存结果
                    batch_results = [None] * len(batch)
                    for idx, result in cache_results.items():
                        batch_results[idx] = result
                    results.extend(batch_results)
            else:
                # 顺序执行
                batch_results = []
                for query_data in batch:
                    if query_data.get("use_cache", False):
                        # 使用缓存
                        cache_key = query_data["cache_key"]
                        batch_results.append(self.query_cache[cache_key])

                        # 更新统计
                        with self._query_lock:
                            self.perf_metrics["cache_hits"] += 1

                            if cache_key in self.query_stats:
                                self.query_stats[cache_key]["hits"] += 1
                    else:
                        # 执行查询
                        try:
                            result = self._execute_single_query(
                                query_data["query"],
                                query_data["parameters"],
                                query_data["timeout"],
                                query_data["cache_key"],
                            )
                            batch_results.append(result)
                        except Exception as e:
                            logger.error(f"顺序执行查询时出错: {e}")
                            batch_results.append([])

                results.extend(batch_results)

        return results

    def _execute_single_query(
        self, query: str, parameters: Dict[str, Any], timeout: int, cache_key: str
    ) -> List[Dict[str, Any]]:
        """
        执行单个查询，包含性能统计和缓存逻辑

        Args:
            query: 优化后的查询
            parameters: 查询参数
            timeout: 超时时间(秒)
            cache_key: 缓存键

        Returns:
            查询结果
        """
        query_result = []

        try:
            # 执行查询
            with self.graph_db.session() as session:
                # 添加超时参数 (如果Neo4j版本支持)
                try:
                    # 尝试使用超时参数
                    start_time = time.time()
                    result = session.run(query, parameters or {}, timeout=timeout)

                    # 转换结果
                    query_result = [dict(record) for record in result]
                    end_time = time.time()

                    execution_time = end_time - start_time
                except TypeError:
                    # 如果Neo4j不支持超时参数，使用传统方式
                    start_time = time.time()
                    result = session.run(query, parameters or {})

                    # 转换结果
                    query_result = [dict(record) for record in result]
                    end_time = time.time()

                    execution_time = end_time - start_time

            # 更新统计信息
            with self._query_lock:
                self.perf_metrics["total_queries"] += 1
                self.perf_metrics["cache_misses"] += 1
                self.perf_metrics["total_execution_time"] += execution_time

                # 更新平均执行时间
                query_count = self.perf_metrics["total_queries"]
                self.perf_metrics["avg_execution_time"] = (
                    self.perf_metrics["total_execution_time"] / query_count
                )

                # 更新最慢和最快查询
                if execution_time > self.perf_metrics["slowest_query"]["time"]:
                    self.perf_metrics["slowest_query"] = {
                        "query": query,
                        "time": execution_time,
                        "timestamp": datetime.datetime.now().isoformat(),
                    }

                if execution_time < self.perf_metrics["fastest_query"]["time"]:
                    self.perf_metrics["fastest_query"] = {
                        "query": query,
                        "time": execution_time,
                        "timestamp": datetime.datetime.now().isoformat(),
                    }

                # 添加到最近查询列表
                self.perf_metrics["recent_queries"].append(
                    {
                        "query": query,
                        "time": execution_time,
                        "timestamp": datetime.datetime.now().isoformat(),
                        "parameters": parameters,
                        "result_count": len(query_result),
                    }
                )

                # 更新查询统计
                if cache_key not in self.query_stats:
                    self.query_stats[cache_key] = {
                        "original_query": query,
                        "optimized_query": query,  # 已优化
                        "hits": 0,
                        "misses": 1,
                        "avg_execution_time": execution_time,
                    }
                else:
                    stats = self.query_stats[cache_key]
                    stats["misses"] += 1

                    # 更新平均执行时间
                    n = stats["misses"]
                    stats["avg_execution_time"] = (
                        (n - 1) * stats["avg_execution_time"] + execution_time
                    ) / n

            # 缓存结果
            if self.enable_cache:
                with self._query_lock:
                    # 管理缓存大小 (只做基本检查，详细清理在主函数中)
                    if len(self.query_cache) < self.cache_size:
                        self.query_cache[cache_key] = query_result
                        self.cache_timestamps[cache_key] = time.time()

            return query_result

        except Exception as e:
            logger.error(f"执行单个查询时出错: {e}")
            if self.verbose_logging:
                logger.exception("详细错误信息")
            return []

    def _generate_cache_key(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        生成缓存键

        Args:
            query: 查询
            parameters: 参数

        Returns:
            缓存键
        """
        # 规范化查询（删除空白和转为小写）
        normalized_query = re.sub(r"\s+", " ", query).strip().lower()

        # 将参数排序并转为字符串
        params_str = ""
        if parameters:
            params_items = sorted(parameters.items())
            params_str = str(params_items)

        # 组合键
        cache_key = f"{normalized_query}:{params_str}"

        # 使用哈希减小键的大小
        return str(hash(cache_key))

    def clear_cache(self) -> None:
        """清除查询缓存"""
        self.query_cache.clear()
        logger.info("已清除查询缓存")

    def get_query_template(self, template_name: str) -> Optional[str]:
        """
        获取查询模板

        Args:
            template_name: 模板名称

        Returns:
            查询模板或None
        """
        return self.query_templates.get(template_name)

    def register_query_template(
        self,
        template_name: str,
        query_template: str,
        description: Optional[str] = None,
        parameter_types: Optional[Dict[str, str]] = None,
    ) -> None:
        """
        注册查询模板

        Args:
            template_name: 模板名称
            query_template: 查询模板
            description: 模板描述
            parameter_types: 参数类型字典，如 {"name": "string", "age": "number"}
        """
        self.query_templates[template_name] = query_template

        # 保存额外的元数据
        self.parameterized_templates[template_name] = {
            "query": query_template,
            "description": description or "",
            "parameter_types": parameter_types or {},
            "usage_count": 0,
            "avg_execution_time": 0.0,
            "created_at": datetime.datetime.now().isoformat(),
        }

        logger.debug(f"注册查询模板: {template_name}")

    def execute_template(
        self, template_name: str, parameters: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        执行查询模板

        Args:
            template_name: 模板名称
            parameters: 模板参数

        Returns:
            查询结果

        Raises:
            ValueError: 如果模板不存在
        """
        if template_name not in self.query_templates:
            raise ValueError(f"查询模板 '{template_name}' 不存在")

        # 获取模板
        template = self.query_templates[template_name]

        # 参数验证
        if template_name in self.parameterized_templates:
            param_types = self.parameterized_templates[template_name]["parameter_types"]
            for param_name, expected_type in param_types.items():
                if param_name not in parameters:
                    raise ValueError(f"缺少必需参数: {param_name}")

                param_value = parameters[param_name]

                # 基本类型检查
                if expected_type == "string" and not isinstance(param_value, str):
                    raise ValueError(f"参数 {param_name} 必须是字符串类型")
                elif expected_type == "number" and not isinstance(param_value, (int, float)):
                    raise ValueError(f"参数 {param_name} 必须是数字类型")
                elif expected_type == "boolean" and not isinstance(param_value, bool):
                    raise ValueError(f"参数 {param_name} 必须是布尔类型")
                elif expected_type == "list" and not isinstance(param_value, list):
                    raise ValueError(f"参数 {param_name} 必须是列表类型")
                elif expected_type == "object" and not isinstance(param_value, dict):
                    raise ValueError(f"参数 {param_name} 必须是对象类型")

        # 生成查询
        query = template

        # 支持简单的模板格式 ${param}
        for param_name, param_value in parameters.items():
            placeholder = f"${{{param_name}}}"
            if placeholder in query:
                if isinstance(param_value, str):
                    # 对字符串进行引号处理
                    query = query.replace(placeholder, f"'{param_value}'")
                else:
                    # 其他类型直接替换
                    query = query.replace(placeholder, str(param_value))

        # 执行查询
        start_time = time.time()
        result = self.execute_optimized_query(query, parameters)
        execution_time = time.time() - start_time

        # 更新模板统计
        if template_name in self.parameterized_templates:
            template_data = self.parameterized_templates[template_name]
            template_data["usage_count"] += 1

            # 更新平均执行时间
            count = template_data["usage_count"]
            template_data["avg_execution_time"] = (
                (count - 1) * template_data["avg_execution_time"] + execution_time
            ) / count

        return result
