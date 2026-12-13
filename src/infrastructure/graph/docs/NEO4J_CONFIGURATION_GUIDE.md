# Neo4j图数据库配置指南

本文档提供了在Innora-Sentinel项目中配置和优化Neo4j图数据库的详细指南。正确的配置对于确保Neo4j图数据库的高性能和稳定性至关重要。

## 目录

1. [基本配置](#基本配置)
2. [内存配置优化](#内存配置优化)
3. [连接池配置](#连接池配置)
4. [索引策略](#索引策略)
5. [事务管理](#事务管理)
6. [备份与恢复](#备份与恢复)
7. [性能监控](#性能监控)
8. [集群配置](#集群配置)
9. [安全配置](#安全配置)

## 基本配置

### Docker环境配置

在项目中，我们使用Docker容器运行Neo4j。以下是基本的`docker-compose.neo4j.yml`配置：

```yaml
version: '3'

services:
  neo4j:
    image: neo4j:5.13.0
    container_name: innora-neo4j
    restart: unless-stopped
    ports:
      - "7474:7474" # HTTP
      - "7687:7687" # Bolt
    environment:
      - NEO4J_AUTH=neo4j/password
      - NEO4J_dbms_memory_heap_initial__size=512m
      - NEO4J_dbms_memory_heap_max__size=2G
      - NEO4J_dbms_memory_pagecache_size=1G
    volumes:
      - neo4j_data:/data
      - neo4j_logs:/logs
      - neo4j_import:/import
    networks:
      - innora-network

volumes:
  neo4j_data:
    name: innora-neo4j-data
  neo4j_logs:
    name: innora-neo4j-logs
  neo4j_import:
    name: innora-neo4j-import

networks:
  innora-network:
    name: innora-network
    external: true
```

### 环境变量配置

在Python代码中使用以下环境变量配置连接Neo4j：

```python
import os

NEO4J_CONFIG = {
    "uri": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
    "username": os.environ.get("NEO4J_USERNAME", "neo4j"),
    "password": os.environ.get("NEO4J_PASSWORD", "password"),
    "database": os.environ.get("NEO4J_DATABASE", "neo4j")
}
```

也可以使用`.env`文件配置：

```
NEO4J_URI=bolt://localhost:7687
NEO4J_USERNAME=neo4j
NEO4J_PASSWORD=password
NEO4J_DATABASE=neo4j
```

## 内存配置优化

Neo4j的内存配置对性能影响显著，应根据系统资源和数据规模合理配置。

### 关键内存参数

1. **堆内存**：用于图算法、查询执行和事务管理
   ```
   NEO4J_dbms_memory_heap_initial__size=512m
   NEO4J_dbms_memory_heap_max__size=2G
   ```

2. **页面缓存**：用于缓存数据和索引，提高读取性能
   ```
   NEO4J_dbms_memory_pagecache_size=1G
   ```

### 内存配置建议

| 数据规模 | 堆内存 | 页面缓存 |
|---------|-------|---------|
| 小 (<1GB) | 1GB | 1GB |
| 中 (1-10GB) | 2-4GB | 2-4GB |
| 大 (>10GB) | 8-16GB | 数据大小 |

### 配置注意事项

1. 堆内存设置建议：
   - 初始堆大小至少设置为512MB
   - 最大堆大小不超过系统内存的50%
   - 对于图计算密集型应用，增加堆内存

2. 页面缓存设置建议：
   - 设置为数据大小，如果内存允许
   - 至少设置为1GB
   - 页面缓存越大，读取性能越好

## 连接池配置

正确配置连接池可以显著提高高并发环境下的性能。

### Python驱动连接池配置

```python
from neo4j import GraphDatabase

driver = GraphDatabase.driver(
    uri="bolt://localhost:7687",
    auth=("neo4j", "password"),
    max_connection_pool_size=50,
    max_transaction_retry_time=30,
    keep_alive=True
)
```

### 连接池参数

| 参数 | 描述 | 推荐值 |
|------|------|-------|
| `max_connection_pool_size` | 连接池中允许的最大连接数 | 20-100 |
| `max_transaction_retry_time` | 事务重试的最大时间(秒) | 15-60 |
| `keep_alive` | 是否保持连接活跃 | True |
| `connection_timeout` | 连接超时时间(秒) | 10-30 |
| `connection_acquisition_timeout` | 获取连接的超时时间(秒) | 10-30 |

### 连接池管理器实现

为了更好地管理Neo4j连接，推荐实现连接池管理器：

```python
class Neo4jConnectionManager:
    """Neo4j连接池管理器"""

    _instance = None
    _driver = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(Neo4jConnectionManager, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, uri=None, username=None, password=None, config=None):
        if self._initialized:
            return

        # 使用环境变量或传入参数
        self.uri = uri or os.environ.get("NEO4J_URI", "bolt://localhost:7687")
        self.username = username or os.environ.get("NEO4J_USERNAME", "neo4j")
        self.password = password or os.environ.get("NEO4J_PASSWORD", "password")

        # 默认配置
        self.config = {
            "max_connection_pool_size": 50,
            "max_transaction_retry_time": 30,
            "keep_alive": True
        }

        # 更新配置
        if config:
            self.config.update(config)

        # 初始化驱动
        self._connect()
        self._initialized = True

    def _connect(self):
        """连接Neo4j数据库"""
        if not self._driver:
            try:
                self._driver = GraphDatabase.driver(
                    self.uri,
                    auth=(self.username, self.password),
                    **self.config
                )
                # 验证连接
                with self._driver.session() as session:
                    session.run("RETURN 1")
                logging.info(f"成功连接到Neo4j: {self.uri}")
            except Exception as e:
                logging.error(f"连接Neo4j失败: {e}")
                raise

    @property
    def driver(self):
        """获取Neo4j驱动实例"""
        if not self._driver:
            self._connect()
        return self._driver

    def close(self):
        """关闭连接池"""
        if self._driver:
            self._driver.close()
            self._driver = None
            logging.info("Neo4j连接池已关闭")

    def __del__(self):
        """析构时关闭连接"""
        self.close()
```

使用示例：

```python
# 获取连接管理器实例
conn_manager = Neo4jConnectionManager()

# 使用驱动执行查询
with conn_manager.driver.session() as session:
    result = session.run("MATCH (n) RETURN count(n)")
    count = result.single()[0]
    print(f"节点数量: {count}")

# 应用结束时关闭连接
conn_manager.close()
```

## 索引策略

合理的索引策略对Neo4j性能至关重要。

### 基本索引创建

1. **实体ID索引**：
   ```cypher
   CREATE INDEX entity_id_index IF NOT EXISTS FOR (n:Entity) ON (n.id)
   ```

2. **实体类型索引**：
   ```cypher
   CREATE INDEX entity_type_index IF NOT EXISTS FOR (n:Entity) ON (n.entity_type)
   ```

3. **关系ID索引**：
   ```cypher
   CREATE INDEX relation_id_index IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.id)
   ```

4. **关系类型索引**：
   ```cypher
   CREATE INDEX relation_type_index IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.relationship_type)
   ```

### 索引管理函数

```python
def setup_indices(driver):
    """
    设置必要的索引

    Args:
        driver: Neo4j驱动
    """
    with driver.session() as session:
        # 实体ID索引
        session.run("CREATE INDEX entity_id_index IF NOT EXISTS FOR (n:Entity) ON (n.id)")

        # 实体名称索引
        session.run("CREATE INDEX entity_name_index IF NOT EXISTS FOR (n:Entity) ON (n.name)")

        # 实体类型索引
        session.run("CREATE INDEX entity_type_index IF NOT EXISTS FOR (n:Entity) ON (n.entity_type)")

        # 关系ID索引
        session.run("CREATE INDEX relation_id_index IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.id)")

        # 关系类型索引
        session.run("CREATE INDEX relation_type_index IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.relationship_type)")

        logging.info("Neo4j索引设置完成")
```

### 索引使用检查

确保查询使用了索引：

```cypher
EXPLAIN MATCH (e:Entity {id: "entity_1"}) RETURN e
```

应该看到输出中包含`IndexSeek`操作，如果是`NodeByLabelScan`则表示未使用索引。

### 索引维护

定期检查索引使用情况和健康状况：

```cypher
// 列出所有索引
CALL db.indexes()

// 索引利用率统计
CALL db.stats.retrieve('INDEXES USAGE')

// 强制索引重建
CALL db.index.fulltext.awaitEventuallyConsistentIndexRefresh()
```

## 事务管理

正确管理事务可以提高数据一致性和性能。

### 基本事务用法

```python
def add_entities_with_transaction(driver, entities):
    """
    使用事务批量添加实体

    Args:
        driver: Neo4j驱动
        entities: 实体列表
    """
    with driver.session() as session:
        # 创建事务
        with session.begin_transaction() as tx:
            try:
                for entity in entities:
                    # 创建节点的Cypher查询
                    query = """
                    MERGE (e:Entity {id: $id})
                    SET e = $properties
                    SET e:$label
                    RETURN e.id
                    """

                    # 执行查询
                    tx.run(
                        query,
                        id=entity.id,
                        properties=entity.to_dict(),
                        label=entity.entity_type.value.title().replace('_', '')
                    )

                # 提交事务
                tx.commit()
                logging.info(f"成功添加 {len(entities)} 个实体")

            except Exception as e:
                # 回滚事务
                tx.rollback()
                logging.error(f"添加实体失败: {e}")
                raise
```

### 事务控制最佳实践

1. **批量大小控制**：
   - 每个事务处理的数据量不要太大
   - 推荐批次大小：500-1000个操作
   - 根据数据复杂度调整批次大小

2. **重试策略**：
   - 实现指数退避重试机制
   - 设置最大重试次数和重试间隔
   - 区分临时错误和永久错误

```python
def execute_with_retry(func, *args, max_retries=3, **kwargs):
    """
    使用重试机制执行函数

    Args:
        func: 要执行的函数
        *args: 位置参数
        max_retries: 最大重试次数
        **kwargs: 关键字参数

    Returns:
        函数返回值
    """
    attempt = 0
    last_error = None

    while attempt < max_retries:
        try:
            return func(*args, **kwargs)
        except Exception as e:
            last_error = e
            attempt += 1

            # 指数退避
            wait_time = 0.5 * (2 ** attempt)
            logging.warning(f"操作失败({attempt}/{max_retries}): {e}, 等待 {wait_time}秒后重试")
            time.sleep(wait_time)

    # 达到最大重试次数
    logging.error(f"达到最大重试次数({max_retries}), 最后错误: {last_error}")
    raise last_error
```

3. **事务大小监控**：
   - 记录每个事务的执行时间
   - 监控事务大小对性能的影响
   - 动态调整事务大小

## 备份与恢复

### Docker环境的备份

1. **创建数据卷备份**：

```bash
# 停止Neo4j容器
docker-compose -f docker-compose.neo4j.yml stop neo4j

# 创建备份容器并挂载Neo4j数据卷
docker run --rm -v innora-neo4j-data:/source -v $(pwd)/backups:/backup \
  alpine sh -c "cd /source && tar czf /backup/neo4j-data-$(date +%Y%m%d).tar.gz ."

# 重启Neo4j容器
docker-compose -f docker-compose.neo4j.yml start neo4j
```

2. **使用Neo4j备份工具**：

```bash
# 进入Neo4j容器
docker exec -it innora-neo4j bash

# 执行备份
neo4j-admin dump --database=neo4j --to=/backups/neo4j-backup.dump

# 退出容器
exit
```

### 数据恢复

1. **从数据卷备份恢复**：

```bash
# 停止Neo4j容器
docker-compose -f docker-compose.neo4j.yml stop neo4j

# 清空现有数据卷
docker run --rm -v innora-neo4j-data:/data alpine sh -c "rm -rf /data/*"

# 从备份恢复
docker run --rm -v innora-neo4j-data:/data -v $(pwd)/backups:/backup \
  alpine sh -c "cd /data && tar xzf /backup/neo4j-data-YYYYMMDD.tar.gz"

# 重启Neo4j容器
docker-compose -f docker-compose.neo4j.yml start neo4j
```

2. **使用Neo4j恢复工具**：

```bash
# 停止Neo4j容器
docker-compose -f docker-compose.neo4j.yml stop neo4j

# 恢复数据
docker run --rm -v innora-neo4j-data:/data -v $(pwd)/backups:/backups \
  neo4j:5.13.0 neo4j-admin load --database=neo4j --from=/backups/neo4j-backup.dump --force

# 重启Neo4j容器
docker-compose -f docker-compose.neo4j.yml start neo4j
```

### 自动备份脚本

创建定时备份脚本：

```bash
#!/bin/bash
# neo4j_backup.sh

# 配置
BACKUP_DIR="/path/to/backups"
CONTAINER_NAME="innora-neo4j"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="neo4j_backup_${DATE}.dump"

# 创建备份目录
mkdir -p $BACKUP_DIR

# 执行备份
echo "开始备份Neo4j数据库..."
docker exec $CONTAINER_NAME neo4j-admin dump --database=neo4j --to=/backups/$BACKUP_FILE

# 复制备份文件到本地
docker cp $CONTAINER_NAME:/backups/$BACKUP_FILE $BACKUP_DIR/

# 清理旧备份（保留最新的5个）
echo "清理旧备份..."
ls -t $BACKUP_DIR/neo4j_backup_*.dump | tail -n +6 | xargs -r rm

echo "备份完成: $BACKUP_DIR/$BACKUP_FILE"
```

设置定时任务：

```bash
# 每天凌晨3点执行备份
0 3 * * * /path/to/neo4j_backup.sh >> /path/to/backup.log 2>&1
```

## 性能监控

### Neo4j内置监控

1. **查看数据库状态**：

```cypher
CALL db.stats.retrieve()
```

2. **查看查询性能**：

```cypher
CALL db.listQueries()
```

3. **查看索引使用情况**：

```cypher
CALL db.indexes()
```

4. **查看系统资源使用**：

```cypher
CALL dbms.systemMemory()
CALL dbms.heap()
CALL dbms.memory()
```

### 自定义监控工具

创建Neo4j性能监控类：

```python
class Neo4jPerformanceMonitor:
    """Neo4j性能监控工具"""

    def __init__(self, driver):
        """
        初始化监控工具

        Args:
            driver: Neo4j驱动实例
        """
        self.driver = driver
        self.metrics_history = []

    def collect_metrics(self) -> Dict[str, Any]:
        """
        收集Neo4j性能指标

        Returns:
            性能指标字典
        """
        metrics = {
            "timestamp": datetime.now().isoformat(),
            "queries": {},
            "database": {},
            "system": {}
        }

        with self.driver.session() as session:
            # 收集活动查询
            result = session.run("CALL db.listQueries()")
            active_queries = list(result)
            metrics["queries"]["active_count"] = len(active_queries)
            metrics["queries"]["details"] = [
                {
                    "query": q["query"],
                    "elapsed_time_ms": q["elapsedTimeMillis"],
                    "cpu_time_ms": q.get("cpuTimeMillis", 0),
                    "query_id": q["queryId"]
                }
                for q in active_queries
            ]

            # 收集数据库统计
            result = session.run("CALL db.stats.retrieve()")
            stats = result.single()[0]
            metrics["database"]["node_count"] = stats.get("nodes", {}).get("count", 0)
            metrics["database"]["relationship_count"] = stats.get("relationships", {}).get("count", 0)
            metrics["database"]["property_count"] = stats.get("properties", {}).get("count", 0)

            # 收集内存使用
            result = session.run("CALL dbms.memory()")
            memory = result.single()[0]
            metrics["system"]["heap_used"] = memory.get("heapUsed", 0)
            metrics["system"]["heap_max"] = memory.get("heapMax", 0)
            metrics["system"]["heap_usage_percentage"] = metrics["system"]["heap_used"] / max(metrics["system"]["heap_max"], 1) * 100

        # 添加到历史记录
        self.metrics_history.append(metrics)

        # 只保留最近100条记录
        if len(self.metrics_history) > 100:
            self.metrics_history = self.metrics_history[-100:]

        return metrics

    def get_slow_queries(self, threshold_ms: int = 1000) -> List[Dict[str, Any]]:
        """
        获取慢查询列表

        Args:
            threshold_ms: 阈值(毫秒)

        Returns:
            慢查询列表
        """
        with self.driver.session() as session:
            result = session.run("CALL db.listQueries()")
            queries = list(result)

            # 筛选慢查询
            slow_queries = [
                {
                    "query": q["query"],
                    "elapsed_time_ms": q["elapsedTimeMillis"],
                    "cpu_time_ms": q.get("cpuTimeMillis", 0),
                    "query_id": q["queryId"]
                }
                for q in queries
                if q["elapsedTimeMillis"] > threshold_ms
            ]

            return slow_queries

    def kill_long_running_queries(self, threshold_ms: int = 10000) -> int:
        """
        终止长时间运行的查询

        Args:
            threshold_ms: 阈值(毫秒)

        Returns:
            终止的查询数量
        """
        kill_count = 0

        with self.driver.session() as session:
            # 获取所有活动查询
            result = session.run("CALL db.listQueries()")
            queries = list(result)

            # 筛选长时间运行的查询
            long_running_queries = [
                q["queryId"]
                for q in queries
                if q["elapsedTimeMillis"] > threshold_ms
            ]

            # 终止查询
            for query_id in long_running_queries:
                try:
                    session.run("CALL db.killQuery($id)", id=query_id)
                    kill_count += 1
                    logging.info(f"已终止长时间运行的查询: {query_id}")
                except Exception as e:
                    logging.error(f"终止查询失败: {e}")

            return kill_count

    def export_metrics_report(self, filepath: str) -> bool:
        """
        导出性能指标报告

        Args:
            filepath: 报告文件路径

        Returns:
            是否成功导出
        """
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(self.metrics_history, f, indent=2)
            logging.info(f"性能指标报告已导出到: {filepath}")
            return True
        except Exception as e:
            logging.error(f"导出性能指标报告失败: {e}")
            return False

    def generate_html_report(self, filepath: str) -> bool:
        """
        生成HTML性能报告

        Args:
            filepath: 报告文件路径

        Returns:
            是否成功生成
        """
        try:
            # 提取时间序列数据
            timestamps = [m["timestamp"] for m in self.metrics_history]
            node_counts = [m["database"].get("node_count", 0) for m in self.metrics_history]
            relationship_counts = [m["database"].get("relationship_count", 0) for m in self.metrics_history]
            heap_usage = [m["system"].get("heap_usage_percentage", 0) for m in self.metrics_history]

            # 生成HTML
            html = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <title>Neo4j性能监控报告</title>
                <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
                <style>
                    body {{ font-family: Arial, sans-serif; margin: 20px; }}
                    .chart-container {{ width: 80%; margin: 20px auto; }}
                    table {{ border-collapse: collapse; width: 80%; margin: 20px auto; }}
                    th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                    th {{ background-color: #f2f2f2; }}
                </style>
            </head>
            <body>
                <h1>Neo4j性能监控报告</h1>
                <p>生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

                <div class="chart-container">
                    <canvas id="nodeChart"></canvas>
                </div>

                <div class="chart-container">
                    <canvas id="heapChart"></canvas>
                </div>

                <h2>最新系统指标</h2>
                <table>
                    <tr>
                        <th>指标</th>
                        <th>值</th>
                    </tr>
                    <tr>
                        <td>节点数量</td>
                        <td>{self.metrics_history[-1]['database'].get('node_count', 0)}</td>
                    </tr>
                    <tr>
                        <td>关系数量</td>
                        <td>{self.metrics_history[-1]['database'].get('relationship_count', 0)}</td>
                    </tr>
                    <tr>
                        <td>属性数量</td>
                        <td>{self.metrics_history[-1]['database'].get('property_count', 0)}</td>
                    </tr>
                    <tr>
                        <td>堆内存使用</td>
                        <td>{self.metrics_history[-1]['system'].get('heap_used', 0)} / {self.metrics_history[-1]['system'].get('heap_max', 0)} ({self.metrics_history[-1]['system'].get('heap_usage_percentage', 0):.2f}%)</td>
                    </tr>
                </table>

                <script>
                    // 节点数量图表
                    new Chart(document.getElementById('nodeChart'), {{
                        type: 'line',
                        data: {{
                            labels: {json.dumps(timestamps)},
                            datasets: [
                                {{
                                    label: '节点数量',
                                    data: {json.dumps(node_counts)},
                                    borderColor: 'rgba(75, 192, 192, 1)',
                                    backgroundColor: 'rgba(75, 192, 192, 0.2)',
                                    tension: 0.1
                                }},
                                {{
                                    label: '关系数量',
                                    data: {json.dumps(relationship_counts)},
                                    borderColor: 'rgba(153, 102, 255, 1)',
                                    backgroundColor: 'rgba(153, 102, 255, 0.2)',
                                    tension: 0.1
                                }}
                            ]
                        }},
                        options: {{
                            scales: {{
                                y: {{
                                    beginAtZero: true
                                }}
                            }}
                        }}
                    }});

                    // 堆内存使用图表
                    new Chart(document.getElementById('heapChart'), {{
                        type: 'line',
                        data: {{
                            labels: {json.dumps(timestamps)},
                            datasets: [
                                {{
                                    label: '堆内存使用率 (%)',
                                    data: {json.dumps(heap_usage)},
                                    borderColor: 'rgba(255, 99, 132, 1)',
                                    backgroundColor: 'rgba(255, 99, 132, 0.2)',
                                    tension: 0.1
                                }}
                            ]
                        }},
                        options: {{
                            scales: {{
                                y: {{
                                    beginAtZero: true,
                                    max: 100
                                }}
                            }}
                        }}
                    }});
                </script>
            </body>
            </html>
            """

            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(html)

            logging.info(f"HTML性能报告已生成: {filepath}")
            return True

        except Exception as e:
            logging.error(f"生成HTML性能报告失败: {e}")
            return False
```

使用示例：

```python
# 创建监控器
monitor = Neo4jPerformanceMonitor(driver)

# 收集指标
metrics = monitor.collect_metrics()
print(f"当前节点数量: {metrics['database']['node_count']}")
print(f"当前堆内存使用率: {metrics['system']['heap_usage_percentage']:.2f}%")

# 获取慢查询
slow_queries = monitor.get_slow_queries(threshold_ms=500)
for query in slow_queries:
    print(f"慢查询: {query['query']} (用时: {query['elapsed_time_ms']}毫秒)")

# 生成HTML报告
monitor.generate_html_report("neo4j_performance_report.html")
```

### Prometheus和Grafana集成

1. **配置Neo4j Prometheus导出器**：

在`docker-compose.neo4j.yml`中添加Prometheus配置：

```yaml
environment:
  - NEO4J_dbms_jvm_additional=-javaagent:/metrics/jmx_prometheus_javaagent.jar=9090:/metrics/config.yml
volumes:
  - ./metrics:/metrics
```

2. **创建Prometheus配置**：

```yaml
# prometheus.yml
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: 'neo4j'
    static_configs:
      - targets: ['innora-neo4j:9090']
```

3. **Grafana仪表板**：

创建Neo4j仪表板，监控以下指标：

- JVM内存使用情况
- 活动查询数
- 事务计数
- 索引命中率
- 页面缓存命中率
- 查询执行时间分布

## 集群配置

### Neo4j集群部署

对于高可用性和横向扩展需求，可以配置Neo4j集群：

1. **创建集群docker-compose文件**：

```yaml
# docker-compose.neo4j-cluster.yml
version: '3'

services:
  neo4j-core:
    image: neo4j:5.13.0-enterprise
    container_name: neo4j-core
    ports:
      - "7474:7474"
      - "7687:7687"
    environment:
      - NEO4J_ACCEPT_LICENSE_AGREEMENT=yes
      - NEO4J_AUTH=neo4j/password
      - NEO4J_dbms_mode=CORE
      - NEO4J_causal__clustering_minimum__core__cluster__size__at__formation=3
      - NEO4J_causal__clustering_minimum__core__cluster__size__at__runtime=3
      - NEO4J_causal__clustering_discovery__type=DNS
      - NEO4J_causal__clustering_initial__discovery__members=neo4j-core:5000,neo4j-core-1:5000,neo4j-core-2:5000
      - NEO4J_dbms_memory_heap_initial__size=512m
      - NEO4J_dbms_memory_heap_max__size=2G
    volumes:
      - neo4j_core_data:/data
    networks:
      - neo4j-cluster

  neo4j-core-1:
    image: neo4j:5.13.0-enterprise
    container_name: neo4j-core-1
    ports:
      - "7475:7474"
      - "7688:7687"
    environment:
      - NEO4J_ACCEPT_LICENSE_AGREEMENT=yes
      - NEO4J_AUTH=neo4j/password
      - NEO4J_dbms_mode=CORE
      - NEO4J_causal__clustering_minimum__core__cluster__size__at__formation=3
      - NEO4J_causal__clustering_minimum__core__cluster__size__at__runtime=3
      - NEO4J_causal__clustering_discovery__type=DNS
      - NEO4J_causal__clustering_initial__discovery__members=neo4j-core:5000,neo4j-core-1:5000,neo4j-core-2:5000
      - NEO4J_dbms_memory_heap_initial__size=512m
      - NEO4J_dbms_memory_heap_max__size=2G
    volumes:
      - neo4j_core_1_data:/data
    networks:
      - neo4j-cluster

  neo4j-core-2:
    image: neo4j:5.13.0-enterprise
    container_name: neo4j-core-2
    ports:
      - "7476:7474"
      - "7689:7687"
    environment:
      - NEO4J_ACCEPT_LICENSE_AGREEMENT=yes
      - NEO4J_AUTH=neo4j/password
      - NEO4J_dbms_mode=CORE
      - NEO4J_causal__clustering_minimum__core__cluster__size__at__formation=3
      - NEO4J_causal__clustering_minimum__core__cluster__size__at__runtime=3
      - NEO4J_causal__clustering_discovery__type=DNS
      - NEO4J_causal__clustering_initial__discovery__members=neo4j-core:5000,neo4j-core-1:5000,neo4j-core-2:5000
      - NEO4j_dbms_memory_heap_initial__size=512m
      - NEO4J_dbms_memory_heap_max__size=2G
    volumes:
      - neo4j_core_2_data:/data
    networks:
      - neo4j-cluster

  neo4j-read-replica:
    image: neo4j:5.13.0-enterprise
    container_name: neo4j-read-replica
    ports:
      - "7477:7474"
      - "7690:7687"
    environment:
      - NEO4J_ACCEPT_LICENSE_AGREEMENT=yes
      - NEO4J_AUTH=neo4j/password
      - NEO4J_dbms_mode=READ_REPLICA
      - NEO4J_causal__clustering_discovery__type=DNS
      - NEO4J_causal__clustering_initial__discovery__members=neo4j-core:5000,neo4j-core-1:5000,neo4j-core-2:5000
      - NEO4J_dbms_memory_heap_initial__size=512m
      - NEO4J_dbms_memory_heap_max__size=2G
    volumes:
      - neo4j_replica_data:/data
    networks:
      - neo4j-cluster

volumes:
  neo4j_core_data:
  neo4j_core_1_data:
  neo4j_core_2_data:
  neo4j_replica_data:

networks:
  neo4j-cluster:
    name: neo4j-cluster
```

### 集群连接配置

在Python代码中配置读写分离：

```python
# 核心节点用于写操作
CORE_URI = "bolt://localhost:7687"

# 读节点用于查询操作
READ_REPLICA_URI = "bolt://localhost:7690"

# 写连接
write_driver = GraphDatabase.driver(
    CORE_URI,
    auth=(NEO4J_USERNAME, NEO4J_PASSWORD),
    max_connection_pool_size=50
)

# 读连接
read_driver = GraphDatabase.driver(
    READ_REPLICA_URI,
    auth=(NEO4J_USERNAME, NEO4J_PASSWORD),
    max_connection_pool_size=100
)

# 使用写连接添加数据
def add_entity(entity):
    with write_driver.session() as session:
        # 写操作...
        pass

# 使用读连接查询数据
def query_entities(query_params):
    with read_driver.session() as session:
        # 读操作...
        pass
```

### 客户端路由器

实现一个简单的读写分离路由器：

```python
class Neo4jRouter:
    """Neo4j读写分离路由器"""

    def __init__(self, write_uri, read_uris, auth, config=None):
        """
        初始化路由器

        Args:
            write_uri: 写节点URI
            read_uris: 读节点URI列表
            auth: 认证信息(用户名, 密码)
            config: 驱动配置
        """
        self.write_uri = write_uri
        self.read_uris = read_uris
        self.auth = auth
        self.config = config or {}

        # 创建驱动
        self.write_driver = GraphDatabase.driver(
            write_uri,
            auth=auth,
            **self.config
        )

        self.read_drivers = [
            GraphDatabase.driver(
                uri,
                auth=auth,
                **self.config
            )
            for uri in read_uris
        ]

        # 读节点索引
        self.read_index = 0

    def get_write_session(self):
        """获取写会话"""
        return self.write_driver.session()

    def get_read_session(self):
        """获取读会话（轮询负载均衡）"""
        # 轮询选择读节点
        driver = self.read_drivers[self.read_index]
        self.read_index = (self.read_index + 1) % len(self.read_drivers)
        return driver.session()

    def write(self, func, *args, **kwargs):
        """
        执行写操作

        Args:
            func: 写操作函数，接收会话作为第一个参数
            *args, **kwargs: 函数参数

        Returns:
            函数返回值
        """
        with self.get_write_session() as session:
            return func(session, *args, **kwargs)

    def read(self, func, *args, **kwargs):
        """
        执行读操作

        Args:
            func: 读操作函数，接收会话作为第一个参数
            *args, **kwargs: 函数参数

        Returns:
            函数返回值
        """
        with self.get_read_session() as session:
            return func(session, *args, **kwargs)

    def close(self):
        """关闭所有驱动"""
        self.write_driver.close()
        for driver in self.read_drivers:
            driver.close()
```

使用示例：

```python
# 创建路由器
router = Neo4jRouter(
    write_uri="bolt://localhost:7687",
    read_uris=["bolt://localhost:7690", "bolt://localhost:7691"],
    auth=("neo4j", "password"),
    config={"max_connection_pool_size": 50}
)

# 写操作函数
def add_entity(session, entity):
    query = """
    MERGE (e:Entity {id: $id})
    SET e = $properties
    RETURN e.id
    """
    result = session.run(query, id=entity.id, properties=entity.to_dict())
    return result.single()[0]

# 读操作函数
def get_entity(session, entity_id):
    query = "MATCH (e:Entity {id: $id}) RETURN e"
    result = session.run(query, id=entity_id)
    record = result.single()
    return record[0] if record else None

# 执行写操作
entity_id = router.write(add_entity, entity)

# 执行读操作
entity = router.read(get_entity, entity_id)

# 关闭连接
router.close()
```

## 安全配置

### 身份验证与授权

1. **设置强密码**：

```yaml
environment:
  - NEO4J_AUTH=neo4j/StrongP@ssw0rd
```

2. **使用HTTPS/TLS**：

```yaml
environment:
  - NEO4J_dbms_ssl_policy_bolt_enabled=true
  - NEO4J_dbms_ssl_policy_bolt_client__auth=NONE
  - NEO4J_dbms_ssl_policy_bolt_base__directory=/ssl/bolt
  - NEO4J_dbms_ssl_policy_https_enabled=true
  - NEO4J_dbms_ssl_policy_https_client__auth=NONE
  - NEO4J_dbms_ssl_policy_https_base__directory=/ssl/https
volumes:
  - ./ssl:/ssl
```

3. **角色与权限**：

在企业版中设置用户角色：

```cypher
// 创建只读用户
CREATE USER reader PASSWORD 'reader-pass' SET STATUS ACTIVE
GRANT ROLE reader TO reader

// 创建编辑用户
CREATE USER editor PASSWORD 'editor-pass' SET STATUS ACTIVE
GRANT ROLE editor TO editor
```

### 安全审计与日志

启用审计日志：

```yaml
environment:
  - NEO4J_dbms_security_audit__log_enabled=true
  - NEO4J_dbms_security_audit__log_rotation_filecount=10
```

### 数据加密

设置数据加密：

```yaml
environment:
  - NEO4J_dbms_encryption_at__rest__encryption_level=ENCRYPTION_AND_KEYS
  - NEO4J_dbms_encryption_at__rest__key__provider=file
  - NEO4J_dbms_encryption_at__rest__key__provider_file_directory=/keys
volumes:
  - ./keys:/keys
```

### 安全最佳实践

1. **定期轮换密码**：
   - 定期更改Neo4j管理员密码
   - 使用密码管理系统安全存储

2. **限制网络访问**：
   - 使用防火墙限制Neo4j端口访问
   - 考虑使用VPN或SSH隧道访问

3. **实施连接限制**：
   - 限制连接超时时间
   - 设置最大连接数限制

4. **数据备份加密**：
   - 对备份文件进行加密
   - 安全存储备份加密密钥

5. **定期安全审查**：
   - 审查Neo4j日志查找异常活动
   - 检查角色和权限是否遵循最小权限原则

## 结论

通过本指南提供的配置和优化建议，您可以为Innora-Sentinel项目设置一个高性能、可靠和安全的Neo4j图数据库环境。请根据您的具体需求和资源情况调整相关参数，并定期监控系统性能以确保最佳状态。

对于大规模生产部署，建议实施Neo4j集群配置，以提供高可用性和更好的读写性能。同时，定期备份数据库并测试恢复流程，确保数据安全。

最后，随着数据量的增长，持续关注性能指标并根据需要优化查询和索引策略，保持系统的高效运行。
