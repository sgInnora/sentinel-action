# Innora-Sentinel 知识图谱推理引擎

本组件实现了Innora-Sentinel平台的知识图谱推理引擎，提供高级关系推理、规则推理、不确定性推理和跨领域知识连接功能，支持安全分析过程中的智能推理和知识发现。

## 功能特点

- **关系推理**：基于现有关系自动推导新的隐含关系，支持传递性、对称性、组合关系等多种推理模式
- **规则推理**：支持基于规则的推理，可定义复杂的条件和动作，自动处理安全相关的知识推理
- **不确定性推理**：内置多种不确定性处理方法，包括贝叶斯推理、证据理论和模糊逻辑，处理真实世界中的不确定信息
- **跨领域知识连接**：支持不同领域间的知识关联和迁移，发现隐藏的跨领域关系
- **批量数据导入**：支持高效的批量数据导入，处理大规模实体和关系数据，支持JSON、JSONL、CSV等多种格式
- **向量存储管理**：提供向量嵌入存储和语义搜索功能，支持相似度查询和知识聚类

## 系统架构

知识图谱推理引擎由以下核心组件构成：

```
┌─────────────────────────────────────────────────────────────┐
│                   InferenceEngine                            │
│                                                             │
│  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐     │
│  │RelationInf.  │   │ RuleEngine   │   │CrossDomain   │     │
│  └──────┬───────┘   └──────┬───────┘   └──────┬───────┘     │
└─────────┼─────────────────┼─────────────────┼──────────────┘
          │                 │                 │
┌─────────┼─────────────────┼─────────────────┼──────────────┐
│         ▼                 ▼                 ▼              │
│     ┌────────────────────────────────────────────┐         │
│     │          UncertaintyHandler                │         │
│     └────────────────────┬───────────────────────┘         │
│                          │                                  │
│     ┌────────────────────┼───────────────────────┐         │
│     │                    ▼                       │         │
│     │  ┌──────────┐  ┌──────────┐  ┌──────────┐  │         │
│     │  │GraphQuery│  │RelManager│  │VectorStore│  │         │
│     │  └────┬─────┘  └────┬─────┘  └────┬─────┘  │         │
│     │       │            │             │         │         │
│     │       └────────────┼─────────────┘         │         │
│     └────────────────────────────────────────────┘         │
│                          │                                  │
│     ┌────────────────────┼───────────────────────┐         │
│     │                    ▼                       │         │
│     │             ┌──────────────┐               │         │
│     │             │BatchImporter │               │         │
│     │             └──────────────┘               │         │
│     └────────────────────────────────────────────┘         │
└─────────────────────────────────────────────────────────────┘
```

### 核心组件

- **InferenceEngine**：推理引擎核心类，整合各种推理方法
- **RelationInferenceEngine**：关系推理引擎，实现多种关系推理模式
- **RuleEngine**：规则推理引擎，支持条件判断和动作执行
- **UncertaintyHandler**：不确定性处理器，处理推理中的不确定因素
- **CrossDomainConnector**：跨领域连接器，实现不同领域间的知识连接
- **RelationManager**：关系管理器，负责关系的存储和查询
- **GraphQuery**：图查询组件，提供高级图查询功能
- **VectorStorageManager**：向量存储管理器，支持语义查询
- **VectorStorageMonitor**：向量存储监控器，提供实时性能指标收集
- **VectorStorageScaler**：向量存储自动缩放器，根据负载动态调整资源
- **BatchImporter**：批量数据导入器，提供高效的实体和关系数据导入功能

## 安装与配置

### 前提条件

- Python 3.8+
- Neo4j (可选，用于图数据库存储)
- ChromaDB 或其他向量数据库 (可选，用于语义搜索)

### 安装步骤

1. 克隆代码仓库:
   ```bash
   git clone https://github.com/Innora/Innora-Sentinel.git
   cd Innora-Sentinel/knowledge_graph
   ```

2. 安装依赖:
   ```bash
   pip install -r requirements.txt
   ```

3. 配置数据存储:
   - 对于JSON存储, 确保data/relations目录存在
   - 对于Neo4j存储, 配置Neo4j连接信息
   - 对于向量存储, 配置相应的向量数据库

4. 修改config.json配置文件

## 使用方法

### 命令行使用

```bash
# 运行示例
python main.py --run-example

# 批量导入实体和关系
python main.py --import-entities <文件路径> --format json
python main.py --import-relations <文件路径> --format jsonl

# 启动向量存储监控仪表板
python main.py --monitor-vector-storage

# 配置向量存储自动缩放
python main.py --configure-scaling

# 对特定实体进行关系推理
python main.py --infer-relations <实体ID>

# 对特定实体应用规则
python main.py --apply-rules <实体ID>

# 查找特定实体的跨领域连接
python main.py --find-connections <实体ID>
```

### 代码调用

```python
from core.inference.inference_engine import InferenceEngine
from core.vector_storage import VectorStorageManager
from core.vector_storage_monitor import VectorStorageMonitor
from core.vector_storage_scaler import VectorStorageScaler
from core.batch_importer import BatchImporter
from core.relation_manager import RelationManager, BatchProcessingMode
from main import create_knowledge_engine

# 加载配置
config = load_config("config.json")

# 创建推理引擎
engine = create_knowledge_engine(config)

# 关系推理
results = engine.infer_new_relations("entity-001")
for result in results:
    print(f"推断关系: {result.conclusion}")

# 规则推理
results = engine.apply_rules("entity-001")
for result in results:
    print(f"规则结果: {result.conclusion}")

# 跨领域连接
result = engine.find_cross_domain_connections("entity-001")
print(f"跨领域连接: {result.conclusion}")

# 批量导入数据
relation_manager = RelationManager()
vector_storage = VectorStorageManager(persist_directory="./vector_db")
importer = BatchImporter(relation_manager, vector_storage)

# 导入实体
entity_result = importer.import_entities_from_file(
    file_path="entities.json",
    create_embeddings=True
)
print(f"实体导入完成: {entity_result['succeeded_items']}/{entity_result['total_items']} 成功")

# 导入关系
relation_result = importer.import_relations_from_file(
    file_path="relations.json",
    processing_mode=BatchProcessingMode.PARALLEL
)
print(f"关系导入完成: {relation_result['succeeded_items']}/{relation_result['total_items']} 成功")

# 设置监控
monitor = VectorStorageMonitor(vector_storage, enable_monitoring=True)

# 配置自动缩放
scaler = VectorStorageScaler(
    vector_storage=vector_storage,
    vector_monitor=monitor,
    config=ScalingConfig(
        policy="reactive",
        min_replicas=1,
        max_replicas=5,
        cpu_threshold_up=70.0,
        cpu_threshold_down=30.0
    )
)

# 获取仪表盘数据
dashboard_data = monitor.get_dashboard_data()
print(f"系统状态: {dashboard_data['summary']['uptime']} 秒, "
      f"{dashboard_data['summary']['operations_per_second']:.2f} ops/sec")

# 关闭引擎
engine.close()
vector_storage.persist()  # 确保向量数据持久化
```

### 批量导入功能

知识图谱系统提供了高效的批量导入功能，支持多种数据格式和处理模式：

```python
from knowledge_graph.core.batch_importer import BatchImporter
from knowledge_graph.core.relation_manager import BatchProcessingMode

# 初始化批量导入器
importer = BatchImporter(
    relation_manager=relation_manager,
    vector_storage=vector_storage,
    max_workers=4,      # 最大工作线程数
    batch_size=1000,    # 批处理大小
    retry_attempts=3    # 失败重试次数
)

# 导入实体文件
entity_result = importer.import_entities_from_file(
    file_path="entities.json",          # 文件路径
    entity_type="vulnerability",        # 实体类型（可选）
    create_embeddings=True,             # 是否创建向量嵌入
    skip_validation=False,              # 是否跳过验证
    field_mapping={"old_name": "new_name"},  # 字段映射
    on_progress=lambda percent, msg: print(f"{percent}%: {msg}")  # 进度回调
)

# 导入关系文件
relation_result = importer.import_relations_from_file(
    file_path="relations.jsonl",
    format="jsonl",                        # 文件格式
    processing_mode=BatchProcessingMode.PARALLEL,  # 处理模式
    on_progress=lambda percent, msg: print(f"{percent}%: {msg}")
)

# 导入完整图
graph_result = importer.import_graph_from_file(
    file_path="graph.json",
    create_embeddings=True
)

# 流式导入大数据集
with open("large_dataset.jsonl", "rb") as stream:
    task_id = importer.import_streaming_data(
        stream=stream,
        format="jsonl",
        task_type="entity"
    )

    # 检查任务状态
    task = importer.get_task(task_id)
    print(f"任务状态: {task['status']}, 进度: {task['progress']}%")

# 关闭导入器
importer.close()
```

### 向量存储监控API

知识图谱系统提供了RESTful API用于监控和管理向量存储:

```bash
# 获取监控指标
curl http://localhost:8000/api/vector-storage/metrics

# 查看健康状态
curl http://localhost:8000/api/vector-storage/health

# 获取缩放配置
curl http://localhost:8000/api/vector-storage/scaling

# 更新缩放配置
curl -X POST http://localhost:8000/api/vector-storage/scaling/config \
  -H "Content-Type: application/json" \
  -d '{"policy":"reactive","min_replicas":2,"max_replicas":10,"cpu_threshold_up":80.0}'
```

## 关系推理模式

知识图谱支持以下关系推理模式:

1. **传递性推理** (Transitive): 如果A->B且B->C，则A->C
2. **对称性推理** (Symmetric): 如果A->B，则B->A
3. **逆关系推理** (Inverse): 如果A-[rel]->B，则B-[inv_rel]->A
4. **组合关系推理** (Composition): 如果A-[rel1]->B且B-[rel2]->C，则A-[rel3]->C
5. **共同目标推理** (Common Target): 如果A->C且B->C，则A与B相关
6. **共同源推理** (Common Source): 如果C->A且C->B，则A与B相关
7. **属性转移推理** (Property Transfer): 如果A有属性P且A->B，则B可能有属性P

## 不确定性处理

知识图谱支持多种不确定性处理方法:

1. **概率不确定性** (Probabilistic): 使用概率理论处理不确定性
2. **模糊不确定性** (Fuzzy): 基于模糊逻辑处理模糊信息
3. **证据不确定性** (Evidential): 基于Dempster-Shafer理论处理不确定性
4. **贝叶斯不确定性** (Bayesian): 使用贝叶斯推理处理不确定性
5. **熵不确定性** (Entropy): 基于信息熵度量不确定性

## 跨领域连接

知识图谱支持以下领域间的连接:

1. 安全领域 (Security): 漏洞、威胁、攻击等
2. 代码领域 (Code): 函数、类、模块等
3. 应用领域 (Application): 应用、活动、服务等
4. Web3领域 (Web3): 合约、代币、钱包等
5. 网络领域 (Network): 网络协议、连接等
6. 系统领域 (System): 操作系统、进程等

跨领域连接通过以下三种方式建立:

1. **预定义连接规则**: 基于配置的领域连接规则
2. **路径发现**: 通过图遍历发现跨领域路径
3. **语义相似性**: 基于语义向量的相似性连接

## 批量导入性能优化

批量导入组件提供以下性能优化方式:

1. **多处理模式**:
   - `SERIAL`: 顺序处理，适合严格有序的数据
   - `PARALLEL`: 并行处理，适合独立数据，提供最高吞吐量
   - `CHUNKED`: 分块处理，平衡资源使用和性能

2. **事务管理**:
   - 自动管理数据库事务，保证ACID属性
   - 批量提交减少事务开销
   - 失败自动回滚

3. **错误处理与重试**:
   - 智能重试机制，指数退避策略
   - 详细错误跟踪和报告
   - 跳过错误选项，允许部分导入

4. **资源优化**:
   - 线程池管理并发
   - 自适应批处理大小
   - 内存使用优化

5. **进度跟踪**:
   - 实时进度报告
   - 任务状态跟踪
   - 异步导入支持

## 测试

运行测试脚本以验证知识推理引擎功能:

```bash
# 运行推理测试
python test_inference.py

# 运行批量导入测试
python -m unittest knowledge_graph.tests.test_batch_importer

# 运行批量导入集成测试
RUN_INTEGRATION_TESTS=true python -m unittest knowledge_graph.tests.test_batch_integration
```

## 文件结构

```
knowledge_graph/
  ├── core/                       # 核心组件
  │   ├── entity_model.py         # 实体模型
  │   ├── relation_model.py       # 关系模型
  │   ├── relation_manager.py     # 关系管理器
  │   ├── graph_query.py          # 图查询组件
  │   ├── batch_importer.py       # 批量导入组件
  │   ├── vector_storage.py       # 向量存储管理器
  │   ├── vector_storage_monitor.py # 向量存储监控器
  │   ├── vector_storage_scaler.py # 向量存储自动缩放器
  │   ├── neo4j_connection_manager.py # Neo4j连接管理器
  │   ├── neo4j_optimizer.py     # Neo4j查询优化器
  │   ├── neo4j_query_monitor.py # Neo4j查询监控器
  │   └── inference/              # 推理引擎
  │       ├── inference_engine.py # 推理引擎核心
  │       ├── rule_engine.py      # 规则引擎
  │       ├── relation_inference.py # 关系推理
  │       ├── uncertainty.py      # 不确定性处理
  │       └── cross_domain.py     # 跨领域连接
  ├── examples/                   # 使用示例
  │   ├── batch_import_example.py # 批量导入示例
  │   └── README.md               # 示例说明
  ├── tests/                      # 测试目录
  │   ├── test_batch_importer.py  # 批量导入测试
  │   ├── test_batch_integration.py # 批量导入集成测试
  │   ├── test_neo4j_integration.py # Neo4j集成测试
  │   └── test_data/              # 测试数据
  ├── data/                       # 数据目录
  │   ├── relations/              # 关系数据
  │   └── vector_storage/         # 向量存储
  ├── config.json                 # 配置文件
  ├── main.py                     # 主程序
  ├── test_inference.py           # 测试脚本
  └── README.md                   # 说明文档
```

## 扩展与集成

知识图谱推理引擎设计为可扩展的模块，可以:

1. 添加新的推理规则
2. 定义新的不确定性处理方法
3. 添加新的领域和连接规则
4. 集成到更大的安全分析平台
5. 扩展批量导入功能支持新的数据格式

集成到Innora-Sentinel平台的方法:

```python
from knowledge_graph.main import create_knowledge_engine
from knowledge_graph.core.batch_importer import BatchImporter

# 创建推理引擎
engine = create_knowledge_engine(config)

# 在安全分析过程中使用
analysis_result = perform_security_analysis(target)
entity_id = analysis_result["entity_id"]

# 应用知识推理
inference_results = engine.infer_new_relations(entity_id)

# 批量导入分析结果
importer = BatchImporter(relation_manager, vector_storage)
import_result = importer.import_entities_from_file(
    file_path="analysis_results.json",
    create_embeddings=True
)

# 基于推理结果增强分析
enhanced_result = enhance_analysis_with_inference(analysis_result, inference_results)
```

## 许可证

本项目遵循MIT许可证
