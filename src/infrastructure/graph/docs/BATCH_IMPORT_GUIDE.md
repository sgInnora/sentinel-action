# 知识图谱批量导入功能使用指南

本文档详细介绍知识图谱系统的批量导入功能，包括支持的数据格式、处理模式、性能优化和最佳实践。批量导入功能允许您高效地将大量实体和关系数据导入到知识图谱中，并支持向量嵌入的自动创建。

## 1. 批量导入器概述

`BatchImporter` 组件是知识图谱系统的核心部分，负责高效地将数据导入到知识图谱中。它支持以下主要功能：

- 从文件导入实体数据（JSON、JSONL、CSV格式）
- 从文件导入关系数据（JSON、JSONL格式）
- 导入完整图（包含实体和关系）
- 流式处理大型数据集
- 自动创建向量嵌入（用于语义搜索）
- 多种处理模式（串行、并行、分块）
- 详细的任务跟踪和进度报告
- 错误处理和自动重试机制

## 2. 支持的数据格式

### 2.1 实体数据格式

#### JSON 格式

```json
[
  {
    "entity_type": "vulnerability",
    "name": "CVE-2025-1001",
    "description": "Stack overflow vulnerability in libFooBar 3.2.1",
    "attributes": {
      "severity": {
        "name": "severity",
        "value": "high",
        "data_type": "string",
        "description": "Vulnerability severity level"
      },
      "cvss_score": {
        "name": "cvss_score",
        "value": "8.2",
        "data_type": "number",
        "description": "CVSS v3.1 score"
      }
    }
  },
  {
    "entity_type": "code_function",
    "name": "process_input",
    "description": "Processes user input and validates it",
    "attributes": {
      "signature": {
        "name": "signature",
        "value": "int process_input(char *input, size_t len)",
        "data_type": "string"
      }
    }
  }
]
```

#### JSONL 格式（每行一个JSON对象）

```jsonl
{"entity_type": "vulnerability", "name": "CVE-2025-1001", "description": "Stack overflow vulnerability in libFooBar 3.2.1", "attributes": {"severity": {"name": "severity", "value": "high", "data_type": "string"}}}
{"entity_type": "code_function", "name": "process_input", "description": "Processes user input", "attributes": {"signature": {"name": "signature", "value": "int process_input(char *input, size_t len)", "data_type": "string"}}}
```

#### CSV 格式

```csv
entity_type,name,description,severity,cve_id,cvss_score
vulnerability,CVE-2025-1001,Stack overflow in libFooBar 3.2.1,high,CVE-2025-1001,8.2
vulnerability,CVE-2025-1002,Buffer overflow in WebKit,critical,CVE-2025-1002,9.1
code_function,parse_request,Parses incoming HTTP requests,,,
```

### 2.2 关系数据格式

#### JSON 格式

```json
[
  {
    "relation_type": "affects",
    "source_id": "entity-vulnerability-001",
    "target_id": "entity-app_component-001",
    "directed": true,
    "weight": 1.0,
    "description": "Vulnerability affects the component",
    "confidence": 0.95,
    "attributes": {
      "impact": {
        "name": "impact",
        "value": "severe",
        "data_type": "string"
      }
    }
  },
  {
    "relation_type": "mitigates",
    "source_id": "entity-mitigation-001",
    "target_id": "entity-vulnerability-001",
    "directed": true,
    "weight": 1.0,
    "description": "This mitigation addresses the vulnerability",
    "confidence": 0.98
  }
]
```

#### JSONL 格式

```jsonl
{"relation_type": "affects", "source_id": "entity-vulnerability-001", "target_id": "entity-app_component-001", "directed": true, "weight": 1.0, "confidence": 0.95}
{"relation_type": "mitigates", "source_id": "entity-mitigation-001", "target_id": "entity-vulnerability-001", "directed": true, "weight": 1.0, "confidence": 0.98}
```

### 2.3 完整图数据格式

```json
[
  {
    "entities": [
      {
        "entity_type": "vulnerability",
        "name": "CVE-2025-1001",
        "description": "Stack overflow vulnerability in libFooBar 3.2.1",
        "attributes": {
          "severity": {
            "name": "severity",
            "value": "high",
            "data_type": "string"
          }
        }
      },
      {
        "entity_type": "mitigation",
        "name": "Input Validation Fix",
        "description": "Apply proper input validation and boundary checks",
        "attributes": {
          "severity": {
            "name": "severity",
            "value": "high",
            "data_type": "string"
          }
        }
      }
    ],
    "relations": [
      {
        "relation_type": "mitigates",
        "source_id": "entity-mitigation-001",
        "target_id": "entity-vulnerability-001",
        "directed": true,
        "weight": 1.0,
        "confidence": 0.98
      }
    ]
  }
]
```

## 3. 批量导入器使用方法

### 3.1 基本用法

```python
from knowledge_graph.core.relation_manager import RelationManager
from knowledge_graph.core.vector_storage import VectorStorageManager
from knowledge_graph.core.batch_importer import BatchImporter
from knowledge_graph.core.relation_manager import BatchProcessingMode

# 初始化依赖组件
relation_manager = RelationManager()
vector_storage = VectorStorageManager()

# 创建批量导入器
importer = BatchImporter(
    relation_manager=relation_manager,
    vector_storage=vector_storage,
    max_workers=4,        # 最大工作线程数
    batch_size=1000,      # 批处理大小
    retry_attempts=3,     # 失败重试次数
    retry_delay=1.0       # 重试延迟（秒）
)

try:
    # 导入实体
    entity_result = importer.import_entities_from_file(
        file_path="path/to/entities.json",
        create_embeddings=True  # 创建向量嵌入
    )

    print(f"实体导入完成: {entity_result['succeeded_items']}/{entity_result['total_items']} 成功")

    # 导入关系
    relation_result = importer.import_relations_from_file(
        file_path="path/to/relations.json",
        processing_mode=BatchProcessingMode.PARALLEL  # 并行处理模式
    )

    print(f"关系导入完成: {relation_result['succeeded_items']}/{relation_result['total_items']} 成功")

finally:
    # 关闭导入器
    importer.close()
```

### 3.2 导入实体

```python
# 基本导入
result = importer.import_entities_from_file(
    file_path="entities.json"
)

# 高级导入选项
result = importer.import_entities_from_file(
    file_path="entities.csv",
    format="csv",                     # 明确指定格式（可选，默认从文件扩展名推断）
    entity_type="vulnerability",      # 默认实体类型（CSV格式通常需要）
    create_embeddings=True,           # 创建向量嵌入
    skip_validation=False,            # 是否跳过验证
    field_mapping={                   # 字段映射
        "old_field_name": "new_field_name",
        "severity": "severity_level"
    },
    on_progress=lambda percent, message: print(f"{percent}%: {message}")  # 进度回调
)

# 访问结果
print(f"总项目数: {result['total_items']}")
print(f"成功项目数: {result['succeeded_items']}")
print(f"失败项目数: {result['failed_items']}")
print(f"状态: {result['status']}")
print(f"耗时(秒): {result['elapsed_time']}")
print(f"实体IDs (前10个): {result.get('entity_ids', [])[:10]}")
```

### 3.3 导入关系

```python
# 基本导入
result = importer.import_relations_from_file(
    file_path="relations.json"
)

# 高级导入选项
result = importer.import_relations_from_file(
    file_path="relations.jsonl",
    format="jsonl",                         # 明确指定格式
    processing_mode=BatchProcessingMode.CHUNKED,  # 分块处理模式
    skip_validation=False,                  # 是否跳过验证
    on_progress=lambda percent, message: print(f"{percent}%: {message}")
)

# 处理模式选项
# BatchProcessingMode.SERIAL   - 串行处理，有序执行
# BatchProcessingMode.PARALLEL - 并行处理，最高吞吐量
# BatchProcessingMode.CHUNKED  - 分块处理，平衡资源和性能
```

### 3.4 导入完整图

```python
# 导入包含实体和关系的完整图
result = importer.import_graph_from_file(
    file_path="graph.json",
    format="json",                # 格式（可选）
    create_embeddings=True,       # 为实体创建向量嵌入
    skip_validation=False,        # 是否跳过验证
    processing_mode=BatchProcessingMode.PARALLEL,  # 关系处理模式
    on_progress=lambda percent, message: print(f"{percent}%: {message}")
)

# 访问结果
print(f"导入的实体数: {result['entity_count']}")
print(f"导入的关系数: {result['relation_count']}")
```

### 3.5 流式导入大数据集

```python
# 流式导入适用于大型数据集，避免一次性加载全部数据到内存
with open("large_dataset.jsonl", "rb") as stream:
    # 启动异步导入任务
    task_id = importer.import_streaming_data(
        stream=stream,
        format="jsonl",           # 数据格式
        task_type="entity",       # 任务类型（entity/relation/graph）
        create_embeddings=True,   # 创建向量嵌入
        processing_mode=BatchProcessingMode.CHUNKED,  # 处理模式
        on_progress=lambda percent, message: print(f"{percent}%: {message}")
    )

    print(f"启动流式导入任务: {task_id}")

# 稍后检查任务状态
task = importer.get_task(task_id)
print(f"任务状态: {task['status']}")
print(f"进度: {task['progress']}%")
print(f"已处理: {task['processed_items']}/{task['total_items']}")
```

### 3.6 任务管理

```python
# 获取任务状态
task = importer.get_task("task-123456789")

# 获取所有任务
all_tasks = importer.get_all_tasks(limit=10, offset=0)

# 取消正在运行的任务
result = importer.cancel_task("task-123456789")
print(f"任务取消: {'成功' if result else '失败'}")
```

## 4. 性能优化

### 4.1 处理模式选择

`BatchImporter` 支持三种处理模式，可根据需求选择：

1. **串行模式** (`SERIAL`)
   - 按顺序处理数据项
   - 适用于需要严格保持顺序的场景
   - 资源占用较低，但总体处理速度较慢

2. **并行模式** (`PARALLEL`)
   - 使用多线程并行处理数据项
   - 适用于独立数据项，无需保持顺序
   - 提供最高的吞吐量，但资源占用较高

3. **分块模式** (`CHUNKED`)
   - 将数据分成多个块，每个块内串行处理，块之间并行处理
   - 平衡资源使用和处理速度
   - 默认模式，适用于大多数场景

### 4.2 批处理大小调优

批处理大小对性能有显著影响：

- **太小的批处理大小**：增加事务开销，降低整体吞吐量
- **太大的批处理大小**：增加内存使用，可能导致超时或内存溢出
- **建议范围**：根据数据项大小和资源配置，一般在100至5000之间

### 4.3 向量嵌入优化

创建向量嵌入是资源密集型操作，可以通过以下方式优化：

- 只为需要语义搜索的实体创建嵌入
- 使用分批处理降低内存使用
- 对于大量实体，考虑单独处理向量嵌入（先导入实体，再创建嵌入）

### 4.4 流式处理

流式处理适用于非常大的数据集，具有以下优势：

- 不需要一次性将整个数据集加载到内存
- 支持长时间运行的导入任务
- 提供任务ID用于跟踪和管理

### 4.5 错误处理与重试

批量导入支持智能错误处理和重试机制：

- 对临时错误自动重试，使用指数退避策略
- 详细的错误报告，包括失败项和错误消息
- 跳过验证选项，允许部分数据导入

## 5. 注意事项与最佳实践

### 5.1 数据准备

- **唯一标识符**：确保实体具有唯一ID，或者让系统自动生成
- **数据清洗**：预先清洗数据，确保格式一致和有效
- **关系参考**：确保关系中的实体ID存在，或者先导入实体再导入关系
- **数据拆分**：对于非常大的数据集，考虑拆分为多个较小的文件

### 5.2 资源管理

- **内存使用**：监控导入过程中的内存使用，适当调整批处理大小
- **数据库连接**：确保数据库连接配置正确，尤其是导入大量数据时
- **磁盘空间**：向量存储可能占用大量磁盘空间，预先确保足够空间

### 5.3 事务管理

- 批量导入使用事务保证数据一致性
- 每个批次在一个事务中处理，失败时自动回滚
- 考虑数据库事务大小限制，调整批处理大小

### 5.4 性能测试

- 在生产环境使用前，使用小型数据集测试
- 逐步增加数据集大小，监控资源使用
- 尝试不同的处理模式和批处理大小，找到最优配置

### 5.5 字段映射

- 使用字段映射功能处理数据格式差异
- CSV格式特别适合使用字段映射，将CSV列名映射到实体属性
- 支持嵌套字段映射，例如 `{"old.nested.field": "new_field"}`

## 6. 示例和常见问题

### 6.1 完整使用示例

```python
from knowledge_graph.core.relation_manager import RelationManager, BatchProcessingMode
from knowledge_graph.core.vector_storage import VectorStorageManager
from knowledge_graph.core.graph_query import GraphQuery
from knowledge_graph.core.batch_importer import BatchImporter
from knowledge_graph.core.entity_model import EntityType
import time
import logging

# 配置日志
logging.basicConfig(level=logging.INFO)

# 初始化组件
relation_manager = RelationManager()
vector_storage = VectorStorageManager()
graph_query = GraphQuery(relation_manager, vector_storage)

# 创建导入器
importer = BatchImporter(
    relation_manager=relation_manager,
    vector_storage=vector_storage,
    graph_query=graph_query,
    max_workers=4,
    batch_size=500
)

# 进度回调函数
def progress_callback(percent, message):
    print(f"[{time.strftime('%H:%M:%S')}] {percent:.1f}% - {message}")

try:
    # 导入实体
    print("导入实体...")
    entity_result = importer.import_entities_from_file(
        file_path="data/entities.json",
        entity_type=EntityType.VULNERABILITY,
        create_embeddings=True,
        on_progress=progress_callback
    )

    print(f"实体导入结果: {entity_result['succeeded_items']}/{entity_result['total_items']} 成功")

    # 导入关系
    print("导入关系...")
    relation_result = importer.import_relations_from_file(
        file_path="data/relations.json",
        processing_mode=BatchProcessingMode.PARALLEL,
        on_progress=progress_callback
    )

    print(f"关系导入结果: {relation_result['succeeded_items']}/{relation_result['total_items']} 成功")

    # 验证导入结果
    print("验证导入结果...")
    if 'entity_ids' in entity_result and entity_result['entity_ids']:
        entity_id = entity_result['entity_ids'][0]
        entity = graph_query.get_entity(entity_id)
        print(f"查询实体: {entity.name if entity else 'Not found'}")

        # 查询关系
        relations = graph_query.get_entity_relations(entity_id)
        print(f"实体关系数: {len(relations)}")

    # 语义搜索
    if vector_storage.is_available():
        results = vector_storage.search(
            text="high severity vulnerability",
            limit=3
        )
        print(f"语义搜索结果: {results}")

except Exception as e:
    print(f"导入过程中出错: {e}")

finally:
    # 关闭资源
    importer.close()
    if hasattr(relation_manager, 'close'):
        relation_manager.close()
    if hasattr(vector_storage, 'close'):
        vector_storage.close()
```

### 6.2 常见问题与解决方法

**问题：导入大数据集时内存使用过高**

解决方法：
- 减小批处理大小（batch_size）
- 使用流式导入而非直接导入
- 增加分页导入，将数据集分成多个小文件
- 禁用向量嵌入创建，稍后单独处理

**问题：导入速度慢**

解决方法：
- 增加工作线程数（max_workers）
- 使用并行处理模式（PARALLEL）
- 优化数据库配置，如增加连接池大小
- 检查是否有索引争用，考虑延迟创建索引

**问题：导入失败**

解决方法：
- 检查错误消息和失败项
- 增加重试次数（retry_attempts）
- 对于临时性错误，增加重试延迟（retry_delay）
- 如果是验证错误，考虑使用skip_validation=True

**问题：导入后找不到数据**

解决方法：
- 检查导入结果中的entity_ids和relation_ids
- 验证实体ID的生成方式是否符合预期
- 检查图查询参数是否正确
- 确认数据库连接正确配置

**问题：向量搜索返回不相关结果**

解决方法：
- 检查文本表示的生成方式
- 增强实体描述和属性
- 使用更多维度的向量嵌入
- 优化相似度算法或模型

## 7. 可扩展性

`BatchImporter` 设计为可扩展的组件，可以通过以下方式进行扩展：

- **支持新的数据格式**：通过实现新的数据加载器
- **添加新的处理模式**：通过扩展BatchProcessingMode枚举
- **定制向量嵌入生成**：覆盖相关方法自定义文本表示和元数据
- **集成外部系统**：实现自定义导入源和目标

## 8. 性能指标

在典型配置下，以下是性能基准测试结果：

- **实体导入**：约5,000-10,000个实体/分钟（取决于属性复杂度）
- **关系导入**：约10,000-20,000个关系/分钟（并行模式）
- **向量嵌入创建**：约500-1,000个嵌入/分钟（取决于模型和文本长度）
- **完整图导入**：综合上述速率
- **流式导入**：与直接导入性能相近，但内存使用显著降低

## 9. 总结

批量导入功能是知识图谱系统的核心组件，提供高效、可靠的数据导入能力。通过选择适当的数据格式、处理模式和优化策略，可以实现大规模数据的高效导入。主要优势包括：

- 支持多种数据格式和处理模式
- 自动创建向量嵌入，支持语义搜索
- 高效的并行处理和内存管理
- 详细的任务跟踪和进度报告
- 健壮的错误处理和重试机制

无论是少量数据还是大规模数据集，批量导入功能都能提供一致、可靠的导入体验。
