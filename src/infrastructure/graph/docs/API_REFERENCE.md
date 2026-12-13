# 知识图谱推理引擎 API 参考

## 概述

本文档提供了知识图谱推理引擎的完整API参考，包括所有主要模块、类和方法的详细说明。这些API支持知识图谱的构建、查询、推理和集成功能。

## 目录

- [推理引擎核心](#推理引擎核心)
- [关系推理](#关系推理)
- [规则推理](#规则推理)
- [不确定性处理](#不确定性处理)
- [跨领域连接](#跨领域连接)
- [性能优化](#性能优化)
- [系统集成](#系统集成)
- [主要接口](#主要接口)

## 推理引擎核心

### KnowledgeGraphInferenceSystem

知识图谱推理系统是整个推理引擎的主入口，整合了所有功能模块，提供统一的接口。

```python
from core.inference.integration_module import KnowledgeGraphInferenceSystem

system = KnowledgeGraphInferenceSystem(
    relation_manager=None,  # 可选，关系管理器
    graph_query=None,       # 可选，图查询
    vector_storage=None,    # 可选，向量存储
    config={}               # 可选，配置参数
)
```

#### 主要方法

```python
# 执行推理
chain_id = system.perform_inference(
    source_id="entity123",             # 源实体ID
    reasoning_types=["relation", "rule"],  # 推理类型
    strategy="parallel",               # 推理策略
    params={}                          # 附加参数
)

# 获取推理结果
results = system.get_inference_results(chain_id)

# 获取推理状态
status = system.get_inference_status(chain_id)

# 分析关系路径
path_analysis = system.analyze_relation_paths(
    source_id="entity1",    # 源实体ID
    target_id="entity2",    # 目标实体ID
    method="semantic_paths", # 分析方法
    max_depth=3,            # 最大路径深度
    max_paths=10            # 最大路径数量
)

# 预测关系
relation_prediction = system.predict_relation(
    source_id="entity1",     # 源实体ID
    target_id="entity2",     # 目标实体ID
    relation_type="similar_to" # 关系类型
)

# 应用规则集
rule_results = system.apply_rule_set(
    entity_id="entity1",     # 实体ID
    rule_set_name="knowledge_rules", # 规则集名称
    context={}               # 上下文数据
)

# 推荐规则
recommended_rules = system.recommend_rules(
    entity_id="entity1",     # 实体ID
    max_count=5              # 最大推荐规则数量
)

# 创建规则模板
template_id = system.create_rule_template(
    template_type="entity_attribute", # 模板类型
    name="EntityAttributeRule",     # 模板名称
    description="检查实体属性值",      # 模板描述
    parameters={},                   # 参数定义
    template_code="...",            # 模板代码
    tags=["entity", "attribute"]    # 标签
)

# 创建规则集
success = system.create_rule_set(
    name="knowledge_rules",  # 规则集名称
    description="知识推理规则集" # 规则集描述
)

# 向规则集添加规则
version = system.add_rule_to_set(
    rule_set_name="knowledge_rules", # 规则集名称
    rule_id="rule1",                # 规则ID
    rule_def={}                     # 规则定义
)

# 实例化模板
rule_def = system.instantiate_template(
    template_id="template1",  # 模板ID
    param_values={}           # 参数值
)

# 查找跨领域连接
connections = system.find_cross_domain_connections(
    source_id="entity1",      # 源实体ID
    domains=["医疗", "金融"],  # 目标领域
    max_connections=10        # 最大连接数
)

# 评估不确定性
uncertainty_result = system.evaluate_uncertainty(result)

# 执行集成知识查询
query_result = system.perform_integrated_knowledge_query(
    query_text="环保技术在智能城市中的应用", # 查询文本
    include_ai=True                     # 是否包含AI分析
)

# 验证知识陈述
verification = system.verify_knowledge_statement(
    statement="环保技术可以减少智能城市的能源消耗" # 知识陈述
)

# 获取系统指标
metrics = system.get_system_metrics()

# 清除缓存
system.clear_caches()

# 关闭系统
system.close()
```

### EnhancedInferenceEngine

增强的推理引擎，提供高级推理能力。

```python
from core.inference.inference_engine_enhancement import EnhancedInferenceEngine

engine = EnhancedInferenceEngine(
    relation_manager=relation_manager,
    graph_query=graph_query,
    vector_storage=vector_storage,
    config={}
)
```

#### 主要方法

```python
# 处理推理请求
chain_id = engine.process_inference_request(request)

# 获取推理结果
results = engine.get_inference_results(chain_id)

# 获取链状态
status = engine.get_chain_status(chain_id)

# 添加推理链
chain_id = engine.add_inference_chain(chain)

# 获取性能指标
metrics = engine.get_performance_metrics()
```

## 关系推理

### RelationInferenceEnhancement

关系推理增强模块，提供高级关系推理能力。

```python
from core.inference.relation_inference_enhancement import RelationInferenceEnhancement

relation_inference = RelationInferenceEnhancement(
    relation_manager=relation_manager,
    graph_query=graph_query,
    config={}
)
```

#### 主要方法

```python
# 执行关系推理
results = relation_inference.infer_relations(
    source_id="entity1",  # 源实体ID
    params={},            # 参数
    context={}            # 上下文
)

# 推理传递关系
transitive_relations = relation_inference.infer_transitive_relations(
    source_id="entity1",      # 源实体ID
    relation_types=["is_a"],  # 关系类型
    max_depth=3               # 最大深度
)

# 推理对称关系
symmetric_relations = relation_inference.infer_symmetric_relations(
    source_id="entity1",         # 源实体ID
    relation_types=["similar_to"] # 关系类型
)

# 推理复合关系
compound_relations = relation_inference.infer_compound_relations(
    source_id="entity1",  # 源实体ID
    compound_rules=[],    # 复合规则
    context={}            # 上下文
)

# 推理可能关系
potential_relations = relation_inference.infer_potential_relations(
    source_id="entity1",  # 源实体ID
    target_id="entity2",  # 目标实体ID
    min_confidence=0.5    # 最小置信度
)

# 基于向量相似度推理关系
vector_relations = relation_inference.infer_relations_by_vector_similarity(
    source_id="entity1",  # 源实体ID
    threshold=0.7,        # 相似度阈值
    top_k=10              # 最大结果数
)

# 动态调整关系权重
relation_inference.adjust_relation_weights(
    relation_id="relation1",  # 关系ID
    context={},               # 上下文
    feedback=1                # 反馈（正/负）
)
```

## 规则推理

### RuleReasoningEnhancement

规则推理增强模块，提供高级规则推理能力。

```python
from core.inference.rule_engine_enhancement_extension import RuleReasoningEnhancement

rule_reasoning = RuleReasoningEnhancement(config={})
```

#### 主要方法

```python
# 初始化规则冲突检测器
conflict_detector = rule_reasoning.initialize_conflict_detector(strategy="priority")

# 初始化规则依赖管理器
dependency_manager = rule_reasoning.initialize_dependency_manager()

# 初始化规则链
rule_chain = rule_reasoning.create_rule_chain(
    rules=[rule1, rule2],  # 规则列表
    execution_mode="sequential"  # 执行模式
)

# 检测规则冲突
conflicts = rule_reasoning.detect_conflicts(rules)

# 解决规则冲突
resolved_rules = rule_reasoning.resolve_conflicts(
    rules=rules,  # 规则列表
    strategy="priority"  # 解决策略
)

# 分析规则依赖
dependencies = rule_reasoning.analyze_dependencies(rules)

# 排序规则
sorted_rules = rule_reasoning.sort_rules_by_dependency(rules)

# 执行规则链
results = rule_reasoning.execute_rule_chain(
    rule_chain=chain,  # 规则链
    context={},        # 执行上下文
    entity_id="entity1"  # 实体ID
)

# 从模板生成规则
rule = rule_reasoning.generate_rule_from_template(
    template=template,  # 规则模板
    parameters={}       # 参数值
)

# 获取执行监控数据
stats = rule_reasoning.get_execution_statistics()

# 监控规则执行
rule_reasoning.monitor_rule_execution(
    rule_id="rule1",  # 规则ID
    start_time=start_time,  # 开始时间
    end_time=end_time,      # 结束时间
    success=True,           # 是否成功
    context={}              # 上下文
)
```

### EnhancedRuleEngine

增强的规则引擎，提供高级规则引擎功能。

```python
from core.inference.rule_engine_enhancement import EnhancedRuleEngine

rule_engine = EnhancedRuleEngine(config={})
```

#### 主要方法

```python
# 添加规则
rule_engine.add_rule(rule)

# 添加复合规则
rule_engine.add_compound_rule(compound_rule)

# 执行规则
result = rule_engine.execute_rule(
    rule_id="rule1",  # 规则ID
    entity_id="entity1",  # 实体ID
    context={}  # 上下文
)

# 批量执行规则
results = rule_engine.execute_rules(
    rule_ids=["rule1", "rule2"],  # 规则ID列表
    entity_id="entity1",  # 实体ID
    context={}  # 上下文
)

# 获取规则
rule = rule_engine.get_rule(rule_id="rule1")

# 获取所有规则
all_rules = rule_engine.get_all_rules()

# 移除规则
rule_engine.remove_rule(rule_id="rule1")

# 更新规则
rule_engine.update_rule(rule_id="rule1", rule_def={})
```

## 不确定性处理

### EnhancedUncertaintyHandler

增强的不确定性处理器，提供高级不确定性处理能力。

```python
from core.inference.uncertainty_enhancement import EnhancedUncertaintyHandler

uncertainty_handler = EnhancedUncertaintyHandler(config={})
```

#### 主要方法

```python
# 处理结果
enhanced_result = uncertainty_handler.process_result(
    result=inference_result,  # 推理结果
    advanced_analysis=True    # 是否进行高级分析
)

# 计算置信度
confidence = uncertainty_handler.calculate_confidence(
    result=inference_result,  # 推理结果
    model="bayesian"          # 不确定性模型
)

# 计算贝叶斯不确定性
bayesian_result = uncertainty_handler.bayesian_uncertainty(
    prior=0.5,              # 先验概率
    evidence=[],            # 证据列表
    likelihood_func=None    # 似然函数
)

# 计算模糊不确定性
fuzzy_result = uncertainty_handler.fuzzy_uncertainty(
    value=0.7,              # 值
    membership_func=None    # 隶属度函数
)

# 计算证据理论不确定性
ds_result = uncertainty_handler.dempster_shafer_uncertainty(
    mass_functions=[],     # 质量函数
    combination_rule=None  # 组合规则
)

# 计算熵不确定性
entropy_result = uncertainty_handler.entropy_uncertainty(
    probabilities=[0.3, 0.5, 0.2]  # 概率分布
)

# 组合不确定性模型
combined_result = uncertainty_handler.combine_uncertainty_models(
    models_results=[],  # 各模型结果
    weights=[]          # 权重
)
```

## 跨领域连接

### EnhancedCrossDomainConnector

增强的跨领域连接器，提供高级跨领域连接能力。

```python
from core.inference.domain_transfer_enhancement import EnhancedCrossDomainConnector

cross_domain = EnhancedCrossDomainConnector(
    relation_manager=relation_manager,
    graph_query=graph_query,
    vector_storage=vector_storage,
    config={}
)
```

#### 主要方法

```python
# 查找连接
connections = cross_domain.find_connections(
    source_id="entity1",      # 源实体ID
    domains=["医疗", "金融"],  # 目标领域
    max_connections=10        # 最大连接数
)

# 映射本体
mapping = cross_domain.map_ontologies(
    source_ontology={},  # 源本体
    target_ontology={},  # 目标本体
    mapping_strategy="semantic"  # 映射策略
)

# 识别领域
domain = cross_domain.recognize_domain(
    entity_id="entity1",  # 实体ID
    context={}            # 上下文
)

# 转移知识
transfer_result = cross_domain.transfer_knowledge(
    source_id="entity1",      # 源实体ID
    target_domain="金融",     # 目标领域
    knowledge_type="rules"    # 知识类型
)

# 查找多跳路径
paths = cross_domain.find_multihop_paths(
    source_id="entity1",     # 源实体ID
    target_id="entity2",     # 目标实体ID
    max_hops=3,              # 最大跳数
    cross_domain=True        # 是否跨领域
)

# 学习关系权重
weights = cross_domain.learn_relation_weights(
    training_data=[],  # 训练数据
    learning_rate=0.01,  # 学习率
    epochs=100           # 训练轮数
)

# 应用领域规则
results = cross_domain.apply_domain_rules(
    entity_id="entity1",  # 实体ID
    domain="医疗",        # 领域
    rule_types=[]         # 规则类型
)
```

## 性能优化

### PerformanceOptimizationModule

性能优化模块，提供各种性能优化功能。

```python
from core.inference.performance_optimization import PerformanceOptimizationModule

performance_optimization = PerformanceOptimizationModule(config={})
```

#### 主要方法

```python
# 并行处理推理任务
results = performance_optimization.process_inference_parallel(
    tasks=[],           # 任务列表
    max_workers=10,     # 最大工作线程数
    timeout=60          # 超时（秒）
)

# 缓存结果
cached_result = performance_optimization.cache_result(
    key="query1",       # 缓存键
    result=result,      # 结果
    ttl=3600            # 生存时间（秒）
)

# 获取缓存结果
result = performance_optimization.get_cached_result(
    key="query1"        # 缓存键
)

# 优化大规模图操作
optimized_result = performance_optimization.optimize_large_graph_operation(
    operation=operation,  # 操作函数
    graph_size=1000000,   # 图大小
    strategy="partition"  # 优化策略
)

# 优化查询
optimized_query = performance_optimization.optimize_query(
    query=query,         # 查询
    context={}           # 上下文
)

# 监控资源使用
usage = performance_optimization.monitor_resource_usage()

# 动态分配资源
performance_optimization.allocate_resources_dynamically(
    task_priority=priority,  # 任务优先级
    available_resources={}   # 可用资源
)
```

### QueryOptimizationManager

查询优化管理器，提供查询优化功能。

```python
from core.inference.performance_optimization import QueryOptimizationManager

query_optimizer = QueryOptimizationManager(config={})
```

#### 主要方法

```python
# 优化查询
optimized_query = query_optimizer.optimize_query(
    query=query,       # 查询
    params={},         # 参数
    context={}         # 上下文
)

# 重写查询
rewritten_query = query_optimizer.rewrite_query(
    query=query,       # 查询
    rules=[]           # 重写规则
)

# 生成执行计划
plan = query_optimizer.generate_execution_plan(
    query=query,       # 查询
    params={}          # 参数
)

# 获取优化统计
stats = query_optimizer.get_optimization_stats()
```

## 系统集成

### SystemIntegration

系统集成组件，提供与外部系统集成的功能。

```python
from core.inference.system_integration import SystemIntegration

system_integration = SystemIntegration(config={})
```

#### 主要方法

```python
# 初始化系统
success = system_integration.initialize()

# 集成推理组件
success = system_integration.integrate_inference_components()

# 执行知识查询
result = system_integration.perform_knowledge_query(
    query_text="环保技术在智能城市中的应用",  # 查询文本
    include_vectors=True,                  # 是否包含向量结果
    include_ai_verification=True           # 是否包含AI验证
)

# 验证知识陈述
verification = system_integration.verify_knowledge_statement(
    statement="环保技术可以减少智能城市的能源消耗"  # 知识陈述
)

# 获取系统指标
metrics = system_integration.get_system_metrics()

# 关闭系统
success = system_integration.shutdown()
```

### Neo4jIntegration

Neo4j集成组件，提供与Neo4j数据库的集成功能。

```python
from core.inference.system_integration import Neo4jIntegration, IntegrationConfig, IntegrationType

neo4j_config = IntegrationConfig(
    integration_type=IntegrationType.NEO4J,
    connection_params={
        "uri": "bolt://localhost:7687",
        "username": "neo4j",
        "password": "password"
    }
)

neo4j_integration = Neo4jIntegration(neo4j_config)
```

#### 主要方法

```python
# 执行查询
result = neo4j_integration.execute_query(
    query="MATCH (n) RETURN n LIMIT 10",  # Cypher查询
    params={},                            # 查询参数
    read_only=True,                       # 是否只读
    cache=True                            # 是否使用缓存
)

# 批量操作
results = neo4j_integration.batch_operation(
    operations=[
        ("CREATE (n:Test {name: $name})", {"name": "test1"}),
        ("CREATE (n:Test {name: $name})", {"name": "test2"})
    ]
)

# 优化查询
optimized_query = neo4j_integration.optimize_query(
    query="MATCH (n) RETURN n",  # Cypher查询
    params={}                    # 查询参数
)

# 清除缓存
neo4j_integration.clear_cache()

# 预热缓存
neo4j_integration.warmup_cache(
    common_queries=[
        ("MATCH (n:Person) RETURN count(n)", {}),
        ("MATCH (n:Organization) RETURN count(n)", {})
    ]
)
```

### VectorStorageIntegration

向量存储集成组件，提供与向量存储系统的集成功能。

```python
from core.inference.system_integration import VectorStorageIntegration, IntegrationConfig, IntegrationType

vector_config = IntegrationConfig(
    integration_type=IntegrationType.VECTOR_STORAGE,
    connection_params={
        "collection_name": "knowledge_graph",
        "embedding_dimension": 1536,
        "persistence_path": "./vector_db"
    }
)

vector_integration = VectorStorageIntegration(vector_config)
```

#### 主要方法

```python
# 添加向量
success = vector_integration.add_vectors(
    texts=["文本1", "文本2"],              # 文本列表
    metadata=[{"domain": "医疗"}, {"domain": "金融"}],  # 元数据
    ids=["id1", "id2"]                   # ID列表
)

# 搜索相似向量
results = vector_integration.search_similar(
    query="医疗知识图谱",    # 查询文本
    top_k=5,              # 返回结果数量
    filter_metadata={"domain": "医疗"},  # 过滤条件
    cache=True            # 是否使用缓存
)

# 混合搜索
results = vector_integration.hybrid_search(
    query="医疗知识图谱",    # 查询文本
    top_k=5,              # 返回结果数量
    filter_metadata={"domain": "医疗"}   # 过滤条件
)

# 清除缓存
vector_integration.clear_cache()

# 删除向量
success = vector_integration.delete_vectors(
    ids=["id1", "id2"]    # 要删除的ID列表
)

# 更新向量
success = vector_integration.update_vectors(
    texts=["新文本1", "新文本2"],           # 新文本列表
    metadata=[{"domain": "医疗"}, {"domain": "金融"}],  # 新元数据
    ids=["id1", "id2"]                  # 要更新的ID列表
)
```

### AIModelIntegration

AI模型集成组件，提供与AI模型的集成功能。

```python
from core.inference.system_integration import AIModelIntegration, IntegrationConfig, IntegrationType, ModelType

ai_config = IntegrationConfig(
    integration_type=IntegrationType.AI_MODEL,
    connection_params={
        "model_type": ModelType.LLM,
        "model_provider": "openai",
        "model_name": "gpt-4",
        "api_key": "your-api-key"
    }
)

ai_integration = AIModelIntegration(ai_config)
```

#### 主要方法

```python
# 生成文本
response = ai_integration.generate_text(
    prompt="解释知识图谱的应用场景",     # 提示
    system_prompt="你是一个知识图谱专家", # 系统提示
    cache=True                        # 是否使用缓存
)

# 提取实体
entities = ai_integration.extract_entities(
    text="谷歌和微软都在研发大型知识图谱项目"  # 文本
)

# 提取关系
relations = ai_integration.extract_relations(
    text="谷歌和微软都在研发大型知识图谱项目"  # 文本
)

# 验证知识
verification = ai_integration.verify_knowledge(
    statement="知识图谱可以用于推荐系统"  # 知识陈述
)

# 清除缓存
ai_integration.clear_cache()
```

### UnifiedAnalysisEngine

统一分析引擎，提供跨多个系统的协调查询和分析功能。

```python
from core.inference.system_integration import UnifiedAnalysisEngine

analysis_engine = UnifiedAnalysisEngine(
    neo4j_integration=neo4j_integration,
    vector_integration=vector_integration,
    ai_integration=ai_integration
)
```

#### 主要方法

```python
# 执行丰富的知识查询
result = analysis_engine.enriched_knowledge_query(
    query="知识图谱技术",      # 查询文本
    include_vectors=True,     # 是否包含向量结果
    include_ai_verification=True  # 是否包含AI验证
)

# 执行异步多系统查询
result = await analysis_engine.async_multi_system_query(
    query="知识图谱技术"       # 查询文本
)

# 执行多系统查询
result = analysis_engine.multi_system_query(
    query="知识图谱技术"       # 查询文本
)

# 执行知识验证流水线
result = analysis_engine.knowledge_verification_pipeline(
    statement="知识图谱可以用于推荐系统"  # 知识陈述
)
```

### APIService

API服务，提供对外的API接口。

```python
from core.inference.system_integration import APIService

api_service = APIService(
    analysis_engine=analysis_engine
)
```

#### 主要方法

```python
# 查询知识
result = api_service.query_knowledge(
    query="知识图谱技术",      # 查询文本
    include_vectors=True,     # 是否包含向量结果
    include_ai_verification=True  # 是否包含AI验证
)

# 验证陈述
result = api_service.verify_statement(
    statement="知识图谱可以用于推荐系统"  # 知识陈述
)

# 并行查询
result = api_service.parallel_query(
    query="知识图谱技术"       # 查询文本
)

# 获取API指标
metrics = api_service.get_api_metrics()
```

## 主要接口

### 推理请求接口

```python
from core.inference.inference_engine_enhancement import InferenceRequest, InferenceStrategy, ReasoningType

# 创建推理请求
request = InferenceRequest(
    source_id="entity1",     # 源实体ID
    reasoning_types=[ReasoningType.RELATION, ReasoningType.RULE],  # 推理类型
    strategy=InferenceStrategy.PARALLEL,  # 推理策略
    params={}                # 附加参数
)
```

### 推理结果接口

```python
from core.inference.inference_engine import InferenceResult

# 创建推理结果
result = InferenceResult(
    result_id="result1",     # 结果ID
    source_id="entity1",     # 源实体ID
    target_id="entity2",     # 目标实体ID
    relation_type="similar_to",  # 关系类型
    confidence=0.85,         # 置信度
    evidence=[],             # 证据
    metadata={}              # 元数据
)

# 转换为字典
result_dict = result.to_dict()

# 从字典创建
result = InferenceResult.from_dict(result_dict)
```

### 规则接口

```python
from core.inference.rule_engine import Rule
from core.inference.rule_engine_enhancement import EnhancedRule, RuleCondition, RuleAction

# 创建规则条件
condition = RuleCondition(
    type="attribute_equals",  # 条件类型
    parameters={              # 条件参数
        "attribute": "category",
        "value": "technology"
    }
)

# 创建规则动作
action = RuleAction(
    type="add_relation",      # 动作类型
    parameters={              # 动作参数
        "relation_type": "related_to",
        "target_id": "entity2"
    }
)

# 创建增强规则
rule = EnhancedRule(
    rule_id="rule1",          # 规则ID
    name="Tech Category Rule", # 规则名称
    description="为技术类实体添加关联", # 规则描述
    conditions=[condition],   # 条件列表
    actions=[action],         # 动作列表
    priority=10,              # 优先级
    enabled=True              # 是否启用
)
```

### 规则模板接口

```python
from core.inference.rule_engine_completion import RuleTemplate, RuleTemplateType

# 创建规则模板
template = RuleTemplate(
    template_id="template1",                     # 模板ID
    template_type=RuleTemplateType.ENTITY_ATTRIBUTE,  # 模板类型
    name="Entity Attribute Template",            # 模板名称
    description="基于实体属性创建规则的模板",       # 模板描述
    parameters={                                 # 参数定义
        "attribute": {
            "type": "string",
            "description": "要检查的属性名称"
        },
        "value": {
            "type": "any",
            "description": "要匹配的属性值"
        }
    },
    template_code="...",                        # 模板代码
    tags=["entity", "attribute"]                # 标签
)
```

### 规则集接口

```python
from core.inference.rule_engine_completion import VersionedRuleSet

# 创建规则集
rule_set = VersionedRuleSet(
    name="knowledge_rules",    # 规则集名称
    description="知识推理规则集", # 规则集描述
)

# 添加规则
version = rule_set.add_rule(
    rule_id="rule1",           # 规则ID
    rule_def={}                # 规则定义
)

# 获取规则
rule = rule_set.get_rule(
    rule_id="rule1",           # 规则ID
    version="1.0"              # 版本
)

# 获取活跃规则
active_rules = rule_set.get_active_rules()
```

### 路径分析接口

```python
from core.inference.relation_inference_completion import PathAnalysisMethod, RelationPathAnalysisResult

# 创建路径分析结果
path_result = RelationPathAnalysisResult(
    source_id="entity1",                      # 源实体ID
    target_id="entity2",                      # 目标实体ID
    method=PathAnalysisMethod.SEMANTIC_PATHS,  # 分析方法
    paths=[],                                 # 路径列表
    stats={},                                 # 统计信息
    execution_time=0.5                        # 执行时间（秒）
)
```

### 跨领域连接接口

```python
from core.inference.domain_transfer_enhancement import DomainConnection, ConnectionResult

# 创建域连接
connection = DomainConnection(
    source_id="entity1",      # 源实体ID
    target_id="entity2",      # 目标实体ID
    source_domain="医疗",     # 源领域
    target_domain="金融",     # 目标领域
    connection_type="relates_to",  # 连接类型
    similarity=0.85,          # 相似度
    path=[],                  # 连接路径
    metadata={}               # 元数据
)

# 创建连接结果
result = ConnectionResult(
    source_id="entity1",      # 源实体ID
    connections=[connection], # 连接列表
    execution_time=0.5,       # 执行时间（秒）
    query_metadata={}         # 查询元数据
)

# 转换为字典
result_dict = result.to_dict()
```

### 集成配置接口

```python
from core.inference.system_integration import IntegrationConfig, IntegrationType

# 创建集成配置
config = IntegrationConfig(
    integration_type=IntegrationType.NEO4J,  # 集成类型
    connection_params={                      # 连接参数
        "uri": "bolt://localhost:7687",
        "username": "neo4j",
        "password": "password"
    },
    retry_attempts=3,                        # 重试次数
    timeout_seconds=30,                      # 超时时间（秒）
    batch_size=100,                          # 批处理大小
    cache_enabled=True,                      # 是否启用缓存
    cache_ttl_seconds=3600,                  # 缓存生存时间（秒）
    connection_pool_size=10,                 # 连接池大小
    connection_timeout=5                     # 连接超时（秒）
)
```

## 配置参数

所有主要组件都支持通过配置参数进行定制。下面是一些常用的配置参数：

### 推理引擎配置

```python
inference_engine_config = {
    "max_inference_depth": 5,            # 最大推理深度
    "max_inference_results": 100,        # 最大推理结果数
    "default_confidence_threshold": 0.5, # 默认置信度阈值
    "enable_incremental_inference": True, # 启用增量推理
    "cache_enabled": True,               # 启用缓存
    "cache_ttl_seconds": 3600,           # 缓存生存时间（秒）
}
```

### 关系推理配置

```python
relation_inference_config = {
    "max_transitive_depth": 3,           # 最大传递深度
    "symmetric_relations": ["similar_to", "related_to"],  # 对称关系
    "transitive_relations": ["is_a", "part_of"],  # 传递关系
    "compound_relation_rules": [],       # 复合关系规则
    "vector_similarity_threshold": 0.7,  # 向量相似度阈值
    "enable_weight_adjustment": True,    # 启用权重调整
}
```

### 规则引擎配置

```python
rule_engine_config = {
    "max_rule_chain_depth": 10,          # 最大规则链深度
    "default_rule_priority": 5,          # 默认规则优先级
    "conflict_resolution_strategy": "priority",  # 冲突解决策略
    "enable_rule_caching": True,         # 启用规则缓存
    "rule_execution_timeout": 60,        # 规则执行超时（秒）
    "parallel_rule_execution": True,     # 并行规则执行
}
```

### 不确定性处理配置

```python
uncertainty_config = {
    "default_model": "bayesian",         # 默认不确定性模型
    "model_weights": {                   # 模型权重
        "bayesian": 0.4,
        "fuzzy": 0.3,
        "dempster_shafer": 0.2,
        "entropy": 0.1
    },
    "advanced_analysis_enabled": True,   # 启用高级分析
    "confidence_calibration_factor": 1.0, # 置信度校准因子
}
```

### 跨领域连接配置

```python
cross_domain_config = {
    "max_connections": 10,               # 最大连接数
    "similarity_threshold": 0.6,         # 相似度阈值
    "max_path_length": 3,                # 最大路径长度
    "ontology_mapping_strategy": "semantic",  # 本体映射策略
    "domain_recognition_methods": ["attribute", "content", "relation"],  # 领域识别方法
    "learning_rate": 0.01,               # 学习率
    "training_epochs": 100,              # 训练轮数
}
```

### 性能优化配置

```python
performance_config = {
    "parallel_workers": 10,              # 并行工作线程数
    "cache_size": 1000,                  # 缓存大小
    "cache_ttl_seconds": 3600,           # 缓存生存时间（秒）
    "large_graph_strategy": "partition", # 大图策略
    "query_optimization_enabled": True,  # 启用查询优化
    "adaptive_resource_allocation": True, # 自适应资源分配
}
```

### 系统集成配置

```python
system_integration_config = {
    "neo4j": {                           # Neo4j配置
        "uri": "bolt://localhost:7687",
        "username": "neo4j",
        "password": "password",
        "connection_pool_size": 10,
        "connection_timeout": 5,
        "cache_enabled": True,
        "cache_ttl_seconds": 3600,
        "retry_attempts": 3
    },
    "vector_storage": {                  # 向量存储配置
        "collection_name": "knowledge_graph",
        "embedding_dimension": 1536,
        "persistence_path": "./vector_db",
        "cache_enabled": True,
        "cache_ttl_seconds": 1800
    },
    "ai_model": {                        # AI模型配置
        "model_provider": "openai",
        "model_name": "gpt-4",
        "api_key": "your-api-key",
        "max_tokens": 1000,
        "temperature": 0.0,
        "cache_enabled": True,
        "cache_ttl_seconds": 86400
    }
}
```

## 错误处理

推理引擎API提供了标准化的错误处理机制。常见的错误类型包括：

```python
# 推理引擎错误
class InferenceEngineError(Exception):
    """推理引擎基础错误"""
    pass

# 关系推理错误
class RelationInferenceError(InferenceEngineError):
    """关系推理错误"""
    pass

# 规则引擎错误
class RuleEngineError(InferenceEngineError):
    """规则引擎错误"""
    pass

# 不确定性处理错误
class UncertaintyHandlerError(InferenceEngineError):
    """不确定性处理错误"""
    pass

# 跨领域连接错误
class CrossDomainConnectorError(InferenceEngineError):
    """跨领域连接错误"""
    pass

# 性能优化错误
class PerformanceOptimizationError(InferenceEngineError):
    """性能优化错误"""
    pass

# 系统集成错误
class SystemIntegrationError(InferenceEngineError):
    """系统集成错误"""
    pass

# Neo4j集成错误
class Neo4jIntegrationError(SystemIntegrationError):
    """Neo4j集成错误"""
    pass

# 向量存储集成错误
class VectorStorageIntegrationError(SystemIntegrationError):
    """向量存储集成错误"""
    pass

# AI模型集成错误
class AIModelIntegrationError(SystemIntegrationError):
    """AI模型集成错误"""
    pass
```

## 版本兼容性

本API参考适用于知识图谱推理引擎 v1.0.0 及以上版本。API设计遵循语义化版本控制原则，次要版本更新（如 v1.1.0）保持向后兼容性，主要版本更新（如 v2.0.0）可能引入不兼容的变更。
