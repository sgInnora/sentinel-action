#!/bin/bash
# Neo4j图数据库集成测试脚本

echo "=== Neo4j图数据库集成测试 ==="
echo "此脚本将启动Neo4j服务并执行性能测试"
echo

# 设置环境变量
export NEO4J_URI=bolt://localhost:7687
export NEO4J_USERNAME=neo4j
export NEO4J_PASSWORD=password

# 检查docker是否已安装
if ! command -v docker &> /dev/null; then
    echo "错误: 未找到Docker。请安装Docker后再运行此脚本。"
    exit 1
fi

# 检查docker-compose是否已安装
if ! command -v docker-compose &> /dev/null; then
    echo "错误: 未找到docker-compose。请安装docker-compose后再运行此脚本。"
    exit 1
fi

# 检查Neo4j容器是否已经运行
if docker ps | grep -q "innora-neo4j"; then
    echo "Neo4j容器已经在运行中"
else
    echo "启动Neo4j容器..."
    docker-compose -f docker-compose.neo4j.yml up -d

    # 等待Neo4j启动
    echo "等待Neo4j启动..."
    sleep 15

    # 检查是否成功启动
    if docker ps | grep -q "innora-neo4j"; then
        echo "Neo4j容器已成功启动"
    else
        echo "错误: Neo4j容器未能成功启动。请检查docker-compose.neo4j.yml文件。"
        exit 1
    fi
fi

# 执行性能测试
echo
echo "=== 执行Neo4j性能测试 ==="
echo "测试数据大小: small (1000个实体, 约5000个关系)"
echo

python3 knowledge_graph/tests/test_neo4j_performance.py --data-size small --batch-size 500 --test all --uri $NEO4J_URI --username $NEO4J_USERNAME --password $NEO4J_PASSWORD

echo
echo "=== 测试Cypher查询优化器 ==="
echo

# 创建测试查询文件
cat > /tmp/test_queries.cypher << EOF
// 查询1: 按实体ID查询
MATCH (e:Entity {id: "entity_1"})
RETURN e

// 查询2: 按关系类型查询
MATCH (source)-[r:RELATES_TO]->(target)
WHERE r.relation_type = "AFFECTS"
RETURN source, r, target LIMIT 100

// 查询3: 复杂关系过滤
MATCH (source:Entity)-[r]->(target:Entity)
WHERE source.name CONTAINS "entity" AND r.confidence > 0.7 AND r.weight < 1.5
RETURN source.id, r.relation_type, target.id, r.confidence, r.weight
ORDER BY r.confidence DESC

// 查询4: 路径查询
MATCH path = (source:Entity {id: "entity_10"})-[*1..3]-(target:Entity)
WHERE target.entity_type = "VULNERABILITY"
RETURN path LIMIT 50

// 查询5: 聚合查询
MATCH (source:Entity)-[r]->(target:Entity)
WHERE source.entity_type = "CODE_FUNCTION"
RETURN source.id, count(r) as relation_count
ORDER BY relation_count DESC
LIMIT 20
EOF

python3 knowledge_graph/cypher_query_optimizer.py --query-file /tmp/test_queries.cypher --analyze --uri $NEO4J_URI --username $NEO4J_USERNAME --password $NEO4J_PASSWORD

# 打开测试结果
echo
echo "=== 测试完成 ==="
echo "测试结果已保存到performance_results目录"
echo

# 找到最新的HTML报告
LATEST_REPORT=$(find performance_results -name "*.html" -type f -print0 | xargs -0 ls -t | head -n 1)

if [ -n "$LATEST_REPORT" ]; then
    echo "打开最新测试报告: $LATEST_REPORT"
    open "$LATEST_REPORT"
else
    echo "未找到HTML测试报告。"
fi

echo
echo "如需停止Neo4j容器，请运行: docker-compose -f docker-compose.neo4j.yml down"
echo
