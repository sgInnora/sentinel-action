#!/bin/bash
# Neo4j初始化脚本 - 用于创建索引和初始设置

set -e

# 等待Neo4j完全启动
until nc -z localhost 7687; do
  echo "等待Neo4j启动..."
  sleep 2
done

echo "Neo4j已启动，开始执行初始化..."

# 使用cypher-shell执行Cypher查询
# 注意: 生产环境需要设置正确的用户名和密码
CYPHER_SHELL="cypher-shell -u neo4j -p ${NEO4J_PASSWORD:-StrongProductionPassword123!}"

# 创建基本索引
echo "创建基本索引..."
$CYPHER_SHELL "CREATE INDEX entity_id_index IF NOT EXISTS FOR (n:Entity) ON (n.id)"
$CYPHER_SHELL "CREATE INDEX entity_name_index IF NOT EXISTS FOR (n:Entity) ON (n.name)"
$CYPHER_SHELL "CREATE INDEX entity_type_index IF NOT EXISTS FOR (n:Entity) ON (n.entity_type)"

# 创建关系索引
echo "创建关系索引..."
$CYPHER_SHELL "CREATE INDEX relation_id_index IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.id)"
$CYPHER_SHELL "CREATE INDEX relation_type_index IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.relationship_type)"

# 创建复合索引
echo "创建复合索引..."
$CYPHER_SHELL "CREATE INDEX entity_type_name_index IF NOT EXISTS FOR (n:Entity) ON (n.entity_type, n.name)"

# 配置数据库设置
echo "配置数据库设置..."
# 设置查询超时
$CYPHER_SHELL "CALL dbms.setConfigValue('dbms.transaction.timeout', '300s')"
# 启用查询日志
$CYPHER_SHELL "CALL dbms.setConfigValue('dbms.logs.query.enabled', 'true')"
$CYPHER_SHELL "CALL dbms.setConfigValue('dbms.logs.query.threshold', '500ms')"

echo "初始化完成!"
