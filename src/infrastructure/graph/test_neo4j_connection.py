#!/usr/bin/env python3
"""
测试与Neo4j的连接
"""

import os
import sys


print(f"Python版本: {sys.version}")

try:
    from neo4j import GraphDatabase

    print("成功导入Neo4j驱动")

    # 连接参数
    uri = os.environ.get("NEO4J_URI", "bolt://192.168.80.2:7687")
    username = os.environ.get("NEO4J_USERNAME", "neo4j")
    password = os.environ.get("NEO4J_PASSWORD", "")

    # 尝试连接
    try:
        driver = GraphDatabase.driver(uri, auth=(username, password))
        print("创建驱动成功")

        # 测试连接
        with driver.session() as session:
            result = session.run("RETURN 'Neo4j连接测试成功' AS message")
            record = result.single()
            print(record["message"])

        # 关闭连接
        driver.close()
        print("驱动关闭成功")

    except Exception as e:
        print(f"连接Neo4j时出错: {e}")

except ImportError as e:
    print(f"导入Neo4j驱动失败: {e}")
    print("请确保已安装neo4j驱动: pip install neo4j")
