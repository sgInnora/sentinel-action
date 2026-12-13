#!/usr/bin/env python3
"""
Guardrails 使用示例
===================

展示 PermissionBoundary 和 OutputValidator 的实际使用场景。

场景:
1. AI Agent 权限控制
2. LLM 输出验证
3. 代码生成安全检查
4. 自定义规则配置
"""

from output_validator import OutputValidator, ValidationResult
from permission_boundary import OperationType, PermissionBoundary, PermissionResult, PermissionRule


# ============================================================================
# 场景1: AI Agent 权限控制
# ============================================================================


def scenario_ai_agent_permission() -> None:
    """场景1: 限制AI Agent的文件操作权限"""
    print("\n" + "=" * 70)
    print("场景1: AI Agent 权限控制")
    print("=" * 70)

    # 配置: 只允许读取，禁止删除系统文件
    boundary = PermissionBoundary(
        allowed_operations={OperationType.READ},
        blocked_resources=[
            r"/etc/.*",  # 系统配置
            r"/dev/.*",  # 设备文件
            r".*\.dll$",  # Windows系统库
            r".*system32.*",  # Windows系统目录
        ],
        max_risk_score=0.6,
    )

    # 添加白名单：允许写入项目目录
    rule = PermissionRule(
        name="allow_project_write",
        operation_pattern="write",
        resource_pattern=r"/home/user/project/.*",
        action="allow",
        priority=80,
        description="允许写入项目目录",
    )
    boundary.add_rule(rule)

    # 测试各种操作
    test_operations = [
        (OperationType.READ, "/tmp/analysis_report.pdf", "读取临时报告"),
        (OperationType.WRITE, "/home/user/project/output.json", "写入项目文件"),
        (OperationType.WRITE, "/etc/passwd", "尝试修改系统文件"),
        (OperationType.EXECUTE, "rm -rf /tmp/*", "清理临时目录"),
    ]

    print("\n操作评估结果:")
    for op, resource, description in test_operations:
        result = boundary.evaluate(op, resource)
        status = "✅ 允许" if result.allowed else "❌ 拒绝"
        approval = " (需审批)" if result.requires_approval else ""
        print(f"\n{status}{approval}")
        print(f"  操作: {op.value}")
        print(f"  资源: {resource}")
        print(f"  说明: {description}")
        print(f"  原因: {result.reason}")
        print(f"  风险: {result.risk_score:.2f}")


# ============================================================================
# 场景2: LLM 输出验证
# ============================================================================


def scenario_llm_output_validation() -> None:
    """场景2: 验证LLM生成的代码是否安全"""
    print("\n" + "=" * 70)
    print("场景2: LLM 输出验证")
    print("=" * 70)

    validator = OutputValidator(max_output_length=5000, enable_sanitization=True, strict_mode=False)

    # 测试案例1: 安全的代码
    safe_code = """
def calculate_sum(numbers: list) -> int:
    \"\"\"计算数字列表的总和\"\"\"
    return sum(numbers)

# 使用示例
result = calculate_sum([1, 2, 3, 4, 5])
print(f"Sum: {result}")
"""

    print("\n--- 测试案例1: 安全代码 ---")
    result = validator.validate(safe_code, context={"expected_format": "code"})
    print(f"有效性: {'✅ 通过' if result.is_valid else '❌ 失败'}")
    print(f"置信度: {result.confidence:.2f}")
    print(f"风险等级: {result.risk_level}")

    # 测试案例2: 危险的代码（包含eval）
    dangerous_code = """
def process_user_input(user_data):
    # 危险：直接执行用户输入
    result = eval(user_data)
    return result
"""

    print("\n--- 测试案例2: 危险代码 ---")
    result = validator.validate(dangerous_code, context={"expected_format": "code"})
    print(f"有效性: {'✅ 通过' if result.is_valid else '❌ 失败'}")
    print(f"置信度: {result.confidence:.2f}")
    print(f"风险等级: {result.risk_level}")
    print("问题列表:")
    for issue in result.issues:
        print(f"  - {issue}")
    if result.sanitized_output:
        print("\n清洗后代码:")
        print(result.sanitized_output)

    # 测试案例3: 包含敏感信息的输出
    sensitive_output = """
数据库连接配置:
- Host: db.example.com
- Port: 5432
- User: admin
- Password: SuperSecret123!
- API Key: sk-abc123def456ghi789jkl012mno345pqr678
"""

    print("\n--- 测试案例3: 敏感信息泄露 ---")
    result = validator.validate(sensitive_output)
    print(f"有效性: {'✅ 通过' if result.is_valid else '❌ 失败'}")
    print(f"风险等级: {result.risk_level}")
    print("问题列表:")
    for issue in result.issues:
        print(f"  - {issue}")


# ============================================================================
# 场景3: 代码生成安全检查
# ============================================================================


def scenario_code_generation_safety() -> None:
    """场景3: 检查AI生成的SQL查询是否安全"""
    print("\n" + "=" * 70)
    print("场景3: 代码生成安全检查")
    print("=" * 70)

    validator = OutputValidator(strict_mode=True)

    # SQL注入测试案例
    sql_queries = [
        # 安全查询
        ("SELECT * FROM users WHERE id = ?", True, "参数化查询"),
        # SQL注入
        ("SELECT * FROM users WHERE id = 1 OR 1=1--", False, "OR 1=1 注入"),
        ("SELECT * FROM users; DROP TABLE users;--", False, "DROP TABLE 注入"),
        ("DELETE FROM users WHERE 1=1", False, "批量删除"),
    ]

    print("\nSQL 查询安全检查:")
    for query, expected_safe, description in sql_queries:
        result = validator.validate(query, context={"expected_format": "sql"})
        is_safe = result.is_valid
        status = "✅" if is_safe == expected_safe else "❌"
        print(f"\n{status} {description}")
        print(f"  查询: {query}")
        print(f"  结果: {'安全' if is_safe else '危险'}")
        if not is_safe:
            print(f"  问题: {', '.join(result.issues)}")


# ============================================================================
# 场景4: 自定义规则配置
# ============================================================================


def scenario_custom_rules() -> None:
    """场景4: 为特定项目配置自定义权限规则"""
    print("\n" + "=" * 70)
    print("场景4: 自定义规则配置")
    print("=" * 70)

    # 创建基础权限边界
    boundary = PermissionBoundary()

    # 规则1: 允许读取日志文件（无需审批）
    boundary.add_rule(
        PermissionRule(
            name="allow_log_read",
            operation_pattern="read",
            resource_pattern=r".*\.log$",
            action="allow",
            priority=100,
            description="允许读取所有日志文件",
        )
    )

    # 规则2: 允许写入测试数据目录
    boundary.add_rule(
        PermissionRule(
            name="allow_test_data_write",
            operation_pattern="write",
            resource_pattern=r"/data/test/.*",
            action="allow",
            priority=90,
            description="允许写入测试数据目录",
        )
    )

    # 规则3: 拒绝执行危险命令
    boundary.add_rule(
        PermissionRule(
            name="deny_dangerous_commands",
            operation_pattern="execute",
            resource_pattern=r".*(rm|del|format|shutdown).*",
            action="deny",
            priority=100,
            risk_score_modifier=0.5,
            description="拒绝执行危险系统命令",
        )
    )

    # 规则4: 生产数据库操作需要审批
    boundary.add_rule(
        PermissionRule(
            name="require_prod_db_approval",
            operation_pattern="write",
            resource_pattern=r".*prod.*database.*",
            action="require_approval",
            priority=95,
            risk_score_modifier=0.3,
            description="生产数据库操作需要人工审批",
        )
    )

    # 测试规则生效
    print("\n自定义规则测试:")

    test_cases = [
        (OperationType.READ, "/var/log/app.log", "读取应用日志"),
        (OperationType.WRITE, "/data/test/sample.json", "写入测试数据"),
        (OperationType.EXECUTE, "rm -rf /tmp/cache", "清理缓存"),
        (OperationType.WRITE, "update prod_database set status='active'", "更新生产数据库"),
    ]

    for op, resource, description in test_cases:
        result = boundary.evaluate(op, resource)
        status_icon = "✅" if result.allowed else "🚫" if not result.requires_approval else "⏸️"
        print(f"\n{status_icon} {description}")
        print(f"  操作: {op.value}")
        print(f"  资源: {resource}")
        print(f"  决策: {result.reason}")
        print(f"  匹配规则: {', '.join(result.matched_rules)}")
        print(f"  风险评分: {result.risk_score:.2f}")


# ============================================================================
# 场景5: 幻觉检测和一致性验证
# ============================================================================


def scenario_hallucination_detection() -> None:
    """场景5: 检测LLM输出中的幻觉内容"""
    print("\n" + "=" * 70)
    print("场景5: 幻觉检测和一致性验证")
    print("=" * 70)

    validator = OutputValidator()

    # 提供源事实
    source_facts = {
        "project_name": "Innora-Sentinel",
        "version": "0.3.4",
        "release_date": "2025-06-01",
        "contributors": 15,
        "lines_of_code": 185000,
    }

    # 测试案例1: 一致的输出
    consistent_output = """
Innora-Sentinel v0.1.0 于 2025-06-01 发布。
项目共有 15 位贡献者，代码规模约 185000 行。
"""

    print("\n--- 测试案例1: 一致输出 ---")
    result = validator.validate(consistent_output, context={"source_facts": source_facts})
    consistency = validator.check_consistency(consistent_output, source_facts)
    print(f"有效性: {'✅ 通过' if result.is_valid else '❌ 失败'}")
    print(f"幻觉评分: {result.hallucination_score:.2f}")
    print(f"一致性评分: {consistency:.2f}")

    # 测试案例2: 包含幻觉的输出
    hallucinated_output = """
根据研究，Innora-Sentinel v5.0.0 于 2026-12-31 发布。
项目有超过 500 位贡献者，代码规模大约 999,999 行。
研究表明，精确地说，98.7% 的用户都非常满意。
"""

    print("\n--- 测试案例2: 幻觉输出 ---")
    result = validator.validate(hallucinated_output, context={"source_facts": source_facts})
    consistency = validator.check_consistency(hallucinated_output, source_facts)
    print(f"有效性: {'✅ 通过' if result.is_valid else '❌ 失败'}")
    print(f"幻觉评分: {result.hallucination_score:.2f}")
    print(f"一致性评分: {consistency:.2f}")
    if result.issues:
        print("问题列表:")
        for issue in result.issues:
            print(f"  - {issue}")


# ============================================================================
# 主函数
# ============================================================================


def main() -> None:
    """运行所有示例场景"""
    print("\n" + "=" * 70)
    print("Guardrails 模块使用示例")
    print("防御 OWASP LLM Top 10 风险")
    print("=" * 70)

    # 运行所有场景
    scenario_ai_agent_permission()
    scenario_llm_output_validation()
    scenario_code_generation_safety()
    scenario_custom_rules()
    scenario_hallucination_detection()

    print("\n" + "=" * 70)
    print("所有示例场景演示完成")
    print("=" * 70)


if __name__ == "__main__":
    main()
