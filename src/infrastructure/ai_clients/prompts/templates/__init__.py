"""
提示模板模块
----------

提供各种分析场景的提示模板集合
"""

# 模板ID列表
TEMPLATE_IDS = {
    # 二进制分析
    "binary_analysis": "binary_analysis",
    # 漏洞评估
    "vulnerability_assessment": "vulnerability_assessment",
    # 加密分析
    "crypto_analysis": "crypto_analysis",
    # 网络安全分析
    "network_security_analysis": "network_security_analysis",
    # 代码质量评估
    "code_quality_assessment": "code_quality_assessment",
    # 移动应用安全分析
    "mobile_security_analysis": "mobile_security_analysis",
}

# 场景映射表
SCENARIO_MAP = {
    "binary": "binary_analysis",
    "vulnerability": "vulnerability_assessment",
    "crypto": "crypto_analysis",
    "network": "network_security_analysis",
    "code_quality": "code_quality_assessment",
    "mobile": "mobile_security_analysis",
    "android": "mobile_security_analysis",
    "ios": "mobile_security_analysis",
    "apk": "mobile_security_analysis",
}

# 类别映射表
CATEGORY_MAP = {
    "analysis": ["binary_analysis", "debug_analysis"],
    "security": [
        "vulnerability_assessment",
        "crypto_analysis",
        "network_security_analysis",
        "mobile_security_analysis",
    ],
    "quality": ["code_quality_assessment"],
}


def get_template_id_for_scenario(scenario: str) -> str:
    """
    获取特定场景的模板ID

    Args:
        scenario: 场景名称

    Returns:
        模板ID
    """
    return SCENARIO_MAP.get(scenario.lower(), "binary_analysis")


def get_templates_by_category(category: str) -> list:
    """
    获取特定类别的所有模板ID

    Args:
        category: 类别名称

    Returns:
        模板ID列表
    """
    return CATEGORY_MAP.get(category.lower(), [])
