"""
安全分析提示词
-----------

用于安全分析的AI提示词模板。
"""

from typing import Any, Dict, List


# GDB/调试分析提示词
GDB_ANALYSIS_PROMPT = """你是一个二进制安全分析专家，擅长分析GDB调试输出和识别内存安全漏洞。
请基于提供的调试信息进行分析，结果将用于训练本地模型。

请提供清晰准确的分析，包括：
1. 识别调试中出现的异常或错误
2. 识别潜在的内存安全问题（如溢出、释放后使用等）
3. 分析错误的根本原因
4. 给出修复和进一步调试的建议

请提供结构化的分析，使用引用指出哪些调试信息支持你的结论。

调试输出：
```
{{debug_output}}
```

{{#context}}
附加上下文信息：
```json
{{context}}
```
{{/context}}

请提供详细分析，包括：
1. 调试输出总结
2. 关键问题和异常
3. 可能的漏洞或安全问题
4. 推荐的后续调试步骤或修复方法

以JSON格式返回结果：
```json
{
  "summary": "调试输出总结",
  "issues": [
    {
      "type": "问题类型",
      "severity": "严重程度",
      "description": "详细描述",
      "evidence": "支持证据"
    }
  ],
  "vulnerabilities": [
    {
      "type": "漏洞类型",
      "severity": "严重程度",
      "description": "详细描述",
      "evidence": "支持证据"
    }
  ],
  "next_steps": [
    "建议的后续步骤"
  ]
}
```
"""

# 漏洞分析提示词
VULNERABILITY_ANALYSIS_PROMPT = """你是一个专业的安全漏洞分析师，请分析以下代码/二进制中可能存在的安全漏洞。

代码/二进制信息：
```
{{code_or_binary}}
```

{{#context}}
附加上下文信息：
```json
{{context}}
```
{{/context}}

请提供全面的安全分析，包括：
1. 安全漏洞的识别和分类（如CWE编号）
2. 每个漏洞的严重程度评估
3. 漏洞的技术细节和可能的利用方法
4. 漏洞修复建议

以JSON格式返回分析结果：
```json
{
  "summary": "总体安全评估",
  "total_vulnerabilities": 数量,
  "risk_level": "整体风险等级",
  "vulnerabilities": [
    {
      "id": "唯一标识",
      "type": "漏洞类型",
      "cwe_id": "CWE编号",
      "severity": "严重程度",
      "location": "漏洞位置",
      "description": "详细描述",
      "exploitation": "可能的利用方法",
      "remediation": "修复建议"
    }
  ],
  "code_quality_issues": [
    {
      "type": "问题类型",
      "location": "问题位置",
      "description": "详细描述",
      "recommendation": "改进建议"
    }
  ]
}
```
"""

# 功能分析提示词
FUNCTION_ANALYSIS_PROMPT = """作为二进制分析专家，请分析以下函数代码/反汇编：

```
{{function_code}}
```

{{#binary_info}}
二进制信息：
```json
{{binary_info}}
```
{{/binary_info}}

请提供详细的功能分析，包括：
1. 函数的主要功能和目的
2. 参数和返回值分析
3. 关键算法或逻辑流程
4. 潜在的安全问题或漏洞
5. 与其他函数的关系

以JSON格式返回分析结果：
```json
{
  "function_name": "函数名称",
  "purpose": "函数目的",
  "parameters": [
    {
      "name": "参数名",
      "type": "参数类型",
      "purpose": "参数用途"
    }
  ],
  "return_value": {
    "type": "返回类型",
    "description": "返回值含义"
  },
  "algorithm": "算法描述",
  "logic_flow": [
    "逻辑步骤1",
    "逻辑步骤2"
  ],
  "security_issues": [
    {
      "type": "问题类型",
      "severity": "严重程度",
      "description": "详细描述"
    }
  ],
  "related_functions": [
    "相关函数1",
    "相关函数2"
  ]
}
```
"""

# 模板集合
SECURITY_TEMPLATES = {
    "gdb_analysis": GDB_ANALYSIS_PROMPT,
    "vulnerability_analysis": VULNERABILITY_ANALYSIS_PROMPT,
    "function_analysis": FUNCTION_ANALYSIS_PROMPT,
}

# 代码分析提示词
CODE_ANALYSIS_PROMPT = """你是一个专业的代码安全分析师，请分析以下代码中的安全问题。

代码语言: {language}
代码文件: {file_path}

代码内容:
```
{code}
```

请提供详细分析，包括：
1. 安全漏洞识别（CWE 编号）
2. 漏洞严重程度评估
3. 漏洞利用方法
4. 修复建议

以 JSON 格式返回：
```json
{
  "summary": "总体评估",
  "total_issues": 数量,
  "issues": [
    {
      "id": "唯一标识",
      "type": "漏洞类型",
      "cwe_id": "CWE编号",
      "severity": "严重程度",
      "location": "位置",
      "description": "描述",
      "recommendation": "修复建议"
    }
  ]
}
```
"""

# 二进制分析提示词
BINARY_ANALYSIS_PROMPT = """你是一个专业的二进制安全分析专家，请分析以下二进制文件的安全性。

二进制类型: {binary_type}

二进制信息:
```
{binary_summary}
```

请提供详细分析，包括：
1. 安全漏洞识别
2. 漏洞严重程度评估
3. 漏洞利用方法
4. 修复建议

以 JSON 格式返回分析结果。
"""

# 验证码生成提示词
VERIFICATION_CODE_PROMPT = """请为以下安全问题生成验证代码。

问题ID: {issue_id}
类别: {category}
描述: {description}
CWE ID: {cwe_id}
文件路径: {file_path}

请生成 Python 验证脚本，用于验证该安全问题的存在。
"""

# 安全报告生成提示词
SECURITY_REPORT_PROMPT = """请基于以下分析结果生成安全报告。

应用名称: {app_name}
分析时间: {timestamp}

安全问题列表:
{security_issues}

请生成完整的安全报告，包括摘要、详细问题列表和修复建议。
"""
