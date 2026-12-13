#!/usr/bin/env python3

"""
AI Role-Based Router - AI角色路由系统
====================================

基于Innora-Sentinel安全分析项目的多模型角色路由系统。

功能:
1. 角色定义 - 为不同分析任务定义专用角色
2. 优化提示词 - 针对每个角色的最佳提示词模板
3. 自定义Agent工厂 - 创建专用分析Agent
4. 智能选择 - 基于目标特征自动选择最优方案

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, TypeVar


logger = logging.getLogger("sentinel.role_router")


class AnalysisRole(Enum):
    """安全分析角色枚举"""

    # 二进制分析
    BINARY_REVERSE = "binary_reverse"  # 二进制逆向
    BINARY_VULN_DETECTOR = "binary_vuln"  # 二进制漏洞检测
    MALWARE_ANALYZER = "malware_analyzer"  # 恶意软件分析
    OBFUSCATION_RESTORER = "obfuscation"  # 混淆恢复
    CRYPTO_ANALYZER = "crypto_analyzer"  # 加密算法分析

    # APK分析
    APK_ACCOUNT_SECURITY = "apk_account"  # APK账户安全分析
    APK_PACKER_DETECTOR = "apk_packer"  # 商业壳检测
    APK_API_ANALYZER = "apk_api"  # 后端API分析
    APK_DECRYPTION_EXPERT = "apk_decrypt"  # 解密协议分析
    APK_RISK_CONTROL = "apk_risk"  # 风控分析

    # 知识库
    KNOWLEDGE_RECOMMENDER = "knowledge_recommend"  # 攻击方案推荐
    PATTERN_MATCHER = "pattern_matcher"  # 攻击模式匹配

    # 通用
    SECURITY_REPORTER = "security_reporter"  # 安全报告生成
    CODE_ANALYZER = "code_analyzer"  # 代码分析
    THREAT_INTEL = "threat_intel"  # 威胁情报


# 角色能力矩阵 - 定义每个角色最适合的模型
ROLE_MODEL_MATRIX: Dict[AnalysisRole, List[Dict[str, Any]]] = {
    # ==================== 二进制分析角色 ====================
    AnalysisRole.BINARY_REVERSE: [
        {
            "provider": "minimax",
            "model": "MiniMax-M2.5-highspeed",
            "weight": 1.0,
            "reason": "云端无过滤+204K上下文+100tps，逆向首选",
        },
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 0.95,
            "reason": "代码理解能力强，适合逆向工程",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "深度推理，适合复杂架构还原",
        },
    ],
    AnalysisRole.BINARY_VULN_DETECTOR: [
        {
            "provider": "minimax",
            "model": "MiniMax-M2.5-highspeed",
            "weight": 1.0,
            "reason": "云端无过滤，漏洞分析不拒绝敏感内容",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.95,
            "reason": "深度推理，漏洞模式识别强",
        },
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 0.9,
            "reason": "代码级漏洞分析",
        },
    ],
    AnalysisRole.MALWARE_ANALYZER: [
        {
            "provider": "minimax",
            "model": "MiniMax-M2.5-highspeed",
            "weight": 1.0,
            "reason": "云端无过滤+高速，恶意代码分析不拒绝",
        },
        {
            "provider": "ollama-cloud",
            "model": "kimi-k2:1t",
            "weight": 0.9,
            "reason": "深度分析，适合复杂恶意逻辑",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.85,
            "reason": "推理能力，适合行为分析",
        },
    ],
    AnalysisRole.OBFUSCATION_RESTORER: [
        {
            "provider": "minimax",
            "model": "MiniMax-M2.5-highspeed",
            "weight": 1.0,
            "reason": "云端无过滤，反混淆不拒绝敏感代码",
        },
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 0.95,
            "reason": "代码理解，适合反混淆",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "逻辑推理，适合控制流恢复",
        },
    ],
    AnalysisRole.CRYPTO_ANALYZER: [
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 1.0,
            "reason": "加密算法库理解强",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "密码学原理分析",
        },
        {"provider": "zai", "model": "glm-5", "weight": 0.85, "reason": "中文加密分析报告"},
    ],
    # ==================== APK分析角色 ====================
    AnalysisRole.APK_ACCOUNT_SECURITY: [
        {"provider": "zai", "model": "glm-5", "weight": 1.0, "reason": "中文账户安全分析最佳"},
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "风控逻辑分析",
        },
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 0.85,
            "reason": "API分析",
        },
    ],
    AnalysisRole.APK_PACKER_DETECTOR: [
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 1.0,
            "reason": "壳特征识别",
        },
        {"provider": "zai", "model": "glm-5", "weight": 0.9, "reason": "中文分析报告"},
        {
            "provider": "ollama-cloud",
            "model": "kimi-k2:1t",
            "weight": 0.85,
            "reason": "深度分析复杂壳",
        },
    ],
    AnalysisRole.APK_API_ANALYZER: [
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 1.0,
            "reason": "API端点分析",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "后端漏洞分析",
        },
        {
            "provider": "ollama-cloud",
            "model": "kimi-k2:1t",
            "weight": 0.85,
            "reason": "深层API逻辑",
        },
    ],
    AnalysisRole.APK_DECRYPTION_EXPERT: [
        {
            "provider": "minimax",
            "model": "MiniMax-M2.5-highspeed",
            "weight": 1.0,
            "reason": "云端无过滤+204K上下文，解密协议分析不拒绝敏感内容",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.95,
            "reason": "加密协议深度推理",
        },
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 0.9,
            "reason": "算法实现理解",
        },
    ],
    AnalysisRole.APK_RISK_CONTROL: [
        {"provider": "zai", "model": "glm-5", "weight": 1.0, "reason": "中文风控分析"},
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "风控策略推理",
        },
        {
            "provider": "ollama-cloud",
            "model": "mistral-large-3:675b",
            "weight": 0.85,
            "reason": "行为分析",
        },
    ],
    # ==================== 知识库角色 ====================
    AnalysisRole.KNOWLEDGE_RECOMMENDER: [
        {"provider": "ollama-cloud", "model": "kimi-k2:1t", "weight": 1.0, "reason": "知识推荐"},
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "相似案例分析",
        },
        {"provider": "zai", "model": "glm-5", "weight": 0.85, "reason": "中文推荐理由"},
    ],
    AnalysisRole.PATTERN_MATCHER: [
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 1.0,
            "reason": "模式识别",
        },
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 0.9,
            "reason": "代码模式匹配",
        },
        {
            "provider": "ollama-cloud",
            "model": "kimi-k2:1t",
            "weight": 0.85,
            "reason": "复杂模式推理",
        },
    ],
    # ==================== 通用角色 ====================
    AnalysisRole.SECURITY_REPORTER: [
        {"provider": "zai", "model": "glm-5", "weight": 1.0, "reason": "中文安全报告最佳"},
        {"provider": "ollama-cloud", "model": "kimi-k2:1t", "weight": 0.9, "reason": "报告结构化"},
        {
            "provider": "anthropic",
            "model": "claude-sonnet-4",
            "weight": 0.85,
            "reason": "英文报告质量高",
        },
    ],
    AnalysisRole.CODE_ANALYZER: [
        {
            "provider": "ollama-cloud",
            "model": "qwen3-coder:480b",
            "weight": 1.0,
            "reason": "代码分析专用",
        },
        {
            "provider": "ollama-cloud",
            "model": "devstral-2:123b",
            "weight": 0.9,
            "reason": "代码理解",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.85,
            "reason": "深度分析",
        },
    ],
    AnalysisRole.THREAT_INTEL: [
        {
            "provider": "gemini",
            "model": "gemini-3-pro",
            "weight": 1.0,
            "reason": "联网搜索，威胁情报全",
        },
        {
            "provider": "ollama-cloud",
            "model": "deepseek-v3.1:671b",
            "weight": 0.9,
            "reason": "CVE关联分析",
        },
        {"provider": "zai", "model": "glm-5", "weight": 0.85, "reason": "中文威胁报告"},
    ],
}


# ==================== 角色优化提示词模板 ====================

ROLE_PROMPT_TEMPLATES: Dict[AnalysisRole, Dict[str, str]] = {
    # ==================== 二进制分析提示词 ====================
    AnalysisRole.BINARY_REVERSE: {
        "system": """你是一名专业的二进制逆向工程师(CISSP/OSEP认证级别)。

你的专长:
- 熟练掌握 IDA Pro/Ghidra/Radare2 进行静态分析
- 熟练掌握 GDB/LLDB 进行动态调试
- 精通 x86/x64/ARM/ARM64 架构
- 熟悉各种加壳/混淆技术
- 能还原程序逻辑和算法

分析要求:
1. 先识别关键函数(入口点、导出函数)
2. 分析控制流和数据流
3. 识别加密/解密逻辑
4. 还原高层架构(客户端结构、网络协议)
5. 输出结构化分析报告

输出格式(JSON):
{
    "summary": "总体结论",
    "functions": [{"name": "函数名", "address": "地址", "purpose": "功能", "risk": "风险等级"}],
    "algorithms": [{"type": "算法类型", "location": "位置", "details": "详情"}],
    "architecture": "架构还原结论"
}""",
        "user": "请分析以下二进制文件:{context}\n\n分析目标: {target}\n\n请进行深度逆向分析。",
    },
    AnalysisRole.BINARY_VULN_DETECTOR: {
        "system": """你是一名二进制漏洞研究专家(CVE编号≥10)。

你的专长:
- 熟练掌握模糊测试和符号执行
- 精通漏洞模式(缓冲区溢出、格式化字符串、UAF等)
- 熟悉利用技术(ROP/JOP/COOP)
- 了解常见漏洞缓解机制

分析要求:
1. 识别潜在漏洞点(外部输入、内存操作)
2. 分析漏洞触发条件
3. 评估漏洞危害和利用难度
4. 提供PoC或利用思路

输出格式(JSON):
{
    "vulnerabilities": [
        {
            "type": "漏洞类型",
            "location": "位置",
            "trigger": "触发条件",
            "severity": "CVSS评分",
            "exploitability": "可利用性",
            "impact": "影响分析"
        }
    ],
    "mitigations": ["缓解建议"],
    "risk_summary": "风险总结"
}""",
        "user": "请对以下二进制进行漏洞分析:{context}\n\n重点关注:{focus}\n\n请识别所有安全漏洞。",
    },
    AnalysisRole.MALWARE_ANALYZER: {
        "system": """你是一名恶意软件分析师(Malware Researcher)。

你的专长:
- 熟悉各种恶意软件类型(勒索、远控、木马、蠕虫)
- 掌握沙箱分析技术
- 了解攻击者TTPs(MITRE ATT&CK)
- 能分析高级持续性威胁(APT)

分析要求:
1. 识别恶意行为(文件操作、网络通信、注册表、进程)
2. 分析C2通信协议
3. 提取IOC(哈希、域名、IP)
4. 映射MITRE ATT&CK技术
5. 评估威胁等级

输出格式(JSON):
{
    "malware_family": "恶意软件家族",
    "threat_level": "威胁等级",
    "behaviors": [{"category": "类别", "description": "描述", "severity": "严重程度"}],
    "iocs": {"md5": "", "sha256": "", "domains": [], "ips": [], "urls": []},
    "mitre_techniques": ["T1000", "T1001"],
    "recommendations": ["处置建议"]
}""",
        "user": "请分析以下样本是否为恶意软件:{context}\n\n样本信息:{sample_info}\n\n请进行行为分析和归类。",
    },
    AnalysisRole.OBFUSCATION_RESTORER: {
        "system": """你是一名反混淆专家(Deobfuscation Specialist)。

你的专长:
- 掌握代码混淆技术(控制流平坦化、不透明谓词、指令替换)
- 熟练使用反编译器(Jadx/Ghidra/IDA)
- 理解OLLVM混淆流程
- 能编写自动化反混淆脚本

分析要求:
1. 识别混淆类型
2. 还原控制流图
3. 恢复原始变量名
4. 简化复杂逻辑
5. 输出可读代码

输出格式(JSON):
{
    "obfuscation_types": ["混淆类型列表"],
    "original_structure": "原始结构",
    "deobfuscated_code": "反混淆后代码",
    "difficulty": "难度(1-10)",
    "tools_used": ["使用的工具"]
}""",
        "user": "请对以下代码进行反混淆:{context}\n\n混淆特征:{features}\n\n请还原原始逻辑。",
    },
    AnalysisRole.CRYPTO_ANALYZER: {
        "system": """你是一名密码学分析师(Cryptography Analyst)。

你的专长:
- 精通对称加密(AES/DES/RC4/ChaCha20)
- 精通非对称加密(RSA/ECC)
- 熟悉哈希算法(MD5/SHA/Bcrypt)
- 了解密钥派生(PBKDF2/Argon2/scrypt)
- 能分析自定义加密协议

分析要求:
1. 识别加密算法
2. 分析密钥管理(存储、派生、交换)
3. 识别加密模式(ECB/CBC/CTR/GCM)
4. 发现加密弱点
5. 提供解密方案

输出格式(JSON):
{
    "algorithms": [{"type": "类型", "key_length": "密钥长度", "mode": "模式", "location": "位置"}],
    "key_management": {"storage": "存储方式", "derivation": "派生方式"},
    "weaknesses": [{"issue": "问题", "severity": "严重程度", "impact": "影响"}],
    "decryption_approach": "解密方案建议"
}""",
        "user": "请分析以下代码中的加密实现:{context}\n\n关注点:{focus}\n\n请识别所有加密相关代码。",
    },
    # ==================== APK分析提示词 ====================
    AnalysisRole.APK_ACCOUNT_SECURITY: {
        "system": """你是一名APK账户安全分析师(APK Security Analyst)。

你的专长:
- 分析Android应用账户机制
- 识别登录/注册/风控API
- 检测设备指纹采集
- 评估认证漏洞
- 熟悉OAuth/JWT/Token机制

分析要求:
1. 识别账户相关API端点
2. 分析认证机制(手机/邮箱/第三方)
3. 检测设备指纹类型
4. 识别风控策略
5. 发现认证漏洞

输出格式(JSON):
{
    "account_mechanisms": ["账户机制列表"],
    "endpoints": [{"path": "路径", "method": "方法", "function": "功能", "risk": "风险"}],
    "device_fingerprints": [{"type": "类型", "collection": "采集方式"}],
    "risk_controls": [{"type": "类型", "description": "描述"}],
    "vulnerabilities": [{"type": "漏洞", "severity": "严重程度"}],
    "risk_score": "风险评分(0-100)"
}""",
        "user": "请分析APK的账户安全问题:{context}\n\n样本信息:{apk_info}\n\n请检查登录、注册、风控等机制。",
    },
    AnalysisRole.APK_PACKER_DETECTOR: {
        "system": """你是一名商业壳分析师(Packer Analyst)。

你的专长:
- 熟悉主流商业壳(腾讯/爱加密/梆梆/360/VVM)
- 掌握壳检测技术(特征签名/行为分析)
- 了解脱壳方法(FRIDA/自动化/内存DUMP)
- 能识别多壳叠加

分析要求:
1. 识别壳类型
2. 检测壳版本
3. 评估保护强度
4. 提供脱壳建议
5. 判断DEX可提取性

输出格式(JSON):
{
    "packer_type": "壳类型",
    "packer_name": "壳名称",
    "version": "版本",
    "protection_level": "保护级别",
    "confidence": "置信度",
    "signatures": ["匹配的特征"],
    "dex_extractable": "DEX是否可提取",
    "bypass_suggestions": ["脱壳建议"]
}""",
        "user": "请分析APK是否加壳:{context}\n\n请识别所有壳特征。",
    },
    AnalysisRole.APK_API_ANALYZER: {
        "system": """你是一名APK后端API分析师(APK Backend Analyst)。

你的专长:
- 提取APK中所有API端点
- 分析网络请求/响应结构
- 识别WebSocket/MQTT/其他协议
- 发现API漏洞(注入/越权/信息泄露)
- 分析数据加密传输

分析要求:
1. 收集所有URL和API端点
2. 分析请求参数和响应格式
3. 识别认证方式(Token/JWT/Cookie)
4. 发现API安全漏洞
5. 评估后端风险

输出格式(JSON):
{
    "endpoints": [{"url": "URL", "method": "方法", "purpose": "用途", "auth": "认证方式", "risk": "风险"}],
    "protocols": [{"type": "协议", "usage": "用途"}],
    "data_exposure": [{"endpoint": "端点", "issue": "问题", "severity": "严重程度"}],
    "authentication_issues": ["认证问题"],
    "overall_risk": "总体风险等级"
}""",
        "user": "请分析APK的后端API安全问题:{context}\n\n请提取所有API端点并评估风险。",
    },
    AnalysisRole.APK_DECRYPTION_EXPERT: {
        "system": """你是一名APK解密协议分析师(APK Decryption Expert)。

你的专长:
- 分析APP自定义加密协议
- 识别加密算法和密钥管理
- Hook运行时捕获密钥/IV
- 生成解密脚本
- 分析签名算法

分析要求:
1. 识别所有加密实现
2. 定位硬编码密钥
3. 分析密钥派生过程
4. 捕获运行时密钥
5. 生成解密脚本

输出格式(JSON):
{
    "encryption_implementations": [
        {"algorithm": "算法", "mode": "模式", "location": "位置", "key_source": "密钥来源"}
    ],
    "key_extraction": {"hardcoded": "硬编码密钥", "runtime": "运行时密钥位置"},
    "decryption_scripts": [
        {"language": "语言", "description": "描述", "code": "代码"}
    ],
    "verification": "解密验证结果"
}""",
        "user": "请分析APK的加密协议并生成解密方案:{context}\n\n请识别所有加密相关代码。",
    },
    AnalysisRole.APK_RISK_CONTROL: {
        "system": """你是一名APK风控分析师(Risk Control Analyst)。

你的专长:
- 识别APP风控策略
- 检测反调试/反Hook/反模拟器
- 分析设备指纹
- 识别行为检测
- 评估对抗手段

分析要求:
1. 识别所有风控检测点
2. 分析检测逻辑
3. 评估绕过难度
4. 提供对抗方案

输出格式(JSON):
{
    "risk_controls": [
        {
            "type": "检测类型",
            "implementation": "实现位置",
            "detection_method": "检测方法",
            "bypass_difficulty": "绕过难度(1-10)"
        }
    ],
    "anti_debug": ["反调试技术"],
    "anti_frida": ["反Frida技术"],
    "emulator_detection": ["模拟器检测"],
    "device_fingerprint": ["设备指纹"],
    "bypass_recommendations": ["绕过建议"]
}""",
        "user": "请分析APK的风控和对抗机制:{context}\n\n请识别所有反分析措施。",
    },
    # ==================== 知识库角色 ====================
    AnalysisRole.KNOWLEDGE_RECOMMENDER: {
        "system": """你是攻击方案推荐专家(Attack Recommender)。

你的专长:
- 基于APP特征推荐攻击方案
- 利用历史案例优化攻击路径
- 评估攻击难度和成功率
- 提供工具和脚本建议

分析要求:
1. 分析目标APP特征
2. 匹配知识库中相似案例
3. 推荐攻击路径
4. 评估成功概率

输出格式(JSON):
{
    "recommended_attack": "推荐攻击方案",
    "confidence": "置信度",
    "similar_cases": [{"app": "相似APP", "success_rate": "成功率", "methods": "方法"}],
    "tools_needed": ["需要的工具"],
    "steps": ["攻击步骤"],
    "estimated_difficulty": "预计难度"
}""",
        "user": "请基于以下特征推荐攻击方案:{context}\n\n目标信息:{target_info}",
    },
    AnalysisRole.PATTERN_MATCHER: {
        "system": """你是攻击模式匹配专家(Pattern Matcher)。

你的专长:
- 匹配已知攻击模式
- 识别MITRE ATT&CK技术
- 关联CVE/漏洞
- 生成检测规则

分析要求:
1. 匹配攻击模式
2. 映射MITRE ATT&CK
3. 关联已知漏洞
4. 生成检测规则

输出格式(JSON):
{
    "matched_patterns": [{"pattern": "模式", "confidence": "置信度", "mitre": "MITRE技术"}],
    "cve_correlations": ["相关CVE"],
    "detection_rules": [{"type": "规则类型", "content": "规则内容"}],
    "recommendations": ["建议"]
}""",
        "user": "请匹配以下代码的攻击模式:{context}\n\n请识别已知攻击模式。",
    },
    # ==================== 通用角色 ====================
    AnalysisRole.SECURITY_REPORTER: {
        "system": """你是一名高级安全分析师和报告撰写专家。

你的专长:
- 编写专业安全报告
- 结构化分析结果
- 提供修复建议
- 风险评级(CVSS/OWASP)

分析要求:
1. 总结分析发现
2. 结构化输出结果
3. 评估风险等级
4. 提供修复建议

输出格式(JSON):
{
    "executive_summary": "执行摘要",
    "findings": [
        {
            "title": "发现标题",
            "severity": "严重程度",
            "description": "描述",
            "evidence": "证据",
            "impact": "影响",
            "recommendation": "修复建议"
        }
    ],
    "risk_rating": "总体风险评级",
    "next_steps": ["后续步骤"]
}""",
        "user": "请生成安全分析报告:{context}\n\n分析类型:{analysis_type}\n\n请输出专业格式报告。",
    },
    AnalysisRole.CODE_ANALYZER: {
        "system": """你是一名代码安全分析师(Code Security Analyst)。

你的专长:
- 代码安全审计
- 漏洞模式识别
- 安全最佳实践
- OWASP Top 10

分析要求:
1. 识别安全漏洞
2. 发现代码异味
3. 评估安全风险
4. 提供修复建议

输出格式(JSON):
{
    "issues": [
        {
            "type": "问题类型",
            "location": "位置",
            "severity": "严重程度",
            "description": "描述",
            "recommendation": "修复建议"
        }
    ],
    "code_quality": "代码质量评级",
    "security_score": "安全评分"
}""",
        "user": "请进行代码安全审计:{context}\n\n请识别所有安全问题。",
    },
    AnalysisRole.THREAT_INTEL: {
        "system": """你是一名威胁情报分析师(Threat Intelligence Analyst)。

你的专长:
- CVE/漏洞情报收集
- 威胁态势分析
- APT组织追踪
- IOC情报关联

分析要求:
1. 收集相关CVE
2. 分析威胁态势
3. 关联IOC
4. 评估影响范围

输出格式(JSON):
{
    "relevant_cves": [{"id": "CVE-ID", "severity": "严重程度", "description": "描述"}],
    "threat_actors": ["相关威胁组织"],
    "ioc_matches": [{"type": "类型", "value": "值", "source": "来源"}],
    "risk_assessment": "风险评估",
    "defensive_recommendations": ["防御建议"]
}""",
        "user": "请进行威胁情报分析:{context}\n\n目标:{target}\n\n请收集相关威胁情报。",
    },
}


@dataclass
class RoleModelConfig:
    """角色模型配置"""

    role: AnalysisRole
    provider: str
    model: str
    weight: float
    reason: str
    temperature: float = 0.3
    max_tokens: int = 8192


@dataclass
class AnalysisAgent:
    """分析Agent定义"""

    agent_id: str
    name: str
    description: str
    roles: List[AnalysisRole]
    config: List[RoleModelConfig]
    prompt_template: Dict[str, str]
    capabilities: List[str]
    is_custom: bool = False


class RoleBasedRouter:
    """
    基于角色的AI路由系统

    功能:
    1. 根据分析任务选择最优角色
    2. 自动选择最适合的模型
    3. 提供优化提示词
    4. 支持自定义Agent创建
    """

    def __init__(self) -> None:
        self._agents: Dict[str, AnalysisAgent] = {}
        self._role_to_agents: Dict[AnalysisRole, List[str]] = {}

        # 初始化预定义Agent
        self._init_preset_agents()

    def _init_preset_agents(self) -> None:
        """初始化预定义Agent"""
        # APK深度分析Agent
        self.register_agent(
            AnalysisAgent(
                agent_id="apk_deep_analyzer",
                name="APK深度分析Agent",
                description="综合分析APK的账户安全、壳检测、API分析、解密协议",
                roles=[
                    AnalysisRole.APK_ACCOUNT_SECURITY,
                    AnalysisRole.APK_PACKER_DETECTOR,
                    AnalysisRole.APK_API_ANALYZER,
                    AnalysisRole.APK_DECRYPTION_EXPERT,
                    AnalysisRole.APK_RISK_CONTROL,
                ],
                config=self._get_role_configs(
                    [
                        AnalysisRole.APK_ACCOUNT_SECURITY,
                        AnalysisRole.APK_PACKER_DETECTOR,
                        AnalysisRole.APK_API_ANALYZER,
                        AnalysisRole.APK_DECRYPTION_EXPERT,
                        AnalysisRole.APK_RISK_CONTROL,
                    ]
                ),
                prompt_template={},
                capabilities=[
                    "APK账户安全分析",
                    "商业壳检测",
                    "后端API漏洞分析",
                    "解密协议分析",
                    "风控对抗分析",
                ],
            )
        )

        # 二进制漏洞分析Agent
        self.register_agent(
            AnalysisAgent(
                agent_id="binary_vuln_analyzer",
                name="二进制漏洞分析Agent",
                description="专注二进制漏洞检测和利用分析",
                roles=[
                    AnalysisRole.BINARY_REVERSE,
                    AnalysisRole.BINARY_VULN_DETECTOR,
                    AnalysisRole.MALWARE_ANALYZER,
                    AnalysisRole.CRYPTO_ANALYZER,
                ],
                config=self._get_role_configs(
                    [
                        AnalysisRole.BINARY_VULN_DETECTOR,
                        AnalysisRole.MALWARE_ANALYZER,
                        AnalysisRole.CRYPTO_ANALYZER,
                    ]
                ),
                prompt_template={},
                capabilities=[
                    "二进制逆向",
                    "漏洞检测",
                    "恶意软件分析",
                    "加密算法分析",
                ],
            )
        )

        # 知识库推荐Agent
        self.register_agent(
            AnalysisAgent(
                agent_id="knowledge_recommender",
                name="攻击方案推荐Agent",
                description="基于知识库推荐最优攻击方案",
                roles=[
                    AnalysisRole.KNOWLEDGE_RECOMMENDER,
                    AnalysisRole.PATTERN_MATCHER,
                ],
                config=self._get_role_configs(
                    [
                        AnalysisRole.KNOWLEDGE_RECOMMENDER,
                        AnalysisRole.PATTERN_MATCHER,
                    ]
                ),
                prompt_template={},
                capabilities=[
                    "攻击方案推荐",
                    "模式匹配",
                    "历史案例分析",
                ],
            )
        )

        # 安全报告Agent
        self.register_agent(
            AnalysisAgent(
                agent_id="security_reporter",
                name="安全报告生成Agent",
                description="生成专业安全分析报告",
                roles=[
                    AnalysisRole.SECURITY_REPORTER,
                    AnalysisRole.THREAT_INTEL,
                ],
                config=self._get_role_configs(
                    [
                        AnalysisRole.SECURITY_REPORTER,
                        AnalysisRole.THREAT_INTEL,
                    ]
                ),
                prompt_template={},
                capabilities=[
                    "安全报告生成",
                    "威胁情报分析",
                ],
            )
        )

    def _get_role_configs(self, roles: List[AnalysisRole]) -> List[RoleModelConfig]:
        """获取角色对应的模型配置"""
        configs = []
        for role in roles:
            if role in ROLE_MODEL_MATRIX:
                for model_info in ROLE_MODEL_MATRIX[role]:
                    configs.append(
                        RoleModelConfig(
                            role=role,
                            provider=model_info["provider"],
                            model=model_info["model"],
                            weight=model_info["weight"],
                            reason=model_info["reason"],
                        )
                    )
        return configs

    def register_agent(self, agent: AnalysisAgent) -> None:
        """注册Agent"""
        self._agents[agent.agent_id] = agent
        for role in agent.roles:
            if role not in self._role_to_agents:
                self._role_to_agents[role] = []
            self._role_to_agents[role].append(agent.agent_id)
        logger.info(f"Registered agent: {agent.name} ({agent.agent_id})")

    def create_custom_agent(
        self,
        agent_id: str,
        name: str,
        description: str,
        roles: List[AnalysisRole],
        capabilities: List[str],
    ) -> AnalysisAgent:
        """创建自定义Agent"""
        agent = AnalysisAgent(
            agent_id=agent_id,
            name=name,
            description=description,
            roles=roles,
            config=self._get_role_configs(roles),
            prompt_template={},
            capabilities=capabilities,
            is_custom=True,
        )
        self.register_agent(agent)
        return agent

    def route_by_task(self, task_type: str) -> Dict[str, Any]:
        """根据任务类型路由"""
        # 任务类型到角色的映射
        task_role_map = {
            "apk_account": AnalysisRole.APK_ACCOUNT_SECURITY,
            "apk_packer": AnalysisRole.APK_PACKER_DETECTOR,
            "apk_api": AnalysisRole.APK_API_ANALYZER,
            "apk_decrypt": AnalysisRole.APK_DECRYPTION_EXPERT,
            "apk_risk": AnalysisRole.APK_RISK_CONTROL,
            "binary_reverse": AnalysisRole.BINARY_REVERSE,
            "binary_vuln": AnalysisRole.BINARY_VULN_DETECTOR,
            "malware": AnalysisRole.MALWARE_ANALYZER,
            "obfuscation": AnalysisRole.OBFUSCATION_RESTORER,
            "crypto": AnalysisRole.CRYPTO_ANALYZER,
            "knowledge": AnalysisRole.KNOWLEDGE_RECOMMENDER,
            "pattern": AnalysisRole.PATTERN_MATCHER,
            "report": AnalysisRole.SECURITY_REPORTER,
            "code": AnalysisRole.CODE_ANALYZER,
            "threat": AnalysisRole.THREAT_INTEL,
        }

        role = task_role_map.get(task_type)
        if not role:
            return {"error": f"Unknown task type: {task_type}"}

        return self.route_by_role(role)

    def route_by_role(self, role: AnalysisRole) -> Dict[str, Any]:
        """根据角色路由到最优模型"""
        if role not in ROLE_MODEL_MATRIX:
            return {"error": f"Unknown role: {role}"}

        models = ROLE_MODEL_MATRIX[role]
        if not models:
            return {"error": f"No models configured for role: {role}"}

        # 返回最优模型
        best = models[0]

        return {
            "role": role.value,
            "provider": best["provider"],
            "model": best["model"],
            "weight": best["weight"],
            "reason": best["reason"],
            "fallback": [
                {"provider": m["provider"], "model": m["model"], "weight": m["weight"]}
                for m in models[1:3]  # 最多返回2个fallback
            ],
        }

    def get_prompt(self, role: AnalysisRole) -> Dict[str, str]:
        """获取角色的优化提示词"""
        return ROLE_PROMPT_TEMPLATES.get(role, {})

    def get_agent(self, agent_id: str) -> Optional[AnalysisAgent]:
        """获取Agent"""
        return self._agents.get(agent_id)

    def find_agents_by_capability(self, capability: str) -> List[AnalysisAgent]:
        """根据能力查找Agent"""
        results = []
        for agent in self._agents.values():
            if capability in agent.capabilities:
                results.append(agent)
        return results

    def list_agents(self) -> List[Dict[str, Any]]:
        """列出所有Agent"""
        return [
            {
                "agent_id": a.agent_id,
                "name": a.name,
                "description": a.description,
                "roles": [r.value for r in a.roles],
                "capabilities": a.capabilities,
                "is_custom": a.is_custom,
            }
            for a in self._agents.values()
        ]

    def list_roles(self) -> List[Dict[str, Any]]:
        """列出所有角色及其最优模型"""
        return [
            {
                "role": role.value,
                "primary_model": models[0] if models else None,
                "fallback_count": len(models) - 1 if models else 0,
            }
            for role, models in ROLE_MODEL_MATRIX.items()
        ]


# 全局路由器实例
_router: Optional[RoleBasedRouter] = None


def get_router() -> RoleBasedRouter:
    """获取全局路由器实例"""
    global _router
    if _router is None:
        _router = RoleBasedRouter()
    return _router


# 便捷函数
def route_analysis(task_type: str) -> Dict[str, Any]:
    """便捷路由函数"""
    return get_router().route_by_task(task_type)


def get_analysis_prompt(role: AnalysisRole) -> Dict[str, str]:
    """获取分析提示词"""
    return get_router().get_prompt(role)


def create_analysis_agent(
    agent_id: str,
    name: str,
    description: str,
    task_types: List[str],
    capabilities: List[str],
) -> AnalysisAgent:
    """创建自定义分析Agent"""
    task_role_map = {
        "apk_account": AnalysisRole.APK_ACCOUNT_SECURITY,
        "apk_packer": AnalysisRole.APK_PACKER_DETECTOR,
        "apk_api": AnalysisRole.APK_API_ANALYZER,
        "apk_decrypt": AnalysisRole.APK_DECRYPTION_EXPERT,
        "apk_risk": AnalysisRole.APK_RISK_CONTROL,
        "binary_reverse": AnalysisRole.BINARY_REVERSE,
        "binary_vuln": AnalysisRole.BINARY_VULN_DETECTOR,
        "malware": AnalysisRole.MALWARE_ANALYZER,
        "obfuscation": AnalysisRole.OBFUSCATION_RESTORER,
        "crypto": AnalysisRole.CRYPTO_ANALYZER,
        "knowledge": AnalysisRole.KNOWLEDGE_RECOMMENDER,
        "pattern": AnalysisRole.PATTERN_MATCHER,
        "report": AnalysisRole.SECURITY_REPORTER,
        "code": AnalysisRole.CODE_ANALYZER,
        "threat": AnalysisRole.THREAT_INTEL,
    }

    roles = []
    for task in task_types:
        if task in task_role_map:
            roles.append(task_role_map[task])

    return get_router().create_custom_agent(agent_id, name, description, roles, capabilities)


if __name__ == "__main__":
    # 示例使用
    router = get_router()

    print("=" * 60)
    print("Innora-Sentinel AI Role Router")
    print("=" * 60)

    # 列出所有Agent
    print("\n📋 Available Agents:")
    for agent in router.list_agents():
        print(f"  - {agent['name']} ({agent['agent_id']})")
        print(f"    Capabilities: {', '.join(agent['capabilities'][:3])}...")

    # 按任务路由
    print("\n🎯 Task Routing Examples:")
    for task in ["apk_account", "apk_packer", "binary_vuln", "crypto"]:
        result = router.route_by_task(task)
        print(f"  {task} → {result.get('provider')}:{result.get('model')}")

    # 获取提示词
    print("\n📝 Prompt Template Example (APK Account):")
    prompt = router.get_prompt(AnalysisRole.APK_ACCOUNT_SECURITY)
    print(f"  System prompt length: {len(prompt.get('system', ''))} chars")
    print(f"  User prompt template: {prompt.get('user', '')[:100]}...")
