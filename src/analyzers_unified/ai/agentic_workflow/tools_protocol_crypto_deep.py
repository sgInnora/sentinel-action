"""
LangGraph Agent Tools: Protocol & Crypto Deep Analysis — 协议和加密深度分析工具集
=====================================================================================
Auto-discovered by tool_registry.py

3 tools:
- analyze_cryptoscope: 密码学分析 (算法/熵/密文识别)
- analyze_jni_native_bridge: JNI本地代码桥接分析
- reverse_protocol: 网络协议逆向分析 (需要pcap数据或流量记录)
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        """Fallback tool decorator"""

        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            func.__args_schema__ = args_schema
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# Import blocks with fallback handling
try:
    from src.analyzers_unified.formats.apk.cryptoscope_integration import CryptoscopeIntegration

    _HAS_CRYPTOSCOPE = True
except ImportError:
    _HAS_CRYPTOSCOPE = False
    logger.debug("CryptoscopeIntegration not available")

try:
    from src.analyzers_unified.formats.apk.deep_analysis.apk_jni_analyzer import APKJNIDeepAnalyzer

    _HAS_JNI_ANALYZER = True
except ImportError:
    _HAS_JNI_ANALYZER = False
    logger.debug("APKJNIDeepAnalyzer not available")

# Protocol reverser might have issues, so guard it carefully
try:
    from src.analyzers_unified.formats.apk.protocol_reverser import ProtocolReverser

    _HAS_PROTOCOL_REVERSER = True
except (ImportError, SyntaxError):
    _HAS_PROTOCOL_REVERSER = False
    logger.debug("ProtocolReverser not available or has syntax issues")


# ============================================================================
# Pydantic Input Schemas
# ============================================================================


class CryptoscopeAnalysisInput(BaseModel):
    """密码学分析输入参数"""

    file_path: str = Field(description="目标文件路径 (APK、DEX或原始数据)")
    mode: str = Field(
        description="分析模式: 'full'|'algorithms'|'entropy'|'ciphertext'", default="full"
    )
    detect_weak_algorithms: bool = Field(default=True, description="是否检测弱加密算法")
    analyze_key_management: bool = Field(default=True, description="是否分析密钥管理")


class JNIAnalysisInput(BaseModel):
    """JNI本地代码分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    extract_native_libs: bool = Field(default=True, description="是否提取本地库")
    analyze_symbols: bool = Field(default=True, description="是否分析符号表")
    check_vulnerabilities: bool = Field(default=True, description="是否检查已知漏洞")


class ProtocolReverseInput(BaseModel):
    """协议逆向分析输入参数"""

    traffic_source: str = Field(
        description="流量源: 'pcap_file'|'raw_data'|'request_logs'", default="pcap_file"
    )
    data_path_or_content: str = Field(description="PCAP文件路径或原始数据内容")
    protocol_hint: Optional[str] = Field(
        default=None, description="协议提示 (http|tls|mqtt|protobuf等)"
    )
    deep_analysis: bool = Field(default=True, description="是否执行深度协议分析")


# ============================================================================
# Tool Functions
# ============================================================================


@tool("analyze_cryptoscope", args_schema=CryptoscopeAnalysisInput)
@standardize_tool_output
def analyze_cryptoscope(
    file_path: str,
    mode: str = "full",
    detect_weak_algorithms: bool = True,
    analyze_key_management: bool = True,
) -> Dict[str, Any]:
    """
    使用Cryptoscope进行密码学深度分析 (iter52+)。

    分析覆盖:
    - 算法检测: AES/RSA/ECC/SHA/MD5/DES等识别和版本分析
    - 弱算法检测: MD5、DES、RC4等已弃用算法
    - 密钥强度评估: 密钥长度、熵、导出方法(PBKDF2/bcrypt)
    - 模式检测: ECB/CBC/GCM等操作模式安全性评估
    - 随机性分析: 伪随机数生成器质量检查
    - 硬编码密钥检测: 应用中的密钥泄露

    分析模式:
    - full: 完整分析 (所有检查项)
    - algorithms: 仅算法识别
    - entropy: 仅熵和随机性分析
    - ciphertext: 仅密文识别和分析

    使用CryptoscopeIntegration执行分析。

    输入参数:
    - file_path: APK/DEX或原始数据文件路径
    - mode: 分析模式 (full|algorithms|entropy|ciphertext)
    - detect_weak_algorithms: 是否检测弱加密算法
    - analyze_key_management: 是否分析密钥管理

    输出: 加密算法列表 + 弱点评估 + 密钥管理风险 + 修复建议
    """
    try:
        if not file_path or not os.path.exists(file_path):
            return {"success": False, "error": f"文件不存在: {file_path}", "status": "error"}

        if not _HAS_CRYPTOSCOPE:
            return {"success": False, "error": "CryptoscopeIntegration 不可用", "status": "error"}

        # 创建分析器
        analyzer = CryptoscopeIntegration()

        # 根据模式调用不同方法
        analysis_results = {}

        if mode == "full":
            # 执行完整分析
            if hasattr(analyzer, "full_analysis"):
                import inspect

                _sig = inspect.signature(analyzer.full_analysis)
                _params = set(_sig.parameters.keys())
                _kwargs: Dict[str, Any] = {}
                if "detect_weak" in _params:
                    _kwargs["detect_weak"] = detect_weak_algorithms
                if "analyze_keys" in _params:
                    _kwargs["analyze_keys"] = analyze_key_management
                analysis_results = analyzer.full_analysis(file_path, **_kwargs)
            else:
                return {"success": False, "error": "full_analysis方法不存在", "status": "error"}

        elif mode == "algorithms":
            # 仅算法检测
            if hasattr(analyzer, "detect_algorithms"):
                analysis_results = analyzer.detect_algorithms(file_path)
            else:
                return {"success": False, "error": "detect_algorithms方法不存在", "status": "error"}

        elif mode == "entropy":
            # 仅熵分析
            if hasattr(analyzer, "analyze_entropy"):
                analysis_results = analyzer.analyze_entropy(file_path)
            else:
                return {"success": False, "error": "analyze_entropy方法不存在", "status": "error"}

        elif mode == "ciphertext":
            # 仅密文分析
            if hasattr(analyzer, "analyze_ciphertext"):
                analysis_results = analyzer.analyze_ciphertext(file_path)
            else:
                return {
                    "success": False,
                    "error": "analyze_ciphertext方法不存在",
                    "status": "error",
                }

        else:
            return {"success": False, "error": f"未知模式: {mode}", "status": "error"}

        # 标准化结果
        algorithms = []
        weak_algorithms = []
        key_issues = []
        entropy_score = 0.0

        if isinstance(analysis_results, dict):
            algorithms = analysis_results.get("algorithms", [])
            weak_algorithms = analysis_results.get("weak_algorithms", [])
            key_issues = analysis_results.get("key_issues", [])
            entropy_score = analysis_results.get("entropy_score", 0.0)
            risk_level = analysis_results.get("risk_level", "medium")
        else:
            algorithms = getattr(analysis_results, "algorithms", [])
            weak_algorithms = getattr(analysis_results, "weak_algorithms", [])
            key_issues = getattr(analysis_results, "key_issues", [])
            entropy_score = getattr(analysis_results, "entropy_score", 0.0)
            risk_level = getattr(analysis_results, "risk_level", "medium")

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "analyze_cryptoscope",
            {
                "algorithms": algorithms,
                "weak_algorithms": weak_algorithms,
                "key_issues": key_issues,
                "entropy_score": entropy_score,
                "file_path": file_path,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "mode": mode,
            "file_path": file_path,
            "algorithms": algorithms,
            "algorithm_count": len(algorithms),
            "weak_algorithms": weak_algorithms,
            "weak_algorithm_count": len(weak_algorithms),
            "key_issues": key_issues,
            "key_issue_count": len(key_issues),
            "entropy_score": entropy_score,
            "risk_level": risk_level,
            "summary": f"发现{len(algorithms)}个加密算法，{len(weak_algorithms)}个弱算法，{len(key_issues)}个密钥管理问题，熵分数: {entropy_score:.2f}",
        }

    except Exception as e:
        logger.exception(f"Cryptoscope分析失败: {file_path}")
        return {"success": False, "error": str(e), "status": "error"}


@tool("analyze_jni_native_bridge", args_schema=JNIAnalysisInput)
@standardize_tool_output
def analyze_jni_native_bridge(
    apk_path: str,
    extract_native_libs: bool = True,
    analyze_symbols: bool = True,
    check_vulnerabilities: bool = True,
) -> Dict[str, Any]:
    """
    分析APK中的JNI本地代码桥接安全 (iter52+)。

    JNI安全威胁:
    - JNI绕过: 利用本地代码规避Java沙箱检查
    - 本地缓冲区溢出: C/C++代码中的内存漏洞
    - 权限提升: 本地代码直接系统调用获取高权限
    - 密钥泄露: 密钥存储在本地库而非KeyStore
    - 符号混淆缺失: 本地代码容易被静态分析

    分析方法:
    - 库提取: 从APK中提取.so文件
    - 符号表分析: 识别JNI函数导出
    - 反汇编分析: 检查危险系统调用
    - 漏洞数据库匹配: 已知本地库漏洞检查
    - 动态链接分析: 依赖关系和版本风险

    使用APKJNIDeepAnalyzer执行分析。

    输入参数:
    - apk_path: APK文件路径
    - extract_native_libs: 是否提取本地库
    - analyze_symbols: 是否分析符号表
    - check_vulnerabilities: 是否检查已知漏洞

    输出: 本地库清单 + 危险函数列表 + 漏洞评估 + 修复建议
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}", "status": "error"}

        if not _HAS_JNI_ANALYZER:
            return {"success": False, "error": "APKJNIDeepAnalyzer 不可用", "status": "error"}

        # 读取APK构建分析数据
        apk_data = {
            "apk_path": apk_path,
            "extract_native_libs": extract_native_libs,
            "analyze_symbols": analyze_symbols,
        }

        # 尝试从ArtifactRegistry获取已有的APK分析结果
        try:
            manifest_result = ArtifactRegistry.get("analyze_manifest")
            if manifest_result and isinstance(manifest_result, dict):
                apk_data["manifest"] = manifest_result
        except Exception:
            pass

        try:
            native_result = ArtifactRegistry.get("analyze_native_libs")
            if native_result and isinstance(native_result, dict):
                apk_data["native_libs"] = native_result
        except Exception:
            pass

        # 创建分析器
        analyzer = APKJNIDeepAnalyzer()

        # 执行分析
        analysis_result = analyzer.analyze_apk_native(apk_data)

        # 提取结果
        native_libraries = []
        jni_functions = []
        dangerous_functions = []
        vulnerabilities = []

        if isinstance(analysis_result, dict):
            native_libraries = analysis_result.get("native_libraries", [])
            jni_functions = analysis_result.get("jni_functions", [])
            dangerous_functions = analysis_result.get("dangerous_functions", [])
            vulnerabilities = analysis_result.get("vulnerabilities", [])
            risk_level = analysis_result.get("risk_level", "medium")
        else:
            native_libraries = getattr(analysis_result, "native_libraries", [])
            jni_functions = getattr(analysis_result, "jni_functions", [])
            dangerous_functions = getattr(analysis_result, "dangerous_functions", [])
            vulnerabilities = getattr(analysis_result, "vulnerabilities", [])
            risk_level = getattr(analysis_result, "risk_level", "medium")

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "analyze_jni_native_bridge",
            {
                "native_libraries": native_libraries,
                "jni_functions": jni_functions,
                "dangerous_functions": dangerous_functions,
                "vulnerabilities": vulnerabilities,
                "apk_path": apk_path,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "apk_path": apk_path,
            "native_libraries": native_libraries,
            "library_count": len(native_libraries),
            "jni_functions": jni_functions,
            "jni_function_count": len(jni_functions),
            "dangerous_functions": dangerous_functions,
            "dangerous_count": len(dangerous_functions),
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "summary": f"发现{len(native_libraries)}个本地库，{len(jni_functions)}个JNI函数，{len(dangerous_functions)}个危险函数，{len(vulnerabilities)}个漏洞",
        }

    except Exception as e:
        logger.exception(f"JNI分析失败: {apk_path}")
        return {"success": False, "error": str(e), "status": "error"}


@tool("reverse_protocol", args_schema=ProtocolReverseInput)
@standardize_tool_output
def reverse_protocol(
    traffic_source: str = "pcap_file",
    data_path_or_content: str = "",
    protocol_hint: Optional[str] = None,
    deep_analysis: bool = True,
) -> Dict[str, Any]:
    """
    逆向分析网络协议结构和行为 (iter52+)。

    协议逆向分析:
    - 二进制协议解析: 自动识别消息格式、字段类型
    - 加密协议识别: TLS/DTLS版本、密码套件、密钥交换
    - 应用层协议: HTTP/2、gRPC、Protocol Buffers、MessagePack等
    - 状态机还原: 消息序列、握手流程、错误处理
    - 异常检测: 异常消息、格式错误、超时

    数据源:
    - PCAP文件: Wireshark捕获文件
    - 原始数据: 十六进制或二进制流
    - 请求日志: 应用日志中的流量记录

    使用ProtocolReverser执行逆向分析。

    注意: 该模块可能存在语法问题，返回优雅的错误消息。

    输入参数:
    - traffic_source: 流量源类型 ('pcap_file'|'raw_data'|'request_logs')
    - data_path_or_content: PCAP文件路径或原始数据内容
    - protocol_hint: 协议提示 (http|tls|mqtt|protobuf等)
    - deep_analysis: 是否执行深度分析

    输出: 协议结构 + 消息格式 + 异常报告 + 安全建议
    """
    try:
        # 检查数据源是否存在或有效
        if traffic_source == "pcap_file" and not os.path.exists(data_path_or_content):
            return {
                "success": False,
                "error": f"PCAP文件不存在: {data_path_or_content}",
                "status": "error",
            }

        if not data_path_or_content:
            return {"success": False, "error": "数据源不能为空", "status": "error"}

        if not _HAS_PROTOCOL_REVERSER:
            return {
                "success": False,
                "error": "ProtocolReverser模块不可用或存在语法错误。请检查模块是否正确安装。",
                "status": "error",
                "note": "该模块可能需要额外依赖或修复",
            }

        # 创建逆向分析器
        reverser = ProtocolReverser()

        # 根据流量源执行分析
        analysis_result = {}

        if traffic_source == "pcap_file":
            # PCAP文件分析
            if hasattr(reverser, "analyze_pcap"):
                analysis_result = reverser.analyze_pcap(
                    data_path_or_content, protocol_hint=protocol_hint, deep=deep_analysis
                )
            else:
                return {"success": False, "error": "analyze_pcap方法不存在", "status": "error"}

        elif traffic_source == "raw_data":
            # 原始数据分析
            if hasattr(reverser, "analyze_raw"):
                analysis_result = reverser.analyze_raw(
                    data_path_or_content, protocol_hint=protocol_hint, deep=deep_analysis
                )
            else:
                return {"success": False, "error": "analyze_raw方法不存在", "status": "error"}

        elif traffic_source == "request_logs":
            # 请求日志分析
            if hasattr(reverser, "analyze_logs"):
                analysis_result = reverser.analyze_logs(
                    data_path_or_content, protocol_hint=protocol_hint, deep=deep_analysis
                )
            else:
                return {"success": False, "error": "analyze_logs方法不存在", "status": "error"}

        else:
            return {
                "success": False,
                "error": f"未知流量源类型: {traffic_source}",
                "status": "error",
            }

        # 提取结果
        protocol_structures = []
        messages = []
        anomalies = []
        security_findings = []

        if isinstance(analysis_result, dict):
            protocol_structures = analysis_result.get("protocol_structures", [])
            messages = analysis_result.get("messages", [])
            anomalies = analysis_result.get("anomalies", [])
            security_findings = analysis_result.get("security_findings", [])
            protocol_type = analysis_result.get("protocol_type", "unknown")
        else:
            protocol_structures = getattr(analysis_result, "protocol_structures", [])
            messages = getattr(analysis_result, "messages", [])
            anomalies = getattr(analysis_result, "anomalies", [])
            security_findings = getattr(analysis_result, "security_findings", [])
            protocol_type = getattr(analysis_result, "protocol_type", "unknown")

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "reverse_protocol",
            {
                "protocol_structures": protocol_structures,
                "messages": messages,
                "anomalies": anomalies,
                "security_findings": security_findings,
                "protocol_type": protocol_type,
                "source": data_path_or_content,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "traffic_source": traffic_source,
            "protocol_type": protocol_type,
            "protocol_hint": protocol_hint,
            "protocol_structures": protocol_structures,
            "structure_count": len(protocol_structures),
            "messages": messages,
            "message_count": len(messages),
            "anomalies": anomalies,
            "anomaly_count": len(anomalies),
            "security_findings": security_findings,
            "finding_count": len(security_findings),
            "summary": f"逆向{protocol_type}协议，{len(messages)}条消息，{len(anomalies)}个异常，{len(security_findings)}个安全发现",
        }

    except Exception as e:
        logger.exception("协议逆向分析失败")
        return {
            "success": False,
            "error": str(e),
            "status": "error",
            "note": "协议逆向分析失败，请检查数据源格式和依赖库",
        }
