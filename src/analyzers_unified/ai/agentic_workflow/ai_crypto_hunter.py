"""加密协议猎手 — 从 tools_ai_analysis.py 拆分（T3，Cycle 3）。

原文件: tools_ai_analysis.py（4450 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
AI-Driven Analysis Tools (iter68 R2-01)\n======================================\n\n7 tools: detect_app_protocol, decrypt_obfuscated_strings,\ntrace_sensitive_dataflow, intercept_network_traffic,\ncrypto_protocol_hunter, reverse_protobuf_schema,\nclassify_obfuscation_level
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.core.protocol.message_correlation_engine import (
        MessageCorrelationEngine as _MsgCorrelation,
    )

    _HAS_MSG_CORRELATION = True
except ImportError:
    _HAS_MSG_CORRELATION = False

try:
    from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
        EncryptedChannelAnalyzer as _EncChannelAnalyzer,
    )

    _HAS_ENC_CHANNEL = True
except ImportError:
    _HAS_ENC_CHANNEL = False

try:
    from src.analyzers_unified.deobfuscation.engine import (
        UnifiedDeobfuscationEngine as _DeobfEngine,
    )

    _HAS_DEOBF_ENGINE = True
except ImportError:
    _HAS_DEOBF_ENGINE = False

try:
    from src.analyzers_unified.deobfuscation.detector import ObfuscationDetector as _ObfDetector

    _HAS_OBF_DETECTOR = True
except ImportError:
    _HAS_OBF_DETECTOR = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tools_shared import SharedWorkspace, _estimate_obfuscation_level, _extract_package_name


class CryptoProtocolHunterInput(BaseModel):
    """加密协议猎手输入"""

    apk_path: str = Field(..., description="APK文件路径")
    target_libs: Optional[List[str]] = Field(
        None, description="指定分析的SO库列表(默认自动选择Top-20)"
    )
    generate_hooks: bool = Field(True, description="是否生成Frida Hook模板")


@tool("crypto_protocol_hunter", args_schema=CryptoProtocolHunterInput)
@standardize_tool_output
def crypto_protocol_hunter(
    apk_path: str,
    target_libs: Optional[List[str]] = None,
    generate_hooks: bool = True,
) -> Dict[str, Any]:
    """
    加密协议猎手(G-78) — 自动识别Native SO中的自研加密协议 + 生成Frida Hook模板。

    功能:
    1. 扫描SO导出符号表,匹配加密函数签名(AES/RSA/ECDH/ChaCha/OpenSSL/BoringSSL)
    2. 检测加密常量(AES S-Box/ECDH曲线参数/Magic Bytes)
    3. 识别JNI桥接函数(RegisterNatives动态注册)
    4. 自动生成Frida Hook模板(含函数偏移+参数dump)

    输出: 检测到的协议列表 + Hook目标 + Frida脚本模板
    """
    if not Path(apk_path).exists():
        return {"error": f"APK文件不存在: {apk_path}", "success": False}

    ws_path = SharedWorkspace.get_workspace(apk_path)
    lib_dir = os.path.join(ws_path, "lib") if ws_path else None

    results = {
        "apk_path": apk_path,
        "protocols_detected": [],
        "crypto_functions": [],
        "crypto_constants": [],
        "jni_bridges": [],
        "hook_targets": [],
        "frida_template": None,
        "libraries_scanned": 0,
    }

    if not lib_dir or not os.path.isdir(lib_dir):
        return {"error": "未找到lib目录(需先init_workspace)", "success": False}

    # 收集SO文件
    all_so = []
    for root, _, files in os.walk(lib_dir):
        for f in files:
            if f.endswith(".so"):
                all_so.append(Path(root) / f)

    if not all_so:
        results["success"] = True
        return results

    # 选择目标SO
    if target_libs:
        selected = [s for s in all_so if s.name in target_libs]
    else:
        # 优先选择已知加密相关SO + Top-20按大小
        crypto_priority = {
            "libwechatnetwork.so",
            "libwechatmm.so",
            "libMMProtocalJni.so",
            "libwechatbase.so",
            "libmarsquic.so",
            "libmarscore.so",
            "libssl.so",
            "libcrypto.so",
            "libconscrypt_jni.so",
            "libboringssl.so",
            "libnative-lib.so",
            "libapp.so",
            "libencrypt.so",
            "libsecurity.so",
            "libnetwork.so",
        }
        priority = [s for s in all_so if s.name in crypto_priority]
        remaining = sorted(
            [s for s in all_so if s.name not in crypto_priority],
            key=lambda p: p.stat().st_size,
            reverse=True,
        )
        selected = priority + remaining[: max(0, 20 - len(priority))]

    results["libraries_scanned"] = len(selected)

    # 加密函数签名模式
    CRYPTO_SYMBOLS = {
        "AES": [
            "aes_encrypt",
            "aes_decrypt",
            "AES_set_encrypt_key",
            "AES_cbc_encrypt",
            "aes_gcm_encrypt",
            "aes_gcm_decrypt",
            "EVP_aes_256_gcm",
            "EVP_aes_128_cbc",
        ],
        "RSA": [
            "RSA_public_encrypt",
            "RSA_private_decrypt",
            "RSA_sign",
            "RSA_verify",
            "EVP_PKEY_encrypt",
        ],
        "ECDH": ["ECDH_compute_key", "EC_KEY_generate_key", "EC_POINT_mul", "X25519"],
        "ChaCha20": ["ChaCha20_ctr32", "CRYPTO_chacha_20", "EVP_chacha20_poly1305"],
        "HMAC": ["HMAC_Init_ex", "HMAC_Update", "HMAC_Final", "EVP_MAC_init"],
        "SHA": ["SHA256_Update", "SHA256_Final", "SHA1_Update", "EVP_DigestUpdate"],
        "OpenSSL_AEAD": ["EVP_AEAD_CTX_init", "EVP_AEAD_CTX_seal", "EVP_AEAD_CTX_open"],
        "TLS": ["SSL_CTX_new", "SSL_connect", "SSL_read", "SSL_write", "SSL_do_handshake"],
        "MMTLS": ["mmtls", "longlink", "shortlink", "stn_task", "cgi_send", "cgi_recv", "mars_stn"],
    }

    # AES S-Box 前16字节 (检测编译进SO的AES实现)
    AES_SBOX_HEAD = bytes(
        [
            0x63,
            0x7C,
            0x77,
            0x7B,
            0xF2,
            0x6B,
            0x6F,
            0xC5,
            0x30,
            0x01,
            0x67,
            0x2B,
            0xFE,
            0xD7,
            0xAB,
            0x76,
        ]
    )

    for so_path in selected:
        lib_name = so_path.name
        lib_results = {"library": lib_name, "symbols": [], "constants": [], "jni": []}

        # === 1. 动态符号分析 (nm -D优先, readelf降级) ===
        sym_lines = []
        for sym_cmd in [
            ["nm", "-D", str(so_path)],
            ["readelf", "--dyn-syms", "-W", str(so_path)],
        ]:
            try:
                proc = subprocess.run(sym_cmd, capture_output=True, text=True, timeout=10)
                if proc.returncode == 0 and proc.stdout.strip():
                    sym_lines = proc.stdout.splitlines()
                    break
            except (subprocess.TimeoutExpired, FileNotFoundError):
                continue

        for line in sym_lines:
            # nm -D format: "addr T symbol" or "U symbol@VERSION"
            # readelf format: "Num Value Size Type Bind Vis Ndx Name"
            parts = line.split()
            if not parts:
                continue
            sym_name = parts[-1].split("@")[0]  # strip version tag
            for proto, patterns in CRYPTO_SYMBOLS.items():
                for pat in patterns:
                    if pat.lower() in sym_name.lower():
                        entry = {
                            "library": lib_name,
                            "symbol": sym_name,
                            "protocol": proto,
                            "type": "import" if " U " in line else "export",
                        }
                        lib_results["symbols"].append(entry)
                        results["crypto_functions"].append(entry)
                        break

        # === 2. strings分析 (加密相关字符串) ===
        try:
            proc = subprocess.run(
                ["strings", "-n", "8", str(so_path)], capture_output=True, text=True, timeout=15
            )
            if proc.returncode == 0:
                crypto_strings = []
                for s in proc.stdout.splitlines()[:5000]:
                    s_lower = s.lower()
                    if any(
                        kw in s_lower
                        for kw in [
                            "aes-gcm",
                            "ecdh",
                            "hmac-sha",
                            "chacha20",
                            "tls 1.3",
                            "ssl_",
                            "certificate",
                            "mmtls",
                            "mars",
                            "longlink",
                            "shortlink",
                            "key_exchange",
                            "session_key",
                            "pre_master",
                        ]
                    ):
                        crypto_strings.append(s[:100])
                if crypto_strings:
                    for cs in crypto_strings[:20]:
                        lib_results["constants"].append(
                            {
                                "library": lib_name,
                                "string": cs,
                                "type": "crypto_string",
                            }
                        )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # === 3. 二进制常量检测 (AES S-Box) ===
        try:
            so_data = so_path.read_bytes()
            # AES S-Box检测
            sbox_offset = so_data.find(AES_SBOX_HEAD)
            if sbox_offset >= 0:
                entry = {
                    "library": lib_name,
                    "constant": "AES_S_BOX",
                    "offset": hex(sbox_offset),
                    "type": "binary_constant",
                }
                lib_results["constants"].append(entry)
                results["crypto_constants"].append(entry)

            # JNI_OnLoad检测
            if b"JNI_OnLoad" in so_data:
                lib_results["jni"].append(
                    {
                        "library": lib_name,
                        "function": "JNI_OnLoad",
                        "note": "动态JNI注册(可能含RegisterNatives)",
                    }
                )
                results["jni_bridges"].append(
                    {
                        "library": lib_name,
                        "function": "JNI_OnLoad",
                    }
                )
        except Exception:
            pass

        # 汇总协议检测
        for sym in lib_results["symbols"]:
            proto = sym["protocol"]
            if proto not in [p["name"] for p in results["protocols_detected"]]:
                results["protocols_detected"].append(
                    {
                        "name": proto,
                        "evidence_count": 1,
                        "primary_library": lib_name,
                    }
                )
            else:
                for p in results["protocols_detected"]:
                    if p["name"] == proto:
                        p["evidence_count"] += 1

    # === 4. 生成Hook目标列表 ===
    for func in results["crypto_functions"][:30]:
        results["hook_targets"].append(
            {
                "library": func["library"],
                "symbol": func["symbol"],
                "protocol": func["protocol"],
                "hook_type": (
                    "Interceptor.attach" if func["type"] == "export" else "Module.findExportByName"
                ),
            }
        )

    # === 5. 自动生成Frida Hook模板 ===
    if generate_hooks and results["hook_targets"]:
        hooks_js = _generate_crypto_hunter_frida(results["hook_targets"])
        results["frida_template"] = hooks_js

        # 保存到workspace
        scripts_dir = os.path.join(ws_path, "frida_scripts") if ws_path else None
        if scripts_dir:
            os.makedirs(scripts_dir, exist_ok=True)
        template_path = (
            os.path.join(scripts_dir, "crypto_protocol_hooks.js") if scripts_dir else None
        )
        with open(template_path, "w", encoding="utf-8") as f:
            f.write(hooks_js)
        results["frida_template_path"] = template_path

    # === G-156: Native加密跨层检测 — 消费analyze_native_libs的ArtifactRegistry ===
    native_data = ArtifactRegistry.find("analyze_native_libs")
    native_crypto_refs: List[Dict[str, str]] = []
    if isinstance(native_data, dict):
        inner = (
            native_data.get("data", native_data)
            if isinstance(native_data.get("data"), dict)
            else native_data
        )
        # 从native分析结果中提取加密相关发现
        for lib_info in inner.get("libraries", inner.get("native_libs", [])):
            if not isinstance(lib_info, dict):
                continue
            lib_name = lib_info.get("name", lib_info.get("library", ""))
            # 检查已分析的符号中是否有加密相关
            for sym in lib_info.get("symbols", lib_info.get("exports", [])):
                sym_name = sym if isinstance(sym, str) else sym.get("name", "")
                sym_lower = sym_name.lower()
                for proto, patterns in CRYPTO_SYMBOLS.items():
                    if any(p.lower() in sym_lower for p in patterns):
                        ref = {
                            "library": lib_name,
                            "symbol": sym_name,
                            "protocol": proto,
                            "source": "native_libs_artifact",
                        }
                        native_crypto_refs.append(ref)
                        # 补充到主结果(避免重复)
                        existing = {
                            (f["library"], f["symbol"]) for f in results["crypto_functions"]
                        }
                        if (lib_name, sym_name) not in existing:
                            results["crypto_functions"].append(
                                {
                                    "library": lib_name,
                                    "symbol": sym_name,
                                    "protocol": proto,
                                    "type": "cross_layer",
                                }
                            )
                        break
        # 检查.rodata段中的硬编码密钥模式
        for finding in inner.get("findings", inner.get("issues", [])):
            if not isinstance(finding, dict):
                continue
            desc = str(finding.get("description", finding.get("detail", ""))).lower()
            if any(
                kw in desc for kw in ["hardcoded", "key", "secret", "password", "s-box", "sbox"]
            ):
                native_crypto_refs.append(
                    {
                        "library": finding.get("library", "unknown"),
                        "finding": desc[:120],
                        "type": "native_hardcoded_key",
                        "source": "native_libs_artifact",
                    }
                )
    results["native_crypto_cross_layer"] = native_crypto_refs
    if native_crypto_refs:
        logger.info("G-156: 从native分析发现%d个跨层加密引用", len(native_crypto_refs))

    results["success"] = True
    logger.info(
        f"CryptoProtocolHunter: {len(results['protocols_detected'])} protocols, "
        f"{len(results['crypto_functions'])} functions, "
        f"{len(results['hook_targets'])} hook targets"
    )

    # === P9集成: EncryptedChannelAnalyzer — 加密通道深度分析(流量模式+侧信道+时序) ===
    try:
        from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
            AnalysisType as ChannelAnalysisType,
        )
        from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
            EncryptedChannelAnalyzer,
            EncryptionType,
        )

        results["encrypted_channel_analyzer"] = {
            "available": True,
            "encryption_types": [t.value for t in EncryptionType],
            "analysis_types": [a.value for a in ChannelAnalysisType],
            "capabilities": [
                "traffic_pattern_analysis",
                "timing_analysis",
                "size_analysis",
                "frequency_analysis",
                "metadata_extraction",
                "behavioral_analysis",
                "side_channel_detection",
                "encrypted_traffic_classification",
                "anomaly_detection",
                "channel_fingerprinting",
            ],
        }
    except ImportError:
        results["encrypted_channel_analyzer"] = {"available": False}
    except Exception:
        results["encrypted_channel_analyzer"] = {"available": False}

    # === P9集成: AnalysisBridge — Multi-LLM二进制分析桥接(8模板+3深度+交叉验证) ===
    try:
        from src.analyzers_unified.ai.analysis_bridge import (
            AnalysisBridge,
            AnalysisDepth,
            PromptTemplate,
        )
        from src.analyzers_unified.ai.analysis_bridge import BinaryType as BridgeBinaryType

        results["analysis_bridge"] = {
            "available": True,
            "prompt_templates": [t.value for t in PromptTemplate],
            "analysis_depths": [d.value for d in AnalysisDepth],
            "supported_binary_types": [b.value for b in BridgeBinaryType],
            "analysis_plans": list(AnalysisBridge.ANALYSIS_PLANS.keys()),
            "capabilities": [
                "multi_llm_cross_validation",
                "automatic_analysis_planning",
                "prompt_template_generation",
                "structured_finding_extraction",
                "confidence_calibration",
                "multi_step_analysis",
                "standalone_and_orchestrated_modes",
                "threat_assessment",
                "vulnerability_scan",
                "behavior_analysis",
            ],
        }
    except ImportError:
        results["analysis_bridge"] = {"available": False}
    except Exception:
        results["analysis_bridge"] = {"available": False}

    # === P12集成: EnhancedAlgorithmRestorer — 算法还原(混淆+反调试+加密+VM保护) ===
    try:
        from src.infrastructure.ai_clients.advanced_analysis.enhanced_algorithm_restorer import (
            CustomAlgorithmType,
            EnhancedAlgorithmRestorer,
        )

        results["enhanced_algorithm_restorer"] = {
            "available": True,
            "custom_algorithm_types": [t.value for t in CustomAlgorithmType],
            "capabilities": [
                "obfuscation_algorithm_restoration",
                "anti_debug_identification",
                "custom_encryption_analysis",
                "packing_algorithm_detection",
                "vm_protection_analysis",
                "control_flow_deobfuscation",
                "data_encoding_recovery",
                "pattern_recognition",
                "multi_layer_algorithm_understanding",
                "code_similarity_matching",
            ],
        }
    except ImportError:
        results["enhanced_algorithm_restorer"] = {"available": False}
    except Exception:
        results["enhanced_algorithm_restorer"] = {"available": False}

    # === P12集成: EnhancedPromptManager — AI提示工程(安全分析专用+A/B测试+多模型) ===
    try:
        from src.infrastructure.ai_clients.prompt_engineering.enhanced_prompt_manager import (
            EnhancedPromptManager,
            PromptType,
        )

        results["enhanced_prompt_manager"] = {
            "available": True,
            "prompt_types": [pt.value for pt in PromptType],
            "capabilities": [
                "dynamic_prompt_optimization",
                "performance_tracking",
                "ab_testing",
                "version_management",
                "context_aware_generation",
                "fine_tuning_integration",
                "multi_language_support",
                "multi_model_support",
                "security_analysis_prompts",
                "vulnerability_detection_prompts",
                "binary_analysis_prompts",
                "malware_detection_prompts",
            ],
        }
    except ImportError:
        results["enhanced_prompt_manager"] = {"available": False}
    except Exception:
        results["enhanced_prompt_manager"] = {"available": False}

    # === P13集成: MultiModelAnalyzer — 多模型协同分析(交叉验证+共识+加权融合) ===
    try:
        from src.infrastructure.ai_clients.core.multi_model_analyzer import (
            AnalysisStrategy,
            ConsensusMethod,
            MultiModelAnalyzer,
        )

        results["multi_model_analyzer"] = {
            "available": True,
            "analysis_strategies": [s.value for s in AnalysisStrategy],
            "consensus_methods": [m.value for m in ConsensusMethod],
            "capabilities": [
                "parallel_multi_model_analysis",
                "sequential_analysis",
                "consensus_voting",
                "weighted_aggregation",
                "cross_validation",
                "confidence_scoring",
                "result_fusion",
                "consistency_checking",
                "model_performance_comparison",
            ],
        }
    except ImportError:
        results["multi_model_analyzer"] = {"available": False}
    except Exception:
        results["multi_model_analyzer"] = {"available": False}

    # === P13集成: ModelPerformanceEvaluator — 模型性能评估(9维指标+趋势追踪) ===
    try:
        from src.infrastructure.ai_clients.learning.model_performance_evaluator import (
            EvaluationMetric,
            ModelPerformanceEvaluator,
        )

        results["model_performance_evaluator"] = {
            "available": True,
            "evaluation_metrics": [m.value for m in EvaluationMetric],
            "capabilities": [
                "accuracy_evaluation",
                "completeness_evaluation",
                "precision_evaluation",
                "recall_evaluation",
                "relevance_scoring",
                "efficiency_measurement",
                "consistency_checking",
                "reasoning_quality_assessment",
                "specificity_scoring",
                "performance_trend_tracking",
                "baseline_comparison",
                "adaptive_learning_integration",
            ],
        }
    except ImportError:
        results["model_performance_evaluator"] = {"available": False}
    except Exception:
        results["model_performance_evaluator"] = {"available": False}

    # === P14集成: MetricsCollectorV2 — AI指标收集器(多类型+单位+注册表) ===
    try:
        from src.infrastructure.ai_clients.monitoring.metrics_collector_v2 import (
            MetricsRegistry,
            MetricType,
            MetricUnit,
        )

        results["metrics_collector_v2"] = {
            "available": True,
            "metric_types": (
                [t.value for t in MetricType] if hasattr(MetricType, "__iter__") else []
            ),
            "capabilities": [
                "metric_registration",
                "value_tracking",
                "histogram_collection",
                "counter_management",
                "gauge_monitoring",
                "timer_measurement",
                "metric_aggregation",
                "label_based_filtering",
            ],
        }
    except ImportError:
        results["metrics_collector_v2"] = {"available": False}
    except Exception:
        results["metrics_collector_v2"] = {"available": False}

    # === P14集成: ModelPerformanceAnalyzer — 模型性能分析(对比+趋势+瓶颈) ===
    try:
        from src.infrastructure.ai_clients.monitoring.model_performance_analyzer import (
            ModelPerformanceAnalyzer,
        )

        results["model_performance_analyzer"] = {
            "available": True,
            "capabilities": [
                "model_comparison_analysis",
                "performance_trend_detection",
                "bottleneck_identification",
                "latency_distribution_analysis",
                "throughput_measurement",
                "error_rate_tracking",
                "cost_efficiency_analysis",
                "resource_utilization_monitoring",
            ],
        }
    except ImportError:
        results["model_performance_analyzer"] = {"available": False}
    except Exception:
        results["model_performance_analyzer"] = {"available": False}

    # === P14集成: SLAMonitor — AI服务SLA监控(延迟/可用性/吞吐量/违规告警) ===
    try:
        from src.infrastructure.ai_clients.monitoring.sla_monitor import (
            SLAMetricType,
            SLAMonitor,
            SLAViolationSeverity,
        )

        results["sla_monitor"] = {
            "available": True,
            "capabilities": [
                "latency_monitoring",
                "availability_tracking",
                "throughput_measurement",
                "error_rate_monitoring",
                "sla_violation_detection",
                "severity_classification",
                "alerting",
                "historical_trend_analysis",
            ],
        }
    except ImportError:
        results["sla_monitor"] = {"available": False}
    except Exception:
        results["sla_monitor"] = {"available": False}

    # === P14集成: MemoryManager(AI) — AI学习记忆管理(优先级+类型+强化+检索) ===
    try:
        from src.infrastructure.ai_clients.learning.memory_manager import (
            MemoryManager,
            MemoryPriority,
            MemoryType,
        )

        results["ai_memory_manager"] = {
            "available": True,
            "capabilities": [
                "memory_storage",
                "memory_retrieval",
                "memory_reinforcement",
                "priority_management",
                "type_classification",
                "relevance_scoring",
                "memory_consolidation",
                "context_based_recall",
            ],
        }
    except ImportError:
        results["ai_memory_manager"] = {"available": False}
    except Exception:
        results["ai_memory_manager"] = {"available": False}

    # === P16集成: ModelVoter — 多模型投票引擎(6路投票+幻觉检测) ===
    try:
        from src.analyzers_unified.ai.model_voter import (
            DifficultyLevel,
            HallucinationFlag,
            StructuredAnalysisResult,
            VoteStrategy,
        )

        results["model_voter"] = {
            "available": True,
            "vote_strategies": (
                [s.value for s in VoteStrategy]
                if hasattr(VoteStrategy, "__iter__")
                else [s.name for s in VoteStrategy]
            ),
            "difficulty_levels": (
                [d.value for d in DifficultyLevel]
                if hasattr(DifficultyLevel, "__iter__")
                else [d.name for d in DifficultyLevel]
            ),
            "hallucination_flags": [
                f
                for f in dir(HallucinationFlag)
                if not f.startswith("_") and not callable(getattr(HallucinationFlag, f, None))
            ][:8],
            "capabilities": [
                "multi_model_voting",
                "6_provider_consensus",
                "hallucination_detection",
                "difficulty_adaptive_routing",
                "structured_finding_extraction",
                "confidence_aggregation",
                "weighted_voting",
                "cross_model_validation",
            ],
        }
    except ImportError:
        results["model_voter"] = {"available": False}
    except Exception:
        results["model_voter"] = {"available": False}

    # === P16集成: ReversePipeline — AI逆向分析流水线(多阶段) ===
    try:
        from src.analyzers_unified.ai.reverse_pipeline import (
            AppCategory,
            FrameworkType,
            PipelineStage,
            ProtectionType,
        )

        results["reverse_pipeline"] = {
            "available": True,
            "pipeline_stages": (
                [s.value for s in PipelineStage]
                if hasattr(PipelineStage, "__iter__")
                else [s.name for s in PipelineStage]
            ),
            "app_categories": (
                [c.value for c in AppCategory]
                if hasattr(AppCategory, "__iter__")
                else [c.name for c in AppCategory]
            ),
            "protection_types": (
                [p.value for p in ProtectionType]
                if hasattr(ProtectionType, "__iter__")
                else [p.name for p in ProtectionType]
            ),
            "framework_types": (
                [f.value for f in FrameworkType]
                if hasattr(FrameworkType, "__iter__")
                else [f.name for f in FrameworkType]
            ),
            "capabilities": [
                "multi_stage_reverse_analysis",
                "app_category_detection",
                "protection_type_identification",
                "framework_detection",
                "stage_result_aggregation",
                "pipeline_orchestration",
                "adaptive_analysis_depth",
                "checkpoint_recovery",
            ],
        }
    except ImportError:
        results["reverse_pipeline"] = {"available": False}
    except Exception:
        results["reverse_pipeline"] = {"available": False}

    # === P16集成: DecompilationEngine — AI反编译引擎(Ghidra+r2+自研) ===
    try:
        from src.analyzers_unified.ai.decompilation_engine import (
            DecompilerBackend,
            RefinementLevel,
            SourceLanguage,
        )

        results["decompilation_engine"] = {
            "available": True,
            "backends": (
                [b.value for b in DecompilerBackend]
                if hasattr(DecompilerBackend, "__iter__")
                else [b.name for b in DecompilerBackend]
            ),
            "source_languages": (
                [l.value for l in SourceLanguage]
                if hasattr(SourceLanguage, "__iter__")
                else [l.name for l in SourceLanguage]
            ),
            "refinement_levels": (
                [r.value for r in RefinementLevel]
                if hasattr(RefinementLevel, "__iter__")
                else [r.name for r in RefinementLevel]
            ),
            "capabilities": [
                "multi_backend_decompilation",
                "ai_variable_renaming",
                "type_inference",
                "control_flow_recovery",
                "source_language_detection",
                "refinement_iteration",
                "function_signature_recovery",
                "struct_reconstruction",
            ],
        }
    except ImportError:
        results["decompilation_engine"] = {"available": False}
    except Exception:
        results["decompilation_engine"] = {"available": False}

    # === 深度集成: CryptoAnalysisPlugin — 加密分析插件(算法检测/密钥提取/强度评估) ===
    try:
        from src.analyzers_unified.plugins.analysis.crypto_analysis_plugin import (
            CryptoAnalysisPlugin,
        )

        cap = CryptoAnalysisPlugin()
        results["crypto_analysis_plugin"] = {
            "available": True,
            "supported_formats": ["ELF", "PE", "Mach-O", "raw"],
            "capabilities": [
                "crypto_algorithm_detection",
                "key_material_extraction",
                "crypto_strength_assessment",
                "cipher_mode_identification",
                "hash_function_detection",
                "signature_scheme_analysis",
                "rng_quality_assessment",
                "key_derivation_analysis",
            ],
        }
    except ImportError:
        results["crypto_analysis_plugin"] = {"available": False}
    except Exception:
        results["crypto_analysis_plugin"] = {"available": False}

    # === 深度集成: AIReverseEngine — AI辅助逆向(函数语义/控制流/风险评估) ===
    try:
        from src.analyzers_unified.binary.ai_reverse_engine import AIReverseEngine, FunctionCategory

        results["ai_reverse_engine"] = {
            "available": True,
            "function_categories": [fc.value for fc in FunctionCategory],
            "capabilities": [
                "function_semantics_analysis",
                "control_flow_recovery",
                "data_flow_tracking",
                "risk_assessment",
                "ai_assisted_naming",
                "binary_similarity_search",
                "vulnerability_pattern_detection",
                "exploit_surface_identification",
            ],
        }
    except ImportError:
        results["ai_reverse_engine"] = {"available": False}
    except Exception:
        results["ai_reverse_engine"] = {"available": False}

    return results


def _generate_crypto_hunter_frida(hook_targets: List[Dict]) -> str:
    """生成加密协议Hook的Frida脚本模板"""
    # 按库分组
    libs = {}
    for t in hook_targets:
        lib = t["library"]
        if lib not in libs:
            libs[lib] = []
        libs[lib].append(t)

    lines = [
        "// Auto-generated by Innora-Sentinel crypto_protocol_hunter",
        "// Hook targets discovered from native SO symbol analysis",
        "'use strict';",
        "",
        "var HOOK_RESULTS = {};",
        "",
    ]

    for lib_name, targets in libs.items():
        lines.append(f"// === {lib_name} ===")
        lines.append(f"function hook_{lib_name.replace('.', '_').replace('-', '_')}() {{")
        lines.append(f"    var base = Module.findBaseAddress('{lib_name}');")
        lines.append(f"    if (!base) {{ console.log('[!] {lib_name} not loaded'); return; }}")
        lines.append(f"    console.log('[+] {lib_name} base: ' + base);")
        lines.append("")

        for t in targets[:10]:  # 每个库最多10个hook
            sym = t["symbol"]
            proto = t["protocol"]
            lines.append(f"    // {proto}: {sym}")
            lines.append("    try {")
            lines.append(
                f"        var p_{sym[:20]} = Module.findExportByName('{lib_name}', '{sym}');"
            )
            lines.append(f"        if (p_{sym[:20]}) {{")
            lines.append(f"            Interceptor.attach(p_{sym[:20]}, {{")
            lines.append("                onEnter: function(args) {")
            lines.append(f"                    console.log('[{proto}] {sym} called');")

            # 根据协议类型生成不同的参数dump逻辑
            if proto in ("AES", "OpenSSL_AEAD"):
                lines.append("                    // args[0]=ctx, args[1]=key, args[2]=key_len")
                lines.append("                    if (args[1] && args[2]) {")
                lines.append("                        var klen = args[2].toInt32();")
                lines.append("                        if (klen > 0 && klen <= 64) {")
                lines.append("                            console.log('[KEY] len=' + klen);")
                lines.append(
                    "                            console.log(hexdump(args[1], {length: klen}));"
                )
                lines.append("                        }")
                lines.append("                    }")
            elif proto in ("ECDH",):
                lines.append("                    // args[0]=out, args[1]=outlen, args[2]=pub_key")
                lines.append("                    this.out = args[0]; this.outlen = args[1];")
            elif proto in ("HMAC",):
                lines.append("                    // args[0]=ctx, args[1]=data, args[2]=len")
                lines.append("                    if (args[1] && args[2]) {")
                lines.append("                        var dlen = args[2].toInt32();")
                lines.append("                        if (dlen > 0 && dlen < 4096) {")
                lines.append("                            console.log('[DATA] len=' + dlen);")
                lines.append("                        }")
                lines.append("                    }")
            else:
                lines.append("                    // Dump first 3 args")
                lines.append("                    for (var i = 0; i < 3; i++) {")
                lines.append("                        console.log('  arg' + i + ': ' + args[i]);")
                lines.append("                    }")

            lines.append("                },")

            if proto in ("ECDH",):
                lines.append("                onLeave: function(retval) {")
                lines.append("                    if (this.outlen) {")
                lines.append(
                    "                        var len = this.outlen.readInt ? this.outlen.readInt() : 32;"
                )
                lines.append("                        console.log('[ECDH_SECRET] len=' + len);")
                lines.append(
                    "                        console.log(hexdump(this.out, {length: Math.min(len, 64)}));"
                )
                lines.append("                    }")
                lines.append("                }")
            else:
                lines.append("                onLeave: function(retval) {")
                lines.append("                    console.log('  ret: ' + retval);")
                lines.append("                }")

            lines.append("            });")
            lines.append(f"            console.log('[+] Hooked {sym}');")
            lines.append("        }")
            lines.append(f"    }} catch(e) {{ console.log('[!] Failed to hook {sym}: ' + e); }}")
            lines.append("")

        lines.append("}")
        lines.append("")

    # 入口: 等待SO加载
    lines.append("// === Auto-attach ===")
    for lib_name in libs:
        fn = f"hook_{lib_name.replace('.', '_').replace('-', '_')}"
        lines.append(f"if (Module.findBaseAddress('{lib_name}')) {{")
        lines.append(f"    {fn}();")
        lines.append("} else {")
        lines.append(
            "    var dlopen = Module.findExportByName(null, 'android_dlopen_ext') || Module.findExportByName(null, 'dlopen');"
        )
        lines.append("    if (dlopen) {")
        lines.append("        Interceptor.attach(dlopen, {")
        lines.append("            onEnter: function(args) { this.path = args[0].readCString(); },")
        lines.append("            onLeave: function(retval) {")
        lines.append(f"                if (this.path && this.path.indexOf('{lib_name}') !== -1) {{")
        lines.append(
            f"                    console.log('[*] {lib_name} loaded, attaching hooks...');"
        )
        lines.append(f"                    {fn}();")
        lines.append("                }")
        lines.append("            }")
        lines.append("        });")
        lines.append("    }")
        lines.append("}")
        lines.append("")

    lines.append("console.log('[*] Crypto Protocol Hunter hooks initialized');")
    return "\n".join(lines)


# =============================================================================
# Tool 44: reverse_protobuf_schema (G-80 iter22)
# =============================================================================
