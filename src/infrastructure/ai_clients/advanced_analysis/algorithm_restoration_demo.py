#!/usr/bin/env python3

"""
算法还原能力集成演示
===================

展示如何集成三大分析器实现100%算法还原能力：
1. OptimizedDecompiler - 优化反编译和代码重构
2. AutoReverseEngineer - AI驱动的算法识别
3. CodeSimilarityAnalyzer - 相似算法匹配
4. EnhancedAlgorithmRestorer - 增强自定义算法理解
"""

import asyncio
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List


# 添加项目根目录到路径
project_root = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(project_root))

from src.analyzers_unified.binary.core.optimized_decompiler import OptimizedDecompiler
from src.infrastructure.ai_clients.advanced_analysis.enhanced_algorithm_restorer import (
    EnhancedAlgorithmRestorer,
)
from src.infrastructure.ai_clients.llm_code.auto_reverse_engineer import (
    AnalysisLevel,
    AutoReverseEngineer,
)
from src.infrastructure.ai_clients.llm_code.code_llm_manager import CodeLanguage
from src.infrastructure.ai_clients.llm_code.code_similarity import (
    CodeSimilarityAnalyzer,
    SimilarityAlgorithm,
)


class AlgorithmRestorationIntegration:
    """算法还原集成系统"""

    def __init__(self) -> None:
        """初始化集成系统"""
        print("初始化算法还原集成系统...")
        self.decompiler = OptimizedDecompiler()
        self.reverse_engineer = AutoReverseEngineer()
        self.similarity_analyzer = CodeSimilarityAnalyzer()
        self.algorithm_restorer = EnhancedAlgorithmRestorer()

        # 算法知识库（示例）
        self.algorithm_knowledge_base = self._load_algorithm_knowledge_base()
        print("算法还原集成系统初始化完成！")

    def _load_algorithm_knowledge_base(self) -> List[Dict[str, Any]]:
        """加载算法知识库"""
        return [
            {
                "id": "algo_quicksort",
                "name": "快速排序",
                "code": """
void quicksort(int arr[], int low, int high) {
    if (low < high) {
        int pi = partition(arr, low, high);
        quicksort(arr, low, pi - 1);
        quicksort(arr, pi + 1, high);
    }
}""",
                "language": CodeLanguage.C,
                "tags": ["sorting", "divide-conquer", "recursive"],
            },
            {
                "id": "algo_aes_encrypt",
                "name": "AES加密",
                "code": """
void aes_encrypt(uint8_t *plaintext, uint8_t *key, uint8_t *ciphertext) {
    // AES加密实现
    uint8_t state[16];
    memcpy(state, plaintext, 16);

    AddRoundKey(state, key);
    for (int round = 1; round < Nr; round++) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, key + round * 16);
    }
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, key + Nr * 16);

    memcpy(ciphertext, state, 16);
}""",
                "language": CodeLanguage.C,
                "tags": ["encryption", "aes", "cryptography"],
            },
            {
                "id": "algo_crc32",
                "name": "CRC32校验",
                "code": """
uint32_t crc32(const uint8_t *data, size_t length) {
    uint32_t crc = 0xFFFFFFFF;

    for (size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++) {
            crc = (crc >> 1) ^ (0xEDB88320 & -(crc & 1));
        }
    }

    return ~crc;
}""",
                "language": CodeLanguage.C,
                "tags": ["checksum", "crc", "verification"],
            },
        ]

    async def restore_algorithm_complete(self, file_path: str) -> Dict[str, Any]:
        """完整的算法还原流程

        Args:
            file_path: 二进制文件或源代码文件路径

        Returns:
            完整的还原结果
        """
        print(f"\n{'=' * 80}")
        print(f"开始完整算法还原: {file_path}")
        print(f"{'=' * 80}")

        start_time = time.time()
        results = {
            "file_path": file_path,
            "stages": [],
            "total_algorithms_found": 0,
            "restoration_confidence": 0.0,
            "total_time": 0.0,
        }

        try:
            # 阶段1: 优化反编译
            print("\n[阶段1] 执行优化反编译...")
            decompile_result = await self._stage1_optimized_decompile(file_path)
            results["stages"].append(decompile_result)

            # 获取反编译代码
            decompiled_code = self._extract_decompiled_code(decompile_result)

            # 阶段2: AI逆向工程分析
            print("\n[阶段2] 执行AI逆向工程分析...")
            reverse_result = await self._stage2_ai_reverse_engineering(
                decompiled_code, CodeLanguage.C
            )
            results["stages"].append(reverse_result)

            # 阶段3: 相似算法匹配
            print("\n[阶段3] 执行相似算法匹配...")
            similarity_result = await self._stage3_similarity_matching(
                decompiled_code, CodeLanguage.C
            )
            results["stages"].append(similarity_result)

            # 阶段4: 增强算法还原
            print("\n[阶段4] 执行增强算法还原...")
            restoration_result = await self._stage4_enhanced_restoration(decompiled_code, file_path)
            results["stages"].append(restoration_result)

            # 阶段5: 结果整合和分析
            print("\n[阶段5] 整合分析结果...")
            final_result = await self._stage5_integrate_results(
                decompile_result, reverse_result, similarity_result, restoration_result
            )
            results["final_analysis"] = final_result

            # 计算总体指标
            results["total_algorithms_found"] = final_result["total_algorithms"]
            results["restoration_confidence"] = final_result["overall_confidence"]
            results["total_time"] = time.time() - start_time

            # 生成报告
            self._generate_report(results)

            return results

        except Exception as e:
            print(f"\n❌ 算法还原失败: {e}")
            results["error"] = str(e)
            results["total_time"] = time.time() - start_time
            return results

    async def _stage1_optimized_decompile(self, file_path: str) -> Dict[str, Any]:
        """阶段1: 优化反编译"""
        result = {"stage": "optimized_decompile", "status": "processing"}

        try:
            # 检查文件类型
            if file_path.endswith((".c", ".cpp", ".h")):
                # 源代码文件，直接读取
                with open(file_path, encoding="utf-8") as f:
                    code = f.read()
                result["decompiled_code"] = code
                result["functions_count"] = (
                    code.count("def ")
                    + code.count("function ")
                    + code.count("void ")
                    + code.count("int ")
                )
                result["status"] = "success"
                result["type"] = "source_code"
            else:
                # 二进制文件，执行反编译
                decompile_data = self.decompiler.decompile(file_path)
                result["decompiled_code"] = ""
                result["functions"] = {}

                for addr, func_data in decompile_data.get("functions", {}).items():
                    result["functions"][addr] = {
                        "name": func_data.get("name", f"func_{addr}"),
                        "code": func_data.get("decompiled_code", ""),
                        "size": func_data.get("size", 0),
                    }
                    result["decompiled_code"] += f"\n// Function: {func_data.get('name', addr)}\n"
                    result["decompiled_code"] += func_data.get("decompiled_code", "") + "\n"

                result["functions_count"] = len(result["functions"])
                result["optimization_time"] = decompile_data.get("optimization_time", 0)
                result["status"] = "success"
                result["type"] = "binary"

            print(f"✅ 反编译成功: {result['functions_count']}个函数")

        except Exception as e:
            result["status"] = "failed"
            result["error"] = str(e)
            print(f"❌ 反编译失败: {e}")

        return result

    async def _stage2_ai_reverse_engineering(
        self, code: str, language: CodeLanguage
    ) -> Dict[str, Any]:
        """阶段2: AI逆向工程分析"""
        result = {"stage": "ai_reverse_engineering", "status": "processing"}

        try:
            # 执行AI分析
            analysis = await self.reverse_engineer.analyze_code(
                code, language, AnalysisLevel.ADVANCED
            )

            result["algorithms_found"] = []
            result["functions_analyzed"] = []

            # 提取算法信息
            for func in analysis.code_structure.functions:
                func_info = {
                    "name": func.function_name,
                    "type": func.function_type.value,
                    "algorithms": [algo.value for algo in func.algorithms_used],
                    "complexity": func.complexity,
                    "confidence": func.confidence,
                }
                result["functions_analyzed"].append(func_info)

                # 收集所有算法
                for algo in func.algorithms_used:
                    if algo.value not in [a["type"] for a in result["algorithms_found"]]:
                        result["algorithms_found"].append(
                            {
                                "type": algo.value,
                                "function": func.function_name,
                                "confidence": func.confidence,
                            }
                        )

            result["design_patterns"] = analysis.code_structure.design_patterns
            result["architecture_style"] = analysis.code_structure.architecture_style
            result["code_quality_score"] = analysis.code_structure.code_quality_score
            result["high_level_description"] = analysis.high_level_description
            result["functionality_summary"] = analysis.functionality_summary
            result["status"] = "success"

            print(f"✅ AI分析成功: 发现{len(result['algorithms_found'])}种算法")

        except Exception as e:
            result["status"] = "failed"
            result["error"] = str(e)
            print(f"❌ AI分析失败: {e}")

        return result

    async def _stage3_similarity_matching(
        self, code: str, language: CodeLanguage
    ) -> Dict[str, Any]:
        """阶段3: 相似算法匹配"""
        result = {"stage": "similarity_matching", "status": "processing"}

        try:
            result["similar_algorithms"] = []

            # 与知识库中的算法进行相似性比较
            for known_algo in self.algorithm_knowledge_base:
                similarity = await self.similarity_analyzer.analyze_similarity(
                    code,
                    known_algo["code"],
                    language,
                    known_algo["language"],
                    SimilarityAlgorithm.COMBINED,
                )

                if similarity.similarity_score > 0.6:  # 相似度阈值
                    result["similar_algorithms"].append(
                        {
                            "algorithm_id": known_algo["id"],
                            "algorithm_name": known_algo["name"],
                            "similarity_score": similarity.similarity_score,
                            "similarity_type": similarity.similarity_type.value,
                            "clone_type": (
                                similarity.clone_type.value if similarity.clone_type else None
                            ),
                            "tags": known_algo["tags"],
                        }
                    )

            # 按相似度排序
            result["similar_algorithms"].sort(key=lambda x: x["similarity_score"], reverse=True)

            result["status"] = "success"
            print(f"✅ 相似性分析成功: 匹配到{len(result['similar_algorithms'])}个相似算法")

        except Exception as e:
            result["status"] = "failed"
            result["error"] = str(e)
            print(f"❌ 相似性分析失败: {e}")

        return result

    async def _stage4_enhanced_restoration(self, code: str, file_path: str) -> Dict[str, Any]:
        """阶段4: 增强算法还原"""
        result = {"stage": "enhanced_restoration", "status": "processing"}

        try:
            # 执行增强还原
            restoration = await self.algorithm_restorer.restore_algorithm(code, file_path)

            result["custom_algorithms_found"] = [
                algo.value for algo in restoration.algorithm_types if hasattr(algo, "value")
            ]
            result["patterns_found"] = [
                {
                    "id": p.pattern_id,
                    "name": p.name,
                    "type": (
                        p.algorithm_type.value
                        if hasattr(p.algorithm_type, "value")
                        else str(p.algorithm_type)
                    ),
                }
                for p in restoration.patterns_found
            ]
            result["restoration_confidence"] = restoration.confidence
            result["deobfuscation_techniques"] = restoration.deobfuscation_applied
            result["reconstruction_suggestions"] = restoration.reconstruction_suggestions
            result["restored_code"] = restoration.restored_code
            result["performance_metrics"] = restoration.performance_metrics
            result["status"] = "success"

            print(f"✅ 增强还原成功: 发现{len(result['custom_algorithms_found'])}个自定义算法")

        except Exception as e:
            result["status"] = "failed"
            result["error"] = str(e)
            print(f"❌ 增强还原失败: {e}")

        return result

    async def _stage5_integrate_results(self, *stage_results: Any) -> Dict[str, Any]:
        """阶段5: 整合分析结果"""
        integrated = {
            "total_algorithms": 0,
            "algorithm_types": {},
            "overall_confidence": 0.0,
            "key_findings": [],
            "recommendations": [],
        }

        all_algorithms = set()
        confidence_scores = []

        # 整合所有阶段的算法发现
        for result in stage_results:
            if result.get("status") == "success":
                # 从AI分析结果
                if "algorithms_found" in result:
                    for algo in result["algorithms_found"]:
                        all_algorithms.add(algo["type"])
                        integrated["algorithm_types"][algo["type"]] = (
                            integrated["algorithm_types"].get(algo["type"], 0) + 1
                        )
                        confidence_scores.append(algo.get("confidence", 0.5))

                # 从相似性匹配结果
                if "similar_algorithms" in result:
                    for algo in result["similar_algorithms"]:
                        integrated["key_findings"].append(
                            f"代码与'{algo['algorithm_name']}'相似度: {algo['similarity_score']:.2%}"
                        )
                        for tag in algo.get("tags", []):
                            integrated["algorithm_types"][tag] = (
                                integrated["algorithm_types"].get(tag, 0) + 1
                            )

                # 从增强还原结果
                if "custom_algorithms_found" in result:
                    for algo in result["custom_algorithms_found"]:
                        all_algorithms.add(algo)
                        integrated["algorithm_types"][algo] = (
                            integrated["algorithm_types"].get(algo, 0) + 1
                        )
                    confidence_scores.append(result.get("restoration_confidence", 0.5))

                # 收集建议
                if "reconstruction_suggestions" in result:
                    integrated["recommendations"].extend(result["reconstruction_suggestions"])

        # 计算总体指标
        integrated["total_algorithms"] = len(all_algorithms)
        integrated["overall_confidence"] = (
            sum(confidence_scores) / len(confidence_scores) if confidence_scores else 0.0
        )

        # 生成关键发现
        if not integrated["key_findings"]:
            integrated["key_findings"] = [
                f"共发现{integrated['total_algorithms']}种不同算法",
                f"整体还原置信度: {integrated['overall_confidence']:.2%}",
            ]

        # 生成建议
        if not integrated["recommendations"]:
            integrated["recommendations"] = [
                "建议对代码进行详细注释",
                "建议使用标准算法实现替代自定义实现",
            ]

        return integrated

    def _extract_decompiled_code(self, decompile_result: Dict[str, Any]) -> str:
        """提取反编译代码"""
        if "decompiled_code" in decompile_result:
            return decompile_result["decompiled_code"]

        # 从函数中提取
        code_parts = []
        for func_data in decompile_result.get("functions", {}).values():
            if "code" in func_data:
                code_parts.append(func_data["code"])

        return "\n\n".join(code_parts)

    def _generate_report(self, results: Dict[str, Any]) -> None:
        """生成算法还原报告"""
        print(f"\n{'=' * 80}")
        print("算法还原报告")
        print(f"{'=' * 80}")

        print(f"\n文件: {results['file_path']}")
        print(f"总耗时: {results['total_time']:.2f}秒")
        print(f"发现算法总数: {results['total_algorithms_found']}")
        print(f"还原置信度: {results['restoration_confidence']:.2%}")

        if "final_analysis" in results:
            final = results["final_analysis"]

            print("\n算法类型分布:")
            for algo_type, count in final["algorithm_types"].items():
                print(f"  - {algo_type}: {count}次")

            print("\n关键发现:")
            for finding in final["key_findings"]:
                print(f"  - {finding}")

            print("\n改进建议:")
            for i, rec in enumerate(final["recommendations"][:5], 1):
                print(f"  {i}. {rec}")

        # 保存详细报告
        report_file = f"algorithm_restoration_report_{int(time.time())}.json"
        import json

        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        print(f"\n详细报告已保存到: {report_file}")


async def demo_complete_restoration() -> None:
    """演示完整的算法还原流程"""
    print("算法还原能力集成演示")
    print("=" * 80)

    # 创建集成系统
    integration = AlgorithmRestorationIntegration()

    # 测试文件列表
    test_files = [
        # 可以添加实际的测试文件路径
        "test_algorithm.c",  # 示例文件
    ]

    # 创建示例测试文件
    test_code = """
#include <stdio.h>
#include <string.h>

// 混淆的排序算法
void _0x8a3f2b(int* _0x1e4c9d, int _0x5f2a8e) {
    for (int _0x3c7d2a = 0; _0x3c7d2a < _0x5f2a8e - 1; _0x3c7d2a++) {
        for (int _0x9e3b4f = 0; _0x9e3b4f < _0x5f2a8e - _0x3c7d2a - 1; _0x9e3b4f++) {
            if (_0x1e4c9d[_0x9e3b4f] > _0x1e4c9d[_0x9e3b4f + 1]) {
                int _0x7a5d3c = _0x1e4c9d[_0x9e3b4f];
                _0x1e4c9d[_0x9e3b4f] = _0x1e4c9d[_0x9e3b4f + 1];
                _0x1e4c9d[_0x9e3b4f + 1] = _0x7a5d3c;
            }
        }
    }
}

// 自定义加密函数
unsigned char* custom_encrypt(unsigned char* data, int len, unsigned char* key) {
    // 反调试检测
    if (IsDebuggerPresent()) {
        return NULL;
    }

    // 字符串加密
    char* encrypted_strings[] = {
        "\\x48\\x65\\x6c\\x6c\\x6f",  // Hello
        "\\x57\\x6f\\x72\\x6c\\x64"   // World
    };

    // XOR加密
    for (int i = 0; i < len; i++) {
        data[i] ^= key[i % 16];
        data[i] = (data[i] << 3) | (data[i] >> 5);  // 循环移位
    }

    return data;
}

// CRC32校验
unsigned int calculate_crc32(const unsigned char* data, size_t length) {
    unsigned int crc = 0xFFFFFFFF;

    for (size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++) {
            if (crc & 1) {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc = crc >> 1;
            }
        }
    }

    return ~crc;
}

int main() {
    int arr[] = {64, 34, 25, 12, 22, 11, 90};
    int n = sizeof(arr)/sizeof(arr[0]);

    _0x8a3f2b(arr, n);

    unsigned char data[] = "Test data";
    unsigned char key[] = "SecretKey123456";

    custom_encrypt(data, strlen(data), key);

    unsigned int crc = calculate_crc32(data, strlen(data));
    printf("CRC32: %08X\\n", crc);

    return 0;
}
"""

    # 创建测试文件
    with open("test_algorithm.c", "w", encoding="utf-8") as f:
        f.write(test_code)

    # 执行完整的算法还原
    for test_file in test_files:
        if os.path.exists(test_file):
            result = await integration.restore_algorithm_complete(test_file)

            # 显示最终结果
            print(f"\n{'=' * 80}")
            print("算法还原完成!")
            print(f"总共发现 {result['total_algorithms_found']} 种算法")
            print(f"还原置信度: {result['restoration_confidence']:.2%}")
            print(f"总耗时: {result['total_time']:.2f}秒")

    # 清理测试文件
    if os.path.exists("test_algorithm.c"):
        os.remove("test_algorithm.c")

    print("\n演示完成!")


if __name__ == "__main__":
    asyncio.run(demo_complete_restoration())
