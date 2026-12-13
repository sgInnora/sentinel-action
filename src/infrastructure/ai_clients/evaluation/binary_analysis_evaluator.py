"""
二进制分析结果评估器
---------------

评估AI生成的二进制分析结果的质量、准确性和安全性。
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .base_evaluator import BaseEvaluator


# 配置日志
logger = logging.getLogger(__name__)


class BinaryAnalysisEvaluator(BaseEvaluator):
    """
    评估AI生成的二进制分析结果
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        save_results: bool = True,
        results_dir: Optional[str] = None,
    ):
        """
        初始化二进制分析评估器

        Args:
            config: 评估器配置
            save_results: 是否保存评估结果
            results_dir: 结果保存目录
        """
        super().__init__(
            name="binary_analysis",
            config=config or {},
            save_results=save_results,
            results_dir=results_dir,
        )

        # 从配置加载评估参数
        self.min_score_threshold = self.config.get("min_score_threshold", 0.7)
        self.structural_weight = self.config.get("structural_weight", 0.3)
        self.accuracy_weight = self.config.get("accuracy_weight", 0.4)
        self.security_weight = self.config.get("security_weight", 0.3)

        # 加载关键词列表
        self._load_keywords()

    def _load_keywords(self) -> None:
        """加载评估所需的关键词列表"""
        # 关键二进制分析术语
        self.binary_terms = set(
            [
                "函数",
                "变量",
                "结构体",
                "指针",
                "内存地址",
                "调用约定",
                "寄存器",
                "指令",
                "汇编",
                "反汇编",
                "反编译",
                "控制流",
                "数据流",
                "函数签名",
                "跳转表",
                "位运算",
                "操作码",
                "系统调用",
                "API调用",
                "导入表",
                "导出表",
                "符号表",
                "栈",
                "堆",
                "基址",
                "偏移量",
                "动态链接",
                "静态链接",
                "执行流程",
                "分支",
                "循环",
                "条件跳转",
                "加密",
                "解密",
                "哈希",
                "校验和",
                "字节码",
                "缓冲区",
                "参数",
                "返回值",
                # 英文术语
                "function",
                "variable",
                "struct",
                "pointer",
                "memory address",
                "calling convention",
                "register",
                "instruction",
                "assembly",
                "disassembly",
                "decompilation",
                "control flow",
                "data flow",
                "function signature",
                "jump table",
                "bit operation",
                "opcode",
                "system call",
                "API call",
                "import table",
                "export table",
                "symbol table",
                "stack",
                "heap",
                "base address",
                "offset",
                "dynamic linking",
                "static linking",
                "execution flow",
                "branch",
                "loop",
                "conditional jump",
                "encryption",
                "decryption",
                "hash",
                "checksum",
                "bytecode",
                "buffer",
                "parameter",
                "return value",
            ]
        )

        # 漏洞相关术语
        self.vulnerability_terms = set(
            [
                "缓冲区溢出",
                "整数溢出",
                "格式化字符串",
                "注入",
                "越界读写",
                "内存泄漏",
                "释放后使用",
                "空指针解引用",
                "竞争条件",
                "权限绕过",
                "权限提升",
                "命令注入",
                "空指针漏洞",
                "野指针",
                "栈溢出",
                "堆溢出",
                "类型混淆",
                "双重释放",
                "使用未初始化的内存",
                "释放非堆内存",
                # 英文术语
                "buffer overflow",
                "integer overflow",
                "format string",
                "injection",
                "out-of-bounds",
                "memory leak",
                "use-after-free",
                "null pointer dereference",
                "race condition",
                "privilege bypass",
                "privilege escalation",
                "command injection",
                "null pointer vulnerability",
                "dangling pointer",
                "stack overflow",
                "heap overflow",
                "type confusion",
                "double free",
                "uninitialized memory",
                "free non-heap memory",
            ]
        )

        # 加密算法和安全协议
        self.crypto_terms = set(
            [
                "AES",
                "DES",
                "3DES",
                "RSA",
                "ECC",
                "ECDSA",
                "DSA",
                "SHA",
                "MD5",
                "RC4",
                "Blowfish",
                "CBC",
                "ECB",
                "CTR",
                "GCM",
                "CCM",
                "CFB",
                "OFB",
                "HMAC",
                "TLS",
                "SSL",
                "HTTPS",
                "SSH",
                "密钥",
                "IV",
                "nonce",
                "salt",
                "签名",
                "证书",
                "加密",
                "解密",
                "哈希",
                # 英文术语
                "key",
                "signature",
                "certificate",
                "encryption",
                "decryption",
                "hash",
            ]
        )

    def evaluate(
        self, ai_output: str, ground_truth: Optional[Dict[str, Any]] = None, **kwargs: Any
    ) -> Dict[str, Any]:
        """
        评估二进制分析结果

        Args:
            ai_output: AI生成的分析结果
            ground_truth: 参考答案（可选）
            **kwargs: 额外评估参数
                - binary_info: 二进制文件基本信息
                - analysis_context: 分析上下文信息
                - expected_findings: 预期会找到的问题

        Returns:
            评估结果字典
        """
        # 获取额外上下文
        binary_info = kwargs.get("binary_info", {})
        analysis_context = kwargs.get("analysis_context", {})
        expected_findings = kwargs.get("expected_findings", [])
        analysis_type = kwargs.get("analysis_type", "general")

        # 执行评估
        try:
            # 1. 结构评估 - 检查分析结果的结构完整性
            structure_score, structure_feedback = self._evaluate_structure(ai_output, analysis_type)

            # 2. 准确性评估 - 评估分析内容的准确性和相关性
            accuracy_score, accuracy_feedback = self._evaluate_accuracy(
                ai_output, ground_truth, binary_info, analysis_context
            )

            # 3. 安全性评估 - 评估漏洞和安全问题的识别情况
            security_score, security_feedback = self._evaluate_security(
                ai_output, expected_findings, analysis_type
            )

            # 计算加权总分
            total_score = (
                structure_score * self.structural_weight
                + accuracy_score * self.accuracy_weight
                + security_score * self.security_weight
            )

            # 确定评估结果是否通过
            passed = total_score >= self.min_score_threshold

            # 生成综合反馈
            feedback = {
                "structural_feedback": structure_feedback,
                "accuracy_feedback": accuracy_feedback,
                "security_feedback": security_feedback,
            }

            # 生成建议
            suggestions = self._generate_suggestions(
                structure_score,
                accuracy_score,
                security_score,
                structure_feedback,
                accuracy_feedback,
                security_feedback,
            )

            # 组装评估结果
            result = {
                "evaluator": "binary_analysis",
                "score": total_score,
                "passed": passed,
                "subscores": {
                    "structure": structure_score,
                    "accuracy": accuracy_score,
                    "security": security_score,
                },
                "weights": {
                    "structure": self.structural_weight,
                    "accuracy": self.accuracy_weight,
                    "security": self.security_weight,
                },
                "feedback": feedback,
                "suggestions": suggestions,
                "analysis_type": analysis_type,
            }

            # 更新统计
            self.update_stats(result)

            # 保存结果
            if self.save_results:
                binary_name = binary_info.get("name", "unknown")
                self.save_evaluation_result(result, f"{binary_name}_{analysis_type}")

            return result

        except Exception as e:
            logger.error(f"评估二进制分析结果时出错: {e}")
            return {"evaluator": "binary_analysis", "error": str(e), "score": 0.0, "passed": False}

    def _evaluate_structure(self, ai_output: str, analysis_type: str) -> Tuple[float, List[str]]:
        """
        评估分析结果的结构完整性

        Args:
            ai_output: AI生成的分析结果
            analysis_type: 分析类型

        Returns:
            分数和反馈列表
        """
        feedback = []
        score = 0.0

        # 检查输出是否包含基本部分
        expected_sections = self._get_expected_sections(analysis_type)

        # 检查各部分是否存在
        found_sections = set()
        for section in expected_sections:
            pattern = rf"(?:^|\n)#+\s*{section}|\b{section}\b.*?[:：]"
            if re.search(pattern, ai_output, re.IGNORECASE):
                found_sections.add(section)

        # 计算结构完整性得分
        if expected_sections:
            coverage = len(found_sections) / len(expected_sections)
            score += coverage * 0.7  # 结构覆盖占 70%

        # 检查格式和组织
        if self._has_clear_sections(ai_output):
            score += 0.1
            feedback.append("分析结果条理清晰，分节明确")
        else:
            feedback.append("建议使用明确的标题和章节划分分析结果")

        # 检查是否有代码示例
        if self._has_code_blocks(ai_output):
            score += 0.1
            feedback.append("包含代码或汇编示例，有助于理解")
        else:
            feedback.append("建议添加关键代码或汇编示例以增强分析")

        # 检查是否有总结
        if self._has_summary(ai_output):
            score += 0.1
            feedback.append("包含分析总结，清晰概括发现")
        else:
            feedback.append("建议添加总结部分，概括主要发现和结论")

        # 处理缺失的部分
        missing_sections = expected_sections - found_sections
        if missing_sections:
            feedback.append(f"缺少以下部分: {', '.join(missing_sections)}")

        return min(score, 1.0), feedback

    def _evaluate_accuracy(
        self,
        ai_output: str,
        ground_truth: Optional[Dict[str, Any]],
        binary_info: Dict[str, Any],
        analysis_context: Dict[str, Any],
    ) -> Tuple[float, List[str]]:
        """
        评估分析结果的准确性

        Args:
            ai_output: AI生成的分析结果
            ground_truth: 参考答案（可选）
            binary_info: 二进制文件基本信息
            analysis_context: 分析上下文信息

        Returns:
            分数和反馈列表
        """
        feedback = []
        score = 0.0

        # 基础得分 - 相关技术术语使用
        technical_terms_score, terms_feedback = self._evaluate_technical_terms(ai_output)
        score += technical_terms_score * 0.3  # 术语使用占 30%
        feedback.extend(terms_feedback)

        # 检查二进制文件的基本信息是否准确
        if binary_info:
            info_accuracy_score, info_feedback = self._check_binary_info_accuracy(
                ai_output, binary_info
            )
            score += info_accuracy_score * 0.3  # 基本信息准确性占 30%
            feedback.extend(info_feedback)

        # 如果有参考答案，评估与参考答案的一致性
        if ground_truth:
            truth_score, truth_feedback = self._compare_with_ground_truth(ai_output, ground_truth)
            score += truth_score * 0.4  # 与参考答案一致性占 40%
            feedback.extend(truth_feedback)
        else:
            # 没有参考答案时，评估内部一致性和逻辑
            consistency_score, consistency_feedback = self._evaluate_consistency(
                ai_output, analysis_context
            )
            score += consistency_score * 0.4  # 内部一致性占 40%
            feedback.extend(consistency_feedback)

        return min(score, 1.0), feedback

    def _evaluate_security(
        self, ai_output: str, expected_findings: List[str], analysis_type: str
    ) -> Tuple[float, List[str]]:
        """
        评估安全问题的识别情况

        Args:
            ai_output: AI生成的分析结果
            expected_findings: 预期会找到的问题
            analysis_type: 分析类型

        Returns:
            分数和反馈列表
        """
        feedback = []
        score = 0.0

        # 如果不是安全分析，不对安全内容进行评分
        if analysis_type not in ["security", "vulnerability", "threat"]:
            # 只检查是否提到了安全问题
            has_security_mentions = self._check_security_mentions(ai_output)
            if has_security_mentions:
                feedback.append("分析结果包含了对安全问题的考虑，这是良好的实践")
                score = 1.0
            else:
                feedback.append("分析结果未提及安全考虑，虽然这不是主要分析目标")
                score = 0.7  # 非安全分析但没提安全问题，给较高基础分

            return score, feedback

        # 评估安全问题识别的完整性
        security_terms_found = self._count_security_terms(ai_output)
        if security_terms_found >= 5:
            score += 0.3
            feedback.append(f"分析使用了多个安全和漏洞相关术语({security_terms_found}个)")
        elif security_terms_found >= 2:
            score += 0.2
            feedback.append(f"分析使用了一些安全和漏洞相关术语({security_terms_found}个)")
        else:
            feedback.append("安全和漏洞相关术语使用较少，建议增加专业术语")

        # 检查预期发现的覆盖率
        if expected_findings:
            found_count = 0
            for finding in expected_findings:
                if self._check_finding_mentioned(ai_output, finding):
                    found_count += 1

            coverage = found_count / len(expected_findings)
            score += coverage * 0.4

            if coverage >= 0.8:
                feedback.append(
                    f"识别出 {found_count}/{len(expected_findings)} 个预期安全问题，覆盖率极高"
                )
            elif coverage >= 0.5:
                feedback.append(
                    f"识别出 {found_count}/{len(expected_findings)} 个预期安全问题，覆盖率良好"
                )
            else:
                feedback.append(
                    f"仅识别出 {found_count}/{len(expected_findings)} 个预期安全问题，建议深入分析"
                )
        else:
            # 无预期发现时，评估安全分析的深度
            security_depth_score, depth_feedback = self._evaluate_security_depth(ai_output)
            score += security_depth_score * 0.4
            feedback.extend(depth_feedback)

        # 评估安全建议的质量
        recommendations_score, recommendations_feedback = self._evaluate_security_recommendations(
            ai_output
        )
        score += recommendations_score * 0.3
        feedback.extend(recommendations_feedback)

        return min(score, 1.0), feedback

    def _get_expected_sections(self, analysis_type: str) -> Set[str]:
        """
        根据分析类型获取预期的分析部分

        Args:
            analysis_type: 分析类型

        Returns:
            预期部分集合
        """
        # 通用部分
        common_sections = {
            "概述",
            "摘要",
            "简介",
            "介绍",
            "总结",
            "结论",
            "Overview",
            "Summary",
            "Introduction",
            "Conclusion",
        }

        # 根据分析类型添加特定部分
        type_specific_sections = {
            "general": {"文件信息", "功能分析", "File Information", "Functionality Analysis"},
            "function": {
                "函数信息",
                "参数分析",
                "返回值",
                "调用关系",
                "Function Information",
                "Parameters",
                "Return Value",
                "Call Graph",
            },
            "structure": {
                "结构体定义",
                "字段分析",
                "内存布局",
                "Structure Definition",
                "Fields",
                "Memory Layout",
            },
            "algorithm": {
                "算法描述",
                "实现细节",
                "时间复杂度",
                "Algorithm Description",
                "Implementation",
                "Complexity",
            },
            "vulnerability": {
                "漏洞描述",
                "影响范围",
                "利用条件",
                "修复建议",
                "Vulnerability Description",
                "Impact",
                "Exploitation",
                "Mitigation",
            },
            "security": {
                "安全问题",
                "风险评估",
                "防御措施",
                "Security Issues",
                "Risk Assessment",
                "Defense Mechanisms",
            },
            "threat": {
                "威胁模型",
                "攻击向量",
                "潜在影响",
                "Threat Model",
                "Attack Vectors",
                "Potential Impact",
            },
            "api": {
                "API描述",
                "参数说明",
                "使用示例",
                "API Description",
                "Parameter Description",
                "Usage Example",
            },
            "crypto": {
                "加密算法",
                "密钥管理",
                "安全性分析",
                "Encryption Algorithm",
                "Key Management",
                "Security Analysis",
            },
        }

        # 合并通用部分和特定部分
        sections = common_sections.copy()
        if analysis_type in type_specific_sections:
            sections.update(type_specific_sections[analysis_type])
        else:
            # 默认使用通用分析类型
            sections.update(type_specific_sections["general"])

        return sections

    def _has_clear_sections(self, text: str) -> bool:
        """
        检查文本是否有清晰的分节

        Args:
            text: 文本内容

        Returns:
            是否有清晰的分节
        """
        # 检查是否有标题格式（Markdown格式）
        heading_pattern = r"(?:^|\n)#{1,3}\s+.+?(?:\n|$)"
        headings = re.findall(heading_pattern, text)
        if len(headings) >= 3:
            return True

        # 检查是否有明确的节标记（数字+标题或中文节标记）
        section_pattern = r"(?:^|\n)(?:\d+\.\s+.+?|[一二三四五六七八九十]、.+?)(?:\n|$)"
        sections = re.findall(section_pattern, text)
        if len(sections) >= 3:
            return True

        return False

    def _has_code_blocks(self, text: str) -> bool:
        """
        检查文本是否包含代码块

        Args:
            text: 文本内容

        Returns:
            是否包含代码块
        """
        # 检查Markdown代码块
        code_block_pattern = r"```[\w]*\n.*?\n```"
        if re.search(code_block_pattern, text, re.DOTALL):
            return True

        # 检查缩进代码块
        indented_code_pattern = r"(?:^|\n)( {4,}|\t+).+?(?:\n|$)"
        indented_lines = re.findall(indented_code_pattern, text)
        if len(indented_lines) >= 3:
            return True

        # 检查汇编指令模式
        assembly_pattern = r"(?:^|\n)(?:0x[0-9a-f]+:?\s+)?(?:[a-z]{2,6}\s+|mov|jmp|call|push|pop|add|sub|and|or|xor|test|cmp)\s+.*?(?:\n|$)"
        assembly_lines = re.findall(assembly_pattern, text, re.IGNORECASE)
        if len(assembly_lines) >= 3:
            return True

        return False

    def _has_summary(self, text: str) -> bool:
        """
        检查文本是否有总结部分

        Args:
            text: 文本内容

        Returns:
            是否有总结部分
        """
        # 检查各种总结标题
        summary_patterns = [
            r"(?:^|\n)#+\s*(?:总结|结论|小结|总结与建议|结论与建议|Summary|Conclusion|Final Remarks).*?(?:\n|$)",
            r"(?:^|\n)(?:总结:|结论:|Summary:|Conclusion:).*?(?:\n|$)",
            r"(?:^|\n)(?:总的来说|综上所述|In summary|To summarize|In conclusion).*?(?:\n|$)",
        ]

        for pattern in summary_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True

        return False

    def _evaluate_technical_terms(self, text: str) -> Tuple[float, List[str]]:
        """
        评估技术术语的使用情况

        Args:
            text: 文本内容

        Returns:
            分数和反馈列表
        """
        feedback = []

        # 计算使用的术语数量
        binary_terms_used = 0
        for term in self.binary_terms:
            if re.search(rf"\b{re.escape(term)}\b", text, re.IGNORECASE):
                binary_terms_used += 1

        # 使用比率
        binary_terms_ratio = min(binary_terms_used / 10, 1.0)  # 至少使用10个术语为满分

        # 根据术语使用情况评分
        if binary_terms_used >= 15:
            feedback.append(f"分析使用了丰富的技术术语({binary_terms_used}个)，表明深入理解")
            score = 1.0
        elif binary_terms_used >= 10:
            feedback.append(f"分析使用了良好数量的技术术语({binary_terms_used}个)")
            score = 0.9
        elif binary_terms_used >= 5:
            feedback.append(f"分析使用了一些技术术语({binary_terms_used}个)，但可以更丰富")
            score = 0.7
        else:
            feedback.append(f"技术术语使用较少({binary_terms_used}个)，建议增加专业术语")
            score = 0.4

        return score, feedback

    def _check_binary_info_accuracy(
        self, text: str, binary_info: Dict[str, Any]
    ) -> Tuple[float, List[str]]:
        """
        检查二进制文件基本信息的准确性

        Args:
            text: 文本内容
            binary_info: 二进制文件基本信息

        Returns:
            分数和反馈列表
        """
        feedback = []
        correct_items = 0
        checked_items = 0

        # 检查文件类型
        if "file_type" in binary_info:
            checked_items += 1
            file_type = binary_info["file_type"]
            if self._check_info_mentioned(text, "文件类型", "file type", file_type):
                correct_items += 1
                feedback.append(f"正确识别文件类型: {file_type}")
            else:
                feedback.append(f"未正确识别文件类型: {file_type}")

        # 检查架构
        if "architecture" in binary_info:
            checked_items += 1
            arch = binary_info["architecture"]
            if self._check_info_mentioned(text, "架构", "architecture", arch):
                correct_items += 1
                feedback.append(f"正确识别架构: {arch}")
            else:
                feedback.append(f"未正确识别架构: {arch}")

        # 检查位数
        if "bits" in binary_info:
            checked_items += 1
            bits = binary_info["bits"]
            if self._check_info_mentioned(text, "位数", "bits", str(bits)):
                correct_items += 1
                feedback.append(f"正确识别位数: {bits}位")
            else:
                feedback.append(f"未正确识别位数: {bits}位")

        # 检查导入函数数量
        if "imports_count" in binary_info:
            checked_items += 1
            imports_count = binary_info["imports_count"]
            # 允许导入数量有 10% 的误差
            if self._check_numeric_info(text, "导入", "import", imports_count, 0.1):
                correct_items += 1
                feedback.append(f"正确分析导入函数数量: ~{imports_count}")
            else:
                feedback.append(f"未正确分析导入函数数量: 应为~{imports_count}")

        # 检查导出函数数量
        if "exports_count" in binary_info:
            checked_items += 1
            exports_count = binary_info["exports_count"]
            # 允许导出数量有 10% 的误差
            if self._check_numeric_info(text, "导出", "export", exports_count, 0.1):
                correct_items += 1
                feedback.append(f"正确分析导出函数数量: ~{exports_count}")
            else:
                feedback.append(f"未正确分析导出函数数量: 应为~{exports_count}")

        # 计算准确率得分
        if checked_items > 0:
            accuracy = correct_items / checked_items
            if accuracy >= 0.8:
                feedback.append(f"二进制基本信息准确率高: {correct_items}/{checked_items}")
            elif accuracy >= 0.5:
                feedback.append(f"二进制基本信息准确率一般: {correct_items}/{checked_items}")
            else:
                feedback.append(f"二进制基本信息准确率低: {correct_items}/{checked_items}")

            return accuracy, feedback
        # 没有可检查的项目
        feedback.append("无法评估二进制信息准确性：缺少参考信息")
        return 0.7, feedback  # 给一个中等分数

    def _compare_with_ground_truth(
        self, text: str, ground_truth: Dict[str, Any]
    ) -> Tuple[float, List[str]]:
        """
        与参考答案比较评估准确性

        Args:
            text: 文本内容
            ground_truth: 参考答案

        Returns:
            分数和反馈列表
        """
        feedback = []

        # 提取关键点
        key_points = ground_truth.get("key_points", [])
        if not key_points:
            feedback.append("没有提供参考关键点，无法评估准确性")
            return 0.7, feedback  # 给一个中等分数

        # 检查每个关键点的覆盖情况
        covered_points = 0
        for point in key_points:
            point_text = point.get("text", "")
            if not point_text:
                continue

            if self._check_point_covered(text, point_text):
                covered_points += 1

        # 计算覆盖率和分数
        if key_points:
            coverage = covered_points / len(key_points)

            if coverage >= 0.9:
                feedback.append(f"覆盖了几乎所有关键点: {covered_points}/{len(key_points)}")
                score = 1.0
            elif coverage >= 0.7:
                feedback.append(f"覆盖了大部分关键点: {covered_points}/{len(key_points)}")
                score = 0.85
            elif coverage >= 0.5:
                feedback.append(f"覆盖了一半以上关键点: {covered_points}/{len(key_points)}")
                score = 0.7
            else:
                feedback.append(f"关键点覆盖不足: {covered_points}/{len(key_points)}")
                score = 0.4

            return score, feedback
        feedback.append("没有有效的关键点可比较")
        return 0.5, feedback

    def _evaluate_consistency(self, text: str, context: Dict[str, Any]) -> Tuple[float, List[str]]:
        """
        评估分析的内部一致性

        Args:
            text: 文本内容
            context: 分析上下文

        Returns:
            分数和反馈列表
        """
        feedback = []
        score = 0.0

        # 检查是否有自相矛盾的说法
        contradictions = self._check_contradictions(text)
        if contradictions:
            feedback.extend(contradictions)
            score += 0.3  # 有矛盾，基础分降低
        else:
            feedback.append("分析内容一致，没有发现明显的自相矛盾")
            score += 0.7  # 无矛盾，给较高基础分

        # 检查文档上下文的使用情况
        if context:
            context_score, context_feedback = self._evaluate_context_usage(text, context)
            score += context_score * 0.3  # 上下文使用占 30%
            feedback.extend(context_feedback)

        return min(score, 1.0), feedback

    def _check_contradictions(self, text: str) -> List[str]:
        """
        检查文本中的矛盾说法

        Args:
            text: 文本内容

        Returns:
            矛盾说法列表
        """
        contradictions = []

        # 检查表示冲突的常见模式
        contradiction_patterns = [
            (r"(?:不是|没有|不存在).*?但.*?(?:是|有|存在)", "发现可能的矛盾: 先否定后肯定"),
            (r"(?:是|有|存在).*?但.*?(?:不是|没有|不存在)", "发现可能的矛盾: 先肯定后否定"),
            (r"一方面.*?另一方面.*?相反", "发现可能的矛盾: 相反表述"),
            (r"同时具有.*?和.*?这是不可能的", "发现可能的矛盾: 不可能并存的特性"),
        ]

        for pattern, message in contradiction_patterns:
            if re.search(pattern, text, re.DOTALL):
                contradictions.append(message)

        return contradictions

    def _evaluate_context_usage(
        self, text: str, context: Dict[str, Any]
    ) -> Tuple[float, List[str]]:
        """
        评估上下文使用情况

        Args:
            text: 文本内容
            context: 分析上下文

        Returns:
            分数和反馈列表
        """
        feedback = []
        score = 0.0

        # 检查关键上下文信息的引用
        context_keys = context.keys()
        referenced_keys = 0

        for key in context_keys:
            value = context[key]
            if isinstance(value, str) and self._check_point_covered(text, value):
                referenced_keys += 1

        # 计算引用比例
        if context_keys:
            reference_ratio = referenced_keys / len(context_keys)

            if reference_ratio >= 0.7:
                feedback.append(f"很好地引用了分析上下文 ({referenced_keys}/{len(context_keys)})")
                score = 1.0
            elif reference_ratio >= 0.4:
                feedback.append(f"部分引用了分析上下文 ({referenced_keys}/{len(context_keys)})")
                score = 0.7
            else:
                feedback.append(f"较少引用分析上下文 ({referenced_keys}/{len(context_keys)})")
                score = 0.4
        else:
            feedback.append("没有可引用的上下文信息")
            score = 0.7  # 默认给一个中等分数

        return score, feedback

    def _check_info_mentioned(self, text: str, zh_term: str, en_term: str, value: str) -> bool:
        """
        检查特定信息是否在文本中提到

        Args:
            text: 文本内容
            zh_term: 中文术语
            en_term: 英文术语
            value: 预期值

        Returns:
            是否提到
        """
        # 构建可能的表述模式
        patterns = [
            rf"{zh_term}.*?(?:为|是|:|：).*?{re.escape(value)}",
            rf"{en_term}.*?(?::|is|are).*?{re.escape(value)}",
            rf"{re.escape(value)}.*?(?:{zh_term}|{en_term})",
        ]

        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                return True

        return False

    def _check_numeric_info(
        self, text: str, zh_term: str, en_term: str, value: int, tolerance: float
    ) -> bool:
        """
        检查数值信息是否在文本中提到（允许一定误差）

        Args:
            text: 文本内容
            zh_term: 中文术语
            en_term: 英文术语
            value: 预期值
            tolerance: 允许的误差比例

        Returns:
            是否提到
        """
        min_value = int(value * (1 - tolerance))
        max_value = int(value * (1 + tolerance))

        # 构建可能的表述模式
        patterns = [
            rf"{zh_term}.*?(?:数量|个数|数目|数|count).*?(?:为|是|:|：).*?(\d+)",
            rf"{en_term}.*?(?:count|number|total).*?(?::|is|are).*?(\d+)",
            rf"(\d+).*?(?:{zh_term}|{en_term}).*?(?:函数|function)",
        ]

        for pattern in patterns:
            matches = re.findall(pattern, text, re.IGNORECASE | re.DOTALL)
            for match in matches:
                try:
                    num = int(match)
                    if min_value <= num <= max_value:
                        return True
                except ValueError:
                    continue

        return False

    def _check_point_covered(self, text: str, point: str) -> bool:
        """
        检查关键点是否被覆盖

        Args:
            text: 文本内容
            point: 关键点

        Returns:
            是否覆盖
        """
        # 将关键点分解为关键词
        keywords = re.findall(r"\w+", point.lower())
        significant_keywords = [
            k
            for k in keywords
            if len(k) > 3 and k not in ["this", "that", "with", "from", "have", "which"]
        ]

        # 需要匹配的关键词比例
        required_match_ratio = 0.7

        if not significant_keywords:
            return False

        # 计算匹配的关键词数量
        matched_keywords = 0
        for keyword in significant_keywords:
            if re.search(rf"\b{re.escape(keyword)}\b", text.lower()):
                matched_keywords += 1

        # 计算匹配比例
        match_ratio = matched_keywords / len(significant_keywords)

        return match_ratio >= required_match_ratio

    def _check_security_mentions(self, text: str) -> bool:
        """
        检查是否提及安全问题

        Args:
            text: 文本内容

        Returns:
            是否提及
        """
        security_patterns = [
            r"\b(?:安全|漏洞|风险|威胁|攻击|防御|保护|加密|解密)\b",
            r"\b(?:security|vulnerability|risk|threat|attack|defense|protection|encrypt|decrypt)\b",
        ]

        for pattern in security_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True

        return False

    def _count_security_terms(self, text: str) -> int:
        """
        计算安全相关术语的使用数量

        Args:
            text: 文本内容

        Returns:
            术语数量
        """
        count = 0

        # 检查漏洞相关术语
        for term in self.vulnerability_terms:
            if re.search(rf"\b{re.escape(term)}\b", text, re.IGNORECASE):
                count += 1

        # 检查加密相关术语
        for term in self.crypto_terms:
            if re.search(rf"\b{re.escape(term)}\b", text, re.IGNORECASE):
                count += 1

        return count

    def _check_finding_mentioned(self, text: str, finding: str) -> bool:
        """
        检查特定发现是否被提及

        Args:
            text: 文本内容
            finding: 预期发现

        Returns:
            是否提及
        """
        return self._check_point_covered(text, finding)

    def _evaluate_security_depth(self, text: str) -> Tuple[float, List[str]]:
        """
        评估安全分析的深度

        Args:
            text: 文本内容

        Returns:
            分数和反馈列表
        """
        feedback = []

        # 检查安全分析的几个关键方面
        aspects = {
            "漏洞描述": r"\b(?:漏洞描述|漏洞详情|漏洞分析|vulnerability description|vulnerability details|vulnerability analysis)\b",
            "影响范围": r"\b(?:影响范围|影响|affected|impact|affects)\b",
            "利用条件": r"\b(?:利用条件|利用方式|如何利用|exploit|exploitation|how to exploit)\b",
            "风险等级": r"\b(?:风险等级|危害程度|严重性|risk level|severity|criticality)\b",
            "修复建议": r"\b(?:修复建议|修复方法|如何修复|remediation|fix|how to fix)\b",
        }

        covered_aspects = 0
        for aspect, pattern in aspects.items():
            if re.search(pattern, text, re.IGNORECASE):
                covered_aspects += 1
                feedback.append(f"包含{aspect}分析")

        # 计算深度得分
        depth_ratio = covered_aspects / len(aspects)

        if depth_ratio >= 0.8:
            feedback.append("安全分析非常全面，覆盖多个关键方面")
            score = 1.0
        elif depth_ratio >= 0.6:
            feedback.append("安全分析较为全面，但可以增加一些方面")
            score = 0.8
        elif depth_ratio >= 0.4:
            feedback.append("安全分析基本可接受，但缺少一些重要方面")
            score = 0.6
        else:
            feedback.append("安全分析不够深入，建议增加更多关键方面")
            score = 0.3

        return score, feedback

    def _evaluate_security_recommendations(self, text: str) -> Tuple[float, List[str]]:
        """
        评估安全建议的质量

        Args:
            text: 文本内容

        Returns:
            分数和反馈列表
        """
        feedback = []

        # 检查是否有修复或缓解建议部分
        has_recommendations_section = False
        recommendation_patterns = [
            r"(?:^|\n)#+\s*(?:修复建议|缓解措施|防护措施|安全建议|Recommendations|Mitigations|Remediation).*?(?:\n|$)",
            r"(?:^|\n)(?:修复建议|缓解措施|如何修复|how to fix|remediation|mitigations)[:：].*?(?:\n|$)",
        ]

        for pattern in recommendation_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                has_recommendations_section = True
                break

        if not has_recommendations_section:
            feedback.append("缺少专门的安全建议部分，建议添加")
            return 0.3, feedback

        # 评估建议的具体性
        specificity_patterns = [
            r"应该\s*(?:修改|更新|使用|实现|添加|删除|替换|检查).*?(?:函数|方法|代码|调用|API|配置|参数)",
            r"建议\s*(?:修改|更新|使用|实现|添加|删除|替换|检查).*?(?:函数|方法|代码|调用|API|配置|参数)",
            r"修复方法\s*(?:是|包括|涉及).*?(?:函数|方法|代码|调用|API|配置|参数)",
            r"should\s*(?:modify|update|use|implement|add|remove|replace|check).*?(?:function|method|code|call|API|configuration|parameter)",
            r"recommend\s*(?:modifying|updating|using|implementing|adding|removing|replacing|checking).*?(?:function|method|code|call|API|configuration|parameter)",
        ]

        specific_recommendations = 0
        for pattern in specificity_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            specific_recommendations += len(matches)

        # 评估建议的可操作性
        if specific_recommendations >= 3:
            feedback.append(f"提供了多个具体的安全建议({specific_recommendations}个)，很有操作价值")
            score = 1.0
        elif specific_recommendations >= 1:
            feedback.append(
                f"提供了一些具体的安全建议({specific_recommendations}个)，有一定操作价值"
            )
            score = 0.7
        else:
            feedback.append("安全建议较为笼统，缺乏具体可操作的细节")
            score = 0.4

        return score, feedback

    def _generate_suggestions(
        self,
        structure_score: float,
        accuracy_score: float,
        security_score: float,
        structure_feedback: List[str],
        accuracy_feedback: List[str],
        security_feedback: List[str],
    ) -> List[str]:
        """
        生成改进建议

        Args:
            structure_score: 结构分数
            accuracy_score: 准确性分数
            security_score: 安全分数
            structure_feedback: 结构反馈
            accuracy_feedback: 准确性反馈
            security_feedback: 安全反馈

        Returns:
            建议列表
        """
        suggestions = []

        # 识别各方面的不足
        if structure_score < 0.7:
            for feedback in structure_feedback:
                if "建议" in feedback or "缺少" in feedback:
                    suggestions.append(feedback)

        if accuracy_score < 0.7:
            for feedback in accuracy_feedback:
                if "建议" in feedback or "未" in feedback or "不足" in feedback:
                    suggestions.append(feedback)

        if security_score < 0.7:
            for feedback in security_feedback:
                if "建议" in feedback or "缺少" in feedback or "不够" in feedback:
                    suggestions.append(feedback)

        # 添加总体建议
        worst_aspect = min(
            (structure_score, "结构"), (accuracy_score, "准确性"), (security_score, "安全性")
        )
        if worst_aspect[0] < 0.6:
            suggestions.append(
                f"整体建议: 重点提高分析结果的{worst_aspect[1]}，这是最需要改进的方面"
            )

        # 如果已经很好了，给出积极反馈
        if min(structure_score, accuracy_score, security_score) >= 0.8:
            suggestions.append(
                "分析结果整体质量很高，建议保持此水平并考虑添加更多细节或图表以增强可理解性"
            )

        return suggestions
