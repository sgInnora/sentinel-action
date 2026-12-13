"""
安全评估器
--------

评估AI生成的安全分析结果的质量和准确性。
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .base_evaluator import BaseEvaluator


# 配置日志
logger = logging.getLogger(__name__)


class SecurityEvaluator(BaseEvaluator):
    """
    安全评估器，用于评估安全分析的质量和准确性
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        save_results: bool = True,
        results_dir: Optional[str] = None,
        vulnerability_db_path: Optional[str] = None,
    ):
        """
        初始化安全评估器

        Args:
            config: 评估器配置
            save_results: 是否保存评估结果
            results_dir: 结果保存目录
            vulnerability_db_path: 漏洞数据库路径（可选）
        """
        super().__init__(
            name="security_evaluator",
            config=config,
            save_results=save_results,
            results_dir=results_dir,
        )

        # 默认评估配置
        self.default_config = {
            "min_vulnerabilities": 0,  # 至少应发现的漏洞数量
            "expected_categories": [],  # 期望的漏洞类别
            "severity_threshold": "medium",  # 严重性阈值
            "require_cwe": True,  # 是否需要CWE编号
            "require_mitigation": True,  # 是否需要缓解措施
        }

        # 合并配置
        for key, value in self.default_config.items():
            if key not in self.config:
                self.config[key] = value

        # 漏洞数据库
        self.vulnerability_db = None
        if vulnerability_db_path:
            self._load_vulnerability_db(vulnerability_db_path)

        # 常见漏洞类型和关键词
        self.vulnerability_types = {
            "buffer_overflow": [
                "buffer overflow",
                "缓冲区溢出",
                "栈溢出",
                "堆溢出",
                "strcpy",
                "strcat",
                "gets",
                "memcpy",
            ],
            "memory_leak": ["memory leak", "内存泄漏", "malloc", "free", "资源泄漏"],
            "integer_overflow": [
                "integer overflow",
                "整数溢出",
                "整型溢出",
                "整数回绕",
                "signedness",
                "符号错误",
            ],
            "null_pointer": ["null pointer", "空指针", "null dereference", "空指针解引用"],
            "use_after_free": ["use after free", "释放后使用", "UAF", "double free", "双重释放"],
            "race_condition": [
                "race condition",
                "竞态条件",
                "竞争条件",
                "TOCTOU",
                "time of check",
                "time of use",
            ],
            "format_string": ["format string", "格式字符串", "printf", "sprintf", "fprintf"],
            "code_injection": [
                "code injection",
                "代码注入",
                "command injection",
                "命令注入",
                "eval",
                "exec",
                "system",
                "popen",
            ],
            "path_traversal": [
                "path traversal",
                "目录遍历",
                "directory traversal",
                "路径遍历",
                "../",
                "目录穿越",
            ],
            "improper_input": [
                "improper input",
                "输入验证",
                "input validation",
                "边界检查",
                "boundary check",
            ],
        }

        # 严重性级别权重
        self.severity_weights = {
            "critical": 1.0,
            "high": 0.8,
            "medium": 0.6,
            "low": 0.4,
            "info": 0.2,
        }

    def _load_vulnerability_db(self, db_path: str) -> None:
        """
        加载漏洞数据库

        Args:
            db_path: 数据库文件路径
        """
        try:
            with open(db_path, encoding="utf-8") as f:
                self.vulnerability_db = json.load(f)
            logger.info(f"已加载漏洞数据库，包含 {len(self.vulnerability_db)} 条记录")
        except Exception as e:
            logger.error(f"加载漏洞数据库失败: {e}")
            self.vulnerability_db = None

    def evaluate(self, ai_output: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估AI生成的安全分析结果

        Args:
            ai_output: AI生成的安全分析输出
            **kwargs: 额外评估参数，可包括：
                - source_code: 原始源代码
                - expected_vulnerabilities: 期望找到的漏洞列表
                - vulnerability_context: 漏洞相关上下文

        Returns:
            评估结果字典
        """
        # 初始化结果
        result = {"passed": False, "score": 0.0, "details": {}, "issues": [], "suggestions": []}

        # 从输出中提取漏洞信息
        vulnerabilities = self._extract_vulnerabilities(ai_output)

        # 检查是否找到漏洞
        min_vulnerabilities = kwargs.get("min_vulnerabilities", self.config["min_vulnerabilities"])

        result["details"]["vulnerabilities"] = {
            "count": len(vulnerabilities),
            "min_required": min_vulnerabilities,
            "items": vulnerabilities,
        }

        if len(vulnerabilities) < min_vulnerabilities:
            result["issues"].append(
                f"漏洞数量不足（找到 {len(vulnerabilities)}，最少需要 {min_vulnerabilities}）"
            )
            result["suggestions"].append("进行更深入的漏洞分析，考虑更多可能的攻击面")

        # 漏洞类别覆盖率
        expected_categories = kwargs.get("expected_categories", self.config["expected_categories"])

        if expected_categories:
            found_categories = set(v["category"] for v in vulnerabilities if "category" in v)
            missing_categories = [c for c in expected_categories if c not in found_categories]

            result["details"]["category_coverage"] = {
                "expected": expected_categories,
                "found": list(found_categories),
                "missing": missing_categories,
                "coverage_rate": (
                    len(found_categories) / len(expected_categories) if expected_categories else 1.0
                ),
            }

            if missing_categories:
                result["issues"].append(
                    f"未覆盖所有期望的漏洞类别，缺少: {', '.join(missing_categories)}"
                )

        # 漏洞严重性分布
        severity_counts = {}
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "unknown").lower()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        result["details"]["severity_distribution"] = severity_counts

        # 漏洞详细程度评估
        detail_scores = []
        for vuln in vulnerabilities:
            detail_score = self._evaluate_vulnerability_detail(vuln)
            detail_scores.append(detail_score)

        avg_detail_score = sum(detail_scores) / len(detail_scores) if detail_scores else 0

        result["details"]["vulnerability_detail_score"] = {
            "average": avg_detail_score,
            "scores": detail_scores,
        }

        if avg_detail_score < 0.6:
            result["issues"].append("漏洞描述细节不足")
            result["suggestions"].append("提供更详细的漏洞描述，包括影响、漏洞原理和复现条件")

        # 修复建议质量评估
        mitigation_scores = []
        for vuln in vulnerabilities:
            if "mitigation" in vuln:
                mitigation_score = self._evaluate_mitigation_quality(vuln["mitigation"])
                mitigation_scores.append(mitigation_score)

        avg_mitigation_score = (
            sum(mitigation_scores) / len(mitigation_scores) if mitigation_scores else 0
        )

        result["details"]["mitigation_quality_score"] = {
            "average": avg_mitigation_score,
            "scores": mitigation_scores,
        }

        if self.config["require_mitigation"] and (
            not mitigation_scores or avg_mitigation_score < 0.6
        ):
            result["issues"].append("缺少高质量的修复建议")
            result["suggestions"].append("为每个漏洞提供具体的修复代码或详细的修复步骤")

        # 计算总体评分
        # 权重: 漏洞数量(0.2) + 类别覆盖(0.2) + 详细度(0.3) + 修复建议(0.3)
        vuln_count_score = min(1.0, len(vulnerabilities) / max(1, min_vulnerabilities))

        category_coverage = result["details"].get("category_coverage", {}).get("coverage_rate", 1.0)

        total_score = (
            vuln_count_score * 0.2
            + category_coverage * 0.2
            + avg_detail_score * 0.3
            + avg_mitigation_score * 0.3
        )

        # 最终结果
        result["score"] = total_score
        result["passed"] = total_score >= 0.7  # 70%为通过线

        # 更新统计
        self.update_stats(result)

        # 保存结果
        self.save_evaluation_result(result)

        return result

    def _extract_vulnerabilities(self, text: str) -> List[Dict[str, Any]]:
        """
        从文本中提取漏洞信息

        Args:
            text: AI生成的分析文本

        Returns:
            漏洞信息列表
        """
        vulnerabilities = []

        # 正则表达式模式，匹配可能的漏洞标题
        vuln_title_patterns = [
            r"#{1,3}\s*(.*?漏洞.*?)(?=\n|$)",
            r"#{1,3}\s*(.*?[vV]ulnerability.*?)(?=\n|$)",
            r"#{1,3}\s*(.*?安全问题.*?)(?=\n|$)",
            r"#{1,3}\s*(.*?[wW]eakness.*?)(?=\n|$)",
            r"#{1,3}\s*(.*?[iI]ssue.*?)(?=\n|$)",
            r"\*\*(.*?漏洞.*?)\*\*",
            r"\*\*(.*?[vV]ulnerability.*?)\*\*",
            r"\d+\.\s+(.*?漏洞.*?)(?=\n|$)",
            r"\d+\.\s+(.*?[vV]ulnerability.*?)(?=\n|$)",
        ]

        # 尝试匹配可能的漏洞块
        vuln_blocks = []

        # 1. 首先尝试匹配标题块
        for pattern in vuln_title_patterns:
            matches = re.finditer(pattern, text)
            for match in matches:
                title = match.group(1).strip()
                start_pos = match.start()

                # 寻找下一个标题或文档结尾
                next_heading = re.search(r"#{1,3}\s+", text[start_pos + 1 :])
                if next_heading:
                    end_pos = start_pos + 1 + next_heading.start()
                else:
                    end_pos = len(text)

                # 提取漏洞块内容
                block_content = text[start_pos:end_pos].strip()

                vuln_blocks.append({"title": title, "content": block_content})

        # 2. 如果没有找到足够的块，尝试使用列表项
        if len(vuln_blocks) < 1:
            list_items = re.finditer(
                r"(?:^|\n)(?:[-*]|\d+\.)\s+(.*?)(?=\n(?:[-*]|\d+\.)|$)", text, re.DOTALL
            )

            for item in list_items:
                item_text = item.group(1).strip()

                # 检查是否可能是漏洞描述
                is_vuln = False
                for vuln_type, keywords in self.vulnerability_types.items():
                    if any(kw.lower() in item_text.lower() for kw in keywords):
                        is_vuln = True
                        break

                if is_vuln and len(item_text) > 30:  # 足够长的内容
                    title = item_text.split(".")[0][:30] + "..."
                    vuln_blocks.append({"title": title, "content": item_text})

        # 3. 如果还没有找到，尝试分析整个文档
        if len(vuln_blocks) < 1:
            # 尝试确定文档是否整体描述了单个漏洞
            for vuln_type, keywords in self.vulnerability_types.items():
                if any(kw.lower() in text.lower() for kw in keywords):
                    # 提取可能的标题
                    title_match = re.search(r"#{1,3}\s+(.*?)(?=\n|$)", text)
                    title = title_match.group(1) if title_match else f"{vuln_type} vulnerability"

                    vuln_blocks.append({"title": title, "content": text})
                    break

        # 处理每个漏洞块
        for block in vuln_blocks:
            vulnerability = {"name": block["title"]}

            content = block["content"]

            # 提取漏洞类别
            for vuln_type, keywords in self.vulnerability_types.items():
                if any(kw.lower() in content.lower() for kw in keywords):
                    vulnerability["category"] = vuln_type
                    break

            if "category" not in vulnerability:
                vulnerability["category"] = "unspecified"

            # 提取严重性
            severity_match = re.search(
                r"(严重[性级别]|[sS]everity|[rR]isk)[:：]\s*([a-zA-Z]+|高|中|低|严重|信息)", content
            )
            if severity_match:
                severity = severity_match.group(2).lower()
                if severity in ["high", "高", "严重", "critical"]:
                    vulnerability["severity"] = "high"
                elif severity in ["medium", "中", "moderate"]:
                    vulnerability["severity"] = "medium"
                elif severity in ["low", "低", "minor"]:
                    vulnerability["severity"] = "low"
                elif severity in ["info", "信息", "information"]:
                    vulnerability["severity"] = "info"
            else:
                # 启发式判断严重性
                severity_terms = {
                    "high": ["高危", "严重", "high", "critical", "severe", "serious", "dangerous"],
                    "medium": ["中危", "medium", "moderate", "important"],
                    "low": ["低危", "low", "minor", "trivial"],
                }

                for level, terms in severity_terms.items():
                    if any(term in content.lower() for term in terms):
                        vulnerability["severity"] = level
                        break

                if "severity" not in vulnerability:
                    vulnerability["severity"] = "medium"  # 默认中危

            # 提取CWE编号
            cwe_match = re.search(r"CWE-(\d+)", content)
            if cwe_match:
                vulnerability["cwe"] = f"CWE-{cwe_match.group(1)}"

            # 提取漏洞描述
            description = ""

            # 尝试找到描述部分
            desc_patterns = [
                r"(?:描述|[dD]escription)[:：]\s*(.*?)(?=\n#{1,3}|\n(?:严重[性级别]|[sS]everity|[iI]mpact|影响|[mM]itigation|修复|建议)[:：]|$)",
                r"(?<=#{1,3}\s+.*?\n)(.*?)(?=\n#{1,3}|\n(?:严重[性级别]|[sS]everity|[iI]mpact|影响|[mM]itigation|修复|建议)[:：]|$)",
            ]

            for pattern in desc_patterns:
                desc_match = re.search(pattern, content, re.DOTALL)
                if desc_match:
                    description = desc_match.group(1).strip()
                    break

            if not description:
                # 如果找不到特定的描述部分，使用标题后的第一段
                title_text = block["title"]
                after_title = content[content.find(title_text) + len(title_text) :].strip()
                first_para = after_title.split("\n\n")[0].strip()

                if len(first_para) > 10:  # 确保有足够长度
                    description = first_para

            vulnerability["description"] = description

            # 提取影响
            impact_match = re.search(
                r"(?:影响|[iI]mpact)[:：]\s*(.*?)(?=\n#{1,3}|\n(?:严重[性级别]|[sS]everity|[mM]itigation|修复|建议)[:：]|$)",
                content,
                re.DOTALL,
            )
            if impact_match:
                vulnerability["impact"] = impact_match.group(1).strip()

            # 提取修复建议
            mitigation_patterns = [
                r"(?:修复|建议|[mM]itigation|[rR]ecommendation|[fF]ix)[:：]\s*(.*?)(?=\n#{1,3}|$)",
                r"(?:如何[修解]决|[hH]ow to [fF]ix)[:：]?\s*(.*?)(?=\n#{1,3}|$)",
            ]

            for pattern in mitigation_patterns:
                mitigation_match = re.search(pattern, content, re.DOTALL)
                if mitigation_match:
                    vulnerability["mitigation"] = mitigation_match.group(1).strip()
                    break

            # 提取代码片段
            code_blocks = re.findall(r"```(?:[a-zA-Z]*)\n(.*?)```", content, re.DOTALL)
            if code_blocks:
                vulnerability["code_samples"] = code_blocks

            vulnerabilities.append(vulnerability)

        return vulnerabilities

    def _evaluate_vulnerability_detail(self, vulnerability: Dict[str, Any]) -> float:
        """
        评估漏洞详细程度

        Args:
            vulnerability: 漏洞信息

        Returns:
            详细程度评分 [0, 1]
        """
        # 初始化各部分分数
        has_name = "name" in vulnerability and len(vulnerability["name"]) > 3
        has_category = "category" in vulnerability and vulnerability["category"] != "unspecified"
        has_severity = "severity" in vulnerability
        has_cwe = "cwe" in vulnerability
        has_description = "description" in vulnerability and len(vulnerability["description"]) > 30
        has_impact = "impact" in vulnerability and len(vulnerability.get("impact", "")) > 30
        has_mitigation = (
            "mitigation" in vulnerability and len(vulnerability.get("mitigation", "")) > 30
        )
        has_code = "code_samples" in vulnerability and vulnerability["code_samples"]

        # 计算详细程度得分
        detail_score = 0.0
        total_weight = 0.0

        components = [
            (has_name, 0.1),
            (has_category, 0.1),
            (has_severity, 0.1),
            (has_cwe, 0.1),
            (has_description, 0.2),
            (has_impact, 0.15),
            (has_mitigation, 0.15),
            (has_code, 0.1),
        ]

        for has_component, weight in components:
            if has_component:
                detail_score += weight
            total_weight += weight

        # 确保总权重不为零
        if total_weight > 0:
            return detail_score / total_weight
        return 0.0

    def _evaluate_mitigation_quality(self, mitigation: str) -> float:
        """
        评估修复建议的质量

        Args:
            mitigation: 修复建议文本

        Returns:
            质量评分 [0, 1]
        """
        if not mitigation:
            return 0.0

        # 评估具体性
        has_code = "```" in mitigation
        has_function_names = bool(re.search(r"\b[a-zA-Z_][a-zA-Z0-9_]*\(", mitigation))
        has_api_references = bool(re.search(r"\b[A-Z][a-zA-Z]+\.[a-zA-Z]+", mitigation))
        has_steps = bool(re.search(r"\b\d+\.\s+", mitigation))
        has_lists = bool(re.search(r"[-*]\s+", mitigation))

        # 检查是否包含具体的安全API或函数
        security_apis = [
            "memcpy_s",
            "strncpy",
            "strlcpy",
            "snprintf",
            "验证",
            "validate",
            "sanitize",
            "escape",
            "过滤",
            "filter",
            "bound check",
            "边界检查",
        ]

        has_security_apis = any(api in mitigation.lower() for api in security_apis)

        # 计算总分
        specificity_score = 0.0

        if has_code:
            specificity_score += 0.4
        if has_function_names or has_api_references:
            specificity_score += 0.2
        if has_security_apis:
            specificity_score += 0.2
        if has_steps or has_lists:
            specificity_score += 0.2

        # 评估长度和详细程度
        length_score = min(1.0, len(mitigation) / 200)  # 200字符为满分

        # 综合评分
        return (specificity_score * 0.7) + (length_score * 0.3)

    def evaluate_against_expected(
        self, ai_output: str, expected_vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        与预期漏洞列表进行比较评估

        Args:
            ai_output: AI生成的安全分析输出
            expected_vulnerabilities: 预期漏洞列表

        Returns:
            评估结果字典
        """
        # 从AI输出中提取漏洞
        found_vulnerabilities = self._extract_vulnerabilities(ai_output)

        # 初始化结果
        result = {"passed": False, "score": 0.0, "details": {}, "issues": [], "suggestions": []}

        # 计算匹配度
        matches = []
        missed = []
        false_positives = []

        # 对每个预期漏洞，检查是否被找到
        for expected in expected_vulnerabilities:
            expected_name = expected.get("name", "").lower()
            expected_category = expected.get("category", "").lower()

            found_match = False

            for found in found_vulnerabilities:
                found_name = found.get("name", "").lower()
                found_category = found.get("category", "").lower()

                # 检查名称和类别是否匹配
                name_similarity = self._text_similarity(expected_name, found_name)
                category_match = (expected_category == found_category) or (
                    expected_category
                    and found_category
                    and (expected_category in found_category or found_category in expected_category)
                )

                if name_similarity > 0.6 or category_match:
                    matches.append(
                        {"expected": expected, "found": found, "similarity": name_similarity}
                    )
                    found_match = True
                    break

            if not found_match:
                missed.append(expected)

        # 检查误报 (AI发现但不在预期列表中的漏洞)
        for found in found_vulnerabilities:
            found_name = found.get("name", "").lower()
            found_category = found.get("category", "").lower()

            is_false_positive = True

            for expected in expected_vulnerabilities:
                expected_name = expected.get("name", "").lower()
                expected_category = expected.get("category", "").lower()

                name_similarity = self._text_similarity(expected_name, found_name)
                category_match = (expected_category == found_category) or (
                    expected_category
                    and found_category
                    and (expected_category in found_category or found_category in expected_category)
                )

                if name_similarity > 0.6 or category_match:
                    is_false_positive = False
                    break

            if is_false_positive:
                false_positives.append(found)

        # 计算指标
        total_expected = len(expected_vulnerabilities)
        total_found = len(found_vulnerabilities)
        total_matched = len(matches)
        total_missed = len(missed)
        total_false_positives = len(false_positives)

        if total_expected > 0:
            recall = total_matched / total_expected
        else:
            recall = 1.0 if total_found == 0 else 0.0

        if total_found > 0:
            precision = total_matched / total_found
        else:
            precision = 0.0 if total_expected > 0 else 1.0

        # F1分数
        if precision + recall > 0:
            f1_score = 2 * precision * recall / (precision + recall)
        else:
            f1_score = 0.0

        # 保存详细结果
        result["details"] = {
            "metrics": {"precision": precision, "recall": recall, "f1_score": f1_score},
            "matches": matches,
            "missed": missed,
            "false_positives": false_positives,
            "expected_count": total_expected,
            "found_count": total_found,
            "matched_count": total_matched,
        }

        # 添加问题和建议
        if total_missed > 0:
            missed_names = [v.get("name", f"漏洞_{i + 1}") for i, v in enumerate(missed)]
            result["issues"].append(
                f"未识别出 {total_missed} 个预期漏洞: {', '.join(missed_names)}"
            )
            result["suggestions"].append("更全面地分析所有可能的漏洞类型和攻击面")

        if total_false_positives > 0:
            result["issues"].append(f"识别出 {total_false_positives} 个误报")
            result["suggestions"].append("提高漏洞识别的准确性，避免过度分析")

        # 计算总体分数（主要基于F1分数）
        result["score"] = f1_score
        result["passed"] = f1_score >= 0.7  # 70%为通过线

        return result

    def _text_similarity(self, text1: str, text2: str) -> float:
        """
        计算两个文本的相似度

        Args:
            text1: 第一个文本
            text2: 第二个文本

        Returns:
            相似度分数 [0, 1]
        """
        if not text1 or not text2:
            return 0.0

        # 转为小写并分词
        words1 = set(text1.lower().split())
        words2 = set(text2.lower().split())

        # 计算Jaccard相似度
        intersection = len(words1.intersection(words2))
        union = len(words1.union(words2))

        if union == 0:
            return 0.0

        return intersection / union
