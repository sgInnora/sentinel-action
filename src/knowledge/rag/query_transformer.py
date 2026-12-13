"""
查询转换器模块
提供查询扩展、重写和优化功能，以提高检索效果。
"""

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Union


logger = logging.getLogger(__name__)


class QueryTransformationType(Enum):
    """查询转换类型枚举"""

    EXPANSION = "expansion"  # 查询扩展
    REWRITE = "rewrite"  # 查询重写
    DECOMPOSITION = "decomposition"  # 查询分解
    SPECIALIZATION = "specialization"  # 查询专业化


@dataclass
class QueryTransformerConfig:
    """查询转换器配置"""

    transformation_types: List[QueryTransformationType] = field(
        default_factory=lambda: [QueryTransformationType.EXPANSION]
    )
    max_transformations: int = 3  # 最大转换数量
    binary_terms_boost: bool = False  # 是否增加二进制分析术语
    custom_params: Dict[str, Any] = field(default_factory=dict)  # 自定义参数


class QueryTransformer:
    """查询转换器类，提供查询优化功能"""

    def __init__(self, config: QueryTransformerConfig = None) -> None:
        """
        初始化查询转换器

        Args:
            config: 查询转换器配置
        """
        self.config = config or QueryTransformerConfig()
        logger.info(
            f"初始化查询转换器，转换类型：{[t.value for t in self.config.transformation_types]}"
        )

        # 注册转换处理器
        self._transformation_handlers = {
            QueryTransformationType.EXPANSION: self._expand_query,
            QueryTransformationType.REWRITE: self._rewrite_query,
            QueryTransformationType.DECOMPOSITION: self._decompose_query,
            QueryTransformationType.SPECIALIZATION: self._specialize_query,
        }

        # 二进制分析术语表
        self._binary_analysis_terms = {
            "function": ["函数", "方法", "子程序", "过程", "routine", "subroutine", "method"],
            "vulnerability": [
                "漏洞",
                "安全问题",
                "安全漏洞",
                "exploit",
                "CVE",
                "weakness",
                "security bug",
            ],
            "encryption": [
                "加密",
                "密码学",
                "加密算法",
                "密码算法",
                "cipher",
                "crypto",
                "cryptography",
            ],
            "api": [
                "API",
                "接口",
                "系统调用",
                "外部调用",
                "system call",
                "library call",
                "interface",
            ],
            "obfuscation": [
                "混淆",
                "代码保护",
                "代码混淆",
                "保护机制",
                "anti-debug",
                "packer",
                "obfuscator",
            ],
            "malware": [
                "恶意软件",
                "病毒",
                "木马",
                "后门",
                "rootkit",
                "backdoor",
                "trojan",
                "worm",
            ],
            "binary": ["二进制", "可执行文件", "ELF", "PE", "executable", "object file", "library"],
            "assembly": [
                "汇编",
                "反汇编",
                "机器码",
                "操作码",
                "指令",
                "assembly",
                "disassembly",
                "opcode",
            ],
            "memory": ["内存", "堆", "栈", "缓冲区", "heap", "stack", "buffer", "memory region"],
            "analysis": ["分析", "静态分析", "动态分析", "符号执行", "污点分析", "控制流"],
        }

    def transform_query(self, query: str) -> List[str]:
        """
        转换查询

        Args:
            query: 原始查询

        Returns:
            转换后的查询列表
        """
        if not query.strip():
            logger.warning("接收到空查询")
            return [query]

        transformed_queries = [query]  # 始终包含原始查询

        # 对每种指定的转换类型执行转换
        for transform_type in self.config.transformation_types:
            transform_handler = self._transformation_handlers.get(transform_type)
            if not transform_handler:
                logger.warning(f"未知的转换类型: {transform_type}")
                continue

            try:
                # 执行转换
                new_queries = transform_handler(query)
                if new_queries:
                    transformed_queries.extend(new_queries)
            except Exception as e:
                logger.error(f"查询转换过程中出错: {e}")

        # 去重并限制数量
        unique_queries = list(dict.fromkeys(transformed_queries))
        return unique_queries[: self.config.max_transformations]

    def _expand_query(self, query: str) -> List[str]:
        """
        扩展查询

        Args:
            query: 原始查询

        Returns:
            扩展后的查询列表
        """
        expanded_queries = []

        # 1. 添加同义词
        synonyms = self._get_synonyms(query)
        if synonyms:
            expanded_queries.extend(synonyms)

        # 2. 扩展二进制分析特定术语
        if self.config.binary_terms_boost:
            binary_expanded = self._add_binary_terms(query)
            if binary_expanded:
                expanded_queries.extend(binary_expanded)

        # 3. 增加领域特定术语
        domain_expanded = self._add_domain_terms(query)
        if domain_expanded:
            expanded_queries.append(domain_expanded)

        return expanded_queries

    def _rewrite_query(self, query: str) -> List[str]:
        """
        重写查询

        Args:
            query: 原始查询

        Returns:
            重写后的查询列表
        """
        rewritten_queries = []

        # 1. 改写为问题形式
        if not any(q in query.lower() for q in ["?", "什么", "如何", "为什么", "哪些"]):
            if "漏洞" in query or "vulnerability" in query.lower():
                rewritten_queries.append(f"什么是{query}中的主要漏洞?")
            elif "函数" in query or "function" in query.lower():
                rewritten_queries.append(f"{query}中包含哪些关键函数?")
            elif "安全" in query or "security" in query.lower():
                rewritten_queries.append(f"{query}有哪些安全问题?")
            else:
                rewritten_queries.append(f"{query}的主要特征是什么?")

        # 2. 删除不必要的词
        stopwords = [
            "的",
            "了",
            "是",
            "在",
            "有",
            "和",
            "与",
            "the",
            "a",
            "an",
            "of",
            "in",
            "and",
            "or",
            "to",
            "for",
        ]
        query_words = query.split()
        if len(query_words) > 3:  # 只有当查询足够长时才删除停用词
            filtered_query = " ".join(
                [word for word in query_words if word.lower() not in stopwords]
            )
            if filtered_query != query:
                rewritten_queries.append(filtered_query)

        # 3. 强化重要词
        important_patterns = [
            (r"(漏洞|vulnerability|exploit|CVE)", "严重漏洞"),
            (r"(加密|encrypt|crypto|密码)", "加密算法"),
            (r"(混淆|obfuscation|保护)", "代码混淆技术"),
            (r"(api|接口|调用)", "API调用模式"),
        ]

        for pattern, replacement in important_patterns:
            if re.search(pattern, query, re.IGNORECASE):
                # 替换匹配的术语
                enhanced_query = re.sub(pattern, replacement, query, flags=re.IGNORECASE)
                if enhanced_query != query:
                    rewritten_queries.append(enhanced_query)

        return rewritten_queries

    def _decompose_query(self, query: str) -> List[str]:
        """
        分解查询为多个子查询

        Args:
            query: 原始查询

        Returns:
            分解后的查询列表
        """
        # 查找可能的分解点：连词、逗号、分号等
        split_patterns = [
            r"[,;，；]",  # 逗号、分号
            r"(和|与|以及|还有|and|or|plus|along with)",  # 连词
            r"(同时|另外|此外|besides|additionally|moreover)",  # 转折词
        ]

        for pattern in split_patterns:
            parts = re.split(pattern, query)
            if len(parts) > 1:
                # 过滤掉太短的部分
                valid_parts = [part.strip() for part in parts if len(part.strip()) > 3]
                if valid_parts:
                    return valid_parts

        # 如果没有明显的分解点，尝试基于主题分解
        topics = self._extract_topics(query)
        if len(topics) > 1:
            topic_queries = []
            for topic in topics:
                topic_queries.append(f"{topic} {query}")
            return topic_queries

        return []

    def _specialize_query(self, query: str) -> List[str]:
        """
        专业化查询，添加特定领域术语

        Args:
            query: 原始查询

        Returns:
            专业化后的查询列表
        """
        specialized_queries = []

        # 检测查询的领域
        domains = {
            "binary": ["二进制", "可执行", "ELF", "PE", "汇编", "反汇编"],
            "crypto": ["加密", "解密", "密码", "哈希", "散列", "AES", "RSA", "密钥"],
            "vulnerability": ["漏洞", "CVE", "利用", "注入", "溢出", "越界", "堆栈", "UAF"],
            "malware": ["恶意", "病毒", "木马", "后门", "rootkit", "勒索", "钓鱼", "蠕虫"],
            "apk": ["APK", "Android", "安卓", "应用", "manifest", "dex", "smali"],
            "ios": ["iOS", "Objective-C", "Swift", "IPA", "Mach-O", "沙盒"],
        }

        detected_domains = []
        for domain, keywords in domains.items():
            if any(keyword in query for keyword in keywords):
                detected_domains.append(domain)

        # 如果没有检测到特定领域，尝试猜测
        if not detected_domains:
            # 简单启发式：假设大多数查询与二进制分析有关
            detected_domains = ["binary"]

        # 为每个检测到的领域添加专业术语
        for domain in detected_domains:
            if domain == "binary":
                specialized_queries.append(f"{query} 反汇编代码分析")
                specialized_queries.append(f"{query} 控制流图特征")
            elif domain == "crypto":
                specialized_queries.append(f"{query} 密码算法实现")
                specialized_queries.append(f"{query} 加密强度评估")
            elif domain == "vulnerability":
                specialized_queries.append(f"{query} 漏洞利用条件")
                specialized_queries.append(f"{query} 安全缓解措施")
            elif domain == "malware":
                specialized_queries.append(f"{query} 恶意行为特征")
                specialized_queries.append(f"{query} C&C通信模式")
            elif domain == "apk":
                specialized_queries.append(f"{query} Android组件分析")
                specialized_queries.append(f"{query} 权限使用模式")
            elif domain == "ios":
                specialized_queries.append(f"{query} iOS安全机制")
                specialized_queries.append(f"{query} 应用沙箱分析")

        return specialized_queries

    def _get_synonyms(self, query: str) -> List[str]:
        """获取查询中术语的同义词"""
        # 简单同义词表
        synonyms_dict = {
            "漏洞": ["安全问题", "安全缺陷", "脆弱性", "vulnerability", "weakness"],
            "二进制": ["可执行文件", "binary", "executable"],
            "代码": ["源码", "程序", "code", "source"],
            "加密": ["密码学", "encryption", "cryptography"],
            "解析": ["分析", "检查", "examine", "analyze"],
            "函数": ["方法", "子程序", "function", "method"],
            "安全": ["保护", "防御", "security", "protection"],
            "静态分析": ["静态检查", "代码审计", "static analysis"],
            "动态分析": ["运行时分析", "执行分析", "dynamic analysis"],
            "控制流": ["执行路径", "程序流", "control flow"],
            "数据流": ["信息流", "变量传播", "data flow"],
            "恶意软件": ["病毒", "木马", "恶意代码", "malware"],
        }

        result = []
        words = re.findall(r"\w+", query)

        for word in words:
            if word in synonyms_dict:
                for synonym in synonyms_dict[word]:
                    # 替换当前词为同义词
                    new_query = query.replace(word, synonym)
                    if new_query != query:
                        result.append(new_query)

        return result

    def _add_binary_terms(self, query: str) -> List[str]:
        """添加二进制分析相关术语"""
        result = []

        # 检测查询主题
        for category, terms in self._binary_analysis_terms.items():
            for term in terms:
                if term in query.lower():
                    # 根据检测到的类别添加术语
                    if category == "function":
                        result.append(f"{query} 函数调用图")
                        result.append(f"{query} 函数签名特征")
                    elif category == "vulnerability":
                        result.append(f"{query} 漏洞利用条件")
                        result.append(f"{query} 安全缓解措施")
                    elif category == "encryption":
                        result.append(f"{query} 加密算法识别")
                        result.append(f"{query} 密钥管理模式")
                    elif category == "api":
                        result.append(f"{query} API调用序列")
                        result.append(f"{query} 系统调用模式")
                    elif category == "obfuscation":
                        result.append(f"{query} 反混淆技术")
                        result.append(f"{query} 代码保护机制")
                    elif category == "malware":
                        result.append(f"{query} 恶意行为特征")
                        result.append(f"{query} 隐蔽通信机制")
                    elif category == "binary":
                        result.append(f"{query} 二进制结构分析")
                        result.append(f"{query} 可执行文件格式")
                    elif category == "assembly":
                        result.append(f"{query} 汇编代码模式")
                        result.append(f"{query} 指令序列特征")
                    elif category == "memory":
                        result.append(f"{query} 内存布局分析")
                        result.append(f"{query} 堆栈操作模式")
                    elif category == "analysis":
                        result.append(f"{query} 静态分析技术")
                        result.append(f"{query} 动态行为分析")
                    # 找到一个匹配就跳出内层循环
                    break

        return result

    def _add_domain_terms(self, query: str) -> str:
        """添加领域特定术语"""
        # 常见领域术语
        domain_terms = [
            "控制流分析",
            "数据流追踪",
            "二进制特征提取",
            "反汇编优化",
            "交叉引用",
            "API调用模式",
            "行为签名",
            "安全评估指标",
        ]

        # 随机选择一个术语添加
        import random

        term = random.choice(domain_terms)

        return f"{query} {term}"

    def _extract_topics(self, query: str) -> List[str]:
        """从查询中提取主题"""
        # 预定义的主题列表
        topics = [
            "函数分析",
            "漏洞检测",
            "加密评估",
            "API使用",
            "行为分析",
            "代码模式",
            "安全审计",
            "逆向工程",
        ]

        # 根据查询内容选择相关主题
        relevant_topics = []
        for topic in topics:
            # 简单的基于关键词的匹配
            if any(word in query for word in topic.split()):
                relevant_topics.append(topic)

        # 如果没有找到匹配，返回两个随机主题
        if not relevant_topics:
            import random

            random.shuffle(topics)
            relevant_topics = topics[:2]

        return relevant_topics
