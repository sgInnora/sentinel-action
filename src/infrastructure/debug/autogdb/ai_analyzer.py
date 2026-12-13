#!/usr/bin/env python3

"""
AI分析器模块

集成AI能力分析二进制和APK安全问题。
"""

import asyncio
import json
import logging
import os
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class AIAnalyzer:
    """AI分析器，提供AI增强的安全分析功能"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """初始化AI分析器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.openai_api_key = os.environ.get("OPENAI_API_KEY")
        self.anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY")
        self.provider = self.config.get("provider", "openai")
        self.model = self.config.get("model", "gpt-4-turbo")
        self.temperature = self.config.get("temperature", 0.0)
        self.max_tokens = self.config.get("max_tokens", 4000)
        self.cache_dir = self.config.get("cache_dir")
        self.use_cache = self.config.get("use_cache", True)

        # 检查API密钥
        if self.provider == "openai" and not self.openai_api_key:
            logger.warning("未设置OpenAI API密钥，AI分析功能将不可用")
        elif self.provider == "anthropic" and not self.anthropic_api_key:
            logger.warning("未设置Anthropic API密钥，AI分析功能将不可用")

        # 初始化缓存目录
        if self.use_cache and not self.cache_dir:
            self.cache_dir = os.path.join(tempfile.gettempdir(), "autogdb_ai_cache")

        if self.use_cache and not os.path.exists(self.cache_dir):
            try:
                os.makedirs(self.cache_dir)
                logger.info(f"创建AI缓存目录: {self.cache_dir}")
            except Exception as e:
                logger.warning(f"创建缓存目录失败: {e}，将禁用缓存")
                self.use_cache = False

    async def analyze_binary(self, binary_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析二进制文件

        Args:
            binary_data: 二进制文件数据

        Returns:
            分析结果
        """
        # 准备分析数据
        binary_info = self._prepare_binary_data(binary_data)

        # 检查缓存
        cache_key = None
        if self.use_cache:
            cache_key = self._generate_cache_key("binary", binary_info)
            cached_result = self._get_cached_result(cache_key)
            if cached_result:
                logger.info("使用缓存的二进制分析结果")
                return cached_result

        try:
            # 调用AI进行分析
            if self.provider == "openai":
                result = await self._analyze_with_openai(binary_info, "binary")
            elif self.provider == "anthropic":
                result = await self._analyze_with_anthropic(binary_info, "binary")
            else:
                logger.error(f"不支持的AI提供商: {self.provider}")
                return self._generate_fallback_result("binary")

            # 缓存结果
            if self.use_cache and cache_key:
                self._cache_result(cache_key, result)

            return result
        except Exception as e:
            logger.error(f"分析二进制文件时出错: {e}")
            return self._generate_fallback_result("binary")

    async def analyze_apk(self, apk_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析APK文件

        Args:
            apk_data: APK文件数据

        Returns:
            分析结果
        """
        # 准备分析数据
        apk_info = self._prepare_apk_data(apk_data)

        # 检查缓存
        cache_key = None
        if self.use_cache:
            cache_key = self._generate_cache_key("apk", apk_info)
            cached_result = self._get_cached_result(cache_key)
            if cached_result:
                logger.info("使用缓存的APK分析结果")
                return cached_result

        try:
            # 调用AI进行分析
            if self.provider == "openai":
                result = await self._analyze_with_openai(apk_info, "apk")
            elif self.provider == "anthropic":
                result = await self._analyze_with_anthropic(apk_info, "apk")
            else:
                logger.error(f"不支持的AI提供商: {self.provider}")
                return self._generate_fallback_result("apk")

            # 缓存结果
            if self.use_cache and cache_key:
                self._cache_result(cache_key, result)

            return result
        except Exception as e:
            logger.error(f"分析APK文件时出错: {e}")
            return self._generate_fallback_result("apk")

    async def analyze_trace(self, trace_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析执行跟踪

        Args:
            trace_data: 执行跟踪数据

        Returns:
            分析结果
        """
        # 准备分析数据
        trace_info = self._prepare_trace_data(trace_data)

        # 检查缓存
        cache_key = None
        if self.use_cache:
            cache_key = self._generate_cache_key("trace", trace_info)
            cached_result = self._get_cached_result(cache_key)
            if cached_result:
                logger.info("使用缓存的执行跟踪分析结果")
                return cached_result

        try:
            # 调用AI进行分析
            if self.provider == "openai":
                result = await self._analyze_with_openai(trace_info, "trace")
            elif self.provider == "anthropic":
                result = await self._analyze_with_anthropic(trace_info, "trace")
            else:
                logger.error(f"不支持的AI提供商: {self.provider}")
                return self._generate_fallback_result("trace")

            # 缓存结果
            if self.use_cache and cache_key:
                self._cache_result(cache_key, result)

            return result
        except Exception as e:
            logger.error(f"分析执行跟踪时出错: {e}")
            return self._generate_fallback_result("trace")

    def _prepare_binary_data(self, binary_data: Dict[str, Any]) -> Dict[str, Any]:
        """准备二进制分析数据

        Args:
            binary_data: 原始二进制数据

        Returns:
            处理后的数据
        """
        # 提取关键信息
        binary_info = {
            "file_type": binary_data.get("file_type", "unknown"),
            "architecture": binary_data.get("architecture", "unknown"),
            "memory_maps": binary_data.get("memory_maps", [])[:10],  # 限制数量
            "functions": binary_data.get("functions", [])[:20],
            "strings": binary_data.get("strings", [])[:50],
            "imports": binary_data.get("imports", [])[:30],
            "exports": binary_data.get("exports", [])[:20],
            "security_features": binary_data.get("security_features", {}),
        }

        return binary_info

    def _prepare_apk_data(self, apk_data: Dict[str, Any]) -> Dict[str, Any]:
        """准备APK分析数据

        Args:
            apk_data: 原始APK数据

        Returns:
            处理后的数据
        """
        # 提取关键信息
        apk_info = {
            "package_name": apk_data.get("package_name", "unknown"),
            "main_activity": apk_data.get("main_activity", "unknown"),
            "min_sdk": apk_data.get("min_sdk", "unknown"),
            "target_sdk": apk_data.get("target_sdk", "unknown"),
            "permissions": apk_data.get("permissions", []),
            "activities": apk_data.get("activities", [])[:15],
            "services": apk_data.get("services", [])[:10],
            "receivers": apk_data.get("receivers", [])[:10],
            "providers": apk_data.get("providers", [])[:10],
            "native_libraries": list(apk_data.get("native_libraries", {}).keys())[:20],
            "api_calls": apk_data.get("api_calls", [])[:30],
            "crypto_usage": apk_data.get("crypto_usage", [])[:10],
            "network_endpoints": apk_data.get("network_endpoints", [])[:20],
        }

        return apk_info

    def _prepare_trace_data(self, trace_data: Dict[str, Any]) -> Dict[str, Any]:
        """准备执行跟踪分析数据

        Args:
            trace_data: 原始执行跟踪数据

        Returns:
            处理后的数据
        """
        # 提取关键信息
        trace_info = {
            "process_id": trace_data.get("process_id", "unknown"),
            "package_name": trace_data.get("package_name", "unknown"),
            "memory_access": trace_data.get("memory_access", [])[:20],
            "function_calls": trace_data.get("function_calls", [])[:30],
            "system_calls": trace_data.get("system_calls", [])[:20],
            "api_calls": trace_data.get("api_calls", [])[:20],
            "backtrace": trace_data.get("backtrace", [])[:10],
            "registers": trace_data.get("registers", {}),
        }

        return trace_info

    async def _analyze_with_openai(self, data: Dict[str, Any], data_type: str) -> Dict[str, Any]:
        """使用OpenAI分析数据

        Args:
            data: 准备好的数据
            data_type: 数据类型(binary, apk, trace)

        Returns:
            分析结果
        """
        try:
            import openai

            # 初始化OpenAI客户端
            client = openai.AsyncOpenAI(api_key=self.openai_api_key)

            # 构建系统提示
            system_prompt = self._get_system_prompt(data_type)

            # 构建用户提示
            user_prompt = f"请分析以下{data_type}数据并识别安全问题:\n\n{json.dumps(data, indent=2, ensure_ascii=False)}\n\n请以JSON格式提供分析结果。"

            # 调用API
            response = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=self.temperature,
                max_tokens=self.max_tokens,
                response_format={"type": "json_object"},
            )

            # 解析结果
            result_text = response.choices[0].message.content

            try:
                # 尝试解析JSON结果
                result = json.loads(result_text)

                # 添加元数据
                result["_metadata"] = {
                    "provider": "openai",
                    "model": self.model,
                    "timestamp": time.time(),
                    "data_type": data_type,
                }

                return result
            except json.JSONDecodeError:
                logger.warning("无法解析AI返回的JSON结果，将返回原始文本")
                return {
                    "analysis": result_text,
                    "error": "JSON解析失败",
                    "_metadata": {
                        "provider": "openai",
                        "model": self.model,
                        "timestamp": time.time(),
                        "data_type": data_type,
                    },
                }
        except Exception as e:
            logger.error(f"OpenAI API调用失败: {e}")
            return self._generate_fallback_result(data_type)

    async def _analyze_with_anthropic(self, data: Dict[str, Any], data_type: str) -> Dict[str, Any]:
        """使用Anthropic分析数据

        Args:
            data: 准备好的数据
            data_type: 数据类型(binary, apk, trace)

        Returns:
            分析结果
        """
        try:
            import anthropic

            # 初始化Anthropic客户端
            client = anthropic.AsyncAnthropic(api_key=self.anthropic_api_key)

            # 构建系统提示
            system_prompt = self._get_system_prompt(data_type)

            # 构建用户提示
            user_prompt = f"请分析以下{data_type}数据并识别安全问题:\n\n{json.dumps(data, indent=2, ensure_ascii=False)}\n\n请以JSON格式提供分析结果。"

            # 调用API
            response = await client.messages.create(
                model="claude-3-opus-20240229",
                system=system_prompt,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                messages=[{"role": "user", "content": user_prompt}],
            )

            # 解析结果
            result_text = response.content[0].text

            try:
                # 尝试解析JSON结果
                result = json.loads(result_text)

                # 添加元数据
                result["_metadata"] = {
                    "provider": "anthropic",
                    "model": "claude-3-opus-20240229",
                    "timestamp": time.time(),
                    "data_type": data_type,
                }

                return result
            except json.JSONDecodeError:
                logger.warning("无法解析AI返回的JSON结果，将返回原始文本")
                return {
                    "analysis": result_text,
                    "error": "JSON解析失败",
                    "_metadata": {
                        "provider": "anthropic",
                        "model": "claude-3-opus-20240229",
                        "timestamp": time.time(),
                        "data_type": data_type,
                    },
                }
        except Exception as e:
            logger.error(f"Anthropic API调用失败: {e}")
            return self._generate_fallback_result(data_type)

    def _get_system_prompt(self, data_type: str) -> str:
        """获取系统提示

        Args:
            data_type: 数据类型(binary, apk, trace)

        Returns:
            系统提示字符串
        """
        if data_type == "binary":
            return """你是一位专业的二进制安全分析专家，专注于分析二进制文件的安全问题。

请分析提供的二进制文件信息，识别潜在的安全漏洞、弱点和风险。

你的分析应包括以下内容（以JSON格式输出）：
1. security_score: 安全评分（0-100）
2. risk_level: 风险级别（critical, high, medium, low）
3. vulnerabilities: 漏洞列表，每个包含name、description、severity、affected_component和mitigation
4. security_features: 已实现的安全特性评估
5. recommendations: 安全改进建议

请确保输出为有效的JSON格式。"""
        if data_type == "apk":
            return """你是一位专业的Android安全分析专家，专注于分析APK文件的安全问题。

请分析提供的APK信息，识别潜在的安全漏洞、弱点和风险。

你的分析应包括以下内容（以JSON格式输出）：
1. security_score: 安全评分（0-100）
2. risk_level: 风险级别（critical, high, medium, low）
3. vulnerabilities: 漏洞列表，每个包含name、description、severity、affected_component和mitigation
4. permission_analysis: 权限使用分析和风险
5. component_security: 组件安全性分析（Activities、Services等）
6. crypto_assessment: 加密使用安全性评估
7. network_security: 网络通信安全性
8. recommendations: 安全改进建议

请确保输出为有效的JSON格式。"""
        if data_type == "trace":
            return """你是一位专业的执行跟踪分析专家，专注于分析程序运行时的行为和安全问题。

请分析提供的执行跟踪数据，识别潜在的安全漏洞、异常行为和风险。

你的分析应包括以下内容（以JSON格式输出）：
1. security_assessment: 整体安全评估
2. suspicious_activities: 可疑活动列表，每个包含type、description、severity和evidence
3. memory_issues: 内存相关问题（如泄漏、越界访问）
4. api_misuse: API误用或危险调用
5. data_flow: 关键数据流分析
6. recommendations: 安全改进建议

请确保输出为有效的JSON格式。"""
        return """你是一位专业的安全分析专家，请分析提供的数据，识别潜在的安全问题并提供详细分析。

请以JSON格式提供你的分析结果，确保输出为有效的JSON格式。"""

    def _generate_fallback_result(self, data_type: str) -> Dict[str, Any]:
        """生成后备分析结果

        Args:
            data_type: 数据类型(binary, apk, trace)

        Returns:
            后备分析结果
        """
        if data_type == "binary":
            return {
                "security_score": 50,
                "risk_level": "medium",
                "vulnerabilities": [
                    {
                        "name": "AI分析失败",
                        "description": "无法执行完整的AI分析，结果可能不完整",
                        "severity": "medium",
                        "affected_component": "全部",
                        "mitigation": "请手动检查二进制文件安全性",
                    }
                ],
                "security_features": {"aslr": "未知", "dep": "未知", "stack_canaries": "未知"},
                "recommendations": ["执行手动安全审核", "使用其他工具进行漏洞扫描"],
                "_metadata": {
                    "provider": "fallback",
                    "timestamp": time.time(),
                    "data_type": data_type,
                },
            }
        if data_type == "apk":
            return {
                "security_score": 50,
                "risk_level": "medium",
                "vulnerabilities": [
                    {
                        "name": "AI分析失败",
                        "description": "无法执行完整的AI分析，结果可能不完整",
                        "severity": "medium",
                        "affected_component": "全部",
                        "mitigation": "请手动检查APK安全性",
                    }
                ],
                "permission_analysis": {
                    "high_risk_permissions": [],
                    "medium_risk_permissions": [],
                    "low_risk_permissions": [],
                },
                "component_security": {"exposed_components": [], "insecure_exports": []},
                "crypto_assessment": "未知",
                "network_security": "未知",
                "recommendations": ["执行手动安全审核", "使用MobSF等工具进行完整分析"],
                "_metadata": {
                    "provider": "fallback",
                    "timestamp": time.time(),
                    "data_type": data_type,
                },
            }
        if data_type == "trace":
            return {
                "security_assessment": "无法执行完整的AI分析，结果可能不完整",
                "suspicious_activities": [],
                "memory_issues": [],
                "api_misuse": [],
                "data_flow": "未知",
                "recommendations": ["执行手动跟踪分析", "使用其他工具检查运行时行为"],
                "_metadata": {
                    "provider": "fallback",
                    "timestamp": time.time(),
                    "data_type": data_type,
                },
            }
        return {
            "error": "未知数据类型或AI分析失败",
            "_metadata": {
                "provider": "fallback",
                "timestamp": time.time(),
                "data_type": data_type,
            },
        }

    def _generate_cache_key(self, data_type: str, data: Dict[str, Any]) -> str:
        """生成缓存键

        Args:
            data_type: 数据类型
            data: 分析数据

        Returns:
            缓存键
        """
        # 创建数据摘要
        try:
            import hashlib

            # 转换为JSON字符串并计算哈希
            data_str = json.dumps(data, sort_keys=True)
            hash_obj = hashlib.md5(data_str.encode("utf-8"))  # nosec B324
            hash_str = hash_obj.hexdigest()

            # 组合缓存键
            cache_key = f"{data_type}_{self.provider}_{self.model}_{hash_str}"
            return cache_key
        except Exception as e:
            logger.warning(f"生成缓存键时出错: {e}")
            return f"{data_type}_{int(time.time())}"

    def _get_cached_result(self, cache_key: str) -> Optional[Dict[str, Any]]:
        """获取缓存结果

        Args:
            cache_key: 缓存键

        Returns:
            缓存的分析结果，如果不存在则返回None
        """
        if not self.use_cache or not self.cache_dir:
            return None

        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        if os.path.exists(cache_file):
            try:
                with open(cache_file, encoding="utf-8") as f:
                    data = json.load(f)

                # 检查缓存是否过期
                cache_ttl = self.config.get("cache_ttl", 86400)  # 默认缓存1天
                if "_metadata" in data and "timestamp" in data["_metadata"]:
                    timestamp = data["_metadata"]["timestamp"]
                    if time.time() - timestamp > cache_ttl:
                        logger.info(f"缓存已过期: {cache_file}")
                        return None

                return data
            except Exception as e:
                logger.warning(f"读取缓存文件时出错: {e}")
                return None

        return None

    def _cache_result(self, cache_key: str, result: Dict[str, Any]) -> bool:
        """缓存分析结果

        Args:
            cache_key: 缓存键
            result: 分析结果

        Returns:
            缓存是否成功
        """
        if not self.use_cache or not self.cache_dir:
            return False

        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False)

            logger.info(f"已缓存分析结果: {cache_file}")
            return True
        except Exception as e:
            logger.warning(f"缓存分析结果时出错: {e}")
            return False
