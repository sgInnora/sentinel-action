#!/usr/bin/env python3
"""
Anthropic服务模块

此模块提供了对Anthropic Claude API的封装，支持生成文本和进行AI增强分析。
"""

import asyncio
import json
import logging
import os
from typing import Any, Dict, List, Optional, Union

import httpx
from httpx import AsyncClient, Timeout


logger = logging.getLogger(__name__)


class AnthropicService:
    """Anthropic服务，提供对Claude API的访问"""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "claude-3-opus-20240229",
        temperature: float = 0.1,
        max_tokens: int = 4000,
        timeout: float = 120.0,
        api_base: Optional[str] = None,
        **kwargs: Any,
    ):
        """初始化Anthropic服务

        Args:
            api_key: Anthropic API密钥，如果为None则从环境变量获取
            model: 模型名称
            temperature: 温度参数(0-1)，控制生成的随机性
            max_tokens: 生成的最大token数
            timeout: API请求超时时间(秒)
            api_base: API基础URL，默认为Anthropic官方API
            **kwargs: 其他参数
        """
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ValueError("未提供Anthropic API密钥")

        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.api_base = api_base or "https://api.anthropic.com/v1"
        self.additional_params = kwargs

        # 创建异步HTTP客户端
        self._client = None

    async def _get_client(self) -> AsyncClient:
        """获取或创建HTTP客户端

        Returns:
            异步HTTP客户端
        """
        if self._client is None:
            self._client = AsyncClient(
                timeout=Timeout(timeout=self.timeout),
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
            )
        return self._client

    async def generate_response(self, prompt: str, **kwargs: Any) -> str:
        """生成文本响应

        Args:
            prompt: 提示词
            **kwargs: 其他参数，覆盖默认设置

        Returns:
            生成的响应文本

        Raises:
            Exception: 如果API调用失败
        """
        client = await self._get_client()

        # 构建系统提示词
        system_prompt = kwargs.get(
            "system_prompt", "你是一个专业的二进制安全分析助手，具有深入分析能力和技术专长。"
        )

        # 合并默认参数和自定义参数
        params = {
            "model": kwargs.get("model", self.model),
            "temperature": kwargs.get("temperature", self.temperature),
            "max_tokens": kwargs.get("max_tokens", self.max_tokens),
            "system": system_prompt,
            "messages": [{"role": "user", "content": prompt}],
        }

        # 添加其他参数
        for k, v in self.additional_params.items():
            if k not in params:
                params[k] = v

        # 添加kwargs中的其他参数
        for k, v in kwargs.items():
            if k not in params and k != "system_prompt" and k != "messages":
                params[k] = v

        # 如果提供了自定义messages，使用自定义messages
        if "messages" in kwargs:
            params["messages"] = kwargs["messages"]

        try:
            logger.debug(f"发送请求到Anthropic: {self.model}")
            response = await client.post(f"{self.api_base}/messages", json=params)

            # 检查响应状态
            response.raise_for_status()

            # 解析响应
            result = response.json()

            # 提取生成的文本
            content = result["content"][0]["text"]

            logger.debug("成功从Anthropic获取响应")
            return content
        except Exception as e:
            logger.error(f"Anthropic API调用失败: {e!s}")
            if isinstance(e, httpx.HTTPStatusError) and e.response is not None:
                logger.error(f"API错误: {e.response.status_code} - {e.response.text}")
            raise

    async def analyze_binary(
        self, binary_info: Dict[str, Any], analysis_type: str = "security"
    ) -> Dict[str, Any]:
        """分析二进制文件

        Args:
            binary_info: 二进制文件信息
            analysis_type: 分析类型，可以是"security"、"function"、"vulnerability"等

        Returns:
            分析结果
        """
        # 根据分析类型构建提示词
        if analysis_type == "security":
            prompt = self._build_security_analysis_prompt(binary_info)
        elif analysis_type == "function":
            prompt = self._build_function_analysis_prompt(binary_info)
        elif analysis_type == "vulnerability":
            prompt = self._build_vulnerability_analysis_prompt(binary_info)
        else:
            prompt = self._build_generic_analysis_prompt(binary_info, analysis_type)

        # 生成响应
        try:
            response = await self.generate_response(prompt)

            # 尝试将响应解析为JSON
            try:
                return json.loads(response)
            except json.JSONDecodeError:
                # 如果无法解析为JSON，尝试提取JSON部分
                import re

                # 尝试匹配JSON代码块
                json_match = re.search(r"```json\n(.*?)\n```", response, re.DOTALL)
                if json_match:
                    try:
                        json_str = json_match.group(1)
                        return json.loads(json_str)
                    except Exception:
                        pass

                # 如果仍然失败，返回原始响应
                return {
                    "raw_analysis": response,
                    "parsing_note": "无法解析为JSON格式，返回原始分析文本",
                }
        except Exception as e:
            logger.error(f"分析二进制文件失败: {e!s}")
            return {"error": str(e)}

    def _build_security_analysis_prompt(self, binary_info: Dict[str, Any]) -> str:
        """构建安全分析提示词

        Args:
            binary_info: 二进制文件信息

        Returns:
            提示词
        """
        # 提取基本信息
        file_type = binary_info.get("file_type", "未知")
        arch = binary_info.get("architecture", "未知")

        # 构建提示词
        prompt = f"""
        分析以下{file_type}二进制文件的安全特性和潜在风险：

        基本信息：
        - 文件类型: {file_type}
        - 架构: {arch}
        - 其他信息: {json.dumps(binary_info, indent=2)}

        请提供详细的安全分析，包括：
        1. 安全特性评估（ASLR、NX、堆栈保护等）
        2. 潜在漏洞和风险
        3. 安全建议和缓解措施

        请以JSON格式返回结果，包含以下字段：
        {
            "security_rating": "高/中/低",
            "security_features": {
                "feature_name": true/false,
                ...
            },
            "vulnerabilities": [
                {
                "name": "漏洞名称",
                    "severity": "高/中/低",
                    "description": "漏洞描述",
                    "mitigation": "缓解建议"
                },
                ...
            ],
            "risk_factors": [
                "风险因素1",
                "风险因素2",
                ...
            ],
            "recommendations": [
                "建议1",
                "建议2",
                ...
            ]
        }
        """

        return prompt

    def _build_function_analysis_prompt(self, binary_info: Dict[str, Any]) -> str:
        """构建功能分析提示词

        Args:
            binary_info: 二进制文件信息

        Returns:
            提示词
        """
        # 提取基本信息
        functions = binary_info.get("functions", [])
        imports = binary_info.get("imports", [])
        strings = binary_info.get("strings", [])

        # 构建提示词
        prompt = f"""
        分析以下二进制文件的功能和用途：

        函数信息 (前20个)：
        {json.dumps(functions[:20], indent=2)}

        导入函数 (前20个)：
        {json.dumps(imports[:20], indent=2)}

        特征字符串 (前50个)：
        {json.dumps(strings[:50], indent=2)}

        请根据以上信息，分析该二进制文件的可能功能和用途，并以JSON格式返回结果：
        {
            "functionality": {
                "primary_purpose": "主要用途",
                "secondary_functions": ["功能1", "功能2", ...]
            },
            "behavior_analysis": {
                "likely_behaviors": ["行为1", "行为2", ...],
                "suspicious_behaviors": ["可疑行为1", "可疑行为2", ...]
            },
            "classification": {
                "category": "工具/恶意软件/系统组件/...",
                "confidence": "高/中/低"
            },
            "notable_features": [
                "特征1",
                "特征2",
                ...
            ]
        }
        """

        return prompt

    def _build_vulnerability_analysis_prompt(self, binary_info: Dict[str, Any]) -> str:
        """构建漏洞分析提示词

        Args:
            binary_info: 二进制文件信息

        Returns:
            提示词
        """
        # 构建提示词
        prompt = f"""
        分析以下二进制文件的潜在漏洞：

        文件信息：
        {json.dumps(binary_info, indent=2)}

        请详细分析该二进制文件中的潜在漏洞，并以JSON格式返回结果：
        {
            "vulnerabilities": [
                {
                "name": "漏洞名称",
                    "type": "漏洞类型",
                    "severity": "高/中/低",
                    "description": "详细描述",
                    "evidence": "发现证据",
                    "cwe_id": "CWE-xxx", # 如果适用
                    "exploitation_likelihood": "高/中/低",
                    "mitigation": "缓解措施"
                }
            ],
            "risk_assessment": {
                "overall_risk": "高/中/低",
                "attack_vectors": ["攻击向量1", "攻击向量2", ...],
                "impact": "影响分析"
            },
            "secure_coding_violations": [
                {
                "rule": "违反的规则",
                    "description": "描述",
                    "location": "位置信息（如果有）"
                }
            ],
            "recommendations": [
                "建议1",
                "建议2",
                ...
            ]
        }
        """

        return prompt

    def _build_generic_analysis_prompt(
        self, binary_info: Dict[str, Any], analysis_type: str
    ) -> str:
        """构建通用分析提示词

        Args:
            binary_info: 二进制文件信息
            analysis_type: 分析类型

        Returns:
            提示词
        """
        # 构建提示词
        prompt = f"""
        执行二进制文件的{analysis_type}分析：

        文件信息：
        {json.dumps(binary_info, indent=2)}

        请根据提供的信息，进行{analysis_type}分析，并以JSON格式返回结果。
        """

        return prompt

    async def close(self) -> None:
        """关闭服务并释放资源"""
        if self._client:
            await self._client.aclose()
            self._client = None
            logger.debug("已关闭Anthropic服务的HTTP客户端")
