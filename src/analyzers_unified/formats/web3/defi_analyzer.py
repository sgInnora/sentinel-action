#!/usr/bin/env python3
"""
DeFi协议专用分析器

专门处理DeFi协议的安全分析，包括流动性挖矿、借贷协议、
DEX交易、收益聚合器等DeFi场景的深度风险评估。

功能特性:
- DeFi协议模式识别
- 闪电贷攻击检测
- 经济模型分析
- 治理风险评估
- 预言机操纵检测
- 跨协议风险分析

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# 导入Web3分析器基类
from .web3_analyzer import Web3Analyzer


logger = logging.getLogger(__name__)


class DeFiAnalyzer(Web3Analyzer):
    """
    DeFi协议专用分析器

    专门处理DeFi协议的安全分析，包括AMM、借贷、收益聚合、
    治理代币、跨链桥等各种DeFi场景的风险评估。
    """

    def __init__(self, config: Optional[Dict] = None) -> None:
        """
        初始化DeFi分析器

        Args:
            config: 分析器配置参数
        """
        super().__init__(config)
        self.supported_formats = [".sol", ".vy", ".yul"]

        # DeFi特有配置
        self.analyze_flash_loans = config.get("analyze_flash_loans", True) if config else True
        self.analyze_oracles = config.get("analyze_oracles", True) if config else True
        self.analyze_governance = config.get("analyze_governance", True) if config else True
        self.analyze_liquidity = config.get("analyze_liquidity", True) if config else True

        # DeFi协议类型定义
        self.defi_protocols = {
            "amm": ["uniswap", "sushiswap", "pancakeswap", "balancer"],
            "lending": ["aave", "compound", "maker", "venus"],
            "yield_farming": ["yearn", "harvest", "convex", "curve"],
            "derivatives": ["dydx", "perpetual", "synthetix", "opyn"],
            "insurance": ["nexus", "cover", "insurace", "bridge"],
            "cross_chain": ["anyswap", "hop", "across", "cbridge"],
        }

        logger.info("DeFi协议专用分析器初始化完成")

    def analyze_file(self, file_path: str, context: Optional[Any] = None) -> Dict[str, Any]:
        """
        分析DeFi协议文件

        Args:
            file_path: DeFi协议文件路径
            context: 分析上下文

        Returns:
            Dict[str, Any]: 分析结果
        """
        start_time = time.time()

        try:
            # 验证DeFi协议文件
            if not self._validate_defi_file(file_path):
                raise ValueError(f"无效的DeFi协议文件: {file_path}")

            logger.info(f"开始分析DeFi协议文件: {file_path}")

            # 执行DeFi特有的分析流程
            result = self._execute_defi_analysis(file_path, context)

            # 计算分析时间
            analysis_time = time.time() - start_time
            result["analysis_time"] = analysis_time

            logger.info(f"DeFi协议文件分析完成，耗时: {analysis_time:.2f}秒")

            return result

        except Exception as e:
            logger.error(f"DeFi协议文件分析失败: {e!s}")
            return {
                "status": "failed",
                "error": str(e),
                "analysis_time": time.time() - start_time,
                "file_path": file_path,
            }

    def _validate_defi_file(self, file_path: str) -> bool:
        """
        验证DeFi协议文件有效性

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否为有效的DeFi协议文件
        """
        try:
            # 检查文件存在性和扩展名
            if not os.path.exists(file_path):
                return False

            file_ext = os.path.splitext(file_path)[1].lower()
            if file_ext not in self.supported_formats:
                return False

            # 检查文件内容是否包含DeFi协议代码
            with open(file_path, encoding="utf-8") as f:
                content = f.read(1000)  # 读取前1000字符

                # DeFi协议特征
                defi_keywords = [
                    "liquidity",
                    "swap",
                    "pool",
                    "stake",
                    "yield",
                    "farm",
                    "borrow",
                    "lend",
                    "collateral",
                    "flashloan",
                    "oracle",
                    "governance",
                    "voting",
                    "proposal",
                    "timelock",
                    "amm",
                    "dex",
                    "router",
                    "factory",
                    "pair",
                ]

                content_lower = content.lower()
                for keyword in defi_keywords:
                    if keyword in content_lower:
                        return True

            return False

        except Exception as e:
            logger.error(f"DeFi协议文件验证失败: {e}")
            return False

    def _execute_defi_analysis(self, file_path: str, context: Any) -> Dict[str, Any]:
        """
        执行DeFi特有的分析流程

        Args:
            file_path: DeFi协议文件路径
            context: 分析上下文

        Returns:
            Dict[str, Any]: 分析结果
        """
        result = {
            "status": "running",
            "file_path": file_path,
            "file_type": "defi_protocol",
            "protocol_info": {},
            "defi_analysis": {},
            "risk_analysis": {},
            "economic_analysis": {},
            "findings": [],
            "security_issues": [],
        }

        # 1. DeFi协议识别
        logger.info("正在识别DeFi协议类型...")
        result["protocol_info"] = self._identify_defi_protocol(file_path)

        # 2. DeFi特定模式分析
        logger.info("正在分析DeFi模式...")
        result["defi_analysis"] = self._analyze_defi_patterns(file_path)

        # 3. 闪电贷风险分析
        if self.analyze_flash_loans:
            logger.info("正在分析闪电贷风险...")
            flash_loan_result = self._analyze_flash_loan_risks(file_path)
            result["findings"].extend(flash_loan_result.get("findings", []))
            result["security_issues"].extend(flash_loan_result.get("security_issues", []))

        # 4. 预言机风险分析
        if self.analyze_oracles:
            logger.info("正在分析预言机风险...")
            oracle_result = self._analyze_oracle_risks(file_path)
            result["findings"].extend(oracle_result.get("findings", []))
            result["security_issues"].extend(oracle_result.get("security_issues", []))

        # 5. 治理风险分析
        if self.analyze_governance:
            logger.info("正在分析治理风险...")
            governance_result = self._analyze_governance_risks(file_path)
            result["findings"].extend(governance_result.get("findings", []))
            result["security_issues"].extend(governance_result.get("security_issues", []))

        # 6. 流动性风险分析
        if self.analyze_liquidity:
            logger.info("正在分析流动性风险...")
            liquidity_result = self._analyze_liquidity_risks(file_path)
            result["findings"].extend(liquidity_result.get("findings", []))
            result["security_issues"].extend(liquidity_result.get("security_issues", []))

        # 7. 经济模型分析
        logger.info("正在分析经济模型...")
        result["economic_analysis"] = self._analyze_economic_model(file_path)

        # 8. 风险评估
        logger.info("正在执行风险评估...")
        result["risk_analysis"] = self._perform_risk_assessment(result)

        result["status"] = "completed"
        result["summary"] = self._generate_defi_summary(result)

        return result

    def _identify_defi_protocol(self, file_path: str) -> Dict[str, Any]:
        """识别DeFi协议类型"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            protocol_info = {
                "file_name": os.path.basename(file_path),
                "file_size": len(content),
                "line_count": len(content.split("\n")),
                "detected_protocols": [],
                "primary_type": "unknown",
                "confidence": 0.0,
            }

            content_lower = content.lower()

            # 协议类型检测
            protocol_scores = {}

            # AMM/DEX检测
            amm_patterns = [
                "swap",
                "addliquidity",
                "removeliquidity",
                "getamountout",
                "router",
                "factory",
                "pair",
            ]
            amm_score = sum(1 for pattern in amm_patterns if pattern in content_lower)
            if amm_score > 0:
                protocol_scores["amm"] = amm_score

            # 借贷协议检测
            lending_patterns = [
                "borrow",
                "lend",
                "repay",
                "liquidate",
                "collateral",
                "ltv",
                "utilization",
            ]
            lending_score = sum(1 for pattern in lending_patterns if pattern in content_lower)
            if lending_score > 0:
                protocol_scores["lending"] = lending_score

            # 收益聚合器检测
            yield_patterns = ["stake", "unstake", "harvest", "compound", "yield", "farm", "reward"]
            yield_score = sum(1 for pattern in yield_patterns if pattern in content_lower)
            if yield_score > 0:
                protocol_scores["yield_farming"] = yield_score

            # 治理协议检测
            governance_patterns = ["propose", "vote", "execute", "timelock", "governance", "quorum"]
            governance_score = sum(1 for pattern in governance_patterns if pattern in content_lower)
            if governance_score > 0:
                protocol_scores["governance"] = governance_score

            # 衍生品检测
            derivatives_patterns = [
                "perpetual",
                "future",
                "option",
                "margin",
                "leverage",
                "funding",
            ]
            derivatives_score = sum(
                1 for pattern in derivatives_patterns if pattern in content_lower
            )
            if derivatives_score > 0:
                protocol_scores["derivatives"] = derivatives_score

            # 确定主要协议类型
            if protocol_scores:
                primary_type = max(protocol_scores.keys(), key=lambda k: protocol_scores[k])
                max_score = protocol_scores[primary_type]
                total_possible = 10  # 假设最大可能得分
                confidence = min(max_score / total_possible, 1.0)

                protocol_info.update(
                    {
                        "detected_protocols": list(protocol_scores.keys()),
                        "primary_type": primary_type,
                        "confidence": confidence,
                        "protocol_scores": protocol_scores,
                    }
                )

            return protocol_info

        except Exception as e:
            logger.error(f"DeFi协议识别失败: {e}")
            return {"error": str(e)}

    def _analyze_defi_patterns(self, file_path: str) -> Dict[str, Any]:
        """分析DeFi特定模式"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            patterns = {
                "amm_patterns": [],
                "lending_patterns": [],
                "governance_patterns": [],
                "security_patterns": [],
                "risk_indicators": [],
            }

            # AMM模式检测
            amm_functions = [
                r"function\s+swap[^(]*\(",
                r"function\s+addLiquidity[^(]*\(",
                r"function\s+removeLiquidity[^(]*\(",
                r"function\s+getAmountOut[^(]*\(",
            ]

            for pattern in amm_functions:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    patterns["amm_patterns"].extend(matches)

            # 借贷模式检测
            lending_functions = [
                r"function\s+borrow[^(]*\(",
                r"function\s+repay[^(]*\(",
                r"function\s+liquidate[^(]*\(",
                r"function\s+collateralize[^(]*\(",
            ]

            for pattern in lending_functions:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    patterns["lending_patterns"].extend(matches)

            # 治理模式检测
            governance_functions = [
                r"function\s+propose[^(]*\(",
                r"function\s+vote[^(]*\(",
                r"function\s+execute[^(]*\(",
                r"modifier\s+onlyGovernor",
            ]

            for pattern in governance_functions:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    patterns["governance_patterns"].extend(matches)

            # 安全模式检测
            security_indicators = [
                r"require\s*\([^)]*deadline[^)]*\)",  # 截止时间检查
                r"require\s*\([^)]*slippage[^)]*\)",  # 滑点保护
                r"modifier\s+nonReentrant",  # 重入保护
                r"pause|emergency|circuit",  # 紧急暂停
            ]

            for pattern in security_indicators:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    patterns["security_patterns"].extend(matches)

            # 风险指标
            risk_patterns = [
                r"\.call\s*\(",  # 外部调用
                r"delegatecall",  # 委托调用
                r"selfdestruct",  # 自毁
                r"tx\.origin",  # tx.origin使用
                r"block\.timestamp",  # 时间戳依赖
                r"block\.number",  # 区块号依赖
            ]

            for pattern in risk_patterns:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    patterns["risk_indicators"].extend([pattern] * len(matches))

            return {
                "total_patterns": sum(len(p) for p in patterns.values()),
                "patterns": patterns,
                "pattern_distribution": {k: len(v) for k, v in patterns.items()},
            }

        except Exception as e:
            logger.error(f"DeFi模式分析失败: {e}")
            return {"error": str(e)}

    def _analyze_flash_loan_risks(self, file_path: str) -> Dict[str, Any]:
        """分析闪电贷风险"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            findings = []
            security_issues = []

            # 闪电贷相关模式检测
            flash_loan_patterns = {
                "flash_loan_call": {
                    "pattern": r"flashloan|flash.*loan",
                    "risk_level": "high",
                    "description": "检测到闪电贷调用",
                },
                "price_manipulation": {
                    "pattern": r"getPrice.*\(\).*swap|swap.*getPrice",
                    "risk_level": "critical",
                    "description": "可能的价格操纵风险",
                },
                "oracle_dependency": {
                    "pattern": r"oracle\.getPrice|priceOracle",
                    "risk_level": "medium",
                    "description": "依赖预言机价格",
                },
                "single_block_dependency": {
                    "pattern": r"block\.number.*require|require.*block\.number",
                    "risk_level": "medium",
                    "description": "单区块依赖可能被闪电贷利用",
                },
            }

            for risk_type, risk_info in flash_loan_patterns.items():
                matches = re.findall(risk_info["pattern"], content, re.IGNORECASE)
                if matches:
                    finding = {
                        "category": "flash_loan_risk",
                        "type": risk_type,
                        "risk_level": risk_info["risk_level"],
                        "description": risk_info["description"],
                        "count": len(matches),
                        "mitigation": self._get_flash_loan_mitigation(risk_type),
                    }
                    findings.append(finding)

                    if risk_info["risk_level"] in ["high", "critical"]:
                        security_issues.append(
                            {
                                "severity": risk_info["risk_level"],
                                "category": "flash_loan",
                                "title": risk_info["description"],
                                "count": len(matches),
                            }
                        )

            return {
                "findings": findings,
                "security_issues": security_issues,
                "flash_loan_risk_score": self._calculate_flash_loan_risk_score(findings),
            }

        except Exception as e:
            logger.error(f"闪电贷风险分析失败: {e}")
            return {"error": str(e), "findings": [], "security_issues": []}

    def _get_flash_loan_mitigation(self, risk_type: str) -> str:
        """获取闪电贷风险缓解建议"""
        mitigations = {
            "flash_loan_call": "实施多区块价格验证和时间锁机制",
            "price_manipulation": "使用TWAP价格或多个预言机源",
            "oracle_dependency": "实现预言机价格验证和异常检测",
            "single_block_dependency": "避免单区块内的复杂操作依赖",
        }
        return mitigations.get(risk_type, "实施通用的闪电贷保护措施")

    def _calculate_flash_loan_risk_score(self, findings: List[Dict]) -> float:
        """计算闪电贷风险评分"""
        if not findings:
            return 0.0

        score = 0.0
        risk_weights = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}

        for finding in findings:
            risk_level = finding.get("risk_level", "low")
            count = finding.get("count", 1)
            score += risk_weights.get(risk_level, 1.0) * count

        return min(100.0, score * 5)  # 乘以5放大评分

    def _analyze_oracle_risks(self, file_path: str) -> Dict[str, Any]:
        """分析预言机风险"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            findings = []
            security_issues = []

            # 预言机风险模式
            oracle_patterns = {
                "single_oracle": {
                    "pattern": r"oracle\.getPrice\(\)|priceOracle\.latestAnswer",
                    "risk_level": "medium",
                    "description": "依赖单一预言机源",
                },
                "stale_price_check": {
                    "pattern": r"updatedAt|timestamp.*oracle",
                    "risk_level": "low",
                    "description": "检测到价格时效性检查",
                },
                "chainlink_feed": {
                    "pattern": r"AggregatorV3Interface|latestRoundData",
                    "risk_level": "low",
                    "description": "使用Chainlink预言机",
                },
                "price_validation": {
                    "pattern": r"require.*price.*>.*0|price.*validation",
                    "risk_level": "low",
                    "description": "实现价格验证",
                },
            }

            for risk_type, risk_info in oracle_patterns.items():
                matches = re.findall(risk_info["pattern"], content, re.IGNORECASE)
                if matches:
                    finding = {
                        "category": "oracle_risk",
                        "type": risk_type,
                        "risk_level": risk_info["risk_level"],
                        "description": risk_info["description"],
                        "count": len(matches),
                    }
                    findings.append(finding)

                    if risk_info["risk_level"] in ["high", "critical"]:
                        security_issues.append(
                            {
                                "severity": risk_info["risk_level"],
                                "category": "oracle",
                                "title": risk_info["description"],
                                "count": len(matches),
                            }
                        )

            return {
                "findings": findings,
                "security_issues": security_issues,
                "oracle_risk_score": self._calculate_oracle_risk_score(findings),
            }

        except Exception as e:
            logger.error(f"预言机风险分析失败: {e}")
            return {"error": str(e), "findings": [], "security_issues": []}

    def _calculate_oracle_risk_score(self, findings: List[Dict]) -> float:
        """计算预言机风险评分"""
        if not findings:
            return 0.0

        # 单一预言机风险权重更高
        single_oracle_count = sum(
            f.get("count", 0) for f in findings if f.get("type") == "single_oracle"
        )
        validation_count = sum(
            f.get("count", 0) for f in findings if "validation" in f.get("type", "")
        )

        risk_score = single_oracle_count * 20  # 单一预言机高风险
        risk_score -= validation_count * 5  # 验证机制降低风险

        return max(0.0, min(100.0, risk_score))

    def _analyze_governance_risks(self, file_path: str) -> Dict[str, Any]:
        """分析治理风险"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            findings = []
            security_issues = []

            # 治理风险模式
            governance_patterns = {
                "centralized_control": {
                    "pattern": r"onlyOwner|onlyAdmin|\_owner",
                    "risk_level": "high",
                    "description": "存在中心化控制风险",
                },
                "timelock_protection": {
                    "pattern": r"timelock|delay.*execute",
                    "risk_level": "low",
                    "description": "实现时间锁保护",
                },
                "governance_voting": {
                    "pattern": r"vote|quorum|proposal",
                    "risk_level": "low",
                    "description": "实现治理投票机制",
                },
                "emergency_pause": {
                    "pattern": r"pause|emergency|circuit.*breaker",
                    "risk_level": "medium",
                    "description": "存在紧急暂停机制",
                },
            }

            for risk_type, risk_info in governance_patterns.items():
                matches = re.findall(risk_info["pattern"], content, re.IGNORECASE)
                if matches:
                    finding = {
                        "category": "governance_risk",
                        "type": risk_type,
                        "risk_level": risk_info["risk_level"],
                        "description": risk_info["description"],
                        "count": len(matches),
                    }
                    findings.append(finding)

                    if risk_info["risk_level"] in ["high", "critical"]:
                        security_issues.append(
                            {
                                "severity": risk_info["risk_level"],
                                "category": "governance",
                                "title": risk_info["description"],
                                "count": len(matches),
                            }
                        )

            return {
                "findings": findings,
                "security_issues": security_issues,
                "governance_risk_score": self._calculate_governance_risk_score(findings),
            }

        except Exception as e:
            logger.error(f"治理风险分析失败: {e}")
            return {"error": str(e), "findings": [], "security_issues": []}

    def _calculate_governance_risk_score(self, findings: List[Dict]) -> float:
        """计算治理风险评分"""
        if not findings:
            return 0.0

        centralized_count = sum(
            f.get("count", 0) for f in findings if f.get("type") == "centralized_control"
        )
        protection_count = sum(
            f.get("count", 0)
            for f in findings
            if f.get("type") in ["timelock_protection", "governance_voting"]
        )

        risk_score = centralized_count * 25  # 中心化控制高风险
        risk_score -= protection_count * 10  # 保护机制降低风险

        return max(0.0, min(100.0, risk_score))

    def _analyze_liquidity_risks(self, file_path: str) -> Dict[str, Any]:
        """分析流动性风险"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            findings = []
            security_issues = []

            # 流动性风险模式
            liquidity_patterns = {
                "slippage_protection": {
                    "pattern": r"slippage|minAmount|amountOutMin",
                    "risk_level": "low",
                    "description": "实现滑点保护",
                },
                "liquidity_lock": {
                    "pattern": r"lockLiquidity|liquidityLock",
                    "risk_level": "low",
                    "description": "实现流动性锁定",
                },
                "impermanent_loss": {
                    "pattern": r"impermanent.*loss|IL.*protection",
                    "risk_level": "medium",
                    "description": "涉及无常损失风险",
                },
                "large_withdrawal": {
                    "pattern": r"maxWithdraw|withdrawLimit",
                    "risk_level": "medium",
                    "description": "存在大额提取限制",
                },
            }

            for risk_type, risk_info in liquidity_patterns.items():
                matches = re.findall(risk_info["pattern"], content, re.IGNORECASE)
                if matches:
                    finding = {
                        "category": "liquidity_risk",
                        "type": risk_type,
                        "risk_level": risk_info["risk_level"],
                        "description": risk_info["description"],
                        "count": len(matches),
                    }
                    findings.append(finding)

            return {
                "findings": findings,
                "security_issues": security_issues,
                "liquidity_risk_score": self._calculate_liquidity_risk_score(findings),
            }

        except Exception as e:
            logger.error(f"流动性风险分析失败: {e}")
            return {"error": str(e), "findings": [], "security_issues": []}

    def _calculate_liquidity_risk_score(self, findings: List[Dict]) -> float:
        """计算流动性风险评分"""
        if not findings:
            return 50.0  # 默认中等风险

        protection_count = sum(
            f.get("count", 0)
            for f in findings
            if "protection" in f.get("type", "") or "lock" in f.get("type", "")
        )
        risk_count = sum(
            f.get("count", 0) for f in findings if f.get("risk_level") in ["medium", "high"]
        )

        risk_score = 50.0  # 基础分数
        risk_score += risk_count * 15  # 风险因素增加风险
        risk_score -= protection_count * 10  # 保护机制降低风险

        return max(0.0, min(100.0, risk_score))

    def _analyze_economic_model(self, file_path: str) -> Dict[str, Any]:
        """分析经济模型"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            economic_features = {
                "token_economics": self._analyze_token_economics(content),
                "incentive_mechanisms": self._analyze_incentives(content),
                "fee_structure": self._analyze_fee_structure(content),
                "reward_distribution": self._analyze_rewards(content),
            }

            return {
                "economic_features": economic_features,
                "model_complexity": self._calculate_model_complexity(economic_features),
                "sustainability_score": self._calculate_sustainability_score(economic_features),
            }

        except Exception as e:
            logger.error(f"经济模型分析失败: {e}")
            return {"error": str(e)}

    def _analyze_token_economics(self, content: str) -> Dict[str, Any]:
        """分析代币经济学"""
        features = {
            "minting": len(re.findall(r"mint|\_mint", content, re.IGNORECASE)),
            "burning": len(re.findall(r"burn|\_burn", content, re.IGNORECASE)),
            "supply_control": len(re.findall(r"totalSupply|maxSupply", content, re.IGNORECASE)),
            "distribution": len(re.findall(r"distribute|airdrop", content, re.IGNORECASE)),
        }
        return features

    def _analyze_incentives(self, content: str) -> Dict[str, Any]:
        """分析激励机制"""
        features = {
            "staking_rewards": len(
                re.findall(r"stakingReward|stakeReward", content, re.IGNORECASE)
            ),
            "liquidity_mining": len(
                re.findall(r"liquidityMining|farmReward", content, re.IGNORECASE)
            ),
            "governance_rewards": len(
                re.findall(r"governanceReward|voteReward", content, re.IGNORECASE)
            ),
            "penalty_mechanisms": len(re.findall(r"penalty|slash|fine", content, re.IGNORECASE)),
        }
        return features

    def _analyze_fee_structure(self, content: str) -> Dict[str, Any]:
        """分析费用结构"""
        features = {
            "trading_fees": len(re.findall(r"tradingFee|swapFee", content, re.IGNORECASE)),
            "protocol_fees": len(re.findall(r"protocolFee|platformFee", content, re.IGNORECASE)),
            "withdrawal_fees": len(re.findall(r"withdrawFee|exitFee", content, re.IGNORECASE)),
            "dynamic_fees": len(re.findall(r"dynamicFee|variableFee", content, re.IGNORECASE)),
        }
        return features

    def _analyze_rewards(self, content: str) -> Dict[str, Any]:
        """分析奖励分配"""
        features = {
            "reward_calculation": len(
                re.findall(r"calculateReward|rewardRate", content, re.IGNORECASE)
            ),
            "compound_rewards": len(re.findall(r"compound|autocompound", content, re.IGNORECASE)),
            "vesting": len(re.findall(r"vesting|lockup", content, re.IGNORECASE)),
            "early_exit": len(re.findall(r"earlyExit|emergencyWithdraw", content, re.IGNORECASE)),
        }
        return features

    def _calculate_model_complexity(self, features: Dict[str, Dict]) -> float:
        """计算模型复杂度"""
        total_features = sum(sum(f.values()) for f in features.values())
        return min(100.0, total_features * 2)

    def _calculate_sustainability_score(self, features: Dict[str, Dict]) -> float:
        """计算可持续性评分"""
        # 基于代币经济学特征计算可持续性
        token_econ = features.get("token_economics", {})
        incentives = features.get("incentive_mechanisms", {})

        sustainability = 50.0  # 基础分数

        # 供应控制机制加分
        if token_econ.get("supply_control", 0) > 0:
            sustainability += 10
        if token_econ.get("burning", 0) > 0:
            sustainability += 15

        # 多样化激励机制加分
        incentive_types = sum(1 for v in incentives.values() if v > 0)
        sustainability += incentive_types * 5

        return min(100.0, sustainability)

    def _perform_risk_assessment(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """执行综合风险评估"""
        try:
            # 收集各类风险评分
            flash_loan_score = 0.0
            oracle_score = 0.0
            governance_score = 0.0
            liquidity_score = 0.0

            # 从findings中提取风险评分
            for finding in result.get("findings", []):
                if finding.get("category") == "flash_loan_risk":
                    flash_loan_score = max(flash_loan_score, self._get_finding_risk_score(finding))
                elif finding.get("category") == "oracle_risk":
                    oracle_score = max(oracle_score, self._get_finding_risk_score(finding))
                elif finding.get("category") == "governance_risk":
                    governance_score = max(governance_score, self._get_finding_risk_score(finding))
                elif finding.get("category") == "liquidity_risk":
                    liquidity_score = max(liquidity_score, self._get_finding_risk_score(finding))

            # 计算综合风险评分
            risk_scores = {
                "flash_loan_risk": flash_loan_score,
                "oracle_risk": oracle_score,
                "governance_risk": governance_score,
                "liquidity_risk": liquidity_score,
            }

            # 加权平均计算总风险
            weights = {
                "flash_loan_risk": 0.3,
                "oracle_risk": 0.25,
                "governance_risk": 0.25,
                "liquidity_risk": 0.2,
            }

            total_risk_score = sum(risk_scores[risk] * weights[risk] for risk in risk_scores)

            # 风险等级分类
            if total_risk_score >= 80:
                risk_level = "critical"
            elif total_risk_score >= 60:
                risk_level = "high"
            elif total_risk_score >= 40:
                risk_level = "medium"
            elif total_risk_score >= 20:
                risk_level = "low"
            else:
                risk_level = "minimal"

            return {
                "individual_risks": risk_scores,
                "total_risk_score": total_risk_score,
                "risk_level": risk_level,
                "risk_factors": len(result.get("security_issues", [])),
                "mitigation_priority": self._get_mitigation_priority(risk_scores),
            }

        except Exception as e:
            logger.error(f"风险评估失败: {e}")
            return {"error": str(e)}

    def _get_finding_risk_score(self, finding: Dict[str, Any]) -> float:
        """从finding中提取风险评分"""
        risk_level = finding.get("risk_level", "low")
        count = finding.get("count", 1)

        base_scores = {"critical": 25, "high": 20, "medium": 15, "low": 10}
        return min(100.0, base_scores.get(risk_level, 10) * count)

    def _get_mitigation_priority(self, risk_scores: Dict[str, float]) -> List[str]:
        """获取风险缓解优先级"""
        # 按风险评分排序
        sorted_risks = sorted(risk_scores.items(), key=lambda x: x[1], reverse=True)
        return [risk[0] for risk in sorted_risks if risk[1] > 30]  # 只返回高风险项

    def _generate_defi_summary(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """生成DeFi分析摘要"""
        try:
            protocol_info = result.get("protocol_info", {})
            risk_analysis = result.get("risk_analysis", {})
            economic_analysis = result.get("economic_analysis", {})

            summary = {
                "file_name": protocol_info.get("file_name", "unknown"),
                "protocol_type": protocol_info.get("primary_type", "unknown"),
                "confidence": protocol_info.get("confidence", 0.0),
                "total_findings": len(result.get("findings", [])),
                "security_issues_count": len(result.get("security_issues", [])),
                "risk_level": risk_analysis.get("risk_level", "unknown"),
                "total_risk_score": risk_analysis.get("total_risk_score", 0.0),
                "economic_complexity": economic_analysis.get("model_complexity", 0.0),
                "sustainability_score": economic_analysis.get("sustainability_score", 0.0),
                "overall_grade": self._calculate_overall_grade(
                    risk_analysis.get("total_risk_score", 0.0),
                    economic_analysis.get("sustainability_score", 50.0),
                ),
            }

            return summary

        except Exception as e:
            logger.error(f"DeFi摘要生成失败: {e}")
            return {"error": str(e)}

    def _calculate_overall_grade(self, risk_score: float, sustainability_score: float) -> str:
        """计算总体评级"""
        # 风险评分越高越差(0-100)，可持续性评分越高越好(0-100)
        overall_score = (100 - risk_score + sustainability_score) / 2

        if overall_score >= 85:
            return "A"
        if overall_score >= 75:
            return "B"
        if overall_score >= 65:
            return "C"
        if overall_score >= 50:
            return "D"
        return "F"
