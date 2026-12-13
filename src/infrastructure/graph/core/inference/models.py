"""
推理结果模型

提供推理引擎的基础数据模型，包括推理结果的定义和序列化方法。
"""

import json
import time
from typing import Any, Dict, List


class InferenceResult:
    """推理结果类"""

    def __init__(
        self,
        conclusion: Any,
        confidence: float = 1.0,
        evidence: List[Any] = None,
        explanation: str = "",
        inference_type: str = "unknown",
    ):
        """
        初始化推理结果

        Args:
            conclusion: 推理结论
            confidence: 置信度 (0-1)
            evidence: 支持证据列表
            explanation: 推理解释
            inference_type: 推理类型
        """
        self.conclusion = conclusion
        self.confidence = confidence
        self.evidence = evidence or []
        self.explanation = explanation
        self.inference_type = inference_type
        self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "conclusion": self.conclusion,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "inference_type": self.inference_type,
            "timestamp": self.timestamp,
        }

    def to_json(self) -> str:
        """转换为JSON字符串"""
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InferenceResult":
        """从字典创建推理结果"""
        result = cls(
            conclusion=data.get("conclusion"),
            confidence=data.get("confidence", 1.0),
            evidence=data.get("evidence", []),
            explanation=data.get("explanation", ""),
            inference_type=data.get("inference_type", "unknown"),
        )

        if "timestamp" in data:
            result.timestamp = data["timestamp"]

        return result
