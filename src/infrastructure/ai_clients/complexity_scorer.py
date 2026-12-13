"""
Semantic Complexity Scorer for Innora-Sentinel AI Routing

Features:
- Multi-dimensional complexity scoring
- LLM routing optimization
"""

import logging
import math
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


@dataclass
class ComplexityResult:
    """Complexity scoring result"""

    score: float
    dimensions: Dict[str, float]
    reasoning_type: Optional[str]


class SemanticComplexityScorer:
    """
    Semantic Complexity Scorer

    Evaluates query complexity across multiple dimensions:
    - Length complexity
    - Rare word density
    - Syntactic structure depth
    - Semantic entity density
    - Reasoning pattern detection
    """

    def __init__(self) -> None:
        # Weights for each dimension
        self.weights = {
            "length": 0.15,
            "rare_word": 0.25,
            "syntactic": 0.20,
            "semantic": 0.25,
            "reasoning": 0.15,
        }

        # Reasoning patterns (Chinese + English)
        self.reasoning_patterns = {
            "analysis": ["分析", "分析", "analyze", "analysis"],
            "comparison": ["比较", "对比", "compare", "contrast"],
            "causation": ["因果", "原因", "cause", "reason", "why"],
            "proof": ["证明", "验证", "prove", "verify"],
            "evaluation": ["评估", "评价", "evaluate", "assess"],
            "synthesis": ["综合", "总结", "synthesize", "summarize"],
        }

    def score(self, query: str) -> ComplexityResult:
        """
        Calculate complexity score

        Args:
            query: Input query string

        Returns:
            ComplexityResult with score and dimensions
        """
        if not query:
            return ComplexityResult(score=0.0, dimensions={}, reasoning_type=None)

        # Calculate each dimension
        dimensions = {
            "length": self._length_score(query),
            "rare_word": self._rare_word_score(query),
            "syntactic": self._syntactic_score(query),
            "semantic": self._semantic_score(query),
            "reasoning": self._reasoning_score(query),
        }

        # Calculate weighted total
        total = sum(dimensions[k] * self.weights[k] for k in self.weights)

        # Detect reasoning type
        reasoning_type = self._detect_reasoning_type(query)

        return ComplexityResult(
            score=round(total, 4), dimensions=dimensions, reasoning_type=reasoning_type
        )

    def _length_score(self, query: str) -> float:
        """Calculate length complexity"""
        # Simple word count approximation
        tokens = query.split()
        token_count = len(tokens)

        # Normalize: 50 tokens = simple, 500+ = very complex
        normalized = min(token_count / 500.0, 1.0)
        return normalized

    def _rare_word_score(self, query: str) -> float:
        """
        Calculate rare word density

        This is a simplified version. In production,
        would use actual vocabulary frequency data.
        """
        tokens = query.split()

        if not tokens:
            return 0.0

        # Estimate rarity by word length
        # Longer words tend to be more specific/technical
        long_words = sum(1 for t in tokens if len(t) > 8)
        rare_ratio = long_words / len(tokens)

        # Also check for technical patterns
        technical_patterns = [
            r"\d+",  # Numbers
            r"[A-Z]{2,}",  # Acronyms
            r"[a-z]+://",  # URLs
            r"0x[a-fA-F0-9]+",  # Hex
        ]

        technical_count = 0
        for pattern in technical_patterns:
            technical_count += len(re.findall(pattern, query))

        technical_ratio = min(technical_count / len(tokens), 1.0)

        return rare_ratio * 0.6 + technical_ratio * 0.4

    def _syntactic_score(self, query: str) -> float:
        """Calculate syntactic complexity"""
        # Simple approximation using punctuation and conjunctions

        # Count sentence separators
        separators = query.count(".") + query.count("，") + query.count("。")
        separators += query.count(";") + query.count("；")

        # Count conjunctions
        conjunctions = query.count(" and ") + query.count(" or ")
        conjunctions += query.count(" 和 ") + query.count(" 或 ")
        conjunctions += query.count("但是") + query.count(" however ")

        # Complex patterns
        complex_patterns = [
            r"\(.*\)",  # Parentheses
            r"\[.*\]",  # Brackets
            r"'s.*'s",  # Possessives
        ]

        complex_count = sum(len(re.findall(p, query)) for p in complex_patterns)

        # Calculate score
        complexity = separators / 2 + conjunctions * 2 + complex_count * 3
        normalized = min(complexity / 20.0, 1.0)

        return normalized

    def _semantic_score(self, query: str) -> float:
        """Calculate semantic density"""
        # Estimate entities and relationships

        # Named entities patterns
        entity_patterns = [
            r"[A-Z][a-z]+\s[A-Z][a-z]+",  # Person names
            r"\d{4}-\d{2}-\d{2}",  # Dates
            r"\$\d+",  # Money
            r"\d+%",  # Percentages
            r"(https?://|www\.)",  # URLs
        ]

        entity_count = 0
        for pattern in entity_patterns:
            entity_count += len(re.findall(pattern, query))

        # Technical terms (simple heuristic)
        tech_terms = [
            "algorithm",
            "encryption",
            "API",
            "database",
            "algorithm",
            "量子",
            "加密",
            "算法",
            "协议",
        ]

        tech_count = sum(query.lower().count(t.lower()) for t in tech_terms)

        # Calculate density
        tokens = len(query.split())
        density = (entity_count * 2 + tech_count) / max(tokens, 1)

        return min(density / 2.0, 1.0)

    def _reasoning_score(self, query: str) -> float:
        """Calculate reasoning complexity"""
        query_lower = query.lower()

        matches = 0
        for reasoning_type, patterns in self.reasoning_patterns.items():
            for pattern in patterns:
                if pattern.lower() in query_lower:
                    matches += 1
                    break

        return min(matches / 3.0, 1.0)

    def _detect_reasoning_type(self, query: str) -> Optional[str]:
        """Detect primary reasoning type"""
        query_lower = query.lower()

        for reasoning_type, patterns in self.reasoning_patterns.items():
            for pattern in patterns:
                if pattern.lower() in query_lower:
                    return reasoning_type

        return None

    def get_routing_hint(self, score: float) -> str:
        """
        Get routing hint based on complexity score

        Args:
            score: Complexity score (0-1)

        Returns:
            Recommended model tier
        """
        if score < 0.3:
            return "fast"  # Fast model, simple tasks
        if score < 0.6:
            return "balanced"  # Balanced model
        if score < 0.8:
            return "smart"  # Advanced model
        return "expert"  # Expert/Reasoning model


# Usage example
if __name__ == "__main__":
    scorer = SemanticComplexityScorer()

    test_queries = [
        "What is 2+2?",  # Simple
        "Compare machine learning and deep learning",  # Comparison
        "Analyze the quantum entanglement phenomenon and explain Bell's inequality",  # Complex
    ]

    for query in test_queries:
        result = scorer.score(query)
        print(f"\nQuery: {query}")
        print(f"Score: {result.score}")
        print(f"Type: {result.reasoning_type}")
        print(f"Hint: {scorer.get_routing_hint(result.score)}")
