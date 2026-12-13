"""
Security Training — 安全培训模块
====================================

对标: Veracode Security Labs, Snyk Learn, Checkmarx Codebashing
目标: 开发者安全培训，提升安全意识
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class TrainingLevel(StrEnum):
    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"
    EXPERT = "expert"


class TrainingCategory(StrEnum):
    OWASP_TOP10 = "owasp_top10"
    MOBILE_SECURITY = "mobile_security"
    BINARY_ANALYSIS = "binary_analysis"
    CRYPTO = "crypto"
    SECRETS = "secrets"
    AI_SECURITY = "ai_security"
    SECURE_CODING = "secure_coding"
    COMPLIANCE = "compliance"


@dataclass
class TrainingModule:
    module_id: str
    title: str
    description: str
    category: TrainingCategory
    level: TrainingLevel
    duration_min: int = 30
    cwe_ids: list[str] = field(default_factory=list)
    content: str = ""
    quiz_questions: list[dict] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class TrainingProgress:
    user_id: str
    module_id: str
    started_at: str = ""
    completed_at: str = ""
    score: float = 0.0
    passed: bool = False
    attempts: int = 0


@dataclass
class QuizQuestion:
    question: str
    options: list[str]
    correct_answer: int
    explanation: str = ""


class SecurityTrainingManager:
    """安全培训管理器"""

    def __init__(self) -> None:
        self.modules: dict[str, TrainingModule] = {}
        self.progress: dict[str, list[TrainingProgress]] = {}

    def add_module(self, module: TrainingModule) -> bool:
        self.modules[module.module_id] = module
        return True

    def get_module(self, module_id: str) -> TrainingModule | None:
        return self.modules.get(module_id)

    def list_modules(
        self,
        category: TrainingCategory | None = None,
        level: TrainingLevel | None = None,
    ) -> list[TrainingModule]:
        modules = list(self.modules.values())
        if category:
            modules = [m for m in modules if m.category == category]
        if level:
            modules = [m for m in modules if m.level == level]
        return modules

    def start_training(self, user_id: str, module_id: str) -> TrainingProgress | None:
        module = self.modules.get(module_id)
        if not module:
            return None

        progress = TrainingProgress(
            user_id=user_id,
            module_id=module_id,
            started_at=datetime.now(UTC).isoformat(),
        )

        if user_id not in self.progress:
            self.progress[user_id] = []
        self.progress[user_id].append(progress)
        return progress

    def complete_training(
        self, user_id: str, module_id: str, score: float
    ) -> TrainingProgress | None:
        if user_id not in self.progress:
            return None

        for p in self.progress[user_id]:
            if p.module_id == module_id and not p.completed_at:
                p.completed_at = datetime.now(UTC).isoformat()
                p.score = score
                p.passed = score >= 0.7
                p.attempts += 1
                return p
        return None

    def get_user_progress(self, user_id: str) -> list[TrainingProgress]:
        return self.progress.get(user_id, [])

    def get_completed_modules(self, user_id: str) -> list[str]:
        return [p.module_id for p in self.progress.get(user_id, []) if p.completed_at]

    def calculate_completion_rate(self, user_id: str) -> float:
        completed = len(self.get_completed_modules(user_id))
        total = len(self.modules)
        return completed / total if total > 0 else 0.0

    def recommend_modules(self, user_id: str, cwe_id: str = "") -> list[TrainingModule]:
        """推荐培训模块"""
        completed = set(self.get_completed_modules(user_id))
        recommendations = []

        for module in self.modules.values():
            if module.module_id in completed:
                continue
            if cwe_id and cwe_id not in module.cwe_ids:
                continue
            # 检查前置条件
            if all(pre in completed for pre in module.prerequisites):
                recommendations.append(module)

        return recommendations

    def generate_quiz(self, module_id: str) -> list[dict]:
        """生成测验"""
        module = self.modules.get(module_id)
        if not module:
            return []
        return module.quiz_questions

    def grade_quiz(self, module_id: str, answers: list[int]) -> dict:
        """评分测验"""
        module = self.modules.get(module_id)
        if not module:
            return {"score": 0.0, "passed": False}

        correct = 0
        total = len(module.quiz_questions)
        for i, answer in enumerate(answers):
            if i < total and answer == module.quiz_questions[i]["correct_answer"]:
                correct += 1

        score = correct / total if total > 0 else 0.0
        return {
            "score": round(score, 2),
            "passed": score >= 0.7,
            "correct": correct,
            "total": total,
        }

    def stats(self) -> dict:
        by_category = {c.value: 0 for c in TrainingCategory}
        by_level = {l.value: 0 for l in TrainingLevel}
        for m in self.modules.values():
            by_category[m.category.value] += 1
            by_level[m.level.value] += 1
        return {
            "total_modules": len(self.modules),
            "by_category": by_category,
            "by_level": by_level,
            "total_users": len(self.progress),
        }

    @classmethod
    def load_default(cls) -> SecurityTrainingManager:
        """加载默认培训模块"""
        mgr = cls()
        defaults = [
            TrainingModule(
                "TRN-001",
                "OWASP Top 10: Injection",
                "Learn about injection vulnerabilities",
                TrainingCategory.OWASP_TOP10,
                TrainingLevel.BEGINNER,
                30,
                ["CWE-89", "CWE-78"],
                "Injection attacks occur when untrusted data is sent to an interpreter...",
                [
                    {
                        "question": "What is SQL injection?",
                        "options": ["A", "B", "C"],
                        "correct_answer": 0,
                    }
                ],
            ),
            TrainingModule(
                "TRN-002",
                "XSS Prevention",
                "Cross-site scripting prevention",
                TrainingCategory.OWASP_TOP10,
                TrainingLevel.BEGINNER,
                25,
                ["CWE-79"],
                "XSS allows attackers to inject scripts...",
                [{"question": "What is XSS?", "options": ["A", "B"], "correct_answer": 0}],
            ),
            TrainingModule(
                "TRN-003",
                "Mobile App Security",
                "MASVS fundamentals",
                TrainingCategory.MOBILE_SECURITY,
                TrainingLevel.INTERMEDIATE,
                45,
                ["CWE-798", "CWE-312"],
                "Mobile app security covers storage, crypto, network...",
                [{"question": "What is MASVS?", "options": ["A", "B"], "correct_answer": 0}],
            ),
            TrainingModule(
                "TRN-004",
                "Binary Analysis Basics",
                "Introduction to reverse engineering",
                TrainingCategory.BINARY_ANALYSIS,
                TrainingLevel.ADVANCED,
                60,
                ["CWE-119"],
                "Binary analysis involves disassembly, decompilation...",
                [{"question": "What is disassembly?", "options": ["A", "B"], "correct_answer": 0}],
            ),
            TrainingModule(
                "TRN-005",
                "Cryptographic Best Practices",
                "Secure crypto implementation",
                TrainingCategory.CRYPTO,
                TrainingLevel.INTERMEDIATE,
                40,
                ["CWE-327", "CWE-326"],
                "Use strong algorithms, proper key management...",
                [
                    {
                        "question": "Which hash is secure?",
                        "options": ["MD5", "SHA-256"],
                        "correct_answer": 1,
                    }
                ],
            ),
            TrainingModule(
                "TRN-006",
                "Secret Management",
                "Avoid hardcoded secrets",
                TrainingCategory.SECRETS,
                TrainingLevel.BEGINNER,
                20,
                ["CWE-798"],
                "Never hardcode secrets in source code...",
                [
                    {
                        "question": "Where to store secrets?",
                        "options": ["Code", "Vault"],
                        "correct_answer": 1,
                    }
                ],
            ),
            TrainingModule(
                "TRN-007",
                "AI Security",
                "Securing AI/LLM applications",
                TrainingCategory.AI_SECURITY,
                TrainingLevel.ADVANCED,
                50,
                ["CWE-1037", "CWE-913"],
                "AI security covers prompt injection, excessive agency...",
                [
                    {
                        "question": "What is prompt injection?",
                        "options": ["A", "B"],
                        "correct_answer": 0,
                    }
                ],
            ),
            TrainingModule(
                "TRN-008",
                "Secure Coding Practices",
                "General secure coding",
                TrainingCategory.SECURE_CODING,
                TrainingLevel.BEGINNER,
                35,
                ["CWE-20", "CWE-755"],
                "Input validation, error handling, secure defaults...",
                [
                    {
                        "question": "What is input validation?",
                        "options": ["A", "B"],
                        "correct_answer": 0,
                    }
                ],
            ),
        ]
        for m in defaults:
            mgr.add_module(m)
        return mgr
