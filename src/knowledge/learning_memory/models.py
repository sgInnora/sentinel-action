"""
Learning Memory Data Models
-------------------------

Data models for learning memory system.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Union


class ExperienceType(StrEnum):
    """Types of learning experiences"""

    ANALYSIS = "analysis"
    DEBUGGING = "debugging"
    PATTERN_RECOGNITION = "pattern_recognition"
    ERROR_CORRECTION = "error_correction"
    FEATURE_DISCOVERY = "feature_discovery"
    USER_FEEDBACK = "user_feedback"
    EXPERIMENT = "experiment"


class LearningOutcome(StrEnum):
    """Outcomes of learning experiences"""

    SUCCESS = "success"
    PARTIAL_SUCCESS = "partial_success"
    FAILURE = "failure"
    INCONCLUSIVE = "inconclusive"
    PENDING = "pending"


@dataclass
class LearningExperience:
    """A learning experience record"""

    id: str
    """Unique identifier for the experience"""

    type: ExperienceType
    """Type of learning experience"""

    input_data: str
    """The input that triggered the experience"""

    actions_taken: List[str]
    """Actions taken during the experience"""

    outcome: LearningOutcome
    """Result of the experience"""

    lessons: List[str]
    """Lessons learned from the experience"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """When the experience occurred"""

    context: Dict[str, Any] = field(default_factory=dict)
    """Context information"""

    confidence: float = 1.0
    """Confidence in the lessons learned (0.0 to 1.0)"""

    source_knowledge_ids: List[str] = field(default_factory=list)
    """IDs of knowledge entries that influenced this experience"""

    generated_knowledge_ids: List[str] = field(default_factory=list)
    """IDs of knowledge entries generated from this experience"""

    tags: List[str] = field(default_factory=list)
    """Tags for categorization"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """Additional metadata"""

    @classmethod
    def create(
        cls,
        type: Union[ExperienceType, str],
        input_data: str,
        actions_taken: List[str],
        outcome: Union[LearningOutcome, str],
        lessons: List[str],
        context: Dict[str, Any] = None,
        confidence: float = 1.0,
        source_knowledge_ids: List[str] = None,
        tags: List[str] = None,
        metadata: Dict[str, Any] = None,
    ) -> "LearningExperience":
        """
        Create a new learning experience

        Args:
            type: Experience type
            input_data: Input that triggered the experience
            actions_taken: Actions taken during the experience
            outcome: Result of the experience
            lessons: Lessons learned
            context: Optional context information
            confidence: Confidence in the lessons learned
            source_knowledge_ids: IDs of source knowledge entries
            tags: Optional tags
            metadata: Optional metadata

        Returns:
            New LearningExperience instance
        """
        # Convert string to enum if needed
        if isinstance(type, str):
            type = ExperienceType(type)

        if isinstance(outcome, str):
            outcome = LearningOutcome(outcome)

        # Generate unique ID
        experience_id = str(uuid.uuid4())

        return cls(
            id=experience_id,
            type=type,
            input_data=input_data,
            actions_taken=actions_taken,
            outcome=outcome,
            lessons=lessons,
            context=context or {},
            confidence=confidence,
            source_knowledge_ids=source_knowledge_ids or [],
            generated_knowledge_ids=[],
            tags=tags or [],
            metadata=metadata or {},
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage"""
        return {
            "id": self.id,
            "type": self.type.value,
            "input_data": self.input_data,
            "actions_taken": self.actions_taken,
            "outcome": self.outcome.value,
            "lessons": self.lessons,
            "created_at": self.created_at,
            "context": self.context,
            "confidence": self.confidence,
            "source_knowledge_ids": self.source_knowledge_ids,
            "generated_knowledge_ids": self.generated_knowledge_ids,
            "tags": self.tags,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LearningExperience":
        """Create from dictionary"""
        return cls(
            id=data["id"],
            type=ExperienceType(data["type"]),
            input_data=data["input_data"],
            actions_taken=data["actions_taken"],
            outcome=LearningOutcome(data["outcome"]),
            lessons=data["lessons"],
            created_at=data["created_at"],
            context=data.get("context", {}),
            confidence=data.get("confidence", 1.0),
            source_knowledge_ids=data.get("source_knowledge_ids", []),
            generated_knowledge_ids=data.get("generated_knowledge_ids", []),
            tags=data.get("tags", []),
            metadata=data.get("metadata", {}),
        )
