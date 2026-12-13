"""
Learning Memory Implementation
---------------------------

Manages learning experiences and interfaces with knowledge base.
"""

import asyncio
import json
import logging
import os
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Type, Union

from ..knowledge_base import KnowledgeCategory, KnowledgeEntry, KnowledgeManager, KnowledgeSource
from .models import ExperienceType, LearningExperience, LearningOutcome


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class LearningMemoryError(Exception):
    """Base exception for learning memory errors"""

    pass


class LearningMemory:
    """Manager for learning experiences with knowledge base integration"""

    def __init__(
        self,
        knowledge_manager: Optional[KnowledgeManager] = None,
        storage_path: Optional[str] = None,
    ):
        """
        Initialize learning memory

        Args:
            knowledge_manager: Knowledge manager for integration
            storage_path: Path for file-based storage (optional)
        """
        self.knowledge_manager = knowledge_manager
        self.storage_path = storage_path

        # In-memory storage (will be persisted if storage_path is set)
        self.experiences: Dict[str, LearningExperience] = {}

        logger.info("Initialized LearningMemory")

    async def initialize(self) -> None:
        """
        Initialize memory and load experiences if available

        Raises:
            LearningMemoryError: On initialization error
        """
        try:
            # Load experiences from storage if available
            if self.storage_path and os.path.exists(self.storage_path):
                await self._load_experiences()

            logger.info(f"Learning memory initialized with {len(self.experiences)} experiences")

        except Exception as e:
            raise LearningMemoryError(f"Failed to initialize learning memory: {e!s}")

    async def _load_experiences(self) -> None:
        """
        Load experiences from storage

        Raises:
            LearningMemoryError: On load error
        """
        try:
            if not os.path.exists(self.storage_path):
                logger.warning(f"Storage path {self.storage_path} not found, skipping load")
                return

            with open(self.storage_path, encoding="utf-8") as f:
                data = json.load(f)

            # Load experiences
            experiences_data = data.get("experiences", {})
            self.experiences = {
                exp_id: LearningExperience.from_dict(exp_data)
                for exp_id, exp_data in experiences_data.items()
            }

            logger.info(
                f"Loaded {len(self.experiences)} learning experiences from {self.storage_path}"
            )

        except Exception as e:
            raise LearningMemoryError(f"Failed to load experiences: {e!s}")

    async def _save_experiences(self) -> None:
        """
        Save experiences to storage

        Raises:
            LearningMemoryError: On save error
        """
        if not self.storage_path:
            return

        try:
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)

            # Prepare data
            data = {
                "experiences": {exp_id: exp.to_dict() for exp_id, exp in self.experiences.items()},
                "last_updated": datetime.now().isoformat(),
            }

            # Save to file
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.debug(
                f"Saved {len(self.experiences)} learning experiences to {self.storage_path}"
            )

        except Exception as e:
            raise LearningMemoryError(f"Failed to save experiences: {e!s}")

    async def add_experience(
        self, experience: LearningExperience, generate_knowledge: bool = True
    ) -> str:
        """
        Add a learning experience

        Args:
            experience: Learning experience to add
            generate_knowledge: Whether to generate knowledge entries

        Returns:
            Experience ID

        Raises:
            LearningMemoryError: On add error
        """
        try:
            # Store experience in memory
            self.experiences[experience.id] = experience

            # Generate knowledge entries if requested
            if generate_knowledge and self.knowledge_manager:
                knowledge_ids = await self._generate_knowledge_from_experience(experience)

                # Update experience with generated knowledge IDs
                experience.generated_knowledge_ids = knowledge_ids
                self.experiences[experience.id] = experience

            # Save experiences to storage
            await self._save_experiences()

            logger.debug(
                f"Added learning experience {experience.id} of type {experience.type.value}"
            )
            return experience.id

        except Exception as e:
            raise LearningMemoryError(f"Failed to add learning experience: {e!s}")

    async def _generate_knowledge_from_experience(
        self, experience: LearningExperience
    ) -> List[str]:
        """
        Generate knowledge entries from experience

        Args:
            experience: Learning experience

        Returns:
            List of generated knowledge entry IDs

        Raises:
            LearningMemoryError: On generation error
        """
        if not self.knowledge_manager:
            return []

        knowledge_ids = []

        try:
            # Generate a knowledge entry for each lesson
            for lesson in experience.lessons:
                # Skip empty lessons
                if not lesson.strip():
                    continue

                # Create knowledge entry
                entry = KnowledgeEntry.create(
                    content=lesson,
                    category=KnowledgeCategory.EXPERIENCE,
                    source=KnowledgeSource.LEARNING,
                    confidence=experience.confidence,
                    tags=[experience.type.value, experience.outcome.value] + experience.tags,
                    metadata={
                        "experience_id": experience.id,
                        "experience_type": experience.type.value,
                        "experience_outcome": experience.outcome.value,
                    },
                )

                # Add to knowledge base
                entry_id = await self.knowledge_manager.add_entry(entry)
                knowledge_ids.append(entry_id)

            logger.debug(
                f"Generated {len(knowledge_ids)} knowledge entries from experience {experience.id}"
            )
            return knowledge_ids

        except Exception as e:
            logger.error(f"Failed to generate knowledge from experience: {e!s}")
            return knowledge_ids  # Return any successfully generated IDs

    async def get_experience(self, experience_id: str) -> Optional[LearningExperience]:
        """
        Get a learning experience by ID

        Args:
            experience_id: Experience ID

        Returns:
            Learning experience if found, None otherwise
        """
        return self.experiences.get(experience_id)

    async def delete_experience(
        self, experience_id: str, delete_generated_knowledge: bool = False
    ) -> bool:
        """
        Delete a learning experience

        Args:
            experience_id: Experience ID
            delete_generated_knowledge: Whether to delete generated knowledge entries

        Returns:
            True if deletion succeeded, False if experience not found

        Raises:
            LearningMemoryError: On delete error
        """
        try:
            # Check if experience exists
            if experience_id not in self.experiences:
                return False

            # Get experience
            experience = self.experiences[experience_id]

            # Delete generated knowledge if requested
            if delete_generated_knowledge and self.knowledge_manager:
                for knowledge_id in experience.generated_knowledge_ids:
                    try:
                        await self.knowledge_manager.delete_entry(knowledge_id)
                    except Exception as e:
                        logger.warning(f"Failed to delete knowledge entry {knowledge_id}: {e!s}")

            # Delete experience from memory
            del self.experiences[experience_id]

            # Save experiences to storage
            await self._save_experiences()

            logger.debug(f"Deleted learning experience {experience_id}")
            return True

        except Exception as e:
            raise LearningMemoryError(f"Failed to delete learning experience: {e!s}")

    async def get_experiences_by_type(
        self, experience_type: Union[ExperienceType, str]
    ) -> List[LearningExperience]:
        """
        Get experiences by type

        Args:
            experience_type: Type to filter by

        Returns:
            List of matching experiences

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Convert string to enum if needed
            if isinstance(experience_type, str):
                experience_type = ExperienceType(experience_type)

            # Filter experiences
            return [exp for exp in self.experiences.values() if exp.type == experience_type]

        except Exception as e:
            raise LearningMemoryError(f"Failed to get experiences by type: {e!s}")

    async def get_experiences_by_outcome(
        self, outcome: Union[LearningOutcome, str]
    ) -> List[LearningExperience]:
        """
        Get experiences by outcome

        Args:
            outcome: Outcome to filter by

        Returns:
            List of matching experiences

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Convert string to enum if needed
            if isinstance(outcome, str):
                outcome = LearningOutcome(outcome)

            # Filter experiences
            return [exp for exp in self.experiences.values() if exp.outcome == outcome]

        except Exception as e:
            raise LearningMemoryError(f"Failed to get experiences by outcome: {e!s}")

    async def get_experiences_by_tag(self, tag: str) -> List[LearningExperience]:
        """
        Get experiences by tag

        Args:
            tag: Tag to filter by

        Returns:
            List of matching experiences

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Filter experiences
            return [exp for exp in self.experiences.values() if tag in exp.tags]

        except Exception as e:
            raise LearningMemoryError(f"Failed to get experiences by tag: {e!s}")

    async def search_experiences(self, query: str, limit: int = 10) -> List[LearningExperience]:
        """
        Search for experiences by content

        Args:
            query: Search query
            limit: Maximum number of results

        Returns:
            List of matching experiences

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Simple text search for now
            query = query.lower()

            # Score experiences based on matches
            scored_experiences = []
            for exp in self.experiences.values():
                score = 0

                # Check input data
                if query in exp.input_data.lower():
                    score += 3

                # Check lessons
                for lesson in exp.lessons:
                    if query in lesson.lower():
                        score += 2

                # Check actions
                for action in exp.actions_taken:
                    if query in action.lower():
                        score += 1

                # Check tags
                for tag in exp.tags:
                    if query in tag.lower():
                        score += 1

                if score > 0:
                    scored_experiences.append((exp, score))

            # Sort by score (descending)
            scored_experiences.sort(key=lambda x: x[1], reverse=True)

            # Return limited number of experiences
            return [exp for exp, _ in scored_experiences[:limit]]

        except Exception as e:
            raise LearningMemoryError(f"Failed to search experiences: {e!s}")

    async def get_recent_experiences(
        self,
        limit: int = 10,
        experience_type: Optional[Union[ExperienceType, str]] = None,
        outcome: Optional[Union[LearningOutcome, str]] = None,
    ) -> List[LearningExperience]:
        """
        Get recent experiences

        Args:
            limit: Maximum number of results
            experience_type: Optional type filter
            outcome: Optional outcome filter

        Returns:
            List of recent experiences

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Convert strings to enums if needed
            if isinstance(experience_type, str):
                experience_type = ExperienceType(experience_type)

            if isinstance(outcome, str):
                outcome = LearningOutcome(outcome)

            # Filter experiences
            filtered = list(self.experiences.values())

            if experience_type:
                filtered = [exp for exp in filtered if exp.type == experience_type]

            if outcome:
                filtered = [exp for exp in filtered if exp.outcome == outcome]

            # Sort by creation time (most recent first)
            filtered.sort(key=lambda x: x.created_at, reverse=True)

            # Return limited number of experiences
            return filtered[:limit]

        except Exception as e:
            raise LearningMemoryError(f"Failed to get recent experiences: {e!s}")

    async def count_experiences(
        self,
        experience_type: Optional[Union[ExperienceType, str]] = None,
        outcome: Optional[Union[LearningOutcome, str]] = None,
        tags: Optional[List[str]] = None,
    ) -> int:
        """
        Count experiences

        Args:
            experience_type: Optional type filter
            outcome: Optional outcome filter
            tags: Optional tag filter

        Returns:
            Experience count

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Convert strings to enums if needed
            if isinstance(experience_type, str):
                experience_type = ExperienceType(experience_type)

            if isinstance(outcome, str):
                outcome = LearningOutcome(outcome)

            # Start with all experiences
            filtered = list(self.experiences.values())

            # Apply filters
            if experience_type:
                filtered = [exp for exp in filtered if exp.type == experience_type]

            if outcome:
                filtered = [exp for exp in filtered if exp.outcome == outcome]

            if tags:
                tag_set = set(tags)
                filtered = [exp for exp in filtered if any(tag in tag_set for tag in exp.tags)]

            return len(filtered)

        except Exception as e:
            raise LearningMemoryError(f"Failed to count experiences: {e!s}")

    async def record_successful_experience(
        self,
        experience_type: Union[ExperienceType, str],
        input_data: str,
        actions_taken: List[str],
        lessons: List[str],
        context: Dict[str, Any] = None,
        source_knowledge_ids: List[str] = None,
        tags: List[str] = None,
    ) -> str:
        """
        Record a successful learning experience

        Args:
            experience_type: Type of experience
            input_data: Input data
            actions_taken: Actions taken
            lessons: Lessons learned
            context: Optional context information
            source_knowledge_ids: Optional source knowledge IDs
            tags: Optional tags

        Returns:
            Experience ID

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Create experience
            experience = LearningExperience.create(
                type=experience_type,
                input_data=input_data,
                actions_taken=actions_taken,
                outcome=LearningOutcome.SUCCESS,
                lessons=lessons,
                context=context,
                confidence=1.0,  # High confidence for successful experiences
                source_knowledge_ids=source_knowledge_ids,
                tags=tags,
            )

            # Add experience
            return await self.add_experience(experience)

        except Exception as e:
            raise LearningMemoryError(f"Failed to record successful experience: {e!s}")

    async def record_failed_experience(
        self,
        experience_type: Union[ExperienceType, str],
        input_data: str,
        actions_taken: List[str],
        lessons: List[str],
        context: Dict[str, Any] = None,
        source_knowledge_ids: List[str] = None,
        tags: List[str] = None,
        confidence: float = 0.7,  # Lower default confidence for failed experiences
    ) -> str:
        """
        Record a failed learning experience

        Args:
            experience_type: Type of experience
            input_data: Input data
            actions_taken: Actions taken
            lessons: Lessons learned
            context: Optional context information
            source_knowledge_ids: Optional source knowledge IDs
            tags: Optional tags
            confidence: Confidence in lessons learned

        Returns:
            Experience ID

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Create experience
            experience = LearningExperience.create(
                type=experience_type,
                input_data=input_data,
                actions_taken=actions_taken,
                outcome=LearningOutcome.FAILURE,
                lessons=lessons,
                context=context,
                confidence=confidence,
                source_knowledge_ids=source_knowledge_ids,
                tags=tags,
            )

            # Add experience
            return await self.add_experience(experience)

        except Exception as e:
            raise LearningMemoryError(f"Failed to record failed experience: {e!s}")

    async def extract_lessons_from_experiences(
        self,
        experience_type: Optional[Union[ExperienceType, str]] = None,
        min_confidence: float = 0.5,
        limit: int = 20,
    ) -> List[str]:
        """
        Extract lessons from experiences

        Args:
            experience_type: Optional type filter
            min_confidence: Minimum confidence threshold
            limit: Maximum number of lessons

        Returns:
            List of lessons

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Convert string to enum if needed
            if isinstance(experience_type, str):
                experience_type = ExperienceType(experience_type)

            # Filter experiences
            filtered = list(self.experiences.values())

            if experience_type:
                filtered = [exp for exp in filtered if exp.type == experience_type]

            # Filter by confidence
            filtered = [exp for exp in filtered if exp.confidence >= min_confidence]

            # Extract and score lessons
            scored_lessons = {}

            for exp in filtered:
                for lesson in exp.lessons:
                    if not lesson.strip():
                        continue

                    if lesson in scored_lessons:
                        # Increase score for repeated lessons
                        scored_lessons[lesson] += exp.confidence
                    else:
                        scored_lessons[lesson] = exp.confidence

            # Sort by score (descending)
            sorted_lessons = sorted(scored_lessons.items(), key=lambda x: x[1], reverse=True)

            # Return limited number of lessons
            return [lesson for lesson, _ in sorted_lessons[:limit]]

        except Exception as e:
            raise LearningMemoryError(f"Failed to extract lessons: {e!s}")

    async def clear(self) -> bool:
        """
        Clear all experiences

        Returns:
            True if successful

        Raises:
            LearningMemoryError: On error
        """
        try:
            # Clear experiences
            self.experiences = {}

            # Save empty experiences to storage
            await self._save_experiences()

            logger.info("Cleared all learning experiences")
            return True

        except Exception as e:
            raise LearningMemoryError(f"Failed to clear experiences: {e!s}")
