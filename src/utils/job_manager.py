"""
Job Manager (Placeholder)
=========================

Manages async job states.
"""

from typing import Any, Optional


class JobManager:
    def create_job(self, job_id: Any) -> None:
        pass

    def update_status(
        self, job_id: Any, status: Any, result: Optional[Any] = None, error: Optional[Any] = None
    ) -> None:
        pass


job_manager = JobManager()
