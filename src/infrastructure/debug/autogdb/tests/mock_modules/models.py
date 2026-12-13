"""
Mock models module for testing
"""

from typing import Any


# Mock classes to replace actual dependencies
class ChatOpenAI:
    """Mock ChatOpenAI class"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs


# Additional mock types if needed
