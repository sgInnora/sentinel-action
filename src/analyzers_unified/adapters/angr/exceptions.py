"""
Angr wrapper exceptions.

Custom exception classes for the Angr wrapper module.
"""

from typing import Optional


class AngrWrapperError(Exception):
    """Exception raised for errors in the AngrWrapper."""

    def __init__(self, message: str, cause: Optional[Exception] = None) -> None:
        """Initialize with message and optional cause.

        Args:
            message: Error message
            cause: Original exception that caused this error
        """
        super().__init__(message)
        self.cause = cause


class AngrCommandError(Exception):
    """Exception raised when an angr operation fails."""

    def __init__(
        self,
        command: str,
        message: str,
        output: Optional[str] = None,
        exit_code: Optional[int] = None,
    ):
        """Initialize with command, message, and optional details.

        Args:
            command: The command or operation that failed
            message: Error message
            output: Command output if available
            exit_code: Command exit code if available
        """
        super().__init__(f"Operation '{command}' failed: {message}")
        self.command = command
        self.message = message
        self.output = output
        self.exit_code = exit_code
