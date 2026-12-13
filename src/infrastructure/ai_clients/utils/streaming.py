#!/usr/bin/env python3
"""
AI Service Streaming Utilities
----------------------------

Utilities for handling streaming responses from AI services.
"""

import logging
import sys
import threading
import time
from collections.abc import Callable, Generator
from typing import Any, Dict, Optional


# Configure logging
logger = logging.getLogger(__name__)


class StreamHandler:
    """Handler for AI streaming responses with callbacks"""

    def __init__(
        self,
        on_token: Optional[Callable[[str], None]] = None,
        on_complete: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[Exception], None]] = None,
        max_tokens_per_second: Optional[int] = None,
    ):
        """
        Initialize stream handler

        Args:
            on_token: Callback called for each token
            on_complete: Callback called with full response when complete
            on_error: Callback called on error
            max_tokens_per_second: Optional rate limiting
        """
        self.on_token = on_token or (lambda x: None)
        self.on_complete = on_complete or (lambda x: None)
        self.on_error = on_error or (lambda x: logger.error(f"Streaming error: {x!s}"))
        self.max_tokens_per_second = max_tokens_per_second
        self.full_response = ""
        self.token_count = 0
        self.start_time = time.time()

    def process_stream(self, stream_generator: Generator[str]) -> str:
        """
        Process a stream generator with callbacks

        Args:
            stream_generator: Generator yielding tokens

        Returns:
            Complete response as string
        """
        try:
            last_token_time = time.time()

            for token in stream_generator:
                self.full_response += token
                self.token_count += 1

                # Call token callback
                self.on_token(token)

                # Rate limiting if enabled
                if self.max_tokens_per_second:
                    current_time = time.time()
                    elapsed = current_time - last_token_time
                    target_time = 1.0 / self.max_tokens_per_second

                    if elapsed < target_time:
                        time.sleep(target_time - elapsed)

                    last_token_time = time.time()

            # Call complete callback
            self.on_complete(self.full_response)
            return self.full_response

        except Exception as e:
            self.on_error(e)
            raise

    def get_stats(self) -> Dict[str, Any]:
        """Get streaming statistics"""
        elapsed = time.time() - self.start_time
        return {
            "token_count": self.token_count,
            "elapsed_seconds": elapsed,
            "tokens_per_second": self.token_count / elapsed if elapsed > 0 else 0,
            "response_length": len(self.full_response),
        }


def process_stream_async(
    stream_generator: Generator[str],
    on_token: Callable[[str], None],
    on_complete: Callable[[str], None],
    on_error: Callable[[Exception], None],
) -> threading.Thread:
    """
    Process a streaming response in a background thread

    Args:
        stream_generator: Generator yielding tokens
        on_token: Callback called for each token
        on_complete: Callback called with full response when complete
        on_error: Callback called on error

    Returns:
        Thread handling the streaming process
    """
    handler = StreamHandler(on_token, on_complete, on_error)

    def _process_stream():
        try:
            handler.process_stream(stream_generator)
        except Exception as e:
            on_error(e)

    thread = threading.Thread(target=_process_stream)
    thread.daemon = True
    thread.start()

    return thread


class CliStreamHandler:
    """Command-line interface stream handler for AI responses"""

    def __init__(self, output_stream=sys.stdout, spinner_chars="⣾⣽⣻⢿⡿⣟⣯⣷", show_spinner=True):
        """
        Initialize CLI stream handler

        Args:
            output_stream: Stream to write output to
            spinner_chars: Characters to use for spinner animation
            show_spinner: Whether to show spinner animation
        """
        self.output = output_stream
        self.spinner_chars = spinner_chars
        self.spinner_idx = 0
        self.show_spinner = show_spinner
        self.started = False
        self.tokens_received = 0

    def on_token(self, token: str):
        """Handle token events"""
        if not self.started:
            self.started = True

        self.tokens_received += 1
        self.output.write(token)
        self.output.flush()

        # Spinner animation
        if self.show_spinner:
            self.spinner_idx = (self.spinner_idx + 1) % len(self.spinner_chars)

    def on_complete(self, full_response: str):
        """Handle completion events"""
        self.output.write("\n")
        self.output.flush()

    def on_error(self, error: Exception):
        """Handle error events"""
        self.output.write(f"\nError: {error!s}\n")
        self.output.flush()


def stream_to_cli(stream_generator: Generator[str]):
    """
    Stream AI response directly to command line

    Args:
        stream_generator: Generator yielding tokens
    """
    handler = CliStreamHandler()
    stream_handler = StreamHandler(
        on_token=handler.on_token, on_complete=handler.on_complete, on_error=handler.on_error
    )

    return stream_handler.process_stream(stream_generator)
