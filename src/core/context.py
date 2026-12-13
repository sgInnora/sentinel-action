"""Request correlation without requiring OpenTelemetry.

The tracing stack is optional (`pip install 'innora-sentinel[observability]'`). Before this module
existed, a deployment without it lost the only thread that ties a log line to the request that
produced it: `add_trace_context` wrote `trace_id`/`span_id` and nothing else, and the request id
lived only inside structlog's contextvars binding, which does not cross into worker threads or
tasks spawned outside the middleware.

This module keeps the id in a plain `ContextVar`, so it survives into `asyncio.create_task`,
`run_in_executor` and structlog-bound logging alike, with no third-party dependency.
"""

from __future__ import annotations

import uuid
from contextvars import ContextVar, Token
from typing import Mapping


REQUEST_ID_HEADER = "X-Request-ID"

_CURRENT_REQUEST_ID: ContextVar[str] = ContextVar("sentinel_request_id", default="")


def new_request_id() -> str:
    """A fresh id in the standard UUID4 form.

    The form is a contract, not a preference: the HTTP middleware has always minted a v4 UUID and
    downstream code parses it with `uuid.UUID(request_id, version=4)`. An abbreviated hex id here
    reads nicer in a log line and breaks every caller that parses it.
    """
    return str(uuid.uuid4())


def current_request_id() -> str:
    return _CURRENT_REQUEST_ID.get()


def bind_request_id(value: str) -> Token[str]:
    """Set the id for the current context and return a token for `reset_request_id`."""
    return _CURRENT_REQUEST_ID.set(value or "")


def reset_request_id(token: Token[str]) -> None:
    _CURRENT_REQUEST_ID.reset(token)


def request_id_from_headers(headers: Mapping[str, str]) -> str:
    """Use the caller's id when present, otherwise mint one.

    Honouring the incoming header is what makes a multi-hop request traceable at all; minting on
    absence is what keeps a direct call from arriving with no id.
    """
    for key, value in headers.items():
        if key.lower() == REQUEST_ID_HEADER.lower() and value:
            return str(value)
    return new_request_id()
