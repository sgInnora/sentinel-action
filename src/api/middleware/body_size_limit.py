"""ASGI middleware: reject oversized request bodies by Content-Length BEFORE the
body is received/buffered (H10 Bug1 — anti memory/disk DoS).

Why an ASGI middleware and not a handler-side check:
    Starlette's multipart parser buffers the ENTIRE request body into a
    SpooledTemporaryFile (RAM up to 1 MB, then spills to /tmp on disk) as soon as
    a route resolves an ``UploadFile`` parameter — i.e. the whole body is already
    buffered before any handler-side size check (or streaming read) runs. A
    handler-level fix therefore cannot prevent the buffering DoS and, if it writes
    the stream to disk itself, actively doubles disk usage and leaks orphan files
    on client-disconnect. Inspecting the ``Content-Length`` header in the ASGI
    scope lets us return 413 before the app receives the body, so an honest
    oversized upload is never buffered.

Limitation (honest scope):
    Requests using chunked transfer-encoding carry no ``Content-Length`` and thus
    bypass this check; those still hit the upload handler's own post-read size
    check (unchanged backstop). Closing that gap requires wrapping ``receive`` to
    count bytes and abort mid-stream — a documented follow-up.
"""

from __future__ import annotations

import json

from starlette.types import ASGIApp, Message, Receive, Scope, Send


# Default cap for the whole request body. Sits above the 500 MB per-file upload
# limit (MAX_UPLOAD_SIZE) so a legitimate max-size multipart upload (file bytes +
# boundary/header overhead) is not falsely rejected; the upload handler still
# enforces the precise 500 MB file-size limit.
DEFAULT_MAX_REQUEST_BODY = 512 * 1024 * 1024  # 512 MiB


class MaxBodySizeMiddleware:
    """Reject requests whose declared Content-Length exceeds ``max_body_size``."""

    def __init__(self, app: ASGIApp, max_body_size: int = DEFAULT_MAX_REQUEST_BODY) -> None:
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            for name, value in scope.get("headers", []):
                if name == b"content-length":
                    try:
                        declared = int(value)
                    except (ValueError, TypeError):
                        # Malformed header — not ours to police; let the app decide.
                        break
                    if declared > self.max_body_size:
                        await self._reject(send, declared)
                        return
                    break
        await self.app(scope, receive, send)

    async def _reject(self, send: Send, declared: int) -> None:
        payload = json.dumps(
            {"detail": (f"请求体过大: {declared} 字节超过上限 {self.max_body_size} 字节")}
        ).encode()
        start: Message = {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode()),
            ],
        }
        await send(start)
        await send({"type": "http.response.body", "body": payload})
