"""Typed API errors.

Every failure the service can produce is one ``ApiError`` carrying a stable
machine-readable ``code``, a human ``message``, and the HTTP status to return.
A single exception handler (see ``app.py``) renders them all as::

    {"error": {"code": "<code>", "message": "<message>"}}
"""

from __future__ import annotations


class ApiError(Exception):
    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status

    def to_dict(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


class AlreadyActive(Exception):
    """Raised by storage when registering an email that is already verified."""
