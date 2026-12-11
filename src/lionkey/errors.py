"""Stable errors that may cross the broker boundary."""

from __future__ import annotations


class CredentialActionError(RuntimeError):
    """An action failed with a caller-safe code and optional status."""

    def __init__(self, code: str, *, status_code: int | None = None) -> None:
        self.code = code
        self.reason = code
        self.status_code = status_code
        super().__init__(code)


__all__ = ["CredentialActionError"]
