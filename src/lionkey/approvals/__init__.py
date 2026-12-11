"""Pluggable approval-channel contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Protocol, runtime_checkable


@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    token: str
    capability: str
    capability_label: str
    credential_label: str
    credential_title: str
    endpoint: str
    arguments: Mapping[str, object]
    binding: Mapping[str, object]
    expires_at: datetime
    lease_allowed: bool = False
    trust_lease_days: int = 7
    lease_reason: str | None = None


@runtime_checkable
class ApprovalNotifier(Protocol):
    def send(self, request: ApprovalRequest) -> None: ...


__all__ = ["ApprovalNotifier", "ApprovalRequest"]
