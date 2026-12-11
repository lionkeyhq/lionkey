"""Fail-closed, non-secret credential catalog."""

from __future__ import annotations

import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit


CATALOG_SCHEMA = "lionkey.credential-catalog/1"
LABEL_PATTERN = re.compile(r"^[a-z][a-z0-9:_-]{1,127}$")
CAPABILITY_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")
CAPABILITY_APPROVAL = {
    "credential.catalog.search": "AUTO",
    "supabase.health": "AUTO",
    "supabase.storage.bucket.list": "CONFIRM",
    "supabase.storage.bucket.create": "CONFIRM",
}
_ENVIRONMENTS = frozenset({"production", "staging"})
_STATUSES = frozenset({"active", "retiring", "disabled"})
_ENTRY_FIELDS = frozenset(
    {
        "label",
        "provider",
        "kind",
        "title",
        "description",
        "aliases",
        "endpoint",
        "project_ref",
        "environment",
        "status",
        "allowed_capabilities",
        "notes",
    }
)
_TOP_LEVEL_FIELDS = frozenset({"schema", "credentials"})
_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "value",
        "values",
        "secret",
        "secrets",
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "password",
        "passwords",
        "key",
        "keys",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "credential",
        "private_key",
        "authorization",
        "headers",
    }
)


class CredentialCatalogError(RuntimeError):
    """A catalog could not be safely used."""

    def __init__(self, reason: str = "credential_catalog_invalid") -> None:
        self.reason = reason
        super().__init__(reason)


class CredentialLabelError(CredentialCatalogError):
    """A label is absent, inactive, or not allowed for an action."""

    def __init__(self, reason: str = "credential_label_not_allowed") -> None:
        super().__init__(reason)


def _safe_string(value: object, *, max_length: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise CredentialCatalogError()
    return value


def _safe_optional_string(value: object, *, max_length: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > max_length:
        raise CredentialCatalogError()
    return value


def _normalized_key(key: str) -> str:
    return key.casefold().replace("-", "_")


def _check_no_secret_fields(value: object) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise CredentialCatalogError()
            if _normalized_key(key) in _FORBIDDEN_SECRET_KEYS:
                raise CredentialCatalogError()
            _check_no_secret_fields(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _check_no_secret_fields(child)


def _validate_endpoint(value: object) -> str:
    endpoint = _safe_string(value, max_length=2048)
    if any(ord(character) < 0x20 for character in endpoint):
        raise CredentialCatalogError()
    try:
        parsed = urlsplit(endpoint)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise CredentialCatalogError() from None
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or not hostname
        or port is not None and not 1 <= port <= 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise CredentialCatalogError()
    return endpoint


def _validate_capabilities(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > 64:
        raise CredentialCatalogError()
    capabilities: list[str] = []
    for item in value:
        if not isinstance(item, str) or len(item) > 128 or CAPABILITY_PATTERN.fullmatch(item) is None:
            raise CredentialCatalogError()
        if item not in capabilities:
            capabilities.append(item)
    return tuple(capabilities)


@dataclass(frozen=True)
class CredentialEntry:
    label: str
    provider: str
    kind: str
    title: str
    description: str
    aliases: tuple[str, ...]
    endpoint: str
    project_ref: str | None
    environment: str
    status: str
    allowed_capabilities: tuple[str, ...]
    notes: str | None = None

    @classmethod
    def from_mapping(cls, value: object) -> "CredentialEntry":
        if not isinstance(value, Mapping) or frozenset(value) != _ENTRY_FIELDS:
            raise CredentialCatalogError()
        label = _safe_string(value.get("label"), max_length=128)
        if LABEL_PATTERN.fullmatch(label) is None:
            raise CredentialCatalogError()
        provider = _safe_string(value.get("provider"), max_length=64)
        kind = _safe_string(value.get("kind"), max_length=64)
        title = _safe_string(value.get("title"), max_length=256)
        description = _safe_string(value.get("description"), max_length=2048)
        aliases_value = value.get("aliases")
        if not isinstance(aliases_value, list) or len(aliases_value) > 64:
            raise CredentialCatalogError()
        aliases: list[str] = []
        for alias in aliases_value:
            if not isinstance(alias, str) or not alias or len(alias) > 256:
                raise CredentialCatalogError()
            if alias not in aliases:
                aliases.append(alias)
        endpoint = _validate_endpoint(value.get("endpoint"))
        project_ref = _safe_optional_string(value.get("project_ref"), max_length=256)
        environment = _safe_string(value.get("environment"), max_length=32)
        status = _safe_string(value.get("status"), max_length=32)
        if environment not in _ENVIRONMENTS or status not in _STATUSES:
            raise CredentialCatalogError()
        capabilities = _validate_capabilities(value.get("allowed_capabilities"))
        notes = _safe_optional_string(value.get("notes"), max_length=2048)
        return cls(
            label=label,
            provider=provider,
            kind=kind,
            title=title,
            description=description,
            aliases=tuple(aliases),
            endpoint=endpoint,
            project_ref=project_ref,
            environment=environment,
            status=status,
            allowed_capabilities=capabilities,
            notes=notes,
        )

    def public_dict(self, *, available: bool) -> dict[str, Any]:
        return {
            "label": self.label,
            "provider": self.provider,
            "kind": self.kind,
            "title": self.title,
            "description": self.description,
            "aliases": list(self.aliases),
            "endpoint": self.endpoint,
            "project_ref": self.project_ref,
            "environment": self.environment,
            "status": self.status,
            "allowed_capabilities": list(self.allowed_capabilities),
            "capability_approval": {
                capability: CAPABILITY_APPROVAL.get(capability, "CONFIRM")
                for capability in self.allowed_capabilities
            },
            "notes": self.notes,
            "available": bool(available),
        }

    def matches(self, query: str) -> bool:
        needle = query.casefold()
        fields = (
            self.label,
            self.provider,
            self.kind,
            self.title,
            self.description,
            *self.aliases,
            self.endpoint,
            self.project_ref or "",
            self.environment,
            self.status,
            *self.allowed_capabilities,
            self.notes or "",
        )
        return any(needle in field.casefold() for field in fields)


@dataclass(frozen=True)
class CredentialCatalog:
    entries: tuple[CredentialEntry, ...] = ()
    path: Path | None = None
    enabled: bool = True
    error: str | None = None

    @classmethod
    def disabled(
        cls, path: str | Path | None = None, reason: str = "credential_catalog_invalid"
    ) -> "CredentialCatalog":
        return cls((), Path(path) if path is not None else None, False, reason)

    @classmethod
    def from_mapping(
        cls, payload: object, *, path: str | Path | None = None
    ) -> "CredentialCatalog":
        try:
            _check_no_secret_fields(payload)
            if not isinstance(payload, Mapping) or frozenset(payload) != _TOP_LEVEL_FIELDS:
                raise CredentialCatalogError()
            if payload.get("schema") != CATALOG_SCHEMA:
                raise CredentialCatalogError()
            raw_entries = payload.get("credentials")
            if not isinstance(raw_entries, list) or len(raw_entries) > 1000:
                raise CredentialCatalogError()
            entries = tuple(CredentialEntry.from_mapping(item) for item in raw_entries)
            if len({item.label for item in entries}) != len(entries):
                raise CredentialCatalogError()
        except (CredentialCatalogError, TypeError, ValueError, RecursionError):
            return cls.disabled(path)
        return cls(entries, Path(path) if path is not None else None, True, None)

    @classmethod
    def load(
        cls,
        path: str | Path,
        *,
        expected_uid: int | None = 0,
        expected_gid: int | None = 0,
    ) -> "CredentialCatalog":
        catalog_path = Path(path)
        try:
            info = catalog_path.lstat()
            if (
                stat.S_ISLNK(info.st_mode)
                or not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o644
                or expected_uid is not None and info.st_uid != expected_uid
                or expected_gid is not None and info.st_gid != expected_gid
            ):
                return cls.disabled(catalog_path, "credential_catalog_permissions")
            payload = json.loads(catalog_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
            return cls.disabled(catalog_path)
        return cls.from_mapping(payload, path=catalog_path)

    from_path = load

    def get(self, label: str) -> CredentialEntry | None:
        if not self.enabled or not isinstance(label, str):
            return None
        return next((entry for entry in self.entries if entry.label == label), None)

    def authorize(self, label: str, capability: str) -> CredentialEntry:
        if not self.enabled:
            raise CredentialLabelError("credential_catalog_unavailable")
        if not isinstance(label, str) or LABEL_PATTERN.fullmatch(label) is None:
            raise CredentialLabelError()
        if not isinstance(capability, str) or CAPABILITY_PATTERN.fullmatch(capability) is None:
            raise CredentialLabelError()
        entry = self.get(label)
        if entry is None or entry.status != "active" or capability not in entry.allowed_capabilities:
            raise CredentialLabelError()
        return entry

    def search(self, query: str, *, availability: Any | None = None) -> list[dict[str, Any]]:
        if not self.enabled:
            raise CredentialCatalogError(self.error or "credential_catalog_unavailable")
        if not isinstance(query, str) or not query.strip() or len(query) > 100:
            raise CredentialCatalogError("credential_query_invalid")
        needle = query.strip()
        result: list[dict[str, Any]] = []
        for entry in self.entries:
            if not entry.matches(needle):
                continue
            available = bool(availability(entry.label)) if availability is not None else False
            result.append(entry.public_dict(available=available))
        return result


def derive_lease_scope(entry: CredentialEntry, capability: str) -> dict[str, str]:
    """Derive a narrow scope without allowing account credentials to lease."""

    if entry.label.startswith("account:"):
        raise CredentialLabelError("credential_not_leasable")
    if capability not in entry.allowed_capabilities or CAPABILITY_PATTERN.fullmatch(capability) is None:
        raise CredentialLabelError("credential_label_not_allowed")
    project = entry.label.split(":", 1)[1] if ":" in entry.label else entry.label
    return {
        "provider": entry.provider,
        "project": project,
        "resource": capability.rsplit(".", 1)[-1],
    }


__all__ = [
    "CAPABILITY_APPROVAL",
    "CAPABILITY_PATTERN",
    "CATALOG_SCHEMA",
    "LABEL_PATTERN",
    "CredentialCatalog",
    "CredentialCatalogError",
    "CredentialEntry",
    "CredentialLabelError",
    "derive_lease_scope",
]
