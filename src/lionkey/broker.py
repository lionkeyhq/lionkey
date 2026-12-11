"""Catalog-authorized provider broker with one-action secret handling."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .catalog import (
    CAPABILITY_APPROVAL,
    CAPABILITY_PATTERN,
    CredentialCatalog,
    CredentialCatalogError,
    CredentialEntry,
    derive_lease_scope,
)
from .errors import CredentialActionError
from .http import CredentialHttpClient, HttpResponse, UrllibCredentialHttpClient
from .vault import CredentialVault, CredentialVaultError


_STABLE_CREDENTIAL_REASONS = frozenset(
    {
        "credential_catalog_invalid",
        "credential_catalog_permissions",
        "credential_catalog_unavailable",
        "credential_query_invalid",
        "credential_input_mismatch",
        "credential_label_not_allowed",
        "credential_capability_unknown",
        "credential_not_leasable",
        "credential_vault_failed",
        "credential_vault_missing",
        "credential_vault_permissions",
        "credential_vault_unavailable",
        "credential_vault_encrypt_failed",
        "credential_vault_decrypt_failed",
        "credential_vault_command_failed",
        "credential_upstream_timeout",
        "credential_upstream_http_error",
        "credential_upstream_invalid_response",
        "credential_provider_failed",
        "credential_output_too_large",
        "credential_leak_blocked",
    }
)


def _stable_reason(value: object, fallback: str = "credential_provider_failed") -> str:
    return value if isinstance(value, str) and value in _STABLE_CREDENTIAL_REASONS else fallback


def _contains_forbidden_key(value: object) -> bool:
    forbidden = {
        "endpoint",
        "url",
        "uri",
        "header",
        "headers",
        "key",
        "keys",
        "value",
        "values",
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "token",
        "tokens",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "password",
        "passwords",
        "private_key",
        "client_secret",
    }
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and key.casefold().replace("-", "_") in forbidden:
                return True
            if _contains_forbidden_key(child):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_forbidden_key(child) for child in value)
    return False


def _safe_http_response(response: object) -> HttpResponse:
    if isinstance(response, HttpResponse):
        return response
    if isinstance(response, Mapping):
        try:
            return HttpResponse(int(response["status_code"]), bytes(response.get("body", b"")))
        except (KeyError, TypeError, ValueError):
            raise CredentialActionError("credential_upstream_invalid_response") from None
    try:
        return HttpResponse(int(getattr(response, "status_code")), bytes(getattr(response, "body", b"")))
    except (AttributeError, TypeError, ValueError):
        raise CredentialActionError("credential_upstream_invalid_response") from None


class CredentialCatalogSearchArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    query: str = Field(min_length=1, max_length=100)


@dataclass(frozen=True)
class BrokerLimits:
    runtime_seconds: float = 15.0
    output_bytes: int = 65536


class CredentialProviderPlugin(Protocol):
    provider: str
    capabilities: tuple[str, ...]

    def invoke(
        self,
        capability: str,
        entry: CredentialEntry,
        credential_value: str | None,
        arguments: Mapping[str, Any],
        http_client: CredentialHttpClient,
        limits: BrokerLimits,
    ) -> dict[str, Any]: ...


class CredentialProviderRegistry:
    def __init__(self, plugins: Sequence[CredentialProviderPlugin] = ()) -> None:
        self._plugins: dict[str, CredentialProviderPlugin] = {}
        for plugin in plugins:
            self.register(plugin)

    def register(self, plugin: CredentialProviderPlugin) -> None:
        capabilities = tuple(getattr(plugin, "capabilities", ()))
        if not capabilities or any(not isinstance(value, str) or not value for value in capabilities):
            raise ValueError("provider plugin capabilities are required")
        if len(set(capabilities)) != len(capabilities):
            raise ValueError("duplicate credential provider capability")
        if any(capability in self._plugins for capability in capabilities):
            raise ValueError("duplicate credential provider capability")
        for capability in capabilities:
            self._plugins[capability] = plugin

    def resolve(self, capability: str) -> CredentialProviderPlugin | None:
        return self._plugins.get(capability)

    def capabilities(self) -> tuple[str, ...]:
        return tuple(sorted(self._plugins))


def credential_value_leaks(value: object, credential_value: str | None) -> bool:
    if not isinstance(credential_value, str) or not credential_value:
        return False
    try:
        raw = credential_value.encode("utf-8")
        encoded = base64.b64encode(raw).decode("ascii")
        serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError, UnicodeError):
        return True
    return credential_value in serialized or encoded in serialized


class CredentialBroker:
    def __init__(
        self,
        catalog: CredentialCatalog,
        vault: CredentialVault,
        providers: CredentialProviderRegistry,
        *,
        http_client: CredentialHttpClient | None = None,
        leak_audit: Any | None = None,
    ) -> None:
        self.catalog = catalog
        self.vault = vault
        self.providers = providers
        self.http_client = http_client or UrllibCredentialHttpClient()
        self.leak_audit = leak_audit

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("credential.catalog.search", *self.providers.capabilities())

    def supports(self, capability: str) -> bool:
        return capability in self.capabilities

    def _audit_leak(self, capability: str, label: str) -> None:
        if self.leak_audit is None:
            return
        safe_event = {
            "event": "credential_leak_blocked",
            "capability": capability,
            "label": label,
        }
        try:
            if callable(self.leak_audit):
                self.leak_audit(safe_event)
            else:
                method = getattr(self.leak_audit, "append_credential_event", None)
                if method is not None:
                    method(**safe_event)
        except Exception:
            pass

    @staticmethod
    def _validate_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, Mapping) or _contains_forbidden_key(arguments):
            raise CredentialActionError("credential_input_mismatch")
        return dict(arguments)

    def invoke(
        self,
        capability: str,
        arguments: Mapping[str, Any],
        limits: BrokerLimits | None = None,
    ) -> dict[str, Any]:
        arguments = self._validate_arguments(arguments)
        limits = limits or BrokerLimits()
        if limits.runtime_seconds <= 0 or limits.output_bytes < 1:
            raise CredentialActionError("credential_input_mismatch")

        if capability == "credential.catalog.search":
            try:
                parsed = CredentialCatalogSearchArguments.model_validate(arguments)
                results = self.catalog.search(parsed.query, availability=self.vault.available)
                for item in results:
                    item["capability_approval"] = {
                        name: CAPABILITY_APPROVAL.get(name, "CONFIRM")
                        for name in item["allowed_capabilities"]
                    }
                return {"credentials": results}
            except CredentialCatalogError as exc:
                raise CredentialActionError(_stable_reason(exc.reason, "credential_catalog_invalid")) from None
            except ValidationError:
                raise CredentialActionError("credential_query_invalid") from None

        label = arguments.get("label")
        if not isinstance(label, str):
            raise CredentialActionError("credential_label_not_allowed")
        try:
            entry = self.catalog.authorize(label, capability)
        except CredentialCatalogError as exc:
            raise CredentialActionError(_stable_reason(exc.reason, "credential_catalog_unavailable")) from None
        plugin = self.providers.resolve(capability)
        if plugin is None:
            raise CredentialActionError("credential_capability_unknown")
        expected_provider = getattr(plugin, "provider", None)
        if isinstance(expected_provider, str) and entry.provider != expected_provider:
            raise CredentialActionError("credential_label_not_allowed")

        credential_value: str | None = None
        try:
            # AUTO health is intentionally keyless and must not touch vault.
            if capability != "supabase.health":
                credential_value = self.vault.read_value(entry.label)
            try:
                result = plugin.invoke(
                    capability,
                    entry,
                    credential_value,
                    arguments,
                    self.http_client,
                    limits,
                )
            except CredentialActionError as exc:
                if credential_value_leaks(str(exc), credential_value):
                    self._audit_leak(capability, entry.label)
                    raise CredentialActionError("credential_leak_blocked") from None
                code = _stable_reason(exc.code)
                if code != exc.code:
                    raise CredentialActionError(code) from None
                raise
            except Exception as exc:
                if credential_value_leaks(str(exc), credential_value):
                    self._audit_leak(capability, entry.label)
                    raise CredentialActionError("credential_leak_blocked") from None
                raise CredentialActionError("credential_provider_failed") from None
            if not isinstance(result, dict) or credential_value_leaks(result, credential_value):
                self._audit_leak(capability, entry.label)
                raise CredentialActionError("credential_leak_blocked")
            try:
                encoded_result = json.dumps(result, ensure_ascii=False, default=str).encode("utf-8")
            except (TypeError, ValueError, UnicodeError):
                raise CredentialActionError("credential_upstream_invalid_response") from None
            if len(encoded_result) > limits.output_bytes:
                raise CredentialActionError("credential_output_too_large")
            return result
        except CredentialVaultError as exc:
            raise CredentialActionError(_stable_reason(exc.reason, "credential_vault_failed")) from None
        finally:
            credential_value = None

    def lease_scope(self, label: str, capability: str) -> dict[str, str]:
        try:
            entry = self.catalog.authorize(label, capability)
            return derive_lease_scope(entry, capability)
        except CredentialCatalogError as exc:
            raise CredentialActionError(_stable_reason(exc.reason, "credential_label_not_allowed")) from None


def build_default_registry() -> CredentialProviderRegistry:
    from .providers.supabase import SupabaseProvider

    return CredentialProviderRegistry((SupabaseProvider(),))


__all__ = [
    "BrokerLimits",
    "CAPABILITY_APPROVAL",
    "CredentialActionError",
    "CredentialBroker",
    "CredentialCatalogSearchArguments",
    "CredentialHttpClient",
    "CredentialProviderPlugin",
    "CredentialProviderRegistry",
    "HttpResponse",
    "UrllibCredentialHttpClient",
    "build_default_registry",
    "credential_value_leaks",
]
