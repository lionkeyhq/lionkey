"""Supabase actions exposed through the broker plugin boundary."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..catalog import CredentialEntry, LABEL_PATTERN
from ..errors import CredentialActionError
from ..http import CredentialHttpClient, HttpResponse


class SupabaseHealthArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    label: str = Field(pattern=LABEL_PATTERN.pattern)


class SupabaseBucketListArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    label: str = Field(pattern=LABEL_PATTERN.pattern)


class SupabaseBucketCreateArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    label: str = Field(pattern=LABEL_PATTERN.pattern)
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,62}$")
    public: bool = False


def _safe_http_response(response: object) -> HttpResponse:
    if isinstance(response, HttpResponse):
        return response
    if isinstance(response, Mapping):
        try:
            return HttpResponse(int(response["status_code"]), bytes(response.get("body", b"")))
        except (KeyError, TypeError, ValueError):
            raise CredentialActionError("credential_upstream_invalid_response") from None
    try:
        return HttpResponse(
            int(getattr(response, "status_code")),
            bytes(getattr(response, "body", b"")),
        )
    except (AttributeError, TypeError, ValueError):
        raise CredentialActionError("credential_upstream_invalid_response") from None


def _require_2xx(response: object) -> HttpResponse:
    value = _safe_http_response(response)
    if not 200 <= value.status_code < 300:
        raise CredentialActionError("credential_upstream_http_error", status_code=value.status_code)
    return value


def _decode_json(response: HttpResponse) -> object:
    if len(response.body) > 1024 * 1024:
        raise CredentialActionError("credential_upstream_invalid_response")
    try:
        return json.loads(response.body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CredentialActionError("credential_upstream_invalid_response") from None


class SupabaseProvider:
    provider = "supabase"
    capabilities = (
        "supabase.health",
        "supabase.storage.bucket.list",
        "supabase.storage.bucket.create",
    )

    @staticmethod
    def _headers(value: str | None, *, content_type: bool = False) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if value:
            headers.update({"apikey": value, "Authorization": f"Bearer {value}"})
        if content_type:
            headers["Content-Type"] = "application/json"
        return headers

    @staticmethod
    def _endpoint(entry: CredentialEntry, suffix: str) -> str:
        return entry.endpoint.rstrip("/") + suffix

    def invoke(
        self,
        capability: str,
        entry: CredentialEntry,
        credential_value: str | None,
        arguments: Mapping[str, Any],
        http_client: CredentialHttpClient,
        limits: Any,
    ) -> dict[str, Any]:
        timeout = max(0.1, float(limits.runtime_seconds))
        try:
            if capability == "supabase.health":
                SupabaseHealthArguments.model_validate(arguments)
                statuses: list[int] = []
                for suffix in ("/auth/v1/health", "/rest/v1/"):
                    response = _safe_http_response(
                        http_client.request(
                            "GET",
                            self._endpoint(entry, suffix),
                            headers=self._headers(None),
                            body=None,
                            timeout=timeout,
                        )
                    )
                    statuses.append(response.status_code)
                return {
                    "reachable": all(200 <= status < 300 or status == 401 for status in statuses),
                    "auth_status": statuses[0],
                    "rest_status": statuses[1],
                }

            if capability == "supabase.storage.bucket.list":
                SupabaseBucketListArguments.model_validate(arguments)
                response = _require_2xx(
                    http_client.request(
                        "GET",
                        self._endpoint(entry, "/storage/v1/bucket"),
                        headers=self._headers(credential_value),
                        body=None,
                        timeout=timeout,
                    )
                )
                payload = _decode_json(response)
                if not isinstance(payload, list):
                    raise CredentialActionError("credential_upstream_invalid_response")
                buckets: list[dict[str, Any]] = []
                for item in payload:
                    if not isinstance(item, Mapping) or not isinstance(item.get("name"), str) or not item["name"]:
                        raise CredentialActionError("credential_upstream_invalid_response")
                    public = item.get("public", False)
                    if not isinstance(public, bool):
                        raise CredentialActionError("credential_upstream_invalid_response")
                    buckets.append({"name": item["name"], "public": public})
                return {"buckets": buckets}

            if capability == "supabase.storage.bucket.create":
                parsed = SupabaseBucketCreateArguments.model_validate(arguments)
                _require_2xx(
                    http_client.request(
                        "POST",
                        self._endpoint(entry, "/storage/v1/bucket"),
                        headers=self._headers(credential_value, content_type=True),
                        body=json.dumps(
                            {"name": parsed.name, "public": parsed.public},
                            separators=(",", ":"),
                        ).encode("utf-8"),
                        timeout=timeout,
                    )
                )
                return {"created": True, "name": parsed.name, "public": parsed.public}
        except CredentialActionError:
            raise
        except ValidationError:
            raise CredentialActionError("credential_input_mismatch") from None
        except (TimeoutError, OSError):
            raise CredentialActionError("credential_upstream_timeout") from None
        except (TypeError, ValueError, KeyError):
            raise CredentialActionError("credential_upstream_invalid_response") from None
        except Exception:
            raise CredentialActionError("credential_provider_failed") from None
        raise CredentialActionError("credential_capability_unknown")


__all__ = [
    "SupabaseBucketCreateArguments",
    "SupabaseBucketListArguments",
    "SupabaseHealthArguments",
    "SupabaseProvider",
]
