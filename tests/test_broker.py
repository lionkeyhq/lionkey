from __future__ import annotations

import base64
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from lionkey.broker import (
    BrokerLimits,
    CredentialActionError,
    CredentialBroker,
    CredentialProviderRegistry,
    HttpResponse,
    UrllibCredentialHttpClient,
    credential_value_leaks,
)
from lionkey.catalog import CATALOG_SCHEMA, CredentialCatalog
from lionkey.providers.supabase import SupabaseProvider
from lionkey.vault import CredentialVault, VaultCommandResult


LABEL = "supabase:demo-storage"
SECRET = "service-role-canary-123"
CAPABILITIES = [
    "supabase.health",
    "supabase.storage.bucket.list",
    "supabase.storage.bucket.create",
]


def entry(*, label: str = LABEL, allowed: list[str] | None = None) -> dict[str, object]:
    return {
        "label": label,
        "provider": "supabase",
        "kind": "service_role",
        "title": "Demo storage",
        "description": "A fake test credential entry.",
        "aliases": ["demo", "storage", "supabase"],
        "endpoint": "https://storage.test",
        "project_ref": "demo-project",
        "environment": "staging",
        "status": "active",
        "allowed_capabilities": list(allowed or CAPABILITIES),
        "notes": "No value belongs in the catalog.",
    }


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], bytes]] = []

    def run(self, argv, *, input_bytes: bytes, timeout: float):
        self.calls.append((tuple(argv), input_bytes))
        if argv[1] == "encrypt":
            return VaultCommandResult(0, b"encrypted:" + input_bytes)
        return VaultCommandResult(0, input_bytes.removeprefix(b"encrypted:"))


class FakeHttp:
    def __init__(self, responses: list[HttpResponse | Exception]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None, float]] = []

    def request(self, method, url, *, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body, timeout))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def make_broker(
    tmp_path: Path,
    http: FakeHttp,
    *,
    catalog: CredentialCatalog | None = None,
    audit: list[dict[str, object]] | None = None,
) -> tuple[CredentialBroker, FakeRunner]:
    runner = FakeRunner()
    vault = CredentialVault(
        tmp_path / "vault",
        runner=runner,
        expected_uid=os.getuid(),
        expected_gid=os.getgid(),
    )
    vault.import_value(LABEL, SECRET)
    broker = CredentialBroker(
        catalog
        or CredentialCatalog.from_mapping(
            {"schema": CATALOG_SCHEMA, "credentials": [entry()]}
        ),
        vault,
        CredentialProviderRegistry((SupabaseProvider(),)),
        http_client=http,
        leak_audit=(audit.append if audit is not None else None),
    )
    return broker, runner


def test_catalog_search_returns_metadata_and_availability(tmp_path: Path) -> None:
    broker, _runner = make_broker(tmp_path, FakeHttp([]))

    result = broker.invoke("credential.catalog.search", {"query": "demo"})

    assert result["credentials"][0]["label"] == LABEL
    assert result["credentials"][0]["available"] is True
    assert SECRET not in json.dumps(result)


def test_caller_cannot_supply_endpoint_url_headers_or_keys(tmp_path: Path) -> None:
    http = FakeHttp([])
    broker, runner = make_broker(tmp_path, http)
    for key in ("endpoint", "url", "headers", "api_key", "value", "nested"):
        arguments: dict[str, object] = {"label": LABEL}
        if key == "nested":
            arguments[key] = {"authorization": SECRET}
        else:
            arguments[key] = SECRET if key in {"api_key", "value"} else "https://attacker.test"
        with pytest.raises(CredentialActionError, match="credential_input_mismatch"):
            broker.invoke("supabase.health", arguments)
    assert http.calls == []
    assert len(runner.calls) == 1  # only the setup encrypt


def test_catalog_authorization_precedes_vault_and_provider(tmp_path: Path) -> None:
    http = FakeHttp([])
    catalog = CredentialCatalog.from_mapping(
        {"schema": CATALOG_SCHEMA, "credentials": [entry(allowed=["supabase.health"])]}
    )
    broker, runner = make_broker(tmp_path, http, catalog=catalog)

    with pytest.raises(CredentialActionError, match="credential_label_not_allowed"):
        broker.invoke("supabase.storage.bucket.list", {"label": "supabase:missing"})
    with pytest.raises(CredentialActionError, match="credential_label_not_allowed"):
        broker.invoke("supabase.storage.bucket.list", {"label": LABEL})
    assert http.calls == []
    assert len(runner.calls) == 1


def test_health_is_keyless_and_reachable_only_for_2xx_or_401(tmp_path: Path) -> None:
    http = FakeHttp([HttpResponse(200, b"ok"), HttpResponse(401, b"auth required")])
    broker, runner = make_broker(tmp_path, http)

    result = broker.invoke("supabase.health", {"label": LABEL})

    assert result == {"reachable": True, "auth_status": 200, "rest_status": 401}
    assert len(runner.calls) == 1  # no decrypt after setup encrypt
    assert [call[1] for call in http.calls] == [
        "https://storage.test/auth/v1/health",
        "https://storage.test/rest/v1/",
    ]
    assert all("Authorization" not in call[2] and "apikey" not in call[2] for call in http.calls)


def test_health_edge_block_is_not_reachable(tmp_path: Path) -> None:
    broker, _runner = make_broker(
        tmp_path,
        FakeHttp([HttpResponse(403, b"edge block"), HttpResponse(200, b"ok")]),
    )

    result = broker.invoke("supabase.health", {"label": LABEL})

    assert result["reachable"] is False
    assert result["auth_status"] == 403


def test_bucket_list_uses_stored_key_and_returns_only_allowlisted_fields(tmp_path: Path) -> None:
    http = FakeHttp(
        [HttpResponse(200, json.dumps([{"name": "private", "public": False, "secret": SECRET}]).encode())]
    )
    broker, runner = make_broker(tmp_path, http)

    result = broker.invoke("supabase.storage.bucket.list", {"label": LABEL})

    assert result == {"buckets": [{"name": "private", "public": False}]}
    assert runner.calls[-1][1].startswith(b"encrypted:")
    assert http.calls[0][0:2] == ("GET", "https://storage.test/storage/v1/bucket")
    assert http.calls[0][2]["apikey"] == SECRET
    assert http.calls[0][2]["Authorization"] == f"Bearer {SECRET}"
    assert SECRET not in json.dumps(result)


def test_bucket_create_validates_name_and_hides_upstream_body(tmp_path: Path) -> None:
    http = FakeHttp([HttpResponse(201, SECRET.encode())])
    broker, _runner = make_broker(tmp_path, http)

    result = broker.invoke(
        "supabase.storage.bucket.create",
        {"label": LABEL, "name": "private-bucket", "public": False},
    )
    assert result == {"created": True, "name": "private-bucket", "public": False}
    assert SECRET not in json.dumps(result)
    assert json.loads(http.calls[0][3]) == {"name": "private-bucket", "public": False}

    with pytest.raises(CredentialActionError, match="credential_input_mismatch"):
        broker.invoke(
            "supabase.storage.bucket.create",
            {"label": LABEL, "name": "bad", "url": "https://attacker.test"},
        )
    with pytest.raises(CredentialActionError, match="credential_input_mismatch"):
        broker.invoke(
            "supabase.storage.bucket.create",
            {"label": LABEL, "name": "ab", "key": SECRET},
        )


def test_non_2xx_is_a_stable_error_without_upstream_body(tmp_path: Path) -> None:
    broker, _runner = make_broker(tmp_path, FakeHttp([HttpResponse(502, SECRET.encode())]))

    with pytest.raises(CredentialActionError) as error:
        broker.invoke("supabase.storage.bucket.list", {"label": LABEL})
    assert error.value.code == "credential_upstream_http_error"
    assert str(error.value) == "credential_upstream_http_error"
    assert error.value.status_code == 502
    assert SECRET not in str(error.value)


def test_timeout_is_a_stable_error(tmp_path: Path) -> None:
    broker, _runner = make_broker(tmp_path, FakeHttp([TimeoutError("secret details")]))

    with pytest.raises(CredentialActionError, match="credential_upstream_timeout"):
        broker.invoke("supabase.storage.bucket.list", {"label": LABEL})


@pytest.mark.parametrize("leaked", [SECRET, base64.b64encode(SECRET.encode()).decode()])
def test_result_raw_or_base64_secret_is_blocked_and_audited(tmp_path: Path, leaked: str) -> None:
    class LeakingPlugin:
        provider = "supabase"
        capabilities = ("supabase.storage.bucket.list",)

        def invoke(self, capability, entry, credential_value, arguments, http_client, limits):
            return {"unexpected": leaked}

    events: list[dict[str, object]] = []
    runner = FakeRunner()
    vault = CredentialVault(
        tmp_path / "vault",
        runner=runner,
        expected_uid=os.getuid(),
        expected_gid=os.getgid(),
    )
    vault.import_value(LABEL, SECRET)
    broker = CredentialBroker(
        CredentialCatalog.from_mapping({"schema": CATALOG_SCHEMA, "credentials": [entry()]}),
        vault,
        CredentialProviderRegistry((LeakingPlugin(),)),
        http_client=FakeHttp([]),
        leak_audit=events.append,
    )

    with pytest.raises(CredentialActionError, match="credential_leak_blocked"):
        broker.invoke("supabase.storage.bucket.list", {"label": LABEL})
    assert events == [
        {
            "event": "credential_leak_blocked",
            "capability": "supabase.storage.bucket.list",
            "label": LABEL,
        }
    ]


def test_plugin_error_containing_secret_is_blocked(tmp_path: Path) -> None:
    class ErrorPlugin:
        provider = "supabase"
        capabilities = ("supabase.storage.bucket.list",)

        def invoke(self, capability, entry, credential_value, arguments, http_client, limits):
            raise RuntimeError(f"upstream body {credential_value}")

    events: list[dict[str, object]] = []
    runner = FakeRunner()
    vault = CredentialVault(
        tmp_path / "vault",
        runner=runner,
        expected_uid=os.getuid(),
        expected_gid=os.getgid(),
    )
    vault.import_value(LABEL, SECRET)
    broker = CredentialBroker(
        CredentialCatalog.from_mapping({"schema": CATALOG_SCHEMA, "credentials": [entry()]}),
        vault,
        CredentialProviderRegistry((ErrorPlugin(),)),
        leak_audit=events.append,
    )

    with pytest.raises(CredentialActionError, match="credential_leak_blocked"):
        broker.invoke("supabase.storage.bucket.list", {"label": LABEL})
    assert events


def test_provider_registry_rejects_duplicate_capabilities() -> None:
    class Plugin:
        capabilities = ("demo.action",)

    registry = CredentialProviderRegistry((Plugin(),))
    assert registry.resolve("demo.action") is not None
    with pytest.raises(ValueError, match="duplicate"):
        registry.register(Plugin())


def test_credential_value_leak_scanner_checks_raw_and_base64() -> None:
    encoded = base64.b64encode(SECRET.encode()).decode()
    assert credential_value_leaks({"x": SECRET}, SECRET)
    assert credential_value_leaks({"x": encoded}, SECRET)
    assert not credential_value_leaks({"ok": True}, SECRET)


def test_http_client_never_follows_redirects_and_uses_lionkey_user_agent() -> None:
    seen: list[object] = []

    class Response:
        status = 302

        def read(self, limit: int) -> bytes:
            return b"redirect"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(request, *, timeout):
        seen.append(request)
        return Response()

    client = UrllibCredentialHttpClient(opener=opener)
    response = client.request(
        "GET",
        "https://storage.test/redirect",
        headers={"User-Agent": "Python-urllib", "Authorization": f"Bearer {SECRET}"},
        body=None,
        timeout=5,
    )
    assert response.status_code == 302
    assert len(seen) == 1
    assert seen[0].headers["User-agent"] == "lionkey/0.1"

    # The default opener owns an explicit handler that returns None, so a 3xx
    # cannot be replayed to a second host with its credential headers.
    default_opener = UrllibCredentialHttpClient().opener.__self__
    redirect_handler = next(
        handler for handler in default_opener.handlers if handler.__class__.__name__ == "_NoRedirect"
    )
    assert redirect_handler.redirect_request(None, None, 302, "found", {}, "https://attacker.test") is None
