from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from lionkey.catalog import (
    CATALOG_SCHEMA,
    CredentialCatalog,
    CredentialCatalogError,
    CredentialLabelError,
    derive_lease_scope,
)
from lionkey.catalog import _check_no_secret_fields
from lionkey.config import LionkeyConfig


LABEL = "supabase:demo-storage"
CAPABILITIES = [
    "supabase.health",
    "supabase.storage.bucket.list",
    "supabase.storage.bucket.create",
]
SECRET = "service-role-canary-123"


def entry(
    *,
    label: str = LABEL,
    endpoint: str = "https://storage.test",
    status: str = "active",
    allowed: list[str] | None = None,
) -> dict[str, object]:
    return {
        "label": label,
        "provider": "supabase",
        "kind": "service_role",
        "title": "Demo storage",
        "description": "A fake test credential entry.",
        "aliases": ["demo", "storage", "倉儲"],
        "endpoint": endpoint,
        "project_ref": "demo-project",
        "environment": "staging",
        "status": status,
        "allowed_capabilities": list(allowed or CAPABILITIES),
        "notes": "No credential value is stored in this catalog.",
    }


def catalog(*entries_: dict[str, object]) -> CredentialCatalog:
    return CredentialCatalog.from_mapping(
        {"schema": CATALOG_SCHEMA, "credentials": list(entries_)}
    )


def test_search_matches_plain_words_and_reports_availability_without_values() -> None:
    result = catalog(entry()).search("倉儲", availability=lambda label: label == LABEL)

    assert result[0]["label"] == LABEL
    assert result[0]["available"] is True
    assert result[0]["allowed_capabilities"] == CAPABILITIES
    assert result[0]["capability_approval"]["supabase.health"] == "AUTO"
    assert result[0]["capability_approval"]["supabase.storage.bucket.create"] == "CONFIRM"
    assert SECRET not in json.dumps(result, ensure_ascii=False)


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"schema": CATALOG_SCHEMA, "credentials": [{**entry(), "secret": SECRET}]},
        {
            "schema": CATALOG_SCHEMA,
            "credentials": [{**entry(), "notes": {"nested-token": SECRET}}],
        },
        {"schema": CATALOG_SCHEMA, "credentials": [entry()], "extra": True},
        {"schema": "wrong", "credentials": [entry()]},
    ],
)
def test_invalid_catalog_is_disabled_as_a_whole(bad_payload: dict[str, object]) -> None:
    parsed = CredentialCatalog.from_mapping(bad_payload)

    assert parsed.enabled is False
    assert parsed.entries == ()
    with pytest.raises(CredentialCatalogError, match="credential_catalog_invalid"):
        parsed.search("demo")


def test_recursive_secret_key_guard_rejects_nested_payload() -> None:
    with pytest.raises(CredentialCatalogError, match="credential_catalog_invalid"):
        _check_no_secret_fields({"safe": [{"token": SECRET}]})


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://storage.test",
        "https://user:password@storage.test",
        "https://storage.test/path?token=secret",
        "https://storage.test/path#fragment",
    ],
)
def test_catalog_rejects_non_https_or_ambiguous_endpoints(endpoint: str) -> None:
    parsed = catalog(entry(endpoint=endpoint))

    assert parsed.enabled is False


def test_catalog_load_requires_regular_0644_expected_owner(tmp_path: Path) -> None:
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({"schema": CATALOG_SCHEMA, "credentials": [entry()]}), encoding="utf-8")
    path.chmod(0o644)

    assert CredentialCatalog.load(path, expected_uid=os.getuid(), expected_gid=os.getgid()).enabled
    assert not CredentialCatalog.load(
        path, expected_uid=os.getuid() + 1, expected_gid=os.getgid()
    ).enabled

    path.chmod(0o600)
    assert CredentialCatalog.load(path, expected_uid=os.getuid(), expected_gid=os.getgid()).enabled is False


def test_catalog_load_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"schema": CATALOG_SCHEMA, "credentials": [entry()]}), encoding="utf-8")
    target.chmod(0o644)
    link = tmp_path / "catalog.json"
    link.symlink_to(target)

    assert CredentialCatalog.load(link, expected_uid=os.getuid(), expected_gid=os.getgid()).enabled is False


def test_authorize_requires_active_label_and_capability() -> None:
    parsed = catalog(entry(status="retiring"))

    with pytest.raises(CredentialLabelError, match="credential_label_not_allowed"):
        parsed.authorize(LABEL, "supabase.health")
    with pytest.raises(CredentialLabelError, match="credential_label_not_allowed"):
        catalog(entry()).authorize("supabase:missing", "supabase.health")
    with pytest.raises(CredentialLabelError, match="credential_label_not_allowed"):
        catalog(entry(allowed=["supabase.health"])).authorize(
            LABEL, "supabase.storage.bucket.list"
        )


def test_search_rejects_empty_or_overlong_queries() -> None:
    parsed = catalog(entry())
    with pytest.raises(CredentialCatalogError, match="credential_query_invalid"):
        parsed.search(" ")
    with pytest.raises(CredentialCatalogError, match="credential_query_invalid"):
        parsed.search("x" * 101)


def test_lease_scope_is_server_derived_and_accounts_are_never_leasable() -> None:
    scope = derive_lease_scope(catalog(entry()).authorize(LABEL, CAPABILITIES[1]), CAPABILITIES[1])
    assert scope == {
        "provider": "supabase",
        "project": "demo-storage",
        "resource": "list",
    }

    account = catalog(entry(label="account:owner"))
    with pytest.raises(CredentialLabelError, match="credential_not_leasable"):
        derive_lease_scope(account.authorize("account:owner", CAPABILITIES[1]), CAPABILITIES[1])


def test_config_uses_lionkey_defaults_and_environment_overrides(tmp_path: Path) -> None:
    config = LionkeyConfig.from_environment(
        {
            "LIONKEY_CATALOG_PATH": str(tmp_path / "catalog.json"),
            "LIONKEY_VAULT_DIR": str(tmp_path / "vault"),
            "LIONKEY_OWNER_UID": "123",
            "LIONKEY_OWNER_GID": "456",
        }
    )
    assert config.catalog_path == tmp_path / "catalog.json"
    assert config.vault_dir == tmp_path / "vault"
    assert (config.owner_uid, config.owner_gid) == (123, 456)
    assert "/etc/lionkey" not in str(config.catalog_path)


def test_config_defaults_are_stable() -> None:
    config = LionkeyConfig.from_environment({})
    assert config.catalog_path == Path("/etc/lionkey/catalog.json")
    assert config.vault_dir == Path("/var/lib/lionkey/vault")
    assert (config.owner_uid, config.owner_gid) == (0, 0)


def test_config_file_is_supported_and_environment_wins(tmp_path: Path) -> None:
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps(
            {
                "catalog_path": str(tmp_path / "from-file.json"),
                "vault_dir": str(tmp_path / "from-file-vault"),
                "owner_uid": os.getuid(),
                "owner_gid": os.getgid(),
            }
        ),
        encoding="utf-8",
    )

    config = LionkeyConfig.from_environment(
        {
            "LIONKEY_CONFIG_FILE": str(config_file),
            "LIONKEY_CATALOG_PATH": str(tmp_path / "from-env.json"),
        }
    )

    assert config.catalog_path == tmp_path / "from-env.json"
    assert config.vault_dir == tmp_path / "from-file-vault"
