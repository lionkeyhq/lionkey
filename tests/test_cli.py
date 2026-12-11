from __future__ import annotations

import json
import os
from pathlib import Path

from lionkey.catalog import CATALOG_SCHEMA
from lionkey.cli import main
from lionkey.vault import VaultCommandResult


LABEL = "supabase:demo-storage"
SECRET = "service-role-canary-123"


def entry() -> dict[str, object]:
    return {
        "label": LABEL,
        "provider": "supabase",
        "kind": "service_role",
        "title": "Demo storage",
        "description": "Demo credential for storage actions.",
        "aliases": ["demo", "storage"],
        "endpoint": "https://storage.test",
        "project_ref": "demo-project",
        "environment": "staging",
        "status": "active",
        "allowed_capabilities": ["supabase.health"],
        "notes": "No value here.",
    }


class FakeRunner:
    def run(self, argv, *, input_bytes: bytes, timeout: float):
        if argv[1] == "encrypt":
            return VaultCommandResult(0, b"encrypted:" + input_bytes)
        return VaultCommandResult(0, input_bytes.removeprefix(b"encrypted:"))


def set_config(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    vault_dir = tmp_path / "vault"
    catalog_path = tmp_path / "catalog.json"
    monkeypatch.setenv("LIONKEY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("LIONKEY_CATALOG_PATH", str(catalog_path))
    monkeypatch.setenv("LIONKEY_OWNER_UID", str(os.getuid()))
    monkeypatch.setenv("LIONKEY_OWNER_GID", str(os.getgid()))
    return vault_dir, catalog_path


def test_vault_cli_import_list_verify_remove_never_prints_values(tmp_path: Path, monkeypatch, capsys) -> None:
    vault_dir, _catalog_path = set_config(monkeypatch, tmp_path)
    env_file = tmp_path / "secrets.env"
    env_file.write_text(f"SUPABASE_KEY={SECRET}\n", encoding="utf-8")
    env_file.chmod(0o600)

    assert (
        main(
            ["vault", "import", LABEL, "--from-env-file", str(env_file), "--key", "SUPABASE_KEY"],
            runner=FakeRunner(),
        )
        == 0
    )
    assert SECRET not in capsys.readouterr().out

    assert main(["vault", "list"], runner=FakeRunner()) == 0
    listed = capsys.readouterr().out
    assert LABEL in listed
    assert SECRET not in listed
    assert "fingerprint" in listed

    assert main(["vault", "verify", LABEL], runner=FakeRunner()) == 0
    assert SECRET not in capsys.readouterr().out
    assert main(["vault", "remove", LABEL], runner=FakeRunner()) == 0
    assert SECRET not in capsys.readouterr().out
    assert not (vault_dir / "supabase%3Ademo-storage.cred").exists()


def test_catalog_validate_and_search_are_plain_metadata_only(tmp_path: Path, monkeypatch, capsys) -> None:
    vault_dir, catalog_path = set_config(monkeypatch, tmp_path)
    catalog_path.write_text(
        json.dumps({"schema": CATALOG_SCHEMA, "credentials": [entry()]}), encoding="utf-8"
    )
    catalog_path.chmod(0o644)

    assert main(["catalog", "validate", str(catalog_path)]) == 0
    assert capsys.readouterr().out.strip() == "valid"

    from lionkey.vault import CredentialVault

    vault = CredentialVault(
        vault_dir,
        runner=FakeRunner(),
        expected_uid=os.getuid(),
        expected_gid=os.getgid(),
    )
    vault.import_value(LABEL, SECRET)
    assert main(["catalog", "search", "demo"]) == 0
    output = capsys.readouterr().out
    assert SECRET not in output
    assert json.loads(output)[0]["available"] is True


def test_catalog_validate_reports_invalid_without_dumping_file_content(tmp_path: Path, capsys) -> None:
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps({"schema": CATALOG_SCHEMA, "credentials": [{"value": SECRET}]}), encoding="utf-8")
    path.chmod(0o644)

    assert main(["catalog", "validate", str(path)]) == 1
    output = capsys.readouterr().out
    assert output.strip().startswith("invalid ")
    assert SECRET not in output
