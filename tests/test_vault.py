from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from lionkey.vault import (
    CredentialVault,
    CredentialVaultError,
    VaultCommandResult,
    label_from_vault_filename,
    normalize_vault_filename,
    read_env_value,
)


LABEL = "supabase:demo-storage"
SECRET = "service-role-canary-123"


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], bytes, float]] = []

    def run(self, argv, *, input_bytes: bytes, timeout: float):
        self.calls.append((tuple(argv), input_bytes, timeout))
        if argv[1] == "encrypt":
            return VaultCommandResult(0, b"encrypted:" + input_bytes)
        assert argv[1] == "decrypt"
        return VaultCommandResult(0, input_bytes.removeprefix(b"encrypted:"))


class FailingRunner(FakeRunner):
    def run(self, argv, *, input_bytes: bytes, timeout: float):
        self.calls.append((tuple(argv), input_bytes, timeout))
        return VaultCommandResult(1, b"", b"secret must not escape")


class WeirdErrorRunner(FakeRunner):
    def run(self, argv, *, input_bytes: bytes, timeout: float):
        raise CredentialVaultError(["not", "a", "safe", "reason"])


def make_vault(tmp_path: Path, runner: FakeRunner | None = None) -> tuple[CredentialVault, FakeRunner]:
    actual_runner = runner or FakeRunner()
    return (
        CredentialVault(
            tmp_path / "vault",
            runner=actual_runner,
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        ),
        actual_runner,
    )


def test_vault_encrypts_and_decrypts_via_stdin_with_encoded_name(tmp_path: Path) -> None:
    vault, runner = make_vault(tmp_path)

    vault.import_value(LABEL, SECRET)
    assert vault.read_value(LABEL) == SECRET

    encrypt_argv, encrypt_input, _ = runner.calls[0]
    decrypt_argv, decrypt_input, _ = runner.calls[-1]
    assert encrypt_argv == (
        "/usr/bin/systemd-creds",
        "encrypt",
        "--name=supabase%3Ademo-storage",
        "-",
        "-",
    )
    assert decrypt_argv == (
        "/usr/bin/systemd-creds",
        "decrypt",
        "--name=supabase%3Ademo-storage",
        "-",
        "-",
    )
    assert encrypt_input == SECRET.encode()
    assert decrypt_input.startswith(b"encrypted:")
    assert SECRET not in " ".join(encrypt_argv + decrypt_argv)


def test_vault_directory_and_files_have_strict_owner_and_modes(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path)
    vault.import_value(LABEL, SECRET)
    path = vault.vault_dir / normalize_vault_filename(LABEL)

    assert stat.S_IMODE(vault.vault_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.stat().st_uid == os.getuid()
    assert path.stat().st_gid == os.getgid()

    path.chmod(0o644)
    with pytest.raises(CredentialVaultError, match="credential_vault_permissions"):
        vault.read_value(LABEL)


def test_vault_rejects_bad_directory_and_symlink_file(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path)
    vault.import_value(LABEL, SECRET)
    path = vault.vault_dir / normalize_vault_filename(LABEL)
    path.unlink()
    path.symlink_to(tmp_path / "outside")
    with pytest.raises(CredentialVaultError, match="credential_vault_permissions"):
        vault.read_value(LABEL)

    bad_dir = tmp_path / "bad-vault"
    bad_dir.mkdir(mode=0o755)
    bad_dir.chmod(0o755)
    with pytest.raises(CredentialVaultError, match="credential_vault_permissions"):
        CredentialVault(
            bad_dir,
            runner=FakeRunner(),
            expected_uid=os.getuid(),
            expected_gid=os.getgid(),
        )


def test_vault_atomic_replace_leaves_no_temporary_files(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path)
    vault.import_value(LABEL, "old-value")
    vault.import_value(LABEL, "new-value")

    assert vault.read_value(LABEL) == "new-value"
    assert list(vault.vault_dir.glob(".credential-*")) == []


def test_vault_failed_encryption_does_not_replace_existing_ciphertext(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path)
    vault.import_value(LABEL, SECRET)
    path = vault.vault_dir / normalize_vault_filename(LABEL)
    before = path.read_bytes()
    vault.runner = FailingRunner()

    with pytest.raises(CredentialVaultError, match="credential_vault_encrypt_failed"):
        vault.import_value(LABEL, "replacement")
    assert path.read_bytes() == before


def test_list_verify_fingerprint_and_remove_never_return_plaintext(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path)
    vault.import_value(LABEL, SECRET)

    entries = vault.list_entries()
    assert entries[0]["label"] == LABEL
    assert len(entries[0]["fingerprint"]) == 8
    assert SECRET not in str(entries)
    assert vault.verify(LABEL) is True
    assert vault.remove(LABEL) is True
    assert vault.remove(LABEL) is False
    with pytest.raises(CredentialVaultError, match="credential_vault_missing"):
        vault.verify(LABEL)


def test_env_file_reader_requires_0600_and_single_requested_key(tmp_path: Path) -> None:
    path = tmp_path / "secrets.env"
    path.write_text(
        "# comment\nexport TARGET='value with spaces'\nOTHER=ignored\n", encoding="utf-8"
    )
    path.chmod(0o600)
    assert read_env_value(path, "TARGET") == "value with spaces"

    path.chmod(0o644)
    with pytest.raises(CredentialVaultError, match="credential_env_permissions"):
        read_env_value(path, "TARGET")

    path.chmod(0o600)
    path.write_text("TARGET=one\nTARGET=two\n", encoding="utf-8")
    with pytest.raises(CredentialVaultError, match="credential_env_invalid"):
        read_env_value(path, "TARGET")


def test_env_file_reader_rejects_symlink_missing_key_and_bad_key_name(tmp_path: Path) -> None:
    target = tmp_path / "target.env"
    target.write_text("TARGET=value\n", encoding="utf-8")
    target.chmod(0o600)
    link = tmp_path / "link.env"
    link.symlink_to(target)
    with pytest.raises(CredentialVaultError, match="credential_env_permissions"):
        read_env_value(link, "TARGET")
    with pytest.raises(CredentialVaultError, match="credential_value_missing"):
        read_env_value(target, "MISSING")
    with pytest.raises(CredentialVaultError, match="credential_env_key_invalid"):
        read_env_value(target, "not-safe")


def test_filename_normalization_is_reversible_and_validates_labels() -> None:
    filename = normalize_vault_filename(LABEL)
    assert filename == "supabase%3Ademo-storage.cred"
    assert label_from_vault_filename(filename) == LABEL
    assert label_from_vault_filename("unsafe.txt") is None
    with pytest.raises(CredentialVaultError, match="credential_label_invalid"):
        normalize_vault_filename("../escape")


def test_runner_failure_is_stable_and_does_not_expose_stderr(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path, FailingRunner())

    with pytest.raises(CredentialVaultError) as error:
        vault.import_value(LABEL, SECRET)
    assert str(error.value) == "credential_vault_encrypt_failed"
    assert SECRET not in str(error.value)


def test_runner_exception_with_non_string_reason_is_still_stable(tmp_path: Path) -> None:
    vault, _runner = make_vault(tmp_path, WeirdErrorRunner())

    with pytest.raises(CredentialVaultError) as error:
        vault.import_value(LABEL, SECRET)
    assert str(error.value) == "credential_vault_command_failed"
