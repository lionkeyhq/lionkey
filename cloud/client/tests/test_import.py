import io
import json
from pathlib import Path
from subprocess import CompletedProcess
from urllib.error import HTTPError
from urllib.parse import quote

import pytest

import lionkey_cloud_import as importer
from lionkey_cloud_import import (
    DEFAULT_VAULT_DIR,
    classify,
    decrypt_local,
    fingerprint,
    is_denied,
    main,
)


def test_deny_list_blocks_high_privilege_labels_until_explicit_override():
    assert is_denied("cloudflare:global-token")
    assert is_denied("cloudflare:master-key")
    assert is_denied("hetzner:root")
    assert is_denied("aws:account")
    assert is_denied("github:token")
    assert is_denied("cloudflare:lionkey-deploy")
    assert not is_denied("service:token")
    assert DEFAULT_VAULT_DIR.startswith("/var/lib/")
    assert DEFAULT_VAULT_DIR.endswith("-privilege/vault")


def test_action_classification_and_local_decrypt_keep_value_out_of_errors():
    assert classify(None, None) == "missing_local"
    assert classify("abc123", "abc123") == "same"
    assert classify("abc123", "different") == "DIFFERENT"
    assert classify("abc123", None) == "upload"

    class Runner:
        def __call__(self, argv, **kwargs):
            assert argv[0] == "systemd-creds"
            assert any(argument.startswith("--name=") for argument in argv)
            return CompletedProcess(argv, 0, stdout=b"secret-value", stderr=b"")

    value = decrypt_local(Path("/tmp/vault"), "service:token", run_command=Runner(), exists=True)
    assert value == "secret-value"


def test_dry_run_calls_check_but_never_import_post(tmp_path, monkeypatch, capsys):
    card = tmp_path / "card"
    card.write_text("fake-card")
    card.chmod(0o600)
    labels = tmp_path / "labels"
    labels.write_text("service:token\ncloudflare:global-token\n")
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / f"{quote('service:token', safe='-._')}.cred").write_bytes(b"encrypted")

    monkeypatch.setattr(importer, "run_command", lambda *args, **kwargs: CompletedProcess(args[0], 0, stdout=b"secret-value", stderr=b""))
    monkeypatch.setattr(importer, "fetch_import_check", lambda *args, **kwargs: {"service:token": None})
    monkeypatch.setattr(importer, "post_import", lambda *args, **kwargs: pytest.fail("dry run must not POST import"))

    assert main(["--card-file", str(card), "--labels-file", str(labels), "--vault-dir", str(vault), "--url", "https://api.example"]) == 0
    output = capsys.readouterr()
    assert "service:token" in output.out
    assert "upload" in output.out
    assert "cloudflare:global-token" in output.out
    assert "DENIED" in output.out
    assert "secret-value" not in output.out
    assert "secret-value" not in output.err


def test_apply_uploads_only_missing_labels_and_rechecks_fingerprints(tmp_path, monkeypatch):
    card = tmp_path / "card"
    card.write_text("fake-card")
    card.chmod(0o600)
    labels = tmp_path / "labels"
    labels.write_text("service:token\n")
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / f"{quote('service:token', safe='-._')}.cred").write_bytes(b"encrypted")
    value = "secret-value"
    fp = fingerprint(value)
    calls = []
    monkeypatch.setattr(importer, "run_command", lambda *args, **kwargs: CompletedProcess(args[0], 0, stdout=value.encode(), stderr=b""))
    monkeypatch.setattr(importer, "fetch_import_check", lambda _url, _card, check_labels, **_kwargs: {label: None for label in check_labels} if not calls else {label: fp for label in check_labels})

    def upload(*args, **kwargs):
        calls.append((args, kwargs))
        return {"label": "service:token", "fingerprint": fp, "version": 1}

    monkeypatch.setattr(importer, "post_import", upload)
    assert main(["--card-file", str(card), "--labels-file", str(labels), "--vault-dir", str(vault), "--url", "https://api.example", "--apply"]) == 0
    assert len(calls) == 1


def test_apply_fails_when_recheck_fingerprint_differs(tmp_path, monkeypatch, capsys):
    card = tmp_path / "card"
    card.write_text("fake-card")
    card.chmod(0o600)
    labels = tmp_path / "labels"
    labels.write_text("service:token\n")
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / f"{quote('service:token', safe='-._')}.cred").write_bytes(b"encrypted")
    monkeypatch.setattr(importer, "run_command", lambda *args, **kwargs: CompletedProcess(args[0], 0, stdout=b"secret-value", stderr=b""))
    monkeypatch.setattr(importer, "fetch_import_check", lambda *args, **kwargs: {"service:token": None})
    monkeypatch.setattr(importer, "post_import", lambda *args, **kwargs: {"label": "service:token", "fingerprint": "bad", "version": 1})

    assert main(["--card-file", str(card), "--labels-file", str(labels), "--vault-dir", str(vault), "--url", "https://api.example", "--apply"]) == 1
    output = capsys.readouterr()
    assert "secret-value" not in output.out
    assert "secret-value" not in output.err


def test_missing_local_file_is_reported_without_running_decrypt(tmp_path, monkeypatch, capsys):
    card = tmp_path / "card"
    card.write_text("fake-card")
    card.chmod(0o600)
    labels = tmp_path / "labels"
    labels.write_text("missing:key\n")
    vault = tmp_path / "vault"
    vault.mkdir()
    monkeypatch.setattr(importer, "fetch_import_check", lambda *args, **kwargs: {"missing:key": None})
    monkeypatch.setattr(importer, "run_command", lambda *args, **kwargs: pytest.fail("missing local file must not decrypt"))

    assert main(["--card-file", str(card), "--labels-file", str(labels), "--vault-dir", str(vault), "--url", "https://api.example"]) == 0
    assert "missing_local" in capsys.readouterr().out
