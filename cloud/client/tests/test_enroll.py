import hashlib
import json
from pathlib import Path

import pytest

import lionkey_cloud_enroll as enroll


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def read(self):
        return json.dumps(self.payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_only_the_hash_leaves_the_host_and_nothing_secret_is_printed(tmp_path, monkeypatch, capsys):
    sent = {}
    stored = {}

    class Opener:
        def open(self, req, timeout):
            sent.update(json.loads(req.data))
            return FakeResponse({"id": "abcdefghij", "pair_code": "ABC234", "expires_in_seconds": 3600})

    def fake_run(argv, input, **kwargs):
        stored["argv"] = argv
        stored["card"] = input.decode()
        Path(argv[-1]).write_bytes(b"ciphertext")
        class R: returncode = 0
        return R()

    monkeypatch.setattr(enroll, "build_opener", lambda *a: Opener())
    monkeypatch.setattr(enroll.subprocess, "run", fake_run)

    rc = enroll.main(["--kind", "machine", "--name", "example-host", "--vault-label", "lionkey-cloud:card-test", "--vault-dir", str(tmp_path)])
    out = capsys.readouterr()
    assert rc == 0
    card = stored["card"]
    secret = card.split("_", 3)[3]
    assert card.startswith("lk_m_abcdefghij_")
    assert sent["secret_hash"] == hashlib.sha256(secret.encode()).hexdigest()
    assert secret not in json.dumps(sent)
    assert secret not in out.out + out.err
    assert "ABC234" in out.out
    assert stored["argv"][:3] == ["systemd-creds", "encrypt", "--name=lionkey-cloud%3Acard-test"]
    assert (tmp_path / "lionkey-cloud%3Acard-test.cred").read_bytes() == b"ciphertext"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".credential-")]



def test_refuses_to_overwrite_an_existing_card(tmp_path, capsys):
    (tmp_path / "lionkey-cloud%3Acard-x.cred").write_bytes(b"old")
    rc = enroll.main(["--kind", "machine", "--name", "x", "--vault-label", "lionkey-cloud:card-x", "--vault-dir", str(tmp_path)])
    assert rc == 1
    assert (tmp_path / "lionkey-cloud%3Acard-x.cred").read_bytes() == b"old"


def test_rejects_malformed_server_response():
    class Opener:
        def open(self, req, timeout):
            return FakeResponse({"id": "../etc", "pair_code": "x"})
    with pytest.raises(enroll.EnrollError):
        enroll.request_enroll("https://api.example.test", "machine", "x", "0" * 64, opener=Opener())
