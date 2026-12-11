import io
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from lionkey_cloud_pull import (
    PullError,
    RedirectRefused,
    RejectRedirectHandler,
    fetch_pull,
    main,
    read_card_file,
    safe_output_path,
    write_pull_results,
)


class Response:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def result_body(*labels):
    return json.dumps(
        {
            "secrets": [
                {"label": label, "version": 1, "fingerprint": f"fp-{index}", "value": f"value-{index}"}
                for index, label in enumerate(labels)
            ],
            "pulled_at": "2026-11-04T00:00:00.000Z",
        }
    ).encode()


def test_redirect_handler_refuses_redirect_without_a_follow_up_request():
    handler = RejectRedirectHandler()
    with pytest.raises(RedirectRefused):
        handler.redirect_request(None, "https://target.example/", 302, "redirect", {}, "https://api.example/")


def test_fetch_retries_network_and_5xx_without_following_redirect():
    calls = []
    responses = [HTTPError("https://api.example/v1/pull", 503, "busy", {}, io.BytesIO()), URLError("offline"), Response(body=result_body("service:key"))]

    class Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, request.headers.get("Authorization"), request.headers.get("User-agent")))
            item = responses.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

    sleeps = []
    result = fetch_pull("https://api.example", "fake-card", opener=Opener(), sleep=sleeps.append)
    assert result["secrets"][0]["label"] == "service:key"
    assert len(calls) == 3
    assert all(call[1] == "Bearer fake-card" for call in calls)
    assert all(call[2] == "lionkey-pull/1" for call in calls)
    assert sleeps == [0.25, 0.5]


def test_fetch_rejects_non_https_and_does_not_expose_redirect_response_body():
    with pytest.raises(PullError):
        fetch_pull("http://127.0.0.1:1", "fake-card")

    class RedirectOpener:
        def __init__(self):
            self.calls = 0

        def open(self, request, timeout):
            self.calls += 1
            raise HTTPError(request.full_url, 302, "redirect", {"Location": "https://target.example/"}, io.BytesIO(b"stored-value"))

    opener = RedirectOpener()
    with pytest.raises(PullError) as error:
        fetch_pull("https://api.example", "fake-card", opener=opener)
    assert "stored-value" not in str(error.value)
    assert opener.calls == 1


def test_atomic_files_are_private_and_manifest_cleanup_removes_only_owned_files(tmp_path):
    out = tmp_path / "output"
    write_pull_results(out, [{"label": "old:key", "fingerprint": "old", "value": "old-value"}])
    old_path = out / "old%3Akey"
    assert old_path.read_text() == "old-value"
    assert old_path.stat().st_mode & 0o777 == 0o600
    assert out.stat().st_mode & 0o777 == 0o700

    write_pull_results(out, [{"label": "new/key", "fingerprint": "new", "value": "new-value"}])
    assert not old_path.exists()
    new_path = out / "new%2Fkey"
    assert new_path.read_text() == "new-value"
    manifest = json.loads((out / ".manifest.json").read_text())
    assert manifest == {"files": ["new%2Fkey"]}


def test_path_escape_and_card_file_permissions_are_rejected(tmp_path, monkeypatch):
    out = tmp_path / "output"
    with pytest.raises(PullError):
        safe_output_path(out, "bad\x00label")
    for hostile in (".manifest.json", "..", ".hidden"):
        with pytest.raises(PullError):
            safe_output_path(out, hostile)

    card = tmp_path / "card"
    card.write_text("fake-card")
    card.chmod(0o640)
    with pytest.raises(PullError):
        read_card_file(card)

    credentials = tmp_path / "credentials"
    credentials.mkdir()
    credential_card = credentials / "card"
    credential_card.write_text("fake-card")
    credential_card.chmod(0o640)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(credentials))
    assert read_card_file(credential_card) == "fake-card"


def test_main_prints_counts_and_fingerprints_but_never_values(tmp_path, monkeypatch, capsys):
    card = tmp_path / "card"
    card.write_text("fake-card")
    card.chmod(0o600)
    monkeypatch.setattr("lionkey_cloud_pull.fetch_pull", lambda *args, **kwargs: {"secrets": [{"label": "service:key", "fingerprint": "abcdef", "value": "never-print-this"}]})

    assert main(["--card-file", str(card), "--url", "https://api.example", "--out", str(tmp_path / "output")]) == 0
    output = capsys.readouterr()
    assert "service:key" in output.out
    assert "abcdef" in output.out
    assert "never-print-this" not in output.out
    assert "never-print-this" not in output.err
