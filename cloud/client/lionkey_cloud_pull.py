#!/usr/bin/env python3
"""Pull release values from the lionkey cloud machine API."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile
import sys
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


DEFAULT_URL = "https://api.lionkey.com.tw"
DEFAULT_OUT = "/run/lionkey/cloud"
USER_AGENT = "lionkey-pull/1"
MAX_ATTEMPTS = 4


class PullError(Exception):
    """A safe, value-free client error."""


class RedirectRefused(PullError):
    """The server attempted to redirect a credential-bearing request."""


class RejectRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, _request, _fp, _code, _msg, _headers, _newurl):
        raise RedirectRefused("redirects are disabled")


def _validate_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise PullError("HTTPS URL required")
    return url.rstrip("/") + "/v1/pull"


def _request_body(labels: list[str] | None) -> bytes:
    return json.dumps({} if labels is None else {"labels": labels}, separators=(",", ":")).encode("utf-8")


def _parse_pull_response(raw: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PullError("invalid server response") from error
    if not isinstance(payload, dict) or not isinstance(payload.get("secrets"), list):
        raise PullError("invalid server response")
    seen: set[str] = set()
    for item in payload["secrets"]:
        if not isinstance(item, dict):
            raise PullError("invalid server response")
        label = item.get("label")
        if not isinstance(label, str) or not label or "\x00" in label or "\r" in label or "\n" in label or label in seen:
            raise PullError("invalid server response")
        if not isinstance(item.get("value"), str) or not isinstance(item.get("fingerprint"), str):
            raise PullError("invalid server response")
        seen.add(label)
    return payload


def fetch_pull(
    url: str,
    card: str,
    labels: list[str] | None = None,
    *,
    opener: Any | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    endpoint = _validate_url(url)
    request = Request(
        endpoint,
        data=_request_body(labels),
        method="POST",
        headers={
            "Authorization": f"Bearer {card}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
            "Cache-Control": "no-store",
        },
    )
    client = opener or build_opener(RejectRedirectHandler())
    for attempt in range(MAX_ATTEMPTS):
        try:
            with client.open(request, timeout=20) as response:
                status_value = getattr(response, "status", None)
                status = int(status_value if status_value is not None else response.getcode())
                body = response.read()
            if 500 <= status <= 599:
                raise HTTPError(endpoint, status, "server error", {}, None)
            if status < 200 or status >= 300:
                raise PullError(f"HTTP {status}")
            return _parse_pull_response(body)
        except HTTPError as error:
            if 500 <= error.code <= 599 and attempt < MAX_ATTEMPTS - 1:
                sleep(0.25 * (2**attempt))
                continue
            if 300 <= error.code <= 399:
                raise RedirectRefused("redirects are disabled") from error
            raise PullError(f"HTTP {error.code}") from error
        except RedirectRefused:
            raise
        except (URLError, TimeoutError, OSError) as error:
            if attempt < MAX_ATTEMPTS - 1:
                sleep(0.25 * (2**attempt))
                continue
            raise PullError("network failure") from error
    raise PullError("network failure")


def _under(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def read_card_file(path: str | os.PathLike[str]) -> str:
    card_path = Path(path)
    try:
        stat = card_path.lstat()
    except OSError as error:
        raise PullError("card file unavailable") from error
    if not stat or not card_path.is_file() or card_path.is_symlink():
        raise PullError("card file unavailable")
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    allowed_credentials = bool(credentials and _under(card_path, Path(credentials)))
    if stat.st_mode & 0o077 and not allowed_credentials:
        raise PullError("card file permissions are too open")
    try:
        card = card_path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise PullError("card file unavailable") from error
    if not card or "\n" in card or "\r" in card:
        raise PullError("card file is invalid")
    return card


def safe_output_path(out_dir: str | os.PathLike[str], label: str) -> Path:
    if not isinstance(label, str) or not label or "\x00" in label:
        raise PullError("label path is invalid")
    root = Path(out_dir).resolve()
    encoded = quote(label, safe="")
    if encoded.startswith("."):
        # never let a (possibly hostile) server name a file like .manifest.json or a temp file
        raise PullError("label path is invalid")
    candidate = (root / encoded).resolve()
    if not _under(candidate, root) or candidate.parent != root:
        raise PullError("label path escapes output directory")
    return candidate


def _read_manifest(path: Path) -> set[str]:
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        files = data.get("files", [])
        if not isinstance(files, list) or any(not isinstance(item, str) or Path(item).name != item for item in files):
            raise ValueError
        return set(files)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise PullError("manifest is invalid") from error


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, mode)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise


def write_pull_results(out_dir: str | os.PathLike[str], secrets: list[dict[str, Any]]) -> None:
    root = Path(out_dir)
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(root, 0o700)
    except OSError as error:
        raise PullError("output directory unavailable") from error
    manifest_path = root / ".manifest.json"
    old_files = _read_manifest(manifest_path)
    prepared: list[tuple[Path, bytes]] = []
    new_files: set[str] = set()
    for item in secrets:
        if not isinstance(item, dict) or not isinstance(item.get("label"), str) or not isinstance(item.get("value"), str):
            raise PullError("invalid server response")
        path = safe_output_path(root, item["label"])
        prepared.append((path, item["value"].encode("utf-8")))
        new_files.add(path.name)

    temporary_files: list[Path] = []
    try:
        for path, data in prepared:
            fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=root)
            temporary = Path(temporary_name)
            temporary_files.append(temporary)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        for (path, _), temporary in zip(prepared, temporary_files):
            os.replace(temporary, path)
            os.chmod(path, 0o600)
        for filename in old_files - new_files:
            owned = root / filename
            if owned.parent == root and owned.name == filename:
                owned.unlink(missing_ok=True)
        _write_atomic(manifest_path, json.dumps({"files": sorted(new_files)}, separators=(",", ":")).encode("utf-8"), 0o600)
    except OSError as error:
        for temporary in temporary_files:
            temporary.unlink(missing_ok=True)
        raise PullError("output write failed") from error


def _parse_labels(value: str | None) -> list[str] | None:
    if value is None or value == "":
        return None
    labels = [item for item in value.split(",") if item]
    return labels or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pull lionkey values")
    parser.add_argument("--card-file", required=True)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--labels")
    args = parser.parse_args(argv)
    try:
        card = read_card_file(args.card_file)
        result = fetch_pull(args.url, card, _parse_labels(args.labels))
        secrets = result["secrets"]
        write_pull_results(args.out, secrets)
        print(f"pulled {len(secrets)} secret(s)")
        for item in secrets:
            print(f"{item['label']} {item['fingerprint']}")
        return 0
    except (PullError, OSError, ValueError):
        print("error: pull failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
