#!/usr/bin/env python3
"""Compare and import local systemd-creds values into lionkey cloud."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from lionkey_cloud_pull import PullError, RedirectRefused, RejectRedirectHandler, read_card_file


DEFAULT_URL = "https://api.lionkey.com.tw"
DEFAULT_VAULT_DIR = "/var/lib/crux-privilege/vault"
USER_AGENT = "lionkey-import/1"
LABEL_PATTERN = re.compile(r"^[a-z0-9][a-z0-9:._%/@+-]{0,199}$")
DENY_PATTERNS = (
    re.compile(r"^cloudflare:.*(global|master|super)", re.IGNORECASE),
    # the token that can redeploy the cloud service itself must never be releasable from it
    re.compile(r"^cloudflare:lionkey-", re.IGNORECASE),
    re.compile(r"^aws:", re.IGNORECASE),
    re.compile(r"^github:", re.IGNORECASE),
    re.compile(r"^hetzner:", re.IGNORECASE),
    re.compile(r"^ovh:", re.IGNORECASE),
    re.compile(r"^claude_code_oauth:", re.IGNORECASE),
)


class ImportClientError(Exception):
    """A value-free importer error."""


def is_denied(label: str) -> bool:
    return any(pattern.search(label) for pattern in DENY_PATTERNS)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def classify(local_fp: str | None, cloud_fp: str | None) -> str:
    if local_fp is None:
        return "missing_local"
    if cloud_fp is None:
        return "upload"
    if local_fp == cloud_fp:
        return "same"
    return "DIFFERENT"


def _vault_file(vault_dir: str | os.PathLike[str], label: str) -> Path:
    if not isinstance(label, str) or not LABEL_PATTERN.fullmatch(label):
        raise ImportClientError("invalid label")
    root = Path(vault_dir).resolve()
    filename = quote(label, safe="-._") + ".cred"
    path = (root / filename).resolve()
    if path.parent != root:
        raise ImportClientError("vault path escapes directory")
    return path


def run_command(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=20, **kwargs)


def decrypt_local(
    vault_dir: str | os.PathLike[str],
    label: str,
    *,
    run_command: Callable[..., Any] | None = None,
    exists: bool | None = None,
) -> str | None:
    path = _vault_file(vault_dir, label)
    if exists is None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise ImportClientError("local vault unavailable") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ImportClientError("local vault file unavailable")
    elif not exists:
        return None
    name = path.name[:-5]
    try:
        runner = run_command or globals()["run_command"]
        result = runner(["systemd-creds", "decrypt", f"--name={name}", str(path), "-"])
        returncode = int(getattr(result, "returncode"))
        output = bytes(getattr(result, "stdout"))
    except (OSError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
        raise ImportClientError("local decrypt failed") from error
    if returncode != 0 or not output:
        raise ImportClientError("local decrypt failed")
    try:
        return output.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ImportClientError("local decrypt failed") from error


def _read_labels(path: str | os.PathLike[str]) -> list[str]:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise ImportClientError("labels file unavailable") from error
    labels: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        label = raw.strip()
        if not label or label.startswith("#"):
            continue
        if not LABEL_PATTERN.fullmatch(label) or label in seen:
            raise ImportClientError("invalid labels file")
        labels.append(label)
        seen.add(label)
    if not labels:
        raise ImportClientError("labels file is empty")
    return labels


def _endpoint(url: str, path: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ImportClientError("HTTPS URL required")
    return url.rstrip("/") + path


def _post_json(
    url: str,
    card: str,
    payload: dict[str, Any],
    *,
    opener: Any | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    request = Request(
        url,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {card}", "Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT, "Cache-Control": "no-store"},
    )
    client = opener or build_opener(RejectRedirectHandler())
    for attempt in range(4):
        try:
            with client.open(request, timeout=20) as response:
                status_value = getattr(response, "status", None)
                status = int(status_value if status_value is not None else response.getcode())
                body = response.read()
            if 500 <= status <= 599:
                raise HTTPError(url, status, "server error", {}, None)
            if status < 200 or status >= 300:
                raise ImportClientError(f"HTTP {status}")
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ImportClientError("invalid server response") from error
            if not isinstance(parsed, dict):
                raise ImportClientError("invalid server response")
            return parsed
        except HTTPError as error:
            if 500 <= error.code <= 599 and attempt < 3:
                sleep(0.25 * (2**attempt))
                continue
            if 300 <= error.code <= 399:
                raise RedirectRefused("redirects are disabled") from error
            raise ImportClientError(f"HTTP {error.code}") from error
        except RedirectRefused:
            raise
        except (URLError, TimeoutError, OSError) as error:
            if attempt < 3:
                sleep(0.25 * (2**attempt))
                continue
            raise ImportClientError("network failure") from error
    raise ImportClientError("network failure")


def fetch_import_check(url: str, card: str, labels: list[str], **kwargs: Any) -> dict[str, str | None]:
    payload = _post_json(_endpoint(url, "/v1/import/check"), card, {"labels": labels}, **kwargs)
    if any(label not in payload or (payload[label] is not None and not isinstance(payload[label], str)) for label in labels):
        raise ImportClientError("invalid check response")
    return {label: payload[label] for label in labels}


def post_import(url: str, card: str, label: str, value: str, **kwargs: Any) -> dict[str, Any]:
    return _post_json(_endpoint(url, "/v1/import"), card, {"label": label, "value": value}, **kwargs)


def _format_row(label: str, local_fp: str | None, cloud_fp: str | None, action: str) -> str:
    return f"{label}  {local_fp or '-'}  {cloud_fp or '-'}  {action}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare or import local lionkey credentials")
    card_source = parser.add_mutually_exclusive_group(required=True)
    card_source.add_argument("--card-file")
    card_source.add_argument("--card-env", help="read the card from this environment variable (e.g. under lionkey-run)")
    parser.add_argument("--labels-file", required=True)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--vault-dir", default=DEFAULT_VAULT_DIR)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--allow-high-privilege", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.card_env:
            card = os.environ.get(args.card_env, "").strip()
            if not card or "\n" in card:
                raise ImportClientError("card env var missing")
        else:
            card = read_card_file(args.card_file)
        labels = _read_labels(args.labels_file)
        active_labels = [label for label in labels if args.allow_high_privilege or not is_denied(label)]
        values: dict[str, str | None] = {}
        local_fps: dict[str, str | None] = {}
        for label in active_labels:
            value = decrypt_local(args.vault_dir, label)
            values[label] = value
            local_fps[label] = fingerprint(value) if value is not None else None
        cloud_fps = fetch_import_check(args.url, card, active_labels)
        actions = {label: classify(local_fps.get(label), cloud_fps.get(label)) for label in active_labels}
        if args.apply:
            for label in active_labels:
                if actions[label] == "upload":
                    value = values[label]
                    if value is None:
                        raise ImportClientError("missing local value")
                    post_import(args.url, card, label, value)
            uploaded = [label for label in active_labels if actions[label] == "upload"]
            if uploaded:
                verified = fetch_import_check(args.url, card, uploaded)
                for label in uploaded:
                    if verified.get(label) != local_fps[label]:
                        raise ImportClientError("fingerprint mismatch")
                cloud_fps.update(verified)
        for label in labels:
            if label not in active_labels:
                print(_format_row(label, None, None, "DENIED"))
            else:
                print(_format_row(label, local_fps[label], cloud_fps.get(label), actions[label]))
        return 0
    except (ImportClientError, PullError, OSError, ValueError):
        print("error: import failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
