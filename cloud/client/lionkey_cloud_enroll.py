#!/usr/bin/env python3
"""Ask lionkey cloud for a card without the card secret ever leaving this host.

The host generates the secret, sends only its SHA-256 to /v1/enroll, and stores the full card
encrypted with systemd-creds in the local vault. The owner then approves the pending card in
the web UI after comparing the printed pair code. Nothing secret is printed.

usage: lionkey_cloud_enroll.py --kind machine|import --name NAME --vault-label LABEL [--vault-dir DIR] [--url URL]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener

from lionkey_cloud_pull import RejectRedirectHandler

DEFAULT_URL = "https://api.lionkey.com.tw"
DEFAULT_VAULT_DIR = "/var/lib/crux-privilege/vault"
LABEL_PATTERN = re.compile(r"^[a-z0-9][a-z0-9:._%/@+-]{0,199}$")
NAME_PATTERN = re.compile(r"^[\w ._:-]{1,60}$")
CARD_ID = re.compile(r"^[a-z2-7]{10}$")
PAIR_CODE = re.compile(r"^[A-Z2-7]{6}$")


class EnrollError(Exception):
    pass


def new_secret() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")


def vault_path(vault_dir: str, label: str) -> tuple[Path, str]:
    if not LABEL_PATTERN.fullmatch(label):
        raise EnrollError("invalid vault label")
    name = quote(label, safe="-._")
    root = Path(vault_dir).resolve()
    path = (root / f"{name}.cred").resolve()
    if path.parent != root:
        raise EnrollError("vault path escapes directory")
    return path, name


def request_enroll(url: str, kind: str, name: str, secret_hash: str, opener=None) -> dict:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise EnrollError("HTTPS URL required")
    body = json.dumps({"kind": kind, "name": name, "secret_hash": secret_hash}).encode()
    req = Request(url.rstrip("/") + "/v1/enroll", data=body, method="POST",
                  headers={"Content-Type": "application/json", "User-Agent": "lionkey-enroll/1"})
    client = opener or build_opener(RejectRedirectHandler())
    try:
        with client.open(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
    except HTTPError as error:
        raise EnrollError(f"HTTP {error.code}") from error
    except (URLError, OSError, ValueError) as error:
        raise EnrollError("network or response failure") from error
    if not isinstance(data, dict) or not CARD_ID.fullmatch(str(data.get("id"))) or not PAIR_CODE.fullmatch(str(data.get("pair_code"))):
        raise EnrollError("invalid server response")
    return data


def store_encrypted(path: Path, cred_name: str, card: str, run=None) -> None:
    run = run or subprocess.run
    fd, tmp = tempfile.mkstemp(prefix=".credential-", dir=path.parent)
    os.close(fd)
    try:
        result = run(["systemd-creds", "encrypt", f"--name={cred_name}", "-", tmp],
                     input=card.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=20)
        if result.returncode != 0:
            raise EnrollError("systemd-creds encrypt failed")
        os.chmod(tmp, 0o600)
        os.link(tmp, path)  # fails if the label already exists: never overwrite a card
    finally:
        Path(tmp).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kind", choices=("machine", "import"), required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--vault-label", required=True)
    parser.add_argument("--vault-dir", default=DEFAULT_VAULT_DIR)
    parser.add_argument("--url", default=DEFAULT_URL)
    args = parser.parse_args(argv)
    try:
        if not NAME_PATTERN.fullmatch(args.name):
            raise EnrollError("invalid name")
        path, cred_name = vault_path(args.vault_dir, args.vault_label)
        if path.exists():
            raise EnrollError("vault label already exists")
        secret = new_secret()
        data = request_enroll(args.url, args.kind, args.name, hashlib.sha256(secret.encode()).hexdigest())
        card = f"lk_{'m' if args.kind == 'machine' else 'i'}_{data['id']}_{secret}"
        store_encrypted(path, cred_name, card)
        del card, secret
        print(f"card id:   {data['id']}")
        print(f"pair code: {data['pair_code']}")
        print(f"stored as: {args.vault_label} (encrypted, not shown)")
        print(f"approve within {int(data.get('expires_in_seconds', 3600)) // 60} minutes in the owner UI")
        return 0
    except (EnrollError, OSError) as error:
        print(f"error: enroll failed ({error})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
