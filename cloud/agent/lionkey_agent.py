#!/usr/bin/env python3
"""lionkey-agent: keep an encrypted, last-known-good host cache.

The agent deliberately keeps the host-side implementation in one file.  It
uses only the Python standard library so the same file can be copied to a
small host together with the systemd units.
"""

from __future__ import annotations

import argparse
import copy
import fcntl
import fnmatch
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from stat import S_ISREG, S_ISLNK
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


DEFAULT_CONFIG = "/etc/lionkey/agent.json"
DEFAULT_URL = "https://api.lionkey.com.tw"
USER_AGENT = "lionkey-agent/1"
MAX_ATTEMPTS = 4  # one request plus three retries
REQUEST_TIMEOUT = 20
MAX_VALUE_BYTES = 32 * 1024
MAX_SECRETS = 500
ALERT_DEDUP_SECONDS = 6 * 60 * 60
RESTART_TIMEOUT = 20.0
DEFAULT_SYSTEMD_ROOTS = (Path("/etc/systemd/system"), Path("/run/systemd/system"))
SAFE_CREDENTIAL_NAME = re.compile(r"[A-Za-z0-9._-]+\Z")
SAFE_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


class AgentError(Exception):
    """Base class for errors that are safe to report generically."""


class ConfigError(AgentError):
    """The non-secret agent configuration is malformed."""


class LocalError(AgentError):
    """A local filesystem, subprocess, or state error."""


class PullError(AgentError):
    """A safe, value-free cloud pull error."""


class RedirectRefused(PullError):
    """The server attempted to redirect a credential-bearing request."""


class CredentialNameError(AgentError):
    """A label cannot safely map to a systemd credential name."""


class HTTPStatusError(PullError):
    """An HTTP status that the sync loop must handle without exposing a body."""

    def __init__(self, status: int):
        self.status = int(status)
        super().__init__(f"HTTP {self.status}")


class CardRevoked(PullError):
    """The server said, with the exact body {"error": "card_revoked"}, that this card is revoked."""


@dataclass(frozen=True)
class AgentConfig:
    url: str
    card_credential: str
    credstore_dir: Path
    state_dir: Path
    max_offline_days: float
    warn_offline_hours: tuple[float, ...]
    alert_command: tuple[str, ...]


@dataclass(frozen=True)
class CommandResult:
    """Small result shape accepted by the command fakes used in tests."""

    returncode: int = 0
    stdout: bytes | str = b""
    stderr: bytes | str = b""


def _under(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (OSError, ValueError):
        return False


def _validate_url(url: str) -> str:
    if not isinstance(url, str):
        raise PullError("HTTPS URL required")
    try:
        parsed = urlsplit(url)
    except ValueError as error:
        raise PullError("HTTPS URL required") from error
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
    if len(payload["secrets"]) > MAX_SECRETS:
        raise PullError("invalid server response")

    seen: set[str] = set()
    for item in payload["secrets"]:
        if not isinstance(item, dict):
            raise PullError("invalid server response")
        label = item.get("label")
        value = item.get("value")
        fingerprint = item.get("fingerprint")
        if (
            not isinstance(label, str)
            or not label
            or "\x00" in label
            or "\r" in label
            or "\n" in label
            or label in seen
            or not isinstance(value, str)
            or not isinstance(fingerprint, str)
        ):
            raise PullError("invalid server response")
        try:
            value_size = len(value.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise PullError("invalid server response") from error
        if value_size > MAX_VALUE_BYTES:
            raise PullError("invalid server response")
        seen.add(label)
    return payload


class RejectRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, _request, _fp, _code, _msg, _headers, _newurl):
        raise RedirectRefused("redirects are disabled")


def _is_card_revoked_body(body: bytes) -> bool:
    # Any other 410 (a proxy, an error page) must never wipe the local copies.
    try:
        return json.loads(body.decode("utf-8")) == {"error": "card_revoked"}
    except (UnicodeDecodeError, ValueError):
        return False


def fetch_pull(
    url: str,
    card: str,
    labels: list[str] | None = None,
    *,
    opener: Any | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """POST a pull request using the same conservative HTTP rules as the client."""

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
            with client.open(request, timeout=REQUEST_TIMEOUT) as response:
                status_value = getattr(response, "status", None)
                status = int(status_value if status_value is not None else response.getcode())
                body = response.read()
            if 500 <= status <= 599:
                raise HTTPError(endpoint, status, "server error", {}, None)
            if 300 <= status <= 399:
                raise RedirectRefused("redirects are disabled")
            if status == 410:
                raise CardRevoked("card revoked") if _is_card_revoked_body(body) else HTTPStatusError(410)
            if status < 200 or status >= 300 or status != 200:
                raise HTTPStatusError(status)
            return _parse_pull_response(body)
        except HTTPError as error:
            if 500 <= error.code <= 599 and attempt < MAX_ATTEMPTS - 1:
                sleep(0.25 * (2**attempt))
                continue
            if 300 <= error.code <= 399:
                raise RedirectRefused("redirects are disabled") from error
            if error.code == 410:
                try:
                    error_body = error.read() if error.fp is not None else b""
                except OSError:
                    error_body = b""
                if _is_card_revoked_body(error_body):
                    raise CardRevoked("card revoked") from error
            raise HTTPStatusError(error.code) from error
        except HTTPStatusError:
            raise
        except RedirectRefused:
            raise
        except (URLError, TimeoutError, OSError) as error:
            if attempt < MAX_ATTEMPTS - 1:
                sleep(0.25 * (2**attempt))
                continue
            raise PullError("network failure") from error
    raise PullError("network failure")


def read_card_file(path: str | os.PathLike[str]) -> str:
    """Read the systemd-provided card without accepting card content elsewhere."""

    card_path = Path(path)
    try:
        stat_result = card_path.lstat()
    except OSError as error:
        raise LocalError("card file unavailable") from error
    if not S_ISREG(stat_result.st_mode) or S_ISLNK(stat_result.st_mode):
        raise LocalError("card file unavailable")
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    allowed_credentials = bool(credentials and _under(card_path, Path(credentials)))
    if stat_result.st_mode & 0o077 and not allowed_credentials:
        raise LocalError("card file permissions are too open")
    try:
        card = card_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as error:
        raise LocalError("card file unavailable") from error
    if not card or "\n" in card or "\r" in card:
        raise LocalError("card file is invalid")
    return card


def label_to_credential_name(label: str) -> str:
    """Pure label-to-systemd-name mapping required by the host contract."""

    if not isinstance(label, str) or not label:
        raise CredentialNameError("invalid label")
    mapped: list[str] = []
    for character in label:
        if character == ":":
            mapped.append(".")
        elif ("A" <= character <= "Z") or ("a" <= character <= "z") or ("0" <= character <= "9") or character in ".-_":
            mapped.append(character)
        else:
            mapped.append("_")
    name = "lk." + "".join(mapped)
    if name in {".", ".."} or "/" in name or len(name) > 200:
        raise CredentialNameError("invalid credential name")
    return name


def credential_name(label: str) -> str:
    """Compatibility alias with a short name useful to callers and tests."""

    return label_to_credential_name(label)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _default_state() -> dict[str, Any]:
    return {
        "version": 1,
        "created": {},
        "previous": {},
        "last_success": None,
        "offline_since": None,
        "offline_reason": None,
        "warned_offline_hours": [],
        "stale_wiped": False,
        "alert_times": {},
        "held": {},
    }


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _safe_child(root: Path, name: str) -> Path:
    if not isinstance(name, str) or not name or name in {".", ".."} or "/" in name or "\\" in name:
        raise LocalError("unsafe managed filename")
    if not SAFE_CREDENTIAL_NAME.fullmatch(name):
        raise LocalError("unsafe managed filename")
    root_resolved = root.resolve()
    candidate = root_resolved / name
    if candidate.parent != root_resolved:
        raise LocalError("unsafe managed filename")
    return candidate


def _validate_metadata(metadata: Any) -> dict[str, Any]:
    if not isinstance(metadata, dict):
        raise LocalError("state is invalid")
    label = metadata.get("label")
    fingerprint = metadata.get("fingerprint")
    updated_at = metadata.get("updated_at")
    if not isinstance(label, str) or not label or "\x00" in label or not isinstance(fingerprint, str) or not _is_number(updated_at):
        raise LocalError("state is invalid")
    return {"label": label, "fingerprint": fingerprint, "updated_at": float(updated_at)}


def _validate_state(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("version") != 1:
        raise LocalError("state is invalid")
    created = data.get("created")
    previous = data.get("previous", {})
    if not isinstance(created, dict) or not isinstance(previous, dict):
        raise LocalError("state is invalid")
    validated = _default_state()
    validated["created"] = {}
    validated["previous"] = {}
    for name, metadata in created.items():
        if not isinstance(name, str) or not SAFE_CREDENTIAL_NAME.fullmatch(name):
            raise LocalError("state is invalid")
        validated["created"][name] = _validate_metadata(metadata)
    for name, metadata in previous.items():
        if not isinstance(name, str) or not SAFE_CREDENTIAL_NAME.fullmatch(name):
            raise LocalError("state is invalid")
        validated["previous"][name] = _validate_metadata(metadata)

    last_success = data.get("last_success")
    offline_since = data.get("offline_since")
    if last_success is not None and not _is_number(last_success):
        raise LocalError("state is invalid")
    if offline_since is not None and not _is_number(offline_since):
        raise LocalError("state is invalid")
    validated["last_success"] = None if last_success is None else float(last_success)
    validated["offline_since"] = None if offline_since is None else float(offline_since)
    offline_reason = data.get("offline_reason")
    if offline_reason is not None and not isinstance(offline_reason, str):
        raise LocalError("state is invalid")
    validated["offline_reason"] = offline_reason
    warned = data.get("warned_offline_hours", [])
    if not isinstance(warned, list) or any(not _is_number(value) for value in warned):
        raise LocalError("state is invalid")
    validated["warned_offline_hours"] = [float(value) for value in warned]
    stale_wiped = data.get("stale_wiped", False)
    if not isinstance(stale_wiped, bool):
        raise LocalError("state is invalid")
    validated["stale_wiped"] = stale_wiped
    alert_times = data.get("alert_times", {})
    if not isinstance(alert_times, dict) or any(not isinstance(key, str) or not _is_number(value) for key, value in alert_times.items()):
        raise LocalError("state is invalid")
    validated["alert_times"] = {key: float(value) for key, value in alert_times.items()}
    held = data.get("held", {})
    if not isinstance(held, dict) or any(not isinstance(k, str) or not SAFE_CREDENTIAL_NAME.fullmatch(k) or not isinstance(v, str) for k, v in held.items()):
        raise LocalError("state is invalid")
    validated["held"] = dict(held)
    return validated


def _state_path(state_dir: Path) -> Path:
    return state_dir.resolve() / "state.json"


def _load_state(state_dir: Path) -> dict[str, Any]:
    path = _state_path(state_dir)
    try:
        stat_result = path.lstat()
    except FileNotFoundError:
        return _default_state()
    except OSError as error:
        raise LocalError("state unavailable") from error
    if not S_ISREG(stat_result.st_mode) or S_ISLNK(stat_result.st_mode):
        raise LocalError("state unavailable")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise LocalError("state is invalid") from error
    return _validate_state(data)


def _fsync_directory(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as error:
        raise LocalError("directory sync failed") from error


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    temporary: Path | None = None
    fd: int | None = None
    try:
        fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        temporary = Path(temporary_name)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        os.chmod(path, mode)
        _fsync_directory(path.parent)
    except (OSError, ValueError) as error:
        raise LocalError("atomic write failed") from error
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def _write_state(state_dir: Path, state: Mapping[str, Any]) -> None:
    payload = json.dumps(state, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _atomic_write(_state_path(state_dir), payload, 0o600)


def _ensure_private_dir(path: Path) -> None:
    try:
        if path.exists() or path.is_symlink():
            stat_result = path.lstat()
            if not stat_result or not os.path.isdir(path) or S_ISLNK(stat_result.st_mode):
                raise LocalError("directory unavailable")
        else:
            path.mkdir(mode=0o700, parents=True, exist_ok=False)
        os.chmod(path, 0o700)
    except LocalError:
        raise
    except OSError as error:
        raise LocalError("directory unavailable") from error


class StateLock:
    def __init__(self, state_dir: Path):
        self.path = state_dir.resolve() / "lock"
        self.fd: int | None = None

    def __enter__(self) -> "StateLock":
        try:
            self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            os.fchmod(self.fd, 0o600)
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        except OSError as error:
            if self.fd is not None:
                try:
                    os.close(self.fd)
                except OSError:
                    pass
                self.fd = None
            raise LocalError("lock unavailable") from error
        return self

    def __exit__(self, _exc_type, _exc, _traceback) -> bool:
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None
        return False


def _coerce_config(data: Mapping[str, Any]) -> AgentConfig:
    required = ("url", "card_credential", "credstore_dir", "state_dir", "max_offline_days", "warn_offline_hours", "alert_command")
    if not isinstance(data, Mapping) or any(key not in data for key in required):
        raise ConfigError("config is invalid")
    url = data["url"]
    try:
        _validate_url(url)
    except PullError as error:
        raise ConfigError("config is invalid") from error
    card_credential = data["card_credential"]
    if (
        not isinstance(card_credential, str)
        or not card_credential
        or card_credential in {".", ".."}
        or "/" in card_credential
        or "\\" in card_credential
        or "\x00" in card_credential
    ):
        raise ConfigError("config is invalid")
    credstore_value = data["credstore_dir"]
    state_value = data["state_dir"]
    if not isinstance(credstore_value, str) or not credstore_value or not isinstance(state_value, str) or not state_value:
        raise ConfigError("config is invalid")
    max_offline_days = data["max_offline_days"]
    if not _is_number(max_offline_days) or float(max_offline_days) <= 0:
        raise ConfigError("config is invalid")
    warn_values = data["warn_offline_hours"]
    if not isinstance(warn_values, list) or any(not _is_number(value) or float(value) < 0 for value in warn_values):
        raise ConfigError("config is invalid")
    warn_offline_hours = tuple(sorted({float(value) for value in warn_values}))
    alert_value = data["alert_command"]
    if not isinstance(alert_value, list) or any(not isinstance(value, str) or not value or "\x00" in value for value in alert_value):
        raise ConfigError("config is invalid")
    credstore_dir = Path(credstore_value)
    state_dir = Path(state_value)
    try:
        if credstore_dir.resolve() == state_dir.resolve():
            raise ConfigError("config is invalid")
    except OSError as error:
        raise ConfigError("config is invalid") from error
    return AgentConfig(
        url=url,
        card_credential=card_credential,
        credstore_dir=credstore_dir,
        state_dir=state_dir,
        max_offline_days=float(max_offline_days),
        warn_offline_hours=warn_offline_hours,
        alert_command=tuple(alert_value),
    )


def load_config(path: str | os.PathLike[str] = DEFAULT_CONFIG) -> AgentConfig:
    config_path = Path(path)
    try:
        stat_result = config_path.lstat()
        if not S_ISREG(stat_result.st_mode) or S_ISLNK(stat_result.st_mode):
            raise ConfigError("config is invalid")
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except ConfigError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ConfigError("config is invalid") from error
    return _coerce_config(data)


def _result_returncode(result: Any) -> int:
    try:
        return int(getattr(result, "returncode", result))
    except (TypeError, ValueError):
        return 1


def _result_output(result: Any, field: str) -> bytes:
    value = getattr(result, field, b"")
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", "surrogatepass")
    return str(value).encode("utf-8", "replace")


def _invoke_runner(
    runner: Any,
    argv: Sequence[str],
    *,
    input_data: bytes | None = None,
    timeout: float | None = None,
) -> Any:
    kwargs: dict[str, Any] = {
        "input": input_data,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "check": False,
    }
    if timeout is not None:
        kwargs["timeout"] = timeout
    if runner is None:
        return subprocess.run(list(argv), **kwargs)
    target = runner.run if hasattr(runner, "run") else runner
    try:
        return target(list(argv), **kwargs)
    except TypeError:
        # Very small test fakes often only accept argv and input.  Do not retry
        # the real subprocess path: this branch is used only for injected fakes.
        if runner is None:
            raise
        if input_data is None:
            return target(list(argv))
        return target(list(argv), input_data)


def _regular_non_symlink(path: Path) -> bool:
    try:
        stat_result = path.lstat()
    except FileNotFoundError:
        return False
    except OSError as error:
        raise LocalError("file unavailable") from error
    return S_ISREG(stat_result.st_mode) and not S_ISLNK(stat_result.st_mode)


def _encrypt_to_temp(
    credstore_dir: Path,
    name: str,
    value: str,
    *,
    creds_runner: Any = None,
) -> Path:
    temporary: Path | None = None
    fd: int | None = None
    completed = False
    try:
        fd, temporary_name = tempfile.mkstemp(prefix=f".{name}.", dir=str(credstore_dir))
        temporary = Path(temporary_name)
        os.fchmod(fd, 0o600)
        os.close(fd)
        fd = None
        argv = ["systemd-creds", "encrypt", f"--name={name}", "-", str(temporary)]
        result = _invoke_runner(creds_runner, argv, input_data=value.encode("utf-8"), timeout=REQUEST_TIMEOUT)
        if _result_returncode(result) != 0 or not _regular_non_symlink(temporary):
            raise LocalError("credential encryption failed")
        with temporary.open("rb") as handle:
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        completed = True
        return temporary
    except LocalError:
        raise
    except (OSError, UnicodeError) as error:
        raise LocalError("credential encryption failed") from error
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temporary is not None and temporary.exists() and not completed:
            try:
                temporary.unlink()
            except OSError:
                pass


def _copy_to_temp(source: Path, target_dir: Path, prefix: str) -> Path:
    temporary: Path | None = None
    fd: int | None = None
    completed = False
    try:
        if not _regular_non_symlink(source):
            raise LocalError("managed credential file unavailable")
        fd, temporary_name = tempfile.mkstemp(prefix=prefix, dir=str(target_dir))
        temporary = Path(temporary_name)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as destination, source.open("rb") as origin:
            fd = None
            while True:
                chunk = origin.read(1024 * 1024)
                if not chunk:
                    break
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        os.chmod(temporary, 0o600)
        completed = True
        return temporary
    except LocalError:
        raise
    except OSError as error:
        raise LocalError("credential backup failed") from error
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temporary is not None and temporary.exists() and not completed:
            try:
                temporary.unlink()
            except OSError:
                pass


def _remove_file(root: Path, name: str) -> None:
    path = _safe_child(root, name)
    try:
        stat_result = path.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise LocalError("file unavailable") from error
    if stat_result and os.path.isdir(path) and not S_ISLNK(stat_result.st_mode):
        raise LocalError("managed path is a directory")
    try:
        path.unlink()
        _fsync_directory(root.resolve())
    except OSError as error:
        raise LocalError("file removal failed") from error


def _file_exists(root: Path, name: str) -> bool:
    path = _safe_child(root, name)
    try:
        return path.exists() or path.is_symlink()
    except OSError as error:
        raise LocalError("file unavailable") from error


def _prepare_previous(
    name: str,
    *,
    credstore_dir: Path,
    prev_dir: Path,
    state: Mapping[str, Any],
    prepared: dict[str, Path],
) -> None:
    if name not in state["created"]:
        return
    source = _safe_child(credstore_dir, name)
    if not _file_exists(credstore_dir, name):
        return
    temporary = _copy_to_temp(source, prev_dir, f".{name}.")
    prepared[name] = temporary


def _apply_prepared_pull(
    config: AgentConfig,
    state: dict[str, Any],
    current: list[tuple[str, str, str, str]],
    removed: list[str],
    *,
    now: float,
    creds_runner: Any,
) -> list[str]:
    """Prepare encrypted files first, then commit the pull's filesystem changes."""

    changed: list[tuple[str, str, str, str]] = []
    for name, label, value, fingerprint in current:
        old = state["created"].get(name)
        target_exists = _file_exists(config.credstore_dir, name)
        if old is None or old["fingerprint"] != fingerprint or not target_exists:
            changed.append((name, label, value, fingerprint))

    removed = [name for name in removed if name not in {item[0] for item in changed}]
    if not changed and not removed:
        for name, label, _value, fingerprint in current:
            old = state["created"].get(name)
            if old is not None:
                old["label"] = label
                old["fingerprint"] = fingerprint
        return []

    prev_dir = config.state_dir / "prev"
    _ensure_private_dir(prev_dir)

    encrypted_temps: dict[str, Path] = {}
    previous_temps: dict[str, Path] = {}
    previous_metadata: dict[str, dict[str, Any]] = {}
    try:
        # Every encryption is completed before any live credential is changed.
        for name, _label, value, _fingerprint_value in changed:
            encrypted_temps[name] = _encrypt_to_temp(config.credstore_dir, name, value, creds_runner=creds_runner)
        for name, _label, _value, _fingerprint_value in changed:
            if name in state["created"]:
                previous_metadata[name] = copy.deepcopy(state["created"][name])
            _prepare_previous(
                name,
                credstore_dir=config.credstore_dir,
                prev_dir=prev_dir,
                state=state,
                prepared=previous_temps,
            )
        for name in removed:
            if name in state["created"]:
                previous_metadata[name] = copy.deepcopy(state["created"][name])
            _prepare_previous(
                name,
                credstore_dir=config.credstore_dir,
                prev_dir=prev_dir,
                state=state,
                prepared=previous_temps,
            )

        for name, temporary in previous_temps.items():
            destination = _safe_child(prev_dir, name)
            os.replace(temporary, destination)
            os.chmod(destination, 0o600)
            _fsync_directory(prev_dir.resolve())
        for name, temporary in encrypted_temps.items():
            destination = _safe_child(config.credstore_dir, name)
            os.replace(temporary, destination)
            os.chmod(destination, 0o600)
            _fsync_directory(config.credstore_dir.resolve())
        for name in removed:
            _remove_file(config.credstore_dir, name)

        for name, label, _value, fingerprint_value in current:
            old = state["created"].get(name)
            if name in encrypted_temps or old is None or not _file_exists(config.credstore_dir, name):
                state["created"][name] = {
                    "label": label,
                    "fingerprint": fingerprint_value,
                    "updated_at": now,
                }
            else:
                old["label"] = label
                old["fingerprint"] = fingerprint_value
        for name in removed:
            state["created"].pop(name, None)
        # A previous copy is useful for changed values and for a possible
        # dependent rollback.  Removed labels are cleaned after restart.
        for name, metadata in previous_metadata.items():
            state["previous"][name] = metadata
        return [name for name, _label, _value, _fingerprint_value in changed] + removed
    except (OSError, ValueError) as error:
        raise LocalError("credential update failed") from error
    finally:
        for temporary in list(encrypted_temps.values()) + list(previous_temps.values()):
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def _unit_references(text: str, credential_name_value: str) -> bool:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        tokens = value.split()
        if key == "LoadCredentialEncrypted" and credential_name_value in tokens:
            return True
        if key == "ImportCredential" and any(fnmatch.fnmatchcase(credential_name_value, pattern) for pattern in tokens):
            return True
    return False


def _unit_name_for_path(root: Path, path: Path) -> str | None:
    try:
        relative = path.relative_to(root)
    except ValueError:
        return None
    parts = relative.parts
    if not parts:
        return None
    if len(parts) >= 2 and parts[-2].endswith(".d"):
        unit = parts[-2][:-2]
    else:
        unit = parts[-1]
    if not unit or "/" in unit or "\\" in unit or unit in {".", ".."}:
        return None
    return unit


def _read_unit_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _candidate_units(credential_name_value: str, roots: Iterable[Path]) -> set[str]:
    candidates: set[str] = set()
    for root in roots:
        try:
            if not root.exists() or not root.is_dir():
                continue
            paths = root.rglob("*")
        except OSError:
            continue
        for path in paths:
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            text = _read_unit_text(path)
            if _unit_references(text, credential_name_value):
                unit = _unit_name_for_path(root, path)
                if unit:
                    candidates.add(unit)
    return candidates


def discover_dependents(
    credential_name_value: str,
    *,
    roots: Iterable[Path] = DEFAULT_SYSTEMD_ROOTS,
    systemctl_runner: Any = None,
) -> list[str]:
    """Find units with an exact credential token or a matching import glob."""

    roots = tuple(Path(root) for root in roots)
    candidates = _candidate_units(credential_name_value, roots)
    dependents: set[str] = set()
    for unit in sorted(candidates):
        # `cat` is deliberately called for each candidate: a unit may have
        # drop-ins that are not represented by a single file under one root.
        try:
            result = _invoke_runner(systemctl_runner, ["systemctl", "cat", unit]) if systemctl_runner is None else _invoke_runner(systemctl_runner, ["cat", unit])
        except (OSError, subprocess.SubprocessError, TypeError):
            result = CommandResult(returncode=1)
        cat_text = _result_output(result, "stdout").decode("utf-8", "replace")
        # The candidate scan already found an exact reference in the unit
        # file or a drop-in.  `cat` is still queried to cover systemd's merged
        # view and to ensure the candidate is considered as a loaded-unit
        # name before the active check below.
        if _unit_references(cat_text, credential_name_value) or unit in candidates:
            dependents.add(unit)
    return sorted(dependents)


def _unit_references_from_candidates(unit: str, credential_name_value: str, roots: Iterable[Path]) -> bool:
    for root in roots:
        direct = root / unit
        if direct.is_file() and _unit_references(_read_unit_text(direct), credential_name_value):
            return True
        dropin_dir = root / f"{unit}.d"
        if dropin_dir.is_dir():
            try:
                for path in dropin_dir.rglob("*"):
                    if path.is_file() and _unit_references(_read_unit_text(path), credential_name_value):
                        return True
            except OSError:
                continue
    return False


def _is_active(unit: str, systemctl_runner: Any) -> bool:
    try:
        result = _invoke_runner(systemctl_runner, ["systemctl", "is-active", unit]) if systemctl_runner is None else _invoke_runner(systemctl_runner, ["is-active", unit])
    except (OSError, subprocess.SubprocessError, TypeError):
        return False
    return _result_returncode(result) == 0


def _wait_for_active(
    unit: str,
    *,
    systemctl_runner: Any,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
    timeout: float = RESTART_TIMEOUT,
) -> bool:
    deadline = monotonic() + timeout
    polls = 0
    while polls <= 40:
        if _is_active(unit, systemctl_runner):
            return True
        polls += 1
        remaining = deadline - monotonic()
        if remaining <= 0:
            return False
        sleep(min(0.5, remaining))
    return False


def _restore_previous(
    name: str,
    *,
    config: AgentConfig,
    state: dict[str, Any],
) -> bool:
    _ensure_private_dir(config.state_dir / "prev")
    prev = _safe_child(config.state_dir / "prev", name)
    target = _safe_child(config.credstore_dir, name)
    if _file_exists(config.state_dir / "prev", name):
        temporary = _copy_to_temp(prev, config.credstore_dir, f".{name}.rollback.")
        try:
            os.replace(temporary, target)
            os.chmod(target, 0o600)
            _fsync_directory(config.credstore_dir.resolve())
        finally:
            temporary.unlink(missing_ok=True)
        metadata = state.get("previous", {}).get(name)
        if isinstance(metadata, dict) and metadata:
            state["created"][name] = copy.deepcopy(metadata)
        return True
    _remove_file(config.credstore_dir, name)
    state["created"].pop(name, None)
    return False


def _run_restarts(
    changed_names: Iterable[str],
    *,
    config: AgentConfig,
    state: dict[str, Any],
    roots: Iterable[Path],
    systemctl_runner: Any,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
    alert: Callable[[str, str], None],
) -> None:
    for name in sorted(set(changed_names)):
        units = discover_dependents(name, roots=roots, systemctl_runner=systemctl_runner)
        for unit in units:
            if not _is_active(unit, systemctl_runner):
                continue
            try:
                restart_argv = ["systemctl", "try-restart", unit] if systemctl_runner is None else ["try-restart", unit]
                result = _invoke_runner(systemctl_runner, restart_argv)
                restart_ok = _result_returncode(result) == 0 and _wait_for_active(
                    unit,
                    systemctl_runner=systemctl_runner,
                    monotonic=monotonic,
                    sleep=sleep,
                )
            except (OSError, subprocess.SubprocessError, TypeError):
                restart_ok = False
            if restart_ok:
                continue
            # Remember the value that broke the unit so the next sync does not
            # re-apply it every 15 minutes; a different new value clears this.
            bad = state.get("created", {}).get(name, {}).get("fingerprint")
            _restore_previous(name, config=config, state=state)
            if bad:
                state.setdefault("held", {})[name] = bad
            try:
                _invoke_runner(systemctl_runner, restart_argv)
            except (OSError, subprocess.SubprocessError, TypeError):
                pass
            alert(f"rollback:{name}:{unit}", f"new value broke {unit}, rolled back")


def _wipe_owned(
    config: AgentConfig,
    state: dict[str, Any],
) -> None:
    names = set(state.get("created", {})) | set(state.get("previous", {}))
    prev_dir = config.state_dir / "prev"
    _ensure_private_dir(prev_dir)
    for name in sorted(names):
        _remove_file(config.credstore_dir, name)
        _remove_file(prev_dir, name)
    try:
        if prev_dir.exists() and prev_dir.is_dir():
            prev_dir.rmdir()
            _fsync_directory(config.state_dir.resolve())
    except FileNotFoundError:
        pass
    except OSError as error:
        # An untracked file in prev/ is left alone.  Other removal failures
        # are local errors and must not turn into a broad recursive delete.
        if error.errno not in {getattr(os, "ENOTEMPTY", 39), 39}:
            raise LocalError("previous-value cleanup failed") from error
    state["created"] = {}
    state["previous"] = {}


def _alert_message_for_offline(reason: str) -> str:
    if reason in {"http 401", "http 403"}:
        return "雲端暫時無法取用（401/403）；可能是主機 IP 改變，不一定代表門卡已作廢。"
    if reason == "network":
        return "雲端暫時無法連線，保留本機快取。"
    if reason.startswith("http 5"):
        return "雲端服務暫時異常，保留本機快取。"
    return "雲端回應無法使用，保留本機快取。"


def _handle_offline(
    config: AgentConfig,
    state: dict[str, Any],
    reason: str,
    *,
    now: float,
    alert: Callable[[str, str], None],
) -> int:
    same_offline_state = state["offline_since"] is not None and state.get("offline_reason") == reason
    if state["offline_since"] is None:
        state["offline_since"] = now
    state["offline_reason"] = reason
    if not same_offline_state:
        alert(f"offline:{reason}", _alert_message_for_offline(reason))

    last_success = state.get("last_success")
    if last_success is not None:
        offline_seconds = max(0.0, now - float(last_success))
        warned = set(float(value) for value in state.get("warned_offline_hours", []))
        for threshold in config.warn_offline_hours:
            if offline_seconds >= threshold * 3600 and threshold not in warned:
                alert(f"offline-warn:{threshold:g}", f"已離線超過 {threshold:g} 小時。")
                warned.add(threshold)
        state["warned_offline_hours"] = sorted(warned)
        if offline_seconds > config.max_offline_days * 86400 and not state.get("stale_wiped", False):
            _wipe_owned(config, state)
            state["stale_wiped"] = True
            alert("offline-stale", "本機快取已超過允許離線時間，已清除 agent 建立的副本。")
    return 0


def _alert_factory(
    config: AgentConfig,
    state: dict[str, Any],
    *,
    now: float,
    alert_runner: Any,
) -> Callable[[str, str], None]:
    def alert(key: str, message: str) -> None:
        old_time = state["alert_times"].get(key)
        if old_time is not None and now - float(old_time) < ALERT_DEDUP_SECONDS:
            return
        state["alert_times"][key] = now
        if not config.alert_command:
            print(f"lionkey-agent alert [priority=err]: {message}", file=sys.stderr)
            return
        try:
            result = _invoke_runner(alert_runner, config.alert_command, input_data=message.encode("utf-8"), timeout=REQUEST_TIMEOUT)
            if _result_returncode(result) != 0:
                print(f"lionkey-agent alert [priority=err]: {message}", file=sys.stderr)
        except (OSError, subprocess.SubprocessError, TypeError):
            print(f"lionkey-agent alert [priority=err]: {message}", file=sys.stderr)

    return alert


def _sync_success(
    config: AgentConfig,
    state: dict[str, Any],
    payload: Mapping[str, Any],
    *,
    now: float,
    creds_runner: Any,
    systemctl_runner: Any,
    systemd_roots: Iterable[Path],
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
    alert: Callable[[str, str], None],
) -> None:
    secrets = payload["secrets"]
    by_name: dict[str, tuple[str, str, str]] = {}
    returned_labels: set[str] = set()
    invalid_name_count = 0
    for item in secrets:
        label = item["label"]
        value = item["value"]
        returned_labels.add(label)
        try:
            name = label_to_credential_name(label)
        except CredentialNameError:
            invalid_name_count += 1
            continue
        fingerprint_value = _fingerprint(value)
        if name in by_name:
            # Both labels are skipped below; keeping one would make the
            # server's ambiguous mapping able to replace an unrelated file.
            by_name[name] = ("", "", "")
        else:
            by_name[name] = (label, value, fingerprint_value)
    if invalid_name_count:
        alert("invalid-name", "雲端資料含有無法使用的 credential 名稱，已略過。")

    current: list[tuple[str, str, str, str]] = []
    collision_count = 0
    held = state.setdefault("held", {})
    for name, (label, value, fingerprint_value) in by_name.items():
        if not label:
            collision_count += 1
            continue
        if held.get(name) == fingerprint_value:
            alert(f"held:{name}:{fingerprint_value}", f"{label} 的新值曾讓服務起不來，已暫停套用；請檢查後在雲端存入修正後的值。")
            continue
        held.pop(name, None)
        current.append((name, label, value, fingerprint_value))
    if collision_count:
        alert("name-collision", "雲端資料的 credential 名稱發生衝突，已略過衝突項目。")

    old_created = state["created"]
    removed = [name for name, metadata in old_created.items() if metadata["label"] not in returned_labels]
    held_names = {name for name in held if name in old_created}
    changed_names = _apply_prepared_pull(
        config,
        state,
        current,
        removed,
        now=now,
        creds_runner=creds_runner,
    )
    state["last_success"] = now
    state["offline_since"] = None
    state["offline_reason"] = None
    state["warned_offline_hours"] = []
    state["stale_wiped"] = False
    _write_state(config.state_dir, state)

    removed_set = set(removed)
    for name in removed:
        units = discover_dependents(name, roots=systemd_roots, systemctl_runner=systemctl_runner)
        if units:
            alert(f"removed:{name}", f"{name} 已不再授權給這台主機，本機副本已刪除；{', '.join(units)} 下次重啟時會拿不到它。")
    _run_restarts(
        [name for name in changed_names if name not in removed_set and name not in held_names],
        config=config,
        state=state,
        roots=systemd_roots,
        systemctl_runner=systemctl_runner,
        monotonic=monotonic,
        sleep=sleep,
        alert=alert,
    )

    # A removed credential's previous copy is only needed while its
    # dependents are being restarted.  If rollback re-created it, keep it.
    for name in removed:
        if name not in state["created"]:
            _remove_file(config.state_dir / "prev", name)
            state["previous"].pop(name, None)
    _write_state(config.state_dir, state)


def sync(
    config_path: str | os.PathLike[str] = DEFAULT_CONFIG,
    *,
    config: AgentConfig | Mapping[str, Any] | None = None,
    opener: Any | None = None,
    creds_runner: Any = None,
    systemctl_runner: Any = None,
    alert_runner: Any = None,
    credentials_directory: str | os.PathLike[str] | None = None,
    systemd_roots: Iterable[Path] = DEFAULT_SYSTEMD_ROOTS,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Run one locked sync.  Network failures keep the cache and return 0."""

    if config is None:
        loaded_config = load_config(config_path)
    elif isinstance(config, AgentConfig):
        loaded_config = config
    elif isinstance(config, Mapping):
        loaded_config = _coerce_config(config)
    else:
        raise ConfigError("config is invalid")

    systemd_roots = tuple(Path(root) for root in systemd_roots)
    # All configuration validation happens before either directory is made.
    _ensure_private_dir(loaded_config.credstore_dir)
    _ensure_private_dir(loaded_config.state_dir)
    with StateLock(loaded_config.state_dir):
        state = _load_state(loaded_config.state_dir)
        credentials_root = Path(credentials_directory) if credentials_directory is not None else None
        if credentials_root is None:
            environment_root = os.environ.get("CREDENTIALS_DIRECTORY")
            if not environment_root:
                raise LocalError("credential directory unavailable")
            credentials_root = Path(environment_root)
        card_path = credentials_root / loaded_config.card_credential
        card = read_card_file(card_path)
        current_time = float(now())
        alert = _alert_factory(loaded_config, state, now=current_time, alert_runner=alert_runner)
        try:
            payload = fetch_pull(loaded_config.url, card, opener=opener, sleep=sleep)
        except CardRevoked:
            alert("card-revoked", "card revoked, local copies wiped（門卡已作廢，已清除本機副本）。")
            _wipe_owned(loaded_config, state)
            alert_times = state["alert_times"]
            cleared = _default_state()
            cleared["alert_times"] = alert_times
            state = cleared
            _write_state(loaded_config.state_dir, state)
            return 0
        except HTTPStatusError as error:
            reason = f"http {error.status}"
            result = _handle_offline(loaded_config, state, reason, now=current_time, alert=alert)
            _write_state(loaded_config.state_dir, state)
            return result
        except RedirectRefused:
            result = _handle_offline(loaded_config, state, "network", now=current_time, alert=alert)
            _write_state(loaded_config.state_dir, state)
            return result
        except PullError:
            result = _handle_offline(loaded_config, state, "network", now=current_time, alert=alert)
            _write_state(loaded_config.state_dir, state)
            return result
        _sync_success(
            loaded_config,
            state,
            payload,
            now=current_time,
            creds_runner=creds_runner,
            systemctl_runner=systemctl_runner,
            systemd_roots=systemd_roots,
            monotonic=monotonic,
            sleep=sleep,
            alert=alert,
        )
        return 0


def _format_time(timestamp: float | None) -> str:
    if timestamp is None:
        return "never"
    return datetime.fromtimestamp(float(timestamp), timezone.utc).isoformat(timespec="seconds")


def _status_text(state: Mapping[str, Any], now: float) -> str:
    offline_since = state.get("offline_since")
    if offline_since is None:
        return "ok"
    return f"offline since {_format_time(float(offline_since))}"


def which(
    query: str | None = None,
    config_path: str | os.PathLike[str] = DEFAULT_CONFIG,
    *,
    config: AgentConfig | Mapping[str, Any] | None = None,
    systemctl_runner: Any = None,
    systemd_roots: Iterable[Path] = DEFAULT_SYSTEMD_ROOTS,
    now: Callable[[], float] = time.time,
    output: Any = None,
) -> int:
    loaded_config = load_config(config_path) if config is None else (config if isinstance(config, AgentConfig) else _coerce_config(config))
    state = _load_state(loaded_config.state_dir) if loaded_config.state_dir.exists() else _default_state()
    current_time = float(now())
    systemd_roots = tuple(Path(root) for root in systemd_roots)
    needle = query or ""
    rows: list[tuple[str, str, str, str, str, str]] = []
    for name, metadata in sorted(state["created"].items()):
        units = discover_dependents(name, roots=systemd_roots, systemctl_runner=systemctl_runner)
        unit_text = ",".join(units) if units else "-"
        if needle and not any(needle in value for value in (metadata["label"], name, unit_text)):
            continue
        rows.append((metadata["label"], name, metadata["fingerprint"], _format_time(metadata["updated_at"]), unit_text, _status_text(state, current_time)))
    stream = output if output is not None else sys.stdout
    print("label\tcredential\tfingerprint\tlast updated\tunits\tcloud", file=stream)
    for row in rows:
        print("\t".join(row), file=stream)
    return 0


def status(
    config_path: str | os.PathLike[str] = DEFAULT_CONFIG,
    *,
    config: AgentConfig | Mapping[str, Any] | None = None,
    now: Callable[[], float] = time.time,
    output: Any = None,
) -> int:
    loaded_config = load_config(config_path) if config is None else (config if isinstance(config, AgentConfig) else _coerce_config(config))
    state = _load_state(loaded_config.state_dir) if loaded_config.state_dir.exists() else _default_state()
    current_time = float(now())
    last_success = state.get("last_success")
    offline_duration = "unknown" if last_success is None else f"{max(0.0, current_time - float(last_success)):.0f}s"
    stream = output if output is not None else sys.stdout
    print(f"last_success\t{_format_time(last_success)}", file=stream)
    print(f"offline_duration\t{offline_duration}", file=stream)
    print(f"managed_credentials\t{len(state['created'])}", file=stream)
    print(f"previous_copies\t{len(state['previous'])}", file=stream)
    first_warn = loaded_config.warn_offline_hours[0] if loaded_config.warn_offline_hours else None
    offline = last_success is not None and first_warn is not None and current_time - float(last_success) >= first_warn * 3600
    return 2 if offline else 0


def _parse_credential_specs(specs: Sequence[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    seen_vars: set[str] = set()
    for spec in specs:
        if not isinstance(spec, str) or "=" not in spec:
            raise LocalError("credential specification invalid")
        name, variable = spec.split("=", 1)
        if (
            not SAFE_CREDENTIAL_NAME.fullmatch(name)
            or name in {".", ".."}
            or not SAFE_ENV_NAME.fullmatch(variable)
            or variable in seen_vars
        ):
            raise LocalError("credential specification invalid")
        parsed.append((name, variable))
        seen_vars.add(variable)
    if not parsed:
        raise LocalError("credential specification invalid")
    return parsed


def run_credentials(
    credential_specs: Sequence[str],
    command: Sequence[str],
    *,
    config_path: str | os.PathLike[str] = DEFAULT_CONFIG,
    config: AgentConfig | Mapping[str, Any] | None = None,
    creds_runner: Any = None,
    exec_fn: Callable[[str, Sequence[str], Mapping[str, str]], Any] = os.execvpe,
) -> int:
    loaded_config = load_config(config_path) if config is None else (config if isinstance(config, AgentConfig) else _coerce_config(config))
    if not command or not command[0]:
        raise LocalError("command is missing")
    pairs = _parse_credential_specs(credential_specs)
    environment = dict(os.environ)
    for name, variable in pairs:
        path = _safe_child(loaded_config.credstore_dir, name)
        if not _regular_non_symlink(path):
            raise LocalError("credential file unavailable")
        result = _invoke_runner(
            creds_runner,
            ["systemd-creds", "decrypt", f"--name={name}", str(path), "-"],
            timeout=REQUEST_TIMEOUT,
        )
        if _result_returncode(result) != 0:
            raise LocalError("credential decryption failed")
        try:
            value = _result_output(result, "stdout").decode("utf-8")
        except UnicodeDecodeError as error:
            raise LocalError("credential decryption failed") from error
        if "\x00" in value:
            raise LocalError("credential decryption failed")
        environment[variable] = value
    exec_fn(command[0], list(command), environment)
    return 0


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message: str) -> None:
        # argparse normally echoes the offending argument.  A user must never
        # be able to make a card-like value appear in stderr by passing it to
        # this root-only CLI.
        raise AgentError("invalid command line")


def _build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(description="lionkey encrypted credential agent")
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=_SafeArgumentParser)

    sync_parser = subparsers.add_parser("sync")
    sync_parser.add_argument("--config", default=DEFAULT_CONFIG)

    which_parser = subparsers.add_parser("which")
    which_parser.add_argument("query", nargs="?")
    which_parser.add_argument("--config", default=DEFAULT_CONFIG)

    status_parser = subparsers.add_parser("status")
    status_parser.add_argument("--config", default=DEFAULT_CONFIG)

    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--config", default=DEFAULT_CONFIG)
    run_parser.add_argument("--cred", action="append", required=True)
    run_parser.add_argument("command_args", nargs=argparse.REMAINDER)
    return parser


def main(
    argv: list[str] | None = None,
    *,
    euid: Callable[[], int] | None = None,
) -> int:
    if (euid or os.geteuid)() != 0:
        return 77
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)
        if args.command == "sync":
            return sync(args.config)
        if args.command == "which":
            return which(args.query, args.config)
        if args.command == "status":
            return status(args.config)
        if args.command == "run":
            command_args = list(args.command_args)
            if command_args and command_args[0] == "--":
                command_args = command_args[1:]
            return run_credentials(args.cred, command_args, config_path=args.config)
    except AgentError:
        print("lionkey-agent: operation failed", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("lionkey-agent: operation failed", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
