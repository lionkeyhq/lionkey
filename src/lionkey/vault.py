"""Encrypted credential storage backed by systemd-creds."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Mapping, Protocol, Sequence
from urllib.parse import quote, unquote

from .catalog import LABEL_PATTERN
from .config import LionkeyConfig as CredentialVaultConfig


class CredentialVaultError(RuntimeError):
    def __init__(self, reason: str = "credential_vault_failed") -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class VaultCommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes = b""


class VaultCommandRunner(Protocol):
    def run(
        self,
        argv: Sequence[str],
        *,
        input_bytes: bytes,
        timeout: float,
    ) -> VaultCommandResult: ...


class SubprocessVaultCommandRunner:
    """Run systemd-creds without placing plaintext in argv or exception text."""

    def run(
        self,
        argv: Sequence[str],
        *,
        input_bytes: bytes,
        timeout: float,
    ) -> VaultCommandResult:
        try:
            completed = subprocess.run(
                list(argv),
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                check=False,
                timeout=timeout,
                env={
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                },
            )
        except (OSError, subprocess.SubprocessError):
            raise CredentialVaultError("credential_vault_command_failed") from None
        return VaultCommandResult(
            int(completed.returncode),
            bytes(completed.stdout or b""),
            bytes(completed.stderr or b""),
        )


def normalize_vault_filename(label: str) -> str:
    """Return a reversible, collision-free filename for a catalog label."""

    if not isinstance(label, str) or LABEL_PATTERN.fullmatch(label) is None:
        raise CredentialVaultError("credential_label_invalid")
    return quote(label, safe="-._") + ".cred"


def label_from_vault_filename(filename: str) -> str | None:
    if not isinstance(filename, str) or not filename.endswith(".cred"):
        return None
    try:
        label = unquote(filename[:-5])
    except (TypeError, ValueError):
        return None
    return label if LABEL_PATTERN.fullmatch(label) is not None else None


_SAFE_RUNNER_REASONS = frozenset(
    {
        "credential_vault_encrypt_failed",
        "credential_vault_decrypt_failed",
        "credential_vault_command_failed",
    }
)


class CredentialVault:
    """Encrypted files with strict owner, mode, and atomic-write checks."""

    def __init__(
        self,
        vault_dir: str | Path,
        *,
        runner: VaultCommandRunner | None = None,
        systemd_creds: str | Path = "/usr/bin/systemd-creds",
        command_timeout_seconds: float = 15.0,
        expected_uid: int | None = 0,
        expected_gid: int | None = 0,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.runner = runner or SubprocessVaultCommandRunner()
        self.systemd_creds = str(systemd_creds)
        self.command_timeout_seconds = float(command_timeout_seconds)
        self.expected_uid = expected_uid
        self.expected_gid = expected_gid
        if self.command_timeout_seconds <= 0 or self.command_timeout_seconds > 120:
            raise ValueError("invalid vault command timeout")
        self._prepare_directory()

    def _prepare_directory(self) -> None:
        try:
            self.vault_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            info = self.vault_dir.lstat()
        except OSError:
            raise CredentialVaultError("credential_vault_unavailable") from None
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700
            or self.expected_uid is not None and info.st_uid != self.expected_uid
            or self.expected_gid is not None and info.st_gid != self.expected_gid
        ):
            raise CredentialVaultError("credential_vault_permissions")

    def _path(self, label: str) -> Path:
        return self.vault_dir / normalize_vault_filename(label)

    def _secure_file(self, label: str, *, missing_ok: bool = False) -> Path | None:
        path = self._path(label)
        try:
            info = path.lstat()
        except FileNotFoundError:
            if missing_ok:
                return None
            raise CredentialVaultError("credential_vault_missing") from None
        except OSError:
            raise CredentialVaultError("credential_vault_unavailable") from None
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or self.expected_uid is not None and info.st_uid != self.expected_uid
            or self.expected_gid is not None and info.st_gid != self.expected_gid
        ):
            raise CredentialVaultError("credential_vault_permissions")
        return path

    def available(self, label: str) -> bool:
        try:
            return self._secure_file(label, missing_ok=True) is not None
        except CredentialVaultError:
            return False

    def present(self, label: str) -> bool:
        path = self._path(label)
        try:
            path.lstat()
        except FileNotFoundError:
            return False
        except OSError:
            raise CredentialVaultError("credential_vault_unavailable") from None
        return True

    @staticmethod
    def _coerce_result(result: object) -> VaultCommandResult:
        try:
            if isinstance(result, VaultCommandResult):
                return result
            if isinstance(result, Mapping):
                return VaultCommandResult(
                    int(result["returncode"]),
                    bytes(result["stdout"]),
                    bytes(result.get("stderr", b"")),
                )
            if isinstance(result, tuple) and len(result) in {2, 3}:
                return VaultCommandResult(
                    int(result[0]),
                    bytes(result[1]),
                    bytes(result[2] if len(result) == 3 else b""),
                )
            return VaultCommandResult(
                int(getattr(result, "returncode")),
                bytes(getattr(result, "stdout")),
                bytes(getattr(result, "stderr", b"")),
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            raise CredentialVaultError("credential_vault_command_failed") from None

    def _command(self, action: str, label: str, payload: bytes) -> bytes:
        name = normalize_vault_filename(label)[: -len(".cred")]
        if action not in {"encrypt", "decrypt"}:
            raise CredentialVaultError("credential_vault_command_failed")
        argv = [self.systemd_creds, action, f"--name={name}", "-", "-"]
        try:
            result = self.runner.run(
                argv,
                input_bytes=payload,
                timeout=self.command_timeout_seconds,
            )
        except CredentialVaultError as exc:
            reason = (
                exc.reason
                if isinstance(exc.reason, str) and exc.reason in _SAFE_RUNNER_REASONS
                else "credential_vault_command_failed"
            )
            raise CredentialVaultError(reason) from None
        except Exception:
            raise CredentialVaultError("credential_vault_command_failed") from None
        result = self._coerce_result(result)
        if result.returncode != 0 or not result.stdout:
            reason = (
                "credential_vault_encrypt_failed"
                if action == "encrypt"
                else "credential_vault_decrypt_failed"
            )
            raise CredentialVaultError(reason)
        return result.stdout

    def _atomic_write(self, label: str, data: bytes) -> None:
        path = self._path(label)
        temp_fd = -1
        temp_name: str | None = None
        try:
            temp_fd, temp_name = tempfile.mkstemp(prefix=".credential-", dir=self.vault_dir)
            os.fchmod(temp_fd, 0o600)
            if self.expected_uid is not None or self.expected_gid is not None:
                os.fchown(
                    temp_fd,
                    self.expected_uid if self.expected_uid is not None else -1,
                    self.expected_gid if self.expected_gid is not None else -1,
                )
            with os.fdopen(temp_fd, "wb", closefd=True) as handle:
                temp_fd = -1
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            temp_name = None
            directory_fd = os.open(self.vault_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            self._secure_file(label)
        except CredentialVaultError:
            raise
        except OSError:
            raise CredentialVaultError("credential_vault_write_failed") from None
        finally:
            if temp_fd >= 0:
                os.close(temp_fd)
            if temp_name is not None:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    def import_value(self, label: str, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise CredentialVaultError("credential_value_missing")
        encrypted = self._command("encrypt", label, value.encode("utf-8"))
        self._atomic_write(label, encrypted)

    def read_value(self, label: str) -> str:
        path = self._secure_file(label)
        assert path is not None
        try:
            encrypted = path.read_bytes()
        except OSError:
            raise CredentialVaultError("credential_vault_unavailable") from None
        decrypted = self._command("decrypt", label, encrypted)
        try:
            value = decrypted.decode("utf-8")
        except UnicodeDecodeError:
            raise CredentialVaultError("credential_vault_decrypt_failed") from None
        if not value:
            raise CredentialVaultError("credential_vault_decrypt_failed")
        return value

    def verify(self, label: str) -> bool:
        value = self.read_value(label)
        del value
        return True

    def fingerprint(self, label: str) -> str:
        path = self._secure_file(label)
        assert path is not None
        try:
            return hashlib.sha256(path.read_bytes()).hexdigest()[:8]
        except OSError:
            raise CredentialVaultError("credential_vault_unavailable") from None

    def list_entries(self) -> list[dict[str, str]]:
        self._prepare_directory()
        try:
            paths = sorted(self.vault_dir.iterdir(), key=lambda item: item.name)
        except OSError:
            raise CredentialVaultError("credential_vault_unavailable") from None
        result: list[dict[str, str]] = []
        for path in paths:
            label = label_from_vault_filename(path.name)
            if label is None:
                continue
            self._secure_file(label)
            try:
                created = datetime.fromtimestamp(path.stat().st_ctime, UTC).isoformat()
            except (OSError, OverflowError, ValueError):
                raise CredentialVaultError("credential_vault_unavailable") from None
            result.append(
                {
                    "label": label,
                    "created_at": created,
                    "fingerprint": self.fingerprint(label),
                }
            )
        return result

    def remove(self, label: str) -> bool:
        path = self._secure_file(label, missing_ok=True)
        if path is None:
            return False
        try:
            path.unlink()
        except OSError:
            raise CredentialVaultError("credential_vault_remove_failed") from None
        return True


def read_env_value(
    env_file: str | Path,
    key: str,
    *,
    expected_uid: int | None = None,
    expected_gid: int | None = None,
) -> str:
    if not isinstance(key, str) or re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", key) is None:
        raise CredentialVaultError("credential_env_key_invalid")
    path = Path(env_file)
    try:
        info = path.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or expected_uid is not None and info.st_uid != expected_uid
            or expected_gid is not None and info.st_gid != expected_gid
        ):
            raise CredentialVaultError("credential_env_permissions")
        lines = path.read_text(encoding="utf-8").splitlines()
    except CredentialVaultError:
        raise
    except (OSError, UnicodeError):
        raise CredentialVaultError("credential_env_unavailable") from None
    found: str | None = None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].lstrip()
        name, separator, value = stripped.partition("=")
        if not separator:
            raise CredentialVaultError("credential_env_invalid")
        if name != key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if found is not None:
            raise CredentialVaultError("credential_env_invalid")
        found = value
    if found is None or not found:
        raise CredentialVaultError("credential_value_missing")
    return found


__all__ = [
    "CredentialVault",
    "CredentialVaultConfig",
    "CredentialVaultError",
    "SubprocessVaultCommandRunner",
    "VaultCommandResult",
    "VaultCommandRunner",
    "label_from_vault_filename",
    "normalize_vault_filename",
    "read_env_value",
]
