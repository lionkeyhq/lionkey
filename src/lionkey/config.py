"""Configuration for a standalone lionkey deployment."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


class LionkeyConfigError(RuntimeError):
    """Configuration is missing or unsafe to use."""

    def __init__(self, reason: str = "lionkey_configuration_invalid") -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class LionkeyConfig:
    catalog_path: Path = Path("/etc/lionkey/catalog.json")
    vault_dir: Path = Path("/var/lib/lionkey/vault")
    systemd_creds: Path = Path("/usr/bin/systemd-creds")
    command_timeout_seconds: float = 15.0
    owner_uid: int | None = 0
    owner_gid: int | None = 0

    @classmethod
    def from_environment(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        config_file: str | Path | None = None,
    ) -> "LionkeyConfig":
        source = environ if environ is not None else os.environ
        file_name = config_file or source.get("LIONKEY_CONFIG_FILE")
        values: dict[str, object] = {}
        if file_name:
            try:
                path = Path(file_name)
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
                raise LionkeyConfigError("lionkey_configuration_invalid") from None
            if not isinstance(payload, dict):
                raise LionkeyConfigError("lionkey_configuration_invalid")
            values.update(payload)

        def text(env_name: str, key: str, default: str) -> str:
            value = source.get(env_name, values.get(key, default))
            if not isinstance(value, str) or not value:
                raise LionkeyConfigError("lionkey_configuration_invalid")
            return value

        def integer(env_name: str, key: str, default: int | None) -> int | None:
            raw = source.get(env_name, values.get(key, default))
            if raw is None or raw == "":
                return None
            try:
                value = int(raw)
            except (TypeError, ValueError):
                raise LionkeyConfigError("lionkey_configuration_invalid") from None
            if value < 0:
                raise LionkeyConfigError("lionkey_configuration_invalid")
            return value

        try:
            timeout_raw = source.get(
                "LIONKEY_COMMAND_TIMEOUT_SECONDS",
                values.get("command_timeout_seconds", cls.command_timeout_seconds),
            )
            timeout = float(timeout_raw)
        except (TypeError, ValueError):
            raise LionkeyConfigError("lionkey_configuration_invalid") from None
        if timeout <= 0 or timeout > 120:
            raise LionkeyConfigError("lionkey_configuration_invalid")

        return cls(
            catalog_path=Path(text("LIONKEY_CATALOG_PATH", "catalog_path", str(cls.catalog_path))),
            vault_dir=Path(text("LIONKEY_VAULT_DIR", "vault_dir", str(cls.vault_dir))),
            systemd_creds=Path(
                text("LIONKEY_SYSTEMD_CREDS", "systemd_creds", str(cls.systemd_creds))
            ),
            command_timeout_seconds=timeout,
            owner_uid=integer("LIONKEY_OWNER_UID", "owner_uid", cls.owner_uid),
            owner_gid=integer("LIONKEY_OWNER_GID", "owner_gid", cls.owner_gid),
        )


__all__ = ["LionkeyConfig", "LionkeyConfigError"]
