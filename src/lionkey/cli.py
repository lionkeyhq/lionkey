"""The ``lionkey`` command-line interface."""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping, Sequence
from typing import TextIO

from .catalog import CredentialCatalog, CredentialCatalogError, LABEL_PATTERN
from .config import LionkeyConfig, LionkeyConfigError
from .vault import CredentialVault, CredentialVaultError, read_env_value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lionkey")
    commands = parser.add_subparsers(dest="area", required=True)

    vault = commands.add_parser("vault")
    vault_commands = vault.add_subparsers(dest="command", required=True)
    import_command = vault_commands.add_parser("import")
    import_command.add_argument("label")
    import_command.add_argument("--from-env-file", required=True)
    import_command.add_argument("--key", required=True)
    vault_commands.add_parser("list")
    for name in ("verify", "remove"):
        child = vault_commands.add_parser(name)
        child.add_argument("label")

    catalog = commands.add_parser("catalog")
    catalog_commands = catalog.add_subparsers(dest="command", required=True)
    validate = catalog_commands.add_parser("validate")
    validate.add_argument("path", nargs="?")
    search = catalog_commands.add_parser("search")
    search.add_argument("query")
    return parser


def _make_vault(config: LionkeyConfig, runner: object | None) -> CredentialVault:
    return CredentialVault(
        config.vault_dir,
        runner=runner,
        systemd_creds=config.systemd_creds,
        command_timeout_seconds=config.command_timeout_seconds,
        expected_uid=config.owner_uid,
        expected_gid=config.owner_gid,
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    runner: object | None = None,
    output: TextIO | None = None,
) -> int:
    args = _parser().parse_args(argv)
    stream = output

    def emit(value: object) -> None:
        print(value, file=stream)

    try:
        config = LionkeyConfig.from_environment(environ)
        if args.area == "vault":
            vault = _make_vault(config, runner)
            if args.command == "import":
                if LABEL_PATTERN.fullmatch(args.label) is None:
                    raise CredentialVaultError("credential_label_invalid")
                value = read_env_value(
                    args.from_env_file,
                    args.key,
                    expected_uid=config.owner_uid,
                    expected_gid=config.owner_gid,
                )
                try:
                    vault.import_value(args.label, value)
                finally:
                    del value
                emit(f"imported {args.label}")
            elif args.command == "list":
                emit(json.dumps(vault.list_entries(), ensure_ascii=False, sort_keys=True))
            elif args.command == "verify":
                if LABEL_PATTERN.fullmatch(args.label) is None:
                    raise CredentialVaultError("credential_label_invalid")
                vault.verify(args.label)
                emit(f"{args.label} OK")
            elif args.command == "remove":
                if LABEL_PATTERN.fullmatch(args.label) is None:
                    raise CredentialVaultError("credential_label_invalid")
                emit("removed" if vault.remove(args.label) else "not_found")
            return 0

        catalog_path = args.path if args.command == "validate" and args.path else config.catalog_path
        catalog = CredentialCatalog.load(
            catalog_path,
            expected_uid=config.owner_uid,
            expected_gid=config.owner_gid,
        )
        if args.command == "validate":
            if catalog.enabled:
                emit("valid")
                return 0
            emit(f"invalid {catalog.error or 'credential_catalog_invalid'}")
            return 1

        try:
            vault = _make_vault(config, runner)
            availability = vault.available
        except CredentialVaultError:
            availability = lambda label: False
        emit(json.dumps(catalog.search(args.query, availability=availability), ensure_ascii=False, sort_keys=True))
        return 0
    except (CredentialVaultError, CredentialCatalogError, LionkeyConfigError) as exc:
        emit(getattr(exc, "reason", str(exc)))
        return 1


__all__ = ["main"]
