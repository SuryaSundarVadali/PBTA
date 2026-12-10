#!/usr/bin/env python3
"""Stage party-local PolicyV1 inputs and PBTA-in-v1 salt into MP-SPDZ format."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import NoReturn

FIELDS = ("capacity", "compliant", "risk", "salt")
SALT_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")


def fail(message: str) -> NoReturn:
    raise SystemExit(f"ERROR: {message}")


def main() -> None:
    if len(sys.argv) != 4:
        fail("usage: stage-inputs.py INPUT_DIR PLAYER_DATA_DIR PARTY_COUNT")

    input_dir_arg = Path(sys.argv[1])
    player_data_dir_arg = Path(sys.argv[2])
    if input_dir_arg.is_symlink():
        fail(f"input directory must not be a symlink: {input_dir_arg}")
    if player_data_dir_arg.is_symlink():
        fail(f"player-data directory must not be a symlink: {player_data_dir_arg}")
    input_dir = input_dir_arg.resolve(strict=True)
    player_data_dir = player_data_dir_arg.resolve()
    try:
        party_count = int(sys.argv[3])
    except ValueError:
        fail("PARTY_COUNT must be an integer")
    if not 2 <= party_count <= 16:
        fail("PARTY_COUNT must be between 2 and 16")
    if not input_dir.is_dir() or input_dir.is_symlink():
        fail(f"input directory must exist and must not be a symlink: {input_dir}")
    if input_dir.stat().st_mode & 0o077:
        fail(f"input directory must be private (mode 0700 or stricter): {input_dir}")
    if player_data_dir.is_symlink():
        fail(f"player-data directory must not be a symlink: {player_data_dir}")
    player_data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    # MP-SPDZ Player-Data contains party-local inputs and may also contain
    # private transport material. Tighten the directory before staging.
    os.chmod(player_data_dir, 0o700)

    for party in range(party_count):
        source = input_dir / f"party-{party}.json"
        destination = player_data_dir / f"Input-P{party}-0"
        if not source.is_file() or source.is_symlink():
            fail(f"missing or non-regular private input file: {source}")
        if source.stat().st_mode & 0o077:
            fail(f"private input file must be mode 0600 or stricter: {source}")
        if destination.exists():
            fail(f"refusing to overwrite existing MP-SPDZ input: {destination}")

        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            fail(f"cannot read {source}: {exc}")
        if not isinstance(payload, dict) or set(payload) != set(FIELDS):
            fail(f"{source} must contain exactly these keys: {', '.join(FIELDS)}")

        numeric_values = [payload[field] for field in FIELDS[:3]]
        if any(type(value) is not int for value in numeric_values):
            fail(f"{source} capacity, compliant, and risk values must be JSON integers")
        salt = payload["salt"]
        if not isinstance(salt, str) or not SALT_RE.fullmatch(salt):
            fail(f"{source} salt must be a 0x-prefixed 32-byte hexadecimal string")

        salt_bytes = bytes.fromhex(salt[2:])
        salt_limbs = [
            int.from_bytes(salt_bytes[offset : offset + 8], "big")
            for offset in range(0, 32, 8)
        ]
        values = [*numeric_values, *salt_limbs]

        temporary = destination.with_suffix(destination.suffix + f".tmp-{os.getpid()}")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="ascii") as output:
                output.write(" ".join(str(value) for value in values) + "\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, destination)
        except Exception:
            try:
                temporary.unlink(missing_ok=True)
            finally:
                raise


if __name__ == "__main__":
    main()
