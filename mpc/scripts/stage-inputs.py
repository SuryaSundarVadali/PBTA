#!/usr/bin/env python3
"""Stage party-local JSON inputs into MP-SPDZ's text input format."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import NoReturn

FIELDS = ("capacity", "compliant", "risk")


def fail(message: str) -> NoReturn:
    raise SystemExit(f"ERROR: {message}")


def main() -> None:
    if len(sys.argv) != 4:
        fail("usage: stage-inputs.py INPUT_DIR PLAYER_DATA_DIR PARTY_COUNT")

    input_dir = Path(sys.argv[1]).resolve()
    player_data_dir = Path(sys.argv[2]).resolve()
    try:
        party_count = int(sys.argv[3])
    except ValueError:
        fail("PARTY_COUNT must be an integer")
    if not 2 <= party_count <= 16:
        fail("PARTY_COUNT must be between 2 and 16")
    if not input_dir.is_dir():
        fail(f"input directory does not exist: {input_dir}")
    player_data_dir.mkdir(parents=True, exist_ok=True)

    for party in range(party_count):
        source = input_dir / f"party-{party}.json"
        destination = player_data_dir / f"Input-P{party}-0"
        if not source.is_file():
            fail(f"missing private input file: {source}")
        if destination.exists():
            fail(f"refusing to overwrite existing MP-SPDZ input: {destination}")

        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            fail(f"cannot read {source}: {exc}")
        if not isinstance(payload, dict) or set(payload) != set(FIELDS):
            fail(f"{source} must contain exactly these keys: {', '.join(FIELDS)}")
        values = [payload[field] for field in FIELDS]
        if any(type(value) is not int for value in values):
            fail(f"{source} values must be JSON integers (booleans are not accepted)")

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
